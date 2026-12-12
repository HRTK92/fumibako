//! fumibako command-line entry point.

use std::path::PathBuf;

use anyhow::{Context, Result, bail};
use clap::{Args, Parser, Subcommand};
use secrecy::SecretString;

use fumibako::crypto;
use fumibako::mail::provider::{self, AuthMethod, Provider};
use fumibako::mail::{self, Credentials, Secret};
use fumibako::store::Invite;

#[derive(Parser)]
#[command(version, about = "Mail MCP server for Gmail, iCloud and Outlook.com")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Checks IMAP login, folder listing and header fetching, and SMTP authentication.
    Probe(ProbeArgs),
    /// Generates a master key and writes it to a file (never overwrites an existing file).
    Keygen {
        #[arg(long, default_value = "master_key")]
        out: PathBuf,
    },
    /// Starts the MCP server and the web pages.
    Serve(Box<fumibako::config::ServeArgs>),
    /// Issues a one-time invite link for a new user.
    Invite {
        #[command(flatten)]
        admin: AdminArgs,
        /// The user's display name.
        #[arg(long)]
        name: String,
        /// How long the link stays valid, in hours.
        #[arg(long, default_value_t = 72)]
        hours: i64,
    },
    /// Issues a recovery link for a user who lost all their passkeys.
    Recover {
        #[command(flatten)]
        admin: AdminArgs,
        /// User ID (see `users`).
        #[arg(long)]
        user: String,
        #[arg(long, default_value_t = 24)]
        hours: i64,
    },
    /// Writes a consistent copy of the database (users, passkeys, encrypted mail credentials,
    /// connected clients, audit log) while the server runs. The body cache and the search index
    /// are not included; they are rebuilt from the mail servers. The master key is needed to
    /// read the backup, so keep it somewhere else.
    Backup {
        #[arg(long, env = "DATA_DIR", default_value = "/data")]
        data_dir: PathBuf,
        /// Output file; must not exist.
        #[arg(long)]
        out: PathBuf,
    },
    /// Deletes a user. Their mail account credentials, passkeys and connected clients go too.
    DeleteUser {
        #[command(flatten)]
        admin: AdminArgs,
        #[arg(long)]
        user: String,
        /// The user ID again, to confirm.
        #[arg(long)]
        confirm: String,
    },
    /// Lists users.
    Users {
        #[command(flatten)]
        admin: AdminArgs,
    },
}

#[derive(Args)]
struct AdminArgs {
    #[arg(long, env = "PUBLIC_URL")]
    public_url: url::Url,
    #[arg(long, env = "DATA_DIR", default_value = "/data")]
    data_dir: PathBuf,
}

impl AdminArgs {
    fn store(&self) -> Result<fumibako::store::Store> {
        fumibako::store::Store::open(&self.data_dir.join("fumibako.db"))
    }

    fn link(&self, token: &str) -> String {
        format!(
            "{}/invite/{token}",
            self.public_url.as_str().trim_end_matches('/')
        )
    }
}

#[derive(Args)]
struct ProbeArgs {
    #[arg(long)]
    provider: Provider,
    /// Email address (the IMAP/SMTP user name).
    #[arg(long)]
    user: String,
    /// App password (Gmail, iCloud). Passed through the environment, not as an argument.
    #[arg(
        long = "app-password",
        env = "FUMIBAKO_APP_PASSWORD",
        hide_env_values = true,
        hide = true
    )]
    app_password: Option<String>,
    /// OAuth2 access token (Outlook.com). Passed through the environment, not as an argument.
    #[arg(
        long = "access-token",
        env = "FUMIBAKO_ACCESS_TOKEN",
        hide_env_values = true,
        hide = true
    )]
    access_token: Option<String>,
    /// Folder to read headers from.
    #[arg(long, default_value = "INBOX")]
    folder: String,
    /// Number of headers to read, newest first.
    #[arg(long, default_value_t = 5)]
    limit: u32,
    /// Skip the SMTP check.
    #[arg(long)]
    skip_smtp: bool,
    /// Send one test message to this address.
    #[arg(long)]
    send_to: Option<String>,
    /// Print the result as JSON.
    #[arg(long)]
    json: bool,
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "fumibako=info,warn".into()),
        )
        .with_writer(std::io::stderr)
        .init();

    match Cli::parse().command {
        Command::Probe(args) => probe(args).await,
        Command::Keygen { out } => {
            crypto::keyfile::generate(&out)?;
            eprintln!("wrote master key to {}", out.display());
            Ok(())
        }
        Command::Serve(args) => fumibako::server::serve(*args).await,
        Command::Invite { admin, name, hours } => {
            let name = name.trim();
            if name.is_empty() || name.chars().count() > 40 {
                bail!("name must be 1-40 characters");
            }
            let tok = admin.store()?.create_invite(
                &Invite::NewUser {
                    display_name: name.to_owned(),
                },
                hours * 3600,
            )?;
            println!("{}", admin.link(&tok));
            eprintln!("{hours} 時間有効、1 回限りの招待リンクです。本人だけに渡してください。");
            Ok(())
        }
        Command::Recover { admin, user, hours } => {
            let store = admin.store()?;
            if store.user(&user)?.is_none() {
                bail!("no such user: {user}");
            }
            let tok = store.create_invite(&Invite::Recovery { user_id: user }, hours * 3600)?;
            println!("{}", admin.link(&tok));
            eprintln!(
                "{hours} 時間有効、1 回限りの復旧リンクです。本人確認をしてから渡してください。"
            );
            Ok(())
        }
        Command::DeleteUser {
            admin,
            user,
            confirm,
        } => {
            if user != confirm {
                bail!("--confirm must repeat the user ID");
            }
            if !admin.store()?.delete_user(&user)? {
                bail!("no such user: {user}");
            }
            // The index and the body cache are rebuildable, but they hold the user's mail.
            fumibako::mail::cache::BodyCache::open(&admin.data_dir.join("cache.db"))?
                .remove_user(&user)?;
            let index_dir = admin.data_dir.join("index").join(&user);
            if user.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') && index_dir.exists() {
                std::fs::remove_dir_all(&index_dir)?;
            }
            eprintln!("deleted user {user}");
            Ok(())
        }
        Command::Backup { data_dir, out } => {
            let db = data_dir.join("fumibako.db");
            if !db.exists() {
                bail!("{} not found", db.display());
            }
            fumibako::store::Store::open(&db)?.backup_to(&out)?;
            eprintln!("wrote {}", out.display());
            Ok(())
        }
        Command::Users { admin } => {
            for (u, passkeys) in admin.store()?.list_users()? {
                println!("{}\t{}\tpasskeys={passkeys}", u.id, u.display_name);
            }
            Ok(())
        }
    }
}

fn credentials(args: &mut ProbeArgs) -> Result<Credentials> {
    let secret = match args.provider.endpoints().auth {
        AuthMethod::AppPassword => Secret::AppPassword(SecretString::from(
            args.app_password
                .take()
                .context("set FUMIBAKO_APP_PASSWORD to the app password")?,
        )),
        AuthMethod::XOAuth2 => Secret::AccessToken(SecretString::from(
            args.access_token
                .take()
                .context("set FUMIBAKO_ACCESS_TOKEN to an OAuth2 access token")?,
        )),
    };
    Ok(Credentials {
        username: args.user.clone(),
        secret,
    })
}

#[derive(serde::Serialize)]
struct ProbeReport {
    provider: String,
    imap: Option<ImapReport>,
    imap_error: Option<String>,
    smtp_ok: Option<bool>,
    smtp_error: Option<String>,
    test_mail_sent_to: Option<String>,
}

#[derive(serde::Serialize)]
struct ImapReport {
    capabilities: Vec<String>,
    folders: Vec<mail::imap::Folder>,
    folder: String,
    state: mail::imap::FolderState,
    recent: Vec<mail::imap::HeaderSummary>,
}

async fn probe(mut args: ProbeArgs) -> Result<()> {
    let creds = credentials(&mut args)?;
    let ep = args.provider.endpoints();
    let mut report = ProbeReport {
        provider: args.provider.to_string(),
        imap: None,
        imap_error: None,
        smtp_ok: None,
        smtp_error: None,
        test_mail_sent_to: None,
    };

    match probe_imap(&ep, &creds, &args.folder, args.limit).await {
        Ok(r) => report.imap = Some(r),
        Err(e) => report.imap_error = Some(format!("{e:#}")),
    }

    if !args.skip_smtp {
        let result = async {
            let t = mail::smtp::transport(ep.smtp_host, ep.smtp_port, ep.smtp_security, &creds)?;
            mail::smtp::check(&t).await?;
            report.smtp_ok = Some(true);
            if let Some(to) = &args.send_to {
                mail::smtp::send_test(&t, &creds.username, to).await?;
                report.test_mail_sent_to = Some(to.clone());
            }
            anyhow::Ok(())
        }
        .await;
        if let Err(e) = result {
            report.smtp_ok.get_or_insert(false);
            report.smtp_error = Some(format!("{e:#}"));
        }
    }

    if args.json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        print_report(&report);
    }
    if report.imap_error.is_some() || report.smtp_error.is_some() {
        bail!("probe failed");
    }
    Ok(())
}

async fn probe_imap(
    ep: &provider::Endpoints,
    creds: &Credentials,
    folder: &str,
    limit: u32,
) -> Result<ImapReport> {
    let mut session = mail::imap::connect(ep.imap_host, ep.imap_port, creds).await?;
    let caps = session.capabilities().await.context("IMAP CAPABILITY")?;
    let mut capabilities: Vec<String> = caps
        .iter()
        .map(|c| match c {
            async_imap::types::Capability::Imap4rev1 => "IMAP4rev1".to_owned(),
            async_imap::types::Capability::Auth(a) => format!("AUTH={a}"),
            async_imap::types::Capability::Atom(a) => a.to_string(),
        })
        .collect();
    capabilities.sort();
    let folders = mail::imap::list_folders(&mut session).await?;
    let state = mail::imap::examine(&mut session, folder).await?;
    let recent = mail::imap::recent_headers(&mut session, &state, limit).await?;
    let _ = session.logout().await;
    Ok(ImapReport {
        capabilities,
        folders,
        folder: folder.to_owned(),
        state,
        recent,
    })
}

fn print_report(r: &ProbeReport) {
    println!("== {} ==", r.provider);
    match (&r.imap, &r.imap_error) {
        (Some(i), _) => {
            println!("IMAP: OK");
            let wanted = [
                "IDLE",
                "MOVE",
                "UIDPLUS",
                "CONDSTORE",
                "QRESYNC",
                "SPECIAL-USE",
                "X-GM-EXT-1",
            ];
            let have: Vec<&str> = wanted
                .iter()
                .copied()
                .filter(|w| i.capabilities.iter().any(|c| c.eq_ignore_ascii_case(w)))
                .collect();
            println!("  拡張: {}", have.join(" "));
            println!("  フォルダ ({}):", i.folders.len());
            for f in &i.folders {
                let mark = f.special_use.as_deref().unwrap_or("");
                let ns = if f.selectable { "" } else { " (noselect)" };
                println!("    {}{} {}", f.name, ns, mark);
            }
            println!(
                "  {}: UIDVALIDITY={} UIDNEXT={} 件数={}",
                i.folder,
                i.state.uid_validity,
                i.state.uid_next.map_or("-".into(), |u| u.to_string()),
                i.state.exists
            );
            for h in &i.recent {
                println!(
                    "    [{}] {} | {} | {}",
                    h.uid,
                    h.date.as_deref().unwrap_or("-"),
                    h.from.as_deref().unwrap_or("-"),
                    h.subject.as_deref().unwrap_or("(件名なし)")
                );
            }
        }
        (None, Some(e)) => println!("IMAP: NG\n  {e}"),
        (None, None) => {}
    }
    match (r.smtp_ok, &r.smtp_error) {
        (Some(true), None) => println!("SMTP: OK"),
        (_, Some(e)) => println!("SMTP: NG\n  {e}"),
        _ => println!("SMTP: skipped"),
    }
    if let Some(to) = &r.test_mail_sent_to {
        println!("テストメールを {to} に送りました");
    }
}
