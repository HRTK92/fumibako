//! fumibako のコマンドラインエントリポイント。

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
    /// IMAPでのログイン・フォルダ一覧・ヘッダー取得と、SMTPの認証を確かめる。
    Probe(ProbeArgs),
    /// マスター鍵を生成してファイルに書く（既存ファイルは上書きしない）。
    Keygen {
        #[arg(long, default_value = "master_key")]
        out: PathBuf,
    },
    /// MCPサーバーとWeb画面を起動する。
    Serve(Box<fumibako::config::ServeArgs>),
    /// 新しい利用者の招待リンク（1回限り）を発行する。
    Invite {
        #[command(flatten)]
        admin: AdminArgs,
        /// 利用者の表示名。
        #[arg(long)]
        name: String,
        /// 有効期間（時間）。
        #[arg(long, default_value_t = 72)]
        hours: i64,
    },
    /// パスキーをすべてなくした利用者のための復旧リンクを発行する。
    Recover {
        #[command(flatten)]
        admin: AdminArgs,
        /// 利用者ID（`users` で確認する）。
        #[arg(long)]
        user: String,
        #[arg(long, default_value_t = 24)]
        hours: i64,
    },
    /// 利用者を削除する（退会）。メールアカウントの認証情報、パスキー、接続中のクライアントも消える。
    DeleteUser {
        #[command(flatten)]
        admin: AdminArgs,
        #[arg(long)]
        user: String,
        /// 確認のため、利用者IDをもう一度指定する。
        #[arg(long)]
        confirm: String,
    },
    /// 利用者の一覧を出す。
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
    /// メールアドレス（IMAP/SMTPのユーザー名）。
    #[arg(long)]
    user: String,
    /// アプリパスワード（Gmail、iCloud）。引数ではなく環境変数で渡す。
    #[arg(
        long = "app-password",
        env = "FUMIBAKO_APP_PASSWORD",
        hide_env_values = true,
        hide = true
    )]
    app_password: Option<String>,
    /// OAuth2アクセストークン（Outlook.com）。引数ではなく環境変数で渡す。
    #[arg(
        long = "access-token",
        env = "FUMIBAKO_ACCESS_TOKEN",
        hide_env_values = true,
        hide = true
    )]
    access_token: Option<String>,
    /// ヘッダーを読むフォルダ。
    #[arg(long, default_value = "INBOX")]
    folder: String,
    /// 新しい順に読むヘッダーの件数。
    #[arg(long, default_value_t = 5)]
    limit: u32,
    /// SMTPの確認を省く。
    #[arg(long)]
    skip_smtp: bool,
    /// 指定したアドレスへテストメールを1通送る。
    #[arg(long)]
    send_to: Option<String>,
    /// 結果をJSONで出す。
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
            eprintln!("deleted user {user}");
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
