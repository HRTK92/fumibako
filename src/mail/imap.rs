//! IMAP over TLS（993番）。rustlsとwebpki-rootsだけを使い、OSの証明書ストアに頼らない。

use std::sync::{Arc, OnceLock};
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use async_imap::types::NameAttribute;
use async_imap::{Authenticator, Client, Session};
use futures::TryStreamExt;
use rustls_pki_types::ServerName;
use secrecy::{ExposeSecret, SecretString};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;

use super::{Credentials, Secret, xoauth2_initial_response};

pub type ImapSession = Session<TlsStream<TcpStream>>;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(20);

/// 共有するTLS設定。プロセス内で1回だけ作る。
pub(crate) fn tls_config() -> Arc<tokio_rustls::rustls::ClientConfig> {
    static CONFIG: OnceLock<Arc<tokio_rustls::rustls::ClientConfig>> = OnceLock::new();
    CONFIG
        .get_or_init(|| {
            let roots = tokio_rustls::rustls::RootCertStore::from_iter(
                webpki_roots::TLS_SERVER_ROOTS.iter().cloned(),
            );
            let provider = tokio_rustls::rustls::crypto::aws_lc_rs::default_provider();
            let config =
                tokio_rustls::rustls::ClientConfig::builder_with_provider(Arc::new(provider))
                    .with_safe_default_protocol_versions()
                    .expect("rustls protocol versions")
                    .with_root_certificates(roots)
                    .with_no_client_auth();
            Arc::new(config)
        })
        .clone()
}

/// TLSで接続し、サーバーの挨拶を読んで、ログインまで済ませる。
pub async fn connect(host: &str, port: u16, creds: &Credentials) -> Result<ImapSession> {
    let tcp = tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect((host, port)))
        .await
        .with_context(|| format!("timed out connecting to {host}:{port}"))?
        .with_context(|| format!("connecting to {host}:{port}"))?;
    let server_name = ServerName::try_from(host.to_owned())
        .with_context(|| format!("invalid server name {host}"))?;
    let tls = TlsConnector::from(tls_config())
        .connect(server_name, tcp)
        .await
        .with_context(|| format!("TLS handshake with {host}"))?;

    let mut client = Client::new(tls);
    client
        .read_response()
        .await
        .context("reading IMAP greeting")?
        .ok_or_else(|| anyhow!("connection closed before IMAP greeting"))?;

    let session = match &creds.secret {
        Secret::AppPassword(pw) => client
            .login(&creds.username, pw.expose_secret())
            .await
            .map_err(|(e, _)| anyhow!("IMAP LOGIN failed: {e}"))?,
        Secret::AccessToken(token) => client
            .authenticate("XOAUTH2", XOAuth2::new(&creds.username, token))
            .await
            .map_err(|(e, _)| anyhow!("IMAP AUTHENTICATE XOAUTH2 failed: {e}"))?,
    };
    Ok(session)
}

/// XOAUTH2。失敗時にサーバーはエラーJSONを継続応答で返すので、2回目以降は空で応じて
/// タグ付きのNOを受け取る（RFCではなくGoogle/Microsoftの仕様）。
struct XOAuth2 {
    initial: Option<Vec<u8>>,
}

impl XOAuth2 {
    fn new(user: &str, token: &SecretString) -> Self {
        Self {
            initial: Some(xoauth2_initial_response(user, token)),
        }
    }
}

impl Authenticator for XOAuth2 {
    type Response = Vec<u8>;

    fn process(&mut self, _challenge: &[u8]) -> Self::Response {
        self.initial.take().unwrap_or_default()
    }
}

/// フォルダの一覧項目。
#[derive(Debug, Clone, serde::Serialize)]
pub struct Folder {
    pub name: String,
    /// RFC 6154の特殊用途（\Sent、\Trash など）。
    pub special_use: Option<String>,
    pub selectable: bool,
}

pub async fn list_folders(session: &mut ImapSession) -> Result<Vec<Folder>> {
    let names: Vec<_> = session
        .list(Some(""), Some("*"))
        .await
        .context("IMAP LIST")?
        .try_collect()
        .await
        .context("IMAP LIST")?;
    let mut folders: Vec<Folder> = names
        .iter()
        .map(|n| {
            let mut special_use = None;
            let mut selectable = true;
            for attr in n.attributes() {
                match attr {
                    NameAttribute::NoSelect => selectable = false,
                    NameAttribute::All => special_use = Some("\\All".into()),
                    NameAttribute::Archive => special_use = Some("\\Archive".into()),
                    NameAttribute::Drafts => special_use = Some("\\Drafts".into()),
                    NameAttribute::Flagged => special_use = Some("\\Flagged".into()),
                    NameAttribute::Junk => special_use = Some("\\Junk".into()),
                    NameAttribute::Sent => special_use = Some("\\Sent".into()),
                    NameAttribute::Trash => special_use = Some("\\Trash".into()),
                    _ => {}
                }
            }
            Folder {
                name: n.name().to_owned(),
                special_use,
                selectable,
            }
        })
        .collect();
    folders.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(folders)
}

/// 読み取り専用で開いたフォルダの状態。同期の基準になる。
#[derive(Debug, Clone, serde::Serialize)]
pub struct FolderState {
    pub uid_validity: u32,
    pub uid_next: Option<u32>,
    pub exists: u32,
}

/// EXAMINE（読み取り専用）で開く。既読フラグを変えないため SELECT は使わない。
pub async fn examine(session: &mut ImapSession, folder: &str) -> Result<FolderState> {
    let mailbox = session
        .examine(folder)
        .await
        .with_context(|| format!("IMAP EXAMINE {folder}"))?;
    let uid_validity = mailbox
        .uid_validity
        .ok_or_else(|| anyhow!("server did not report UIDVALIDITY for {folder}"))?;
    Ok(FolderState {
        uid_validity,
        uid_next: mailbox.uid_next,
        exists: mailbox.exists,
    })
}

/// 一覧用のヘッダー情報。本文は含まない。
#[derive(Debug, Clone, serde::Serialize)]
pub struct HeaderSummary {
    pub uid: u32,
    pub subject: Option<String>,
    pub from: Option<String>,
    pub date: Option<String>,
}

/// 末尾（新しい側）から最大 `limit` 件のヘッダーを取る。事前に examine しておくこと。
pub async fn recent_headers(
    session: &mut ImapSession,
    state: &FolderState,
    limit: u32,
) -> Result<Vec<HeaderSummary>> {
    if state.exists == 0 || limit == 0 {
        return Ok(Vec::new());
    }
    let start = state.exists.saturating_sub(limit - 1).max(1);
    let range = format!("{start}:{}", state.exists);
    let fetches: Vec<_> = session
        .fetch(&range, "(UID BODY.PEEK[HEADER.FIELDS (SUBJECT FROM DATE)])")
        .await
        .context("IMAP FETCH")?
        .try_collect()
        .await
        .context("IMAP FETCH")?;

    let mut out = Vec::with_capacity(fetches.len());
    for f in &fetches {
        let Some(uid) = f.uid else {
            bail!("server omitted UID in FETCH response");
        };
        let raw = f.header().unwrap_or_default();
        out.push(parse_header_summary(uid, raw));
    }
    out.sort_by_key(|h| std::cmp::Reverse(h.uid));
    Ok(out)
}

/// RFC 2047 などの文字コードは mail-parser に任せる（ISO-2022-JPの件名もここで戻る）。
pub(crate) fn parse_header_summary(uid: u32, raw: &[u8]) -> HeaderSummary {
    let parsed = mail_parser::MessageParser::default().parse_headers(raw);
    let (subject, from, date) = match &parsed {
        Some(m) => (
            m.subject().map(str::to_owned),
            m.from()
                .and_then(|a| a.first())
                .map(|addr| match (addr.name(), addr.address()) {
                    (Some(n), Some(a)) => format!("{n} <{a}>"),
                    (None, Some(a)) => a.to_owned(),
                    (Some(n), None) => n.to_owned(),
                    (None, None) => String::new(),
                }),
            m.date().map(|d| d.to_rfc3339()),
        ),
        None => (None, None, None),
    };
    HeaderSummary {
        uid,
        subject,
        from,
        date,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_japanese_subject() {
        // 「テスト」をISO-2022-JPでBエンコードしたもの
        let raw = b"Subject: =?ISO-2022-JP?B?GyRCJUYlOSVIGyhC?=\r\n\
From: =?UTF-8?B?5bGx55Sw?= <yamada@example.jp>\r\n\
Date: Sat, 12 Dec 2026 09:00:00 +0900\r\n\r\n";
        let h = parse_header_summary(42, raw);
        assert_eq!(h.uid, 42);
        assert_eq!(h.subject.as_deref(), Some("テスト"));
        assert_eq!(h.from.as_deref(), Some("山田 <yamada@example.jp>"));
        assert!(h.date.unwrap().starts_with("2026-12-12T09:00:00"));
    }

    #[test]
    fn tolerates_missing_headers() {
        let h = parse_header_summary(1, b"\r\n");
        assert!(h.subject.is_none());
        assert!(h.from.is_none());
    }
}
