//! メールボックスを読む。一覧（最新・未読）と1通の本文。
//!
//! どれも EXAMINE（読み取り専用）と BODY.PEEK で読むので、既読フラグは変わらない。
//! テストでは `MailReader` を偽物に差し替える。

use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use async_imap::types::{Fetch, Flag};
use futures::TryStreamExt;
use futures::future::BoxFuture;
use mail_parser::{Addr, Address, MessageParser, MimeHeaders};

use super::Credentials;
use super::imap::{self, ImapSession};
use super::provider::Provider;

/// 1回の操作（接続から取得まで）にかける時間の上限。
pub const READ_TIMEOUT: Duration = Duration::from_secs(30);
/// これより大きいメールは本文を取りに行かない。
pub const MAX_MESSAGE_BYTES: u32 = 25 * 1024 * 1024;

/// 一覧の条件。
#[derive(Debug, Clone)]
pub struct ListQuery {
    pub folder: String,
    pub unread_only: bool,
    pub limit: u32,
}

/// 一覧の1件。本文は含まない。
#[derive(Debug, Clone, PartialEq)]
pub struct MessageSummary {
    pub uid: u32,
    pub subject: Option<String>,
    pub from: Option<String>,
    /// 受信日時（INTERNALDATE）。なければ Date ヘッダー。RFC 3339。
    pub date: Option<String>,
    /// 並べ替え用の UNIX 時刻。日時が分からなければ 0。
    pub timestamp: i64,
    pub unread: bool,
    pub flagged: bool,
}

/// フォルダ1つ分の一覧。
#[derive(Debug, Clone, Default)]
pub struct Listing {
    pub uid_validity: u32,
    /// フォルダ内の総数。
    pub total: u32,
    /// 未読の数。
    pub unread: u32,
    /// 新しい順。
    pub messages: Vec<MessageSummary>,
}

/// 1通の中身。
#[derive(Debug, Clone, Default)]
pub struct FullMessage {
    pub subject: Option<String>,
    pub from: Option<String>,
    pub to: Vec<String>,
    pub cc: Vec<String>,
    pub date: Option<String>,
    pub message_id: Option<String>,
    /// テキスト本文。HTMLしかなければテキストに変換したもの。
    pub text: String,
    pub attachments: Vec<AttachmentInfo>,
    pub unread: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub struct AttachmentInfo {
    pub name: Option<String>,
    pub content_type: String,
    pub size: usize,
}

pub trait MailReader: Send + Sync {
    fn list<'a>(
        &'a self,
        provider: Provider,
        creds: &'a Credentials,
        query: &'a ListQuery,
    ) -> BoxFuture<'a, Result<Listing>>;

    /// UIDVALIDITY が変わっていたら（UIDが別のメールを指しうるので）エラー。
    /// メールが消えていれば `None`。
    fn fetch<'a>(
        &'a self,
        provider: Provider,
        creds: &'a Credentials,
        folder: &'a str,
        uid_validity: u32,
        uid: u32,
    ) -> BoxFuture<'a, Result<Option<FullMessage>>>;
}

/// IMAP で読む本物。
pub struct ImapReader;

impl MailReader for ImapReader {
    fn list<'a>(
        &'a self,
        provider: Provider,
        creds: &'a Credentials,
        query: &'a ListQuery,
    ) -> BoxFuture<'a, Result<Listing>> {
        Box::pin(within_timeout(provider, async move {
            let mut session = open(provider, creds).await?;
            let result = list_folder(&mut session, query).await;
            let _ = session.logout().await;
            result
        }))
    }

    fn fetch<'a>(
        &'a self,
        provider: Provider,
        creds: &'a Credentials,
        folder: &'a str,
        uid_validity: u32,
        uid: u32,
    ) -> BoxFuture<'a, Result<Option<FullMessage>>> {
        Box::pin(within_timeout(provider, async move {
            let mut session = open(provider, creds).await?;
            let result = fetch_message(&mut session, folder, uid_validity, uid).await;
            let _ = session.logout().await;
            result
        }))
    }
}

async fn open(provider: Provider, creds: &Credentials) -> Result<ImapSession> {
    let ep = provider.endpoints();
    imap::connect(ep.imap_host, ep.imap_port, creds).await
}

/// 接続から取得まで全体に時間制限をかける。
async fn within_timeout<T>(
    provider: Provider,
    work: impl std::future::Future<Output = Result<T>>,
) -> Result<T> {
    tokio::time::timeout(READ_TIMEOUT, work)
        .await
        .map_err(|_| anyhow!("{} did not respond in time", provider.endpoints().imap_host))?
}

async fn list_folder(session: &mut ImapSession, query: &ListQuery) -> Result<Listing> {
    let state = imap::examine(session, &query.folder).await?;
    let unseen: Vec<u32> = session
        .uid_search("UNSEEN")
        .await
        .context("IMAP UID SEARCH UNSEEN")?
        .into_iter()
        .collect();

    let mut listing = Listing {
        uid_validity: state.uid_validity,
        total: state.exists,
        unread: unseen.len() as u32,
        messages: Vec::new(),
    };
    if query.limit == 0 || state.exists == 0 {
        return Ok(listing);
    }

    const ITEMS: &str = "(UID FLAGS INTERNALDATE BODY.PEEK[HEADER.FIELDS (SUBJECT FROM DATE)])";
    let fetches: Vec<Fetch> = if query.unread_only {
        let uids = newest_uids(unseen, query.limit);
        if uids.is_empty() {
            return Ok(listing);
        }
        session
            .uid_fetch(uid_set(&uids), ITEMS)
            .await
            .context("IMAP UID FETCH")?
            .try_collect()
            .await
            .context("IMAP UID FETCH")?
    } else {
        // 番号の大きい側が新しい。番号は EXAMINE 中は変わらない。
        let start = state.exists.saturating_sub(query.limit - 1).max(1);
        session
            .fetch(format!("{start}:{}", state.exists), ITEMS)
            .await
            .context("IMAP FETCH")?
            .try_collect()
            .await
            .context("IMAP FETCH")?
    };

    for f in &fetches {
        let Some(uid) = f.uid else {
            bail!("server omitted UID in FETCH response");
        };
        let (unread, flagged) = flags(f);
        let internal = f.internal_date().map(|d| (d.to_rfc3339(), d.timestamp()));
        listing.messages.push(summarize(
            uid,
            f.header().unwrap_or_default(),
            internal,
            unread,
            flagged,
        ));
    }
    sort_newest_first(&mut listing.messages);
    listing.messages.truncate(query.limit as usize);
    Ok(listing)
}

async fn fetch_message(
    session: &mut ImapSession,
    folder: &str,
    uid_validity: u32,
    uid: u32,
) -> Result<Option<FullMessage>> {
    let state = imap::examine(session, folder).await?;
    if state.uid_validity != uid_validity {
        bail!("the folder was rebuilt on the server; list the messages again to get new ids");
    }
    let sizes: Vec<Fetch> = session
        .uid_fetch(uid.to_string(), "(UID FLAGS RFC822.SIZE)")
        .await
        .context("IMAP UID FETCH")?
        .try_collect()
        .await
        .context("IMAP UID FETCH")?;
    // UID FETCH は存在しないUIDに何も返さない。別のUIDが混ざることもあるので照合する。
    let Some(meta) = sizes.iter().find(|f| f.uid == Some(uid)) else {
        return Ok(None);
    };
    if meta.size.unwrap_or(0) > MAX_MESSAGE_BYTES {
        bail!("the message is larger than 25 MB; open it in the mail app instead");
    }
    let (unread, _) = flags(meta);

    let bodies: Vec<Fetch> = session
        .uid_fetch(uid.to_string(), "(UID BODY.PEEK[])")
        .await
        .context("IMAP UID FETCH")?
        .try_collect()
        .await
        .context("IMAP UID FETCH")?;
    let Some(raw) = bodies
        .iter()
        .find(|f| f.uid == Some(uid))
        .and_then(Fetch::body)
    else {
        return Ok(None);
    };
    let mut message = parse_message(raw)?;
    message.unread = unread;
    Ok(Some(message))
}

fn flags(f: &Fetch) -> (bool, bool) {
    let mut seen = false;
    let mut flagged = false;
    for flag in f.flags() {
        match flag {
            Flag::Seen => seen = true,
            Flag::Flagged => flagged = true,
            _ => {}
        }
    }
    (!seen, flagged)
}

/// 大きいUIDほど新しい。新しい順に `limit` 件。
fn newest_uids(mut uids: Vec<u32>, limit: u32) -> Vec<u32> {
    uids.sort_unstable_by(|a, b| b.cmp(a));
    uids.truncate(limit as usize);
    uids
}

fn uid_set(uids: &[u32]) -> String {
    uids.iter()
        .map(u32::to_string)
        .collect::<Vec<_>>()
        .join(",")
}

/// 日時で新しい順。同時刻ならUIDの大きい順。
pub fn sort_newest_first(messages: &mut [MessageSummary]) {
    messages.sort_by(|a, b| b.timestamp.cmp(&a.timestamp).then(b.uid.cmp(&a.uid)));
}

/// ヘッダーから一覧の1件を作る。RFC 2047 や ISO-2022-JP は mail-parser が戻す。
pub(crate) fn summarize(
    uid: u32,
    raw_header: &[u8],
    internal_date: Option<(String, i64)>,
    unread: bool,
    flagged: bool,
) -> MessageSummary {
    let parsed = MessageParser::default().parse_headers(raw_header);
    let header_date = parsed
        .as_ref()
        .and_then(|m| m.date())
        .map(|d| (d.to_rfc3339(), d.to_timestamp()));
    let (date, timestamp) = match internal_date.or(header_date) {
        Some((d, t)) => (Some(d), t),
        None => (None, 0),
    };
    MessageSummary {
        uid,
        subject: parsed.as_ref().and_then(|m| m.subject()).map(str::to_owned),
        from: parsed
            .as_ref()
            .and_then(|m| m.from())
            .and_then(Address::first)
            .map(format_addr),
        date,
        timestamp,
        unread,
        flagged,
    }
}

pub(crate) fn parse_message(raw: &[u8]) -> Result<FullMessage> {
    let m = MessageParser::default()
        .parse(raw)
        .ok_or_else(|| anyhow!("could not parse the message"))?;
    let list = |a: Option<&Address>| -> Vec<String> {
        a.map(|a| a.iter().map(format_addr).collect())
            .unwrap_or_default()
    };
    let text = (0..m.text_body.len())
        .filter_map(|i| m.body_text(i))
        .collect::<Vec<_>>()
        .join("\n\n");
    let attachments = m
        .attachments()
        .map(|p| AttachmentInfo {
            name: p.attachment_name().map(str::to_owned),
            content_type: p
                .content_type()
                .map(|ct| match ct.subtype() {
                    Some(sub) => format!("{}/{sub}", ct.ctype()),
                    None => ct.ctype().to_owned(),
                })
                .unwrap_or_else(|| "application/octet-stream".into()),
            size: p.len(),
        })
        .collect();
    Ok(FullMessage {
        subject: m.subject().map(str::to_owned),
        from: m.from().and_then(Address::first).map(format_addr),
        to: list(m.to()),
        cc: list(m.cc()),
        date: m.date().map(|d| d.to_rfc3339()),
        message_id: m.message_id().map(str::to_owned),
        text,
        attachments,
        unread: false,
    })
}

pub(crate) fn format_addr(addr: &Addr) -> String {
    match (addr.name(), addr.address()) {
        (Some(n), Some(a)) => format!("{n} <{a}>"),
        (None, Some(a)) => a.to_owned(),
        (Some(n), None) => n.to_owned(),
        (None, None) => String::new(),
    }
}

/// 文字数で切る（文字の途中では切らない）。切ったら true。
pub fn truncate_chars(text: &mut String, max_chars: usize) -> bool {
    match text.char_indices().nth(max_chars) {
        Some((at, _)) => {
            text.truncate(at);
            true
        }
        None => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn summary_prefers_internal_date() {
        let raw = b"Subject: =?ISO-2022-JP?B?GyRCJUYlOSVIGyhC?=\r\n\
From: =?UTF-8?B?5bGx55Sw?= <yamada@example.jp>\r\n\
Date: Sat, 12 Dec 2026 09:00:00 +0900\r\n\r\n";
        let s = summarize(7, raw, None, true, false);
        assert_eq!(s.subject.as_deref(), Some("テスト"));
        assert_eq!(s.from.as_deref(), Some("山田 <yamada@example.jp>"));
        assert_eq!(s.timestamp, 1_797_033_600);
        assert!(s.unread);

        let s = summarize(
            7,
            raw,
            Some(("2026-12-12T10:00:00+09:00".into(), 1)),
            false,
            true,
        );
        assert_eq!(s.date.as_deref(), Some("2026-12-12T10:00:00+09:00"));
        assert_eq!(s.timestamp, 1);
        assert!(s.flagged);
    }

    #[test]
    fn missing_date_sorts_last() {
        let mut v = vec![
            summarize(1, b"\r\n", None, false, false),
            summarize(
                2,
                b"Date: Sat, 12 Dec 2026 09:00:00 +0900\r\n\r\n",
                None,
                false,
                false,
            ),
            summarize(
                3,
                b"Date: Fri, 11 Dec 2026 09:00:00 +0900\r\n\r\n",
                None,
                false,
                false,
            ),
        ];
        sort_newest_first(&mut v);
        assert_eq!(v.iter().map(|m| m.uid).collect::<Vec<_>>(), [2, 3, 1]);
    }

    #[test]
    fn newest_uids_takes_highest() {
        assert_eq!(newest_uids(vec![3, 10, 7, 1], 2), [10, 7]);
        assert_eq!(uid_set(&[10, 7]), "10,7");
    }

    #[test]
    fn parses_multipart_with_attachment() {
        let raw = b"From: Alice <alice@example.com>\r\n\
To: bob@example.com, Carol <carol@example.com>\r\n\
Subject: Report\r\n\
Message-ID: <abc@example.com>\r\n\
Date: Sat, 12 Dec 2026 09:00:00 +0900\r\n\
MIME-Version: 1.0\r\n\
Content-Type: multipart/mixed; boundary=\"b\"\r\n\r\n\
--b\r\n\
Content-Type: text/plain; charset=utf-8\r\n\r\n\
Hello Bob\r\n\
--b\r\n\
Content-Type: application/pdf; name=\"r.pdf\"\r\n\
Content-Disposition: attachment; filename=\"r.pdf\"\r\n\
Content-Transfer-Encoding: base64\r\n\r\n\
JVBERi0=\r\n\
--b--\r\n";
        let m = parse_message(raw).unwrap();
        assert_eq!(m.subject.as_deref(), Some("Report"));
        assert_eq!(m.to, ["bob@example.com", "Carol <carol@example.com>"]);
        assert_eq!(m.message_id.as_deref(), Some("abc@example.com"));
        assert_eq!(m.text.trim(), "Hello Bob");
        assert_eq!(
            m.attachments,
            [AttachmentInfo {
                name: Some("r.pdf".into()),
                content_type: "application/pdf".into(),
                size: 5,
            }]
        );
    }

    #[test]
    fn html_only_becomes_text() {
        let raw = b"Subject: x\r\nContent-Type: text/html\r\n\r\n<p>Hi <b>there</b></p>";
        let m = parse_message(raw).unwrap();
        assert!(m.text.contains("Hi"));
        assert!(!m.text.contains("<b>"));
    }

    #[test]
    fn truncates_on_char_boundary() {
        let mut s = "あいうえお".to_owned();
        assert!(truncate_chars(&mut s, 3));
        assert_eq!(s, "あいう");
        assert!(!truncate_chars(&mut s, 10));
    }
}
