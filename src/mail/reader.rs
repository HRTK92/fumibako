//! Reading mailboxes: listing (latest or unread) and reading one message.
//!
//! Everything uses EXAMINE (read-only) and BODY.PEEK, so \Seen flags never change.
//! Tests swap `MailReader` for a fake.

use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use async_imap::types::{Fetch, Flag};
use futures::TryStreamExt;
use futures::future::BoxFuture;
use mail_parser::{Addr, Address, MessageParser, MimeHeaders};

use super::Credentials;
use super::imap::{self, ImapSession};
use super::provider::Provider;

/// Time limit for one operation (from connecting to fetching).
pub const READ_TIMEOUT: Duration = Duration::from_secs(30);
/// Bodies of messages larger than this are not fetched.
pub const MAX_MESSAGE_BYTES: u32 = 25 * 1024 * 1024;

/// What to list.
#[derive(Debug, Clone)]
pub struct ListQuery {
    pub folder: String,
    pub unread_only: bool,
    pub limit: u32,
}

/// One list entry. No body.
#[derive(Debug, Clone, PartialEq)]
pub struct MessageSummary {
    pub uid: u32,
    pub subject: Option<String>,
    pub from: Option<String>,
    /// When the message arrived (INTERNALDATE), else the Date header. RFC 3339.
    pub date: Option<String>,
    /// UNIX time for sorting. 0 when the date is unknown.
    pub timestamp: i64,
    pub unread: bool,
    pub flagged: bool,
}

/// The listing of one folder.
#[derive(Debug, Clone, Default)]
pub struct Listing {
    pub uid_validity: u32,
    /// Number of messages in the folder.
    pub total: u32,
    /// Number of unread messages.
    pub unread: u32,
    /// Newest first.
    pub messages: Vec<MessageSummary>,
}

/// One message's contents. Also what the body cache stores (attachment contents are never kept).
#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
pub struct FullMessage {
    pub subject: Option<String>,
    pub from: Option<String>,
    pub to: Vec<String>,
    pub cc: Vec<String>,
    #[serde(default)]
    pub reply_to: Vec<String>,
    pub date: Option<String>,
    /// UNIX time of `date`; 0 when unknown.
    #[serde(default)]
    pub timestamp: i64,
    pub message_id: Option<String>,
    /// The References header plus In-Reply-To, oldest first. Used to thread replies.
    #[serde(default)]
    pub references: Vec<String>,
    /// Bare lowercase addresses of everyone in From, To, Cc and Reply-To.
    #[serde(default)]
    pub participants: Vec<String>,
    /// Text body. HTML-only messages are converted to text.
    pub text: String,
    pub attachments: Vec<AttachmentInfo>,
    pub unread: bool,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct AttachmentInfo {
    pub name: Option<String>,
    pub content_type: String,
    pub size: usize,
}

/// What a folder holds within the sync window.
#[derive(Debug, Clone, Default)]
pub struct FolderSnapshot {
    pub uid_validity: u32,
    pub uids: Vec<u32>,
}

pub trait MailReader: Send + Sync {
    /// UIDs of messages that arrived on or after `since` (UNIX time).
    fn snapshot<'a>(
        &'a self,
        provider: Provider,
        creds: &'a Credentials,
        folder: &'a str,
        since: i64,
    ) -> BoxFuture<'a, Result<FolderSnapshot>>;

    /// Fetches messages for indexing. Bodies of very large messages are skipped (headers only).
    /// Missing UIDs are left out of the result.
    fn fetch_many<'a>(
        &'a self,
        provider: Provider,
        creds: &'a Credentials,
        folder: &'a str,
        uid_validity: u32,
        uids: &'a [u32],
    ) -> BoxFuture<'a, Result<Vec<(u32, FullMessage)>>>;

    fn folders<'a>(
        &'a self,
        provider: Provider,
        creds: &'a Credentials,
    ) -> BoxFuture<'a, Result<Vec<imap::Folder>>>;

    fn list<'a>(
        &'a self,
        provider: Provider,
        creds: &'a Credentials,
        query: &'a ListQuery,
    ) -> BoxFuture<'a, Result<Listing>>;

    /// Errors if UIDVALIDITY changed (the UID could now point at another message).
    /// `None` if the message is gone.
    fn fetch<'a>(
        &'a self,
        provider: Provider,
        creds: &'a Credentials,
        folder: &'a str,
        uid_validity: u32,
        uid: u32,
    ) -> BoxFuture<'a, Result<Option<FullMessage>>>;
}

/// The real implementation, over IMAP.
pub struct ImapReader;

impl MailReader for ImapReader {
    fn snapshot<'a>(
        &'a self,
        provider: Provider,
        creds: &'a Credentials,
        folder: &'a str,
        since: i64,
    ) -> BoxFuture<'a, Result<FolderSnapshot>> {
        Box::pin(within_timeout(provider, async move {
            let mut session = open(provider, creds).await?;
            let result = async {
                let state = imap::examine(&mut session, folder).await?;
                let uids = if state.exists == 0 {
                    Vec::new()
                } else {
                    session
                        .uid_search(format!("SINCE {}", crate::time::imap_date(since)))
                        .await
                        .context("IMAP UID SEARCH SINCE")?
                        .into_iter()
                        .collect()
                };
                Ok(FolderSnapshot {
                    uid_validity: state.uid_validity,
                    uids,
                })
            }
            .await;
            let _ = session.logout().await;
            result
        }))
    }

    fn fetch_many<'a>(
        &'a self,
        provider: Provider,
        creds: &'a Credentials,
        folder: &'a str,
        uid_validity: u32,
        uids: &'a [u32],
    ) -> BoxFuture<'a, Result<Vec<(u32, FullMessage)>>> {
        Box::pin(async move {
            tokio::time::timeout(BATCH_TIMEOUT, async {
                let mut session = open(provider, creds).await?;
                let result = fetch_batch(&mut session, folder, uid_validity, uids).await;
                let _ = session.logout().await;
                result
            })
            .await
            .map_err(|_| anyhow!("{} did not respond in time", provider.endpoints().imap_host))?
        })
    }

    fn folders<'a>(
        &'a self,
        provider: Provider,
        creds: &'a Credentials,
    ) -> BoxFuture<'a, Result<Vec<imap::Folder>>> {
        Box::pin(within_timeout(provider, async move {
            let mut session = open(provider, creds).await?;
            let result = imap::list_folders(&mut session).await;
            let _ = session.logout().await;
            result
        }))
    }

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

/// Puts one time limit on the whole operation, from connecting to fetching.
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
        // Higher sequence numbers are newer. They don't change while the folder is EXAMINEd.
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
    // UID FETCH returns nothing for a missing UID, and may include other UIDs, so match it.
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

/// Time limit for fetching one batch of messages for indexing.
const BATCH_TIMEOUT: Duration = Duration::from_secs(180);
/// Bodies of larger messages are not fetched for indexing (headers only).
const INDEX_BODY_MAX_BYTES: u32 = 2 * 1024 * 1024;

async fn fetch_batch(
    session: &mut ImapSession,
    folder: &str,
    uid_validity: u32,
    uids: &[u32],
) -> Result<Vec<(u32, FullMessage)>> {
    let state = imap::examine(session, folder).await?;
    if state.uid_validity != uid_validity || uids.is_empty() {
        return Ok(Vec::new());
    }
    let meta: Vec<Fetch> = session
        .uid_fetch(uid_set(uids), "(UID FLAGS INTERNALDATE RFC822.SIZE)")
        .await
        .context("IMAP UID FETCH")?
        .try_collect()
        .await
        .context("IMAP UID FETCH")?;
    let wanted: std::collections::HashSet<u32> = uids.iter().copied().collect();
    let mut small = Vec::new();
    let mut large = Vec::new();
    let mut info = std::collections::HashMap::new();
    for f in &meta {
        let Some(uid) = f.uid.filter(|u| wanted.contains(u)) else {
            continue;
        };
        let internal = f.internal_date().map(|d| (d.to_rfc3339(), d.timestamp()));
        info.insert(uid, (flags(f).0, internal));
        if f.size.unwrap_or(0) <= INDEX_BODY_MAX_BYTES {
            small.push(uid);
        } else {
            large.push(uid);
        }
    }
    let mut out = Vec::with_capacity(info.len());
    for (set, item) in [(small, "BODY.PEEK[]"), (large, "BODY.PEEK[HEADER]")] {
        if set.is_empty() {
            continue;
        }
        let fetches: Vec<Fetch> = session
            .uid_fetch(uid_set(&set), format!("(UID {item})"))
            .await
            .context("IMAP UID FETCH")?
            .try_collect()
            .await
            .context("IMAP UID FETCH")?;
        for f in &fetches {
            let Some(uid) = f.uid.filter(|u| info.contains_key(u)) else {
                continue;
            };
            let Some(raw) = f.body().or_else(|| f.header()) else {
                continue;
            };
            let Ok(mut m) = parse_message(raw) else {
                tracing::debug!(uid, "skipping an unparsable message");
                continue;
            };
            let (unread, internal) = info[&uid].clone();
            m.unread = unread;
            if let Some((date, ts)) = internal {
                m.date = Some(date);
                m.timestamp = ts;
            }
            out.push((uid, m));
        }
    }
    Ok(out)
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

/// Higher UIDs are newer. The newest `limit` UIDs, newest first.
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

/// Newest first by date; ties go to the higher UID.
pub fn sort_newest_first(messages: &mut [MessageSummary]) {
    messages.sort_by(|a, b| b.timestamp.cmp(&a.timestamp).then(b.uid.cmp(&a.uid)));
}

/// Builds a list entry from headers. mail-parser decodes RFC 2047 and ISO-2022-JP.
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
    let mut references: Vec<String> = m
        .references()
        .as_text_list()
        .map(|l| l.iter().map(|r| r.to_string()).collect())
        .unwrap_or_default();
    if let Some(irt) = m.in_reply_to().as_text_list() {
        for r in irt {
            if !references.iter().any(|x| x == r) {
                references.push(r.to_string());
            }
        }
    }
    let mut participants: Vec<String> = [m.from(), m.to(), m.cc(), m.reply_to()]
        .into_iter()
        .flatten()
        .flat_map(|a| a.iter())
        .filter_map(|a| a.address())
        .map(|a| a.trim().to_ascii_lowercase())
        .filter(|a| !a.is_empty())
        .collect();
    participants.sort();
    participants.dedup();
    Ok(FullMessage {
        subject: m.subject().map(str::to_owned),
        from: m.from().and_then(Address::first).map(format_addr),
        to: list(m.to()),
        cc: list(m.cc()),
        reply_to: list(m.reply_to()),
        date: m.date().map(|d| d.to_rfc3339()),
        timestamp: m.date().map_or(0, |d| d.to_timestamp()),
        message_id: m.message_id().map(str::to_owned),
        references,
        participants,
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

/// Truncates to a number of characters (never mid-character). Returns true if it cut anything.
pub fn truncate_chars(text: &mut String, max_chars: usize) -> bool {
    match text.char_indices().nth(max_chars) {
        Some((at, _)) => {
            text.truncate(at);
            true
        }
        None => false,
    }
}

/// `Name <a@b>` or `a@b` to a lowercase `a@b`.
pub fn bare_address(s: &str) -> Option<String> {
    let s = s.trim();
    let a = match (s.rfind('<'), s.rfind('>')) {
        (Some(a), Some(b)) if a < b => &s[a + 1..b],
        _ if s.contains('@') => s,
        _ => return None,
    };
    Some(a.trim().to_ascii_lowercase())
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
