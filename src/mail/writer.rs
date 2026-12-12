//! Changing mailboxes: sending with SMTP, saving copies with IMAP APPEND, moving to the trash and
//! deleting for good. Tests swap `MailWriter` for a fake.

use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use async_imap::types::Fetch;
use futures::TryStreamExt;
use futures::future::BoxFuture;
use lettre::AsyncTransport;
use lettre::address::Envelope;

use super::Credentials;
use super::imap::{self, ImapSession};
use super::provider::Provider;
use super::smtp;

const TIMEOUT: Duration = Duration::from_secs(60);

/// A folder found by its special use (RFC 6154).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Special {
    Drafts,
    Sent,
    Trash,
}

impl Special {
    fn attribute(self) -> &'static str {
        match self {
            Special::Drafts => "\\Drafts",
            Special::Sent => "\\Sent",
            Special::Trash => "\\Trash",
        }
    }
}

pub trait MailWriter: Send + Sync {
    /// Sends a ready-made message to the given envelope recipients.
    fn send<'a>(
        &'a self,
        provider: Provider,
        creds: &'a Credentials,
        from: &'a str,
        recipients: &'a [String],
        raw: &'a [u8],
    ) -> BoxFuture<'a, Result<()>>;

    /// Saves a copy of a message into a special folder.
    fn append<'a>(
        &'a self,
        provider: Provider,
        creds: &'a Credentials,
        folder: Special,
        raw: &'a [u8],
        flags: &'a str,
    ) -> BoxFuture<'a, Result<()>>;

    /// Deletes the copies of a message (by Message-ID) from a special folder.
    fn remove_copy<'a>(
        &'a self,
        provider: Provider,
        creds: &'a Credentials,
        folder: Special,
        message_id: &'a str,
    ) -> BoxFuture<'a, Result<()>>;

    /// Moves messages to the trash. Returns the UIDs that existed and were moved.
    fn trash<'a>(
        &'a self,
        provider: Provider,
        creds: &'a Credentials,
        folder: &'a str,
        uid_validity: u32,
        uids: &'a [u32],
    ) -> BoxFuture<'a, Result<Vec<u32>>>;

    /// Deletes messages for good. Returns the UIDs that existed and were deleted.
    fn expunge<'a>(
        &'a self,
        provider: Provider,
        creds: &'a Credentials,
        folder: &'a str,
        uid_validity: u32,
        uids: &'a [u32],
    ) -> BoxFuture<'a, Result<Vec<u32>>>;
}

/// The real implementation: lettre for SMTP, async-imap for IMAP.
pub struct NetworkWriter;

async fn session(provider: Provider, creds: &Credentials) -> Result<ImapSession> {
    let ep = provider.endpoints();
    imap::connect(ep.imap_host, ep.imap_port, creds).await
}

async fn timed<T>(work: impl std::future::Future<Output = Result<T>>) -> Result<T> {
    tokio::time::timeout(TIMEOUT, work)
        .await
        .map_err(|_| anyhow!("the mail server did not respond in time"))?
}

async fn find_special(session: &mut ImapSession, special: Special) -> Result<String> {
    imap::list_folders(session)
        .await?
        .into_iter()
        .find(|f| f.selectable && f.special_use.as_deref() == Some(special.attribute()))
        .map(|f| f.name)
        .ok_or_else(|| anyhow!("the server has no {} folder", special.attribute()))
}

/// Opens a folder read-write and checks that UIDVALIDITY still matches.
async fn select_checked(session: &mut ImapSession, folder: &str, uid_validity: u32) -> Result<()> {
    let mailbox = session
        .select(folder)
        .await
        .with_context(|| format!("IMAP SELECT {folder}"))?;
    if mailbox.uid_validity != Some(uid_validity) {
        bail!("the folder was rebuilt on the server; list the messages again to get new ids");
    }
    Ok(())
}

/// The requested UIDs that exist in the selected folder.
async fn existing(session: &mut ImapSession, uids: &[u32]) -> Result<Vec<u32>> {
    let set = uid_set(uids);
    let fetches: Vec<Fetch> = session
        .uid_fetch(&set, "(UID)")
        .await
        .context("IMAP UID FETCH")?
        .try_collect()
        .await
        .context("IMAP UID FETCH")?;
    let mut out: Vec<u32> = fetches
        .iter()
        .filter_map(|f| f.uid)
        .filter(|u| uids.contains(u))
        .collect();
    out.sort_unstable();
    out.dedup();
    Ok(out)
}

fn uid_set(uids: &[u32]) -> String {
    uids.iter()
        .map(u32::to_string)
        .collect::<Vec<_>>()
        .join(",")
}

/// Marks messages \Deleted and expunges exactly those (UID EXPUNGE, RFC 4315).
async fn delete_uids(session: &mut ImapSession, uids: &[u32]) -> Result<()> {
    let set = uid_set(uids);
    let _: Vec<Fetch> = session
        .uid_store(&set, "+FLAGS.SILENT (\\Deleted)")
        .await
        .context("IMAP UID STORE")?
        .try_collect()
        .await
        .context("IMAP UID STORE")?;
    let _: Vec<u32> = session
        .uid_expunge(&set)
        .await
        .context("IMAP UID EXPUNGE")?
        .try_collect()
        .await
        .context("IMAP UID EXPUNGE")?;
    Ok(())
}

impl MailWriter for NetworkWriter {
    fn send<'a>(
        &'a self,
        provider: Provider,
        creds: &'a Credentials,
        from: &'a str,
        recipients: &'a [String],
        raw: &'a [u8],
    ) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move {
            let ep = provider.endpoints();
            let transport = smtp::transport(ep.smtp_host, ep.smtp_port, ep.smtp_security, creds)?;
            let to = recipients
                .iter()
                .map(|r| r.parse().with_context(|| format!("bad recipient {r}")))
                .collect::<Result<Vec<_>>>()?;
            let envelope = Envelope::new(Some(from.parse().context("bad sender")?), to)
                .context("building the envelope")?;
            transport
                .send_raw(&envelope, raw)
                .await
                .context("SMTP send")?;
            Ok(())
        })
    }

    fn append<'a>(
        &'a self,
        provider: Provider,
        creds: &'a Credentials,
        folder: Special,
        raw: &'a [u8],
        flags: &'a str,
    ) -> BoxFuture<'a, Result<()>> {
        Box::pin(timed(async move {
            let mut s = session(provider, creds).await?;
            let result = async {
                let name = find_special(&mut s, folder).await?;
                s.append(&name, Some(flags), None, raw)
                    .await
                    .with_context(|| format!("IMAP APPEND {name}"))
            }
            .await;
            let _ = s.logout().await;
            result
        }))
    }

    fn remove_copy<'a>(
        &'a self,
        provider: Provider,
        creds: &'a Credentials,
        folder: Special,
        message_id: &'a str,
    ) -> BoxFuture<'a, Result<()>> {
        Box::pin(timed(async move {
            if !message_id
                .bytes()
                .all(|b| b.is_ascii_graphic() && b != b'"' && b != b'\\')
            {
                bail!("unusable Message-ID");
            }
            let mut s = session(provider, creds).await?;
            let result = async {
                let name = find_special(&mut s, folder).await?;
                s.select(&name)
                    .await
                    .with_context(|| format!("IMAP SELECT {name}"))?;
                let uids: Vec<u32> = s
                    .uid_search(format!("HEADER Message-ID \"<{message_id}>\""))
                    .await
                    .context("IMAP UID SEARCH")?
                    .into_iter()
                    .collect();
                if !uids.is_empty() {
                    delete_uids(&mut s, &uids).await?;
                }
                Ok(())
            }
            .await;
            let _ = s.logout().await;
            result
        }))
    }

    fn trash<'a>(
        &'a self,
        provider: Provider,
        creds: &'a Credentials,
        folder: &'a str,
        uid_validity: u32,
        uids: &'a [u32],
    ) -> BoxFuture<'a, Result<Vec<u32>>> {
        Box::pin(timed(async move {
            let mut s = session(provider, creds).await?;
            let result = async {
                let trash = find_special(&mut s, Special::Trash).await?;
                if trash == folder {
                    bail!("these messages are already in the trash; use delete_permanently");
                }
                select_checked(&mut s, folder, uid_validity).await?;
                let found = existing(&mut s, uids).await?;
                if found.is_empty() {
                    return Ok(found);
                }
                let set = uid_set(&found);
                let caps = s.capabilities().await.context("IMAP CAPABILITY")?;
                if caps.has_str("MOVE") {
                    s.uid_mv(&set, &trash).await.context("IMAP UID MOVE")?;
                } else {
                    s.uid_copy(&set, &trash).await.context("IMAP UID COPY")?;
                    delete_uids(&mut s, &found).await?;
                }
                Ok(found)
            }
            .await;
            let _ = s.logout().await;
            result
        }))
    }

    fn expunge<'a>(
        &'a self,
        provider: Provider,
        creds: &'a Credentials,
        folder: &'a str,
        uid_validity: u32,
        uids: &'a [u32],
    ) -> BoxFuture<'a, Result<Vec<u32>>> {
        Box::pin(timed(async move {
            let mut s = session(provider, creds).await?;
            let result = async {
                select_checked(&mut s, folder, uid_validity).await?;
                let found = existing(&mut s, uids).await?;
                if !found.is_empty() {
                    delete_uids(&mut s, &found).await?;
                }
                Ok(found)
            }
            .await;
            let _ = s.logout().await;
            result
        }))
    }
}
