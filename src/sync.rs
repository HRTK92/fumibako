//! Keeps each user's search index in step with their mailboxes.
//!
//! Per folder, the server's UIDs within the sync window are compared with what the index holds:
//! new UIDs are fetched and indexed (newest first), UIDs gone from the server (deleted, moved or
//! aged out of the window) are removed from the index and the body cache, and a changed
//! UIDVALIDITY drops the folder and starts it again. Recent bodies fetched for indexing also fill
//! the encrypted disk cache.

use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Result, anyhow};
use futures::StreamExt;

use crate::auth::token::now;
use crate::mail::accounts::data_key;
use crate::mail::cache::CacheKey;
use crate::mail::imap::Folder;
use crate::mail::provider::Provider;
use crate::mail::reader::FullMessage;
use crate::search::IndexedMessage;
use crate::server::AppState;

/// How often every account is synced in the background.
pub const SYNC_INTERVAL: Duration = Duration::from_secs(15 * 60);
/// Messages fetched per IMAP round trip.
const BATCH: usize = 50;
/// New messages indexed per account per run; the rest wait for the next run.
const MAX_NEW_PER_RUN: usize = 2000;
/// Accounts synced at the same time by the background loop.
const CONCURRENCY: usize = 2;
/// Approximate month length for the sync window.
const MONTH_SECS: i64 = 30 * 86_400;

#[derive(Debug, Default, Clone, PartialEq)]
pub struct SyncReport {
    pub added: usize,
    pub removed: usize,
    /// New messages left for the next run.
    pub pending: usize,
    pub folders: Vec<String>,
}

/// Which folders to index. Gmail's All Mail already holds the inbox, sent mail and archive, so it
/// is used alone; elsewhere the inbox, sent mail and archive are indexed. Trash, junk and drafts
/// are never indexed.
pub fn choose_folders(provider: Provider, folders: &[Folder]) -> Vec<String> {
    let by_use = |u: &str| {
        folders
            .iter()
            .find(|f| f.selectable && f.special_use.as_deref() == Some(u))
            .map(|f| f.name.clone())
    };
    if provider == Provider::Gmail
        && let Some(all) = by_use("\\All")
    {
        return vec![all];
    }
    let inbox = folders
        .iter()
        .find(|f| f.name.eq_ignore_ascii_case("INBOX"))
        .map_or_else(|| "INBOX".to_owned(), |f| f.name.clone());
    let mut out = vec![inbox];
    for u in ["\\Sent", "\\Archive"] {
        if let Some(name) = by_use(u)
            && !out.contains(&name)
        {
            out.push(name);
        }
    }
    out
}

/// Marks an account as syncing for as long as it lives.
struct Running<'a> {
    state: &'a AppState,
    account_id: String,
}

impl Drop for Running<'_> {
    fn drop(&mut self) {
        self.state
            .syncing
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&self.account_id);
    }
}

/// Syncs one account. Returns `None` if a sync of this account is already running.
pub async fn sync_account(
    state: &AppState,
    user_id: &str,
    account_id: &str,
) -> Result<Option<SyncReport>> {
    if !state
        .syncing
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(account_id.to_owned())
    {
        return Ok(None);
    }
    let _running = Running {
        state,
        account_id: account_id.to_owned(),
    };
    state.store.sync_started(user_id, account_id)?;
    let result = run(state, user_id, account_id).await;
    let indexed = state
        .search
        .user(user_id)
        .and_then(|u| u.count_account(account_id))
        .unwrap_or(0) as i64;
    match &result {
        Ok(r) => state
            .store
            .sync_finished(account_id, indexed, r.pending as i64, None)?,
        Err(e) => {
            tracing::warn!(account = %account_id, error = %format!("{e:#}"), "sync failed");
            state
                .store
                .sync_finished(account_id, indexed, 0, Some(&format!("{e:#}")))?
        }
    }
    result.map(Some)
}

async fn run(state: &AppState, user_id: &str, account_id: &str) -> Result<SyncReport> {
    let account = state
        .store
        .mail_account(user_id, account_id)?
        .ok_or_else(|| anyhow!("account not found"))?;
    let (provider, creds) = state.accounts().credentials(user_id, &account.id).await?;
    let settings = state.store.settings(user_id)?;
    let since = now() - i64::from(settings.sync_months) * MONTH_SECS;
    let dek = if settings.disk_cache {
        Some(data_key(&state.store, &state.master, user_id)?)
    } else {
        None
    };
    let index = state.search.user(user_id)?;
    let own: Vec<String> = state
        .store
        .list_mail_accounts(user_id)?
        .into_iter()
        .map(|a| a.email.to_ascii_lowercase())
        .collect();
    let folders = choose_folders(provider, &state.reader.folders(provider, &creds).await?);

    let mut report = SyncReport {
        folders: folders.clone(),
        ..Default::default()
    };
    let mut budget = MAX_NEW_PER_RUN;
    for folder in &folders {
        let snap = state
            .reader
            .snapshot(provider, &creds, folder, since)
            .await?;
        let mut existing = index.folder_uids(account_id, folder)?;
        if existing.iter().any(|(uv, _)| *uv != snap.uid_validity) {
            tracing::info!(account = %account_id, %folder, "UIDVALIDITY changed; reindexing the folder");
            index.write(|b| {
                b.delete_folder(account_id, folder);
                Ok(())
            })?;
            state.bodies.remove_folder(user_id, account_id, folder)?;
            existing.clear();
        }
        let on_server: HashSet<u32> = snap.uids.iter().copied().collect();
        let indexed: HashSet<u32> = existing.iter().map(|(_, uid)| *uid).collect();

        let gone: Vec<u32> = indexed.difference(&on_server).copied().collect();
        if !gone.is_empty() {
            index.write(|b| {
                for uid in &gone {
                    b.delete_message(account_id, folder, snap.uid_validity, *uid);
                }
                Ok(())
            })?;
            for uid in &gone {
                state.bodies.remove(&CacheKey {
                    user_id: user_id.to_owned(),
                    account_id: account_id.to_owned(),
                    folder: folder.clone(),
                    uid_validity: snap.uid_validity,
                    uid: *uid,
                })?;
            }
            report.removed += gone.len();
        }

        let mut new: Vec<u32> = on_server.difference(&indexed).copied().collect();
        new.sort_unstable_by(|a, b| b.cmp(a));
        let take = new.len().min(budget);
        report.pending += new.len() - take;
        budget -= take;
        for chunk in new[..take].chunks(BATCH) {
            let messages = state
                .reader
                .fetch_many(provider, &creds, folder, snap.uid_validity, chunk)
                .await?;
            index.write(|b| {
                for (uid, m) in &messages {
                    b.add(&to_indexed(
                        account_id,
                        folder,
                        snap.uid_validity,
                        *uid,
                        m,
                        &own,
                    ))?;
                }
                Ok(())
            })?;
            if let Some(dek) = &dek {
                for (uid, m) in &messages {
                    let key = CacheKey {
                        user_id: user_id.to_owned(),
                        account_id: account_id.to_owned(),
                        folder: folder.clone(),
                        uid_validity: snap.uid_validity,
                        uid: *uid,
                    };
                    if let Err(e) = state.bodies.put_disk(&key, dek, m) {
                        tracing::warn!(error = %e, "writing the disk cache");
                    }
                }
            }
            report.added += messages.len();
        }
    }
    Ok(report)
}

fn to_indexed(
    account_id: &str,
    folder: &str,
    uid_validity: u32,
    uid: u32,
    m: &FullMessage,
    own: &[String],
) -> IndexedMessage {
    let sent_by_user = m
        .from
        .as_deref()
        .and_then(crate::mail::reader::bare_address)
        .is_some_and(|a| own.contains(&a));
    IndexedMessage {
        account_id: account_id.to_owned(),
        folder: folder.to_owned(),
        uid_validity,
        uid,
        date: m.timestamp,
        subject: m.subject.clone().unwrap_or_default(),
        from: m.from.clone().unwrap_or_default(),
        to: m
            .to
            .iter()
            .chain(&m.cc)
            .cloned()
            .collect::<Vec<_>>()
            .join(", "),
        body: m.text.clone(),
        written_to: if sent_by_user {
            m.participants.clone()
        } else {
            Vec::new()
        },
    }
}

/// Starts a sync of one account in the background.
pub fn spawn(state: &Arc<AppState>, user_id: &str, account_id: &str) {
    if !state.auto_sync {
        return;
    }
    let (state, user_id, account_id) = (state.clone(), user_id.to_owned(), account_id.to_owned());
    tokio::spawn(async move {
        let _ = sync_account(&state, &user_id, &account_id).await;
    });
}

/// Whether an account's last sync is older than the interval (or never ran).
pub fn is_stale(state: &AppState, user_id: &str, account_id: &str) -> bool {
    let last = state
        .store
        .sync_statuses(user_id)
        .unwrap_or_default()
        .into_iter()
        .find(|s| s.account_id == account_id)
        .and_then(|s| s.finished_at);
    last.is_none_or(|t| now() - t > SYNC_INTERVAL.as_secs() as i64)
}

/// Syncs every account now and then, forever.
pub async fn background(state: Arc<AppState>) {
    let mut tick = tokio::time::interval(SYNC_INTERVAL);
    loop {
        tick.tick().await;
        let accounts = match state.store.all_mail_accounts() {
            Ok(a) => a,
            Err(e) => {
                tracing::warn!(error = %e, "listing accounts for sync");
                continue;
            }
        };
        futures::stream::iter(accounts)
            .for_each_concurrent(CONCURRENCY, |(user_id, account_id)| {
                let state = state.clone();
                async move {
                    let _ = sync_account(&state, &user_id, &account_id).await;
                }
            })
            .await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn folder(name: &str, special: Option<&str>) -> Folder {
        Folder {
            name: name.into(),
            special_use: special.map(str::to_owned),
            selectable: true,
        }
    }

    #[test]
    fn folder_choice() {
        let gmail = [
            folder("INBOX", None),
            folder("[Gmail]/All Mail", Some("\\All")),
            folder("[Gmail]/Sent Mail", Some("\\Sent")),
            folder("[Gmail]/Trash", Some("\\Trash")),
        ];
        assert_eq!(
            choose_folders(Provider::Gmail, &gmail),
            ["[Gmail]/All Mail"]
        );

        let icloud = [
            folder("INBOX", None),
            folder("Sent Messages", Some("\\Sent")),
            folder("Archive", Some("\\Archive")),
            folder("Deleted Messages", Some("\\Trash")),
            folder("Junk", Some("\\Junk")),
        ];
        assert_eq!(
            choose_folders(Provider::ICloud, &icloud),
            ["INBOX", "Sent Messages", "Archive"]
        );
        assert_eq!(choose_folders(Provider::Outlook, &[]), ["INBOX"]);
    }
}
