//! The two-level body cache: memory first, then encrypted disk, then IMAP.
//!
//! - Memory: bodies opened in the last 5 minutes, 32 MB in total. Not encrypted (swap should be off).
//! - Disk: `cache.db`, text bodies of the last 30 days, 200 MB per user. Each entry is encrypted
//!   with the user's data key, and its key tuple (user, account, folder, UIDVALIDITY, UID) is the AAD,
//!   so an entry moved to another row fails to decrypt.
//!
//! `cache.db` can always be rebuilt, so it is not part of backups.

use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use anyhow::{Context, Result, anyhow};
use rusqlite::{Connection, OptionalExtension, params};

use super::reader::FullMessage;
use crate::auth::token::now;
use crate::crypto::{DataKey, aad};

pub const MEMORY_TTL: Duration = Duration::from_secs(5 * 60);
pub const MEMORY_BYTES: u64 = 32 * 1024 * 1024;
pub const DISK_MAX_AGE_SECS: i64 = 30 * 24 * 3600;
pub const DISK_BYTES_PER_USER: i64 = 200 * 1024 * 1024;

const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS bodies (
    user_id      TEXT NOT NULL,
    account_id   TEXT NOT NULL,
    folder       TEXT NOT NULL,
    uid_validity INTEGER NOT NULL,
    uid          INTEGER NOT NULL,
    message_date INTEGER NOT NULL,
    size         INTEGER NOT NULL,
    blob         BLOB NOT NULL,
    PRIMARY KEY (user_id, account_id, folder, uid_validity, uid)
);
CREATE INDEX IF NOT EXISTS bodies_user_date ON bodies(user_id, message_date);
"#;

/// Identifies one message for one user.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct CacheKey {
    pub user_id: String,
    pub account_id: String,
    pub folder: String,
    pub uid_validity: u32,
    pub uid: u32,
}

impl CacheKey {
    fn aad(&self) -> aad::Context {
        aad::body_cache(
            &self.user_id,
            &self.account_id,
            &self.folder,
            self.uid_validity,
            self.uid,
        )
    }
}

pub struct BodyCache {
    memory: moka::sync::Cache<CacheKey, Arc<FullMessage>>,
    disk: Mutex<Connection>,
}

impl BodyCache {
    pub fn open(path: &Path) -> Result<Self> {
        let conn = Connection::open(path).with_context(|| format!("opening {}", path.display()))?;
        conn.pragma_update(None, "journal_mode", "WAL")?;
        Self::init(conn)
    }

    pub fn in_memory() -> Result<Self> {
        Self::init(Connection::open_in_memory()?)
    }

    fn init(conn: Connection) -> Result<Self> {
        conn.pragma_update(None, "secure_delete", "ON")?;
        conn.busy_timeout(Duration::from_secs(5))?;
        conn.execute_batch(SCHEMA)
            .context("creating cache schema")?;
        let memory = moka::sync::Cache::builder()
            .max_capacity(MEMORY_BYTES)
            .weigher(|_k: &CacheKey, v: &Arc<FullMessage>| weight(v))
            .time_to_live(MEMORY_TTL)
            .support_invalidation_closures()
            .build();
        Ok(Self {
            memory,
            disk: Mutex::new(conn),
        })
    }

    fn conn(&self) -> MutexGuard<'_, Connection> {
        self.disk.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn get_memory(&self, key: &CacheKey) -> Option<Arc<FullMessage>> {
        self.memory.get(key)
    }

    pub fn put_memory(&self, key: CacheKey, message: Arc<FullMessage>) {
        self.memory.insert(key, message);
    }

    pub fn get_disk(&self, key: &CacheKey, dek: &DataKey) -> Result<Option<FullMessage>> {
        let blob: Option<Vec<u8>> = self
            .conn()
            .query_row(
                "SELECT blob FROM bodies WHERE user_id = ?1 AND account_id = ?2 AND folder = ?3
                 AND uid_validity = ?4 AND uid = ?5",
                params![
                    key.user_id,
                    key.account_id,
                    key.folder,
                    key.uid_validity,
                    key.uid
                ],
                |r| r.get(0),
            )
            .optional()?;
        let Some(blob) = blob else {
            return Ok(None);
        };
        let plain = dek
            .open(&key.aad(), &blob)
            .map_err(|e| anyhow!("decrypting cached body: {e}"))?;
        Ok(Some(
            serde_json::from_slice(&plain).context("decoding cached body")?,
        ))
    }

    /// Stores a body on disk if it is recent enough, then trims the user's entries to the size cap.
    pub fn put_disk(&self, key: &CacheKey, dek: &DataKey, message: &FullMessage) -> Result<()> {
        let date = message.timestamp;
        if date <= now() - DISK_MAX_AGE_SECS {
            return Ok(());
        }
        let plain = zeroize::Zeroizing::new(serde_json::to_vec(message)?);
        let blob = dek
            .seal(&key.aad(), &plain)
            .map_err(|e| anyhow!("encrypting body: {e}"))?;
        let conn = self.conn();
        conn.execute(
            "INSERT OR REPLACE INTO bodies
             (user_id, account_id, folder, uid_validity, uid, message_date, size, blob)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                key.user_id,
                key.account_id,
                key.folder,
                key.uid_validity,
                key.uid,
                date,
                blob.len() as i64,
                blob
            ],
        )?;
        trim_user(&conn, &key.user_id, DISK_BYTES_PER_USER)?;
        Ok(())
    }

    /// Removes one message from both levels.
    pub fn remove(&self, key: &CacheKey) -> Result<()> {
        self.memory.invalidate(key);
        self.conn().execute(
            "DELETE FROM bodies WHERE user_id = ?1 AND account_id = ?2 AND folder = ?3
             AND uid_validity = ?4 AND uid = ?5",
            params![
                key.user_id,
                key.account_id,
                key.folder,
                key.uid_validity,
                key.uid
            ],
        )?;
        Ok(())
    }

    /// Removes a folder's entries (e.g. when UIDVALIDITY changes).
    pub fn remove_folder(&self, user_id: &str, account_id: &str, folder: &str) -> Result<()> {
        let (u, a, f) = (user_id.to_owned(), account_id.to_owned(), folder.to_owned());
        self.memory
            .invalidate_entries_if(move |k, _| k.user_id == u && k.account_id == a && k.folder == f)
            .ok();
        self.conn().execute(
            "DELETE FROM bodies WHERE user_id = ?1 AND account_id = ?2 AND folder = ?3",
            params![user_id, account_id, folder],
        )?;
        Ok(())
    }

    pub fn remove_account(&self, user_id: &str, account_id: &str) -> Result<()> {
        let (u, a) = (user_id.to_owned(), account_id.to_owned());
        self.memory
            .invalidate_entries_if(move |k, _| k.user_id == u && k.account_id == a)
            .ok();
        self.conn().execute(
            "DELETE FROM bodies WHERE user_id = ?1 AND account_id = ?2",
            params![user_id, account_id],
        )?;
        Ok(())
    }

    /// Removes everything of a user (cache cleared from the web page, or the user deleted).
    pub fn remove_user(&self, user_id: &str) -> Result<()> {
        let u = user_id.to_owned();
        self.memory
            .invalidate_entries_if(move |k, _| k.user_id == u)
            .ok();
        self.conn()
            .execute("DELETE FROM bodies WHERE user_id = ?1", params![user_id])?;
        Ok(())
    }

    /// Entries and encrypted bytes on disk for a user.
    pub fn disk_usage(&self, user_id: &str) -> Result<(i64, i64)> {
        Ok(self.conn().query_row(
            "SELECT COUNT(*), COALESCE(SUM(size), 0) FROM bodies WHERE user_id = ?1",
            params![user_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?)
    }

    /// Drops entries older than 30 days and truncates the WAL so deleted data doesn't linger.
    pub fn purge_expired(&self) -> Result<()> {
        let conn = self.conn();
        conn.execute(
            "DELETE FROM bodies WHERE message_date <= ?1",
            params![now() - DISK_MAX_AGE_SECS],
        )?;
        conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")?;
        Ok(())
    }
}

fn weight(m: &FullMessage) -> u32 {
    let n = m.text.len()
        + m.subject.as_ref().map_or(0, String::len)
        + m.to.iter().chain(&m.cc).map(String::len).sum::<usize>()
        + 512;
    u32::try_from(n).unwrap_or(u32::MAX)
}

/// Deletes the user's oldest entries until their total is under `cap` bytes.
fn trim_user(conn: &Connection, user_id: &str, cap: i64) -> Result<()> {
    let total: i64 = conn.query_row(
        "SELECT COALESCE(SUM(size), 0) FROM bodies WHERE user_id = ?1",
        params![user_id],
        |r| r.get(0),
    )?;
    if total <= cap {
        return Ok(());
    }
    let mut excess = total - cap;
    let mut stmt = conn.prepare(
        "SELECT rowid, size FROM bodies WHERE user_id = ?1 ORDER BY message_date ASC, uid ASC",
    )?;
    let mut victims = Vec::new();
    let mut rows = stmt.query(params![user_id])?;
    while let Some(r) = rows.next()? {
        if excess <= 0 {
            break;
        }
        let (rowid, size): (i64, i64) = (r.get(0)?, r.get(1)?);
        victims.push(rowid);
        excess -= size;
    }
    drop(rows);
    for rowid in victims {
        conn.execute("DELETE FROM bodies WHERE rowid = ?1", params![rowid])?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::MasterKey;

    fn dek(user: &str) -> DataKey {
        MasterKey::from_slice(&[3u8; 32])
            .unwrap()
            .new_data_key(user)
            .unwrap()
            .0
    }

    fn key(user: &str, uid: u32) -> CacheKey {
        CacheKey {
            user_id: user.into(),
            account_id: "acc".into(),
            folder: "INBOX".into(),
            uid_validity: 1,
            uid,
        }
    }

    fn message(text: &str, age_secs: i64) -> FullMessage {
        FullMessage {
            subject: Some("件名".into()),
            text: text.into(),
            timestamp: now() - age_secs,
            ..Default::default()
        }
    }

    #[test]
    fn disk_round_trip_is_encrypted_and_bound_to_key() {
        let c = BodyCache::in_memory().unwrap();
        let d = dek("u1");
        c.put_disk(&key("u1", 5), &d, &message("秘密の本文", 60))
            .unwrap();
        let got = c.get_disk(&key("u1", 5), &d).unwrap().unwrap();
        assert_eq!(got.text, "秘密の本文");

        let raw: Vec<u8> = c
            .conn()
            .query_row("SELECT blob FROM bodies", [], |r| r.get(0))
            .unwrap();
        assert!(!String::from_utf8_lossy(&raw).contains("秘密"));

        // Moving the row to another UID makes it undecryptable.
        c.conn().execute("UPDATE bodies SET uid = 6", []).unwrap();
        assert!(c.get_disk(&key("u1", 6), &d).is_err());
        // Nothing is left under the original key.
        assert!(c.get_disk(&key("u1", 5), &d).unwrap().is_none());
    }

    #[test]
    fn old_messages_are_not_stored_and_expire() {
        let c = BodyCache::in_memory().unwrap();
        let d = dek("u1");
        c.put_disk(&key("u1", 1), &d, &message("old", DISK_MAX_AGE_SECS + 10))
            .unwrap();
        assert_eq!(c.disk_usage("u1").unwrap().0, 0);

        c.put_disk(&key("u1", 2), &d, &message("new", 60)).unwrap();
        c.conn()
            .execute("UPDATE bodies SET message_date = 0", [])
            .unwrap();
        c.purge_expired().unwrap();
        assert_eq!(c.disk_usage("u1").unwrap().0, 0);
    }

    #[test]
    fn trims_oldest_first_over_the_cap() {
        let c = BodyCache::in_memory().unwrap();
        let d = dek("u1");
        for uid in 1..=3 {
            c.put_disk(&key("u1", uid), &d, &message("x", 1000 - uid as i64))
                .unwrap();
        }
        let (_, bytes) = c.disk_usage("u1").unwrap();
        trim_user(&c.conn(), "u1", bytes - 1).unwrap();
        assert!(c.get_disk(&key("u1", 1), &d).unwrap().is_none());
        assert!(c.get_disk(&key("u1", 3), &d).unwrap().is_some());
    }

    #[test]
    fn removal_clears_both_levels() {
        let c = BodyCache::in_memory().unwrap();
        let d = dek("u1");
        let k = key("u1", 9);
        c.put_memory(k.clone(), Arc::new(message("m", 1)));
        c.put_disk(&k, &d, &message("m", 1)).unwrap();
        c.put_disk(&key("u2", 9), &dek("u2"), &message("m", 1))
            .unwrap();
        c.remove_user("u1").unwrap();
        assert!(c.get_memory(&k).is_none());
        assert!(c.get_disk(&k, &d).unwrap().is_none());
        assert_eq!(c.disk_usage("u2").unwrap().0, 1);
    }
}
