//! Per-user settings and per-account sync status.

use anyhow::Result;
use rusqlite::{OptionalExtension, params};

use super::Store;
use crate::auth::token::now;

pub const DEFAULT_SYNC_MONTHS: u32 = 12;
pub const MAX_SYNC_MONTHS: u32 = 120;

#[derive(Debug, Clone, PartialEq)]
pub struct UserSettings {
    /// Keep recent bodies in the encrypted disk cache.
    pub disk_cache: bool,
    /// How far back to sync and index, in months.
    pub sync_months: u32,
}

impl Default for UserSettings {
    fn default() -> Self {
        Self {
            disk_cache: true,
            sync_months: DEFAULT_SYNC_MONTHS,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct SyncStatus {
    pub account_id: String,
    pub started_at: Option<i64>,
    pub finished_at: Option<i64>,
    /// Messages in the index for this account.
    pub indexed: i64,
    /// Messages found on the server but not indexed yet (picked up by the next run).
    pub pending: i64,
    pub error: Option<String>,
}

impl Store {
    pub fn settings(&self, user_id: &str) -> Result<UserSettings> {
        Ok(self
            .conn()
            .query_row(
                "SELECT disk_cache, sync_months FROM user_settings WHERE user_id = ?1",
                params![user_id],
                |r| {
                    Ok(UserSettings {
                        disk_cache: r.get::<_, i64>(0)? != 0,
                        sync_months: r.get(1)?,
                    })
                },
            )
            .optional()?
            .unwrap_or_default())
    }

    pub fn save_settings(&self, user_id: &str, s: &UserSettings) -> Result<()> {
        let months = s.sync_months.clamp(1, MAX_SYNC_MONTHS);
        self.conn().execute(
            "INSERT INTO user_settings (user_id, disk_cache, sync_months) VALUES (?1, ?2, ?3)
             ON CONFLICT(user_id) DO UPDATE SET disk_cache = ?2, sync_months = ?3",
            params![user_id, s.disk_cache as i64, months],
        )?;
        Ok(())
    }

    pub fn sync_started(&self, user_id: &str, account_id: &str) -> Result<()> {
        self.conn().execute(
            "INSERT INTO sync_status (account_id, user_id, started_at) VALUES (?1, ?2, ?3)
             ON CONFLICT(account_id) DO UPDATE SET started_at = ?3",
            params![account_id, user_id, now()],
        )?;
        Ok(())
    }

    pub fn sync_finished(
        &self,
        account_id: &str,
        indexed: i64,
        pending: i64,
        error: Option<&str>,
    ) -> Result<()> {
        self.conn().execute(
            "UPDATE sync_status SET finished_at = ?2, indexed = ?3, pending = ?4, error = ?5
             WHERE account_id = ?1",
            params![account_id, now(), indexed, pending, error],
        )?;
        Ok(())
    }

    pub fn sync_statuses(&self, user_id: &str) -> Result<Vec<SyncStatus>> {
        let conn = self.conn();
        let mut stmt = conn.prepare(
            "SELECT account_id, started_at, finished_at, indexed, pending, error
             FROM sync_status WHERE user_id = ?1",
        )?;
        let rows = stmt.query_map(params![user_id], |r| {
            Ok(SyncStatus {
                account_id: r.get(0)?,
                started_at: r.get(1)?,
                finished_at: r.get(2)?,
                indexed: r.get(3)?,
                pending: r.get(4)?,
                error: r.get(5)?,
            })
        })?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    /// Every (user, account) pair, for the background sync.
    pub fn all_mail_accounts(&self) -> Result<Vec<(String, String)>> {
        let conn = self.conn();
        let mut stmt = conn.prepare("SELECT user_id, id FROM mail_accounts ORDER BY user_id")?;
        let rows = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?;
        Ok(rows.collect::<Result<_, _>>()?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn settings_default_and_clamp() {
        let s = Store::open_in_memory().unwrap();
        s.create_user("u1", "u1", b"w").unwrap();
        assert_eq!(s.settings("u1").unwrap(), UserSettings::default());
        s.save_settings(
            "u1",
            &UserSettings {
                disk_cache: false,
                sync_months: 999,
            },
        )
        .unwrap();
        let got = s.settings("u1").unwrap();
        assert!(!got.disk_cache);
        assert_eq!(got.sync_months, MAX_SYNC_MONTHS);
    }
}
