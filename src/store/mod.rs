//! SQLite storage: users, passkeys, invites, web sessions, OAuth grants and tokens.
//!
//! Tokens are stored only as hashes. Operations are short, so one connection is shared behind a Mutex.
//! Switch to a connection pool if waiting becomes noticeable as users grow.

use std::path::Path;
use std::sync::{Mutex, MutexGuard};

mod mail;
mod oauth;
mod settings;
mod users;
mod writes;

use anyhow::{Context, Result, bail};
use rusqlite::Connection;

use crate::auth::token::now;

pub use mail::MailAccount;
pub use oauth::{AccessContext, AuthCode, GrantInfo, IssuedTokens, RedeemError};
pub use settings::{SyncStatus, UserSettings};
pub use users::{Invite, PasskeyInfo, User};
pub use writes::{Approval, ApprovalStatus, AuditEntry, StoredDraft};

const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS users (
    id            TEXT PRIMARY KEY,
    display_name  TEXT NOT NULL,
    wrapped_dek   BLOB NOT NULL,
    created_at    INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS passkeys (
    cred_id       BLOB PRIMARY KEY,
    user_id       TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    label         TEXT NOT NULL,
    data          TEXT NOT NULL,
    created_at    INTEGER NOT NULL,
    last_used_at  INTEGER
);
CREATE INDEX IF NOT EXISTS passkeys_user ON passkeys(user_id);
CREATE TABLE IF NOT EXISTS invites (
    token_hash    BLOB PRIMARY KEY,
    display_name  TEXT,
    user_id       TEXT REFERENCES users(id) ON DELETE CASCADE,
    created_at    INTEGER NOT NULL,
    expires_at    INTEGER NOT NULL,
    used_at       INTEGER
);
CREATE TABLE IF NOT EXISTS web_sessions (
    token_hash    BLOB PRIMARY KEY,
    user_id       TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    created_at    INTEGER NOT NULL,
    expires_at    INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS grants (
    id            TEXT PRIMARY KEY,
    user_id       TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    client_id     TEXT NOT NULL,
    client_name   TEXT NOT NULL,
    created_at    INTEGER NOT NULL,
    last_used_at  INTEGER,
    revoked_at    INTEGER
);
CREATE INDEX IF NOT EXISTS grants_user ON grants(user_id);
CREATE TABLE IF NOT EXISTS auth_codes (
    code_hash      BLOB PRIMARY KEY,
    grant_id       TEXT NOT NULL REFERENCES grants(id) ON DELETE CASCADE,
    redirect_uri   TEXT NOT NULL,
    code_challenge TEXT NOT NULL,
    resource       TEXT NOT NULL,
    scope          TEXT NOT NULL,
    expires_at     INTEGER NOT NULL,
    used_at        INTEGER
);
CREATE TABLE IF NOT EXISTS access_tokens (
    token_hash    BLOB PRIMARY KEY,
    grant_id      TEXT NOT NULL REFERENCES grants(id) ON DELETE CASCADE,
    expires_at    INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS mail_accounts (
    id            TEXT PRIMARY KEY,
    user_id       TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    provider      TEXT NOT NULL,
    email         TEXT NOT NULL,
    secret        BLOB NOT NULL,
    created_at    INTEGER NOT NULL,
    updated_at    INTEGER NOT NULL,
    last_error    TEXT,
    UNIQUE (user_id, provider, email)
);
CREATE INDEX IF NOT EXISTS mail_accounts_user ON mail_accounts(user_id);
CREATE TABLE IF NOT EXISTS user_settings (
    user_id       TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    disk_cache    INTEGER NOT NULL DEFAULT 1,
    sync_months   INTEGER NOT NULL DEFAULT 12
);
CREATE TABLE IF NOT EXISTS sync_status (
    account_id    TEXT PRIMARY KEY REFERENCES mail_accounts(id) ON DELETE CASCADE,
    user_id       TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    started_at    INTEGER,
    finished_at   INTEGER,
    indexed       INTEGER NOT NULL DEFAULT 0,
    pending       INTEGER NOT NULL DEFAULT 0,
    error         TEXT
);
CREATE TABLE IF NOT EXISTS drafts (
    id            TEXT PRIMARY KEY,
    user_id       TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    account_id    TEXT NOT NULL REFERENCES mail_accounts(id) ON DELETE CASCADE,
    blob          BLOB NOT NULL,
    created_at    INTEGER NOT NULL,
    expires_at    INTEGER NOT NULL,
    sent_at       INTEGER
);
CREATE INDEX IF NOT EXISTS drafts_user ON drafts(user_id);
CREATE TABLE IF NOT EXISTS approvals (
    id            TEXT PRIMARY KEY,
    user_id       TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    kind          TEXT NOT NULL,
    blob          BLOB NOT NULL,
    created_at    INTEGER NOT NULL,
    expires_at    INTEGER NOT NULL,
    status        TEXT NOT NULL,
    decided_at    INTEGER,
    result        TEXT
);
CREATE INDEX IF NOT EXISTS approvals_user ON approvals(user_id);
CREATE TABLE IF NOT EXISTS audit_log (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id       TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    at            INTEGER NOT NULL,
    action        TEXT NOT NULL,
    account_id    TEXT,
    count         INTEGER NOT NULL,
    outcome       TEXT NOT NULL,
    detail        TEXT
);
CREATE INDEX IF NOT EXISTS audit_user_at ON audit_log(user_id, at);
CREATE TABLE IF NOT EXISTS refresh_tokens (
    token_hash    BLOB PRIMARY KEY,
    grant_id      TEXT NOT NULL REFERENCES grants(id) ON DELETE CASCADE,
    expires_at    INTEGER NOT NULL,
    used_at       INTEGER
);
"#;

pub struct Store {
    conn: Mutex<Connection>,
}

impl Store {
    pub fn open(path: &Path) -> Result<Self> {
        let conn = Connection::open(path).with_context(|| format!("opening {}", path.display()))?;
        conn.pragma_update(None, "journal_mode", "WAL")?;
        Self::init(conn)
    }

    pub fn open_in_memory() -> Result<Self> {
        Self::init(Connection::open_in_memory()?)
    }

    fn init(conn: Connection) -> Result<Self> {
        conn.pragma_update(None, "foreign_keys", "ON")?;
        conn.pragma_update(None, "secure_delete", "ON")?;
        conn.busy_timeout(std::time::Duration::from_secs(5))?;
        conn.execute_batch(SCHEMA).context("creating schema")?;
        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    pub(super) fn conn(&self) -> MutexGuard<'_, Connection> {
        // A panic in another thread doesn't break the connection itself, so keep using it.
        self.conn.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Writes a consistent copy of the database to `path`, which must not exist yet. Safe while
    /// the server is running. The body cache and the search index are left out: both are
    /// rebuilt from the mail servers.
    pub fn backup_to(&self, path: &Path) -> Result<()> {
        if path.exists() {
            bail!("{} already exists", path.display());
        }
        let target = path
            .to_str()
            .ok_or_else(|| anyhow::anyhow!("the backup path must be UTF-8"))?;
        self.conn()
            .execute("VACUUM INTO ?1", [target])
            .context("writing the backup")?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
        }
        let check: String =
            Connection::open(path)?.query_row("PRAGMA integrity_check", [], |r| r.get(0))?;
        if check != "ok" {
            bail!("the backup failed its integrity check: {check}");
        }
        Ok(())
    }

    /// Deletes expired rows. Called periodically.
    pub fn purge_expired(&self) -> Result<()> {
        let t = now();
        self.conn().execute_batch(&format!(
            "DELETE FROM web_sessions WHERE expires_at <= {t};
             DELETE FROM auth_codes WHERE expires_at <= {t};
             DELETE FROM access_tokens WHERE expires_at <= {t};
             DELETE FROM refresh_tokens WHERE expires_at <= {t};
             DELETE FROM invites WHERE expires_at <= {t};
             DELETE FROM drafts WHERE expires_at <= {t};
             DELETE FROM approvals WHERE expires_at <= {t} - 86400;
             DELETE FROM audit_log WHERE at <= {t} - 31536000;
             PRAGMA wal_checkpoint(TRUNCATE);"
        ))?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn store_with_user(id: &str) -> Store {
        let s = Store::open_in_memory().unwrap();
        s.create_user(id, id, b"wrapped").unwrap();
        s
    }

    #[test]
    fn invite_is_single_use() {
        let s = Store::open_in_memory().unwrap();
        let inv = Invite::NewUser {
            display_name: "花子".into(),
        };
        let tok = s.create_invite(&inv, 60).unwrap();
        assert_eq!(s.peek_invite(&tok).unwrap(), Some(inv.clone()));
        assert_eq!(s.consume_invite(&tok).unwrap(), Some(inv));
        assert_eq!(s.consume_invite(&tok).unwrap(), None);
        assert_eq!(s.peek_invite("nope").unwrap(), None);
    }

    #[test]
    fn expired_invite_is_rejected() {
        let s = Store::open_in_memory().unwrap();
        let tok = s
            .create_invite(
                &Invite::NewUser {
                    display_name: "x".into(),
                },
                -1,
            )
            .unwrap();
        assert_eq!(s.consume_invite(&tok).unwrap(), None);
    }

    #[test]
    fn code_reuse_revokes_grant() {
        let s = store_with_user("u1");
        let g = s.create_grant("u1", "https://c.example/meta", "C").unwrap();
        let code = s
            .create_auth_code(
                &g,
                "https://c.example/cb",
                "ch",
                "https://s/mcp",
                "mail",
                60,
            )
            .unwrap();
        let ac = s.redeem_auth_code(&code).unwrap().unwrap();
        assert_eq!(ac.grant_id, g);
        let t = s.issue_tokens(&g, 60, 600).unwrap();
        assert!(s.authenticate(&t.access_token).unwrap().is_some());
        assert_eq!(
            s.redeem_auth_code(&code).unwrap().unwrap_err(),
            RedeemError::Reused
        );
        assert!(s.authenticate(&t.access_token).unwrap().is_none());
        assert!(s.list_grants("u1").unwrap().is_empty());
    }

    #[test]
    fn refresh_rotation_and_reuse_detection() {
        let s = store_with_user("u1");
        let g = s.create_grant("u1", "cid", "C").unwrap();
        let t1 = s.issue_tokens(&g, 60, 600).unwrap();
        let (t2, gid) = s
            .rotate_refresh(&t1.refresh_token, "cid", 60, 600)
            .unwrap()
            .unwrap();
        assert_eq!(gid, g);
        assert!(s.authenticate(&t2.access_token).unwrap().is_some());
        // Unusable from another client
        assert_eq!(
            s.rotate_refresh(&t2.refresh_token, "other", 60, 600)
                .unwrap()
                .unwrap_err(),
            RedeemError::Invalid
        );
        // Reusing an old refresh token revokes the whole family
        assert_eq!(
            s.rotate_refresh(&t1.refresh_token, "cid", 60, 600)
                .unwrap()
                .unwrap_err(),
            RedeemError::Reused
        );
        assert!(s.authenticate(&t2.access_token).unwrap().is_none());
        assert_eq!(
            s.rotate_refresh(&t2.refresh_token, "cid", 60, 600)
                .unwrap()
                .unwrap_err(),
            RedeemError::Invalid
        );
    }

    #[test]
    fn access_token_maps_to_its_owner_only() {
        let s = store_with_user("u1");
        s.create_user("u2", "u2", b"w").unwrap();
        let g1 = s.create_grant("u1", "cid", "C").unwrap();
        let g2 = s.create_grant("u2", "cid", "C").unwrap();
        let t1 = s.issue_tokens(&g1, 60, 600).unwrap();
        let t2 = s.issue_tokens(&g2, 60, 600).unwrap();
        assert_eq!(
            s.authenticate(&t1.access_token).unwrap().unwrap().user_id,
            "u1"
        );
        assert_eq!(
            s.authenticate(&t2.access_token).unwrap().unwrap().user_id,
            "u2"
        );
        // u2 can't revoke u1's grant
        assert!(!s.revoke_grant("u2", &g1).unwrap());
        assert!(s.authenticate(&t1.access_token).unwrap().is_some());
        assert!(s.revoke_grant("u1", &g1).unwrap());
        assert!(s.authenticate(&t1.access_token).unwrap().is_none());
    }

    #[test]
    fn expired_access_token_is_rejected() {
        let s = store_with_user("u1");
        let g = s.create_grant("u1", "cid", "C").unwrap();
        let t = s.issue_tokens(&g, -1, 600).unwrap();
        assert!(s.authenticate(&t.access_token).unwrap().is_none());
        s.purge_expired().unwrap();
    }

    #[test]
    fn mail_accounts_are_scoped_to_owner() {
        let s = store_with_user("u1");
        s.create_user("u2", "u2", b"w").unwrap();
        let id = s
            .upsert_mail_account("u1", "gmail", "a@gmail.com", |id| {
                Ok(id.as_bytes().to_vec())
            })
            .unwrap();
        // Adding the same address again replaces it (the ID stays)
        let again = s
            .upsert_mail_account("u1", "gmail", "a@gmail.com", |_| Ok(b"new".to_vec()))
            .unwrap();
        assert_eq!(id, again);
        assert_eq!(s.mail_account("u1", &id).unwrap().unwrap().secret, b"new");
        assert_eq!(s.list_mail_accounts("u1").unwrap().len(), 1);
        // Invisible to others, and they can't delete it
        assert!(s.mail_account("u2", &id).unwrap().is_none());
        assert!(s.list_mail_accounts("u2").unwrap().is_empty());
        assert!(!s.delete_mail_account("u2", &id).unwrap());
        s.update_mail_secret("u2", &id, b"evil").unwrap();
        assert_eq!(s.mail_account("u1", &id).unwrap().unwrap().secret, b"new");
        assert!(s.delete_mail_account("u1", &id).unwrap());
        assert!(s.mail_account("u1", &id).unwrap().is_none());
    }

    #[test]
    fn deleting_user_removes_everything() {
        let s = store_with_user("u1");
        s.upsert_mail_account("u1", "icloud", "a@icloud.com", |_| Ok(b"x".to_vec()))
            .unwrap();
        let g = s.create_grant("u1", "cid", "C").unwrap();
        let t = s.issue_tokens(&g, 60, 600).unwrap();
        assert!(s.delete_user("u1").unwrap());
        assert!(s.list_mail_accounts("u1").unwrap().is_empty());
        assert!(s.authenticate(&t.access_token).unwrap().is_none());
    }

    #[test]
    fn sessions() {
        let s = store_with_user("u1");
        let tok = s.create_session("u1", 60).unwrap();
        assert_eq!(s.session_user(&tok).unwrap().as_deref(), Some("u1"));
        s.delete_session(&tok).unwrap();
        assert_eq!(s.session_user(&tok).unwrap(), None);
    }
}
