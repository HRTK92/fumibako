//! Mail accounts. Stores already-encrypted credentials and never touches keys.

use anyhow::Result;
use rusqlite::{OptionalExtension, params};

use super::Store;
use crate::auth::token::now;

/// A mail account. `secret` is the credential encrypted with the user's data key.
#[derive(Debug, Clone)]
pub struct MailAccount {
    pub id: String,
    pub user_id: String,
    pub provider: String,
    pub email: String,
    pub secret: Vec<u8>,
    pub created_at: i64,
    pub last_error: Option<String>,
}

impl Store {
    // ---- Mail accounts ----

    /// Adds an account. If the same user, service and address exist, the credential is replaced.
    /// `encrypt` gets the account ID and returns the ciphertext (the ID goes into the AAD).
    pub fn upsert_mail_account(
        &self,
        user_id: &str,
        provider: &str,
        email: &str,
        encrypt: impl FnOnce(&str) -> Result<Vec<u8>>,
    ) -> Result<String> {
        let mut conn = self.conn();
        let tx = conn.transaction()?;
        let existing: Option<String> = tx
            .query_row(
                "SELECT id FROM mail_accounts WHERE user_id = ?1 AND provider = ?2 AND email = ?3",
                params![user_id, provider, email],
                |r| r.get(0),
            )
            .optional()?;
        let t = now();
        let id = match existing {
            Some(id) => {
                let secret = encrypt(&id)?;
                tx.execute(
                    "UPDATE mail_accounts SET secret = ?2, updated_at = ?3, last_error = NULL WHERE id = ?1",
                    params![id, secret, t],
                )?;
                id
            }
            None => {
                let id = uuid::Uuid::new_v4().to_string();
                let secret = encrypt(&id)?;
                tx.execute(
                    "INSERT INTO mail_accounts (id, user_id, provider, email, secret, created_at, updated_at) \
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?6)",
                    params![id, user_id, provider, email, secret, t],
                )?;
                id
            }
        };
        tx.commit()?;
        Ok(id)
    }

    pub fn list_mail_accounts(&self, user_id: &str) -> Result<Vec<MailAccount>> {
        let conn = self.conn();
        let mut stmt = conn.prepare(
            "SELECT id, user_id, provider, email, secret, created_at, last_error FROM mail_accounts \
             WHERE user_id = ?1 ORDER BY created_at",
        )?;
        let rows = stmt
            .query_map([user_id], mail_account_row)?
            .collect::<Result<_, _>>()?;
        Ok(rows)
    }

    /// Returns only the user's own account. None for anyone else's account ID.
    pub fn mail_account(&self, user_id: &str, account_id: &str) -> Result<Option<MailAccount>> {
        Ok(self
            .conn()
            .query_row(
                "SELECT id, user_id, provider, email, secret, created_at, last_error FROM mail_accounts \
                 WHERE id = ?1 AND user_id = ?2",
                params![account_id, user_id],
                mail_account_row,
            )
            .optional()?)
    }

    /// Replaces the credential (e.g. when Outlook rotates the refresh token).
    pub fn update_mail_secret(&self, user_id: &str, account_id: &str, secret: &[u8]) -> Result<()> {
        self.conn().execute(
            "UPDATE mail_accounts SET secret = ?3, updated_at = ?4, last_error = NULL \
             WHERE id = ?1 AND user_id = ?2",
            params![account_id, user_id, secret, now()],
        )?;
        Ok(())
    }

    pub fn set_mail_error(
        &self,
        user_id: &str,
        account_id: &str,
        error: Option<&str>,
    ) -> Result<()> {
        self.conn().execute(
            "UPDATE mail_accounts SET last_error = ?3 WHERE id = ?1 AND user_id = ?2",
            params![account_id, user_id, error],
        )?;
        Ok(())
    }

    pub fn delete_mail_account(&self, user_id: &str, account_id: &str) -> Result<bool> {
        let n = self.conn().execute(
            "DELETE FROM mail_accounts WHERE id = ?1 AND user_id = ?2",
            params![account_id, user_id],
        )?;
        Ok(n == 1)
    }
}

fn mail_account_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<MailAccount> {
    Ok(MailAccount {
        id: r.get(0)?,
        user_id: r.get(1)?,
        provider: r.get(2)?,
        email: r.get(3)?,
        secret: r.get(4)?,
        created_at: r.get(5)?,
        last_error: r.get(6)?,
    })
}
