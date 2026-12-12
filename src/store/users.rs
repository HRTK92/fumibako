//! Users, passkeys, invites and recovery, web sessions.

use anyhow::{Context, Result};
use rusqlite::{OptionalExtension, params};
use webauthn_rs::prelude::Passkey;

use super::Store;
use crate::auth::token::{self, now};

#[derive(Debug, Clone)]
pub struct User {
    pub id: String,
    pub display_name: String,
    pub wrapped_dek: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct PasskeyInfo {
    pub cred_id: Vec<u8>,
    pub label: String,
    pub created_at: i64,
    pub last_used_at: Option<i64>,
}

/// An invite (new user) or recovery (adding a passkey to an existing user).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Invite {
    NewUser { display_name: String },
    Recovery { user_id: String },
}

impl Store {
    // ---- Users and passkeys ----

    pub fn create_user(&self, id: &str, display_name: &str, wrapped_dek: &[u8]) -> Result<()> {
        self.conn().execute(
            "INSERT INTO users (id, display_name, wrapped_dek, created_at) VALUES (?1, ?2, ?3, ?4)",
            params![id, display_name, wrapped_dek, now()],
        )?;
        Ok(())
    }

    pub fn user(&self, id: &str) -> Result<Option<User>> {
        Ok(self
            .conn()
            .query_row(
                "SELECT id, display_name, wrapped_dek FROM users WHERE id = ?1",
                [id],
                |r| {
                    Ok(User {
                        id: r.get(0)?,
                        display_name: r.get(1)?,
                        wrapped_dek: r.get(2)?,
                    })
                },
            )
            .optional()?)
    }

    pub fn list_users(&self) -> Result<Vec<(User, usize)>> {
        let conn = self.conn();
        let mut stmt = conn.prepare(
            "SELECT u.id, u.display_name, u.wrapped_dek, \
             (SELECT COUNT(*) FROM passkeys p WHERE p.user_id = u.id) \
             FROM users u ORDER BY u.created_at",
        )?;
        let rows = stmt
            .query_map([], |r| {
                Ok((
                    User {
                        id: r.get(0)?,
                        display_name: r.get(1)?,
                        wrapped_dek: r.get(2)?,
                    },
                    r.get::<_, i64>(3)? as usize,
                ))
            })?
            .collect::<Result<_, _>>()?;
        Ok(rows)
    }

    pub fn add_passkey(&self, user_id: &str, passkey: &Passkey, label: &str) -> Result<()> {
        let data = serde_json::to_string(passkey)?;
        self.conn().execute(
            "INSERT INTO passkeys (cred_id, user_id, label, data, created_at) VALUES (?1, ?2, ?3, ?4, ?5)",
            params![cred_bytes(passkey), user_id, label, data, now()],
        )?;
        Ok(())
    }

    /// The passkey used to authenticate. None if the owner doesn't match (no signing in with someone else's credential).
    pub fn passkey(&self, user_id: &str, cred_id: &[u8]) -> Result<Option<Passkey>> {
        let data: Option<String> = self
            .conn()
            .query_row(
                "SELECT data FROM passkeys WHERE cred_id = ?1 AND user_id = ?2",
                params![cred_id, user_id],
                |r| r.get(0),
            )
            .optional()?;
        data.map(|d| serde_json::from_str(&d).context("decoding stored passkey"))
            .transpose()
    }

    pub fn user_passkeys(&self, user_id: &str) -> Result<Vec<Passkey>> {
        let conn = self.conn();
        let mut stmt = conn.prepare("SELECT data FROM passkeys WHERE user_id = ?1")?;
        let rows: Vec<String> = stmt
            .query_map([user_id], |r| r.get(0))?
            .collect::<Result<_, _>>()?;
        rows.iter()
            .map(|d| serde_json::from_str(d).context("decoding stored passkey"))
            .collect()
    }

    pub fn list_passkeys(&self, user_id: &str) -> Result<Vec<PasskeyInfo>> {
        let conn = self.conn();
        let mut stmt = conn.prepare(
            "SELECT cred_id, label, created_at, last_used_at FROM passkeys \
             WHERE user_id = ?1 ORDER BY created_at",
        )?;
        let rows = stmt
            .query_map([user_id], |r| {
                Ok(PasskeyInfo {
                    cred_id: r.get(0)?,
                    label: r.get(1)?,
                    created_at: r.get(2)?,
                    last_used_at: r.get(3)?,
                })
            })?
            .collect::<Result<_, _>>()?;
        Ok(rows)
    }

    pub fn update_passkey(&self, user_id: &str, passkey: &Passkey) -> Result<()> {
        let data = serde_json::to_string(passkey)?;
        self.conn().execute(
            "UPDATE passkeys SET data = ?1, last_used_at = ?2 WHERE cred_id = ?3 AND user_id = ?4",
            params![data, now(), cred_bytes(passkey), user_id],
        )?;
        Ok(())
    }

    /// Deletes a passkey. The last one can't be deleted (the user would be locked out).
    pub fn delete_passkey(&self, user_id: &str, cred_id: &[u8]) -> Result<bool> {
        let mut conn = self.conn();
        let tx = conn.transaction()?;
        let count: i64 = tx.query_row(
            "SELECT COUNT(*) FROM passkeys WHERE user_id = ?1",
            [user_id],
            |r| r.get(0),
        )?;
        if count <= 1 {
            return Ok(false);
        }
        let n = tx.execute(
            "DELETE FROM passkeys WHERE cred_id = ?1 AND user_id = ?2",
            params![cred_id, user_id],
        )?;
        tx.commit()?;
        Ok(n == 1)
    }

    pub fn delete_user(&self, user_id: &str) -> Result<bool> {
        // Related rows go through ON DELETE CASCADE.
        let n = self
            .conn()
            .execute("DELETE FROM users WHERE id = ?1", [user_id])?;
        Ok(n == 1)
    }

    // ---- Invites and recovery ----

    pub fn create_invite(&self, invite: &Invite, ttl_secs: i64) -> Result<String> {
        let tok = token::generate();
        let (name, user) = match invite {
            Invite::NewUser { display_name } => (Some(display_name.as_str()), None),
            Invite::Recovery { user_id } => (None, Some(user_id.as_str())),
        };
        let t = now();
        self.conn().execute(
            "INSERT INTO invites (token_hash, display_name, user_id, created_at, expires_at) \
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![token::hash(&tok), name, user, t, t + ttl_secs],
        )?;
        Ok(tok)
    }

    /// Checks that an invite is valid (without using it up).
    pub fn peek_invite(&self, tok: &str) -> Result<Option<Invite>> {
        self.conn()
            .query_row(
                "SELECT display_name, user_id FROM invites \
                 WHERE token_hash = ?1 AND used_at IS NULL AND expires_at > ?2",
                params![token::hash(tok), now()],
                |r| {
                    Ok((
                        r.get::<_, Option<String>>(0)?,
                        r.get::<_, Option<String>>(1)?,
                    ))
                },
            )
            .optional()?
            .map(|row| match row {
                (_, Some(user_id)) => Ok(Invite::Recovery { user_id }),
                (Some(display_name), None) => Ok(Invite::NewUser { display_name }),
                (None, None) => anyhow::bail!("invite row has neither name nor user"),
            })
            .transpose()
    }

    /// Uses an invite exactly once. If used twice at the same time, only one succeeds.
    pub fn consume_invite(&self, tok: &str) -> Result<Option<Invite>> {
        let invite = self.peek_invite(tok)?;
        if invite.is_none() {
            return Ok(None);
        }
        let n = self.conn().execute(
            "UPDATE invites SET used_at = ?2 WHERE token_hash = ?1 AND used_at IS NULL AND expires_at > ?2",
            params![token::hash(tok), now()],
        )?;
        Ok(if n == 1 { invite } else { None })
    }

    // ---- Web sessions ----

    pub fn create_session(&self, user_id: &str, ttl_secs: i64) -> Result<String> {
        let tok = token::generate();
        let t = now();
        self.conn().execute(
            "INSERT INTO web_sessions (token_hash, user_id, created_at, expires_at) VALUES (?1, ?2, ?3, ?4)",
            params![token::hash(&tok), user_id, t, t + ttl_secs],
        )?;
        Ok(tok)
    }

    pub fn session_user(&self, tok: &str) -> Result<Option<String>> {
        Ok(self
            .conn()
            .query_row(
                "SELECT user_id FROM web_sessions WHERE token_hash = ?1 AND expires_at > ?2",
                params![token::hash(tok), now()],
                |r| r.get(0),
            )
            .optional()?)
    }

    pub fn delete_session(&self, tok: &str) -> Result<()> {
        self.conn().execute(
            "DELETE FROM web_sessions WHERE token_hash = ?1",
            [token::hash(tok)],
        )?;
        Ok(())
    }
}

fn cred_bytes(p: &Passkey) -> &[u8] {
    p.cred_id().as_ref()
}
