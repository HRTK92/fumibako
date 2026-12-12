//! Grants to Claude (the MCP client), authorization codes, access tokens and refresh tokens.

use anyhow::Result;
use rusqlite::{OptionalExtension, params};

use super::Store;
use crate::auth::token::{self, now};

#[derive(Debug, Clone)]
pub struct GrantInfo {
    pub id: String,
    pub client_id: String,
    pub client_name: String,
    pub created_at: i64,
    pub last_used_at: Option<i64>,
}

#[derive(Debug, Clone)]
pub struct AuthCode {
    pub grant_id: String,
    pub client_id: String,
    pub redirect_uri: String,
    pub code_challenge: String,
    pub resource: String,
    pub scope: String,
}

/// The caller as determined by the access token. The only source of the user ID.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccessContext {
    pub user_id: String,
    pub grant_id: String,
    pub client_id: String,
    pub scope: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IssuedTokens {
    pub access_token: String,
    pub refresh_token: String,
}

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum RedeemError {
    #[error("invalid or expired")]
    Invalid,
    /// An already-used value was presented again. Treated as theft; the grant was revoked.
    #[error("reused; grant revoked")]
    Reused,
}

impl Store {
    // ---- OAuth ----

    pub fn create_grant(
        &self,
        user_id: &str,
        client_id: &str,
        client_name: &str,
    ) -> Result<String> {
        let id = uuid::Uuid::new_v4().to_string();
        self.conn().execute(
            "INSERT INTO grants (id, user_id, client_id, client_name, created_at) VALUES (?1, ?2, ?3, ?4, ?5)",
            params![id, user_id, client_id, client_name, now()],
        )?;
        Ok(id)
    }

    /// Connected clients (grants that are not revoked).
    pub fn list_grants(&self, user_id: &str) -> Result<Vec<GrantInfo>> {
        let conn = self.conn();
        let mut stmt = conn.prepare(
            "SELECT id, client_id, client_name, created_at, last_used_at FROM grants \
             WHERE user_id = ?1 AND revoked_at IS NULL ORDER BY created_at DESC",
        )?;
        let rows = stmt
            .query_map([user_id], |r| {
                Ok(GrantInfo {
                    id: r.get(0)?,
                    client_id: r.get(1)?,
                    client_name: r.get(2)?,
                    created_at: r.get(3)?,
                    last_used_at: r.get(4)?,
                })
            })?
            .collect::<Result<_, _>>()?;
        Ok(rows)
    }

    /// Revokes the user's own grant. Does nothing for someone else's grant ID.
    pub fn revoke_grant(&self, user_id: &str, grant_id: &str) -> Result<bool> {
        let mut conn = self.conn();
        let tx = conn.transaction()?;
        let n = tx.execute(
            "UPDATE grants SET revoked_at = ?3 WHERE id = ?1 AND user_id = ?2 AND revoked_at IS NULL",
            params![grant_id, user_id, now()],
        )?;
        if n == 1 {
            purge_grant_tokens(&tx, grant_id)?;
        }
        tx.commit()?;
        Ok(n == 1)
    }

    pub fn create_auth_code(
        &self,
        grant_id: &str,
        redirect_uri: &str,
        code_challenge: &str,
        resource: &str,
        scope: &str,
        ttl_secs: i64,
    ) -> Result<String> {
        let code = token::generate();
        self.conn().execute(
            "INSERT INTO auth_codes (code_hash, grant_id, redirect_uri, code_challenge, resource, scope, expires_at) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                token::hash(&code),
                grant_id,
                redirect_uri,
                code_challenge,
                resource,
                scope,
                now() + ttl_secs
            ],
        )?;
        Ok(code)
    }

    /// Uses an authorization code once. A second use revokes the grant (RFC 6749 4.1.2).
    pub fn redeem_auth_code(&self, code: &str) -> Result<Result<AuthCode, RedeemError>> {
        let mut conn = self.conn();
        let tx = conn.transaction()?;
        let row = tx
            .query_row(
                "SELECT c.grant_id, g.client_id, c.redirect_uri, c.code_challenge, c.resource, c.scope, \
                        c.expires_at, c.used_at, g.revoked_at \
                 FROM auth_codes c JOIN grants g ON g.id = c.grant_id WHERE c.code_hash = ?1",
                [token::hash(code)],
                |r| {
                    Ok((
                        AuthCode {
                            grant_id: r.get(0)?,
                            client_id: r.get(1)?,
                            redirect_uri: r.get(2)?,
                            code_challenge: r.get(3)?,
                            resource: r.get(4)?,
                            scope: r.get(5)?,
                        },
                        r.get::<_, i64>(6)?,
                        r.get::<_, Option<i64>>(7)?,
                        r.get::<_, Option<i64>>(8)?,
                    ))
                },
            )
            .optional()?;
        let Some((ac, expires_at, used_at, revoked_at)) = row else {
            return Ok(Err(RedeemError::Invalid));
        };
        if used_at.is_some() {
            revoke_grant_tx(&tx, &ac.grant_id)?;
            tx.commit()?;
            return Ok(Err(RedeemError::Reused));
        }
        if expires_at <= now() || revoked_at.is_some() {
            return Ok(Err(RedeemError::Invalid));
        }
        tx.execute(
            "UPDATE auth_codes SET used_at = ?2 WHERE code_hash = ?1",
            params![token::hash(code), now()],
        )?;
        tx.commit()?;
        Ok(Ok(ac))
    }

    pub fn issue_tokens(
        &self,
        grant_id: &str,
        access_ttl: i64,
        refresh_ttl: i64,
    ) -> Result<IssuedTokens> {
        let mut conn = self.conn();
        let tx = conn.transaction()?;
        let tokens = issue_tokens_tx(&tx, grant_id, access_ttl, refresh_ttl)?;
        tx.commit()?;
        Ok(tokens)
    }

    /// Rotates a refresh token. A used one revokes its whole family (the grant).
    pub fn rotate_refresh(
        &self,
        refresh: &str,
        client_id: &str,
        access_ttl: i64,
        refresh_ttl: i64,
    ) -> Result<Result<(IssuedTokens, String), RedeemError>> {
        let mut conn = self.conn();
        let tx = conn.transaction()?;
        let row = tx
            .query_row(
                "SELECT r.grant_id, r.expires_at, r.used_at, g.revoked_at, g.client_id \
                 FROM refresh_tokens r JOIN grants g ON g.id = r.grant_id WHERE r.token_hash = ?1",
                [token::hash(refresh)],
                |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, i64>(1)?,
                        r.get::<_, Option<i64>>(2)?,
                        r.get::<_, Option<i64>>(3)?,
                        r.get::<_, String>(4)?,
                    ))
                },
            )
            .optional()?;
        let Some((grant_id, expires_at, used_at, revoked_at, grant_client)) = row else {
            return Ok(Err(RedeemError::Invalid));
        };
        if grant_client != client_id {
            return Ok(Err(RedeemError::Invalid));
        }
        if used_at.is_some() {
            revoke_grant_tx(&tx, &grant_id)?;
            tx.commit()?;
            return Ok(Err(RedeemError::Reused));
        }
        if expires_at <= now() || revoked_at.is_some() {
            return Ok(Err(RedeemError::Invalid));
        }
        tx.execute(
            "UPDATE refresh_tokens SET used_at = ?2 WHERE token_hash = ?1",
            params![token::hash(refresh), now()],
        )?;
        let tokens = issue_tokens_tx(&tx, &grant_id, access_ttl, refresh_ttl)?;
        tx.commit()?;
        Ok(Ok((tokens, grant_id)))
    }

    /// Verifies an access token and returns its owner.
    pub fn authenticate(&self, access: &str) -> Result<Option<AccessContext>> {
        let conn = self.conn();
        let ctx = conn
            .query_row(
                "SELECT g.user_id, g.id, g.client_id FROM access_tokens a JOIN grants g ON g.id = a.grant_id \
                 WHERE a.token_hash = ?1 AND a.expires_at > ?2 AND g.revoked_at IS NULL",
                params![token::hash(access), now()],
                |r| {
                    Ok(AccessContext {
                        user_id: r.get(0)?,
                        grant_id: r.get(1)?,
                        client_id: r.get(2)?,
                        scope: crate::auth::oauth::SCOPE.to_owned(),
                    })
                },
            )
            .optional()?;
        if let Some(c) = &ctx {
            conn.execute(
                "UPDATE grants SET last_used_at = ?2 WHERE id = ?1",
                params![c.grant_id, now()],
            )?;
        }
        Ok(ctx)
    }
}

fn issue_tokens_tx(
    tx: &rusqlite::Transaction<'_>,
    grant_id: &str,
    access_ttl: i64,
    refresh_ttl: i64,
) -> Result<IssuedTokens> {
    let t = now();
    let access = token::generate();
    let refresh = token::generate();
    tx.execute(
        "INSERT INTO access_tokens (token_hash, grant_id, expires_at) VALUES (?1, ?2, ?3)",
        params![token::hash(&access), grant_id, t + access_ttl],
    )?;
    tx.execute(
        "INSERT INTO refresh_tokens (token_hash, grant_id, expires_at) VALUES (?1, ?2, ?3)",
        params![token::hash(&refresh), grant_id, t + refresh_ttl],
    )?;
    Ok(IssuedTokens {
        access_token: access,
        refresh_token: refresh,
    })
}

fn revoke_grant_tx(tx: &rusqlite::Transaction<'_>, grant_id: &str) -> Result<()> {
    tx.execute(
        "UPDATE grants SET revoked_at = ?2 WHERE id = ?1 AND revoked_at IS NULL",
        params![grant_id, now()],
    )?;
    purge_grant_tokens(tx, grant_id)
}

fn purge_grant_tokens(tx: &rusqlite::Transaction<'_>, grant_id: &str) -> Result<()> {
    tx.execute("DELETE FROM access_tokens WHERE grant_id = ?1", [grant_id])?;
    tx.execute("DELETE FROM refresh_tokens WHERE grant_id = ?1", [grant_id])?;
    tx.execute("DELETE FROM auth_codes WHERE grant_id = ?1", [grant_id])?;
    Ok(())
}
