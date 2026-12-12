//! SQLiteの保存層。ユーザー、パスキー、招待、Webセッション、OAuthの許可とトークン。
//!
//! トークン類はハッシュだけを保存する。各操作は短いので、1本の接続をMutexで共有する。
//! 利用者が増えて待ちが目立つようになったら接続プールに替える。

use std::path::Path;
use std::sync::{Mutex, MutexGuard};

use anyhow::{Context, Result};
use rusqlite::{Connection, OptionalExtension, params};
use webauthn_rs::prelude::Passkey;

use crate::token::{self, now};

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

/// 招待（新規ユーザー）か復旧（既存ユーザーへのパスキー追加）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Invite {
    NewUser { display_name: String },
    Recovery { user_id: String },
}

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

/// アクセストークンから決まる呼び出し元。ユーザーIDはここからだけ決める。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccessContext {
    pub user_id: String,
    pub grant_id: String,
    pub client_id: String,
    pub scope: String,
}

/// メールアカウント。`secret` はユーザーのデータ鍵で暗号化した認証情報。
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

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IssuedTokens {
    pub access_token: String,
    pub refresh_token: String,
}

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum RedeemError {
    #[error("invalid or expired")]
    Invalid,
    /// 使用済みの値がもう一度出された。盗用とみなし、その許可を失効させた。
    #[error("reused; grant revoked")]
    Reused,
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

    fn conn(&self) -> MutexGuard<'_, Connection> {
        // 他のスレッドがパニックしても接続自体は壊れていないので使い続ける。
        self.conn.lock().unwrap_or_else(|e| e.into_inner())
    }

    // ---- ユーザーとパスキー ----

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

    /// 認証に使うパスキー。持ち主が一致しない場合は None（他人の資格情報で入らせない）。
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

    /// パスキーを削除する。最後の1本は消せない（ログインできなくなるため）。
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
        // 関連する行は外部キーの ON DELETE CASCADE で消える。
        let n = self
            .conn()
            .execute("DELETE FROM users WHERE id = ?1", [user_id])?;
        Ok(n == 1)
    }

    // ---- メールアカウント ----

    /// アカウントを追加する。同じ利用者・サービス・アドレスがあれば認証情報を置き換える。
    /// `encrypt` はアカウントIDを受け取り暗号文を返す（IDをAADに入れるため）。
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

    /// 利用者自身のアカウントだけを返す。他人のアカウントIDなら None。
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

    /// 認証情報を差し替える（Outlookのリフレッシュトークンの交換など）。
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

    // ---- 招待と復旧 ----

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

    /// 有効な招待か確かめる（消費はしない）。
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

    /// 招待を1回だけ消費する。同時に2回使われても片方だけが成功する。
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

    // ---- Webセッション ----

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

    /// 接続中のクライアント（失効していない許可）。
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

    /// 利用者自身の許可を失効させる。他人の許可IDを渡されても何もしない。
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

    /// 認可コードを1回だけ使う。2回目は許可ごと失効させる（RFC 6749 4.1.2）。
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

    /// リフレッシュトークンを交換する。使用済みのものが来たら、その系列（許可）ごと失効させる。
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

    /// アクセストークンを検証し、持ち主を返す。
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
                        scope: crate::oauth::SCOPE.to_owned(),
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

    /// 期限切れの行を消す。定期的に呼ぶ。
    pub fn purge_expired(&self) -> Result<()> {
        let t = now();
        self.conn().execute_batch(&format!(
            "DELETE FROM web_sessions WHERE expires_at <= {t};
             DELETE FROM auth_codes WHERE expires_at <= {t};
             DELETE FROM access_tokens WHERE expires_at <= {t};
             DELETE FROM refresh_tokens WHERE expires_at <= {t};
             DELETE FROM invites WHERE expires_at <= {t};
             PRAGMA wal_checkpoint(TRUNCATE);"
        ))?;
        Ok(())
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

fn cred_bytes(p: &Passkey) -> &[u8] {
    p.cred_id().as_ref()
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
        // 別クライアントからは使えない
        assert_eq!(
            s.rotate_refresh(&t2.refresh_token, "other", 60, 600)
                .unwrap()
                .unwrap_err(),
            RedeemError::Invalid
        );
        // 古いリフレッシュトークンの再利用で系列ごと失効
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
        // u2 は u1 の許可を失効できない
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
        // 同じアドレスの再追加は置き換え（IDは変わらない）
        let again = s
            .upsert_mail_account("u1", "gmail", "a@gmail.com", |_| Ok(b"new".to_vec()))
            .unwrap();
        assert_eq!(id, again);
        assert_eq!(s.mail_account("u1", &id).unwrap().unwrap().secret, b"new");
        assert_eq!(s.list_mail_accounts("u1").unwrap().len(), 1);
        // 他人からは見えず、消せない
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
