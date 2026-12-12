//! メールアカウント。認証情報は暗号化済みの値を受け取って保存するだけで、鍵には触れない。

use anyhow::Result;
use rusqlite::{OptionalExtension, params};

use super::Store;
use crate::auth::token::now;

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

impl Store {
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
