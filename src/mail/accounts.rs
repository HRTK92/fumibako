//! メールアカウントの認証情報の暗号化保存と、IMAP/SMTPで使う認証情報の取り出し。
//!
//! 認証情報は利用者ごとのデータ鍵で暗号化し、AADに利用者IDとアカウントIDを入れる。
//! 復号した値はメモリ上でゼロ化され、ログにも出さない。

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow, bail};
use futures::future::BoxFuture;
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::crypto::{DataKey, MasterKey, aad};
use crate::mail::outlook::{OutlookOAuth, RefreshError};
use crate::mail::provider::{AuthMethod, Provider};
use crate::mail::{Credentials, Secret};
use crate::store::{MailAccount, Store};

/// 暗号化する中身。
#[derive(Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum StoredSecret {
    AppPassword { password: String },
    OAuthRefresh { refresh_token: String },
}

impl Drop for StoredSecret {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        match self {
            StoredSecret::AppPassword { password } => password.zeroize(),
            StoredSecret::OAuthRefresh { refresh_token } => refresh_token.zeroize(),
        }
    }
}

/// 保存する認証情報。
pub enum NewSecret {
    AppPassword(SecretString),
    OAuthRefresh(SecretString),
}

fn data_key(store: &Store, master: &MasterKey, user_id: &str) -> Result<DataKey> {
    let user = store
        .user(user_id)?
        .ok_or_else(|| anyhow!("no such user"))?;
    master
        .unwrap_data_key(user_id, &user.wrapped_dek)
        .map_err(|e| anyhow!("unwrapping data key: {e}"))
}

fn encrypt(dek: &DataKey, user_id: &str, account_id: &str, secret: &NewSecret) -> Result<Vec<u8>> {
    let stored = match secret {
        NewSecret::AppPassword(p) => StoredSecret::AppPassword {
            password: p.expose_secret().to_owned(),
        },
        NewSecret::OAuthRefresh(t) => StoredSecret::OAuthRefresh {
            refresh_token: t.expose_secret().to_owned(),
        },
    };
    let plain = Zeroizing::new(serde_json::to_vec(&stored)?);
    dek.seal(&aad::credential(user_id, account_id), &plain)
        .map_err(|e| anyhow!("encrypting credential: {e}"))
}

fn decrypt(dek: &DataKey, account: &MailAccount) -> Result<StoredSecret> {
    let plain = dek
        .open(
            &aad::credential(&account.user_id, &account.id),
            &account.secret,
        )
        .map_err(|e| anyhow!("decrypting credential: {e}"))?;
    serde_json::from_slice(&plain).context("decoding credential")
}

/// アプリパスワードの表記ゆれ（Gmailの空白区切りなど）を除く。
pub fn normalize_app_password(raw: &str) -> Result<SecretString> {
    let p: Zeroizing<String> = Zeroizing::new(raw.chars().filter(|c| !c.is_whitespace()).collect());
    if !(8..=64).contains(&p.chars().count()) {
        bail!("アプリパスワードの形式が正しくありません。");
    }
    Ok(SecretString::from(p.as_str().to_owned()))
}

/// メールアドレスの最低限の確認と正規化。
pub fn normalize_email(raw: &str) -> Result<String> {
    let e = raw.trim().to_ascii_lowercase();
    let valid = e.len() <= 254
        && e.split_once('@').is_some_and(|(local, domain)| {
            !local.is_empty()
                && domain.contains('.')
                && !domain.starts_with('.')
                && !domain.ends_with('.')
        })
        && !e
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || matches!(c, '<' | '>' | '"' | ','));
    if !valid {
        bail!("メールアドレスの形式が正しくありません。");
    }
    Ok(e)
}

/// 追加前に、その認証情報で実際にログインできるか確かめる。テストでは差し替える。
pub trait AccountVerifier: Send + Sync {
    fn verify<'a>(
        &'a self,
        provider: Provider,
        creds: &'a Credentials,
    ) -> BoxFuture<'a, Result<()>>;
}

/// IMAPでログインして確かめる。SMTPは送信時（ステップ5）に確かめる。
pub struct ImapVerifier;

impl AccountVerifier for ImapVerifier {
    fn verify<'a>(
        &'a self,
        provider: Provider,
        creds: &'a Credentials,
    ) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move {
            let ep = provider.endpoints();
            let mut session = tokio::time::timeout(
                Duration::from_secs(30),
                crate::mail::imap::connect(ep.imap_host, ep.imap_port, creds),
            )
            .await
            .context("IMAPへの接続が時間切れになりました")??;
            let _ = session.logout().await;
            Ok(())
        })
    }
}

/// Outlook のアクセストークンのキャッシュ（メモリのみ）。
#[derive(Default)]
pub struct AccessTokenCache {
    inner: Mutex<HashMap<String, (Instant, SecretString)>>,
}

impl AccessTokenCache {
    pub fn put(&self, account_id: &str, token: SecretString, expires_in: Duration) {
        // 期限の少し前に使わなくなるよう、1分の余裕を見る。
        let until = Instant::now() + expires_in.saturating_sub(Duration::from_secs(60));
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(account_id.to_owned(), (until, token));
    }

    fn get(&self, account_id: &str) -> Option<SecretString> {
        let mut map = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        map.retain(|_, (until, _)| *until > Instant::now());
        map.get(account_id).map(|(_, t)| t.clone())
    }

    pub fn remove(&self, account_id: &str) {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(account_id);
    }
}

/// 利用者のアカウント操作。必要な依存をまとめて受け取る。
pub struct Accounts<'a> {
    pub store: &'a Store,
    pub master: &'a MasterKey,
    pub outlook: Option<&'a OutlookOAuth>,
    pub tokens: &'a AccessTokenCache,
}

impl Accounts<'_> {
    /// 認証情報を暗号化して保存し、アカウントIDを返す。
    pub fn save(
        &self,
        user_id: &str,
        provider: Provider,
        email: &str,
        secret: &NewSecret,
    ) -> Result<String> {
        let dek = data_key(self.store, self.master, user_id)?;
        self.store
            .upsert_mail_account(user_id, provider.as_str(), email, |account_id| {
                encrypt(&dek, user_id, account_id, secret)
            })
    }

    pub fn delete(&self, user_id: &str, account_id: &str) -> Result<bool> {
        self.tokens.remove(account_id);
        self.store.delete_mail_account(user_id, account_id)
    }

    /// IMAP/SMTPに渡す認証情報を用意する。Outlook は必要ならアクセストークンを更新する。
    pub async fn credentials(
        &self,
        user_id: &str,
        account_id: &str,
    ) -> Result<(Provider, Credentials)> {
        let account = self
            .store
            .mail_account(user_id, account_id)?
            .ok_or_else(|| anyhow!("アカウントが見つかりません。"))?;
        let provider: Provider = account.provider.parse().map_err(|e: String| anyhow!(e))?;
        let dek = data_key(self.store, self.master, user_id)?;
        let stored = decrypt(&dek, &account)?;
        let secret = match (&stored, provider.endpoints().auth) {
            (StoredSecret::AppPassword { password }, AuthMethod::AppPassword) => {
                Secret::AppPassword(SecretString::from(password.clone()))
            }
            (StoredSecret::OAuthRefresh { refresh_token }, AuthMethod::XOAuth2) => {
                Secret::AccessToken(
                    self.outlook_access_token(&dek, &account, refresh_token)
                        .await?,
                )
            }
            _ => bail!("stored credential does not match provider"),
        };
        Ok((
            provider,
            Credentials {
                username: account.email,
                secret,
            },
        ))
    }

    async fn outlook_access_token(
        &self,
        dek: &DataKey,
        account: &MailAccount,
        refresh_token: &str,
    ) -> Result<SecretString> {
        if let Some(t) = self.tokens.get(&account.id) {
            return Ok(t);
        }
        let outlook = self
            .outlook
            .ok_or_else(|| anyhow!("Outlook連携が設定されていません。"))?;
        let refresh = SecretString::from(refresh_token.to_owned());
        let tokens = match outlook.refresh(&refresh).await {
            Ok(t) => t,
            Err(RefreshError::ReauthRequired) => {
                let msg = "Outlook の再接続が必要です。アカウント画面から接続し直してください。";
                let _ = self
                    .store
                    .set_mail_error(&account.user_id, &account.id, Some(msg));
                bail!(msg);
            }
            Err(RefreshError::Other(e)) => return Err(e),
        };
        // 新しいリフレッシュトークンが返ったら保存し直す（古いものは使えなくなることがある）。
        if let Some(new_refresh) = &tokens.refresh_token {
            let blob = encrypt(
                dek,
                &account.user_id,
                &account.id,
                &NewSecret::OAuthRefresh(new_refresh.clone()),
            )?;
            self.store
                .update_mail_secret(&account.user_id, &account.id, &blob)?;
        }
        self.tokens
            .put(&account.id, tokens.access_token.clone(), tokens.expires_in);
        Ok(tokens.access_token)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn setup() -> (Store, MasterKey) {
        let store = Store::open_in_memory().unwrap();
        let master = MasterKey::from_slice(&[3u8; 32]).unwrap();
        for u in ["u1", "u2"] {
            let (_, wrapped) = master.new_data_key(u).unwrap();
            store.create_user(u, u, &wrapped).unwrap();
        }
        (store, master)
    }

    #[tokio::test]
    async fn app_password_round_trip_and_isolation() {
        let (store, master) = setup();
        let tokens = AccessTokenCache::default();
        let acc = Accounts {
            store: &store,
            master: &master,
            outlook: None,
            tokens: &tokens,
        };
        let id = acc
            .save(
                "u1",
                Provider::Gmail,
                "a@gmail.com",
                &NewSecret::AppPassword(SecretString::from("abcdabcdabcdabcd")),
            )
            .unwrap();

        // 保存値は平文を含まない
        let row = store.mail_account("u1", &id).unwrap().unwrap();
        assert!(!row.secret.windows(16).any(|w| w == b"abcdabcdabcdabcd"));

        let (provider, creds) = acc.credentials("u1", &id).await.unwrap();
        assert_eq!(provider, Provider::Gmail);
        assert_eq!(creds.username, "a@gmail.com");
        match creds.secret {
            Secret::AppPassword(p) => assert_eq!(p.expose_secret(), "abcdabcdabcdabcd"),
            Secret::AccessToken(_) => panic!("wrong secret kind"),
        }
        // 他人のアカウントIDでは取り出せない
        assert!(acc.credentials("u2", &id).await.is_err());
    }

    #[tokio::test]
    async fn ciphertext_moved_to_another_row_fails() {
        let (store, master) = setup();
        let tokens = AccessTokenCache::default();
        let acc = Accounts {
            store: &store,
            master: &master,
            outlook: None,
            tokens: &tokens,
        };
        let a = acc
            .save(
                "u1",
                Provider::Gmail,
                "a@gmail.com",
                &NewSecret::AppPassword(SecretString::from("password-a")),
            )
            .unwrap();
        let b = acc
            .save(
                "u1",
                Provider::Gmail,
                "b@gmail.com",
                &NewSecret::AppPassword(SecretString::from("password-b")),
            )
            .unwrap();
        // DBを書き換えて a の暗号文を b に移しても、AADが違うので復号できない
        let blob_a = store.mail_account("u1", &a).unwrap().unwrap().secret;
        store.update_mail_secret("u1", &b, &blob_a).unwrap();
        assert!(acc.credentials("u1", &b).await.is_err());
    }

    #[tokio::test]
    async fn outlook_without_config_fails_cleanly() {
        let (store, master) = setup();
        let tokens = AccessTokenCache::default();
        let acc = Accounts {
            store: &store,
            master: &master,
            outlook: None,
            tokens: &tokens,
        };
        let id = acc
            .save(
                "u1",
                Provider::Outlook,
                "a@outlook.com",
                &NewSecret::OAuthRefresh(SecretString::from("rt")),
            )
            .unwrap();
        let err = acc.credentials("u1", &id).await.unwrap_err();
        assert!(err.to_string().contains("設定されていません"));
        // キャッシュ済みならリフレッシュせずに使う
        tokens.put(&id, SecretString::from("cached"), Duration::from_secs(3600));
        let (_, creds) = acc.credentials("u1", &id).await.unwrap();
        assert!(matches!(creds.secret, Secret::AccessToken(t) if t.expose_secret() == "cached"));
    }

    #[test]
    fn normalizers() {
        assert_eq!(
            normalize_app_password("abcd efgh ijkl mnop")
                .unwrap()
                .expose_secret(),
            "abcdefghijklmnop"
        );
        assert!(normalize_app_password("short").is_err());
        assert_eq!(normalize_email(" Foo@Gmail.com ").unwrap(), "foo@gmail.com");
        for bad in [
            "foo",
            "@x.com",
            "a@b",
            "a@.com",
            "a b@c.com",
            "a@b.com,c@d.com",
            "x<y>@z.com",
        ] {
            assert!(normalize_email(bad).is_err(), "{bad}");
        }
    }
}
