//! メールサーバーとの接続（IMAPでの取得、SMTPでの送信）。

pub mod accounts;
pub mod imap;
pub mod outlook;
pub mod provider;
pub mod reader;
pub mod smtp;

use secrecy::{ExposeSecret, SecretString};

use crate::mail::provider::AuthMethod;

/// 1つのメールアカウントへの接続に必要な情報。
#[derive(Debug, Clone)]
pub struct Credentials {
    pub username: String,
    pub secret: Secret,
}

/// アプリパスワードかOAuth2アクセストークン。どちらもログに出さない。
#[derive(Debug, Clone)]
pub enum Secret {
    AppPassword(SecretString),
    AccessToken(SecretString),
}

impl Secret {
    pub fn method(&self) -> AuthMethod {
        match self {
            Secret::AppPassword(_) => AuthMethod::AppPassword,
            Secret::AccessToken(_) => AuthMethod::XOAuth2,
        }
    }
}

/// SASL XOAUTH2の初回応答（base64化する前）を作る。
pub(crate) fn xoauth2_initial_response(user: &str, token: &SecretString) -> Vec<u8> {
    format!(
        "user={user}\x01auth=Bearer {}\x01\x01",
        token.expose_secret()
    )
    .into_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn xoauth2_format() {
        let token = SecretString::from("tok");
        assert_eq!(
            xoauth2_initial_response("a@example.com", &token),
            b"user=a@example.com\x01auth=Bearer tok\x01\x01"
        );
    }
}
