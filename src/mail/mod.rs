//! Connections to mail servers (fetching with IMAP, sending with SMTP).

pub mod accounts;
pub mod cache;
pub mod imap;
pub mod outlook;
pub mod provider;
pub mod reader;
pub mod smtp;
pub mod writer;

use secrecy::{ExposeSecret, SecretString};

use crate::mail::provider::AuthMethod;

/// What is needed to connect to one mail account.
#[derive(Debug, Clone)]
pub struct Credentials {
    pub username: String,
    pub secret: Secret,
}

/// An app password or an OAuth2 access token. Neither is ever logged.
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

/// Builds the SASL XOAUTH2 initial response (before base64).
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
