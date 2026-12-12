//! OAuth2 for Outlook.com (authorization code + PKCE).
//!
//! The administrator registers one app in Microsoft Entra and passes its client ID.
//! These are personal Microsoft accounts, so the tenant defaults to `consumers`.
//! The refresh token is stored encrypted; IMAP/SMTP get the access token through XOAUTH2.

use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use secrecy::{ExposeSecret, SecretString};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use url::Url;

/// Scopes needed for IMAP and SMTP. The Outlook resource (outlook.office.com) can't be mixed with Graph.
pub const SCOPES: &str = "openid email offline_access \
    https://outlook.office.com/IMAP.AccessAsUser.All https://outlook.office.com/SMTP.Send";

#[derive(Clone)]
pub struct OutlookOAuth {
    pub client_id: String,
    pub client_secret: Option<SecretString>,
    pub authorize_url: Url,
    pub token_url: Url,
    pub redirect_uri: String,
    http: reqwest::Client,
}

impl std::fmt::Debug for OutlookOAuth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OutlookOAuth")
            .field("client_id", &self.client_id)
            .field("authorize_url", &self.authorize_url.as_str())
            .finish_non_exhaustive()
    }
}

/// Token endpoint response.
#[derive(Deserialize)]
struct TokenResponse {
    access_token: String,
    #[serde(default)]
    refresh_token: Option<String>,
    #[serde(default)]
    expires_in: Option<u64>,
    #[serde(default)]
    id_token: Option<String>,
}

#[derive(Deserialize)]
struct TokenError {
    error: String,
    #[serde(default)]
    error_description: Option<String>,
}

/// Newly obtained tokens.
pub struct Tokens {
    pub access_token: SecretString,
    /// Microsoft may return a new value on each refresh. None if it didn't.
    pub refresh_token: Option<SecretString>,
    pub expires_in: Duration,
    pub email: Option<String>,
}

#[derive(Debug, thiserror::Error)]
pub enum RefreshError {
    /// The refresh token is no longer valid (password change, revoked consent, long inactivity, ...).
    #[error("Outlook の再接続が必要です")]
    ReauthRequired,
    #[error(transparent)]
    Other(#[from] anyhow::Error),
}

impl OutlookOAuth {
    pub fn new(
        client_id: String,
        client_secret: Option<SecretString>,
        tenant: &str,
        public_issuer: &str,
    ) -> Result<Self> {
        let base = format!("https://login.microsoftonline.com/{tenant}/oauth2/v2.0");
        Self::with_endpoints(
            client_id,
            client_secret,
            format!("{base}/authorize").parse()?,
            format!("{base}/token").parse()?,
            format!("{public_issuer}/accounts/outlook/callback"),
        )
    }

    /// Builds with explicit endpoints (tests use a local fake server).
    pub fn with_endpoints(
        client_id: String,
        client_secret: Option<SecretString>,
        authorize_url: Url,
        token_url: Url,
        redirect_uri: String,
    ) -> Result<Self> {
        if client_id.trim().is_empty() {
            bail!("Microsoft client ID is empty");
        }
        let http = reqwest::Client::builder()
            .tls_backend_preconfigured((*crate::mail::imap::tls_config()).clone())
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(20))
            .user_agent(concat!("fumibako/", env!("CARGO_PKG_VERSION")))
            .build()
            .context("building Microsoft OAuth HTTP client")?;
        Ok(Self {
            client_id,
            client_secret,
            authorize_url,
            token_url,
            redirect_uri,
            http,
        })
    }

    /// The authorization page URL. `state` is unguessable; `verifier` is the PKCE code_verifier.
    pub fn authorize_redirect(&self, state: &str, verifier: &str, login_hint: Option<&str>) -> Url {
        let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
        let mut url = self.authorize_url.clone();
        {
            let mut q = url.query_pairs_mut();
            q.append_pair("client_id", &self.client_id)
                .append_pair("response_type", "code")
                .append_pair("redirect_uri", &self.redirect_uri)
                .append_pair("response_mode", "query")
                .append_pair("scope", SCOPES)
                .append_pair("state", state)
                .append_pair("code_challenge", &challenge)
                .append_pair("code_challenge_method", "S256")
                .append_pair("prompt", "select_account");
            if let Some(h) = login_hint {
                q.append_pair("login_hint", h);
            }
        }
        url
    }

    pub async fn exchange_code(&self, code: &str, verifier: &str) -> Result<Tokens> {
        let mut form = vec![
            ("client_id", self.client_id.as_str()),
            ("grant_type", "authorization_code"),
            ("code", code),
            ("redirect_uri", self.redirect_uri.as_str()),
            ("code_verifier", verifier),
            ("scope", SCOPES),
        ];
        if let Some(s) = &self.client_secret {
            form.push(("client_secret", s.expose_secret()));
        }
        match self.token_request(&form).await? {
            Ok(t) => Ok(t),
            Err(e) => Err(anyhow!(
                "Microsoft token endpoint: {}: {}",
                e.error,
                e.error_description.unwrap_or_default()
            )),
        }
    }

    pub async fn refresh(&self, refresh_token: &SecretString) -> Result<Tokens, RefreshError> {
        let mut form = vec![
            ("client_id", self.client_id.as_str()),
            ("grant_type", "refresh_token"),
            ("refresh_token", refresh_token.expose_secret()),
            ("scope", SCOPES),
        ];
        if let Some(s) = &self.client_secret {
            form.push(("client_secret", s.expose_secret()));
        }
        match self.token_request(&form).await? {
            Ok(t) => Ok(t),
            Err(e) if e.error == "invalid_grant" => Err(RefreshError::ReauthRequired),
            Err(e) => Err(anyhow!(
                "Microsoft token endpoint: {}: {}",
                e.error,
                e.error_description.unwrap_or_default()
            )
            .into()),
        }
    }

    async fn token_request(&self, form: &[(&str, &str)]) -> Result<Result<Tokens, TokenError>> {
        // The body holds secrets, so zeroize it after sending.
        let body = zeroize::Zeroizing::new(
            url::form_urlencoded::Serializer::new(String::new())
                .extend_pairs(form)
                .finish(),
        );
        let resp = self
            .http
            .post(self.token_url.clone())
            .header(
                reqwest::header::CONTENT_TYPE,
                "application/x-www-form-urlencoded",
            )
            .body(body.as_str().to_owned())
            .send()
            .await
            .context("calling Microsoft token endpoint")?;
        let status = resp.status();
        let body = resp.bytes().await.context("reading token response")?;
        if !status.is_success() {
            return Ok(Err(serde_json::from_slice(&body).unwrap_or(TokenError {
                error: format!("http_{}", status.as_u16()),
                error_description: None,
            })));
        }
        let t: TokenResponse =
            serde_json::from_slice(&body).context("parsing Microsoft token response")?;
        let email = t.id_token.as_deref().and_then(email_from_id_token);
        Ok(Ok(Tokens {
            access_token: SecretString::from(t.access_token),
            refresh_token: t.refresh_token.map(SecretString::from),
            expires_in: Duration::from_secs(t.expires_in.unwrap_or(3600)),
            email,
        }))
    }
}

/// Extracts the email address from the ID token.
///
/// The ID token came straight from the token endpoint over TLS, so its signature is not checked
/// (OpenID Connect Core 3.1.3.7). The address is only used for display and as the IMAP user name,
/// and the IMAP login that follows checks that it actually works.
pub fn email_from_id_token(id_token: &str) -> Option<String> {
    let payload = id_token.split('.').nth(1)?;
    let bytes = URL_SAFE_NO_PAD.decode(payload.trim_end_matches('=')).ok()?;
    let claims: serde_json::Value = serde_json::from_slice(&bytes).ok()?;
    ["email", "preferred_username"]
        .iter()
        .filter_map(|k| claims.get(*k)?.as_str())
        .find(|v| v.contains('@'))
        .map(str::to_ascii_lowercase)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id_token(claims: serde_json::Value) -> String {
        format!(
            "e30.{}.sig",
            URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims).unwrap())
        )
    }

    #[test]
    fn email_claims() {
        assert_eq!(
            email_from_id_token(&id_token(serde_json::json!({"email": "A@Outlook.com"}))),
            Some("a@outlook.com".into())
        );
        assert_eq!(
            email_from_id_token(&id_token(
                serde_json::json!({"preferred_username": "b@hotmail.com"})
            )),
            Some("b@hotmail.com".into())
        );
        assert_eq!(
            email_from_id_token(&id_token(serde_json::json!({"name": "x"}))),
            None
        );
        assert_eq!(email_from_id_token("garbage"), None);
    }

    #[test]
    fn authorize_url_has_pkce_and_scopes() {
        let o =
            OutlookOAuth::new("cid".into(), None, "consumers", "https://mail.example.com").unwrap();
        let verifier = crate::auth::token::generate();
        let url = o.authorize_redirect("st", &verifier, None);
        let q: std::collections::HashMap<_, _> = url.query_pairs().into_owned().collect();
        assert_eq!(url.host_str(), Some("login.microsoftonline.com"));
        assert!(url.path().starts_with("/consumers/"));
        assert_eq!(q["code_challenge_method"], "S256");
        assert!(crate::auth::token::pkce_s256_matches(
            &verifier,
            &q["code_challenge"]
        ));
        assert_eq!(
            q["redirect_uri"],
            "https://mail.example.com/accounts/outlook/callback"
        );
        assert!(q["scope"].contains("offline_access"));
        assert!(q["scope"].contains("IMAP.AccessAsUser.All"));
        assert_eq!(q["state"], "st");
    }
}
