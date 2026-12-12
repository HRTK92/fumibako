//! Server configuration, from environment variables or command-line arguments.

use std::net::SocketAddr;
use std::path::PathBuf;

use anyhow::{Result, bail};
use url::Url;

#[derive(Debug, Clone, clap::Args)]
pub struct ServeArgs {
    /// Public URL (e.g. https://mail.example.com). Passkeys are bound to it, so it is hard to change later.
    #[arg(long, env = "PUBLIC_URL")]
    pub public_url: Url,
    /// Data directory (expected to be on a LUKS-encrypted volume).
    #[arg(long, env = "DATA_DIR", default_value = "/data")]
    pub data_dir: PathBuf,
    /// Master key file (a Docker secret).
    #[arg(
        long,
        env = "MASTER_KEY_FILE",
        default_value = "/run/secrets/master_key"
    )]
    pub master_key_file: PathBuf,
    #[arg(long, env = "LISTEN", default_value = "0.0.0.0:8443")]
    pub listen: SocketAddr,
    /// Contact email for ACME.
    #[arg(long, env = "ACME_EMAIL")]
    pub acme_email: Option<String>,
    /// Use Let's Encrypt production (staging by default).
    #[arg(long, env = "ACME_PRODUCTION")]
    pub acme_production: bool,
    /// Listen without TLS. Only allowed when the public URL is localhost (development).
    #[arg(long)]
    pub no_tls: bool,
    /// Hosts that CIMD (client metadata documents) may be fetched from. Comma-separated.
    #[arg(
        long,
        env = "CIMD_ALLOWED_HOSTS",
        value_delimiter = ',',
        default_value = "claude.ai,claude.com"
    )]
    pub cimd_allowed_hosts: Vec<String>,
    /// Client ID of the app registered in Microsoft Entra for Outlook.com.
    /// Outlook is unavailable when unset.
    #[arg(long, env = "MS_CLIENT_ID")]
    pub ms_client_id: Option<String>,
    /// File holding that app's client secret (when registered as a web app).
    #[arg(long, env = "MS_CLIENT_SECRET_FILE")]
    pub ms_client_secret_file: Option<PathBuf>,
    /// Microsoft tenant. Personal accounts use consumers.
    #[arg(long, env = "MS_TENANT", default_value = "consumers")]
    pub ms_tenant: String,
}

/// Validated configuration.
#[derive(Debug, Clone)]
pub struct Config {
    /// No trailing slash. Also the OAuth issuer.
    pub issuer: String,
    /// The MCP resource URL (RFC 8707 resource).
    pub resource: String,
    pub host: String,
    pub public_url: Url,
    pub secure_cookies: bool,
    pub cimd_allowed_hosts: Vec<String>,
}

impl Config {
    pub fn new(public_url: &Url, no_tls: bool, cimd_allowed_hosts: Vec<String>) -> Result<Self> {
        let host = public_url
            .host_str()
            .ok_or_else(|| anyhow::anyhow!("PUBLIC_URL needs a host"))?
            .to_owned();
        if public_url.path() != "/" || public_url.query().is_some() {
            bail!("PUBLIC_URL must be an origin without path or query");
        }
        let is_local = matches!(host.as_str(), "localhost" | "127.0.0.1" | "[::1]");
        match public_url.scheme() {
            "https" => {}
            "http" if is_local && no_tls => {}
            _ => bail!(
                "PUBLIC_URL must use https (http is allowed only for localhost with --no-tls)"
            ),
        }
        if no_tls && !is_local {
            bail!("--no-tls is only for localhost development; TLS must terminate in this process");
        }
        let issuer = public_url.as_str().trim_end_matches('/').to_owned();
        let authority = match public_url.port() {
            Some(p) => format!("{host}:{p}"),
            None => host.clone(),
        };
        Ok(Self {
            resource: format!("{issuer}/mcp"),
            issuer,
            host: authority,
            public_url: public_url.clone(),
            secure_cookies: public_url.scheme() == "https",
            cimd_allowed_hosts: cimd_allowed_hosts
                .into_iter()
                .map(|h| h.trim().to_ascii_lowercase())
                .filter(|h| !h.is_empty())
                .collect(),
        })
    }

    /// Passkey RP ID (host name without port).
    pub fn rp_id(&self) -> &str {
        self.public_url.host_str().unwrap_or_default()
    }

    pub fn session_cookie_name(&self) -> &'static str {
        // The __Host- prefix enforces Secure, Path=/ and no Domain.
        if self.secure_cookies {
            "__Host-fumibako"
        } else {
            "fumibako"
        }
    }

    pub fn url(&self, path: &str) -> String {
        format!("{}{path}", self.issuer)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn url(s: &str) -> Url {
        s.parse().unwrap()
    }

    #[test]
    fn https_origin() {
        let c = Config::new(
            &url("https://mail.example.com"),
            false,
            vec!["claude.ai".into()],
        )
        .unwrap();
        assert_eq!(c.issuer, "https://mail.example.com");
        assert_eq!(c.resource, "https://mail.example.com/mcp");
        assert_eq!(c.rp_id(), "mail.example.com");
        assert!(c.secure_cookies);
    }

    #[test]
    fn rejects_insecure_or_pathful() {
        assert!(Config::new(&url("http://mail.example.com"), true, vec![]).is_err());
        assert!(Config::new(&url("http://mail.example.com"), false, vec![]).is_err());
        assert!(Config::new(&url("https://mail.example.com/x"), false, vec![]).is_err());
        assert!(Config::new(&url("https://mail.example.com"), true, vec![]).is_err());
        let dev = Config::new(&url("http://localhost:8080"), true, vec![]).unwrap();
        assert_eq!(dev.host, "localhost:8080");
        assert!(!dev.secure_cookies);
    }
}
