//! サーバーの設定。環境変数かコマンドライン引数で渡す。

use std::net::SocketAddr;
use std::path::PathBuf;

use anyhow::{Result, bail};
use url::Url;

#[derive(Debug, Clone, clap::Args)]
pub struct ServeArgs {
    /// 公開URL（例: https://mail.example.com）。パスキーが紐づくので後から変えにくい。
    #[arg(long, env = "PUBLIC_URL")]
    pub public_url: Url,
    /// データを置くディレクトリ（LUKSの暗号化ボリュームを想定）。
    #[arg(long, env = "DATA_DIR", default_value = "/data")]
    pub data_dir: PathBuf,
    /// マスター鍵のファイル（Docker secret）。
    #[arg(
        long,
        env = "MASTER_KEY_FILE",
        default_value = "/run/secrets/master_key"
    )]
    pub master_key_file: PathBuf,
    #[arg(long, env = "LISTEN", default_value = "0.0.0.0:8443")]
    pub listen: SocketAddr,
    /// ACMEの連絡先メールアドレス。
    #[arg(long, env = "ACME_EMAIL")]
    pub acme_email: Option<String>,
    /// Let's Encryptの本番環境を使う（既定はステージング）。
    #[arg(long, env = "ACME_PRODUCTION")]
    pub acme_production: bool,
    /// TLSなしで待ち受ける。公開URLが localhost のときだけ使える（開発用）。
    #[arg(long)]
    pub no_tls: bool,
    /// CIMD（クライアントメタデータ文書）を取りに行ってよいホスト。カンマ区切り。
    #[arg(
        long,
        env = "CIMD_ALLOWED_HOSTS",
        value_delimiter = ',',
        default_value = "claude.ai,claude.com"
    )]
    pub cimd_allowed_hosts: Vec<String>,
    /// Outlook.com 連携用に Microsoft Entra で登録したアプリのクライアントID。
    /// 未設定なら Outlook は使えない。
    #[arg(long, env = "MS_CLIENT_ID")]
    pub ms_client_id: Option<String>,
    /// そのアプリのクライアントシークレットを書いたファイル（Webアプリとして登録した場合）。
    #[arg(long, env = "MS_CLIENT_SECRET_FILE")]
    pub ms_client_secret_file: Option<PathBuf>,
    /// Microsoft のテナント。個人用アカウントは consumers。
    #[arg(long, env = "MS_TENANT", default_value = "consumers")]
    pub ms_tenant: String,
}

/// 検証済みの設定。
#[derive(Debug, Clone)]
pub struct Config {
    /// 末尾のスラッシュなし。OAuthの issuer にもなる。
    pub issuer: String,
    /// MCPのリソースURL（RFC 8707の resource）。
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

    /// パスキーの RP ID（ポートを含まないホスト名）。
    pub fn rp_id(&self) -> &str {
        self.public_url.host_str().unwrap_or_default()
    }

    pub fn session_cookie_name(&self) -> &'static str {
        // __Host- 接頭辞は Secure・Path=/・Domainなしを強制する。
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
