//! CIMD (OAuth Client ID Metadata Document). The client_id is an HTTPS URL and the
//! JSON document behind it describes the client. Dynamic client registration (DCR) is not implemented.
//!
//! Fetching external URLs means guarding against SSRF:
//! - only hosts on the allowlist are fetched
//! - if a name resolves to an internal address, don't connect (the resolved addresses are used as is, no re-resolution)
//! - redirects are not followed; response size and time are capped

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow, bail};
use futures::future::BoxFuture;
use serde::Deserialize;
use url::Url;

const MAX_BYTES: usize = 64 * 1024;
const CACHE_TTL: Duration = Duration::from_secs(600);

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub struct ClientMetadata {
    pub client_id: String,
    #[serde(default)]
    pub client_name: Option<String>,
    #[serde(default)]
    pub redirect_uris: Vec<String>,
    #[serde(default)]
    pub token_endpoint_auth_method: Option<String>,
}

impl ClientMetadata {
    pub fn display_name(&self) -> String {
        match &self.client_name {
            Some(n) if !n.trim().is_empty() => n.chars().take(80).collect(),
            _ => Url::parse(&self.client_id)
                .ok()
                .and_then(|u| u.host_str().map(str::to_owned))
                .unwrap_or_else(|| self.client_id.clone()),
        }
    }
}

/// Where metadata comes from. Tests swap in an implementation that returns fixed documents.
pub trait MetadataSource: Send + Sync {
    fn fetch<'a>(&'a self, client_id: &'a Url) -> BoxFuture<'a, Result<ClientMetadata>>;
}

/// Checks that a client_id is an acceptable URL (before fetching it).
pub fn validate_client_id(client_id: &str, allowed_hosts: &[String]) -> Result<Url> {
    let url = Url::parse(client_id).context("client_id must be a URL")?;
    if url.scheme() != "https" {
        bail!("client_id must use https");
    }
    if !url.username().is_empty() || url.password().is_some() || url.fragment().is_some() {
        bail!("client_id must not contain credentials or a fragment");
    }
    if url.path() == "/" || url.path().is_empty() {
        bail!("client_id must have a path");
    }
    let host = url
        .host_str()
        .ok_or_else(|| anyhow!("client_id needs a host"))?
        .to_ascii_lowercase();
    if !allowed_hosts.contains(&host) {
        bail!("client_id host {host} is not on the allowlist");
    }
    Ok(url)
}

/// Checks the contents of a fetched document.
pub fn validate_metadata(client_id: &Url, meta: &ClientMetadata) -> Result<()> {
    if meta.client_id != client_id.as_str() {
        bail!("client_id in the document does not match its URL");
    }
    if meta.redirect_uris.is_empty() {
        bail!("document lists no redirect_uris");
    }
    for r in &meta.redirect_uris {
        let u = Url::parse(r).with_context(|| format!("invalid redirect_uri {r}"))?;
        let local = matches!(u.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"));
        if !(u.scheme() == "https" || (u.scheme() == "http" && local)) || u.fragment().is_some() {
            bail!("redirect_uri {r} must be https without a fragment");
        }
    }
    match meta.token_endpoint_auth_method.as_deref() {
        None | Some("none") => Ok(()),
        Some(other) => {
            bail!("token_endpoint_auth_method {other} is not supported (public clients only)")
        }
    }
}

/// Whether an address is on the public internet. Internal and reserved addresses are never contacted.
pub fn is_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_public_v4(v4),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_public_v4(v4);
            }
            let s = v6.segments();
            !(v6.is_unspecified()
                || v6.is_loopback()
                || v6.is_multicast()
                || (s[0] & 0xfe00) == 0xfc00 // unique local
                || (s[0] & 0xffc0) == 0xfe80 // link local
                || (s[0] == 0x2001 && s[1] == 0x0db8) // documentation
                || (s[0] == 0x0064 && s[1] == 0xff9b) // NAT64
                || s[0] == 0x2002 // 6to4
                || (s[0] == 0x2001 && s[1] == 0)) // Teredo
        }
    }
}

fn is_public_v4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    !(ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_broadcast()
        || ip.is_documentation()
        || ip.is_unspecified()
        || ip.is_multicast()
        || o[0] == 0
        || (o[0] == 100 && (o[1] & 0xc0) == 64) // 100.64.0.0/10
        || (o[0] == 192 && o[1] == 0 && o[2] == 0) // 192.0.0.0/24
        || (o[0] == 198 && (o[1] & 0xfe) == 18) // 198.18.0.0/15
        || o[0] >= 240)
}

/// A resolver that rejects internal addresses. One internal address in the result fails the whole lookup.
struct PublicOnlyResolver;

impl reqwest::dns::Resolve for PublicOnlyResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let host = name.as_str().to_owned();
        Box::pin(async move {
            let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host.as_str(), 443))
                .await?
                .collect();
            if addrs.is_empty() || addrs.iter().any(|a| !is_public_ip(a.ip())) {
                return Err(format!("{host} resolves to a non-public address").into());
            }
            Ok(Box::new(addrs.into_iter()) as reqwest::dns::Addrs)
        })
    }
}

pub struct HttpMetadataSource {
    client: reqwest::Client,
    cache: Mutex<HashMap<String, (Instant, ClientMetadata)>>,
}

impl HttpMetadataSource {
    pub fn new() -> Result<Self> {
        let client = reqwest::Client::builder()
            .tls_backend_preconfigured((*crate::mail::imap::tls_config()).clone())
            .dns_resolver(Arc::new(PublicOnlyResolver))
            .redirect(reqwest::redirect::Policy::none())
            .https_only(true)
            .no_proxy()
            .connect_timeout(Duration::from_secs(5))
            .timeout(Duration::from_secs(10))
            .user_agent(concat!("fumibako/", env!("CARGO_PKG_VERSION")))
            .build()
            .context("building CIMD HTTP client")?;
        Ok(Self {
            client,
            cache: Mutex::new(HashMap::new()),
        })
    }

    async fn fetch_uncached(&self, url: &Url) -> Result<ClientMetadata> {
        let mut resp = self
            .client
            .get(url.clone())
            .header(reqwest::header::ACCEPT, "application/json")
            .send()
            .await
            .with_context(|| format!("fetching client metadata {url}"))?;
        if !resp.status().is_success() {
            bail!("client metadata {url} returned {}", resp.status());
        }
        let mut body = Vec::new();
        while let Some(chunk) = resp.chunk().await? {
            body.extend_from_slice(&chunk);
            if body.len() > MAX_BYTES {
                bail!("client metadata {url} is too large");
            }
        }
        serde_json::from_slice(&body).context("client metadata is not valid JSON")
    }
}

impl MetadataSource for HttpMetadataSource {
    fn fetch<'a>(&'a self, client_id: &'a Url) -> BoxFuture<'a, Result<ClientMetadata>> {
        Box::pin(async move {
            let key = client_id.as_str().to_owned();
            if let Some((at, meta)) = self
                .cache
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .get(&key)
                && at.elapsed() < CACHE_TTL
            {
                return Ok(meta.clone());
            }
            let meta = self.fetch_uncached(client_id).await?;
            let mut cache = self.cache.lock().unwrap_or_else(|e| e.into_inner());
            cache.retain(|_, (at, _)| at.elapsed() < CACHE_TTL);
            cache.insert(key, (Instant::now(), meta.clone()));
            Ok(meta)
        })
    }
}

/// For tests: returns fixed documents.
pub struct StaticMetadataSource(pub Vec<ClientMetadata>);

impl MetadataSource for StaticMetadataSource {
    fn fetch<'a>(&'a self, client_id: &'a Url) -> BoxFuture<'a, Result<ClientMetadata>> {
        Box::pin(async move {
            self.0
                .iter()
                .find(|m| m.client_id == client_id.as_str())
                .cloned()
                .ok_or_else(|| anyhow!("unknown client"))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn allow() -> Vec<String> {
        vec!["claude.ai".into()]
    }

    #[test]
    fn client_id_rules() {
        assert!(validate_client_id("https://claude.ai/oauth/meta.json", &allow()).is_ok());
        assert!(validate_client_id("https://CLAUDE.ai/oauth/meta.json", &allow()).is_ok());
        for bad in [
            "http://claude.ai/meta",
            "https://claude.ai/",
            "https://evil.example/meta",
            "https://claude.ai.evil.example/meta",
            "https://user:pw@claude.ai/meta",
            "https://claude.ai/meta#frag",
            "not a url",
        ] {
            assert!(validate_client_id(bad, &allow()).is_err(), "{bad}");
        }
    }

    #[test]
    fn metadata_rules() {
        let id: Url = "https://claude.ai/m".parse().unwrap();
        let good = ClientMetadata {
            client_id: id.to_string(),
            client_name: Some("Claude".into()),
            redirect_uris: vec!["https://claude.ai/api/mcp/auth_callback".into()],
            token_endpoint_auth_method: Some("none".into()),
        };
        validate_metadata(&id, &good).unwrap();

        let mut m = good.clone();
        m.client_id = "https://claude.ai/other".into();
        assert!(validate_metadata(&id, &m).is_err());
        let mut m = good.clone();
        m.redirect_uris = vec!["http://claude.ai/cb".into()];
        assert!(validate_metadata(&id, &m).is_err());
        let mut m = good.clone();
        m.token_endpoint_auth_method = Some("client_secret_basic".into());
        assert!(validate_metadata(&id, &m).is_err());
        let mut m = good;
        m.redirect_uris.clear();
        assert!(validate_metadata(&id, &m).is_err());
    }

    #[test]
    fn internal_addresses_are_blocked() {
        for ip in [
            "127.0.0.1",
            "10.0.0.1",
            "172.16.5.4",
            "192.168.1.1",
            "169.254.169.254",
            "100.64.0.1",
            "0.0.0.0",
            "::1",
            "fd00::1",
            "fe80::1",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
            "64:ff9b::a9fe:a9fe",
            "255.255.255.255",
        ] {
            assert!(!is_public_ip(ip.parse().unwrap()), "{ip}");
        }
        for ip in ["8.8.8.8", "1.1.1.1", "2606:4700:4700::1111"] {
            assert!(is_public_ip(ip.parse().unwrap()), "{ip}");
        }
    }
}
