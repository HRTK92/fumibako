//! Assembling the HTTP server. TLS ends in this process (ACME TLS-ALPN-01; port 80 is not used).

pub mod ephemeral;

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use axum::Router;
use axum::extract::{ConnectInfo, Request, State};
use axum::http::{HeaderValue, Method, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use futures::StreamExt;
use rmcp::transport::streamable_http_server::session::never::NeverSessionManager;
use rmcp::transport::streamable_http_server::{StreamableHttpServerConfig, StreamableHttpService};
use tokio_util::sync::CancellationToken;
use webauthn_rs::prelude::{DiscoverableAuthentication, PasskeyRegistration, Uuid};
use webauthn_rs::{Webauthn, WebauthnBuilder};

use crate::auth::cimd::MetadataSource;
use crate::auth::oauth;
use crate::config::{Config, ServeArgs};
use crate::crypto::MasterKey;
use crate::mail::accounts::{AccessTokenCache, AccountVerifier, Accounts, ImapVerifier};
use crate::mail::cache::BodyCache;
use crate::mail::outlook::OutlookOAuth;
use crate::mail::reader::{ImapReader, MailReader};
use crate::mail::writer::{MailWriter, NetworkWriter};
use crate::search::SearchIndex;
use crate::store::Store;
use crate::{mcp, web};
use ephemeral::{RateLimiter, TtlMap};

pub const ACCESS_TTL: i64 = 30 * 60;
pub const REFRESH_TTL: i64 = 30 * 24 * 3600;
pub const SESSION_TTL: i64 = 12 * 3600;
pub const CODE_TTL: i64 = 60;

/// An authorization request waiting for consent.
#[derive(Debug, Clone)]
pub struct PendingAuthorization {
    pub client_id: String,
    pub client_name: String,
    pub redirect_uri: String,
    pub code_challenge: String,
    pub state: Option<String>,
    pub resource: String,
    pub scope: String,
}

#[derive(Clone)]
pub enum Ceremony {
    Login(DiscoverableAuthentication),
    /// A passkey check for one approval, by one signed-in user.
    Approval {
        auth: DiscoverableAuthentication,
        user_id: String,
        approval_id: String,
    },
    Register {
        reg: PasskeyRegistration,
        user_id: Uuid,
        invite: Option<String>,
        new_user_name: Option<String>,
        label: String,
    },
}

/// An Outlook connection waiting for the user to come back from Microsoft's authorization page.
#[derive(Clone)]
pub struct OutlookPending {
    pub user_id: String,
    pub verifier: String,
}

pub struct AppState {
    pub config: Config,
    pub store: Store,
    pub master: MasterKey,
    pub webauthn: Webauthn,
    pub cimd: Box<dyn MetadataSource>,
    pub pending: TtlMap<PendingAuthorization>,
    pub ceremonies: TtlMap<Ceremony>,
    pub limiter: RateLimiter,
    /// Outlook settings. None if the administrator hasn't registered an app.
    pub outlook: Option<OutlookOAuth>,
    pub outlook_pending: TtlMap<OutlookPending>,
    pub access_tokens: AccessTokenCache,
    pub verifier: Box<dyn AccountVerifier>,
    pub reader: Box<dyn MailReader>,
    pub bodies: BodyCache,
    pub search: SearchIndex,
    pub writer: Box<dyn MailWriter>,
    /// Accounts being synced right now.
    pub syncing: std::sync::Mutex<std::collections::HashSet<String>>,
    /// Whether to start syncs in the background (after adding an account, before a search).
    /// Tests turn it off and sync explicitly.
    pub auto_sync: bool,
}

pub type Shared = Arc<AppState>;

impl AppState {
    pub fn new(
        config: Config,
        store: Store,
        master: MasterKey,
        cimd: Box<dyn MetadataSource>,
    ) -> Result<Self> {
        let webauthn = WebauthnBuilder::new(config.rp_id(), &config.public_url)
            .context("WebAuthn configuration")?
            .rp_name("fumibako")
            .build()
            .context("WebAuthn configuration")?;
        Ok(Self {
            config,
            store,
            master,
            webauthn,
            cimd,
            pending: TtlMap::new(Duration::from_secs(600)),
            ceremonies: TtlMap::new(Duration::from_secs(300)),
            limiter: RateLimiter::new(Duration::from_secs(60)),
            outlook: None,
            outlook_pending: TtlMap::new(Duration::from_secs(600)),
            access_tokens: AccessTokenCache::default(),
            verifier: Box::new(ImapVerifier),
            reader: Box::new(ImapReader),
            bodies: BodyCache::in_memory()?,
            search: SearchIndex::in_memory()?,
            writer: Box::new(NetworkWriter),
            syncing: Default::default(),
            auto_sync: true,
        })
    }

    pub fn accounts(&self) -> Accounts<'_> {
        Accounts {
            store: &self.store,
            master: &self.master,
            outlook: self.outlook.as_ref(),
            tokens: &self.access_tokens,
        }
    }
}

pub fn router(state: Shared) -> Router {
    let mcp_service = {
        let factory_state = state.clone();
        StreamableHttpService::new(
            move || Ok(mcp::MailServer::new(factory_state.clone())),
            Arc::new(NeverSessionManager::default()),
            StreamableHttpServerConfig::default()
                .with_legacy_session_mode(false)
                .with_json_response(true)
                .with_sse_keep_alive(None)
                .with_allowed_hosts([state.config.host.clone()])
                .with_max_request_body_bytes(256 * 1024),
        )
    };
    let mcp_routes = Router::new()
        .route_service("/mcp", mcp_service)
        .layer(middleware::from_fn_with_state(
            state.clone(),
            oauth::require_bearer,
        ))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            mcp_ip_allowlist,
        ));

    Router::new()
        .merge(oauth::routes())
        .merge(web::routes())
        .merge(web::accounts::routes())
        .with_state(state.clone())
        .merge(mcp_routes)
        .layer(middleware::from_fn_with_state(
            state.clone(),
            browser_post_origin_check,
        ))
        .layer(middleware::from_fn_with_state(state, security_headers))
}

/// With MCP_ALLOWED_IPS set, /mcp refuses other source addresses before looking at the token.
async fn mcp_ip_allowlist(
    State(state): State<Shared>,
    ClientIp(ip): ClientIp,
    req: Request,
    next: Next,
) -> Response {
    let allowed = &state.config.mcp_allowed_ips;
    if !allowed.is_empty() && !allowed.iter().any(|n| n.contains(ip)) {
        tracing::info!(%ip, "/mcp request from an address not in MCP_ALLOWED_IPS");
        return (StatusCode::FORBIDDEN, "forbidden").into_response();
    }
    next.run(req).await
}

/// Browser POSTs are accepted only from our own origin (CSRF protection).
/// /token and /mcp are called by non-browser clients, so they are exempt.
async fn browser_post_origin_check(
    State(state): State<Shared>,
    req: Request,
    next: Next,
) -> Response {
    let path = req.uri().path();
    if req.method() == Method::POST && path != "/token" && path != "/mcp" {
        let ok = req
            .headers()
            .get(header::ORIGIN)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|o| o == state.config.issuer);
        if !ok {
            return (StatusCode::FORBIDDEN, "cross-origin request rejected").into_response();
        }
    }
    next.run(req).await
}

async fn security_headers(State(state): State<Shared>, req: Request, next: Next) -> Response {
    let mut resp = next.run(req).await;
    let h = resp.headers_mut();
    h.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(
            "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; \
             connect-src 'self'; frame-ancestors 'none'; base-uri 'none'",
        ),
    );
    h.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    // With no-referrer, form POSTs send Origin: null and fail the CSRF check.
    // same-origin sends nothing to other sites (URLs carrying authorization codes don't leak).
    h.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("same-origin"),
    );
    h.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    if state.config.secure_cookies {
        h.insert(
            header::STRICT_TRANSPORT_SECURITY,
            HeaderValue::from_static("max-age=63072000"),
        );
    }
    resp
}

/// The client IP. Without ConnectInfo (e.g. in tests) it is the unspecified address.
/// No proxy sits in front, so X-Forwarded-For is ignored.
pub struct ClientIp(pub std::net::IpAddr);

impl<S: Send + Sync> axum::extract::FromRequestParts<S> for ClientIp {
    type Rejection = std::convert::Infallible;

    async fn from_request_parts(
        parts: &mut axum::http::request::Parts,
        _state: &S,
    ) -> Result<Self, Self::Rejection> {
        Ok(ClientIp(
            parts
                .extensions
                .get::<ConnectInfo<SocketAddr>>()
                .map(|ConnectInfo(a)| a.ip())
                .unwrap_or(std::net::IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED)),
        ))
    }
}

pub async fn serve(args: ServeArgs) -> Result<()> {
    let mut config = Config::new(
        &args.public_url,
        args.no_tls,
        args.cimd_allowed_hosts.clone(),
    )?;
    config.mcp_allowed_ips = args
        .mcp_allowed_ips
        .iter()
        .filter(|s| !s.trim().is_empty())
        .map(|s| s.parse())
        .collect::<Result<_>>()
        .context("MCP_ALLOWED_IPS")?;
    if !config.mcp_allowed_ips.is_empty() {
        tracing::info!(
            ranges = config.mcp_allowed_ips.len(),
            "/mcp limited to MCP_ALLOWED_IPS"
        );
    }
    std::fs::create_dir_all(&args.data_dir)
        .with_context(|| format!("creating {}", args.data_dir.display()))?;
    let store = Store::open(&args.data_dir.join("fumibako.db"))?;
    let master = crate::crypto::keyfile::load(&args.master_key_file)?;
    let cimd = Box::new(crate::auth::cimd::HttpMetadataSource::new()?);
    let mut state = AppState::new(config.clone(), store, master, cimd)?;
    state.bodies = BodyCache::open(&args.data_dir.join("cache.db"))?;
    state.search = SearchIndex::on_disk(&args.data_dir.join("index"))?;
    if let Some(client_id) = args.ms_client_id.clone().filter(|c| !c.trim().is_empty()) {
        let secret = match &args.ms_client_secret_file {
            Some(path) => Some(secrecy::SecretString::from(
                std::fs::read_to_string(path)
                    .with_context(|| format!("reading {}", path.display()))?
                    .trim()
                    .to_owned(),
            )),
            None => None,
        };
        state.outlook = Some(OutlookOAuth::new(
            client_id,
            secret,
            &args.ms_tenant,
            &config.issuer,
        )?);
        tracing::info!("Outlook.com integration enabled");
    }
    let state = Arc::new(state);

    {
        let state = state.clone();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_secs(600));
            loop {
                tick.tick().await;
                if let Err(e) = state.store.purge_expired() {
                    tracing::warn!(error = %e, "purging expired rows");
                }
                if let Err(e) = state.bodies.purge_expired() {
                    tracing::warn!(error = %e, "purging the body cache");
                }
            }
        });
    }

    tokio::spawn(crate::sync::background(state.clone()));

    let app = router(state).into_make_service_with_connect_info::<SocketAddr>();
    let shutdown = CancellationToken::new();
    {
        let shutdown = shutdown.clone();
        tokio::spawn(async move {
            let _ = tokio::signal::ctrl_c().await;
            shutdown.cancel();
        });
    }

    tracing::info!(url = %config.issuer, listen = %args.listen, "starting server");
    if args.no_tls {
        let listener = tokio::net::TcpListener::bind(args.listen).await?;
        axum::serve(listener, app)
            .with_graceful_shutdown(async move { shutdown.cancelled().await })
            .await?;
        return Ok(());
    }

    let domain = config.rp_id().to_owned();
    let mut acme = rustls_acme::AcmeConfig::new([domain])
        .contact(args.acme_email.iter().map(|e| format!("mailto:{e}")))
        .cache(rustls_acme::caches::DirCache::new(
            args.data_dir.join("acme"),
        ))
        .directory_lets_encrypt(args.acme_production)
        .state();
    let acceptor = acme.axum_acceptor(acme.default_rustls_config());
    tokio::spawn(async move {
        while let Some(event) = acme.next().await {
            match event {
                Ok(ok) => tracing::info!(event = ?ok, "acme"),
                Err(err) => tracing::error!(error = ?err, "acme"),
            }
        }
    });
    let handle = axum_server::Handle::new();
    {
        let handle = handle.clone();
        tokio::spawn(async move {
            shutdown.cancelled().await;
            handle.graceful_shutdown(Some(Duration::from_secs(10)));
        });
    }
    axum_server::bind(args.listen)
        .acceptor(acceptor)
        .handle(handle)
        .serve(app)
        .await?;
    Ok(())
}
