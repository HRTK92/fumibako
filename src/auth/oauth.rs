//! The OAuth 2.1 authorization server and the entry point of the protected resource (/mcp).
//!
//! - unauthenticated /mcp requests get 401 with the protected resource metadata location (RFC 9728)
//! - clients register only through CIMD; DCR (/register) is not implemented
//! - PKCE (S256) is required, resource (RFC 8707) is checked, and authorization responses carry iss (RFC 9207)
//! - access tokens are short-lived opaque values; refresh tokens rotate on every use

use axum::extract::{Form, Query, Request, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::json;
use url::Url;

use crate::auth::cimd;
use crate::auth::token;
use crate::server::{ACCESS_TTL, CODE_TTL, ClientIp, PendingAuthorization, REFRESH_TTL, Shared};
use crate::store::{IssuedTokens, RedeemError};
use crate::web;

/// The only scope. Reads and writes are told apart by Claude's per-tool approval.
pub const SCOPE: &str = "mail";

pub fn routes() -> Router<Shared> {
    Router::new()
        .route(
            "/.well-known/oauth-protected-resource",
            get(protected_resource_metadata),
        )
        .route(
            "/.well-known/oauth-protected-resource/mcp",
            get(protected_resource_metadata),
        )
        .route(
            "/.well-known/oauth-authorization-server",
            get(authorization_server_metadata),
        )
        .route("/authorize", get(authorize))
        .route("/authorize/consent", get(consent))
        .route("/authorize/decision", post(decision))
        .route("/token", post(token_endpoint))
}

fn resource_metadata_url(state: &Shared) -> String {
    state
        .config
        .url("/.well-known/oauth-protected-resource/mcp")
}

async fn protected_resource_metadata(State(state): State<Shared>) -> Response {
    Json(json!({
        "resource": state.config.resource,
        "authorization_servers": [state.config.issuer],
        "scopes_supported": [SCOPE],
        "bearer_methods_supported": ["header"],
        "resource_name": "fumibako",
    }))
    .into_response()
}

async fn authorization_server_metadata(State(state): State<Shared>) -> Response {
    let c = &state.config;
    Json(json!({
        "issuer": c.issuer,
        "authorization_endpoint": c.url("/authorize"),
        "token_endpoint": c.url("/token"),
        "response_types_supported": ["code"],
        "response_modes_supported": ["query"],
        "grant_types_supported": ["authorization_code", "refresh_token"],
        "code_challenge_methods_supported": ["S256"],
        "token_endpoint_auth_methods_supported": ["none"],
        "scopes_supported": [SCOPE],
        "client_id_metadata_document_supported": true,
        "authorization_response_iss_parameter_supported": true,
    }))
    .into_response()
}

// ---- /mcp entry point ----

/// Verifies the bearer token and puts its owner into the request extensions. This is the only source of the user ID.
pub async fn require_bearer(State(state): State<Shared>, mut req: Request, next: Next) -> Response {
    let token = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| {
            let (scheme, rest) = v.split_once(' ')?;
            scheme.eq_ignore_ascii_case("bearer").then(|| rest.trim())
        })
        .filter(|t| !t.is_empty())
        .map(str::to_owned);

    let Some(token) = token else {
        return unauthorized(&state, None);
    };
    match state.store.authenticate(&token) {
        Ok(Some(ctx)) => {
            req.extensions_mut().insert(ctx);
            next.run(req).await
        }
        Ok(None) => unauthorized(&state, Some("invalid_token")),
        Err(e) => {
            tracing::error!(error = %e, "authenticating access token");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

fn unauthorized(state: &Shared, error: Option<&str>) -> Response {
    let mut v = format!(
        "Bearer resource_metadata=\"{}\", scope=\"{SCOPE}\"",
        resource_metadata_url(state)
    );
    if let Some(e) = error {
        v.push_str(&format!(", error=\"{e}\""));
    }
    let mut resp = (StatusCode::UNAUTHORIZED, "unauthorized").into_response();
    if let Ok(hv) = HeaderValue::from_str(&v) {
        resp.headers_mut().insert(header::WWW_AUTHENTICATE, hv);
    }
    resp
}

// ---- Authorization endpoint ----

#[derive(Debug, Deserialize)]
pub struct AuthorizeParams {
    response_type: Option<String>,
    client_id: Option<String>,
    redirect_uri: Option<String>,
    code_challenge: Option<String>,
    code_challenge_method: Option<String>,
    state: Option<String>,
    scope: Option<String>,
    resource: Option<String>,
}

/// Redirect back to the client (state and iss are added on success and on error).
fn redirect_to_client(
    state: &Shared,
    redirect_uri: &str,
    pairs: &[(&str, &str)],
    client_state: Option<&str>,
) -> Response {
    let Ok(mut url) = Url::parse(redirect_uri) else {
        return web::error_page(StatusCode::BAD_REQUEST, "リダイレクト先が不正です。");
    };
    {
        let mut q = url.query_pairs_mut();
        for (k, v) in pairs {
            q.append_pair(k, v);
        }
        if let Some(s) = client_state {
            q.append_pair("state", s);
        }
        q.append_pair("iss", &state.config.issuer);
    }
    Redirect::to(url.as_str()).into_response()
}

async fn authorize(
    State(state): State<Shared>,
    ClientIp(ip): ClientIp,
    Query(p): Query<AuthorizeParams>,
) -> Response {
    if !state.limiter.check(ip, "authorize", 30) {
        return web::error_page(
            StatusCode::TOO_MANY_REQUESTS,
            "しばらく待ってからやり直してください。",
        );
    }

    // The client isn't trusted yet, so errors up to here are not redirected.
    let Some(client_id) = p.client_id.as_deref() else {
        return web::error_page(StatusCode::BAD_REQUEST, "client_id がありません。");
    };
    let client_url = match cimd::validate_client_id(client_id, &state.config.cimd_allowed_hosts) {
        Ok(u) => u,
        Err(e) => {
            tracing::warn!(client_id, error = %e, "rejected client_id");
            return web::error_page(
                StatusCode::BAD_REQUEST,
                "このクライアントは許可されていません。",
            );
        }
    };
    let meta = match state.cimd.fetch(&client_url).await {
        Ok(m) => m,
        Err(e) => {
            tracing::warn!(client_id, error = %e, "fetching client metadata");
            return web::error_page(
                StatusCode::BAD_GATEWAY,
                "クライアント情報を取得できませんでした。",
            );
        }
    };
    if let Err(e) = cimd::validate_metadata(&client_url, &meta) {
        tracing::warn!(client_id, error = %e, "invalid client metadata");
        return web::error_page(StatusCode::BAD_REQUEST, "クライアント情報が不正です。");
    }
    let Some(redirect_uri) = p.redirect_uri.as_deref() else {
        return web::error_page(StatusCode::BAD_REQUEST, "redirect_uri がありません。");
    };
    if !meta.redirect_uris.iter().any(|r| r == redirect_uri) {
        return web::error_page(
            StatusCode::BAD_REQUEST,
            "redirect_uri が登録されたものと一致しません。",
        );
    }

    // From here on, errors go back to the client.
    let st = p.state.as_deref();
    let err = |code: &str, desc: &str| {
        redirect_to_client(
            &state,
            redirect_uri,
            &[("error", code), ("error_description", desc)],
            st,
        )
    };
    if p.response_type.as_deref() != Some("code") {
        return err("unsupported_response_type", "response_type must be code");
    }
    if p.code_challenge_method.as_deref() != Some("S256") {
        return err("invalid_request", "PKCE with S256 is required");
    }
    let Some(challenge) = p
        .code_challenge
        .as_deref()
        .filter(|c| token::is_valid_pkce_challenge(c))
    else {
        return err("invalid_request", "invalid code_challenge");
    };
    match p.resource.as_deref() {
        Some(r) if r.trim_end_matches('/') == state.config.resource => {}
        _ => {
            return err(
                "invalid_target",
                "resource must be this server's MCP endpoint",
            );
        }
    }
    if let Some(scope) = &p.scope
        && !scope.split_whitespace().all(|s| s == SCOPE)
    {
        return err("invalid_scope", "unsupported scope");
    }

    let req_id = state.pending.insert(PendingAuthorization {
        client_id: meta.client_id.clone(),
        client_name: meta.display_name(),
        redirect_uri: redirect_uri.to_owned(),
        code_challenge: challenge.to_owned(),
        state: p.state.clone(),
        resource: state.config.resource.clone(),
        scope: SCOPE.to_owned(),
    });
    Redirect::to(&format!("/authorize/consent?req={req_id}")).into_response()
}

#[derive(Deserialize)]
struct ConsentQuery {
    req: String,
}

async fn consent(
    State(state): State<Shared>,
    headers: HeaderMap,
    Query(q): Query<ConsentQuery>,
) -> Response {
    let Some(pending) = state.pending.get(&q.req) else {
        return web::error_page(
            StatusCode::BAD_REQUEST,
            "認可リクエストの期限が切れました。もう一度接続してください。",
        );
    };
    let next = format!("/authorize/consent?req={}", q.req);
    let Some(user) = web::current_user(&state, &headers) else {
        return web::login_page(&next);
    };
    web::consent_page(&user, &pending, &q.req)
}

#[derive(Deserialize)]
struct DecisionForm {
    req: String,
    decision: String,
}

async fn decision(
    State(state): State<Shared>,
    headers: HeaderMap,
    Form(f): Form<DecisionForm>,
) -> Response {
    let Some(user) = web::current_user(&state, &headers) else {
        return web::error_page(StatusCode::UNAUTHORIZED, "ログインしてください。");
    };
    let Some(p) = state.pending.take(&f.req) else {
        return web::error_page(
            StatusCode::BAD_REQUEST,
            "認可リクエストの期限が切れました。もう一度接続してください。",
        );
    };
    if f.decision != "approve" {
        return redirect_to_client(
            &state,
            &p.redirect_uri,
            &[
                ("error", "access_denied"),
                ("error_description", "the user denied access"),
            ],
            p.state.as_deref(),
        );
    }
    let code = state
        .store
        .create_grant(&user.id, &p.client_id, &p.client_name)
        .and_then(|grant| {
            state.store.create_auth_code(
                &grant,
                &p.redirect_uri,
                &p.code_challenge,
                &p.resource,
                &p.scope,
                CODE_TTL,
            )
        });
    match code {
        Ok(code) => {
            tracing::info!(user = %user.id, client = %p.client_id, "authorized client");
            redirect_to_client(
                &state,
                &p.redirect_uri,
                &[("code", &code)],
                p.state.as_deref(),
            )
        }
        Err(e) => {
            tracing::error!(error = %e, "creating grant");
            web::error_page(
                StatusCode::INTERNAL_SERVER_ERROR,
                "内部エラーが起きました。",
            )
        }
    }
}

// ---- Token endpoint ----

#[derive(Debug, Deserialize)]
pub struct TokenRequest {
    grant_type: String,
    code: Option<String>,
    redirect_uri: Option<String>,
    client_id: Option<String>,
    code_verifier: Option<String>,
    refresh_token: Option<String>,
    resource: Option<String>,
}

fn token_error(status: StatusCode, error: &str, desc: &str) -> Response {
    let mut resp = (
        status,
        Json(json!({ "error": error, "error_description": desc })),
    )
        .into_response();
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}

fn token_success(t: IssuedTokens) -> Response {
    let mut resp = Json(json!({
        "access_token": t.access_token,
        "token_type": "Bearer",
        "expires_in": ACCESS_TTL,
        "refresh_token": t.refresh_token,
        "scope": SCOPE,
    }))
    .into_response();
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}

async fn token_endpoint(
    State(state): State<Shared>,
    ClientIp(ip): ClientIp,
    Form(r): Form<TokenRequest>,
) -> Response {
    if !state.limiter.check(ip, "token", 30) {
        return token_error(
            StatusCode::TOO_MANY_REQUESTS,
            "slow_down",
            "too many requests",
        );
    }
    let bad = |d: &str| token_error(StatusCode::BAD_REQUEST, "invalid_request", d);
    let invalid_grant = |d: &str| token_error(StatusCode::BAD_REQUEST, "invalid_grant", d);
    let Some(client_id) = r.client_id.as_deref() else {
        return bad("client_id is required");
    };
    if let Some(res) = &r.resource
        && res.trim_end_matches('/') != state.config.resource
    {
        return token_error(
            StatusCode::BAD_REQUEST,
            "invalid_target",
            "unknown resource",
        );
    }

    match r.grant_type.as_str() {
        "authorization_code" => {
            let (Some(code), Some(verifier), Some(redirect_uri)) = (
                r.code.as_deref(),
                r.code_verifier.as_deref(),
                r.redirect_uri.as_deref(),
            ) else {
                return bad("code, code_verifier and redirect_uri are required");
            };
            let ac = match state.store.redeem_auth_code(code) {
                Ok(Ok(ac)) => ac,
                Ok(Err(RedeemError::Reused)) => {
                    tracing::warn!(client_id, "authorization code reused; grant revoked");
                    return invalid_grant("authorization code already used");
                }
                Ok(Err(RedeemError::Invalid)) => {
                    return invalid_grant("invalid authorization code");
                }
                Err(e) => return internal(e),
            };
            if ac.client_id != client_id || ac.redirect_uri != redirect_uri {
                return invalid_grant("client_id or redirect_uri mismatch");
            }
            if !token::pkce_s256_matches(verifier, &ac.code_challenge) {
                return invalid_grant("PKCE verification failed");
            }
            match state
                .store
                .issue_tokens(&ac.grant_id, ACCESS_TTL, REFRESH_TTL)
            {
                Ok(t) => token_success(t),
                Err(e) => internal(e),
            }
        }
        "refresh_token" => {
            let Some(refresh) = r.refresh_token.as_deref() else {
                return bad("refresh_token is required");
            };
            match state
                .store
                .rotate_refresh(refresh, client_id, ACCESS_TTL, REFRESH_TTL)
            {
                Ok(Ok((t, _))) => token_success(t),
                Ok(Err(RedeemError::Reused)) => {
                    tracing::warn!(client_id, "refresh token reused; grant revoked");
                    invalid_grant("refresh token already used")
                }
                Ok(Err(RedeemError::Invalid)) => invalid_grant("invalid refresh token"),
                Err(e) => internal(e),
            }
        }
        _ => token_error(
            StatusCode::BAD_REQUEST,
            "unsupported_grant_type",
            "unsupported grant_type",
        ),
    }
}

fn internal(e: anyhow::Error) -> Response {
    tracing::error!(error = %e, "token endpoint");
    token_error(
        StatusCode::INTERNAL_SERVER_ERROR,
        "server_error",
        "internal error",
    )
}
