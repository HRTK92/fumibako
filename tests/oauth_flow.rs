//! From OAuth authorization to MCP tool calls, sending requests straight to the router.

mod common;

use axum::http::{HeaderMap, StatusCode, header};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use common::{CLIENT_ID, ISSUER, REDIRECT, TestApp};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use url::Url;

const VERIFIER: &str = "a-very-long-pkce-code-verifier-that-is-at-least-43-chars";

/// The shared `TestApp` plus the OAuth steps these tests use.
struct Harness {
    t: TestApp,
}

impl std::ops::Deref for Harness {
    type Target = TestApp;
    fn deref(&self) -> &TestApp {
        &self.t
    }
}

impl Harness {
    fn new() -> Self {
        Self { t: TestApp::new() }
    }

    fn user_with_session(&self, id: &str, name: &str) -> String {
        self.t.user(id, name)
    }

    async fn get(&self, uri: &str, cookie: Option<&str>) -> (StatusCode, HeaderMap, Vec<u8>) {
        let r = self.t.get(uri, cookie).await;
        (r.status, r.headers, r.body)
    }

    async fn post_form(
        &self,
        uri: &str,
        form: &[(&str, &str)],
        cookie: Option<&str>,
        origin: Option<&str>,
    ) -> (StatusCode, HeaderMap, Vec<u8>) {
        let r = self.t.post_form(uri, form, cookie, origin).await;
        (r.status, r.headers, r.body)
    }

    async fn mcp(&self, token: Option<&str>, body: Value) -> (StatusCode, HeaderMap, Vec<u8>) {
        let r = self.t.mcp(token, body).await;
        (r.status, r.headers, r.body)
    }

    /// Goes from the authorization request through consent and returns the authorization code.
    async fn authorize(&self, cookie: &str) -> String {
        let (status, headers, _) = self.get(&authorize_uri(&[]), None).await;
        assert_eq!(
            status,
            StatusCode::SEE_OTHER,
            "authorize should redirect to consent"
        );
        let consent = location(&headers);
        assert!(consent.starts_with("/authorize/consent?req="));
        let req = consent.split_once("req=").unwrap().1.to_owned();

        let (status, _, body) = self.get(&consent, Some(cookie)).await;
        assert_eq!(status, StatusCode::OK);
        assert!(String::from_utf8_lossy(&body).contains("許可する"));

        let (status, headers, _) = self
            .post_form(
                "/authorize/decision",
                &[("req", &req), ("decision", "approve")],
                Some(cookie),
                Some(ISSUER),
            )
            .await;
        assert_eq!(status, StatusCode::SEE_OTHER);
        let back = Url::parse(&location(&headers)).unwrap();
        assert!(back.as_str().starts_with(REDIRECT));
        let q: std::collections::HashMap<_, _> = back.query_pairs().into_owned().collect();
        assert_eq!(q.get("state").map(String::as_str), Some("xyz"));
        assert_eq!(q.get("iss").map(String::as_str), Some(ISSUER));
        q["code"].clone()
    }

    async fn exchange(&self, code: &str, verifier: &str) -> (StatusCode, Value) {
        let (status, headers, body) = self
            .post_form(
                "/token",
                &[
                    ("grant_type", "authorization_code"),
                    ("code", code),
                    ("redirect_uri", REDIRECT),
                    ("client_id", CLIENT_ID),
                    ("code_verifier", verifier),
                    ("resource", &format!("{ISSUER}/mcp")),
                ],
                None,
                None,
            )
            .await;
        assert_eq!(headers.get(header::CACHE_CONTROL).unwrap(), "no-store");
        (status, serde_json::from_slice(&body).unwrap())
    }

    async fn refresh(&self, refresh: &str) -> (StatusCode, Value) {
        let (status, _, body) = self
            .post_form(
                "/token",
                &[
                    ("grant_type", "refresh_token"),
                    ("refresh_token", refresh),
                    ("client_id", CLIENT_ID),
                ],
                None,
                None,
            )
            .await;
        (status, serde_json::from_slice(&body).unwrap())
    }

    async fn whoami(&self, token: &str) -> (StatusCode, String) {
        let (status, _, body) = self
            .mcp(
                Some(token),
                json!({"jsonrpc": "2.0", "id": 2, "method": "tools/call",
                       "params": {"name": "whoami", "arguments": {}}}),
            )
            .await;
        (status, String::from_utf8_lossy(&body).into_owned())
    }
}

fn challenge() -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(VERIFIER.as_bytes()))
}

fn authorize_uri(overrides: &[(&str, &str)]) -> String {
    let resource = format!("{ISSUER}/mcp");
    let challenge = challenge();
    let mut params: Vec<(&str, &str)> = vec![
        ("response_type", "code"),
        ("client_id", CLIENT_ID),
        ("redirect_uri", REDIRECT),
        ("code_challenge", &challenge),
        ("code_challenge_method", "S256"),
        ("state", "xyz"),
        ("scope", "mail"),
        ("resource", &resource),
    ];
    for (k, v) in overrides {
        params.retain(|(pk, _)| pk != k);
        if !v.is_empty() {
            params.push((k, v));
        }
    }
    let q = url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(params)
        .finish();
    format!("/authorize?{q}")
}

fn location(h: &axum::http::HeaderMap) -> String {
    h.get(header::LOCATION)
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned()
}

#[tokio::test]
async fn discovery_metadata() {
    let h = Harness::new();
    let (status, _, body) = h
        .get("/.well-known/oauth-protected-resource/mcp", None)
        .await;
    assert_eq!(status, StatusCode::OK);
    let v: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(v["resource"], format!("{ISSUER}/mcp"));
    assert_eq!(v["authorization_servers"][0], ISSUER);

    let (_, _, body) = h.get("/.well-known/oauth-authorization-server", None).await;
    let v: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(v["issuer"], ISSUER);
    assert_eq!(v["client_id_metadata_document_supported"], true);
    assert_eq!(v["code_challenge_methods_supported"], json!(["S256"]));
    assert_eq!(v["authorization_response_iss_parameter_supported"], true);
    assert!(
        v.get("registration_endpoint").is_none(),
        "DCR must not be offered"
    );
}

#[tokio::test]
async fn unauthenticated_mcp_gets_401_with_resource_metadata() {
    let h = Harness::new();
    let ping = json!({"jsonrpc": "2.0", "id": 1, "method": "ping"});
    for token in [None, Some("bogus")] {
        let (status, headers, _) = h.mcp(token, ping.clone()).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        let www = headers
            .get(header::WWW_AUTHENTICATE)
            .unwrap()
            .to_str()
            .unwrap();
        assert!(www.contains(&format!(
            "resource_metadata=\"{ISSUER}/.well-known/oauth-protected-resource/mcp\""
        )));
        assert_eq!(www.contains("invalid_token"), token.is_some());
    }
}

#[tokio::test]
async fn full_flow_with_refresh_rotation() {
    let h = Harness::new();
    let cookie = h.user_with_session("11111111-1111-4111-8111-111111111111", "花子");
    let code = h.authorize(&cookie).await;

    let (status, tokens) = h.exchange(&code, VERIFIER).await;
    assert_eq!(status, StatusCode::OK, "{tokens}");
    assert_eq!(tokens["token_type"], "Bearer");
    let access = tokens["access_token"].as_str().unwrap().to_owned();
    let refresh1 = tokens["refresh_token"].as_str().unwrap().to_owned();

    let (status, body) = h.whoami(&access).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(body.contains("花子"), "{body}");

    // An authorization code is single-use. A second use revokes the grant.
    let (status, err) = h.exchange(&code, VERIFIER).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(err["error"], "invalid_grant");
    let (status, _) = h.whoami(&access).await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "code reuse must revoke the grant"
    );

    // With a new grant, check refresh token rotation and reuse detection.
    let code = h.authorize(&cookie).await;
    let (_, tokens) = h.exchange(&code, VERIFIER).await;
    let refresh1_new = tokens["refresh_token"].as_str().unwrap().to_owned();
    assert_ne!(refresh1, refresh1_new);
    let (status, rotated) = h.refresh(&refresh1_new).await;
    assert_eq!(status, StatusCode::OK, "{rotated}");
    let access2 = rotated["access_token"].as_str().unwrap().to_owned();
    let refresh2 = rotated["refresh_token"].as_str().unwrap().to_owned();
    assert_ne!(refresh2, refresh1_new);
    assert_eq!(h.whoami(&access2).await.0, StatusCode::OK);

    let (status, err) = h.refresh(&refresh1_new).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(err["error"], "invalid_grant");
    assert_eq!(h.whoami(&access2).await.0, StatusCode::UNAUTHORIZED);
    assert_eq!(h.refresh(&refresh2).await.0, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn wrong_pkce_verifier_is_rejected() {
    let h = Harness::new();
    let cookie = h.user_with_session("22222222-2222-4222-8222-222222222222", "太郎");
    let code = h.authorize(&cookie).await;
    let (status, err) = h
        .exchange(&code, "another-pkce-code-verifier-of-sufficient-length-xx")
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(err["error"], "invalid_grant");
}

#[tokio::test]
async fn tokens_are_bound_to_their_user() {
    let h = Harness::new();
    let a = h.user_with_session("33333333-3333-4333-8333-333333333333", "Alice");
    let b = h.user_with_session("44444444-4444-4444-8444-444444444444", "Bob");
    let (_, ta) = h.exchange(&h.authorize(&a).await, VERIFIER).await;
    let (_, tb) = h.exchange(&h.authorize(&b).await, VERIFIER).await;
    let (_, body_a) = h.whoami(ta["access_token"].as_str().unwrap()).await;
    let (_, body_b) = h.whoami(tb["access_token"].as_str().unwrap()).await;
    assert!(body_a.contains("Alice") && !body_a.contains("Bob"));
    assert!(body_b.contains("Bob") && !body_b.contains("Alice"));
}

#[tokio::test]
async fn authorize_rejects_bad_requests() {
    let h = Harness::new();

    // Never redirect to unknown clients or unregistered redirect URIs.
    for overrides in [
        vec![("client_id", "https://evil.example/meta.json")],
        vec![("client_id", "https://claude.ai/unknown.json")],
        vec![("redirect_uri", "https://evil.example/cb")],
        vec![("client_id", "")],
    ] {
        let (status, headers, _) = h.get(&authorize_uri(&overrides), None).await;
        assert!(
            status.is_client_error() || status.is_server_error(),
            "{overrides:?}"
        );
        assert!(headers.get(header::LOCATION).is_none(), "{overrides:?}");
    }

    // Once the redirect URI is trusted, errors go back to the client.
    for (overrides, expected) in [
        (
            vec![("resource", "https://other.example/mcp")],
            "invalid_target",
        ),
        (vec![("resource", "")], "invalid_target"),
        (vec![("code_challenge_method", "plain")], "invalid_request"),
        (vec![("code_challenge", "")], "invalid_request"),
        (
            vec![("response_type", "token")],
            "unsupported_response_type",
        ),
        (vec![("scope", "admin")], "invalid_scope"),
    ] {
        let (status, headers, _) = h.get(&authorize_uri(&overrides), None).await;
        assert_eq!(status, StatusCode::SEE_OTHER, "{overrides:?}");
        let url = Url::parse(&location(&headers)).unwrap();
        let q: std::collections::HashMap<_, _> = url.query_pairs().into_owned().collect();
        assert_eq!(q["error"], expected, "{overrides:?}");
        assert_eq!(q["iss"], ISSUER);
    }
}

#[tokio::test]
async fn consent_requires_login_and_same_origin() {
    let h = Harness::new();
    let (_, headers, _) = h.get(&authorize_uri(&[]), None).await;
    let consent = location(&headers);
    let req = consent.split_once("req=").unwrap().1.to_owned();

    // Not signed in: the passkey login page
    let (status, _, body) = h.get(&consent, None).await;
    assert_eq!(status, StatusCode::OK);
    assert!(String::from_utf8_lossy(&body).contains("パスキーでログイン"));

    let cookie = h.user_with_session("55555555-5555-4555-8555-555555555555", "X");
    // POSTs from another origin are rejected (CSRF)
    for origin in [Some("https://evil.example"), None] {
        let (status, _, _) = h
            .post_form(
                "/authorize/decision",
                &[("req", &req), ("decision", "approve")],
                Some(&cookie),
                origin,
            )
            .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{origin:?}");
    }
    // Denying returns access_denied to the client
    let (status, headers, _) = h
        .post_form(
            "/authorize/decision",
            &[("req", &req), ("decision", "deny")],
            Some(&cookie),
            Some(ISSUER),
        )
        .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert!(location(&headers).contains("error=access_denied"));
}

#[tokio::test]
async fn revoked_client_loses_access() {
    let h = Harness::new();
    let user = "66666666-6666-4666-8666-666666666666";
    let cookie = h.user_with_session(user, "Y");
    let (_, t) = h.exchange(&h.authorize(&cookie).await, VERIFIER).await;
    let access = t["access_token"].as_str().unwrap();
    assert_eq!(h.whoami(access).await.0, StatusCode::OK);

    let grant = h.state.store.list_grants(user).unwrap()[0].id.clone();
    let (status, _, _) = h
        .post_form(
            "/account/grants/revoke",
            &[("id", &grant)],
            Some(&cookie),
            Some(ISSUER),
        )
        .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert_eq!(h.whoami(access).await.0, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn pages_send_security_headers() {
    let h = Harness::new();
    let (status, headers, _) = h.get("/", None).await;
    assert_eq!(status, StatusCode::OK);
    let csp = headers
        .get(header::CONTENT_SECURITY_POLICY)
        .unwrap()
        .to_str()
        .unwrap();
    assert!(csp.contains("script-src 'self'") && csp.contains("frame-ancestors 'none'"));
    assert!(headers.get(header::STRICT_TRANSPORT_SECURITY).is_some());
    let (status, _, _) = h.get("/invite/not-a-real-token", None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn mcp_ip_allowlist() {
    use axum::body::Body;
    use axum::extract::ConnectInfo;
    use axum::http::Request;
    use std::net::SocketAddr;

    let t = TestApp::with(|s| {
        s.config.mcp_allowed_ips = vec!["160.79.104.0/23".parse().unwrap()];
    });
    t.user("alice", "Alice");
    let token = t.access_token("alice");
    let call = |from: &str| {
        let mut req = Request::post("/mcp")
            .header(header::HOST, common::HOST)
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::ACCEPT, "application/json, text/event-stream")
            .header("mcp-protocol-version", "2025-06-18")
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .body(Body::from(
                json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}).to_string(),
            ))
            .unwrap();
        req.extensions_mut()
            .insert(ConnectInfo(from.parse::<SocketAddr>().unwrap()));
        req
    };
    assert_eq!(
        t.send(call("160.79.105.9:5000")).await.status,
        StatusCode::OK
    );
    assert_eq!(
        t.send(call("203.0.113.5:5000")).await.status,
        StatusCode::FORBIDDEN
    );
    // Web pages are not limited
    let mut req = Request::get("/login")
        .header(header::HOST, common::HOST)
        .body(Body::empty())
        .unwrap();
    req.extensions_mut().insert(ConnectInfo(
        "203.0.113.5:5000".parse::<SocketAddr>().unwrap(),
    ));
    assert_eq!(t.send(req).await.status, StatusCode::OK);
}
