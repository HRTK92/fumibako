//! Shared parts of the integration tests. Requests go straight to the router.
//! Passkey ceremonies need a browser, so users and signed-in sessions are created directly.

#![allow(dead_code)]

use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::http::{HeaderMap, Request, StatusCode, header};
use fumibako::auth::cimd::{ClientMetadata, StaticMetadataSource};
use fumibako::config::Config;
use fumibako::crypto::MasterKey;
use fumibako::server::{AppState, router};
use fumibako::store::Store;
use http_body_util::BodyExt;
use serde_json::{Value, json};
use tower::ServiceExt;

pub const ISSUER: &str = "https://mail.example.com";
pub const HOST: &str = "mail.example.com";
pub const CLIENT_ID: &str = "https://claude.ai/oauth/client-metadata.json";
pub const REDIRECT: &str = "https://claude.ai/api/mcp/auth_callback";

pub struct Resp {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub body: Vec<u8>,
}

impl Resp {
    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }

    pub fn json(&self) -> Value {
        serde_json::from_slice(&self.body)
            .unwrap_or_else(|e| panic!("not JSON ({e}): {}", self.text()))
    }

    pub fn location(&self) -> String {
        self.headers
            .get(header::LOCATION)
            .expect("Location header")
            .to_str()
            .unwrap()
            .to_owned()
    }
}

pub struct TestApp {
    pub app: Router,
    pub state: Arc<AppState>,
}

impl TestApp {
    pub fn new() -> Self {
        Self::with(|_| {})
    }

    /// Allows replacing parts of the state after it is built, before it is wrapped in `Arc`.
    pub fn with(configure: impl FnOnce(&mut AppState)) -> Self {
        let config =
            Config::new(&ISSUER.parse().unwrap(), false, vec!["claude.ai".into()]).unwrap();
        let cimd = StaticMetadataSource(vec![ClientMetadata {
            client_id: CLIENT_ID.into(),
            client_name: Some("Claude".into()),
            redirect_uris: vec![REDIRECT.into()],
            token_endpoint_auth_method: Some("none".into()),
        }]);
        let mut state = AppState::new(
            config,
            Store::open_in_memory().unwrap(),
            MasterKey::from_slice(&[1u8; 32]).unwrap(),
            Box::new(cimd),
        )
        .unwrap();
        configure(&mut state);
        let state = Arc::new(state);
        Self {
            app: router(state.clone()),
            state,
        }
    }

    /// Creates a user (with a real data key) and returns a signed-in session cookie.
    pub fn user(&self, id: &str, name: &str) -> String {
        let (_, wrapped) = self.state.master.new_data_key(id).unwrap();
        self.state.store.create_user(id, name, &wrapped).unwrap();
        let tok = self.state.store.create_session(id, 3600).unwrap();
        format!("__Host-fumibako={tok}")
    }

    /// Issues an access token for the user without going through OAuth.
    pub fn access_token(&self, user_id: &str) -> String {
        let grant = self
            .state
            .store
            .create_grant(user_id, CLIENT_ID, "Claude")
            .unwrap();
        self.state
            .store
            .issue_tokens(&grant, 600, 3600)
            .unwrap()
            .access_token
    }

    pub async fn send(&self, req: Request<Body>) -> Resp {
        let resp = self.app.clone().oneshot(req).await.unwrap();
        let status = resp.status();
        let headers = resp.headers().clone();
        let body = resp
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec();
        Resp {
            status,
            headers,
            body,
        }
    }

    pub async fn get(&self, uri: &str, cookie: Option<&str>) -> Resp {
        let mut b = Request::get(uri).header(header::HOST, HOST);
        if let Some(c) = cookie {
            b = b.header(header::COOKIE, c);
        }
        self.send(b.body(Body::empty()).unwrap()).await
    }

    pub async fn post_form(
        &self,
        uri: &str,
        form: &[(&str, &str)],
        cookie: Option<&str>,
        origin: Option<&str>,
    ) -> Resp {
        let body = url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs(form)
            .finish();
        let mut b = Request::post(uri)
            .header(header::HOST, HOST)
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded");
        if let Some(c) = cookie {
            b = b.header(header::COOKIE, c);
        }
        if let Some(o) = origin {
            b = b.header(header::ORIGIN, o);
        }
        self.send(b.body(Body::from(body)).unwrap()).await
    }

    /// A form POST from the browser (same origin).
    pub async fn browser_post(&self, uri: &str, form: &[(&str, &str)], cookie: &str) -> Resp {
        self.post_form(uri, form, Some(cookie), Some(ISSUER)).await
    }

    pub async fn mcp(&self, token: Option<&str>, body: Value) -> Resp {
        let mut b = Request::post("/mcp")
            .header(header::HOST, HOST)
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::ACCEPT, "application/json, text/event-stream")
            .header("mcp-protocol-version", "2025-06-18");
        if let Some(t) = token {
            b = b.header(header::AUTHORIZATION, format!("Bearer {t}"));
        }
        self.send(b.body(Body::from(body.to_string())).unwrap())
            .await
    }

    /// Calls a tool and returns the JSON-RPC result.
    pub async fn call_tool(&self, token: &str, name: &str, arguments: Value) -> Value {
        let r = self
            .mcp(
                Some(token),
                json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                       "params": {"name": name, "arguments": arguments}}),
            )
            .await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.text());
        let v = r.json();
        assert!(v.get("error").is_none(), "JSON-RPC error: {v}");
        v["result"].clone()
    }
}
