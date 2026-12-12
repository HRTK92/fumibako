//! Shared parts of the integration tests. Requests go straight to the router.
//! Passkey ceremonies need a browser, so users and signed-in sessions are created directly.

#![allow(dead_code)]

pub mod fake_mail;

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
        state.auto_sync = false;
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

/// Alice has Gmail, iCloud and Outlook.com accounts; Bob has Gmail. All on one fake mail server.
pub struct MailFixture {
    pub t: TestApp,
    pub mail: fake_mail::FakeMail,
    pub token: String,
    pub bob_token: String,
    pub alice_cookie: String,
    pub bob_cookie: String,
    pub gmail: String,
    pub icloud: String,
    pub outlook: String,
    pub bob_gmail: String,
}

pub const GMAIL: &str = "alice@gmail.com";
pub const ICLOUD: &str = "alice@icloud.com";
pub const OUTLOOK: &str = "alice@outlook.com";
pub const BOB: &str = "bob@gmail.com";

/// A time `days` days ago (inside the default 12-month sync window).
pub fn days_ago(days: i64) -> i64 {
    fumibako::auth::token::now() - days * 86_400
}

impl MailFixture {
    pub fn new() -> Self {
        use fake_mail::Msg;
        use fumibako::mail::accounts::NewSecret;
        use fumibako::mail::provider::Provider;
        use secrecy::SecretString;

        let mail = fake_mail::FakeMail::default();
        {
            let mut w = mail.world();
            for e in [GMAIL, ICLOUD, OUTLOOK, BOB] {
                w.add_mailbox(e);
            }
            w.deliver(
                GMAIL,
                "INBOX",
                Msg::new(
                    "g-old",
                    "Tanaka <tanaka@example.jp>",
                    "古い連絡です。",
                    days_ago(9),
                ),
            );
            w.deliver(
                GMAIL,
                "INBOX",
                Msg::new(
                    "g-unread",
                    "Sato <sato@example.jp>",
                    "請求書を送ります。",
                    days_ago(7),
                )
                .unread(),
            );
            w.deliver(
                GMAIL,
                "INBOX",
                Msg::new(
                    "g-new",
                    "Tanaka <tanaka@example.jp>",
                    "来週の会議について。",
                    days_ago(1),
                )
                .message_id("g-new@example.jp"),
            );
            w.deliver(
                ICLOUD,
                "INBOX",
                Msg::new(
                    "i-old",
                    "Apple <news@apple.example>",
                    "News letter",
                    days_ago(8),
                ),
            );
            w.deliver(
                ICLOUD,
                "INBOX",
                Msg::new(
                    "i-unread",
                    "Mom <mom@example.jp>",
                    "週末に帰ってきますか",
                    days_ago(2),
                )
                .unread(),
            );
            w.deliver(
                OUTLOOK,
                "INBOX",
                Msg::new(
                    "o-unread",
                    "Boss <boss@corp.example>",
                    "Quarterly report draft",
                    days_ago(4),
                )
                .unread(),
            );
            // Alice wrote to Tanaka once, so Tanaka is a known correspondent.
            w.deliver(
                OUTLOOK,
                "Sent",
                Msg::new("Re: 打ち合わせ", OUTLOOK, "了解しました。", days_ago(5))
                    .to(&["Tanaka <tanaka@example.jp>"]),
            );
            w.deliver(
                BOB,
                "INBOX",
                Msg::new(
                    "bob-secret",
                    "Carol <carol@example.jp>",
                    "ボブだけの秘密の請求書",
                    days_ago(1),
                )
                .unread(),
            );
        }
        let t = TestApp::with(|state| {
            state.reader = Box::new(mail.clone());
            state.writer = Box::new(mail.clone());
        });
        let alice_cookie = t.user("alice", "Alice");
        let bob_cookie = t.user("bob", "Bob");
        let pw = || NewSecret::AppPassword(SecretString::from("abcdefghijklmnop"));
        let acc = t.state.accounts();
        let gmail = acc.save("alice", Provider::Gmail, GMAIL, &pw()).unwrap();
        let icloud = acc.save("alice", Provider::ICloud, ICLOUD, &pw()).unwrap();
        // Put an Outlook access token in the cache to avoid refreshing.
        let outlook = acc
            .save(
                "alice",
                Provider::Outlook,
                OUTLOOK,
                &NewSecret::OAuthRefresh(SecretString::from("rt")),
            )
            .unwrap();
        t.state.access_tokens.put(
            &outlook,
            SecretString::from("at-1"),
            std::time::Duration::from_secs(3600),
        );
        let bob_gmail = acc.save("bob", Provider::Gmail, BOB, &pw()).unwrap();
        let token = t.access_token("alice");
        let bob_token = t.access_token("bob");
        Self {
            t,
            mail,
            token,
            bob_token,
            alice_cookie,
            bob_cookie,
            gmail,
            icloud,
            outlook,
            bob_gmail,
        }
    }

    /// Syncs every account of both users.
    pub async fn sync_all(&self) {
        for (user, account) in self.t.state.store.all_mail_accounts().unwrap() {
            fumibako::sync::sync_account(&self.t.state, &user, &account)
                .await
                .unwrap();
        }
    }

    /// Calls a tool as Alice and returns its structured result, failing on a tool error.
    pub async fn ok(&self, name: &str, args: Value) -> Value {
        let r = self.t.call_tool(&self.token, name, args).await;
        assert_ne!(r["isError"], json!(true), "{r}");
        r["structuredContent"].clone()
    }

    /// Calls a tool with the given token and returns the error text, failing if it succeeded.
    pub async fn err_as(&self, token: &str, name: &str, args: Value) -> String {
        let r = self.t.call_tool(token, name, args).await;
        assert_eq!(r["isError"], json!(true), "{r}");
        r["content"][0]["text"].as_str().unwrap().to_owned()
    }

    pub async fn err(&self, name: &str, args: Value) -> String {
        self.err_as(&self.token, name, args).await
    }
}
