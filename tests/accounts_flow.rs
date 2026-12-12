//! メールアカウントの追加・一覧・削除と、Outlook.com の連携を確かめる。
//! IMAP の確認は偽物に差し替え、Microsoft のトークンエンドポイントは手元の偽サーバーで代わりにする。

use std::sync::{Arc, Mutex};

use axum::Router;
use axum::body::Body;
use axum::extract::Form;
use axum::http::{Request, StatusCode, header};
use axum::routing::post;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use fumibako::accounts::AccountVerifier;
use fumibako::cimd::StaticMetadataSource;
use fumibako::config::Config;
use fumibako::crypto::MasterKey;
use fumibako::mail::{Credentials, Secret};
use fumibako::outlook::OutlookOAuth;
use fumibako::provider::Provider;
use fumibako::server::{AppState, router};
use fumibako::store::Store;
use futures::future::BoxFuture;
use http_body_util::BodyExt;
use secrecy::ExposeSecret;
use serde_json::{Value, json};
use std::collections::HashMap;
use tower::ServiceExt;

const ISSUER: &str = "https://mail.example.com";
const GOOD_PASSWORD: &str = "abcd efgh ijkl mnop";

/// 決まったアプリパスワードと、決まったアクセストークンだけを通す。
struct FakeVerifier;

impl AccountVerifier for FakeVerifier {
    fn verify<'a>(
        &'a self,
        _p: Provider,
        creds: &'a Credentials,
    ) -> BoxFuture<'a, anyhow::Result<()>> {
        Box::pin(async move {
            match &creds.secret {
                Secret::AppPassword(p) if p.expose_secret() == "abcdefghijklmnop" => Ok(()),
                Secret::AccessToken(t) if t.expose_secret().starts_with("at-") => Ok(()),
                _ => anyhow::bail!("login failed"),
            }
        })
    }
}

/// Microsoft のトークンエンドポイントの偽物。受け取ったフォームを記録する。
#[derive(Clone, Default)]
struct FakeMicrosoft {
    seen: Arc<Mutex<Vec<HashMap<String, String>>>>,
}

fn id_token(email: &str) -> String {
    let payload = URL_SAFE_NO_PAD.encode(json!({ "email": email }).to_string());
    format!("e30.{payload}.sig")
}

async fn spawn_fake_microsoft(fake: FakeMicrosoft) -> String {
    let app = Router::new().route(
        "/token",
        post(move |Form(f): Form<HashMap<String, String>>| {
            let fake = fake.clone();
            async move {
                fake.seen.lock().unwrap().push(f.clone());
                let (status, body) = match f.get("grant_type").map(String::as_str) {
                    Some("authorization_code") if f.get("code").map(String::as_str) == Some("good-code") => (
                        StatusCode::OK,
                        json!({"access_token": "at-1", "refresh_token": "rt-1", "expires_in": 3600,
                               "id_token": id_token("Someone@Outlook.com")}),
                    ),
                    Some("refresh_token") if f.get("refresh_token").map(String::as_str) == Some("rt-1") => (
                        StatusCode::OK,
                        json!({"access_token": "at-2", "refresh_token": "rt-2", "expires_in": 3600}),
                    ),
                    _ => (
                        StatusCode::BAD_REQUEST,
                        json!({"error": "invalid_grant", "error_description": "bad"}),
                    ),
                };
                (status, axum::Json(body))
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    format!("http://{addr}")
}

struct Harness {
    app: Router,
    state: Arc<AppState>,
}

impl Harness {
    async fn new(fake_ms: Option<FakeMicrosoft>) -> Self {
        let config =
            Config::new(&ISSUER.parse().unwrap(), false, vec!["claude.ai".into()]).unwrap();
        let mut state = AppState::new(
            config,
            Store::open_in_memory().unwrap(),
            MasterKey::from_slice(&[9u8; 32]).unwrap(),
            Box::new(StaticMetadataSource(vec![])),
        )
        .unwrap();
        state.verifier = Box::new(FakeVerifier);
        if let Some(fake) = fake_ms {
            let base = spawn_fake_microsoft(fake).await;
            state.outlook = Some(
                OutlookOAuth::with_endpoints(
                    "ms-client".into(),
                    None,
                    format!("{base}/authorize").parse().unwrap(),
                    format!("{base}/token").parse().unwrap(),
                    format!("{ISSUER}/accounts/outlook/callback"),
                )
                .unwrap(),
            );
        }
        let state = Arc::new(state);
        Self {
            app: router(state.clone()),
            state,
        }
    }

    fn user(&self, id: &str, name: &str) -> String {
        let (_, wrapped) = self.state.master.new_data_key(id).unwrap();
        self.state.store.create_user(id, name, &wrapped).unwrap();
        let tok = self.state.store.create_session(id, 3600).unwrap();
        format!("__Host-fumibako={tok}")
    }

    async fn send(&self, req: Request<Body>) -> (StatusCode, axum::http::HeaderMap, String) {
        let resp = self.app.clone().oneshot(req).await.unwrap();
        let status = resp.status();
        let headers = resp.headers().clone();
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        (status, headers, String::from_utf8_lossy(&body).into_owned())
    }

    async fn post(
        &self,
        uri: &str,
        form: &[(&str, &str)],
        cookie: &str,
    ) -> (StatusCode, axum::http::HeaderMap, String) {
        let body = url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs(form)
            .finish();
        self.send(
            Request::post(uri)
                .header(header::HOST, "mail.example.com")
                .header(header::ORIGIN, ISSUER)
                .header(header::COOKIE, cookie)
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(body))
                .unwrap(),
        )
        .await
    }

    async fn get(&self, uri: &str, cookie: &str) -> (StatusCode, axum::http::HeaderMap, String) {
        self.send(
            Request::get(uri)
                .header(header::HOST, "mail.example.com")
                .header(header::COOKIE, cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
    }

    /// OAuth を経ずにアクセストークンを作り、MCP の list_accounts を呼ぶ。
    async fn list_accounts(&self, user_id: &str) -> Value {
        let grant = self.state.store.create_grant(user_id, "cid", "C").unwrap();
        let t = self.state.store.issue_tokens(&grant, 60, 600).unwrap();
        let (status, _, body) = self
            .send(
                Request::post("/mcp")
                    .header(header::HOST, "mail.example.com")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::ACCEPT, "application/json, text/event-stream")
                    .header("mcp-protocol-version", "2025-06-18")
                    .header(header::AUTHORIZATION, format!("Bearer {}", t.access_token))
                    .body(Body::from(
                        json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                               "params": {"name": "list_accounts", "arguments": {}}})
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let v: Value = serde_json::from_str(&body).unwrap();
        v["result"]["structuredContent"].clone()
    }
}

#[tokio::test]
async fn add_list_and_delete_app_password_account() {
    let h = Harness::new(None).await;
    let alice = "11111111-1111-4111-8111-111111111111";
    let bob = "22222222-2222-4222-8222-222222222222";
    let ca = h.user(alice, "Alice");
    let cb = h.user(bob, "Bob");

    // 誤ったパスワードは保存しない
    let (status, _, body) = h
        .post(
            "/accounts/add",
            &[
                ("provider", "gmail"),
                ("email", "alice@gmail.com"),
                ("app_password", "wrongpassword"),
            ],
            &ca,
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(body.contains("ログインできませんでした"));
    assert!(h.state.store.list_mail_accounts(alice).unwrap().is_empty());

    // Outlook はアプリパスワードでは追加できない
    let (status, _, _) = h
        .post(
            "/accounts/add",
            &[
                ("provider", "outlook"),
                ("email", "a@outlook.com"),
                ("app_password", GOOD_PASSWORD),
            ],
            &ca,
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    let (status, _, _) = h
        .post(
            "/accounts/add",
            &[
                ("provider", "gmail"),
                ("email", " Alice@Gmail.com "),
                ("app_password", GOOD_PASSWORD),
            ],
            &ca,
        )
        .await;
    assert_eq!(status, StatusCode::SEE_OTHER);

    let listed = h.list_accounts(alice).await;
    let accounts = listed["accounts"].as_array().unwrap();
    assert_eq!(accounts.len(), 1);
    assert_eq!(accounts[0]["service"], "gmail");
    assert_eq!(accounts[0]["email"], "alice@gmail.com");
    let id = accounts[0]["id"].as_str().unwrap().to_owned();
    assert!(
        !listed.to_string().contains("abcdefghijklmnop"),
        "secrets must not leak"
    );

    // 他の利用者からは見えず、消せない
    assert_eq!(h.list_accounts(bob).await["accounts"], json!([]));
    let (status, _, _) = h.post("/accounts/delete", &[("id", &id)], &cb).await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert_eq!(h.state.store.list_mail_accounts(alice).unwrap().len(), 1);

    // アカウント画面に出る
    let (_, _, page) = h.get("/", &ca).await;
    assert!(page.contains("alice@gmail.com") && page.contains("Gmail"));
    assert!(
        !page.contains("Outlook.com を接続"),
        "Outlook button hidden when not configured"
    );

    let (_, _, _) = h.post("/accounts/delete", &[("id", &id)], &ca).await;
    assert!(h.state.store.list_mail_accounts(alice).unwrap().is_empty());
}

#[tokio::test]
async fn outlook_oauth_connects_and_refreshes() {
    let fake = FakeMicrosoft::default();
    let h = Harness::new(Some(fake.clone())).await;
    let user = "33333333-3333-4333-8333-333333333333";
    let cookie = h.user(user, "Carol");

    let (_, _, page) = h.get("/", &cookie).await;
    assert!(page.contains("Outlook.com を接続"));

    let (status, headers, _) = h.post("/accounts/outlook/start", &[], &cookie).await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    let location = url::Url::parse(headers[header::LOCATION].to_str().unwrap()).unwrap();
    let q: HashMap<_, _> = location.query_pairs().into_owned().collect();
    assert_eq!(q["client_id"], "ms-client");
    assert_eq!(q["code_challenge_method"], "S256");
    let st = q["state"].clone();

    // 別の利用者のセッションでは完了できない
    let other = h.user("44444444-4444-4444-8444-444444444444", "Mallory");
    let (status, _, _) = h
        .get(
            &format!("/accounts/outlook/callback?code=good-code&state={st}"),
            &other,
        )
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    // state は1回限りなので、やり直す
    let (_, headers, _) = h.post("/accounts/outlook/start", &[], &cookie).await;
    let location = url::Url::parse(headers[header::LOCATION].to_str().unwrap()).unwrap();
    let q: HashMap<_, _> = location.query_pairs().into_owned().collect();
    let st = q["state"].clone();

    let (status, headers, body) = h
        .get(
            &format!("/accounts/outlook/callback?code=good-code&state={st}"),
            &cookie,
        )
        .await;
    assert_eq!(status, StatusCode::SEE_OTHER, "{body}");
    assert_eq!(headers[header::LOCATION], "/");

    // PKCE の verifier が Microsoft へ渡っている
    {
        let seen = fake.seen.lock().unwrap();
        let exchange = seen
            .iter()
            .find(|f| f["grant_type"] == "authorization_code")
            .unwrap();
        assert!(fumibako::token::pkce_s256_matches(
            &exchange["code_verifier"],
            &q["code_challenge"]
        ));
        assert_eq!(
            exchange["redirect_uri"],
            format!("{ISSUER}/accounts/outlook/callback")
        );
    }

    let accounts = h.state.store.list_mail_accounts(user).unwrap();
    assert_eq!(accounts.len(), 1);
    assert_eq!(accounts[0].provider, "outlook");
    assert_eq!(accounts[0].email, "someone@outlook.com");
    let id = accounts[0].id.clone();

    // 直後はキャッシュしたアクセストークンを使う
    let (_, creds) = h.state.accounts().credentials(user, &id).await.unwrap();
    assert!(matches!(&creds.secret, Secret::AccessToken(t) if t.expose_secret() == "at-1"));

    // キャッシュが切れたらリフレッシュし、新しいリフレッシュトークンを保存し直す
    h.state.access_tokens.remove(&id);
    let (_, creds) = h.state.accounts().credentials(user, &id).await.unwrap();
    assert!(matches!(&creds.secret, Secret::AccessToken(t) if t.expose_secret() == "at-2"));
    assert_eq!(creds.username, "someone@outlook.com");

    // 保存し直した rt-2 は偽サーバーでは失効扱い → 再接続が必要と記録される
    h.state.access_tokens.remove(&id);
    let err = h.state.accounts().credentials(user, &id).await.unwrap_err();
    assert!(err.to_string().contains("再接続"), "{err}");
    let refreshes: Vec<String> = fake
        .seen
        .lock()
        .unwrap()
        .iter()
        .filter(|f| f["grant_type"] == "refresh_token")
        .map(|f| f["refresh_token"].clone())
        .collect();
    assert_eq!(refreshes, ["rt-1", "rt-2"]);
    let row = h.state.store.mail_account(user, &id).unwrap().unwrap();
    assert!(row.last_error.unwrap().contains("再接続"));
    let listed = h.list_accounts(user).await;
    assert!(
        listed["accounts"][0]["problem"]
            .as_str()
            .unwrap()
            .contains("再接続")
    );
}

#[tokio::test]
async fn outlook_callback_rejects_bad_state_and_denial() {
    let h = Harness::new(Some(FakeMicrosoft::default())).await;
    let cookie = h.user("55555555-5555-4555-8555-555555555555", "Dan");
    let (status, _, _) = h
        .get(
            "/accounts/outlook/callback?code=good-code&state=forged",
            &cookie,
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    let (_, headers, _) = h.post("/accounts/outlook/start", &[], &cookie).await;
    let location = url::Url::parse(headers[header::LOCATION].to_str().unwrap()).unwrap();
    let st = location
        .query_pairs()
        .find(|(k, _)| k == "state")
        .unwrap()
        .1
        .into_owned();
    let (status, _, body) = h
        .get(
            &format!("/accounts/outlook/callback?error=access_denied&state={st}"),
            &cookie,
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(body.contains("許可が得られませんでした"));
    assert!(
        h.state
            .store
            .list_mail_accounts("55555555-5555-4555-8555-555555555555")
            .unwrap()
            .is_empty()
    );
}
