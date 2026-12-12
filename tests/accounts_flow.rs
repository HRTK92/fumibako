//! Adding, listing and deleting mail accounts, and connecting Outlook.com.
//! The IMAP check is faked and Microsoft's token endpoint is replaced by a local fake server.

mod common;

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::extract::Form;
use axum::http::{HeaderMap, StatusCode, header};
use axum::routing::post;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use common::{ISSUER, TestApp};
use fumibako::mail::accounts::AccountVerifier;
use fumibako::mail::outlook::OutlookOAuth;
use fumibako::mail::provider::Provider;
use fumibako::mail::{Credentials, Secret};
use futures::future::BoxFuture;
use secrecy::ExposeSecret;
use serde_json::{Value, json};

const GOOD_PASSWORD: &str = "abcd efgh ijkl mnop";

/// Accepts only a fixed app password and access tokens starting with "at-".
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

/// A fake Microsoft token endpoint. Records the forms it receives.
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
    t: TestApp,
}

impl std::ops::Deref for Harness {
    type Target = TestApp;
    fn deref(&self) -> &TestApp {
        &self.t
    }
}

impl Harness {
    async fn new(fake_ms: Option<FakeMicrosoft>) -> Self {
        let base = match fake_ms {
            Some(fake) => Some(spawn_fake_microsoft(fake).await),
            None => None,
        };
        let t = TestApp::with(|state| {
            state.verifier = Box::new(FakeVerifier);
            if let Some(base) = base {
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
        });
        Self { t }
    }

    async fn post(
        &self,
        uri: &str,
        form: &[(&str, &str)],
        cookie: &str,
    ) -> (StatusCode, HeaderMap, String) {
        let r = self.t.browser_post(uri, form, cookie).await;
        (r.status, r.headers.clone(), r.text())
    }

    async fn get(&self, uri: &str, cookie: &str) -> (StatusCode, HeaderMap, String) {
        let r = self.t.get(uri, Some(cookie)).await;
        (r.status, r.headers.clone(), r.text())
    }

    /// Issues an access token without going through OAuth and calls the MCP list_accounts.
    async fn list_accounts(&self, user_id: &str) -> Value {
        let token = self.t.access_token(user_id);
        self.t.call_tool(&token, "list_accounts", json!({})).await["structuredContent"].clone()
    }
}

#[tokio::test]
async fn add_list_and_delete_app_password_account() {
    let h = Harness::new(None).await;
    let alice = "11111111-1111-4111-8111-111111111111";
    let bob = "22222222-2222-4222-8222-222222222222";
    let ca = h.user(alice, "Alice");
    let cb = h.user(bob, "Bob");

    // A wrong password is not saved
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

    // Outlook can't be added with an app password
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
    assert!(accounts[0].get("id").is_none());
    let id = h.state.store.list_mail_accounts(alice).unwrap()[0]
        .id
        .clone();
    assert!(
        !listed.to_string().contains("abcdefghijklmnop"),
        "secrets must not leak"
    );

    // Invisible to other users, and they can't delete it
    assert_eq!(h.list_accounts(bob).await["accounts"], json!([]));
    let (status, _, _) = h.post("/accounts/delete", &[("id", &id)], &cb).await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert_eq!(h.state.store.list_mail_accounts(alice).unwrap().len(), 1);

    // Shown on the account page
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

    // Can't be completed from another user's session
    let other = h.user("44444444-4444-4444-8444-444444444444", "Mallory");
    let (status, _, _) = h
        .get(
            &format!("/accounts/outlook/callback?code=good-code&state={st}"),
            &other,
        )
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    // state is single-use, so start over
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

    // The PKCE verifier reached Microsoft
    {
        let seen = fake.seen.lock().unwrap();
        let exchange = seen
            .iter()
            .find(|f| f["grant_type"] == "authorization_code")
            .unwrap();
        assert!(fumibako::auth::token::pkce_s256_matches(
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

    // Right after connecting, the cached access token is used
    let (_, creds) = h.state.accounts().credentials(user, &id).await.unwrap();
    assert!(matches!(&creds.secret, Secret::AccessToken(t) if t.expose_secret() == "at-1"));

    // Once the cache expires, refresh and store the new refresh token
    h.state.access_tokens.remove(&id);
    let (_, creds) = h.state.accounts().credentials(user, &id).await.unwrap();
    assert!(matches!(&creds.secret, Secret::AccessToken(t) if t.expose_secret() == "at-2"));
    assert_eq!(creds.username, "someone@outlook.com");

    // The fake server treats the stored rt-2 as revoked → recorded as needing to reconnect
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
