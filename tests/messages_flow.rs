//! Integration tests for `list_messages` and `get_message`. IMAP is faked.

mod common;

use std::collections::HashMap;
use std::time::Duration;

use anyhow::{Result, anyhow};
use common::TestApp;
use fumibako::mail::Credentials;
use fumibako::mail::accounts::NewSecret;
use fumibako::mail::provider::Provider;
use fumibako::mail::reader::{FullMessage, ListQuery, Listing, MailReader, MessageSummary};
use futures::future::BoxFuture;
use secrecy::SecretString;
use serde_json::{Value, json};

/// An inbox per email address. UIDVALIDITY is 1.
#[derive(Default)]
struct FakeReader {
    boxes: HashMap<String, Vec<MessageSummary>>,
    broken: Vec<String>,
}

fn msg(uid: u32, subject: &str, timestamp: i64, unread: bool) -> MessageSummary {
    MessageSummary {
        uid,
        subject: Some(subject.into()),
        from: Some("sender@example.com".into()),
        date: Some(format!("t{timestamp}")),
        timestamp,
        unread,
        flagged: false,
    }
}

impl MailReader for FakeReader {
    fn list<'a>(
        &'a self,
        _p: Provider,
        creds: &'a Credentials,
        q: &'a ListQuery,
    ) -> BoxFuture<'a, Result<Listing>> {
        Box::pin(async move {
            if self.broken.contains(&creds.username) {
                return Err(anyhow!("IMAP LOGIN failed: bad password"));
            }
            let all = self.boxes.get(&creds.username).cloned().unwrap_or_default();
            let mut messages: Vec<_> = all
                .iter()
                .filter(|m| !q.unread_only || m.unread)
                .cloned()
                .collect();
            messages.sort_by_key(|m| std::cmp::Reverse(m.timestamp));
            messages.truncate(q.limit as usize);
            Ok(Listing {
                uid_validity: 1,
                total: all.len() as u32,
                unread: all.iter().filter(|m| m.unread).count() as u32,
                messages,
            })
        })
    }

    fn fetch<'a>(
        &'a self,
        _p: Provider,
        creds: &'a Credentials,
        folder: &'a str,
        uid_validity: u32,
        uid: u32,
    ) -> BoxFuture<'a, Result<Option<FullMessage>>> {
        Box::pin(async move {
            if uid_validity != 1 {
                return Err(anyhow!("the folder was rebuilt on the server"));
            }
            let found = self
                .boxes
                .get(&creds.username)
                .and_then(|b| b.iter().find(|m| m.uid == uid));
            Ok(found.map(|m| FullMessage {
                subject: m.subject.clone(),
                from: m.from.clone(),
                to: vec![creds.username.clone()],
                text: format!("body of {} in {folder}: {}", uid, "あ".repeat(50)),
                unread: m.unread,
                ..Default::default()
            }))
        })
    }
}

struct Fixture {
    t: TestApp,
    token: String,
    gmail: String,
    icloud: String,
    outlook: String,
}

const GMAIL: &str = "alice@gmail.com";
const ICLOUD: &str = "alice@icloud.com";
const OUTLOOK: &str = "alice@outlook.com";
const BOB: &str = "bob@gmail.com";

fn fixture(broken: &[&str]) -> Fixture {
    let reader = FakeReader {
        boxes: HashMap::from([
            (
                GMAIL.into(),
                vec![
                    msg(1, "g-old", 100, false),
                    msg(2, "g-unread", 300, true),
                    msg(3, "g-new", 600, false),
                ],
            ),
            (
                ICLOUD.into(),
                vec![msg(5, "i-unread", 500, true), msg(4, "i-old", 200, false)],
            ),
            (OUTLOOK.into(), vec![msg(9, "o-unread", 400, true)]),
            (BOB.into(), vec![msg(1, "bob-secret", 999, true)]),
        ]),
        broken: broken.iter().map(|s| s.to_string()).collect(),
    };
    let t = TestApp::with(|state| state.reader = Box::new(reader));
    t.user("alice", "Alice");
    t.user("bob", "Bob");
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
        Duration::from_secs(3600),
    );
    acc.save("bob", Provider::Gmail, BOB, &pw()).unwrap();
    let token = t.access_token("alice");
    Fixture {
        t,
        token,
        gmail,
        icloud,
        outlook,
    }
}

impl Fixture {
    async fn list(&self, args: Value) -> Value {
        let r = self.t.call_tool(&self.token, "list_messages", args).await;
        assert_ne!(r["isError"], json!(true), "{r}");
        r["structuredContent"].clone()
    }

    async fn tool_error(&self, name: &str, args: Value) -> String {
        let r = self.t.call_tool(&self.token, name, args).await;
        assert_eq!(r["isError"], json!(true), "{r}");
        r["content"][0]["text"].as_str().unwrap().to_owned()
    }
}

fn subjects(v: &Value) -> Vec<String> {
    v["messages"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| m["subject"].as_str().unwrap().to_owned())
        .collect()
}

#[tokio::test]
async fn latest_messages_merge_all_accounts_newest_first() {
    let f = fixture(&[]);
    let v = f.list(json!({})).await;
    assert_eq!(
        subjects(&v),
        [
            "g-new", "i-unread", "o-unread", "g-unread", "i-old", "g-old"
        ]
    );
    // Other users' mail never shows up
    assert!(!v.to_string().contains("bob-secret"));

    let accounts = v["accounts"].as_array().unwrap();
    assert_eq!(accounts.len(), 3);
    let gmail = accounts
        .iter()
        .find(|a| a["account_id"] == json!(f.gmail))
        .unwrap();
    assert_eq!(gmail["total"], json!(3));
    assert_eq!(gmail["unread"], json!(1));
    assert_eq!(gmail["folder"], json!("INBOX"));

    let first = &v["messages"][0];
    assert_eq!(first["service"], json!("gmail"));
    assert_eq!(first["account"], json!(GMAIL));
    assert_eq!(first["id"], json!(format!("{}:1:3:INBOX", f.gmail)));
}

#[tokio::test]
async fn unread_only_and_limit() {
    let f = fixture(&[]);
    let v = f.list(json!({"unread_only": true})).await;
    assert_eq!(subjects(&v), ["i-unread", "o-unread", "g-unread"]);
    assert!(
        v["messages"]
            .as_array()
            .unwrap()
            .iter()
            .all(|m| m["unread"] == json!(true))
    );

    let v = f.list(json!({"unread_only": true, "limit": 2})).await;
    assert_eq!(subjects(&v), ["i-unread", "o-unread"]);

    // A limit above the maximum is clamped to 50 (not an error)
    let v = f.list(json!({"limit": 1000})).await;
    assert_eq!(v["messages"].as_array().unwrap().len(), 6);
}

#[tokio::test]
async fn filter_by_service_or_account() {
    let f = fixture(&[]);
    let v = f.list(json!({"service": "icloud"})).await;
    assert_eq!(subjects(&v), ["i-unread", "i-old"]);
    assert_eq!(v["accounts"].as_array().unwrap().len(), 1);

    let v = f
        .list(json!({"service": "outlook", "unread_only": true}))
        .await;
    assert_eq!(subjects(&v), ["o-unread"]);
    assert_eq!(v["accounts"][0]["account_id"], json!(f.outlook));

    let v = f.list(json!({"account_id": f.icloud})).await;
    assert_eq!(subjects(&v), ["i-unread", "i-old"]);

    // A service and account that don't match give an empty result
    let v = f
        .list(json!({"account_id": f.icloud, "service": "gmail"}))
        .await;
    assert!(v["messages"].as_array().unwrap().is_empty());

    // Unknown service names fail argument validation
    let r =
        f.t.mcp(
            Some(&f.token),
            json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                   "params": {"name": "list_messages", "arguments": {"service": "yahoo"}}}),
        )
        .await;
    let body = r.json();
    assert!(
        body.get("error").is_some() || body["result"]["isError"] == json!(true),
        "{body}"
    );
}

#[tokio::test]
async fn other_users_account_is_not_found() {
    let f = fixture(&[]);
    let bob_account = f.t.state.store.list_mail_accounts("bob").unwrap()[0]
        .id
        .clone();
    let err = f
        .tool_error("list_messages", json!({"account_id": bob_account}))
        .await;
    assert!(err.contains("account not found"), "{err}");

    let err = f
        .tool_error(
            "get_message",
            json!({"id": format!("{bob_account}:1:1:INBOX")}),
        )
        .await;
    assert!(err.contains("message not found"), "{err}");
}

#[tokio::test]
async fn one_broken_account_does_not_hide_the_others() {
    let f = fixture(&[ICLOUD]);
    let v = f.list(json!({"unread_only": true})).await;
    assert_eq!(subjects(&v), ["o-unread", "g-unread"]);
    let icloud = v["accounts"]
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["account_id"] == json!(f.icloud))
        .unwrap();
    assert!(icloud["error"].as_str().unwrap().contains("LOGIN failed"));
    assert!(icloud.get("unread").is_none());
}

#[tokio::test]
async fn get_message_reads_body_with_truncation() {
    let f = fixture(&[]);
    let v = f
        .list(json!({"service": "gmail", "unread_only": true}))
        .await;
    let id = v["messages"][0]["id"].as_str().unwrap().to_owned();

    let r =
        f.t.call_tool(&f.token, "get_message", json!({"id": id}))
            .await;
    let m = &r["structuredContent"];
    assert_eq!(m["subject"], json!("g-unread"));
    assert_eq!(m["account"], json!(GMAIL));
    assert_eq!(m["folder"], json!("INBOX"));
    assert_eq!(m["unread"], json!(true));
    assert_eq!(m["truncated"], json!(false));
    assert!(
        m["text"]
            .as_str()
            .unwrap()
            .starts_with("body of 2 in INBOX")
    );

    let r =
        f.t.call_tool(&f.token, "get_message", json!({"id": id, "max_chars": 10}))
            .await;
    let m = &r["structuredContent"];
    assert_eq!(m["truncated"], json!(true));
    assert_eq!(m["text"].as_str().unwrap().chars().count(), 10);

    // UIDVALIDITY changed, message gone, malformed ID
    let stale = format!("{}:2:2:INBOX", f.gmail);
    assert!(
        f.tool_error("get_message", json!({"id": stale}))
            .await
            .contains("rebuilt")
    );
    let gone = format!("{}:1:77:INBOX", f.gmail);
    assert!(
        f.tool_error("get_message", json!({"id": gone}))
            .await
            .contains("not found")
    );
    assert!(
        f.tool_error("get_message", json!({"id": "nonsense"}))
            .await
            .contains("invalid message id")
    );
}

#[tokio::test]
async fn folder_names_are_checked() {
    let f = fixture(&[]);
    let err = f
        .tool_error(
            "list_messages",
            json!({"folder": "INBOX\r\nA1 DELETE INBOX"}),
        )
        .await;
    assert!(err.contains("invalid folder"), "{err}");

    let v = f
        .list(json!({"folder": "[Gmail]/Sent Mail", "service": "gmail"}))
        .await;
    assert_eq!(v["accounts"][0]["folder"], json!("[Gmail]/Sent Mail"));
    assert!(
        v["messages"][0]["id"]
            .as_str()
            .unwrap()
            .ends_with(":[Gmail]/Sent Mail")
    );
}

#[tokio::test]
async fn tools_are_listed() {
    let f = fixture(&[]);
    let r =
        f.t.mcp(
            Some(&f.token),
            json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}),
        )
        .await;
    let names: Vec<String> = r.json()["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap().to_owned())
        .collect();
    for n in ["list_accounts", "list_messages", "get_message", "whoami"] {
        assert!(names.contains(&n.to_owned()), "{names:?}");
    }
}
