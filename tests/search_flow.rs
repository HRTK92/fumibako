//! Integration tests for sync and `search_messages`. IMAP is faked.

mod common;

use common::fake_mail::Msg;
use common::{GMAIL, MailFixture, days_ago};
use serde_json::{Value, json};

fn subjects(v: &Value) -> Vec<String> {
    v["messages"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| m["subject"].as_str().unwrap().to_owned())
        .collect()
}

#[tokio::test]
async fn japanese_search_across_accounts_and_isolated_per_user() {
    let f = MailFixture::new();
    f.sync_all().await;

    // "請求書" appears in Alice's Gmail and in Bob's mail; Alice only sees hers
    let v = f.ok("search_messages", json!({"query": "請求書"})).await;
    assert_eq!(subjects(&v), ["g-unread"]);
    assert_eq!(v["messages"][0]["account"], json!(GMAIL));
    assert!(!v.to_string().contains("bob-secret"));

    // A word in the middle of a sentence, and a sender filter
    let v = f.ok("search_messages", json!({"query": "会議"})).await;
    assert_eq!(subjects(&v), ["g-new"]);
    let v = f
        .ok(
            "search_messages",
            json!({"from": "tanaka", "sort": "newest"}),
        )
        .await;
    assert_eq!(subjects(&v), ["g-new", "g-old"]);

    // The hit's id works with get_message
    let id = v["messages"][0]["id"].as_str().unwrap();
    let m = f.ok("get_message", json!({"id": id})).await;
    assert_eq!(m["text"], json!("来週の会議について。"));

    // Bob finds his own message
    let r =
        f.t.call_tool(&f.bob_token, "search_messages", json!({"query": "請求書"}))
            .await;
    assert_eq!(subjects(&r["structuredContent"]), ["bob-secret"]);

    // Sync state is reported per account
    let accounts = v["accounts"].as_array().unwrap();
    assert_eq!(accounts.len(), 3);
    let gmail = accounts
        .iter()
        .find(|a| a["account"] == json!(GMAIL))
        .unwrap();
    assert_eq!(gmail["indexed"], json!(3));
    assert!(gmail["last_synced"].is_string());
}

#[tokio::test]
async fn filters_by_account_and_dates() {
    let f = MailFixture::new();
    f.sync_all().await;
    let v = f
        .ok(
            "search_messages",
            json!({"accounts": [common::ICLOUD], "sort": "newest"}),
        )
        .await;
    assert_eq!(subjects(&v), ["i-unread", "i-old"]);

    let since = fumibako::time::rfc3339(days_ago(3))[..10].to_owned();
    let v = f
        .ok("search_messages", json!({"since": since, "sort": "newest"}))
        .await;
    assert_eq!(subjects(&v), ["g-new", "i-unread"]);

    let err = f
        .err("search_messages", json!({"since": "2026/12/01"}))
        .await;
    assert!(err.contains("YYYY-MM-DD"), "{err}");
    let err = f
        .err("search_messages", json!({"accounts": [common::BOB]}))
        .await;
    assert!(err.contains("account not found"), "{err}");
}

#[tokio::test]
async fn sync_follows_new_deleted_and_rebuilt_folders() {
    let f = MailFixture::new();
    f.sync_all().await;

    {
        let mut w = f.mail.world();
        w.deliver(
            GMAIL,
            "INBOX",
            Msg::new(
                "g-later",
                "Ito <ito@example.jp>",
                "新しい見積もり",
                days_ago(0),
            ),
        );
        // g-old was deleted elsewhere
        w.folder(GMAIL, "INBOX").messages.remove(&1);
    }
    f.sync_all().await;
    let v = f
        .ok(
            "search_messages",
            json!({"accounts": [GMAIL], "sort": "newest"}),
        )
        .await;
    assert_eq!(subjects(&v), ["g-later", "g-new", "g-unread"]);
    assert!(
        f.err(
            "get_message",
            json!({"id": format!("{}:1:1:INBOX", f.gmail)})
        )
        .await
        .contains("not found")
    );

    // UIDVALIDITY changes: the folder is reindexed under the new value
    {
        let mut w = f.mail.world();
        let inbox = w.folder(GMAIL, "INBOX");
        inbox.uid_validity = 7;
    }
    f.sync_all().await;
    let v = f.ok("search_messages", json!({"query": "見積もり"})).await;
    assert_eq!(subjects(&v), ["g-later"]);
    assert!(v["messages"][0]["id"].as_str().unwrap().contains(":7:"));
}

#[tokio::test]
async fn messages_outside_the_window_are_not_indexed() {
    let f = MailFixture::new();
    f.mail.world().deliver(
        GMAIL,
        "INBOX",
        Msg::new(
            "ancient",
            "Old <old@example.jp>",
            "昔のメール",
            days_ago(400),
        ),
    );
    f.sync_all().await;
    let v = f.ok("search_messages", json!({"query": "昔"})).await;
    assert!(subjects(&v).is_empty());
}

#[tokio::test]
async fn deleting_an_account_drops_its_index() {
    let f = MailFixture::new();
    f.sync_all().await;
    let r =
        f.t.browser_post(
            "/accounts/delete",
            &[("id", f.gmail.as_str())],
            &f.alice_cookie,
        )
        .await;
    assert!(r.status.is_redirection(), "{}", r.text());
    let index = f.t.state.search.user("alice").unwrap();
    assert_eq!(index.count_account(&f.gmail).unwrap(), 0);
    assert!(index.count_account(&f.icloud).unwrap() > 0);
    let v = f.ok("search_messages", json!({"query": "請求書"})).await;
    assert!(subjects(&v).is_empty());
}
