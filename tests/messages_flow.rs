//! Integration tests for `list_messages`, `get_message`, `list_folders` and the body cache.
//! IMAP is faked.

mod common;

use common::{GMAIL, ICLOUD, MailFixture};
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
async fn latest_messages_merge_all_accounts_newest_first() {
    let f = MailFixture::new();
    let v = f.ok("list_messages", json!({})).await;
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
    let f = MailFixture::new();
    let v = f.ok("list_messages", json!({"unread_only": true})).await;
    assert_eq!(subjects(&v), ["i-unread", "o-unread", "g-unread"]);
    assert!(
        v["messages"]
            .as_array()
            .unwrap()
            .iter()
            .all(|m| m["unread"] == json!(true))
    );

    let v = f
        .ok("list_messages", json!({"unread_only": true, "limit": 2}))
        .await;
    assert_eq!(subjects(&v), ["i-unread", "o-unread"]);

    // A limit above the maximum is clamped to 50 (not an error)
    let v = f.ok("list_messages", json!({"limit": 1000})).await;
    assert_eq!(v["messages"].as_array().unwrap().len(), 6);
}

#[tokio::test]
async fn filter_by_service_or_account() {
    let f = MailFixture::new();
    let v = f.ok("list_messages", json!({"service": "icloud"})).await;
    assert_eq!(subjects(&v), ["i-unread", "i-old"]);
    assert_eq!(v["accounts"].as_array().unwrap().len(), 1);

    let v = f
        .ok(
            "list_messages",
            json!({"service": "outlook", "unread_only": true}),
        )
        .await;
    assert_eq!(subjects(&v), ["o-unread"]);
    assert_eq!(v["accounts"][0]["account_id"], json!(f.outlook));

    let v = f.ok("list_messages", json!({"account_id": f.icloud})).await;
    assert_eq!(subjects(&v), ["i-unread", "i-old"]);

    // A service and account that don't match give an empty result
    let v = f
        .ok(
            "list_messages",
            json!({"account_id": f.icloud, "service": "gmail"}),
        )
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
    let f = MailFixture::new();
    let err = f
        .err("list_messages", json!({"account_id": f.bob_gmail}))
        .await;
    assert!(err.contains("account not found"), "{err}");
    let err = f
        .err("list_folders", json!({"account_id": f.bob_gmail}))
        .await;
    assert!(err.contains("account not found"), "{err}");

    let err = f
        .err(
            "get_message",
            json!({"id": format!("{}:1:1:INBOX", f.bob_gmail)}),
        )
        .await;
    assert!(err.contains("message not found"), "{err}");
}

#[tokio::test]
async fn one_broken_account_does_not_hide_the_others() {
    let f = MailFixture::new();
    f.mail.world().broken.insert(ICLOUD.into());
    let v = f.ok("list_messages", json!({"unread_only": true})).await;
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
async fn get_message_reads_body_with_truncation_and_caches_it() {
    let f = MailFixture::new();
    let id = format!("{}:1:2:INBOX", f.gmail);

    let m = f.ok("get_message", json!({"id": id})).await;
    assert_eq!(m["subject"], json!("g-unread"));
    assert_eq!(m["account"], json!(GMAIL));
    assert_eq!(m["folder"], json!("INBOX"));
    assert_eq!(m["unread"], json!(true));
    assert_eq!(m["truncated"], json!(false));
    assert_eq!(m["text"], json!("請求書を送ります。"));
    assert_eq!(f.mail.world().fetches, 1);

    // The second read comes from the memory cache, without IMAP
    let m = f.ok("get_message", json!({"id": id, "max_chars": 3})).await;
    assert_eq!(m["truncated"], json!(true));
    assert_eq!(m["text"], json!("請求書"));
    assert_eq!(f.mail.world().fetches, 1);

    // UIDVALIDITY changed, message gone, malformed ID
    let stale = format!("{}:2:2:INBOX", f.gmail);
    assert!(
        f.err("get_message", json!({"id": stale}))
            .await
            .contains("rebuilt")
    );
    let gone = format!("{}:1:77:INBOX", f.gmail);
    assert!(
        f.err("get_message", json!({"id": gone}))
            .await
            .contains("not found")
    );
    assert!(
        f.err("get_message", json!({"id": "nonsense"}))
            .await
            .contains("invalid message id")
    );
}

#[tokio::test]
async fn disk_cache_serves_bodies_and_can_be_turned_off() {
    let f = MailFixture::new();
    f.sync_all().await;
    let fetched = f.mail.world().fetches;
    // Sync filled the disk cache; reading does not go to IMAP
    let id = format!("{}:1:3:INBOX", f.gmail);
    let m = f.ok("get_message", json!({"id": id})).await;
    assert_eq!(m["subject"], json!("g-new"));
    assert_eq!(f.mail.world().fetches, fetched);
    assert!(f.t.state.bodies.disk_usage("alice").unwrap().0 > 0);

    // Turning the cache off clears it
    let r =
        f.t.browser_post(
            "/account/settings",
            &[("sync_months", "12")],
            &f.alice_cookie,
        )
        .await;
    assert!(r.status.is_redirection(), "{}", r.text());
    assert!(!f.t.state.store.settings("alice").unwrap().disk_cache);
    assert_eq!(f.t.state.bodies.disk_usage("alice").unwrap().0, 0);
    // Bob's cache is untouched
    assert!(f.t.state.bodies.disk_usage("bob").unwrap().0 > 0);
}

#[tokio::test]
async fn folder_names_are_checked() {
    let f = MailFixture::new();
    let err = f
        .err(
            "list_messages",
            json!({"folder": "INBOX\r\nA1 DELETE INBOX"}),
        )
        .await;
    assert!(err.contains("invalid folder"), "{err}");

    let v = f
        .ok(
            "list_messages",
            json!({"folder": "Sent", "service": "gmail"}),
        )
        .await;
    assert_eq!(v["accounts"][0]["folder"], json!("Sent"));
}

#[tokio::test]
async fn list_folders_shows_special_use() {
    let f = MailFixture::new();
    let v = f.ok("list_folders", json!({"service": "gmail"})).await;
    let s = v.to_string();
    assert!(s.contains("\\\\Trash"), "{s}");
    assert!(s.contains("INBOX"), "{s}");
    assert!(!s.contains(ICLOUD), "{s}");
}

#[tokio::test]
async fn tools_are_listed() {
    let f = MailFixture::new();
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
    for n in [
        "list_accounts",
        "list_messages",
        "get_message",
        "list_folders",
        "search_messages",
        "create_draft",
        "send_draft",
        "trash_messages",
        "delete_permanently",
        "whoami",
    ] {
        assert!(names.contains(&n.to_owned()), "{names:?}");
    }
}
