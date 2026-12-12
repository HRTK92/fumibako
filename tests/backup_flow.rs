//! A backup taken while the store is in use restores users, passkey-protected accounts and
//! encrypted mail credentials, given the same master key.

use fumibako::crypto::MasterKey;
use fumibako::mail::Secret;
use fumibako::mail::accounts::{AccessTokenCache, Accounts, NewSecret};
use fumibako::mail::provider::Provider;
use fumibako::store::Store;
use secrecy::{ExposeSecret, SecretString};

struct TempDir(std::path::PathBuf);

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[tokio::test]
async fn backup_restores_with_the_master_key() {
    let dir = TempDir(std::env::temp_dir().join(format!("fumibako-{}", uuid::Uuid::new_v4())));
    std::fs::create_dir_all(&dir.0).unwrap();
    let master = MasterKey::from_slice(&[9u8; 32]).unwrap();
    let tokens = AccessTokenCache::default();

    let live = Store::open(&dir.0.join("fumibako.db")).unwrap();
    let (_, wrapped) = master.new_data_key("alice").unwrap();
    live.create_user("alice", "Alice", &wrapped).unwrap();
    let accounts = Accounts {
        store: &live,
        master: &master,
        outlook: None,
        tokens: &tokens,
    };
    let id = accounts
        .save(
            "alice",
            Provider::Gmail,
            "alice@gmail.com",
            &NewSecret::AppPassword(SecretString::from("abcdefghijklmnop")),
        )
        .unwrap();
    live.audit("alice", "send", Some(&id), 1, "ok", None)
        .unwrap();

    let backup = dir.0.join("backup.db");
    live.backup_to(&backup).unwrap();
    // Never overwrites
    assert!(live.backup_to(&backup).is_err());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&backup).unwrap().permissions().mode();
        assert_eq!(mode & 0o077, 0, "backup must not be readable by others");
    }
    // Changes after the backup are not in it
    live.create_user("bob", "Bob", b"w").unwrap();
    drop(live);

    let restored = Store::open(&backup).unwrap();
    let users: Vec<String> = restored
        .list_users()
        .unwrap()
        .into_iter()
        .map(|(u, _)| u.id)
        .collect();
    assert_eq!(users, ["alice"]);
    assert_eq!(restored.audit_log("alice", 10).unwrap().len(), 1);
    let accounts = Accounts {
        store: &restored,
        master: &master,
        outlook: None,
        tokens: &tokens,
    };
    let (provider, creds) = accounts.credentials("alice", &id).await.unwrap();
    assert_eq!(provider, Provider::Gmail);
    assert!(
        matches!(&creds.secret, Secret::AppPassword(p) if p.expose_secret() == "abcdefghijklmnop")
    );

    // A different master key can't read the credentials
    let other = MasterKey::from_slice(&[8u8; 32]).unwrap();
    let accounts = Accounts {
        store: &restored,
        master: &other,
        outlook: None,
        tokens: &tokens,
    };
    assert!(accounts.credentials("alice", &id).await.is_err());
}
