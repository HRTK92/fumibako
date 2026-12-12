//! Envelope encryption.
//!
//! - The 32-byte master key is passed to the process (e.g. as a Docker secret) and never stored with the database.
//! - Each user's data encryption key (DEK) is wrapped with the master key; only the wrapped value is stored.
//! - Credentials and the body cache are encrypted with the DEK. The additional authenticated data (AAD) names the
//!   purpose and the owner, so ciphertext swapped in from another user or message fails to decrypt.
//!
//! Ciphertext format: `version(1) || nonce(24) || ciphertext+tag`, using XChaCha20-Poly1305.

use chacha20poly1305::aead::{Aead, Generate, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use secrecy::{ExposeSecret, SecretBox};
use thiserror::Error;
use zeroize::Zeroizing;

pub const KEY_LEN: usize = 32;
const NONCE_LEN: usize = 24;
const VERSION: u8 = 1;
const HEADER_LEN: usize = 1 + NONCE_LEN;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum CryptoError {
    #[error("key must be {KEY_LEN} bytes")]
    BadKeyLength,
    #[error("ciphertext is malformed")]
    Malformed,
    #[error("unsupported ciphertext version {0}")]
    UnsupportedVersion(u8),
    #[error("decryption failed (wrong key, wrong context or tampered data)")]
    Decrypt,
    #[error("encryption failed")]
    Encrypt,
}

/// A 32-byte key. Zeroized in memory and never shown by Debug.
pub struct Key(SecretBox<[u8; KEY_LEN]>);

impl Key {
    pub fn generate() -> Self {
        let k = chacha20poly1305::Key::generate();
        let mut bytes = Box::new([0u8; KEY_LEN]);
        bytes.copy_from_slice(&k);
        Self(SecretBox::new(bytes))
    }

    pub fn from_slice(bytes: &[u8]) -> Result<Self, CryptoError> {
        let arr: [u8; KEY_LEN] = bytes.try_into().map_err(|_| CryptoError::BadKeyLength)?;
        Ok(Self(SecretBox::new(Box::new(arr))))
    }

    fn cipher(&self) -> XChaCha20Poly1305 {
        XChaCha20Poly1305::new_from_slice(self.0.expose_secret()).expect("key length is fixed")
    }

    fn seal(&self, aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let nonce = XNonce::generate();
        let ct = self
            .cipher()
            .encrypt(
                &nonce,
                Payload {
                    msg: plaintext,
                    aad,
                },
            )
            .map_err(|_| CryptoError::Encrypt)?;
        let mut out = Vec::with_capacity(HEADER_LEN + ct.len());
        out.push(VERSION);
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&ct);
        Ok(out)
    }

    fn open(&self, aad: &[u8], blob: &[u8]) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
        if blob.len() < HEADER_LEN + 16 {
            return Err(CryptoError::Malformed);
        }
        if blob[0] != VERSION {
            return Err(CryptoError::UnsupportedVersion(blob[0]));
        }
        let nonce = XNonce::try_from(&blob[1..HEADER_LEN]).map_err(|_| CryptoError::Malformed)?;
        self.cipher()
            .decrypt(
                &nonce,
                Payload {
                    msg: &blob[HEADER_LEN..],
                    aad,
                },
            )
            .map(Zeroizing::new)
            .map_err(|_| CryptoError::Decrypt)
    }
}

impl std::fmt::Debug for Key {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Key([REDACTED])")
    }
}

/// The master key. Only used to wrap DEKs.
#[derive(Debug)]
pub struct MasterKey(Key);

/// A user's data encryption key.
#[derive(Debug)]
pub struct DataKey(Key);

impl MasterKey {
    pub fn from_slice(bytes: &[u8]) -> Result<Self, CryptoError> {
        Key::from_slice(bytes).map(Self)
    }

    /// Creates a new DEK and returns it with its wrapped form.
    pub fn new_data_key(&self, user_id: &str) -> Result<(DataKey, Vec<u8>), CryptoError> {
        let dek = Key::generate();
        let wrapped = self.0.seal(&aad::wrap(user_id), dek.0.expose_secret())?;
        Ok((DataKey(dek), wrapped))
    }

    pub fn unwrap_data_key(&self, user_id: &str, wrapped: &[u8]) -> Result<DataKey, CryptoError> {
        let raw = self.0.open(&aad::wrap(user_id), wrapped)?;
        Key::from_slice(&raw).map(DataKey)
    }
}

impl DataKey {
    pub fn seal(&self, ctx: &aad::Context, plaintext: &[u8]) -> Result<Vec<u8>, CryptoError> {
        self.0.seal(ctx.as_bytes(), plaintext)
    }

    pub fn open(&self, ctx: &aad::Context, blob: &[u8]) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
        self.0.open(ctx.as_bytes(), blob)
    }
}

/// AAD construction. Each part is length-prefixed so different tuples can never collide through separators.
pub mod aad {
    const DOMAIN: &[u8] = b"fumibako/v1";

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Context(Vec<u8>);

    impl Context {
        fn new(purpose: &str, parts: &[&[u8]]) -> Self {
            let mut buf = Vec::with_capacity(64);
            for p in std::iter::once(DOMAIN)
                .chain(std::iter::once(purpose.as_bytes()))
                .chain(parts.iter().copied())
            {
                buf.extend_from_slice(&(p.len() as u32).to_be_bytes());
                buf.extend_from_slice(p);
            }
            Self(buf)
        }

        pub fn as_bytes(&self) -> &[u8] {
            &self.0
        }
    }

    pub(super) fn wrap(user_id: &str) -> Vec<u8> {
        Context::new("dek-wrap", &[user_id.as_bytes()]).0
    }

    /// Mail account credentials (app password or refresh token).
    pub fn credential(user_id: &str, account_id: &str) -> Context {
        Context::new("credential", &[user_id.as_bytes(), account_id.as_bytes()])
    }

    /// A draft written through the draft tool.
    pub fn draft(user_id: &str, draft_id: &str) -> Context {
        Context::new("draft", &[user_id.as_bytes(), draft_id.as_bytes()])
    }

    /// The frozen content of an action waiting for passkey approval.
    pub fn approval(user_id: &str, approval_id: &str) -> Context {
        Context::new("approval", &[user_id.as_bytes(), approval_id.as_bytes()])
    }

    /// Body cache, bound to the same tuple as its key (user, account, folder, UIDVALIDITY, UID).
    pub fn body_cache(
        user_id: &str,
        account_id: &str,
        folder: &str,
        uid_validity: u32,
        uid: u32,
    ) -> Context {
        Context::new(
            "body-cache",
            &[
                user_id.as_bytes(),
                account_id.as_bytes(),
                folder.as_bytes(),
                &uid_validity.to_be_bytes(),
                &uid.to_be_bytes(),
            ],
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn master() -> MasterKey {
        MasterKey::from_slice(&[7u8; KEY_LEN]).unwrap()
    }

    #[test]
    fn wrap_round_trip() {
        let mk = master();
        let (dek, wrapped) = mk.new_data_key("u1").unwrap();
        let dek2 = mk.unwrap_data_key("u1", &wrapped).unwrap();
        let ctx = aad::credential("u1", "a1");
        let ct = dek.seal(&ctx, b"app-password").unwrap();
        assert_eq!(&*dek2.open(&ctx, &ct).unwrap(), b"app-password");
    }

    #[test]
    fn wrapped_key_is_bound_to_user() {
        let mk = master();
        let (_, wrapped) = mk.new_data_key("u1").unwrap();
        assert_eq!(
            mk.unwrap_data_key("u2", &wrapped).unwrap_err(),
            CryptoError::Decrypt
        );
    }

    #[test]
    fn wrong_master_key_fails() {
        let (_, wrapped) = master().new_data_key("u1").unwrap();
        let other = MasterKey::from_slice(&[8u8; KEY_LEN]).unwrap();
        assert_eq!(
            other.unwrap_data_key("u1", &wrapped).unwrap_err(),
            CryptoError::Decrypt
        );
    }

    #[test]
    fn body_cache_context_prevents_swaps() {
        let (dek, _) = master().new_data_key("u1").unwrap();
        let a = aad::body_cache("u1", "acct", "INBOX", 1, 100);
        let ct = dek.seal(&a, "本文".as_bytes()).unwrap();
        for wrong in [
            aad::body_cache("u1", "acct", "INBOX", 1, 101),
            aad::body_cache("u1", "acct", "INBOX", 2, 100),
            aad::body_cache("u1", "acct", "Sent", 1, 100),
            aad::body_cache("u1", "other", "INBOX", 1, 100),
            aad::body_cache("u2", "acct", "INBOX", 1, 100),
        ] {
            assert_eq!(dek.open(&wrong, &ct).unwrap_err(), CryptoError::Decrypt);
        }
        assert_eq!(&*dek.open(&a, &ct).unwrap(), "本文".as_bytes());
    }

    #[test]
    fn length_prefix_avoids_ambiguity() {
        assert_ne!(aad::credential("ab", "c"), aad::credential("a", "bc"));
    }

    #[test]
    fn nonces_are_unique() {
        let (dek, _) = master().new_data_key("u1").unwrap();
        let ctx = aad::credential("u1", "a1");
        assert_ne!(dek.seal(&ctx, b"x").unwrap(), dek.seal(&ctx, b"x").unwrap());
    }

    #[test]
    fn rejects_tampering_and_garbage() {
        let (dek, _) = master().new_data_key("u1").unwrap();
        let ctx = aad::credential("u1", "a1");
        let mut ct = dek.seal(&ctx, b"secret").unwrap();
        *ct.last_mut().unwrap() ^= 1;
        assert_eq!(dek.open(&ctx, &ct).unwrap_err(), CryptoError::Decrypt);
        assert_eq!(
            dek.open(&ctx, b"short").unwrap_err(),
            CryptoError::Malformed
        );
        ct[0] = 9;
        assert_eq!(
            dek.open(&ctx, &ct).unwrap_err(),
            CryptoError::UnsupportedVersion(9)
        );
    }

    #[test]
    fn debug_does_not_leak() {
        assert_eq!(format!("{:?}", master()), "MasterKey(Key([REDACTED]))");
    }

    #[test]
    fn bad_key_length() {
        assert_eq!(
            MasterKey::from_slice(&[0u8; 16]).unwrap_err(),
            CryptoError::BadKeyLength
        );
    }
}

/// Reads and writes the master key file (one line of base64).
pub mod keyfile {
    use std::io::Write;
    use std::path::Path;

    use anyhow::{Context, Result, bail};
    use base64::Engine;
    use base64::engine::general_purpose::STANDARD;
    use secrecy::ExposeSecret;
    use zeroize::Zeroizing;

    use super::{Key, MasterKey};

    /// Creates a new master key and writes it readable by the owner only. Never overwrites an existing file.
    pub fn generate(path: &Path) -> Result<()> {
        let key = Key::generate();
        let encoded = Zeroizing::new(STANDARD.encode(key.0.expose_secret()));
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o600);
        let mut f = opts
            .open(path)
            .with_context(|| format!("creating {} (refusing to overwrite)", path.display()))?;
        f.write_all(encoded.as_bytes())?;
        f.write_all(b"\n")?;
        f.sync_all()?;
        Ok(())
    }

    pub fn load(path: &Path) -> Result<MasterKey> {
        let text = Zeroizing::new(
            std::fs::read_to_string(path)
                .with_context(|| format!("reading master key {}", path.display()))?,
        );
        let raw = Zeroizing::new(
            STANDARD
                .decode(text.trim())
                .context("master key file must contain one base64 line")?,
        );
        match MasterKey::from_slice(&raw) {
            Ok(k) => Ok(k),
            Err(e) => bail!("invalid master key: {e}"),
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn generate_then_load() {
            let dir = std::env::temp_dir().join(format!("fumibako-test-{}", std::process::id()));
            std::fs::create_dir_all(&dir).unwrap();
            let path = dir.join("master_key");
            let _ = std::fs::remove_file(&path);
            generate(&path).unwrap();
            assert!(generate(&path).is_err(), "must not overwrite");
            let mk = load(&path).unwrap();
            let (_, wrapped) = mk.new_data_key("u").unwrap();
            load(&path).unwrap().unwrap_data_key("u", &wrapped).unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = std::fs::metadata(&path).unwrap().permissions().mode();
                assert_eq!(mode & 0o777, 0o600);
            }
            std::fs::remove_dir_all(&dir).unwrap();
        }
    }
}
