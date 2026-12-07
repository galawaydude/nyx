#![forbid(unsafe_code)]

//! Nyx Send & Reverse Secret Requests (`nyx-send`):
//! - 64 KiB chunked XChaCha20-Poly1305 STREAM encryption with optional Argon2id passphrase protection
//! - Disk-persisted sealed shares that survive daemon restarts (unlike ephemeral memory-only shares)
//! - Reverse Secret Requests: share an ephemeral Hybrid ML-KEM-768 + X25519 public token so anyone
//!   can encrypt secrets/files *to you* without having a Nyx vault

use data_encoding::BASE64URL_NOPAD;
use nyx_crypto::aead::{open, seal, seal_with_nonce};
use nyx_crypto::kdf::{Argon2Config, PassphraseSealed, derive_key_parts, open_with_passphrase, seal_with_passphrase};
use nyx_crypto::kem::{HybridKemPublic, HybridKemSecret, HybridWrapped, hybrid_open, hybrid_seal};
use nyx_crypto::mem::ct_eq;
use nyx_store::lock::FileLock;
use nyx_store::{ensure_private_dir, fsync_dir};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};
use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

pub const MAX_BUNDLE_BYTES: usize = 32 * 1024 * 1024;
const CHUNK_SIZE: usize = 64 * 1024;
const STREAM_AAD: &[u8] = b"nyx/v1/send-stream";
const PASSPHRASE_AAD: &[u8] = b"nyx/v1/send-passphrase";
const REVERSE_AAD: &[u8] = b"nyx/v1/reverse-request";

#[derive(Debug, Error)]
pub enum SendError {
    #[error("crypto error: {0}")]
    Crypto(#[from] nyx_crypto::CryptoError),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("codec error: {0}")]
    Codec(String),
    #[error("share expired")]
    Expired,
    #[error("share already consumed (max opens reached)")]
    Exhausted,
    #[error("share revoked")]
    Revoked,
    #[error("share not found")]
    NotFound,
    #[error("passphrase required")]
    PassphraseRequired,
    #[error("bundle exceeds 32 MiB limit")]
    TooLarge,
}

pub type Result<T> = std::result::Result<T, SendError>;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub enum SendEntry {
    Text { name: String, value: String },
    File { filename: String, bytes: Vec<u8> },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct SendBundle {
    pub title: Option<String>,
    pub note: Option<String>,
    pub entries: Vec<SendEntry>,
}

/// Chunked 64 KiB STREAM-encrypted bundle with optional passphrase lock on the content key.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SealedBundle {
    pub version: u8,
    pub expires_unix: u64,
    pub passphrase_wrapped_key: Option<PassphraseSealed>,
    pub nonce_prefix: [u8; 16],
    pub chunks: Vec<Vec<u8>>,
}

/// Persisted share record stored on disk (survives daemon restarts; holds NO plaintext or content_key).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PersistedShare {
    pub id: String,
    pub access_secret_hash: [u8; 32],
    pub title: Option<String>,
    pub created_unix: u64,
    pub expires_unix: u64,
    pub max_opens: u32,
    pub opens_used: u32,
    pub revoked: bool,
    pub sealed: SealedBundle,
}

/// Self-contained share ticket encoded after `#` in links (`nyx-send-1:<base64url>`).
#[derive(Debug, Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct SendTicket {
    pub share_id: String,
    pub access_secret: [u8; 32],
    pub content_key: [u8; 32],
    pub endpoint: Option<String>,
}

impl SendTicket {
    pub fn encode(&self) -> Result<String> {
        let mut raw = Zeroizing::new(Vec::new());
        ciborium::into_writer(self, &mut *raw).map_err(|e| SendError::Codec(e.to_string()))?;
        Ok(format!("nyx-send-1:{}", BASE64URL_NOPAD.encode(&*raw)))
    }

    pub fn decode(raw: &str) -> Result<Self> {
        let token = raw.trim().rsplit('#').next().unwrap_or(raw.trim());
        let body = token
            .strip_prefix("nyx-send-1:")
            .ok_or_else(|| SendError::Codec("expected nyx-send-1: ticket".into()))?;
        let bytes = Zeroizing::new(
            BASE64URL_NOPAD
                .decode(body.as_bytes())
                .map_err(|e| SendError::Codec(e.to_string()))?,
        );
        ciborium::from_reader(bytes.as_slice()).map_err(|e| SendError::Codec(e.to_string()))
    }
}

/// Seal a `SendBundle` into 64 KiB XChaCha20-Poly1305 STREAM chunks.
pub fn seal_bundle(
    bundle: &SendBundle,
    expires_unix: u64,
    passphrase: Option<&[u8]>,
    argon2: Argon2Config,
) -> Result<(SealedBundle, Zeroizing<[u8; 32]>)> {
    let mut raw = Zeroizing::new(Vec::new());
    ciborium::into_writer(bundle, &mut *raw).map_err(|e| SendError::Codec(e.to_string()))?;
    if raw.len() > MAX_BUNDLE_BYTES {
        return Err(SendError::TooLarge);
    }

    let mut content_key = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(&mut *content_key);

    let (stream_seed, passphrase_wrapped_key) = if let Some(pw) = passphrase {
        let mut inner_key = Zeroizing::new([0u8; 32]);
        OsRng.fill_bytes(&mut *inner_key);
        let wrapped = seal_with_passphrase(pw, PASSPHRASE_AAD, &*inner_key, argon2)?;
        let combined = Zeroizing::new(derive_key_parts(
            "nyx/v1/send-combined-key",
            &[&*content_key, &*inner_key],
        ));
        (combined, Some(wrapped))
    } else {
        (content_key.clone(), None)
    };

    let stream_key = Zeroizing::new(derive_key_parts("nyx/v1/send-stream-key", &[&*stream_seed]));
    let mut nonce_prefix = [0u8; 16];
    OsRng.fill_bytes(&mut nonce_prefix);

    let total_chunks = raw.chunks(CHUNK_SIZE).len().max(1);
    let mut chunks = Vec::with_capacity(total_chunks);
    for (idx, chunk) in raw.chunks(CHUNK_SIZE).enumerate() {
        let is_final = idx + 1 == total_chunks;
        let nonce = chunk_nonce(&nonce_prefix, idx as u64, is_final);
        let aad = chunk_aad(expires_unix, idx as u64, is_final);
        chunks.push(seal_with_nonce(&stream_key, &nonce, &aad, chunk)?);
    }
    if chunks.is_empty() {
        let nonce = chunk_nonce(&nonce_prefix, 0, true);
        let aad = chunk_aad(expires_unix, 0, true);
        chunks.push(seal_with_nonce(&stream_key, &nonce, &aad, &[])?);
    }

    Ok((
        SealedBundle {
            version: 1,
            expires_unix,
            passphrase_wrapped_key,
            nonce_prefix,
            chunks,
        },
        content_key,
    ))
}

/// Decrypt a `SealedBundle` using `content_key` (and `passphrase` if passphrase-protected).
pub fn open_bundle(
    sealed: &SealedBundle,
    content_key: &[u8; 32],
    passphrase: Option<&[u8]>,
) -> Result<SendBundle> {
    if sealed.version != 1 {
        return Err(SendError::Codec(format!(
            "unsupported sealed bundle version {}",
            sealed.version
        )));
    }
    if sealed.chunks.is_empty() {
        return Err(SendError::Codec("empty sealed bundle".into()));
    }
    let stream_seed = if let Some(ref wrapped) = sealed.passphrase_wrapped_key {
        let pw = passphrase.ok_or(SendError::PassphraseRequired)?;
        let inner = open_with_passphrase(pw, PASSPHRASE_AAD, wrapped)?;
        Zeroizing::new(derive_key_parts(
            "nyx/v1/send-combined-key",
            &[content_key, inner.as_slice()],
        ))
    } else {
        Zeroizing::new(*content_key)
    };

    let stream_key = Zeroizing::new(derive_key_parts("nyx/v1/send-stream-key", &[&*stream_seed]));
    let mut plain = Zeroizing::new(Vec::new());
    let total = sealed.chunks.len();
    for (idx, ct) in sealed.chunks.iter().enumerate() {
        let is_final = idx + 1 == total;
        let expected_nonce = chunk_nonce(&sealed.nonce_prefix, idx as u64, is_final);
        if ct.len() < 24 || !ct_eq(&ct[..24], &expected_nonce) {
            return Err(SendError::Crypto(nyx_crypto::CryptoError::AuthFailed));
        }
        let aad = chunk_aad(sealed.expires_unix, idx as u64, is_final);
        let pt = open(&stream_key, &aad, ct)?;
        if plain.len().saturating_add(pt.len()) > MAX_BUNDLE_BYTES {
            return Err(SendError::TooLarge);
        }
        plain.extend_from_slice(&pt);
    }

    ciborium::from_reader(plain.as_slice()).map_err(|e| SendError::Codec(e.to_string()))
}

fn chunk_nonce(prefix: &[u8; 16], counter: u64, is_final: bool) -> [u8; 24] {
    let mut n = [0u8; 24];
    n[..16].copy_from_slice(prefix);
    let mut ctr = counter & 0x7FFF_FFFF_FFFF_FFFF;
    if is_final {
        ctr |= 0x8000_0000_0000_0000;
    }
    n[16..24].copy_from_slice(&ctr.to_le_bytes());
    n
}

fn chunk_aad(expires_unix: u64, counter: u64, is_final: bool) -> Vec<u8> {
    let mut a = Vec::with_capacity(STREAM_AAD.len() + 17);
    a.extend_from_slice(STREAM_AAD);
    a.extend_from_slice(&expires_unix.to_le_bytes());
    a.extend_from_slice(&counter.to_le_bytes());
    a.push(u8::from(is_final));
    a
}

/// Disk-persisted share manager so active shares survive daemon restarts.
pub struct SendStore {
    dir: PathBuf,
}

impl SendStore {
    pub fn open(dir: impl AsRef<Path>) -> Result<Self> {
        let dir = dir.as_ref().to_path_buf();
        ensure_private_dir(&dir).map_err(|e| SendError::Codec(e.to_string()))?;
        Ok(Self { dir })
    }

    pub fn create_share(
        &self,
        bundle: &SendBundle,
        now_unix: u64,
        ttl_secs: u64,
        max_opens: u32,
        passphrase: Option<&[u8]>,
        argon2: Argon2Config,
    ) -> Result<(PersistedShare, SendTicket)> {
        let _lock = self.acquire_lock()?;
        let mut id_bytes = [0u8; 8];
        OsRng.fill_bytes(&mut id_bytes);
        let id = hex::encode(id_bytes);

        let mut access_secret = Zeroizing::new([0u8; 32]);
        OsRng.fill_bytes(&mut *access_secret);
        let access_secret_hash = derive_key_parts("nyx/v1/send-access-hash", &[&*access_secret]);

        let expires_unix = now_unix.saturating_add(ttl_secs);
        let (sealed, content_key) = seal_bundle(bundle, expires_unix, passphrase, argon2)?;

        let share = PersistedShare {
            id: id.clone(),
            access_secret_hash,
            title: bundle.title.clone(),
            created_unix: now_unix,
            expires_unix,
            max_opens: max_opens.clamp(1, 100),
            opens_used: 0,
            revoked: false,
            sealed,
        };
        self.write_share(&share)?;

        let ticket = SendTicket {
            share_id: id,
            access_secret: *access_secret,
            content_key: *content_key,
            endpoint: None,
        };
        Ok((share, ticket))
    }

    /// Authenticate and atomically consume one open on a persisted share (real `flock` + atomic rename + verified delete on exhaustion).
    pub fn pickup(&self, share_id: &str, access_secret: &[u8; 32], now_unix: u64) -> Result<SealedBundle> {
        let _lock = self.acquire_lock()?;
        let mut share = self.read_share(share_id)?;
        let check = derive_key_parts("nyx/v1/send-access-hash", &[access_secret]);
        if !ct_eq(&check, &share.access_secret_hash) {
            return Err(SendError::NotFound);
        }
        let path = self.share_path(share_id)?;
        if share.revoked {
            let _ = std::fs::remove_file(&path);
            let _ = fsync_dir(&self.dir);
            return Err(SendError::Revoked);
        }
        if now_unix > share.expires_unix {
            let _ = std::fs::remove_file(&path);
            let _ = fsync_dir(&self.dir);
            return Err(SendError::Expired);
        }
        if share.opens_used >= share.max_opens {
            let _ = std::fs::remove_file(&path);
            let _ = fsync_dir(&self.dir);
            return Err(SendError::Exhausted);
        }
        share.opens_used += 1;
        let sealed = share.sealed.clone();
        if share.opens_used >= share.max_opens {
            // Propagate deletion errors so exhausted shares can NEVER be replayed!
            std::fs::remove_file(&path)?;
            fsync_dir(&self.dir).map_err(|e| SendError::Codec(e.to_string()))?;
        } else {
            self.write_share_atomic(&share)?;
        }
        Ok(sealed)
    }

    pub fn revoke(&self, share_id: &str) -> Result<()> {
        let _lock = self.acquire_lock()?;
        let path = self.share_path(share_id)?;
        if !path.exists() {
            return Err(SendError::NotFound);
        }
        // Delete ciphertext immediately on revoke!
        std::fs::remove_file(path)?;
        fsync_dir(&self.dir).map_err(|e| SendError::Codec(e.to_string()))?;
        Ok(())
    }

    pub fn list(&self) -> Result<Vec<PersistedShare>> {
        let mut out = Vec::new();
        for entry in std::fs::read_dir(&self.dir)? {
            let entry = entry?;
            let p = entry.path();
            if p.extension().and_then(|s| s.to_str()) == Some("share") {
                if let Ok(raw) = std::fs::read(&p) {
                    if let Ok(s) = ciborium::from_reader::<PersistedShare, _>(raw.as_slice()) {
                        out.push(s);
                    }
                }
            }
        }
        out.sort_by_key(|s| s.created_unix);
        Ok(out)
    }

    fn share_path(&self, id: &str) -> Result<PathBuf> {
        if id.is_empty() || id.len() > 32 || !id.chars().all(|c| c.is_ascii_hexdigit()) {
            return Err(SendError::NotFound);
        }
        Ok(self.dir.join(format!("{id}.share")))
    }

    fn acquire_lock(&self) -> Result<FileLock> {
        FileLock::acquire_exclusive(&self.dir.join("LOCK"))
            .map_err(|e| SendError::Codec(e.to_string()))
    }

    fn write_share(&self, share: &PersistedShare) -> Result<()> {
        self.write_share_atomic(share)
    }

    fn write_share_atomic(&self, share: &PersistedShare) -> Result<()> {
        let path = self.share_path(&share.id)?;
        let mut nonce = [0u8; 8];
        OsRng.fill_bytes(&mut nonce);
        let tmp = self.dir.join(format!("{}.{}.tmp", share.id, hex::encode(nonce)));
        let mut raw = Vec::new();
        ciborium::into_writer(share, &mut raw).map_err(|e| SendError::Codec(e.to_string()))?;
        let mut opts = OpenOptions::new();
        opts.create_new(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts.open(&tmp)?;
        f.write_all(&raw)?;
        f.sync_all()?;
        drop(f);
        std::fs::rename(&tmp, &path)?;
        fsync_dir(&self.dir).map_err(|e| SendError::Codec(e.to_string()))?;
        Ok(())
    }

    fn read_share(&self, id: &str) -> Result<PersistedShare> {
        let path = self.share_path(id)?;
        if !path.exists() {
            return Err(SendError::NotFound);
        }
        let raw = std::fs::read(&path)?;
        ciborium::from_reader(raw.as_slice()).map_err(|e| SendError::Codec(e.to_string()))
    }
}

// ---------------------------------------------------------------------------
// Reverse Secret Requests (PQ Hybrid ML-KEM-768 + X25519 public request links)
// ---------------------------------------------------------------------------

/// Public token shared with an external person so they can encrypt a secret *to you*.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReverseRequestToken {
    pub request_id: String,
    pub title: String,
    pub expires_unix: u64,
    pub recipient_kem: HybridKemPublic,
}

impl ReverseRequestToken {
    pub fn encode(&self) -> Result<String> {
        let mut raw = Vec::new();
        ciborium::into_writer(self, &mut raw).map_err(|e| SendError::Codec(e.to_string()))?;
        Ok(format!("nyx-req-1:{}", BASE64URL_NOPAD.encode(&raw)))
    }

    pub fn decode(encoded: &str) -> Result<Self> {
        let body = encoded
            .trim()
            .strip_prefix("nyx-req-1:")
            .ok_or_else(|| SendError::Codec("expected nyx-req-1: token".into()))?;
        let raw = BASE64URL_NOPAD
            .decode(body.as_bytes())
            .map_err(|e| SendError::Codec(e.to_string()))?;
        ciborium::from_reader(raw.as_slice()).map_err(|e| SendError::Codec(e.to_string()))
    }
}

/// Encrypted submission created by the sender using only `ReverseRequestToken`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReverseSubmission {
    pub request_id: String,
    pub wrapped_key: HybridWrapped,
    pub ciphertext: Vec<u8>,
}

impl ReverseSubmission {
    pub fn encode(&self) -> Result<String> {
        let mut raw = Vec::new();
        ciborium::into_writer(self, &mut raw).map_err(|e| SendError::Codec(e.to_string()))?;
        Ok(format!("nyx-sub-1:{}", BASE64URL_NOPAD.encode(&raw)))
    }

    pub fn decode(encoded: &str) -> Result<Self> {
        let body = encoded
            .trim()
            .strip_prefix("nyx-sub-1:")
            .ok_or_else(|| SendError::Codec("expected nyx-sub-1: submission".into()))?;
        let raw = BASE64URL_NOPAD
            .decode(body.as_bytes())
            .map_err(|e| SendError::Codec(e.to_string()))?;
        ciborium::from_reader(raw.as_slice()).map_err(|e| SendError::Codec(e.to_string()))
    }
}

/// Create a fresh reverse secret request (`(token_to_share, ephemeral_kem_seed_to_keep)`).
pub fn create_reverse_request(
    title: impl Into<String>,
    expires_unix: u64,
) -> (ReverseRequestToken, Zeroizing<[u8; 32]>) {
    let mut id_bytes = [0u8; 8];
    OsRng.fill_bytes(&mut id_bytes);
    let mut seed = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(&mut *seed);
    let sk = HybridKemSecret::from_seed(*seed);
    let token = ReverseRequestToken {
        request_id: hex::encode(id_bytes),
        title: title.into(),
        expires_unix,
        recipient_kem: sk.public().clone(),
    };
    (token, seed)
}

/// Fulfill a reverse secret request (can be run by anyone with zero Nyx vault setup!).
pub fn fulfill_reverse_request(
    token: &ReverseRequestToken,
    bundle: &SendBundle,
    now_unix: u64,
) -> Result<ReverseSubmission> {
    if now_unix > token.expires_unix {
        return Err(SendError::Expired);
    }
    let mut pt = Zeroizing::new(Vec::new());
    ciborium::into_writer(bundle, &mut *pt).map_err(|e| SendError::Codec(e.to_string()))?;
    if pt.len() > MAX_BUNDLE_BYTES {
        return Err(SendError::TooLarge);
    }
    let mut sym_key = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(&mut *sym_key);
    let wrapped_key = hybrid_seal(&token.recipient_kem, REVERSE_AAD, &*sym_key)?;
    let ciphertext = seal(&sym_key, token.request_id.as_bytes(), &pt)?;
    Ok(ReverseSubmission {
        request_id: token.request_id.clone(),
        wrapped_key,
        ciphertext,
    })
}

/// Open a reverse submission using the requester's saved ephemeral KEM seed.
pub fn open_reverse_submission(
    submission: &ReverseSubmission,
    kem_seed: &[u8; 32],
) -> Result<SendBundle> {
    let sk = HybridKemSecret::from_seed(*kem_seed);
    let sym = hybrid_open(&sk, REVERSE_AAD, &submission.wrapped_key)?;
    let sym_arr = Zeroizing::new(
        <[u8; 32]>::try_from(sym.as_slice())
            .map_err(|_| SendError::Codec("invalid sym key".into()))?,
    );
    let pt = open(&sym_arr, submission.request_id.as_bytes(), &submission.ciphertext)?;
    ciborium::from_reader(pt.as_slice()).map_err(|e| SendError::Codec(e.to_string()))
}

/// Helper map for persisting reverse request seeds under device root encryption.
#[derive(Debug, Default, Serialize, Deserialize)]
pub struct ReverseRequestIndex {
    pub requests: BTreeMap<String, (String, u64, [u8; 32])>, // id -> (title, expires, kem_seed)
}

impl Drop for ReverseRequestIndex {
    fn drop(&mut self) {
        for (_, (_, _, seed)) in self.requests.iter_mut() {
            seed.zeroize();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn persisted_passphrase_share_survives_reopen_and_enforces_single_use() {
        let tmp = tempfile::tempdir().unwrap();
        let store = SendStore::open(tmp.path()).unwrap();
        let bundle = SendBundle {
            title: Some("Prod DB".into()),
            note: Some("Rotate after use".into()),
            entries: vec![SendEntry::Text {
                name: "password".into(),
                value: "ultra-secret-db-pass".into(),
            }],
        };

        let (share, ticket) = store
            .create_share(
                &bundle,
                1000,
                3600,
                1,
                Some(b"pin-4242"),
                Argon2Config::fast_for_tests(),
            )
            .unwrap();
        let encoded_ticket = ticket.encode().unwrap();

        // Reopen store from disk (simulates daemon restart!)
        let store2 = SendStore::open(tmp.path()).unwrap();
        assert_eq!(store2.list().unwrap().len(), 1);
        let decoded = SendTicket::decode(&encoded_ticket).unwrap();
        assert_eq!(decoded.share_id, share.id);

        let sealed = store2.pickup(&decoded.share_id, &decoded.access_secret, 1050).unwrap();
        // Without passphrase -> fails
        assert!(matches!(
            open_bundle(&sealed, &decoded.content_key, None),
            Err(SendError::PassphraseRequired)
        ));
        // With passphrase -> succeeds
        let opened = open_bundle(&sealed, &decoded.content_key, Some(b"pin-4242")).unwrap();
        assert_eq!(opened, bundle);

        // Second open MUST fail (ciphertext deleted on exhaustion!)
        assert!(matches!(
            store2.pickup(&decoded.share_id, &decoded.access_secret, 1060),
            Err(SendError::NotFound | SendError::Exhausted)
        ));
    }

    #[test]
    fn pq_reverse_secret_request_roundtrip() {
        let (req_token, seed) = create_reverse_request("Send Stripe key", 2000);
        let tok_str = req_token.encode().unwrap();
        let parsed_tok = ReverseRequestToken::decode(&tok_str).unwrap();

        let bundle = SendBundle {
            title: Some("Stripe".into()),
            note: None,
            entries: vec![SendEntry::Text {
                name: "key".into(),
                value: "sk_live_reverse_pq_12345".into(),
            }],
        };
        let sub = fulfill_reverse_request(&parsed_tok, &bundle, 1500).unwrap();
        let sub_str = sub.encode().unwrap();
        let parsed_sub = ReverseSubmission::decode(&sub_str).unwrap();

        let decrypted = open_reverse_submission(&parsed_sub, &seed).unwrap();
        assert_eq!(decrypted, bundle);
    }
}
