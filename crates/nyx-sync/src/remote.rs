#![forbid(unsafe_code)]

//! Blind object-store remote sync planner (fixes H9):
//! - Objects are addressed strictly by `BLAKE3(exact_wire_bytes)` and verified on `GET`
//! - Detects BOTH member AND data rollback/withholding against per-remote `RemoteAnchor`
//! - Skips & counts corrupt/undecodable objects instead of bricking sync for all devices

use crate::{Result, SyncError};
use nyx_core::frame::{FrameHash, SignedFrame, VaultId};
use nyx_crypto::kdf::hash_32;
use nyx_store::device::RemoteAnchor;
use nyx_store::vault_store::VaultStore;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

/// Minimal four-verb blind object store contract.
pub trait BlindObjectStore {
    fn put_if_absent(&mut self, key: &str, data: &[u8]) -> Result<bool>;
    fn get(&self, key: &str) -> Result<Option<Vec<u8>>>;
    fn list(&self, prefix: &str) -> Result<Vec<String>>;
    fn delete(&mut self, key: &str) -> Result<()>;
}

#[derive(Debug, Default, Clone)]
pub struct MemoryObjectStore {
    objects: BTreeMap<String, Vec<u8>>,
}

impl BlindObjectStore for MemoryObjectStore {
    fn put_if_absent(&mut self, key: &str, data: &[u8]) -> Result<bool> {
        if self.objects.contains_key(key) {
            return Ok(false);
        }
        self.objects.insert(key.to_string(), data.to_vec());
        Ok(true)
    }

    fn get(&self, key: &str) -> Result<Option<Vec<u8>>> {
        Ok(self.objects.get(key).cloned())
    }

    fn list(&self, prefix: &str) -> Result<Vec<String>> {
        Ok(self
            .objects
            .keys()
            .filter(|k| k.starts_with(prefix))
            .cloned()
            .collect())
    }

    fn delete(&mut self, key: &str) -> Result<()> {
        self.objects.remove(key);
        Ok(())
    }
}

pub struct DirObjectStore {
    base: PathBuf,
}

impl DirObjectStore {
    pub fn open(base: impl AsRef<Path>) -> Result<Self> {
        std::fs::create_dir_all(base.as_ref())?;
        Ok(Self {
            base: base.as_ref().to_path_buf(),
        })
    }

    fn resolve_key(&self, key: &str) -> Result<PathBuf> {
        if key.contains("..") || key.starts_with('/') {
            return Err(SyncError::Rejected("invalid object key".into()));
        }
        Ok(self.base.join(key))
    }
}

impl BlindObjectStore for DirObjectStore {
    fn put_if_absent(&mut self, key: &str, data: &[u8]) -> Result<bool> {
        let p = self.resolve_key(key)?;
        if p.exists() {
            return Ok(false);
        }
        if let Some(parent) = p.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(&p, data)?;
        Ok(true)
    }

    fn get(&self, key: &str) -> Result<Option<Vec<u8>>> {
        let p = self.resolve_key(key)?;
        if !p.exists() {
            return Ok(None);
        }
        Ok(Some(std::fs::read(p)?))
    }

    fn list(&self, prefix: &str) -> Result<Vec<String>> {
        let dir = self.resolve_key(prefix)?;
        if !dir.exists() {
            return Ok(Vec::new());
        }
        let mut out = Vec::new();
        for entry in std::fs::read_dir(&dir)? {
            let entry = entry?;
            if entry.file_type()?.is_file() {
                let name = entry.file_name().to_string_lossy().into_owned();
                out.push(format!("{prefix}{name}"));
            }
        }
        out.sort();
        Ok(out)
    }

    fn delete(&mut self, key: &str) -> Result<()> {
        let p = self.resolve_key(key)?;
        if p.exists() {
            std::fs::remove_file(p)?;
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Default)]
pub struct RemoteSyncReport {
    pub pushed_members: usize,
    pub pulled_members: usize,
    pub pushed_data: usize,
    pub pulled_data: usize,
    pub quarantined_objects: usize,
}

/// Synchronize a `VaultStore` with a blind remote object store.
/// - Keys every object by `BLAKE3(exact_wire_bytes)` and verifies bytes on `GET`.
/// - Checks BOTH member AND data rollback/withholding against `anchor` (per-remote!).
/// - Skips corrupt/undecodable objects (incrementing `quarantined_objects`) instead of DoS-ing sync.
pub fn sync_with_remote<R: BlindObjectStore>(
    store: &VaultStore,
    remote: &mut R,
    anchor: &mut RemoteAnchor,
) -> Result<RemoteSyncReport> {
    let vid: VaultId = store.vault_id();
    let m_prefix = format!("{}/m/", vid.to_hex());
    let d_prefix = format!("{}/d/", vid.to_hex());
    let mut report = RemoteSyncReport::default();

    // 1. Check remote membership AND data listings against anchored exact byte hashes!
    let remote_m_keys: BTreeSet<String> = remote.list(&m_prefix)?.into_iter().collect();
    for anchored in &anchor.member_hashes {
        let expected = format!("{m_prefix}{}.nyx", anchored.to_hex());
        if !remote_m_keys.contains(&expected) {
            return Err(SyncError::RemoteRollbackDetected(expected));
        }
    }

    let remote_d_keys: BTreeSet<String> = remote.list(&d_prefix)?.into_iter().collect();
    for anchored in &anchor.data_hashes {
        let expected = format!("{d_prefix}{}.nyx", anchored.to_hex());
        if !remote_d_keys.contains(&expected) {
            return Err(SyncError::RemoteRollbackDetected(expected));
        }
    }

    // 2. Pull & push member frames addressed by exact wire-byte BLAKE3 hash.
    let local_m = store.read_member_frames()?;
    let mut local_m_hashes: BTreeSet<FrameHash> = local_m.iter().map(SignedFrame::hash).collect();
    let mut known_m_wire: BTreeSet<FrameHash> = anchor.member_hashes.iter().copied().collect();

    for key in &remote_m_keys {
        let Some(expected_wire_hash) = parse_key_hash(key, &m_prefix) else {
            continue;
        };
        if known_m_wire.contains(&expected_wire_hash) {
            continue;
        }
        let Some(raw) = remote.get(key)? else {
            continue;
        };
        if FrameHash(hash_32(&raw)) != expected_wire_hash {
            report.quarantined_objects += 1;
            continue;
        }
        let Ok(f) = SignedFrame::from_bytes(&raw) else {
            report.quarantined_objects += 1;
            continue;
        };
        let Ok((fh, payload)) = f.verify_and_decode() else {
            report.quarantined_objects += 1;
            continue;
        };
        if !matches!(payload.body, nyx_core::frame::FrameBody::Member(_)) {
            report.quarantined_objects += 1;
            continue;
        }
        let is_pinned_genesis = VaultId::from_genesis_hash(fh) == vid;
        if payload.vault_id != vid && !is_pinned_genesis {
            report.quarantined_objects += 1;
            continue;
        }
        if local_m_hashes.insert(fh) {
            store.append_member_frame(&f)?;
            report.pulled_members += 1;
        }
        known_m_wire.insert(expected_wire_hash);
    }

    for f in &local_m {
        let wire = f.to_bytes()?;
        let wire_hash = FrameHash(hash_32(&wire));
        let key = format!("{m_prefix}{}.nyx", wire_hash.to_hex());
        if !remote_m_keys.contains(&key) {
            if remote.put_if_absent(&key, &wire)? {
                report.pushed_members += 1;
            }
        }
        known_m_wire.insert(wire_hash);
    }

    // 3. Pull & push encrypted data frames addressed by exact wire-byte BLAKE3 hash.
    let local_d = store.read_data_frames()?;
    let mut local_d_hashes: BTreeSet<FrameHash> = local_d.iter().map(SignedFrame::hash).collect();
    let mut known_d_wire: BTreeSet<FrameHash> = anchor.data_hashes.iter().copied().collect();

    for key in &remote_d_keys {
        let Some(expected_wire_hash) = parse_key_hash(key, &d_prefix) else {
            continue;
        };
        if known_d_wire.contains(&expected_wire_hash) {
            continue;
        }
        let Some(raw) = remote.get(key)? else {
            continue;
        };
        if FrameHash(hash_32(&raw)) != expected_wire_hash {
            report.quarantined_objects += 1;
            continue;
        }
        let Ok(f) = SignedFrame::from_bytes(&raw) else {
            report.quarantined_objects += 1;
            continue;
        };
        let Ok((fh, payload)) = f.verify_and_decode() else {
            report.quarantined_objects += 1;
            continue;
        };
        if payload.vault_id != vid || !matches!(payload.body, nyx_core::frame::FrameBody::Data(_)) {
            report.quarantined_objects += 1;
            continue;
        }
        if local_d_hashes.insert(fh) {
            store.append_data_frame(&f)?;
            report.pulled_data += 1;
        }
        known_d_wire.insert(expected_wire_hash);
    }

    for f in &local_d {
        let wire = f.to_bytes()?;
        let wire_hash = FrameHash(hash_32(&wire));
        let key = format!("{d_prefix}{}.nyx", wire_hash.to_hex());
        if !remote_d_keys.contains(&key) {
            if remote.put_if_absent(&key, &wire)? {
                report.pushed_data += 1;
            }
        }
        known_d_wire.insert(wire_hash);
    }

    anchor.member_hashes = known_m_wire.into_iter().collect();
    anchor.data_hashes = known_d_wire.into_iter().collect();

    Ok(report)
}

fn parse_key_hash(key: &str, prefix: &str) -> Option<FrameHash> {
    let hex_h = key.strip_prefix(prefix)?.strip_suffix(".nyx")?;
    let bytes = hex::decode(hex_h).ok()?;
    let arr: [u8; 32] = bytes.as_slice().try_into().ok()?;
    Some(FrameHash(arr))
}
