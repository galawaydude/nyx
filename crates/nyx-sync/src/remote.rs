#![forbid(unsafe_code)]

//! Blind object-store remote sync planner (S3 / R2 / WebDAV / local mirror) with
//! rollback and frame-withholding detection.
//!
//! The remote sees ONLY signed, epoch-encrypted `NYX1` frames — never plaintext items,
//! titles, field names, or cryptographic keys.

use crate::{Result, SyncError};
use nyx_core::frame::{FrameHash, SignedFrame, VaultId};
use nyx_store::vault_store::VaultStore;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

/// Minimal four-verb blind object store contract (`PUT` create-only, `GET`, `LIST`, `DELETE`).
pub trait BlindObjectStore {
    fn put_if_absent(&mut self, key: &str, data: &[u8]) -> Result<bool>;
    fn get(&self, key: &str) -> Result<Option<Vec<u8>>>;
    fn list(&self, prefix: &str) -> Result<Vec<String>>;
    fn delete(&mut self, key: &str) -> Result<()>;
}

/// In-memory blind object store (great for tests and deterministic simulation).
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

/// Directory-backed blind object store (for NAS / synced folders / local blind mirrors).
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
}

/// Synchronize a `VaultStore` with a blind remote object store, checking rollback anchors
/// so a malicious remote cannot silently withhold previously observed `members.log` frames.
pub fn sync_with_remote<R: BlindObjectStore>(
    store: &VaultStore,
    remote: &mut R,
    anchor_member_hashes: &mut BTreeSet<FrameHash>,
) -> Result<RemoteSyncReport> {
    let vid: VaultId = store.vault_id();
    let m_prefix = format!("{}/m/", vid.to_hex());
    let d_prefix = format!("{}/d/", vid.to_hex());
    let mut report = RemoteSyncReport::default();

    // 1. Check remote membership listing against known rollback anchor!
    let remote_m_keys: BTreeSet<String> = remote.list(&m_prefix)?.into_iter().collect();
    for anchored in anchor_member_hashes.iter() {
        let expected_key = format!("{m_prefix}{}.nyx", anchored.to_hex());
        if !remote_m_keys.contains(&expected_key) {
            return Err(SyncError::RemoteRollbackDetected(expected_key));
        }
    }

    // 2. Pull missing member frames from remote.
    let mut local_m_set = BTreeSet::new();
    let local_m = store.read_member_frames()?;
    for f in &local_m {
        local_m_set.insert(f.hash()?);
    }

    for key in &remote_m_keys {
        let Some(hex_h) = key.strip_prefix(&m_prefix).and_then(|s| s.strip_suffix(".nyx")) else {
            continue;
        };
        if let Ok(bytes) = hex::decode(hex_h) {
            if let Ok(arr) = <[u8; 32]>::try_from(bytes.as_slice()) {
                let fh = FrameHash(arr);
                if !local_m_set.contains(&fh) {
                    if let Some(raw) = remote.get(key)? {
                        let f = SignedFrame::from_bytes(&raw)?;
                        let actual = f.verify()?;
                        if actual == fh {
                            store.append_member_frame(&f)?;
                            local_m_set.insert(fh);
                            report.pulled_members += 1;
                        }
                    }
                }
            }
        }
    }

    // 3. Push local member frames missing from remote.
    for f in &local_m {
        let h = f.hash()?;
        let key = format!("{m_prefix}{}.nyx", h.to_hex());
        if !remote_m_keys.contains(&key) {
            if remote.put_if_absent(&key, &f.to_bytes()?)? {
                report.pushed_members += 1;
            }
        }
    }

    // Update rollback anchor with all verified member hashes now known to be on remote.
    anchor_member_hashes.extend(local_m_set.iter().copied());

    // 4. Sync encrypted data frames.
    let remote_d_keys: BTreeSet<String> = remote.list(&d_prefix)?.into_iter().collect();
    let local_d = store.read_data_frames()?;
    let mut local_d_set = BTreeSet::new();
    for f in &local_d {
        local_d_set.insert(f.hash()?);
    }

    for key in &remote_d_keys {
        let Some(hex_h) = key.strip_prefix(&d_prefix).and_then(|s| s.strip_suffix(".nyx")) else {
            continue;
        };
        if let Ok(bytes) = hex::decode(hex_h) {
            if let Ok(arr) = <[u8; 32]>::try_from(bytes.as_slice()) {
                let fh = FrameHash(arr);
                if !local_d_set.contains(&fh) {
                    if let Some(raw) = remote.get(key)? {
                        let f = SignedFrame::from_bytes(&raw)?;
                        let actual = f.verify()?;
                        if actual == fh {
                            store.append_data_frame(&f)?;
                            local_d_set.insert(fh);
                            report.pulled_data += 1;
                        }
                    }
                }
            }
        }
    }

    for f in &local_d {
        let h = f.hash()?;
        let key = format!("{d_prefix}{}.nyx", h.to_hex());
        if !remote_d_keys.contains(&key) {
            if remote.put_if_absent(&key, &f.to_bytes()?)? {
                report.pushed_data += 1;
            }
        }
    }

    Ok(report)
}
