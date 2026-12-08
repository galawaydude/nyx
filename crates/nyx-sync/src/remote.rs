#![forbid(unsafe_code)]

//! Blind object-store remote sync planner (fixes H9):
//! - Objects addressed strictly by `BLAKE3(exact_wire_bytes)` and verified on `GET`
//! - Signed per-device head statements (`{vid}/h/{author}.head`) detect rollback AND withholding
//!   even of frames this device never previously saw
//! - Skips & counts corrupt/undecodable objects instead of bricking sync for all devices

use crate::{Result, SyncError};
use nyx_core::frame::{FrameHash, SignedFrame, VaultId};
use nyx_core::membership::MembershipState;
use nyx_crypto::kdf::hash_32;
use nyx_crypto::keys::{DeviceIdentity, KeyId};
use nyx_store::device::RemoteAnchor;
use nyx_store::vault_store::VaultStore;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

const HEAD_SIGN_DOMAIN: &str = "nyx/v2/remote-device-head";

fn is_lower_hex(s: &str, expected_len: usize) -> bool {
    s.len() == expected_len && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Strictly validate remote object keys against:
/// `^[0-9a-f]{32}/((m|d)/[0-9a-f]{64}\.nyx|h/[0-9a-f]{64}\.head)$`
pub fn is_valid_object_key(key: &str) -> bool {
    let Some((vid, rest)) = key.split_once('/') else {
        return false;
    };
    if !is_lower_hex(vid, 32) {
        return false;
    }
    if let Some(h) = rest.strip_prefix("m/").and_then(|r| r.strip_suffix(".nyx")) {
        return is_lower_hex(h, 64);
    }
    if let Some(h) = rest.strip_prefix("d/").and_then(|r| r.strip_suffix(".nyx")) {
        return is_lower_hex(h, 64);
    }
    if let Some(h) = rest.strip_prefix("h/").and_then(|r| r.strip_suffix(".head")) {
        return is_lower_hex(h, 64);
    }
    false
}

/// Strictly validate list prefixes against `^[0-9a-f]{32}/((m|d|h)/)?$`.
pub fn is_valid_list_prefix(prefix: &str) -> bool {
    let Some((vid, rest)) = prefix.split_once('/') else {
        return false;
    };
    is_lower_hex(vid, 32) && matches!(rest, "" | "m/" | "d/" | "h/")
}

/// Minimal four-verb blind object store contract.
pub trait BlindObjectStore {
    fn put_if_absent(&mut self, key: &str, data: &[u8]) -> Result<bool>;
    fn put_overwrite(&mut self, key: &str, data: &[u8]) -> Result<()> {
        drop(self.delete(key));
        let _ = self.put_if_absent(key, data)?;
        Ok(())
    }
    fn get(&self, key: &str) -> Result<Option<Vec<u8>>>;
    fn list(&self, prefix: &str) -> Result<Vec<String>>;
    fn delete(&mut self, key: &str) -> Result<()>;
    fn take_quarantined_list_keys(&mut self) -> usize {
        0
    }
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

    fn put_overwrite(&mut self, key: &str, data: &[u8]) -> Result<()> {
        self.objects.insert(key.to_string(), data.to_vec());
        Ok(())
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

    fn write_atomic(path: &Path, data: &[u8]) -> Result<()> {
        use std::io::Write;
        let parent = path.parent().ok_or_else(|| SyncError::Rejected("invalid key path".into()))?;
        std::fs::create_dir_all(parent)?;
        let mut nonce = [0u8; 8];
        rand_core::RngCore::fill_bytes(&mut rand_core::OsRng, &mut nonce);
        let tmp = parent.join(format!(".tmp-{}.nyxtmp", hex::encode(nonce)));
        let mut opts = std::fs::OpenOptions::new();
        opts.create_new(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts.open(&tmp)?;
        f.write_all(data)?;
        f.sync_all()?;
        drop(f);
        std::fs::rename(&tmp, path)?;
        drop(nyx_store::fsync_dir(parent));
        Ok(())
    }
}

impl BlindObjectStore for DirObjectStore {
    fn put_if_absent(&mut self, key: &str, data: &[u8]) -> Result<bool> {
        let p = self.resolve_key(key)?;
        if p.exists() {
            return Ok(false);
        }
        Self::write_atomic(&p, data)?;
        Ok(true)
    }

    fn put_overwrite(&mut self, key: &str, data: &[u8]) -> Result<()> {
        let p = self.resolve_key(key)?;
        Self::write_atomic(&p, data)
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

/// Signed per-device head statement published at `{vid}/h/{author}.head` (H9).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceHeadPayload {
    pub vault_id: VaultId,
    pub author: KeyId,
    pub head_seq: u64,
    pub member_wire_hashes: Vec<FrameHash>,
    pub data_wire_hashes: Vec<FrameHash>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedDeviceHead {
    pub raw_payload: Vec<u8>,
    pub signature: Vec<u8>,
}

impl SignedDeviceHead {
    pub fn sign(device: &DeviceIdentity, payload: &DeviceHeadPayload) -> Result<Self> {
        let mut raw_payload = Vec::new();
        ciborium::into_writer(payload, &mut raw_payload)
            .map_err(|e| SyncError::Codec(e.to_string()))?;
        let sig = device.sign(HEAD_SIGN_DOMAIN, &raw_payload);
        Ok(Self {
            raw_payload,
            signature: sig.to_vec(),
        })
    }

    pub fn verify_and_decode(&self) -> Result<DeviceHeadPayload> {
        let payload: DeviceHeadPayload = ciborium::from_reader(self.raw_payload.as_slice())
            .map_err(|e| SyncError::Codec(e.to_string()))?;
        let sig: [u8; 64] = self
            .signature
            .as_slice()
            .try_into()
            .map_err(|_| SyncError::Codec("invalid head sig length".into()))?;
        payload
            .author
            .verify(HEAD_SIGN_DOMAIN, &self.raw_payload, &sig)?;
        Ok(payload)
    }
}

#[derive(Debug, Clone, Default)]
pub struct RemoteSyncReport {
    pub pushed_members: usize,
    pub pulled_members: usize,
    pub pushed_data: usize,
    pub pulled_data: usize,
    pub quarantined_objects: usize,
    /// Unanchored frame hashes declared by a peer's signed head that are absent from the remote
    /// (surfaced as withholding warnings without allowing a rogue peer to DoS other devices, H9).
    pub missing_peer_refs: Vec<(KeyId, FrameHash)>,
}

/// Synchronize a `VaultStore` with a blind remote object store, checking both local anchors AND
/// signed peer `DeviceHead` statements, using and updating `pinned_recovery_rotations`.
pub fn sync_with_remote<R: BlindObjectStore>(
    store: &VaultStore,
    remote: &mut R,
    anchor: &mut RemoteAnchor,
    pinned_recovery_rotations: &mut BTreeMap<KeyId, FrameHash>,
    identity: Option<&DeviceIdentity>,
) -> Result<RemoteSyncReport> {
    let vid: VaultId = store.vault_id();
    let m_prefix = format!("{}/m/", vid.to_hex());
    let d_prefix = format!("{}/d/", vid.to_hex());
    let h_prefix = format!("{}/h/", vid.to_hex());
    let mut report = RemoteSyncReport::default();

    // 1. Check remote listings against local rollback anchors.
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

    // 2. Pull member frames into memory first, enforce canonical wire bytes & fail-closed membership
    //    resolution BEFORE persisting or updating recovery pins!
    let local_m = store.read_member_frames()?;
    let mut local_m_hashes: BTreeSet<FrameHash> = local_m.iter().map(SignedFrame::hash).collect();
    let mut known_m_wire: BTreeSet<FrameHash> = anchor.member_hashes.iter().copied().collect();
    let mut incoming_m: Vec<(FrameHash, FrameHash, SignedFrame)> = Vec::new();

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
        // Reject non-canonical / trailing-byte wire aliases!
        if f.to_bytes().ok().as_deref() != Some(raw.as_slice()) {
            report.quarantined_objects += 1;
            continue;
        }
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
        if !local_m_hashes.contains(&fh) {
            incoming_m.push((fh, expected_wire_hash, f));
        }
    }

    // Resolve merged membership in memory FIRST (fail closed — never swallow errors!).
    let mut candidate_m = local_m.clone();
    candidate_m.extend(incoming_m.iter().map(|(_, _, f)| f.clone()));
    let membership =
        MembershipState::resolve_with_pins(Some(vid), &candidate_m, pinned_recovery_rotations)?;
    for (old_rec, rot_h) in &membership.accepted_recovery_rotations {
        if !membership.fraud_proofs.iter().any(|fp| fp.author == *old_rec) {
            pinned_recovery_rotations.entry(*old_rec).or_insert(*rot_h);
        }
    }

    // Persist only validated member frames that are part of the resolved vault membership DAG
    // (or signed by a known member/recovery key so stranger junk cannot bloat logs or anchors!).
    for (fh, wire_h, f) in incoming_m {
        let is_known_member_frame = membership.frame_snapshots.contains_key(&fh)
            || f.decode_payload().is_ok_and(|p| {
                membership.active_members.contains_key(&p.author)
                    || membership.removed_members.contains(&p.author)
                    || membership.recovery_root.sign_key == p.author
                    || membership.retired_recovery_keys.contains(&p.author)
            });
        if !is_known_member_frame {
            report.quarantined_objects += 1;
            continue;
        }
        if local_m_hashes.insert(fh) {
            store.append_member_frame(&f)?;
            report.pulled_members += 1;
            known_m_wire.insert(wire_h);
        }
    }

    for f in &local_m {
        let wire = f.to_bytes()?;
        let wire_hash = FrameHash(hash_32(&wire));
        let key = format!("{m_prefix}{}.nyx", wire_hash.to_hex());
        if !remote_m_keys.contains(&key) && remote.put_if_absent(&key, &wire)? {
            report.pushed_members += 1;
        }
        known_m_wire.insert(wire_hash);
    }

    // 3. Pull & push encrypted data frames addressed by exact canonical wire-byte BLAKE3 hash.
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
        if f.to_bytes().ok().as_deref() != Some(raw.as_slice()) {
            report.quarantined_objects += 1;
            continue;
        }
        let Ok((fh, payload)) = f.verify_and_decode() else {
            report.quarantined_objects += 1;
            continue;
        };
        if payload.vault_id != vid || !matches!(payload.body, nyx_core::frame::FrameBody::Data(_)) {
            report.quarantined_objects += 1;
            continue;
        }
        let known_author = membership.active_members.contains_key(&payload.author)
            || membership.removed_members.contains(&payload.author)
            || membership.recovery_root.sign_key == payload.author
            || membership.retired_recovery_keys.contains(&payload.author);
        if !known_author {
            report.quarantined_objects += 1;
            continue;
        }
        if local_d_hashes.insert(fh) {
            store.append_data_frame(&f)?;
            report.pulled_data += 1;
            known_d_wire.insert(expected_wire_hash);
        }
    }

    for f in &local_d {
        let wire = f.to_bytes()?;
        let wire_hash = FrameHash(hash_32(&wire));
        let key = format!("{d_prefix}{}.nyx", wire_hash.to_hex());
        if !remote_d_keys.contains(&key) && remote.put_if_absent(&key, &wire)? {
            report.pushed_data += 1;
        }
        known_d_wire.insert(wire_hash);
    }

    // 4. H9: Verify all active members' signed DeviceHead statements on remote!
    //    - Require exact filename-author match AND valid signature (`seen_valid_heads`), so deleting,
    //      corrupting, or substituting any anchored active peer's `.head` triggers RemoteRollbackDetected!
    //    - Stage `device_max_seq` updates and commit only after all checks pass.
    let remote_heads: BTreeSet<String> = remote.list(&h_prefix)?.into_iter().collect();
    let mut seen_valid_heads: BTreeSet<KeyId> = BTreeSet::new();
    let mut staged_device_max_seq = anchor.device_max_seq.clone();

    for hkey in &remote_heads {
        let Some(raw) = remote.get(hkey)? else {
            continue;
        };
        let Ok(signed_head) = ciborium::from_reader::<SignedDeviceHead, _>(raw.as_slice()) else {
            report.quarantined_objects += 1;
            continue;
        };
        let Ok(hp) = signed_head.verify_and_decode() else {
            report.quarantined_objects += 1;
            continue;
        };
        let expected_hkey = format!("{h_prefix}{}.head", hp.author.to_hex());
        if hkey != &expected_hkey {
            report.quarantined_objects += 1;
            continue;
        }
        if hp.vault_id != vid || !membership.is_active_member(hp.author) {
            continue;
        }
        seen_valid_heads.insert(hp.author);
        if let Some(&prev_seq) = anchor.device_max_seq.get(&hp.author)
            && hp.head_seq < prev_seq {
                return Err(SyncError::RemoteRollbackDetected(format!(
                    "device head rollback for {}",
                    hp.author.short_hex()
                )));
            }
        let is_self = identity.is_some_and(|d| d.sign_id() == hp.author);
        for mh in &hp.member_wire_hashes {
            if !known_m_wire.contains(mh) {
                if is_self {
                    return Err(SyncError::RemoteRollbackDetected(format!(
                        "remote withheld own member frame {}",
                        mh.short_hex()
                    )));
                }
                report.missing_peer_refs.push((hp.author, *mh));
            }
        }
        for dh in &hp.data_wire_hashes {
            if !known_d_wire.contains(dh) {
                if is_self {
                    return Err(SyncError::RemoteRollbackDetected(format!(
                        "remote withheld own data frame {}",
                        dh.short_hex()
                    )));
                }
                report.missing_peer_refs.push((hp.author, *dh));
            }
        }
        staged_device_max_seq.insert(hp.author, hp.head_seq);
    }

    // Detect deletion, corruption, OR cross-author substitution of any anchored active device's head!
    for &anchored_peer in anchor.device_max_seq.keys() {
        if membership.is_active_member(anchored_peer) && !seen_valid_heads.contains(&anchored_peer) {
            return Err(SyncError::RemoteRollbackDetected(format!(
                "remote deleted or corrupted device head for {}",
                anchored_peer.short_hex()
            )));
        }
    }
    anchor.device_max_seq = staged_device_max_seq;

    // 5. Publish our own signed DeviceHead statement so other devices detect remote withholding of our writes!
    if let Some(dev) = identity {
        let next_head_seq = anchor
            .device_max_seq
            .get(&dev.sign_id())
            .copied()
            .unwrap_or(0)
            + 1;
        let payload = DeviceHeadPayload {
            vault_id: vid,
            author: dev.sign_id(),
            head_seq: next_head_seq,
            member_wire_hashes: known_m_wire.iter().copied().collect(),
            data_wire_hashes: known_d_wire.iter().copied().collect(),
        };
        let signed = SignedDeviceHead::sign(dev, &payload)?;
        let mut raw = Vec::new();
        ciborium::into_writer(&signed, &mut raw).map_err(|e| SyncError::Codec(e.to_string()))?;
        let key = format!("{h_prefix}{}.head", dev.sign_id().to_hex());
        remote.put_overwrite(&key, &raw)?;
        anchor.device_max_seq.insert(dev.sign_id(), next_head_seq);
    }

    anchor.member_hashes = known_m_wire.into_iter().collect();
    anchor.data_hashes = known_d_wire.into_iter().collect();
    report.quarantined_objects += remote.take_quarantined_list_keys();

    Ok(report)
}

fn parse_key_hash(key: &str, prefix: &str) -> Option<FrameHash> {
    let hex_h = key.strip_prefix(prefix)?.strip_suffix(".nyx")?;
    let bytes = hex::decode(hex_h).ok()?;
    let arr: [u8; 32] = bytes.as_slice().try_into().ok()?;
    Some(FrameHash(arr))
}
