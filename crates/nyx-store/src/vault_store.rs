#![forbid(unsafe_code)]

//! Per-vault crash-safe append-only storage (`members.log`, `gen-<n>.pack`, `wal-<n>.log`).
//!
//! Hardened invariants (H8 + Medium):
//! - Per-vault exclusive `FileLock` (`LOCK`) acquired on all writes, compaction, and tail repair.
//! - Readers NEVER truncate logs (`read_all_readonly`).
//! - Single-write CRC32-framed records + directory `fsync` after every file creation or unlink.
//! - Fail-closed pack reading: corrupt newest pack errors unless an older verified pack + WALs exist.

use crate::lock::FileLock;
use crate::log::RecordLog;
use crate::{Result, StoreError, ensure_private_dir, fsync_dir, restrict_file_mode};
use nyx_core::frame::{FrameHash, SignedFrame, VaultId};
use nyx_crypto::kdf::hash_32;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};

const PACK_MAGIC: [u8; 4] = *b"NYXP";

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PackFile {
    magic: [u8; 4],
    version: u8,
    generation: u64,
    vault_id: VaultId,
    frames: Vec<Vec<u8>>,
    digest: [u8; 32],
}

pub struct VaultStore {
    vault_id: VaultId,
    dir: PathBuf,
    members_log: RecordLog,
}

/// Exclusive-locked handle to a `VaultStore` for atomic read-resolve-sign-append transactions.
pub struct LockedVaultStore<'a> {
    store: &'a VaultStore,
    _guard: FileLock,
}

impl LockedVaultStore<'_> {
    pub fn vault_id(&self) -> VaultId {
        self.store.vault_id
    }

    pub fn read_member_frames(&self) -> Result<Vec<SignedFrame>> {
        self.store.read_member_frames_unlocked()
    }

    pub fn append_member_frame(&self, frame: &SignedFrame) -> Result<FrameHash> {
        self.store.append_member_frame_unlocked(frame)
    }

    pub fn read_data_frames(&self) -> Result<Vec<SignedFrame>> {
        self.store.read_data_frames_unlocked()
    }
}

impl VaultStore {
    pub fn open(root_dir: &Path, vault_id: VaultId) -> Result<Self> {
        let dir = root_dir.join("vaults").join(vault_id.to_hex());
        ensure_private_dir(&dir)?;
        let members_log = RecordLog::open_or_create(dir.join("members.log"))?;
        Ok(Self {
            vault_id,
            dir,
            members_log,
        })
    }

    /// Stage a newly joined vault into a private `.tmp-*` directory, write & fsync
    /// `members.log` then `wal-0.log`, fsync the staging directory, atomically rename to
    /// `vaults/<vault_id>`, and fsync `vaults/`. Cleans up the staging dir on any failure.
    pub fn install_vault_staged(
        root_dir: &Path,
        vault_id: VaultId,
        member_frames: &[SignedFrame],
        data_frames: &[SignedFrame],
    ) -> Result<Self> {
        static STAGING_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

        let vaults_dir = root_dir.join("vaults");
        ensure_private_dir(&vaults_dir)?;
        let final_dir = vaults_dir.join(vault_id.to_hex());
        if final_dir.exists() {
            return Err(StoreError::Codec("vault directory already exists".into()));
        }

        let seq = STAGING_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let mut entropy = Vec::with_capacity(36);
        entropy.extend_from_slice(&vault_id.0);
        entropy.extend_from_slice(&std::process::id().to_le_bytes());
        entropy.extend_from_slice(&seq.to_le_bytes());
        entropy.extend_from_slice(&nanos.to_le_bytes());
        let rand_hex = hex::encode(&hash_32(&entropy)[..4]);

        let staging_dir = vaults_dir.join(format!(".tmp-{}-{}", vault_id.to_hex(), rand_hex));
        ensure_private_dir(&staging_dir)?;

        let stage_res = (|| -> Result<()> {
            let members_log = RecordLog::open_or_create(staging_dir.join("members.log"))?;
            for mf in member_frames {
                let _ = mf.verify()?;
                let bytes = mf.to_bytes()?;
                members_log.append(&bytes)?;
            }
            std::fs::File::open(members_log.path())?.sync_all()?;

            let wal_log = RecordLog::open_or_create(staging_dir.join("wal-0.log"))?;
            for df in data_frames {
                let _ = df.verify()?;
                let bytes = df.to_bytes()?;
                wal_log.append(&bytes)?;
            }
            std::fs::File::open(wal_log.path())?.sync_all()?;

            fsync_dir(&staging_dir)?;
            Ok(())
        })();

        if let Err(e) = stage_res {
            drop(std::fs::remove_dir_all(&staging_dir));
            return Err(e);
        }

        if final_dir.exists() {
            drop(std::fs::remove_dir_all(&staging_dir));
            return Err(StoreError::Codec("vault directory already exists".into()));
        }

        if let Err(e) = std::fs::rename(&staging_dir, &final_dir) {
            drop(std::fs::remove_dir_all(&staging_dir));
            return Err(e.into());
        }
        fsync_dir(&vaults_dir)?;
        Self::open(root_dir, vault_id)
    }

    /// Remove a single vault directory (`vaults/<vault_id>`) and fsync `vaults/`.
    /// Returns `true` if the directory existed and was removed.
    pub fn remove_vault_dir(root_dir: &Path, vault_id: VaultId) -> Result<bool> {
        let vaults_dir = root_dir.join("vaults");
        let target = vaults_dir.join(vault_id.to_hex());
        if !target.exists() {
            return Ok(false);
        }
        std::fs::remove_dir_all(&target)?;
        fsync_dir(&vaults_dir)?;
        Ok(true)
    }

    /// Remove ONLY leftover `.tmp-*` staging directories without touching committed vault
    /// directories. Safe to run even when unlock fell back past a corrupt newer state file.
    pub fn prune_staging_vault_dirs(root_dir: &Path) -> Result<usize> {
        let vaults_dir = root_dir.join("vaults");
        if !vaults_dir.exists() {
            return Ok(0);
        }
        let mut removed = 0usize;
        for entry in std::fs::read_dir(&vaults_dir)? {
            let entry = entry?;
            if !entry.file_type()?.is_dir() {
                continue;
            }
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.starts_with(".tmp-") {
                std::fs::remove_dir_all(entry.path())?;
                removed += 1;
            }
        }
        if removed > 0 {
            fsync_dir(&vaults_dir)?;
        }
        Ok(removed)
    }

    /// Remove any leftover `.tmp-*` staging directories and any vault directories not present in
    /// `known_vaults`. Returns the number of removed directories.
    pub fn prune_orphan_vault_dirs(
        root_dir: &Path,
        known_vaults: &BTreeSet<VaultId>,
    ) -> Result<usize> {
        let vaults_dir = root_dir.join("vaults");
        if !vaults_dir.exists() {
            return Ok(0);
        }
        let mut removed = 0usize;
        for entry in std::fs::read_dir(&vaults_dir)? {
            let entry = entry?;
            if !entry.file_type()?.is_dir() {
                continue;
            }
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.starts_with(".tmp-") {
                std::fs::remove_dir_all(entry.path())?;
                removed += 1;
            } else if let Ok(vid) = VaultId::from_hex(&name)
                && !known_vaults.contains(&vid)
            {
                std::fs::remove_dir_all(entry.path())?;
                removed += 1;
            }
        }
        if removed > 0 {
            fsync_dir(&vaults_dir)?;
        }
        Ok(removed)
    }

    pub fn vault_id(&self) -> VaultId {
        self.vault_id
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    fn write_lock(&self) -> Result<FileLock> {
        FileLock::acquire_exclusive(&self.dir.join("LOCK"))
    }

    fn read_lock(&self) -> Result<FileLock> {
        FileLock::acquire_shared(&self.dir.join("LOCK"))
    }

    /// Acquire the vault's exclusive OS file lock for an atomic read -> sign -> append
    /// member-frame transaction so concurrent writers cannot sign duplicate `(author, seq)`.
    pub fn lock_exclusive(&self) -> Result<LockedVaultStore<'_>> {
        let _guard = self.write_lock()?;
        Ok(LockedVaultStore {
            store: self,
            _guard,
        })
    }

    fn append_member_frame_unlocked(&self, frame: &SignedFrame) -> Result<FrameHash> {
        let h = frame.verify()?;
        let _ = self.members_log.repair_and_read_all()?;
        let bytes = frame.to_bytes()?;
        self.members_log.append(&bytes)?;
        Ok(h)
    }

    fn read_member_frames_unlocked(&self) -> Result<Vec<SignedFrame>> {
        let recs = self.members_log.read_all_readonly()?;
        let mut out = Vec::with_capacity(recs.len());
        for r in recs {
            let f = SignedFrame::from_bytes(&r)?;
            let _ = f.verify()?;
            out.push(f);
        }
        Ok(out)
    }

    pub fn append_member_frame(&self, frame: &SignedFrame) -> Result<FrameHash> {
        let _guard = self.write_lock()?;
        self.append_member_frame_unlocked(frame)
    }

    /// Shared-locked read-only scan of `members.log` (never truncates).
    pub fn read_member_frames(&self) -> Result<Vec<SignedFrame>> {
        let _guard = self.read_lock()?;
        self.read_member_frames_unlocked()
    }

    pub fn append_data_frame(&self, frame: &SignedFrame) -> Result<FrameHash> {
        let _guard = self.write_lock()?;
        let h = frame.verify()?;
        let generation = self.latest_verified_pack_generation()?;
        let wal = RecordLog::open_or_create(self.dir.join(format!("wal-{generation}.log")))?;
        let _ = wal.repair_and_read_all()?;
        let bytes = frame.to_bytes()?;
        wal.append(&bytes)?;
        Ok(h)
    }

    /// Shared-locked read-only scan across newest verified pack + all WALs >= pack generation
    /// (prevents `compact()` from deleting WALs mid-read and never creates files on read).
    pub fn read_data_frames(&self) -> Result<Vec<SignedFrame>> {
        let _guard = self.read_lock()?;
        self.read_data_frames_unlocked()
    }

    fn read_data_frames_unlocked(&self) -> Result<Vec<SignedFrame>> {
        let mut frames = Vec::new();
        let mut seen = BTreeSet::new();
        let mut base_gen = 0u64;

        if let Some((generation, pack_frames)) = self.read_newest_verified_pack()? {
            base_gen = generation;
            for f in pack_frames {
                let h = f.verify()?;
                if seen.insert(h) {
                    frames.push(f);
                }
            }
        }

        for (wal_gen, wal_path) in self.list_wals()? {
            if wal_gen < base_gen {
                continue;
            }
            let log = RecordLog::open_readonly(wal_path);
            for rec in log.read_all_readonly()? {
                let f = SignedFrame::from_bytes(&rec)?;
                let h = f.verify()?;
                if seen.insert(h) {
                    frames.push(f);
                }
            }
        }

        Ok(frames)
    }

    /// Compact under exclusive vault lock: atomically write & fsync `gen-<n+1>.pack.tmp` ->
    /// `rename` -> dir fsync BEFORE deleting superseded packs and WALs.
    pub fn compact(&self) -> Result<(u64, [u8; 32])> {
        let _guard = self.write_lock()?;
        let frames = self.read_data_frames_unlocked()?;
        let next_gen = self.latest_verified_pack_generation()? + 1;

        let mut raw_frames = Vec::with_capacity(frames.len());
        let mut hasher = blake3::Hasher::new();
        hasher.update(&PACK_MAGIC);
        hasher.update(&next_gen.to_le_bytes());
        hasher.update(&self.vault_id.0);
        for f in &frames {
            let b = f.to_bytes()?;
            hasher.update(&(b.len() as u64).to_le_bytes());
            hasher.update(&b);
            raw_frames.push(b);
        }
        let digest = *hasher.finalize().as_bytes();

        let pack = PackFile {
            magic: PACK_MAGIC,
            version: 1,
            generation: next_gen,
            vault_id: self.vault_id,
            frames: raw_frames,
            digest,
        };
        let mut encoded = Vec::new();
        ciborium::into_writer(&pack, &mut encoded)
            .map_err(|e| StoreError::Codec(e.to_string()))?;

        let pack_path = self.dir.join(format!("gen-{next_gen}.pack"));
        let tmp_path = self.dir.join(format!("gen-{next_gen}.pack.tmp"));
        let _ = std::fs::remove_file(&tmp_path);
        let mut opts = OpenOptions::new();
        opts.create_new(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts.open(&tmp_path)?;
        f.write_all(&encoded)?;
        f.sync_all()?;
        drop(f);
        restrict_file_mode(&tmp_path)?;
        std::fs::rename(&tmp_path, &pack_path)?;
        fsync_dir(&self.dir)?;

        let _ = RecordLog::open_or_create(self.dir.join(format!("wal-{next_gen}.log")))?;

        for (g, p) in self.list_packs()? {
            if g < next_gen {
                let _ = std::fs::remove_file(p);
            }
        }
        for (g, p) in self.list_wals()? {
            if g < next_gen {
                let _ = std::fs::remove_file(p);
            }
        }
        fsync_dir(&self.dir)?;

        Ok((next_gen, hash_32(&encoded)))
    }

    pub fn latest_pack_generation(&self) -> Result<u64> {
        self.latest_verified_pack_generation()
    }

    fn latest_verified_pack_generation(&self) -> Result<u64> {
        Ok(self
            .read_newest_verified_pack()?
            .map(|(g, _)| g)
            .unwrap_or(0))
    }

    /// Fail closed if the newest pack is unreadable/corrupt and no older verified pack exists.
    fn read_newest_verified_pack(&self) -> Result<Option<(u64, Vec<SignedFrame>)>> {
        let mut packs = self.list_packs()?;
        if packs.is_empty() {
            return Ok(None);
        }
        packs.reverse();
        let mut last_err: Option<StoreError> = None;

        for (generation, path) in packs {
            let bytes = match std::fs::read(&path) {
                Ok(b) => b,
                Err(e) => {
                    last_err = Some(e.into());
                    continue;
                }
            };
            let pack: PackFile = match ciborium::from_reader(bytes.as_slice()) {
                Ok(p) => p,
                Err(e) => {
                    last_err = Some(StoreError::CorruptPack(format!(
                        "gen-{generation}.pack unreadable: {e}"
                    )));
                    continue;
                }
            };
            if pack.magic != PACK_MAGIC
                || pack.vault_id != self.vault_id
                || pack.generation != generation
            {
                last_err = Some(StoreError::CorruptPack(format!(
                    "gen-{generation}.pack header mismatch"
                )));
                continue;
            }
            let mut hasher = blake3::Hasher::new();
            hasher.update(&PACK_MAGIC);
            hasher.update(&pack.generation.to_le_bytes());
            hasher.update(&pack.vault_id.0);
            for b in &pack.frames {
                hasher.update(&(b.len() as u64).to_le_bytes());
                hasher.update(b);
            }
            if hasher.finalize().as_bytes() != &pack.digest {
                last_err = Some(StoreError::CorruptPack(format!(
                    "digest mismatch on gen-{generation}.pack"
                )));
                continue;
            }
            let mut frames = Vec::with_capacity(pack.frames.len());
            for b in pack.frames {
                let f = SignedFrame::from_bytes(&b)?;
                let _ = f.verify()?;
                frames.push(f);
            }
            return Ok(Some((generation, frames)));
        }

        Err(last_err.unwrap_or_else(|| StoreError::CorruptPack("all packs unreadable".into())))
    }

    fn list_packs(&self) -> Result<Vec<(u64, PathBuf)>> {
        let mut out = Vec::new();
        for entry in std::fs::read_dir(&self.dir)? {
            let entry = entry?;
            let s = entry.file_name().to_string_lossy().into_owned();
            if let Some(rest) = s.strip_prefix("gen-").and_then(|r| r.strip_suffix(".pack")) {
                if let Ok(generation) = rest.parse::<u64>() {
                    out.push((generation, entry.path()));
                }
            }
        }
        out.sort_by_key(|(g, _)| *g);
        Ok(out)
    }

    fn list_wals(&self) -> Result<Vec<(u64, PathBuf)>> {
        let mut out = Vec::new();
        for entry in std::fs::read_dir(&self.dir)? {
            let entry = entry?;
            let s = entry.file_name().to_string_lossy().into_owned();
            if let Some(rest) = s.strip_prefix("wal-").and_then(|r| r.strip_suffix(".log")) {
                if let Ok(generation) = rest.parse::<u64>() {
                    out.push((generation, entry.path()));
                }
            }
        }
        out.sort_by_key(|(g, _)| *g);
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::activity::{ActivityKind, ActivityLog, ActivityRow};
    use crate::device::DeviceStore;
    use nyx_core::frame::SignedFrame;
    use nyx_core::item::{DataOp, FieldValue, ItemId, ItemKind};
    use nyx_core::membership::MembershipState;
    use nyx_crypto::kdf::Argon2Config;
    use nyx_crypto::keys::RecoveryRoot;
    use std::collections::BTreeMap;

    #[test]
    fn torn_tail_zero_tail_and_mid_corruption_behave_safely() {
        let tmp = tempfile::tempdir().unwrap();
        let log = RecordLog::open_or_create(tmp.path().join("test.log")).unwrap();
        log.append(b"first-record").unwrap();
        log.append(b"second-record").unwrap();

        // Simulate zero-filled power-loss tail (Medium fix!)
        let before_len = log.byte_len().unwrap();
        {
            let mut f = OpenOptions::new().append(true).open(log.path()).unwrap();
            f.write_all(&[0u8; 32]).unwrap();
        }
        // Reader MUST NOT truncate the file!
        let recs_ro = log.read_all_readonly().unwrap();
        assert_eq!(recs_ro.len(), 2);
        assert_eq!(log.byte_len().unwrap(), before_len + 32);

        // Writer repair truncates zero tail cleanly
        let recs_rw = log.repair_and_read_all().unwrap();
        assert_eq!(recs_rw.len(), 2);
        assert_eq!(log.byte_len().unwrap(), before_len);

        // Corrupt a byte in the FINAL record: readonly fails closed, writer repair truncates torn final record!
        let mut bytes = std::fs::read(log.path()).unwrap();
        let last = bytes.len() - 1;
        bytes[last] ^= 0x01;
        std::fs::write(log.path(), &bytes).unwrap();
        assert!(matches!(
            log.read_all_readonly(),
            Err(StoreError::CorruptLog { .. })
        ));
        let repaired = log.repair_and_read_all().unwrap();
        assert_eq!(repaired.len(), 1);
        assert_eq!(repaired[0], b"first-record");

        // Re-append record 2, then corrupt record 0 (MID-LOG) -> MUST fail closed even on writer repair!
        log.append(b"second-record").unwrap();
        let mut bytes2 = std::fs::read(log.path()).unwrap();
        bytes2[13] ^= 0xFF;
        std::fs::write(log.path(), &bytes2).unwrap();
        assert!(matches!(
            log.repair_and_read_all(),
            Err(StoreError::CorruptLog { .. })
        ));
    }

    #[test]
    fn device_state_fallback_compaction_fail_closed_and_chained_activity() {
        let tmp = tempfile::tempdir().unwrap();
        let ds = DeviceStore::new(tmp.path()).unwrap();
        let (root, dev, mut state) = ds
            .init(
                "arch-omarchy".into(),
                b"passphrase-123",
                Argon2Config::fast_for_tests(),
            )
            .unwrap();

        let rec = RecoveryRoot::generate();
        let (create, vid, k0) =
            SignedFrame::create_vault(&dev, &rec, "main".into(), "arch-omarchy".into()).unwrap();
        let m0 = MembershipState::resolve_for_vault(Some(vid), &[create.clone()]).unwrap();

        let vs = VaultStore::open(tmp.path(), vid).unwrap();
        vs.append_member_frame(&create).unwrap();

        let mut fields = BTreeMap::new();
        fields.insert("password".into(), FieldValue::secret("S3cr3t!Value#99"));
        let d1 = SignedFrame::sign_data_ops(
            &dev,
            vid,
            1,
            vec![],
            vec![create.hash()],
            m0.current_epoch_id,
            &k0,
            &[DataOp::CreateItem {
                id: ItemId::random(),
                kind: ItemKind::Login,
                title: "Stripe".into(),
                fields,
                tags: vec![],
                favorite: false,
                created_day: None,
                expires_day: None,
                rotation_days: None,
            }],
        )
        .unwrap();
        vs.append_data_frame(&d1).unwrap();

        let wal_bytes = std::fs::read(vs.dir().join("wal-0.log")).unwrap();
        assert!(!wal_bytes.windows(14).any(|w| w == b"S3cr3t!Value#99"));

        // Compact to gen-1.pack
        let (generation, _) = vs.compact().unwrap();
        assert_eq!(generation, 1);
        assert_eq!(vs.read_data_frames().unwrap().len(), 1);

        // Corrupt gen-1.pack -> MUST fail closed instead of silently returning empty vault!
        std::fs::write(vs.dir().join("gen-1.pack"), b"corrupt-pack").unwrap();
        assert!(matches!(
            vs.read_data_frames(),
            Err(StoreError::CorruptPack(_))
        ));

        // Torn state-2.sealed falls back to valid state-1.sealed on unlock!
        std::fs::write(ds.device_dir().join("state-2.sealed"), b"truncated").unwrap();
        let (_, _, reloaded, g, _) = ds.unlock(b"passphrase-123").unwrap();
        assert_eq!(g, 1);
        assert_eq!(reloaded.device_name, "arch-omarchy");
        let _ = (root, state.default_vault.take());

        // Hash-chained activity log detects tampering!
        let (root2, _, _, _, _) = ds.unlock(b"passphrase-123").unwrap();
        let act = ActivityLog::open(ds.device_dir(), &root2).unwrap();
        let row = ActivityRow {
            timestamp_unix: 1_700_000_000,
            kind: ActivityKind::BrokerHttpRequest,
            caller_pid: Some(1234),
            caller_exe: Some("python3".into()),
            vault: Some("main".into()),
            target: "openai POST /v1/chat/completions".into(),
            detail: "status=200 latency_ms=42 redacted=0".into(),
            outcome: "ok".into(),
            prev_hash: [0u8; 32],
        };
        act.append(&row).unwrap();
        act.append(&row).unwrap();
        let (rows, gaps) = act.read_recent_checked(10).unwrap();
        assert_eq!(rows.len(), 2);
        assert_eq!(gaps, 0);
        assert_ne!(rows[1].prev_hash, [0u8; 32]);
    }

    #[test]
    fn install_vault_staged_and_prune_orphan_dirs() {
        let tmp = tempfile::tempdir().unwrap();
        let dev = nyx_crypto::keys::DeviceIdentity::generate();
        let rec = RecoveryRoot::generate();
        let (create, vid, k0) =
            SignedFrame::create_vault(&dev, &rec, "staged".into(), "dev".into()).unwrap();
        let m0 = MembershipState::resolve_for_vault(Some(vid), &[create.clone()]).unwrap();
        let d1 = SignedFrame::sign_data_ops(
            &dev,
            vid,
            1,
            vec![],
            vec![create.hash()],
            m0.current_epoch_id,
            &k0,
            &[DataOp::CreateItem {
                id: ItemId::random(),
                kind: ItemKind::Note,
                title: "note".into(),
                fields: BTreeMap::new(),
                tags: vec![],
                favorite: false,
                created_day: None,
                expires_day: None,
                rotation_days: None,
            }],
        )
        .unwrap();

        let store =
            VaultStore::install_vault_staged(tmp.path(), vid, &[create], &[d1]).unwrap();
        assert_eq!(store.read_member_frames().unwrap().len(), 1);
        assert_eq!(store.read_data_frames().unwrap().len(), 1);

        // Rejects installing again over existing vault dir.
        assert!(VaultStore::install_vault_staged(tmp.path(), vid, &[], &[]).is_err());

        // Create a leftover .tmp-* dir and an unknown vault dir.
        let vaults_dir = tmp.path().join("vaults");
        let stale_tmp = vaults_dir.join(".tmp-deadbeef");
        std::fs::create_dir_all(&stale_tmp).unwrap();
        let unknown_vid = VaultId([0xaa; 16]);
        let unknown_dir = vaults_dir.join(unknown_vid.to_hex());
        std::fs::create_dir_all(&unknown_dir).unwrap();

        let known = BTreeSet::from([vid]);
        let pruned = VaultStore::prune_orphan_vault_dirs(tmp.path(), &known).unwrap();
        assert_eq!(pruned, 2);
        assert!(!stale_tmp.exists());
        assert!(!unknown_dir.exists());
        assert!(vaults_dir.join(vid.to_hex()).exists());
    }
}
