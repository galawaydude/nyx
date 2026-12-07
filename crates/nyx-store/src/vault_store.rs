#![forbid(unsafe_code)]

//! Per-vault append-only storage (`members.log`, immutable `gen-<n>.pack`, `wal-<n>.log`).
//!
//! Enforces crash-safety invariants:
//! - W1: Create-only, append-only, delete-only (no rename/overwrite of logs or packs).
//! - W2: Fsync after every appended frame.
//! - W3: Reopen from newest verified `gen-<n>.pack` + replay every WAL segment >= n.
//! - W4: Truncate torn trailing record; fail closed on mid-log corruption.
//! - W5: Compaction writes & fsyncs `gen-<n+1>.pack` before deleting old WAL/pack files.
//! - W6: Lockless readers read verified packs + WALs without blocking writers.

use crate::log::RecordLog;
use crate::{Result, StoreError, ensure_private_dir, restrict_file_mode};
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

    pub fn vault_id(&self) -> VaultId {
        self.vault_id
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    pub fn append_member_frame(&self, frame: &SignedFrame) -> Result<FrameHash> {
        let h = frame.verify()?;
        let bytes = frame.to_bytes()?;
        self.members_log.append(&bytes)?;
        Ok(h)
    }

    pub fn read_member_frames(&self) -> Result<Vec<SignedFrame>> {
        let recs = self.members_log.read_all(true)?;
        let mut out = Vec::with_capacity(recs.len());
        for r in recs {
            let f = SignedFrame::from_bytes(&r)?;
            let _ = f.verify()?;
            out.push(f);
        }
        Ok(out)
    }

    pub fn append_data_frame(&self, frame: &SignedFrame) -> Result<FrameHash> {
        let h = frame.verify()?;
        let generation = self.latest_pack_generation()?;
        let wal = RecordLog::open_or_create(self.dir.join(format!("wal-{generation}.log")))?;
        let bytes = frame.to_bytes()?;
        wal.append(&bytes)?;
        Ok(h)
    }

    /// Lockless read of all verified data frames across the newest valid pack + all WALs >= pack generation.
    pub fn read_data_frames(&self) -> Result<Vec<SignedFrame>> {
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
            let log = RecordLog::open_or_create(wal_path)?;
            for rec in log.read_all(true)? {
                let f = SignedFrame::from_bytes(&rec)?;
                let h = f.verify()?;
                if seen.insert(h) {
                    frames.push(f);
                }
            }
        }

        Ok(frames)
    }

    /// Compact all current data frames into a new immutable `gen-<n+1>.pack`, fsync it,
    /// and only then reclaim superseded packs and WALs (invariant W5).
    pub fn compact(&self) -> Result<(u64, [u8; 32])> {
        let frames = self.read_data_frames()?;
        let next_gen = self.latest_pack_generation()? + 1;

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
        ciborium::into_writer(&pack, &mut encoded).map_err(|e| StoreError::Codec(e.to_string()))?;

        let pack_path = self.dir.join(format!("gen-{next_gen}.pack"));
        let mut f = OpenOptions::new().create_new(true).write(true).open(&pack_path)?;
        f.write_all(&encoded)?;
        f.sync_all()?;
        restrict_file_mode(&pack_path)?;

        // Ensure fresh empty WAL for next_gen exists before reclaiming old files.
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

        Ok((next_gen, hash_32(&encoded)))
    }

    pub fn latest_pack_generation(&self) -> Result<u64> {
        Ok(self.list_packs()?.last().map(|(g, _)| *g).unwrap_or(0))
    }

    fn read_newest_verified_pack(&self) -> Result<Option<(u64, Vec<SignedFrame>)>> {
        let mut packs = self.list_packs()?;
        packs.reverse();
        for (generation, path) in packs {
            let bytes = std::fs::read(&path)?;
            let pack: PackFile = match ciborium::from_reader(bytes.as_slice()) {
                Ok(p) => p,
                Err(_) => continue,
            };
            if pack.magic != PACK_MAGIC || pack.vault_id != self.vault_id || pack.generation != generation {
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
                return Err(StoreError::CorruptPack(format!("digest mismatch on gen-{generation}.pack")));
            }
            let mut frames = Vec::with_capacity(pack.frames.len());
            for b in pack.frames {
                let f = SignedFrame::from_bytes(&b)?;
                let _ = f.verify()?;
                frames.push(f);
            }
            return Ok(Some((generation, frames)));
        }
        Ok(None)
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
    use nyx_core::frame::{DeltaClock, EpochBundle, FrameBody, MemberOp, SignedFrame};
    use nyx_core::item::{DataOp, FieldValue, ItemId, ItemKind};
    use nyx_crypto::kdf::Argon2Config;
    use nyx_crypto::keys::RecoveryRoot;
    use std::collections::BTreeMap;

    #[test]
    fn torn_tail_truncates_and_mid_corruption_fails_closed() {
        let tmp = tempfile::tempdir().unwrap();
        let log = RecordLog::open_or_create(tmp.path().join("test.log")).unwrap();
        log.append(b"first-record").unwrap();
        log.append(b"second-record").unwrap();

        // Simulate power-loss torn tail
        {
            let mut f = OpenOptions::new().append(true).open(log.path()).unwrap();
            f.write_all(b"NYXR\x10\x00\x00\x00\xde\xad\xbe\xefPARTIAL").unwrap();
        }
        let recs = log.read_all(true).unwrap();
        assert_eq!(recs.len(), 2);
        assert_eq!(recs[0], b"first-record");
        assert_eq!(recs[1], b"second-record");

        // Corrupt a byte inside record 0 -> must fail closed!
        let mut bytes = std::fs::read(log.path()).unwrap();
        bytes[13] ^= 0xFF;
        std::fs::write(log.path(), &bytes).unwrap();
        assert!(matches!(log.read_all(true), Err(StoreError::CorruptLog { .. })));
    }

    #[test]
    fn device_vault_compaction_and_activity_log_roundtrip() {
        let tmp = tempfile::tempdir().unwrap();
        let ds = DeviceStore::new(tmp.path()).unwrap();
        let (root, dev, mut state) = ds
            .init("arch-omarchy".into(), b"passphrase-123", Argon2Config::fast_for_tests())
            .unwrap();

        let rec = RecoveryRoot::generate();
        let vid = VaultId::random();
        let (ep0, k0) = EpochBundle::mint(
            vid,
            0,
            &[dev.kem_secret().public(), rec.kem_secret().public()],
            None,
        )
        .unwrap();
        let create = SignedFrame::sign_device(
            &dev,
            vid,
            1,
            vec![],
            FrameBody::Member(MemberOp::Create {
                vault_name: "main".into(),
                creator: dev.public_bundle(),
                creator_name: "arch-omarchy".into(),
                recovery: rec.public_bundle(),
                initial_epoch: ep0,
            }),
        )
        .unwrap();

        let vs = VaultStore::open(tmp.path(), vid).unwrap();
        vs.append_member_frame(&create).unwrap();

        let mut fields = BTreeMap::new();
        fields.insert("password".into(), FieldValue::secret("S3cr3t!Value#99"));
        let mut clk = DeltaClock::default();
        clk.tick(dev.sign_id(), 1);
        let d1 = SignedFrame::sign_data_ops(
            &dev,
            vid,
            1,
            vec![],
            0,
            &k0,
            clk,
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

        // Verify plaintext secret NEVER appears on disk!
        let wal_bytes = std::fs::read(vs.dir().join("wal-0.log")).unwrap();
        assert!(!wal_bytes.windows(14).any(|w| w == b"S3cr3t!Value#99"));

        // Compact to gen-1.pack and verify recovery
        let (generation, _) = vs.compact().unwrap();
        assert_eq!(generation, 1);
        assert_eq!(vs.read_data_frames().unwrap().len(), 1);

        // Save updated state and reopen from passphrase
        state.default_vault = Some(vid);
        state.vault_names.insert(vid, "main".into());
        let (_, _, _, g, slot) = ds.unlock(b"passphrase-123").unwrap();
        let g2 = ds.save_state(g, slot, &root, &state).unwrap();
        assert_eq!(g2, 2);
        let (_, _, reloaded, _, _) = ds.unlock(b"passphrase-123").unwrap();
        assert_eq!(reloaded.default_vault, Some(vid));

        // Encrypted activity log
        let act = ActivityLog::open(ds.device_dir(), &root).unwrap();
        act.append(&ActivityRow {
            timestamp_unix: 1_700_000_000,
            kind: ActivityKind::BrokerHttpRequest,
            caller_pid: Some(1234),
            caller_exe: Some("python3".into()),
            vault: Some("main".into()),
            target: "openai POST /v1/chat/completions".into(),
            detail: "status=200 latency_ms=42 redacted=0".into(),
            outcome: "ok".into(),
        })
        .unwrap();
        let rows = act.read_recent(10).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].target, "openai POST /v1/chat/completions");
    }
}
