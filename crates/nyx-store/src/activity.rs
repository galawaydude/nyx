#![forbid(unsafe_code)]

//! Hash-chained, encrypted, append-only activity & broker audit log (metadata only — never secret values).

use crate::Result;
use crate::lock::FileLock;
use crate::log::RecordLog;
use nyx_crypto::aead::{open, seal};
use nyx_crypto::kdf::{derive_key_parts, hash_32};
use nyx_crypto::mem::LockedSecret;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

const ACTIVITY_AAD: &[u8] = b"nyx/v2/activity-row";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum ActivityKind {
    Unlock,
    Lock,
    ResolveRun,
    ResolveInject,
    ResolveRead,
    BrokerHttpRequest,
    BrokerSshSign,
    BrokerPolicyDeny,
    McpToolCall,
    SendCreate,
    SendPickup,
    SyncBatch,
    MemberChange,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ActivityRow {
    pub timestamp_unix: u64,
    pub kind: ActivityKind,
    pub caller_pid: Option<u32>,
    pub caller_exe: Option<String>,
    pub vault: Option<String>,
    pub target: String,
    pub detail: String,
    pub outcome: String,
    #[serde(default)]
    pub prev_hash: [u8; 32],
}

pub struct ActivityLog {
    lock_path: PathBuf,
    log: RecordLog,
    key: [u8; 32],
}

impl ActivityLog {
    pub fn open(device_dir: &Path, device_root: &LockedSecret<32>) -> Result<Self> {
        let log = RecordLog::open_or_create(device_dir.join("activity.log"))?;
        let key = derive_key_parts("nyx/v2/activity-log-key", &[device_root.as_bytes()]);
        Ok(Self {
            lock_path: device_dir.join("ACTIVITY.LOCK"),
            log,
            key,
        })
    }

    /// Append a hash-chained encrypted activity row.
    pub fn append(&self, row: &ActivityRow) -> Result<()> {
        let _guard = FileLock::acquire_exclusive(&self.lock_path)?;
        let prev_records = self.log.repair_and_read_all().unwrap_or_default();
        let prev_hash = prev_records
            .last()
            .map(|r| hash_32(r))
            .unwrap_or([0u8; 32]);

        let mut chained = row.clone();
        chained.prev_hash = prev_hash;

        let json =
            serde_json::to_vec(&chained).map_err(|e| crate::StoreError::Codec(e.to_string()))?;
        let sealed = seal(&self.key, ACTIVITY_AAD, &json)?;
        self.log.append(&sealed)
    }

    /// Read up to `limit` most recent rows, verifying hash-chain continuity and reporting any gaps/tampering.
    pub fn read_recent_checked(&self, limit: usize) -> Result<(Vec<ActivityRow>, usize)> {
        let raw_records = self.log.read_all_readonly()?;
        let mut all_rows = Vec::with_capacity(raw_records.len());
        let mut expected_prev = [0u8; 32];
        let mut gaps = 0usize;

        for rec in &raw_records {
            match open(&self.key, ACTIVITY_AAD, rec)
                .ok()
                .and_then(|pt| serde_json::from_slice::<ActivityRow>(&pt).ok())
            {
                Some(row) => {
                    if row.prev_hash != expected_prev {
                        gaps += 1;
                    }
                    expected_prev = hash_32(rec);
                    all_rows.push(row);
                }
                None => {
                    gaps += 1;
                    expected_prev = hash_32(rec);
                }
            }
        }

        let start = all_rows.len().saturating_sub(limit);
        Ok((all_rows.split_off(start), gaps))
    }

    pub fn read_recent(&self, limit: usize) -> Result<Vec<ActivityRow>> {
        Ok(self.read_recent_checked(limit)?.0)
    }
}
