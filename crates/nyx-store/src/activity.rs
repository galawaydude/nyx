#![forbid(unsafe_code)]

//! Encrypted, append-only activity & broker audit log (metadata only — never secret values).

use crate::Result;
use crate::log::RecordLog;
use nyx_crypto::aead::{open, seal};
use nyx_crypto::kdf::derive_key_parts;
use nyx_crypto::mem::LockedSecret;
use serde::{Deserialize, Serialize};
use std::path::Path;

const ACTIVITY_AAD: &[u8] = b"nyx/v1/activity-row";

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
}

pub struct ActivityLog {
    log: RecordLog,
    key: [u8; 32],
}

impl ActivityLog {
    pub fn open(device_dir: &Path, device_root: &LockedSecret<32>) -> Result<Self> {
        let log = RecordLog::open_or_create(device_dir.join("activity.log"))?;
        let key = derive_key_parts("nyx/v1/activity-log-key", &[device_root.as_bytes()]);
        Ok(Self { log, key })
    }

    pub fn append(&self, row: &ActivityRow) -> Result<()> {
        let json = serde_json::to_vec(row).map_err(|e| crate::StoreError::Codec(e.to_string()))?;
        let sealed = seal(&self.key, ACTIVITY_AAD, &json)?;
        self.log.append(&sealed)
    }

    pub fn read_recent(&self, limit: usize) -> Result<Vec<ActivityRow>> {
        let raw_records = self.log.read_all(true)?;
        let start = raw_records.len().saturating_sub(limit);
        let mut rows = Vec::with_capacity(raw_records.len() - start);
        for rec in &raw_records[start..] {
            if let Ok(pt) = open(&self.key, ACTIVITY_AAD, rec) {
                if let Ok(row) = serde_json::from_slice::<ActivityRow>(&pt) {
                    rows.push(row);
                }
            }
        }
        Ok(rows)
    }
}
