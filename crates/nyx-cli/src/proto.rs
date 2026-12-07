#![forbid(unsafe_code)]

//! JSON-line Unix socket IPC protocol between `nyx` CLI/MCP clients and `nyx daemon`.

use nyx_core::health::HealthReport;
use nyx_store::activity::ActivityRow;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub const DAEMON_PROTOCOL_VERSION: u32 = 2;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "kebab-case")]
pub enum DaemonRequest {
    Status,
    Stop,
    Unlock {
        passphrase: String,
    },
    Lock,
    VaultList,
    VaultCreate {
        name: String,
    },
    VaultCompact {
        vault: Option<String>,
    },
    ItemAdd {
        vault: Option<String>,
        kind: String,
        title: String,
        fields: BTreeMap<String, String>,
        tags: Vec<String>,
        favorite: bool,
        expires_day: Option<String>,
        rotation_days: Option<u32>,
    },
    ItemList {
        vault: Option<String>,
        query: Option<String>,
        deleted: bool,
    },
    ItemGet {
        vault: Option<String>,
        query: String,
        reveal: bool,
    },
    ItemEdit {
        vault: Option<String>,
        query: String,
        title: Option<String>,
        fields: BTreeMap<String, String>,
        favorite: Option<bool>,
    },
    ItemDelete {
        vault: Option<String>,
        query: String,
    },
    ItemRestore {
        vault: Option<String>,
        query: String,
    },
    ItemHistory {
        vault: Option<String>,
        query: String,
    },
    ItemCode {
        vault: Option<String>,
        query: String,
    },
    Health {
        vault: Option<String>,
    },
    ResolveRefs {
        refs: Vec<String>,
        purpose: String,
    },
    /// Daemon derives `(pid, start_time)` strictly from `SO_PEERCRED` (C5).
    RunTaint,
    /// Daemon verifies caller via `SO_PEERCRED` against registered root (C5).
    RunUntaint {
        run_id: String,
    },
    /// Requires `audit_token` issued by `RunTaint` so tainted children cannot forge audit rows.
    RecordBrokerAudit {
        audit_token: String,
        route_alias: String,
        method: String,
        path: String,
        status: u16,
        latency_ms: u64,
        redacted_count: usize,
        outcome: String,
    },
    Activity {
        limit: usize,
    },
    SyncRemoteDir {
        vault: Option<String>,
        remote_dir: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultSummary {
    pub id: String,
    pub name: String,
    pub is_default: bool,
    pub item_count: usize,
    pub current_epoch: u64,
    pub member_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ItemSummary {
    pub id: String,
    pub short_id: String,
    pub kind: String,
    pub title: String,
    pub favorite: bool,
    pub tags: Vec<String>,
    pub field_names: Vec<String>,
    pub deleted: bool,
    pub expires_day: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ItemDetail {
    pub summary: ItemSummary,
    pub fields: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResolvedSecret {
    pub reference: String,
    pub vault: String,
    pub item_title: String,
    pub field: String,
    pub value: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FieldHistoryEntry {
    pub field: String,
    pub author: String,
    pub seq: u64,
    pub changed_day: Option<String>,
    pub present: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "kebab-case")]
pub enum DaemonResponse {
    Ok {
        #[serde(skip_serializing_if = "Option::is_none")]
        message: Option<String>,
    },
    Error {
        code: String,
        message: String,
    },
    Tainted {
        run_id: String,
        audit_token: String,
    },
    Status {
        protocol_version: u32,
        initialized: bool,
        unlocked: bool,
        device_name: Option<String>,
        device_id: Option<String>,
        vault_count: usize,
    },
    Vaults {
        vaults: Vec<VaultSummary>,
    },
    VaultCreated {
        vault_id: String,
        name: String,
        recovery_mnemonic: String,
    },
    ItemAdded {
        id: String,
        title: String,
    },
    Items {
        items: Vec<ItemSummary>,
    },
    Item {
        detail: ItemDetail,
    },
    History {
        entries: Vec<FieldHistoryEntry>,
    },
    Code {
        code: String,
        period: u64,
        remaining_secs: u64,
    },
    Health {
        report: HealthReport,
    },
    Resolved {
        secrets: Vec<ResolvedSecret>,
    },
    Activity {
        rows: Vec<ActivityRow>,
        chain_gaps: usize,
    },
    SyncReport {
        pushed_members: usize,
        pulled_members: usize,
        pushed_data: usize,
        pulled_data: usize,
        quarantined_objects: usize,
    },
}
