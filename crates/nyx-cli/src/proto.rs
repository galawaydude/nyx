#![forbid(unsafe_code)]

//! JSON-line Unix socket IPC protocol between `nyx` CLI/MCP clients and `nyx daemon`.

use nyx_core::health::HealthReport;
use nyx_store::activity::ActivityRow;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::collections::BTreeMap;
use std::fmt;
use zeroize::Zeroizing;

pub const DAEMON_PROTOCOL_VERSION: u32 = 2;
const REDACTED: &str = "[REDACTED]";

mod serde_zeroizing_string {
    use super::*;

    pub fn serialize<S>(val: &Zeroizing<String>, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(val.as_str())
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<Zeroizing<String>, D::Error>
    where
        D: Deserializer<'de>,
    {
        let s = String::deserialize(deserializer)?;
        Ok(Zeroizing::new(s))
    }
}

struct RedactedMap<'a>(&'a BTreeMap<String, String>);

impl fmt::Debug for RedactedMap<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut m = f.debug_map();
        for k in self.0.keys() {
            m.entry(k, &REDACTED);
        }
        m.finish()
    }
}

struct RedactedResolvedSlice<'a>(&'a [ResolvedSecret]);

impl fmt::Debug for RedactedResolvedSlice<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut l = f.debug_list();
        for s in self.0 {
            l.entry(&RedactedResolvedSecret(s));
        }
        l.finish()
    }
}

struct RedactedResolvedSecret<'a>(&'a ResolvedSecret);

impl fmt::Debug for RedactedResolvedSecret<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ResolvedSecret")
            .field("reference", &self.0.reference)
            .field("vault", &self.0.vault)
            .field("item_title", &self.0.item_title)
            .field("field", &self.0.field)
            .field("value", &REDACTED)
            .finish()
    }
}

struct RedactedItemDetail<'a>(&'a ItemDetail);

impl fmt::Debug for RedactedItemDetail<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ItemDetail")
            .field("summary", &self.0.summary)
            .field("fields", &RedactedMap(&self.0.fields))
            .finish()
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "kebab-case")]
pub enum DaemonRequest {
    Status,
    Stop,
    Unlock {
        #[serde(with = "serde_zeroizing_string")]
        passphrase: Zeroizing<String>,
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
    PairStart {
        vault: Option<String>,
        role: String,
        listen_addr: Option<String>,
    },
    PairWait,
    PairCancel,
    PairJoin {
        addr: String,
        #[serde(with = "serde_zeroizing_string")]
        code: Zeroizing<String>,
        expect_fp: Option<String>,
    },
    MemberList {
        vault: Option<String>,
    },
    MemberSetRole {
        vault: Option<String>,
        who: String,
        role: String,
    },
    MemberRemove {
        vault: Option<String>,
        who: String,
    },
    MemberRotate {
        vault: Option<String>,
    },
    RecoveryRotatePrepare {
        vault: Option<String>,
        #[serde(with = "serde_zeroizing_string")]
        current_mnemonic: Zeroizing<String>,
    },
    RecoveryRotateCommit {
        prepare_id: String,
    },
    RecoveryClearFraud {
        vault: Option<String>,
        who: String,
        #[serde(with = "serde_zeroizing_string")]
        mnemonic: Zeroizing<String>,
    },
    RecoveryPin {
        vault: Option<String>,
        rotation_hash: String,
    },
    RemoteAdd {
        name: String,
        url: String,
        #[serde(with = "serde_zeroizing_string")]
        token: Zeroizing<String>,
        #[serde(default)]
        allow_insecure_loopback: bool,
        #[serde(default)]
        allow_private: bool,
    },
    SyncPeer {
        vault: Option<String>,
        addr: Option<String>,
        expect_fp: Option<String>,
    },
    SyncRemote {
        vault: Option<String>,
        target: String,
    },
    SyncRemoteDir {
        vault: Option<String>,
        remote_dir: String,
    },
}

impl fmt::Debug for DaemonRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Status => f.write_str("Status"),
            Self::Stop => f.write_str("Stop"),
            Self::Unlock { .. } => f
                .debug_struct("Unlock")
                .field("passphrase", &REDACTED)
                .finish(),
            Self::Lock => f.write_str("Lock"),
            Self::VaultList => f.write_str("VaultList"),
            Self::VaultCreate { name } => f
                .debug_struct("VaultCreate")
                .field("name", name)
                .finish(),
            Self::VaultCompact { vault } => f
                .debug_struct("VaultCompact")
                .field("vault", vault)
                .finish(),
            Self::ItemAdd {
                vault,
                kind,
                title,
                fields,
                tags,
                favorite,
                expires_day,
                rotation_days,
            } => f
                .debug_struct("ItemAdd")
                .field("vault", vault)
                .field("kind", kind)
                .field("title", title)
                .field("fields", &RedactedMap(fields))
                .field("tags", tags)
                .field("favorite", favorite)
                .field("expires_day", expires_day)
                .field("rotation_days", rotation_days)
                .finish(),
            Self::ItemList {
                vault,
                query,
                deleted,
            } => f
                .debug_struct("ItemList")
                .field("vault", vault)
                .field("query", query)
                .field("deleted", deleted)
                .finish(),
            Self::ItemGet {
                vault,
                query,
                reveal,
            } => f
                .debug_struct("ItemGet")
                .field("vault", vault)
                .field("query", query)
                .field("reveal", reveal)
                .finish(),
            Self::ItemEdit {
                vault,
                query,
                title,
                fields,
                favorite,
            } => f
                .debug_struct("ItemEdit")
                .field("vault", vault)
                .field("query", query)
                .field("title", title)
                .field("fields", &RedactedMap(fields))
                .field("favorite", favorite)
                .finish(),
            Self::ItemDelete { vault, query } => f
                .debug_struct("ItemDelete")
                .field("vault", vault)
                .field("query", query)
                .finish(),
            Self::ItemRestore { vault, query } => f
                .debug_struct("ItemRestore")
                .field("vault", vault)
                .field("query", query)
                .finish(),
            Self::ItemHistory { vault, query } => f
                .debug_struct("ItemHistory")
                .field("vault", vault)
                .field("query", query)
                .finish(),
            Self::ItemCode { vault, query } => f
                .debug_struct("ItemCode")
                .field("vault", vault)
                .field("query", query)
                .finish(),
            Self::Health { vault } => f.debug_struct("Health").field("vault", vault).finish(),
            Self::ResolveRefs { refs, purpose } => f
                .debug_struct("ResolveRefs")
                .field("refs", refs)
                .field("purpose", purpose)
                .finish(),
            Self::RunTaint => f.write_str("RunTaint"),
            Self::RunUntaint { run_id } => f
                .debug_struct("RunUntaint")
                .field("run_id", run_id)
                .finish(),
            Self::RecordBrokerAudit {
                audit_token: _,
                route_alias,
                method,
                path,
                status,
                latency_ms,
                redacted_count,
                outcome,
            } => f
                .debug_struct("RecordBrokerAudit")
                .field("audit_token", &REDACTED)
                .field("route_alias", route_alias)
                .field("method", method)
                .field("path", path)
                .field("status", status)
                .field("latency_ms", latency_ms)
                .field("redacted_count", redacted_count)
                .field("outcome", outcome)
                .finish(),
            Self::Activity { limit } => f.debug_struct("Activity").field("limit", limit).finish(),
            Self::PairStart {
                vault,
                role,
                listen_addr,
            } => f
                .debug_struct("PairStart")
                .field("vault", vault)
                .field("role", role)
                .field("listen_addr", listen_addr)
                .finish(),
            Self::PairWait => f.write_str("PairWait"),
            Self::PairCancel => f.write_str("PairCancel"),
            Self::PairJoin {
                addr,
                code: _,
                expect_fp,
            } => f
                .debug_struct("PairJoin")
                .field("addr", addr)
                .field("code", &REDACTED)
                .field("expect_fp", expect_fp)
                .finish(),
            Self::MemberList { vault } => {
                f.debug_struct("MemberList").field("vault", vault).finish()
            }
            Self::MemberSetRole { vault, who, role } => f
                .debug_struct("MemberSetRole")
                .field("vault", vault)
                .field("who", who)
                .field("role", role)
                .finish(),
            Self::MemberRemove { vault, who } => f
                .debug_struct("MemberRemove")
                .field("vault", vault)
                .field("who", who)
                .finish(),
            Self::MemberRotate { vault } => f
                .debug_struct("MemberRotate")
                .field("vault", vault)
                .finish(),
            Self::RecoveryRotatePrepare {
                vault,
                current_mnemonic: _,
            } => f
                .debug_struct("RecoveryRotatePrepare")
                .field("vault", vault)
                .field("current_mnemonic", &REDACTED)
                .finish(),
            Self::RecoveryRotateCommit { prepare_id } => f
                .debug_struct("RecoveryRotateCommit")
                .field("prepare_id", prepare_id)
                .finish(),
            Self::RecoveryClearFraud {
                vault,
                who,
                mnemonic: _,
            } => f
                .debug_struct("RecoveryClearFraud")
                .field("vault", vault)
                .field("who", who)
                .field("mnemonic", &REDACTED)
                .finish(),
            Self::RecoveryPin {
                vault,
                rotation_hash,
            } => f
                .debug_struct("RecoveryPin")
                .field("vault", vault)
                .field("rotation_hash", rotation_hash)
                .finish(),
            Self::RemoteAdd {
                name,
                url,
                token: _,
                allow_insecure_loopback,
                allow_private,
            } => f
                .debug_struct("RemoteAdd")
                .field("name", name)
                .field("url", url)
                .field("token", &REDACTED)
                .field("allow_insecure_loopback", allow_insecure_loopback)
                .field("allow_private", allow_private)
                .finish(),
            Self::SyncPeer {
                vault,
                addr,
                expect_fp,
            } => f
                .debug_struct("SyncPeer")
                .field("vault", vault)
                .field("addr", addr)
                .field("expect_fp", expect_fp)
                .finish(),
            Self::SyncRemote { vault, target } => f
                .debug_struct("SyncRemote")
                .field("vault", vault)
                .field("target", target)
                .finish(),
            Self::SyncRemoteDir { vault, remote_dir } => f
                .debug_struct("SyncRemoteDir")
                .field("vault", vault)
                .field("remote_dir", remote_dir)
                .finish(),
        }
    }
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
pub struct MemberSummary {
    pub sign_key: String,
    pub net_key: String,
    pub device_name: String,
    pub role: String,
    pub active: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FraudProofSummary {
    pub author: String,
    pub seq: u64,
    pub frame_a: String,
    pub frame_b: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MissingPeerRefGroup {
    pub device_name: String,
    pub peer_id: String,
    pub frame_hashes: Vec<String>,
}

#[derive(Clone, Serialize, Deserialize)]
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
    PairOffer {
        code: String,
        addrs: Vec<String>,
        approver_fp: String,
        expires_secs: u64,
    },
    Paired {
        device_name: String,
        sign_key: String,
        net_key: String,
    },
    Joined {
        vault_id: String,
        vault_name: String,
        role: String,
    },
    Members {
        vault_id: String,
        vault_name: String,
        members: Vec<MemberSummary>,
        needs_rotation: bool,
        parking_reason: Option<String>,
        fraud_proofs: Vec<FraudProofSummary>,
    },
    RecoveryPrepared {
        prepare_id: String,
        new_mnemonic: String,
    },
    SyncReport {
        pushed_members: usize,
        pulled_members: usize,
        pushed_data: usize,
        pulled_data: usize,
        quarantined_objects: usize,
        #[serde(default)]
        missing_peer_refs: Vec<MissingPeerRefGroup>,
        #[serde(default)]
        parking_reason: Option<String>,
    },
}

impl fmt::Debug for DaemonResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ok { message } => f.debug_struct("Ok").field("message", message).finish(),
            Self::Error { code, message } => f
                .debug_struct("Error")
                .field("code", code)
                .field("message", message)
                .finish(),
            Self::Tainted {
                run_id,
                audit_token: _,
            } => f
                .debug_struct("Tainted")
                .field("run_id", run_id)
                .field("audit_token", &REDACTED)
                .finish(),
            Self::Status {
                protocol_version,
                initialized,
                unlocked,
                device_name,
                device_id,
                vault_count,
            } => f
                .debug_struct("Status")
                .field("protocol_version", protocol_version)
                .field("initialized", initialized)
                .field("unlocked", unlocked)
                .field("device_name", device_name)
                .field("device_id", device_id)
                .field("vault_count", vault_count)
                .finish(),
            Self::Vaults { vaults } => f.debug_struct("Vaults").field("vaults", vaults).finish(),
            Self::VaultCreated {
                vault_id,
                name,
                recovery_mnemonic: _,
            } => f
                .debug_struct("VaultCreated")
                .field("vault_id", vault_id)
                .field("name", name)
                .field("recovery_mnemonic", &REDACTED)
                .finish(),
            Self::ItemAdded { id, title } => f
                .debug_struct("ItemAdded")
                .field("id", id)
                .field("title", title)
                .finish(),
            Self::Items { items } => f.debug_struct("Items").field("items", items).finish(),
            Self::Item { detail } => f
                .debug_struct("Item")
                .field("detail", &RedactedItemDetail(detail))
                .finish(),
            Self::History { entries } => {
                f.debug_struct("History").field("entries", entries).finish()
            }
            Self::Code {
                code: _,
                period,
                remaining_secs,
            } => f
                .debug_struct("Code")
                .field("code", &REDACTED)
                .field("period", period)
                .field("remaining_secs", remaining_secs)
                .finish(),
            Self::Health { report } => f.debug_struct("Health").field("report", report).finish(),
            Self::Resolved { secrets } => f
                .debug_struct("Resolved")
                .field("secrets", &RedactedResolvedSlice(secrets))
                .finish(),
            Self::Activity { rows, chain_gaps } => f
                .debug_struct("Activity")
                .field("rows", rows)
                .field("chain_gaps", chain_gaps)
                .finish(),
            Self::PairOffer {
                code: _,
                addrs,
                approver_fp,
                expires_secs,
            } => f
                .debug_struct("PairOffer")
                .field("code", &REDACTED)
                .field("addrs", addrs)
                .field("approver_fp", approver_fp)
                .field("expires_secs", expires_secs)
                .finish(),
            Self::Paired {
                device_name,
                sign_key,
                net_key,
            } => f
                .debug_struct("Paired")
                .field("device_name", device_name)
                .field("sign_key", sign_key)
                .field("net_key", net_key)
                .finish(),
            Self::Joined {
                vault_id,
                vault_name,
                role,
            } => f
                .debug_struct("Joined")
                .field("vault_id", vault_id)
                .field("vault_name", vault_name)
                .field("role", role)
                .finish(),
            Self::Members {
                vault_id,
                vault_name,
                members,
                needs_rotation,
                parking_reason,
                fraud_proofs,
            } => f
                .debug_struct("Members")
                .field("vault_id", vault_id)
                .field("vault_name", vault_name)
                .field("members", members)
                .field("needs_rotation", needs_rotation)
                .field("parking_reason", parking_reason)
                .field("fraud_proofs", fraud_proofs)
                .finish(),
            Self::RecoveryPrepared {
                prepare_id,
                new_mnemonic: _,
            } => f
                .debug_struct("RecoveryPrepared")
                .field("prepare_id", prepare_id)
                .field("new_mnemonic", &REDACTED)
                .finish(),
            Self::SyncReport {
                pushed_members,
                pulled_members,
                pushed_data,
                pulled_data,
                quarantined_objects,
                missing_peer_refs,
                parking_reason,
            } => f
                .debug_struct("SyncReport")
                .field("pushed_members", pushed_members)
                .field("pulled_members", pulled_members)
                .field("pushed_data", pushed_data)
                .field("pulled_data", pulled_data)
                .field("quarantined_objects", quarantined_objects)
                .field("missing_peer_refs", missing_peer_refs)
                .field("parking_reason", parking_reason)
                .finish(),
        }
    }
}
