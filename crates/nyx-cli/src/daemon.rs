#![forbid(unsafe_code)]
#![allow(clippy::result_large_err)]

//! Hardened background Unix-socket daemon:
//! - Fail-closed `SO_PEERCRED` peer PID enforcement on every connection
//! - `RunTaint` & `RunUntaint` derive `(pid, start_time)` strictly from `SO_PEERCRED`
//! - Broker audit entries require the unexposed `audit_token` issued by `RunTaint`
//! - Background timer task proactively wipes unlocked keys on idle timeout
//! - Bounded IPC line reading (`<= 256 KiB`) into `Zeroizing<Vec<u8>>`
//! - Enforces `BrokerOnly` role restriction in `ResolveRefs`
//! - Mutual TLS 1.3 P2P sync/pairing (`nyx-net`), LAN multicast discovery, and HTTP remotes

use crate::clipboard::{ClipEnv, clear_clipboard_if_hash_matches};
use crate::import::{estimate_import_item_bytes, import_item_id};
use crate::pinentry::{PinOutcome, PinPrompt, get_pin, resolve_pinentry, sanitize_display, yama_ptrace_scope};
use crate::proto::{
    AutoSyncTargetStatus, DAEMON_PROTOCOL_VERSION, DaemonRequest, DaemonResponse,
    FieldHistoryEntry, FilledCredential, FraudProofSummary, ItemDetail, ItemSummary,
    LoginMatchDetail, MemberSummary, MissingPeerRefGroup, PasskeyCandidate, PendingApprovalSummary,
    ResolvedSecret, SaveCheckOutcome, VaultSummary,
};
use anyhow::{Context, Result};
use nyx_broker::proc_guard::{
    ProcId, TaintTable, is_descendant_checked, proc_exe_name, proc_id_for_pid, read_proc_stat,
};
use nyx_core::fold::{SecretRef, VaultView};
use nyx_core::frame::{
    EpochBundle, FrameBody, FrameHash, MemberOp, MemberRole, SignedFrame, VaultId,
};
use nyx_core::health::{FindingKind, HealthFinding, Severity, audit_items};
use nyx_core::item::{DataOp, FieldValue, ItemId, ItemKind};
use nyx_core::membership::{MembershipState, ParkingReason};
use nyx_core::origin::{NormalizedOrigin, match_specificity, validate_passkey_rpid};
use nyx_core::totp::TotpConfig;
use nyx_crypto::kdf::PassphraseSealed;
use nyx_crypto::keys::{DeviceIdentity, KeyId, RecoveryRoot};
use nyx_crypto::mem::LockedSecret;
use nyx_crypto::spake2::generate_pairing_code;
use nyx_net::discovery::{
    LanDiscoveryHandle, LanDiscoveryProvider, derive_discovery_key, spawn_lan_discovery,
};
use nyx_net::http_remote::HttpRemoteConfig;
use nyx_net::s3_remote::{AnyObjectStore, RemoteSpec, S3RemoteConfig};
use nyx_net::limits::NetLimits;
use nyx_net::pair_transport::{
    PAIRING_TTL, PairListenerHandle, PairOfferSlot, dial_and_pair_with_addrs, serve_pair_listener,
};
use nyx_net::send_transport::{SendPickupProvider, format_send_endpoint};
use nyx_net::sync_transport::{
    SyncAllowSet, SyncServerHandle, SyncVaultContext, SyncVaultProvider, dial_and_sync,
    start_sync_and_send_listener,
};
use nyx_net::tls::ServerCertPolicy;
use nyx_net::NetError;
use nyx_send::SendStore;
use nyx_store::activity::{ActivityKind, ActivityLog, ActivityRow};
use nyx_store::device::{
    AddrSource, DeviceStatePayload, DeviceStore, PeerAddr, PeerEntry, RemoteConfig,
    verify_passphrase_slot,
};
use nyx_store::vault_store::{LockedVaultStore, VaultStore};
use nyx_sync::protocol::SyncStats;
use nyx_sync::remote::{DirObjectStore, RemoteSyncReport, sync_with_remote};
use rand_core::{OsRng, RngCore};

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, UnixListener, UnixStream};
use tokio::sync::{Notify, oneshot};
use zeroize::Zeroizing;

const MAX_IPC_LINE_BYTES: usize = 4 * 1024 * 1024;
const RECOVERY_ROTATE_TTL: Duration = Duration::from_secs(600);
const APPROVAL_TTL: Duration = Duration::from_secs(60);
const MAX_PENDING_APPROVALS: usize = 16;
const MAX_NEVER_SAVE_ORIGINS: usize = 2000;
const MAX_APPROVAL_PASSPHRASE_ATTEMPTS: u8 = 3;
const MAX_APPROVAL_FAILS_BEFORE_LOCK: u8 = 5;
const PROMPT_DENY_COOLDOWN: Duration = Duration::from_secs(60);
const PROMPT_DENY_BURST: usize = 3;
const PROMPT_SUSPEND: Duration = Duration::from_secs(60);
const MAX_IMPORT_FRAME_BYTES: usize = 4 * 1024 * 1024;
const AUTO_SYNC_WRITE_DEBOUNCE: Duration = Duration::from_secs(10);
const AUTO_SYNC_BACKOFF_MIN_SECS: u64 = 30;
const AUTO_SYNC_BACKOFF_MAX_SECS: u64 = 3600;

struct UnlockedSession {
    device_root: LockedSecret<32>,
    identity: Arc<DeviceIdentity>,
    state: DeviceStatePayload,
    state_gen: u64,
    passphrase_slot: PassphraseSealed,
    last_active: Instant,
    approval_fail_count: u8,
}

struct PendingRecoveryRotate {
    vault_id: VaultId,
    old_recovery: RecoveryRoot,
    new_recovery: RecoveryRoot,
    created_at: Instant,
}

#[derive(Default)]
struct NetHandles {
    sync_handles: Vec<SyncServerHandle>,
    lan_handle: Option<LanDiscoveryHandle>,
    sync_scheduler_stop: Option<Arc<Notify>>,
    sync_scheduler_task: Option<tokio::task::JoinHandle<()>>,
}

impl NetHandles {
    fn shutdown_all(self) {
        for h in self.sync_handles {
            h.shutdown();
        }
        if let Some(l) = self.lan_handle {
            l.shutdown();
        }
        if let Some(stop) = self.sync_scheduler_stop {
            stop.notify_waiters();
        }
        if let Some(t) = self.sync_scheduler_task {
            t.abort();
        }
    }
}

struct ArmedClipboard {
    id: u64,
    hash: [u8; 32],
    env: ClipEnv,
    cancel: Arc<Notify>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ApprovalOutcome {
    Denied,
    Approved { user_verified: bool },
}

#[derive(Debug, Clone, Copy)]
struct ApprovalGrant {
    user_verified: bool,
}

struct PendingApproval {
    summary: String,
    requester_pid: u32,
    requester_proc: ProcId,
    cooldown_key: String,
    created: Instant,
    failed_attempts: u8,
    tx: Option<oneshot::Sender<ApprovalOutcome>>,
    prompt_cancel: Arc<AtomicBool>,
}

impl PendingApproval {
    fn resolve(mut self, outcome: ApprovalOutcome) {
        if let Some(tx) = self.tx.take() {
            tx.send(outcome).ok();
        }
    }
}

impl Drop for PendingApproval {
    fn drop(&mut self) {
        self.prompt_cancel.store(true, Ordering::SeqCst);
    }
}

struct PromptState {
    program: Option<PathBuf>,
    sem: Arc<tokio::sync::Semaphore>,
    cooldown: HashMap<String, Instant>,
    recent_denies: VecDeque<Instant>,
    suspended_until: Option<Instant>,
}

impl PromptState {
    fn new(program: Option<PathBuf>) -> Self {
        Self {
            program,
            sem: Arc::new(tokio::sync::Semaphore::new(1)),
            cooldown: HashMap::new(),
            recent_denies: VecDeque::new(),
            suspended_until: None,
        }
    }

    fn in_cooldown(&mut self, key: &str, now: Instant) -> bool {
        self.cooldown.retain(|_, t| now.saturating_duration_since(*t) < PROMPT_DENY_COOLDOWN);
        self.cooldown.contains_key(key)
    }

    fn is_suspended(&mut self, now: Instant) -> bool {
        match self.suspended_until {
            Some(t) if now < t => true,
            Some(_) => {
                self.suspended_until = None;
                false
            }
            None => false,
        }
    }

    fn record_deny(&mut self, key: &str, now: Instant) {
        self.cooldown.insert(key.to_string(), now);
        self.recent_denies.push_back(now);
        while self
            .recent_denies
            .front()
            .is_some_and(|t| now.saturating_duration_since(*t) >= PROMPT_DENY_COOLDOWN)
        {
            self.recent_denies.pop_front();
        }
        if self.recent_denies.len() >= PROMPT_DENY_BURST {
            self.suspended_until = Some(now + PROMPT_SUSPEND);
            self.recent_denies.clear();
        }
    }
}

#[derive(Debug, Clone, Default)]
struct TargetSyncTrack {
    last_ok_unix: Option<u64>,
    last_err: Option<String>,
    next_attempt_unix: Option<u64>,
    backoff_secs: u64,
}

type InflightSyncMap = Arc<tokio::sync::Mutex<HashMap<(VaultId, String), Arc<tokio::sync::Mutex<()>>>>>;
type AutoSyncTracker = Arc<Mutex<BTreeMap<String, TargetSyncTrack>>>;
type DiscoveryKeyCache = Arc<RwLock<Vec<(VaultId, Zeroizing<[u8; 32]>)>>>;

async fn acquire_inflight_lock(
    map: &InflightSyncMap,
    vid: VaultId,
    target_id: &str,
) -> tokio::sync::OwnedMutexGuard<()> {
    let lock = {
        let mut guard = map.lock().await;
        guard
            .entry((vid, target_id.to_string()))
            .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(())))
            .clone()
    };
    lock.lock_owned().await
}

struct DaemonInner {
    data_dir: PathBuf,
    device_store: DeviceStore,
    session: Option<UnlockedSession>,
    taint: TaintTable,
    allow_set: SyncAllowSet,
    discovery_keys: DiscoveryKeyCache,
    pair_slot: Arc<PairOfferSlot>,
    active_pair_handle: Option<PairListenerHandle>,
    pending_recovery: BTreeMap<String, PendingRecoveryRotate>,
    net_handles: NetHandles,
    listen_addrs: Vec<String>,
    lan_enabled: bool,
    write_notify: Arc<Notify>,
    inflight_sync: InflightSyncMap,
    auto_sync_track: AutoSyncTracker,
    armed_clipboard: Option<ArmedClipboard>,
    clipboard_seq: u64,
    pending_approvals: BTreeMap<String, PendingApproval>,
    approval_kdf_sem: Arc<tokio::sync::Semaphore>,
    prompt: PromptState,
}

impl DaemonInner {
    fn check_idle_lock(&mut self) -> NetHandles {
        if let Some(ref s) = self.session {
            let timeout = Duration::from_secs(s.state.unlock_timeout_secs.max(30));
            if s.last_active.elapsed() > timeout {
                return self.clear_unlocked_state();
            }
        }
        NetHandles::default()
    }

    fn clear_unlocked_state(&mut self) -> NetHandles {
        self.allow_set.clear();
        if let Ok(mut dk) = self.discovery_keys.write() {
            dk.clear();
        }
        self.pending_recovery.clear();
        self.pending_approvals.clear();
        self.pair_slot.cancel_active();
        if let Some(h) = self.active_pair_handle.take() {
            h.cancel();
        }
        if let Some(armed) = self.armed_clipboard.take() {
            armed.cancel.notify_waiters();
            let hash = armed.hash;
            let env = armed.env;
            let _ = clear_clipboard_if_hash_matches(&hash, &env);
        }
        self.session = None;
        std::mem::take(&mut self.net_handles)
    }

    fn can_read_raw(&self, membership: &MembershipState) -> bool {
        self.session.as_ref().is_some_and(|s| {
            membership
                .role_of(s.identity.sign_id())
                .is_some_and(|r| r.can_read_raw_secrets())
        })
    }

    fn can_write_items(&self, membership: &MembershipState) -> bool {
        self.session.as_ref().is_some_and(|s| {
            membership
                .role_of(s.identity.sign_id())
                .is_some_and(|r| r.can_write_items())
        })
    }

    fn notify_local_write(&self) {
        self.write_notify.notify_one();
    }

    fn active_sync_listen_addrs(&self) -> Vec<String> {
        let mut out = Vec::new();
        for h in &self.net_handles.sync_handles {
            for addr in normalize_listen_addrs(h.local_addr()) {
                if !out.contains(&addr) {
                    out.push(addr);
                }
            }
        }
        out
    }

    fn log_activity(
        &self,
        kind: ActivityKind,
        caller_pid: Option<u32>,
        vault: Option<String>,
        target: impl Into<String>,
        detail: impl Into<String>,
        outcome: impl Into<String>,
    ) {
        if let Some(ref s) = self.session
            && let Ok(log) = ActivityLog::open(self.device_store.device_dir(), &s.device_root)
        {
            drop(log.append(&ActivityRow {
                timestamp_unix: now_unix(),
                kind,
                caller_pid,
                caller_exe: caller_pid.and_then(proc_exe_name),
                vault,
                target: target.into(),
                detail: detail.into(),
                outcome: outcome.into(),
                prev_hash: [0u8; 32],
            }));
        }
    }

    fn resolve_vault_id(
        &self,
        name_or_id: Option<&str>,
    ) -> std::result::Result<VaultId, DaemonResponse> {
        let Some(ref s) = self.session else {
            return Err(err_resp("locked", "vault is locked; run `nyx unlock`"));
        };
        match name_or_id {
            None => s
                .state
                .default_vault
                .ok_or_else(|| err_resp("no-vault", "no default vault configured")),
            Some(q) => {
                if let Ok(vid) = VaultId::from_hex(q)
                    && s.state.vault_names.contains_key(&vid) {
                        return Ok(vid);
                    }
                for (vid, vname) in &s.state.vault_names {
                    if vname.eq_ignore_ascii_case(q)
                        || vid.to_hex().starts_with(&q.to_ascii_lowercase())
                    {
                        return Ok(*vid);
                    }
                }
                Err(err_resp("not-found", &format!("vault '{q}' not found")))
            }
        }
    }

    fn resolve_membership_frames(
        &mut self,
        vid: VaultId,
        mf: &[SignedFrame],
    ) -> std::result::Result<MembershipState, DaemonResponse> {
        let DaemonInner {
            device_store,
            session,
            ..
        } = self;
        let Some(s) = session.as_mut() else {
            return Err(err_resp("locked", "vault is locked"));
        };
        let empty_pins = BTreeMap::new();
        let pins = s
            .state
            .pinned_recovery_rotations
            .get(&vid)
            .unwrap_or(&empty_pins);
        let membership = MembershipState::resolve_with_pins(Some(vid), mf, pins)
            .map_err(|e| err_resp("core", &e.to_string()))?;
        // Durably pin any newly accepted conflict-free recovery rotation immediately on first resolve!
        // Guard per recovery key (not globally) so an unrelated member's equivocation cannot block pinning.
        if !membership.accepted_recovery_rotations.is_empty() {
            let mut staged_state = s.state.clone();
            let entry = staged_state
                .pinned_recovery_rotations
                .entry(vid)
                .or_default();
            let mut changed = false;
            for (&old_rec, &rot_h) in &membership.accepted_recovery_rotations {
                let rec_has_fraud = membership.fraud_proofs.iter().any(|fp| fp.author == old_rec);
                if !rec_has_fraud && !entry.contains_key(&old_rec) {
                    entry.insert(old_rec, rot_h);
                    changed = true;
                }
            }
            if changed {
                let new_gen = device_store
                    .save_state(
                        s.state_gen,
                        s.passphrase_slot.clone(),
                        &s.device_root,
                        &staged_state,
                    )
                    .map_err(|e| {
                        err_resp("store", &format!("failed persisting recovery pin: {e}"))
                    })?;
                s.state = staged_state;
                s.state_gen = new_gen;
            }
        }
        Ok(membership)
    }

    fn load_vault_membership_locked(
        &mut self,
        vid: VaultId,
        locked: &LockedVaultStore<'_>,
    ) -> std::result::Result<MembershipState, DaemonResponse> {
        let mf = locked
            .read_member_frames()
            .map_err(|e| err_resp("store", &e.to_string()))?;
        self.resolve_membership_frames(vid, &mf)
    }

    fn load_vault(
        &mut self,
        vid: VaultId,
    ) -> std::result::Result<(VaultStore, MembershipState, VaultView), DaemonResponse> {
        if self.session.is_none() {
            return Err(err_resp("locked", "vault is locked"));
        }
        let store = VaultStore::open(&self.data_dir, vid)
            .map_err(|e| err_resp("store", &e.to_string()))?;
        let mf = store
            .read_member_frames()
            .map_err(|e| err_resp("store", &e.to_string()))?;
        let membership = self.resolve_membership_frames(vid, &mf)?;
        let keys = {
            let Some(ref s) = self.session else {
                return Err(err_resp("locked", "vault is locked"));
            };
            membership.derive_epoch_keys(s.identity.kem_secret())
        };
        let df = store
            .read_data_frames()
            .map_err(|e| err_resp("store", &e.to_string()))?;
        let view = VaultView::fold(&membership, &df, &keys)
            .map_err(|e| err_resp("core", &e.to_string()))?;
        Ok((store, membership, view))
    }

    fn rebuild_allow_set(&mut self) {
        let Some(ref s) = self.session else {
            self.allow_set.clear();
            if let Ok(mut dk) = self.discovery_keys.write() {
                dk.clear();
            }
            return;
        };
        let vids: Vec<VaultId> = s.state.vault_names.keys().copied().collect();
        let id_arc = Arc::clone(&s.identity);
        let mut allowed = BTreeSet::new();
        let mut cached_disc_keys = Vec::new();
        for vid in vids {
            let Ok(store) = VaultStore::open(&self.data_dir, vid) else {
                continue;
            };
            let Ok(mf) = store.read_member_frames() else {
                continue;
            };
            if let Ok(membership) = self.resolve_membership_frames(vid, &mf) {
                for rec in membership.active_members.values() {
                    allowed.insert(rec.bundle.net_key);
                }
                let keys = membership.derive_epoch_keys(id_arc.kem_secret());
                if let Some(ek) = keys.get(&membership.current_epoch_id) {
                    cached_disc_keys.push((vid, derive_discovery_key(ek, vid)));
                }
            }
        }
        self.allow_set.replace(allowed);
        if let Ok(mut dk) = self.discovery_keys.write() {
            *dk = cached_disc_keys;
        }
    }

    fn write_data_ops(
        &mut self,
        vid: VaultId,
        ops: &[DataOp],
    ) -> std::result::Result<(), DaemonResponse> {
        let (store, membership, view) = self.load_vault(vid)?;
        let Some(ref s) = self.session else {
            return Err(err_resp("locked", "vault is locked"));
        };
        let keys = membership.derive_epoch_keys(s.identity.kem_secret());
        if let Some(reason) = membership.check_parking(s.identity.sign_id(), &keys) {
            return Err(err_resp("parked", &format!("writes parked: {reason:?}")));
        }
        let role = membership.role_of(s.identity.sign_id());
        if !role.is_some_and(|r| r.can_write_items()) {
            return Err(err_resp(
                "forbidden",
                "device role cannot modify vault items",
            ));
        }
        let cur_ep_id = membership.current_epoch_id;
        let ep_key = keys
            .get(&cur_ep_id)
            .ok_or_else(|| err_resp("missing-key", "missing current epoch key"))?;

        let next_seq = view
            .next_seq(s.identity.sign_id())
            .map_err(|e| err_resp("core", &e.to_string()))?;

        let frame = SignedFrame::sign_data_ops(
            &s.identity,
            vid,
            next_seq,
            view.heads.into_iter().collect(),
            membership.heads.iter().copied().collect(),
            cur_ep_id,
            ep_key,
            ops,
        )
        .map_err(|e| err_resp("core", &e.to_string()))?;
        store
            .append_data_frame(&frame)
            .map_err(|e| err_resp("store", &e.to_string()))?;
        self.notify_local_write();
        Ok(())
    }

    fn save_staged_state(
        &mut self,
        staged: DeviceStatePayload,
    ) -> std::result::Result<(), DaemonResponse> {
        let Some(ref mut s) = self.session else {
            return Err(err_resp("locked", "vault is locked"));
        };
        let new_gen = self
            .device_store
            .save_state(
                s.state_gen,
                s.passphrase_slot.clone(),
                &s.device_root,
                &staged,
            )
            .map_err(|e| err_resp("store", &format!("failed saving device state: {e}")))?;
        s.state = staged;
        s.state_gen = new_gen;
        Ok(())
    }
}

struct DaemonSyncProvider {
    state: Arc<Mutex<DaemonInner>>,
    discovery_keys: DiscoveryKeyCache,
}

impl SyncVaultProvider for DaemonSyncProvider {
    fn open_vault(&self, vault_id: VaultId) -> nyx_net::Result<Option<SyncVaultContext>> {
        let mut inner = self
            .state
            .lock()
            .map_err(|_| NetError::InvalidState("daemon lock poisoned".into()))?;
        let expired_handles = inner.check_idle_lock();
        expired_handles.shutdown_all();
        let Some(ref s) = inner.session else {
            return Ok(None);
        };
        if !s.state.vault_names.contains_key(&vault_id) {
            return Ok(None);
        }
        let pins = s
            .state
            .pinned_recovery_rotations
            .get(&vault_id)
            .cloned()
            .unwrap_or_default();
        let data_dir = inner.data_dir.clone();
        drop(inner);

        let store = VaultStore::open(&data_dir, vault_id)?;
        Ok(Some(SyncVaultContext {
            store,
            pinned_recovery_rotations: pins,
        }))
    }

    fn on_sync_complete(
        &self,
        vault_id: VaultId,
        _peer_net_id: KeyId,
        updated_pins: BTreeMap<KeyId, FrameHash>,
        _stats: &SyncStats,
    ) -> nyx_net::Result<()> {
        let mut inner = self
            .state
            .lock()
            .map_err(|_| NetError::InvalidState("daemon lock poisoned".into()))?;
        if inner.session.is_none() {
            return Ok(());
        }
        if !updated_pins.is_empty()
            && let Some(ref s) = inner.session {
                let mut staged = s.state.clone();
                let entry = staged
                    .pinned_recovery_rotations
                    .entry(vault_id)
                    .or_default();
                let mut changed = false;
                for (k, v) in updated_pins {
                    if let std::collections::btree_map::Entry::Vacant(e) = entry.entry(k) {
                        e.insert(v);
                        changed = true;
                    }
                }
                if changed {
                    drop(inner.save_staged_state(staged));
                }
            }
        let _ = maybe_auto_rotate(&mut inner, vault_id);
        inner.rebuild_allow_set();
        if _stats.members_received > 0 || _stats.data_received > 0 {
            inner.notify_local_write();
        }
        Ok(())
    }
}

impl SendPickupProvider for DaemonSyncProvider {
    fn pickup_share(&self, share_id: &str, access_secret: &[u8; 32]) -> Option<nyx_send::SealedBundle> {
        let data_dir = {
            let mut inner = self.state.lock().ok()?;
            let expired_handles = inner.check_idle_lock();
            expired_handles.shutdown_all();
            inner.session.as_ref()?;
            inner.data_dir.clone()
        };
        let store = SendStore::open(data_dir.join("send")).ok()?;
        store.pickup(share_id, access_secret, now_unix()).ok()
    }
}

impl LanDiscoveryProvider for DaemonSyncProvider {
    fn unlocked_vault_epoch_keys(&self) -> nyx_net::Result<Vec<(VaultId, Zeroizing<[u8; 32]>)>> {
        // LAN discovery uses the pre-derived `unlocked_vault_discovery_keys` cache so incoming
        // UDP packets never lock the daemon mutex, read vault logs, or run KEM decapsulation.
        Ok(Vec::new())
    }

    fn unlocked_vault_discovery_keys(&self) -> nyx_net::Result<Vec<(VaultId, Zeroizing<[u8; 32]>)>> {
        let guard = self
            .discovery_keys
            .read()
            .map_err(|_| NetError::InvalidState("discovery key cache poisoned".into()))?;
        Ok(guard.clone())
    }
}

pub fn socket_path(data_dir: &Path) -> PathBuf {
    data_dir.join("daemon.sock")
}

pub async fn send_daemon_request(
    data_dir: &Path,
    req: &DaemonRequest,
    auto_start: bool,
) -> Result<DaemonResponse> {
    let sock = socket_path(data_dir);
    let stream = match UnixStream::connect(&sock).await {
        Ok(s) => s,
        Err(_) if auto_start => {
            spawn_background_daemon(data_dir)?;
            let mut connected = None;
            for _ in 0..50 {
                tokio::time::sleep(Duration::from_millis(40)).await;
                if let Ok(s) = UnixStream::connect(&sock).await {
                    connected = Some(s);
                    break;
                }
            }
            connected.context("failed to connect to auto-started nyx daemon")?
        }
        Err(e) => return Err(e).context("nyx daemon not running"),
    };

    let (read_half, mut write_half) = stream.into_split();
    let mut payload = Zeroizing::new(serde_json::to_string(req)?);
    payload.push('\n');
    write_half.write_all(payload.as_bytes()).await?;
    write_half.flush().await?;
    drop(payload);

    let mut reader = BufReader::new(read_half);
    let mut line = Zeroizing::new(String::new());
    reader.read_line(&mut line).await?;
    let resp: DaemonResponse =
        serde_json::from_str(line.trim()).context("invalid daemon response")?;
    Ok(resp)
}

fn spawn_background_daemon(data_dir: &Path) -> Result<()> {
    let exe = std::env::current_exe()?;
    std::process::Command::new(exe)
        .arg("--data-dir")
        .arg(data_dir)
        .arg("daemon")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .context("spawn background nyx daemon")?;
    Ok(())
}

fn cleanup_stale_tmp_dirs(data_dir: &Path) {
    let vaults_dir = data_dir.join("vaults");
    if let Ok(entries) = std::fs::read_dir(&vaults_dir) {
        for entry in entries.flatten() {
            if entry.file_type().is_ok_and(|t| t.is_dir())
                && entry.file_name().to_string_lossy().starts_with(".tmp-")
            {
                drop(std::fs::remove_dir_all(entry.path()));
            }
        }
    }
}

pub async fn run_daemon(
    data_dir: PathBuf,
    listen_addrs: Vec<String>,
    lan: bool,
) -> Result<()> {
    nyx_broker::proc_guard::harden_current_process();
    cleanup_stale_tmp_dirs(&data_dir);
    let device_store = DeviceStore::new(&data_dir)?;
    let Some(_instance) = nyx_store::lock::FileLock::try_acquire_exclusive(&data_dir.join("daemon.lock"))? else {
        eprintln!("A nyx daemon is already running for {}.", data_dir.display());
        return Ok(());
    };
    let sock = socket_path(&data_dir);
    if sock.exists() {
        drop(std::fs::remove_file(&sock));
    }

    let listener = UnixListener::bind(&sock).context("bind daemon.sock")?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&sock, std::fs::Permissions::from_mode(0o600))?;
    }

    let state = Arc::new(Mutex::new(DaemonInner {
        data_dir,
        device_store,
        session: None,
        taint: TaintTable::default(),
        allow_set: SyncAllowSet::new(),
        discovery_keys: Arc::new(RwLock::new(Vec::new())),
        pair_slot: Arc::new(PairOfferSlot::new()),
        active_pair_handle: None,
        pending_recovery: BTreeMap::new(),
        net_handles: NetHandles::default(),
        listen_addrs,
        lan_enabled: lan,
        write_notify: Arc::new(Notify::new()),
        inflight_sync: Arc::new(tokio::sync::Mutex::new(HashMap::new())),
        auto_sync_track: Arc::new(Mutex::new(BTreeMap::new())),
        armed_clipboard: None,
        clipboard_seq: 0,
        pending_approvals: BTreeMap::new(),
        approval_kdf_sem: Arc::new(tokio::sync::Semaphore::new(1)),
        prompt: PromptState::new(resolve_pinentry()),
    }));
    let shutdown = Arc::new(Notify::new());

    // Proactive background auto-lock timer task (wipes keys & net listeners even with zero requests).
    let timer_state = state.clone();
    let timer_shutdown = shutdown.clone();
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(5));
        loop {
            tokio::select! {
                _ = timer_shutdown.notified() => break,
                _ = interval.tick() => {
                    let handles = timer_state
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .check_idle_lock();
                    handles.shutdown_all();
                }
            }
        }
    });

    loop {
        tokio::select! {
            _ = shutdown.notified() => break,
            accepted = listener.accept() => {
                let Ok((stream, _)) = accepted else { continue };
                let st = state.clone();
                let sd = shutdown.clone();
                tokio::spawn(async move {
                    drop(handle_client(stream, st, sd).await);
                });
            }
        }
    }

    let handles = state
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clear_unlocked_state();
    handles.shutdown_all();
    drop(std::fs::remove_file(&sock));
    Ok(())
}

async fn handle_client(
    stream: UnixStream,
    state: Arc<Mutex<DaemonInner>>,
    shutdown: Arc<Notify>,
) -> Result<()> {
    // Fail CLOSED if SO_PEERCRED cannot identify the peer UID/PID or UID mismatches!
    let Ok(cred) = stream.peer_cred() else {
        return Ok(());
    };
    #[cfg(unix)]
    {
        let my_uid = std::fs::metadata("/proc/self")
            .map(|m| {
                use std::os::unix::fs::MetadataExt;
                m.uid()
            })
            .ok();
        if let Some(uid) = my_uid
            && cred.uid() != uid {
                return Ok(());
            }
    }
    let Some(caller_pid) = cred.pid().and_then(|p| u32::try_from(p).ok()) else {
        return Ok(());
    };
    let peer_proc = proc_id_for_pid(caller_pid);
    let mut sticky_tainted = {
        let mut inner = state.lock().unwrap_or_else(|e| e.into_inner());
        if peer_proc.is_none() && inner.taint.has_active_taints() {
            return Ok(());
        }
        inner.taint.is_tainted(caller_pid)
    };

    let (read_half, mut write_half) = stream.into_split();
    let mut reader = BufReader::new(read_half);

    loop {
        // Bounded line read (`MAX_IPC_LINE_BYTES`) into Zeroizing buffer.
        let mut buf = Zeroizing::new(Vec::new());
        let n = (&mut reader)
            .take((MAX_IPC_LINE_BYTES + 1) as u64)
            .read_until(b'\n', &mut buf)
            .await?;
        if n == 0 {
            break;
        }
        if buf.len() > MAX_IPC_LINE_BYTES {
            let resp = err_resp("too-large", "IPC request exceeds 256 KiB limit");
            send_resp(&mut write_half, &resp).await?;
            break;
        }
        let req: DaemonRequest = {
            let trimmed = match std::str::from_utf8(&buf) {
                Ok(s) => s.trim(),
                Err(_) => {
                    let resp = err_resp("bad-request", "invalid UTF-8");
                    send_resp(&mut write_half, &resp).await?;
                    continue;
                }
            };
            if trimmed.is_empty() {
                continue;
            }
            match serde_json::from_str(trimmed) {
                Ok(r) => r,
                Err(e) => {
                    let resp = err_resp("bad-request", &e.to_string());
                    send_resp(&mut write_half, &resp).await?;
                    continue;
                }
            }
        };
        drop(buf);

        let should_stop = matches!(req, DaemonRequest::Stop);
        let resp =
            dispatch_request(&state, req, caller_pid, peer_proc, &mut sticky_tainted).await;
        send_resp(&mut write_half, &resp).await?;

        if should_stop && matches!(resp, DaemonResponse::Ok { .. }) {
            shutdown.notify_waiters();
            break;
        }
    }
    Ok(())
}

async fn send_resp(w: &mut tokio::net::unix::OwnedWriteHalf, resp: &DaemonResponse) -> Result<()> {
    let mut json = serde_json::to_string(resp)?;
    json.push('\n');
    w.write_all(json.as_bytes()).await?;
    w.flush().await?;
    Ok(())
}

fn check_taint_and_idle(
    inner: &mut DaemonInner,
    req: &DaemonRequest,
    caller_pid: u32,
    peer_proc: Option<nyx_broker::proc_guard::ProcId>,
    sticky_tainted: &mut bool,
) -> std::result::Result<NetHandles, DaemonResponse> {
    let expired_handles = inner.check_idle_lock();
    let peer_changed_or_dead = match peer_proc {
        Some(expected) => proc_id_for_pid(caller_pid) != Some(expected),
        None => true,
    };
    if inner.taint.is_tainted(caller_pid)
        || (peer_changed_or_dead && inner.taint.has_active_taints())
    {
        *sticky_tainted = true;
    }
    let allowed_while_tainted = matches!(
        req,
        DaemonRequest::Status
            | DaemonRequest::RunUntaint { .. }
            | DaemonRequest::RecordBrokerAudit { .. }
    ) || (matches!(req, DaemonRequest::ResolveRefs { .. })
        && inner
            .session
            .as_ref()
            .is_some_and(|s| s.state.approve_tainted));
    if !allowed_while_tainted && *sticky_tainted {
        return Err(err_resp(
            "forbidden",
            "process is running inside `nyx run` taint boundary and cannot access daemon secrets",
        ));
    }
    Ok(expired_handles)
}

async fn dispatch_request(
    state: &Arc<Mutex<DaemonInner>>,
    req: DaemonRequest,
    caller_pid: u32,
    peer_proc: Option<nyx_broker::proc_guard::ProcId>,
    sticky_tainted: &mut bool,
) -> DaemonResponse {
    enum AsyncAction {
        Unlock {
            identity: Arc<DeviceIdentity>,
            listen_addrs: Vec<String>,
            lan_enabled: bool,
            allow_set: SyncAllowSet,
            discovery_keys: DiscoveryKeyCache,
        },
        PairStart {
            vid: VaultId,
            data_dir: PathBuf,
            identity: Arc<DeviceIdentity>,
            approver_fp: String,
            listen_addr: Option<String>,
            code: String,
            gate: Arc<nyx_net::pair_transport::PairOfferGate>,
        },
        PairWait {
            handle: PairListenerHandle,
        },
        PairJoin {
            data_dir: PathBuf,
            identity: Arc<DeviceIdentity>,
            device_name: String,
            joiner_sync_addrs: Vec<String>,
            addr: String,
            code: Zeroizing<String>,
            expected_fp: Option<KeyId>,
        },
        RemoteAdd {
            name: String,
            url: String,
            token: Zeroizing<String>,
            allow_insecure_loopback: bool,
            allow_private: bool,
            tls_pin_sha256: Option<[u8; 32]>,
            s3: Option<crate::proto::S3RemoteSpec>,
        },
        SyncPeer {
            vid: VaultId,
            data_dir: PathBuf,
            identity: Arc<DeviceIdentity>,
            pins: BTreeMap<KeyId, FrameHash>,
            targets: Vec<SyncPeerTarget>,
            inflight: InflightSyncMap,
        },
        SyncRemote {
            vid: VaultId,
            data_dir: PathBuf,
            identity: Arc<DeviceIdentity>,
            anchor_key: (String, VaultId),
            anchor: nyx_store::device::RemoteAnchor,
            orig_pins: BTreeMap<KeyId, FrameHash>,
            remote_kind: RemoteKind,
            inflight: InflightSyncMap,
        },
        HealthHibp {
            report: nyx_core::health::HealthReport,
            live_items: Vec<nyx_core::item::ItemView>,
        },
        ApprovalAllow {
            id: String,
            passphrase: Zeroizing<String>,
            slot: PassphraseSealed,
            expected_root: Zeroizing<[u8; 32]>,
            _kdf_permit: tokio::sync::OwnedSemaphorePermit,
        },
        ResolveRefsWithApproval {
            refs: Vec<String>,
            purpose: String,
            summary: String,
            requester_proc: ProcId,
        },
        PasskeyCreate {
            vid: VaultId,
            rp_id: String,
            rp_name: String,
            user_handle: String,
            user_name: String,
            algs: Vec<i32>,
            exclude_ids: Vec<String>,
            requester_proc: ProcId,
        },
        PasskeyGet {
            rp_id: String,
            client_data_hash: [u8; 32],
            allow_ids: Vec<String>,
            requester_proc: ProcId,
        },
    }

    #[derive(Clone)]
    enum RemoteKind {
        Remote(Box<RemoteConfig>),
        Dir {
            path: String,
        },
    }

    #[derive(Clone)]
    struct SyncPeerTarget {
        raw_addr: String,
        host: String,
        port: u16,
        expected_net_id: KeyId,
        addr_source: AddrSource,
    }

    let async_or_done: std::result::Result<AsyncAction, DaemonResponse> = {
        let mut inner = state.lock().unwrap_or_else(|e| e.into_inner());
        let expired_handles =
            match check_taint_and_idle(&mut inner, &req, caller_pid, peer_proc, sticky_tainted) {
                Ok(h) => h,
                Err(r) => return r,
            };
        expired_handles.shutdown_all();

        match req {
            DaemonRequest::Status => {
                let initialized = inner.device_store.is_initialized();
                let (unlocked, device_name, device_id, vault_count) = match &inner.session {
                    Some(s) => (
                        true,
                        Some(s.state.device_name.clone()),
                        Some(s.identity.sign_id().short_hex()),
                        s.state.vault_names.len(),
                    ),
                    None => (false, None, None, 0),
                };
                Err(DaemonResponse::Status {
                    protocol_version: DAEMON_PROTOCOL_VERSION,
                    initialized,
                    unlocked,
                    device_name,
                    device_id,
                    vault_count,
                })
            }
            DaemonRequest::Stop => {
                let handles = inner.clear_unlocked_state();
                handles.shutdown_all();
                Err(DaemonResponse::Ok {
                    message: Some("daemon stopping".into()),
                })
            }
            DaemonRequest::Lock => {
                inner.log_activity(
                    ActivityKind::Lock,
                    Some(caller_pid),
                    None,
                    "device",
                    "explicit lock",
                    "ok",
                );
                let handles = inner.clear_unlocked_state();
                handles.shutdown_all();
                Err(DaemonResponse::Ok {
                    message: Some("locked".into()),
                })
            }
            DaemonRequest::Unlock { passphrase } => {
                match inner.device_store.unlock_checked(passphrase.as_bytes()) {
                    Ok(outcome) => {
                        let old_handles = inner.clear_unlocked_state();
                        old_handles.shutdown_all();
                        inner.taint.reset_on_unlock();

                        let known_vids: BTreeSet<VaultId> =
                            outcome.state.vault_names.keys().copied().collect();
                        if outcome.fell_back_past_newer_state {
                            // Never prune committed vault dirs when falling back past a corrupt
                            // newer state file, as those vaults may belong to the newer generation.
                            if let Err(e) = VaultStore::prune_staging_vault_dirs(&inner.data_dir) {
                                return err_resp(
                                    "store",
                                    &format!("failed pruning staging vault dirs: {e}"),
                                );
                            }
                        } else if let Err(e) =
                            VaultStore::prune_orphan_vault_dirs(&inner.data_dir, &known_vids)
                        {
                            return err_resp(
                                "store",
                                &format!("failed pruning orphan vault dirs: {e}"),
                            );
                        }

                        let id_arc = Arc::new(outcome.identity);
                        inner.session = Some(UnlockedSession {
                            device_root: outcome.device_root,
                            identity: Arc::clone(&id_arc),
                            state: outcome.state,
                            state_gen: outcome.generation,
                            passphrase_slot: outcome.passphrase_slot,
                            last_active: Instant::now(),
                            approval_fail_count: 0,
                        });

                        // Load every known vault so unpinned conflict-free RotateRecovery frames repin immediately.
                        for vid in known_vids {
                            drop(inner.load_vault(vid));
                        }
                        inner.rebuild_allow_set();
                        inner.log_activity(
                            ActivityKind::Unlock,
                            Some(caller_pid),
                            None,
                            "device",
                            "passphrase unlock",
                            "ok",
                        );

                        Ok(AsyncAction::Unlock {
                            identity: id_arc,
                            listen_addrs: inner.listen_addrs.clone(),
                            lan_enabled: inner.lan_enabled,
                            allow_set: inner.allow_set.clone(),
                            discovery_keys: inner.discovery_keys.clone(),
                        })
                    }
                    Err(e) => Err(err_resp("unlock-failed", &e.to_string())),
                }
            }
            DaemonRequest::PairStart {
                vault,
                role,
                listen_addr,
            } => {
                let vid = match inner.resolve_vault_id(vault.as_deref()) {
                    Ok(v) => v,
                    Err(r) => return r,
                };
                let parsed_role = match MemberRole::parse(&role) {
                    Ok(r) => r,
                    Err(e) => return err_resp("bad-role", &e.to_string()),
                };
                let (_, membership, _) = match inner.load_vault(vid) {
                    Ok(v) => v,
                    Err(r) => return r,
                };
                let Some(ref mut s) = inner.session else {
                    return err_resp("locked", "vault is locked");
                };
                s.last_active = Instant::now();
                let my_id = s.identity.sign_id();
                if !membership
                    .role_of(my_id)
                    .is_some_and(|r| r.can_manage_members())
                {
                    return err_resp("forbidden", "only Owner can start device pairing");
                }
                let keys = membership.derive_epoch_keys(s.identity.kem_secret());
                if parsed_role.can_read_raw_secrets()
                    && !keys.contains_key(&membership.current_epoch_id)
                {
                    return err_resp("missing-key", "device missing current epoch key");
                }
                let pins = s
                    .state
                    .pinned_recovery_rotations
                    .get(&vid)
                    .cloned()
                    .unwrap_or_default();
                let identity = Arc::clone(&s.identity);
                let approver_fp = s.identity.net_id().to_hex();
                let code = generate_pairing_code();
                let sync_listen_addrs = inner.active_sync_listen_addrs();
                let gate = match inner.pair_slot.reserve_with_sync_addrs(
                    &code,
                    vid,
                    parsed_role,
                    pins,
                    sync_listen_addrs,
                    PAIRING_TTL,
                ) {
                    Ok(g) => g,
                    Err(e) => return err_resp("busy", &e.to_string()),
                };
                let data_dir = inner.data_dir.clone();
                Ok(AsyncAction::PairStart {
                    vid,
                    data_dir,
                    identity,
                    approver_fp,
                    listen_addr,
                    code,
                    gate,
                })
            }
            DaemonRequest::PairWait => {
                if inner.session.is_none() {
                    return err_resp("locked", "vault is locked");
                }
                let Some(handle) = inner.active_pair_handle.take() else {
                    return err_resp("not-found", "no active pairing offer");
                };
                Ok(AsyncAction::PairWait { handle })
            }
            DaemonRequest::PairCancel => {
                inner.pair_slot.cancel_active();
                if let Some(h) = inner.active_pair_handle.take() {
                    h.cancel();
                }
                Err(DaemonResponse::Ok {
                    message: Some("pairing cancelled".into()),
                })
            }
            DaemonRequest::PairJoin {
                addr,
                code,
                expect_fp,
            } => {
                let Some(ref mut s) = inner.session else {
                    return err_resp("locked", "vault is locked");
                };
                s.last_active = Instant::now();
                let expected_fp = match expect_fp {
                    Some(ref hex_str) => match parse_key_id_hex(hex_str) {
                        Ok(k) => Some(k),
                        Err(r) => return r,
                    },
                    None => None,
                };
                let identity = Arc::clone(&s.identity);
                let device_name = s.state.device_name.clone();
                let data_dir = inner.data_dir.clone();
                let joiner_sync_addrs = inner.active_sync_listen_addrs();
                Ok(AsyncAction::PairJoin {
                    data_dir,
                    identity,
                    device_name,
                    joiner_sync_addrs,
                    addr,
                    code,
                    expected_fp,
                })
            }
            DaemonRequest::RemoteAdd {
                name,
                url,
                token,
                allow_insecure_loopback,
                allow_private,
                tls_pin_sha256,
                s3,
            } => {
                let Some(ref mut s) = inner.session else {
                    return err_resp("locked", "vault is locked");
                };
                s.last_active = Instant::now();
                if name.trim().is_empty() {
                    return err_resp("bad-request", "remote name must not be empty");
                }
                let parsed_pin = match tls_pin_sha256 {
                    Some(ref h) => match parse_key_id_hex(h) {
                        Ok(k) => Some(k.0),
                        Err(r) => return r,
                    },
                    None => None,
                };
                Ok(AsyncAction::RemoteAdd {
                    name,
                    url,
                    token,
                    allow_insecure_loopback,
                    allow_private,
                    tls_pin_sha256: parsed_pin,
                    s3,
                })
            }
            DaemonRequest::SyncPeer {
                vault,
                addr,
                expect_fp,
            } => {
                let vid = match inner.resolve_vault_id(vault.as_deref()) {
                    Ok(v) => v,
                    Err(r) => return r,
                };
                let (_, membership, _) = match inner.load_vault(vid) {
                    Ok(v) => v,
                    Err(r) => return r,
                };
                let data_dir = inner.data_dir.clone();
                let Some(ref mut s) = inner.session else {
                    return err_resp("locked", "vault is locked");
                };
                s.last_active = Instant::now();
                let my_sign_id = s.identity.sign_id();
                let pins = s
                    .state
                    .pinned_recovery_rotations
                    .get(&vid)
                    .cloned()
                    .unwrap_or_default();
                let identity = Arc::clone(&s.identity);

                let mut targets = Vec::new();
                if let Some(raw_addr) = addr {
                    let Some((host, port)) = parse_host_port(&raw_addr) else {
                        return err_resp("bad-addr", "address must be HOST:PORT");
                    };
                    let expected_net_id = if let Some(ref fp) = expect_fp {
                        match parse_key_id_hex(fp) {
                            Ok(k) => k,
                            Err(r) => return r,
                        }
                    } else if let Some((&net_id, _)) = s
                        .state
                        .peers
                        .iter()
                        .find(|(_, entry)| entry.addrs.iter().any(|a| a.host == host && a.port == port))
                    {
                        net_id
                    } else {
                        let others: Vec<_> = membership
                            .active_members
                            .values()
                            .filter(|m| m.bundle.sign_key != my_sign_id)
                            .collect();
                        if others.len() == 1 {
                            others[0].bundle.net_key
                        } else {
                            return err_resp(
                                "expect-fp-required",
                                "cannot uniquely resolve peer net_key; pass --expect-fp <HEX>",
                            );
                        }
                    };
                    targets.push(SyncPeerTarget {
                        raw_addr,
                        host,
                        port,
                        expected_net_id,
                        addr_source: AddrSource::Manual,
                    });
                } else {
                    for m in membership.active_members.values() {
                        if m.bundle.sign_key == my_sign_id {
                            continue;
                        }
                        if let Some(entry) = s.state.peers.get(&m.bundle.net_key) {
                            for pa in &entry.addrs {
                                let formatted = if pa.host.contains(':') {
                                    format!("[{}]:{}", pa.host, pa.port)
                                } else {
                                    format!("{}:{}", pa.host, pa.port)
                                };
                                targets.push(SyncPeerTarget {
                                    raw_addr: formatted,
                                    host: pa.host.clone(),
                                    port: pa.port,
                                    expected_net_id: m.bundle.net_key,
                                    addr_source: pa.source,
                                });
                            }
                        }
                    }
                }

                let inflight = inner.inflight_sync.clone();
                Ok(AsyncAction::SyncPeer {
                    vid,
                    data_dir,
                    identity,
                    pins,
                    targets,
                    inflight,
                })
            }
            DaemonRequest::SyncRemote { vault, target } => {
                let vid = match inner.resolve_vault_id(vault.as_deref()) {
                    Ok(v) => v,
                    Err(r) => return r,
                };
                let Some(ref mut s) = inner.session else {
                    return err_resp("locked", "vault is locked");
                };
                s.last_active = Instant::now();
                let (remote_kind, anchor_key) = if let Some(rc) = s.state.remotes.get(&target) {
                    (
                        RemoteKind::Remote(Box::new(rc.clone())),
                        (target.clone(), vid),
                    )
                } else {
                    let canonical = std::fs::canonicalize(&target)
                        .map(|p| p.to_string_lossy().into_owned())
                        .unwrap_or_else(|_| target.clone());
                    (RemoteKind::Dir { path: target }, (canonical, vid))
                };
                let anchor = s
                    .state
                    .remote_anchors
                    .get(&anchor_key)
                    .cloned()
                    .unwrap_or_default();
                let orig_pins = s
                    .state
                    .pinned_recovery_rotations
                    .get(&vid)
                    .cloned()
                    .unwrap_or_default();
                let identity = Arc::clone(&s.identity);
                let data_dir = inner.data_dir.clone();
                let inflight = inner.inflight_sync.clone();

                Ok(AsyncAction::SyncRemote {
                    vid,
                    data_dir,
                    identity,
                    anchor_key,
                    anchor,
                    orig_pins,
                    remote_kind,
                    inflight,
                })
            }
            DaemonRequest::SyncRemoteDir { vault, remote_dir } => {
                let vid = match inner.resolve_vault_id(vault.as_deref()) {
                    Ok(v) => v,
                    Err(r) => return r,
                };
                let Some(ref mut s) = inner.session else {
                    return err_resp("locked", "vault is locked");
                };
                s.last_active = Instant::now();
                let (remote_kind, anchor_key) = if let Some(rc) = s.state.remotes.get(&remote_dir) {
                    (
                        RemoteKind::Remote(Box::new(rc.clone())),
                        (remote_dir.clone(), vid),
                    )
                } else {
                    let canonical = std::fs::canonicalize(&remote_dir)
                        .map(|p| p.to_string_lossy().into_owned())
                        .unwrap_or_else(|_| remote_dir.clone());
                    (
                        RemoteKind::Dir { path: remote_dir },
                        (canonical, vid),
                    )
                };
                let anchor = s
                    .state
                    .remote_anchors
                    .get(&anchor_key)
                    .cloned()
                    .unwrap_or_default();
                let orig_pins = s
                    .state
                    .pinned_recovery_rotations
                    .get(&vid)
                    .cloned()
                    .unwrap_or_default();
                let identity = Arc::clone(&s.identity);
                let data_dir = inner.data_dir.clone();
                let inflight = inner.inflight_sync.clone();

                Ok(AsyncAction::SyncRemote {
                    vid,
                    data_dir,
                    identity,
                    anchor_key,
                    anchor,
                    orig_pins,
                    remote_kind,
                    inflight,
                })
            }
            DaemonRequest::HealthHibp { vault } => {
                if *sticky_tainted || inner.taint.is_tainted(caller_pid) {
                    return err_resp("forbidden", "tainted process cannot trigger HIBP checks");
                }
                let vid = match inner.resolve_vault_id(vault.as_deref()) {
                    Ok(v) => v,
                    Err(r) => return r,
                };
                let (_, _, view) = match inner.load_vault(vid) {
                    Ok(v) => v,
                    Err(r) => return r,
                };
                let live_refs = view.live_items();
                let report = audit_items(&live_refs, &today_ymd());
                let live_items: Vec<_> = live_refs.into_iter().cloned().collect();
                Ok(AsyncAction::HealthHibp {
                    report,
                    live_items,
                })
            }
            DaemonRequest::ResolveRefs { refs, purpose } => {
                let needs_approval = {
                    let Some(ref s) = inner.session else {
                        return err_resp("locked", "vault is locked");
                    };
                    (*sticky_tainted && s.state.approve_tainted)
                        || (purpose == "mcp" && s.state.approve_mcp)
                };
                if needs_approval {
                    let Some(rp) = peer_proc else {
                        return err_resp("forbidden", "cannot identify requester process for approval");
                    };
                    let summary = if *sticky_tainted {
                        format!("tainted resolve {} ref(s)", refs.len())
                    } else {
                        format!("mcp resolve {} ref(s)", refs.len())
                    };
                    Ok(AsyncAction::ResolveRefsWithApproval {
                        refs,
                        purpose,
                        summary,
                        requester_proc: rp,
                    })
                } else {
                    Err(dispatch_sync_request(
                        &mut inner,
                        DaemonRequest::ResolveRefs { refs, purpose },
                        caller_pid,
                    ))
                }
            }
            DaemonRequest::PasskeyCreate {
                vault,
                origin,
                rp_id,
                rp_name,
                user_handle,
                user_name,
                client_data_hash: _,
                algs,
                exclude_ids,
            } => {
                let vid = match inner.resolve_vault_id(vault.as_deref()) {
                    Ok(v) => v,
                    Err(r) => return r,
                };
                if let Err(e) = validate_passkey_rpid(&origin, &rp_id) {
                    return err_resp("bad-rpid", &e.to_string());
                }
                let Some(rp) = peer_proc else {
                    return err_resp("forbidden", "cannot identify requester process for approval");
                };
                Ok(AsyncAction::PasskeyCreate {
                    vid,
                    rp_id: rp_id.trim().to_ascii_lowercase(),
                    rp_name,
                    user_handle,
                    user_name,
                    algs,
                    exclude_ids,
                    requester_proc: rp,
                })
            }
            DaemonRequest::PasskeyGet {
                origin,
                rp_id,
                client_data_hash,
                allow_ids,
            } => {
                if inner.session.is_none() {
                    return err_resp("locked", "vault is locked");
                }
                if let Err(e) = validate_passkey_rpid(&origin, &rp_id) {
                    return err_resp("bad-rpid", &e.to_string());
                }
                let Some(rp) = peer_proc else {
                    return err_resp("forbidden", "cannot identify requester process for approval");
                };
                Ok(AsyncAction::PasskeyGet {
                    rp_id: rp_id.trim().to_ascii_lowercase(),
                    client_data_hash,
                    allow_ids,
                    requester_proc: rp,
                })
            }
            DaemonRequest::ClipboardArmClear {
                hash,
                after_secs,
                env,
                item_label,
                field,
            } => {
                if inner.session.is_none() {
                    return err_resp("locked", "vault is locked");
                }
                let env = env.sanitized();
                inner.clipboard_seq = inner.clipboard_seq.wrapping_add(1);
                let seq = inner.clipboard_seq;
                if let Some(prev) = inner.armed_clipboard.take() {
                    prev.cancel.notify_waiters();
                }
                let cancel = Arc::new(Notify::new());
                let cancel_bg = cancel.clone();
                let env_bg = env.clone();
                inner.armed_clipboard = Some(ArmedClipboard {
                    id: seq,
                    hash,
                    env,
                    cancel,
                });
                inner.log_activity(
                    ActivityKind::ResolveRead,
                    Some(caller_pid),
                    None,
                    item_label.unwrap_or_else(|| "clipboard".into()),
                    format!("copy {}", field.unwrap_or_else(|| "field".into())),
                    "ok",
                );
                let delay = Duration::from_secs(after_secs.clamp(1, 3600));
                let state_bg = state.clone();
                tokio::spawn(async move {
                    tokio::select! {
                        _ = cancel_bg.notified() => return,
                        _ = tokio::time::sleep(delay) => {}
                    }
                    drop(
                        tokio::task::spawn_blocking(move || {
                            clear_clipboard_if_hash_matches(&hash, &env_bg)
                        })
                        .await,
                    );
                    let mut guard = state_bg.lock().unwrap_or_else(|e| e.into_inner());
                    if guard.armed_clipboard.as_ref().is_some_and(|a| a.id == seq) {
                        guard.armed_clipboard = None;
                    }
                });
                Err(DaemonResponse::Ok {
                    message: Some(format!("clipboard clear armed for {}s", delay.as_secs())),
                })
            }
            DaemonRequest::ApprovalDecide {
                id,
                allow,
                passphrase,
            } => {
                if inner.session.is_none() {
                    return err_resp("locked", "vault is locked");
                }
                if *sticky_tainted || inner.taint.is_tainted(caller_pid) {
                    return err_resp("forbidden", "tainted process cannot decide approvals");
                }
                inner
                    .pending_approvals
                    .retain(|_, p| p.created.elapsed() <= APPROVAL_TTL);
                let Some(pending) = inner.pending_approvals.get(&id) else {
                    return err_resp("not-found", "approval request not found or expired");
                };
                if caller_pid == pending.requester_pid {
                    return err_resp("forbidden", "requester cannot approve its own request");
                }
                match is_descendant_checked(caller_pid, pending.requester_proc) {
                    Some(false) => {}
                    _ => {
                        return err_resp(
                            "forbidden",
                            "approver cannot be in requester process tree",
                        );
                    }
                }
                if !allow {
                    let Some(pending) = inner.pending_approvals.remove(&id) else {
                        return err_resp("not-found", "approval request not found or expired");
                    };
                    pending.resolve(ApprovalOutcome::Denied);
                    Err(DaemonResponse::Ok {
                        message: Some(format!("denied {id}")),
                    })
                } else {
                    let Some(pw) = passphrase.filter(|p| !p.is_empty()) else {
                        return err_resp(
                            "unauthorized",
                            "vault passphrase required to approve request",
                        );
                    };
                    let Ok(kdf_permit) = Arc::clone(&inner.approval_kdf_sem).try_acquire_owned() else {
                        return err_resp("busy", "another approval verification is already in progress");
                    };
                    let Some(ref s) = inner.session else {
                        return err_resp("locked", "vault is locked");
                    };
                    let slot = s.passphrase_slot.clone();
                    let expected_root = Zeroizing::new(*s.device_root.as_bytes());
                    Ok(AsyncAction::ApprovalAllow {
                        id,
                        passphrase: pw,
                        slot,
                        expected_root,
                        _kdf_permit: kdf_permit,
                    })
                }
            }
            other => Err(dispatch_sync_request(&mut inner, other, caller_pid)),
        }
    };

    let action = match async_or_done {
        Ok(a) => a,
        Err(resp) => return resp,
    };

    match action {
        AsyncAction::Unlock {
            identity: id_arc,
            listen_addrs,
            lan_enabled,
            allow_set,
            discovery_keys,
        } => {
            let provider = Arc::new(DaemonSyncProvider {
                state: state.clone(),
                discovery_keys,
            });
            let mut sync_handles = Vec::new();
            for raw_addr in &listen_addrs {
                let sa = match parse_socket_addr_async(raw_addr).await {
                    Ok(a) => a,
                    Err(e) => {
                        NetHandles {
                            sync_handles,
                            ..NetHandles::default()
                        }
                        .shutdown_all();
                        return err_resp("listen-error", &e.to_string());
                    }
                };
                match start_sync_and_send_listener(
                    sa,
                    id_arc.clone(),
                    allow_set.clone(),
                    provider.clone(),
                    Some(provider.clone()),
                    NetLimits::default(),
                )
                .await
                {
                    Ok(h) => sync_handles.push(h),
                    Err(e) => {
                        NetHandles {
                            sync_handles,
                            ..NetHandles::default()
                        }
                        .shutdown_all();
                        return err_resp("listen-error", &e.to_string());
                    }
                }
            }
            let lan_handle = if lan_enabled {
                let tcp_port = sync_handles
                    .first()
                    .map(|h| h.local_addr().port())
                    .unwrap_or(0);
                match spawn_lan_discovery(
                    tcp_port,
                    id_arc,
                    allow_set,
                    provider,
                    NetLimits::default(),
                )
                .await
                {
                    Ok(lh) => Some(lh),
                    Err(e) => {
                        NetHandles {
                            sync_handles,
                            ..NetHandles::default()
                        }
                        .shutdown_all();
                        return err_resp("lan-error", &e.to_string());
                    }
                }
            } else {
                None
            };

            let sync_stop = Arc::new(Notify::new());
            let sync_task = spawn_auto_sync_scheduler(state.clone(), sync_stop.clone());
            let handles = NetHandles {
                sync_handles,
                lan_handle,
                sync_scheduler_stop: Some(sync_stop),
                sync_scheduler_task: Some(sync_task),
            };
            let mut inner = state.lock().unwrap_or_else(|e| e.into_inner());
            if inner.session.is_none() {
                handles.shutdown_all();
                return err_resp("locked", "session locked during listener startup");
            }
            inner.net_handles = handles;
            DaemonResponse::Ok {
                message: Some("unlocked".into()),
            }
        }
        AsyncAction::PairStart {
            vid,
            data_dir,
            identity,
            approver_fp,
            listen_addr,
            code,
            gate,
        } => {
            let bind_str = listen_addr.as_deref().unwrap_or("0.0.0.0:0");
            let bind_sa = match parse_socket_addr_async(bind_str).await {
                Ok(sa) => sa,
                Err(e) => {
                    gate.cancel();
                    return err_resp("bad-addr", &e.to_string());
                }
            };
            let listener = match TcpListener::bind(bind_sa).await {
                Ok(l) => l,
                Err(e) => {
                    gate.cancel();
                    return err_resp("net", &e.to_string());
                }
            };
            let store = match VaultStore::open(&data_dir, vid) {
                Ok(s) => Arc::new(s),
                Err(e) => {
                    gate.cancel();
                    return err_resp("store", &e.to_string());
                }
            };
            let handle = match serve_pair_listener(
                listener,
                identity,
                store,
                gate.clone(),
                NetLimits::default(),
            ) {
                Ok(h) => h,
                Err(e) => {
                    gate.cancel();
                    return err_resp("net", &e.to_string());
                }
            };
            let addrs = normalize_listen_addrs(handle.local_addr());

            let mut inner = state.lock().unwrap_or_else(|e| e.into_inner());
            if inner.session.is_none() {
                handle.cancel();
                return err_resp("locked", "vault locked during pair start");
            }
            inner.active_pair_handle = Some(handle);
            DaemonResponse::PairOffer {
                code,
                addrs,
                approver_fp,
                expires_secs: PAIRING_TTL.as_secs(),
            }
        }
        AsyncAction::PairWait { handle } => {
            let res = handle.wait().await;
            let mut inner = state.lock().unwrap_or_else(|e| e.into_inner());
            match res {
                Ok(outcome) => {
                    // Note: `run_approver` already appended the `Add` frame to `members.log`.
                    let Some(ref s) = inner.session else {
                        return err_resp("locked", "vault locked before pairing persistence");
                    };
                    let mut staged = s.state.clone();
                    let pin_entry = staged
                        .pinned_recovery_rotations
                        .entry(outcome.vault_id)
                        .or_default();
                    for (k, v) in outcome.updated_pins {
                        pin_entry.entry(k).or_insert(v);
                    }
                    let peer_entry = staged
                        .peers
                        .entry(outcome.member.net_key)
                        .or_insert_with(|| PeerEntry {
                            sign_key: outcome.member.sign_key,
                            device_name: outcome.device_name.clone(),
                            addrs: Vec::new(),
                        });
                    peer_entry.sign_key = outcome.member.sign_key;
                    peer_entry.device_name = outcome.device_name.clone();
                    let peer_ip_str = outcome.peer_ip.map(|ip| ip.to_string());
                    for (host, port) in resolve_peer_sync_addrs(
                        &outcome.joiner_sync_addrs,
                        peer_ip_str.as_deref(),
                    ) {
                        peer_entry.upsert_addr(PeerAddr {
                            host,
                            port,
                            source: AddrSource::Pairing,
                            last_ok_day: Some(today_day_num()),
                        });
                    }

                    if let Err(r) = inner.save_staged_state(staged) {
                        return r;
                    }
                    inner.rebuild_allow_set();
                    inner.log_activity(
                        ActivityKind::MemberChange,
                        Some(caller_pid),
                        None,
                        &outcome.device_name,
                        format!("paired as {}", role_str(outcome.role)),
                        "ok",
                    );
                    DaemonResponse::Paired {
                        device_name: outcome.device_name,
                        sign_key: outcome.member.sign_key.to_hex(),
                        net_key: outcome.member.net_key.to_hex(),
                    }
                }
                Err(NetError::PairingBurned) => {
                    err_resp("pairing-ended", "pairing offer expired, cancelled, or burned")
                }
                Err(e) => err_resp("pairing-error", &e.to_string()),
            }
        }
        AsyncAction::PairJoin {
            data_dir,
            identity: id_arc,
            device_name,
            joiner_sync_addrs,
            addr,
            code,
            expected_fp,
        } => {
            let my_sign_id = id_arc.sign_id();
            let pair_res = dial_and_pair_with_addrs(
                &addr,
                id_arc,
                device_name,
                &joiner_sync_addrs,
                &code,
                expected_fp,
                BTreeMap::new(),
                &NetLimits::default(),
            )
            .await;

            let (welcome, server_net_id, updated_pins) = match pair_res {
                Ok(v) => v,
                Err(e) => return err_resp("pair-failed", &e.to_string()),
            };

            let membership = match MembershipState::resolve_with_pins(
                Some(welcome.vault_id),
                &welcome.member_frames,
                &updated_pins,
            ) {
                Ok(m) => m,
                Err(e) => return err_resp("core", &e.to_string()),
            };
            let my_role = membership
                .role_of(my_sign_id)
                .map(role_str)
                .unwrap_or_else(|| "editor".into());
            let approver_info = membership
                .active_members
                .values()
                .find(|m| m.bundle.net_key == server_net_id)
                .map(|m| (m.bundle.sign_key, m.device_name.clone()));

            let vid = welcome.vault_id;
            let vault_name = welcome.vault_name.clone();
            let approver_sync_addrs = welcome.approver_sync_addrs.clone();
            let data_dir_clone = data_dir.clone();
            let install_res = tokio::task::spawn_blocking(move || {
                VaultStore::install_vault_staged(
                    &data_dir_clone,
                    vid,
                    &welcome.member_frames,
                    &welcome.data_frames,
                )
            })
            .await;

            match install_res {
                Ok(Ok(_store)) => {}
                Ok(Err(e)) => return err_resp("store", &e.to_string()),
                Err(e) => return err_resp("internal", &e.to_string()),
            }

            let mut inner = state.lock().unwrap_or_else(|e| e.into_inner());
            let Some(ref s) = inner.session else {
                // Only remove the single vault directory installed by this call; never prune other vaults.
                drop(VaultStore::remove_vault_dir(&data_dir, vid));
                return err_resp("locked", "vault locked during pair join");
            };
            let mut staged = s.state.clone();
            staged.vault_names.insert(vid, vault_name.clone());
            if !updated_pins.is_empty() {
                let pin_entry = staged.pinned_recovery_rotations.entry(vid).or_default();
                for (k, v) in updated_pins {
                    pin_entry.entry(k).or_insert(v);
                }
            }
            if staged.default_vault.is_none() {
                staged.default_vault = Some(vid);
            }
            if let Some((approver_sign, approver_name)) = approver_info {
                let peer_entry = staged
                    .peers
                    .entry(server_net_id)
                    .or_insert_with(|| PeerEntry {
                        sign_key: approver_sign,
                        device_name: approver_name.clone(),
                        addrs: Vec::new(),
                    });
                peer_entry.sign_key = approver_sign;
                peer_entry.device_name = approver_name;
                // Store only the approver's advertised sync listen address(es), never the
                // ephemeral pairing listener port.
                let dial_host = parse_host_port(&addr).map(|(h, _)| h);
                for (host, port) in
                    resolve_peer_sync_addrs(&approver_sync_addrs, dial_host.as_deref())
                {
                    peer_entry.upsert_addr(PeerAddr {
                        host,
                        port,
                        source: AddrSource::Pairing,
                        last_ok_day: Some(today_day_num()),
                    });
                }
            }
            if let Err(r) = inner.save_staged_state(staged) {
                drop(VaultStore::remove_vault_dir(&data_dir, vid));
                return r;
            }
            inner.rebuild_allow_set();
            inner.log_activity(
                ActivityKind::MemberChange,
                Some(caller_pid),
                Some(vault_name.clone()),
                "pair-join",
                format!("joined as {my_role}"),
                "ok",
            );
            DaemonResponse::Joined {
                vault_id: vid.to_hex(),
                vault_name,
                role: my_role,
            }
        }
        AsyncAction::RemoteAdd {
            name,
            url,
            token,
            allow_insecure_loopback,
            allow_private,
            tls_pin_sha256,
            s3,
        } => {
            let stored_url = if s3.is_some() && !url.starts_with(S3_URL_PREFIX) {
                format!("{S3_URL_PREFIX}{}", url.trim())
            } else {
                url.clone()
            };
            let candidate = RemoteConfig {
                url: stored_url,
                token: token.to_string(),
                allow_private,
                tls_pin_sha256,
                s3: s3.map(|s| nyx_store::device::S3Settings {
                    bucket: s.bucket,
                    region: s.region,
                    prefix: s.prefix,
                    virtual_hosted: s.virtual_hosted,
                    access_key_id: s.access_key_id,
                    session_token: s.session_token.map(|t| t.to_string()),
                }),
            };
            match AnyObjectStore::connect(remote_spec(&candidate, Some(allow_insecure_loopback))).await {
                Err(e) => return err_resp("remote-invalid", &e.to_string()),
                Ok(AnyObjectStore::S3(store)) => {
                    if let Err(e) = store.check_access().await {
                        return err_resp("remote-invalid", &e.to_string());
                    }
                }
                Ok(AnyObjectStore::Http(_)) => {}
            }

            let mut inner = state.lock().unwrap_or_else(|e| e.into_inner());
            let Some(ref s) = inner.session else {
                return err_resp("locked", "vault is locked");
            };
            let mut staged = s.state.clone();
            staged.remotes.insert(name.clone(), candidate);
            if let Err(r) = inner.save_staged_state(staged) {
                return r;
            }
            DaemonResponse::Ok {
                message: Some(format!("added remote '{name}'")),
            }
        }
        AsyncAction::SyncPeer {
            vid,
            data_dir,
            identity: id_arc,
            mut pins,
            targets,
            inflight,
        } => {
            let store = match VaultStore::open(&data_dir, vid) {
                Ok(s) => s,
                Err(e) => return err_resp("store", &e.to_string()),
            };
            let orig_pins = pins.clone();
            let mut total_stats = SyncStats::default();
            let mut succeeded_peers: Vec<(KeyId, String, u16, AddrSource)> = Vec::new();
            let mut last_err: Option<String> = None;
            let mut synced_any = false;

            let targets_clone = targets.clone();
            for t in targets {
                let target_key = format!("peer:{}", t.expected_net_id.to_hex());
                let _sf_guard = acquire_inflight_lock(&inflight, vid, &target_key).await;
                match dial_and_sync(
                    &t.raw_addr,
                    id_arc.clone(),
                    ServerCertPolicy::SyncPinned(t.expected_net_id),
                    &store,
                    &mut pins,
                    &NetLimits::default(),
                )
                .await
                {
                    Ok((peer_net_id, stats)) => {
                        total_stats.members_sent += stats.members_sent;
                        total_stats.members_received += stats.members_received;
                        total_stats.data_sent += stats.data_sent;
                        total_stats.data_received += stats.data_received;
                        succeeded_peers.push((peer_net_id, t.host, t.port, t.addr_source));
                        synced_any = true;
                    }
                    Err(e) => {
                        last_err = Some(e.to_string());
                    }
                }
            }

            let rotated_push_info = {
                let mut inner = state.lock().unwrap_or_else(|e| e.into_inner());
                if inner.session.is_none() {
                    return err_resp("locked", "vault locked during sync");
                }

                // Persist any discovered pins even if an error occurred on a peer.
                if (pins != orig_pins || !succeeded_peers.is_empty())
                    && let Some(ref s) = inner.session {
                        let mut staged = s.state.clone();
                        if pins != orig_pins {
                            let pin_entry = staged.pinned_recovery_rotations.entry(vid).or_default();
                            for (k, v) in &pins {
                                pin_entry.entry(*k).or_insert(*v);
                            }
                        }
                        if !succeeded_peers.is_empty() {
                            // Reload vault membership to learn peer sign_key/device_name if available.
                            let mf = store.read_member_frames().unwrap_or_default();
                            let vp = staged
                                .pinned_recovery_rotations
                                .get(&vid)
                                .cloned()
                                .unwrap_or_default();
                            let membership_opt =
                                MembershipState::resolve_with_pins(Some(vid), &mf, &vp).ok();
                            for (net_id, host, port, source) in &succeeded_peers {
                                let info = membership_opt.as_ref().and_then(|m| {
                                    m.active_members
                                        .values()
                                        .find(|rec| rec.bundle.net_key == *net_id)
                                        .map(|rec| (rec.bundle.sign_key, rec.device_name.clone()))
                                });
                                let entry = staged.peers.entry(*net_id).or_insert_with(|| {
                                    let (sign_key, device_name) =
                                        info.clone().unwrap_or((*net_id, net_id.short_hex()));
                                    PeerEntry {
                                        sign_key,
                                        device_name,
                                        addrs: Vec::new(),
                                    }
                                });
                                if let Some((sk, dn)) = info {
                                    entry.sign_key = sk;
                                    entry.device_name = dn;
                                }
                                entry.upsert_addr(PeerAddr {
                                    host: host.clone(),
                                    port: *port,
                                    source: *source,
                                    last_ok_day: Some(today_day_num()),
                                });
                            }
                        }
                        if let Err(r) = inner.save_staged_state(staged) {
                            return r;
                        }
                    }

                if !synced_any
                    && let Some(err_msg) = last_err {
                        inner.rebuild_allow_set();
                        return err_resp("sync-error", &err_msg);
                    }

                inner.rebuild_allow_set();
                let rotated = maybe_auto_rotate(&mut inner, vid);
                if rotated {
                    inner.rebuild_allow_set();
                    let cur_pins = inner
                        .session
                        .as_ref()
                        .and_then(|s| s.state.pinned_recovery_rotations.get(&vid).cloned())
                        .unwrap_or_default();
                    Some(cur_pins)
                } else {
                    None
                }
            };

            // If auto-rotate minted a new epoch frame, push it back to succeeded peers without holding mutex.
            if let Some(mut push_pins) = rotated_push_info {
                let push_targets: Vec<_> = targets_clone
                    .into_iter()
                    .filter(|t| {
                        succeeded_peers
                            .iter()
                            .any(|(nid, h, p, _)| *nid == t.expected_net_id && h == &t.host && *p == t.port)
                    })
                    .collect();
                for t in push_targets {
                    if let Ok((_, stats)) = dial_and_sync(
                        &t.raw_addr,
                        id_arc.clone(),
                        ServerCertPolicy::SyncPinned(t.expected_net_id),
                        &store,
                        &mut push_pins,
                        &NetLimits::default(),
                    )
                    .await
                    {
                        total_stats.members_sent += stats.members_sent;
                        total_stats.members_received += stats.members_received;
                        total_stats.data_sent += stats.data_sent;
                        total_stats.data_received += stats.data_received;
                    }
                }
            }

            let mut inner = state.lock().unwrap_or_else(|e| e.into_inner());
            if inner.session.is_none() {
                return err_resp("locked", "vault locked during sync");
            }

            let parking_reason = match inner.load_vault(vid) {
                Ok((_, membership, _)) => {
                    let s = inner.session.as_ref().unwrap();
                    let keys = membership.derive_epoch_keys(s.identity.kem_secret());
                    membership
                        .check_parking(s.identity.sign_id(), &keys)
                        .as_ref()
                        .map(format_parking_reason)
                }
                Err(_) => None,
            };

            if total_stats.members_sent
                + total_stats.members_received
                + total_stats.data_sent
                + total_stats.data_received
                > 0
            {
                inner.log_activity(
                    ActivityKind::SyncBatch,
                    Some(caller_pid),
                    None,
                    "sync-peer",
                    format!(
                        "m(+{}/-{}) d(+{}/-{})",
                        total_stats.members_sent,
                        total_stats.members_received,
                        total_stats.data_sent,
                        total_stats.data_received
                    ),
                    "ok",
                );
            }

            DaemonResponse::SyncReport {
                pushed_members: total_stats.members_sent,
                pulled_members: total_stats.members_received,
                pushed_data: total_stats.data_sent,
                pulled_data: total_stats.data_received,
                quarantined_objects: 0,
                missing_peer_refs: Vec::new(),
                parking_reason,
            }
        }
        AsyncAction::SyncRemote {
            vid,
            data_dir,
            identity,
            anchor_key,
            anchor: _initial_anchor,
            orig_pins,
            remote_kind,
            inflight,
        } => {
            let target_id = format!("remote:{}", anchor_key.0);
            let _sf_guard = acquire_inflight_lock(&inflight, vid, &target_id).await;
            // Re-read the latest anchor & pins AFTER acquiring the single-flight lock so
            // serialized manual + auto-sync never overwrite each other's anchor!
            let (mut anchor, orig_pins) = {
                let inner = state.lock().unwrap_or_else(|e| e.into_inner());
                let Some(ref s) = inner.session else {
                    return err_resp("locked", "vault locked during remote sync");
                };
                let fresh_anchor = s
                    .state
                    .remote_anchors
                    .get(&anchor_key)
                    .cloned()
                    .unwrap_or_default();
                let fresh_pins = s
                    .state
                    .pinned_recovery_rotations
                    .get(&vid)
                    .cloned()
                    .unwrap_or(orig_pins);
                (fresh_anchor, fresh_pins)
            };
            let mut pins = orig_pins.clone();
            let rk_clone = remote_kind.clone();
            let dd_clone = data_dir.clone();
            let id_first = Arc::clone(&identity);
            let blocking_res = tokio::task::spawn_blocking(move || {
                let store = VaultStore::open(&data_dir, vid)
                    .map_err(|e| nyx_sync::SyncError::Io(std::io::Error::other(e.to_string())))?;
                let sync_res: nyx_sync::Result<RemoteSyncReport> = match remote_kind {
                    RemoteKind::Remote(rc) => {
                        let mut remote = AnyObjectStore::new(remote_spec(&rc, None))
                            .map_err(|e| nyx_sync::SyncError::Rejected(e.to_string()))?;
                        sync_with_remote(
                            &store,
                            &mut remote,
                            &mut anchor,
                            &mut pins,
                            Some(id_first.as_ref()),
                        )
                    }
                    RemoteKind::Dir { path } => {
                        let mut remote = DirObjectStore::open(&path)?;
                        sync_with_remote(
                            &store,
                            &mut remote,
                            &mut anchor,
                            &mut pins,
                            Some(id_first.as_ref()),
                        )
                    }
                };
                Ok::<_, nyx_sync::SyncError>((sync_res, anchor, pins))
            })
            .await;

            let (sync_res, anchor, pins) = match blocking_res {
                Ok(Ok(tuple)) => tuple,
                Ok(Err(e)) => return err_resp("sync-error", &e.to_string()),
                Err(e) => return err_resp("internal", &e.to_string()),
            };

            let (mut rep, push_after_rotate) = {
                let mut inner = state.lock().unwrap_or_else(|e| e.into_inner());
                let Some(ref s) = inner.session else {
                    return err_resp("locked", "vault locked during remote sync");
                };

                match sync_res {
                    Ok(rep) => {
                        let mut staged = s.state.clone();
                        let pin_entry = staged.pinned_recovery_rotations.entry(vid).or_default();
                        for (k, v) in pins {
                            pin_entry.entry(k).or_insert(v);
                        }
                        staged.remote_anchors.insert(anchor_key.clone(), anchor);
                        if let Err(r) = inner.save_staged_state(staged) {
                            return r;
                        }
                        inner.rebuild_allow_set();
                        let rotated = maybe_auto_rotate(&mut inner, vid);
                        if rotated {
                            inner.rebuild_allow_set();
                            let cur_s = inner.session.as_ref().unwrap();
                            let cur_anchor = cur_s
                                .state
                                .remote_anchors
                                .get(&anchor_key)
                                .cloned()
                                .unwrap_or_default();
                            let cur_pins = cur_s
                                .state
                                .pinned_recovery_rotations
                                .get(&vid)
                                .cloned()
                                .unwrap_or_default();
                            (rep, Some((cur_anchor, cur_pins)))
                        } else {
                            (rep, None)
                        }
                    }
                    Err(e) => {
                        if pins != orig_pins {
                            let mut staged = s.state.clone();
                            let pin_entry = staged.pinned_recovery_rotations.entry(vid).or_default();
                            for (k, v) in pins {
                                pin_entry.entry(k).or_insert(v);
                            }
                            drop(inner.save_staged_state(staged));
                        }
                        inner.rebuild_allow_set();
                        return err_resp("sync-error", &e.to_string());
                    }
                }
            };

            // If auto-rotate minted a new epoch frame locally, push it back to the remote.
            if let Some((mut anchor2, mut pins2)) = push_after_rotate {
                let id2 = Arc::clone(&identity);
                let push_res = tokio::task::spawn_blocking(move || {
                    let store = VaultStore::open(&dd_clone, vid).map_err(|e| {
                        nyx_sync::SyncError::Io(std::io::Error::other(e.to_string()))
                    })?;
                    let sync_res2: nyx_sync::Result<RemoteSyncReport> = match rk_clone {
                        RemoteKind::Remote(rc) => {
                            let mut remote = AnyObjectStore::new(remote_spec(&rc, None))
                                .map_err(|e| nyx_sync::SyncError::Rejected(e.to_string()))?;
                            sync_with_remote(
                                &store,
                                &mut remote,
                                &mut anchor2,
                                &mut pins2,
                                Some(id2.as_ref()),
                            )
                        }
                        RemoteKind::Dir { path } => {
                            let mut remote = DirObjectStore::open(&path)?;
                            sync_with_remote(
                                &store,
                                &mut remote,
                                &mut anchor2,
                                &mut pins2,
                                Some(id2.as_ref()),
                            )
                        }
                    };
                    Ok::<_, nyx_sync::SyncError>((sync_res2, anchor2, pins2))
                })
                .await;

                if let Ok(Ok((Ok(rep2), anchor2, pins2))) = push_res {
                    rep.pushed_members += rep2.pushed_members;
                    rep.pulled_members += rep2.pulled_members;
                    rep.pushed_data += rep2.pushed_data;
                    rep.pulled_data += rep2.pulled_data;
                    rep.quarantined_objects += rep2.quarantined_objects;
                    rep.missing_peer_refs.extend(rep2.missing_peer_refs);

                    let mut inner = state.lock().unwrap_or_else(|e| e.into_inner());
                    if let Some(ref s) = inner.session {
                        let mut staged = s.state.clone();
                        let pin_entry = staged.pinned_recovery_rotations.entry(vid).or_default();
                        for (k, v) in pins2 {
                            pin_entry.entry(k).or_insert(v);
                        }
                        staged.remote_anchors.insert(anchor_key, anchor2);
                        drop(inner.save_staged_state(staged));
                        inner.rebuild_allow_set();
                    }
                }
            }

            let mut inner = state.lock().unwrap_or_else(|e| e.into_inner());
            if inner.session.is_none() {
                return err_resp("locked", "vault locked during remote sync");
            }

            let (missing_peer_refs, parking_reason) = match inner.load_vault(vid) {
                Ok((_, membership, _)) => {
                    let s_cur = inner.session.as_ref().unwrap();
                    let keys = membership.derive_epoch_keys(s_cur.identity.kem_secret());
                    let pr = membership
                        .check_parking(s_cur.identity.sign_id(), &keys)
                        .as_ref()
                        .map(format_parking_reason);
                    let grouped = group_missing_peer_refs(
                        &rep.missing_peer_refs,
                        &membership,
                        &s_cur.state.peers,
                    );
                    (grouped, pr)
                }
                Err(_) => (Vec::new(), None),
            };

            if rep.pushed_members + rep.pulled_members + rep.pushed_data + rep.pulled_data > 0 {
                inner.log_activity(
                    ActivityKind::SyncBatch,
                    Some(caller_pid),
                    None,
                    "sync-remote",
                    format!(
                        "m(+{}/-{}) d(+{}/-{})",
                        rep.pushed_members,
                        rep.pulled_members,
                        rep.pushed_data,
                        rep.pulled_data
                    ),
                    "ok",
                );
            }

            DaemonResponse::SyncReport {
                pushed_members: rep.pushed_members,
                pulled_members: rep.pulled_members,
                pushed_data: rep.pushed_data,
                pulled_data: rep.pulled_data,
                quarantined_objects: rep.quarantined_objects,
                missing_peer_refs,
                parking_reason,
            }
        }
        AsyncAction::HealthHibp {
            mut report,
            live_items,
        } => {
            // Read HIBP endpoint override strictly from daemon's own environment in test/debug builds.
            let base_url_override = daemon_hibp_base_url_override();
            let refs: Vec<&nyx_core::item::ItemView> = live_items.iter().collect();
            let allow_loopback = base_url_override.is_some();
            match crate::hibp::check_items_hibp(&refs, base_url_override.as_deref(), allow_loopback)
                .await
            {
                Ok(pwned_map) => {
                    for item in &live_items {
                        if let Some(&count) = pwned_map.get(&item.id) {
                            report.findings.push(HealthFinding {
                                item_id: item.id,
                                item_label: item.display_label(),
                                kind: FindingKind::PwnedPassword,
                                severity: Severity::Critical,
                                detail: format!("found in {count} breach record(s) via HIBP"),
                                pwned_count: Some(count),
                            });
                            report.critical += 1;
                        }
                    }
                    DaemonResponse::Health { report }
                }
                Err(e) => err_resp("remote-error", &e.to_string()),
            }
        }
        AsyncAction::ApprovalAllow {
            id,
            passphrase,
            slot,
            expected_root,
            _kdf_permit,
        } => {
            // Run Argon2id passphrase re-verification outside the daemon mutex (1 concurrent KDF).
            let verified = tokio::task::spawn_blocking(move || {
                verify_passphrase_slot(&slot, &expected_root, passphrase.as_bytes())
            })
            .await
            .unwrap_or(false);

            let mut lock_handles: Option<NetHandles> = None;
            let resp = {
                let mut inner = state.lock().unwrap_or_else(|e| e.into_inner());
                if inner.session.is_none() {
                    return err_resp("locked", "vault is locked");
                }
                if *sticky_tainted || inner.taint.is_tainted(caller_pid) {
                    return err_resp("forbidden", "tainted process cannot decide approvals");
                }
                inner
                    .pending_approvals
                    .retain(|_, p| p.created.elapsed() <= APPROVAL_TTL);
                let Some(pending) = inner.pending_approvals.get(&id) else {
                    return err_resp("not-found", "approval request not found or expired");
                };
                let (requester_pid, requester_proc) = (pending.requester_pid, pending.requester_proc);
                if caller_pid == requester_pid {
                    return err_resp("forbidden", "requester cannot approve its own request");
                }
                match is_descendant_checked(caller_pid, requester_proc) {
                    Some(false) => {}
                    _ => {
                        return err_resp(
                            "forbidden",
                            "approver cannot be in requester process tree",
                        );
                    }
                }
                match apply_approval_passphrase(&mut inner, &id, verified, Some(caller_pid)) {
                    PassphraseVerdict::Approved => DaemonResponse::Ok {
                        message: Some(format!("approved {id}")),
                    },
                    PassphraseVerdict::Gone => {
                        err_resp("not-found", "approval request not found or expired")
                    }
                    PassphraseVerdict::Wrong { burned } => err_resp(
                        "unauthorized",
                        if burned {
                            "invalid vault passphrase; approval request denied after too many attempts"
                        } else {
                            "invalid vault passphrase"
                        },
                    ),
                    PassphraseVerdict::Locked(h) => {
                        lock_handles = Some(h);
                        err_resp(
                            "locked",
                            "vault locked after too many failed approval passphrase attempts",
                        )
                    }
                }
            };
            if let Some(handles) = lock_handles {
                handles.shutdown_all();
            }
            resp
        }
        AsyncAction::ResolveRefsWithApproval {
            refs,
            purpose,
            summary,
            requester_proc,
        } => {
            if let Err(r) =
                await_daemon_approval(state, summary, caller_pid, requester_proc).await
            {
                return r;
            }
            let mut inner = state.lock().unwrap_or_else(|e| e.into_inner());
            dispatch_sync_request(
                &mut inner,
                DaemonRequest::ResolveRefs { refs, purpose },
                caller_pid,
            )
        }
        AsyncAction::PasskeyCreate {
            vid,
            rp_id,
            rp_name,
            user_handle,
            user_name,
            algs,
            exclude_ids,
            requester_proc,
        } => {
            // Daemon builds the approval summary strictly from validated rp_id (never freeform text).
            let summary = format!("passkey create {rp_id}");
            let grant =
                match await_daemon_approval(state, summary, caller_pid, requester_proc).await {
                    Ok(g) => g,
                    Err(r) => return r,
                };

            let mut inner = state.lock().unwrap_or_else(|e| e.into_inner());
            let (_, _, view) = match inner.load_vault(vid) {
                Ok(v) => v,
                Err(r) => return r,
            };
            if !exclude_ids.is_empty() {
                let conflict = view.live_items().into_iter().any(|item| {
                    item.kind == ItemKind::Passkey
                        && item
                            .fields
                            .get("rp_id")
                            .and_then(FieldValue::as_str)
                            .is_some_and(|r| r.eq_ignore_ascii_case(&rp_id))
                        && item
                            .fields
                            .get("credential_id")
                            .and_then(FieldValue::as_str)
                            .is_some_and(|cid| exclude_ids.iter().any(|ex| ex == cid))
                });
                if conflict {
                    return err_resp(
                        "already-exists",
                        "passkey matching exclude_ids already exists for rp_id",
                    );
                }
            }

            let created = match crate::passkey::create_passkey(&rp_id, &algs, grant.user_verified) {
                Ok(c) => c,
                Err(e) => return err_resp("passkey-error", &e.to_string()),
            };
            let today = today_ymd();
            let fields = crate::passkey::build_passkey_fields(
                &rp_id,
                &rp_name,
                &created.credential_id_b64,
                &user_handle,
                &user_name,
                created.alg,
                &created.pkcs8_der,
                &today,
            );
            let title = if user_name.trim().is_empty() {
                rp_id.clone()
            } else {
                format!("{rp_id} ({})", user_name.trim())
            };
            let op = DataOp::CreateItem {
                id: ItemId::random(),
                kind: ItemKind::Passkey,
                title,
                fields,
                tags: Vec::new(),
                favorite: false,
                created_day: Some(today),
                expires_day: None,
                rotation_days: None,
            };
            if let Err(r) = inner.write_data_ops(vid, &[op]) {
                return r;
            }
            inner.log_activity(
                ActivityKind::ResolveRead,
                Some(caller_pid),
                None,
                &rp_id,
                "passkey create",
                "ok",
            );
            DaemonResponse::PasskeyCreated {
                credential_id: created.credential_id_b64,
                attestation_object: created.attestation_object,
                public_key_cose: created.public_key_cose,
                public_key_spki: created.public_key_spki,
                authenticator_data: created.authenticator_data,
                alg: created.alg,
            }
        }
        AsyncAction::PasskeyGet {
            rp_id,
            client_data_hash,
            allow_ids,
            requester_proc,
        } => {
            let summary = format!("passkey get {rp_id}");
            let grant =
                match await_daemon_approval(state, summary, caller_pid, requester_proc).await {
                    Ok(g) => g,
                    Err(r) => return r,
                };

            let mut inner = state.lock().unwrap_or_else(|e| e.into_inner());
            let vids: Vec<VaultId> = match inner.session {
                Some(ref s) => s.state.vault_names.keys().copied().collect(),
                None => return err_resp("locked", "vault is locked"),
            };

            let mut found: Option<(String, String, i32, Zeroizing<Vec<u8>>)> = None;
            for vid in vids {
                let Ok((_, membership, view)) = inner.load_vault(vid) else {
                    continue;
                };
                let Some(ref s) = inner.session else {
                    return err_resp("locked", "vault is locked");
                };
                if !membership
                    .role_of(s.identity.sign_id())
                    .is_some_and(|r| r.can_read_raw_secrets())
                {
                    continue;
                }
                for item in view.live_items() {
                    if item.kind != ItemKind::Passkey {
                        continue;
                    }
                    let Some(item_rp) = item.fields.get("rp_id").and_then(FieldValue::as_str) else {
                        continue;
                    };
                    if !item_rp.eq_ignore_ascii_case(&rp_id) {
                        continue;
                    }
                    let Some(cid) = item.fields.get("credential_id").and_then(FieldValue::as_str)
                    else {
                        continue;
                    };
                    if !allow_ids.is_empty() && !allow_ids.iter().any(|a| a == cid) {
                        continue;
                    }
                    let Some(pk) = item.fields.get("private_key") else {
                        continue;
                    };
                    let alg = item
                        .fields
                        .get("alg")
                        .and_then(FieldValue::as_str)
                        .and_then(|s| s.parse::<i32>().ok())
                        .unwrap_or(crate::passkey::ALG_ES256);
                    let user_handle = item
                        .fields
                        .get("user_handle")
                        .and_then(FieldValue::as_str)
                        .unwrap_or("")
                        .to_string();
                    found = Some((
                        cid.to_string(),
                        user_handle,
                        alg,
                        Zeroizing::new(pk.value.clone()),
                    ));
                    break;
                }
                if found.is_some() {
                    break;
                }
            }

            let Some((credential_id, user_handle, alg, pk_bytes)) = found else {
                return err_resp("not-found", &format!("no passkey found for '{rp_id}'"));
            };

            let (authenticator_data, signature) = match crate::passkey::sign_passkey_assertion(
                &rp_id,
                alg,
                &pk_bytes,
                &client_data_hash,
                grant.user_verified,
            ) {
                Ok(pair) => pair,
                Err(e) => return err_resp("passkey-error", &e.to_string()),
            };
            inner.log_activity(
                ActivityKind::ResolveRead,
                Some(caller_pid),
                None,
                &rp_id,
                "passkey get",
                "ok",
            );
            DaemonResponse::PasskeyAssertion {
                credential_id,
                authenticator_data,
                signature,
                user_handle,
            }
        }
    }
}

fn dispatch_sync_request(
    inner: &mut DaemonInner,
    req: DaemonRequest,
    caller_pid: u32,
) -> DaemonResponse {
    match req {
        DaemonRequest::VaultList => {
            let Some(ref mut s) = inner.session else {
                return err_resp("locked", "vault is locked");
            };
            s.last_active = Instant::now();
            let default_vid = s.state.default_vault;
            let entries: Vec<(VaultId, String)> = s
                .state
                .vault_names
                .iter()
                .map(|(k, v)| (*k, v.clone()))
                .collect();
            let mut vaults = Vec::new();
            for (vid, name) in entries {
                if let Ok((_, m, v)) = inner.load_vault(vid) {
                    vaults.push(VaultSummary {
                        id: vid.to_hex(),
                        name,
                        is_default: default_vid == Some(vid),
                        item_count: v.live_items().len(),
                        current_epoch: m.current_epoch(),
                        member_count: m.active_members.len(),
                    });
                }
            }
            DaemonResponse::Vaults { vaults }
        }
        DaemonRequest::VaultCreate { name } => {
            let DaemonInner {
                data_dir,
                device_store,
                session,
                ..
            } = inner;
            let Some(s) = session.as_mut() else {
                return err_resp("locked", "vault is locked");
            };
            s.last_active = Instant::now();
            let rec = RecoveryRoot::generate();
            let mnemonic = match rec.to_mnemonic() {
                Ok(m) => m,
                Err(e) => return err_resp("crypto", &e.to_string()),
            };
            let (create, vid, _) = match SignedFrame::create_vault(
                &s.identity,
                &rec,
                name.clone(),
                s.state.device_name.clone(),
            ) {
                Ok(v) => v,
                Err(e) => return err_resp("core", &e.to_string()),
            };
            let store = match VaultStore::open(data_dir, vid) {
                Ok(st) => st,
                Err(e) => return err_resp("store", &e.to_string()),
            };
            if let Err(e) = store.append_member_frame(&create) {
                return err_resp("store", &e.to_string());
            }
            s.state.vault_names.insert(vid, name.clone());
            if s.state.default_vault.is_none() {
                s.state.default_vault = Some(vid);
            }
            match device_store.save_state(
                s.state_gen,
                s.passphrase_slot.clone(),
                &s.device_root,
                &s.state,
            ) {
                Ok(new_gen) => s.state_gen = new_gen,
                Err(e) => return err_resp("store", &e.to_string()),
            }
            inner.rebuild_allow_set();
            DaemonResponse::VaultCreated {
                vault_id: vid.to_hex(),
                name,
                recovery_mnemonic: mnemonic.to_string(),
            }
        }
        DaemonRequest::VaultCompact { vault } => {
            let vid = match inner.resolve_vault_id(vault.as_deref()) {
                Ok(v) => v,
                Err(r) => return r,
            };
            match VaultStore::open(&inner.data_dir, vid).and_then(|s| s.compact()) {
                Ok((generation, digest)) => DaemonResponse::Ok {
                    message: Some(format!(
                        "compacted to gen-{generation}.pack ({})",
                        hex::encode(&digest[..8])
                    )),
                },
                Err(e) => err_resp("store", &e.to_string()),
            }
        }
        DaemonRequest::ItemAdd {
            vault,
            kind,
            title,
            fields,
            tags,
            favorite,
            expires_day,
            rotation_days,
        } => {
            let vid = match inner.resolve_vault_id(vault.as_deref()) {
                Ok(v) => v,
                Err(r) => return r,
            };
            if let Some(ref mut s) = inner.session {
                s.last_active = Instant::now();
            }
            let item_kind = match ItemKind::parse(&kind) {
                Ok(k) => k,
                Err(e) => return err_resp("invalid-kind", &e.to_string()),
            };
            let id = ItemId::random();
            let mut typed_fields = BTreeMap::new();
            for (k, v) in fields {
                let ft = item_kind.default_field_type(&k);
                typed_fields.insert(k, FieldValue::typed(ft, v));
            }
            let op = DataOp::CreateItem {
                id,
                kind: item_kind,
                title: title.clone(),
                fields: typed_fields,
                tags,
                favorite,
                created_day: Some(today_ymd()),
                expires_day,
                rotation_days,
            };
            if let Err(r) = inner.write_data_ops(vid, &[op]) {
                return r;
            }
            DaemonResponse::ItemAdded {
                id: id.to_hex(),
                title,
            }
        }
        DaemonRequest::ItemList {
            vault,
            query,
            deleted,
        } => {
            let vid = match inner.resolve_vault_id(vault.as_deref()) {
                Ok(v) => v,
                Err(r) => return r,
            };
            let (_, _, view) = match inner.load_vault(vid) {
                Ok(v) => v,
                Err(r) => return r,
            };
            let q = query.unwrap_or_default();
            let source = if deleted {
                view.deleted_items()
            } else {
                view.live_items()
            };
            let items = source
                .into_iter()
                .filter(|i| i.matches_query(&q))
                .map(summarize_item)
                .collect();
            DaemonResponse::Items { items }
        }
        DaemonRequest::ItemGet {
            vault,
            query,
            reveal,
        } => {
            let vid = match inner.resolve_vault_id(vault.as_deref()) {
                Ok(v) => v,
                Err(r) => return r,
            };
            if let Some(ref mut s) = inner.session {
                s.last_active = Instant::now();
            }
            let (_, membership, view) = match inner.load_vault(vid) {
                Ok(v) => v,
                Err(r) => return r,
            };
            let my_id = inner.session.as_ref().unwrap().identity.sign_id();
            if reveal
                && !membership
                    .role_of(my_id)
                    .is_some_and(|r| r.can_read_raw_secrets())
            {
                return err_resp("forbidden", "device role cannot reveal raw secrets");
            }
            let item = match view.find_item(&query) {
                Ok(i) => i,
                Err(e) => return err_resp("not-found", &e.to_string()),
            };
            let mut fields = BTreeMap::new();
            for (k, fv) in &item.fields {
                if fv.is_secret() && !reveal {
                    fields.insert(k.clone(), "••••••••".into());
                } else {
                    fields.insert(
                        k.clone(),
                        fv.as_str()
                            .map(str::to_string)
                            .unwrap_or_else(|| format!("<binary {} bytes>", fv.value.len())),
                    );
                }
            }
            if reveal {
                inner.log_activity(
                    ActivityKind::ResolveRead,
                    Some(caller_pid),
                    Some(view.vault_name.clone()),
                    item.display_label(),
                    "show --reveal",
                    "ok",
                );
            }
            DaemonResponse::Item {
                detail: ItemDetail {
                    summary: summarize_item(item),
                    fields,
                },
            }
        }
        DaemonRequest::ItemEdit {
            vault,
            query,
            title,
            fields,
            favorite,
        } => {
            let vid = match inner.resolve_vault_id(vault.as_deref()) {
                Ok(v) => v,
                Err(r) => return r,
            };
            let (_, _, view) = match inner.load_vault(vid) {
                Ok(v) => v,
                Err(r) => return r,
            };
            let item = match view.find_item(&query) {
                Ok(i) => i.clone(),
                Err(e) => return err_resp("not-found", &e.to_string()),
            };
            let mut ops = Vec::new();
            if let Some(t) = title {
                ops.push(DataOp::SetTitle {
                    id: item.id,
                    title: t,
                });
            }
            if let Some(fav) = favorite {
                ops.push(DataOp::SetFavorite {
                    id: item.id,
                    favorite: fav,
                });
            }
            for (k, v) in fields {
                let ft = item.kind.default_field_type(&k);
                ops.push(DataOp::SetField {
                    id: item.id,
                    name: k,
                    value: FieldValue::typed(ft, v),
                    changed_day: Some(today_ymd()),
                });
            }
            if ops.is_empty() {
                return err_resp("no-changes", "nothing to update");
            }
            if let Err(r) = inner.write_data_ops(vid, &ops) {
                return r;
            }
            DaemonResponse::Ok {
                message: Some(format!("updated {}", item.display_label())),
            }
        }
        DaemonRequest::ItemDelete { vault, query } => {
            let vid = match inner.resolve_vault_id(vault.as_deref()) {
                Ok(v) => v,
                Err(r) => return r,
            };
            let (_, _, view) = match inner.load_vault(vid) {
                Ok(v) => v,
                Err(r) => return r,
            };
            let item = match view.find_item(&query) {
                Ok(i) => i.clone(),
                Err(e) => return err_resp("not-found", &e.to_string()),
            };
            if let Err(r) = inner.write_data_ops(
                vid,
                &[DataOp::SoftDelete {
                    id: item.id,
                    deleted_day: Some(today_ymd()),
                }],
            ) {
                return r;
            }
            DaemonResponse::Ok {
                message: Some(format!("moved {} to Recently Deleted", item.display_label())),
            }
        }
        DaemonRequest::ItemRestore { vault, query } => {
            let vid = match inner.resolve_vault_id(vault.as_deref()) {
                Ok(v) => v,
                Err(r) => return r,
            };
            let (_, _, view) = match inner.load_vault(vid) {
                Ok(v) => v,
                Err(r) => return r,
            };
            let q = query.to_ascii_lowercase();
            let target = view
                .deleted_items()
                .into_iter()
                .find(|i| i.title.eq_ignore_ascii_case(&query) || i.id.to_hex().starts_with(&q))
                .cloned();
            let Some(item) = target else {
                return err_resp("not-found", &format!("no deleted item matching '{query}'"));
            };
            if let Err(r) = inner.write_data_ops(vid, &[DataOp::Restore { id: item.id }]) {
                return r;
            }
            DaemonResponse::Ok {
                message: Some(format!("restored {}", item.display_label())),
            }
        }
        DaemonRequest::ItemHistory { vault, query } => {
            let vid = match inner.resolve_vault_id(vault.as_deref()) {
                Ok(v) => v,
                Err(r) => return r,
            };
            let (_, _, view) = match inner.load_vault(vid) {
                Ok(v) => v,
                Err(r) => return r,
            };
            let item = match view.find_item(&query) {
                Ok(i) => i,
                Err(e) => return err_resp("not-found", &e.to_string()),
            };
            let mut entries = Vec::new();
            for (fname, revs) in &item.history {
                for r in revs {
                    entries.push(FieldHistoryEntry {
                        field: fname.clone(),
                        author: r.author.short_hex(),
                        seq: r.seq,
                        changed_day: r.changed_day.clone(),
                        present: r.value.is_some(),
                    });
                }
            }
            DaemonResponse::History { entries }
        }
        DaemonRequest::ItemCode { vault, query } => {
            let vid = match inner.resolve_vault_id(vault.as_deref()) {
                Ok(v) => v,
                Err(r) => return r,
            };
            let (_, membership, view) = match inner.load_vault(vid) {
                Ok(v) => v,
                Err(r) => return r,
            };
            let my_id = inner.session.as_ref().map(|s| s.identity.sign_id());
            if !my_id.is_some_and(|id| {
                membership
                    .role_of(id)
                    .is_some_and(|r| r.can_read_raw_secrets())
            }) {
                return err_resp(
                    "forbidden",
                    "device role cannot read raw secrets or generate TOTP codes",
                );
            }
            let item = match view.find_item(&query) {
                Ok(i) => i,
                Err(e) => return err_resp("not-found", &e.to_string()),
            };
            let otp_raw = item
                .fields
                .get("otp")
                .or_else(|| item.fields.get("totp"))
                .and_then(|f| f.as_str());
            let Some(otp_str) = otp_raw else {
                return err_resp("no-otp", "item has no otp/totp field");
            };
            if let Some(ref mut s) = inner.session {
                s.last_active = Instant::now();
            }
            inner.log_activity(
                ActivityKind::ResolveRead,
                Some(caller_pid),
                vault.clone(),
                &item.title,
                "totp code generated",
                "ok",
            );
            match TotpConfig::parse(otp_str) {
                Ok(cfg) => {
                    let c = cfg.generate_at(now_unix());
                    DaemonResponse::Code {
                        code: c.code,
                        period: c.period,
                        remaining_secs: c.remaining_secs,
                    }
                }
                Err(e) => err_resp("totp-error", &e.to_string()),
            }
        }
        DaemonRequest::Health { vault } => {
            let vid = match inner.resolve_vault_id(vault.as_deref()) {
                Ok(v) => v,
                Err(r) => return r,
            };
            let (_, _, view) = match inner.load_vault(vid) {
                Ok(v) => v,
                Err(r) => return r,
            };
            let live = view.live_items();
            let report = audit_items(&live, &today_ymd());
            DaemonResponse::Health { report }
        }
        DaemonRequest::ResolveRefs { refs, purpose } => {
            let Some(ref s) = inner.session else {
                return err_resp("locked", "vault is locked");
            };
            let my_id = s.identity.sign_id();
            let mut secrets = Vec::with_capacity(refs.len());
            let kind = match purpose.as_str() {
                "run" | "ssh-agent" => ActivityKind::ResolveRun,
                "inject" => ActivityKind::ResolveInject,
                _ => ActivityKind::ResolveRead,
            };
            for raw_ref in &refs {
                let parsed = match SecretRef::parse(raw_ref) {
                    Ok(p) => p,
                    Err(e) => return err_resp("invalid-ref", &e.to_string()),
                };
                let vid = match inner.resolve_vault_id(parsed.vault.as_deref()) {
                    Ok(v) => v,
                    Err(r) => return r,
                };
                let (_, membership, view) = match inner.load_vault(vid) {
                    Ok(v) => v,
                    Err(r) => return r,
                };
                if !membership
                    .role_of(my_id)
                    .is_some_and(|r| r.can_read_raw_secrets())
                {
                    return err_resp("forbidden", "device role cannot resolve raw vault secrets");
                }
                let item = match view.find_item(&parsed.item) {
                    Ok(i) => i,
                    Err(e) => return err_resp("not-found", &e.to_string()),
                };
                let Some(fv) = item.fields.get(&parsed.field) else {
                    let available: Vec<&str> = item.fields.keys().map(String::as_str).collect();
                    return err_resp(
                        "field-not-found",
                        &format!(
                            "field '{}' not on '{}'; available: {}",
                            parsed.field,
                            item.display_label(),
                            available.join(", ")
                        ),
                    );
                };
                let val = if fv.field_type == nyx_core::item::FieldType::Otp {
                    let otp_str = fv.as_str().unwrap_or("");
                    match TotpConfig::parse(otp_str) {
                        Ok(cfg) => cfg.generate_at(now_unix()).code,
                        Err(e) => return err_resp("totp-error", &e.to_string()),
                    }
                } else {
                    match fv.as_str() {
                        Some(s) => s.to_string(),
                        None => {
                            return err_resp("binary-field", "binary field cannot resolve as text");
                        }
                    }
                };
                inner.log_activity(
                    kind.clone(),
                    Some(caller_pid),
                    Some(view.vault_name.clone()),
                    format!("{}/{}", item.display_label(), parsed.field),
                    format!("purpose={purpose}"),
                    "ok",
                );
                secrets.push(ResolvedSecret {
                    reference: raw_ref.clone(),
                    vault: view.vault_name.clone(),
                    item_title: item.display_label(),
                    field: parsed.field,
                    value: val,
                });
            }
            DaemonResponse::Resolved { secrets }
        }
        DaemonRequest::RunTaint => {
            let Some(root) = proc_id_for_pid(caller_pid) else {
                return err_resp("taint-error", "could not inspect caller process identity");
            };
            let mut id_b = [0u8; 16];
            let mut tok_b = [0u8; 16];
            OsRng.fill_bytes(&mut id_b);
            OsRng.fill_bytes(&mut tok_b);
            let run_id = hex::encode(id_b);
            let audit_token = hex::encode(tok_b);
            inner
                .taint
                .register(run_id.clone(), root, audit_token.clone());
            DaemonResponse::Tainted {
                run_id,
                audit_token,
            }
        }
        DaemonRequest::RunUntaint { run_id } => {
            let Some(caller_proc) = proc_id_for_pid(caller_pid) else {
                return err_resp("forbidden", "could not verify caller identity");
            };
            if inner.taint.unregister(&run_id, caller_proc) {
                DaemonResponse::Ok {
                    message: Some("untainted".into()),
                }
            } else {
                err_resp("forbidden", "caller does not own taint run id")
            }
        }
        DaemonRequest::RecordBrokerAudit {
            audit_token,
            route_alias,
            method,
            path,
            status,
            latency_ms,
            redacted_count,
            outcome,
        } => {
            if !inner.taint.verify_audit_token(&audit_token) {
                return err_resp("forbidden", "invalid broker audit token");
            }
            let kind = if outcome.contains("deny") {
                ActivityKind::BrokerPolicyDeny
            } else if route_alias == "ssh-agent" {
                ActivityKind::BrokerSshSign
            } else {
                ActivityKind::BrokerHttpRequest
            };
            inner.log_activity(
                kind,
                Some(caller_pid),
                None,
                format!("{route_alias} {method} {path}"),
                format!("status={status} latency_ms={latency_ms} redacted={redacted_count}"),
                outcome,
            );
            DaemonResponse::Ok { message: None }
        }
        DaemonRequest::Activity { limit } => {
            let Some(ref s) = inner.session else {
                return err_resp("locked", "vault is locked");
            };
            match ActivityLog::open(inner.device_store.device_dir(), &s.device_root)
                .and_then(|l| l.read_recent_checked(limit))
            {
                Ok((rows, chain_gaps)) => DaemonResponse::Activity { rows, chain_gaps },
                Err(e) => err_resp("store", &e.to_string()),
            }
        }
        DaemonRequest::MemberList { vault } => {
            let vid = match inner.resolve_vault_id(vault.as_deref()) {
                Ok(v) => v,
                Err(r) => return r,
            };
            let (store, membership, _) = match inner.load_vault(vid) {
                Ok(v) => v,
                Err(r) => return r,
            };
            let Some(ref mut s) = inner.session else {
                return err_resp("locked", "vault is locked");
            };
            s.last_active = Instant::now();
            let my_id = s.identity.sign_id();
            let keys = membership.derive_epoch_keys(s.identity.kem_secret());
            let parking_reason = membership
                .check_parking(my_id, &keys)
                .as_ref()
                .map(format_parking_reason);

            let mut members: Vec<MemberSummary> = membership
                .active_members
                .iter()
                .map(|(sk, rec)| MemberSummary {
                    sign_key: sk.to_hex(),
                    net_key: rec.bundle.net_key.to_hex(),
                    device_name: rec.device_name.clone(),
                    role: role_str(rec.role),
                    active: true,
                })
                .collect();

            if !membership.removed_members.is_empty() {
                let mf = store.read_member_frames().unwrap_or_default();
                let mut historical_info: BTreeMap<KeyId, (KeyId, String)> = BTreeMap::new();
                for f in &mf {
                    if let Ok((_, p)) = f.verify_and_decode()
                        && let FrameBody::Member(MemberOp::Add {
                            member,
                            device_name,
                            ..
                        }) = p.body
                        {
                            historical_info
                                .insert(member.sign_key, (member.net_key, device_name));
                        }
                }
                for sk in &membership.removed_members {
                    let (nk, dn) = historical_info
                        .get(sk)
                        .cloned()
                        .unwrap_or((*sk, "(removed)".into()));
                    members.push(MemberSummary {
                        sign_key: sk.to_hex(),
                        net_key: nk.to_hex(),
                        device_name: dn,
                        role: "removed".into(),
                        active: false,
                    });
                }
            }

            let fraud_proofs: Vec<FraudProofSummary> = membership
                .fraud_proofs
                .iter()
                .map(|fp| FraudProofSummary {
                    author: fp.author.to_hex(),
                    seq: fp.seq,
                    frame_a: fp.frame_a.to_hex(),
                    frame_b: fp.frame_b.to_hex(),
                })
                .collect();

            DaemonResponse::Members {
                vault_id: vid.to_hex(),
                vault_name: membership.vault_name,
                members,
                needs_rotation: membership.needs_rotation,
                parking_reason,
                fraud_proofs,
            }
        }
        DaemonRequest::MemberRemove { vault, who } => {
            let vid = match inner.resolve_vault_id(vault.as_deref()) {
                Ok(v) => v,
                Err(r) => return r,
            };
            let store = match VaultStore::open(&inner.data_dir, vid) {
                Ok(st) => st,
                Err(e) => return err_resp("store", &e.to_string()),
            };
            let (vault_name, target, target_name) = {
                let locked = match store.lock_exclusive() {
                    Ok(l) => l,
                    Err(e) => return err_resp("store", &e.to_string()),
                };
                let membership = match inner.load_vault_membership_locked(vid, &locked) {
                    Ok(m) => m,
                    Err(r) => return r,
                };
                let target = match resolve_active_member_key(&membership, &who) {
                    Ok(k) => k,
                    Err(r) => return r,
                };
                let Some(ref mut s) = inner.session else {
                    return err_resp("locked", "vault is locked");
                };
                s.last_active = Instant::now();
                let my_id = s.identity.sign_id();
                let keys = membership.derive_epoch_keys(s.identity.kem_secret());
                if let Some(reason) = membership.check_parking(my_id, &keys) {
                    return err_resp(
                        "parked",
                        &format!(
                            "member remove refused while parked: {}",
                            format_parking_reason(&reason)
                        ),
                    );
                }
                if let Err(r) = check_owner_authority(&membership, my_id, target, None) {
                    return r;
                }
                let cur_ep_id = membership.current_epoch_id;
                let Some(cur_key) = keys.get(&cur_ep_id) else {
                    return err_resp("missing-key", "device missing current epoch key");
                };
                let data_frames = match locked.read_data_frames() {
                    Ok(df) => df,
                    Err(e) => return err_resp("store", &e.to_string()),
                };
                let view = match VaultView::fold(&membership, &data_frames, &keys) {
                    Ok(v) => v,
                    Err(e) => return err_resp("core", &e.to_string()),
                };
                let cutoff_data_head = find_cutoff_data_head_in_frames(vid, &data_frames, &view, target);
                let mut recipients: Vec<_> = membership
                    .active_members
                    .values()
                    .filter(|m| m.bundle.sign_key != target && m.role.can_read_raw_secrets())
                    .map(|m| &m.bundle.kem_key)
                    .collect();
                recipients.push(&membership.recovery_root.kem_key);

                let (new_epoch, _) = match EpochBundle::mint(
                    membership.current_epoch() + 1,
                    &recipients,
                    Some((cur_ep_id, &**cur_key)),
                ) {
                    Ok(e) => e,
                    Err(e) => return err_resp("core", &e.to_string()),
                };
                let seq = match membership.next_seq(my_id) {
                    Ok(n) => n,
                    Err(e) => return err_resp("core", &e.to_string()),
                };
                let parents: Vec<FrameHash> = membership.heads.iter().copied().collect();
                let frame = match SignedFrame::sign_device(
                    &s.identity,
                    vid,
                    seq,
                    parents,
                    FrameBody::Member(MemberOp::Remove {
                        target,
                        cutoff_data_head,
                        new_epoch,
                    }),
                ) {
                    Ok(f) => f,
                    Err(e) => return err_resp("core", &e.to_string()),
                };
                if let Err(e) = locked.append_member_frame(&frame) {
                    return err_resp("store", &e.to_string());
                }
                let target_name = membership
                    .active_members
                    .get(&target)
                    .map(|m| m.device_name.clone())
                    .unwrap_or_else(|| target.short_hex());
                (membership.vault_name, target, target_name)
            };
            inner.rebuild_allow_set();
            inner.notify_local_write();
            inner.log_activity(
                ActivityKind::MemberChange,
                Some(caller_pid),
                Some(vault_name),
                &target_name,
                "removed member and rotated epoch",
                "ok",
            );
            DaemonResponse::Ok {
                message: Some(format!("removed member '{target_name}' ({})", target.short_hex())),
            }
        }
        DaemonRequest::MemberSetRole { vault, who, role } => {
            let vid = match inner.resolve_vault_id(vault.as_deref()) {
                Ok(v) => v,
                Err(r) => return r,
            };
            let new_role = match MemberRole::parse(&role) {
                Ok(r) => r,
                Err(e) => return err_resp("bad-role", &e.to_string()),
            };
            let store = match VaultStore::open(&inner.data_dir, vid) {
                Ok(st) => st,
                Err(e) => return err_resp("store", &e.to_string()),
            };
            let (vault_name, target_name, old_role) = {
                let locked = match store.lock_exclusive() {
                    Ok(l) => l,
                    Err(e) => return err_resp("store", &e.to_string()),
                };
                let membership = match inner.load_vault_membership_locked(vid, &locked) {
                    Ok(m) => m,
                    Err(r) => return r,
                };
                let target = match resolve_active_member_key(&membership, &who) {
                    Ok(k) => k,
                    Err(r) => return r,
                };
                let Some(ref mut s) = inner.session else {
                    return err_resp("locked", "vault is locked");
                };
                s.last_active = Instant::now();
                let my_id = s.identity.sign_id();
                let keys = membership.derive_epoch_keys(s.identity.kem_secret());
                if let Some(reason) = membership.check_parking(my_id, &keys) {
                    return err_resp(
                        "parked",
                        &format!(
                            "member role change refused while parked: {}",
                            format_parking_reason(&reason)
                        ),
                    );
                }
                if let Err(r) = check_owner_authority(&membership, my_id, target, Some(new_role)) {
                    return r;
                }
                let old_role = membership.active_members[&target].role;
                if new_role == old_role {
                    return err_resp("no-changes", "member already has that role");
                }
                let cur_ep_id = membership.current_epoch_id;
                let Some(cur_key) = keys.get(&cur_ep_id) else {
                    return err_resp("missing-key", "device missing current epoch key");
                };
                let is_demotion = new_role > old_role;
                let cutoff_data_head = if is_demotion {
                    let data_frames = match locked.read_data_frames() {
                        Ok(df) => df,
                        Err(e) => return err_resp("store", &e.to_string()),
                    };
                    let view = match VaultView::fold(&membership, &data_frames, &keys) {
                        Ok(v) => v,
                        Err(e) => return err_resp("core", &e.to_string()),
                    };
                    find_cutoff_data_head_in_frames(vid, &data_frames, &view, target)
                } else {
                    None
                };
                let set_role_seq = match membership.next_seq(my_id) {
                    Ok(n) => n,
                    Err(e) => return err_resp("core", &e.to_string()),
                };
                let parents: Vec<FrameHash> = membership.heads.iter().copied().collect();
                let set_role_frame = match SignedFrame::sign_device(
                    &s.identity,
                    vid,
                    set_role_seq,
                    parents,
                    FrameBody::Member(MemberOp::SetRole {
                        target,
                        role: new_role,
                        cutoff_data_head,
                    }),
                ) {
                    Ok(f) => f,
                    Err(e) => return err_resp("core", &e.to_string()),
                };
                let set_role_hash = match locked.append_member_frame(&set_role_frame) {
                    Ok(h) => h,
                    Err(e) => return err_resp("store", &e.to_string()),
                };

                if old_role.can_read_raw_secrets() && !new_role.can_read_raw_secrets() {
                    let mut recipients: Vec<_> = membership
                        .active_members
                        .values()
                        .filter(|m| m.bundle.sign_key != target && m.role.can_read_raw_secrets())
                        .map(|m| &m.bundle.kem_key)
                        .collect();
                    recipients.push(&membership.recovery_root.kem_key);

                    let (new_epoch, _) = match EpochBundle::mint(
                        membership.current_epoch() + 1,
                        &recipients,
                        Some((cur_ep_id, &**cur_key)),
                    ) {
                        Ok(e) => e,
                        Err(e) => return err_resp("core", &e.to_string()),
                    };
                    let rot_frame = match SignedFrame::sign_device(
                        &s.identity,
                        vid,
                        set_role_seq + 1,
                        vec![set_role_hash],
                        FrameBody::Member(MemberOp::RotateEpoch { new_epoch }),
                    ) {
                        Ok(f) => f,
                        Err(e) => return err_resp("core", &e.to_string()),
                    };
                    if let Err(e) = locked.append_member_frame(&rot_frame) {
                        return err_resp("store", &e.to_string());
                    }
                }

                let target_name = membership.active_members[&target].device_name.clone();
                (membership.vault_name, target_name, old_role)
            };
            inner.rebuild_allow_set();
            inner.notify_local_write();
            inner.log_activity(
                ActivityKind::MemberChange,
                Some(caller_pid),
                Some(vault_name),
                &target_name,
                format!("role {} -> {}", role_str(old_role), role_str(new_role)),
                "ok",
            );
            DaemonResponse::Ok {
                message: Some(format!(
                    "updated role for '{target_name}' to {}",
                    role_str(new_role)
                )),
            }
        }
        DaemonRequest::MemberRotate { vault } => {
            let vid = match inner.resolve_vault_id(vault.as_deref()) {
                Ok(v) => v,
                Err(r) => return r,
            };
            let store = match VaultStore::open(&inner.data_dir, vid) {
                Ok(st) => st,
                Err(e) => return err_resp("store", &e.to_string()),
            };
            let (vault_name, next_epoch) = {
                let locked = match store.lock_exclusive() {
                    Ok(l) => l,
                    Err(e) => return err_resp("store", &e.to_string()),
                };
                let membership = match inner.load_vault_membership_locked(vid, &locked) {
                    Ok(m) => m,
                    Err(r) => return r,
                };
                let Some(ref mut s) = inner.session else {
                    return err_resp("locked", "vault is locked");
                };
                s.last_active = Instant::now();
                let my_id = s.identity.sign_id();
                if membership.role_of(my_id) != Some(MemberRole::Owner) {
                    return err_resp("forbidden", "only Owner can rotate vault epoch");
                }
                let keys = membership.derive_epoch_keys(s.identity.kem_secret());
                match membership.check_parking(my_id, &keys) {
                    None | Some(ParkingReason::NeedsCleanTipRotation) => {}
                    Some(other) => {
                        return err_resp(
                            "parked",
                            &format!(
                                "epoch rotation refused while parked: {}",
                                format_parking_reason(&other)
                            ),
                        );
                    }
                }
                let cur_ep_id = membership.current_epoch_id;
                let Some(cur_key) = keys.get(&cur_ep_id) else {
                    return err_resp("missing-key", "device missing current epoch key");
                };
                let recipients = membership.active_kem_recipients();
                let next_epoch = membership.current_epoch() + 1;
                let (new_epoch, _) = match EpochBundle::mint(
                    next_epoch,
                    &recipients,
                    Some((cur_ep_id, &**cur_key)),
                ) {
                    Ok(e) => e,
                    Err(e) => return err_resp("core", &e.to_string()),
                };
                let seq = match membership.next_seq(my_id) {
                    Ok(n) => n,
                    Err(e) => return err_resp("core", &e.to_string()),
                };
                let parents: Vec<FrameHash> = membership.heads.iter().copied().collect();
                let frame = match SignedFrame::sign_device(
                    &s.identity,
                    vid,
                    seq,
                    parents,
                    FrameBody::Member(MemberOp::RotateEpoch { new_epoch }),
                ) {
                    Ok(f) => f,
                    Err(e) => return err_resp("core", &e.to_string()),
                };
                if let Err(e) = locked.append_member_frame(&frame) {
                    return err_resp("store", &e.to_string());
                }
                (membership.vault_name, next_epoch)
            };
            inner.rebuild_allow_set();
            inner.notify_local_write();
            inner.log_activity(
                ActivityKind::MemberChange,
                Some(caller_pid),
                Some(vault_name),
                "epoch-rotate",
                format!("epoch {next_epoch}"),
                "ok",
            );
            DaemonResponse::Ok {
                message: Some(format!("rotated vault to epoch {next_epoch}")),
            }
        }
        DaemonRequest::RecoveryRotatePrepare {
            vault,
            current_mnemonic,
        } => {
            let vid = match inner.resolve_vault_id(vault.as_deref()) {
                Ok(v) => v,
                Err(r) => return r,
            };
            let (_, membership, _) = match inner.load_vault(vid) {
                Ok(v) => v,
                Err(r) => return r,
            };
            let Some(ref mut s) = inner.session else {
                return err_resp("locked", "vault is locked");
            };
            s.last_active = Instant::now();
            let my_id = s.identity.sign_id();
            let keys = membership.derive_epoch_keys(s.identity.kem_secret());
            if let Some(reason) = membership.check_parking(my_id, &keys) {
                return err_resp(
                    "parked",
                    &format!(
                        "recovery rotation refused while parked: {}",
                        format_parking_reason(&reason)
                    ),
                );
            }
            let old_recovery = match RecoveryRoot::from_mnemonic(&current_mnemonic) {
                Ok(r) => r,
                Err(e) => return err_resp("bad-mnemonic", &e.to_string()),
            };
            if old_recovery.sign_id() != membership.recovery_root.sign_key {
                return err_resp(
                    "unauthorized",
                    "mnemonic does not match vault's current recovery root",
                );
            }
            let new_recovery = RecoveryRoot::generate();
            let new_mnemonic = match new_recovery.to_mnemonic() {
                Ok(m) => m,
                Err(e) => return err_resp("crypto", &e.to_string()),
            };
            let mut id_bytes = [0u8; 16];
            OsRng.fill_bytes(&mut id_bytes);
            let prepare_id = hex::encode(id_bytes);

            // Prune any expired pending entries.
            inner
                .pending_recovery
                .retain(|_, p| p.created_at.elapsed() <= RECOVERY_ROTATE_TTL);
            inner.pending_recovery.insert(
                prepare_id.clone(),
                PendingRecoveryRotate {
                    vault_id: vid,
                    old_recovery,
                    new_recovery,
                    created_at: Instant::now(),
                },
            );

            DaemonResponse::RecoveryPrepared {
                prepare_id,
                new_mnemonic: new_mnemonic.to_string(),
            }
        }
        DaemonRequest::RecoveryRotateCommit { prepare_id } => {
            if inner.session.is_none() {
                return err_resp("locked", "vault is locked");
            }
            let Some(pending) = inner.pending_recovery.remove(&prepare_id) else {
                return err_resp("not-found", "unknown or already consumed prepare_id");
            };
            if pending.created_at.elapsed() > RECOVERY_ROTATE_TTL {
                return err_resp("expired", "recovery rotation prepare expired (10-min TTL)");
            }
            let vid = pending.vault_id;
            let store = match VaultStore::open(&inner.data_dir, vid) {
                Ok(st) => st,
                Err(e) => return err_resp("store", &e.to_string()),
            };
            let (vault_name, rot_hash) = {
                let locked = match store.lock_exclusive() {
                    Ok(l) => l,
                    Err(e) => return err_resp("store", &e.to_string()),
                };
                let membership = match inner.load_vault_membership_locked(vid, &locked) {
                    Ok(m) => m,
                    Err(r) => return r,
                };
                let Some(ref mut s) = inner.session else {
                    return err_resp("locked", "vault is locked");
                };
                s.last_active = Instant::now();
                if pending.old_recovery.sign_id() != membership.recovery_root.sign_key {
                    return err_resp("stale", "vault recovery root changed before commit");
                }
                let dev_keys = membership.derive_epoch_keys(s.identity.kem_secret());
                if let Some(reason) = membership.check_parking(s.identity.sign_id(), &dev_keys) {
                    return err_resp(
                        "parked",
                        &format!(
                            "recovery rotation refused while parked: {}",
                            format_parking_reason(&reason)
                        ),
                    );
                }
                let cur_ep_id = membership.current_epoch_id;
                let rec_keys = membership.derive_epoch_keys(pending.old_recovery.kem_secret());
                let Some(cur_key) = rec_keys.get(&cur_ep_id).or_else(|| dev_keys.get(&cur_ep_id))
                else {
                    return err_resp(
                        "missing-key",
                        "missing current epoch key for recovery rotation",
                    );
                };

                // Explicitly exclude old recovery root; include new recovery root + readable active members.
                let new_rec_bundle = pending.new_recovery.public_bundle();
                let mut recipients: Vec<_> = membership
                    .active_members
                    .values()
                    .filter(|m| m.role.can_read_raw_secrets())
                    .map(|m| &m.bundle.kem_key)
                    .collect();
                recipients.push(&new_rec_bundle.kem_key);

                let (new_epoch, _) = match EpochBundle::mint(
                    membership.current_epoch() + 1,
                    &recipients,
                    Some((cur_ep_id, &**cur_key)),
                ) {
                    Ok(e) => e,
                    Err(e) => return err_resp("core", &e.to_string()),
                };
                let seq = match membership.next_seq(pending.old_recovery.sign_id()) {
                    Ok(n) => n,
                    Err(e) => return err_resp("core", &e.to_string()),
                };
                let parents: Vec<FrameHash> = membership.heads.iter().copied().collect();
                let rot_frame = match SignedFrame::sign_recovery(
                    &pending.old_recovery,
                    vid,
                    seq,
                    parents,
                    FrameBody::Member(MemberOp::RotateRecovery {
                        new_recovery: new_rec_bundle,
                        new_epoch,
                    }),
                ) {
                    Ok(f) => f,
                    Err(e) => return err_resp("core", &e.to_string()),
                };
                let rot_hash = match locked.append_member_frame(&rot_frame) {
                    Ok(h) => h,
                    Err(e) => return err_resp("store", &e.to_string()),
                };
                (membership.vault_name, rot_hash)
            };

            let Some(ref s) = inner.session else {
                return err_resp("locked", "vault is locked");
            };
            let mut staged = s.state.clone();
            staged
                .pinned_recovery_rotations
                .entry(vid)
                .or_default()
                .insert(pending.old_recovery.sign_id(), rot_hash);
            if let Err(r) = inner.save_staged_state(staged) {
                return r;
            }
            inner.rebuild_allow_set();
            inner.notify_local_write();
            inner.log_activity(
                ActivityKind::MemberChange,
                Some(caller_pid),
                Some(vault_name),
                "recovery-rotate",
                format!("new recovery {}", pending.new_recovery.sign_id().short_hex()),
                "ok",
            );
            DaemonResponse::Ok {
                message: Some(format!(
                    "rotated recovery root to {}",
                    pending.new_recovery.sign_id().short_hex()
                )),
            }
        }
        DaemonRequest::RecoveryClearFraud {
            vault,
            who,
            mnemonic,
        } => {
            let vid = match inner.resolve_vault_id(vault.as_deref()) {
                Ok(v) => v,
                Err(r) => return r,
            };
            let store = match VaultStore::open(&inner.data_dir, vid) {
                Ok(st) => st,
                Err(e) => return err_resp("store", &e.to_string()),
            };
            let (vault_name, target) = {
                let locked = match store.lock_exclusive() {
                    Ok(l) => l,
                    Err(e) => return err_resp("store", &e.to_string()),
                };
                let membership = match inner.load_vault_membership_locked(vid, &locked) {
                    Ok(m) => m,
                    Err(r) => return r,
                };
                let Some(ref mut s) = inner.session else {
                    return err_resp("locked", "vault is locked");
                };
                s.last_active = Instant::now();
                let rec = match RecoveryRoot::from_mnemonic(&mnemonic) {
                    Ok(r) => r,
                    Err(e) => return err_resp("bad-mnemonic", &e.to_string()),
                };
                if rec.sign_id() != membership.recovery_root.sign_key {
                    return err_resp(
                        "unauthorized",
                        "mnemonic does not match vault's current recovery root",
                    );
                }
                let target = match resolve_fraud_target(&membership, &who) {
                    Ok(t) => t,
                    Err(r) => return r,
                };
                if target == rec.sign_id() {
                    return err_resp("forbidden", "recovery root cannot clear fraud for itself");
                }
                let matching_fps: Vec<_> = membership
                    .fraud_proofs
                    .iter()
                    .filter(|fp| fp.author == target)
                    .collect();
                if matching_fps.is_empty() {
                    return err_resp("not-found", "no active fraud proofs for target");
                }

                let mut parents_set: BTreeSet<FrameHash> =
                    membership.heads.iter().copied().collect();
                for fp in matching_fps {
                    parents_set.insert(fp.frame_a);
                    parents_set.insert(fp.frame_b);
                }
                let parents: Vec<FrameHash> = parents_set.into_iter().collect();
                let seq = match membership.next_seq(rec.sign_id()) {
                    Ok(n) => n,
                    Err(e) => return err_resp("core", &e.to_string()),
                };
                let frame = match SignedFrame::sign_recovery(
                    &rec,
                    vid,
                    seq,
                    parents,
                    FrameBody::Member(MemberOp::ClearFraud { target }),
                ) {
                    Ok(f) => f,
                    Err(e) => return err_resp("core", &e.to_string()),
                };
                if let Err(e) = locked.append_member_frame(&frame) {
                    return err_resp("store", &e.to_string());
                }
                (membership.vault_name, target)
            };
            inner.rebuild_allow_set();
            inner.notify_local_write();
            inner.log_activity(
                ActivityKind::MemberChange,
                Some(caller_pid),
                Some(vault_name),
                "clear-fraud",
                format!("target {}", target.short_hex()),
                "ok",
            );
            DaemonResponse::Ok {
                message: Some(format!("cleared fraud proofs for {}", target.short_hex())),
            }
        }
        DaemonRequest::RecoveryPin {
            vault,
            rotation_hash,
        } => {
            let vid = match inner.resolve_vault_id(vault.as_deref()) {
                Ok(v) => v,
                Err(r) => return r,
            };
            let store = match VaultStore::open(&inner.data_dir, vid) {
                Ok(s) => s,
                Err(e) => return err_resp("store", &e.to_string()),
            };
            let mf = match store.read_member_frames() {
                Ok(f) => f,
                Err(e) => return err_resp("store", &e.to_string()),
            };
            let q = rotation_hash.trim().to_ascii_lowercase();
            if q.len() < 4 || !q.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
                return err_resp(
                    "bad-hash",
                    "rotation_hash must be at least 4 hex characters",
                );
            }
            let mut matches: Vec<(KeyId, FrameHash)> = Vec::new();
            for f in &mf {
                if let Ok((fh, p)) = f.verify_and_decode()
                    && matches!(p.body, FrameBody::Member(MemberOp::RotateRecovery { .. }))
                        && fh.to_hex().starts_with(&q)
                    {
                        matches.push((p.author, fh));
                    }
            }
            if matches.is_empty() {
                return err_resp(
                    "not-found",
                    &format!("no RotateRecovery frame matching '{rotation_hash}'"),
                );
            }
            if matches.len() > 1 {
                return err_resp(
                    "ambiguous",
                    &format!("rotation hash prefix '{rotation_hash}' matches multiple frames"),
                );
            }
            let (old_rec, rot_hash) = matches[0];
            let Some(ref mut s) = inner.session else {
                return err_resp("locked", "vault is locked");
            };
            s.last_active = Instant::now();
            let mut staged = s.state.clone();
            staged
                .pinned_recovery_rotations
                .entry(vid)
                .or_default()
                .insert(old_rec, rot_hash);
            if let Err(r) = inner.save_staged_state(staged) {
                return r;
            }
            inner.rebuild_allow_set();
            inner.notify_local_write();
            DaemonResponse::Ok {
                message: Some(format!("pinned recovery rotation {}", rot_hash.short_hex())),
            }
        }
        DaemonRequest::MatchLogins { origin } => {
            let Some(page) = NormalizedOrigin::parse(&origin) else {
                return err_resp("bad-origin", "invalid origin URL");
            };
            let vids: Vec<VaultId> = match inner.session {
                Some(ref mut s) => {
                    s.last_active = Instant::now();
                    s.state.vault_names.keys().copied().collect()
                }
                None => return err_resp("locked", "vault is locked"),
            };
            let mut matched: Vec<(
                nyx_core::origin::MatchRule,
                bool,
                String,
                ItemSummary,
                LoginMatchDetail,
            )> = Vec::new();
            for vid in vids {
                let Ok((_, _, view)) = inner.load_vault(vid) else {
                    continue;
                };
                for item in view.live_items() {
                    if item.kind != ItemKind::Login {
                        continue;
                    }
                    if let Some(spec) = best_login_match(item, &page) {
                        matched.push((
                            spec,
                            !item.favorite,
                            item.title.to_ascii_lowercase(),
                            summarize_item(item),
                            LoginMatchDetail {
                                item_id: item.id.to_hex(),
                                username: login_username(item),
                                match_kind: spec.as_str().to_string(),
                                has_totp: item_otp(item).is_some(),
                            },
                        ));
                    }
                }
            }
            matched.sort_by(|a, b| a.0.cmp(&b.0).then(a.1.cmp(&b.1)).then(a.2.cmp(&b.2)));
            let (items, details) = matched.into_iter().map(|(_, _, _, s, d)| (s, d)).unzip();
            DaemonResponse::Logins { items, details }
        }
        DaemonRequest::PasskeyCandidates { origin, rp_id } => {
            if let Err(e) = validate_passkey_rpid(&origin, &rp_id) {
                return err_resp("bad-rpid", &e.to_string());
            }
            let rp_id = rp_id.trim().to_ascii_lowercase();
            let vids: Vec<VaultId> = match inner.session {
                Some(ref s) => s.state.vault_names.keys().copied().collect(),
                None => return err_resp("locked", "vault is locked"),
            };
            let mut candidates = Vec::new();
            for vid in vids {
                let Ok((_, membership, view)) = inner.load_vault(vid) else {
                    continue;
                };
                if !inner.can_read_raw(&membership) {
                    continue;
                }
                for item in view.live_items() {
                    if item.kind != ItemKind::Passkey {
                        continue;
                    }
                    let field = |k: &str| {
                        item.fields
                            .get(k)
                            .and_then(FieldValue::as_str)
                            .unwrap_or("")
                            .to_string()
                    };
                    if !field("rp_id").eq_ignore_ascii_case(&rp_id) {
                        continue;
                    }
                    let credential_id = field("credential_id");
                    if credential_id.is_empty() || !item.fields.contains_key("private_key") {
                        continue;
                    }
                    candidates.push(PasskeyCandidate {
                        credential_id,
                        user_name: field("user_name"),
                        user_handle: field("user_handle"),
                        title: item.title.clone(),
                    });
                }
            }
            DaemonResponse::PasskeyCandidates { candidates }
        }
        DaemonRequest::FillCredential { origin, item_id } => {
            let Some(page) = NormalizedOrigin::parse(&origin).filter(NormalizedOrigin::is_web) else {
                return err_resp("bad-origin", "invalid web origin");
            };
            let Ok(target) = ItemId::from_hex(item_id.trim()) else {
                return err_resp("bad-request", "invalid item id");
            };
            let vids: Vec<VaultId> = match inner.session {
                Some(ref mut s) => {
                    s.last_active = Instant::now();
                    s.state.vault_names.keys().copied().collect()
                }
                None => return err_resp("locked", "vault is locked"),
            };
            for vid in vids {
                let Ok((_, membership, view)) = inner.load_vault(vid) else {
                    continue;
                };
                let Some(item) = view.items.get(&target) else {
                    continue;
                };
                if item.deleted
                    || item.kind != ItemKind::Login
                    || best_login_match(item, &page).is_none()
                    || !inner.can_read_raw(&membership)
                {
                    break;
                }
                let (totp, totp_remaining_secs) = match item_otp(item).map(TotpConfig::parse) {
                    Some(Ok(cfg)) => {
                        let c = cfg.generate_at(now_unix());
                        (Some(c.code), Some(c.remaining_secs))
                    }
                    _ => (None, None),
                };
                let credential = FilledCredential {
                    item_id: item.id.to_hex(),
                    title: item.display_label(),
                    username: login_username(item),
                    password: item
                        .fields
                        .get("password")
                        .and_then(FieldValue::as_str)
                        .map(str::to_string),
                    totp,
                    totp_remaining_secs,
                };
                inner.log_activity(
                    ActivityKind::ResolveRead,
                    Some(caller_pid),
                    None,
                    &credential.title,
                    format!("browser fill for {}", page.origin_string()),
                    "ok",
                );
                return DaemonResponse::Credential { credential };
            }
            err_resp("not-found", "no matching login for this origin")
        }
        DaemonRequest::SaveLogin {
            vault,
            origin,
            username,
            password,
            item_id,
        } => {
            let Some(page) = NormalizedOrigin::parse(&origin).filter(NormalizedOrigin::is_web) else {
                return err_resp("bad-origin", "invalid web origin");
            };
            if password.is_empty() || password.len() > 4096 || username.len() > 1024 {
                return err_resp("bad-request", "username or password is empty or too long");
            }
            if inner.session.is_none() {
                return err_resp("locked", "vault is locked");
            }
            let today = today_ymd();
            match item_id {
                Some(raw_id) => {
                    let Ok(target) = ItemId::from_hex(raw_id.trim()) else {
                        return err_resp("bad-request", "invalid item id");
                    };
                    let vids: Vec<VaultId> = inner
                        .session
                        .as_ref()
                        .map(|s| s.state.vault_names.keys().copied().collect())
                        .unwrap_or_default();
                    for vid in vids {
                        let Ok((_, _, view)) = inner.load_vault(vid) else {
                            continue;
                        };
                        let Some(item) = view.items.get(&target) else {
                            continue;
                        };
                        if item.deleted
                            || item.kind != ItemKind::Login
                            || best_login_match(item, &page).is_none()
                        {
                            break;
                        }
                        let mut ops = vec![DataOp::SetField {
                            id: target,
                            name: "password".into(),
                            value: FieldValue::secret(password.as_str()),
                            changed_day: Some(today.clone()),
                        }];
                        if !username.is_empty() && login_username(item).as_deref() != Some(username.as_str()) {
                            ops.push(DataOp::SetField {
                                id: target,
                                name: "username".into(),
                                value: FieldValue::text(username.as_str()),
                                changed_day: Some(today.clone()),
                            });
                        }
                        let title = item.display_label();
                        if let Err(r) = inner.write_data_ops(vid, &ops) {
                            return r;
                        }
                        inner.log_activity(
                            ActivityKind::ResolveRead,
                            Some(caller_pid),
                            None,
                            &title,
                            format!("browser update for {}", page.origin_string()),
                            "ok",
                        );
                        return DaemonResponse::LoginSaved {
                            item_id: target.to_hex(),
                            created: false,
                        };
                    }
                    err_resp("not-found", "no matching login for this origin")
                }
                None => {
                    let vid = match inner.resolve_vault_id(vault.as_deref()) {
                        Ok(v) => v,
                        Err(r) => return r,
                    };
                    let id = ItemId::random();
                    let mut fields = BTreeMap::new();
                    if !username.is_empty() {
                        fields.insert("username".to_string(), FieldValue::text(username.as_str()));
                    }
                    fields.insert("password".to_string(), FieldValue::secret(password.as_str()));
                    fields.insert("url".to_string(), FieldValue::text(page.origin_string()));
                    let title = page.host_label();
                    let op = DataOp::CreateItem {
                        id,
                        kind: ItemKind::Login,
                        title: title.clone(),
                        fields,
                        tags: Vec::new(),
                        favorite: false,
                        created_day: Some(today),
                        expires_day: None,
                        rotation_days: None,
                    };
                    if let Err(r) = inner.write_data_ops(vid, &[op]) {
                        return r;
                    }
                    inner.log_activity(
                        ActivityKind::ResolveRead,
                        Some(caller_pid),
                        None,
                        &title,
                        format!("browser save for {}", page.origin_string()),
                        "ok",
                    );
                    DaemonResponse::LoginSaved {
                        item_id: id.to_hex(),
                        created: true,
                    }
                }
            }
        }
        DaemonRequest::LoginSaveCheck {
            origin,
            username,
            password,
        } => {
            let Some(page) = NormalizedOrigin::parse(&origin).filter(NormalizedOrigin::is_web) else {
                return err_resp("bad-origin", "invalid web origin");
            };
            let site = Some(page.registrable.clone().unwrap_or_else(|| page.host_label()));
            if password.is_empty() || password.len() > 4096 || username.len() > 1024 {
                return err_resp("too-long", "username or password is empty or too long");
            }
            let vids: Vec<VaultId> = match inner.session {
                Some(ref s) => {
                    if s.state.never_save_origins.contains(&page.origin_string()) {
                        return DaemonResponse::SaveCheck {
                            outcome: SaveCheckOutcome::Never,
                            item_id: None,
                            username: None,
                            site: site.clone(),
                        };
                    }
                    s.state.vault_names.keys().copied().collect()
                }
                None => return err_resp("locked", "vault is locked"),
            };
            let wanted = username.trim().to_lowercase();
            let mut same_user: Option<(nyx_core::origin::MatchRule, String, Option<String>)> = None;
            let mut nameless: Vec<(String, Option<String>)> = Vec::new();
            for vid in vids {
                let Ok((_, membership, view)) = inner.load_vault(vid) else {
                    continue;
                };
                if !inner.can_read_raw(&membership) {
                    continue;
                }
                let writable = inner.can_write_items(&membership);
                for item in view.live_items() {
                    if item.kind != ItemKind::Login {
                        continue;
                    }
                    let Some(rule) = best_login_match(item, &page) else {
                        continue;
                    };
                    let saved_user = login_username(item);
                    let same_password = item
                        .fields
                        .get("password")
                        .and_then(FieldValue::as_str)
                        .is_some_and(|p| nyx_crypto::mem::ct_eq(p.as_bytes(), password.as_bytes()));
                    let user_matches = saved_user
                        .as_deref()
                        .is_some_and(|u| u.trim().to_lowercase() == wanted);
                    if !(wanted.is_empty() || user_matches) {
                        continue;
                    }
                    if same_password {
                        return DaemonResponse::SaveCheck {
                            outcome: SaveCheckOutcome::Unchanged,
                            item_id: Some(item.id.to_hex()),
                            username: saved_user,
                            site: site.clone(),
                        };
                    }
                    if !writable {
                        continue;
                    }
                    if wanted.is_empty() {
                        nameless.push((item.id.to_hex(), saved_user));
                    } else if same_user.as_ref().is_none_or(|(best, _, _)| rule < *best) {
                        same_user = Some((rule, item.id.to_hex(), saved_user));
                    }
                }
            }
            let update = same_user
                .map(|(_, id, user)| (id, user))
                .or_else(|| if nameless.len() == 1 { nameless.pop() } else { None });
            match update {
                Some((item_id, username)) => DaemonResponse::SaveCheck {
                    outcome: SaveCheckOutcome::Update,
                    item_id: Some(item_id),
                    username,
                    site: site.clone(),
                },
                None => DaemonResponse::SaveCheck {
                    outcome: SaveCheckOutcome::New,
                    item_id: None,
                    username: None,
                    site: site.clone(),
                },
            }
        }
        DaemonRequest::NeverSave { origin, never } => {
            let Some(page) = NormalizedOrigin::parse(&origin).filter(NormalizedOrigin::is_web) else {
                return err_resp("bad-origin", "invalid web origin");
            };
            let Some(ref s) = inner.session else {
                return err_resp("locked", "vault is locked");
            };
            let key = page.origin_string();
            let mut staged = s.state.clone();
            let changed = if never {
                if !staged.never_save_origins.contains(&key)
                    && staged.never_save_origins.len() >= MAX_NEVER_SAVE_ORIGINS
                {
                    return err_resp("limit", "too many sites on the never-save list");
                }
                staged.never_save_origins.insert(key.clone())
            } else {
                staged.never_save_origins.remove(&key)
            };
            if changed && let Err(r) = inner.save_staged_state(staged) {
                return r;
            }
            let message = match (never, changed) {
                (true, true) => format!("Nyx will no longer offer to save logins for {key}"),
                (true, false) => format!("{key} was already on the never-save list"),
                (false, true) => format!("Nyx will offer to save logins for {key} again"),
                (false, false) => format!("{key} was not on the never-save list"),
            };
            DaemonResponse::Ok {
                message: Some(message),
            }
        }
        DaemonRequest::NeverSaveList => {
            let Some(ref s) = inner.session else {
                return err_resp("locked", "vault is locked");
            };
            DaemonResponse::NeverSaveList {
                origins: s.state.never_save_origins.iter().cloned().collect(),
            }
        }
        DaemonRequest::ImportChunk {
            vault,
            import_id,
            start_index,
            items,
        } => {
            if items.len() > crate::import::MAX_IMPORT_CHUNK_ITEMS {
                return err_resp("bad-request", "import chunk exceeds 500 item limit");
            }
            let vid = match inner.resolve_vault_id(vault.as_deref()) {
                Ok(v) => v,
                Err(r) => return r,
            };
            if let Some(ref mut s) = inner.session {
                s.last_active = Instant::now();
            }
            let (_, _, view) = match inner.load_vault(vid) {
                Ok(v) => v,
                Err(r) => return r,
            };

            let mut existing_ids: BTreeSet<ItemId> = view.items.keys().copied().collect();
            let mut created = 0usize;
            let mut skipped = 0usize;
            let mut batch: Vec<DataOp> = Vec::new();
            let mut batch_bytes = 0usize;
            let today = today_ymd();

            for (offset, mut item) in items.into_iter().enumerate() {
                let idx = match start_index.checked_add(offset as u32) {
                    Some(n) => n,
                    None => return err_resp("bad-request", "import index overflow"),
                };
                let item_id = import_item_id(&import_id, idx);
                if existing_ids.contains(&item_id) {
                    skipped += 1;
                    continue;
                }
                let est_bytes = estimate_import_item_bytes(&item);
                if !batch.is_empty() && batch_bytes + est_bytes > MAX_IMPORT_FRAME_BYTES {
                    if let Err(r) = inner.write_data_ops(vid, &batch) {
                        return r;
                    }
                    created += batch.len();
                    batch.clear();
                    batch_bytes = 0;
                }
                if let Some(rule) = item.url_match {
                    item.fields
                        .insert("url_match".into(), FieldValue::text(rule.as_str()));
                }
                existing_ids.insert(item_id);
                batch.push(DataOp::CreateItem {
                    id: item_id,
                    kind: item.kind,
                    title: item.title,
                    fields: item.fields,
                    tags: item.tags,
                    favorite: false,
                    created_day: Some(today.clone()),
                    expires_day: None,
                    rotation_days: None,
                });
                batch_bytes += est_bytes;
            }
            if !batch.is_empty() {
                if let Err(r) = inner.write_data_ops(vid, &batch) {
                    return r;
                }
                created += batch.len();
            }
            DaemonResponse::ImportProgress { created, skipped }
        }
        DaemonRequest::SyncAutoConfig {
            enabled,
            interval_secs,
            peers,
            remotes,
        } => {
            let Some(ref s) = inner.session else {
                return err_resp("locked", "vault is locked");
            };
            let mut staged = s.state.clone();
            if let Some(en) = enabled {
                staged.auto_sync.enabled = en;
            }
            if let Some(iv) = interval_secs {
                staged.auto_sync.interval_secs = iv.clamp(15, 86_400);
            }
            if let Some(p) = peers {
                staged.auto_sync.peers = p;
            }
            if let Some(rems) = remotes {
                staged.auto_sync.remotes = rems;
            }
            let status_msg = format!(
                "auto-sync {} (interval={}s, peers={}, remotes={})",
                if staged.auto_sync.enabled { "on" } else { "off" },
                staged.auto_sync.interval_secs,
                staged.auto_sync.peers,
                staged.auto_sync.remotes.len()
            );
            if let Err(r) = inner.save_staged_state(staged) {
                return r;
            }
            inner.notify_local_write();
            DaemonResponse::Ok {
                message: Some(status_msg),
            }
        }
        DaemonRequest::SyncStatus => {
            let Some(ref s) = inner.session else {
                return err_resp("locked", "vault is locked");
            };
            let enabled = s.state.auto_sync.enabled;
            let interval_secs = s.state.auto_sync.interval_secs;
            let track = inner
                .auto_sync_track
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let per_target = track
                .iter()
                .map(|(target, t)| AutoSyncTargetStatus {
                    target: target.clone(),
                    last_ok_unix: t.last_ok_unix,
                    last_err: t.last_err.clone(),
                    next_attempt_unix: t.next_attempt_unix,
                })
                .collect();
            DaemonResponse::AutoSyncStatus {
                enabled,
                interval_secs,
                per_target,
            }
        }
        DaemonRequest::SendServeInfo => {
            let Some(ref s) = inner.session else {
                return err_resp("locked", "vault is locked");
            };
            let addrs = inner.active_sync_listen_addrs();
            let chosen = addrs
                .iter()
                .find(|a| {
                    parse_host_port(a)
                        .is_some_and(|(h, _)| !is_loopback_host(&h) && !is_unspecified_host(&h))
                })
                .or_else(|| addrs.first());
            let Some(host_port) = chosen else {
                return err_resp(
                    "listen-required",
                    "daemon has no sync listener; start `nyx daemon --listen ADDR` to use --serve",
                );
            };
            DaemonResponse::SendServeInfo {
                endpoint: format_send_endpoint(s.identity.net_id(), host_port),
            }
        }
        DaemonRequest::ApprovalList => {
            if inner.session.is_none() {
                return err_resp("locked", "vault is locked");
            }
            inner
                .pending_approvals
                .retain(|_, p| p.created.elapsed() <= APPROVAL_TTL);
            let pending = inner
                .pending_approvals
                .iter()
                .map(|(id, p)| PendingApprovalSummary {
                    id: id.clone(),
                    summary: p.summary.clone(),
                    age_secs: p.created.elapsed().as_secs(),
                })
                .collect();
            DaemonResponse::Approvals { pending }
        }
        DaemonRequest::ApprovalPolicy {
            approve_mcp,
            approve_tainted,
            prompt,
        } => {
            let Some(ref s) = inner.session else {
                return err_resp("locked", "vault is locked");
            };
            let mut staged = s.state.clone();
            if let Some(m) = approve_mcp {
                staged.approve_mcp = m;
            }
            if let Some(t) = approve_tainted {
                staged.approve_tainted = t;
            }
            if let Some(p) = prompt {
                staged.approval_prompt = p;
            }
            let changed = staged.approve_mcp != s.state.approve_mcp
                || staged.approve_tainted != s.state.approve_tainted
                || staged.approval_prompt != s.state.approval_prompt;
            let prompt_desc = match (staged.approval_prompt, inner.prompt.program.as_ref()) {
                (false, _) => "off".to_string(),
                (true, Some(p)) => format!("on ({})", p.display()),
                (true, None) => {
                    "on, but no pinentry was found; install pinentry or set NYX_PINENTRY in the daemon environment".to_string()
                }
            };
            let mut msg = format!(
                "approval policy: approve_mcp={}, approve_tainted={}, prompt={}",
                staged.approve_mcp, staged.approve_tainted, prompt_desc
            );
            if staged.approval_prompt && yama_ptrace_scope() == Some(0) {
                msg.push_str(
                    "\nwarning: kernel.yama.ptrace_scope=0 lets any process of this user read the approval prompt's memory; set it to 1 or higher",
                );
            }
            if changed && let Err(r) = inner.save_staged_state(staged) {
                return r;
            }
            DaemonResponse::Ok { message: Some(msg) }
        }
        DaemonRequest::PasskeyList { vault } => {
            let vids: Vec<VaultId> = match vault.as_deref() {
                Some(v) => match inner.resolve_vault_id(Some(v)) {
                    Ok(id) => vec![id],
                    Err(r) => return r,
                },
                None => match inner.session {
                    Some(ref s) => s.state.vault_names.keys().copied().collect(),
                    None => return err_resp("locked", "vault is locked"),
                },
            };
            let mut items = Vec::new();
            for vid in vids {
                if let Ok((_, _, view)) = inner.load_vault(vid) {
                    for item in view.live_items() {
                        if item.kind == ItemKind::Passkey {
                            items.push(summarize_item(item));
                        }
                    }
                }
            }
            DaemonResponse::Items { items }
        }
        DaemonRequest::PasskeyRemove { vault, query } => {
            let vid = match inner.resolve_vault_id(vault.as_deref()) {
                Ok(v) => v,
                Err(r) => return r,
            };
            let (_, _, view) = match inner.load_vault(vid) {
                Ok(v) => v,
                Err(r) => return r,
            };
            let q = query.trim().to_ascii_lowercase();
            let target = view
                .live_items()
                .into_iter()
                .find(|i| {
                    i.kind == ItemKind::Passkey
                        && (i.title.eq_ignore_ascii_case(query.trim())
                            || i.id.to_hex().starts_with(&q)
                            || i.fields
                                .get("credential_id")
                                .and_then(FieldValue::as_str)
                                .is_some_and(|c| c.eq_ignore_ascii_case(query.trim()))
                            || i.fields
                                .get("rp_id")
                                .and_then(FieldValue::as_str)
                                .is_some_and(|r| r.eq_ignore_ascii_case(query.trim())))
                })
                .cloned();
            let Some(item) = target else {
                return err_resp("not-found", &format!("no passkey matching '{query}'"));
            };
            if let Err(r) = inner.write_data_ops(
                vid,
                &[DataOp::SoftDelete {
                    id: item.id,
                    deleted_day: Some(today_ymd()),
                }],
            ) {
                return r;
            }
            DaemonResponse::Ok {
                message: Some(format!("removed passkey '{}'", item.display_label())),
            }
        }
        // Async arms are handled in `dispatch_request` before reaching here.
        DaemonRequest::Unlock { .. }
        | DaemonRequest::PairStart { .. }
        | DaemonRequest::PairWait
        | DaemonRequest::PairCancel
        | DaemonRequest::PairJoin { .. }
        | DaemonRequest::RemoteAdd { .. }
        | DaemonRequest::SyncPeer { .. }
        | DaemonRequest::SyncRemote { .. }
        | DaemonRequest::SyncRemoteDir { .. }
        | DaemonRequest::HealthHibp { .. }
        | DaemonRequest::ClipboardArmClear { .. }
        | DaemonRequest::ApprovalDecide { .. }
        | DaemonRequest::PasskeyCreate { .. }
        | DaemonRequest::PasskeyGet { .. }
        | DaemonRequest::Status
        | DaemonRequest::Stop
        | DaemonRequest::Lock => err_resp("internal", "unexpected sync dispatch arm"),
    }
}

fn maybe_auto_rotate(inner: &mut DaemonInner, vid: VaultId) -> bool {
    let Ok(store) = VaultStore::open(&inner.data_dir, vid) else {
        return false;
    };
    let (vault_name, next_epoch) = {
        let Ok(locked) = store.lock_exclusive() else {
            return false;
        };
        let Ok(membership) = inner.load_vault_membership_locked(vid, &locked) else {
            return false;
        };
        let Some(ref s) = inner.session else {
            return false;
        };
        if !membership.fraud_proofs.is_empty() || !membership.needs_rotation {
            return false;
        }
        let keys = membership.derive_epoch_keys(s.identity.kem_secret());
        let cur_ep_id = membership.current_epoch_id;
        let Some(cur_key) = keys.get(&cur_ep_id) else {
            return false;
        };
        let my_id = s.identity.sign_id();
        let lowest_owner = membership
            .active_members
            .values()
            .filter(|m| m.role == MemberRole::Owner)
            .min_by(|a, b| a.rank.cmp(&b.rank));
        if lowest_owner.is_none_or(|m| m.bundle.sign_key != my_id) {
            return false;
        }

        let recipients = membership.active_kem_recipients();
        let next_epoch = membership.current_epoch() + 1;
        let Ok((new_epoch, _)) = EpochBundle::mint(
            next_epoch,
            &recipients,
            Some((cur_ep_id, &**cur_key)),
        ) else {
            return false;
        };
        let Ok(seq) = membership.next_seq(my_id) else {
            return false;
        };
        let parents: Vec<FrameHash> = membership.heads.iter().copied().collect();
        let Ok(frame) = SignedFrame::sign_device(
            &s.identity,
            vid,
            seq,
            parents,
            FrameBody::Member(MemberOp::RotateEpoch { new_epoch }),
        ) else {
            return false;
        };
        if locked.append_member_frame(&frame).is_err() {
            return false;
        }
        (membership.vault_name, next_epoch)
    };
    inner.log_activity(
        ActivityKind::MemberChange,
        None,
        Some(vault_name),
        "epoch-auto-rotate",
        format!("epoch {next_epoch}"),
        "ok",
    );
    true
}

fn check_owner_authority(
    membership: &MembershipState,
    my_id: KeyId,
    target: KeyId,
    new_role: Option<MemberRole>,
) -> std::result::Result<(), DaemonResponse> {
    let Some(my_rec) = membership.active_members.get(&my_id) else {
        return Err(err_resp("forbidden", "caller is not an active member"));
    };
    if my_rec.role != MemberRole::Owner {
        return Err(err_resp("forbidden", "only Owner can manage members"));
    }
    let Some(target_rec) = membership.active_members.get(&target) else {
        return Err(err_resp("not-found", "target is not an active member"));
    };
    let ever_owner = target_rec.role == MemberRole::Owner
        || membership
            .frame_snapshots
            .values()
            .any(|snap| snap.roles.get(&target) == Some(&MemberRole::Owner));
    if (ever_owner || new_role == Some(MemberRole::Owner)) && !(my_rec.rank < target_rec.rank) {
        return Err(err_resp(
            "forbidden",
            "insufficient MemberRank to modify this Owner or promote to Owner",
        ));
    }
    Ok(())
}

fn resolve_active_member_key(
    membership: &MembershipState,
    who: &str,
) -> std::result::Result<KeyId, DaemonResponse> {
    let q = who.trim();
    let q_lower = q.to_ascii_lowercase();
    if let Ok(k) = parse_key_id_hex(&q_lower)
        && membership.active_members.contains_key(&k) {
            return Ok(k);
        }
    let mut matches: Vec<KeyId> = Vec::new();
    for (&sk, rec) in &membership.active_members {
        if rec.device_name.eq_ignore_ascii_case(q)
            || (q_lower.len() >= 4
                && q_lower.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
                && sk.to_hex().starts_with(&q_lower))
        {
            matches.push(sk);
        }
    }
    if matches.len() == 1 {
        Ok(matches[0])
    } else if matches.is_empty() {
        Err(err_resp(
            "not-found",
            &format!("no active member matching '{who}'"),
        ))
    } else {
        Err(err_resp(
            "ambiguous",
            &format!("member query '{who}' matches multiple devices"),
        ))
    }
}

fn resolve_fraud_target(
    membership: &MembershipState,
    who: &str,
) -> std::result::Result<KeyId, DaemonResponse> {
    let q = who.trim();
    let q_lower = q.to_ascii_lowercase();
    let fraud_authors: BTreeSet<KeyId> = membership
        .fraud_proofs
        .iter()
        .map(|fp| fp.author)
        .collect();
    if fraud_authors.is_empty() {
        return Err(err_resp("not-found", "no active fraud proofs in vault"));
    }
    if let Ok(k) = parse_key_id_hex(&q_lower)
        && fraud_authors.contains(&k) {
            return Ok(k);
        }
    let mut matches: Vec<KeyId> = Vec::new();
    for &author in &fraud_authors {
        let name_match = membership
            .active_members
            .get(&author)
            .is_some_and(|m| m.device_name.eq_ignore_ascii_case(q));
        let hex_match = q_lower.len() >= 4
            && q_lower.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
            && author.to_hex().starts_with(&q_lower);
        if name_match || hex_match {
            matches.push(author);
        }
    }
    if matches.len() == 1 {
        Ok(matches[0])
    } else if matches.is_empty() {
        Err(err_resp(
            "not-found",
            &format!("no fraud proof author matching '{who}'"),
        ))
    } else {
        Err(err_resp(
            "ambiguous",
            &format!("fraud target query '{who}' matches multiple authors"),
        ))
    }
}

fn find_cutoff_data_head_in_frames(
    vault_id: VaultId,
    frames: &[SignedFrame],
    view: &VaultView,
    target: KeyId,
) -> Option<FrameHash> {
    let max_seq = *view.max_author_seq.get(&target)?;
    for f in frames {
        if let Ok((h, p)) = f.verify_and_decode()
            && p.vault_id == vault_id
                && p.author == target
                && p.seq == max_seq
                && matches!(p.body, FrameBody::Data(_))
            {
                return Some(h);
            }
    }
    None
}

fn is_loopback_host(host: &str) -> bool {
    host.eq_ignore_ascii_case("localhost")
        || host
            .parse::<IpAddr>()
            .is_ok_and(|ip| ip.to_canonical().is_loopback())
}

fn is_unspecified_host(host: &str) -> bool {
    host.parse::<IpAddr>()
        .is_ok_and(|ip| ip.to_canonical().is_unspecified())
}

/// Resolve advertised sync listen addresses into concrete `(host, port)` pairs.
/// If a peer advertised a wildcard address (`0.0.0.0`/`::`), or only a loopback address when
/// we reached it over a non-loopback `fallback_host`, substitute `fallback_host` while keeping
/// the peer's advertised sync port (never the ephemeral pairing port).
fn resolve_peer_sync_addrs(
    advertised: &[String],
    fallback_host: Option<&str>,
) -> Vec<(String, u16)> {
    let fallback_is_remote = fallback_host
        .is_some_and(|fh| !is_loopback_host(fh) && !is_unspecified_host(fh));
    let mut out: Vec<(String, u16)> = Vec::new();
    for raw in advertised {
        let Some((host, port)) = parse_host_port(raw) else {
            continue;
        };
        if port == 0 {
            continue;
        }
        let resolved_host = if is_unspecified_host(&host)
            || (is_loopback_host(&host) && fallback_is_remote)
        {
            match fallback_host {
                Some(fh) if !is_unspecified_host(fh) => fh.to_string(),
                _ => continue,
            }
        } else {
            host
        };
        let pair = (resolved_host, port);
        if !out.contains(&pair) {
            out.push(pair);
        }
    }
    out
}

fn group_missing_peer_refs(
    refs: &[(KeyId, FrameHash)],
    membership: &MembershipState,
    peers: &BTreeMap<KeyId, PeerEntry>,
) -> Vec<MissingPeerRefGroup> {
    let mut grouped: BTreeMap<KeyId, Vec<String>> = BTreeMap::new();
    for &(peer_id, fh) in refs {
        grouped.entry(peer_id).or_default().push(fh.to_hex());
    }
    grouped
        .into_iter()
        .map(|(peer_id, frame_hashes)| {
            let device_name = membership
                .active_members
                .get(&peer_id)
                .map(|m| m.device_name.clone())
                .or_else(|| {
                    (peer_id == membership.recovery_root.sign_key)
                        .then(|| "recovery-root".to_string())
                })
                .or_else(|| {
                    peers
                        .values()
                        .find(|p| p.sign_key == peer_id)
                        .map(|p| p.device_name.clone())
                })
                .unwrap_or_else(|| peer_id.short_hex());
            MissingPeerRefGroup {
                device_name,
                peer_id: peer_id.to_hex(),
                frame_hashes,
            }
        })
        .collect()
}

fn format_parking_reason(reason: &ParkingReason) -> String {
    match reason {
        ParkingReason::EquivocationDetected(fps) => {
            format!("equivocation detected ({} fraud proof(s))", fps.len())
        }
        ParkingReason::NeedsCleanTipRotation => "needs clean-tip epoch rotation".into(),
        ParkingReason::AwaitingEpochKey(ep) => {
            format!("awaiting epoch key for epoch {}", ep.epoch)
        }
        ParkingReason::DeviceRemoved => "device removed from vault".into(),
    }
}

fn role_str(r: MemberRole) -> String {
    match r {
        MemberRole::Owner => "owner".into(),
        MemberRole::Editor => "editor".into(),
        MemberRole::Reader => "reader".into(),
        MemberRole::BrokerOnly => "broker-only".into(),
    }
}

fn parse_key_id_hex(raw: &str) -> std::result::Result<KeyId, DaemonResponse> {
    let bytes = hex::decode(raw.trim())
        .map_err(|e| err_resp("bad-key", &format!("invalid hex key: {e}")))?;
    let arr: [u8; 32] = bytes
        .try_into()
        .map_err(|_| err_resp("bad-key", "key fingerprint must be 64 hex chars (32 bytes)"))?;
    Ok(KeyId(arr))
}

fn parse_host_port(raw: &str) -> Option<(String, u16)> {
    let s = raw.trim();
    if let Ok(sa) = s.parse::<SocketAddr>() {
        return Some((sa.ip().to_string(), sa.port()));
    }
    if let Some(rest) = s.strip_prefix('[') {
        let (host, port_s) = rest.split_once("]:")?;
        let port: u16 = port_s.parse().ok()?;
        return Some((host.to_string(), port));
    }
    let (host, port_s) = s.rsplit_once(':')?;
    if host.is_empty() || host.contains(':') {
        return None;
    }
    let port: u16 = port_s.parse().ok()?;
    Some((host.to_string(), port))
}

async fn parse_socket_addr_async(raw: &str) -> Result<SocketAddr> {
    if let Ok(sa) = raw.trim().parse::<SocketAddr>() {
        return Ok(sa);
    }
    tokio::net::lookup_host(raw.trim())
        .await?
        .next()
        .context("address resolved to no socket addresses")
}

fn normalize_listen_addrs(local: SocketAddr) -> Vec<String> {
    let port = local.port();
    match local.ip() {
        IpAddr::V4(v4) if v4.is_unspecified() => {
            let mut addrs = vec![format!("127.0.0.1:{port}")];
            if let Ok(sock) = UdpSocket::bind("0.0.0.0:0")
                && sock.connect("192.0.2.1:80").is_ok()
                    && let Ok(SocketAddr::V4(sa)) = sock.local_addr()
                        && !sa.ip().is_loopback() && !sa.ip().is_unspecified() {
                            addrs.push(format!("{}:{port}", sa.ip()));
                        }
            addrs
        }
        IpAddr::V6(v6) if v6.is_unspecified() => {
            vec![format!("[::1]:{port}")]
        }
        _ => vec![local.to_string()],
    }
}

const S3_URL_PREFIX: &str = "s3+";

fn remote_spec(rc: &RemoteConfig, allow_loopback: Option<bool>) -> RemoteSpec {
    let url = match rc.s3 {
        Some(_) => rc.url.strip_prefix(S3_URL_PREFIX).unwrap_or(&rc.url),
        None => rc.url.as_str(),
    };
    let allow_loopback = allow_loopback.unwrap_or_else(|| url_is_explicit_loopback(url));
    match &rc.s3 {
        None => RemoteSpec::Http(
            HttpRemoteConfig::new(url.to_string(), rc.token.as_str())
                .with_allow_http_loopback(allow_loopback)
                .with_allow_private(rc.allow_private)
                .with_tls_pin_sha256(rc.tls_pin_sha256),
        ),
        Some(s3) => {
            let mut c = S3RemoteConfig::new(
                url.to_string(),
                s3.bucket.clone(),
                s3.region.clone(),
                nyx_net::s3_remote::credentials(&s3.access_key_id, &rc.token, s3.session_token.as_deref()),
            );
            c.prefix = s3.prefix.clone();
            c.virtual_hosted = s3.virtual_hosted;
            c.allow_http_loopback = allow_loopback;
            c.allow_private = rc.allow_private;
            c.tls_pin_sha256 = rc.tls_pin_sha256;
            RemoteSpec::S3(Box::new(c))
        }
    }
}

fn url_is_explicit_loopback(raw_url: &str) -> bool {
    let trimmed = raw_url.trim();
    let rest = if let Some(r) = trimmed.strip_prefix("http://") {
        r
    } else if let Some(r) = trimmed.strip_prefix("https://") {
        r
    } else {
        return false;
    };
    let authority = rest.split('/').next().unwrap_or("");
    let host = if authority.starts_with('[') {
        authority
            .split(']')
            .next()
            .map(|h| h.trim_start_matches('['))
            .unwrap_or("")
    } else {
        authority.split(':').next().unwrap_or("")
    };
    host.eq_ignore_ascii_case("localhost")
        || host
            .parse::<IpAddr>()
            .is_ok_and(|ip| ip.to_canonical().is_loopback())
}

fn best_login_match(
    item: &nyx_core::item::ItemView,
    page: &NormalizedOrigin,
) -> Option<nyx_core::origin::MatchRule> {
    let rule = item.url_match_rule();
    item.url_values()
        .filter_map(|u| match_specificity(u, rule, page))
        .min()
}

fn login_username(item: &nyx_core::item::ItemView) -> Option<String> {
    item.fields
        .get("username")
        .or_else(|| item.fields.get("email"))
        .and_then(FieldValue::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

fn item_otp(item: &nyx_core::item::ItemView) -> Option<&str> {
    item.fields
        .get("otp")
        .or_else(|| item.fields.get("totp"))
        .and_then(FieldValue::as_str)
}

fn summarize_item(i: &nyx_core::item::ItemView) -> ItemSummary {
    ItemSummary {
        id: i.id.to_hex(),
        short_id: i.id.short_hex(),
        kind: i.kind.as_str().into(),
        title: i.display_label(),
        favorite: i.favorite,
        tags: i.tags.values().cloned().collect(),
        field_names: i.fields.keys().cloned().collect(),
        deleted: i.deleted,
        expires_day: i.expires_day.clone(),
    }
}

fn err_resp(code: &str, msg: &str) -> DaemonResponse {
    DaemonResponse::Error {
        code: code.into(),
        message: msg.into(),
    }
}

pub fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

pub fn today_day_num() -> u32 {
    (now_unix() / 86_400) as u32
}

pub fn today_ymd() -> String {
    let days = (now_unix() / 86_400) as i64;
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let mo = if mp < 10 { mp + 3 } else { mp - 9 };
    let yr = y + i64::from(mo <= 2);
    format!("{yr:04}-{mo:02}-{d:02}")
}

enum PassphraseVerdict {
    Approved,
    Wrong { burned: bool },
    Locked(NetHandles),
    Gone,
}

fn apply_approval_passphrase(
    inner: &mut DaemonInner,
    id: &str,
    verified: bool,
    actor_pid: Option<u32>,
) -> PassphraseVerdict {
    if !inner.pending_approvals.contains_key(id) {
        return PassphraseVerdict::Gone;
    }
    if verified {
        if let Some(ref mut s) = inner.session {
            s.approval_fail_count = 0;
        }
        let Some(pending) = inner.pending_approvals.remove(id) else {
            return PassphraseVerdict::Gone;
        };
        let summary = pending.summary.clone();
        pending.resolve(ApprovalOutcome::Approved {
            user_verified: true,
        });
        inner.log_activity(
            ActivityKind::ResolveRead,
            actor_pid,
            None,
            &summary,
            format!("approved {id}"),
            "ok",
        );
        return PassphraseVerdict::Approved;
    }
    let burned = match inner.pending_approvals.get_mut(id) {
        Some(p) => {
            p.failed_attempts = p.failed_attempts.saturating_add(1);
            p.failed_attempts >= MAX_APPROVAL_PASSPHRASE_ATTEMPTS
        }
        None => true,
    };
    if burned && let Some(p) = inner.pending_approvals.remove(id) {
        p.resolve(ApprovalOutcome::Denied);
    }
    let daemon_fails = match inner.session {
        Some(ref mut s) => {
            s.approval_fail_count = s.approval_fail_count.saturating_add(1);
            s.approval_fail_count
        }
        None => MAX_APPROVAL_FAILS_BEFORE_LOCK,
    };
    if daemon_fails >= MAX_APPROVAL_FAILS_BEFORE_LOCK {
        inner.log_activity(
            ActivityKind::Lock,
            actor_pid,
            None,
            "approvals",
            "auto-locked after repeated wrong approval passphrases",
            "locked",
        );
        return PassphraseVerdict::Locked(inner.clear_unlocked_state());
    }
    PassphraseVerdict::Wrong { burned }
}

fn exe_path_of(pid: u32) -> String {
    std::fs::read_link(format!("/proc/{pid}/exe"))
        .map(|p| sanitize_display(&p.to_string_lossy(), 160))
        .unwrap_or_else(|_| "unknown".into())
}

fn describe_requester(pid: u32) -> (String, String) {
    let exe = exe_path_of(pid);
    let (parent_desc, parent_exe) = match read_proc_stat(pid) {
        Some((ppid, _)) if ppid > 0 => {
            let pexe = exe_path_of(ppid);
            (format!("{pexe} (pid {ppid})"), pexe)
        }
        _ => ("unknown".to_string(), "unknown".to_string()),
    };
    (
        format!("{exe} (pid {pid}), parent {parent_desc}"),
        format!("{exe}\u{0}{parent_exe}"),
    )
}

fn approval_prompt_description(summary: &str, requester: &str) -> String {
    format!(
        "Nyx approval request\n\n{}\n\nRequested by: {}\n\nEnter your vault passphrase to approve, or cancel to deny.",
        sanitize_display(summary, 300),
        requester
    )
}

async fn await_daemon_approval(
    state: &Arc<Mutex<DaemonInner>>,
    summary: String,
    requester_pid: u32,
    requester_proc: ProcId,
) -> std::result::Result<ApprovalGrant, DaemonResponse> {
    let mut id_bytes = [0u8; 16];
    OsRng.fill_bytes(&mut id_bytes);
    let id = hex::encode(id_bytes);
    let (requester_desc, cooldown_key) = describe_requester(requester_pid);
    let (tx, rx) = oneshot::channel();
    let prompt_cancel = Arc::new(AtomicBool::new(false));
    let deadline = Instant::now() + APPROVAL_TTL;
    let prompt_plan = {
        let mut inner = state.lock().unwrap_or_else(|e| e.into_inner());
        let Some(ref s) = inner.session else {
            return Err(err_resp("locked", "vault is locked"));
        };
        let prompt_enabled = s.state.approval_prompt;
        inner
            .pending_approvals
            .retain(|_, p| p.created.elapsed() <= APPROVAL_TTL);
        if inner.pending_approvals.len() >= MAX_PENDING_APPROVALS {
            return Err(err_resp("busy", "too many pending approval requests"));
        }
        let now = Instant::now();
        let mut plan = None;
        if prompt_enabled && let Some(program) = inner.prompt.program.clone() {
            if inner.prompt.in_cooldown(&cooldown_key, now) {
                return Err(err_resp(
                    "approval-denied",
                    "a recent request from this requester was denied; retry later",
                ));
            }
            if !inner.prompt.is_suspended(now) {
                plan = Some(program);
            }
        }
        inner.pending_approvals.insert(
            id.clone(),
            PendingApproval {
                summary: summary.clone(),
                requester_pid,
                requester_proc,
                cooldown_key,
                created: now,
                failed_attempts: 0,
                tx: Some(tx),
                prompt_cancel: Arc::clone(&prompt_cancel),
            },
        );
        plan
    };

    if let Some(program) = prompt_plan {
        let description = approval_prompt_description(&summary, &requester_desc);
        tokio::spawn(run_approval_prompt(
            Arc::clone(state),
            id.clone(),
            program,
            description,
            deadline,
            prompt_cancel,
        ));
    }

    match tokio::time::timeout_at(deadline.into(), rx).await {
        Ok(Ok(ApprovalOutcome::Approved { user_verified })) => Ok(ApprovalGrant { user_verified }),
        _ => {
            let mut inner = state.lock().unwrap_or_else(|e| e.into_inner());
            inner.pending_approvals.remove(&id);
            Err(err_resp(
                "approval-denied",
                "request denied or approval timed out",
            ))
        }
    }
}

async fn run_approval_prompt(
    state: Arc<Mutex<DaemonInner>>,
    id: String,
    program: PathBuf,
    description: String,
    deadline: Instant,
    cancel: Arc<AtomicBool>,
) {
    let sem = {
        let inner = state.lock().unwrap_or_else(|e| e.into_inner());
        Arc::clone(&inner.prompt.sem)
    };
    let Ok(Ok(_prompt_permit)) = tokio::time::timeout_at(deadline.into(), sem.acquire_owned()).await
    else {
        return;
    };
    let mut error_text: Option<&'static str> = None;
    loop {
        if cancel.load(Ordering::SeqCst) {
            return;
        }
        let (slot, expected_root) = {
            let inner = state.lock().unwrap_or_else(|e| e.into_inner());
            if !inner.pending_approvals.contains_key(&id) {
                return;
            }
            let Some(ref s) = inner.session else {
                return;
            };
            (
                s.passphrase_slot.clone(),
                Zeroizing::new(*s.device_root.as_bytes()),
            )
        };
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining < Duration::from_secs(1) {
            return;
        }
        let prog = program.clone();
        let desc = description.clone();
        let cancel_bg = Arc::clone(&cancel);
        let outcome = tokio::task::spawn_blocking(move || {
            get_pin(
                &prog,
                &PinPrompt {
                    title: "Nyx approval",
                    description: &desc,
                    prompt: "Passphrase:",
                    ok: "Approve",
                    cancel: "Deny",
                    error: error_text,
                },
                remaining,
                &cancel_bg,
            )
        })
        .await
        .unwrap_or_else(|_| PinOutcome::Failed("prompt task panicked".into()));
        match outcome {
            PinOutcome::Failed(_) => return,
            PinOutcome::Cancelled => {
                let mut inner = state.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(p) = inner.pending_approvals.remove(&id) {
                    let key = p.cooldown_key.clone();
                    let summary = p.summary.clone();
                    p.resolve(ApprovalOutcome::Denied);
                    inner.prompt.record_deny(&key, Instant::now());
                    inner.log_activity(
                        ActivityKind::ResolveRead,
                        None,
                        None,
                        &summary,
                        format!("denied {id} via prompt"),
                        "denied",
                    );
                }
                return;
            }
            PinOutcome::Pin(pw) => {
                let kdf_sem = {
                    let inner = state.lock().unwrap_or_else(|e| e.into_inner());
                    Arc::clone(&inner.approval_kdf_sem)
                };
                let Ok(_kdf_permit) = kdf_sem.acquire_owned().await else {
                    return;
                };
                let verified = tokio::task::spawn_blocking(move || {
                    verify_passphrase_slot(&slot, &expected_root, pw.as_bytes())
                })
                .await
                .unwrap_or(false);
                let verdict = {
                    let mut inner = state.lock().unwrap_or_else(|e| e.into_inner());
                    if inner.session.is_none() {
                        return;
                    }
                    apply_approval_passphrase(&mut inner, &id, verified, None)
                };
                match verdict {
                    PassphraseVerdict::Wrong { burned: false } => {
                        error_text = Some("Wrong passphrase");
                    }
                    PassphraseVerdict::Locked(h) => {
                        h.shutdown_all();
                        return;
                    }
                    _ => return,
                }
            }
        }
    }
}

/// Read an optional HIBP base URL override strictly from the daemon's own environment,
/// and only in test/debug builds. Release builds always talk exclusively to api.pwnedpasswords.com.
#[cfg(any(test, debug_assertions))]
fn daemon_hibp_base_url_override() -> Option<String> {
    std::env::var("NYX_HIBP_BASE_URL")
        .ok()
        .filter(|s| !s.is_empty())
}

#[cfg(not(any(test, debug_assertions)))]
fn daemon_hibp_base_url_override() -> Option<String> {
    None
}

fn jitter_secs(base_secs: u64) -> Duration {
    // ±20% jitter => multiplier in [800, 1200] per-mille
    let permille = 800 + (OsRng.next_u64() % 401);
    let ms = base_secs.saturating_mul(permille);
    Duration::from_millis(ms.max(100))
}

enum AutoSyncTarget {
    Peer {
        vid: VaultId,
        label: String,
        raw_addr: String,
        expected_net_id: KeyId,
        is_parked: bool,
    },
    Remote {
        vid: VaultId,
        label: String,
        remote_name: String,
        config: RemoteConfig,
        is_parked: bool,
    },
}

fn spawn_auto_sync_scheduler(
    state: Arc<Mutex<DaemonInner>>,
    stop: Arc<Notify>,
) -> tokio::task::JoinHandle<()> {
    let write_notify = {
        let inner = state.lock().unwrap_or_else(|e| e.into_inner());
        inner.write_notify.clone()
    };

    tokio::spawn(async move {
        // Trigger an initial pass shortly after unlock.
        let mut first_pass = true;
        loop {
            if !first_pass {
                let interval_secs = {
                    let inner = state.lock().unwrap_or_else(|e| e.into_inner());
                    inner
                        .session
                        .as_ref()
                        .map(|s| u64::from(s.state.auto_sync.interval_secs.max(15)))
                        .unwrap_or(300)
                };
                let sleep_dur = jitter_secs(interval_secs);
                tokio::select! {
                    _ = stop.notified() => break,
                    _ = tokio::time::sleep(sleep_dur) => {}
                    _ = write_notify.notified() => {
                        // Debounce local writes for 10s (short-circuited on stop).
                        tokio::select! {
                            _ = stop.notified() => break,
                            _ = tokio::time::sleep(AUTO_SYNC_WRITE_DEBOUNCE) => {}
                        }
                    }
                }
            }
            first_pass = false;

            // Snapshot ONLY cheap in-memory metadata under the daemon mutex (zero disk I/O or crypto).
            let snapshot = {
                let mut inner = state.lock().unwrap_or_else(|e| e.into_inner());
                let expired = inner.check_idle_lock();
                expired.shutdown_all();
                let Some(ref s) = inner.session else {
                    break;
                };
                if !s.state.auto_sync.enabled {
                    None
                } else {
                    Some((
                        inner.data_dir.clone(),
                        Arc::clone(&s.identity),
                        inner.inflight_sync.clone(),
                        inner.auto_sync_track.clone(),
                        s.state.auto_sync.clone(),
                        s.state.vault_names.keys().copied().collect::<Vec<VaultId>>(),
                        s.state.peers.clone(),
                        s.state.remotes.clone(),
                        s.state.pinned_recovery_rotations.clone(),
                    ))
                }
            };

            let Some((
                data_dir,
                id_arc,
                inflight,
                tracker,
                auto_cfg,
                vids,
                peers_map,
                remotes_map,
                pinned_map,
            )) = snapshot
            else {
                continue;
            };

            // Resolve vault membership and parking status strictly outside the daemon mutex.
            let dd_scan = data_dir.clone();
            let id_scan = Arc::clone(&id_arc);
            let targets = tokio::task::spawn_blocking(move || {
                let my_sign_id = id_scan.sign_id();
                let mut targets = Vec::new();
                for vid in vids {
                    let membership_info = VaultStore::open(&dd_scan, vid)
                        .ok()
                        .and_then(|st| st.read_member_frames().ok())
                        .and_then(|mf| {
                            let pins = pinned_map.get(&vid).cloned().unwrap_or_default();
                            MembershipState::resolve_with_pins(Some(vid), &mf, &pins).ok()
                        })
                        .map(|m| {
                            let keys = m.derive_epoch_keys(id_scan.kem_secret());
                            let parked = m.check_parking(my_sign_id, &keys).is_some();
                            (parked, m)
                        });
                    let (parked, membership_opt) = match membership_info {
                        Some((p, m)) => (p, Some(m)),
                        None => (false, None),
                    };
                    if auto_cfg.peers
                        && let Some(ref membership) = membership_opt
                    {
                        for m in membership.active_members.values() {
                            if m.bundle.sign_key == my_sign_id {
                                continue;
                            }
                            if let Some(entry) = peers_map.get(&m.bundle.net_key)
                                && let Some(pa) = entry.addrs.first()
                            {
                                let raw_addr = if pa.host.contains(':') {
                                    format!("[{}]:{}", pa.host, pa.port)
                                } else {
                                    format!("{}:{}", pa.host, pa.port)
                                };
                                targets.push(AutoSyncTarget::Peer {
                                    vid,
                                    label: format!(
                                        "{}:peer:{}",
                                        vid.short_hex(),
                                        m.bundle.net_key.short_hex()
                                    ),
                                    raw_addr,
                                    expected_net_id: m.bundle.net_key,
                                    is_parked: parked,
                                });
                            }
                        }
                    }
                    for rname in &auto_cfg.remotes {
                        if let Some(rc) = remotes_map.get(rname) {
                            targets.push(AutoSyncTarget::Remote {
                                vid,
                                label: format!("{}:remote:{rname}", vid.short_hex()),
                                remote_name: rname.clone(),
                                config: rc.clone(),
                                is_parked: parked,
                            });
                        }
                    }
                }
                targets
            })
            .await
            .unwrap_or_default();

            for target in targets {
                let now = now_unix();
                let label = match &target {
                    AutoSyncTarget::Peer { label, .. } | AutoSyncTarget::Remote { label, .. } => {
                        label.clone()
                    }
                };
                let skip_backoff = {
                    let tr = tracker.lock().unwrap_or_else(|e| e.into_inner());
                    tr.get(&label)
                        .and_then(|t| t.next_attempt_unix)
                        .is_some_and(|next| next > now)
                };
                if skip_backoff {
                    continue;
                }

                match target {
                    AutoSyncTarget::Peer {
                        vid,
                        label,
                        raw_addr,
                        expected_net_id,
                        is_parked,
                    } => {
                        let sf_key = format!("peer:{}", expected_net_id.to_hex());
                        let _sf = acquire_inflight_lock(&inflight, vid, &sf_key).await;
                        let mut pins = {
                            let inner = state.lock().unwrap_or_else(|e| e.into_inner());
                            let Some(ref s) = inner.session else {
                                break;
                            };
                            s.state
                                .pinned_recovery_rotations
                                .get(&vid)
                                .cloned()
                                .unwrap_or_default()
                        };
                        let Ok(store) = VaultStore::open(&data_dir, vid) else {
                            continue;
                        };
                        let res = dial_and_sync(
                            &raw_addr,
                            id_arc.clone(),
                            ServerCertPolicy::SyncPinned(expected_net_id),
                            &store,
                            &mut pins,
                            &NetLimits::default(),
                        )
                        .await;
                        match res {
                            Ok((_, stats)) => {
                                {
                                    let mut inner = state.lock().unwrap_or_else(|e| e.into_inner());
                                    if let Some(ref s) = inner.session {
                                        let mut staged = s.state.clone();
                                        let pe =
                                            staged.pinned_recovery_rotations.entry(vid).or_default();
                                        let mut changed = false;
                                        for (k, v) in pins {
                                            if let std::collections::btree_map::Entry::Vacant(e) =
                                                pe.entry(k)
                                            {
                                                e.insert(v);
                                                changed = true;
                                            }
                                        }
                                        if changed {
                                            drop(inner.save_staged_state(staged));
                                        }
                                        inner.rebuild_allow_set();
                                        if !is_parked {
                                            let _ = maybe_auto_rotate(&mut inner, vid);
                                            inner.rebuild_allow_set();
                                        }
                                        if stats.members_sent
                                            + stats.members_received
                                            + stats.data_sent
                                            + stats.data_received
                                            > 0
                                        {
                                            inner.log_activity(
                                                ActivityKind::SyncBatch,
                                                None,
                                                None,
                                                &label,
                                                format!(
                                                    "auto m(+{}/-{}) d(+{}/-{})",
                                                    stats.members_sent,
                                                    stats.members_received,
                                                    stats.data_sent,
                                                    stats.data_received
                                                ),
                                                "ok",
                                            );
                                        }
                                    }
                                }
                                let mut tr = tracker.lock().unwrap_or_else(|e| e.into_inner());
                                tr.insert(
                                    label,
                                    TargetSyncTrack {
                                        last_ok_unix: Some(now_unix()),
                                        last_err: None,
                                        next_attempt_unix: None,
                                        backoff_secs: 0,
                                    },
                                );
                            }
                            Err(e) => {
                                record_auto_sync_failure(&tracker, &label, e.to_string());
                            }
                        }
                    }
                    AutoSyncTarget::Remote {
                        vid,
                        label,
                        remote_name,
                        config,
                        is_parked,
                    } => {
                        let sf_key = format!("remote:{remote_name}");
                        let _sf = acquire_inflight_lock(&inflight, vid, &sf_key).await;
                        let anchor_key = (remote_name.clone(), vid);
                        let (mut anchor, mut pins) = {
                            let inner = state.lock().unwrap_or_else(|e| e.into_inner());
                            let Some(ref s) = inner.session else {
                                break;
                            };
                            let a = s
                                .state
                                .remote_anchors
                                .get(&anchor_key)
                                .cloned()
                                .unwrap_or_default();
                            let p = s
                                .state
                                .pinned_recovery_rotations
                                .get(&vid)
                                .cloned()
                                .unwrap_or_default();
                            (a, p)
                        };
                        let dd = data_dir.clone();
                        let id_remote = Arc::clone(&id_arc);
                        let blocking = tokio::task::spawn_blocking(move || {
                            let store = VaultStore::open(&dd, vid).map_err(|e| {
                                nyx_sync::SyncError::Io(std::io::Error::other(e.to_string()))
                            })?;
                            let mut remote = AnyObjectStore::new(remote_spec(&config, None))
                                .map_err(|e| nyx_sync::SyncError::Rejected(e.to_string()))?;
                            // When parked, pass identity=None so we still pull fraud proofs / ClearFraud
                            // without pushing new DeviceHead statements.
                            let signer = if is_parked { None } else { Some(id_remote.as_ref()) };
                            let rep = sync_with_remote(
                                &store,
                                &mut remote,
                                &mut anchor,
                                &mut pins,
                                signer,
                            );
                            Ok::<_, nyx_sync::SyncError>((rep, anchor, pins))
                        })
                        .await;

                        match blocking {
                            Ok(Ok((Ok(rep), new_anchor, new_pins))) => {
                                {
                                    let mut inner = state.lock().unwrap_or_else(|e| e.into_inner());
                                    if let Some(ref s) = inner.session {
                                        let mut staged = s.state.clone();
                                        let pe =
                                            staged.pinned_recovery_rotations.entry(vid).or_default();
                                        for (k, v) in new_pins {
                                            pe.entry(k).or_insert(v);
                                        }
                                        staged.remote_anchors.insert(anchor_key, new_anchor);
                                        drop(inner.save_staged_state(staged));
                                        inner.rebuild_allow_set();
                                        if !is_parked {
                                            let _ = maybe_auto_rotate(&mut inner, vid);
                                            inner.rebuild_allow_set();
                                        }
                                        let outcome = if !rep.missing_peer_refs.is_empty()
                                            || rep.quarantined_objects > 0
                                        {
                                            "warn"
                                        } else {
                                            "ok"
                                        };
                                        if rep.pushed_members
                                            + rep.pulled_members
                                            + rep.pushed_data
                                            + rep.pulled_data
                                            > 0
                                            || outcome == "warn"
                                        {
                                            inner.log_activity(
                                                ActivityKind::SyncBatch,
                                                None,
                                                None,
                                                &label,
                                                format!(
                                                    "auto m(+{}/-{}) d(+{}/-{}) q={} missing={}",
                                                    rep.pushed_members,
                                                    rep.pulled_members,
                                                    rep.pushed_data,
                                                    rep.pulled_data,
                                                    rep.quarantined_objects,
                                                    rep.missing_peer_refs.len()
                                                ),
                                                outcome,
                                            );
                                        }
                                    }
                                }
                                let mut tr = tracker.lock().unwrap_or_else(|e| e.into_inner());
                                tr.insert(
                                    label,
                                    TargetSyncTrack {
                                        last_ok_unix: Some(now_unix()),
                                        last_err: None,
                                        next_attempt_unix: None,
                                        backoff_secs: 0,
                                    },
                                );
                            }
                            Ok(Ok((Err(e), _, _))) => {
                                record_auto_sync_failure(&tracker, &label, e.to_string());
                            }
                            Ok(Err(e)) => {
                                record_auto_sync_failure(&tracker, &label, e.to_string());
                            }
                            Err(e) => {
                                record_auto_sync_failure(&tracker, &label, e.to_string());
                            }
                        }
                    }
                }
            }
        }
    })
}

fn record_auto_sync_failure(tracker: &AutoSyncTracker, label: &str, err: String) {
    let mut tr = tracker.lock().unwrap_or_else(|e| e.into_inner());
    let entry = tr.entry(label.to_string()).or_default();
    let next_backoff = if entry.backoff_secs == 0 {
        AUTO_SYNC_BACKOFF_MIN_SECS
    } else {
        (entry.backoff_secs.saturating_mul(2)).min(AUTO_SYNC_BACKOFF_MAX_SECS)
    };
    let delay = jitter_secs(next_backoff).as_secs().max(1);
    entry.backoff_secs = next_backoff;
    entry.last_err = Some(err);
    entry.next_attempt_unix = Some(now_unix().saturating_add(delay));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prompt_cooldown_is_per_requester_and_expires() {
        let mut p = PromptState::new(None);
        let t0 = Instant::now();
        p.record_deny("agent\0python", t0);
        assert!(p.in_cooldown("agent\0python", t0 + Duration::from_secs(10)));
        assert!(!p.in_cooldown("nyx\0firefox", t0 + Duration::from_secs(10)));
        assert!(!p.in_cooldown("agent\0python", t0 + PROMPT_DENY_COOLDOWN + Duration::from_secs(1)));
        assert!(!p.is_suspended(t0));
    }

    #[test]
    fn prompt_deny_burst_suspends_prompting_then_recovers() {
        let mut p = PromptState::new(None);
        let t0 = Instant::now();
        p.record_deny("a\0x", t0);
        p.record_deny("b\0y", t0 + Duration::from_secs(1));
        assert!(!p.is_suspended(t0 + Duration::from_secs(1)));
        p.record_deny("c\0z", t0 + Duration::from_secs(2));
        assert!(p.is_suspended(t0 + Duration::from_secs(3)));
        assert!(!p.is_suspended(t0 + Duration::from_secs(2) + PROMPT_SUSPEND + Duration::from_secs(1)));
    }

    #[test]
    fn spaced_denies_do_not_suspend() {
        let mut p = PromptState::new(None);
        let t0 = Instant::now();
        p.record_deny("a\0x", t0);
        p.record_deny("b\0y", t0 + PROMPT_DENY_COOLDOWN + Duration::from_secs(1));
        p.record_deny("c\0z", t0 + PROMPT_DENY_COOLDOWN * 2 + Duration::from_secs(2));
        assert!(!p.is_suspended(t0 + PROMPT_DENY_COOLDOWN * 2 + Duration::from_secs(3)));
    }

    #[test]
    fn dropping_pending_approval_cancels_its_prompt() {
        let (tx, rx) = oneshot::channel();
        let flag = Arc::new(AtomicBool::new(false));
        let pending = PendingApproval {
            summary: "s".into(),
            requester_pid: 1,
            requester_proc: ProcId { pid: 1, start_time: 0 },
            cooldown_key: "k".into(),
            created: Instant::now(),
            failed_attempts: 0,
            tx: Some(tx),
            prompt_cancel: Arc::clone(&flag),
        };
        drop(pending);
        assert!(flag.load(Ordering::SeqCst));
        drop(rx);
    }

    #[test]
    fn prompt_description_strips_control_characters() {
        let d = approval_prompt_description("passkey get evil.com\u{1b}[2J", "x");
        assert!(!d.contains('\u{1b}'));
        assert!(d.contains("passkey get evil.com"));
    }
}
