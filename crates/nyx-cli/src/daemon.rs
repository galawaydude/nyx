#![forbid(unsafe_code)]

//! Hardened background Unix-socket daemon (fixes C5, H1, H9 + Medium/Low):
//! - Fail-closed `SO_PEERCRED` peer PID enforcement on every connection
//! - `RunTaint` & `RunUntaint` derive `(pid, start_time)` strictly from `SO_PEERCRED`
//! - Broker audit entries require the unexposed `audit_token` issued by `RunTaint`
//! - Background timer task proactively wipes unlocked keys on idle timeout
//! - Bounded IPC line reading (`<= 256 KiB`)
//! - Enforces `BrokerOnly` role restriction in `ResolveRefs`

use crate::proto::{
    DAEMON_PROTOCOL_VERSION, DaemonRequest, DaemonResponse, FieldHistoryEntry, ItemDetail,
    ItemSummary, ResolvedSecret, VaultSummary,
};
use anyhow::{Context, Result};
use nyx_broker::proc_guard::{TaintTable, proc_exe_name, proc_id_for_pid};
use nyx_core::fold::{SecretRef, VaultView};
use nyx_core::frame::{SignedFrame, VaultId};
use nyx_core::health::audit_items;
use nyx_core::item::{DataOp, FieldValue, ItemId, ItemKind};
use nyx_core::membership::MembershipState;
use nyx_core::totp::TotpConfig;
use nyx_crypto::kdf::PassphraseSealed;
use nyx_crypto::keys::{DeviceIdentity, RecoveryRoot};
use nyx_crypto::mem::LockedSecret;
use nyx_store::activity::{ActivityKind, ActivityLog, ActivityRow};
use nyx_store::device::{DeviceStatePayload, DeviceStore};
use nyx_store::vault_store::VaultStore;
use nyx_sync::remote::{DirObjectStore, sync_with_remote};
use rand_core::{OsRng, RngCore};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{Mutex, Notify};

const MAX_IPC_LINE_BYTES: usize = 256 * 1024;

struct UnlockedSession {
    device_root: LockedSecret<32>,
    identity: DeviceIdentity,
    state: DeviceStatePayload,
    state_gen: u64,
    passphrase_slot: PassphraseSealed,
    last_active: Instant,
}

struct DaemonInner {
    data_dir: PathBuf,
    device_store: DeviceStore,
    session: Option<UnlockedSession>,
    taint: TaintTable,
}

impl DaemonInner {
    fn check_idle_lock(&mut self) {
        if let Some(ref s) = self.session {
            let timeout = Duration::from_secs(s.state.unlock_timeout_secs.max(30));
            if s.last_active.elapsed() > timeout {
                self.session = None;
            }
        }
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
        if let Some(ref s) = self.session {
            if let Ok(log) = ActivityLog::open(self.device_store.device_dir(), &s.device_root) {
                let _ = log.append(&ActivityRow {
                    timestamp_unix: now_unix(),
                    kind,
                    caller_pid,
                    caller_exe: caller_pid.and_then(proc_exe_name),
                    vault,
                    target: target.into(),
                    detail: detail.into(),
                    outcome: outcome.into(),
                    prev_hash: [0u8; 32],
                });
            }
        }
    }

    fn resolve_vault_id(&self, name_or_id: Option<&str>) -> std::result::Result<VaultId, DaemonResponse> {
        let Some(ref s) = self.session else {
            return Err(err_resp("locked", "vault is locked; run `nyx unlock`"));
        };
        match name_or_id {
            None => s
                .state
                .default_vault
                .ok_or_else(|| err_resp("no-vault", "no default vault configured")),
            Some(q) => {
                if let Ok(vid) = VaultId::from_hex(q) {
                    if s.state.vault_names.contains_key(&vid) {
                        return Ok(vid);
                    }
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

    fn load_vault(
        &mut self,
        vid: VaultId,
    ) -> std::result::Result<(VaultStore, MembershipState, VaultView), DaemonResponse> {
        let DaemonInner {
            data_dir,
            device_store,
            session,
            ..
        } = self;
        let Some(s) = session.as_mut() else {
            return Err(err_resp("locked", "vault is locked"));
        };
        let store = VaultStore::open(data_dir, vid).map_err(|e| err_resp("store", &e.to_string()))?;
        let mf = store
            .read_member_frames()
            .map_err(|e| err_resp("store", &e.to_string()))?;
        let empty_pins = BTreeMap::new();
        let pins = s
            .state
            .pinned_recovery_rotations
            .get(&vid)
            .unwrap_or(&empty_pins);
        let membership = MembershipState::resolve_with_pins(Some(vid), &mf, pins)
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
                    .map_err(|e| err_resp("store", &format!("failed persisting recovery pin: {e}")))?;
                s.state = staged_state;
                s.state_gen = new_gen;
            }
        }
        let keys = membership.derive_epoch_keys(s.identity.kem_secret());
        let df = store
            .read_data_frames()
            .map_err(|e| err_resp("store", &e.to_string()))?;
        let view = VaultView::fold(&membership, &df, &keys)
            .map_err(|e| err_resp("core", &e.to_string()))?;
        Ok((store, membership, view))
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
        Ok(())
    }
}

pub fn socket_path(data_dir: &Path) -> PathBuf {
    data_dir.join("daemon.sock")
}

pub async fn run_daemon(data_dir: PathBuf) -> Result<()> {
    nyx_broker::proc_guard::harden_current_process();
    let device_store = DeviceStore::new(&data_dir)?;
    let sock = socket_path(&data_dir);
    if sock.exists() {
        let _ = std::fs::remove_file(&sock);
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
    }));
    let shutdown = Arc::new(Notify::new());

    // Proactive background auto-lock timer task (Medium fix: wipes keys even with zero incoming requests!)
    let timer_state = state.clone();
    let timer_shutdown = shutdown.clone();
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(5));
        loop {
            tokio::select! {
                _ = timer_shutdown.notified() => break,
                _ = interval.tick() => {
                    timer_state.lock().await.check_idle_lock();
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
                    let _ = handle_client(stream, st, sd).await;
                });
            }
        }
    }

    let _ = std::fs::remove_file(&sock);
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
        if let Some(uid) = my_uid {
            if cred.uid() != uid {
                return Ok(());
            }
        }
    }
    let Some(caller_pid) = cred.pid().and_then(|p| u32::try_from(p).ok()) else {
        return Ok(());
    };
    // Capture peer `(pid, start_time)` AND latch sticky taint immediately at accept() so a tainted
    // child cannot connect via a short-lived helper that exits before sending a request (C5(b))!
    let peer_proc = proc_id_for_pid(caller_pid);
    let mut sticky_tainted = {
        let mut inner = state.lock().await;
        if peer_proc.is_none() && inner.taint.has_active_taints() {
            return Ok(());
        }
        inner.taint.is_tainted(caller_pid)
    };

    let (read_half, mut write_half) = stream.into_split();
    let mut reader = BufReader::new(read_half);

    loop {
        // Bounded line read (`MAX_IPC_LINE_BYTES`) prevents unbounded memory DoS.
        let mut buf = Vec::new();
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

        let req: DaemonRequest = match serde_json::from_str(trimmed) {
            Ok(r) => r,
            Err(e) => {
                let resp = err_resp("bad-request", &e.to_string());
                send_resp(&mut write_half, &resp).await?;
                continue;
            }
        };

        let should_stop = matches!(req, DaemonRequest::Stop);
        let resp = dispatch_request(&state, req, caller_pid, peer_proc, &mut sticky_tainted).await;
        send_resp(&mut write_half, &resp).await?;

        // Only stop the daemon if `Stop` actually succeeded (never on `forbidden` from tainted child!).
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

async fn dispatch_request(
    state: &Arc<Mutex<DaemonInner>>,
    req: DaemonRequest,
    caller_pid: u32,
    peer_proc: Option<nyx_broker::proc_guard::ProcId>,
    sticky_tainted: &mut bool,
) -> DaemonResponse {
    let mut inner = state.lock().await;
    inner.check_idle_lock();

    // Enforce process-tree taint: descendants of `nyx run` may ONLY call `Status`,
    // `RunUntaint` (which strictly checks `SO_PEERCRED == root`), or authenticated `RecordBrokerAudit`!
    // Re-verify peer liveness & `(pid, start_time)` to prevent FD-passing / PID-reuse bypasses (C5(b)).
    let peer_changed_or_dead = match peer_proc {
        Some(expected) => proc_id_for_pid(caller_pid) != Some(expected),
        None => true,
    };
    if inner.taint.is_tainted(caller_pid) || (peer_changed_or_dead && inner.taint.has_active_taints()) {
        *sticky_tainted = true;
    }
    let allowed_while_tainted = matches!(
        req,
        DaemonRequest::Status
            | DaemonRequest::RunUntaint { .. }
            | DaemonRequest::RecordBrokerAudit { .. }
    );
    if !allowed_while_tainted && *sticky_tainted {
        return err_resp(
            "forbidden",
            "process is running inside `nyx run` taint boundary and cannot access daemon secrets",
        );
    }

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
            DaemonResponse::Status {
                protocol_version: DAEMON_PROTOCOL_VERSION,
                initialized,
                unlocked,
                device_name,
                device_id,
                vault_count,
            }
        }
        DaemonRequest::Stop => {
            inner.session = None;
            DaemonResponse::Ok {
                message: Some("daemon stopping".into()),
            }
        }
        DaemonRequest::Unlock { passphrase } => {
            match inner.device_store.unlock(passphrase.as_bytes()) {
                Ok((device_root, identity, dev_state, state_gen, passphrase_slot)) => {
                    inner.taint.reset_on_unlock();
                    inner.session = Some(UnlockedSession {
                        device_root,
                        identity,
                        state: dev_state,
                        state_gen,
                        passphrase_slot,
                        last_active: Instant::now(),
                    });
                    inner.log_activity(
                        ActivityKind::Unlock,
                        Some(caller_pid),
                        None,
                        "device",
                        "passphrase unlock",
                        "ok",
                    );
                    DaemonResponse::Ok {
                        message: Some("unlocked".into()),
                    }
                }
                Err(e) => err_resp("unlock-failed", &e.to_string()),
            }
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
            inner.session = None;
            DaemonResponse::Ok {
                message: Some("locked".into()),
            }
        }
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
            } = &mut *inner;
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
            // H1: Enforce role check in daemon before revealing raw secrets!
            let my_id = inner.session.as_ref().unwrap().identity.sign_id();
            if reveal && !membership.role_of(my_id).is_some_and(|r| r.can_read_raw_secrets()) {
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
                "run" => ActivityKind::ResolveRun,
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
                // H1: Enforce role check in daemon before resolving raw secrets!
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
        // C5: Derive (pid, start_time) strictly from SO_PEERCRED — client cannot supply PID 1 or spoof another process!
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
        // C5: Authenticate untaint strictly via SO_PEERCRED matching the exact registering (pid, start_time)!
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
        // Medium fix: Require valid unexposed `audit_token` so tainted children cannot forge audit rows!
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
        DaemonRequest::SyncRemoteDir { vault, remote_dir } => {
            let vid = match inner.resolve_vault_id(vault.as_deref()) {
                Ok(v) => v,
                Err(r) => return r,
            };
            let store = match VaultStore::open(&inner.data_dir, vid) {
                Ok(s) => s,
                Err(e) => return err_resp("store", &e.to_string()),
            };
            let mut remote = match DirObjectStore::open(&remote_dir) {
                Ok(r) => r,
                Err(e) => return err_resp("remote", &e.to_string()),
            };
            let DaemonInner {
                device_store,
                session,
                ..
            } = &mut *inner;
            let Some(s) = session.as_mut() else {
                return err_resp("locked", "vault is locked");
            };
            let canonical_remote = std::fs::canonicalize(&remote_dir)
                .map(|p| p.to_string_lossy().into_owned())
                .unwrap_or_else(|_| remote_dir.clone());
            let anchor_key = (canonical_remote, vid);
            let mut anchor = s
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
            let mut pins = orig_pins.clone();
            match sync_with_remote(
                &store,
                &mut remote,
                &mut anchor,
                &mut pins,
                Some(&s.identity),
            ) {
                Ok(rep) => {
                    let mut staged = s.state.clone();
                    staged.pinned_recovery_rotations.insert(vid, pins);
                    staged.remote_anchors.insert(anchor_key, anchor);
                    let new_gen = match device_store.save_state(
                        s.state_gen,
                        s.passphrase_slot.clone(),
                        &s.device_root,
                        &staged,
                    ) {
                        Ok(g) => g,
                        Err(e) => {
                            return err_resp(
                                "store",
                                &format!("failed persisting remote anchor/pins: {e}"),
                            );
                        }
                    };
                    s.state = staged;
                    s.state_gen = new_gen;
                    DaemonResponse::SyncReport {
                        pushed_members: rep.pushed_members,
                        pulled_members: rep.pulled_members,
                        pushed_data: rep.pushed_data,
                        pulled_data: rep.pulled_data,
                        quarantined_objects: rep.quarantined_objects,
                    }
                }
                Err(e) => {
                    // Even on a partial sync error (e.g. rollback/withholding on step 4), persist any
                    // newly accepted recovery pins discovered during pulled member resolution!
                    if pins != orig_pins {
                        let mut staged = s.state.clone();
                        staged.pinned_recovery_rotations.insert(vid, pins);
                        if let Ok(new_gen) = device_store.save_state(
                            s.state_gen,
                            s.passphrase_slot.clone(),
                            &s.device_root,
                            &staged,
                        ) {
                            s.state = staged;
                            s.state_gen = new_gen;
                        }
                    }
                    err_resp("sync-error", &e.to_string())
                }
            }
        }
    }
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
