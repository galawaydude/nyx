#![forbid(unsafe_code)]

//! `nyx/pair/2` single-offer pairing listener & dialer with TLS 1.3 EKM channel binding,
//! serialized 1-connection-at-a-time gate, 300s TTL, and burn-after-5-failed-confirms.

use crate::limits::{AuthSessionLimiter, BoundedStream, NetLimits, PreAuthLimiter};
use crate::tls::{
    ALPN_PAIR_V2, ClientCertPolicy, ServerCertPolicy, accept_tls_with_alpn, build_client_config,
    build_server_config, connect_tls_with_alpn, pairing_channel_binding,
};
use crate::{NetError, Result};
use nyx_core::frame::{FrameHash, MemberRole, VaultId};
use nyx_crypto::keys::{DeviceIdentity, KeyId, MemberPublicBundle};
use nyx_crypto::spake2::normalize_pairing_code;
use nyx_store::vault_store::VaultStore;
pub use nyx_sync::pairing::PAIRING_TTL;
use nyx_sync::pairing::{PairingOffer, WelcomeBundle, run_approver_with_addrs};
use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, TcpStream, ToSocketAddrs};
use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore};
use zeroize::Zeroizing;

pub const PAIRING_MAX_FAILED_CONFIRMS: u8 = 5;

#[derive(Debug, Clone)]
pub struct PairOutcome {
    pub member: MemberPublicBundle,
    pub device_name: String,
    pub vault_id: VaultId,
    pub role: MemberRole,
    pub updated_pins: BTreeMap<KeyId, FrameHash>,
    pub joiner_sync_addrs: Vec<String>,
    pub peer_ip: Option<IpAddr>,
}

#[derive(Debug)]
struct PairOfferInner {
    code: Zeroizing<String>,
    vault_id: VaultId,
    role: MemberRole,
    sync_listen_addrs: Vec<String>,
    created_at: Instant,
    ttl: Duration,
    failed_confirms: u8,
    burned: bool,
    pins: BTreeMap<KeyId, FrameHash>,
    outcome: Option<PairOutcome>,
}

/// Synchronous pairing offer gate shared with `NyxClientVerifier` and the `nyx/pair/2` listener.
///
/// Uses `std::sync::Mutex` and atomics (never `tokio::sync::Mutex`) so TLS certificate
/// verification can query `is_live()` synchronously without holding locks across `.await`.
#[derive(Debug)]
pub struct PairOfferGate {
    live_flag: AtomicBool,
    inner: Mutex<PairOfferInner>,
    active_conn: Arc<Semaphore>,
    shutdown_notify: Arc<Notify>,
    abort_notify: Arc<Notify>,
}

impl PairOfferGate {
    pub fn new(
        raw_code: &str,
        vault_id: VaultId,
        role: MemberRole,
        initial_pins: BTreeMap<KeyId, FrameHash>,
        ttl: Duration,
    ) -> Result<Arc<Self>> {
        Self::new_with_sync_addrs(raw_code, vault_id, role, initial_pins, Vec::new(), ttl)
    }

    pub fn new_with_sync_addrs(
        raw_code: &str,
        vault_id: VaultId,
        role: MemberRole,
        initial_pins: BTreeMap<KeyId, FrameHash>,
        sync_listen_addrs: Vec<String>,
        ttl: Duration,
    ) -> Result<Arc<Self>> {
        let normalized = normalize_pairing_code(raw_code)?;
        Ok(Arc::new(Self {
            live_flag: AtomicBool::new(true),
            inner: Mutex::new(PairOfferInner {
                code: Zeroizing::new(normalized),
                vault_id,
                role,
                sync_listen_addrs,
                created_at: Instant::now(),
                ttl,
                failed_confirms: 0,
                burned: false,
                pins: initial_pins,
                outcome: None,
            }),
            active_conn: Arc::new(Semaphore::new(1)),
            shutdown_notify: Arc::new(Notify::new()),
            abort_notify: Arc::new(Notify::new()),
        }))
    }

    /// Returns `true` iff the offer has not been burned/cancelled and has not exceeded its TTL.
    pub fn is_live(&self) -> bool {
        if !self.live_flag.load(Ordering::Acquire) {
            return false;
        }
        let Ok(mut inner) = self.inner.lock() else {
            return false;
        };
        if inner.burned || inner.created_at.elapsed() >= inner.ttl {
            inner.burned = true;
            self.live_flag.store(false, Ordering::Release);
            return false;
        }
        true
    }

    pub fn vault_id(&self) -> VaultId {
        self.inner
            .lock()
            .map(|g| g.vault_id)
            .unwrap_or(VaultId::GENESIS_SENTINEL)
    }

    pub fn role(&self) -> MemberRole {
        self.inner
            .lock()
            .map(|g| g.role)
            .unwrap_or(MemberRole::Reader)
    }

    pub fn failed_confirms(&self) -> u8 {
        self.inner.lock().map(|g| g.failed_confirms).unwrap_or(0)
    }

    pub fn deadline(&self) -> tokio::time::Instant {
        let (created_at, ttl) = self
            .inner
            .lock()
            .map(|g| (g.created_at, g.ttl))
            .unwrap_or_else(|_| (Instant::now(), Duration::ZERO));
        tokio::time::Instant::from_std(created_at + ttl)
    }

    fn code_copy(&self) -> Zeroizing<String> {
        self.inner
            .lock()
            .map(|g| g.code.clone())
            .unwrap_or_else(|_| Zeroizing::new(String::new()))
    }

    fn snapshot_pins(&self) -> BTreeMap<KeyId, FrameHash> {
        self.inner
            .lock()
            .map(|g| g.pins.clone())
            .unwrap_or_default()
    }

    fn snapshot_sync_addrs(&self) -> Vec<String> {
        self.inner
            .lock()
            .map(|g| g.sync_listen_addrs.clone())
            .unwrap_or_default()
    }

    fn store_pins(&self, pins: BTreeMap<KeyId, FrameHash>) {
        if let Ok(mut g) = self.inner.lock() {
            g.pins = pins;
        }
    }

    pub fn try_acquire_conn(&self) -> Option<OwnedSemaphorePermit> {
        self.active_conn.clone().try_acquire_owned().ok()
    }

    /// Record one failed pairing attempt; burns the offer after 5 failures.
    pub fn record_failure(&self) -> bool {
        let burned_now = if let Ok(mut g) = self.inner.lock() {
            g.failed_confirms = g.failed_confirms.saturating_add(1);
            if g.failed_confirms >= PAIRING_MAX_FAILED_CONFIRMS {
                g.burned = true;
                self.live_flag.store(false, Ordering::Release);
                true
            } else {
                false
            }
        } else {
            true
        };
        if burned_now {
            self.shutdown_notify.notify_waiters();
        }
        burned_now
    }

    /// Record pairing completion and burn the offer so it cannot be reused.
    pub fn record_success(&self, outcome: PairOutcome) {
        if let Ok(mut g) = self.inner.lock() {
            g.pins = outcome.updated_pins.clone();
            g.outcome = Some(outcome);
            g.burned = true;
        }
        self.live_flag.store(false, Ordering::Release);
        self.shutdown_notify.notify_waiters();
    }

    pub fn cancel(&self) {
        if let Ok(mut g) = self.inner.lock() {
            g.burned = true;
        }
        self.live_flag.store(false, Ordering::Release);
        self.abort_notify.notify_waiters();
        self.shutdown_notify.notify_waiters();
    }

    fn expire(&self) {
        if let Ok(mut g) = self.inner.lock() {
            g.burned = true;
        }
        self.live_flag.store(false, Ordering::Release);
        self.abort_notify.notify_waiters();
        self.shutdown_notify.notify_waiters();
    }

    pub fn take_outcome(&self) -> Option<PairOutcome> {
        self.inner.lock().ok().and_then(|mut g| g.outcome.take())
    }
}

/// Slot ensuring at most one live pairing offer is active at a time.
#[derive(Debug, Default)]
pub struct PairOfferSlot {
    active: Mutex<Option<Arc<PairOfferGate>>>,
}

impl PairOfferSlot {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn reserve(
        &self,
        raw_code: &str,
        vault_id: VaultId,
        role: MemberRole,
        initial_pins: BTreeMap<KeyId, FrameHash>,
        ttl: Duration,
    ) -> Result<Arc<PairOfferGate>> {
        self.reserve_with_sync_addrs(raw_code, vault_id, role, initial_pins, Vec::new(), ttl)
    }

    pub fn reserve_with_sync_addrs(
        &self,
        raw_code: &str,
        vault_id: VaultId,
        role: MemberRole,
        initial_pins: BTreeMap<KeyId, FrameHash>,
        sync_listen_addrs: Vec<String>,
        ttl: Duration,
    ) -> Result<Arc<PairOfferGate>> {
        let mut slot = self
            .active
            .lock()
            .map_err(|_| NetError::InvalidState("pair offer slot poisoned".into()))?;
        if let Some(existing) = slot.as_ref()
            && existing.is_live()
        {
            return Err(NetError::Busy(
                "a pairing offer is already active on this daemon".into(),
            ));
        }
        let gate = PairOfferGate::new_with_sync_addrs(
            raw_code,
            vault_id,
            role,
            initial_pins,
            sync_listen_addrs,
            ttl,
        )?;
        *slot = Some(gate.clone());
        Ok(gate)
    }

    pub fn cancel_active(&self) -> bool {
        if let Ok(slot) = self.active.lock()
            && let Some(gate) = slot.as_ref()
            && gate.is_live()
        {
            gate.cancel();
            return true;
        }
        false
    }

    pub fn active_gate(&self) -> Option<Arc<PairOfferGate>> {
        self.active
            .lock()
            .ok()
            .and_then(|s| s.as_ref().filter(|g| g.is_live()).cloned())
    }
}

/// Handle to a running `nyx/pair/2` listener.
pub struct PairListenerHandle {
    local_addr: SocketAddr,
    gate: Arc<PairOfferGate>,
    task: tokio::task::JoinHandle<()>,
}

impl PairListenerHandle {
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub fn gate(&self) -> &Arc<PairOfferGate> {
        &self.gate
    }

    pub fn cancel(&self) {
        self.gate.cancel();
    }

    /// Wait for the pairing listener to finish (success, cancellation, expiry, or burn).
    pub async fn wait(self) -> Result<PairOutcome> {
        drop(self.task.await);
        self.gate.take_outcome().ok_or(NetError::PairingBurned)
    }
}

/// Bind and start a `nyx/pair/2` listener for a single live offer.
#[allow(clippy::too_many_arguments)]
pub async fn start_pair_listener(
    bind_addr: SocketAddr,
    identity: Arc<DeviceIdentity>,
    store: Arc<VaultStore>,
    initial_pins: BTreeMap<KeyId, FrameHash>,
    raw_code: &str,
    role: MemberRole,
    limits: NetLimits,
    ttl: Duration,
) -> Result<PairListenerHandle> {
    let gate = PairOfferGate::new(raw_code, store.vault_id(), role, initial_pins, ttl)?;
    let listener = TcpListener::bind(bind_addr).await?;
    serve_pair_listener(listener, identity, store, gate, limits)
}

/// Serve a `nyx/pair/2` listener on an already-bound `TcpListener` using `gate`.
pub fn serve_pair_listener(
    listener: TcpListener,
    identity: Arc<DeviceIdentity>,
    store: Arc<VaultStore>,
    gate: Arc<PairOfferGate>,
    limits: NetLimits,
) -> Result<PairListenerHandle> {
    let local_addr = listener.local_addr()?;
    let server_cfg = build_server_config(
        identity.clone(),
        ClientCertPolicy::PairLiveOffer(gate.clone()),
        ALPN_PAIR_V2,
    )?;
    let pre_limiter = PreAuthLimiter::new(limits.clone());
    let auth_limiter = AuthSessionLimiter::new(&limits);

    let gate_clone = gate.clone();
    let task = tokio::spawn(async move {
        let deadline = gate_clone.deadline();
        let mut active_task: Option<tokio::task::JoinHandle<()>> = None;

        loop {
            if !gate_clone.is_live() {
                break;
            }
            tokio::select! {
                _ = gate_clone.shutdown_notify.notified() => {
                    break;
                }
                _ = tokio::time::sleep_until(deadline) => {
                    gate_clone.expire();
                    break;
                }
                res = listener.accept() => {
                    let (tcp, peer_addr) = match res {
                        Ok(pair) => pair,
                        Err(_) => break,
                    };
                    let Some(hs_guard) = pre_limiter.try_acquire(peer_addr.ip()) else {
                        drop(tcp);
                        continue;
                    };
                    let Some(conn_permit) = gate_clone.try_acquire_conn() else {
                        drop(hs_guard);
                        drop(tcp);
                        continue;
                    };
                    if !gate_clone.is_live() {
                        drop(conn_permit);
                        drop(hs_guard);
                        drop(tcp);
                        break;
                    }

                    let id = identity.clone();
                    let st = store.clone();
                    let g = gate_clone.clone();
                    let cfg = server_cfg.clone();
                    let al = auth_limiter.clone();
                    let lim = limits.clone();

                    active_task = Some(tokio::spawn(async move {
                        let abort_notify = g.abort_notify.clone();
                        tokio::select! {
                            _ = abort_notify.notified() => {}
                            _ = handle_pair_conn(tcp, id, st, g, cfg, al, lim, hs_guard, conn_permit) => {}
                        }
                    }));
                }
            }
        }

        if let Some(t) = active_task {
            drop(t.await);
        }
    });

    Ok(PairListenerHandle {
        local_addr,
        gate,
        task,
    })
}

#[allow(clippy::too_many_arguments)]
async fn handle_pair_conn(
    tcp: TcpStream,
    identity: Arc<DeviceIdentity>,
    store: Arc<VaultStore>,
    gate: Arc<PairOfferGate>,
    server_cfg: Arc<rustls::ServerConfig>,
    auth_limiter: AuthSessionLimiter,
    limits: NetLimits,
    hs_guard: crate::limits::HandshakeGuard,
    conn_permit: OwnedSemaphorePermit,
) {
    let peer_ip = tcp.peer_addr().ok().map(|sa| sa.ip().to_canonical());
    let hs = tokio::time::timeout(
        limits.handshake_timeout,
        accept_tls_with_alpn(tcp, server_cfg, ALPN_PAIR_V2),
    )
    .await;
    drop(hs_guard);

    let (mut tls, peer_net_id) = match hs {
        Ok(Ok(pair)) => pair,
        Ok(Err(_)) | Err(_) => {
            drop(conn_permit);
            return;
        }
    };

    if !gate.is_live() {
        drop(conn_permit);
        drop(tls.shutdown().await);
        return;
    }

    let Some(_auth_guard) = auth_limiter.try_acquire(peer_net_id) else {
        drop(conn_permit);
        drop(tls.shutdown().await);
        return;
    };

    let binding = match pairing_channel_binding(tls.get_ref().1, peer_net_id, identity.net_id()) {
        Ok(b) => b,
        Err(_) => {
            drop(conn_permit);
            drop(tls.shutdown().await);
            return;
        }
    };

    let mut bounded = BoundedStream::new(tls, limits.idle_read_timeout, limits.session_wall_timeout);
    let wall_deadline = bounded.wall_deadline();
    let code = gate.code_copy();
    let role = gate.role();
    let mut pins = gate.snapshot_pins();
    let approver_sync_addrs = gate.snapshot_sync_addrs();

    let res = tokio::time::timeout_at(
        wall_deadline,
        run_approver_with_addrs(
            &mut bounded,
            peer_net_id,
            &code,
            &identity,
            &store,
            &mut pins,
            role,
            &binding,
            &approver_sync_addrs,
        ),
    )
    .await;

    match res {
        Ok(Ok((member, device_name, joiner_sync_addrs))) => {
            gate.record_success(PairOutcome {
                member,
                device_name,
                vault_id: store.vault_id(),
                role,
                updated_pins: pins,
                joiner_sync_addrs,
                peer_ip,
            });
        }
        Ok(Err(_)) | Err(_) => {
            gate.store_pins(pins);
            gate.record_failure();
        }
    }

    // Release permit and update gate BEFORE shutting down the stream so sequential callers
    // observing connection close immediately see the updated burn/permit state.
    drop(conn_permit);
    drop(bounded.shutdown().await);
}

/// Dial an approver over `nyx/pair/2`, compute TLS 1.3 EKM channel binding, and run `run_joiner_verified`.
pub async fn dial_and_pair<A: ToSocketAddrs>(
    addr: A,
    identity: Arc<DeviceIdentity>,
    device_name: String,
    raw_code: &str,
    expected_server_fp: Option<KeyId>,
    pinned_recovery_rotations: BTreeMap<KeyId, FrameHash>,
    limits: &NetLimits,
) -> Result<(WelcomeBundle, KeyId, BTreeMap<KeyId, FrameHash>)> {
    dial_and_pair_with_addrs(
        addr,
        identity,
        device_name,
        &[],
        raw_code,
        expected_server_fp,
        pinned_recovery_rotations,
        limits,
    )
    .await
}

/// Dial an approver over `nyx/pair/2`, advertising the joiner's sync listen addresses inside the
/// authenticated pairing channel.
#[allow(clippy::too_many_arguments)]
pub async fn dial_and_pair_with_addrs<A: ToSocketAddrs>(
    addr: A,
    identity: Arc<DeviceIdentity>,
    device_name: String,
    joiner_sync_addrs: &[String],
    raw_code: &str,
    expected_server_fp: Option<KeyId>,
    mut pinned_recovery_rotations: BTreeMap<KeyId, FrameHash>,
    limits: &NetLimits,
) -> Result<(WelcomeBundle, KeyId, BTreeMap<KeyId, FrameHash>)> {
    let mut offer = PairingOffer::from_code(raw_code)?;
    let policy = match expected_server_fp {
        Some(fp) => ServerCertPolicy::PairPinned(fp),
        None => ServerCertPolicy::PairAny,
    };
    let client_cfg = build_client_config(identity.clone(), policy, ALPN_PAIR_V2)?;

    let (tls, server_net_id) = tokio::time::timeout(limits.handshake_timeout, async {
        let tcp = TcpStream::connect(addr).await?;
        connect_tls_with_alpn(tcp, client_cfg, ALPN_PAIR_V2).await
    })
    .await
    .map_err(|_| NetError::Timeout("pairing TLS handshake timed out".into()))??;

    let binding = pairing_channel_binding(tls.get_ref().1, identity.net_id(), server_net_id)?;
    let mut bounded = BoundedStream::new(tls, limits.idle_read_timeout, limits.session_wall_timeout);
    let wall_deadline = bounded.wall_deadline();

    let welcome = tokio::time::timeout_at(
        wall_deadline,
        offer.run_joiner_verified_with_addrs(
            &mut bounded,
            &identity,
            device_name,
            joiner_sync_addrs,
            &mut pinned_recovery_rotations,
            &binding,
            server_net_id,
        ),
    )
    .await
    .map_err(|_| NetError::Timeout("pairing session exceeded wall-clock limit".into()))??;

    drop(bounded.shutdown().await);
    Ok((welcome, server_net_id, pinned_recovery_rotations))
}

#[cfg(test)]
mod tests {
    use super::*;
    use nyx_core::frame::SignedFrame;
    use nyx_crypto::keys::RecoveryRoot;
    use nyx_crypto::spake2::generate_pairing_code;

    #[tokio::test]
    async fn pair_listener_burns_after_5_failed_confirms_and_succeeds_when_valid() {
        let rec = RecoveryRoot::generate();
        let alice = Arc::new(DeviceIdentity::generate());
        let (create, vid, _k0) =
            SignedFrame::create_vault(&alice, &rec, "pair-vault".into(), "alice".into()).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(VaultStore::open(dir.path(), vid).unwrap());
        store.append_member_frame(&create).unwrap();

        let code = generate_pairing_code();
        let wrong_code = generate_pairing_code();

        // Test burn after 5 failures
        {
            let handle = start_pair_listener(
                "127.0.0.1:0".parse().unwrap(),
                alice.clone(),
                store.clone(),
                BTreeMap::new(),
                &code,
                MemberRole::Editor,
                NetLimits::default(),
                PAIRING_TTL,
            )
            .await
            .unwrap();
            let addr = handle.local_addr();
            let bob = Arc::new(DeviceIdentity::generate());

            for _ in 0..5 {
                let res = dial_and_pair(
                    addr,
                    bob.clone(),
                    "bob".into(),
                    &wrong_code,
                    Some(alice.net_id()),
                    BTreeMap::new(),
                    &NetLimits::default(),
                )
                .await;
                assert!(res.is_err());
            }

            // Offer must now be burned; 6th attempt with real code must fail.
            let res6 = dial_and_pair(
                addr,
                bob.clone(),
                "bob".into(),
                &code,
                Some(alice.net_id()),
                BTreeMap::new(),
                &NetLimits::default(),
            )
            .await;
            assert!(res6.is_err());
            assert!(matches!(handle.wait().await, Err(NetError::PairingBurned)));
        }

        // Test valid pairing roundtrip
        {
            let handle = start_pair_listener(
                "127.0.0.1:0".parse().unwrap(),
                alice.clone(),
                store.clone(),
                BTreeMap::new(),
                &code,
                MemberRole::Editor,
                NetLimits::default(),
                PAIRING_TTL,
            )
            .await
            .unwrap();
            let addr = handle.local_addr();
            let bob = Arc::new(DeviceIdentity::generate());

            let (welcome, server_id, _pins) = dial_and_pair(
                addr,
                bob.clone(),
                "bob".into(),
                &code,
                Some(alice.net_id()),
                BTreeMap::new(),
                &NetLimits::default(),
            )
            .await
            .unwrap();
            assert_eq!(server_id, alice.net_id());
            assert_eq!(welcome.vault_id, vid);

            let outcome = handle.wait().await.unwrap();
            assert_eq!(outcome.member.net_key, bob.net_id());
            assert_eq!(outcome.device_name, "bob");
        }
    }
}
