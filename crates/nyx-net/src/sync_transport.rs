#![forbid(unsafe_code)]

//! `nyx/sync/2` listener & dialer with dynamic `SyncAllowSet`, 16-byte `VaultId` wire gate,
//! and indistinguishable rejection for unknown vaults and non-members.

use crate::limits::{AuthSessionLimiter, BoundedStream, NetLimits, PreAuthLimiter};
use crate::send_transport::{SendPickupProvider, SendServerGuard, handle_send_stream};
use crate::tls::{
    ALPN_SEND_V1, ALPN_SYNC_V2, ClientCertPolicy, ServerCertPolicy, accept_tls_multi,
    build_client_config, build_server_config, connect_tls_with_alpn,
};
use crate::{NetError, Result};
use nyx_core::frame::{FrameHash, VaultId};
use nyx_core::membership::MembershipState;
use nyx_crypto::keys::{DeviceIdentity, KeyId};
use nyx_store::vault_store::VaultStore;
use nyx_sync::protocol::{SyncStats, run_sync_session};
use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, RwLock};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, ToSocketAddrs};
use tokio::sync::Notify;

/// Thread-safe dynamic set of authorized peer `net_key`s (`KeyId`) across all local vaults.
///
/// The internal `std::sync::RwLock` is never held across `.await` points.
#[derive(Debug, Clone, Default)]
pub struct SyncAllowSet {
    inner: Arc<RwLock<BTreeSet<KeyId>>>,
}

impl SyncAllowSet {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn from_keys(keys: impl IntoIterator<Item = KeyId>) -> Self {
        Self {
            inner: Arc::new(RwLock::new(keys.into_iter().collect())),
        }
    }

    pub fn replace(&self, keys: BTreeSet<KeyId>) {
        if let Ok(mut guard) = self.inner.write() {
            *guard = keys;
        }
    }

    pub fn insert(&self, key: KeyId) {
        if let Ok(mut guard) = self.inner.write() {
            guard.insert(key);
        }
    }

    pub fn remove(&self, key: &KeyId) {
        if let Ok(mut guard) = self.inner.write() {
            guard.remove(key);
        }
    }

    pub fn clear(&self) {
        if let Ok(mut guard) = self.inner.write() {
            guard.clear();
        }
    }

    pub fn contains(&self, key: &KeyId) -> bool {
        self.inner
            .read()
            .map(|guard| guard.contains(key))
            .unwrap_or(false)
    }

    pub fn snapshot(&self) -> BTreeSet<KeyId> {
        self.inner
            .read()
            .map(|guard| guard.clone())
            .unwrap_or_default()
    }

    pub fn as_arc(&self) -> Arc<RwLock<BTreeSet<KeyId>>> {
        self.inner.clone()
    }
}

/// Collect the `net_key` of every active member across all provided resolved vault memberships.
pub fn collect_allow_set<'a>(
    memberships: impl IntoIterator<Item = &'a MembershipState>,
) -> BTreeSet<KeyId> {
    let mut allowed = BTreeSet::new();
    for m in memberships {
        for rec in m.active_members.values() {
            allowed.insert(rec.bundle.net_key);
        }
    }
    allowed
}

/// Opened vault handle + current recovery rotation pins passed to `nyx/sync/2` sessions.
pub struct SyncVaultContext {
    pub store: VaultStore,
    pub pinned_recovery_rotations: BTreeMap<KeyId, FrameHash>,
}

/// Storage & post-sync callback interface used by the `nyx/sync/2` server.
pub trait SyncVaultProvider: Send + Sync + 'static {
    fn open_vault(&self, vault_id: VaultId) -> Result<Option<SyncVaultContext>>;

    fn on_sync_complete(
        &self,
        vault_id: VaultId,
        peer_net_id: KeyId,
        updated_pins: BTreeMap<KeyId, FrameHash>,
        stats: &SyncStats,
    ) -> Result<()>;
}

/// Straightforward filesystem-backed `SyncVaultProvider` that automatically keeps `SyncAllowSet`
/// synchronized after every registration and sync completion.
pub struct SimpleVaultProvider {
    root_dir: PathBuf,
    pins: Mutex<BTreeMap<VaultId, BTreeMap<KeyId, FrameHash>>>,
    allow_set: SyncAllowSet,
}

impl SimpleVaultProvider {
    pub fn new(root_dir: impl Into<PathBuf>) -> Self {
        Self {
            root_dir: root_dir.into(),
            pins: Mutex::new(BTreeMap::new()),
            allow_set: SyncAllowSet::new(),
        }
    }

    pub fn allow_set(&self) -> &SyncAllowSet {
        &self.allow_set
    }

    pub fn register_vault(
        &self,
        vault_id: VaultId,
        pins: BTreeMap<KeyId, FrameHash>,
    ) -> Result<()> {
        {
            let mut guard = self
                .pins
                .lock()
                .map_err(|_| NetError::InvalidState("vault provider lock poisoned".into()))?;
            guard.insert(vault_id, pins);
        }
        self.rebuild_allow_set()
    }

    pub fn unregister_vault(&self, vault_id: VaultId) -> Result<()> {
        {
            let mut guard = self
                .pins
                .lock()
                .map_err(|_| NetError::InvalidState("vault provider lock poisoned".into()))?;
            guard.remove(&vault_id);
        }
        self.rebuild_allow_set()
    }

    pub fn pins_for(&self, vault_id: VaultId) -> Option<BTreeMap<KeyId, FrameHash>> {
        self.pins.lock().ok().and_then(|g| g.get(&vault_id).cloned())
    }

    pub fn rebuild_allow_set(&self) -> Result<()> {
        let snapshot: Vec<(VaultId, BTreeMap<KeyId, FrameHash>)> = {
            let guard = self
                .pins
                .lock()
                .map_err(|_| NetError::InvalidState("vault provider lock poisoned".into()))?;
            guard.iter().map(|(v, p)| (*v, p.clone())).collect()
        };
        let mut allowed = BTreeSet::new();
        for (vid, pins) in snapshot {
            let store = VaultStore::open(&self.root_dir, vid)?;
            let frames = store.read_member_frames()?;
            if let Ok(membership) = MembershipState::resolve_with_pins(Some(vid), &frames, &pins) {
                for rec in membership.active_members.values() {
                    allowed.insert(rec.bundle.net_key);
                }
            }
        }
        self.allow_set.replace(allowed);
        Ok(())
    }
}

impl SyncVaultProvider for SimpleVaultProvider {
    fn open_vault(&self, vault_id: VaultId) -> Result<Option<SyncVaultContext>> {
        let pins = {
            let guard = self
                .pins
                .lock()
                .map_err(|_| NetError::InvalidState("vault provider lock poisoned".into()))?;
            match guard.get(&vault_id) {
                Some(p) => p.clone(),
                None => return Ok(None),
            }
        };
        let store = VaultStore::open(&self.root_dir, vault_id)?;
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
    ) -> Result<()> {
        {
            let mut guard = self
                .pins
                .lock()
                .map_err(|_| NetError::InvalidState("vault provider lock poisoned".into()))?;
            if let Some(entry) = guard.get_mut(&vault_id) {
                *entry = updated_pins;
            }
        }
        self.rebuild_allow_set()
    }
}

/// Handle to a running `nyx/sync/2` listener.
pub struct SyncServerHandle {
    local_addr: SocketAddr,
    allow_set: SyncAllowSet,
    shutdown: Arc<Notify>,
    task: tokio::task::JoinHandle<()>,
}

impl SyncServerHandle {
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub fn allow_set(&self) -> &SyncAllowSet {
        &self.allow_set
    }

    pub fn shutdown(&self) {
        self.shutdown.notify_waiters();
    }

    pub async fn join(self) {
        drop(self.task.await);
    }
}

/// Bind and start the `nyx/sync/2` listener on `bind_addr`.
pub async fn start_sync_listener<P: SyncVaultProvider>(
    bind_addr: SocketAddr,
    identity: Arc<DeviceIdentity>,
    allow_set: SyncAllowSet,
    provider: Arc<P>,
    limits: NetLimits,
) -> Result<SyncServerHandle> {
    let listener = TcpListener::bind(bind_addr).await?;
    serve_sync_listener(listener, identity, allow_set, provider, limits)
}

/// Bind and start a multiplexed `nyx/sync/2` + optional `nyx/send/1` listener on `bind_addr`.
pub async fn start_sync_and_send_listener<P: SyncVaultProvider, S: SendPickupProvider>(
    bind_addr: SocketAddr,
    identity: Arc<DeviceIdentity>,
    allow_set: SyncAllowSet,
    provider: Arc<P>,
    send_provider: Option<Arc<S>>,
    limits: NetLimits,
) -> Result<SyncServerHandle> {
    let listener = TcpListener::bind(bind_addr).await?;
    serve_sync_and_send_listener(listener, identity, allow_set, provider, send_provider, limits)
}

struct NoopSendProvider;

impl SendPickupProvider for NoopSendProvider {
    fn pickup_share(&self, _share_id: &str, _access_secret: &[u8; 32]) -> Option<nyx_send::SealedBundle> {
        None
    }
}

/// Serve `nyx/sync/2` connections on an already-bound `TcpListener`.
pub fn serve_sync_listener<P: SyncVaultProvider>(
    listener: TcpListener,
    identity: Arc<DeviceIdentity>,
    allow_set: SyncAllowSet,
    provider: Arc<P>,
    limits: NetLimits,
) -> Result<SyncServerHandle> {
    serve_sync_and_send_listener::<P, NoopSendProvider>(
        listener,
        identity,
        allow_set,
        provider,
        None,
        limits,
    )
}

/// Serve `nyx/sync/2` (and optionally `nyx/send/1`) connections on an already-bound `TcpListener`.
pub fn serve_sync_and_send_listener<P: SyncVaultProvider, S: SendPickupProvider>(
    listener: TcpListener,
    identity: Arc<DeviceIdentity>,
    allow_set: SyncAllowSet,
    provider: Arc<P>,
    send_provider: Option<Arc<S>>,
    limits: NetLimits,
) -> Result<SyncServerHandle> {
    let local_addr = listener.local_addr()?;
    let sync_server_cfg = build_server_config(
        identity.clone(),
        ClientCertPolicy::SyncAllowSet(allow_set.as_arc()),
        ALPN_SYNC_V2,
    )?;
    let send_server_cfg = if send_provider.is_some() {
        Some(build_server_config(
            identity,
            ClientCertPolicy::SendAny,
            ALPN_SEND_V1,
        )?)
    } else {
        None
    };
    let send_guard = Arc::new(SendServerGuard::new());
    let pre_limiter = PreAuthLimiter::new(limits.clone());
    let auth_limiter = AuthSessionLimiter::new(&limits);
    let shutdown = Arc::new(Notify::new());
    let shutdown_clone = shutdown.clone();
    let allow_ret = allow_set.clone();

    let task = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = shutdown_clone.notified() => {
                    break;
                }
                accept_res = listener.accept() => {
                    let (tcp, peer_addr) = match accept_res {
                        Ok(pair) => pair,
                        Err(_) => break,
                    };
                    let Some(hs_guard) = pre_limiter.try_acquire(peer_addr.ip()) else {
                        drop(tcp);
                        continue;
                    };

                    let sync_cfg = sync_server_cfg.clone();
                    let send_cfg = send_server_cfg.clone();
                    let prov = provider.clone();
                    let s_prov = send_provider.clone();
                    let s_guard = send_guard.clone();
                    let al = auth_limiter.clone();
                    let lim = limits.clone();

                    tokio::spawn(async move {
                        drop(
                            handle_sync_or_send_conn(
                                tcp,
                                peer_addr.ip(),
                                sync_cfg,
                                send_cfg,
                                prov,
                                s_prov,
                                s_guard,
                                al,
                                lim,
                                hs_guard,
                            )
                            .await,
                        );
                    });
                }
            }
        }
    });

    Ok(SyncServerHandle {
        local_addr,
        allow_set: allow_ret,
        shutdown,
        task,
    })
}

#[allow(clippy::too_many_arguments)]
async fn handle_sync_or_send_conn<P: SyncVaultProvider, S: SendPickupProvider>(
    tcp: TcpStream,
    peer_ip: std::net::IpAddr,
    sync_server_cfg: Arc<rustls::ServerConfig>,
    send_server_cfg: Option<Arc<rustls::ServerConfig>>,
    provider: Arc<P>,
    send_provider: Option<Arc<S>>,
    send_guard: Arc<SendServerGuard>,
    auth_limiter: AuthSessionLimiter,
    limits: NetLimits,
    hs_guard: crate::limits::HandshakeGuard,
) -> Result<()> {
    let mut configs: Vec<(&[u8], Arc<rustls::ServerConfig>)> =
        vec![(ALPN_SYNC_V2, sync_server_cfg)];
    if let Some(scfg) = send_server_cfg {
        configs.push((ALPN_SEND_V1, scfg));
    }
    let hs = tokio::time::timeout(
        limits.handshake_timeout,
        accept_tls_multi(tcp, &configs),
    )
    .await;
    drop(hs_guard);

    let (mut tls, peer_net_id, chosen_alpn) = match hs {
        Ok(Ok(tuple)) => tuple,
        Ok(Err(e)) => return Err(e),
        Err(_) => return Err(NetError::Timeout("TLS handshake timed out".into())),
    };

    if chosen_alpn.as_slice() == ALPN_SEND_V1 {
        let Some(sp) = send_provider else {
            drop(tls.shutdown().await);
            return Err(NetError::Rejected("send not enabled".into()));
        };
        let mut bounded =
            BoundedStream::new(tls, limits.idle_read_timeout, limits.session_wall_timeout);
        let wall_deadline = bounded.wall_deadline();
        return tokio::time::timeout_at(
            wall_deadline,
            handle_send_stream(&mut bounded, peer_ip, sp.as_ref(), send_guard.as_ref()),
        )
        .await
        .map_err(|_| NetError::Timeout("send session exceeded wall-clock timeout".into()))?;
    }

    let Some(_auth_guard) = auth_limiter.try_acquire(peer_net_id) else {
        drop(tls.shutdown().await);
        return Err(NetError::Busy("too many authenticated sync sessions".into()));
    };

    let mut bounded =
        BoundedStream::new(tls, limits.idle_read_timeout, limits.session_wall_timeout);
    let wall_deadline = bounded.wall_deadline();

    tokio::time::timeout_at(wall_deadline, async {
        let mut vid_bytes = [0u8; 16];
        bounded.read_exact(&mut vid_bytes).await?;
        let vault_id = VaultId(vid_bytes);

        let Some(mut ctx) = provider.open_vault(vault_id)? else {
            // Indistinguishable rejection: zero application bytes sent, immediate close_notify.
            drop(bounded.shutdown().await);
            return Err(NetError::Rejected("sync rejected".into()));
        };

        let local_members = ctx.store.read_member_frames()?;
        let local_membership = MembershipState::resolve_with_pins(
            Some(vault_id),
            &local_members,
            &ctx.pinned_recovery_rotations,
        )?;
        if !local_membership.is_active_net_peer(peer_net_id) {
            // Indistinguishable rejection: identical zero-app-bytes close_notify.
            drop(bounded.shutdown().await);
            return Err(NetError::Rejected("sync rejected".into()));
        }

        let stats = run_sync_session(
            &mut bounded,
            peer_net_id,
            &ctx.store,
            &mut ctx.pinned_recovery_rotations,
            false,
        )
        .await?;

        provider.on_sync_complete(vault_id, peer_net_id, ctx.pinned_recovery_rotations, &stats)?;
        drop(bounded.shutdown().await);
        Ok(())
    })
    .await
    .map_err(|_| NetError::Timeout("sync session exceeded wall-clock limit".into()))?
}

/// Dial a peer over `nyx/sync/2`, transmit the 16-byte `VaultId`, and execute `run_sync_session`.
pub async fn dial_and_sync<A: ToSocketAddrs>(
    addr: A,
    identity: Arc<DeviceIdentity>,
    policy: ServerCertPolicy,
    store: &VaultStore,
    pinned_recovery_rotations: &mut BTreeMap<KeyId, FrameHash>,
    limits: &NetLimits,
) -> Result<(KeyId, SyncStats)> {
    let client_cfg = build_client_config(identity, policy, ALPN_SYNC_V2)?;
    let (tls, peer_net_id) = tokio::time::timeout(limits.handshake_timeout, async {
        let tcp = TcpStream::connect(addr).await?;
        connect_tls_with_alpn(tcp, client_cfg, ALPN_SYNC_V2).await
    })
    .await
    .map_err(|_| NetError::Timeout("sync TLS handshake timed out".into()))??;

    let mut bounded =
        BoundedStream::new(tls, limits.idle_read_timeout, limits.session_wall_timeout);
    let wall_deadline = bounded.wall_deadline();

    let stats = tokio::time::timeout_at(wall_deadline, async {
        bounded.write_all(&store.vault_id().0).await?;
        bounded.flush().await?;
        let stats = run_sync_session(
            &mut bounded,
            peer_net_id,
            store,
            pinned_recovery_rotations,
            true,
        )
        .await?;
        drop(bounded.shutdown().await);
        Ok::<_, NetError>(stats)
    })
    .await
    .map_err(|_| NetError::Timeout("sync session exceeded wall-clock limit".into()))??;

    Ok((peer_net_id, stats))
}

#[cfg(test)]
mod tests {
    use super::*;
    use nyx_core::frame::{FrameBody, MemberOp, MemberRole, SignedFrame, sign_join_consent, wrap_aad};
    use nyx_core::item::{DataOp, FieldValue, ItemId, ItemKind};
    use nyx_core::membership::MembershipState;
    use nyx_crypto::kem::hybrid_seal;
    use nyx_crypto::keys::RecoveryRoot;

    #[tokio::test]
    async fn sync_transport_roundtrip_and_rejects_unknown_vault() {
        let rec = RecoveryRoot::generate();
        let alice = Arc::new(DeviceIdentity::generate());
        let bob = Arc::new(DeviceIdentity::generate());
        let (create, vid, k0) =
            SignedFrame::create_vault(&alice, &rec, "vault".into(), "alice".into()).unwrap();
        let m0 =
            MembershipState::resolve_for_vault(Some(vid), std::slice::from_ref(&create)).unwrap();
        let consent = sign_join_consent(&bob, vid, MemberRole::Editor);
        let rewrap = (
            m0.current_epoch_id,
            hybrid_seal(
                bob.kem_secret().public(),
                &wrap_aad(m0.current_epoch_id),
                &*k0,
            )
            .unwrap(),
        );
        let add_bob = SignedFrame::sign_device(
            &alice,
            vid,
            2,
            vec![create.hash()],
            FrameBody::Member(MemberOp::Add {
                member: bob.public_bundle(),
                role: MemberRole::Editor,
                device_name: "bob".into(),
                join_consent: consent,
                rewrap: Some(rewrap),
            }),
        )
        .unwrap();

        let dir_a = tempfile::tempdir().unwrap();
        let store_a = VaultStore::open(dir_a.path(), vid).unwrap();
        store_a.append_member_frame(&create).unwrap();
        store_a.append_member_frame(&add_bob).unwrap();

        let d1 = SignedFrame::sign_data_ops(
            &alice,
            vid,
            1,
            vec![],
            vec![add_bob.hash()],
            m0.current_epoch_id,
            &k0,
            &[DataOp::CreateItem {
                id: ItemId::random(),
                kind: ItemKind::Login,
                title: "Item".into(),
                fields: BTreeMap::from([("pw".into(), FieldValue::secret("s3cr3t"))]),
                tags: vec![],
                favorite: false,
                created_day: None,
                expires_day: None,
                rotation_days: None,
            }],
        )
        .unwrap();
        store_a.append_data_frame(&d1).unwrap();

        let dir_b = tempfile::tempdir().unwrap();
        let store_b = VaultStore::open(dir_b.path(), vid).unwrap();
        store_b.append_member_frame(&create).unwrap();
        store_b.append_member_frame(&add_bob).unwrap();

        let prov_a = Arc::new(SimpleVaultProvider::new(dir_a.path()));
        prov_a.register_vault(vid, BTreeMap::new()).unwrap();

        let handle = start_sync_listener(
            "127.0.0.1:0".parse().unwrap(),
            alice.clone(),
            prov_a.allow_set().clone(),
            prov_a.clone(),
            NetLimits::default(),
        )
        .await
        .unwrap();
        let addr = handle.local_addr();

        let mut bob_pins = BTreeMap::new();
        let (peer_id, stats) = dial_and_sync(
            addr,
            bob.clone(),
            ServerCertPolicy::SyncPinned(alice.net_id()),
            &store_b,
            &mut bob_pins,
            &NetLimits::default(),
        )
        .await
        .unwrap();
        assert_eq!(peer_id, alice.net_id());
        assert_eq!(stats.data_received, 1);
        assert_eq!(store_b.read_data_frames().unwrap().len(), 1);

        // Unknown vault rejection sends 0 app bytes and closes cleanly.
        let dir_unknown = tempfile::tempdir().unwrap();
        let unknown_vid = VaultId([0xee; 16]);
        let store_u = VaultStore::open(dir_unknown.path(), unknown_vid).unwrap();
        let mut u_pins = BTreeMap::new();
        let err = dial_and_sync(
            addr,
            bob,
            ServerCertPolicy::SyncPinned(alice.net_id()),
            &store_u,
            &mut u_pins,
            &NetLimits::default(),
        )
        .await
        .unwrap_err();
        assert!(matches!(err, NetError::Sync(_) | NetError::Io(_)));

        handle.shutdown();
        handle.join().await;
    }
}
