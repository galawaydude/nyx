#![forbid(unsafe_code)]

//! Zero-leakage LAN UDP multicast discovery (`239.255.78.88:47474`):
//! - Wire packet: `version(1) || tcp_port_be(2) || nonce(16) || tag(16)*` (1..=4 vaults)
//! - No `VaultId`, `device_name`, or `KeyId` bytes ever appear on the wire
//! - Constant-time HMAC-SHA256 tag verification with 60s per-source dial cooldown

use crate::limits::NetLimits;
use crate::sync_transport::{SyncAllowSet, SyncVaultProvider, dial_and_sync};
use crate::tls::ServerCertPolicy;
use crate::{NetError, Result};
use hmac::{Hmac, Mac};
use nyx_core::frame::VaultId;
use nyx_crypto::kdf::derive_key_parts;
use nyx_crypto::keys::DeviceIdentity;
use nyx_crypto::mem::ct_eq;
use rand_core::{OsRng, RngCore};
use sha2::Sha256;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;
use tokio::sync::Notify;
use zeroize::Zeroizing;

type HmacSha256 = Hmac<Sha256>;

pub const LAN_MULTICAST_ADDR: Ipv4Addr = Ipv4Addr::new(239, 255, 78, 88);
pub const LAN_MULTICAST_PORT: u16 = 47474;
pub const LAN_BEACON_INTERVAL: Duration = Duration::from_secs(30);
pub const LAN_DIAL_COOLDOWN: Duration = Duration::from_secs(60);
pub const LAN_BEACON_VERSION: u8 = 1;
pub const LAN_MAX_VAULTS_PER_PACKET: usize = 4;
pub const LAN_NONCE_LEN: usize = 16;
pub const LAN_TAG_LEN: usize = 16;
pub const LAN_MAX_COOLDOWN_ENTRIES: usize = 1024;
const BEACON_HEADER_LEN: usize = 1 + 2 + LAN_NONCE_LEN;

/// Additional provider method required to advertise and verify LAN discovery beacons.
pub trait LanDiscoveryProvider: SyncVaultProvider {
    fn unlocked_vault_epoch_keys(&self) -> Result<Vec<(VaultId, Zeroizing<[u8; 32]>)>>;
}

/// Derive the per-vault LAN discovery key `K = derive_key_parts("nyx/v2/lan-discovery", &[epoch_key, &vault_id.0])`.
pub fn derive_discovery_key(epoch_key: &[u8; 32], vault_id: VaultId) -> Zeroizing<[u8; 32]> {
    Zeroizing::new(derive_key_parts(
        "nyx/v2/lan-discovery",
        &[epoch_key, &vault_id.0],
    ))
}

/// Compute the 16-byte beacon tag `HMAC-SHA256(K, nonce || tcp_port_be)[..16]`.
pub fn compute_beacon_tag(key: &[u8; 32], nonce: &[u8; 16], tcp_port: u16) -> [u8; 16] {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC accepts 32-byte key");
    mac.update(nonce);
    mac.update(&tcp_port.to_be_bytes());
    let full = mac.finalize().into_bytes();
    let mut tag = [0u8; 16];
    tag.copy_from_slice(&full[..16]);
    tag
}

/// Encode a LAN discovery beacon packet containing 1..=4 vault HMAC tags.
pub fn encode_beacon(
    tcp_port: u16,
    nonce: [u8; 16],
    vaults: &[(VaultId, [u8; 32])],
) -> Result<Vec<u8>> {
    if tcp_port == 0 {
        return Err(NetError::InvalidState(
            "LAN beacon tcp_port must be non-zero".into(),
        ));
    }
    if vaults.is_empty() || vaults.len() > LAN_MAX_VAULTS_PER_PACKET {
        return Err(NetError::InvalidState(
            "LAN beacon requires 1..=4 vaults".into(),
        ));
    }
    let mut out = Vec::with_capacity(BEACON_HEADER_LEN + vaults.len() * LAN_TAG_LEN);
    out.push(LAN_BEACON_VERSION);
    out.extend_from_slice(&tcp_port.to_be_bytes());
    out.extend_from_slice(&nonce);
    for &(vid, ref epoch_key) in vaults {
        let k = derive_discovery_key(epoch_key, vid);
        let tag = compute_beacon_tag(&k, &nonce, tcp_port);
        out.extend_from_slice(&tag);
    }
    Ok(out)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedBeacon {
    pub tcp_port: u16,
    pub nonce: [u8; 16],
    pub tags: Vec<[u8; 16]>,
}

/// Decode and validate a LAN discovery beacon packet.
pub fn decode_beacon(packet: &[u8]) -> Result<DecodedBeacon> {
    let min_len = BEACON_HEADER_LEN + LAN_TAG_LEN;
    let max_len = BEACON_HEADER_LEN + LAN_MAX_VAULTS_PER_PACKET * LAN_TAG_LEN;
    if packet.len() < min_len
        || packet.len() > max_len
        || !(packet.len() - BEACON_HEADER_LEN).is_multiple_of(LAN_TAG_LEN)
    {
        return Err(NetError::Rejected("invalid LAN beacon length".into()));
    }
    if packet[0] != LAN_BEACON_VERSION {
        return Err(NetError::Rejected("unsupported LAN beacon version".into()));
    }
    let tcp_port = u16::from_be_bytes([packet[1], packet[2]]);
    if tcp_port == 0 {
        return Err(NetError::Rejected("LAN beacon tcp_port is zero".into()));
    }
    let mut nonce = [0u8; 16];
    nonce.copy_from_slice(&packet[3..BEACON_HEADER_LEN]);
    let mut tags = Vec::with_capacity((packet.len() - BEACON_HEADER_LEN) / LAN_TAG_LEN);
    let (chunks, _) = packet[BEACON_HEADER_LEN..].as_chunks::<LAN_TAG_LEN>();
    for &t in chunks {
        tags.push(t);
    }
    Ok(DecodedBeacon {
        tcp_port,
        nonce,
        tags,
    })
}

/// Match decoded beacon tags against local `(VaultId, current_epoch_key)` pairs in constant time.
pub fn match_beacon_tags(
    decoded: &DecodedBeacon,
    local_vaults: &[(VaultId, Zeroizing<[u8; 32]>)],
) -> Vec<VaultId> {
    let mut matched = Vec::new();
    for (vid, epoch_key) in local_vaults {
        let k = derive_discovery_key(epoch_key, *vid);
        let expected = compute_beacon_tag(&k, &decoded.nonce, decoded.tcp_port);
        if decoded.tags.iter().any(|tag| ct_eq(tag, &expected)) {
            matched.push(*vid);
        }
    }
    matched
}

/// Bounded per-source dial cooldown tracker (max 1024 entries, 60s default cooldown).
#[derive(Debug)]
pub struct LanCooldownTracker {
    cooldown: Duration,
    max_entries: usize,
    last_dial: HashMap<IpAddr, Instant>,
}

impl LanCooldownTracker {
    pub fn new(cooldown: Duration) -> Self {
        Self {
            cooldown,
            max_entries: LAN_MAX_COOLDOWN_ENTRIES,
            last_dial: HashMap::new(),
        }
    }

    pub fn should_dial(&mut self, src_ip: IpAddr, now: Instant) -> bool {
        let ip = src_ip.to_canonical();
        let cooldown = self.cooldown;
        self.last_dial
            .retain(|_, ts| now.saturating_duration_since(*ts) < cooldown);
        if let Some(&prev) = self.last_dial.get(&ip)
            && now.saturating_duration_since(prev) < cooldown
        {
            return false;
        }
        if self.last_dial.len() >= self.max_entries
            && let Some((&oldest_ip, _)) = self.last_dial.iter().min_by_key(|(_, ts)| *ts)
        {
            self.last_dial.remove(&oldest_ip);
        }
        self.last_dial.insert(ip, now);
        true
    }
}

/// Handle to running LAN discovery sender and receiver background tasks.
pub struct LanDiscoveryHandle {
    shutdown: Arc<Notify>,
    sender_task: tokio::task::JoinHandle<()>,
    receiver_task: tokio::task::JoinHandle<()>,
}

impl LanDiscoveryHandle {
    pub fn shutdown(&self) {
        self.shutdown.notify_waiters();
    }

    pub async fn join(self) {
        drop(self.sender_task.await);
        drop(self.receiver_task.await);
    }
}

/// Process a single received UDP beacon packet: decode, match against local vaults, enforce 60s
/// per-source cooldown, and dial matched vaults over `nyx/sync/2` with `SyncAllowSet`.
#[allow(clippy::too_many_arguments)]
pub async fn process_beacon_packet<P: LanDiscoveryProvider>(
    packet: &[u8],
    src_ip: IpAddr,
    identity: Arc<DeviceIdentity>,
    allow_set: SyncAllowSet,
    provider: Arc<P>,
    cooldown: Arc<Mutex<LanCooldownTracker>>,
    limits: NetLimits,
) -> Result<Vec<VaultId>> {
    let decoded = decode_beacon(packet)?;
    let local_vaults = provider.unlocked_vault_epoch_keys()?;
    if local_vaults.is_empty() {
        return Ok(Vec::new());
    }
    let matched = match_beacon_tags(&decoded, &local_vaults);
    if matched.is_empty() {
        return Ok(Vec::new());
    }

    let allowed = {
        let mut guard = cooldown
            .lock()
            .map_err(|_| NetError::InvalidState("cooldown lock poisoned".into()))?;
        guard.should_dial(src_ip, Instant::now())
    };
    if !allowed {
        return Ok(Vec::new());
    }

    let target = SocketAddr::new(src_ip, decoded.tcp_port);
    for &vid in &matched {
        let Some(mut ctx) = provider.open_vault(vid)? else {
            continue;
        };
        if let Ok((peer_net_id, stats)) = dial_and_sync(
            target,
            identity.clone(),
            ServerCertPolicy::SyncAllowSet(allow_set.as_arc()),
            &ctx.store,
            &mut ctx.pinned_recovery_rotations,
            &limits,
        )
        .await
        {
            drop(provider.on_sync_complete(
                vid,
                peer_net_id,
                ctx.pinned_recovery_rotations,
                &stats,
            ));
        }
    }

    Ok(matched)
}

/// Start LAN UDP multicast discovery on `239.255.78.88:47474` (every 30s).
pub async fn spawn_lan_discovery<P: LanDiscoveryProvider>(
    sync_tcp_port: u16,
    identity: Arc<DeviceIdentity>,
    allow_set: SyncAllowSet,
    provider: Arc<P>,
    limits: NetLimits,
) -> Result<LanDiscoveryHandle> {
    let recv_bind = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, LAN_MULTICAST_PORT));
    let mcast_target = SocketAddr::V4(SocketAddrV4::new(LAN_MULTICAST_ADDR, LAN_MULTICAST_PORT));
    spawn_lan_discovery_on(
        recv_bind,
        mcast_target,
        Some(LAN_MULTICAST_ADDR),
        sync_tcp_port,
        identity,
        allow_set,
        provider,
        limits,
    )
    .await
}

/// Configurable LAN discovery spawner (allowing custom bind/target addresses in tests).
#[allow(clippy::too_many_arguments)]
pub async fn spawn_lan_discovery_on<P: LanDiscoveryProvider>(
    recv_bind: SocketAddr,
    mcast_target: SocketAddr,
    join_multicast_v4: Option<Ipv4Addr>,
    sync_tcp_port: u16,
    identity: Arc<DeviceIdentity>,
    allow_set: SyncAllowSet,
    provider: Arc<P>,
    limits: NetLimits,
) -> Result<LanDiscoveryHandle> {
    let recv_sock = UdpSocket::bind(recv_bind).await?;
    if let Some(group) = join_multicast_v4 {
        recv_sock.join_multicast_v4(group, Ipv4Addr::UNSPECIFIED)?;
    }

    let send_sock = UdpSocket::bind(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0)).await?;
    if mcast_target.ip().is_multicast() {
        drop(send_sock.set_multicast_loop_v4(true));
    }

    let shutdown = Arc::new(Notify::new());
    let s_shutdown = shutdown.clone();
    let r_shutdown = shutdown.clone();

    let s_prov = provider.clone();
    let sender_task = tokio::spawn(async move {
        let mut ticker = tokio::time::interval(LAN_BEACON_INTERVAL);
        loop {
            tokio::select! {
                _ = s_shutdown.notified() => break,
                _ = ticker.tick() => {
                    if sync_tcp_port == 0 {
                        continue;
                    }
                    if let Ok(keys) = s_prov.unlocked_vault_epoch_keys() {
                        if keys.is_empty() {
                            continue;
                        }
                        let mut batch = Vec::with_capacity(LAN_MAX_VAULTS_PER_PACKET);
                        for (vid, ek) in keys.into_iter().take(LAN_MAX_VAULTS_PER_PACKET) {
                            batch.push((vid, *ek));
                        }
                        let mut nonce = [0u8; 16];
                        OsRng.fill_bytes(&mut nonce);
                        if let Ok(pkt) = encode_beacon(sync_tcp_port, nonce, &batch) {
                            drop(send_sock.send_to(&pkt, mcast_target).await);
                        }
                    }
                }
            }
        }
    });

    let cooldown = Arc::new(Mutex::new(LanCooldownTracker::new(LAN_DIAL_COOLDOWN)));
    let receiver_task = tokio::spawn(async move {
        let mut buf = [0u8; 256];
        loop {
            tokio::select! {
                _ = r_shutdown.notified() => break,
                recv = recv_sock.recv_from(&mut buf) => {
                    let (n, src) = match recv {
                        Ok(pair) => pair,
                        Err(_) => break,
                    };
                    let pkt = buf[..n].to_vec();
                    let id = identity.clone();
                    let allow = allow_set.clone();
                    let prov = provider.clone();
                    let cd = cooldown.clone();
                    let lim = limits.clone();
                    tokio::spawn(async move {
                        drop(process_beacon_packet(&pkt, src.ip(), id, allow, prov, cd, lim).await);
                    });
                }
            }
        }
    });

    Ok(LanDiscoveryHandle {
        shutdown,
        sender_task,
        receiver_task,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn beacon_encode_decode_match_and_no_metadata_leakage() {
        let vid = VaultId([0x42; 16]);
        let epoch_key = [0x99u8; 32];
        let nonce = [0x11u8; 16];

        let pkt = encode_beacon(47475, nonce, &[(vid, epoch_key)]).unwrap();
        assert_eq!(pkt.len(), 35);
        // Must NOT contain raw VaultId or epoch key bytes
        assert!(!pkt.windows(16).any(|w| w == vid.0));
        assert!(!pkt.windows(16).any(|w| w == &epoch_key[..16]));

        let decoded = decode_beacon(&pkt).unwrap();
        assert_eq!(decoded.tcp_port, 47475);
        assert_eq!(decoded.nonce, nonce);
        assert_eq!(decoded.tags.len(), 1);

        let matched = match_beacon_tags(&decoded, &[(vid, Zeroizing::new(epoch_key))]);
        assert_eq!(matched, vec![vid]);

        let wrong = match_beacon_tags(&decoded, &[(vid, Zeroizing::new([0x77u8; 32]))]);
        assert!(wrong.is_empty());

        // Reject bad length / version / port=0
        assert!(decode_beacon(&pkt[..34]).is_err());
        let mut bad_ver = pkt.clone();
        bad_ver[0] = 2;
        assert!(decode_beacon(&bad_ver).is_err());
    }

    #[test]
    fn cooldown_tracker_enforces_60s_and_bounded_map() {
        let mut tracker = LanCooldownTracker::new(LAN_DIAL_COOLDOWN);
        let t0 = Instant::now();
        let ip = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 50));
        assert!(tracker.should_dial(ip, t0));
        assert!(!tracker.should_dial(ip, t0 + Duration::from_secs(30)));
        assert!(tracker.should_dial(ip, t0 + Duration::from_secs(61)));

        for i in 0..2000u32 {
            let flood_ip = IpAddr::V4(Ipv4Addr::from(0x0a00_0000 + i));
            tracker.should_dial(flood_ip, t0 + Duration::from_secs(61));
        }
        assert!(tracker.last_dial.len() <= LAN_MAX_COOLDOWN_ENTRIES);
    }
}
