#![forbid(unsafe_code)]

//! Live networked Send transport (`nyx/send/1`), multiplexed on the sync listener port:
//! - Receiver generates a throwaway `DeviceIdentity`, pins the server `net_id` from the ticket
//! - Server never holds `content_key`; streams `SealedBundle` chunks after `SendStore::pickup`
//! - Strict bounds: PickupReq <= 1 KiB, chunks <= 64 KiB + 64 bytes, <= 256 chunks (16 MiB)
//! - Uniform error response for unknown/expired/revoked/wrong-secret/rate-limited
//! - Per-source failed pickup limit (10 / 10 min) and 1 active pickup per share_id

use crate::limits::{BoundedStream, NetLimits};
use crate::tls::{ALPN_SEND_V1, ServerCertPolicy, build_client_config, connect_tls_with_alpn};
use crate::{NetError, Result};
use nyx_crypto::kdf::PassphraseSealed;
use nyx_crypto::keys::{DeviceIdentity, KeyId};
use nyx_send::{SealedBundle, SendTicket};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;

pub const MAX_PICKUP_REQ_BYTES: usize = 1024;
pub const MAX_SEND_CHUNKS: usize = 256;
pub const MAX_SEND_CHUNK_WIRE_BYTES: usize = 64 * 1024 + 128;
pub const SEND_FAIL_MAX_PER_SOURCE: u32 = 10;
pub const SEND_FAIL_WINDOW: Duration = Duration::from_secs(600);
pub const SEND_MAX_RATE_ENTRIES: usize = 1024;

/// Provider invoked by the daemon on `nyx/send/1` connections to pick up a sealed share.
pub trait SendPickupProvider: Send + Sync + 'static {
    /// Attempt to pick up `share_id` with `access_secret`. Returns `None` on ANY failure
    /// (locked, unknown, expired, revoked, exhausted, or wrong secret) so responses stay uniform.
    fn pickup_share(&self, share_id: &str, access_secret: &[u8; 32]) -> Option<SealedBundle>;
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PickupReq {
    share_id: String,
    access_secret: [u8; 32],
}

#[derive(Debug, Clone, Serialize, Deserialize)]
enum PickupResp {
    Hdr {
        expires_unix: u64,
        passphrase_wrapped_key: Option<PassphraseSealed>,
        nonce_prefix: [u8; 16],
        chunk_count: u32,
    },
    Err,
}

#[derive(Debug)]
pub struct SendServerGuard {
    failed_per_ip: Mutex<HashMap<IpAddr, (Instant, u32)>>,
    active_shares: Mutex<HashSet<String>>,
}

impl Default for SendServerGuard {
    fn default() -> Self {
        Self::new()
    }
}

impl SendServerGuard {
    pub fn new() -> Self {
        Self {
            failed_per_ip: Mutex::new(HashMap::new()),
            active_shares: Mutex::new(HashSet::new()),
        }
    }

    pub fn is_rate_limited(&self, ip: IpAddr, now: Instant) -> bool {
        let key = ip.to_canonical();
        let Ok(mut map) = self.failed_per_ip.lock() else {
            return true;
        };
        if let Some((start, count)) = map.get(&key) {
            if now.saturating_duration_since(*start) < SEND_FAIL_WINDOW {
                return *count >= SEND_FAIL_MAX_PER_SOURCE;
            }
            map.remove(&key);
        }
        false
    }

    pub fn record_failure(&self, ip: IpAddr, now: Instant) {
        let key = ip.to_canonical();
        let Ok(mut map) = self.failed_per_ip.lock() else {
            return;
        };
        if let Some((start, count)) = map.get_mut(&key) {
            if now.saturating_duration_since(*start) >= SEND_FAIL_WINDOW {
                *start = now;
                *count = 1;
            } else {
                *count = count.saturating_add(1);
            }
            return;
        }
        if map.len() >= SEND_MAX_RATE_ENTRIES {
            map.retain(|_, (s, _)| now.saturating_duration_since(*s) < SEND_FAIL_WINDOW);
            if map.len() >= SEND_MAX_RATE_ENTRIES
                && let Some((&oldest, _)) = map.iter().min_by_key(|(_, (s, _))| *s)
            {
                map.remove(&oldest);
            }
        }
        map.insert(key, (now, 1));
    }

    fn try_acquire_share<'a>(&'a self, share_id: &str) -> Option<ActiveSharePermit<'a>> {
        let mut set = self.active_shares.lock().ok()?;
        if !set.insert(share_id.to_string()) {
            return None;
        }
        Some(ActiveSharePermit {
            guard: self,
            share_id: share_id.to_string(),
        })
    }
}

struct ActiveSharePermit<'a> {
    guard: &'a SendServerGuard,
    share_id: String,
}

impl Drop for ActiveSharePermit<'_> {
    fn drop(&mut self) {
        if let Ok(mut set) = self.guard.active_shares.lock() {
            set.remove(&self.share_id);
        }
    }
}

async fn write_frame<W: AsyncWrite + Unpin, T: Serialize>(w: &mut W, val: &T) -> Result<()> {
    let mut buf = Vec::new();
    ciborium::into_writer(val, &mut buf).map_err(|e| NetError::Rejected(e.to_string()))?;
    let len = u32::try_from(buf.len()).map_err(|_| NetError::Rejected("send frame too large".into()))?;
    w.write_all(&len.to_le_bytes()).await?;
    w.write_all(&buf).await?;
    w.flush().await?;
    Ok(())
}

async fn read_frame<R: AsyncRead + Unpin, T: for<'de> Deserialize<'de>>(
    r: &mut R,
    max_bytes: usize,
) -> Result<T> {
    let mut len_buf = [0u8; 4];
    r.read_exact(&mut len_buf).await?;
    let len = u32::from_le_bytes(len_buf) as usize;
    if len == 0 || len > max_bytes {
        return Err(NetError::Rejected("send frame exceeds byte limit".into()));
    }
    let mut buf = vec![0u8; len];
    r.read_exact(&mut buf).await?;
    ciborium::from_reader(buf.as_slice()).map_err(|e| NetError::Rejected(e.to_string()))
}

/// Format a live Send endpoint URI embedding the server's pinned `net_id`:
/// `"nyx+tls://<64-hex-net-id>@<host:port>"`.
pub fn format_send_endpoint(server_net_id: KeyId, host_port: &str) -> String {
    format!("nyx+tls://{}@{}", server_net_id.to_hex(), host_port.trim())
}

/// Parse a `"nyx+tls://<64-hex-net-id>@<host:port>"` endpoint into `(server_net_id, host_port)`.
pub fn parse_send_endpoint(endpoint: &str) -> Result<(KeyId, String)> {
    let rest = endpoint
        .trim()
        .strip_prefix("nyx+tls://")
        .ok_or_else(|| NetError::InvalidUrl("send endpoint must start with nyx+tls://".into()))?;
    let (fp_hex, host_port) = rest
        .split_once('@')
        .ok_or_else(|| NetError::InvalidUrl("send endpoint missing <net_id>@<host:port>".into()))?;
    if fp_hex.len() != 64 || !fp_hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return Err(NetError::InvalidUrl("invalid pinned server net_id hex".into()));
    }
    let bytes = hex::decode(fp_hex).map_err(|e| NetError::InvalidUrl(e.to_string()))?;
    let arr: [u8; 32] = bytes
        .try_into()
        .map_err(|_| NetError::InvalidUrl("server net_id must be 32 bytes".into()))?;
    let hp = host_port.trim();
    if hp.is_empty() || hp.contains('/') || hp.contains(char::is_whitespace) {
        return Err(NetError::InvalidUrl("invalid send endpoint host:port".into()));
    }
    Ok((KeyId(arr), hp.to_string()))
}

/// Handle a single authenticated `nyx/send/1` server stream.
pub async fn handle_send_stream<S: AsyncRead + AsyncWrite + Unpin, P: SendPickupProvider>(
    stream: &mut S,
    peer_ip: IpAddr,
    provider: &P,
    guard: &SendServerGuard,
) -> Result<()> {
    let now = Instant::now();
    if guard.is_rate_limited(peer_ip, now) {
        drop(write_frame(stream, &PickupResp::Err).await);
        drop(stream.shutdown().await);
        return Err(NetError::Busy("send pickup rate limited".into()));
    }

    let req: PickupReq = match read_frame(stream, MAX_PICKUP_REQ_BYTES).await {
        Ok(r) => r,
        Err(e) => {
            guard.record_failure(peer_ip, Instant::now());
            drop(write_frame(stream, &PickupResp::Err).await);
            drop(stream.shutdown().await);
            return Err(e);
        }
    };

    if req.share_id.is_empty() || req.share_id.len() > 128 {
        guard.record_failure(peer_ip, Instant::now());
        drop(write_frame(stream, &PickupResp::Err).await);
        drop(stream.shutdown().await);
        return Err(NetError::Rejected("invalid share_id".into()));
    }

    let Some(_share_permit) = guard.try_acquire_share(&req.share_id) else {
        drop(write_frame(stream, &PickupResp::Err).await);
        drop(stream.shutdown().await);
        return Err(NetError::Busy("share pickup already in progress".into()));
    };

    let Some(sealed) = provider.pickup_share(&req.share_id, &req.access_secret) else {
        guard.record_failure(peer_ip, Instant::now());
        drop(write_frame(stream, &PickupResp::Err).await);
        drop(stream.shutdown().await);
        return Err(NetError::Rejected("send pickup failed".into()));
    };

    if sealed.chunks.len() > MAX_SEND_CHUNKS {
        drop(write_frame(stream, &PickupResp::Err).await);
        drop(stream.shutdown().await);
        return Err(NetError::Rejected("sealed bundle exceeds 256 chunk cap".into()));
    }

    let hdr = PickupResp::Hdr {
        expires_unix: sealed.expires_unix,
        passphrase_wrapped_key: sealed.passphrase_wrapped_key,
        nonce_prefix: sealed.nonce_prefix,
        chunk_count: sealed.chunks.len() as u32,
    };
    write_frame(stream, &hdr).await?;
    for chunk in &sealed.chunks {
        write_frame(stream, chunk).await?;
    }
    drop(stream.shutdown().await);
    Ok(())
}

/// Dial a live Send server over `nyx/send/1` using a throwaway Ed25519 identity and the
/// server `net_id` pinned in `ticket.endpoint`, returning the fetched `SealedBundle`.
pub async fn dial_and_pickup(ticket: &SendTicket, limits: &NetLimits) -> Result<SealedBundle> {
    let endpoint = ticket
        .endpoint
        .as_deref()
        .ok_or_else(|| NetError::InvalidUrl("send ticket has no network endpoint".into()))?;
    let (pinned_server_net_id, host_port) = parse_send_endpoint(endpoint)?;

    let ephemeral_id = Arc::new(DeviceIdentity::generate());
    let client_cfg = build_client_config(
        ephemeral_id,
        ServerCertPolicy::SyncPinned(pinned_server_net_id),
        ALPN_SEND_V1,
    )?;

    let (tls, _server_id) = tokio::time::timeout(limits.handshake_timeout, async {
        let tcp = TcpStream::connect(&host_port).await?;
        connect_tls_with_alpn(tcp, client_cfg, ALPN_SEND_V1).await
    })
    .await
    .map_err(|_| NetError::Timeout("send pickup TLS handshake timed out".into()))??;

    let mut bounded = BoundedStream::new(tls, limits.idle_read_timeout, limits.session_wall_timeout);
    let wall_deadline = bounded.wall_deadline();

    let bundle = tokio::time::timeout_at(wall_deadline, async {
        write_frame(
            &mut bounded,
            &PickupReq {
                share_id: ticket.share_id.clone(),
                access_secret: ticket.access_secret,
            },
        )
        .await?;

        let resp: PickupResp = read_frame(&mut bounded, 16 * 1024).await?;
        let PickupResp::Hdr {
            expires_unix,
            passphrase_wrapped_key,
            nonce_prefix,
            chunk_count,
        } = resp
        else {
            return Err(NetError::Rejected(
                "share unavailable (unknown, expired, revoked, or exhausted)".into(),
            ));
        };

        let count = chunk_count as usize;
        if count == 0 || count > MAX_SEND_CHUNKS {
            return Err(NetError::Rejected(
                "server sent invalid send chunk count".into(),
            ));
        }
        let mut chunks = Vec::with_capacity(count);
        for _ in 0..count {
            let chunk: Vec<u8> = read_frame(&mut bounded, MAX_SEND_CHUNK_WIRE_BYTES).await?;
            chunks.push(chunk);
        }

        Ok(SealedBundle {
            version: 1,
            expires_unix,
            passphrase_wrapped_key,
            nonce_prefix,
            chunks,
        })
    })
    .await
    .map_err(|_| NetError::Timeout("send pickup exceeded wall-clock timeout".into()))??;

    drop(bounded.shutdown().await);
    Ok(bundle)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sync_transport::{SimpleVaultProvider, start_sync_and_send_listener};
    use nyx_crypto::kdf::Argon2Config;
    use nyx_send::{SendBundle, SendEntry, SendStore, open_bundle};
    use std::time::{SystemTime, UNIX_EPOCH};

    struct TestSendProvider {
        store: SendStore,
    }

    impl SendPickupProvider for TestSendProvider {
        fn pickup_share(&self, share_id: &str, access_secret: &[u8; 32]) -> Option<SealedBundle> {
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();
            self.store.pickup(share_id, access_secret, now).ok()
        }
    }

    #[tokio::test]
    async fn send_pickup_roundtrip_and_server_store_has_no_content_key() {
        let dir = tempfile::tempdir().unwrap();
        let store = SendStore::open(dir.path().join("send")).unwrap();
        let server_id = Arc::new(DeviceIdentity::generate());
        let vault_prov = Arc::new(SimpleVaultProvider::new(dir.path()));

        let send_prov = Arc::new(TestSendProvider {
            store: SendStore::open(dir.path().join("send")).unwrap(),
        });
        let handle = start_sync_and_send_listener(
            "127.0.0.1:0".parse().unwrap(),
            server_id.clone(),
            vault_prov.allow_set().clone(),
            vault_prov,
            Some(send_prov),
            NetLimits::default(),
        )
        .await
        .unwrap();

        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();
        let endpoint = format_send_endpoint(server_id.net_id(), &handle.local_addr().to_string());
        let secret_val = "live-send-super-secret-value";
        let (share, mut ticket) = store
            .create_share(
                &SendBundle {
                    title: Some("creds".into()),
                    note: None,
                    entries: vec![SendEntry::Text {
                        name: "token".into(),
                        value: secret_val.into(),
                    }],
                },
                now,
                3600,
                1,
                None,
                Argon2Config::fast_for_tests(),
            )
            .unwrap();
        ticket.endpoint = Some(endpoint);

        // Invariant: server's persisted file never contains content_key or plaintext secret.
        let on_disk = std::fs::read(dir.path().join("send").join(format!("{}.share", share.id))).unwrap();
        assert!(!on_disk.windows(32).any(|w| w == ticket.content_key));
        assert!(!on_disk.windows(secret_val.len()).any(|w| w == secret_val.as_bytes()));

        // Receiver dials with NO Nyx vault/identity and decrypts with ticket.content_key.
        let sealed = dial_and_pickup(&ticket, &NetLimits::default()).await.unwrap();
        let opened = open_bundle(&sealed, &ticket.content_key, None).unwrap();
        assert_eq!(opened.entries.len(), 1);
        match &opened.entries[0] {
            SendEntry::Text { value, .. } => assert_eq!(value, secret_val),
            _ => panic!("expected Text entry"),
        }

        // Second pickup fails (single-use burned).
        assert!(dial_and_pickup(&ticket, &NetLimits::default()).await.is_err());

        handle.shutdown();
        handle.join().await;
    }

    #[tokio::test]
    async fn send_pickup_uniform_errors_rate_limit_oversized_and_unpinned_server() {
        let dir = tempfile::tempdir().unwrap();
        let store = SendStore::open(dir.path().join("send")).unwrap();
        let server_id = Arc::new(DeviceIdentity::generate());
        let other_id = Arc::new(DeviceIdentity::generate());
        let vault_prov = Arc::new(SimpleVaultProvider::new(dir.path()));
        let send_prov = Arc::new(TestSendProvider {
            store: SendStore::open(dir.path().join("send")).unwrap(),
        });

        let handle = start_sync_and_send_listener(
            "127.0.0.1:0".parse().unwrap(),
            server_id.clone(),
            vault_prov.allow_set().clone(),
            vault_prov,
            Some(send_prov),
            NetLimits::default(),
        )
        .await
        .unwrap();
        let addr_str = handle.local_addr().to_string();
        let endpoint = format_send_endpoint(server_id.net_id(), &addr_str);
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();

        // Create a revoked share + a valid share
        let (rev_share, mut rev_ticket) = store
            .create_share(
                &SendBundle {
                    title: None,
                    note: None,
                    entries: vec![SendEntry::Text {
                        name: "a".into(),
                        value: "b".into(),
                    }],
                },
                now,
                3600,
                1,
                None,
                Argon2Config::fast_for_tests(),
            )
            .unwrap();
        rev_ticket.endpoint = Some(endpoint.clone());
        store.revoke(&rev_share.id).unwrap();

        let (_ok_share, mut ok_ticket) = store
            .create_share(
                &SendBundle {
                    title: None,
                    note: None,
                    entries: vec![SendEntry::Text {
                        name: "a".into(),
                        value: "c".into(),
                    }],
                },
                now,
                3600,
                2,
                None,
                Argon2Config::fast_for_tests(),
            )
            .unwrap();
        ok_ticket.endpoint = Some(endpoint.clone());

        // 1. receive_rejects_unpinned_server: ticket pinning a different server_net_id fails TLS!
        let mut wrong_pin_ticket = ok_ticket.clone();
        wrong_pin_ticket.endpoint = Some(format_send_endpoint(other_id.net_id(), &addr_str));
        assert!(dial_and_pickup(&wrong_pin_ticket, &NetLimits::default()).await.is_err());

        // 2. Uniform errors for unknown, revoked, and wrong-secret
        let mut unknown_ticket = ok_ticket.clone();
        unknown_ticket.share_id = "nonexistent-share-id".into();
        let mut wrong_sec_ticket = ok_ticket.clone();
        wrong_sec_ticket.access_secret[0] ^= 0xff;

        let e_unknown = dial_and_pickup(&unknown_ticket, &NetLimits::default())
            .await
            .unwrap_err()
            .to_string();
        let e_revoked = dial_and_pickup(&rev_ticket, &NetLimits::default())
            .await
            .unwrap_err()
            .to_string();
        let e_wrong = dial_and_pickup(&wrong_sec_ticket, &NetLimits::default())
            .await
            .unwrap_err()
            .to_string();
        assert_eq!(e_unknown, e_revoked);
        assert_eq!(e_revoked, e_wrong);

        // 3. Oversized request (> 1 KiB) rejected cleanly over raw stream
        let mut guard = SendServerGuard::new();
        let (mut c_end, mut s_end) = tokio::io::duplex(4096);
        let send_prov_direct = TestSendProvider {
            store: SendStore::open(dir.path().join("send")).unwrap(),
        };
        let oversized = vec![0x41u8; MAX_PICKUP_REQ_BYTES + 100];
        let (sr, ()) = tokio::join!(
            handle_send_stream(
                &mut s_end,
                IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
                &send_prov_direct,
                &guard,
            ),
            async {
                let len = (oversized.len() as u32).to_le_bytes();
                drop(c_end.write_all(&len).await);
                drop(c_end.write_all(&oversized).await);
                drop(c_end.flush().await);
            }
        );
        assert!(sr.is_err());

        // 4. Rate limit after 10 failures per source IP blocks even valid shares!
        guard = SendServerGuard::new();
        let ip = IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 5));
        for _ in 0..SEND_FAIL_MAX_PER_SOURCE {
            guard.record_failure(ip, Instant::now());
        }
        assert!(guard.is_rate_limited(ip, Instant::now()));

        handle.shutdown();
        handle.join().await;
    }
}
