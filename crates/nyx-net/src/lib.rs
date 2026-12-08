#![forbid(unsafe_code)]

//! Authenticated P2P networking, LAN discovery, and blind HTTP remote transport (`nyx-net`):
//! - Mutual TLS 1.3 with RFC 7250 Ed25519 raw public keys (`X25519MLKEM768` PQ hybrid KX)
//! - Bounded pre-auth rate limiting, handshake concurrency, session concurrency, and idle/wall timeouts
//! - `nyx/sync/2` listener & dialer with dynamic allow-set and indistinguishable rejection
//! - `nyx/pair/2` single-offer listener & dialer with EKM channel binding and burn-after-5-fails
//! - Zero-leakage LAN UDP multicast discovery (`239.255.78.88:47474`)
//! - SSRF-hardened `HttpObjectStore` implementing `BlindObjectStore`

pub mod discovery;
pub mod http_remote;
pub mod limits;
pub mod pair_transport;
pub mod s3_remote;
#[cfg(any(test, feature = "test-support"))]
pub mod s3_mock;
pub mod send_transport;
pub mod sync_transport;
pub mod tls;

use thiserror::Error;

#[derive(Debug, Error)]
pub enum NetError {
    #[error("crypto error: {0}")]
    Crypto(#[from] nyx_crypto::CryptoError),
    #[error("core error: {0}")]
    Core(#[from] nyx_core::CoreError),
    #[error("store error: {0}")]
    Store(#[from] nyx_store::StoreError),
    #[error("sync error: {0}")]
    Sync(#[from] nyx_sync::SyncError),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("TLS error: {0}")]
    Tls(#[from] rustls::Error),
    #[error("HTTP error: {0}")]
    Http(String),
    #[error("invalid URL or SSRF blocked: {0}")]
    InvalidUrl(String),
    #[error("rejected: {0}")]
    Rejected(String),
    #[error("timeout: {0}")]
    Timeout(String),
    #[error("rate limited or busy: {0}")]
    Busy(String),
    #[error("pairing offer expired or burned")]
    PairingBurned,
    #[error("invalid state: {0}")]
    InvalidState(String),
}

pub type Result<T> = std::result::Result<T, NetError>;

pub use discovery::{
    DecodedBeacon, LAN_BEACON_INTERVAL, LAN_BEACON_VERSION, LAN_DIAL_COOLDOWN,
    LAN_MAX_CONCURRENT_DIALS, LAN_MAX_VAULTS_PER_PACKET, LAN_MULTICAST_ADDR, LAN_MULTICAST_PORT,
    LAN_PACKET_RATE_MAX, LAN_PACKET_RATE_WINDOW, LanCooldownTracker, LanDiscoveryHandle,
    LanPacketRateLimiter, compute_beacon_tag, decode_beacon, derive_discovery_key, encode_beacon,
    encode_beacon_from_discovery_keys, match_beacon_discovery_tags, match_beacon_tags,
    spawn_lan_discovery, spawn_lan_discovery_on,
};
pub use http_remote::{
    HttpObjectStore, HttpRemoteConfig, MAX_LIST_PAGE_BYTES, MAX_LIST_PAGE_KEYS, MAX_LIST_PAGES,
    MAX_OBJECT_BYTES, MAX_RETRY_AFTER_SECS, extract_x509_spki_der, extract_x509_spki_sha256,
    fetch_hibp_range, is_disallowed_ip, is_disallowed_ip_with_policy, is_valid_list_prefix,
    is_valid_object_key,
};
pub use limits::{
    AuthSessionGuard, AuthSessionLimiter, BoundedStream, HANDSHAKE_TIMEOUT, HandshakeGuard,
    IDLE_READ_TIMEOUT, MAX_AUTH_SESSIONS, MAX_AUTH_SESSIONS_PER_PEER, MAX_CONCURRENT_HANDSHAKES,
    MAX_HANDSHAKES_PER_SOURCE, MAX_RATE_LIMIT_BUCKETS, NetLimits, PreAuthLimiter,
    RATE_LIMIT_MAX_CONNS, RATE_LIMIT_WINDOW, SESSION_WALL_TIMEOUT, SourceBucket,
};
pub use pair_transport::{
    PAIRING_MAX_FAILED_CONFIRMS, PairListenerHandle, PairOfferGate, PairOfferSlot, PairOutcome,
    dial_and_pair, dial_and_pair_with_addrs, serve_pair_listener, start_pair_listener,
};
pub use send_transport::{
    MAX_PICKUP_REQ_BYTES, MAX_SEND_CHUNKS, SEND_FAIL_MAX_PER_SOURCE, SEND_FAIL_WINDOW,
    SendPickupProvider, SendServerGuard, dial_and_pickup, format_send_endpoint,
    handle_send_stream, parse_send_endpoint,
};
pub use sync_transport::{
    SimpleVaultProvider, SyncAllowSet, SyncServerHandle, SyncVaultContext, SyncVaultProvider,
    collect_allow_set, dial_and_sync, serve_sync_and_send_listener, serve_sync_listener,
    start_sync_and_send_listener, start_sync_listener,
};
pub use tls::{
    ALPN_PAIR_V2, ALPN_SEND_V1, ALPN_SYNC_V2, ClientCertPolicy, ED25519_SPKI_LEN,
    ED25519_SPKI_PREFIX, NyxClientVerifier, NyxNetSigner, NyxNetSigningKey, NyxServerVerifier,
    PAIRING_EKM_LABEL, SNI_PLACEHOLDER, ServerCertPolicy, accept_tls_multi, accept_tls_with_alpn,
    build_certified_key, build_client_config, build_server_config, connect_tls_with_alpn,
    decode_ed25519_spki, encode_ed25519_spki, nyx_crypto_provider, pairing_channel_binding,
    placeholder_server_name, verify_post_handshake,
};
