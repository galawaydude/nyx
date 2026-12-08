#![forbid(unsafe_code)]

use bytes::Bytes;
use http::{Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::{Body, Frame, Incoming, SizeHint};
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use hyper_util::server::conn::auto::Builder as ServerBuilder;
use nyx_core::frame::{
    FrameBody, FrameHash, MemberOp, MemberRole, SignedFrame, VaultId, sign_join_consent, wrap_aad,
};
use nyx_core::item::{DataOp, FieldValue, ItemId, ItemKind};
use nyx_core::membership::MembershipState;
use nyx_crypto::kem::hybrid_seal;
use nyx_crypto::keys::{DeviceIdentity, KeyId, RecoveryRoot};
use nyx_crypto::spake2::generate_pairing_code;
use nyx_net::discovery::{
    LAN_BEACON_VERSION, LAN_DIAL_COOLDOWN, LanCooldownTracker, encode_beacon,
    process_beacon_packet, spawn_lan_discovery_on,
};
use nyx_net::http_remote::{
    HttpObjectStore, HttpRemoteConfig, MAX_OBJECT_BYTES, is_disallowed_ip,
};
use nyx_net::limits::{MAX_RATE_LIMIT_BUCKETS, NetLimits, PreAuthLimiter};
use nyx_net::pair_transport::{
    PAIRING_TTL, PairOfferGate, dial_and_pair, start_pair_listener,
};
use nyx_net::sync_transport::{
    SimpleVaultProvider, SyncVaultContext, SyncVaultProvider, dial_and_sync, start_sync_listener,
};
use nyx_net::tls::{
    ALPN_PAIR_V2, ALPN_SYNC_V2, ClientCertPolicy, ED25519_SPKI_PREFIX, NyxClientVerifier,
    NyxServerVerifier, ServerCertPolicy, accept_tls_with_alpn, build_client_config,
    build_server_config, connect_tls_with_alpn, decode_ed25519_spki, encode_ed25519_spki,
    nyx_crypto_provider, pairing_channel_binding, placeholder_server_name,
};
use nyx_net::{NetError, Result as NetResult};
use nyx_store::device::RemoteAnchor;
use nyx_store::vault_store::VaultStore;
use nyx_sync::SyncError;
use nyx_sync::pairing::PairingOffer;
use nyx_sync::remote::{BlindObjectStore, sync_with_remote};
use rustls::client::AlwaysResolvesClientRawPublicKeys;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, SubjectPublicKeyInfoDer, UnixTime};
use rustls::server::AlwaysResolvesServerRawPublicKeys;
use rustls::sign::{CertifiedKey, Signer, SigningKey};
use rustls::{
    ClientConfig, DigitallySignedStruct, Error as RustlsError, ServerConfig,
    SignatureAlgorithm, SignatureScheme,
};
use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};
use tokio::net::{TcpListener, TcpSocket, TcpStream};
use zeroize::Zeroizing;

fn make_vault_with_bob(
    alice: &DeviceIdentity,
    bob: &DeviceIdentity,
    role: MemberRole,
) -> (
    tempfile::TempDir,
    VaultStore,
    tempfile::TempDir,
    VaultStore,
    VaultId,
    Zeroizing<[u8; 32]>,
    SignedFrame,
    SignedFrame,
) {
    let rec = RecoveryRoot::generate();
    let (create, vid, k0) =
        SignedFrame::create_vault(alice, &rec, "test-vault".into(), "alice".into()).unwrap();
    let m0 = MembershipState::resolve_for_vault(Some(vid), std::slice::from_ref(&create)).unwrap();
    let consent = sign_join_consent(bob, vid, role);
    let rewrap = if role.can_read_raw_secrets() {
        Some((
            m0.current_epoch_id,
            hybrid_seal(
                bob.kem_secret().public(),
                &wrap_aad(m0.current_epoch_id),
                &*k0,
            )
            .unwrap(),
        ))
    } else {
        None
    };
    let add_bob = SignedFrame::sign_device(
        alice,
        vid,
        2,
        vec![create.hash()],
        FrameBody::Member(MemberOp::Add {
            member: bob.public_bundle(),
            role,
            device_name: "bob".into(),
            join_consent: consent,
            rewrap,
        }),
    )
    .unwrap();

    let dir_a = tempfile::tempdir().unwrap();
    let store_a = VaultStore::open(dir_a.path(), vid).unwrap();
    store_a.append_member_frame(&create).unwrap();
    store_a.append_member_frame(&add_bob).unwrap();

    let dir_b = tempfile::tempdir().unwrap();
    let store_b = VaultStore::open(dir_b.path(), vid).unwrap();
    store_b.append_member_frame(&create).unwrap();
    store_b.append_member_frame(&add_bob).unwrap();

    (dir_a, store_a, dir_b, store_b, vid, k0, create, add_bob)
}

#[allow(clippy::too_many_arguments)]
fn add_sample_data_frame(
    store: &VaultStore,
    author: &DeviceIdentity,
    vid: VaultId,
    seq: u64,
    member_heads: Vec<FrameHash>,
    epoch_id: nyx_core::frame::EpochId,
    epoch_key: &[u8; 32],
    title: &str,
) -> SignedFrame {
    let df = SignedFrame::sign_data_ops(
        author,
        vid,
        seq,
        vec![],
        member_heads,
        epoch_id,
        epoch_key,
        &[DataOp::CreateItem {
            id: ItemId::random(),
            kind: ItemKind::Login,
            title: title.into(),
            fields: BTreeMap::from([("pw".into(), FieldValue::secret("s3cr3t"))]),
            tags: vec![],
            favorite: false,
            created_day: None,
            expires_day: None,
            rotation_days: None,
        }],
    )
    .unwrap();
    store.append_data_frame(&df).unwrap();
    df
}

#[derive(Debug)]
struct SpoofedSigningKey {
    presented_spki: Vec<u8>,
    actual_signer: Arc<DeviceIdentity>,
}

impl SigningKey for SpoofedSigningKey {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        if offered.contains(&SignatureScheme::ED25519) {
            Some(Box::new(SpoofedSigner {
                actual_signer: self.actual_signer.clone(),
            }))
        } else {
            None
        }
    }

    fn public_key(&self) -> Option<SubjectPublicKeyInfoDer<'_>> {
        Some(SubjectPublicKeyInfoDer::from(self.presented_spki.as_slice()))
    }

    fn algorithm(&self) -> SignatureAlgorithm {
        SignatureAlgorithm::ED25519
    }
}

#[derive(Debug)]
struct SpoofedSigner {
    actual_signer: Arc<DeviceIdentity>,
}

impl Signer for SpoofedSigner {
    fn sign(&self, message: &[u8]) -> std::result::Result<Vec<u8>, RustlsError> {
        Ok(self.actual_signer.net_sign_raw(message).to_vec())
    }

    fn scheme(&self) -> SignatureScheme {
        SignatureScheme::ED25519
    }
}

#[derive(Debug)]
struct AcceptAnyServerCertForTest;

impl ServerCertVerifier for AcceptAnyServerCertForTest {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, RustlsError> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, RustlsError> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, RustlsError> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![
            SignatureScheme::ED25519,
            SignatureScheme::ECDSA_NISTP256_SHA256,
            SignatureScheme::RSA_PSS_SHA256,
            SignatureScheme::RSA_PKCS1_SHA256,
        ]
    }
}

struct ChunkedZeros {
    remaining: usize,
    chunk_size: usize,
}

impl Body for ChunkedZeros {
    type Data = Bytes;
    type Error = hyper::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Option<std::result::Result<Frame<Self::Data>, Self::Error>>> {
        if self.remaining == 0 {
            return Poll::Ready(None);
        }
        let n = self.remaining.min(self.chunk_size);
        self.remaining -= n;
        Poll::Ready(Some(Ok(Frame::data(Bytes::from(vec![0x5au8; n])))))
    }

    fn size_hint(&self) -> SizeHint {
        // Deliberately unbounded so hyper emits chunked transfer-encoding with no Content-Length.
        SizeHint::default()
    }
}

// ---------------------------------------------------------------------------
// 1. preauth_flood_bounded
// ---------------------------------------------------------------------------
#[tokio::test(flavor = "multi_thread")]
async fn preauth_flood_bounded() {
    // Part A: Verify PreAuthLimiter bucket map stays strictly bounded <= MAX_RATE_LIMIT_BUCKETS (4096)
    // across 10,000 distinct source IPs.
    let limiter = PreAuthLimiter::new(NetLimits::default());
    for i in 0..10_000u32 {
        let ip = IpAddr::V4(Ipv4Addr::from(0x0b00_0000 + i));
        let g = limiter.try_acquire(ip);
        drop(g);
    }
    assert!(limiter.tracked_bucket_count() <= MAX_RATE_LIMIT_BUCKETS);

    // Part B: Real TCP listener flooded with 1,000 half-open and garbage connections;
    // a legitimate peer still syncs cleanly afterwards.
    let alice = Arc::new(DeviceIdentity::generate());
    let bob = Arc::new(DeviceIdentity::generate());
    let (dir_a, store_a, _dir_b, store_b, vid, k0, _create, add_bob) =
        make_vault_with_bob(&alice, &bob, MemberRole::Editor);
    let m1 = MembershipState::resolve_for_vault(
        Some(vid),
        &[
            store_a.read_member_frames().unwrap()[0].clone(),
            add_bob.clone(),
        ],
    )
    .unwrap();
    add_sample_data_frame(
        &store_a,
        &alice,
        vid,
        1,
        vec![add_bob.hash()],
        m1.current_epoch_id,
        &k0,
        "after-flood",
    );

    let prov = Arc::new(SimpleVaultProvider::new(dir_a.path()));
    prov.register_vault(vid, BTreeMap::new()).unwrap();

    let limits = NetLimits {
        handshake_timeout: Duration::from_millis(100),
        ..NetLimits::default()
    };
    let srv = start_sync_listener(
        "127.0.0.1:0".parse().unwrap(),
        alice.clone(),
        prov.allow_set().clone(),
        prov.clone(),
        limits.clone(),
    )
    .await
    .unwrap();
    let addr = srv.local_addr();

    // Send 1,000 connections in bounded waves (500 half-open silent, 500 garbage payloads)
    // from distinct 127.0.x.y loopback sources so 127.0.0.1 (legitimate peer) stays clean.
    for wave in 0..10u32 {
        let mut sockets = Vec::with_capacity(100);
        for j in 0..100u32 {
            let idx = wave * 100 + j;
            let src_ip = Ipv4Addr::new(
                127,
                0,
                1 + ((idx / 250) as u8),
                1 + ((idx % 250) as u8),
            );
            let sock = TcpSocket::new_v4().unwrap();
            sock.bind(SocketAddr::V4(SocketAddrV4::new(src_ip, 0)))
                .unwrap();
            if let Ok(mut stream) = sock.connect(addr).await {
                if idx % 2 == 0 {
                    // Garbage TLS/HTTP bytes
                    drop(stream.write_all(b"GET / HTTP/1.1\r\nHost: evil\r\n\r\n").await);
                }
                // Keep half-open briefly
                sockets.push(stream);
            }
        }
        tokio::time::sleep(Duration::from_millis(120)).await;
        drop(sockets);
    }

    // Legitimate peer Bob connects from 127.0.0.1 and completes full sync.
    let mut bob_pins = BTreeMap::new();
    let (peer_id, stats) = dial_and_sync(
        addr,
        bob.clone(),
        ServerCertPolicy::SyncPinned(alice.net_id()),
        &store_b,
        &mut bob_pins,
        &limits,
    )
    .await
    .expect("legitimate peer must sync after 1,000-connection preauth flood");
    assert_eq!(peer_id, alice.net_id());
    assert_eq!(stats.data_received, 1);
    assert_eq!(store_b.read_data_frames().unwrap().len(), 1);

    srv.shutdown();
    srv.join().await;
}

// ---------------------------------------------------------------------------
// 1b. preauth_fifo_bounded_under_two_ip_flood
// ---------------------------------------------------------------------------
#[test]
fn preauth_fifo_bounded_under_two_ip_flood() {
    let limiter = PreAuthLimiter::new(NetLimits::default());
    let quiet_ip = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
    let flood_ip = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));

    drop(limiter.try_acquire(quiet_ip));
    for _ in 0..1_000_000 {
        drop(limiter.try_acquire(flood_ip));
    }

    assert_eq!(limiter.tracked_bucket_count(), 2);
    assert_eq!(limiter.tracked_fifo_len(), 2);

    // Also verify IPv4-mapped IPv6 canonicalization shares bucket with IPv4 loopback
    // while isolating distinct mapped private addresses.
    let v4_lo: IpAddr = "127.0.0.1".parse().unwrap();
    let mapped_lo: IpAddr = "::ffff:127.0.0.1".parse().unwrap();
    let mapped_priv: IpAddr = "::ffff:10.0.0.3".parse().unwrap();
    for _ in 0..10 {
        assert!(limiter.try_acquire(mapped_lo).is_some());
    }
    assert!(
        limiter.try_acquire(v4_lo).is_none(),
        "127.0.0.1 must share rate-limit bucket with ::ffff:127.0.0.1"
    );
    assert!(
        limiter.try_acquire(mapped_priv).is_some(),
        "::ffff:10.0.0.3 must remain isolated from ::ffff:127.0.0.1"
    );
    assert_eq!(limiter.tracked_bucket_count(), 4);
    assert_eq!(limiter.tracked_fifo_len(), 4);
}

// ---------------------------------------------------------------------------
// 2. spoofed_key_without_private_key_fails
// ---------------------------------------------------------------------------
#[tokio::test]
async fn spoofed_key_without_private_key_fails() {
    let server_id = Arc::new(DeviceIdentity::generate());
    let real_member = Arc::new(DeviceIdentity::generate());
    let attacker = Arc::new(DeviceIdentity::generate());

    // Client spoofs real_member's SPKI while signing CertificateVerify with attacker's key.
    let allow = Arc::new(std::sync::RwLock::new(BTreeSet::from([real_member.net_id()])));
    let server_cfg = build_server_config(
        server_id.clone(),
        ClientCertPolicy::SyncAllowSet(allow),
        ALPN_SYNC_V2,
    )
    .unwrap();

    let spoofed_spki = encode_ed25519_spki(real_member.net_id());
    let spoofed_ck = Arc::new(CertifiedKey::new(
        vec![CertificateDer::from(spoofed_spki.clone())],
        Arc::new(SpoofedSigningKey {
            presented_spki: spoofed_spki,
            actual_signer: attacker.clone(),
        }),
    ));
    let mut client_cfg = ClientConfig::builder_with_provider(nyx_crypto_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(NyxServerVerifier::new(
            ServerCertPolicy::SyncPinned(server_id.net_id()),
        )))
        .with_client_cert_resolver(Arc::new(AlwaysResolvesClientRawPublicKeys::new(spoofed_ck)));
    client_cfg.alpn_protocols = vec![ALPN_SYNC_V2.to_vec()];
    client_cfg.enable_sni = false;

    let (s_io, c_io) = duplex(64 * 1024);
    let (srv_res, cli_res) = tokio::join!(
        accept_tls_with_alpn(s_io, server_cfg, ALPN_SYNC_V2),
        connect_tls_with_alpn(c_io, Arc::new(client_cfg), ALPN_SYNC_V2),
    );
    assert!(srv_res.is_err(), "server must reject spoofed client SPKI");
    if let Ok((mut cli_tls, _)) = cli_res {
        let mut buf = Vec::new();
        let read_res = cli_tls.read_to_end(&mut buf).await;
        assert!(
            read_res.is_err() || buf.is_empty(),
            "client must receive fatal TLS alert and 0 app bytes after spoofed SPKI"
        );
    }

    // Reverse direction: malicious server spoofs server_id's SPKI but signs with attacker's key.
    let spoofed_srv_spki = encode_ed25519_spki(server_id.net_id());
    let spoofed_srv_ck = Arc::new(CertifiedKey::new(
        vec![CertificateDer::from(spoofed_srv_spki.clone())],
        Arc::new(SpoofedSigningKey {
            presented_spki: spoofed_srv_spki,
            actual_signer: attacker,
        }),
    ));
    let allow2 = Arc::new(std::sync::RwLock::new(BTreeSet::from([real_member.net_id()])));
    let mut rogue_server_cfg = ServerConfig::builder_with_provider(nyx_crypto_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_client_cert_verifier(Arc::new(
            nyx_net::tls::NyxClientVerifier::new(ClientCertPolicy::SyncAllowSet(allow2)),
        ))
        .with_cert_resolver(Arc::new(AlwaysResolvesServerRawPublicKeys::new(
            spoofed_srv_ck,
        )));
    rogue_server_cfg.alpn_protocols = vec![ALPN_SYNC_V2.to_vec()];

    let legit_client_cfg = build_client_config(
        real_member,
        ServerCertPolicy::SyncPinned(server_id.net_id()),
        ALPN_SYNC_V2,
    )
    .unwrap();
    let (s_io2, c_io2) = duplex(64 * 1024);
    let (srv_res2, cli_res2) = tokio::join!(
        accept_tls_with_alpn(s_io2, Arc::new(rogue_server_cfg), ALPN_SYNC_V2),
        connect_tls_with_alpn(c_io2, legit_client_cfg, ALPN_SYNC_V2),
    );
    assert!(srv_res2.is_err());
    assert!(cli_res2.is_err(), "client must reject spoofed server SPKI");
}

// ---------------------------------------------------------------------------
// 3. malformed_spki_rejected
// ---------------------------------------------------------------------------
#[tokio::test]
async fn malformed_spki_rejected() {
    let id = Arc::new(DeviceIdentity::generate());
    let spki = encode_ed25519_spki(id.net_id());

    // 1. Wrong lengths
    assert!(decode_ed25519_spki(&spki[..43]).is_err());
    let mut too_long = spki.clone();
    too_long.push(0x00);
    assert!(decode_ed25519_spki(&too_long).is_err());

    // 2. Wrong OID / prefix
    let mut wrong_oid = spki.clone();
    wrong_oid[8] = 0x71; // mutate Ed25519 OID 1.3.101.112 -> 113
    assert!(decode_ed25519_spki(&wrong_oid).is_err());
    let mut wrong_hdr = spki.clone();
    wrong_hdr[0] = 0x31;
    assert!(decode_ed25519_spki(&wrong_hdr).is_err());
    assert_eq!(&spki[..12], &ED25519_SPKI_PREFIX);

    // 3. Full X.509 certificate generated via rcgen
    let x509 = rcgen::generate_simple_self_signed(vec!["nyx.invalid".into()]).unwrap();
    let x509_der = CertificateDer::from(x509.cert.der().to_vec());
    assert!(decode_ed25519_spki(x509_der.as_ref()).is_err());

    // Also verify NyxServerVerifier & NyxClientVerifier reject all malformed blobs directly
    let srv_verifier = NyxServerVerifier::new(ServerCertPolicy::PairAny);
    let cli_verifier = NyxClientVerifier::new(ClientCertPolicy::SyncAllowSet(Arc::new(
        std::sync::RwLock::new(BTreeSet::from([id.net_id()])),
    )));
    let now = UnixTime::now();
    let sname = placeholder_server_name();
    for bad in [
        CertificateDer::from(spki[..43].to_vec()),
        CertificateDer::from(too_long.clone()),
        CertificateDer::from(wrong_oid.clone()),
        x509_der.clone(),
    ] {
        assert!(
            srv_verifier
                .verify_server_cert(&bad, &[], &sname, &[], now)
                .is_err()
        );
        assert!(
            rustls::server::danger::ClientCertVerifier::verify_client_cert(
                &cli_verifier,
                &bad,
                &[],
                now
            )
            .is_err()
        );
    }
    // Non-empty intermediates must also be rejected
    let valid_cert = CertificateDer::from(spki);
    assert!(
        srv_verifier
            .verify_server_cert(&valid_cert, std::slice::from_ref(&x509_der), &sname, &[], now)
            .is_err()
    );

    // 4. End-to-end TLS handshake where client sends X.509 cert instead of 44-byte RPK
    let server_id = Arc::new(DeviceIdentity::generate());
    let allow = Arc::new(std::sync::RwLock::new(BTreeSet::from([id.net_id()])));
    let server_cfg = build_server_config(
        server_id.clone(),
        ClientCertPolicy::SyncAllowSet(allow),
        ALPN_SYNC_V2,
    )
    .unwrap();
    let bad_ck = Arc::new(CertifiedKey::new(
        vec![x509_der],
        Arc::new(SpoofedSigningKey {
            presented_spki: x509.cert.der().to_vec(),
            actual_signer: id.clone(),
        }),
    ));
    let mut bad_client_cfg = ClientConfig::builder_with_provider(nyx_crypto_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(NyxServerVerifier::new(
            ServerCertPolicy::SyncPinned(server_id.net_id()),
        )))
        .with_client_cert_resolver(Arc::new(AlwaysResolvesClientRawPublicKeys::new(bad_ck)));
    bad_client_cfg.alpn_protocols = vec![ALPN_SYNC_V2.to_vec()];
    bad_client_cfg.enable_sni = false;

    let (s_io, c_io) = duplex(64 * 1024);
    let (srv_res, cli_res) = tokio::join!(
        accept_tls_with_alpn(s_io, server_cfg, ALPN_SYNC_V2),
        connect_tls_with_alpn(c_io, Arc::new(bad_client_cfg), ALPN_SYNC_V2),
    );
    assert!(srv_res.is_err(), "server must reject X.509 cert when RPK is required");
    if let Ok((mut cli_tls, _)) = cli_res {
        let mut buf = Vec::new();
        let read_res = cli_tls.read_to_end(&mut buf).await;
        assert!(
            read_res.is_err() || buf.is_empty(),
            "client must receive fatal TLS alert and 0 app bytes after sending X.509 cert"
        );
    }
}

// ---------------------------------------------------------------------------
// 4. tls12_and_unknown_alpn_rejected
// ---------------------------------------------------------------------------
#[tokio::test]
async fn tls12_and_unknown_alpn_rejected() {
    let server_id = Arc::new(DeviceIdentity::generate());
    let client_id = Arc::new(DeviceIdentity::generate());

    // Explicit verifier invariant checks: raw public keys required, Ed25519 only, client auth mandatory
    let srv_v = NyxServerVerifier::new(ServerCertPolicy::PairAny);
    let cli_v = NyxClientVerifier::new(ClientCertPolicy::SyncAllowSet(Arc::new(
        std::sync::RwLock::new(BTreeSet::new()),
    )));
    assert!(srv_v.requires_raw_public_keys());
    assert_eq!(srv_v.supported_verify_schemes(), vec![SignatureScheme::ED25519]);
    assert!(rustls::server::danger::ClientCertVerifier::requires_raw_public_keys(&cli_v));
    assert!(rustls::server::danger::ClientCertVerifier::client_auth_mandatory(&cli_v));
    assert_eq!(
        rustls::server::danger::ClientCertVerifier::supported_verify_schemes(&cli_v),
        vec![SignatureScheme::ED25519]
    );

    // A. TLS 1.2-only client rejected by Nyx TLS 1.3 server
    let allow = Arc::new(std::sync::RwLock::new(BTreeSet::from([client_id.net_id()])));
    let server_cfg = build_server_config(
        server_id.clone(),
        ClientCertPolicy::SyncAllowSet(allow.clone()),
        ALPN_SYNC_V2,
    )
    .unwrap();
    let mut tls12_client_cfg = ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS12])
    .unwrap()
    .dangerous()
    .with_custom_certificate_verifier(Arc::new(AcceptAnyServerCertForTest))
    .with_no_client_auth();
    tls12_client_cfg.alpn_protocols = vec![ALPN_SYNC_V2.to_vec()];

    let (s_io, c_io) = duplex(64 * 1024);
    let (srv_res, cli_res) = tokio::join!(
        accept_tls_with_alpn(s_io, server_cfg.clone(), ALPN_SYNC_V2),
        tokio_rustls::TlsConnector::from(Arc::new(tls12_client_cfg))
            .connect(placeholder_server_name(), c_io),
    );
    assert!(srv_res.is_err());
    assert!(cli_res.is_err());

    // B. TLS 1.2-only server rejected by Nyx TLS 1.3 client
    let rcgen::CertifiedKey { cert, key_pair } =
        rcgen::generate_simple_self_signed(vec!["nyx.invalid".into()]).unwrap();
    let mut tls12_srv_cfg = ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS12])
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(
        vec![CertificateDer::from(cert.der().to_vec())],
        PrivateKeyDer::try_from(key_pair.serialize_der()).unwrap(),
    )
    .unwrap();
    tls12_srv_cfg.alpn_protocols = vec![ALPN_SYNC_V2.to_vec()];

    let nyx_client_cfg = build_client_config(
        client_id.clone(),
        ServerCertPolicy::PairAny,
        ALPN_SYNC_V2,
    )
    .unwrap();
    let (s_io2, c_io2) = duplex(64 * 1024);
    let (srv_res2, cli_res2) = tokio::join!(
        tokio_rustls::TlsAcceptor::from(Arc::new(tls12_srv_cfg)).accept(s_io2),
        connect_tls_with_alpn(c_io2, nyx_client_cfg, ALPN_SYNC_V2),
    );
    assert!(srv_res2.is_err());
    assert!(cli_res2.is_err());

    // C. Missing ALPN and unknown ALPN rejected on server
    for alpn_opt in [vec![], vec![b"http/1.1".to_vec()], vec![b"nyx/pair/2".to_vec()]] {
        let mut bad_alpn_cli = (*build_client_config(
            client_id.clone(),
            ServerCertPolicy::SyncPinned(server_id.net_id()),
            ALPN_SYNC_V2,
        )
        .unwrap())
        .clone();
        bad_alpn_cli.alpn_protocols = alpn_opt;
        let (s_io3, c_io3) = duplex(64 * 1024);
        let (sr, cr) = tokio::join!(
            accept_tls_with_alpn(s_io3, server_cfg.clone(), ALPN_SYNC_V2),
            connect_tls_with_alpn(c_io3, Arc::new(bad_alpn_cli), ALPN_SYNC_V2),
        );
        assert!(sr.is_err());
        assert!(cr.is_err());
    }
}

// ---------------------------------------------------------------------------
// 5. pairing_mitm_relay_fails
// ---------------------------------------------------------------------------
#[tokio::test]
async fn pairing_mitm_relay_fails() {
    let rec = RecoveryRoot::generate();
    let alice = Arc::new(DeviceIdentity::generate());
    let bob = Arc::new(DeviceIdentity::generate());
    let mallory = Arc::new(DeviceIdentity::generate());

    let (create, vid, _k0) =
        SignedFrame::create_vault(&alice, &rec, "pair-mitm".into(), "alice".into()).unwrap();
    let dir_a = tempfile::tempdir().unwrap();
    let store_a = Arc::new(VaultStore::open(dir_a.path(), vid).unwrap());
    store_a.append_member_frame(&create).unwrap();

    let code = generate_pairing_code();
    let pair_handle = start_pair_listener(
        "127.0.0.1:0".parse().unwrap(),
        alice.clone(),
        store_a.clone(),
        BTreeMap::new(),
        &code,
        MemberRole::Editor,
        NetLimits::default(),
        PAIRING_TTL,
    )
    .await
    .unwrap();
    let approver_addr = pair_handle.local_addr();

    // MitM proxy terminates TLS on both sides (Bob <-> Mallory <-> Alice) and relays bytes.
    let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy_listener.local_addr().unwrap();
    let proxy_gate = PairOfferGate::new(
        &code,
        vid,
        MemberRole::Editor,
        BTreeMap::new(),
        PAIRING_TTL,
    )
    .unwrap();
    let proxy_srv_cfg = build_server_config(
        mallory.clone(),
        ClientCertPolicy::PairLiveOffer(proxy_gate),
        ALPN_PAIR_V2,
    )
    .unwrap();
    let proxy_cli_cfg =
        build_client_config(mallory, ServerCertPolicy::PairAny, ALPN_PAIR_V2).unwrap();

    let proxy_task = tokio::spawn(async move {
        let (bob_tcp, _) = proxy_listener.accept().await.unwrap();
        let (mut bob_tls, _) =
            accept_tls_with_alpn(bob_tcp, proxy_srv_cfg, ALPN_PAIR_V2)
                .await
                .unwrap();
        let alice_tcp = TcpStream::connect(approver_addr).await.unwrap();
        let (mut alice_tls, _) =
            connect_tls_with_alpn(alice_tcp, proxy_cli_cfg, ALPN_PAIR_V2)
                .await
                .unwrap();
        drop(tokio::io::copy_bidirectional(&mut bob_tls, &mut alice_tls).await);
    });

    // Bob dials the MitM proxy with the exact real pairing code (without --expect-fp).
    let join_res = dial_and_pair(
        proxy_addr,
        bob,
        "bob".into(),
        &code,
        None,
        BTreeMap::new(),
        &NetLimits::default(),
    )
    .await;
    assert!(
        join_res.is_err(),
        "MitM TLS-terminating relay must fail EKM channel binding verification"
    );

    drop(proxy_task.await);
    assert_eq!(pair_handle.gate().failed_confirms(), 1);
    assert_eq!(
        store_a.read_member_frames().unwrap().len(),
        1,
        "approver must not append Add frame on MitM relay failure"
    );
    pair_handle.cancel();
    assert!(matches!(pair_handle.wait().await, Err(NetError::PairingBurned)));
}

// ---------------------------------------------------------------------------
// 6. pairing_offer_burns_after_5
// ---------------------------------------------------------------------------
#[tokio::test]
async fn pairing_offer_burns_after_5() {
    let rec = RecoveryRoot::generate();
    let alice = Arc::new(DeviceIdentity::generate());
    let bob = Arc::new(DeviceIdentity::generate());
    let (create, vid, _k0) =
        SignedFrame::create_vault(&alice, &rec, "burn-vault".into(), "alice".into()).unwrap();
    let dir_a = tempfile::tempdir().unwrap();
    let store_a = Arc::new(VaultStore::open(dir_a.path(), vid).unwrap());
    store_a.append_member_frame(&create).unwrap();

    let real_code = generate_pairing_code();
    let wrong_code = generate_pairing_code();

    let handle = start_pair_listener(
        "127.0.0.1:0".parse().unwrap(),
        alice.clone(),
        store_a.clone(),
        BTreeMap::new(),
        &real_code,
        MemberRole::Editor,
        NetLimits::default(),
        PAIRING_TTL,
    )
    .await
    .unwrap();
    let addr = handle.local_addr();

    for attempt in 0..5 {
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
        assert!(res.is_err(), "wrong code attempt {attempt} must fail");
    }
    assert!(!handle.gate().is_live());

    // 6th attempt using the REAL pairing code must be rejected because offer is burned.
    let res6 = dial_and_pair(
        addr,
        bob,
        "bob".into(),
        &real_code,
        Some(alice.net_id()),
        BTreeMap::new(),
        &NetLimits::default(),
    )
    .await;
    assert!(res6.is_err(), "6th attempt after burn must fail even with real code");
    assert!(matches!(handle.wait().await, Err(NetError::PairingBurned)));
    assert_eq!(store_a.read_member_frames().unwrap().len(), 1);
}

// ---------------------------------------------------------------------------
// 7. pairing_offer_expires
// ---------------------------------------------------------------------------
#[tokio::test]
async fn pairing_offer_expires() {
    let rec = RecoveryRoot::generate();
    let alice = Arc::new(DeviceIdentity::generate());
    let bob = Arc::new(DeviceIdentity::generate());
    let (create, vid, _k0) =
        SignedFrame::create_vault(&alice, &rec, "ttl-vault".into(), "alice".into()).unwrap();
    let dir_a = tempfile::tempdir().unwrap();
    let store_a = Arc::new(VaultStore::open(dir_a.path(), vid).unwrap());
    store_a.append_member_frame(&create).unwrap();

    let code = generate_pairing_code();
    let handle = start_pair_listener(
        "127.0.0.1:0".parse().unwrap(),
        alice.clone(),
        store_a.clone(),
        BTreeMap::new(),
        &code,
        MemberRole::Editor,
        NetLimits::default(),
        Duration::from_millis(80),
    )
    .await
    .unwrap();
    let addr = handle.local_addr();
    let gate = handle.gate().clone();

    tokio::time::sleep(Duration::from_millis(160)).await;
    assert!(!gate.is_live(), "offer gate must be expired");

    let res = dial_and_pair(
        addr,
        bob,
        "bob".into(),
        &code,
        Some(alice.net_id()),
        BTreeMap::new(),
        &NetLimits::default(),
    )
    .await;
    assert!(res.is_err(), "dialing expired pairing listener must fail");
    assert!(matches!(handle.wait().await, Err(NetError::PairingBurned)));
    assert_eq!(store_a.read_member_frames().unwrap().len(), 1);
}

// ---------------------------------------------------------------------------
// 8. join_request_net_key_mismatch_rejected
// ---------------------------------------------------------------------------
#[tokio::test]
async fn join_request_net_key_mismatch_rejected() {
    let rec = RecoveryRoot::generate();
    let alice = Arc::new(DeviceIdentity::generate());
    let key_a = Arc::new(DeviceIdentity::generate());
    let key_b = Arc::new(DeviceIdentity::generate());

    let (create, vid, _k0) =
        SignedFrame::create_vault(&alice, &rec, "mismatch-vault".into(), "alice".into()).unwrap();
    let dir_a = tempfile::tempdir().unwrap();
    let store_a = Arc::new(VaultStore::open(dir_a.path(), vid).unwrap());
    store_a.append_member_frame(&create).unwrap();

    let code = generate_pairing_code();
    let handle = start_pair_listener(
        "127.0.0.1:0".parse().unwrap(),
        alice.clone(),
        store_a.clone(),
        BTreeMap::new(),
        &code,
        MemberRole::Editor,
        NetLimits::default(),
        PAIRING_TTL,
    )
    .await
    .unwrap();
    let addr = handle.local_addr();

    // Client authenticates TLS with key_a, computes matching EKM channel binding for key_a,
    // completes SPAKE2 with the real code, and sends JoinRequest claiming key_b.net_id().
    let client_cfg = build_client_config(
        key_a.clone(),
        ServerCertPolicy::PairPinned(alice.net_id()),
        ALPN_PAIR_V2,
    )
    .unwrap();
    let tcp = TcpStream::connect(addr).await.unwrap();
    let (mut tls, server_net_id) =
        connect_tls_with_alpn(tcp, client_cfg, ALPN_PAIR_V2)
            .await
            .unwrap();
    assert_eq!(server_net_id, alice.net_id());

    let binding = pairing_channel_binding(tls.get_ref().1, key_a.net_id(), server_net_id).unwrap();
    let mut offer = PairingOffer::from_code(&code).unwrap();
    let mut pins = BTreeMap::new();
    let res = offer
        .run_joiner_verified(
            &mut tls,
            &key_b,
            "spoofed-bob".into(),
            &mut pins,
            &binding,
            server_net_id,
        )
        .await;
    assert!(
        res.is_err(),
        "approver must reject JoinRequest whose net_key != TLS peer_net_id"
    );
    assert_eq!(handle.gate().failed_confirms(), 1);
    assert_eq!(store_a.read_member_frames().unwrap().len(), 1);

    handle.cancel();
    assert!(matches!(handle.wait().await, Err(NetError::PairingBurned)));
}

// ---------------------------------------------------------------------------
// 9. welcome_from_non_author_rejected
// ---------------------------------------------------------------------------
#[tokio::test]
async fn welcome_from_non_author_rejected() {
    let alice = Arc::new(DeviceIdentity::generate());
    let mallory = Arc::new(DeviceIdentity::generate());
    let bob = Arc::new(DeviceIdentity::generate());

    // Alice creates vault and adds Mallory as Owner, then Alice adds Bob as Editor.
    let rec = RecoveryRoot::generate();
    let (create, vid, k0) =
        SignedFrame::create_vault(&alice, &rec, "author-check".into(), "alice".into()).unwrap();
    let m0 = MembershipState::resolve_for_vault(Some(vid), std::slice::from_ref(&create)).unwrap();

    let add_mallory = SignedFrame::sign_device(
        &alice,
        vid,
        2,
        vec![create.hash()],
        FrameBody::Member(MemberOp::Add {
            member: mallory.public_bundle(),
            role: MemberRole::Owner,
            device_name: "mallory".into(),
            join_consent: sign_join_consent(&mallory, vid, MemberRole::Owner),
            rewrap: Some((
                m0.current_epoch_id,
                hybrid_seal(
                    mallory.kem_secret().public(),
                    &wrap_aad(m0.current_epoch_id),
                    &*k0,
                )
                .unwrap(),
            )),
        }),
    )
    .unwrap();

    let add_bob_by_alice = SignedFrame::sign_device(
        &alice,
        vid,
        3,
        vec![add_mallory.hash()],
        FrameBody::Member(MemberOp::Add {
            member: bob.public_bundle(),
            role: MemberRole::Editor,
            device_name: "bob".into(),
            join_consent: sign_join_consent(&bob, vid, MemberRole::Editor),
            rewrap: Some((
                m0.current_epoch_id,
                hybrid_seal(
                    bob.kem_secret().public(),
                    &wrap_aad(m0.current_epoch_id),
                    &*k0,
                )
                .unwrap(),
            )),
        }),
    )
    .unwrap();

    // Mallory's store already contains add_bob authored by Alice, NOT Mallory!
    let dir_m = tempfile::tempdir().unwrap();
    let store_m = Arc::new(VaultStore::open(dir_m.path(), vid).unwrap());
    store_m.append_member_frame(&create).unwrap();
    store_m.append_member_frame(&add_mallory).unwrap();
    store_m.append_member_frame(&add_bob_by_alice).unwrap();

    let code = generate_pairing_code();
    let handle = start_pair_listener(
        "127.0.0.1:0".parse().unwrap(),
        mallory.clone(),
        store_m,
        BTreeMap::new(),
        &code,
        MemberRole::Editor,
        NetLimits::default(),
        PAIRING_TTL,
    )
    .await
    .unwrap();
    let addr = handle.local_addr();

    // Bob connects over TLS authenticated to Mallory, receives Welcome where Bob's Add was
    // authored by Alice (net_key != Mallory's TLS key) -> Bob MUST reject!
    let mut bob_pins = BTreeMap::new();
    let res = dial_and_pair(
        addr,
        bob,
        "bob".into(),
        &code,
        Some(mallory.net_id()),
        bob_pins.clone(),
        &NetLimits::default(),
    )
    .await;
    assert!(
        matches!(res, Err(NetError::Sync(SyncError::Rejected(_)))),
        "joiner must reject Welcome when Add author net_key != TLS server net_id, got {res:?}"
    );
    bob_pins.clear();

    handle.cancel();
    drop(handle.wait().await);
}

// ---------------------------------------------------------------------------
// 10. removed_peer_handshake_fails
// ---------------------------------------------------------------------------
#[tokio::test]
async fn removed_peer_handshake_fails() {
    let alice = Arc::new(DeviceIdentity::generate());
    let bob = Arc::new(DeviceIdentity::generate());
    let (dir_a, store_a, _dir_b, store_b, vid, k0, _create, add_bob) =
        make_vault_with_bob(&alice, &bob, MemberRole::Editor);

    let prov = Arc::new(SimpleVaultProvider::new(dir_a.path()));
    prov.register_vault(vid, BTreeMap::new()).unwrap();
    assert!(prov.allow_set().contains(&bob.net_id()));

    let srv = start_sync_listener(
        "127.0.0.1:0".parse().unwrap(),
        alice.clone(),
        prov.allow_set().clone(),
        prov.clone(),
        NetLimits::default(),
    )
    .await
    .unwrap();
    let addr = srv.local_addr();

    // Before removal: Bob syncs cleanly.
    let mut bob_pins = BTreeMap::new();
    let (_, stats) = dial_and_sync(
        addr,
        bob.clone(),
        ServerCertPolicy::SyncPinned(alice.net_id()),
        &store_b,
        &mut bob_pins,
        &NetLimits::default(),
    )
    .await
    .unwrap();
    assert_eq!(stats.members_received, 0);

    // Alice removes Bob and rebuilds allow-set.
    let m1 = MembershipState::resolve_for_vault(
        Some(vid),
        &store_a.read_member_frames().unwrap(),
    )
    .unwrap();
    let mut recips: Vec<&nyx_crypto::kem::HybridKemPublic> = m1
        .active_members
        .iter()
        .filter(|(kid, m)| **kid != bob.sign_id() && m.role.can_read_raw_secrets())
        .map(|(_, m)| &m.bundle.kem_key)
        .collect();
    recips.push(&m1.recovery_root.kem_key);
    let (new_epoch, _) = nyx_core::frame::EpochBundle::mint(
        m1.current_epoch() + 1,
        &recips,
        Some((m1.current_epoch_id, &k0)),
    )
    .unwrap();
    let remove_bob = SignedFrame::sign_device(
        &alice,
        vid,
        3,
        vec![add_bob.hash()],
        FrameBody::Member(MemberOp::Remove {
            target: bob.sign_id(),
            cutoff_data_head: None,
            new_epoch,
        }),
    )
    .unwrap();
    store_a.append_member_frame(&remove_bob).unwrap();
    prov.rebuild_allow_set().unwrap();
    assert!(!prov.allow_set().contains(&bob.net_id()));

    // After removal: Bob's TLS handshake must fail (in TLS 1.3 client receives server's
    // UnknownCA alert on first read, surfaced via NetError::Tls or NetError::Sync(SyncError::Io)).
    let err = dial_and_sync(
        addr,
        bob,
        ServerCertPolicy::SyncPinned(alice.net_id()),
        &store_b,
        &mut bob_pins,
        &NetLimits::default(),
    )
    .await
    .unwrap_err();
    let is_tls_reject = match &err {
        NetError::Tls(_) => true,
        NetError::Sync(SyncError::Io(ioe)) => {
            ioe.to_string().contains("UnknownCA") || ioe.kind() == io::ErrorKind::InvalidData
        }
        NetError::Io(ioe) => {
            ioe.to_string().contains("UnknownCA") || ioe.kind() == io::ErrorKind::InvalidData
        }
        _ => false,
    };
    assert!(
        is_tls_reject,
        "expected TLS UnknownCA handshake rejection for removed peer, got {err:?}"
    );

    srv.shutdown();
    srv.join().await;
}

// ---------------------------------------------------------------------------
// 11. member_of_a_cannot_sync_b
// ---------------------------------------------------------------------------
#[tokio::test]
async fn member_of_a_cannot_sync_b() {
    let alice = Arc::new(DeviceIdentity::generate());
    let bob = Arc::new(DeviceIdentity::generate());
    let rec = RecoveryRoot::generate();

    // Shared root dir for Alice hosting both Vault A (Alice + Bob) and Vault B (Alice only).
    let dir_a = tempfile::tempdir().unwrap();
    let (create_a, vid_a, k0_a) =
        SignedFrame::create_vault(&alice, &rec, "vault-a".into(), "alice".into()).unwrap();
    let m0_a =
        MembershipState::resolve_for_vault(Some(vid_a), std::slice::from_ref(&create_a)).unwrap();
    let add_bob = SignedFrame::sign_device(
        &alice,
        vid_a,
        2,
        vec![create_a.hash()],
        FrameBody::Member(MemberOp::Add {
            member: bob.public_bundle(),
            role: MemberRole::Editor,
            device_name: "bob".into(),
            join_consent: sign_join_consent(&bob, vid_a, MemberRole::Editor),
            rewrap: Some((
                m0_a.current_epoch_id,
                hybrid_seal(
                    bob.kem_secret().public(),
                    &wrap_aad(m0_a.current_epoch_id),
                    &*k0_a,
                )
                .unwrap(),
            )),
        }),
    )
    .unwrap();
    let store_a = VaultStore::open(dir_a.path(), vid_a).unwrap();
    store_a.append_member_frame(&create_a).unwrap();
    store_a.append_member_frame(&add_bob).unwrap();
    let m1_a = MembershipState::resolve_for_vault(
        Some(vid_a),
        &[create_a.clone(), add_bob.clone()],
    )
    .unwrap();
    add_sample_data_frame(
        &store_a,
        &alice,
        vid_a,
        1,
        vec![add_bob.hash()],
        m1_a.current_epoch_id,
        &k0_a,
        "secret-in-a",
    );

    // Vault B: Alice only
    let (create_b, vid_b, k0_b) =
        SignedFrame::create_vault(&alice, &rec, "vault-b".into(), "alice".into()).unwrap();
    let m0_b =
        MembershipState::resolve_for_vault(Some(vid_b), std::slice::from_ref(&create_b)).unwrap();
    let store_b = VaultStore::open(dir_a.path(), vid_b).unwrap();
    store_b.append_member_frame(&create_b).unwrap();
    add_sample_data_frame(
        &store_b,
        &alice,
        vid_b,
        1,
        vec![create_b.hash()],
        m0_b.current_epoch_id,
        &k0_b,
        "secret-in-b",
    );

    let prov = Arc::new(SimpleVaultProvider::new(dir_a.path()));
    prov.register_vault(vid_a, BTreeMap::new()).unwrap();
    prov.register_vault(vid_b, BTreeMap::new()).unwrap();

    let srv = start_sync_listener(
        "127.0.0.1:0".parse().unwrap(),
        alice.clone(),
        prov.allow_set().clone(),
        prov.clone(),
        NetLimits::default(),
    )
    .await
    .unwrap();
    let addr = srv.local_addr();

    // Bob's local copy of Vault A succeeds.
    let dir_bob = tempfile::tempdir().unwrap();
    let bob_store_a = VaultStore::open(dir_bob.path(), vid_a).unwrap();
    bob_store_a.append_member_frame(&create_a).unwrap();
    bob_store_a.append_member_frame(&add_bob).unwrap();
    let mut pins = BTreeMap::new();
    let (_, stats_a) = dial_and_sync(
        addr,
        bob.clone(),
        ServerCertPolicy::SyncPinned(alice.net_id()),
        &bob_store_a,
        &mut pins,
        &NetLimits::default(),
    )
    .await
    .unwrap();
    assert_eq!(stats_a.data_received, 1);

    // Bob attempts to sync Vault B (not a member of B) -> MUST fail!
    let bob_store_b = VaultStore::open(dir_bob.path(), vid_b).unwrap();
    let mut pins_b = BTreeMap::new();
    let err_b = dial_and_sync(
        addr,
        bob,
        ServerCertPolicy::SyncPinned(alice.net_id()),
        &bob_store_b,
        &mut pins_b,
        &NetLimits::default(),
    )
    .await
    .unwrap_err();
    assert!(
        matches!(err_b, NetError::Sync(_) | NetError::Io(_) | NetError::Rejected(_)),
        "expected sync rejection on Vault B, got {err_b:?}"
    );
    assert!(bob_store_b.read_member_frames().unwrap().is_empty());
    assert!(bob_store_b.read_data_frames().unwrap().is_empty());

    srv.shutdown();
    srv.join().await;
}

// ---------------------------------------------------------------------------
// 12. unknown_vault_indistinguishable
// ---------------------------------------------------------------------------
#[tokio::test]
async fn unknown_vault_indistinguishable() {
    let alice = Arc::new(DeviceIdentity::generate());
    let bob = Arc::new(DeviceIdentity::generate());
    let rec = RecoveryRoot::generate();

    let dir_a = tempfile::tempdir().unwrap();
    let (create_a, vid_a, k0_a) =
        SignedFrame::create_vault(&alice, &rec, "vault-a".into(), "alice".into()).unwrap();
    let m0_a =
        MembershipState::resolve_for_vault(Some(vid_a), std::slice::from_ref(&create_a)).unwrap();
    let add_bob = SignedFrame::sign_device(
        &alice,
        vid_a,
        2,
        vec![create_a.hash()],
        FrameBody::Member(MemberOp::Add {
            member: bob.public_bundle(),
            role: MemberRole::Editor,
            device_name: "bob".into(),
            join_consent: sign_join_consent(&bob, vid_a, MemberRole::Editor),
            rewrap: Some((
                m0_a.current_epoch_id,
                hybrid_seal(
                    bob.kem_secret().public(),
                    &wrap_aad(m0_a.current_epoch_id),
                    &*k0_a,
                )
                .unwrap(),
            )),
        }),
    )
    .unwrap();
    let store_a = VaultStore::open(dir_a.path(), vid_a).unwrap();
    store_a.append_member_frame(&create_a).unwrap();
    store_a.append_member_frame(&add_bob).unwrap();

    // Known Vault B where Bob is NOT a member.
    let (create_b, vid_b, _k0_b) =
        SignedFrame::create_vault(&alice, &rec, "vault-b".into(), "alice".into()).unwrap();
    let store_b = VaultStore::open(dir_a.path(), vid_b).unwrap();
    store_b.append_member_frame(&create_b).unwrap();

    let (create_unknown, unknown_vid, _k0_u) =
        SignedFrame::create_vault(&alice, &rec, "unknown-vault".into(), "alice".into()).unwrap();

    let prov = Arc::new(SimpleVaultProvider::new(dir_a.path()));
    prov.register_vault(vid_a, BTreeMap::new()).unwrap();
    prov.register_vault(vid_b, BTreeMap::new()).unwrap();

    let srv = start_sync_listener(
        "127.0.0.1:0".parse().unwrap(),
        alice.clone(),
        prov.allow_set().clone(),
        prov.clone(),
        NetLimits::default(),
    )
    .await
    .unwrap();
    let addr = srv.local_addr();

    // Probe wire behavior directly at the TLS layer after sending 16-byte VaultId:
    async fn probe_wire_response(
        addr: SocketAddr,
        bob: Arc<DeviceIdentity>,
        alice_id: KeyId,
        vid: VaultId,
    ) -> (Vec<u8>, std::result::Result<usize, io::ErrorKind>) {
        let cfg = build_client_config(bob, ServerCertPolicy::SyncPinned(alice_id), ALPN_SYNC_V2)
            .unwrap();
        let tcp = TcpStream::connect(addr).await.unwrap();
        let (mut tls, _) = connect_tls_with_alpn(tcp, cfg, ALPN_SYNC_V2).await.unwrap();
        tls.write_all(&vid.0).await.unwrap();
        tls.flush().await.unwrap();
        let mut received = Vec::new();
        let res = tls.read_to_end(&mut received).await.map_err(|e| e.kind());
        (received, res)
    }

    let (bytes_unauth, eof_unauth) =
        probe_wire_response(addr, bob.clone(), alice.net_id(), vid_b).await;
    let (bytes_unknown, eof_unknown) =
        probe_wire_response(addr, bob.clone(), alice.net_id(), unknown_vid).await;

    assert!(bytes_unauth.is_empty(), "unauthorized vault must send 0 app bytes");
    assert!(bytes_unknown.is_empty(), "unknown vault must send 0 app bytes");
    assert_eq!(eof_unauth, Ok(0), "expected clean TLS close_notify");
    assert_eq!(eof_unknown, Ok(0), "expected clean TLS close_notify");
    assert_eq!(bytes_unauth, bytes_unknown);
    assert_eq!(eof_unauth, eof_unknown);

    // Also compare dial_and_sync error shape for both cases with valid local genesis frames
    // so run_sync_session reaches the wire and observes the server's response.
    let dir_probe = tempfile::tempdir().unwrap();
    let st_unauth = VaultStore::open(dir_probe.path(), vid_b).unwrap();
    st_unauth.append_member_frame(&create_b).unwrap();
    let st_unknown = VaultStore::open(dir_probe.path(), unknown_vid).unwrap();
    st_unknown.append_member_frame(&create_unknown).unwrap();
    let mut pins1 = BTreeMap::new();
    let mut pins2 = BTreeMap::new();
    let err_unauth = dial_and_sync(
        addr,
        bob.clone(),
        ServerCertPolicy::SyncPinned(alice.net_id()),
        &st_unauth,
        &mut pins1,
        &NetLimits::default(),
    )
    .await
    .unwrap_err();
    let err_unknown = dial_and_sync(
        addr,
        bob,
        ServerCertPolicy::SyncPinned(alice.net_id()),
        &st_unknown,
        &mut pins2,
        &NetLimits::default(),
    )
    .await
    .unwrap_err();

    let kind_of = |e: &NetError| match e {
        NetError::Sync(SyncError::Io(ioe)) => format!("SyncIo:{:?}", ioe.kind()),
        other => format!("Other:{other}"),
    };
    assert_eq!(kind_of(&err_unauth), kind_of(&err_unknown));

    srv.shutdown();
    srv.join().await;
}

// ---------------------------------------------------------------------------
// 13. remote_redirect_refused
// ---------------------------------------------------------------------------
#[tokio::test(flavor = "multi_thread")]
async fn remote_redirect_refused() {
    let target_hits = Arc::new(AtomicUsize::new(0));
    let target_hits_srv = target_hits.clone();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let srv_task = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let io = TokioIo::new(stream);
            let hits = target_hits_srv.clone();
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<Incoming>| {
                    let hits = hits.clone();
                    async move {
                        let path = req.uri().path().to_string();
                        drop(req.into_body().collect().await);
                        if path.starts_with("/target") {
                            hits.fetch_add(1, Ordering::SeqCst);
                            return Ok::<_, hyper::Error>(
                                Response::builder()
                                    .status(StatusCode::OK)
                                    .body(Full::new(Bytes::from_static(b"followed")))
                                    .unwrap(),
                            );
                        }
                        let status = if path.starts_with("/r301") {
                            StatusCode::MOVED_PERMANENTLY
                        } else if path.starts_with("/r302") {
                            StatusCode::FOUND
                        } else if path.starts_with("/r307") {
                            StatusCode::TEMPORARY_REDIRECT
                        } else {
                            StatusCode::PERMANENT_REDIRECT
                        };
                        Ok(Response::builder()
                            .status(status)
                            .header("location", format!("http://{addr}/target/secret"))
                            .body(Full::new(Bytes::new()))
                            .unwrap())
                    }
                });
                drop(
                    ServerBuilder::new(hyper_util::rt::TokioExecutor::new())
                        .serve_connection(io, svc)
                        .await,
                );
            });
        }
    });

    let vid = "0123456789abcdef0123456789abcdef";
    let h64 = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let key = format!("{vid}/m/{h64}.nyx");

    tokio::task::spawn_blocking(move || {
        for prefix in ["r301", "r302", "r307", "r308"] {
            let cfg = HttpRemoteConfig::new(format!("http://{addr}/{prefix}"), "tok")
                .with_allow_http_loopback(true);
            let mut store = HttpObjectStore::new(cfg).unwrap();
            assert!(matches!(store.get(&key), Err(SyncError::Rejected(_))));
            assert!(matches!(
                store.put_if_absent(&key, b"data"),
                Err(SyncError::Rejected(_))
            ));
            assert!(matches!(
                store.put_overwrite(&key, b"data"),
                Err(SyncError::Rejected(_))
            ));
            assert!(matches!(
                store.list(&format!("{vid}/m/")),
                Err(SyncError::Rejected(_))
            ));
            assert!(matches!(store.delete(&key), Err(SyncError::Rejected(_))));
        }
    })
    .await
    .unwrap();

    assert_eq!(
        target_hits.load(Ordering::SeqCst),
        0,
        "redirect target must never be requested"
    );
    srv_task.abort();
}

// ---------------------------------------------------------------------------
// 14. remote_private_ip_refused
// ---------------------------------------------------------------------------
#[tokio::test(flavor = "multi_thread")]
async fn remote_private_ip_refused() {
    let disallowed_urls = [
        ("https://10.0.0.1/", false),
        ("https://10.255.255.254/", true),
        ("https://172.16.0.1/", false),
        ("https://172.31.255.1/", true),
        ("https://192.168.1.1/", false),
        ("https://169.254.169.254/", true),
        ("https://100.64.0.1/", true),
        ("https://127.0.0.1/", false),
        ("http://127.0.0.1:8080/", false),
        ("http://localhost:8080/", false),
        ("https://[::ffff:10.0.0.1]/", true),
        ("https://[::ffff:172.16.0.1]/", true),
        ("https://[::ffff:192.168.1.1]/", true),
        ("https://[::ffff:169.254.169.254]/", true),
        ("https://[::ffff:127.0.0.1]/", false),
        ("https://[::1]/", false),
        ("https://[fc00::1]/", true),
        ("https://[fe80::1]/", true),
        ("http://93.184.216.34/", true),
        ("https://user:pass@93.184.216.34/", false),
        ("ftp://93.184.216.34/", false),
    ];

    for (url, allow_loopback) in disallowed_urls {
        let cfg = HttpRemoteConfig::new(url, "tok").with_allow_http_loopback(allow_loopback);
        let res = HttpObjectStore::connect(cfg).await;
        assert!(
            matches!(res, Err(NetError::InvalidUrl(_))),
            "expected SSRF InvalidUrl rejection for {url} (allow_loopback={allow_loopback}), got {res:?}"
        );
    }

    // Also verify is_disallowed_ip helper directly across the same IP classes.
    assert!(is_disallowed_ip("10.1.2.3".parse().unwrap(), true));
    assert!(is_disallowed_ip("172.16.0.1".parse().unwrap(), true));
    assert!(is_disallowed_ip("192.168.0.1".parse().unwrap(), true));
    assert!(is_disallowed_ip("169.254.169.254".parse().unwrap(), true));
    assert!(is_disallowed_ip("127.0.0.1".parse().unwrap(), false));
    assert!(is_disallowed_ip("::ffff:10.0.0.1".parse().unwrap(), true));
}

// ---------------------------------------------------------------------------
// 15. lan_beacon_from_non_member_never_syncs
// ---------------------------------------------------------------------------
struct TestLanProvider {
    inner: Arc<SimpleVaultProvider>,
    keys: Mutex<Vec<(VaultId, Zeroizing<[u8; 32]>)>>,
}

impl SyncVaultProvider for TestLanProvider {
    fn open_vault(&self, vault_id: VaultId) -> NetResult<Option<SyncVaultContext>> {
        self.inner.open_vault(vault_id)
    }

    fn on_sync_complete(
        &self,
        vault_id: VaultId,
        peer_net_id: KeyId,
        updated_pins: BTreeMap<KeyId, FrameHash>,
        stats: &nyx_sync::protocol::SyncStats,
    ) -> NetResult<()> {
        self.inner
            .on_sync_complete(vault_id, peer_net_id, updated_pins, stats)
    }
}

impl nyx_net::discovery::LanDiscoveryProvider for TestLanProvider {
    fn unlocked_vault_epoch_keys(&self) -> NetResult<Vec<(VaultId, Zeroizing<[u8; 32]>)>> {
        Ok(self.keys.lock().unwrap().clone())
    }
}

#[tokio::test]
async fn lan_beacon_from_non_member_never_syncs() {
    let alice = Arc::new(DeviceIdentity::generate());
    let mallory = Arc::new(DeviceIdentity::generate());
    let rec = RecoveryRoot::generate();

    let (create, vid, k0) =
        SignedFrame::create_vault(&alice, &rec, "alice-vault".into(), "alice".into()).unwrap();
    let dir_a = tempfile::tempdir().unwrap();
    let store_a = VaultStore::open(dir_a.path(), vid).unwrap();
    store_a.append_member_frame(&create).unwrap();

    let inner_prov = Arc::new(SimpleVaultProvider::new(dir_a.path()));
    inner_prov.register_vault(vid, BTreeMap::new()).unwrap();
    let lan_prov = Arc::new(TestLanProvider {
        inner: inner_prov.clone(),
        keys: Mutex::new(vec![(vid, k0)]),
    });

    // Mallory sets up a TCP listener to detect if Alice ever dials her in response to a forged beacon.
    let rogue_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let rogue_port = rogue_listener.local_addr().unwrap().port();
    let rogue_hits = Arc::new(AtomicUsize::new(0));
    let rogue_hits_bg = rogue_hits.clone();
    let rogue_task = tokio::spawn(async move {
        while let Ok((_s, _)) = rogue_listener.accept().await {
            rogue_hits_bg.fetch_add(1, Ordering::SeqCst);
        }
    });

    // 1. Direct process_beacon_packet test with forged tag / rogue vault beacon
    let forged_pkt = encode_beacon(rogue_port, [0x44; 16], &[(vid, [0xff; 32])]).unwrap();
    let rogue_vid = VaultId([0x77; 16]);
    let rogue_vault_pkt = encode_beacon(rogue_port, [0x55; 16], &[(rogue_vid, [0x12; 32])]).unwrap();
    let cd = Arc::new(Mutex::new(LanCooldownTracker::new(LAN_DIAL_COOLDOWN)));

    let matched1 = process_beacon_packet(
        &forged_pkt,
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        alice.clone(),
        inner_prov.allow_set().clone(),
        lan_prov.clone(),
        cd.clone(),
        NetLimits::default(),
    )
    .await
    .unwrap();
    assert!(matched1.is_empty());

    let matched2 = process_beacon_packet(
        &rogue_vault_pkt,
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        alice.clone(),
        inner_prov.allow_set().clone(),
        lan_prov.clone(),
        cd,
        NetLimits::default(),
    )
    .await
    .unwrap();
    assert!(matched2.is_empty());

    // 2. Real UDP receiver via spawn_lan_discovery_on: send Mallory's forged beacons over UDP
    let udp_probe = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let recv_port_sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let recv_addr = recv_port_sock.local_addr().unwrap();
    drop(recv_port_sock);

    let lan_handle = spawn_lan_discovery_on(
        recv_addr,
        SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)),
        None,
        0,
        alice.clone(),
        inner_prov.allow_set().clone(),
        lan_prov,
        NetLimits::default(),
    )
    .await
    .unwrap();

    udp_probe.send_to(&forged_pkt, recv_addr).await.unwrap();
    udp_probe.send_to(&rogue_vault_pkt, recv_addr).await.unwrap();
    tokio::time::sleep(Duration::from_millis(120)).await;

    assert_eq!(
        rogue_hits.load(Ordering::SeqCst),
        0,
        "non-member LAN beacon must never trigger a dial or sync"
    );
    assert!(!inner_prov.allow_set().contains(&mallory.net_id()));

    lan_handle.shutdown();
    lan_handle.join().await;
    rogue_task.abort();
}

// ---------------------------------------------------------------------------
// 16. oversized_object_rejected
// ---------------------------------------------------------------------------
#[tokio::test(flavor = "multi_thread")]
async fn oversized_object_rejected() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let vid = "0123456789abcdef0123456789abcdef";
    let h_cl = "1111111111111111111111111111111111111111111111111111111111111111";
    let h_chunk = "2222222222222222222222222222222222222222222222222222222222222222";
    let key_cl = format!("{vid}/d/{h_cl}.nyx");
    let key_chunk = format!("{vid}/d/{h_chunk}.nyx");

    let key_cl_srv = key_cl.clone();
    let srv_task = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let io = TokioIo::new(stream);
            let k_cl = key_cl_srv.clone();
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<Incoming>| {
                    let k_cl = k_cl.clone();
                    async move {
                        let path = req.uri().path().to_string();
                        drop(req.into_body().collect().await);
                        if path == format!("/o/{k_cl}") {
                            // Explicit Content-Length > 16 MiB
                            let body = Full::new(Bytes::from(vec![0x11u8; MAX_OBJECT_BYTES + 1]))
                                .map_err(|never| match never {})
                                .boxed();
                            return Ok::<_, hyper::Error>(
                                Response::builder()
                                    .status(StatusCode::OK)
                                    .header("content-length", (MAX_OBJECT_BYTES + 1).to_string())
                                    .body(body)
                                    .unwrap(),
                            );
                        }
                        // Chunked transfer encoding WITHOUT Content-Length > 16 MiB
                        let body = ChunkedZeros {
                            remaining: MAX_OBJECT_BYTES + 4096,
                            chunk_size: 256 * 1024,
                        }
                        .boxed();
                        Ok(Response::builder()
                            .status(StatusCode::OK)
                            .body(body)
                            .unwrap())
                    }
                });
                drop(
                    ServerBuilder::new(hyper_util::rt::TokioExecutor::new())
                        .serve_connection(io, svc)
                        .await,
                );
            });
        }
    });

    tokio::task::spawn_blocking(move || {
        let cfg = HttpRemoteConfig::new(format!("http://{addr}/"), "tok")
            .with_allow_http_loopback(true);
        let mut store = HttpObjectStore::new(cfg).unwrap();

        // Both Content-Length > 16 MiB and chunked > 16 MiB must be rejected.
        assert!(
            matches!(store.get(&key_cl), Err(SyncError::Rejected(_))),
            "Content-Length > 16 MiB must be rejected"
        );
        assert!(
            matches!(store.get(&key_chunk), Err(SyncError::Rejected(_))),
            "chunked body > 16 MiB without Content-Length must be rejected"
        );

        // Local puts > 16 MiB are also rejected before hitting the wire.
        let huge = vec![0u8; MAX_OBJECT_BYTES + 1];
        assert!(matches!(
            store.put_if_absent(&key_cl, &huge),
            Err(SyncError::Rejected(_))
        ));
        assert!(matches!(
            store.put_overwrite(&key_cl, &huge),
            Err(SyncError::Rejected(_))
        ));
    })
    .await
    .unwrap();

    srv_task.abort();
}

// ---------------------------------------------------------------------------
// 17. foreign_keys_quarantined
// ---------------------------------------------------------------------------
#[tokio::test(flavor = "multi_thread")]
async fn foreign_keys_quarantined() {
    let rec = RecoveryRoot::generate();
    let alice = DeviceIdentity::generate();
    let (create, vid, _k0) =
        SignedFrame::create_vault(&alice, &rec, "quarantine-vault".into(), "alice".into()).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let store = VaultStore::open(dir.path(), vid).unwrap();
    store.append_member_frame(&create).unwrap();

    let vid_hex = vid.to_hex();
    let other_vid = "ffffffffffffffffffffffffffffffff";
    let h64 = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
    let wrong_prefix_key = format!("{other_vid}/m/{h64}.nyx");
    let bad_suffix_key = format!("{vid_hex}/m/{h64}.head");
    let bad_head_suffix = format!("{vid_hex}/h/{h64}.nyx");
    let bad_bucket = format!("{vid_hex}/x/{h64}.nyx");
    let bad_hex_len = format!("{vid_hex}/d/deadbeef.nyx");
    let traversal = format!("{vid_hex}/m/../{h64}.nyx");

    let objects: Arc<Mutex<BTreeMap<String, Vec<u8>>>> = Arc::new(Mutex::new(BTreeMap::new()));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let objs_srv = objects.clone();
    let vid_hex_srv = vid_hex.clone();
    let bad_keys_m = vec![wrong_prefix_key.clone(), bad_suffix_key, traversal];
    let bad_keys_d = vec![bad_bucket, bad_hex_len];
    let bad_keys_h = vec![bad_head_suffix];

    let srv_task = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let io = TokioIo::new(stream);
            let objs = objs_srv.clone();
            let vhex = vid_hex_srv.clone();
            let bm = bad_keys_m.clone();
            let bd = bad_keys_d.clone();
            let bh = bad_keys_h.clone();
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<Incoming>| {
                    let objs = objs.clone();
                    let vhex = vhex.clone();
                    let bm = bm.clone();
                    let bd = bd.clone();
                    let bh = bh.clone();
                    async move {
                        let path = req.uri().path().to_string();
                        let query = req.uri().query().unwrap_or("").to_string();
                        let method = req.method().clone();
                        let body = req.into_body().collect().await.unwrap().to_bytes();

                        if path == "/l" {
                            let prefix = url::form_urlencoded::parse(query.as_bytes())
                                .find(|(k, _)| k == "prefix")
                                .map(|(_, v)| v.into_owned())
                                .unwrap_or_default();
                            let mut keys: Vec<String> = objs
                                .lock()
                                .unwrap()
                                .keys()
                                .filter(|k| k.starts_with(&prefix))
                                .cloned()
                                .collect();
                            if prefix == format!("{vhex}/m/") {
                                keys.extend(bm);
                            } else if prefix == format!("{vhex}/d/") {
                                keys.extend(bd);
                            } else if prefix == format!("{vhex}/h/") {
                                keys.extend(bh);
                            }
                            let json = serde_json::json!({ "keys": keys, "next": null });
                            return Ok::<_, hyper::Error>(
                                Response::builder()
                                    .status(StatusCode::OK)
                                    .body(Full::new(Bytes::from(json.to_string())))
                                    .unwrap(),
                            );
                        }

                        if let Some(key) = path.strip_prefix("/o/") {
                            match method.as_str() {
                                "PUT" => {
                                    objs.lock().unwrap().insert(key.to_string(), body.to_vec());
                                    return Ok(Response::builder()
                                        .status(StatusCode::CREATED)
                                        .body(Full::new(Bytes::new()))
                                        .unwrap());
                                }
                                "GET" => {
                                    let val = objs.lock().unwrap().get(key).cloned();
                                    return match val {
                                        Some(v) => Ok(Response::builder()
                                            .status(StatusCode::OK)
                                            .body(Full::new(Bytes::from(v)))
                                            .unwrap()),
                                        None => Ok(Response::builder()
                                            .status(StatusCode::NOT_FOUND)
                                            .body(Full::new(Bytes::new()))
                                            .unwrap()),
                                    };
                                }
                                _ => {}
                            }
                        }

                        Ok(Response::builder()
                            .status(StatusCode::NOT_FOUND)
                            .body(Full::new(Bytes::new()))
                            .unwrap())
                    }
                });
                drop(
                    ServerBuilder::new(hyper_util::rt::TokioExecutor::new())
                        .serve_connection(io, svc)
                        .await,
                );
            });
        }
    });

    tokio::task::spawn_blocking(move || {
        let cfg = HttpRemoteConfig::new(format!("http://{addr}/"), "tok")
            .with_allow_http_loopback(true);
        let mut remote = HttpObjectStore::new(cfg).unwrap();

        // Direct list() drops all 3 invalid/foreign keys under m/ and records count.
        let listed = remote.list(&format!("{vid_hex}/m/")).unwrap();
        assert!(listed.is_empty());
        assert_eq!(remote.take_quarantined_list_keys(), 3);

        // Full sync_with_remote aggregates quarantined list keys across m/, d/, h/ (3 + 2 + 1 = 6).
        let mut anchor = RemoteAnchor::default();
        let mut pins = BTreeMap::new();
        let report =
            sync_with_remote(&store, &mut remote, &mut anchor, &mut pins, Some(&alice)).unwrap();
        assert_eq!(report.pushed_members, 1);
        assert_eq!(report.quarantined_objects, 6);
        assert!(!objects.lock().unwrap().contains_key(&wrong_prefix_key));
    })
    .await
    .unwrap();

    srv_task.abort();
}

// ---------------------------------------------------------------------------
// 18. concurrent_put_if_absent_single_winner
// ---------------------------------------------------------------------------
#[tokio::test(flavor = "multi_thread")]
async fn concurrent_put_if_absent_single_winner() {
    let objects: Arc<Mutex<BTreeMap<String, Vec<u8>>>> = Arc::new(Mutex::new(BTreeMap::new()));
    let retry_412_attempts = Arc::new(AtomicUsize::new(0));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let vid = "0123456789abcdef0123456789abcdef";
    let h_race = "3333333333333333333333333333333333333333333333333333333333333333";
    let h_retry_same = "4444444444444444444444444444444444444444444444444444444444444444";
    let h_retry_diff = "5555555555555555555555555555555555555555555555555555555555555555";
    let race_key = format!("{vid}/m/{h_race}.nyx");
    let retry_same_key = format!("{vid}/m/{h_retry_same}.nyx");
    let retry_diff_key = format!("{vid}/m/{h_retry_diff}.nyx");

    let objs_srv = objects.clone();
    let retry_srv = retry_412_attempts.clone();
    let rsk_srv = retry_same_key.clone();
    let rdk_srv = retry_diff_key.clone();

    let srv_task = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let io = TokioIo::new(stream);
            let objs = objs_srv.clone();
            let retries = retry_srv.clone();
            let rsk = rsk_srv.clone();
            let rdk = rdk_srv.clone();
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<Incoming>| {
                    let objs = objs.clone();
                    let retries = retries.clone();
                    let rsk = rsk.clone();
                    let rdk = rdk.clone();
                    async move {
                        let path = req.uri().path().to_string();
                        let method = req.method().clone();
                        let if_none_match = req.headers().contains_key("if-none-match");
                        let body = req.into_body().collect().await.unwrap().to_bytes();

                        if let Some(key) = path.strip_prefix("/o/") {
                            if method == "PUT" && if_none_match {
                                if key == rsk {
                                    let n = retries.fetch_add(1, Ordering::SeqCst);
                                    if n == 0 {
                                        // Prior request wrote the object, then returned 503 before client saw 201.
                                        objs.lock().unwrap().insert(key.to_string(), body.to_vec());
                                        return Ok::<_, hyper::Error>(
                                            Response::builder()
                                                .status(StatusCode::SERVICE_UNAVAILABLE)
                                                .body(Full::new(Bytes::new()))
                                                .unwrap(),
                                        );
                                    }
                                    return Ok(Response::builder()
                                        .status(StatusCode::PRECONDITION_FAILED)
                                        .body(Full::new(Bytes::new()))
                                        .unwrap());
                                }
                                if key == rdk {
                                    let mut map = objs.lock().unwrap();
                                    if !map.contains_key(key) {
                                        // Another writer wrote DIFFERENT bytes, and this attempt gets 503 then 412.
                                        map.insert(key.to_string(), b"different-winner".to_vec());
                                        return Ok(Response::builder()
                                            .status(StatusCode::SERVICE_UNAVAILABLE)
                                            .body(Full::new(Bytes::new()))
                                            .unwrap());
                                    }
                                    return Ok(Response::builder()
                                        .status(StatusCode::PRECONDITION_FAILED)
                                        .body(Full::new(Bytes::new()))
                                        .unwrap());
                                }

                                let mut map = objs.lock().unwrap();
                                if map.contains_key(key) {
                                    return Ok(Response::builder()
                                        .status(StatusCode::PRECONDITION_FAILED)
                                        .body(Full::new(Bytes::new()))
                                        .unwrap());
                                }
                                map.insert(key.to_string(), body.to_vec());
                                return Ok(Response::builder()
                                    .status(StatusCode::CREATED)
                                    .body(Full::new(Bytes::new()))
                                    .unwrap());
                            } else if method == "GET" {
                                let data = objs.lock().unwrap().get(key).cloned();
                                return match data {
                                    Some(d) => Ok(Response::builder()
                                        .status(StatusCode::OK)
                                        .body(Full::new(Bytes::from(d)))
                                        .unwrap()),
                                    None => Ok(Response::builder()
                                        .status(StatusCode::NOT_FOUND)
                                        .body(Full::new(Bytes::new()))
                                        .unwrap()),
                                };
                            }
                        }
                        Ok(Response::builder()
                            .status(StatusCode::NOT_FOUND)
                            .body(Full::new(Bytes::new()))
                            .unwrap())
                    }
                });
                drop(
                    ServerBuilder::new(hyper_util::rt::TokioExecutor::new())
                        .serve_connection(io, svc)
                        .await,
                );
            });
        }
    });

    // Part A: 16 concurrent put_if_absent calls for the same key -> exactly 1 winner.
    let barrier = Arc::new(std::sync::Barrier::new(16));
    let mut handles = Vec::with_capacity(16);
    for i in 0..16u8 {
        let b = barrier.clone();
        let k = race_key.clone();
        handles.push(tokio::task::spawn_blocking(move || {
            let mut cfg = HttpRemoteConfig::new(format!("http://{addr}/"), "tok")
                .with_allow_http_loopback(true);
            cfg.retry_delays = [
                Duration::from_millis(5),
                Duration::from_millis(5),
                Duration::from_millis(5),
            ];
            let mut store = HttpObjectStore::new(cfg).unwrap();
            b.wait();
            store.put_if_absent(&k, &[i; 32]).unwrap()
        }));
    }

    let mut wins = 0usize;
    for h in handles {
        if h.await.unwrap() {
            wins += 1;
        }
    }
    assert_eq!(wins, 1, "concurrent put_if_absent must have exactly 1 winner");

    // Part B: 412 on retry triggers GET + byte-compare:
    // - identical bytes -> Ok(true)
    // - different bytes -> Ok(false)
    tokio::task::spawn_blocking(move || {
        let mut cfg = HttpRemoteConfig::new(format!("http://{addr}/"), "tok")
            .with_allow_http_loopback(true);
        cfg.retry_delays = [
            Duration::from_millis(5),
            Duration::from_millis(5),
            Duration::from_millis(5),
        ];
        let mut store = HttpObjectStore::new(cfg).unwrap();
        assert!(
            store.put_if_absent(&retry_same_key, b"our-payload").unwrap(),
            "412 on retry with identical remote bytes must return Ok(true)"
        );
        assert!(
            !store.put_if_absent(&retry_diff_key, b"our-payload").unwrap(),
            "412 on retry with differing remote bytes must return Ok(false)"
        );
    })
    .await
    .unwrap();

    srv_task.abort();
}

// ---------------------------------------------------------------------------
// 19. beacon_has_no_vault_or_name_bytes
// ---------------------------------------------------------------------------
#[test]
fn beacon_has_no_vault_or_name_bytes() {
    let devices: Vec<(String, Arc<DeviceIdentity>)> = (0..4)
        .map(|i| {
            (
                format!("SecretDeviceName-{i}"),
                Arc::new(DeviceIdentity::generate()),
            )
        })
        .collect();

    let vaults: Vec<(VaultId, [u8; 32])> = (0..4)
        .map(|i| {
            let vid = VaultId([0x20 + i as u8; 16]);
            let mut ek = [0u8; 32];
            for (idx, b) in ek.iter_mut().enumerate() {
                *b = 0x80u8.wrapping_add(i as u8 * 17).wrapping_add(idx as u8);
            }
            (vid, ek)
        })
        .collect();

    for count in 1..=4 {
        let nonce = [0x5au8; 16];
        let pkt = encode_beacon(47475, nonce, &vaults[..count]).unwrap();
        let expected_len = 19 + 16 * count;
        assert_eq!(pkt.len(), expected_len);
        assert!((35..=83).contains(&pkt.len()));
        assert_eq!(pkt[0], LAN_BEACON_VERSION);

        for (vid, ek) in &vaults[..count] {
            // Raw VaultId bytes (16 bytes) and 8-byte prefixes must not appear
            assert!(!pkt.windows(16).any(|w| w == vid.0));
            assert!(!pkt.windows(8).any(|w| w == &vid.0[..8]));
            // Hex VaultId must not appear
            let vhex = vid.to_hex();
            assert!(!pkt.windows(vhex.len()).any(|w| w == vhex.as_bytes()));
            // Raw epoch key bytes must not appear
            assert!(!pkt.windows(16).any(|w| w == &ek[..16]));
            assert!(!pkt.windows(16).any(|w| w == &ek[16..]));
        }

        for (name, dev) in &devices {
            assert!(!pkt.windows(name.len()).any(|w| w == name.as_bytes()));
            assert!(!pkt.windows(32).any(|w| w == dev.sign_id().0));
            assert!(!pkt.windows(32).any(|w| w == dev.net_id().0));
            assert!(!pkt.windows(16).any(|w| w == &dev.sign_id().0[..16]));
            assert!(!pkt.windows(16).any(|w| w == &dev.net_id().0[..16]));
        }
    }

    // Two beacons for the exact same vault set with distinct nonces must differ in all tag bytes.
    let pkt_a = encode_beacon(47475, [0x01; 16], &vaults[..2]).unwrap();
    let pkt_b = encode_beacon(47475, [0x02; 16], &vaults[..2]).unwrap();
    assert_ne!(&pkt_a[19..], &pkt_b[19..]);
}

#[tokio::test]
async fn lan_unauthenticated_flood_is_rate_limited_and_uses_cached_discovery_keys() {
    struct CountingLanProvider {
        inner: Arc<SimpleVaultProvider>,
        disc_keys: Vec<(VaultId, Zeroizing<[u8; 32]>)>,
        epoch_key_calls: Arc<AtomicUsize>,
        disc_key_calls: Arc<AtomicUsize>,
    }

    impl nyx_net::sync_transport::SyncVaultProvider for CountingLanProvider {
        fn open_vault(&self, vault_id: VaultId) -> NetResult<Option<SyncVaultContext>> {
            self.inner.open_vault(vault_id)
        }

        fn on_sync_complete(
            &self,
            vault_id: VaultId,
            peer_net_id: KeyId,
            updated_pins: BTreeMap<KeyId, FrameHash>,
            stats: &nyx_sync::protocol::SyncStats,
        ) -> NetResult<()> {
            self.inner
                .on_sync_complete(vault_id, peer_net_id, updated_pins, stats)
        }
    }

    impl nyx_net::discovery::LanDiscoveryProvider for CountingLanProvider {
        fn unlocked_vault_epoch_keys(&self) -> NetResult<Vec<(VaultId, Zeroizing<[u8; 32]>)>> {
            self.epoch_key_calls.fetch_add(1, Ordering::SeqCst);
            Ok(Vec::new())
        }

        fn unlocked_vault_discovery_keys(&self) -> NetResult<Vec<(VaultId, Zeroizing<[u8; 32]>)>> {
            self.disc_key_calls.fetch_add(1, Ordering::SeqCst);
            Ok(self.disc_keys.clone())
        }
    }

    let alice = Arc::new(DeviceIdentity::generate());
    let rec = RecoveryRoot::generate();
    let (create, vid, k0) =
        SignedFrame::create_vault(&alice, &rec, "lan-flood".into(), "alice".into()).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let store = VaultStore::open(dir.path(), vid).unwrap();
    store.append_member_frame(&create).unwrap();

    let inner = Arc::new(SimpleVaultProvider::new(dir.path()));
    inner.register_vault(vid, BTreeMap::new()).unwrap();
    let epoch_calls = Arc::new(AtomicUsize::new(0));
    let disc_calls = Arc::new(AtomicUsize::new(0));
    let prov = Arc::new(CountingLanProvider {
        inner: inner.clone(),
        disc_keys: vec![(vid, nyx_net::discovery::derive_discovery_key(&k0, vid))],
        epoch_key_calls: epoch_calls.clone(),
        disc_key_calls: disc_calls.clone(),
    });

    let probe = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let tmp_sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let recv_addr = tmp_sock.local_addr().unwrap();
    drop(tmp_sock);

    let handle = spawn_lan_discovery_on(
        recv_addr,
        SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)),
        None,
        0,
        alice.clone(),
        inner.allow_set().clone(),
        prov,
        NetLimits::default(),
    )
    .await
    .unwrap();

    // Flood 100 valid-length unauthenticated beacons from 127.0.0.1.
    let forged = encode_beacon(47475, [0xaa; 16], &[(vid, [0xff; 32])]).unwrap();
    for _ in 0..100 {
        probe.send_to(&forged, recv_addr).await.unwrap();
    }
    tokio::time::sleep(Duration::from_millis(150)).await;
    handle.shutdown();
    handle.join().await;

    assert_eq!(
        epoch_calls.load(Ordering::SeqCst),
        0,
        "receiver must never invoke expensive unlocked_vault_epoch_keys()"
    );
    let hits = disc_calls.load(Ordering::SeqCst);
    assert!(
        hits > 0 && hits <= nyx_net::LAN_PACKET_RATE_MAX as usize,
        "expected per-source rate limit to cap discovery key checks to <= {}, got {hits}",
        nyx_net::LAN_PACKET_RATE_MAX
    );
}
