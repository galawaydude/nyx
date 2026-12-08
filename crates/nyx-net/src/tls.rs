#![forbid(unsafe_code)]

//! RFC 7250 Ed25519 Raw Public Keys & Mutual TLS 1.3 transport configuration.

use crate::pair_transport::PairOfferGate;
use crate::{NetError, Result};
use nyx_crypto::keys::{DeviceIdentity, KeyId};
use rustls::client::AlwaysResolvesClientRawPublicKeys;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{
    CryptoProvider, WebPkiSupportedAlgorithms, aws_lc_rs, verify_tls13_signature_with_raw_key,
};
use rustls::pki_types::{CertificateDer, ServerName, SubjectPublicKeyInfoDer, UnixTime};
use rustls::server::AlwaysResolvesServerRawPublicKeys;
use rustls::server::NoServerSessionStorage;
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::sign::{CertifiedKey, Signer, SigningKey};
use rustls::{
    CertificateError, ClientConfig, CommonState, DistinguishedName, PeerIncompatible,
    PeerMisbehaved, ProtocolVersion, ServerConfig, SignatureAlgorithm, SignatureScheme,
};
use std::collections::BTreeSet;
use std::sync::{Arc, RwLock};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio_rustls::{LazyConfigAcceptor, TlsConnector};

/// DER SubjectPublicKeyInfo prefix for an Ed25519 public key (RFC 8410 / RFC 7250).
pub const ED25519_SPKI_PREFIX: [u8; 12] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];
pub const ED25519_SPKI_LEN: usize = 44;

pub const ALPN_SYNC_V2: &[u8] = b"nyx/sync/2";
pub const ALPN_PAIR_V2: &[u8] = b"nyx/pair/2";
pub const ALPN_SEND_V1: &[u8] = b"nyx/send/1";
pub const PAIRING_EKM_LABEL: &[u8] = b"EXPORTER-nyx-pair-v2";
pub const SNI_PLACEHOLDER: &str = "nyx.invalid";

/// Encode a 32-byte Ed25519 `net_key` as a 44-byte RFC 7250 SubjectPublicKeyInfo DER blob.
pub fn encode_ed25519_spki(net_key: KeyId) -> Vec<u8> {
    let mut out = Vec::with_capacity(ED25519_SPKI_LEN);
    out.extend_from_slice(&ED25519_SPKI_PREFIX);
    out.extend_from_slice(&net_key.0);
    out
}

/// Strictly decode a 44-byte Ed25519 SubjectPublicKeyInfo DER blob without an ASN.1 parser.
pub fn decode_ed25519_spki(der: &[u8]) -> Result<KeyId> {
    if der.len() != ED25519_SPKI_LEN || der[..12] != ED25519_SPKI_PREFIX {
        return Err(NetError::Rejected(
            "invalid Ed25519 RFC 7250 raw public key SPKI".into(),
        ));
    }
    let mut key = [0u8; 32];
    key.copy_from_slice(&der[12..ED25519_SPKI_LEN]);
    Ok(KeyId(key))
}

fn decode_ed25519_spki_rustls(der: &[u8]) -> std::result::Result<KeyId, rustls::Error> {
    decode_ed25519_spki(der)
        .map_err(|_| rustls::Error::InvalidCertificate(CertificateError::BadEncoding))
}

/// Return the placeholder server name used when SNI is disabled.
pub fn placeholder_server_name() -> ServerName<'static> {
    ServerName::try_from(SNI_PLACEHOLDER).expect("valid static placeholder DNS name")
}

/// Rustls `CryptoProvider` locked strictly to `X25519MLKEM768` and TLS 1.3 AEAD suites.
pub fn nyx_crypto_provider() -> Arc<CryptoProvider> {
    let mut provider = aws_lc_rs::default_provider();
    provider.kx_groups = vec![aws_lc_rs::kx_group::X25519MLKEM768];
    provider.cipher_suites = vec![
        aws_lc_rs::cipher_suite::TLS13_CHACHA20_POLY1305_SHA256,
        aws_lc_rs::cipher_suite::TLS13_AES_256_GCM_SHA384,
    ];
    Arc::new(provider)
}

/// `rustls::sign::SigningKey` backed by `DeviceIdentity::net_sign_raw` (`ED25519` only).
#[derive(Debug)]
pub struct NyxNetSigningKey {
    identity: Arc<DeviceIdentity>,
    spki: Vec<u8>,
}

impl NyxNetSigningKey {
    pub fn new(identity: Arc<DeviceIdentity>) -> Self {
        let spki = encode_ed25519_spki(identity.net_id());
        Self { identity, spki }
    }
}

impl SigningKey for NyxNetSigningKey {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        if offered.contains(&SignatureScheme::ED25519) {
            Some(Box::new(NyxNetSigner {
                identity: self.identity.clone(),
            }))
        } else {
            None
        }
    }

    fn public_key(&self) -> Option<SubjectPublicKeyInfoDer<'_>> {
        Some(SubjectPublicKeyInfoDer::from(self.spki.as_slice()))
    }

    fn algorithm(&self) -> SignatureAlgorithm {
        SignatureAlgorithm::ED25519
    }
}

/// `rustls::sign::Signer` delegating raw Ed25519 TLS `CertificateVerify` signing to `net_sign_raw`.
#[derive(Debug)]
pub struct NyxNetSigner {
    identity: Arc<DeviceIdentity>,
}

impl Signer for NyxNetSigner {
    fn sign(&self, message: &[u8]) -> std::result::Result<Vec<u8>, rustls::Error> {
        Ok(self.identity.net_sign_raw(message).to_vec())
    }

    fn scheme(&self) -> SignatureScheme {
        SignatureScheme::ED25519
    }
}

/// Construct a `CertifiedKey` containing the RFC 7250 44-byte Ed25519 SPKI and `NyxNetSigningKey`.
pub fn build_certified_key(identity: Arc<DeviceIdentity>) -> Arc<CertifiedKey> {
    let spki = encode_ed25519_spki(identity.net_id());
    Arc::new(CertifiedKey::new(
        vec![CertificateDer::from(spki)],
        Arc::new(NyxNetSigningKey::new(identity)),
    ))
}

#[derive(Debug, Clone)]
pub enum ServerCertPolicy {
    SyncPinned(KeyId),
    SyncAllowSet(Arc<RwLock<BTreeSet<KeyId>>>),
    PairAny,
    PairPinned(KeyId),
}

#[derive(Debug, Clone)]
pub enum ClientCertPolicy {
    SyncAllowSet(Arc<RwLock<BTreeSet<KeyId>>>),
    PairLiveOffer(Arc<PairOfferGate>),
    /// Accept any well-formed 44-byte Ed25519 raw public key (throwaway receiver identity for `nyx/send/1`).
    SendAny,
}

/// Custom `ServerCertVerifier` enforcing RFC 7250 Ed25519 raw public keys, TLS 1.3 only, and policy.
#[derive(Debug)]
pub struct NyxServerVerifier {
    policy: ServerCertPolicy,
    sig_algs: WebPkiSupportedAlgorithms,
}

impl NyxServerVerifier {
    pub fn new(policy: ServerCertPolicy) -> Self {
        Self {
            policy,
            sig_algs: nyx_crypto_provider().signature_verification_algorithms,
        }
    }
}

impl ServerCertVerifier for NyxServerVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        if !intermediates.is_empty() {
            return Err(rustls::Error::InvalidCertificate(
                CertificateError::BadEncoding,
            ));
        }
        let peer_id = decode_ed25519_spki_rustls(end_entity.as_ref())?;
        let allowed = match &self.policy {
            ServerCertPolicy::SyncPinned(expected) | ServerCertPolicy::PairPinned(expected) => {
                peer_id == *expected
            }
            ServerCertPolicy::SyncAllowSet(set) => {
                let guard = set
                    .read()
                    .map_err(|_| rustls::Error::General("allow set lock poisoned".into()))?;
                guard.contains(&peer_id)
            }
            ServerCertPolicy::PairAny => true,
        };
        if !allowed {
            return Err(rustls::Error::InvalidCertificate(
                CertificateError::UnknownIssuer,
            ));
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::PeerIncompatible(
            PeerIncompatible::Tls12NotOffered,
        ))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        if dss.scheme != SignatureScheme::ED25519 {
            return Err(PeerMisbehaved::SignedHandshakeWithUnadvertisedSigScheme.into());
        }
        let _ = decode_ed25519_spki_rustls(cert.as_ref())?;
        verify_tls13_signature_with_raw_key(
            message,
            &SubjectPublicKeyInfoDer::from(cert.as_ref()),
            dss,
            &self.sig_algs,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ED25519]
    }

    fn requires_raw_public_keys(&self) -> bool {
        true
    }
}

/// Custom `ClientCertVerifier` enforcing mandatory mutual TLS 1.3 with RFC 7250 Ed25519 raw public keys.
#[derive(Debug)]
pub struct NyxClientVerifier {
    policy: ClientCertPolicy,
    sig_algs: WebPkiSupportedAlgorithms,
}

impl NyxClientVerifier {
    pub fn new(policy: ClientCertPolicy) -> Self {
        Self {
            policy,
            sig_algs: nyx_crypto_provider().signature_verification_algorithms,
        }
    }
}

impl ClientCertVerifier for NyxClientVerifier {
    fn offer_client_auth(&self) -> bool {
        true
    }

    fn client_auth_mandatory(&self) -> bool {
        true
    }

    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> std::result::Result<ClientCertVerified, rustls::Error> {
        if !intermediates.is_empty() {
            return Err(rustls::Error::InvalidCertificate(
                CertificateError::BadEncoding,
            ));
        }
        let peer_id = decode_ed25519_spki_rustls(end_entity.as_ref())?;
        let allowed = match &self.policy {
            ClientCertPolicy::SyncAllowSet(set) => {
                let guard = set
                    .read()
                    .map_err(|_| rustls::Error::General("allow set lock poisoned".into()))?;
                guard.contains(&peer_id)
            }
            ClientCertPolicy::PairLiveOffer(gate) => gate.is_live(),
            ClientCertPolicy::SendAny => true,
        };
        if !allowed {
            return Err(rustls::Error::InvalidCertificate(
                CertificateError::UnknownIssuer,
            ));
        }
        Ok(ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::PeerIncompatible(
            PeerIncompatible::Tls12NotOffered,
        ))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        if dss.scheme != SignatureScheme::ED25519 {
            return Err(PeerMisbehaved::SignedHandshakeWithUnadvertisedSigScheme.into());
        }
        let _ = decode_ed25519_spki_rustls(cert.as_ref())?;
        verify_tls13_signature_with_raw_key(
            message,
            &SubjectPublicKeyInfoDer::from(cert.as_ref()),
            dss,
            &self.sig_algs,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ED25519]
    }

    fn requires_raw_public_keys(&self) -> bool {
        true
    }
}

/// Build a hardened TLS 1.3-only `ServerConfig` with RFC 7250 raw public keys and strict ALPN.
pub fn build_server_config(
    identity: Arc<DeviceIdentity>,
    policy: ClientCertPolicy,
    alpn: &[u8],
) -> Result<Arc<ServerConfig>> {
    let ck = build_certified_key(identity);
    let mut cfg = ServerConfig::builder_with_provider(nyx_crypto_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_client_cert_verifier(Arc::new(NyxClientVerifier::new(policy)))
        .with_cert_resolver(Arc::new(AlwaysResolvesServerRawPublicKeys::new(ck)));
    cfg.alpn_protocols = vec![alpn.to_vec()];
    cfg.session_storage = Arc::new(NoServerSessionStorage {});
    cfg.send_tls13_tickets = 0;
    cfg.max_early_data_size = 0;
    Ok(Arc::new(cfg))
}

/// Build a hardened TLS 1.3-only `ClientConfig` with RFC 7250 raw public keys and strict ALPN.
pub fn build_client_config(
    identity: Arc<DeviceIdentity>,
    policy: ServerCertPolicy,
    alpn: &[u8],
) -> Result<Arc<ClientConfig>> {
    let ck = build_certified_key(identity);
    let mut cfg = ClientConfig::builder_with_provider(nyx_crypto_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(NyxServerVerifier::new(policy)))
        .with_client_cert_resolver(Arc::new(AlwaysResolvesClientRawPublicKeys::new(ck)));
    cfg.alpn_protocols = vec![alpn.to_vec()];
    cfg.resumption = rustls::client::Resumption::disabled();
    cfg.enable_sni = false;
    cfg.enable_early_data = false;
    Ok(Arc::new(cfg))
}

/// Verify post-handshake TLS 1.3 invariants and re-derive the peer `KeyId` from `peer_certificates()[0]`.
pub fn verify_post_handshake(conn: &CommonState, expected_alpn: &[u8]) -> Result<KeyId> {
    if conn.protocol_version() != Some(ProtocolVersion::TLSv1_3) {
        return Err(NetError::Rejected(
            "TLS connection did not negotiate TLS 1.3".into(),
        ));
    }
    if conn.alpn_protocol() != Some(expected_alpn) {
        return Err(NetError::Rejected(
            "TLS connection ALPN missing or mismatched".into(),
        ));
    }
    let certs = conn
        .peer_certificates()
        .ok_or_else(|| NetError::Rejected("missing peer raw public key".into()))?;
    if certs.len() != 1 {
        return Err(NetError::Rejected(
            "expected exactly one raw public key from peer".into(),
        ));
    }
    decode_ed25519_spki(certs[0].as_ref())
}

/// Server-side TLS 1.3 accept using `LazyConfigAcceptor` to multiplex multiple ALPN protocols
/// on a single TCP listener, selecting the matching `ServerConfig` before completing handshake.
pub async fn accept_tls_multi<IO>(
    io: IO,
    configs: &[(&[u8], Arc<ServerConfig>)],
) -> Result<(tokio_rustls::server::TlsStream<IO>, KeyId, Vec<u8>)>
where
    IO: AsyncRead + AsyncWrite + Unpin,
{
    let acceptor = LazyConfigAcceptor::new(rustls::server::Acceptor::default(), io);
    let start = acceptor.await?;
    let selected = start.client_hello().alpn().and_then(|mut iter| {
        iter.find_map(|proto| {
            configs
                .iter()
                .find(|(alpn, _)| *alpn == proto)
                .map(|(alpn, cfg)| (alpn.to_vec(), cfg.clone()))
        })
    });
    let Some((chosen_alpn, server_config)) = selected else {
        let mut raw_io = start.io;
        drop(raw_io.shutdown().await);
        return Err(NetError::Rejected(
            "client hello missing or mismatched ALPN".into(),
        ));
    };
    let tls = start.into_stream(server_config).await?;
    let peer_net_id = {
        let (_, conn) = tls.get_ref();
        verify_post_handshake(conn, &chosen_alpn)?
    };
    Ok((tls, peer_net_id, chosen_alpn))
}

/// Server-side TLS 1.3 accept using `LazyConfigAcceptor` to inspect ClientHello ALPN before committing.
pub async fn accept_tls_with_alpn<IO>(
    io: IO,
    server_config: Arc<ServerConfig>,
    expected_alpn: &[u8],
) -> Result<(tokio_rustls::server::TlsStream<IO>, KeyId)>
where
    IO: AsyncRead + AsyncWrite + Unpin,
{
    let (tls, peer_net_id, _) = accept_tls_multi(io, &[(expected_alpn, server_config)]).await?;
    Ok((tls, peer_net_id))
}

/// Client-side TLS 1.3 connect with post-handshake ALPN, version, and peer raw public key re-extraction.
pub async fn connect_tls_with_alpn<IO>(
    io: IO,
    client_config: Arc<ClientConfig>,
    expected_alpn: &[u8],
) -> Result<(tokio_rustls::client::TlsStream<IO>, KeyId)>
where
    IO: AsyncRead + AsyncWrite + Unpin,
{
    let connector = TlsConnector::from(client_config);
    let tls = connector.connect(placeholder_server_name(), io).await?;
    let peer_net_id = {
        let (_, conn) = tls.get_ref();
        verify_post_handshake(conn, expected_alpn)?
    };
    Ok((tls, peer_net_id))
}

/// Compute the 106-byte pairing channel binding:
/// `b"nyx/pair/2" || ekm(32, label="EXPORTER-nyx-pair-v2", ctx=None) || joiner_net_id || approver_net_id`.
pub fn pairing_channel_binding<D>(
    conn: &rustls::ConnectionCommon<D>,
    joiner_net_id: KeyId,
    approver_net_id: KeyId,
) -> Result<Vec<u8>> {
    let mut ekm = [0u8; 32];
    let out = conn.export_keying_material(&mut ekm, PAIRING_EKM_LABEL, None)?;
    let mut binding = Vec::with_capacity(ALPN_PAIR_V2.len() + 32 + 32 + 32);
    binding.extend_from_slice(ALPN_PAIR_V2);
    binding.extend_from_slice(out);
    binding.extend_from_slice(&joiner_net_id.0);
    binding.extend_from_slice(&approver_net_id.0);
    Ok(binding)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::NamedGroup;
    use tokio::io::duplex;

    #[test]
    fn spki_roundtrip_and_rejects_malformed() {
        let id = DeviceIdentity::generate();
        let spki = encode_ed25519_spki(id.net_id());
        assert_eq!(spki.len(), 44);
        assert_eq!(&spki[..12], &ED25519_SPKI_PREFIX);
        assert_eq!(decode_ed25519_spki(&spki).unwrap(), id.net_id());

        // Wrong length
        assert!(decode_ed25519_spki(&spki[..43]).is_err());
        let mut too_long = spki.clone();
        too_long.push(0);
        assert!(decode_ed25519_spki(&too_long).is_err());

        // Wrong prefix / OID
        let mut bad_prefix = spki.clone();
        bad_prefix[7] ^= 0x01;
        assert!(decode_ed25519_spki(&bad_prefix).is_err());

        // X.509 cert via rcgen is rejected
        let cert = rcgen::generate_simple_self_signed(vec!["nyx.invalid".into()]).unwrap();
        assert!(decode_ed25519_spki(cert.cert.der()).is_err());
    }

    #[test]
    fn crypto_provider_only_x25519mlkem768_and_tls13_suites() {
        let provider = nyx_crypto_provider();
        assert_eq!(provider.kx_groups.len(), 1);
        assert_eq!(provider.kx_groups[0].name(), NamedGroup::X25519MLKEM768);
        assert_eq!(provider.cipher_suites.len(), 2);
    }

    #[tokio::test]
    async fn mutual_tls13_handshake_and_ekm_binding_match() {
        let server_id = Arc::new(DeviceIdentity::generate());
        let client_id = Arc::new(DeviceIdentity::generate());

        let allow = Arc::new(RwLock::new(BTreeSet::from([client_id.net_id()])));
        let server_cfg = build_server_config(
            server_id.clone(),
            ClientCertPolicy::SyncAllowSet(allow),
            ALPN_SYNC_V2,
        )
        .unwrap();
        let client_cfg = build_client_config(
            client_id.clone(),
            ServerCertPolicy::SyncPinned(server_id.net_id()),
            ALPN_SYNC_V2,
        )
        .unwrap();

        let (s_io, c_io) = duplex(64 * 1024);
        let (srv_res, cli_res) = tokio::join!(
            accept_tls_with_alpn(s_io, server_cfg, ALPN_SYNC_V2),
            connect_tls_with_alpn(c_io, client_cfg, ALPN_SYNC_V2),
        );
        let (srv_tls, seen_client) = srv_res.unwrap();
        let (cli_tls, seen_server) = cli_res.unwrap();
        assert_eq!(seen_client, client_id.net_id());
        assert_eq!(seen_server, server_id.net_id());

        let srv_bind =
            pairing_channel_binding(srv_tls.get_ref().1, client_id.net_id(), server_id.net_id())
                .unwrap();
        let cli_bind =
            pairing_channel_binding(cli_tls.get_ref().1, client_id.net_id(), server_id.net_id())
                .unwrap();
        assert_eq!(srv_bind.len(), 106);
        assert_eq!(srv_bind, cli_bind);
    }

    #[tokio::test]
    async fn unknown_alpn_rejected_by_lazy_config_acceptor() {
        let server_id = Arc::new(DeviceIdentity::generate());
        let client_id = Arc::new(DeviceIdentity::generate());
        let allow = Arc::new(RwLock::new(BTreeSet::from([client_id.net_id()])));
        let server_cfg = build_server_config(
            server_id.clone(),
            ClientCertPolicy::SyncAllowSet(allow),
            ALPN_SYNC_V2,
        )
        .unwrap();
        let client_cfg = build_client_config(
            client_id,
            ServerCertPolicy::SyncPinned(server_id.net_id()),
            b"http/1.1",
        )
        .unwrap();

        let (s_io, c_io) = duplex(64 * 1024);
        let (srv_res, cli_res) = tokio::join!(
            accept_tls_with_alpn(s_io, server_cfg, ALPN_SYNC_V2),
            connect_tls_with_alpn(c_io, client_cfg, b"http/1.1"),
        );
        assert!(srv_res.is_err());
        assert!(cli_res.is_err());
    }
}
