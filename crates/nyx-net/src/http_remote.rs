#![forbid(unsafe_code)]

//! SSRF-hardened `HttpObjectStore` implementing `BlindObjectStore`.

use crate::{NetError, Result};
use nyx_crypto::mem::ct_eq;
use nyx_sync::SyncError;
pub use nyx_sync::remote::{BlindObjectStore, is_valid_list_prefix, is_valid_object_key};
use rand_core::{OsRng, RngCore};
use reqwest::header::{AUTHORIZATION, RETRY_AFTER, USER_AGENT};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;
use url::{Host, Url};
use zeroize::Zeroizing;

pub const MAX_OBJECT_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_LIST_PAGE_BYTES: usize = 8 * 1024 * 1024;
pub const MAX_LIST_PAGE_KEYS: usize = 10_000;
pub const MAX_LIST_PAGES: usize = 1_000;
pub const MAX_RETRY_AFTER_SECS: u64 = 30;
pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
pub const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(60);
pub const DEFAULT_RETRY_DELAYS: [Duration; 3] = [
    Duration::from_millis(500),
    Duration::from_millis(1000),
    Duration::from_millis(2000),
];

#[derive(Clone)]
pub struct HttpRemoteConfig {
    pub base_url: String,
    pub token: Zeroizing<String>,
    pub allow_http_loopback: bool,
    pub allow_private: bool,
    pub tls_pin_sha256: Option<[u8; 32]>,
    pub connect_timeout: Duration,
    pub request_timeout: Duration,
    pub retry_delays: [Duration; 3],
}

impl std::fmt::Debug for HttpRemoteConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HttpRemoteConfig")
            .field("base_url", &self.base_url)
            .field("token", &"[REDACTED]")
            .field("allow_http_loopback", &self.allow_http_loopback)
            .field("allow_private", &self.allow_private)
            .field("tls_pin_sha256", &self.tls_pin_sha256.map(hex::encode))
            .field("connect_timeout", &self.connect_timeout)
            .field("request_timeout", &self.request_timeout)
            .finish()
    }
}

impl HttpRemoteConfig {
    pub fn new(base_url: impl Into<String>, token: impl Into<String>) -> Self {
        Self {
            base_url: base_url.into(),
            token: Zeroizing::new(token.into()),
            allow_http_loopback: false,
            allow_private: false,
            tls_pin_sha256: None,
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            request_timeout: DEFAULT_REQUEST_TIMEOUT,
            retry_delays: DEFAULT_RETRY_DELAYS,
        }
    }

    pub fn with_allow_http_loopback(mut self, allow: bool) -> Self {
        self.allow_http_loopback = allow;
        self
    }

    pub fn with_allow_private(mut self, allow: bool) -> Self {
        self.allow_private = allow;
        self
    }

    pub fn with_tls_pin_sha256(mut self, pin: Option<[u8; 32]>) -> Self {
        self.tls_pin_sha256 = pin;
        self
    }
}

/// Return `true` if `ip` (after `to_canonical()`) is in a blocked private, link-local, CGNAT,
/// unspecified, multicast, documentation, benchmarking, reserved, IPv6 tunnel (6to4/Teredo/NAT64),
/// or disallowed loopback range.
pub fn is_disallowed_ip(ip: IpAddr, allow_loopback: bool) -> bool {
    is_disallowed_ip_with_policy(ip, allow_loopback, false)
}

/// Return `true` if `ip` is disallowed under SSRF policy. When `allow_private` is `true`,
/// RFC 1918 IPv4, CGNAT (`100.64.0.0/10`), and IPv6 ULA (`fc00::/7`) are permitted (for LAN
/// remotes), while link-local/IMDS (`169.254.0.0/16`, `fe80::/10`), unspecified, multicast,
/// loopback (unless `allow_loopback`), and deprecated IPv6 transition tunnels (6to4 `2002::/16`,
/// Teredo `2001:0000::/32`, NAT64 `64:ff9b::/96`) remain strictly blocked.
pub fn is_disallowed_ip_with_policy(
    ip: IpAddr,
    allow_loopback: bool,
    allow_private: bool,
) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(v4) => {
            if v4.is_loopback() {
                return !allow_loopback;
            }
            let o = v4.octets();
            let is_cgnat = o[0] == 100 && (o[1] & 0b1100_0000) == 64; // 100.64.0.0/10
            let is_ietf_proto = o[0] == 192 && o[1] == 0 && o[2] == 0; // 192.0.0.0/24
            let is_benchmark = o[0] == 198 && (o[1] == 18 || o[1] == 19); // 198.18.0.0/15
            let is_reserved = o[0] >= 240; // 240.0.0.0/4
            let is_this_net = o[0] == 0; // 0.0.0.0/8

            let is_private_lan = v4.is_private() || is_cgnat;
            if is_private_lan {
                return !allow_private;
            }

            is_this_net
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_multicast()
                || v4.is_broadcast()
                || v4.is_documentation()
                || is_ietf_proto
                || is_benchmark
                || is_reserved
        }
        IpAddr::V6(v6) => {
            if v6.is_loopback() {
                return !allow_loopback;
            }
            let s = v6.segments();
            let is_ula = (s[0] & 0xfe00) == 0xfc00; // fc00::/7
            let is_link_local = (s[0] & 0xffc0) == 0xfe80; // fe80::/10
            let is_site_local = (s[0] & 0xffc0) == 0xfec0; // fec0::/10
            let is_doc = s[0] == 0x2001 && s[1] == 0x0db8; // 2001:db8::/32
            let is_discard = s[0] == 0x0100 && s[1] == 0 && s[2] == 0 && s[3] == 0; // 100::/64
            let is_nat64 = s[0] == 0x0064 && s[1] == 0xff9b && s[2] <= 1; // 64:ff9b::/96 & /48
            let is_6to4 = s[0] == 0x2002; // 2002::/16 (embeds IPv4 in s[1..=2], deprecated RFC 7526)
            let is_teredo = s[0] == 0x2001 && s[1] == 0x0000; // 2001:0000::/32 (embeds obfuscated IPv4)

            if is_ula {
                return !allow_private;
            }

            v6.is_unspecified()
                || v6.is_multicast()
                || is_link_local
                || is_site_local
                || is_doc
                || is_discard
                || is_nat64
                || is_6to4
                || is_teredo
        }
    }
}

/// Parse one DER TLV at `input[pos..]`, returning `(tag, value_start, next_pos)`.
fn der_read_tlv(input: &[u8], pos: usize) -> Option<(u8, usize, usize)> {
    let &tag = input.get(pos)?;
    let &first_len = input.get(pos + 1)?;
    if first_len < 0x80 {
        let len = usize::from(first_len);
        let val_start = pos + 2;
        let end = val_start.checked_add(len)?;
        (end <= input.len()).then_some((tag, val_start, end))
    } else {
        let count = usize::from(first_len & 0x7f);
        if count == 0 || count > 4 {
            return None;
        }
        let len_bytes = input.get(pos + 2..pos + 2 + count)?;
        let mut len = 0usize;
        for &b in len_bytes {
            len = (len << 8) | usize::from(b);
        }
        let val_start = pos + 2 + count;
        let end = val_start.checked_add(len)?;
        (end <= input.len()).then_some((tag, val_start, end))
    }
}

/// Extract the raw DER `SubjectPublicKeyInfo` TLV from a DER-encoded X.509 certificate.
pub fn extract_x509_spki_der(cert_der: &[u8]) -> Option<&[u8]> {
    let (tag, cert_val, cert_end) = der_read_tlv(cert_der, 0)?;
    if tag != 0x30 || cert_end != cert_der.len() {
        return None;
    }
    let (tbs_tag, mut pos, tbs_end) = der_read_tlv(cert_der, cert_val)?;
    if tbs_tag != 0x30 || tbs_end > cert_end {
        return None;
    }
    let tbs_slice = &cert_der[..tbs_end];
    if let Some((t, _, next)) = der_read_tlv(tbs_slice, pos)
        && t == 0xA0
    {
        pos = next;
    }
    for _ in 0..5 {
        let (_, _, next) = der_read_tlv(tbs_slice, pos)?;
        pos = next;
    }
    let (spki_tag, _, spki_end) = der_read_tlv(tbs_slice, pos)?;
    if spki_tag != 0x30 {
        return None;
    }
    Some(&cert_der[pos..spki_end])
}

/// Compute `SHA-256(SubjectPublicKeyInfo DER)` for a DER-encoded X.509 certificate.
pub fn extract_x509_spki_sha256(cert_der: &[u8]) -> Option<[u8; 32]> {
    let spki = extract_x509_spki_der(cert_der)?;
    let digest = Sha256::digest(spki);
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    Some(out)
}

#[derive(Debug)]
struct PinnedSpkiServerVerifier {
    expected_pin: [u8; 32],
    supported: rustls::crypto::WebPkiSupportedAlgorithms,
}

impl PinnedSpkiServerVerifier {
    fn new(expected_pin: [u8; 32]) -> Self {
        let supported = rustls::crypto::aws_lc_rs::default_provider().signature_verification_algorithms;
        Self {
            expected_pin,
            supported,
        }
    }
}

impl ServerCertVerifier for PinnedSpkiServerVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        let actual = extract_x509_spki_sha256(end_entity.as_ref()).ok_or_else(|| {
            rustls::Error::InvalidCertificate(rustls::CertificateError::BadEncoding)
        })?;
        if !ct_eq(&actual, &self.expected_pin) {
            return Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::UnknownIssuer,
            ));
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.supported)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.supported)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.supported.supported_schemes()
    }
}

const HIBP_MAX_RESPONSE_BYTES: usize = 1024 * 1024;
const HIBP_TIMEOUT: Duration = Duration::from_secs(10);

/// Fetch an HIBP k-anonymity range response (`GET {base}/range/{prefix}`) using the same
/// SSRF-hardened, redirect-refusing, no-proxy HTTP client policy as `HttpObjectStore`.
pub async fn fetch_hibp_range(
    prefix: &str,
    base_url_override: Option<&str>,
    allow_http_loopback: bool,
) -> Result<String> {
    if prefix.len() != 5 || !prefix.bytes().all(|b| matches!(b, b'0'..=b'9' | b'A'..=b'F')) {
        return Err(NetError::InvalidUrl(
            "HIBP prefix must be exactly 5 uppercase hex chars".into(),
        ));
    }
    let base = base_url_override
        .unwrap_or("https://api.pwnedpasswords.com")
        .trim_end_matches('/');
    let url = Url::parse(&format!("{base}/range/{prefix}"))
        .map_err(|e| NetError::InvalidUrl(format!("invalid HIBP URL: {e}")))?;
    let scheme = url.scheme();
    if scheme != "https" && !(scheme == "http" && allow_http_loopback) {
        return Err(NetError::InvalidUrl("HIBP requires https".into()));
    }
    let port = url.port_or_known_default().unwrap_or(443);

    let mut builder = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .connect_timeout(HIBP_TIMEOUT)
        .timeout(HIBP_TIMEOUT);

    match url.host() {
        Some(Host::Ipv4(v4)) => {
            let ip = IpAddr::V4(v4);
            if scheme == "http" && !ip.to_canonical().is_loopback() {
                return Err(NetError::InvalidUrl("plain HTTP restricted to loopback".into()));
            }
            if is_disallowed_ip_with_policy(ip, allow_http_loopback, false) {
                return Err(NetError::InvalidUrl("HIBP IP disallowed by SSRF policy".into()));
            }
        }
        Some(Host::Ipv6(v6)) => {
            let ip = IpAddr::V6(v6);
            if scheme == "http" && !ip.to_canonical().is_loopback() {
                return Err(NetError::InvalidUrl("plain HTTP restricted to loopback".into()));
            }
            if is_disallowed_ip_with_policy(ip, allow_http_loopback, false) {
                return Err(NetError::InvalidUrl("HIBP IP disallowed by SSRF policy".into()));
            }
        }
        Some(Host::Domain(domain)) => {
            if base_url_override.is_none() && !domain.eq_ignore_ascii_case("api.pwnedpasswords.com")
            {
                return Err(NetError::InvalidUrl(
                    "HIBP requests restricted to api.pwnedpasswords.com".into(),
                ));
            }
            let addrs: Vec<SocketAddr> = tokio::net::lookup_host((domain, port))
                .await
                .map_err(|e| NetError::InvalidUrl(format!("HIBP DNS lookup failed: {e}")))?
                .collect();
            if addrs.is_empty() {
                return Err(NetError::InvalidUrl("HIBP DNS returned no addresses".into()));
            }
            for sa in &addrs {
                if scheme == "http" && !sa.ip().to_canonical().is_loopback() {
                    return Err(NetError::InvalidUrl("plain HTTP restricted to loopback".into()));
                }
                if is_disallowed_ip_with_policy(sa.ip(), allow_http_loopback, false) {
                    return Err(NetError::InvalidUrl("HIBP resolved IP disallowed".into()));
                }
            }
            builder = builder.resolve_to_addrs(domain, &addrs);
        }
        None => return Err(NetError::InvalidUrl("missing HIBP host".into())),
    }

    let client = builder
        .build()
        .map_err(|e| NetError::InvalidState(format!("failed building HIBP client: {e}")))?;

    let resp = client
        .get(url)
        .header("Add-Padding", "true")
        .header(USER_AGENT, "nyx")
        .send()
        .await
        .map_err(|e| NetError::Io(std::io::Error::other(format!("HIBP request failed: {e}"))))?;

    if resp.status().is_redirection() {
        return Err(NetError::Rejected("HIBP redirects are refused".into()));
    }
    if resp.status().as_u16() != 200 {
        return Err(NetError::Rejected(format!(
            "HIBP returned HTTP {}",
            resp.status().as_u16()
        )));
    }
    let bytes = read_bounded_body(resp, HIBP_MAX_RESPONSE_BYTES)
        .await
        .map_err(|e| NetError::Rejected(e.to_string()))?;
    String::from_utf8(bytes)
        .map_err(|_| NetError::Rejected("HIBP response was not valid UTF-8".into()))
}

#[derive(Debug, Deserialize)]
struct ListPageResponse {
    keys: Vec<String>,
    #[serde(default)]
    next: Option<String>,
}

/// HTTP blind object store client implementing `BlindObjectStore`.
///
/// Async callers (such as `nyx-cli` daemon or multi-thread tests) MUST invoke `HttpObjectStore` /
/// `sync_with_remote` inside `tokio::task::spawn_blocking` so `Handle::block_on` never starves
/// a `current_thread` Tokio reactor.
pub struct HttpObjectStore {
    base_url: String,
    token: Zeroizing<String>,
    client: reqwest::Client,
    retry_delays: [Duration; 3],
    quarantined_list_keys: AtomicUsize,
}

impl std::fmt::Debug for HttpObjectStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HttpObjectStore")
            .field("base_url", &self.base_url)
            .field("token", &"[REDACTED]")
            .field(
                "quarantined_list_keys",
                &self.quarantined_list_keys.load(Ordering::Relaxed),
            )
            .finish()
    }
}

impl HttpObjectStore {
    /// Construct and validate an `HttpObjectStore` synchronously (using `Handle::block_on` or a
    /// temporary `current_thread` runtime for DNS resolution).
    pub fn new(config: HttpRemoteConfig) -> Result<Self> {
        exec_future(Self::connect(config))
    }

    /// Construct and validate an `HttpObjectStore` asynchronously.
    pub async fn connect(config: HttpRemoteConfig) -> Result<Self> {
        let (client, url) = guarded_client(
            &config.base_url,
            config.allow_http_loopback,
            config.allow_private,
            config.tls_pin_sha256,
            config.connect_timeout,
            config.request_timeout,
        )
        .await?;
        let base_url = url.as_str().trim_end_matches('/').to_string();

        Ok(Self {
            base_url,
            token: config.token,
            client,
            retry_delays: config.retry_delays,
            quarantined_list_keys: AtomicUsize::new(0),
        })
    }
}

pub(crate) async fn guarded_client(
    base_url: &str,
    allow_http_loopback: bool,
    allow_private: bool,
    tls_pin_sha256: Option<[u8; 32]>,
    connect_timeout: Duration,
    request_timeout: Duration,
) -> Result<(reqwest::Client, Url)> {
    {
        let url = Url::parse(base_url.trim())
            .map_err(|e| NetError::InvalidUrl(format!("invalid remote URL: {e}")))?;
        if !url.username().is_empty()
            || url.password().is_some()
            || url.query().is_some()
            || url.fragment().is_some()
        {
            return Err(NetError::InvalidUrl(
                "remote URL must not contain userinfo, query, or fragment".into(),
            ));
        }

        let scheme = url.scheme();
        match scheme {
            "https" => {}
            "http" if allow_http_loopback => {}
            "http" => {
                return Err(NetError::InvalidUrl(
                    "plain HTTP is disallowed; use HTTPS (or explicit loopback flag for tests)"
                        .into(),
                ));
            }
            other => {
                return Err(NetError::InvalidUrl(format!(
                    "unsupported URL scheme: {other}"
                )));
            }
        }

        let port = url
            .port_or_known_default()
            .ok_or_else(|| NetError::InvalidUrl("missing port in URL".into()))?;
        let mut builder = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .connect_timeout(connect_timeout)
            .timeout(request_timeout);

        match url.host() {
            Some(Host::Ipv4(v4)) => {
                let ip = IpAddr::V4(v4);
                if scheme == "http" && !ip.to_canonical().is_loopback() {
                    return Err(NetError::InvalidUrl(
                        "plain HTTP is restricted strictly to loopback addresses".into(),
                    ));
                }
                if is_disallowed_ip_with_policy(ip, allow_http_loopback, allow_private) {
                    return Err(NetError::InvalidUrl(format!(
                        "remote IP {ip} is disallowed by SSRF policy"
                    )));
                }
            }
            Some(Host::Ipv6(v6)) => {
                let ip = IpAddr::V6(v6);
                if scheme == "http" && !ip.to_canonical().is_loopback() {
                    return Err(NetError::InvalidUrl(
                        "plain HTTP is restricted strictly to loopback addresses".into(),
                    ));
                }
                if is_disallowed_ip_with_policy(ip, allow_http_loopback, allow_private) {
                    return Err(NetError::InvalidUrl(format!(
                        "remote IP {ip} is disallowed by SSRF policy"
                    )));
                }
            }
            Some(Host::Domain(domain)) => {
                let addrs: Vec<SocketAddr> = tokio::net::lookup_host((domain, port))
                    .await
                    .map_err(|e| NetError::InvalidUrl(format!("DNS lookup failed: {e}")))?
                    .collect();
                if addrs.is_empty() {
                    return Err(NetError::InvalidUrl(
                        "DNS lookup returned no addresses".into(),
                    ));
                }
                for sa in &addrs {
                    if scheme == "http" && !sa.ip().to_canonical().is_loopback() {
                        return Err(NetError::InvalidUrl(format!(
                            "plain HTTP resolved non-loopback address {}",
                            sa.ip()
                        )));
                    }
                    if is_disallowed_ip_with_policy(sa.ip(), allow_http_loopback, allow_private) {
                        return Err(NetError::InvalidUrl(format!(
                            "resolved remote IP {} is disallowed by SSRF policy",
                            sa.ip()
                        )));
                    }
                }
                builder = builder.resolve_to_addrs(domain, &addrs);
            }
            None => {
                return Err(NetError::InvalidUrl("remote URL is missing a host".into()));
            }
        }

        if let Some(pin) = tls_pin_sha256 {
            if scheme != "https" {
                return Err(NetError::InvalidUrl(
                    "tls_pin_sha256 requires an https:// remote URL".into(),
                ));
            }
            let tls_cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
                rustls::crypto::aws_lc_rs::default_provider(),
            ))
            .with_safe_default_protocol_versions()?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(PinnedSpkiServerVerifier::new(pin)))
            .with_no_client_auth();
            builder = builder.use_preconfigured_tls(tls_cfg);
        }

        let client = builder
            .build()
            .map_err(|e| NetError::Http(format!("failed to build HTTP client: {e}")))?;
        Ok((client, url))
    }
}

impl HttpObjectStore {
    fn object_url(&self, key: &str) -> nyx_sync::Result<String> {
        if !is_valid_object_key(key) {
            return Err(SyncError::Rejected(format!("invalid remote object key: {key}")));
        }
        Ok(format!("{}/o/{key}", self.base_url))
    }

    async fn send_with_retry<F>(&self, build_req: F) -> nyx_sync::Result<(usize, reqwest::Response)>
    where
        F: Fn(&reqwest::Client) -> reqwest::RequestBuilder,
    {
        for attempt in 0..=self.retry_delays.len() {
            let mut req = build_req(&self.client);
            if !self.token.is_empty() {
                req = req.header(AUTHORIZATION, format!("Bearer {}", *self.token));
            }
            match req.send().await {
                Ok(resp) => {
                    let status = resp.status();
                    if status.is_redirection() {
                        return Err(SyncError::Rejected("HTTP redirects are refused".into()));
                    }
                    if matches!(status.as_u16(), 429 | 502 | 503 | 504)
                        && attempt < self.retry_delays.len()
                    {
                        let delay = parse_retry_after(&resp)
                            .unwrap_or_else(|| jittered_delay(self.retry_delays[attempt]));
                        tokio::time::sleep(delay).await;
                        continue;
                    }
                    return Ok((attempt, resp));
                }
                Err(err) => {
                    if (err.is_connect() || err.is_timeout()) && attempt < self.retry_delays.len()
                    {
                        tokio::time::sleep(jittered_delay(self.retry_delays[attempt])).await;
                        continue;
                    }
                    return Err(SyncError::Io(std::io::Error::other(format!(
                        "HTTP request failed: {err}"
                    ))));
                }
            }
        }
        Err(SyncError::Io(std::io::Error::other(
            "HTTP request exhausted retries",
        )))
    }

    async fn get_async(&self, key: &str) -> nyx_sync::Result<Option<Vec<u8>>> {
        let url = self.object_url(key)?;
        let (_attempt, resp) = self.send_with_retry(|c| c.get(&url)).await?;
        match resp.status().as_u16() {
            200 => Ok(Some(read_bounded_body(resp, MAX_OBJECT_BYTES).await?)),
            404 => Ok(None),
            code => Err(SyncError::Io(std::io::Error::other(format!(
                "GET {url} returned HTTP {code}"
            )))),
        }
    }

    async fn put_if_absent_async(&self, key: &str, data: &[u8]) -> nyx_sync::Result<bool> {
        if data.len() > MAX_OBJECT_BYTES {
            return Err(SyncError::Rejected(
                "object payload exceeds 16 MiB limit".into(),
            ));
        }
        let url = self.object_url(key)?;
        let (attempt, resp) = self
            .send_with_retry(|c| {
                c.put(&url)
                    .header("If-None-Match", "*")
                    .body(data.to_vec())
            })
            .await?;

        match resp.status().as_u16() {
            200 | 201 => Ok(true),
            412 => {
                if attempt > 0 {
                    // On retry, a prior attempt may have succeeded before the response was lost.
                    if let Some(existing) = self.get_async(key).await?
                        && existing.as_slice() == data
                    {
                        return Ok(true);
                    }
                }
                Ok(false)
            }
            code => Err(SyncError::Io(std::io::Error::other(format!(
                "PUT {url} returned HTTP {code}"
            )))),
        }
    }

    async fn put_overwrite_async(&self, key: &str, data: &[u8]) -> nyx_sync::Result<()> {
        if data.len() > MAX_OBJECT_BYTES {
            return Err(SyncError::Rejected(
                "object payload exceeds 16 MiB limit".into(),
            ));
        }
        let url = self.object_url(key)?;
        let (_attempt, resp) = self
            .send_with_retry(|c| c.put(&url).body(data.to_vec()))
            .await?;
        match resp.status().as_u16() {
            200 | 201 | 204 => Ok(()),
            code => Err(SyncError::Io(std::io::Error::other(format!(
                "PUT {url} returned HTTP {code}"
            )))),
        }
    }

    async fn list_async(&self, prefix: &str) -> nyx_sync::Result<Vec<String>> {
        if !is_valid_list_prefix(prefix) {
            return Err(SyncError::Rejected(format!(
                "invalid remote list prefix: {prefix}"
            )));
        }
        let mut out = Vec::new();
        let mut cursor: Option<String> = None;
        let mut seen_cursors: HashSet<String> = HashSet::new();
        let mut pages = 0usize;

        loop {
            pages += 1;
            if pages > MAX_LIST_PAGES {
                return Err(SyncError::Rejected(
                    "remote list exceeded 1,000 pages cap".into(),
                ));
            }
            let mut list_url = Url::parse(&format!("{}/l", self.base_url))
                .map_err(|e| SyncError::Codec(e.to_string()))?;
            {
                let mut pairs = list_url.query_pairs_mut();
                pairs.append_pair("prefix", prefix);
                if let Some(ref c) = cursor {
                    pairs.append_pair("cursor", c);
                }
            }
            let url_str = list_url.to_string();
            let (_attempt, resp) = self.send_with_retry(|c| c.get(&url_str)).await?;
            if resp.status().as_u16() != 200 {
                return Err(SyncError::Io(std::io::Error::other(format!(
                    "LIST returned HTTP {}",
                    resp.status()
                ))));
            }
            let raw = read_bounded_body(resp, MAX_LIST_PAGE_BYTES).await?;
            let page: ListPageResponse = serde_json::from_slice(&raw)
                .map_err(|e| SyncError::Codec(format!("invalid list JSON: {e}")))?;

            if page.keys.len() > MAX_LIST_PAGE_KEYS {
                return Err(SyncError::Rejected(
                    "remote list page exceeded 10,000 keys cap".into(),
                ));
            }
            for k in page.keys {
                if k.starts_with(prefix) && is_valid_object_key(&k) {
                    out.push(k);
                } else {
                    self.quarantined_list_keys.fetch_add(1, Ordering::Relaxed);
                }
            }

            match page.next {
                None => break,
                Some(next_c) if next_c.is_empty() => break,
                Some(next_c) => {
                    if !seen_cursors.insert(next_c.clone()) {
                        return Err(SyncError::Rejected(
                            "remote list pagination cursor loop detected".into(),
                        ));
                    }
                    if pages == MAX_LIST_PAGES {
                        return Err(SyncError::Rejected(
                            "remote list exceeded 1,000 pages cap".into(),
                        ));
                    }
                    cursor = Some(next_c);
                }
            }
        }

        Ok(out)
    }

    async fn delete_async(&self, key: &str) -> nyx_sync::Result<()> {
        let url = self.object_url(key)?;
        let (_attempt, resp) = self.send_with_retry(|c| c.delete(&url)).await?;
        match resp.status().as_u16() {
            200 | 204 | 404 => Ok(()),
            code => Err(SyncError::Io(std::io::Error::other(format!(
                "DELETE {url} returned HTTP {code}"
            )))),
        }
    }
}

impl BlindObjectStore for HttpObjectStore {
    fn put_if_absent(&mut self, key: &str, data: &[u8]) -> nyx_sync::Result<bool> {
        exec_future(self.put_if_absent_async(key, data))
    }

    fn put_overwrite(&mut self, key: &str, data: &[u8]) -> nyx_sync::Result<()> {
        exec_future(self.put_overwrite_async(key, data))
    }

    fn get(&self, key: &str) -> nyx_sync::Result<Option<Vec<u8>>> {
        exec_future(self.get_async(key))
    }

    fn list(&self, prefix: &str) -> nyx_sync::Result<Vec<String>> {
        exec_future(self.list_async(prefix))
    }

    fn delete(&mut self, key: &str) -> nyx_sync::Result<()> {
        exec_future(self.delete_async(key))
    }

    fn take_quarantined_list_keys(&mut self) -> usize {
        self.quarantined_list_keys.swap(0, Ordering::Relaxed)
    }
}

pub(crate) fn exec_future<F: Future>(fut: F) -> F::Output {
    if let Ok(handle) = tokio::runtime::Handle::try_current() {
        match handle.runtime_flavor() {
            tokio::runtime::RuntimeFlavor::MultiThread => {
                tokio::task::block_in_place(|| handle.block_on(fut))
            }
            _ => handle.block_on(fut),
        }
    } else {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("tokio current_thread runtime");
        rt.block_on(fut)
    }
}

pub(crate) async fn read_bounded_body(
    mut resp: reqwest::Response,
    max_bytes: usize,
) -> nyx_sync::Result<Vec<u8>> {
    if let Some(len) = resp.content_length()
        && len > max_bytes as u64
    {
        return Err(SyncError::Rejected(format!(
            "HTTP response Content-Length {len} exceeds {max_bytes} byte cap"
        )));
    }
    let mut out = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| SyncError::Io(std::io::Error::other(format!("HTTP body read failed: {e}"))))?
    {
        if out.len().saturating_add(chunk.len()) > max_bytes {
            return Err(SyncError::Rejected(format!(
                "HTTP response body exceeded {max_bytes} byte cap"
            )));
        }
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}

pub(crate) fn parse_retry_after(resp: &reqwest::Response) -> Option<Duration> {
    let val = resp.headers().get(RETRY_AFTER)?.to_str().ok()?.trim();
    let secs: u64 = val.parse().ok()?;
    Some(Duration::from_secs(secs.min(MAX_RETRY_AFTER_SECS)))
}

pub(crate) fn jittered_delay(base: Duration) -> Duration {
    let base_ms = u64::try_from(base.as_millis()).unwrap_or(u64::MAX);
    // ±25% jitter => multiplier in [750, 1250] per-mille.
    let permille = 750 + u64::from(OsRng.next_u32() % 501);
    Duration::from_millis(base_ms.saturating_mul(permille) / 1000)
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;
    use http::{Request, Response, StatusCode};
    use http_body_util::{BodyExt, Full};
    use hyper::body::Incoming;
    use hyper::service::service_fn;
    use hyper_util::rt::TokioIo;
    use hyper_util::server::conn::auto::Builder as ServerBuilder;
    use std::collections::BTreeMap;
    use std::sync::{Arc, Mutex};
    use tokio::net::TcpListener;

    #[test]
    fn ssrf_ip_validation_blocks_private_mapped_cgnat_and_loopback() {
        assert!(is_disallowed_ip("10.0.0.1".parse().unwrap(), false));
        assert!(is_disallowed_ip("172.16.5.1".parse().unwrap(), false));
        assert!(is_disallowed_ip("192.168.1.1".parse().unwrap(), false));
        assert!(is_disallowed_ip("169.254.169.254".parse().unwrap(), false));
        assert!(is_disallowed_ip("100.64.0.1".parse().unwrap(), false));
        assert!(is_disallowed_ip("127.0.0.1".parse().unwrap(), false));
        assert!(!is_disallowed_ip("127.0.0.1".parse().unwrap(), true));
        assert!(is_disallowed_ip("::ffff:10.0.0.1".parse().unwrap(), false));
        assert!(is_disallowed_ip("::ffff:127.0.0.1".parse().unwrap(), false));
        assert!(!is_disallowed_ip("::ffff:127.0.0.1".parse().unwrap(), true));
        assert!(is_disallowed_ip("fc00::1".parse().unwrap(), true));
        assert!(is_disallowed_ip("fe80::1".parse().unwrap(), true));
        assert!(!is_disallowed_ip("93.184.216.34".parse().unwrap(), false));
    }

    #[test]
    fn ssrf_blocks_6to4_teredo_and_supports_allow_private_override() {
        // IPv6 6to4 (2002::/16) and Teredo (2001:0000::/32) are always blocked, even with
        // allow_loopback=true and allow_private=true.
        for ip_str in [
            "2002:c0a8:0101::1",
            "2002:a9fe:a9fe::1",
            "2002:5db8:d822::1",
            "2001:0000:4136:e378:8000:63bf:3fff:fdd2",
        ] {
            let ip: IpAddr = ip_str.parse().unwrap();
            assert!(
                is_disallowed_ip_with_policy(ip, true, true),
                "expected tunnel IP {ip_str} to remain blocked"
            );
        }

        // Private RFC 1918 / CGNAT / IPv6 ULA are blocked by default, allowed with allow_private=true.
        for ip_str in ["192.168.1.50", "10.0.0.5", "172.16.0.10", "100.64.1.2", "fc00::1"] {
            let ip: IpAddr = ip_str.parse().unwrap();
            assert!(is_disallowed_ip_with_policy(ip, false, false));
            assert!(
                !is_disallowed_ip_with_policy(ip, false, true),
                "expected LAN IP {ip_str} to be allowed when allow_private=true"
            );
        }

        // Link-local / cloud IMDS and loopback stay blocked even with allow_private=true!
        assert!(is_disallowed_ip_with_policy(
            "169.254.169.254".parse().unwrap(),
            false,
            true
        ));
        assert!(is_disallowed_ip_with_policy(
            "fe80::1".parse().unwrap(),
            false,
            true
        ));
        assert!(is_disallowed_ip_with_policy(
            "127.0.0.1".parse().unwrap(),
            false,
            true
        ));
    }

    #[test]
    fn key_and_prefix_validation_strict() {
        let vid = "0123456789abcdef0123456789abcdef";
        let h64 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        assert!(is_valid_object_key(&format!("{vid}/m/{h64}.nyx")));
        assert!(is_valid_object_key(&format!("{vid}/d/{h64}.nyx")));
        assert!(is_valid_object_key(&format!("{vid}/h/{h64}.head")));
        assert!(!is_valid_object_key(&format!("{vid}/m/{h64}.head")));
        assert!(!is_valid_object_key(&format!("{vid}/h/{h64}.nyx")));
        assert!(!is_valid_object_key(&format!("{vid}/../m/{h64}.nyx")));
        assert!(!is_valid_object_key(&format!(
            "{}/m/{h64}.nyx",
            vid.to_uppercase()
        )));

        assert!(is_valid_list_prefix(&format!("{vid}/")));
        assert!(is_valid_list_prefix(&format!("{vid}/m/")));
        assert!(is_valid_list_prefix(&format!("{vid}/d/")));
        assert!(is_valid_list_prefix(&format!("{vid}/h/")));
        assert!(!is_valid_list_prefix(&format!("{vid}/x/")));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn http_object_store_crud_redirect_quarantine_and_retry_412() {
        let objects: Arc<Mutex<BTreeMap<String, Vec<u8>>>> = Arc::new(Mutex::new(BTreeMap::new()));
        let put_attempts: Arc<AtomicUsize> = Arc::new(AtomicUsize::new(0));
        let vid = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let h64 = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        let valid_key = format!("{vid}/m/{h64}.nyx");
        let foreign_key =
            "ffffffffffffffffffffffffffffffff/m/cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc.nyx";

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let objs_srv = objects.clone();
        let attempts_srv = put_attempts.clone();
        let valid_k_srv = valid_key.clone();
        let foreign_k_srv = foreign_key.to_string();
        let srv_task = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let io = TokioIo::new(stream);
                let objs = objs_srv.clone();
                let attempts = attempts_srv.clone();
                let vk = valid_k_srv.clone();
                let fk = foreign_k_srv.clone();
                tokio::spawn(async move {
                    let svc = service_fn(move |req: Request<Incoming>| {
                        let objs = objs.clone();
                        let attempts = attempts.clone();
                        let vk = vk.clone();
                        let fk = fk.clone();
                        async move {
                            let path = req.uri().path().to_string();
                            let query = req.uri().query().unwrap_or("").to_string();
                            let method = req.method().clone();
                            let if_none_match = req.headers().contains_key("if-none-match");
                            let body = req.into_body().collect().await.unwrap().to_bytes();

                            if path.starts_with("/o/overflow") || path.contains("redirect") {
                                return Ok::<_, hyper::Error>(
                                    Response::builder()
                                        .status(StatusCode::FOUND)
                                        .header("location", "http://169.254.169.254/")
                                        .body(Full::new(Bytes::new()))
                                        .unwrap(),
                                );
                            }

                            if path == "/l" {
                                if query.contains("cursor=loop") {
                                    let json = serde_json::json!({
                                        "keys": [],
                                        "next": "loop"
                                    });
                                    return Ok(Response::builder()
                                        .status(StatusCode::OK)
                                        .body(Full::new(Bytes::from(json.to_string())))
                                        .unwrap());
                                }
                                let json = serde_json::json!({
                                    "keys": [vk, fk, "../evil"],
                                    "next": null
                                });
                                return Ok(Response::builder()
                                    .status(StatusCode::OK)
                                    .body(Full::new(Bytes::from(json.to_string())))
                                    .unwrap());
                            }

                            if let Some(key) = path.strip_prefix("/o/") {
                                match method.as_str() {
                                    "PUT" => {
                                        if if_none_match {
                                            let n = attempts.fetch_add(1, Ordering::SeqCst);
                                            if n == 0 {
                                                // Simulate server storing object then failing with 503
                                                objs.lock()
                                                    .unwrap()
                                                    .insert(key.to_string(), body.to_vec());
                                                return Ok(Response::builder()
                                                    .status(StatusCode::SERVICE_UNAVAILABLE)
                                                    .body(Full::new(Bytes::new()))
                                                    .unwrap());
                                            }
                                            // Retry sees 412 because first attempt stored it!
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
                                        } else {
                                            objs.lock()
                                                .unwrap()
                                                .insert(key.to_string(), body.to_vec());
                                            return Ok(Response::builder()
                                                .status(StatusCode::OK)
                                                .body(Full::new(Bytes::new()))
                                                .unwrap());
                                        }
                                    }
                                    "GET" => {
                                        if key.starts_with(&format!("{vid}/d/")) {
                                            return Ok(Response::builder()
                                                .status(StatusCode::OK)
                                                .body(Full::new(Bytes::from(vec![
                                                    0u8;
                                                    MAX_OBJECT_BYTES + 1
                                                ])))
                                                .unwrap());
                                        }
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
                                    "DELETE" => {
                                        objs.lock().unwrap().remove(key);
                                        return Ok(Response::builder()
                                            .status(StatusCode::NO_CONTENT)
                                            .body(Full::new(Bytes::new()))
                                            .unwrap());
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

        let mut cfg = HttpRemoteConfig::new(format!("http://{addr}/"), "tok")
            .with_allow_http_loopback(true);
        cfg.retry_delays = [
            Duration::from_millis(10),
            Duration::from_millis(10),
            Duration::from_millis(10),
        ];

        let vk = valid_key.clone();
        let big_key = format!("{vid}/d/{h64}.nyx");
        let cfg_redir = HttpRemoteConfig::new(format!("http://{addr}/redirect"), "tok")
            .with_allow_http_loopback(true);
        let res = tokio::task::spawn_blocking(move || {
            let mut store = HttpObjectStore::new(cfg).unwrap();
            // 503 on attempt 0 -> 412 on retry -> GET+compare returns Ok(true)!
            assert!(store.put_if_absent(&vk, b"hello-nyx").unwrap());
            // Subsequent fresh put_if_absent returns Ok(false) on 412
            assert!(!store.put_if_absent(&vk, b"other").unwrap());
            assert_eq!(store.get(&vk).unwrap().as_deref(), Some(&b"hello-nyx"[..]));

            let listed = store.list(&format!("{vid}/m/")).unwrap();
            assert_eq!(listed, vec![vk.clone()]);
            assert_eq!(store.take_quarantined_list_keys(), 2);

            // Oversized object rejected
            assert!(matches!(store.get(&big_key), Err(SyncError::Rejected(_))));

            store.delete(&vk).unwrap();
            assert!(store.get(&vk).unwrap().is_none());

            // Redirect refused
            let redir_store = HttpObjectStore::new(cfg_redir).unwrap();
            assert!(matches!(
                redir_store.get(&vk),
                Err(SyncError::Rejected(_))
            ));
        })
        .await;
        res.unwrap();

        // Plain HTTP without loopback flag must fail SSRF check
        assert!(HttpObjectStore::new(HttpRemoteConfig::new(format!("http://{addr}/"), "t")).is_err());

        srv_task.abort();
    }
}
