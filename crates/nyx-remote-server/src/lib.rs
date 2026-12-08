#![forbid(unsafe_code)]

//! Minimal, hardened, self-hostable blind HTTP/TLS object store server for Nyx (`nyx-remote-server`).
//!
//! Matches `nyx_net::http_remote::HttpObjectStore` byte-for-byte:
//! - `PUT /o/{key}` (`If-None-Match: *` -> 201/412 atomic via `DirObjectStore::put_if_absent`, else 201)
//! - `GET /o/{key}` -> 200 or 404
//! - `DELETE /o/{key}` -> 204
//! - `GET /l?prefix=...&cursor=...` -> `{"keys":[...],"next":...}` (1,000 keys/page)

use anyhow::{Context, Result, bail};
use bytes::Bytes;
use data_encoding::BASE64;
use http::header::{AUTHORIZATION, CONTENT_LENGTH, CONTENT_TYPE};
use http::{Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use nyx_crypto::kdf::hash_32;
use nyx_crypto::mem::ct_eq;
use nyx_net::http_remote::{MAX_OBJECT_BYTES, extract_x509_spki_sha256};
use nyx_sync::remote::{
    BlindObjectStore, DirObjectStore, is_valid_list_prefix, is_valid_object_key,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::{BTreeSet, HashMap};
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::net::TcpListener;
use tokio::sync::{Notify, Semaphore};
use tokio_rustls::TlsAcceptor;

pub const MAX_HEADER_BYTES: usize = 16 * 1024;
pub const MAX_CONCURRENT_CONNS: usize = 128;
pub const MAX_CONNS_PER_IP: usize = 8;
pub const IDLE_CONN_TIMEOUT: Duration = Duration::from_secs(30);
pub const AUTH_FAIL_WINDOW: Duration = Duration::from_secs(60);
pub const AUTH_FAIL_MAX_PER_IP: u32 = 20;
pub const AUTH_FAIL_MAX_TRACKED_IPS: usize = 4096;
pub const LIST_PAGE_SIZE: usize = 1_000;

/// Canonical rate-limit key: IPv4 addresses are keyed individually (including IPv4-mapped IPv6),
/// while IPv6 addresses are grouped by `/64` prefix so a single `/64` cannot exhaust all slots.
fn rate_key(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V4(v4) => IpAddr::V4(v4),
        IpAddr::V6(v6) => {
            let s = v6.segments();
            IpAddr::V6(Ipv6Addr::new(s[0], s[1], s[2], s[3], 0, 0, 0, 0))
        }
    }
}

struct PerIpConnTracker {
    counts: Mutex<HashMap<IpAddr, usize>>,
}

struct PerIpConnGuard {
    tracker: Arc<PerIpConnTracker>,
    ip: IpAddr,
}

impl PerIpConnTracker {
    fn new() -> Self {
        Self {
            counts: Mutex::new(HashMap::new()),
        }
    }

    fn try_acquire(self: &Arc<Self>, ip: IpAddr) -> Option<PerIpConnGuard> {
        let key = rate_key(ip);
        let mut guard = self.counts.lock().unwrap_or_else(|e| e.into_inner());
        let entry = guard.entry(key).or_insert(0);
        if *entry >= MAX_CONNS_PER_IP {
            return None;
        }
        *entry += 1;
        Some(PerIpConnGuard {
            tracker: Arc::clone(self),
            ip: key,
        })
    }
}

impl Drop for PerIpConnGuard {
    fn drop(&mut self) {
        let mut guard = self.tracker.counts.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(cnt) = guard.get_mut(&self.ip) {
            *cnt = cnt.saturating_sub(1);
            if *cnt == 0 {
                guard.remove(&self.ip);
            }
        }
    }
}

#[derive(Debug, Clone)]
pub enum TlsSource {
    SelfSigned,
    PemFiles { cert_path: PathBuf, key_path: PathBuf },
}

#[derive(Debug, Clone)]
pub struct RemoteServerConfig {
    pub listen: SocketAddr,
    pub data_dir: PathBuf,
    pub token_hashes: Vec<[u8; 32]>,
    pub tls: TlsSource,
    pub max_bytes: Option<u64>,
    pub allow_prefixes: BTreeSet<String>,
}

#[derive(Debug)]
struct AuthFailLimiter {
    entries: HashMap<IpAddr, (Instant, u32)>,
}

impl AuthFailLimiter {
    fn new() -> Self {
        Self {
            entries: HashMap::new(),
        }
    }

    fn is_blocked(&mut self, ip: IpAddr, now: Instant) -> bool {
        let key = rate_key(ip);
        if let Some((start, count)) = self.entries.get(&key) {
            if now.saturating_duration_since(*start) < AUTH_FAIL_WINDOW {
                return *count >= AUTH_FAIL_MAX_PER_IP;
            }
            self.entries.remove(&key);
        }
        false
    }

    fn record_failure(&mut self, ip: IpAddr, now: Instant) -> bool {
        let key = rate_key(ip);
        if let Some((start, count)) = self.entries.get_mut(&key) {
            if now.saturating_duration_since(*start) >= AUTH_FAIL_WINDOW {
                *start = now;
                *count = 1;
                return false;
            }
            *count = count.saturating_add(1);
            return *count > AUTH_FAIL_MAX_PER_IP;
        }
        if self.entries.len() >= AUTH_FAIL_MAX_TRACKED_IPS {
            self.entries
                .retain(|_, (s, _)| now.saturating_duration_since(*s) < AUTH_FAIL_WINDOW);
            if self.entries.len() >= AUTH_FAIL_MAX_TRACKED_IPS
                && let Some((&oldest, _)) = self.entries.iter().min_by_key(|(_, (s, _))| *s) {
                    self.entries.remove(&oldest);
                }
        }
        self.entries.insert(key, (now, 1));
        false
    }
}

struct StorageState {
    store: DirObjectStore,
    keys: BTreeSet<String>,
    used_bytes: u64,
    max_bytes: Option<u64>,
}

struct ServerState {
    storage: Arc<tokio::sync::Mutex<StorageState>>,
    token_hashes: Vec<[u8; 32]>,
    allow_prefixes: BTreeSet<String>,
    auth_limiter: Mutex<AuthFailLimiter>,
}

pub struct RemoteServerHandle {
    pub local_addr: SocketAddr,
    pub spki_sha256: [u8; 32],
    shutdown: Arc<Notify>,
    task: tokio::task::JoinHandle<()>,
}

impl RemoteServerHandle {
    pub fn shutdown(&self) {
        self.shutdown.notify_waiters();
    }

    pub async fn join(self) {
        drop(self.task.await);
    }
}

/// Load SHA-256 token hashes (one 64-char hex digest per line; ignores blanks & `#` comments).
pub fn load_token_hashes(path: &Path) -> Result<Vec<[u8; 32]>> {
    let raw = std::fs::read_to_string(path)
        .with_context(|| format!("failed reading token file {}", path.display()))?;
    let mut hashes = Vec::new();
    for (idx, line) in raw.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let bytes = hex::decode(trimmed)
            .with_context(|| format!("token file line {} is not valid hex", idx + 1))?;
        let arr: [u8; 32] = bytes.try_into().map_err(|_| {
            anyhow::anyhow!("token file line {} must be a 64-hex SHA-256 digest", idx + 1)
        })?;
        hashes.push(arr);
    }
    if hashes.is_empty() {
        bail!("token file {} contains no valid SHA-256 token hashes", path.display());
    }
    Ok(hashes)
}

/// Parse one or more PEM blocks matching `label` (e.g., `"CERTIFICATE"`, `"PRIVATE KEY"`).
fn decode_pem_blocks(pem: &str, expected_label: &str) -> Result<Vec<Vec<u8>>> {
    let begin = format!("-----BEGIN {expected_label}-----");
    let end = format!("-----END {expected_label}-----");
    let mut blocks = Vec::new();
    let mut in_block = false;
    let mut b64 = String::new();

    for line in pem.lines() {
        let trimmed = line.trim();
        if trimmed == begin {
            in_block = true;
            b64.clear();
        } else if trimmed == end && in_block {
            in_block = false;
            let der = BASE64
                .decode(b64.as_bytes())
                .map_err(|e| anyhow::anyhow!("invalid PEM base64: {e}"))?;
            blocks.push(der);
            b64.clear();
        } else if in_block {
            b64.push_str(trimmed);
        }
    }
    if blocks.is_empty() {
        bail!("no PEM blocks with label '{expected_label}' found");
    }
    Ok(blocks)
}

fn load_or_generate_tls(
    config: &RemoteServerConfig,
) -> Result<(Arc<rustls::ServerConfig>, [u8; 32])> {
    let (certs_der, key_der): (Vec<CertificateDer<'static>>, PrivateKeyDer<'static>) = match &config.tls {
        TlsSource::PemFiles { cert_path, key_path } => {
            let cert_pem = std::fs::read_to_string(cert_path)
                .with_context(|| format!("failed reading TLS cert {}", cert_path.display()))?;
            let key_pem = std::fs::read_to_string(key_path)
                .with_context(|| format!("failed reading TLS key {}", key_path.display()))?;
            let cert_blocks = decode_pem_blocks(&cert_pem, "CERTIFICATE")?;
            let certs = cert_blocks.into_iter().map(CertificateDer::from).collect();
            let key_der = if let Ok(blocks) = decode_pem_blocks(&key_pem, "PRIVATE KEY") {
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(blocks.into_iter().next().unwrap()))
            } else if let Ok(blocks) = decode_pem_blocks(&key_pem, "EC PRIVATE KEY") {
                PrivateKeyDer::Sec1(blocks.into_iter().next().unwrap().into())
            } else if let Ok(blocks) = decode_pem_blocks(&key_pem, "RSA PRIVATE KEY") {
                PrivateKeyDer::Pkcs1(blocks.into_iter().next().unwrap().into())
            } else {
                bail!("unsupported or invalid PEM private key format");
            };
            (certs, key_der)
        }
        TlsSource::SelfSigned => {
            let tls_dir = config.data_dir.join(".tls");
            std::fs::create_dir_all(&tls_dir)?;
            let cert_path = tls_dir.join("cert.pem");
            let key_path = tls_dir.join("key.pem");
            if cert_path.exists() && key_path.exists() {
                let cert_pem = std::fs::read_to_string(&cert_path)?;
                let key_pem = std::fs::read_to_string(&key_path)?;
                let certs = decode_pem_blocks(&cert_pem, "CERTIFICATE")?
                    .into_iter()
                    .map(CertificateDer::from)
                    .collect();
                let key_blocks = decode_pem_blocks(&key_pem, "PRIVATE KEY")?;
                let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
                    key_blocks.into_iter().next().unwrap(),
                ));
                (certs, key)
            } else {
                let mut sans = vec![
                    "localhost".to_string(),
                    "127.0.0.1".to_string(),
                    "::1".to_string(),
                ];
                let ip_s = config.listen.ip().to_string();
                if !config.listen.ip().is_unspecified() && !sans.contains(&ip_s) {
                    sans.push(ip_s);
                }
                let ck = rcgen::generate_simple_self_signed(sans)
                    .map_err(|e| anyhow::anyhow!("failed generating self-signed cert: {e}"))?;
                let cert_pem = ck.cert.pem();
                let key_pem = ck.key_pair.serialize_pem();
                std::fs::write(&cert_path, cert_pem.as_bytes())?;
                std::fs::write(&key_path, key_pem.as_bytes())?;
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    drop(std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600)));
                }
                let cert_der = CertificateDer::from(ck.cert.der().to_vec());
                let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
                    ck.key_pair.serialize_der(),
                ));
                (vec![cert_der], key_der)
            }
        }
    };

    let spki_sha256 = extract_x509_spki_sha256(certs_der[0].as_ref())
        .context("failed extracting SPKI SHA-256 from server certificate")?;

    let server_cfg = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .map_err(|e| anyhow::anyhow!("TLS protocol config error: {e}"))?
    .with_no_client_auth()
    .with_single_cert(certs_der, key_der)
    .map_err(|e| anyhow::anyhow!("TLS cert/key error: {e}"))?;

    Ok((Arc::new(server_cfg), spki_sha256))
}

fn scan_data_dir(base: &Path, cur: &Path, keys: &mut BTreeSet<String>) -> u64 {
    let mut total = 0u64;
    let Ok(entries) = std::fs::read_dir(cur) else {
        return 0;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        if name.to_string_lossy().starts_with('.') {
            continue;
        }
        let Ok(meta) = entry.metadata() else { continue };
        let path = entry.path();
        if meta.is_dir() {
            total = total.saturating_add(scan_data_dir(base, &path, keys));
        } else if meta.is_file() {
            total = total.saturating_add(meta.len());
            if let Ok(rel) = path.strip_prefix(base) {
                let rel_str = rel.to_string_lossy().replace('\\', "/");
                if is_valid_object_key(&rel_str) {
                    keys.insert(rel_str);
                }
            }
        }
    }
    total
}

/// For content-addressed `m/` and `d/` objects (`<vid32>/(m|d)/<hex64>.nyx`), return the expected
/// 32-byte BLAKE3 hash encoded in the key. Returns `None` for mutable `h/` head objects.
fn expected_content_hash(key: &str) -> Option<[u8; 32]> {
    let (_vid, rest) = key.split_once('/')?;
    let hex_part = rest
        .strip_prefix("m/")
        .or_else(|| rest.strip_prefix("d/"))?
        .strip_suffix(".nyx")?;
    let bytes = hex::decode(hex_part).ok()?;
    bytes.try_into().ok()
}

fn empty_resp(status: StatusCode) -> Response<Full<Bytes>> {
    Response::builder()
        .status(status)
        .body(Full::new(Bytes::new()))
        .unwrap()
}

fn header_bytes_len(req: &Request<Incoming>) -> usize {
    let mut total = req.uri().to_string().len() + req.method().as_str().len();
    for (k, v) in req.headers() {
        total = total.saturating_add(k.as_str().len() + v.len() + 4);
    }
    total
}

fn verify_bearer_token(req: &Request<Incoming>, token_hashes: &[[u8; 32]]) -> bool {
    let Some(val) = req.headers().get(AUTHORIZATION).and_then(|v| v.to_str().ok()) else {
        return false;
    };
    let Some(token) = val.strip_prefix("Bearer ") else {
        return false;
    };
    if token.is_empty() {
        return false;
    }
    let digest = Sha256::digest(token.as_bytes());
    let mut actual = [0u8; 32];
    actual.copy_from_slice(&digest);
    // Constant-time scan over every configured hash so timing doesn't leak token index.
    let mut matched = false;
    for expected in token_hashes {
        if ct_eq(&actual, expected) {
            matched = true;
        }
    }
    matched
}

fn vault_prefix_allowed(allow_prefixes: &BTreeSet<String>, key_or_prefix: &str) -> bool {
    if allow_prefixes.is_empty() {
        return true;
    }
    let Some((vid, _)) = key_or_prefix.split_once('/') else {
        return false;
    };
    allow_prefixes.contains(vid)
}

#[derive(Serialize)]
struct ListResponse {
    keys: Vec<String>,
    next: Option<String>,
}

async fn read_body_bounded(
    req: Request<Incoming>,
    max_bytes: usize,
) -> std::result::Result<Vec<u8>, StatusCode> {
    if let Some(cl) = req
        .headers()
        .get(CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<u64>().ok())
        && cl > max_bytes as u64 {
            return Err(StatusCode::PAYLOAD_TOO_LARGE);
        }
    let mut body = req.into_body();
    let mut out = Vec::new();
    while let Some(frame_res) = body.frame().await {
        let frame = frame_res.map_err(|_| StatusCode::BAD_REQUEST)?;
        if let Some(data) = frame.data_ref() {
            if out.len().saturating_add(data.len()) > max_bytes {
                return Err(StatusCode::PAYLOAD_TOO_LARGE);
            }
            out.extend_from_slice(data);
        }
    }
    Ok(out)
}

async fn handle_request(
    req: Request<Incoming>,
    peer_ip: IpAddr,
    state: Arc<ServerState>,
) -> std::result::Result<Response<Full<Bytes>>, std::convert::Infallible> {
    if header_bytes_len(&req) > MAX_HEADER_BYTES {
        return Ok(empty_resp(StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE));
    }

    // Check bearer token BEFORE per-IP auth lockout so an attacker behind the same NAT
    // cannot lock out a legitimate token holder.
    if !verify_bearer_token(&req, &state.token_hashes) {
        let now = Instant::now();
        let blocked = {
            let mut lim = state.auth_limiter.lock().unwrap_or_else(|e| e.into_inner());
            if lim.is_blocked(peer_ip, now) {
                true
            } else {
                lim.record_failure(peer_ip, now)
            }
        };
        if blocked {
            return Ok(empty_resp(StatusCode::TOO_MANY_REQUESTS));
        }
        return Ok(empty_resp(StatusCode::UNAUTHORIZED));
    }

    let path = req.uri().path().to_string();
    let query = req.uri().query().unwrap_or("").to_string();
    let method = req.method().clone();

    if method == Method::GET && path == "/l" {
        let mut prefix = String::new();
        let mut cursor: Option<String> = None;
        for (k, v) in url::form_urlencoded::parse(query.as_bytes()) {
            match k.as_ref() {
                "prefix" => prefix = v.into_owned(),
                "cursor" => {
                    let s = v.into_owned();
                    if !s.is_empty() {
                        cursor = Some(s);
                    }
                }
                _ => {}
            }
        }
        if !is_valid_list_prefix(&prefix) || !vault_prefix_allowed(&state.allow_prefixes, &prefix) {
            return Ok(empty_resp(StatusCode::BAD_REQUEST));
        }

        // Serve prefix listing directly from the in-memory BTreeSet index (no disk scan).
        let (keys, next) = {
            let guard = state.storage.lock().await;
            let iter = match cursor {
                Some(ref cur) if cur.as_str() >= prefix.as_str() => guard.keys.range::<str, _>((
                    std::ops::Bound::Excluded(cur.as_str()),
                    std::ops::Bound::Unbounded,
                )),
                _ => guard.keys.range::<str, _>((
                    std::ops::Bound::Included(prefix.as_str()),
                    std::ops::Bound::Unbounded,
                )),
            };
            let mut page = Vec::new();
            let mut has_more = false;
            for k in iter {
                if !k.starts_with(&prefix) {
                    break;
                }
                if page.len() == LIST_PAGE_SIZE {
                    has_more = true;
                    break;
                }
                page.push(k.clone());
            }
            let next = if has_more { page.last().cloned() } else { None };
            (page, next)
        };
        let body = serde_json::to_vec(&ListResponse { keys, next }).unwrap_or_default();
        return Ok(Response::builder()
            .status(StatusCode::OK)
            .header(CONTENT_TYPE, "application/json")
            .body(Full::new(Bytes::from(body)))
            .unwrap());
    }

    let Some(key) = path.strip_prefix("/o/") else {
        return Ok(empty_resp(StatusCode::BAD_REQUEST));
    };
    if !is_valid_object_key(key) || !vault_prefix_allowed(&state.allow_prefixes, key) {
        return Ok(empty_resp(StatusCode::BAD_REQUEST));
    }
    let key_owned = key.to_string();

    match method {
        Method::GET => {
            let guard = Arc::clone(&state.storage).lock_owned().await;
            let res = tokio::task::spawn_blocking(move || guard.store.get(&key_owned)).await;
            match res {
                Ok(Ok(Some(bytes))) => Ok(Response::builder()
                    .status(StatusCode::OK)
                    .body(Full::new(Bytes::from(bytes)))
                    .unwrap()),
                Ok(Ok(None)) => Ok(empty_resp(StatusCode::NOT_FOUND)),
                _ => Ok(empty_resp(StatusCode::INTERNAL_SERVER_ERROR)),
            }
        }
        Method::PUT => {
            let if_none_match = req
                .headers()
                .get("if-none-match")
                .and_then(|v| v.to_str().ok())
                .is_some_and(|v| v.trim() == "*");
            let body = match read_body_bounded(req, MAX_OBJECT_BYTES).await {
                Ok(b) => b,
                Err(status) => return Ok(empty_resp(status)),
            };
            let content_hash = expected_content_hash(&key_owned);
            if let Some(expected) = content_hash {
                let actual = hash_32(&body);
                if !ct_eq(&actual, &expected) {
                    return Ok(empty_resp(StatusCode::BAD_REQUEST));
                }
            }
            let mut guard = Arc::clone(&state.storage).lock_owned().await;
            let status = tokio::task::spawn_blocking(move || {
                let exists = guard.keys.contains(&key_owned);
                if content_hash.is_some() && exists {
                    return if if_none_match {
                        StatusCode::PRECONDITION_FAILED
                    } else {
                        StatusCode::CONFLICT
                    };
                }
                let existing_len = if exists {
                    guard
                        .store
                        .get(&key_owned)
                        .ok()
                        .flatten()
                        .map(|b| b.len() as u64)
                        .unwrap_or(0)
                } else {
                    0
                };
                if if_none_match && exists {
                    return StatusCode::PRECONDITION_FAILED;
                }
                if let Some(limit) = guard.max_bytes {
                    let projected = guard
                        .used_bytes
                        .saturating_sub(existing_len)
                        .saturating_add(body.len() as u64);
                    if projected > limit {
                        return StatusCode::INSUFFICIENT_STORAGE;
                    }
                }
                if if_none_match || content_hash.is_some() {
                    match guard.store.put_if_absent(&key_owned, &body) {
                        Ok(true) => {
                            guard.used_bytes = guard.used_bytes.saturating_add(body.len() as u64);
                            guard.keys.insert(key_owned);
                            StatusCode::CREATED
                        }
                        Ok(false) => {
                            if if_none_match {
                                StatusCode::PRECONDITION_FAILED
                            } else {
                                StatusCode::CONFLICT
                            }
                        }
                        Err(_) => StatusCode::INTERNAL_SERVER_ERROR,
                    }
                } else {
                    match guard.store.put_overwrite(&key_owned, &body) {
                        Ok(()) => {
                            guard.used_bytes = guard
                                .used_bytes
                                .saturating_sub(existing_len)
                                .saturating_add(body.len() as u64);
                            guard.keys.insert(key_owned);
                            StatusCode::CREATED
                        }
                        Err(_) => StatusCode::INTERNAL_SERVER_ERROR,
                    }
                }
            })
            .await
            .unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
            Ok(empty_resp(status))
        }
        Method::DELETE => {
            // Content-addressed m/ and d/ objects are immutable once written.
            if expected_content_hash(&key_owned).is_some() {
                return Ok(empty_resp(StatusCode::FORBIDDEN));
            }
            let mut guard = Arc::clone(&state.storage).lock_owned().await;
            let status = tokio::task::spawn_blocking(move || {
                let existing_len = guard
                    .store
                    .get(&key_owned)
                    .ok()
                    .flatten()
                    .map(|b| b.len() as u64)
                    .unwrap_or(0);
                drop(guard.store.delete(&key_owned));
                guard.keys.remove(&key_owned);
                guard.used_bytes = guard.used_bytes.saturating_sub(existing_len);
                StatusCode::NO_CONTENT
            })
            .await
            .unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
            Ok(empty_resp(status))
        }
        _ => Ok(empty_resp(StatusCode::METHOD_NOT_ALLOWED)),
    }
}

pub async fn start_remote_server(config: RemoteServerConfig) -> Result<RemoteServerHandle> {
    if config.token_hashes.is_empty() {
        bail!("at least one SHA-256 token hash is required");
    }
    for p in &config.allow_prefixes {
        if p.len() != 32 || !p.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
            bail!("--allow-prefix '{p}' must be a 32-char lowercase hex VaultId");
        }
    }

    let store = DirObjectStore::open(&config.data_dir)
        .map_err(|e| anyhow::anyhow!("failed opening remote data dir: {e}"))?;
    let mut keys = BTreeSet::new();
    let used_bytes = scan_data_dir(&config.data_dir, &config.data_dir, &mut keys);
    let (tls_cfg, spki_sha256) = load_or_generate_tls(&config)?;
    let acceptor = TlsAcceptor::from(tls_cfg);

    let listener = TcpListener::bind(config.listen)
        .await
        .with_context(|| format!("failed binding {}", config.listen))?;
    let local_addr = listener.local_addr()?;

    let state = Arc::new(ServerState {
        storage: Arc::new(tokio::sync::Mutex::new(StorageState {
            store,
            keys,
            used_bytes,
            max_bytes: config.max_bytes,
        })),
        token_hashes: config.token_hashes,
        allow_prefixes: config.allow_prefixes,
        auth_limiter: Mutex::new(AuthFailLimiter::new()),
    });
    let conn_sem = Arc::new(Semaphore::new(MAX_CONCURRENT_CONNS));
    let per_ip_conns = Arc::new(PerIpConnTracker::new());
    let shutdown = Arc::new(Notify::new());
    let sd = shutdown.clone();

    let task = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = sd.notified() => break,
                accepted = listener.accept() => {
                    let Ok((tcp, peer_addr)) = accepted else { continue };
                    let Ok(permit) = conn_sem.clone().try_acquire_owned() else {
                        drop(tcp);
                        continue;
                    };
                    let Some(ip_guard) = per_ip_conns.try_acquire(peer_addr.ip()) else {
                        drop(permit);
                        drop(tcp);
                        continue;
                    };
                    let acc = acceptor.clone();
                    let st = state.clone();
                    tokio::spawn(async move {
                        let _permit = permit;
                        let _ip_guard = ip_guard;
                        let tls = match tokio::time::timeout(IDLE_CONN_TIMEOUT, acc.accept(tcp)).await {
                            Ok(Ok(s)) => s,
                            _ => return,
                        };
                        let io = TokioIo::new(tls);
                        let svc = service_fn(move |req| {
                            let st_inner = st.clone();
                            handle_request(req, peer_addr.ip(), st_inner)
                        });
                        let conn = http1::Builder::new()
                            .timer(hyper_util::rt::TokioTimer::new())
                            .header_read_timeout(IDLE_CONN_TIMEOUT)
                            .serve_connection(io, svc);
                        drop(tokio::time::timeout(IDLE_CONN_TIMEOUT * 4, conn).await);
                    });
                }
            }
        }
    });

    Ok(RemoteServerHandle {
        local_addr,
        spki_sha256,
        shutdown,
        task,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use nyx_net::http_remote::{HttpObjectStore, HttpRemoteConfig};

    fn sha256_arr(s: &str) -> [u8; 32] {
        let d = Sha256::digest(s.as_bytes());
        let mut out = [0u8; 32];
        out.copy_from_slice(&d);
        out
    }

    async fn spawn_test_server(
        dir: &Path,
        token: &str,
        max_bytes: Option<u64>,
        allow_prefixes: BTreeSet<String>,
    ) -> RemoteServerHandle {
        start_remote_server(RemoteServerConfig {
            listen: "127.0.0.1:0".parse().unwrap(),
            data_dir: dir.to_path_buf(),
            token_hashes: vec![sha256_arr(token)],
            tls: TlsSource::SelfSigned,
            max_bytes,
            allow_prefixes,
        })
        .await
        .unwrap()
    }

    #[tokio::test]
    async fn server_rejects_dotdot_and_foreign_keys() {
        let dir = tempfile::tempdir().unwrap();
        let token = "test-bearer-secret";
        let allowed_vid = "0123456789abcdef0123456789abcdef";
        let foreign_vid = "fedcba9876543210fedcba9876543210";
        let mut allow = BTreeSet::new();
        allow.insert(allowed_vid.to_string());

        let srv = spawn_test_server(dir.path(), token, None, allow).await;
        let base = format!("https://127.0.0.1:{}", srv.local_addr.port());
        let cfg = HttpRemoteConfig::new(&base, token)
            .with_allow_http_loopback(true)
            .with_tls_pin_sha256(Some(srv.spki_sha256));
        let mut client = HttpObjectStore::connect(cfg).await.unwrap();

        let payload = b"hello";
        let good_key = format!("{allowed_vid}/m/{}.nyx", hex::encode(hash_32(payload)));
        assert!(tokio::task::spawn_blocking({
            let k = good_key.clone();
            move || {
                assert!(client.put_if_absent(&k, payload).unwrap());
                assert_eq!(client.get(&k).unwrap().as_deref(), Some(payload.as_slice()));
                let listed = client.list(&format!("{allowed_vid}/m/")).unwrap();
                assert_eq!(listed, vec![k.clone()]);
                // Foreign vault prefix rejected by server
                let bad_foreign = format!("{foreign_vid}/m/{}.nyx", hex::encode(hash_32(b"nope")));
                assert!(client.put_if_absent(&bad_foreign, b"nope").is_err());
                // Traversal rejected
                assert!(client.get(&format!("{allowed_vid}/../etc/passwd")).is_err());
                true
            }
        })
        .await
        .unwrap());

        srv.shutdown();
        srv.join().await;
    }

    #[tokio::test]
    async fn server_auth_rate_limited() {
        let dir = tempfile::tempdir().unwrap();
        let srv = spawn_test_server(dir.path(), "real-token", None, BTreeSet::new()).await;

        let tls_cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AcceptPinVerifier(srv.spki_sha256)))
        .with_no_client_auth();
        let client = reqwest::Client::builder()
            .use_preconfigured_tls(tls_cfg)
            .no_proxy()
            .build()
            .unwrap();
        let url = format!(
            "https://127.0.0.1:{}/o/{}/m/{}.nyx",
            srv.local_addr.port(),
            "a".repeat(32),
            "b".repeat(64)
        );
        for _ in 0..AUTH_FAIL_MAX_PER_IP {
            let r = client
                .get(&url)
                .header(AUTHORIZATION, "Bearer wrong-token")
                .send()
                .await
                .unwrap();
            assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
            assert!(r.headers().get("www-authenticate").is_none());
        }
        // Further invalid tokens from this IP are rate-limited (429).
        let r_bad_blocked = client
            .get(&url)
            .header(AUTHORIZATION, "Bearer still-wrong")
            .send()
            .await
            .unwrap();
        assert_eq!(r_bad_blocked.status(), StatusCode::TOO_MANY_REQUESTS);

        // A valid bearer token from the same IP (e.g., behind shared NAT) is NOT locked out!
        let r_valid = client
            .get(&url)
            .header(AUTHORIZATION, "Bearer real-token")
            .send()
            .await
            .unwrap();
        assert_eq!(r_valid.status(), StatusCode::NOT_FOUND);

        srv.shutdown();
        srv.join().await;
    }

    #[tokio::test]
    async fn server_413_and_507() {
        let dir = tempfile::tempdir().unwrap();
        let token = "quota-token";
        // Quota of 100 bytes
        let srv = spawn_test_server(dir.path(), token, Some(100), BTreeSet::new()).await;
        let tls_cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AcceptPinVerifier(srv.spki_sha256)))
        .with_no_client_auth();
        let client = reqwest::Client::builder()
            .use_preconfigured_tls(tls_cfg)
            .no_proxy()
            .build()
            .unwrap();
        let base = format!("https://127.0.0.1:{}", srv.local_addr.port());
        let body_150 = vec![0u8; 150];
        let k1 = format!("{}/m/{}.nyx", "1".repeat(32), hex::encode(hash_32(&body_150)));
        let k2 = format!("{}/m/{}.nyx", "1".repeat(32), "3".repeat(64));

        // 507 when exceeding --max-bytes (100)
        let r507 = client
            .put(format!("{base}/o/{k1}"))
            .header(AUTHORIZATION, format!("Bearer {token}"))
            .body(body_150)
            .send()
            .await
            .unwrap();
        assert_eq!(r507.status(), StatusCode::INSUFFICIENT_STORAGE);

        // 413 when exceeding 16 MiB body cap (checked on Content-Length before reading)
        let r413 = client
            .put(format!("{base}/o/{k2}"))
            .header(AUTHORIZATION, format!("Bearer {token}"))
            .body(vec![0u8; MAX_OBJECT_BYTES + 1])
            .send()
            .await
            .unwrap();
        assert_eq!(r413.status(), StatusCode::PAYLOAD_TOO_LARGE);

        srv.shutdown();
        srv.join().await;
    }

    #[tokio::test]
    async fn server_put_if_absent_single_winner() {
        let dir = tempfile::tempdir().unwrap();
        let token = "race-token";
        let srv = spawn_test_server(dir.path(), token, None, BTreeSet::new()).await;
        let base = format!("https://127.0.0.1:{}", srv.local_addr.port());
        let body = [0x42u8; 32];
        let key = format!("{}/m/{}.nyx", "a".repeat(32), hex::encode(hash_32(&body)));

        let mut tasks = Vec::new();
        for _ in 0..8u8 {
            let b = base.clone();
            let k = key.clone();
            let pin = srv.spki_sha256;
            tasks.push(tokio::spawn(async move {
                let cfg = HttpRemoteConfig::new(&b, token)
                    .with_allow_http_loopback(true)
                    .with_tls_pin_sha256(Some(pin));
                let mut store = HttpObjectStore::connect(cfg).await.unwrap();
                tokio::task::spawn_blocking(move || store.put_if_absent(&k, &body).unwrap())
                    .await
                    .unwrap()
            }));
        }
        let mut winners = 0usize;
        for t in tasks {
            if t.await.unwrap() {
                winners += 1;
            }
        }
        assert_eq!(winners, 1, "exactly one concurrent put_if_absent must win");

        srv.shutdown();
        srv.join().await;
    }

    #[tokio::test]
    async fn server_enforces_hash_integrity_immutability_and_per_ip_conn_cap() {
        let dir = tempfile::tempdir().unwrap();
        let token = "integrity-token";
        let srv = spawn_test_server(dir.path(), token, None, BTreeSet::new()).await;
        let tls_cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AcceptPinVerifier(srv.spki_sha256)))
        .with_no_client_auth();
        let client = reqwest::Client::builder()
            .use_preconfigured_tls(tls_cfg)
            .no_proxy()
            .build()
            .unwrap();
        let base = format!("https://127.0.0.1:{}", srv.local_addr.port());
        let vid = "a".repeat(32);

        // 1. Mismatched content hash on m/ object -> 400 Bad Request
        let bad_key = format!("{vid}/m/{}.nyx", "f".repeat(64));
        let r_bad = client
            .put(format!("{base}/o/{bad_key}"))
            .header(AUTHORIZATION, format!("Bearer {token}"))
            .body(b"wrong-content".to_vec())
            .send()
            .await
            .unwrap();
        assert_eq!(r_bad.status(), StatusCode::BAD_REQUEST);

        // 2. Valid content hash on d/ object -> 201 Created, overwrite -> 409 Conflict, DELETE -> 403 Forbidden
        let data_bytes = b"valid-encrypted-frame".to_vec();
        let d_key = format!("{vid}/d/{}.nyx", hex::encode(hash_32(&data_bytes)));
        let r_ok = client
            .put(format!("{base}/o/{d_key}"))
            .header(AUTHORIZATION, format!("Bearer {token}"))
            .body(data_bytes.clone())
            .send()
            .await
            .unwrap();
        assert_eq!(r_ok.status(), StatusCode::CREATED);

        let r_overwrite = client
            .put(format!("{base}/o/{d_key}"))
            .header(AUTHORIZATION, format!("Bearer {token}"))
            .body(data_bytes)
            .send()
            .await
            .unwrap();
        assert_eq!(r_overwrite.status(), StatusCode::CONFLICT);

        let r_del_d = client
            .delete(format!("{base}/o/{d_key}"))
            .header(AUTHORIZATION, format!("Bearer {token}"))
            .send()
            .await
            .unwrap();
        assert_eq!(r_del_d.status(), StatusCode::FORBIDDEN);

        // 3. Mutable h/ head object allows overwrite and DELETE
        let h_key = format!("{vid}/h/{}.head", "1".repeat(64));
        let r_h1 = client
            .put(format!("{base}/o/{h_key}"))
            .header(AUTHORIZATION, format!("Bearer {token}"))
            .body(b"head-v1".to_vec())
            .send()
            .await
            .unwrap();
        assert_eq!(r_h1.status(), StatusCode::CREATED);
        let r_h2 = client
            .put(format!("{base}/o/{h_key}"))
            .header(AUTHORIZATION, format!("Bearer {token}"))
            .body(b"head-v2".to_vec())
            .send()
            .await
            .unwrap();
        assert_eq!(r_h2.status(), StatusCode::CREATED);
        let r_h_del = client
            .delete(format!("{base}/o/{h_key}"))
            .header(AUTHORIZATION, format!("Bearer {token}"))
            .send()
            .await
            .unwrap();
        assert_eq!(r_h_del.status(), StatusCode::NO_CONTENT);

        // 4. Per-IP connection cap: holding MAX_CONNS_PER_IP raw TCP connections causes the next
        //    connection from the same IP to be rejected/closed immediately!
        drop(client);
        let mut held = Vec::new();
        for _ in 0..MAX_CONNS_PER_IP {
            let s = tokio::net::TcpStream::connect(srv.local_addr).await.unwrap();
            held.push(s);
        }
        // Give accept loop a moment to register all MAX_CONNS_PER_IP permits.
        tokio::time::sleep(Duration::from_millis(50)).await;
        let mut extra = tokio::net::TcpStream::connect(srv.local_addr).await.unwrap();
        let mut buf = [0u8; 16];
        let read_res = tokio::time::timeout(
            Duration::from_secs(2),
            tokio::io::AsyncReadExt::read(&mut extra, &mut buf),
        )
        .await
        .expect("excess per-IP connection must be closed promptly");
        assert!(
            matches!(read_res, Ok(0) | Err(_)),
            "excess connection beyond MAX_CONNS_PER_IP must be closed, got {read_res:?}"
        );
        drop(held);

        srv.shutdown();
        srv.join().await;
    }

    #[tokio::test]
    async fn pinned_remote_rejects_other_key() {
        let dir = tempfile::tempdir().unwrap();
        let token = "pin-token";
        let srv = spawn_test_server(dir.path(), token, None, BTreeSet::new()).await;
        let base = format!("https://127.0.0.1:{}", srv.local_addr.port());

        // Wrong pin must fail TLS handshake!
        let mut wrong_pin = srv.spki_sha256;
        wrong_pin[0] ^= 0xff;
        let cfg = HttpRemoteConfig::new(&base, token)
            .with_allow_http_loopback(true)
            .with_tls_pin_sha256(Some(wrong_pin));
        let store = HttpObjectStore::connect(cfg).await.unwrap();
        let key = format!("{}/m/{}.nyx", "a".repeat(32), "d".repeat(64));
        let res = tokio::task::spawn_blocking(move || store.get(&key))
            .await
            .unwrap();
        assert!(res.is_err(), "mismatched SPKI pin must reject server");

        srv.shutdown();
        srv.join().await;
    }

    #[test]
    fn ipv6_addresses_in_same_64_share_conn_and_auth_buckets() {
        let a1: IpAddr = "2001:db8:1:2::1".parse().unwrap();
        let a2: IpAddr = "2001:db8:1:2:ffff:ffff:ffff:ffff".parse().unwrap();
        let other_64: IpAddr = "2001:db8:1:3::1".parse().unwrap();
        assert_eq!(rate_key(a1), rate_key(a2));
        assert_ne!(rate_key(a1), rate_key(other_64));

        // Connection cap applies across the entire /64 prefix.
        let tracker = Arc::new(PerIpConnTracker::new());
        let mut guards = Vec::new();
        for i in 0..MAX_CONNS_PER_IP {
            let ip: IpAddr = format!("2001:db8:1:2::{i:x}").parse().unwrap();
            guards.push(tracker.try_acquire(ip).expect("within /64 cap"));
        }
        assert!(
            tracker.try_acquire(a2).is_none(),
            "new address in same IPv6 /64 must share MAX_CONNS_PER_IP cap"
        );
        assert!(
            tracker.try_acquire(other_64).is_some(),
            "different IPv6 /64 must have its own bucket"
        );
        drop(guards);

        // Auth-failure limiter also groups by /64.
        let mut lim = AuthFailLimiter::new();
        let now = Instant::now();
        for i in 0..AUTH_FAIL_MAX_PER_IP {
            let ip: IpAddr = format!("2001:db8:1:2::1:{i:x}").parse().unwrap();
            assert!(!lim.record_failure(ip, now));
        }
        assert!(lim.is_blocked(a2, now));
        assert!(!lim.is_blocked(other_64, now));
    }

    #[derive(Debug)]
    struct AcceptPinVerifier([u8; 32]);

    impl rustls::client::danger::ServerCertVerifier for AcceptPinVerifier {
        fn verify_server_cert(
            &self,
            end_entity: &CertificateDer<'_>,
            _: &[CertificateDer<'_>],
            _: &rustls::pki_types::ServerName<'_>,
            _: &[u8],
            _: rustls::pki_types::UnixTime,
        ) -> std::result::Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
            let actual = extract_x509_spki_sha256(end_entity.as_ref()).unwrap();
            if ct_eq(&actual, &self.0) {
                Ok(rustls::client::danger::ServerCertVerified::assertion())
            } else {
                Err(rustls::Error::InvalidCertificate(
                    rustls::CertificateError::UnknownIssuer,
                ))
            }
        }
        fn verify_tls12_signature(
            &self,
            msg: &[u8],
            cert: &CertificateDer<'_>,
            dss: &rustls::DigitallySignedStruct,
        ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            rustls::crypto::verify_tls12_signature(
                msg,
                cert,
                dss,
                &rustls::crypto::aws_lc_rs::default_provider().signature_verification_algorithms,
            )
        }
        fn verify_tls13_signature(
            &self,
            msg: &[u8],
            cert: &CertificateDer<'_>,
            dss: &rustls::DigitallySignedStruct,
        ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            rustls::crypto::verify_tls13_signature(
                msg,
                cert,
                dss,
                &rustls::crypto::aws_lc_rs::default_provider().signature_verification_algorithms,
            )
        }
        fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
            rustls::crypto::aws_lc_rs::default_provider()
                .signature_verification_algorithms
                .supported_schemes()
        }
    }
}
