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
use nyx_crypto::mem::ct_eq;
use nyx_net::http_remote::{MAX_OBJECT_BYTES, extract_x509_spki_sha256};
use nyx_sync::remote::{
    BlindObjectStore, DirObjectStore, is_valid_list_prefix, is_valid_object_key,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::{BTreeSet, HashMap};
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::net::TcpListener;
use tokio::sync::{Notify, Semaphore};
use tokio_rustls::TlsAcceptor;

pub const MAX_HEADER_BYTES: usize = 16 * 1024;
pub const MAX_CONCURRENT_CONNS: usize = 64;
pub const IDLE_CONN_TIMEOUT: Duration = Duration::from_secs(30);
pub const AUTH_FAIL_WINDOW: Duration = Duration::from_secs(60);
pub const AUTH_FAIL_MAX_PER_IP: u32 = 20;
pub const AUTH_FAIL_MAX_TRACKED_IPS: usize = 4096;
pub const LIST_PAGE_SIZE: usize = 1_000;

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
        let key = ip.to_canonical();
        if let Some((start, count)) = self.entries.get(&key) {
            if now.saturating_duration_since(*start) < AUTH_FAIL_WINDOW {
                return *count >= AUTH_FAIL_MAX_PER_IP;
            }
            self.entries.remove(&key);
        }
        false
    }

    fn record_failure(&mut self, ip: IpAddr, now: Instant) -> bool {
        let key = ip.to_canonical();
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
    used_bytes: u64,
    max_bytes: Option<u64>,
}

struct ServerState {
    storage: Mutex<StorageState>,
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

fn dir_size_bytes(dir: &Path) -> u64 {
    let mut total = 0u64;
    let Ok(entries) = std::fs::read_dir(dir) else {
        return 0;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        if name.to_string_lossy().starts_with('.') {
            continue;
        }
        let Ok(meta) = entry.metadata() else { continue };
        if meta.is_dir() {
            total = total.saturating_add(dir_size_bytes(&entry.path()));
        } else if meta.is_file() {
            total = total.saturating_add(meta.len());
        }
    }
    total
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

    let now = Instant::now();
    {
        let mut lim = state.auth_limiter.lock().unwrap_or_else(|e| e.into_inner());
        if lim.is_blocked(peer_ip, now) {
            return Ok(empty_resp(StatusCode::TOO_MANY_REQUESTS));
        }
    }

    if !verify_bearer_token(&req, &state.token_hashes) {
        let exceeded = {
            let mut lim = state.auth_limiter.lock().unwrap_or_else(|e| e.into_inner());
            lim.record_failure(peer_ip, now)
        };
        if exceeded {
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

        let keys_res = {
            let guard = state.storage.lock().unwrap_or_else(|e| e.into_inner());
            guard.store.list(&prefix)
        };
        let mut keys = match keys_res {
            Ok(mut k) => {
                k.retain(|item| is_valid_object_key(item));
                k.sort();
                k
            }
            Err(_) => return Ok(empty_resp(StatusCode::INTERNAL_SERVER_ERROR)),
        };

        if let Some(ref cur) = cursor {
            keys.retain(|k| k.as_str() > cur.as_str());
        }
        let has_more = keys.len() > LIST_PAGE_SIZE;
        keys.truncate(LIST_PAGE_SIZE);
        let next = if has_more { keys.last().cloned() } else { None };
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

    match method {
        Method::GET => {
            let res = {
                let guard = state.storage.lock().unwrap_or_else(|e| e.into_inner());
                guard.store.get(key)
            };
            match res {
                Ok(Some(bytes)) => Ok(Response::builder()
                    .status(StatusCode::OK)
                    .body(Full::new(Bytes::from(bytes)))
                    .unwrap()),
                Ok(None) => Ok(empty_resp(StatusCode::NOT_FOUND)),
                Err(_) => Ok(empty_resp(StatusCode::INTERNAL_SERVER_ERROR)),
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
            let mut guard = state.storage.lock().unwrap_or_else(|e| e.into_inner());
            let existing_len = guard
                .store
                .get(key)
                .ok()
                .flatten()
                .map(|b| b.len() as u64)
                .unwrap_or(0);
            if if_none_match && existing_len > 0 {
                return Ok(empty_resp(StatusCode::PRECONDITION_FAILED));
            }
            if let Some(limit) = guard.max_bytes {
                let projected = guard
                    .used_bytes
                    .saturating_sub(existing_len)
                    .saturating_add(body.len() as u64);
                if projected > limit {
                    return Ok(empty_resp(StatusCode::INSUFFICIENT_STORAGE));
                }
            }
            if if_none_match {
                match guard.store.put_if_absent(key, &body) {
                    Ok(true) => {
                        guard.used_bytes = guard.used_bytes.saturating_add(body.len() as u64);
                        Ok(empty_resp(StatusCode::CREATED))
                    }
                    Ok(false) => Ok(empty_resp(StatusCode::PRECONDITION_FAILED)),
                    Err(_) => Ok(empty_resp(StatusCode::INTERNAL_SERVER_ERROR)),
                }
            } else {
                match guard.store.put_overwrite(key, &body) {
                    Ok(()) => {
                        guard.used_bytes = guard
                            .used_bytes
                            .saturating_sub(existing_len)
                            .saturating_add(body.len() as u64);
                        Ok(empty_resp(StatusCode::CREATED))
                    }
                    Err(_) => Ok(empty_resp(StatusCode::INTERNAL_SERVER_ERROR)),
                }
            }
        }
        Method::DELETE => {
            let mut guard = state.storage.lock().unwrap_or_else(|e| e.into_inner());
            let existing_len = guard
                .store
                .get(key)
                .ok()
                .flatten()
                .map(|b| b.len() as u64)
                .unwrap_or(0);
            drop(guard.store.delete(key));
            guard.used_bytes = guard.used_bytes.saturating_sub(existing_len);
            Ok(empty_resp(StatusCode::NO_CONTENT))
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
    let used_bytes = dir_size_bytes(&config.data_dir);
    let (tls_cfg, spki_sha256) = load_or_generate_tls(&config)?;
    let acceptor = TlsAcceptor::from(tls_cfg);

    let listener = TcpListener::bind(config.listen)
        .await
        .with_context(|| format!("failed binding {}", config.listen))?;
    let local_addr = listener.local_addr()?;

    let state = Arc::new(ServerState {
        storage: Mutex::new(StorageState {
            store,
            used_bytes,
            max_bytes: config.max_bytes,
        }),
        token_hashes: config.token_hashes,
        allow_prefixes: config.allow_prefixes,
        auth_limiter: Mutex::new(AuthFailLimiter::new()),
    });
    let conn_sem = Arc::new(Semaphore::new(MAX_CONCURRENT_CONNS));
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
                    let acc = acceptor.clone();
                    let st = state.clone();
                    tokio::spawn(async move {
                        let _permit = permit;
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

        let good_key = format!("{allowed_vid}/m/{}.nyx", "a".repeat(64));
        assert!(tokio::task::spawn_blocking({
            let k = good_key.clone();
            move || {
                assert!(client.put_if_absent(&k, b"hello").unwrap());
                assert_eq!(client.get(&k).unwrap().as_deref(), Some(b"hello".as_slice()));
                let listed = client.list(&format!("{allowed_vid}/m/")).unwrap();
                assert_eq!(listed, vec![k.clone()]);
                // Foreign vault prefix rejected by server
                let bad_foreign = format!("{foreign_vid}/m/{}.nyx", "b".repeat(64));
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
        // Next request is 429 even before checking token!
        let r_blocked = client
            .get(&url)
            .header(AUTHORIZATION, "Bearer real-token")
            .send()
            .await
            .unwrap();
        assert_eq!(r_blocked.status(), StatusCode::TOO_MANY_REQUESTS);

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
        let k1 = format!("{}/m/{}.nyx", "1".repeat(32), "2".repeat(64));
        let k2 = format!("{}/m/{}.nyx", "1".repeat(32), "3".repeat(64));

        // 507 when exceeding --max-bytes (100)
        let r507 = client
            .put(format!("{base}/o/{k1}"))
            .header(AUTHORIZATION, format!("Bearer {token}"))
            .body(vec![0u8; 150])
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
        let key = format!("{}/m/{}.nyx", "a".repeat(32), "c".repeat(64));

        let mut tasks = Vec::new();
        for i in 0..8u8 {
            let b = base.clone();
            let k = key.clone();
            let pin = srv.spki_sha256;
            tasks.push(tokio::spawn(async move {
                let cfg = HttpRemoteConfig::new(&b, token)
                    .with_allow_http_loopback(true)
                    .with_tls_pin_sha256(Some(pin));
                let mut store = HttpObjectStore::connect(cfg).await.unwrap();
                tokio::task::spawn_blocking(move || store.put_if_absent(&k, &[i; 32]).unwrap())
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
