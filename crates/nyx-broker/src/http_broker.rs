#![forbid(unsafe_code)]

//! Hardened Loopback HTTP + Ephemeral Loopback TLS Secret Broker (fixes H7, H10 + Medium):
//! - Verifies loopback TCP peer belongs to `allowed_root` process tree on Linux (H10)
//! - Authenticates placeholder BEFORE decrementing request quota (H10)
//! - Strips `X-HTTP-Method-Override` / `X-Method-Override` / `X-HTTP-Method`
//! - Enforces bounded request body reads (`http_body_util::Limited`)
//! - Hardened AWS SigV4 (canonical query, signs all `x-amz-*`, rejects `STREAMING-*` / `aws-chunked`)
//! - Custom `Debug` impl redacts secrets from logs

use crate::policy::{RoutePolicy, redact_bytes};
use crate::proc_guard::{ProcId, verify_loopback_peer_in_tree};
use crate::{BrokerError, Result};
use bytes::Bytes;
use hmac::{Hmac, Mac};
use http::{HeaderName, HeaderValue, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use nyx_crypto::mem::ct_eq;
use rand_core::{OsRng, RngCore};
use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, KeyPair, SanType};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio_rustls::TlsAcceptor;
use url::Url;
use zeroize::Zeroizing;

#[derive(Clone, Serialize, Deserialize)]
pub enum RouteAuth {
    Bearer {
        placeholder: String,
        secret: String,
    },
    Header {
        header_name: String,
        placeholder: String,
        secret: String,
    },
    AwsSigV4 {
        region: String,
        service: String,
        placeholder_access_key: String,
        access_key: String,
        secret_key: String,
        session_token: Option<String>,
    },
}

impl std::fmt::Debug for RouteAuth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Bearer { .. } => f.write_str("RouteAuth::Bearer([REDACTED])"),
            Self::Header { header_name, .. } => f
                .debug_struct("RouteAuth::Header")
                .field("header_name", header_name)
                .field("secret", &"[REDACTED]")
                .finish(),
            Self::AwsSigV4 {
                region, service, ..
            } => f
                .debug_struct("RouteAuth::AwsSigV4")
                .field("region", region)
                .field("service", service)
                .field("credentials", &"[REDACTED]")
                .finish(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BrokerRoute {
    pub alias: String,
    pub upstream_base: String,
    pub auth: RouteAuth,
    pub policy: RoutePolicy,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BrokerAuditEvent {
    pub route_alias: String,
    pub method: String,
    pub path: String,
    pub status: u16,
    pub latency_ms: u64,
    pub redacted_count: usize,
    pub outcome: String,
}

pub type AuditCallback = Arc<dyn Fn(BrokerAuditEvent) + Send + Sync>;

pub fn generate_placeholder() -> String {
    let mut b = [0u8; 16];
    OsRng.fill_bytes(&mut b);
    format!("nyx_ph_{}", hex::encode(b))
}

pub struct EphemeralTls {
    pub ca_pem: String,
    pub acceptor: TlsAcceptor,
}

impl EphemeralTls {
    pub fn generate() -> Result<Self> {
        let mut ca_params = CertificateParams::default();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params
            .distinguished_name
            .push(DnType::CommonName, "Nyx Ephemeral Broker CA");
        let ca_key = KeyPair::generate().map_err(|e| BrokerError::Tls(e.to_string()))?;
        let ca_cert = ca_params
            .self_signed(&ca_key)
            .map_err(|e| BrokerError::Tls(e.to_string()))?;

        let mut leaf_params = CertificateParams::new(vec!["localhost".to_string()])
            .map_err(|e| BrokerError::Tls(e.to_string()))?;
        leaf_params
            .subject_alt_names
            .push(SanType::IpAddress(IpAddr::V4(Ipv4Addr::LOCALHOST)));
        let leaf_key = KeyPair::generate().map_err(|e| BrokerError::Tls(e.to_string()))?;
        let leaf_cert = leaf_params
            .signed_by(&leaf_key, &ca_cert, &ca_key)
            .map_err(|e| BrokerError::Tls(e.to_string()))?;

        let ca_pem = ca_cert.pem();
        let cert_der = leaf_cert.der().clone();
        let key_der = rustls::pki_types::PrivateKeyDer::Pkcs8(leaf_key.serialize_der().into());

        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let server_cfg = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| BrokerError::Tls(e.to_string()))?
            .with_no_client_auth()
            .with_single_cert(vec![cert_der], key_der)
            .map_err(|e| BrokerError::Tls(e.to_string()))?;

        Ok(Self {
            ca_pem,
            acceptor: TlsAcceptor::from(Arc::new(server_cfg)),
        })
    }
}

struct CompiledRoute {
    spec: BrokerRoute,
    upstream: Url,
    secrets: Vec<Zeroizing<String>>,
    request_count: AtomicU64,
}

struct BrokerState {
    routes: BTreeMap<String, CompiledRoute>,
    client: reqwest::Client,
    audit: Option<AuditCallback>,
    allowed_root: Option<ProcId>,
    local_addr: SocketAddr,
}

pub struct RunningBroker {
    pub addr: SocketAddr,
    pub is_tls: bool,
    pub ca_pem: Option<String>,
    shutdown_tx: Option<oneshot::Sender<()>>,
}

impl RunningBroker {
    pub fn base_url(&self) -> String {
        let scheme = if self.is_tls { "https" } else { "http" };
        format!("{scheme}://127.0.0.1:{}", self.addr.port())
    }

    pub fn shutdown(mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            tx.send(()).ok();
        }
    }
}

impl Drop for RunningBroker {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            tx.send(()).ok();
        }
    }
}

/// Start a zero-trust loopback broker. When `allowed_root` is `Some(proc_id)`, every TCP
/// connection is verified on Linux to belong to `proc_id` or a descendant before reading its request (H10).
pub async fn start_broker(
    routes: Vec<BrokerRoute>,
    enable_tls: bool,
    allowed_root: Option<ProcId>,
    audit: Option<AuditCallback>,
) -> Result<RunningBroker> {
    let mut compiled = BTreeMap::new();
    for r in routes {
        let upstream = Url::parse(&r.upstream_base)
            .map_err(|e| BrokerError::InvalidConfig(format!("bad upstream url: {e}")))?;
        let is_loopback = matches!(upstream.host_str(), Some("127.0.0.1" | "localhost" | "::1"));
        if upstream.scheme() != "https" && !(upstream.scheme() == "http" && is_loopback) {
            return Err(BrokerError::InvalidConfig(
                "upstream must be https (http only allowed for loopback)".into(),
            ));
        }
        let secrets = match &r.auth {
            RouteAuth::Bearer { secret, .. } => vec![Zeroizing::new(secret.clone())],
            RouteAuth::Header { secret, .. } => vec![Zeroizing::new(secret.clone())],
            RouteAuth::AwsSigV4 {
                access_key,
                secret_key,
                session_token,
                ..
            } => {
                let mut v = vec![
                    Zeroizing::new(access_key.clone()),
                    Zeroizing::new(secret_key.clone()),
                ];
                if let Some(t) = session_token {
                    v.push(Zeroizing::new(t.clone()));
                }
                v
            }
        };
        compiled.insert(
            r.alias.clone(),
            CompiledRoute {
                spec: r,
                upstream,
                secrets,
                request_count: AtomicU64::new(0),
            },
        );
    }

    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|e| BrokerError::Http(e.to_string()))?;

    let tls = if enable_tls {
        Some(EphemeralTls::generate()?)
    } else {
        None
    };
    let ca_pem = tls.as_ref().map(|t| t.ca_pem.clone());
    let tls_acceptor = tls.map(|t| t.acceptor);

    let listener = TcpListener::bind(("127.0.0.1", 0)).await?;
    let addr = listener.local_addr()?;

    let state = Arc::new(BrokerState {
        routes: compiled,
        client,
        audit,
        allowed_root,
        local_addr: addr,
    });

    let (tx, mut rx) = oneshot::channel::<()>();

    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut rx => break,
                accepted = listener.accept() => {
                    let Ok((stream, peer_addr)) = accepted else { continue };
                    let st = state.clone();
                    let acceptor = tls_acceptor.clone();
                    tokio::spawn(async move {
                        // H10: Verify loopback peer socket belongs to the authorized process tree
                        // inside spawn_blocking, and drop rejected TCP streams BEFORE TLS handshake!
                        let peer_ok = match st.allowed_root {
                            Some(root) => {
                                let local = st.local_addr;
                                tokio::task::spawn_blocking(move || {
                                    verify_loopback_peer_in_tree(peer_addr, local, root)
                                })
                                .await
                                .unwrap_or(false)
                            }
                            None => true,
                        };
                        if !peer_ok {
                            return;
                        }
                        let svc = service_fn(move |req| {
                            let st = st.clone();
                            async move {
                                Ok::<_, std::convert::Infallible>(handle_request(st, req).await)
                            }
                        });
                        if let Some(acc) = acceptor {
                            if let Ok(tls_stream) = acc.accept(stream).await {
                                drop(
                                    hyper::server::conn::http1::Builder::new()
                                        .serve_connection(TokioIo::new(tls_stream), svc)
                                        .await,
                                );
                            }
                        } else {
                            drop(
                                hyper::server::conn::http1::Builder::new()
                                    .serve_connection(TokioIo::new(stream), svc)
                                    .await,
                            );
                        }
                    });
                }
            }
        }
    });

    Ok(RunningBroker {
        addr,
        is_tls: enable_tls,
        ca_pem,
        shutdown_tx: Some(tx),
    })
}

async fn handle_request(state: Arc<BrokerState>, req: Request<Incoming>) -> Response<Full<Bytes>> {
    let started = Instant::now();
    let method = req.method().as_str().to_string();
    let full_path = req.uri().path().to_string();
    let query = req.uri().query().map(str::to_string);

    let trimmed = full_path.trim_start_matches('/');
    let (alias, rest) = match trimmed.split_once('/') {
        Some((a, r)) => (a.to_string(), format!("/{r}")),
        None => (trimmed.to_string(), "/".to_string()),
    };

    let Some(route) = state.routes.get(&alias) else {
        return text_response(StatusCode::NOT_FOUND, "unknown broker route");
    };

    // Duplicate sensitive header check
    for h in ["authorization", "host", "content-length", "transfer-encoding"] {
        if req.headers().get_all(h).iter().count() > 1 {
            emit_audit(&state, &alias, &method, &rest, 400, started, 0, "duplicate-header");
            return text_response(StatusCode::BAD_REQUEST, "duplicate sensitive header");
        }
    }

    let req_headers = req.headers().clone();

    // H10: Authenticate placeholder BEFORE decrementing quota or touching policy!
    if let Err(msg) = verify_placeholder(&route.spec.auth, &req_headers) {
        emit_audit(&state, &alias, &method, &rest, 403, started, 0, "bad-placeholder");
        return text_response(StatusCode::FORBIDDEN, &msg);
    }

    // Quota check (after placeholder auth!)
    if let Some(max_req) = route.spec.policy.max_requests {
        let prev = route.request_count.fetch_add(1, Ordering::Relaxed);
        if prev >= max_req {
            emit_audit(&state, &alias, &method, &rest, 429, started, 0, "quota-exceeded");
            return text_response(StatusCode::TOO_MANY_REQUESTS, "route quota exceeded");
        }
    }

    // Policy head check (canonical path, method, prefix/glob, GET ?query=)
    if let Err(e) = route
        .spec
        .policy
        .check_request_head(&method, &rest, query.as_deref())
    {
        emit_audit(&state, &alias, &method, &rest, 403, started, 0, "policy-deny");
        return text_response(StatusCode::FORBIDDEN, &e.to_string());
    }

    // Reject aws-chunked / streaming payloads across ALL header occurrences on SigV4 routes.
    if matches!(route.spec.auth, RouteAuth::AwsSigV4 { .. }) {
        for sha_v in req_headers.get_all("x-amz-content-sha256") {
            let Ok(sha) = sha_v.to_str() else {
                emit_audit(&state, &alias, &method, &rest, 400, started, 0, "streaming-sigv4-denied");
                return text_response(StatusCode::BAD_REQUEST, "invalid x-amz-content-sha256 header");
            };
            if sha.to_ascii_uppercase().starts_with("STREAMING-") {
                emit_audit(&state, &alias, &method, &rest, 400, started, 0, "streaming-sigv4-denied");
                return text_response(StatusCode::BAD_REQUEST, "streaming aws-chunked payloads not permitted");
            }
        }
        for ce_v in req_headers.get_all("content-encoding") {
            let Ok(ce) = ce_v.to_str() else {
                emit_audit(&state, &alias, &method, &rest, 400, started, 0, "streaming-sigv4-denied");
                return text_response(StatusCode::BAD_REQUEST, "invalid content-encoding header");
            };
            if ce.to_ascii_lowercase().contains("aws-chunked") {
                emit_audit(&state, &alias, &method, &rest, 400, started, 0, "streaming-sigv4-denied");
                return text_response(StatusCode::BAD_REQUEST, "aws-chunked encoding not permitted");
            }
        }
    }

    // Bounded body read (`Limited`) to prevent memory exhaustion DoS!
    let limited = Limited::new(req.into_body(), route.spec.policy.max_body_bytes);
    let body_bytes = match limited.collect().await {
        Ok(b) => b.to_bytes(),
        Err(_) => {
            emit_audit(&state, &alias, &method, &rest, 413, started, 0, "body-too-large");
            return text_response(StatusCode::PAYLOAD_TOO_LARGE, "request body exceeds limit");
        }
    };

    if let Err(e) = route.spec.policy.check_semantic_body(&method, &body_bytes) {
        emit_audit(&state, &alias, &method, &rest, 403, started, 0, "semantic-deny");
        return text_response(StatusCode::FORBIDDEN, &e.to_string());
    }

    let mut target_url = route.upstream.clone();
    let base_p = target_url.path().trim_end_matches('/');
    let joined = format!("{base_p}{rest}");
    target_url.set_path(&joined);
    target_url.set_query(query.as_deref());

    let req_method = match reqwest::Method::from_bytes(method.as_bytes()) {
        Ok(m) => m,
        Err(_) => return text_response(StatusCode::BAD_REQUEST, "invalid method"),
    };

    let mut out_req = state.client.request(req_method, target_url.clone());

    // Strip hop-by-hop, auth, and HTTP method-override headers!
    let mut extra_amz_headers: BTreeMap<String, String> = BTreeMap::new();
    for (k, v) in &req_headers {
        let lower = k.as_str().to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "host"
                | "connection"
                | "keep-alive"
                | "transfer-encoding"
                | "upgrade"
                | "proxy-connection"
                | "accept-encoding"
                | "authorization"
                | "x-amz-date"
                | "x-amz-security-token"
                | "x-amz-content-sha256"
                | "x-http-method-override"
                | "x-method-override"
                | "x-http-method"
        ) {
            continue;
        }
        if let RouteAuth::Header { ref header_name, .. } = route.spec.auth
            && lower == header_name.to_ascii_lowercase() {
                continue;
            }
        if lower.starts_with("x-amz-") {
            let Ok(s) = v.to_str() else {
                emit_audit(&state, &alias, &method, &rest, 400, started, 0, "invalid-amz-header");
                return text_response(StatusCode::BAD_REQUEST, "non-UTF-8 x-amz header rejected");
            };
            if extra_amz_headers.insert(lower, s.trim().to_string()).is_some() {
                emit_audit(&state, &alias, &method, &rest, 400, started, 0, "duplicate-amz-header");
                return text_response(StatusCode::BAD_REQUEST, "duplicate x-amz header rejected");
            }
        }
        out_req = out_req.header(k.as_str(), v.as_bytes());
    }
    out_req = out_req.header("accept-encoding", "identity");

    match &route.spec.auth {
        RouteAuth::Bearer { secret, .. } => {
            out_req = out_req.header("authorization", format!("Bearer {secret}"));
        }
        RouteAuth::Header {
            header_name, secret, ..
        } => {
            out_req = out_req.header(header_name.as_str(), secret.as_str());
        }
        RouteAuth::AwsSigV4 {
            region,
            service,
            access_key,
            secret_key,
            session_token,
            ..
        } => {
            let signed = sign_aws_sigv4(
                &method,
                &target_url,
                &body_bytes,
                &extra_amz_headers,
                region,
                service,
                access_key,
                secret_key,
                session_token.as_deref(),
            );
            for (hk, hv) in signed {
                out_req = out_req.header(hk, hv);
            }
        }
    }

    let mut upstream_resp = match out_req.body(body_bytes.to_vec()).send().await {
        Ok(r) => r,
        Err(_) => {
            emit_audit(&state, &alias, &method, &rest, 502, started, 0, "upstream-error");
            return text_response(StatusCode::BAD_GATEWAY, "upstream connection error");
        }
    };

    let status = upstream_resp.status();
    if status.is_redirection() && status != StatusCode::NOT_MODIFIED {
        emit_audit(&state, &alias, &method, &rest, 502, started, 0, "redirect-blocked");
        return text_response(StatusCode::BAD_GATEWAY, "upstream redirect blocked by broker");
    }

    let up_headers = upstream_resp.headers().clone();
    // Fail CLOSED if upstream sent compressed response despite `Accept-Encoding: identity`
    // so compressed secrets can never bypass `redact_bytes`!
    for ce in up_headers.get_all("content-encoding") {
        let ok = ce
            .to_str()
            .is_ok_and(|s| s.trim().is_empty() || s.trim().eq_ignore_ascii_case("identity"));
        if !ok {
            emit_audit(&state, &alias, &method, &rest, 502, started, 0, "compressed-response-blocked");
            return text_response(
                StatusCode::BAD_GATEWAY,
                "compressed upstream response blocked (cannot inspect for secret redaction)",
            );
        }
    }

    // Stream upstream response with strict 32 MiB byte cap (even for chunked responses!).
    const MAX_UPSTREAM_RESP: usize = 32 * 1024 * 1024;
    if up_headers
        .get("content-length")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse::<usize>().ok())
        .is_some_and(|cl| cl > MAX_UPSTREAM_RESP)
    {
        return text_response(StatusCode::BAD_GATEWAY, "upstream response exceeds 32 MiB broker cap");
    }

    let mut up_body = Vec::new();
    loop {
        match upstream_resp.chunk().await {
            Ok(Some(chunk)) => {
                if up_body.len().saturating_add(chunk.len()) > MAX_UPSTREAM_RESP {
                    return text_response(
                        StatusCode::BAD_GATEWAY,
                        "upstream response exceeds 32 MiB broker cap",
                    );
                }
                up_body.extend_from_slice(&chunk);
            }
            Ok(None) => break,
            Err(_) => return text_response(StatusCode::BAD_GATEWAY, "failed reading upstream body"),
        }
    }

    let (clean_body, mut redactions) = redact_bytes(&up_body, &route.secrets, true);
    let mut builder = Response::builder().status(status.as_u16());
    for (k, v) in &up_headers {
        let lower = k.as_str().to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "transfer-encoding" | "connection" | "content-length"
        ) {
            continue;
        }
        let (clean_val, n) = redact_bytes(v.as_bytes(), &route.secrets, true);
        redactions += n;
        if let (Ok(hn), Ok(hv)) = (
            HeaderName::from_bytes(k.as_str().as_bytes()),
            HeaderValue::from_bytes(&clean_val),
        ) {
            builder = builder.header(hn, hv);
        }
    }
    builder = builder.header("content-length", clean_body.len().to_string());

    emit_audit(
        &state,
        &alias,
        &method,
        &rest,
        status.as_u16(),
        started,
        redactions,
        "ok",
    );

    builder
        .body(Full::new(Bytes::from(clean_body)))
        .unwrap_or_else(|_| text_response(StatusCode::INTERNAL_SERVER_ERROR, "response build error"))
}

fn verify_placeholder(auth: &RouteAuth, headers: &http::HeaderMap) -> std::result::Result<(), String> {
    match auth {
        RouteAuth::Bearer { placeholder, .. } => {
            let val = headers
                .get("authorization")
                .and_then(|v| v.to_str().ok())
                .ok_or_else(|| "missing Authorization header".to_string())?;
            let token = val
                .strip_prefix("Bearer ")
                .ok_or_else(|| "expected Bearer token".to_string())?;
            if ct_eq(token.as_bytes(), placeholder.as_bytes()) {
                Ok(())
            } else {
                Err("invalid broker placeholder token".into())
            }
        }
        RouteAuth::Header {
            header_name,
            placeholder,
            ..
        } => {
            let val = headers
                .get(header_name.as_str())
                .and_then(|v| v.to_str().ok())
                .ok_or_else(|| format!("missing {header_name} header"))?;
            if ct_eq(val.as_bytes(), placeholder.as_bytes()) {
                Ok(())
            } else {
                Err("invalid broker placeholder header".into())
            }
        }
        RouteAuth::AwsSigV4 {
            placeholder_access_key,
            ..
        } => {
            let val = headers
                .get("authorization")
                .and_then(|v| v.to_str().ok())
                .ok_or_else(|| "missing AWS SigV4 Authorization header".to_string())?;
            let after_cred = val
                .split_once("Credential=")
                .map(|(_, rest)| rest)
                .ok_or_else(|| "missing SigV4 Credential= field".to_string())?;
            let provided_key = after_cred
                .split('/')
                .next()
                .ok_or_else(|| "malformed SigV4 Credential= field".to_string())?;
            if ct_eq(provided_key.as_bytes(), placeholder_access_key.as_bytes()) {
                Ok(())
            } else {
                Err("invalid AWS placeholder credential".into())
            }
        }
    }
}

/// Spec-compliant AWS SigV4 signing: sorts canonical query params and signs ALL `x-amz-*` headers.
#[allow(clippy::too_many_arguments)]
fn sign_aws_sigv4(
    method: &str,
    url: &Url,
    body: &[u8],
    extra_amz_headers: &BTreeMap<String, String>,
    region: &str,
    service: &str,
    access_key: &str,
    secret_key: &str,
    session_token: Option<&str>,
) -> Vec<(String, String)> {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let (date_stamp, amz_date) = format_amz_utc(now);
    let payload_hash = hex::encode(Sha256::digest(body));
    let host = match url.port() {
        Some(p) => format!("{}:{p}", url.host_str().unwrap_or("")),
        None => url.host_str().unwrap_or("").to_string(),
    };

    let mut hdrs: BTreeMap<String, String> = extra_amz_headers.clone();
    hdrs.insert("host".into(), host);
    hdrs.insert("x-amz-content-sha256".into(), payload_hash.clone());
    hdrs.insert("x-amz-date".into(), amz_date.clone());
    if let Some(tok) = session_token {
        hdrs.insert("x-amz-security-token".into(), tok.to_string());
    }

    let mut canonical_headers = String::new();
    let mut signed_names = Vec::with_capacity(hdrs.len());
    for (k, v) in &hdrs {
        canonical_headers.push_str(k);
        canonical_headers.push(':');
        canonical_headers.push_str(v);
        canonical_headers.push('\n');
        signed_names.push(k.as_str());
    }
    let signed_headers = signed_names.join(";");

    // Canonical query string: URI-encoded and sorted by (key, value)
    let mut q_pairs: Vec<(String, String)> = url
        .query_pairs()
        .map(|(k, v)| (aws_uri_encode(&k), aws_uri_encode(&v)))
        .collect();
    q_pairs.sort();
    let canonical_query = q_pairs
        .into_iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("&");

    let canonical_request = format!(
        "{method}\n{}\n{canonical_query}\n{canonical_headers}\n{signed_headers}\n{payload_hash}",
        url.path()
    );
    let req_hash = hex::encode(Sha256::digest(canonical_request.as_bytes()));
    let scope = format!("{date_stamp}/{region}/{service}/aws4_request");
    let string_to_sign = format!("AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{req_hash}");

    let k_date = hmac_sha256(format!("AWS4{secret_key}").as_bytes(), date_stamp.as_bytes());
    let k_region = hmac_sha256(&k_date, region.as_bytes());
    let k_service = hmac_sha256(&k_region, service.as_bytes());
    let k_signing = hmac_sha256(&k_service, b"aws4_request");
    let signature = hex::encode(hmac_sha256(&k_signing, string_to_sign.as_bytes()));

    let auth = format!(
        "AWS4-HMAC-SHA256 Credential={access_key}/{scope}, SignedHeaders={signed_headers}, Signature={signature}"
    );
    let mut out = vec![
        ("authorization".into(), auth),
        ("x-amz-date".into(), amz_date),
        ("x-amz-content-sha256".into(), payload_hash),
    ];
    if let Some(tok) = session_token {
        out.push(("x-amz-security-token".into(), tok.to_string()));
    }
    out
}

fn aws_uri_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for &b in s.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut m = Hmac::<Sha256>::new_from_slice(key).expect("hmac");
    m.update(data);
    let mut out = [0u8; 32];
    out.copy_from_slice(&m.finalize().into_bytes());
    out
}

fn format_amz_utc(unix_secs: u64) -> (String, String) {
    let secs_of_day = unix_secs % 86_400;
    let days = (unix_secs / 86_400) as i64;
    let h = secs_of_day / 3600;
    let m = (secs_of_day % 3600) / 60;
    let s = secs_of_day % 60;

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let mo = if mp < 10 { mp + 3 } else { mp - 9 };
    let yr = y + i64::from(mo <= 2);

    let date_stamp = format!("{yr:04}{mo:02}{d:02}");
    let amz_date = format!("{date_stamp}T{h:02}{m:02}{s:02}Z");
    (date_stamp, amz_date)
}

#[allow(clippy::too_many_arguments)]
fn emit_audit(
    state: &BrokerState,
    alias: &str,
    method: &str,
    path: &str,
    status: u16,
    started: Instant,
    redacted_count: usize,
    outcome: &str,
) {
    if let Some(ref cb) = state.audit {
        cb(BrokerAuditEvent {
            route_alias: alias.to_string(),
            method: method.to_string(),
            path: path.to_string(),
            status,
            latency_ms: started.elapsed().as_millis() as u64,
            redacted_count,
            outcome: outcome.to_string(),
        });
    }
}

fn text_response(status: StatusCode, msg: &str) -> Response<Full<Bytes>> {
    Response::builder()
        .status(status)
        .header("content-type", "text/plain; charset=utf-8")
        .body(Full::new(Bytes::from(msg.to_string())))
        .expect("static response")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proc_guard::current_proc_id;
    use std::sync::Mutex;

    #[tokio::test]
    async fn broker_swaps_secret_enforces_graphql_and_process_tree_and_redacts() {
        let up_listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let up_addr = up_listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((s, _)) = up_listener.accept().await else { break };
                tokio::spawn(async move {
                    let svc = service_fn(|req: Request<Incoming>| async move {
                        let auth = req
                            .headers()
                            .get("authorization")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("")
                            .to_string();
                        let override_hdr = req.headers().get("x-http-method-override").is_some();
                        let body = format!("echoed_auth={auth} override={override_hdr}");
                        Ok::<_, std::convert::Infallible>(
                            Response::builder()
                                .status(200)
                                .body(Full::new(Bytes::from(body)))
                                .unwrap(),
                        )
                    });
                    drop(
                        hyper::server::conn::http1::Builder::new()
                            .serve_connection(TokioIo::new(s), svc)
                            .await,
                    );
                });
            }
        });

        let ph = generate_placeholder();
        let real_secret = "sk_live_REAL_TOP_SECRET_998877";
        let events: Arc<Mutex<Vec<BrokerAuditEvent>>> = Arc::new(Mutex::new(Vec::new()));
        let ev_cb = events.clone();

        let route = BrokerRoute {
            alias: "gql".into(),
            upstream_base: format!("http://127.0.0.1:{}", up_addr.port()),
            auth: RouteAuth::Bearer {
                placeholder: ph.clone(),
                secret: real_secret.into(),
            },
            policy: RoutePolicy {
                allowed_methods: vec!["POST".into()],
                allowed_prefixes: vec!["/graphql".into()],
                graphql_read_only: true,
                max_requests: Some(2),
                ..Default::default()
            },
        };

        // Ensure Debug never prints secret!
        assert!(!format!("{route:?}").contains(real_secret));

        let broker = start_broker(
            vec![route],
            true,
            current_proc_id(), // H10: verifies loopback client socket belongs to our process tree!
            Some(Arc::new(move |e| ev_cb.lock().unwrap().push(e))),
        )
        .await
        .unwrap();

        let ca_cert =
            reqwest::Certificate::from_pem(broker.ca_pem.as_ref().unwrap().as_bytes()).unwrap();
        let client = reqwest::Client::builder()
            .add_root_certificate(ca_cert)
            .build()
            .unwrap();

        // Unauthenticated requests MUST NOT consume quota (H10)!
        for _ in 0..3 {
            let bad = client
                .post(format!("{}/gql/graphql", broker.base_url()))
                .header("authorization", "Bearer wrong")
                .body(r#"{"query":"query { viewer { login } }"}"#)
                .send()
                .await
                .unwrap();
            assert_eq!(bad.status(), 403);
        }

        // Valid query succeeds, X-HTTP-Method-Override stripped, reflected secret redacted!
        let ok_res = client
            .post(format!("{}/gql/graphql", broker.base_url()))
            .header("authorization", format!("Bearer {ph}"))
            .header("x-http-method-override", "DELETE")
            .body(r#"{"query":"query { viewer { login } }"}"#)
            .send()
            .await
            .unwrap();
        assert_eq!(ok_res.status(), 200);
        let text = ok_res.text().await.unwrap();
        assert!(!text.contains(real_secret));
        assert!(text.contains("override=false"));

        // H7 PoC: string containing `#` followed by mutation MUST be blocked!
        let smuggle = client
            .post(format!("{}/gql/graphql", broker.base_url()))
            .header("authorization", format!("Bearer {ph}"))
            .body(r##"{"query":"query A { f(x:\"#\") } mutation B { deleteRepo }"}"##)
            .send()
            .await
            .unwrap();
        assert_eq!(smuggle.status(), 403);

        broker.shutdown();
    }
}
