#![forbid(unsafe_code)]

use crate::http_remote::{
    DEFAULT_CONNECT_TIMEOUT, DEFAULT_REQUEST_TIMEOUT, DEFAULT_RETRY_DELAYS, HttpObjectStore,
    HttpRemoteConfig, MAX_LIST_PAGE_BYTES, MAX_LIST_PAGES, MAX_OBJECT_BYTES, exec_future,
    guarded_client, jittered_delay, parse_retry_after, read_bounded_body,
};
use crate::{NetError, Result};
use nyx_sigv4::{Credentials, SignRequest, sign_request, uri_encode};
use nyx_sync::SyncError;
pub use nyx_sync::remote::{BlindObjectStore, is_valid_list_prefix, is_valid_object_key};
use std::collections::HashSet;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use url::Url;
use zeroize::Zeroizing;

pub const S3_LIST_PAGE_KEYS: usize = 1000;

#[derive(Clone)]
pub struct S3RemoteConfig {
    pub endpoint: String,
    pub bucket: String,
    pub region: String,
    pub prefix: String,
    pub virtual_hosted: bool,
    pub credentials: Credentials,
    pub allow_http_loopback: bool,
    pub allow_private: bool,
    pub tls_pin_sha256: Option<[u8; 32]>,
    pub connect_timeout: Duration,
    pub request_timeout: Duration,
    pub retry_delays: [Duration; 3],
}

impl std::fmt::Debug for S3RemoteConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("S3RemoteConfig")
            .field("endpoint", &self.endpoint)
            .field("bucket", &self.bucket)
            .field("region", &self.region)
            .field("prefix", &self.prefix)
            .field("virtual_hosted", &self.virtual_hosted)
            .field("credentials", &self.credentials)
            .field("allow_private", &self.allow_private)
            .finish()
    }
}

impl S3RemoteConfig {
    pub fn new(
        endpoint: impl Into<String>,
        bucket: impl Into<String>,
        region: impl Into<String>,
        credentials: Credentials,
    ) -> Self {
        Self {
            endpoint: endpoint.into(),
            bucket: bucket.into(),
            region: region.into(),
            prefix: String::new(),
            virtual_hosted: false,
            credentials,
            allow_http_loopback: false,
            allow_private: false,
            tls_pin_sha256: None,
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            request_timeout: DEFAULT_REQUEST_TIMEOUT,
            retry_delays: DEFAULT_RETRY_DELAYS,
        }
    }
}

pub fn is_valid_bucket(b: &str, virtual_hosted: bool) -> bool {
    let bytes = b.as_bytes();
    (3..=63).contains(&b.len())
        && bytes.iter().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-' || *c == b'.')
        && bytes[0].is_ascii_alphanumeric()
        && bytes[b.len() - 1].is_ascii_alphanumeric()
        && !b.contains("..")
        && !(virtual_hosted && b.contains('.'))
        && b.parse::<std::net::Ipv4Addr>().is_err()
}

pub fn is_valid_region(r: &str) -> bool {
    !r.is_empty() && r.len() <= 32 && r.bytes().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
}

pub fn is_valid_prefix(p: &str) -> bool {
    p.is_empty()
        || (p.len() <= 256
            && p.ends_with('/')
            && !p.starts_with('/')
            && p.split('/').all(|seg| seg != "." && seg != "..")
            && !p.contains("//")
            && p.bytes().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_' | b'.' | b'/')))
}

pub fn is_valid_access_key_id(k: &str) -> bool {
    !k.is_empty() && k.len() <= 128 && k.bytes().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_' | b'.'))
}

pub struct S3ObjectStore {
    client: reqwest::Client,
    scheme: String,
    host_header: String,
    authority: String,
    base_path: String,
    prefix: String,
    region: String,
    credentials: Credentials,
    retry_delays: [Duration; 3],
    quarantined_list_keys: AtomicUsize,
}

impl std::fmt::Debug for S3ObjectStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("S3ObjectStore")
            .field("authority", &self.authority)
            .field("base_path", &self.base_path)
            .field("prefix", &self.prefix)
            .field("region", &self.region)
            .field("credentials", &self.credentials)
            .finish()
    }
}

fn s3_err(msg: String) -> SyncError {
    SyncError::Io(std::io::Error::other(msg))
}

impl S3ObjectStore {
    pub fn new(config: S3RemoteConfig) -> Result<Self> {
        exec_future(Self::connect(config))
    }

    pub async fn connect(config: S3RemoteConfig) -> Result<Self> {
        if !is_valid_bucket(&config.bucket, config.virtual_hosted) {
            return Err(NetError::InvalidUrl("invalid S3 bucket name".into()));
        }
        if !is_valid_region(&config.region) {
            return Err(NetError::InvalidUrl("invalid S3 region".into()));
        }
        if !is_valid_prefix(&config.prefix) {
            return Err(NetError::InvalidUrl(
                "invalid S3 key prefix (use letters, digits, '-', '_', '.', and a trailing '/')".into(),
            ));
        }
        if !is_valid_access_key_id(&config.credentials.access_key_id) || config.credentials.secret_access_key.is_empty() {
            return Err(NetError::InvalidUrl("missing or malformed S3 credentials".into()));
        }
        let endpoint = Url::parse(config.endpoint.trim())
            .map_err(|e| NetError::InvalidUrl(format!("invalid S3 endpoint: {e}")))?;
        if !matches!(endpoint.path(), "" | "/") {
            return Err(NetError::InvalidUrl("S3 endpoint must not contain a path".into()));
        }
        let host = endpoint
            .host_str()
            .ok_or_else(|| NetError::InvalidUrl("S3 endpoint is missing a host".into()))?
            .to_string();
        let port_suffix = endpoint.port().map(|p| format!(":{p}")).unwrap_or_default();
        let (base, base_path) = if config.virtual_hosted {
            if endpoint.host().is_some_and(|h| !matches!(h, url::Host::Domain(_))) {
                return Err(NetError::InvalidUrl(
                    "virtual-hosted addressing needs a DNS endpoint".into(),
                ));
            }
            (
                format!("{}://{}.{host}{port_suffix}/", endpoint.scheme(), config.bucket),
                String::new(),
            )
        } else {
            (
                format!("{}://{host}{port_suffix}/", endpoint.scheme()),
                format!("/{}", config.bucket),
            )
        };
        let (client, url) = guarded_client(
            &base,
            config.allow_http_loopback,
            config.allow_private,
            config.tls_pin_sha256,
            config.connect_timeout,
            config.request_timeout,
        )
        .await?;
        let host_only = url
            .host_str()
            .ok_or_else(|| NetError::InvalidUrl("S3 endpoint is missing a host".into()))?;
        let host_header = format!("{host_only}{}", url.port().map(|p| format!(":{p}")).unwrap_or_default());
        Ok(Self {
            client,
            scheme: url.scheme().to_string(),
            authority: host_header.clone(),
            host_header,
            base_path,
            prefix: config.prefix,
            region: config.region,
            credentials: config.credentials,
            retry_delays: config.retry_delays,
            quarantined_list_keys: AtomicUsize::new(0),
        })
    }

    fn object_path(&self, key: &str) -> nyx_sync::Result<String> {
        if !is_valid_object_key(key) {
            return Err(SyncError::Rejected(format!("invalid remote object key: {key}")));
        }
        Ok(format!("{}/{}", self.base_path, uri_encode(&format!("{}{key}", self.prefix), false)))
    }

    fn list_path(&self) -> String {
        if self.base_path.is_empty() {
            "/".to_string()
        } else {
            self.base_path.clone()
        }
    }

    async fn send(
        &self,
        method: reqwest::Method,
        path: &str,
        query: &[(String, String)],
        extra_headers: &[(String, String)],
        body: &[u8],
    ) -> nyx_sync::Result<(usize, reqwest::Response)> {
        let qs = nyx_sigv4::canonical_query(query);
        let url = if qs.is_empty() {
            format!("{}://{}{path}", self.scheme, self.authority)
        } else {
            format!("{}://{}{path}?{qs}", self.scheme, self.authority)
        };
        for attempt in 0..=self.retry_delays.len() {
            let now = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
            let headers = sign_request(
                &self.credentials,
                &self.region,
                "s3",
                now,
                &SignRequest {
                    method: method.as_str(),
                    host: &self.host_header,
                    path,
                    query,
                    extra_headers,
                    payload: body,
                },
            );
            let mut req = self.client.request(method.clone(), &url);
            for (k, v) in &headers {
                req = req.header(k.as_str(), v.as_str());
            }
            if !body.is_empty() || method == reqwest::Method::PUT {
                req = req.body(body.to_vec());
            }
            match req.send().await {
                Ok(resp) => {
                    let status = resp.status();
                    if status.is_redirection() {
                        return Err(SyncError::Rejected(
                            "S3 redirects are refused (check region, endpoint and addressing style)".into(),
                        ));
                    }
                    if matches!(status.as_u16(), 429 | 500 | 502 | 503 | 504) && attempt < self.retry_delays.len() {
                        let delay = parse_retry_after(&resp).unwrap_or_else(|| jittered_delay(self.retry_delays[attempt]));
                        tokio::time::sleep(delay).await;
                        continue;
                    }
                    return Ok((attempt, resp));
                }
                Err(err) => {
                    if (err.is_connect() || err.is_timeout()) && attempt < self.retry_delays.len() {
                        tokio::time::sleep(jittered_delay(self.retry_delays[attempt])).await;
                        continue;
                    }
                    return Err(s3_err(format!("S3 request failed: {err}")));
                }
            }
        }
        Err(s3_err("S3 request exhausted retries".into()))
    }

    fn status_error(op: &str, key: &str, code: u16) -> SyncError {
        let hint = match code {
            403 => " (check credentials, clock and bucket policy)",
            501 => " (the endpoint does not support conditional writes)",
            _ => "",
        };
        s3_err(format!("S3 {op} {key} returned HTTP {code}{hint}"))
    }

    async fn get_async(&self, key: &str) -> nyx_sync::Result<Option<Vec<u8>>> {
        let path = self.object_path(key)?;
        let (_a, resp) = self.send(reqwest::Method::GET, &path, &[], &[], &[]).await?;
        match resp.status().as_u16() {
            200 => Ok(Some(read_bounded_body(resp, MAX_OBJECT_BYTES).await?)),
            404 => Ok(None),
            code => Err(Self::status_error("GET", key, code)),
        }
    }

    async fn put_if_absent_async(&self, key: &str, data: &[u8]) -> nyx_sync::Result<bool> {
        if data.len() > MAX_OBJECT_BYTES {
            return Err(SyncError::Rejected("object payload exceeds 16 MiB limit".into()));
        }
        let path = self.object_path(key)?;
        let cond = [("if-none-match".to_string(), "*".to_string())];
        let (attempt, resp) = self.send(reqwest::Method::PUT, &path, &[], &cond, data).await?;
        match resp.status().as_u16() {
            200 | 201 => Ok(true),
            412 => {
                if attempt > 0
                    && let Some(existing) = self.get_async(key).await?
                    && existing.as_slice() == data
                {
                    return Ok(true);
                }
                Ok(false)
            }
            409 => match self.get_async(key).await? {
                Some(_) => Ok(false),
                None => Err(s3_err(format!("S3 PUT {key} conflicted with a concurrent write; retry"))),
            },
            code => Err(Self::status_error("PUT", key, code)),
        }
    }

    async fn put_overwrite_async(&self, key: &str, data: &[u8]) -> nyx_sync::Result<()> {
        if data.len() > MAX_OBJECT_BYTES {
            return Err(SyncError::Rejected("object payload exceeds 16 MiB limit".into()));
        }
        let path = self.object_path(key)?;
        let (_a, resp) = self.send(reqwest::Method::PUT, &path, &[], &[], data).await?;
        match resp.status().as_u16() {
            200 | 201 | 204 => Ok(()),
            code => Err(Self::status_error("PUT", key, code)),
        }
    }

    async fn delete_async(&self, key: &str) -> nyx_sync::Result<()> {
        let path = self.object_path(key)?;
        let (_a, resp) = self.send(reqwest::Method::DELETE, &path, &[], &[], &[]).await?;
        match resp.status().as_u16() {
            200 | 204 | 404 => Ok(()),
            code => Err(Self::status_error("DELETE", key, code)),
        }
    }

    async fn list_async(&self, prefix: &str) -> nyx_sync::Result<Vec<String>> {
        if !is_valid_list_prefix(prefix) {
            return Err(SyncError::Rejected(format!("invalid remote list prefix: {prefix}")));
        }
        let full_prefix = format!("{}{prefix}", self.prefix);
        let path = self.list_path();
        let mut out = Vec::new();
        let mut token: Option<String> = None;
        let mut seen: HashSet<String> = HashSet::new();
        for _page in 0..MAX_LIST_PAGES {
            let mut query = vec![
                ("list-type".to_string(), "2".to_string()),
                ("max-keys".to_string(), S3_LIST_PAGE_KEYS.to_string()),
                ("prefix".to_string(), full_prefix.clone()),
            ];
            if let Some(t) = &token {
                query.push(("continuation-token".to_string(), t.clone()));
            }
            let (_a, resp) = self.send(reqwest::Method::GET, &path, &query, &[], &[]).await?;
            let code = resp.status().as_u16();
            if code != 200 {
                return Err(Self::status_error("LIST", prefix, code));
            }
            let raw = read_bounded_body(resp, MAX_LIST_PAGE_BYTES).await?;
            let page = parse_list_page(&raw)?;
            if page.keys.len() > S3_LIST_PAGE_KEYS {
                return Err(SyncError::Rejected("S3 list page exceeded 1,000 keys".into()));
            }
            for k in page.keys {
                match k.strip_prefix(&self.prefix) {
                    Some(rel) if rel.starts_with(prefix) && is_valid_object_key(rel) => out.push(rel.to_string()),
                    _ => {
                        self.quarantined_list_keys.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }
            match page.next_token {
                Some(t) if page.truncated && !t.is_empty() => {
                    if t.len() > 1024 || !seen.insert(t.clone()) {
                        return Err(SyncError::Rejected("S3 list pagination token loop or oversize".into()));
                    }
                    token = Some(t);
                }
                _ if page.truncated => {
                    return Err(SyncError::Rejected("S3 list truncated without a continuation token".into()));
                }
                _ => return Ok(out),
            }
        }
        Err(SyncError::Rejected("S3 list exceeded 1,000 pages cap".into()))
    }
}

pub(crate) struct ListPage {
    pub keys: Vec<String>,
    pub truncated: bool,
    pub next_token: Option<String>,
}

pub(crate) fn parse_list_page(raw: &[u8]) -> nyx_sync::Result<ListPage> {
    let text = std::str::from_utf8(raw).map_err(|_| SyncError::Codec("S3 list response is not UTF-8".into()))?;
    let doc = roxmltree::Document::parse(text).map_err(|e| SyncError::Codec(format!("invalid S3 list XML: {e}")))?;
    let root = doc.root_element();
    if !root.has_tag_name("ListBucketResult") {
        return Err(SyncError::Codec("unexpected S3 list XML root".into()));
    }
    let mut keys = Vec::new();
    let mut truncated = false;
    let mut next_token = None;
    for c in root.children().filter(|n| n.is_element()) {
        match c.tag_name().name() {
            "Contents" => {
                if let Some(k) = c.children().find(|n| n.has_tag_name("Key")).and_then(|n| n.text()) {
                    keys.push(k.to_string());
                }
                if keys.len() > S3_LIST_PAGE_KEYS {
                    break;
                }
            }
            "IsTruncated" => truncated = c.text().is_some_and(|t| t.trim() == "true"),
            "NextContinuationToken" => next_token = c.text().map(str::to_string),
            _ => {}
        }
    }
    Ok(ListPage {
        keys,
        truncated,
        next_token,
    })
}

impl BlindObjectStore for S3ObjectStore {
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

#[derive(Debug, Clone)]
pub enum RemoteSpec {
    Http(HttpRemoteConfig),
    S3(Box<S3RemoteConfig>),
}

#[derive(Debug)]
pub enum AnyObjectStore {
    Http(HttpObjectStore),
    S3(Box<S3ObjectStore>),
}

impl AnyObjectStore {
    pub async fn connect(spec: RemoteSpec) -> Result<Self> {
        Ok(match spec {
            RemoteSpec::Http(c) => Self::Http(HttpObjectStore::connect(c).await?),
            RemoteSpec::S3(c) => Self::S3(Box::new(S3ObjectStore::connect(*c).await?)),
        })
    }

    pub fn new(spec: RemoteSpec) -> Result<Self> {
        exec_future(Self::connect(spec))
    }
}

impl BlindObjectStore for AnyObjectStore {
    fn put_if_absent(&mut self, key: &str, data: &[u8]) -> nyx_sync::Result<bool> {
        match self {
            Self::Http(s) => s.put_if_absent(key, data),
            Self::S3(s) => s.put_if_absent(key, data),
        }
    }
    fn put_overwrite(&mut self, key: &str, data: &[u8]) -> nyx_sync::Result<()> {
        match self {
            Self::Http(s) => s.put_overwrite(key, data),
            Self::S3(s) => s.put_overwrite(key, data),
        }
    }
    fn get(&self, key: &str) -> nyx_sync::Result<Option<Vec<u8>>> {
        match self {
            Self::Http(s) => s.get(key),
            Self::S3(s) => s.get(key),
        }
    }
    fn list(&self, prefix: &str) -> nyx_sync::Result<Vec<String>> {
        match self {
            Self::Http(s) => s.list(prefix),
            Self::S3(s) => s.list(prefix),
        }
    }
    fn delete(&mut self, key: &str) -> nyx_sync::Result<()> {
        match self {
            Self::Http(s) => s.delete(key),
            Self::S3(s) => s.delete(key),
        }
    }
    fn take_quarantined_list_keys(&mut self) -> usize {
        match self {
            Self::Http(s) => s.take_quarantined_list_keys(),
            Self::S3(s) => s.take_quarantined_list_keys(),
        }
    }
}

pub fn credentials(access_key_id: &str, secret: &str, session_token: Option<&str>) -> Credentials {
    Credentials {
        access_key_id: access_key_id.to_string(),
        secret_access_key: Zeroizing::new(secret.to_string()),
        session_token: session_token.filter(|t| !t.is_empty()).map(|t| Zeroizing::new(t.to_string())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::s3_mock::MockS3;

    const VID: &str = "0123456789abcdef0123456789abcdef";

    fn creds() -> Credentials {
        credentials("AKIATESTKEY0001", "test-secret-access-key", None)
    }

    fn key(kind: &str, n: u8) -> String {
        let h = format!("{n:02x}").repeat(32);
        match kind {
            "m" => format!("{VID}/m/{h}.nyx"),
            _ => format!("{VID}/h/{h}.head"),
        }
    }

    fn cfg(mock: &MockS3, prefix: &str) -> S3RemoteConfig {
        let mut c = S3RemoteConfig::new(mock.endpoint(), "nyx-bucket", "us-east-1", creds());
        c.prefix = prefix.to_string();
        c.allow_http_loopback = true;
        c.retry_delays = [Duration::from_millis(5); 3];
        c
    }

    #[test]
    fn validation_rules() {
        assert!(is_valid_bucket("my-bucket.v2", false));
        assert!(!is_valid_bucket("my-bucket.v2", true));
        assert!(!is_valid_bucket("UPPER", false));
        assert!(!is_valid_bucket("ab", false));
        assert!(!is_valid_bucket("-ab", false));
        assert!(!is_valid_bucket("192.168.1.1", false));
        assert!(is_valid_region("auto") && is_valid_region("eu-central-1"));
        assert!(!is_valid_region("us east") && !is_valid_region(""));
        assert!(is_valid_prefix("") && is_valid_prefix("nyx/") && is_valid_prefix("a/b-c_d.e/"));
        for bad in ["nyx", "/nyx/", "a//b/", "../x/", "a/../", "sp ace/", "q?/"] {
            assert!(!is_valid_prefix(bad), "{bad}");
        }
        assert!(!format!("{:?}", creds()).contains("test-secret"));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn crud_conditional_put_and_paginated_list() {
        let mock = MockS3::start("nyx-bucket", "us-east-1", creds()).await.unwrap();
        mock.state.lock().unwrap().page_size = 2;
        let store = S3ObjectStore::connect(cfg(&mock, "vaults/")).await.unwrap();
        let k1 = key("m", 1);
        assert!(store.put_if_absent_async(&k1, b"one").await.unwrap());
        assert!(!store.put_if_absent_async(&k1, b"other").await.unwrap());
        assert_eq!(store.get_async(&k1).await.unwrap().as_deref(), Some(&b"one"[..]));
        assert!(mock.state.lock().unwrap().objects.contains_key(&format!("vaults/{k1}")));
        store.put_overwrite_async(&key("h", 9), b"head-1").await.unwrap();
        store.put_overwrite_async(&key("h", 9), b"head-2").await.unwrap();
        assert_eq!(store.get_async(&key("h", 9)).await.unwrap().as_deref(), Some(&b"head-2"[..]));
        for n in 2..=6 {
            assert!(store.put_if_absent_async(&key("m", n), b"x").await.unwrap());
        }
        {
            let mut st = mock.state.lock().unwrap();
            st.objects.insert(format!("vaults/{VID}/m/not-a-valid-key"), b"z".to_vec());
            st.objects.insert(format!("other/{}", key("m", 7)), b"z".to_vec());
        }
        let listed = store.list_async(&format!("{VID}/m/")).await.unwrap();
        assert_eq!(listed.len(), 6);
        assert!(listed.iter().all(|k| is_valid_object_key(k) && !k.starts_with("vaults/")));
        assert!(mock.state.lock().unwrap().list_calls >= 4, "pagination must be followed");
        let mut s2 = store;
        assert_eq!(s2.take_quarantined_list_keys(), 1);
        s2.delete_async(&k1).await.unwrap();
        assert!(s2.get_async(&k1).await.unwrap().is_none());
        s2.delete_async(&k1).await.unwrap();
        let st = mock.state.lock().unwrap();
        assert_eq!(st.auth_failures, 0);
        assert!(st.conditional_puts >= 7);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn retries_bad_credentials_and_redirects() {
        let mock = MockS3::start("nyx-bucket", "us-east-1", creds()).await.unwrap();
        let store = S3ObjectStore::connect(cfg(&mock, "")).await.unwrap();
        mock.state.lock().unwrap().fail_next = vec![503, 500];
        assert!(store.put_if_absent_async(&key("m", 1), b"v").await.unwrap());

        mock.state.lock().unwrap().fail_next = vec![503];
        assert!(store.put_if_absent_async(&key("m", 2), b"w").await.unwrap());

        mock.state.lock().unwrap().fail_next = vec![301];
        let e = store.get_async(&key("m", 1)).await.unwrap_err();
        assert!(e.to_string().contains("redirect"), "{e}");

        let mut wrong = cfg(&mock, "");
        wrong.credentials = credentials("AKIATESTKEY0001", "not-the-secret", None);
        let bad = S3ObjectStore::connect(wrong).await.unwrap();
        let e = bad.get_async(&key("m", 1)).await.unwrap_err();
        assert!(e.to_string().contains("403"), "{e}");
        assert!(!e.to_string().contains("not-the-secret"));
        assert_eq!(mock.state.lock().unwrap().auth_failures, 1);

        let e = store.get_async("../../etc/passwd").await.unwrap_err();
        assert!(matches!(e, SyncError::Rejected(_)));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn connect_refuses_unsafe_configuration() {
        let mut c = S3RemoteConfig::new("http://127.0.0.1:9", "nyx-bucket", "us-east-1", creds());
        assert!(S3ObjectStore::connect(c.clone()).await.is_err(), "plain http needs the loopback flag");
        c.allow_http_loopback = true;
        c.endpoint = "http://127.0.0.1:9/some/path".into();
        assert!(S3ObjectStore::connect(c.clone()).await.is_err());
        c.endpoint = "https://10.0.0.5".into();
        assert!(S3ObjectStore::connect(c.clone()).await.is_err(), "private targets need allow_private");
        c.endpoint = "https://169.254.169.254".into();
        c.allow_private = true;
        assert!(S3ObjectStore::connect(c.clone()).await.is_err(), "link-local metadata endpoints stay blocked");
        let mut v = S3RemoteConfig::new("https://127.0.0.1", "nyx-bucket", "us-east-1", creds());
        v.virtual_hosted = true;
        assert!(S3ObjectStore::connect(v).await.is_err());
        let mut bad = S3RemoteConfig::new("https://s3.example.com", "nyx-bucket", "us-east-1", creds());
        bad.credentials = credentials("", "x", None);
        assert!(S3ObjectStore::connect(bad).await.is_err());
    }

    #[test]
    fn list_xml_parsing() {
        let xml = br#"<?xml version="1.0"?><ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><IsTruncated>true</IsTruncated><NextContinuationToken>abc&amp;</NextContinuationToken><Contents><Key>a/b</Key></Contents><Contents><Key>c</Key></Contents></ListBucketResult>"#;
        let p = parse_list_page(xml).unwrap();
        assert_eq!(p.keys, vec!["a/b", "c"]);
        assert!(p.truncated);
        assert_eq!(p.next_token.as_deref(), Some("abc&"));
        assert!(parse_list_page(b"<Error/>").is_err());
        assert!(parse_list_page(b"<!DOCTYPE x [<!ENTITY a \"b\">]><ListBucketResult/>").is_err());
    }
}
