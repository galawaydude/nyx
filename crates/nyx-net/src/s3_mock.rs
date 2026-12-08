#![forbid(unsafe_code)]

use bytes::Bytes;
use http::{Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use nyx_sigv4::{CanonicalInput, Credentials, authorization, sha256_hex};
use std::collections::BTreeMap;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use tokio::net::TcpListener;

#[derive(Default)]
pub struct MockS3State {
    pub objects: BTreeMap<String, Vec<u8>>,
    pub requests: usize,
    pub auth_failures: usize,
    pub conditional_puts: usize,
    pub fail_next: Vec<u16>,
    pub page_size: usize,
    pub list_calls: usize,
    pub no_conditional: bool,
    pub fail_with: Vec<(u16, String, Option<String>)>,
}

struct Ctx {
    bucket: String,
    region: String,
    creds: Credentials,
    state: Arc<Mutex<MockS3State>>,
}

pub struct MockS3 {
    pub addr: SocketAddr,
    pub state: Arc<Mutex<MockS3State>>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for MockS3 {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl MockS3 {
    pub async fn start(bucket: &str, region: &str, creds: Credentials) -> std::io::Result<Self> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let state = Arc::new(Mutex::new(MockS3State::default()));
        let ctx = Arc::new(Ctx {
            bucket: bucket.to_string(),
            region: region.to_string(),
            creds,
            state: Arc::clone(&state),
        });
        let task = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let ctx = Arc::clone(&ctx);
                tokio::spawn(async move {
                    let svc = service_fn(move |req| handle(req, Arc::clone(&ctx)));
                    drop(hyper::server::conn::http1::Builder::new().serve_connection(TokioIo::new(stream), svc).await);
                });
            }
        });
        Ok(Self { addr, state, task })
    }

    pub fn endpoint(&self) -> String {
        format!("http://{}", self.addr)
    }
}

fn resp(code: u16, body: impl Into<Bytes>) -> Response<Full<Bytes>> {
    let mut r = Response::new(Full::new(body.into()));
    *r.status_mut() = StatusCode::from_u16(code).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    r
}

fn pct_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%'
            && i + 3 <= b.len()
            && let Ok(v) = u8::from_str_radix(std::str::from_utf8(&b[i + 1..i + 3]).unwrap_or("zz"), 16)
        {
            out.push(v);
            i += 3;
            continue;
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn query_pairs(q: Option<&str>) -> Vec<(String, String)> {
    q.unwrap_or("")
        .split('&')
        .filter(|p| !p.is_empty())
        .map(|p| {
            let (k, v) = p.split_once('=').unwrap_or((p, ""));
            (pct_decode(k), pct_decode(v))
        })
        .collect()
}

fn verify(parts: &http::request::Parts, body: &[u8], ctx: &Ctx) -> bool {
    let h = |n: &str| parts.headers.get(n).and_then(|v| v.to_str().ok());
    let (Some(auth), Some(date), Some(payload)) = (h("authorization"), h("x-amz-date"), h("x-amz-content-sha256")) else {
        return false;
    };
    if payload != sha256_hex(body) {
        return false;
    }
    let Some(signed) = auth.split("SignedHeaders=").nth(1).and_then(|s| s.split(',').next()) else {
        return false;
    };
    let mut headers = Vec::new();
    for name in signed.split(';') {
        let Some(v) = h(name) else {
            return false;
        };
        headers.push((name.to_string(), v.to_string()));
    }
    let query = query_pairs(parts.uri.query());
    let expected = authorization(
        &ctx.creds,
        &ctx.region,
        "s3",
        date,
        &CanonicalInput {
            method: parts.method.as_str(),
            path: parts.uri.path(),
            query: &query,
            headers: &headers,
            payload_sha256: payload,
        },
    );
    expected == auth
}

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;")
}

async fn handle(req: Request<Incoming>, ctx: Arc<Ctx>) -> Result<Response<Full<Bytes>>, Infallible> {
    let (parts, body) = req.into_parts();
    let body = body.collect().await.map(|b| b.to_bytes()).unwrap_or_default();
    let mut st = ctx.state.lock().unwrap_or_else(|e| e.into_inner());
    st.requests += 1;
    if !st.fail_next.is_empty() {
        let code = st.fail_next.remove(0);
        return Ok(resp(code, ""));
    }
    if !st.fail_with.is_empty() {
        let (code, body, region) = st.fail_with.remove(0);
        let mut r = resp(code, body);
        if let Some(region) = region
            && let Ok(v) = http::HeaderValue::from_str(&region)
        {
            r.headers_mut().insert("x-amz-bucket-region", v);
        }
        return Ok(r);
    }
    if !verify(&parts, &body, &ctx) {
        st.auth_failures += 1;
        return Ok(resp(403, "<Error><Code>SignatureDoesNotMatch</Code></Error>"));
    }
    let bucket_path = format!("/{}", ctx.bucket);
    let Some(rest) = parts.uri.path().strip_prefix(&bucket_path) else {
        return Ok(resp(404, "<Error><Code>NoSuchBucket</Code></Error>"));
    };
    if rest.is_empty() || rest == "/" {
        if parts.method != http::Method::GET {
            return Ok(resp(405, ""));
        }
        let q: BTreeMap<String, String> = query_pairs(parts.uri.query()).into_iter().collect();
        if q.get("list-type").map(String::as_str) != Some("2") {
            return Ok(resp(400, ""));
        }
        st.list_calls += 1;
        let prefix = q.get("prefix").cloned().unwrap_or_default();
        let max: usize = q.get("max-keys").and_then(|m| m.parse().ok()).unwrap_or(1000);
        let page = if st.page_size > 0 { st.page_size.min(max) } else { max };
        let after = q.get("continuation-token").map(|t| pct_decode(t));
        let mut keys: Vec<&String> = st
            .objects
            .keys()
            .filter(|k| k.starts_with(&prefix))
            .filter(|k| after.as_ref().is_none_or(|a| k.as_str() > a.as_str()))
            .collect();
        let truncated = keys.len() > page;
        keys.truncate(page);
        let mut xml = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<ListBucketResult xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\"><Name>{}</Name><Prefix>{}</Prefix><KeyCount>{}</KeyCount><MaxKeys>{max}</MaxKeys><IsTruncated>{truncated}</IsTruncated>",
            ctx.bucket,
            xml_escape(&prefix),
            keys.len()
        );
        if truncated && let Some(last) = keys.last() {
            xml.push_str(&format!("<NextContinuationToken>{}</NextContinuationToken>", xml_escape(last)));
        }
        for k in keys {
            xml.push_str(&format!("<Contents><Key>{}</Key><Size>1</Size></Contents>", xml_escape(k)));
        }
        xml.push_str("</ListBucketResult>");
        return Ok(resp(200, xml));
    }
    let key = pct_decode(&rest[1..]);
    Ok(match parts.method {
        http::Method::PUT => {
            let conditional = parts.headers.get("if-none-match").and_then(|v| v.to_str().ok()) == Some("*");
            if conditional && st.no_conditional {
                return Ok(resp(501, "<Error><Code>NotImplemented</Code><Message>A header you provided implies functionality that is not implemented</Message></Error>"));
            }
            if conditional {
                st.conditional_puts += 1;
                if st.objects.contains_key(&key) {
                    return Ok(resp(412, "<Error><Code>PreconditionFailed</Code></Error>"));
                }
            }
            st.objects.insert(key, body.to_vec());
            resp(200, "")
        }
        http::Method::GET => match st.objects.get(&key) {
            Some(v) => resp(200, v.clone()),
            None => resp(404, "<Error><Code>NoSuchKey</Code></Error>"),
        },
        http::Method::DELETE => {
            st.objects.remove(&key);
            resp(204, "")
        }
        _ => resp(405, ""),
    })
}
