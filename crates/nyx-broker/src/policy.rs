#![forbid(unsafe_code)]

//! Canonical path validator, GraphQL/JSON-RPC semantic policy engine, and secret redactor.

use crate::{BrokerError, Result};
use data_encoding::{BASE64, BASE64_NOPAD, BASE64URL_NOPAD};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RoutePolicy {
    pub allowed_methods: Vec<String>,
    pub allowed_prefixes: Vec<String>,
    pub allowed_globs: Vec<String>,
    pub max_body_bytes: usize,
    /// When true, GraphQL requests containing `mutation` or `subscription` are blocked.
    pub graphql_read_only: bool,
    /// Optional explicit allowlist of GraphQL `operationName`s.
    pub graphql_operations: Vec<String>,
    /// Optional explicit allowlist of JSON-RPC `method` names.
    pub jsonrpc_methods: Vec<String>,
    /// Optional max number of requests permitted over this broker's lifetime.
    pub max_requests: Option<u64>,
}

impl Default for RoutePolicy {
    fn default() -> Self {
        Self {
            allowed_methods: vec![
                "GET".into(),
                "HEAD".into(),
                "POST".into(),
                "PUT".into(),
                "PATCH".into(),
                "DELETE".into(),
                "OPTIONS".into(),
            ],
            allowed_prefixes: Vec::new(),
            allowed_globs: Vec::new(),
            max_body_bytes: 10 * 1024 * 1024,
            graphql_read_only: false,
            graphql_operations: Vec::new(),
            jsonrpc_methods: Vec::new(),
            max_requests: None,
        }
    }
}

impl RoutePolicy {
    /// Validate canonical path hygiene, method, prefix/glob allowlists, and body size.
    pub fn check_request_head(&self, method: &str, path: &str, query: Option<&str>) -> Result<()> {
        validate_canonical_path(path)?;
        if let Some(q) = query {
            if q.bytes().any(|b| b < 0x20 || b == 0x7f) {
                return Err(BrokerError::PolicyDenied("control char in query".into()));
            }
        }
        if !self
            .allowed_methods
            .iter()
            .any(|m| m.eq_ignore_ascii_case(method))
        {
            return Err(BrokerError::PolicyDenied(format!(
                "method {method} not allowed by route policy"
            )));
        }
        if !self.allowed_prefixes.is_empty() || !self.allowed_globs.is_empty() {
            let prefix_ok = self
                .allowed_prefixes
                .iter()
                .any(|p| path_matches_prefix(path, p));
            let glob_ok = self.allowed_globs.iter().any(|g| path_matches_glob(path, g));
            if !prefix_ok && !glob_ok {
                return Err(BrokerError::PolicyDenied(format!(
                    "path '{path}' outside allowed route scope"
                )));
            }
        }
        Ok(())
    }

    /// Inspect JSON request bodies for GraphQL or JSON-RPC semantic constraints.
    pub fn check_semantic_body(&self, body: &[u8]) -> Result<()> {
        if body.len() > self.max_body_bytes {
            return Err(BrokerError::PolicyDenied("request body exceeds max_body_bytes".into()));
        }
        if !self.graphql_read_only
            && self.graphql_operations.is_empty()
            && self.jsonrpc_methods.is_empty()
        {
            return Ok(());
        }

        let val: serde_json::Value = serde_json::from_slice(body)
            .map_err(|_| BrokerError::PolicyDenied("semantic policy requires valid JSON body".into()))?;

        // JSON-RPC check (supports single object or batch array)
        if !self.jsonrpc_methods.is_empty() {
            let objs: Vec<&serde_json::Value> = if let Some(arr) = val.as_array() {
                arr.iter().collect()
            } else {
                vec![&val]
            };
            for obj in objs {
                let method = obj
                    .get("method")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| BrokerError::PolicyDenied("missing JSON-RPC method".into()))?;
                if !self.jsonrpc_methods.iter().any(|m| m == method) {
                    return Err(BrokerError::PolicyDenied(format!(
                        "JSON-RPC method '{method}' denied by policy"
                    )));
                }
            }
        }

        // GraphQL check
        if self.graphql_read_only || !self.graphql_operations.is_empty() {
            let query = val
                .get("query")
                .and_then(|v| v.as_str())
                .ok_or_else(|| BrokerError::PolicyDenied("missing GraphQL query".into()))?;
            let trimmed = strip_graphql_comments(query);
            if self.graphql_read_only {
                let lower = trimmed.to_ascii_lowercase();
                for forbidden in ["mutation", "subscription"] {
                    if contains_graphql_keyword(&lower, forbidden) {
                        return Err(BrokerError::PolicyDenied(format!(
                            "GraphQL {forbidden} blocked by read-only policy"
                        )));
                    }
                }
            }
            if !self.graphql_operations.is_empty() {
                let op_name = val
                    .get("operationName")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| {
                        BrokerError::PolicyDenied("GraphQL operationName required by allowlist".into())
                    })?;
                if !self.graphql_operations.iter().any(|o| o == op_name) {
                    return Err(BrokerError::PolicyDenied(format!(
                        "GraphQL operation '{op_name}' denied by policy"
                    )));
                }
            }
        }

        Ok(())
    }
}

/// Reject non-canonical paths (`//`, `.`, `..`, `%2e`, `%2f`, `%5c`, `%3b`, `%00`, `\`, `;`, controls).
pub fn validate_canonical_path(path: &str) -> Result<()> {
    if !path.starts_with('/') {
        return Err(BrokerError::PolicyDenied("path must start with '/'".into()));
    }
    if path.contains("//") || path.contains('\\') || path.contains(';') {
        return Err(BrokerError::PolicyDenied("non-canonical path separators".into()));
    }
    if path.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(BrokerError::PolicyDenied("control byte in path".into()));
    }
    let lower = path.to_ascii_lowercase();
    for bad in ["%2e", "%2f", "%5c", "%3b", "%00"] {
        if lower.contains(bad) {
            return Err(BrokerError::PolicyDenied(format!(
                "encoded traversal/control token '{bad}' denied"
            )));
        }
    }
    for seg in path.split('/').skip(1) {
        if seg == "." || seg == ".." {
            return Err(BrokerError::PolicyDenied("dot segment in path".into()));
        }
    }
    Ok(())
}

/// Segment-boundary prefix match (`/chat` matches `/chat` and `/chat/completions`, not `/chatbot`).
pub fn path_matches_prefix(path: &str, prefix: &str) -> bool {
    let p = prefix.trim_end_matches('/');
    if p.is_empty() {
        return path.starts_with('/');
    }
    path == p || path.strip_prefix(p).is_some_and(|rest| rest.starts_with('/'))
}

/// Segment glob matching (`*` matches one segment, `**` matches zero or more segments).
pub fn path_matches_glob(path: &str, pattern: &str) -> bool {
    let p_segs: Vec<&str> = path.trim_start_matches('/').split('/').collect();
    let g_segs: Vec<&str> = pattern.trim_start_matches('/').split('/').collect();
    glob_match_segs(&p_segs, &g_segs)
}

fn glob_match_segs(path: &[&str], pat: &[&str]) -> bool {
    match (path.first(), pat.first()) {
        (None, None) => true,
        (_, Some(&"**")) => {
            glob_match_segs(path, &pat[1..])
                || (!path.is_empty() && glob_match_segs(&path[1..], pat))
        }
        (Some(seg), Some(p)) => {
            (*p == "*" || p == seg) && glob_match_segs(&path[1..], &pat[1..])
        }
        _ => false,
    }
}

fn strip_graphql_comments(q: &str) -> String {
    let mut out = String::with_capacity(q.len());
    for line in q.lines() {
        if let Some(idx) = line.find('#') {
            out.push_str(&line[..idx]);
        } else {
            out.push_str(line);
        }
        out.push(' ');
    }
    out
}

fn contains_graphql_keyword(lower: &str, kw: &str) -> bool {
    let bytes = lower.as_bytes();
    let kb = kw.as_bytes();
    let mut i = 0;
    while i + kb.len() <= bytes.len() {
        if &bytes[i..i + kb.len()] == kb {
            let before_ok = i == 0 || !bytes[i - 1].is_ascii_alphanumeric() && bytes[i - 1] != b'_';
            let after_ok = i + kb.len() == bytes.len()
                || !bytes[i + kb.len()].is_ascii_alphanumeric() && bytes[i + kb.len()] != b'_';
            if before_ok && after_ok {
                return true;
            }
        }
        i += 1;
    }
    false
}

/// Redact secrets (raw, URL-encoded, standard/URL-safe base64) from bytes.
/// When `preserve_len` is true (HTTP responses), replaces with `*` of identical byte length so
/// `Content-Length` stays exact. Returns `(redacted_bytes, redaction_count)`.
pub fn redact_bytes(
    input: &[u8],
    secrets: &[Zeroizing<String>],
    preserve_len: bool,
) -> (Vec<u8>, usize) {
    let mut patterns: Vec<Vec<u8>> = Vec::new();
    for s in secrets {
        if s.len() < 3 {
            continue;
        }
        patterns.push(s.as_bytes().to_vec());
        let pct = percent_encode_bytes(s.as_bytes());
        if pct.as_bytes() != s.as_bytes() {
            patterns.push(pct.into_bytes());
        }
        patterns.push(BASE64.encode(s.as_bytes()).into_bytes());
        patterns.push(BASE64_NOPAD.encode(s.as_bytes()).into_bytes());
        patterns.push(BASE64URL_NOPAD.encode(s.as_bytes()).into_bytes());
    }
    // Longest patterns first so full secrets match before substrings.
    patterns.sort_by_key(|p| std::cmp::Reverse(p.len()));
    patterns.dedup();

    let mut buf = input.to_vec();
    let mut count = 0usize;
    let marker = b"<redacted by nyx>";

    for pat in &patterns {
        if pat.is_empty() || buf.len() < pat.len() {
            continue;
        }
        if preserve_len {
            let mut i = 0;
            while i + pat.len() <= buf.len() {
                if &buf[i..i + pat.len()] == pat.as_slice() {
                    for b in &mut buf[i..i + pat.len()] {
                        *b = b'*';
                    }
                    count += 1;
                    i += pat.len();
                } else {
                    i += 1;
                }
            }
        } else {
            let mut out = Vec::with_capacity(buf.len());
            let mut i = 0;
            while i < buf.len() {
                if i + pat.len() <= buf.len() && &buf[i..i + pat.len()] == pat.as_slice() {
                    out.extend_from_slice(marker);
                    count += 1;
                    i += pat.len();
                } else {
                    out.push(buf[i]);
                    i += 1;
                }
            }
            buf = out;
        }
    }

    (buf, count)
}

fn percent_encode_bytes(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len());
    for &b in bytes {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}
