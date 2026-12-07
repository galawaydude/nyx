#![forbid(unsafe_code)]

//! Canonical path validator, spec-compliant GraphQL lexer/parser & JSON-RPC semantic policy (H7),
//! and streaming secret redactor.

use crate::{BrokerError, Result};
use data_encoding::{BASE64, BASE64_NOPAD, BASE64URL_NOPAD};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RoutePolicy {
    pub allowed_methods: Vec<String>,
    pub allowed_prefixes: Vec<String>,
    pub allowed_globs: Vec<String>,
    pub max_body_bytes: usize,
    /// When true, GraphQL documents MUST contain exactly one `query` operation (rejects mutations,
    /// subscriptions, and multi-operation smuggling).
    pub graphql_read_only: bool,
    /// Optional explicit allowlist of GraphQL `operationName`s.
    pub graphql_operations: Vec<String>,
    /// Optional explicit allowlist of exact GraphQL query document SHA-256 hex hashes.
    #[serde(default)]
    pub graphql_hashes: Vec<String>,
    /// Optional explicit allowlist of JSON-RPC `method` names.
    pub jsonrpc_methods: Vec<String>,
    /// Optional max number of authenticated requests permitted over this broker's lifetime.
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
            graphql_hashes: Vec::new(),
            jsonrpc_methods: Vec::new(),
            max_requests: None,
        }
    }
}

impl RoutePolicy {
    pub fn has_graphql_policy(&self) -> bool {
        self.graphql_read_only
            || !self.graphql_operations.is_empty()
            || !self.graphql_hashes.is_empty()
    }

    pub fn check_request_head(&self, method: &str, path: &str, query: Option<&str>) -> Result<()> {
        validate_canonical_path(path)?;
        if let Some(q) = query {
            if q.bytes().any(|b| b < 0x20 || b == 0x7f) {
                return Err(BrokerError::PolicyDenied("control char in query".into()));
            }
        }
        // H7: Inspect URL `?query=` on GET/GraphQL endpoints and reject APQ/persisted-query bypasses!
        if self.has_graphql_policy() && method.eq_ignore_ascii_case("GET") {
            let mut query_docs: Vec<String> = Vec::new();
            let mut op_name: Option<String> = None;
            if let Some(q) = query {
                for (k, v) in url::form_urlencoded::parse(q.as_bytes()) {
                    if k == "query" {
                        query_docs.push(v.into_owned());
                    } else if k == "operationName" {
                        op_name = Some(v.into_owned());
                    } else if matches!(k.as_ref(), "extensions" | "id" | "documentId") {
                        return Err(BrokerError::PolicyDenied(format!(
                            "GraphQL persisted/extension param '{k}' denied by policy"
                        )));
                    }
                }
            }
            if query_docs.len() != 1 {
                return Err(BrokerError::PolicyDenied(
                    "GraphQL GET request requires exactly one ?query= parameter".into(),
                ));
            }
            self.validate_graphql_document(&query_docs[0], op_name.as_deref())?;
        } else if self.has_graphql_policy() {
            if let Some(q) = query {
                for (k, v) in url::form_urlencoded::parse(q.as_bytes()) {
                    if k == "query" {
                        self.validate_graphql_document(&v, None)?;
                    } else if matches!(k.as_ref(), "extensions" | "id" | "documentId") {
                        return Err(BrokerError::PolicyDenied(format!(
                            "GraphQL persisted/extension param '{k}' denied by policy"
                        )));
                    }
                }
            }
        }
        if !self.jsonrpc_methods.is_empty() && method.eq_ignore_ascii_case("GET") {
            return Err(BrokerError::PolicyDenied(
                "JSON-RPC over GET denied when jsonrpc_methods policy is active".into(),
            ));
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

    pub fn check_semantic_body(&self, method: &str, body: &[u8]) -> Result<()> {
        if body.len() > self.max_body_bytes {
            return Err(BrokerError::PolicyDenied(
                "request body exceeds max_body_bytes".into(),
            ));
        }
        if !self.has_graphql_policy() && self.jsonrpc_methods.is_empty() {
            return Ok(());
        }
        if body.is_empty() && method.eq_ignore_ascii_case("GET") {
            return Ok(());
        }

        let val = parse_json_no_duplicate_keys(body)?;

        if !self.jsonrpc_methods.is_empty() {
            let objs: Vec<&serde_json::Value> = if let Some(arr) = val.as_array() {
                arr.iter().collect()
            } else {
                vec![&val]
            };
            for obj in objs {
                let m = obj
                    .get("method")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| BrokerError::PolicyDenied("missing JSON-RPC method".into()))?;
                if !self.jsonrpc_methods.iter().any(|allowed| allowed == m) {
                    return Err(BrokerError::PolicyDenied(format!(
                        "JSON-RPC method '{m}' denied by policy"
                    )));
                }
            }
        }

        if self.has_graphql_policy() {
            // Reject batched GraphQL arrays when semantic policy is active unless every item is checked
            let items: Vec<&serde_json::Value> = if let Some(arr) = val.as_array() {
                if arr.is_empty() {
                    return Err(BrokerError::PolicyDenied("empty GraphQL batch".into()));
                }
                arr.iter().collect()
            } else {
                vec![&val]
            };
        for item in items {
                if item.get("extensions").is_some() || item.get("id").is_some() || item.get("documentId").is_some() {
                    return Err(BrokerError::PolicyDenied(
                        "GraphQL persisted/extension fields denied by policy".into(),
                    ));
                }
                let query = item
                    .get("query")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| BrokerError::PolicyDenied("missing GraphQL query".into()))?;
                let req_op_name = item.get("operationName").and_then(|v| v.as_str());
                self.validate_graphql_document(query, req_op_name)?;
            }
        }

        Ok(())
    }

    /// Spec-compliant GraphQL document inspection (H7):
    /// - Properly tokenizes strings (`"..."`), block strings (`"""..."""`), `#` comments ending at `\n` or `\r`
    /// - Extracts every top-level operation definition `(kind, optional_name)`
    /// - When `graphql_read_only`: requires EXACTLY 1 operation and its kind MUST be `query`
    /// - When `graphql_operations` is set: verifies EVERY operation's parsed name is in the allowlist
    ///   (and matches `operationName` if provided)
    /// - When `graphql_hashes` is set: verifies SHA-256 of the exact document matches an allowlisted hash
    pub fn validate_graphql_document(
        &self,
        doc: &str,
        requested_op_name: Option<&str>,
    ) -> Result<()> {
        if !self.graphql_hashes.is_empty() {
            let digest = hex::encode(Sha256::digest(doc.as_bytes()));
            if !self
                .graphql_hashes
                .iter()
                .any(|h| h.eq_ignore_ascii_case(&digest))
            {
                return Err(BrokerError::PolicyDenied(format!(
                    "GraphQL document hash {digest} not allowlisted"
                )));
            }
        }

        let ops = parse_graphql_top_level_ops(doc)?;
        if ops.is_empty() {
            return Err(BrokerError::PolicyDenied(
                "GraphQL document contains no executable operation".into(),
            ));
        }

        if self.graphql_read_only {
            if ops.len() != 1 {
                return Err(BrokerError::PolicyDenied(
                    "GraphQL read-only policy requires exactly one operation per document".into(),
                ));
            }
            if ops[0].0 != GqlOpKind::Query {
                return Err(BrokerError::PolicyDenied(format!(
                    "GraphQL {:?} blocked by read-only policy",
                    ops[0].0
                )));
            }
        }

        if !self.graphql_operations.is_empty() {
            for (_, name_opt) in &ops {
                let Some(name) = name_opt else {
                    return Err(BrokerError::PolicyDenied(
                        "anonymous GraphQL operation denied when operation allowlist is active"
                            .into(),
                    ));
                };
                if !self.graphql_operations.iter().any(|a| a == name) {
                    return Err(BrokerError::PolicyDenied(format!(
                        "GraphQL operation '{name}' denied by policy"
                    )));
                }
            }
            if let Some(req_name) = requested_op_name {
                if !self.graphql_operations.iter().any(|a| a == req_name) {
                    return Err(BrokerError::PolicyDenied(format!(
                        "GraphQL operationName '{req_name}' denied by policy"
                    )));
                }
            }
        }

        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GqlOpKind {
    Query,
    Mutation,
    Subscription,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum GqlToken {
    Name(String),
    LBrace,
    RBrace,
    LParen,
    RParen,
    Other,
}

/// Spec-compliant GraphQL tokenizer handling `"..."`, `"""..."""`, `#` comments (terminated by `\n` or `\r`),
/// and ignoring insignificant whitespace/commas.
fn tokenize_graphql(src: &str) -> Result<Vec<GqlToken>> {
    let bytes = src.as_bytes();
    let n = bytes.len();
    let mut i = 0;
    let mut tokens = Vec::new();

    while i < n {
        let b = bytes[i];
        // Whitespace, BOM, or comma (insignificant in GraphQL)
        if matches!(b, b' ' | b'\t' | b'\n' | b'\r' | b',') {
            i += 1;
            continue;
        }
        if b == 0xEF && i + 2 < n && bytes[i + 1] == 0xBB && bytes[i + 2] == 0xBF {
            i += 3;
            continue;
        }
        // Comment: `#` until `\n` or `\r` (GraphQL spec §2.1.4!)
        if b == b'#' {
            i += 1;
            while i < n && bytes[i] != b'\n' && bytes[i] != b'\r' {
                i += 1;
            }
            continue;
        }
        // Block string `"""..."""`
        if b == b'"' && i + 2 < n && bytes[i + 1] == b'"' && bytes[i + 2] == b'"' {
            i += 3;
            let mut closed = false;
            while i < n {
                if bytes[i] == b'\\'
                    && i + 3 < n
                    && bytes[i + 1] == b'"'
                    && bytes[i + 2] == b'"'
                    && bytes[i + 3] == b'"'
                {
                    i += 4;
                    continue;
                }
                if bytes[i] == b'"' && i + 2 < n && bytes[i + 1] == b'"' && bytes[i + 2] == b'"' {
                    i += 3;
                    closed = true;
                    break;
                }
                i += 1;
            }
            if !closed {
                return Err(BrokerError::PolicyDenied("unterminated GraphQL block string".into()));
            }
            tokens.push(GqlToken::Other);
            continue;
        }
        // Single-line string `"..."`
        if b == b'"' {
            i += 1;
            let mut closed = false;
            while i < n {
                match bytes[i] {
                    b'\\' => {
                        i += 2;
                    }
                    b'"' => {
                        i += 1;
                        closed = true;
                        break;
                    }
                    b'\n' | b'\r' => {
                        return Err(BrokerError::PolicyDenied("unescaped newline in GraphQL string".into()));
                    }
                    _ => i += 1,
                }
            }
            if !closed {
                return Err(BrokerError::PolicyDenied("unterminated GraphQL string".into()));
            }
            tokens.push(GqlToken::Other);
            continue;
        }
        match b {
            b'{' => {
                tokens.push(GqlToken::LBrace);
                i += 1;
            }
            b'}' => {
                tokens.push(GqlToken::RBrace);
                i += 1;
            }
            b'(' => {
                tokens.push(GqlToken::LParen);
                i += 1;
            }
            b')' => {
                tokens.push(GqlToken::RParen);
                i += 1;
            }
            _ if b.is_ascii_alphabetic() || b == b'_' => {
                let start = i;
                i += 1;
                while i < n && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                    i += 1;
                }
                let name = std::str::from_utf8(&bytes[start..i])
                    .map_err(|_| BrokerError::PolicyDenied("invalid UTF-8 in GraphQL name".into()))?;
                tokens.push(GqlToken::Name(name.to_string()));
            }
            _ => {
                tokens.push(GqlToken::Other);
                i += 1;
            }
        }
    }

    Ok(tokens)
}

/// Extract all top-level executable operations `(kind, optional_name)` from a GraphQL document.
fn parse_graphql_top_level_ops(doc: &str) -> Result<Vec<(GqlOpKind, Option<String>)>> {
    let tokens = tokenize_graphql(doc)?;
    let mut ops = Vec::new();
    let mut i = 0;

    while i < tokens.len() {
        match &tokens[i] {
            GqlToken::LBrace => {
                // Shorthand anonymous query `{ ... }`
                ops.push((GqlOpKind::Query, None));
                i = skip_balanced_braces(&tokens, i)?;
            }
            GqlToken::Name(kw) if kw == "query" || kw == "mutation" || kw == "subscription" => {
                let kind = match kw.as_str() {
                    "query" => GqlOpKind::Query,
                    "mutation" => GqlOpKind::Mutation,
                    _ => GqlOpKind::Subscription,
                };
                i += 1;
                let op_name = if let Some(GqlToken::Name(n)) = tokens.get(i) {
                    i += 1;
                    Some(n.clone())
                } else {
                    None
                };
                // Skip optional variable definitions `(...)` and directives `@dir(...)` until `{`
                while i < tokens.len() {
                    match tokens[i] {
                        GqlToken::LBrace => {
                            i = skip_balanced_braces(&tokens, i)?;
                            break;
                        }
                        GqlToken::LParen => {
                            i = skip_balanced_parens(&tokens, i)?;
                        }
                        _ => i += 1,
                    }
                }
                ops.push((kind, op_name));
            }
            GqlToken::Name(kw) if kw == "fragment" => {
                // Skip fragment definition until its balanced `{ ... }` ends.
                i += 1;
                while i < tokens.len() {
                    if tokens[i] == GqlToken::LBrace {
                        i = skip_balanced_braces(&tokens, i)?;
                        break;
                    }
                    i += 1;
                }
            }
            _ => {
                return Err(BrokerError::PolicyDenied(
                    "unexpected top-level token in GraphQL document".into(),
                ));
            }
        }
    }

    Ok(ops)
}

fn skip_balanced_braces(tokens: &[GqlToken], mut i: usize) -> Result<usize> {
    if tokens.get(i) != Some(&GqlToken::LBrace) {
        return Err(BrokerError::PolicyDenied("expected '{' in GraphQL".into()));
    }
    let mut depth = 0usize;
    while i < tokens.len() {
        match tokens[i] {
            GqlToken::LBrace => depth += 1,
            GqlToken::RBrace => {
                depth -= 1;
                if depth == 0 {
                    return Ok(i + 1);
                }
            }
            _ => {}
        }
        i += 1;
    }
    Err(BrokerError::PolicyDenied("unclosed '{' in GraphQL".into()))
}

fn skip_balanced_parens(tokens: &[GqlToken], mut i: usize) -> Result<usize> {
    if tokens.get(i) != Some(&GqlToken::LParen) {
        return Err(BrokerError::PolicyDenied("expected '(' in GraphQL".into()));
    }
    let mut depth = 0usize;
    while i < tokens.len() {
        match tokens[i] {
            GqlToken::LParen => depth += 1,
            GqlToken::RParen => {
                depth -= 1;
                if depth == 0 {
                    return Ok(i + 1);
                }
            }
            _ => {}
        }
        i += 1;
    }
    Err(BrokerError::PolicyDenied("unclosed '(' in GraphQL".into()))
}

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

pub fn path_matches_prefix(path: &str, prefix: &str) -> bool {
    let p = prefix.trim_end_matches('/');
    if p.is_empty() {
        return path.starts_with('/');
    }
    path == p || path.strip_prefix(p).is_some_and(|rest| rest.starts_with('/'))
}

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
        (Some(seg), Some(p)) => (*p == "*" || p == seg) && glob_match_segs(&path[1..], &pat[1..]),
        _ => false,
    }
}

/// Redact secrets (raw, URL-encoded, standard/URL-safe base64) from bytes.
pub fn redact_bytes(
    input: &[u8],
    secrets: &[Zeroizing<String>],
    preserve_len: bool,
) -> (Vec<u8>, usize) {
    let patterns = build_secret_patterns(secrets);
    redact_with_patterns(input, &patterns, preserve_len)
}

pub fn build_secret_patterns(secrets: &[Zeroizing<String>]) -> Vec<Vec<u8>> {
    let mut patterns: Vec<Vec<u8>> = Vec::new();
    for s in secrets {
        if s.len() < 3 {
            continue;
        }
        patterns.push(s.as_bytes().to_vec());
        let pct_upper = percent_encode_bytes(s.as_bytes(), true);
        if pct_upper.as_bytes() != s.as_bytes() {
            patterns.push(pct_upper.into_bytes());
        }
        let pct_lower = percent_encode_bytes(s.as_bytes(), false);
        if pct_lower.as_bytes() != s.as_bytes() {
            patterns.push(pct_lower.into_bytes());
        }
        // JSON-escaped variants (e.g. `\/`, `\"`, `\\` inside JSON error responses)
        if let Ok(json_str) = serde_json::to_string(s.as_str()) {
            let inner = json_str.trim_matches('"');
            if inner.as_bytes() != s.as_bytes() {
                patterns.push(inner.as_bytes().to_vec());
            }
            let slash_esc = inner.replace('/', "\\/");
            if slash_esc.as_bytes() != s.as_bytes() {
                patterns.push(slash_esc.into_bytes());
            }
        }
        patterns.push(BASE64.encode(s.as_bytes()).into_bytes());
        patterns.push(BASE64_NOPAD.encode(s.as_bytes()).into_bytes());
        patterns.push(BASE64URL_NOPAD.encode(s.as_bytes()).into_bytes());
        let bearer = format!("Bearer {}", s.as_str());
        patterns.push(BASE64.encode(bearer.as_bytes()).into_bytes());
        patterns.push(BASE64_NOPAD.encode(bearer.as_bytes()).into_bytes());
    }
    patterns.sort_by_key(|p| std::cmp::Reverse(p.len()));
    patterns.dedup();
    patterns
}

pub fn redact_with_patterns(
    input: &[u8],
    patterns: &[Vec<u8>],
    preserve_len: bool,
) -> (Vec<u8>, usize) {
    let mut buf = input.to_vec();
    let mut count = 0usize;
    let marker = b"<redacted by nyx>";

    for pat in patterns {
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

fn percent_encode_bytes(bytes: &[u8], uppercase: bool) -> String {
    let mut out = String::with_capacity(bytes.len());
    for &b in bytes {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else if uppercase {
            out.push_str(&format!("%{b:02X}"));
        } else {
            out.push_str(&format!("%{b:02x}"));
        }
    }
    out
}

/// Parse JSON while strictly rejecting any duplicate object key at any nesting depth
/// to prevent first-key-wins vs last-key-wins parser differentials!
fn parse_json_no_duplicate_keys(body: &[u8]) -> Result<serde_json::Value> {
    use serde::de::{self, DeserializeSeed, MapAccess, SeqAccess, Visitor};
    use std::fmt;

    struct UniqueJson;
    impl<'de> DeserializeSeed<'de> for UniqueJson {
        type Value = serde_json::Value;
        fn deserialize<D: de::Deserializer<'de>>(self, deserializer: D) -> std::result::Result<Self::Value, D::Error> {
            struct V;
            impl<'de> Visitor<'de> for V {
                type Value = serde_json::Value;
                fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                    f.write_str("a valid JSON value with unique object keys")
                }
                fn visit_bool<E>(self, v: bool) -> std::result::Result<Self::Value, E> {
                    Ok(serde_json::Value::Bool(v))
                }
                fn visit_i64<E>(self, v: i64) -> std::result::Result<Self::Value, E> {
                    Ok(serde_json::Value::Number(v.into()))
                }
                fn visit_u64<E>(self, v: u64) -> std::result::Result<Self::Value, E> {
                    Ok(serde_json::Value::Number(v.into()))
                }
                fn visit_f64<E: de::Error>(self, v: f64) -> std::result::Result<Self::Value, E> {
                    serde_json::Number::from_f64(v)
                        .map(serde_json::Value::Number)
                        .ok_or_else(|| E::custom("non-finite JSON number"))
                }
                fn visit_str<E>(self, v: &str) -> std::result::Result<Self::Value, E> {
                    Ok(serde_json::Value::String(v.to_owned()))
                }
                fn visit_string<E>(self, v: String) -> std::result::Result<Self::Value, E> {
                    Ok(serde_json::Value::String(v))
                }
                fn visit_none<E>(self) -> std::result::Result<Self::Value, E> {
                    Ok(serde_json::Value::Null)
                }
                fn visit_unit<E>(self) -> std::result::Result<Self::Value, E> {
                    Ok(serde_json::Value::Null)
                }
                fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> std::result::Result<Self::Value, A::Error> {
                    let mut out = Vec::new();
                    while let Some(el) = seq.next_element_seed(UniqueJson)? {
                        out.push(el);
                    }
                    Ok(serde_json::Value::Array(out))
                }
                fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> std::result::Result<Self::Value, A::Error> {
                    let mut out = serde_json::Map::new();
                    while let Some(k) = map.next_key::<String>()? {
                        if out.contains_key(&k) {
                            return Err(de::Error::custom(format!("duplicate JSON key '{k}'")));
                        }
                        let v = map.next_value_seed(UniqueJson)?;
                        out.insert(k, v);
                    }
                    Ok(serde_json::Value::Object(out))
                }
            }
            deserializer.deserialize_any(V)
        }
    }

    let mut de = serde_json::Deserializer::from_slice(body);
    let val = UniqueJson.deserialize(&mut de).map_err(|_| {
        BrokerError::PolicyDenied("semantic policy requires valid JSON body with unique keys".into())
    })?;
    de.end().map_err(|_| {
        BrokerError::PolicyDenied("trailing data after JSON body".into())
    })?;
    Ok(val)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn h7_graphql_bypass_pocs_are_all_blocked() {
        let p = RoutePolicy {
            graphql_read_only: true,
            ..Default::default()
        };
        // Normal query passes
        p.validate_graphql_document("query GetMe { viewer { login } }", Some("GetMe"))
            .unwrap();
        // PoC 1: `#` inside string literal followed by mutation MUST BE BLOCKED!
        assert!(
            p.validate_graphql_document(r##"query A { f(x: "#") } mutation B { deleteAll }"##, Some("A"))
                .is_err()
        );
        // PoC 2: Bare `\r` ends comment in GraphQL -> mutation after `\r` MUST BE BLOCKED!
        assert!(
            p.validate_graphql_document("# comment\rmutation B { deleteAll }", None)
                .is_err()
        );
        // PoC 3: Block string containing `#` followed by mutation MUST BE BLOCKED!
        assert!(
            p.validate_graphql_document("query A { f(x: \"\"\"#\"\"\") } mutation B { x }", None)
                .is_err()
        );
        // PoC 4: URL `?query=mutation{x}` on GET MUST BE BLOCKED!
        assert!(
            p.check_request_head("GET", "/graphql", Some("query=mutation%7Bx%7D"))
                .is_err()
        );
        // PoC 5: GraphQL GET APQ / persisted query without `?query=` MUST BE BLOCKED!
        assert!(
            p.check_request_head(
                "GET",
                "/graphql",
                Some("extensions=%7B%22persistedQuery%22%3A%7B%7D%7D")
            )
            .is_err()
        );
        // PoC 6: Duplicate JSON keys parser differential MUST BE BLOCKED!
        assert!(
            p.check_semantic_body(
                "POST",
                br#"{"query":"mutation{deleteAll}","query":"query{viewer{id}}"}"#
            )
            .is_err()
        );
    }
}
