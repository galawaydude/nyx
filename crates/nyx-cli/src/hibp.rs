#![forbid(unsafe_code)]

//! Opt-in Have I Been Pwned (HIBP) k-anonymity password breach check (§2.6).
//!
//! Privacy & SSRF invariants:
//! - Runs ONLY when the user explicitly passes `nyx health --hibp` (never automatic)
//! - Sends ONLY 5-character uppercase SHA-1 prefixes (deduped & shuffled)
//! - Sends `Add-Padding: true` and `User-Agent: nyx`, zero cookies/Referer
//! - Reuses `nyx_net::http_remote::fetch_hibp_range` (redirects off, no_proxy, SSRF policy, 1 MiB cap)
//! - Results live strictly in memory (never written to disk)

use anyhow::Result;
use nyx_core::item::{FieldType, ItemId, ItemView};
use nyx_net::http_remote::fetch_hibp_range;
use rand_core::{OsRng, RngCore};
use sha1::{Digest, Sha1};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use tokio::sync::Semaphore;

const MAX_HIBP_CONCURRENCY: usize = 4;

fn is_password_field(name: &str, field_type: FieldType) -> bool {
    field_type == FieldType::Secret && name.to_ascii_lowercase().starts_with("password")
}

/// Parse an HIBP range response body into `SUFFIX -> count` (ignoring padding entries with count == 0).
pub fn parse_hibp_range_body(body: &str) -> BTreeMap<String, u64> {
    let mut out = BTreeMap::new();
    for line in body.lines() {
        let trimmed = line.trim();
        if let Some((suffix, count_s)) = trimmed.split_once(':')
            && let Ok(count) = count_s.trim().parse::<u64>()
                && count > 0 {
                    out.insert(suffix.trim().to_ascii_uppercase(), count);
                }
    }
    out
}

/// Check live vault items against HIBP k-anonymity range API.
/// Returns a map of `ItemId -> pwned_count` (only for items with count > 0).
pub async fn check_items_hibp(
    items: &[&ItemView],
    base_url_override: Option<&str>,
    allow_http_loopback: bool,
) -> Result<BTreeMap<ItemId, u64>> {
    // 1. Hash all password* Secret fields with SHA-1 -> (item_id, prefix5, suffix35)
    let mut item_hashes: Vec<(ItemId, String, String)> = Vec::new();
    let mut unique_prefixes: BTreeSet<String> = BTreeSet::new();

    for item in items {
        for (fname, fv) in &item.fields {
            if !is_password_field(fname, fv.field_type) || fv.value.is_empty() {
                continue;
            }
            let digest = Sha1::digest(&fv.value);
            let upper = hex::encode_upper(digest);
            let (prefix, suffix) = upper.split_at(5);
            unique_prefixes.insert(prefix.to_string());
            item_hashes.push((item.id, prefix.to_string(), suffix.to_string()));
        }
    }

    if unique_prefixes.is_empty() {
        return Ok(BTreeMap::new());
    }

    // 2. Shuffle prefixes so request order does not correlate with vault item order.
    let mut prefixes: Vec<String> = unique_prefixes.into_iter().collect();
    for i in (1..prefixes.len()).rev() {
        let j = (OsRng.next_u64() as usize) % (i + 1);
        prefixes.swap(i, j);
    }

    // 3. Fetch up to 4 range queries concurrently.
    let sem = Arc::new(Semaphore::new(MAX_HIBP_CONCURRENCY));
    let base_owned = base_url_override.map(str::to_string);
    let mut tasks = Vec::with_capacity(prefixes.len());

    for prefix in prefixes {
        let sem_c = sem.clone();
        let base_c = base_owned.clone();
        tasks.push(tokio::spawn(async move {
            let _permit = sem_c.acquire_owned().await?;
            let body = fetch_hibp_range(&prefix, base_c.as_deref(), allow_http_loopback).await?;
            Ok::<(String, BTreeMap<String, u64>), anyhow::Error>((
                prefix,
                parse_hibp_range_body(&body),
            ))
        }));
    }

    let mut range_results: BTreeMap<String, BTreeMap<String, u64>> = BTreeMap::new();
    for t in tasks {
        let (prefix, map) = t.await??;
        range_results.insert(prefix, map);
    }

    // 4. Match suffixes in memory only.
    let mut pwned_per_item: BTreeMap<ItemId, u64> = BTreeMap::new();
    for (item_id, prefix, suffix) in item_hashes {
        if let Some(count) = range_results.get(&prefix).and_then(|m| m.get(&suffix)) {
            let entry = pwned_per_item.entry(item_id).or_insert(0);
            *entry = (*entry).max(*count);
        }
    }

    Ok(pwned_per_item)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn hibp_request_contains_only_prefix_and_refuses_redirect() {
        let secret_pw = "correct-horse-hibp-test-password-42";
        let full_sha1 = hex::encode_upper(Sha1::digest(secret_pw.as_bytes()));
        let (prefix, suffix) = full_sha1.split_at(5);

        // 1. Local mock HIBP server capturing exact raw HTTP request
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let suffix_bg = suffix.to_string();
        let captured = Arc::new(std::sync::Mutex::new(String::new()));
        let cap_bg = captured.clone();

        let srv = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 4096];
            let n = sock.read(&mut buf).await.unwrap();
            let req_text = String::from_utf8_lossy(&buf[..n]).into_owned();
            *cap_bg.lock().unwrap() = req_text;
            let body = format!("{suffix_bg}:1337\r\nAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA:0\r\n");
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            sock.write_all(resp.as_bytes()).await.unwrap();
        });

        let item_id = ItemId([7u8; 16]);
        let mut fields = BTreeMap::new();
        fields.insert(
            "password".into(),
            nyx_core::item::FieldValue::secret(secret_pw),
        );
        let item = ItemView {
            id: item_id,
            kind: nyx_core::item::ItemKind::Login,
            title: "test".into(),
            fields,
            history: BTreeMap::new(),
            favorite: false,
            tags: BTreeMap::new(),
            tag_tokens: BTreeMap::new(),
            deleted: false,
            deleted_day: None,
            password_changed_day: None,
            expires_day: None,
            rotation_days: None,
            ignored_findings: BTreeMap::new(),
        };

        let base = format!("http://{addr}");
        let res = check_items_hibp(&[&item], Some(&base), true).await.unwrap();
        srv.await.unwrap();

        assert_eq!(res.get(&item_id), Some(&1337));
        let raw_req = captured.lock().unwrap().clone();
        assert!(raw_req.starts_with(&format!("GET /range/{prefix} HTTP/")));
        assert!(raw_req.to_ascii_lowercase().contains("add-padding: true"));
        assert!(raw_req.to_ascii_lowercase().contains("user-agent: nyx"));
        assert!(!raw_req.contains(suffix), "full SHA-1 suffix must NEVER leave host");
        assert!(!raw_req.contains(secret_pw), "plaintext password must NEVER leave host");

        // 2. Redirects must be refused!
        let r_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let r_addr = r_listener.local_addr().unwrap();
        let r_srv = tokio::spawn(async move {
            let (mut sock, _) = r_listener.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            drop(sock.read(&mut buf).await);
            let resp = "HTTP/1.1 302 Found\r\nLocation: http://169.254.169.254/\r\nContent-Length: 0\r\n\r\n";
            drop(sock.write_all(resp.as_bytes()).await);
        });
        let redir_err = fetch_hibp_range(prefix, Some(&format!("http://{r_addr}")), true).await;
        r_srv.await.unwrap();
        assert!(redir_err.is_err(), "HIBP redirect must be refused");
    }
}
