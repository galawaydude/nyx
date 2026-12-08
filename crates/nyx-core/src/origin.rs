#![forbid(unsafe_code)]

//! Origin normalization, vendored Public Suffix List (PSL) matching, autofill match rules,
//! and WebAuthn/Passkey RP-ID validation.

use crate::{CoreError, Result};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::net::IpAddr;
use std::sync::OnceLock;
use url::{Host, Url};

/// Date/version stamp from `crates/nyx-core/data/public_suffix_list.dat`.
/// Refresh the vendored PSL and bump this constant on every release.
pub const PSL_VERSION: &str = "2026-12-07_19-49-44_UTC";

const PSL_RAW: &str = include_str!("../data/public_suffix_list.dat");

#[derive(Debug)]
struct PslTable {
    exact: HashSet<String>,
    wildcards: HashSet<String>,
    exceptions: HashSet<String>,
}

fn normalize_psl_domain(raw: &str) -> Option<String> {
    let trimmed = raw.trim().trim_end_matches('.');
    if trimmed.is_empty() || trimmed.contains(char::is_whitespace) {
        return None;
    }
    if trimmed.is_ascii() {
        return Some(trimmed.to_ascii_lowercase());
    }
    match Host::parse(trimmed).ok()? {
        Host::Domain(d) => Some(d.trim_end_matches('.').to_ascii_lowercase()),
        _ => None,
    }
}

fn psl_table() -> &'static PslTable {
    static TABLE: OnceLock<PslTable> = OnceLock::new();
    TABLE.get_or_init(|| {
        let mut exact = HashSet::new();
        let mut wildcards = HashSet::new();
        let mut exceptions = HashSet::new();

        for raw_line in PSL_RAW.lines() {
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with("//") {
                continue;
            }
            if let Some(rest) = line.strip_prefix('!') {
                if let Some(norm) = normalize_psl_domain(rest) {
                    exceptions.insert(norm);
                }
            } else if let Some(rest) = line.strip_prefix("*.") {
                if let Some(norm) = normalize_psl_domain(rest) {
                    wildcards.insert(norm);
                }
            } else if let Some(norm) = normalize_psl_domain(line) {
                exact.insert(norm);
            }
        }

        PslTable {
            exact,
            wildcards,
            exceptions,
        }
    })
}

/// Return the registrable domain (eTLD+1) for `host`, or `None` if `host` is an IP literal,
/// invalid, single-label (`localhost`), or itself a public suffix (`co.uk`, `github.io`).
pub fn registrable_domain(host: &str) -> Option<String> {
    let raw = host.trim();
    if raw.is_empty() || raw.starts_with('.') || raw.contains("..") || raw.contains(char::is_whitespace) {
        return None;
    }
    let parsed = Host::parse(raw).ok()?;
    let domain = match parsed {
        Host::Domain(d) => d.trim_end_matches('.').to_ascii_lowercase(),
        Host::Ipv4(_) | Host::Ipv6(_) => return None,
    };
    if domain.is_empty() || domain.parse::<IpAddr>().is_ok() {
        return None;
    }

    let labels: Vec<&str> = domain.split('.').collect();
    if labels.iter().any(|l| l.is_empty()) || labels.len() < 2 {
        return None;
    }

    let table = psl_table();
    let mut suffix_len = 1usize; // Implicit PSL `*` rule

    for i in 0..labels.len() {
        let candidate = labels[i..].join(".");
        if table.exceptions.contains(&candidate) {
            // Exception rule `!a.b.c` means the public suffix is `b.c` (one label shorter).
            suffix_len = labels.len() - i - 1;
            break;
        }
        let cand_len = labels.len() - i;
        if cand_len > suffix_len && table.exact.contains(&candidate) {
            suffix_len = cand_len;
        }
        if i + 1 < labels.len() && cand_len > suffix_len {
            let parent = labels[i + 1..].join(".");
            if table.wildcards.contains(&parent) {
                suffix_len = cand_len;
            }
        }
    }

    if labels.len() <= suffix_len {
        return None;
    }
    Some(labels[labels.len() - suffix_len - 1..].join("."))
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum OriginHost {
    Domain(String),
    Ip(IpAddr),
}

/// Normalized web origin with lowercase punycode domain / canonical IP, effective port,
/// and optional registrable domain (eTLD+1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NormalizedOrigin {
    pub scheme: String,
    pub host: OriginHost,
    pub port: u16,
    pub registrable: Option<String>,
}

impl NormalizedOrigin {
    pub fn parse(raw: &str) -> Option<Self> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return None;
        }
        let url = Url::parse(trimmed).ok()?;
        let scheme = url.scheme().to_ascii_lowercase();
        let port = url.port_or_known_default()?;
        let host = match url.host()? {
            Host::Domain(d) => {
                let norm = d.trim_end_matches('.').to_ascii_lowercase();
                if norm.is_empty() {
                    return None;
                }
                OriginHost::Domain(norm)
            }
            Host::Ipv4(v4) => OriginHost::Ip(IpAddr::V4(v4)),
            Host::Ipv6(v6) => OriginHost::Ip(IpAddr::V6(v6).to_canonical()),
        };
        let registrable = match &host {
            OriginHost::Domain(d) => registrable_domain(d),
            OriginHost::Ip(_) => None,
        };
        Some(Self {
            scheme,
            host,
            port,
            registrable,
        })
    }

    pub fn is_web(&self) -> bool {
        self.scheme == "https" || self.scheme == "http"
    }

    pub fn origin_string(&self) -> String {
        let host = match &self.host {
            OriginHost::Domain(d) => d.clone(),
            OriginHost::Ip(IpAddr::V6(v6)) => format!("[{v6}]"),
            OriginHost::Ip(ip) => ip.to_string(),
        };
        let default_port = (self.scheme == "https" && self.port == 443)
            || (self.scheme == "http" && self.port == 80);
        if default_port {
            format!("{}://{host}", self.scheme)
        } else {
            format!("{}://{host}:{}", self.scheme, self.port)
        }
    }

    pub fn host_label(&self) -> String {
        match &self.host {
            OriginHost::Domain(d) => d.clone(),
            OriginHost::Ip(ip) => ip.to_string(),
        }
    }
}

/// Per-item URL matching policy stored in optional item field `url_match`.
/// Ordered by specificity (`Exact < Host < Domain < Never`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum MatchRule {
    Exact,
    Host,
    #[default]
    Domain,
    Never,
}

impl MatchRule {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "domain" => Some(Self::Domain),
            "host" => Some(Self::Host),
            "exact" => Some(Self::Exact),
            "never" => Some(Self::Never),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Domain => "domain",
            Self::Host => "host",
            Self::Exact => "exact",
            Self::Never => "never",
        }
    }
}

/// Match `item_url` against `page` under `rule`, returning the effective specificity if matched.
pub fn match_specificity(
    item_url: &str,
    rule: MatchRule,
    page: &NormalizedOrigin,
) -> Option<MatchRule> {
    if rule == MatchRule::Never {
        return None;
    }
    let item = NormalizedOrigin::parse(item_url)?;

    // Always enforced: an https item NEVER matches an http page.
    if item.scheme == "https" && page.scheme == "http" {
        return None;
    }
    // Always enforced: an IP host only matches the same IP.
    if (matches!(item.host, OriginHost::Ip(_)) || matches!(page.host, OriginHost::Ip(_)))
        && item.host != page.host
    {
        return None;
    }

    let exact_hit = item.scheme == page.scheme && item.host == page.host && item.port == page.port;
    let host_hit = item.host == page.host && item.port == page.port;

    match rule {
        MatchRule::Never => None,
        MatchRule::Exact => exact_hit.then_some(MatchRule::Exact),
        MatchRule::Host => {
            if exact_hit {
                Some(MatchRule::Exact)
            } else if host_hit {
                Some(MatchRule::Host)
            } else {
                None
            }
        }
        MatchRule::Domain => {
            if exact_hit {
                Some(MatchRule::Exact)
            } else if host_hit {
                Some(MatchRule::Host)
            } else {
                match (&item.registrable, &page.registrable) {
                    (Some(a), Some(b)) if a == b => Some(MatchRule::Domain),
                    // Public-suffix host (co.uk, github.io), single-label host, or IP:
                    // `Domain` falls back to `Host` (which was already checked above).
                    _ => None,
                }
            }
        }
    }
}

/// Return `true` iff `item_url` matches `page` under `rule`.
pub fn matches(item_url: &str, rule: MatchRule, page: &NormalizedOrigin) -> bool {
    match_specificity(item_url, rule, page).is_some()
}

/// Validate a WebAuthn/Passkey `(origin, rp_id)` pair against §2.9 rules:
/// - Origin must be `https`, or `http` strictly on `localhost` / `127.0.0.1` / `::1`.
/// - IP origins are allowed only with `rp_id` equal to that exact IP.
/// - Domain origins require `rp_id` to equal the origin host or be a dot-boundary suffix of it,
///   and `registrable_domain(rp_id)` must be `Some` (rejecting public suffixes like `co.uk` or
///   `github.io`), with the sole exception of `rp_id == "localhost"` on `http://localhost`.
pub fn validate_passkey_rpid(origin_str: &str, rp_id: &str) -> Result<NormalizedOrigin> {
    let origin = NormalizedOrigin::parse(origin_str)
        .ok_or_else(|| CoreError::InvalidRef("invalid passkey origin".into()))?;
    let rp_raw = rp_id.trim();
    if rp_raw.is_empty()
        || rp_raw.contains('/')
        || rp_raw.contains(char::is_whitespace)
        || rp_raw.ends_with('.')
        || rp_raw.starts_with('.')
    {
        return Err(CoreError::InvalidRef("invalid passkey rp_id".into()));
    }

    let is_loopback_origin = match &origin.host {
        OriginHost::Domain(d) => d == "localhost",
        OriginHost::Ip(ip) => ip.to_canonical().is_loopback(),
    };
    match origin.scheme.as_str() {
        "https" => {}
        "http" if is_loopback_origin => {}
        _ => {
            return Err(CoreError::Unauthorized(
                "passkey origin must be https (or http on localhost/127.0.0.1)".into(),
            ));
        }
    }

    match &origin.host {
        OriginHost::Ip(origin_ip) => {
            let rp_ip: IpAddr = rp_raw
                .trim_start_matches('[')
                .trim_end_matches(']')
                .parse()
                .map_err(|_| CoreError::Unauthorized("IP origin requires matching IP rp_id".into()))?;
            if rp_ip.to_canonical() != origin_ip.to_canonical() {
                return Err(CoreError::Unauthorized(
                    "passkey rp_id does not match IP origin".into(),
                ));
            }
            Ok(origin)
        }
        OriginHost::Domain(origin_domain) => {
            let rp_host = Host::parse(rp_raw)
                .map_err(|_| CoreError::InvalidRef("invalid passkey rp_id host".into()))?;
            let rp_domain = match rp_host {
                Host::Domain(d) => d.trim_end_matches('.').to_ascii_lowercase(),
                Host::Ipv4(_) | Host::Ipv6(_) => {
                    return Err(CoreError::Unauthorized(
                        "domain origin cannot use IP rp_id".into(),
                    ));
                }
            };
            let is_localhost_pair = origin_domain == "localhost" && rp_domain == "localhost";
            if !is_localhost_pair && registrable_domain(&rp_domain).is_none() {
                return Err(CoreError::Unauthorized(
                    "passkey rp_id cannot be a public suffix or non-registrable host".into(),
                ));
            }
            let suffix_ok = origin_domain == &rp_domain
                || (origin_domain.len() > rp_domain.len()
                    && origin_domain.ends_with(&rp_domain)
                    && origin_domain.as_bytes()[origin_domain.len() - rp_domain.len() - 1] == b'.');
            if !suffix_ok {
                return Err(CoreError::Unauthorized(
                    "passkey rp_id is not a dot-boundary suffix of origin".into(),
                ));
            }
            Ok(origin)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn origin_suffix_confusion_table() {
        let cases: &[(&str, MatchRule, &str, bool, &str)] = &[
            // 1-6: Basic registrable domain matching
            ("https://github.com", MatchRule::Domain, "https://github.com", true, "exact https"),
            ("https://github.com", MatchRule::Domain, "https://gist.github.com", true, "subdomain match"),
            ("https://app.github.com", MatchRule::Domain, "https://api.github.com", true, "sibling subdomains"),
            ("https://github.com", MatchRule::Domain, "https://evil-github.com", false, "prefix suffix confusion"),
            ("https://github.com", MatchRule::Domain, "https://github.com.evil.io", false, "embedded domain confusion"),
            ("https://github.com", MatchRule::Domain, "https://notgithub.com", false, "concatenated label"),
            // 7-12: Multi-level ICANN public suffixes (co.uk, com.au)
            ("https://a.co.uk", MatchRule::Domain, "https://sub.a.co.uk", true, "co.uk subdomain"),
            ("https://a.co.uk", MatchRule::Domain, "https://b.co.uk", false, "different co.uk registrable"),
            ("https://co.uk", MatchRule::Domain, "https://a.co.uk", false, "public suffix item must not match child"),
            ("https://co.uk", MatchRule::Domain, "https://co.uk", true, "public suffix fallback to Host"),
            ("https://a.com.au", MatchRule::Domain, "https://b.com.au", false, "different com.au"),
            ("https://a.com.au", MatchRule::Domain, "https://login.a.com.au", true, "same com.au"),
            // 13-16: Private multi-tenant hosting suffixes (github.io)
            ("https://x.github.io", MatchRule::Domain, "https://y.github.io", false, "x.github.io != y.github.io"),
            ("https://x.github.io", MatchRule::Domain, "https://sub.x.github.io", true, "subdomain of x.github.io"),
            ("https://github.io", MatchRule::Domain, "https://x.github.io", false, "github.io has no registrable"),
            ("https://github.io", MatchRule::Domain, "https://github.io", true, "github.io Host fallback"),
            // 17-20: Wildcards (*.ck) & exceptions (!www.ck)
            ("https://www.ck", MatchRule::Domain, "https://sub.www.ck", true, "!www.ck exception is registrable"),
            ("https://a.foo.ck", MatchRule::Domain, "https://b.foo.ck", false, "*.ck wildcard makes foo.ck a suffix"),
            ("https://a.foo.ck", MatchRule::Domain, "https://sub.a.foo.ck", true, "a.foo.ck registrable under *.ck"),
            ("https://foo.ck", MatchRule::Domain, "https://a.foo.ck", false, "wildcard suffix must not match child"),
            // 21-25: Scheme downgrade protection (https never fills http)
            ("https://github.com", MatchRule::Domain, "http://github.com", false, "https item never fills http"),
            ("https://github.com", MatchRule::Host, "http://github.com", false, "https Host never fills http"),
            ("https://github.com", MatchRule::Exact, "http://github.com", false, "https Exact never fills http"),
            ("http://example.com", MatchRule::Domain, "https://example.com", true, "http item allowed on https Domain"),
            ("http://example.com", MatchRule::Exact, "https://example.com", false, "Exact requires same scheme"),
            // 26-31: Host, Exact, Never & port rules
            ("https://app.example.com", MatchRule::Host, "https://api.example.com", false, "Host rejects sibling"),
            ("https://app.example.com:8443", MatchRule::Host, "https://app.example.com:8443", true, "Host matches same port"),
            ("https://app.example.com:8443", MatchRule::Host, "https://app.example.com:443", false, "Host rejects diff port"),
            ("https://app.example.com:443", MatchRule::Exact, "https://app.example.com", true, "effective default port 443"),
            ("https://app.example.com", MatchRule::Never, "https://app.example.com", false, "Never never matches"),
            ("http://localhost:3000", MatchRule::Domain, "http://localhost:3000", true, "localhost same port"),
            ("http://localhost:3000", MatchRule::Domain, "http://localhost:4000", false, "localhost diff port"),
            // 32-37: IP literals
            ("https://192.168.1.10", MatchRule::Domain, "https://192.168.1.10", true, "same IPv4"),
            ("https://192.168.1.10", MatchRule::Domain, "https://192.168.1.11", false, "different IPv4"),
            ("https://192.168.1.10:8443", MatchRule::Domain, "https://192.168.1.10:443", false, "IP diff port"),
            ("https://192.168.1.10", MatchRule::Domain, "http://192.168.1.10", false, "https IP never fills http"),
            ("https://[::1]:8443", MatchRule::Host, "https://[::1]:8443", true, "same IPv6"),
            ("https://127.0.0.1", MatchRule::Domain, "https://localhost", false, "IP never matches domain"),
            // 38-43: Punycode, IDN homographs, uppercase & malformed URLs
            ("https://bücher.example", MatchRule::Domain, "https://xn--bcher-kva.example", true, "IDN punycode normalized"),
            ("https://xn--80ak6aa92e.com", MatchRule::Domain, "https://apple.com", false, "Cyrillic homograph != ASCII apple.com"),
            ("https://GITHUB.COM.", MatchRule::Domain, "https://github.com", true, "case + trailing dot normalized"),
            ("not-a-url", MatchRule::Domain, "https://github.com", false, "unparseable item matches nothing"),
            ("javascript:alert(1)", MatchRule::Domain, "https://github.com", false, "non-network scheme matches nothing"),
            ("https://github.com/login?next=/x", MatchRule::Exact, "https://github.com/settings", true, "origin ignores path/query"),
        ];

        assert!(cases.len() >= 40);
        for &(item_url, rule, page_url, expected, desc) in cases {
            let page = NormalizedOrigin::parse(page_url).expect("test page url should parse");
            assert_eq!(
                matches(item_url, rule, &page),
                expected,
                "case failed ({desc}): item={item_url} rule={rule:?} page={page_url}"
            );
        }
    }

    #[test]
    fn passkey_rpid_rules_table() {
        // Allowed cases
        assert!(validate_passkey_rpid("https://github.com", "github.com").is_ok());
        assert!(validate_passkey_rpid("https://login.github.com", "github.com").is_ok());
        assert!(validate_passkey_rpid("https://a.b.example.co.uk", "example.co.uk").is_ok());
        assert!(validate_passkey_rpid("https://sub.alice.github.io", "alice.github.io").is_ok());
        assert!(validate_passkey_rpid("http://localhost:3000", "localhost").is_ok());
        assert!(validate_passkey_rpid("http://127.0.0.1:8080", "127.0.0.1").is_ok());
        assert!(validate_passkey_rpid("https://192.168.1.5:8443", "192.168.1.5").is_ok());

        // Rejected cases
        assert!(validate_passkey_rpid("http://github.com", "github.com").is_err());
        assert!(validate_passkey_rpid("https://github.com", "com").is_err());
        assert!(validate_passkey_rpid("https://a.co.uk", "co.uk").is_err());
        assert!(validate_passkey_rpid("https://alice.github.io", "github.io").is_err());
        assert!(validate_passkey_rpid("https://evil-github.com", "github.com").is_err());
        assert!(validate_passkey_rpid("https://github.com", "login.github.com").is_err());
        assert!(validate_passkey_rpid("https://192.168.1.5", "192.168.1.6").is_err());
        assert!(validate_passkey_rpid("https://github.com", "127.0.0.1").is_err());
        assert!(validate_passkey_rpid("https://github.com", "github.com/path").is_err());
        assert!(validate_passkey_rpid("https://github.com", "").is_err());
    }

    #[test]
    fn origin_string_is_canonical() {
        let o = NormalizedOrigin::parse("HTTPS://Login.Example.COM./path?q=1").unwrap();
        assert_eq!(o.origin_string(), "https://login.example.com");
        assert!(o.is_web());
        let p = NormalizedOrigin::parse("http://127.0.0.1:8080/x").unwrap();
        assert_eq!(p.origin_string(), "http://127.0.0.1:8080");
        let v6 = NormalizedOrigin::parse("https://[::1]:8443").unwrap();
        assert_eq!(v6.origin_string(), "https://[::1]:8443");
        let ftp = NormalizedOrigin::parse("ftp://example.com").unwrap();
        assert!(!ftp.is_web());
    }
}
