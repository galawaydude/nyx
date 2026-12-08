#![forbid(unsafe_code)]

use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use std::fmt;
use zeroize::Zeroizing;

pub const ALGORITHM: &str = "AWS4-HMAC-SHA256";
pub const EMPTY_PAYLOAD_SHA256: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

type HmacSha256 = Hmac<Sha256>;

#[derive(Clone)]
pub struct Credentials {
    pub access_key_id: String,
    pub secret_access_key: Zeroizing<String>,
    pub session_token: Option<Zeroizing<String>>,
}

impl fmt::Debug for Credentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Credentials")
            .field("access_key_id", &self.access_key_id)
            .field("secret_access_key", &"[REDACTED]")
            .field("session_token", &self.session_token.as_ref().map(|_| "[REDACTED]"))
            .finish()
    }
}

pub struct CanonicalInput<'a> {
    pub method: &'a str,
    pub path: &'a str,
    pub query: &'a [(String, String)],
    pub headers: &'a [(String, String)],
    pub payload_sha256: &'a str,
}

pub fn hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 15) as usize] as char);
    }
    s
}

pub fn sha256_hex(data: &[u8]) -> String {
    hex(&Sha256::digest(data))
}

fn hmac(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut m = <HmacSha256 as Mac>::new_from_slice(key).expect("HMAC accepts any key length");
    m.update(data);
    m.finalize().into_bytes().into()
}

pub fn uri_encode(input: &str, encode_slash: bool) -> String {
    let mut out = String::with_capacity(input.len());
    for b in input.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => out.push(b as char),
            b'/' if !encode_slash => out.push('/'),
            _ => {
                out.push('%');
                out.push(char::from(b"0123456789ABCDEF"[(b >> 4) as usize]));
                out.push(char::from(b"0123456789ABCDEF"[(b & 15) as usize]));
            }
        }
    }
    out
}

pub fn canonical_query(query: &[(String, String)]) -> String {
    let mut pairs: Vec<(String, String)> = query
        .iter()
        .map(|(k, v)| (uri_encode(k, true), uri_encode(v, true)))
        .collect();
    pairs.sort();
    pairs
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("&")
}

fn normalize_value(v: &str) -> String {
    v.split_whitespace().collect::<Vec<_>>().join(" ")
}

pub fn canonical_headers(headers: &[(String, String)]) -> (String, String) {
    let mut merged: Vec<(String, String)> = Vec::new();
    let mut sorted: Vec<(String, String)> = headers
        .iter()
        .map(|(k, v)| (k.trim().to_ascii_lowercase(), normalize_value(v)))
        .collect();
    sorted.sort_by(|a, b| a.0.cmp(&b.0));
    for (k, v) in sorted {
        match merged.last_mut() {
            Some((lk, lv)) if *lk == k => {
                lv.push(',');
                lv.push_str(&v);
            }
            _ => merged.push((k, v)),
        }
    }
    let canonical = merged.iter().map(|(k, v)| format!("{k}:{v}\n")).collect::<String>();
    let signed = merged.iter().map(|(k, _)| k.as_str()).collect::<Vec<_>>().join(";");
    (canonical, signed)
}

pub fn canonical_request(input: &CanonicalInput<'_>) -> (String, String) {
    let (headers, signed) = canonical_headers(input.headers);
    let cr = format!(
        "{}\n{}\n{}\n{}\n{}\n{}",
        input.method,
        input.path,
        canonical_query(input.query),
        headers,
        signed,
        input.payload_sha256
    );
    (cr, signed)
}

pub fn credential_scope(date: &str, region: &str, service: &str) -> String {
    format!("{date}/{region}/{service}/aws4_request")
}

pub fn string_to_sign(amz_date: &str, scope: &str, canonical_request: &str) -> String {
    format!("{ALGORITHM}\n{amz_date}\n{scope}\n{}", sha256_hex(canonical_request.as_bytes()))
}

pub fn signing_key(secret: &str, date: &str, region: &str, service: &str) -> Zeroizing<[u8; 32]> {
    let mut seed = Zeroizing::new(format!("AWS4{secret}").into_bytes());
    let k_date = Zeroizing::new(hmac(&seed, date.as_bytes()));
    seed.iter_mut().for_each(|b| *b = 0);
    let k_region = Zeroizing::new(hmac(&*k_date, region.as_bytes()));
    let k_service = Zeroizing::new(hmac(&*k_region, service.as_bytes()));
    Zeroizing::new(hmac(&*k_service, b"aws4_request"))
}

pub fn authorization(
    creds: &Credentials,
    region: &str,
    service: &str,
    amz_date: &str,
    input: &CanonicalInput<'_>,
) -> String {
    let date = amz_date.get(..8).unwrap_or("");
    let scope = credential_scope(date, region, service);
    let (cr, signed) = canonical_request(input);
    let sts = string_to_sign(amz_date, &scope, &cr);
    let key = signing_key(&creds.secret_access_key, date, region, service);
    let sig = hex(&hmac(&*key, sts.as_bytes()));
    format!(
        "{ALGORITHM} Credential={}/{scope}, SignedHeaders={signed}, Signature={sig}",
        creds.access_key_id
    )
}

pub fn amz_date(unix_secs: u64) -> String {
    let days = (unix_secs / 86_400) as i64;
    let rem = unix_secs % 86_400;
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!(
        "{y:04}{m:02}{d:02}T{:02}{:02}{:02}Z",
        rem / 3600,
        (rem % 3600) / 60,
        rem % 60
    )
}

pub struct SignRequest<'a> {
    pub method: &'a str,
    pub host: &'a str,
    pub path: &'a str,
    pub query: &'a [(String, String)],
    pub extra_headers: &'a [(String, String)],
    pub payload: &'a [u8],
}

pub fn sign_request(
    creds: &Credentials,
    region: &str,
    service: &str,
    unix_secs: u64,
    req: &SignRequest<'_>,
) -> Vec<(String, String)> {
    let date = amz_date(unix_secs);
    let payload_sha256 = sha256_hex(req.payload);
    let mut headers: Vec<(String, String)> = vec![
        ("host".into(), req.host.to_string()),
        ("x-amz-content-sha256".into(), payload_sha256.clone()),
        ("x-amz-date".into(), date.clone()),
    ];
    if let Some(t) = &creds.session_token {
        headers.push(("x-amz-security-token".into(), t.to_string()));
    }
    headers.extend(req.extra_headers.iter().cloned());
    let auth = authorization(
        creds,
        region,
        service,
        &date,
        &CanonicalInput {
            method: req.method,
            path: req.path,
            query: req.query,
            headers: &headers,
            payload_sha256: &payload_sha256,
        },
    );
    headers.retain(|(k, _)| k != "host");
    headers.push(("authorization".into(), auth));
    headers
}

#[cfg(test)]
mod tests {
    use super::*;

    fn h(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
        pairs.iter().map(|(a, b)| (a.to_string(), b.to_string())).collect()
    }

    fn suite_creds() -> Credentials {
        Credentials {
            access_key_id: "AKIDEXAMPLE".into(),
            secret_access_key: Zeroizing::new("wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY".into()),
            session_token: None,
        }
    }

    fn s3_creds() -> Credentials {
        Credentials {
            access_key_id: "AKIAIOSFODNN7EXAMPLE".into(),
            secret_access_key: Zeroizing::new("wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY".into()),
            session_token: None,
        }
    }

    fn sig_of(auth: &str) -> &str {
        auth.rsplit("Signature=").next().unwrap()
    }

    #[test]
    fn signing_key_matches_aws_documentation() {
        let k = signing_key("wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY", "20120215", "us-east-1", "iam");
        assert_eq!(hex(&*k), "f4780e2d9f65fa895f9c67b32ce1baf0b0d8a43505a000a1a9e090d414db404d");
    }

    #[test]
    fn aws_test_suite_get_vanilla() {
        let headers = h(&[("Host", "example.amazonaws.com"), ("X-Amz-Date", "20150830T123600Z")]);
        let auth = authorization(
            &suite_creds(),
            "us-east-1",
            "service",
            "20150830T123600Z",
            &CanonicalInput {
                method: "GET",
                path: "/",
                query: &[],
                headers: &headers,
                payload_sha256: EMPTY_PAYLOAD_SHA256,
            },
        );
        assert_eq!(
            auth,
            "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/service/aws4_request, \
             SignedHeaders=host;x-amz-date, \
             Signature=5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31"
        );
    }

    fn s3_auth(method: &str, path: &str, query: &[(String, String)], headers: &[(String, String)], payload: &str) -> String {
        authorization(
            &s3_creds(),
            "us-east-1",
            "s3",
            "20130524T000000Z",
            &CanonicalInput {
                method,
                path,
                query,
                headers,
                payload_sha256: payload,
            },
        )
    }

    #[test]
    fn s3_documentation_examples() {
        let get = s3_auth(
            "GET",
            "/test.txt",
            &[],
            &h(&[
                ("Host", "examplebucket.s3.amazonaws.com"),
                ("Range", "bytes=0-9"),
                ("x-amz-content-sha256", EMPTY_PAYLOAD_SHA256),
                ("x-amz-date", "20130524T000000Z"),
            ]),
            EMPTY_PAYLOAD_SHA256,
        );
        assert!(get.contains("SignedHeaders=host;range;x-amz-content-sha256;x-amz-date"));
        assert_eq!(sig_of(&get), "f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41");

        let put_payload = "44ce7dd67c959e0d3524ffac1771dfbba87d2b6b4b4e99e42034a8b803f8b072";
        let put = s3_auth(
            "PUT",
            &format!("/{}", uri_encode("test$file.text", false)),
            &[],
            &h(&[
                ("Date", "Fri, 24 May 2013 00:00:00 GMT"),
                ("Host", "examplebucket.s3.amazonaws.com"),
                ("x-amz-content-sha256", put_payload),
                ("x-amz-date", "20130524T000000Z"),
                ("x-amz-storage-class", "REDUCED_REDUNDANCY"),
            ]),
            put_payload,
        );
        assert_eq!(sig_of(&put), "98ad721746da40c64f1a55b78f14c238d841ea1380cd77a1b5971af0ece108bd");

        let base = h(&[
            ("Host", "examplebucket.s3.amazonaws.com"),
            ("x-amz-content-sha256", EMPTY_PAYLOAD_SHA256),
            ("x-amz-date", "20130524T000000Z"),
        ]);
        let lifecycle = s3_auth("GET", "/", &h(&[("lifecycle", "")]), &base, EMPTY_PAYLOAD_SHA256);
        assert_eq!(sig_of(&lifecycle), "fea454ca298b7da1c68078a5d1bdbfbbe0d65c699e0f91ac7a200a0136783543");

        let list = s3_auth("GET", "/", &h(&[("prefix", "J"), ("max-keys", "2")]), &base, EMPTY_PAYLOAD_SHA256);
        assert_eq!(sig_of(&list), "34b48302e7b5fa45bde8084f4b7868a86f0a534bc59db6670ed5711ef69dc6f7");
    }

    #[test]
    fn sign_request_builds_consistent_headers() {
        let mut creds = s3_creds();
        creds.session_token = Some(Zeroizing::new("tok".into()));
        let out = sign_request(
            &creds,
            "auto",
            "s3",
            1_369_353_600,
            &SignRequest {
                method: "PUT",
                host: "acct.r2.cloudflarestorage.com",
                path: "/bucket/v/m/abc",
                query: &[],
                extra_headers: &h(&[("if-none-match", "*")]),
                payload: b"hello",
            },
        );
        let get = |k: &str| out.iter().find(|(n, _)| n == k).map(|(_, v)| v.as_str());
        assert_eq!(get("x-amz-date"), Some("20130524T000000Z"));
        assert_eq!(get("x-amz-content-sha256"), Some(sha256_hex(b"hello").as_str()));
        assert_eq!(get("x-amz-security-token"), Some("tok"));
        assert!(get("host").is_none());
        let auth = get("authorization").unwrap();
        assert!(auth.contains("Credential=AKIAIOSFODNN7EXAMPLE/20130524/auto/s3/aws4_request"));
        assert!(auth.contains("SignedHeaders=host;if-none-match;x-amz-content-sha256;x-amz-date;x-amz-security-token"));
        assert!(!format!("{creds:?}").contains("wJalr"));
        assert!(!format!("{creds:?}").contains("tok\""));
    }

    #[test]
    fn encoding_and_dates() {
        assert_eq!(uri_encode("a b/c~d*e", false), "a%20b/c~d%2Ae");
        assert_eq!(uri_encode("a/b", true), "a%2Fb");
        assert_eq!(uri_encode("é", true), "%C3%A9");
        assert_eq!(canonical_query(&h(&[("b", "2"), ("a", "x y"), ("a", "1")])), "a=1&a=x%20y&b=2");
        let (c, s) = canonical_headers(&h(&[("X-B", "  two   words "), ("x-a", "1"), ("X-A", "2")]));
        assert_eq!(c, "x-a:1,2\nx-b:two words\n");
        assert_eq!(s, "x-a;x-b");
        assert_eq!(amz_date(0), "19700101T000000Z");
        assert_eq!(amz_date(1_369_353_600), "20130524T000000Z");
        assert_eq!(amz_date(1_440_938_160), "20150830T123600Z");
        assert_eq!(amz_date(951_868_799), "20000229T235959Z");
    }

    #[test]
    fn aws_signature_v4_suite_vectors() {
        let empty = sha256_hex(b"");
        let base = [("host", "example.amazonaws.com"), ("x-amz-date", "20150830T123600Z")];
        type Pairs<'a> = Vec<(&'a str, &'a str)>;
        type Case<'a> = (&'a str, &'a str, &'a str, Pairs<'a>, Pairs<'a>, &'a [u8], &'a str);
        let cases: Vec<Case> = vec![
            ("get-vanilla-query-order-key-case", "GET", "/", vec![("Param2", "value2"), ("Param1", "value1")], base.to_vec(), b"",
             "b97d918cfa904a5beff61c982a1b6f458b799221646efd99d3219ec94cdf2500"),
            ("get-utf8", "GET", "/%E1%88%B4", vec![], base.to_vec(), b"",
             "8318018e0b0f223aa2bbf98705b62bb787dc9c0e678f255a891fd03141be5d85"),
            ("get-vanilla-utf8-query", "GET", "/", vec![("\u{1234}", "bar")], base.to_vec(), b"",
             "2cdec8eed098649ff3a119c94853b13c643bcf08f8b0a1d91e12c9027818dd04"),
            ("get-header-value-trim", "GET", "/", vec![],
             vec![("host", "example.amazonaws.com"), ("my-header1", " value1"), ("my-header2", " \"a   b   c\""), ("x-amz-date", "20150830T123600Z")], b"",
             "acc3ed3afb60bb290fc8d2dd0098b9911fcaa05412b367055dee359757a9c736"),
            ("post-x-www-form-urlencoded", "POST", "/", vec![],
             vec![("content-type", "application/x-www-form-urlencoded"), ("host", "example.amazonaws.com"), ("x-amz-date", "20150830T123600Z")], b"Param1=value1",
             "ff11897932ad3f4e8b18135d722051e5ac45fc38421b1da7b9d196a0fe09473a"),
        ];
        for (name, method, path, query, headers, body, sig) in cases {
            let query = h(&query);
            let headers = h(&headers);
            let payload = if body.is_empty() { empty.clone() } else { sha256_hex(body) };
            let auth = authorization(
                &suite_creds(),
                "us-east-1",
                "service",
                "20150830T123600Z",
                &CanonicalInput { method, path, query: &query, headers: &headers, payload_sha256: &payload },
            );
            assert!(auth.ends_with(&format!("Signature={sig}")), "{name}: {auth}");
        }
    }
}
