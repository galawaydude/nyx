#![forbid(unsafe_code)]

//! Client-side vault importers (`bitwarden`, `1password-csv`, `keepassxc-csv`, `env`).
//! Parsing happens strictly inside the short-lived CLI process, never inside the key-holding daemon.

pub mod bitwarden;
pub mod csv;
pub mod env;
pub mod kdbx;
pub mod onepux;
pub(crate) mod salsa20;
pub mod zip;

use data_encoding::BASE64;
use nyx_core::item::{
    FieldType, FieldValue, ItemId, ItemKind, MAX_TAG_LEN, MAX_TAGS_PER_ITEM, normalize_tag,
};
use nyx_core::origin::MatchRule;
use nyx_crypto::kdf::derive_key_parts;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt;
use std::io::Read;
use std::path::Path;

pub const MAX_IMPORT_FILE_BYTES: u64 = 64 * 1024 * 1024;
pub const MAX_IMPORT_ITEMS: usize = 50_000;
pub const MAX_IMPORT_FIELD_BYTES: usize = 1024 * 1024;
pub const MAX_IMPORT_TITLE_BYTES: usize = 1024;
pub const MAX_IMPORT_CHUNK_ITEMS: usize = 500;
pub const MAX_IMPORT_CHUNK_BYTES: usize = 2 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImportFormat {
    Bitwarden,
    OnePasswordCsv,
    KeePassXcCsv,
    Env,
    ChromeCsv,
    FirefoxCsv,
    OnePux,
    Kdbx,
}

impl ImportFormat {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "bitwarden" | "bitwarden-json" => Some(Self::Bitwarden),
            "1password-csv" | "1password" => Some(Self::OnePasswordCsv),
            "keepassxc-csv" | "keepassxc" => Some(Self::KeePassXcCsv),
            "env" | "dotenv" => Some(Self::Env),
            "chrome-csv" | "chrome" | "chromium-csv" | "chromium" | "brave-csv" | "edge-csv" => {
                Some(Self::ChromeCsv)
            }
            "firefox-csv" | "firefox" => Some(Self::FirefoxCsv),
            "1pux" | "1password-1pux" => Some(Self::OnePux),
            "kdbx" | "keepass" | "keepass-kdbx" | "keepassxc-kdbx" => Some(Self::Kdbx),
            _ => None,
        }
    }

    pub fn is_binary(self) -> bool {
        matches!(self, Self::OnePux | Self::Kdbx)
    }
}

#[derive(Default)]
pub struct ImportSecrets {
    pub kdbx_password: Option<zeroize::Zeroizing<String>>,
    pub kdbx_key_file: Option<zeroize::Zeroizing<Vec<u8>>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImportErrorReason {
    NotRegularFile,
    FileTooLarge,
    Io,
    InvalidUtf8,
    TooManyItems,
    FieldTooLarge,
    TitleTooLarge,
    InvalidCsv,
    InvalidJson,
    EncryptedExport,
    InvalidEnvKey,
    InvalidEnvSyntax,
    TooManyTags,
    InvalidTag,
    InvalidArchive,
    ArchiveLimit,
    UnsupportedFormat,
    InvalidKdbx,
    KdbxAuth,
    KdfTooExpensive,
    InvalidKeyFile,
}

impl fmt::Display for ImportErrorReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotRegularFile => f.write_str("input path is not a regular file"),
            Self::FileTooLarge => f.write_str("input file exceeds 64 MiB limit"),
            Self::Io => f.write_str("failed reading input file"),
            Self::InvalidUtf8 => f.write_str("input file is not valid UTF-8"),
            Self::TooManyItems => f.write_str("import exceeds 50,000 item limit"),
            Self::FieldTooLarge => f.write_str("field exceeds 1 MiB limit"),
            Self::TitleTooLarge => f.write_str("title exceeds 1 KiB limit"),
            Self::InvalidCsv => f.write_str("malformed RFC 4180 CSV"),
            Self::InvalidJson => f.write_str("malformed Bitwarden JSON"),
            Self::EncryptedExport => {
                f.write_str("encrypted Bitwarden JSON exports are not supported; export unencrypted JSON instead")
            }
            Self::InvalidEnvKey => f.write_str("invalid .env variable name"),
            Self::InvalidEnvSyntax => f.write_str("malformed .env assignment"),
            Self::TooManyTags => f.write_str("item exceeds maximum tag count"),
            Self::InvalidTag => f.write_str("invalid or oversized tag"),
            Self::InvalidArchive => f.write_str("malformed or corrupted archive"),
            Self::ArchiveLimit => f.write_str("archive entry exceeds size or count limits"),
            Self::UnsupportedFormat => f.write_str("unsupported file variant"),
            Self::InvalidKdbx => f.write_str("malformed or corrupted KeePass database"),
            Self::KdbxAuth => f.write_str("wrong KeePass password or key file"),
            Self::KdfTooExpensive => f.write_str("KeePass key derivation parameters exceed safe limits"),
            Self::InvalidKeyFile => f.write_str("unreadable KeePass key file"),
        }
    }
}

/// Structurally redacted import error carrying ONLY row/item index, static field name, and reason.
/// Never carries raw input strings so secrets can never leak in Display or Debug output.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ImportRowError {
    pub index: usize,
    pub field: &'static str,
    pub reason: ImportErrorReason,
}

impl fmt::Display for ImportRowError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "row {} ({}): {}", self.index, self.field, self.reason)
    }
}

impl std::error::Error for ImportRowError {}

/// Compact base64 serde helper for `ImportItem::fields` so `FieldValue.value: Vec<u8>`
/// encodes at 1.33x on the IPC JSON wire instead of ~3.8x as a JSON integer array.
mod b64_field_map {
    use super::*;
    use serde::{Deserializer, Serializer};

    #[derive(Serialize, Deserialize)]
    struct WireField {
        field_type: FieldType,
        value_b64: String,
        #[serde(default)]
        filename: Option<String>,
    }

    pub fn serialize<S>(
        fields: &BTreeMap<String, FieldValue>,
        serializer: S,
    ) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let mut wire = BTreeMap::new();
        for (k, v) in fields {
            wire.insert(
                k.as_str(),
                WireField {
                    field_type: v.field_type,
                    value_b64: BASE64.encode(&v.value),
                    filename: v.filename.clone(),
                },
            );
        }
        wire.serialize(serializer)
    }

    pub fn deserialize<'de, D>(
        deserializer: D,
    ) -> Result<BTreeMap<String, FieldValue>, D::Error>
    where
        D: Deserializer<'de>,
    {
        let wire = BTreeMap::<String, WireField>::deserialize(deserializer)?;
        let mut out = BTreeMap::new();
        for (k, v) in wire {
            let bytes = BASE64
                .decode(v.value_b64.as_bytes())
                .map_err(serde::de::Error::custom)?;
            out.insert(
                k,
                FieldValue {
                    field_type: v.field_type,
                    value: bytes,
                    filename: v.filename,
                },
            );
        }
        Ok(out)
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub struct ImportItem {
    pub kind: ItemKind,
    pub title: String,
    #[serde(with = "b64_field_map")]
    pub fields: BTreeMap<String, FieldValue>,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub url_match: Option<MatchRule>,
}

impl fmt::Debug for ImportItem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let redacted_keys: Vec<&String> = self.fields.keys().collect();
        f.debug_struct("ImportItem")
            .field("kind", &self.kind)
            .field("title", &self.title)
            .field("fields", &redacted_keys)
            .field("field_values", &"[REDACTED]")
            .field("tags", &self.tags)
            .field("url_match", &self.url_match)
            .finish()
    }
}

#[derive(Debug, Default)]
pub struct ImportParseResult {
    pub items: Vec<ImportItem>,
    pub rejected: Vec<ImportRowError>,
}

/// Deterministic ItemId for idempotent import resume:
/// `BLAKE3("nyx/v1/import-item", import_id || index_le)[..16]`.
pub fn import_item_id(import_id: &[u8; 16], index: u32) -> ItemId {
    let digest = derive_key_parts("nyx/v1/import-item", &[import_id, &index.to_le_bytes()]);
    let mut out = [0u8; 16];
    out.copy_from_slice(&digest[..16]);
    ItemId(out)
}

/// Read a regular file with strict type and size bounds checked BEFORE allocation.
pub fn read_bounded_regular_file(path: &Path) -> Result<String, ImportRowError> {
    let raw = read_bounded_regular_file_bytes(path)?;
    String::from_utf8(raw.to_vec()).map_err(|_| ImportRowError {
        index: 0,
        field: "file",
        reason: ImportErrorReason::InvalidUtf8,
    })
}

pub fn read_bounded_regular_file_bytes(
    path: &Path,
) -> Result<zeroize::Zeroizing<Vec<u8>>, ImportRowError> {
    // Check via stat(2) first so FIFOs/devices are rejected without blocking on open(2).
    let meta = std::fs::metadata(path).map_err(|_| ImportRowError {
        index: 0,
        field: "file",
        reason: ImportErrorReason::Io,
    })?;
    if !meta.file_type().is_file() {
        return Err(ImportRowError {
            index: 0,
            field: "file",
            reason: ImportErrorReason::NotRegularFile,
        });
    }
    if meta.len() > MAX_IMPORT_FILE_BYTES {
        return Err(ImportRowError {
            index: 0,
            field: "file",
            reason: ImportErrorReason::FileTooLarge,
        });
    }

    let file = std::fs::File::open(path).map_err(|_| ImportRowError {
        index: 0,
        field: "file",
        reason: ImportErrorReason::Io,
    })?;
    let opened_meta = file.metadata().map_err(|_| ImportRowError {
        index: 0,
        field: "file",
        reason: ImportErrorReason::Io,
    })?;
    if !opened_meta.file_type().is_file() {
        return Err(ImportRowError {
            index: 0,
            field: "file",
            reason: ImportErrorReason::NotRegularFile,
        });
    }
    if opened_meta.len() > MAX_IMPORT_FILE_BYTES {
        return Err(ImportRowError {
            index: 0,
            field: "file",
            reason: ImportErrorReason::FileTooLarge,
        });
    }

    let mut raw = zeroize::Zeroizing::new(Vec::new());
    let mut limited = file.take(MAX_IMPORT_FILE_BYTES + 1);
    limited.read_to_end(&mut raw).map_err(|_| ImportRowError {
        index: 0,
        field: "file",
        reason: ImportErrorReason::Io,
    })?;
    if raw.len() as u64 > MAX_IMPORT_FILE_BYTES {
        return Err(ImportRowError {
            index: 0,
            field: "file",
            reason: ImportErrorReason::FileTooLarge,
        });
    }
    Ok(raw)
}

/// Parse an import file from disk into `ImportItem`s + redacted row rejections.
pub fn parse_import_file(
    format: ImportFormat,
    path: &Path,
    extra_tags: &[String],
) -> Result<ImportParseResult, ImportRowError> {
    parse_import_file_with(format, path, extra_tags, &ImportSecrets::default())
}

pub fn parse_import_file_with(
    format: ImportFormat,
    path: &Path,
    extra_tags: &[String],
    secrets: &ImportSecrets,
) -> Result<ImportParseResult, ImportRowError> {
    let raw = read_bounded_regular_file_bytes(path)?;
    let file_title = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("imported");
    let mut res = parse_import_bytes(format, &raw, file_title, secrets)?;
    if !extra_tags.is_empty() {
        for (idx, item) in res.items.iter_mut().enumerate() {
            let mut merged = item.tags.clone();
            merged.extend(extra_tags.iter().cloned());
            item.tags = clamp_tags(merged, idx)?;
        }
    }
    Ok(res)
}

pub fn parse_import_str(
    format: ImportFormat,
    contents: &str,
    file_title: &str,
) -> Result<ImportParseResult, ImportRowError> {
    match format {
        ImportFormat::Bitwarden => bitwarden::parse_bitwarden_json(contents),
        ImportFormat::OnePasswordCsv => csv::parse_1password_csv(contents),
        ImportFormat::KeePassXcCsv => csv::parse_keepassxc_csv(contents),
        ImportFormat::Env => env::parse_env_file(contents, file_title),
        ImportFormat::ChromeCsv => csv::parse_browser_csv(contents, csv::BrowserCsv::Chrome),
        ImportFormat::FirefoxCsv => csv::parse_browser_csv(contents, csv::BrowserCsv::Firefox),
        ImportFormat::OnePux | ImportFormat::Kdbx => Err(ImportRowError {
            index: 0,
            field: "file",
            reason: ImportErrorReason::UnsupportedFormat,
        }),
    }
}

pub fn parse_import_bytes(
    format: ImportFormat,
    raw: &[u8],
    file_title: &str,
    secrets: &ImportSecrets,
) -> Result<ImportParseResult, ImportRowError> {
    match format {
        ImportFormat::OnePux => onepux::parse_1pux(raw),
        ImportFormat::Kdbx => kdbx::parse_kdbx(raw, secrets),
        _ => {
            let text = std::str::from_utf8(raw).map_err(|_| ImportRowError {
                index: 0,
                field: "file",
                reason: ImportErrorReason::InvalidUtf8,
            })?;
            parse_import_str(format, text, file_title)
        }
    }
}

pub(crate) fn unique_field_key(fields: &BTreeMap<String, FieldValue>, base: &str) -> String {
    if !fields.contains_key(base) {
        return base.to_string();
    }
    (2..)
        .map(|n| format!("{base}_{n}"))
        .find(|k| !fields.contains_key(k))
        .unwrap_or_else(|| base.to_string())
}

pub(crate) fn sanitize_field_key(raw: &str, fallback: &str) -> String {
    let mut out = String::new();
    for ch in raw.trim().chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
        } else if matches!(ch, ' ' | '-' | '_' | '.' | '/') && !out.ends_with('_') {
            out.push('_');
        }
        if out.len() >= 64 {
            break;
        }
    }
    let trimmed = out.trim_matches('_');
    if trimmed.is_empty() {
        fallback.to_string()
    } else {
        trimmed.to_string()
    }
}

pub(crate) fn url_host(raw: &str) -> Option<String> {
    url::Url::parse(raw.trim())
        .ok()
        .and_then(|u| u.host_str().map(|h| h.trim_start_matches("www.").to_string()))
        .filter(|h| !h.is_empty())
}

/// Split parsed items into IPC chunks bounded by `MAX_IMPORT_CHUNK_ITEMS` (500) and
/// `MAX_IMPORT_CHUNK_BYTES` (2 MiB) measured on the actual serialized JSON wire size.
pub fn chunk_import_items(items: Vec<ImportItem>) -> Vec<(u32, Vec<ImportItem>)> {
    let mut chunks = Vec::new();
    let mut cur = Vec::new();
    let mut cur_bytes = 256usize; // JSON envelope overhead for ImportChunk
    let mut start_index = 0u32;

    for (idx, item) in items.into_iter().enumerate() {
        let wire_len = serde_json::to_vec(&item)
            .map(|v| v.len() + 1)
            .unwrap_or_else(|_| estimate_import_item_bytes(&item));
        if !cur.is_empty()
            && (cur.len() >= MAX_IMPORT_CHUNK_ITEMS || cur_bytes + wire_len > MAX_IMPORT_CHUNK_BYTES)
        {
            chunks.push((start_index, std::mem::take(&mut cur)));
            start_index = idx as u32;
            cur_bytes = 256;
        }
        cur_bytes += wire_len;
        cur.push(item);
    }
    if !cur.is_empty() {
        chunks.push((start_index, cur));
    }
    chunks
}

pub fn estimate_import_item_bytes(item: &ImportItem) -> usize {
    let mut total = item.title.len() + 64;
    for (k, v) in &item.fields {
        total += k.len() + v.value.len() + 32;
    }
    for t in &item.tags {
        total += t.len() + 16;
    }
    total
}

pub(crate) fn push_bounded_field(
    fields: &mut BTreeMap<String, FieldValue>,
    key: &str,
    field_type: FieldType,
    val: &str,
    index: usize,
) -> Result<(), ImportRowError> {
    if val.len() > MAX_IMPORT_FIELD_BYTES {
        return Err(ImportRowError {
            index,
            field: "field",
            reason: ImportErrorReason::FieldTooLarge,
        });
    }
    fields.insert(key.to_string(), FieldValue::typed(field_type, val));
    Ok(())
}

pub(crate) fn lenient_tags(raw: Vec<String>) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for t in raw {
        if let Ok(mut one) = clamp_tags(vec![t], 0)
            && let Some(d) = one.pop()
            && !out.contains(&d)
            && out.len() < MAX_TAGS_PER_ITEM
        {
            out.push(d);
        }
    }
    out
}

pub(crate) fn clamp_tags(raw: Vec<String>, index: usize) -> Result<Vec<String>, ImportRowError> {
    let mut out = Vec::new();
    for t in raw {
        if t.len() > MAX_TAG_LEN {
            return Err(ImportRowError {
                index,
                field: "tags",
                reason: ImportErrorReason::InvalidTag,
            });
        }
        let Ok((_, display)) = normalize_tag(&t) else {
            return Err(ImportRowError {
                index,
                field: "tags",
                reason: ImportErrorReason::InvalidTag,
            });
        };
        if !out.contains(&display) {
            out.push(display);
            if out.len() > MAX_TAGS_PER_ITEM {
                return Err(ImportRowError {
                    index,
                    field: "tags",
                    reason: ImportErrorReason::TooManyTags,
                });
            }
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn import_rejects_oversize_file_and_field_cap() {
        let dir = tempfile::tempdir().unwrap();
        let big = dir.path().join("huge.csv");
        let f = std::fs::File::create(&big).unwrap();
        f.set_len(MAX_IMPORT_FILE_BYTES + 1).unwrap();
        let err = read_bounded_regular_file(&big).unwrap_err();
        assert_eq!(err.reason, ImportErrorReason::FileTooLarge);

        // Single field > 1 MiB rejected
        let huge_val = "A".repeat(MAX_IMPORT_FIELD_BYTES + 10);
        let csv_in = format!("Title,Password\nRow1,{huge_val}\n");
        let err = parse_import_str(ImportFormat::OnePasswordCsv, &csv_in, "test").unwrap_err();
        assert_eq!(err.reason, ImportErrorReason::FieldTooLarge);
    }

    #[cfg(unix)]
    #[test]
    fn import_rejects_fifo() {
        let dir = tempfile::tempdir().unwrap();
        let fifo = dir.path().join("pipe.csv");
        let status = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .expect("mkfifo available on unix");
        assert!(status.success());
        let err = read_bounded_regular_file(&fifo).unwrap_err();
        assert_eq!(err.reason, ImportErrorReason::NotRegularFile);
    }

    #[test]
    fn bitwarden_encrypted_rejected() {
        let raw = r#"{"encrypted": true, "items": []}"#;
        let err = parse_import_str(ImportFormat::Bitwarden, raw, "bw.json").unwrap_err();
        assert_eq!(err.reason, ImportErrorReason::EncryptedExport);
    }

    #[test]
    fn import_errors_contain_no_values_and_debug_redacts() {
        let secret = "SUPER_SECRET_PASSWORD_999111";
        let bad_csv = format!("Title,Password\n\"unterminated,{secret}");
        let err = parse_import_str(ImportFormat::OnePasswordCsv, &bad_csv, "t").unwrap_err();
        assert!(!format!("{err}").contains(secret));
        assert!(!format!("{err:?}").contains(secret));

        let bad_env = format!("123INVALID={secret}\n");
        let parsed = parse_import_str(ImportFormat::Env, &bad_env, ".env").unwrap();
        assert_eq!(parsed.rejected.len(), 1);
        assert!(!format!("{}", parsed.rejected[0]).contains(secret));
        assert!(!format!("{:?}", parsed.rejected[0]).contains(secret));

        let ok_env = format!("API_KEY={secret}\n");
        let parsed_ok = parse_import_str(ImportFormat::Env, &ok_env, ".env").unwrap();
        assert_eq!(parsed_ok.items.len(), 1);
        let dbg = format!("{:?}", parsed_ok.items[0]);
        assert!(dbg.contains("[REDACTED]"));
        assert!(!dbg.contains(secret));
    }

    #[test]
    fn import_fuzz_no_panic() {
        let mut state: u64 = 0x5EED_CAFE_BABE_1234;
        let mut next_u64 = || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        let mut buf = vec![0u8; 512];
        for _ in 0..200 {
            let len = (next_u64() as usize) % buf.len();
            for b in &mut buf[..len] {
                *b = (next_u64() & 0xff) as u8;
            }
            let s = String::from_utf8_lossy(&buf[..len]);
            drop(parse_import_str(ImportFormat::Bitwarden, &s, "f"));
            drop(parse_import_str(ImportFormat::OnePasswordCsv, &s, "f"));
            drop(parse_import_str(ImportFormat::KeePassXcCsv, &s, "f"));
            drop(parse_import_str(ImportFormat::Env, &s, "f"));
        }
    }

    #[test]
    fn import_formats_roundtrip_expected_fields() {
        // Bitwarden with folders, uris, match rule, totp, custom fields, and passkey
        let bw = r#"{
            "encrypted": false,
            "folders": [{"id": "f1", "name": "Work/Infra"}],
            "items": [{
                "type": 1,
                "name": "GitHub",
                "folderId": "f1",
                "login": {
                    "username": "octocat",
                    "password": "pw1",
                    "totp": "otpauth://totp/GitHub?secret=JBSWY3DPEHPK3PXP",
                    "uris": [
                        {"uri": "https://github.com", "match": 3},
                        {"uri": "https://gist.github.com"}
                    ],
                    "fido2Credentials": [{
                        "credentialId": "cred123",
                        "rpId": "github.com",
                        "rpName": "GitHub",
                        "userHandle": "uh1",
                        "userName": "octocat",
                        "keyValue": "pkcs8-b64",
                        "keyAlgorithm": "ES256"
                    }]
                },
                "fields": [
                    {"name": "recovery_pin", "value": "4321", "type": 1},
                    {"name": "org", "value": "acme", "type": 0}
                ]
            }]
        }"#;
        let parsed = parse_import_str(ImportFormat::Bitwarden, bw, "bw").unwrap();
        assert!(parsed.rejected.is_empty());
        assert_eq!(parsed.items.len(), 2); // login + passkey
        let login = &parsed.items[0];
        assert_eq!(login.kind, ItemKind::Login);
        assert_eq!(login.url_match, Some(MatchRule::Exact));
        assert_eq!(login.tags, vec!["Work/Infra"]);
        assert_eq!(login.fields["url2"].as_str(), Some("https://gist.github.com"));
        assert_eq!(login.fields["recovery_pin"].field_type, FieldType::Secret);
        assert_eq!(parsed.items[1].kind, ItemKind::Passkey);

        // KeePassXC CSV with UTF-8 BOM, CRLF, quoted embedded newline, and Group tag
        let kp = "\u{feff}Group,Title,Username,Password,URL,Notes,TOTP\r\nRoot/Prod,DB,admin,\"p\"\"w\",https://db.local,\"line1\nline2\",JBSWY3DPEHPK3PXP\r\n";
        let kp_parsed = parse_import_str(ImportFormat::KeePassXcCsv, kp, "kp").unwrap();
        assert_eq!(kp_parsed.items.len(), 1);
        assert_eq!(kp_parsed.items[0].tags, vec!["Root/Prod"]);
        assert_eq!(kp_parsed.items[0].fields["password"].as_str(), Some("p\"w"));
        assert_eq!(kp_parsed.items[0].fields["notes"].as_str(), Some("line1\nline2"));

        // .env with export, comments, single/double quotes, and \n escape
        let env_raw = "# comment\nexport DB_URL=\"postgres://a\\nb\"\nAPI_KEY='raw#notcomment'\nPLAIN=hello # trailing\n";
        let env_parsed = parse_import_str(ImportFormat::Env, env_raw, ".env.prod").unwrap();
        assert!(env_parsed.rejected.is_empty());
        assert_eq!(env_parsed.items.len(), 1);
        assert_eq!(env_parsed.items[0].kind, ItemKind::Api);
        assert_eq!(env_parsed.items[0].title, ".env.prod");
        assert_eq!(env_parsed.items[0].fields["DB_URL"].as_str(), Some("postgres://a\nb"));
        assert_eq!(env_parsed.items[0].fields["API_KEY"].as_str(), Some("raw#notcomment"));
        assert_eq!(env_parsed.items[0].fields["PLAIN"].as_str(), Some("hello"));
    }
}
