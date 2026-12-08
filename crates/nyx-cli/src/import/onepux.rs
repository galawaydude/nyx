#![forbid(unsafe_code)]

use super::zip::ZipArchive;
use super::{
    ImportErrorReason, ImportItem, ImportParseResult, ImportRowError, MAX_IMPORT_ITEMS, MAX_IMPORT_TITLE_BYTES, lenient_tags, push_bounded_field, sanitize_field_key,
    unique_field_key,
};
use nyx_core::item::{FieldType, FieldValue, ItemKind};
use serde::Deserialize;
use serde_json::Value;
use std::collections::BTreeMap;

const MAX_EXPORT_DATA_BYTES: u64 = 256 * 1024 * 1024;

#[derive(Deserialize)]
struct Export {
    #[serde(default)]
    accounts: Vec<Account>,
}

#[derive(Deserialize)]
struct Account {
    #[serde(default)]
    vaults: Vec<Vault>,
}

#[derive(Deserialize)]
struct Vault {
    #[serde(default)]
    attrs: VaultAttrs,
    #[serde(default)]
    items: Vec<Item>,
}

#[derive(Deserialize, Default)]
struct VaultAttrs {
    #[serde(default)]
    name: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Item {
    #[serde(default)]
    category_uuid: String,
    #[serde(default)]
    state: String,
    #[serde(default)]
    overview: Overview,
    #[serde(default)]
    details: Details,
}

#[derive(Deserialize, Default)]
struct Overview {
    #[serde(default)]
    title: String,
    #[serde(default)]
    url: String,
    #[serde(default)]
    urls: Vec<OverviewUrl>,
    #[serde(default)]
    tags: Vec<String>,
}

#[derive(Deserialize)]
struct OverviewUrl {
    #[serde(default)]
    url: String,
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct Details {
    #[serde(default)]
    login_fields: Vec<LoginField>,
    #[serde(default)]
    notes_plain: Option<String>,
    #[serde(default)]
    sections: Vec<Section>,
    #[serde(default)]
    password: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct LoginField {
    #[serde(default)]
    value: String,
    #[serde(default)]
    name: String,
    #[serde(default)]
    id: String,
    #[serde(default)]
    field_type: String,
    #[serde(default)]
    designation: String,
}

#[derive(Deserialize)]
struct Section {
    #[serde(default)]
    fields: Vec<SectionField>,
}

#[derive(Deserialize)]
struct SectionField {
    #[serde(default)]
    title: String,
    #[serde(default)]
    id: String,
    #[serde(default)]
    value: Value,
}

fn kind_for(category: &str) -> ItemKind {
    match category {
        "001" | "005" | "111" => ItemKind::Login,
        "002" => ItemKind::Card,
        "004" => ItemKind::Identity,
        "006" => ItemKind::Document,
        "100" => ItemKind::License,
        "101" => ItemKind::Bank,
        "102" => ItemKind::Database,
        "103" => ItemKind::DriverLicense,
        "105" | "107" => ItemKind::Membership,
        "106" => ItemKind::Passport,
        "109" => ItemKind::Wifi,
        "110" => ItemKind::Server,
        "112" => ItemKind::Api,
        "114" => ItemKind::Ssh,
        _ => ItemKind::Note,
    }
}

fn month_year(n: i64) -> Option<String> {
    let (y, m) = (n / 100, n % 100);
    ((1..=12).contains(&m) && (1000..=9999).contains(&y)).then(|| format!("{y:04}-{m:02}"))
}

fn unix_day(secs: i64) -> Option<String> {
    let days = secs.div_euclid(86_400);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    (1..=9999).contains(&y).then(|| format!("{y:04}-{m:02}-{d:02}"))
}

fn section_value(v: &Value) -> Option<(FieldType, String, bool)> {
    let obj = v.as_object()?;
    let (k, inner) = obj.iter().next()?;
    let s = |x: &Value| x.as_str().map(str::to_string).filter(|s| !s.is_empty());
    Some(match k.as_str() {
        "concealed" | "creditCardNumber" => (FieldType::Secret, s(inner)?, false),
        "totp" => (FieldType::Otp, s(inner)?, true),
        "string" | "phone" | "menu" | "creditCardType" | "gender" => (FieldType::Text, s(inner)?, false),
        "url" => (FieldType::Url, s(inner)?, false),
        "email" => (
            FieldType::Email,
            inner
                .get("email_address")
                .and_then(Value::as_str)
                .or_else(|| inner.as_str())
                .map(str::to_string)
                .filter(|s| !s.is_empty())?,
            false,
        ),
        "date" => (FieldType::Date, unix_day(inner.as_i64()?)?, false),
        "monthYear" => (FieldType::Month, month_year(inner.as_i64()?)?, false),
        "address" => {
            let a = inner.as_object()?;
            let parts: Vec<&str> = ["street", "city", "state", "zip", "country"]
                .iter()
                .filter_map(|k| a.get(*k).and_then(Value::as_str))
                .filter(|s| !s.is_empty())
                .collect();
            if parts.is_empty() {
                return None;
            }
            (FieldType::Text, parts.join(", "), false)
        }
        "sshKey" => (
            FieldType::Secret,
            inner.get("privateKey").and_then(Value::as_str).map(str::to_string).filter(|s| !s.is_empty())?,
            false,
        ),
        _ => return None,
    })
}

fn build_item(item: Item, vault_name: &str, idx: usize) -> Result<Option<ImportItem>, ImportRowError> {
    let kind = kind_for(&item.category_uuid);
    let mut fields: BTreeMap<String, FieldValue> = BTreeMap::new();
    let push = |fields: &mut BTreeMap<String, FieldValue>, base: &str, t: FieldType, v: &str| {
        let key = unique_field_key(fields, base);
        push_bounded_field(fields, &key, t, v, idx)
    };
    for lf in &item.details.login_fields {
        if lf.value.is_empty() {
            continue;
        }
        match lf.designation.as_str() {
            "username" => push(&mut fields, "username", FieldType::Text, &lf.value)?,
            "password" => push(&mut fields, "password", FieldType::Secret, &lf.value)?,
            _ => {
                let t = match lf.field_type.as_str() {
                    "P" => FieldType::Secret,
                    "E" => FieldType::Email,
                    "U" => FieldType::Url,
                    _ => FieldType::Text,
                };
                let label = if lf.name.is_empty() { &lf.id } else { &lf.name };
                push(&mut fields, &sanitize_field_key(label, "field"), t, &lf.value)?;
            }
        }
    }
    if let Some(pw) = item.details.password.as_deref().filter(|s| !s.is_empty()) {
        push(&mut fields, "password", FieldType::Secret, pw)?;
    }
    let mut urls: Vec<&str> = Vec::new();
    if !item.overview.url.is_empty() {
        urls.push(&item.overview.url);
    }
    for u in &item.overview.urls {
        if !u.url.is_empty() && !urls.contains(&u.url.as_str()) {
            urls.push(&u.url);
        }
    }
    for (i, u) in urls.iter().enumerate() {
        let key = if i == 0 { "url".to_string() } else { format!("url{}", i + 1) };
        push_bounded_field(&mut fields, &key, FieldType::Url, u, idx)?;
    }
    let mut otp_seen = false;
    for sec in &item.details.sections {
        for f in &sec.fields {
            let Some((t, v, is_otp)) = section_value(&f.value) else {
                continue;
            };
            let base = if is_otp && !otp_seen {
                otp_seen = true;
                "otp".to_string()
            } else {
                let label = if f.title.is_empty() { &f.id } else { &f.title };
                sanitize_field_key(label, "field")
            };
            push(&mut fields, &base, t, &v)?;
        }
    }
    if let Some(n) = item.details.notes_plain.as_deref().filter(|s| !s.is_empty()) {
        push(&mut fields, "notes", FieldType::Note, n)?;
    }
    let mut title = item.overview.title.trim().to_string();
    if title.is_empty() && fields.is_empty() {
        return Ok(None);
    }
    if title.is_empty() {
        title = format!("imported-{}-{idx}", kind.as_str());
    }
    if title.len() > MAX_IMPORT_TITLE_BYTES {
        return Err(ImportRowError {
            index: idx,
            field: "title",
            reason: ImportErrorReason::TitleTooLarge,
        });
    }
    let mut raw_tags: Vec<String> = item.overview.tags.iter().filter(|t| !t.trim().is_empty()).cloned().collect();
    if !vault_name.trim().is_empty() {
        raw_tags.push(vault_name.trim().to_string());
    }
    if item.state == "archived" {
        raw_tags.push("archived".into());
    }
    Ok(Some(ImportItem {
        kind,
        title,
        fields,
        tags: lenient_tags(raw_tags),
        url_match: None,
    }))
}

pub fn parse_1pux(raw: &[u8]) -> Result<ImportParseResult, ImportRowError> {
    let archive = ZipArchive::parse(raw)?;
    let entry = archive.find("export.data").ok_or(ImportRowError {
        index: 0,
        field: "archive",
        reason: ImportErrorReason::InvalidArchive,
    })?;
    let data = archive.read(entry, MAX_EXPORT_DATA_BYTES)?;
    let export: Export = serde_json::from_slice(&data).map_err(|_| ImportRowError {
        index: 0,
        field: "export.data",
        reason: ImportErrorReason::InvalidJson,
    })?;
    let mut res = ImportParseResult::default();
    let mut idx = 0usize;
    for account in export.accounts {
        for vault in account.vaults {
            let vault_name = vault.attrs.name;
            for item in vault.items {
                idx += 1;
                if item.state == "deleted" || item.state == "trashed" {
                    continue;
                }
                if res.items.len() >= MAX_IMPORT_ITEMS {
                    return Err(ImportRowError {
                        index: idx,
                        field: "item",
                        reason: ImportErrorReason::TooManyItems,
                    });
                }
                match build_item(item, &vault_name, idx) {
                    Ok(Some(i)) => res.items.push(i),
                    Ok(None) => {}
                    Err(e) => res.rejected.push(e),
                }
            }
        }
    }
    Ok(res)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::import::zip::tests_support::build_zip;

    fn sample() -> Value {
        serde_json::json!({
            "accounts": [{
                "attrs": {"accountName": "Me"},
                "vaults": [{
                    "attrs": {"name": "Private"},
                    "items": [
                        {
                            "uuid": "a1", "categoryUuid": "001", "state": "active",
                            "overview": {
                                "title": "GitHub", "url": "https://github.com",
                                "urls": [{"label": "", "url": "https://github.com"}, {"label": "gist", "url": "https://gist.github.com"}],
                                "tags": ["dev"]
                            },
                            "details": {
                                "loginFields": [
                                    {"value": "octocat", "name": "login", "fieldType": "T", "designation": "username"},
                                    {"value": "gh-pw-1", "name": "password", "fieldType": "P", "designation": "password"},
                                    {"value": "remember", "name": "Remember Me", "fieldType": "C", "designation": ""}
                                ],
                                "notesPlain": "work account",
                                "sections": [{
                                    "title": "Security", "name": "sec",
                                    "fields": [
                                        {"title": "one-time password", "id": "TOTP_x", "value": {"totp": "otpauth://totp/GitHub?secret=JBSWY3DPEHPK3PXP"}},
                                        {"title": "Recovery codes", "id": "rc", "value": {"concealed": "aaaa-bbbb"}},
                                        {"title": "Linked file", "id": "f", "value": {"file": {"fileName": "x.txt"}}},
                                        {"title": "Expires", "id": "e", "value": {"monthYear": 202712}},
                                        {"title": "Since", "id": "d", "value": {"date": 1700000000}},
                                        {"title": "Contact", "id": "m", "value": {"email": {"email_address": "o@example.com", "provider": null}}}
                                    ]
                                }]
                            }
                        },
                        {"uuid": "a2", "categoryUuid": "005", "state": "archived", "overview": {"title": "Router admin"}, "details": {"password": "r0uter"}},
                        {"uuid": "a3", "categoryUuid": "003", "state": "active", "overview": {"title": "Note"}, "details": {"notesPlain": "hello"}},
                        {"uuid": "a4", "categoryUuid": "114", "state": "active", "overview": {"title": "deploy key"}, "details": {"sections": [{"fields": [{"title": "private key", "id": "private_key", "value": {"sshKey": {"privateKey": "-----BEGIN OPENSSH PRIVATE KEY-----\nAAA\n-----END OPENSSH PRIVATE KEY-----", "metadata": {}}}}]}]}},
                        {"uuid": "a5", "categoryUuid": "001", "state": "active", "overview": {"title": ""}, "details": {}}
                    ]
                }]
            }]
        })
    }

    #[test]
    fn maps_1pux_items() {
        let data = serde_json::to_vec(&sample()).unwrap();
        let z = build_zip(&[("export.attributes", b"{\"version\":3}", false), ("export.data", &data, true)]);
        let res = parse_1pux(&z).unwrap();
        assert!(res.rejected.is_empty(), "{:?}", res.rejected);
        assert_eq!(res.items.len(), 4);
        let gh = &res.items[0];
        assert_eq!(gh.kind, ItemKind::Login);
        assert_eq!(gh.title, "GitHub");
        assert_eq!(gh.fields["username"].as_str(), Some("octocat"));
        assert_eq!(gh.fields["password"].field_type, FieldType::Secret);
        assert_eq!(gh.fields["url"].as_str(), Some("https://github.com"));
        assert_eq!(gh.fields["url2"].as_str(), Some("https://gist.github.com"));
        assert!(!gh.fields.contains_key("url3"));
        assert_eq!(gh.fields["otp"].field_type, FieldType::Otp);
        assert_eq!(gh.fields["recovery_codes"].field_type, FieldType::Secret);
        assert_eq!(gh.fields["expires"].as_str(), Some("2027-12"));
        assert_eq!(gh.fields["since"].as_str(), Some("2023-11-14"));
        assert_eq!(gh.fields["contact"].as_str(), Some("o@example.com"));
        assert_eq!(gh.fields["remember_me"].as_str(), Some("remember"));
        assert!(!gh.fields.contains_key("linked_file"));
        assert_eq!(gh.fields["notes"].as_str(), Some("work account"));
        assert_eq!(gh.tags, vec!["dev", "Private"]);
        let router = &res.items[1];
        assert_eq!(router.fields["password"].as_str(), Some("r0uter"));
        assert!(router.tags.contains(&"archived".to_string()));
        assert_eq!(res.items[2].kind, ItemKind::Note);
        assert_eq!(res.items[3].kind, ItemKind::Ssh);
        assert_eq!(res.items[3].fields["private_key"].field_type, FieldType::Secret);
    }

    #[test]
    fn rejects_bad_archives_without_leaking() {
        let secret = "PUX_SECRET_VALUE_31337";
        let bad_json = format!("{{\"accounts\": [ {secret}");
        let z = build_zip(&[("export.data", bad_json.as_bytes(), true)]);
        let e = parse_1pux(&z).unwrap_err();
        assert_eq!(e.reason, ImportErrorReason::InvalidJson);
        assert!(!format!("{e} {e:?}").contains(secret));
        let z = build_zip(&[("other", b"{}", false)]);
        assert_eq!(parse_1pux(&z).unwrap_err().reason, ImportErrorReason::InvalidArchive);
        assert_eq!(parse_1pux(b"not a zip").unwrap_err().reason, ImportErrorReason::InvalidArchive);
    }

    #[test]
    fn info_zip_fixture() {
        let res = parse_1pux(include_bytes!("../../tests/fixtures/import/sample.1pux")).unwrap();
        assert!(res.rejected.is_empty());
        assert_eq!(res.items.len(), 2);
        let aws = &res.items[0];
        assert_eq!(aws.title, "AWS root");
        assert_eq!(aws.fields["username"].as_str(), Some("root@example.com"));
        assert_eq!(aws.fields["password"].as_str(), Some("aws-pw-ü"));
        assert_eq!(aws.fields["otp"].field_type, FieldType::Otp);
        assert_eq!(aws.fields["notes"].as_str(), Some("break glass only"));
        assert_eq!(aws.tags, vec!["cloud", "Shared Infra"]);
        let visa = &res.items[1];
        assert_eq!(visa.kind, ItemKind::Card);
        assert_eq!(visa.fields["number"].field_type, FieldType::Secret);
        assert_eq!(visa.fields["expiry_date"].as_str(), Some("2030-01"));
    }

    #[test]
    fn unix_day_matches_known_dates() {
        assert_eq!(unix_day(0).as_deref(), Some("1970-01-01"));
        assert_eq!(unix_day(951_782_400).as_deref(), Some("2000-02-29"));
        assert_eq!(unix_day(-86_400).as_deref(), Some("1969-12-31"));
        assert_eq!(month_year(202_013), None);
    }
}
