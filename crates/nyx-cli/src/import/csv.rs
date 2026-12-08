#![forbid(unsafe_code)]

//! RFC 4180 CSV parser plus 1Password CSV and KeePassXC CSV mappers.
//! Never includes raw input values in error messages.

use super::{
    ImportErrorReason, ImportItem, ImportParseResult, ImportRowError, MAX_IMPORT_FIELD_BYTES,
    MAX_IMPORT_ITEMS, MAX_IMPORT_TITLE_BYTES, clamp_tags, push_bounded_field, url_host,
};
use nyx_core::item::{FieldType, FieldValue, ItemKind};
use std::collections::BTreeMap;

/// Parse an RFC 4180 CSV document (stripping optional UTF-8 BOM, accepting CRLF & LF,
/// supporting quoted fields with `""` escapes and embedded newlines).
pub fn parse_rfc4180(input: &str) -> Result<Vec<Vec<String>>, ImportRowError> {
    let text = input.strip_prefix('\u{feff}').unwrap_or(input);
    let bytes = text.as_bytes();
    let mut rows: Vec<Vec<String>> = Vec::new();
    let mut row: Vec<String> = Vec::new();
    let mut field = String::new();
    let mut i = 0usize;
    let mut row_idx = 0usize;
    let mut in_field_start = true;
    let mut in_quotes = false;

    while i < bytes.len() {
        let ch = text[i..].chars().next().ok_or(ImportRowError {
            index: row_idx,
            field: "csv",
            reason: ImportErrorReason::InvalidCsv,
        })?;
        let ch_len = ch.len_utf8();

        if in_quotes {
            if ch == '"' {
                if i + 1 < bytes.len() && bytes[i + 1] == b'"' {
                    if field.len() + 1 > MAX_IMPORT_FIELD_BYTES {
                        return Err(ImportRowError {
                            index: row_idx,
                            field: "csv",
                            reason: ImportErrorReason::FieldTooLarge,
                        });
                    }
                    field.push('"');
                    i += 2;
                } else {
                    in_quotes = false;
                    i += 1;
                }
            } else {
                if field.len() + ch_len > MAX_IMPORT_FIELD_BYTES {
                    return Err(ImportRowError {
                        index: row_idx,
                        field: "csv",
                        reason: ImportErrorReason::FieldTooLarge,
                    });
                }
                field.push(ch);
                i += ch_len;
            }
            continue;
        }

        if in_field_start && ch == '"' {
            in_quotes = true;
            in_field_start = false;
            i += 1;
            continue;
        }

        match ch {
            ',' => {
                row.push(std::mem::take(&mut field));
                in_field_start = true;
                i += 1;
            }
            '\r' => {
                row.push(std::mem::take(&mut field));
                if !(row.len() == 1 && row[0].is_empty()) {
                    if rows.len() > MAX_IMPORT_ITEMS {
                        return Err(ImportRowError {
                            index: row_idx,
                            field: "csv",
                            reason: ImportErrorReason::TooManyItems,
                        });
                    }
                    rows.push(std::mem::take(&mut row));
                    row_idx += 1;
                } else {
                    row.clear();
                }
                in_field_start = true;
                i += 1;
                if i < bytes.len() && bytes[i] == b'\n' {
                    i += 1;
                }
            }
            '\n' => {
                row.push(std::mem::take(&mut field));
                if !(row.len() == 1 && row[0].is_empty()) {
                    if rows.len() > MAX_IMPORT_ITEMS {
                        return Err(ImportRowError {
                            index: row_idx,
                            field: "csv",
                            reason: ImportErrorReason::TooManyItems,
                        });
                    }
                    rows.push(std::mem::take(&mut row));
                    row_idx += 1;
                } else {
                    row.clear();
                }
                in_field_start = true;
                i += 1;
            }
            _ => {
                if field.len() + ch_len > MAX_IMPORT_FIELD_BYTES {
                    return Err(ImportRowError {
                        index: row_idx,
                        field: "csv",
                        reason: ImportErrorReason::FieldTooLarge,
                    });
                }
                field.push(ch);
                in_field_start = false;
                i += ch_len;
            }
        }
    }

    if in_quotes {
        return Err(ImportRowError {
            index: row_idx,
            field: "csv",
            reason: ImportErrorReason::InvalidCsv,
        });
    }

    if !field.is_empty() || !row.is_empty() {
        row.push(field);
        if !(row.len() == 1 && row[0].is_empty()) {
            if rows.len() > MAX_IMPORT_ITEMS {
                return Err(ImportRowError {
                    index: row_idx,
                    field: "csv",
                    reason: ImportErrorReason::TooManyItems,
                });
            }
            rows.push(row);
        }
    }

    Ok(rows)
}

fn sanitize_unknown_col(raw: &str, col_idx: usize) -> String {
    let mut out = String::new();
    for ch in raw.trim().chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
        } else if matches!(ch, ' ' | '-' | '_' | '.') && !out.ends_with('_') {
            out.push('_');
        }
    }
    let trimmed = out.trim_matches('_').to_string();
    if trimmed.is_empty() {
        format!("col_{col_idx}")
    } else {
        trimmed
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BrowserCsv {
    Chrome,
    Firefox,
}

pub fn parse_browser_csv(input: &str, browser: BrowserCsv) -> Result<ImportParseResult, ImportRowError> {
    let rows = parse_rfc4180(input)?;
    let Some(header_row) = rows.first() else {
        return Ok(ImportParseResult::default());
    };
    let headers: Vec<String> = header_row.iter().map(|h| h.trim().to_ascii_lowercase()).collect();
    let col = |name: &str| headers.iter().position(|h| h == name);
    let (url_c, user_c, pass_c) = (col("url"), col("username"), col("password"));
    if url_c.is_none() || pass_c.is_none() {
        return Err(ImportRowError {
            index: 0,
            field: "header",
            reason: ImportErrorReason::InvalidCsv,
        });
    }
    let (name_c, note_c) = match browser {
        BrowserCsv::Chrome => (col("name"), col("note").or_else(|| col("notes"))),
        BrowserCsv::Firefox => (None, None),
    };
    let realm_c = col("httprealm");
    let mut res = ImportParseResult::default();
    for (idx, row) in rows.iter().enumerate().skip(1) {
        if res.items.len() >= MAX_IMPORT_ITEMS {
            return Err(ImportRowError {
                index: idx,
                field: "row",
                reason: ImportErrorReason::TooManyItems,
            });
        }
        let get = |c: Option<usize>| c.and_then(|i| row.get(i)).map(|s| s.as_str()).unwrap_or("");
        let (url, username, password) = (get(url_c), get(user_c), get(pass_c));
        if url.is_empty() && username.is_empty() && password.is_empty() {
            continue;
        }
        let mut title = get(name_c).trim().to_string();
        if title.is_empty() {
            title = url_host(url).unwrap_or_else(|| format!("imported-login-{idx}"));
        }
        if title.len() > MAX_IMPORT_TITLE_BYTES {
            res.rejected.push(ImportRowError {
                index: idx,
                field: "title",
                reason: ImportErrorReason::TitleTooLarge,
            });
            continue;
        }
        let mut fields: BTreeMap<String, FieldValue> = BTreeMap::new();
        let pushed = (|| {
            if !username.is_empty() {
                push_bounded_field(&mut fields, "username", FieldType::Text, username, idx)?;
            }
            if !password.is_empty() {
                push_bounded_field(&mut fields, "password", FieldType::Secret, password, idx)?;
            }
            if !url.is_empty() {
                push_bounded_field(&mut fields, "url", FieldType::Url, url, idx)?;
            }
            let note = get(note_c);
            if !note.is_empty() {
                push_bounded_field(&mut fields, "notes", FieldType::Note, note, idx)?;
            }
            let realm = get(realm_c);
            if !realm.is_empty() {
                push_bounded_field(&mut fields, "http_realm", FieldType::Text, realm, idx)?;
            }
            Ok::<(), ImportRowError>(())
        })();
        if let Err(e) = pushed {
            res.rejected.push(e);
            continue;
        }
        res.items.push(ImportItem {
            kind: ItemKind::Login,
            title,
            fields,
            tags: Vec::new(),
            url_match: None,
        });
    }
    Ok(res)
}

pub fn parse_1password_csv(input: &str) -> Result<ImportParseResult, ImportRowError> {
    let rows = parse_rfc4180(input)?;
    if rows.is_empty() {
        return Ok(ImportParseResult::default());
    }
    let headers: Vec<String> = rows[0]
        .iter()
        .map(|h| h.trim().to_ascii_lowercase())
        .collect();
    let mut res = ImportParseResult::default();

    for (idx, row) in rows.iter().enumerate().skip(1) {
        if res.items.len() >= MAX_IMPORT_ITEMS {
            return Err(ImportRowError {
                index: idx,
                field: "row",
                reason: ImportErrorReason::TooManyItems,
            });
        }
        let mut title = String::new();
        let mut fields: BTreeMap<String, FieldValue> = BTreeMap::new();
        let mut raw_tags: Vec<String> = Vec::new();
        let mut row_failed = false;

        for (col_idx, header) in headers.iter().enumerate() {
            let val = row.get(col_idx).map(String::as_str).unwrap_or("");
            if val.is_empty() {
                continue;
            }
            match header.as_str() {
                "title" | "name" => {
                    if val.len() > MAX_IMPORT_TITLE_BYTES {
                        res.rejected.push(ImportRowError {
                            index: idx,
                            field: "title",
                            reason: ImportErrorReason::TitleTooLarge,
                        });
                        row_failed = true;
                        break;
                    }
                    title = val.to_string();
                }
                "url" | "website" | "urls" => {
                    if let Err(e) =
                        push_bounded_field(&mut fields, "url", FieldType::Url, val, idx)
                    {
                        res.rejected.push(e);
                        row_failed = true;
                        break;
                    }
                }
                "username" | "user" => {
                    if let Err(e) =
                        push_bounded_field(&mut fields, "username", FieldType::Text, val, idx)
                    {
                        res.rejected.push(e);
                        row_failed = true;
                        break;
                    }
                }
                "password" => {
                    if let Err(e) =
                        push_bounded_field(&mut fields, "password", FieldType::Secret, val, idx)
                    {
                        res.rejected.push(e);
                        row_failed = true;
                        break;
                    }
                }
                "otpauth" | "otp" | "totp" | "one-time password" => {
                    if let Err(e) =
                        push_bounded_field(&mut fields, "otp", FieldType::Otp, val, idx)
                    {
                        res.rejected.push(e);
                        row_failed = true;
                        break;
                    }
                }
                "notes" | "note" => {
                    if let Err(e) =
                        push_bounded_field(&mut fields, "notes", FieldType::Note, val, idx)
                    {
                        res.rejected.push(e);
                        row_failed = true;
                        break;
                    }
                }
                "tags" => {
                    for t in val.split([',', ';']) {
                        let tt = t.trim();
                        if !tt.is_empty() {
                            raw_tags.push(tt.to_string());
                        }
                    }
                }
                _ => {
                    let key = sanitize_unknown_col(header, col_idx);
                    if let Err(e) =
                        push_bounded_field(&mut fields, &key, FieldType::Text, val, idx)
                    {
                        res.rejected.push(e);
                        row_failed = true;
                        break;
                    }
                }
            }
        }

        if row_failed {
            continue;
        }
        if title.is_empty() && fields.is_empty() {
            continue;
        }
        if title.is_empty() {
            title = format!("imported-login-{idx}");
        }
        let tags = match clamp_tags(raw_tags, idx) {
            Ok(t) => t,
            Err(e) => {
                res.rejected.push(e);
                continue;
            }
        };
        res.items.push(ImportItem {
            kind: ItemKind::Login,
            title,
            fields,
            tags,
            url_match: None,
        });
    }

    Ok(res)
}

pub fn parse_keepassxc_csv(input: &str) -> Result<ImportParseResult, ImportRowError> {
    let rows = parse_rfc4180(input)?;
    if rows.is_empty() {
        return Ok(ImportParseResult::default());
    }
    let headers: Vec<String> = rows[0]
        .iter()
        .map(|h| h.trim().to_ascii_lowercase())
        .collect();
    let mut res = ImportParseResult::default();

    for (idx, row) in rows.iter().enumerate().skip(1) {
        if res.items.len() >= MAX_IMPORT_ITEMS {
            return Err(ImportRowError {
                index: idx,
                field: "row",
                reason: ImportErrorReason::TooManyItems,
            });
        }
        let mut title = String::new();
        let mut fields: BTreeMap<String, FieldValue> = BTreeMap::new();
        let mut raw_tags: Vec<String> = Vec::new();
        let mut row_failed = false;

        for (col_idx, header) in headers.iter().enumerate() {
            let val = row.get(col_idx).map(String::as_str).unwrap_or("");
            if val.is_empty() {
                continue;
            }
            match header.as_str() {
                "group" => {
                    let g = val.trim();
                    if !g.is_empty() {
                        raw_tags.push(g.to_string());
                    }
                }
                "title" => {
                    if val.len() > MAX_IMPORT_TITLE_BYTES {
                        res.rejected.push(ImportRowError {
                            index: idx,
                            field: "title",
                            reason: ImportErrorReason::TitleTooLarge,
                        });
                        row_failed = true;
                        break;
                    }
                    title = val.to_string();
                }
                "username" => {
                    if let Err(e) =
                        push_bounded_field(&mut fields, "username", FieldType::Text, val, idx)
                    {
                        res.rejected.push(e);
                        row_failed = true;
                        break;
                    }
                }
                "password" => {
                    if let Err(e) =
                        push_bounded_field(&mut fields, "password", FieldType::Secret, val, idx)
                    {
                        res.rejected.push(e);
                        row_failed = true;
                        break;
                    }
                }
                "url" => {
                    if let Err(e) =
                        push_bounded_field(&mut fields, "url", FieldType::Url, val, idx)
                    {
                        res.rejected.push(e);
                        row_failed = true;
                        break;
                    }
                }
                "notes" => {
                    if let Err(e) =
                        push_bounded_field(&mut fields, "notes", FieldType::Note, val, idx)
                    {
                        res.rejected.push(e);
                        row_failed = true;
                        break;
                    }
                }
                "totp" | "otp" => {
                    if let Err(e) =
                        push_bounded_field(&mut fields, "otp", FieldType::Otp, val, idx)
                    {
                        res.rejected.push(e);
                        row_failed = true;
                        break;
                    }
                }
                _ => {
                    let key = sanitize_unknown_col(header, col_idx);
                    if let Err(e) =
                        push_bounded_field(&mut fields, &key, FieldType::Text, val, idx)
                    {
                        res.rejected.push(e);
                        row_failed = true;
                        break;
                    }
                }
            }
        }

        if row_failed {
            continue;
        }
        if title.is_empty() && fields.is_empty() {
            continue;
        }
        if title.is_empty() {
            title = format!("keepass-entry-{idx}");
        }
        let tags = match clamp_tags(raw_tags, idx) {
            Ok(t) => t,
            Err(e) => {
                res.rejected.push(e);
                continue;
            }
        };
        res.items.push(ImportItem {
            kind: ItemKind::Login,
            title,
            fields,
            tags,
            url_match: None,
        });
    }

    Ok(res)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chrome_csv() {
        let raw = "name,url,username,password,note\r\nGitHub,https://github.com/login,octocat,\"p,w\"\"1\",hi\r\n,https://www.bank.example/,me,pw2,\r\n,,,,\r\n";
        let r = parse_browser_csv(raw, BrowserCsv::Chrome).unwrap();
        assert_eq!(r.items.len(), 2);
        assert_eq!(r.items[0].title, "GitHub");
        assert_eq!(r.items[0].fields["password"].as_str(), Some("p,w\"1"));
        assert_eq!(r.items[0].fields["password"].field_type, FieldType::Secret);
        assert_eq!(r.items[0].fields["notes"].as_str(), Some("hi"));
        assert_eq!(r.items[1].title, "bank.example");
        assert!(!r.items[1].fields.contains_key("notes"));
    }

    #[test]
    fn firefox_csv() {
        let raw = "\"url\",\"username\",\"password\",\"httpRealm\",\"formActionOrigin\",\"guid\",\"timeCreated\",\"timeLastUsed\",\"timePasswordChanged\"\n\"https://accounts.example.com\",\"alice\",\"s3cret\",,\"https://accounts.example.com\",\"{abc}\",\"1700000000000\",\"1700000000000\",\"1700000000000\"\n\"https://intranet.local\",\"bob\",\"pw\",\"Corp Realm\",,\"{def}\",\"1\",\"1\",\"1\"\n";
        let r = parse_browser_csv(raw, BrowserCsv::Firefox).unwrap();
        assert_eq!(r.items.len(), 2);
        assert_eq!(r.items[0].title, "accounts.example.com");
        assert_eq!(r.items[0].fields.len(), 3);
        assert!(!r.items[0].fields.contains_key("guid"));
        assert_eq!(r.items[1].fields["http_realm"].as_str(), Some("Corp Realm"));
    }

    #[test]
    fn browser_csv_requires_known_header() {
        let e = parse_browser_csv("title,secret\nx,y\n", BrowserCsv::Chrome).unwrap_err();
        assert_eq!(e.reason, ImportErrorReason::InvalidCsv);
        assert!(parse_browser_csv("", BrowserCsv::Firefox).unwrap().items.is_empty());
    }
}
