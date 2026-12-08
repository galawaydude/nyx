#![forbid(unsafe_code)]

//! RFC 4180 CSV parser plus 1Password CSV and KeePassXC CSV mappers.
//! Never includes raw input values in error messages.

use super::{
    ImportErrorReason, ImportItem, ImportParseResult, ImportRowError, MAX_IMPORT_FIELD_BYTES,
    MAX_IMPORT_ITEMS, MAX_IMPORT_TITLE_BYTES, clamp_tags, push_bounded_field,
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
