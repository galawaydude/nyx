#![forbid(unsafe_code)]

//! `.env` file importer producing one `ItemKind::Api` item per file with Secret fields.

use super::{
    ImportErrorReason, ImportItem, ImportParseResult, ImportRowError, MAX_IMPORT_FIELD_BYTES,
    MAX_IMPORT_TITLE_BYTES, push_bounded_field,
};
use nyx_core::item::{FieldType, FieldValue, ItemKind};
use std::collections::BTreeMap;

fn is_valid_env_key(key: &str) -> bool {
    let mut chars = key.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !(first.is_ascii_alphabetic() || first == '_') {
        return false;
    }
    chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn parse_double_quoted(raw: &str, line_idx: usize) -> Result<String, ImportRowError> {
    let mut out = String::new();
    let mut chars = raw.chars();
    let mut closed = false;
    while let Some(c) = chars.next() {
        match c {
            '"' => {
                closed = true;
                break;
            }
            '\\' => match chars.next() {
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some('t') => out.push('\t'),
                Some('"') => out.push('"'),
                Some('\\') => out.push('\\'),
                Some(other) => {
                    out.push('\\');
                    out.push(other);
                }
                None => {
                    return Err(ImportRowError {
                        index: line_idx,
                        field: "value",
                        reason: ImportErrorReason::InvalidEnvSyntax,
                    });
                }
            },
            other => out.push(other),
        }
        if out.len() > MAX_IMPORT_FIELD_BYTES {
            return Err(ImportRowError {
                index: line_idx,
                field: "value",
                reason: ImportErrorReason::FieldTooLarge,
            });
        }
    }
    if !closed {
        return Err(ImportRowError {
            index: line_idx,
            field: "value",
            reason: ImportErrorReason::InvalidEnvSyntax,
        });
    }
    Ok(out)
}

pub fn parse_env_file(input: &str, file_title: &str) -> Result<ImportParseResult, ImportRowError> {
    let text = input.strip_prefix('\u{feff}').unwrap_or(input);
    let title = if file_title.trim().is_empty() {
        "env-secrets".to_string()
    } else if file_title.len() > MAX_IMPORT_TITLE_BYTES {
        return Err(ImportRowError {
            index: 0,
            field: "title",
            reason: ImportErrorReason::TitleTooLarge,
        });
    } else {
        file_title.trim().to_string()
    };

    let mut fields: BTreeMap<String, FieldValue> = BTreeMap::new();
    let mut res = ImportParseResult::default();

    for (line_idx, raw_line) in text.lines().enumerate() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let body = trimmed.strip_prefix("export ").map(str::trim_start).unwrap_or(trimmed);
        let Some((raw_key, raw_val)) = body.split_once('=') else {
            res.rejected.push(ImportRowError {
                index: line_idx + 1,
                field: "line",
                reason: ImportErrorReason::InvalidEnvSyntax,
            });
            continue;
        };
        let key = raw_key.trim();
        if !is_valid_env_key(key) {
            res.rejected.push(ImportRowError {
                index: line_idx + 1,
                field: "key",
                reason: ImportErrorReason::InvalidEnvKey,
            });
            continue;
        }
        let val_trimmed = raw_val.trim_start();
        let parsed_val = if let Some(rest) = val_trimmed.strip_prefix('"') {
            match parse_double_quoted(rest, line_idx + 1) {
                Ok(v) => v,
                Err(e) => {
                    res.rejected.push(e);
                    continue;
                }
            }
        } else if let Some(rest) = val_trimmed.strip_prefix('\'') {
            let Some((inner, _)) = rest.split_once('\'') else {
                res.rejected.push(ImportRowError {
                    index: line_idx + 1,
                    field: "value",
                    reason: ImportErrorReason::InvalidEnvSyntax,
                });
                continue;
            };
            inner.to_string()
        } else {
            // Unquoted value: strip trailing `# comment` when preceded by whitespace.
            let mut end = val_trimmed.len();
            for (pos, ch) in val_trimmed.char_indices() {
                if ch == '#' && pos > 0 && val_trimmed[..pos].ends_with(char::is_whitespace) {
                    end = pos;
                    break;
                }
            }
            val_trimmed[..end].trim_end().to_string()
        };

        if let Err(e) = push_bounded_field(&mut fields, key, FieldType::Secret, &parsed_val, line_idx + 1) {
            res.rejected.push(e);
        }
    }

    if !fields.is_empty() {
        res.items.push(ImportItem {
            kind: ItemKind::Api,
            title,
            fields,
            tags: Vec::new(),
            url_match: None,
        });
    }

    Ok(res)
}
