#![forbid(unsafe_code)]

//! Unencrypted Bitwarden JSON importer.
//! Refuses `"encrypted": true` exports; never leaks field values in errors.

use super::{
    ImportErrorReason, ImportItem, ImportParseResult, ImportRowError, MAX_IMPORT_ITEMS,
    MAX_IMPORT_TITLE_BYTES, clamp_tags, push_bounded_field,
};
use nyx_core::item::{FieldType, FieldValue, ItemKind};
use nyx_core::origin::MatchRule;
use serde::Deserialize;
use std::collections::BTreeMap;

#[derive(Deserialize)]
struct BitwardenExport {
    #[serde(default)]
    encrypted: bool,
    #[serde(default)]
    folders: Vec<BwFolder>,
    #[serde(default)]
    items: Vec<BwItem>,
}

#[derive(Deserialize)]
struct BwFolder {
    id: Option<String>,
    name: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct BwItem {
    #[serde(rename = "type")]
    item_type: u8,
    #[serde(default)]
    name: String,
    notes: Option<String>,
    folder_id: Option<String>,
    #[serde(default)]
    fields: Vec<BwCustomField>,
    login: Option<BwLogin>,
    card: Option<BwCard>,
    identity: Option<BwIdentity>,
    ssh_key: Option<BwSshKey>,
}

#[derive(Deserialize)]
struct BwCustomField {
    name: Option<String>,
    value: Option<String>,
    #[serde(rename = "type", default)]
    field_type: u8,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct BwLogin {
    username: Option<String>,
    password: Option<String>,
    totp: Option<String>,
    #[serde(default)]
    uris: Vec<BwUri>,
    #[serde(default)]
    fido2_credentials: Vec<BwFido2Credential>,
}

#[derive(Deserialize)]
struct BwUri {
    uri: Option<String>,
    #[serde(rename = "match")]
    uri_match: Option<u8>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct BwFido2Credential {
    credential_id: Option<String>,
    rp_id: Option<String>,
    rp_name: Option<String>,
    user_handle: Option<String>,
    user_name: Option<String>,
    key_value: Option<String>,
    key_algorithm: Option<String>,
    creation_date: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct BwCard {
    cardholder_name: Option<String>,
    brand: Option<String>,
    number: Option<String>,
    exp_month: Option<String>,
    exp_year: Option<String>,
    code: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct BwIdentity {
    first_name: Option<String>,
    last_name: Option<String>,
    username: Option<String>,
    company: Option<String>,
    email: Option<String>,
    phone: Option<String>,
    address1: Option<String>,
    city: Option<String>,
    country: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct BwSshKey {
    private_key: Option<String>,
    public_key: Option<String>,
    key_fingerprint: Option<String>,
}

fn map_bw_match_rule(code: Option<u8>) -> Option<MatchRule> {
    match code? {
        0 => Some(MatchRule::Domain),
        1 | 2 | 4 => Some(MatchRule::Host),
        3 => Some(MatchRule::Exact),
        5 => Some(MatchRule::Never),
        _ => None,
    }
}

pub fn parse_bitwarden_json(input: &str) -> Result<ImportParseResult, ImportRowError> {
    let text = input.strip_prefix('\u{feff}').unwrap_or(input);
    let export: BitwardenExport = serde_json::from_str(text).map_err(|_| ImportRowError {
        index: 0,
        field: "json",
        reason: ImportErrorReason::InvalidJson,
    })?;

    if export.encrypted {
        return Err(ImportRowError {
            index: 0,
            field: "encrypted",
            reason: ImportErrorReason::EncryptedExport,
        });
    }
    if export.items.len() > MAX_IMPORT_ITEMS {
        return Err(ImportRowError {
            index: 0,
            field: "items",
            reason: ImportErrorReason::TooManyItems,
        });
    }

    let mut folder_map: BTreeMap<String, String> = BTreeMap::new();
    for f in export.folders {
        if let (Some(id), Some(name)) = (f.id, f.name)
            && !name.trim().is_empty() {
                folder_map.insert(id, name);
            }
    }

    let mut res = ImportParseResult::default();

    for (idx, item) in export.items.into_iter().enumerate() {
        if res.items.len() >= MAX_IMPORT_ITEMS {
            return Err(ImportRowError {
                index: idx,
                field: "items",
                reason: ImportErrorReason::TooManyItems,
            });
        }
        if item.name.len() > MAX_IMPORT_TITLE_BYTES {
            res.rejected.push(ImportRowError {
                index: idx,
                field: "title",
                reason: ImportErrorReason::TitleTooLarge,
            });
            continue;
        }
        let kind = match item.item_type {
            1 => ItemKind::Login,
            2 => ItemKind::Note,
            3 => ItemKind::Card,
            4 => ItemKind::Identity,
            5 => ItemKind::Ssh,
            _ => {
                res.rejected.push(ImportRowError {
                    index: idx,
                    field: "type",
                    reason: ImportErrorReason::InvalidJson,
                });
                continue;
            }
        };

        let mut fields: BTreeMap<String, FieldValue> = BTreeMap::new();
        let mut url_match: Option<MatchRule> = None;
        let mut raw_tags: Vec<String> = Vec::new();
        if let Some(fid) = item.folder_id.as_deref()
            && let Some(fname) = folder_map.get(fid) {
                raw_tags.push(fname.clone());
            }

        let mut row_failed = false;
        if let Some(notes) = item.notes.as_deref().filter(|s| !s.is_empty()) {
            let ft = if kind == ItemKind::Note {
                FieldType::Secret
            } else {
                FieldType::Note
            };
            if let Err(e) = push_bounded_field(&mut fields, "notes", ft, notes, idx) {
                res.rejected.push(e);
                continue;
            }
        }

        let mut passkeys_to_add: Vec<ImportItem> = Vec::new();

        if let Some(login) = item.login {
            if let Some(u) = login.username.as_deref().filter(|s| !s.is_empty())
                && let Err(e) = push_bounded_field(&mut fields, "username", FieldType::Text, u, idx)
                {
                    res.rejected.push(e);
                    row_failed = true;
                }
            if !row_failed
                && let Some(p) = login.password.as_deref().filter(|s| !s.is_empty())
                    && let Err(e) =
                        push_bounded_field(&mut fields, "password", FieldType::Secret, p, idx)
                    {
                        res.rejected.push(e);
                        row_failed = true;
                    }
            if !row_failed
                && let Some(t) = login.totp.as_deref().filter(|s| !s.is_empty())
                    && let Err(e) = push_bounded_field(&mut fields, "otp", FieldType::Otp, t, idx) {
                        res.rejected.push(e);
                        row_failed = true;
                    }
            if !row_failed {
                let mut url_n = 0usize;
                for u in login.uris {
                    if let Some(uri) = u.uri.as_deref().filter(|s| !s.is_empty()) {
                        url_n += 1;
                        let key = if url_n == 1 {
                            "url".to_string()
                        } else {
                            format!("url{url_n}")
                        };
                        if let Err(e) =
                            push_bounded_field(&mut fields, &key, FieldType::Url, uri, idx)
                        {
                            res.rejected.push(e);
                            row_failed = true;
                            break;
                        }
                        if url_match.is_none() {
                            url_match = map_bw_match_rule(u.uri_match);
                        }
                    }
                }
            }

            // Phase 2.9: Map Bitwarden fido2Credentials into ItemKind::Passkey items.
            for cred in login.fido2_credentials {
                let (Some(rp_id), Some(cred_id), Some(key_val)) = (
                    cred.rp_id.as_deref().filter(|s| !s.is_empty()),
                    cred.credential_id.as_deref().filter(|s| !s.is_empty()),
                    cred.key_value.as_deref().filter(|s| !s.is_empty()),
                ) else {
                    continue;
                };
                let mut pk_fields = BTreeMap::new();
                let alg_str = match cred.key_algorithm.as_deref() {
                    Some(a) if a.eq_ignore_ascii_case("ed25519") || a == "-8" => "-8",
                    _ => "-7",
                };
                let pk_ok = push_bounded_field(&mut pk_fields, "rp_id", FieldType::Text, rp_id, idx)
                    .and_then(|()| {
                        push_bounded_field(
                            &mut pk_fields,
                            "credential_id",
                            FieldType::Text,
                            cred_id,
                            idx,
                        )
                    })
                    .and_then(|()| {
                        push_bounded_field(
                            &mut pk_fields,
                            "private_key",
                            FieldType::Secret,
                            key_val,
                            idx,
                        )
                    })
                    .and_then(|()| {
                        push_bounded_field(&mut pk_fields, "alg", FieldType::Text, alg_str, idx)
                    })
                    .and_then(|()| {
                        if let Some(rn) = cred.rp_name.as_deref().filter(|s| !s.is_empty()) {
                            push_bounded_field(&mut pk_fields, "rp_name", FieldType::Text, rn, idx)?;
                        }
                        if let Some(uh) = cred.user_handle.as_deref().filter(|s| !s.is_empty()) {
                            push_bounded_field(
                                &mut pk_fields,
                                "user_handle",
                                FieldType::Text,
                                uh,
                                idx,
                            )?;
                        }
                        if let Some(un) = cred.user_name.as_deref().filter(|s| !s.is_empty()) {
                            push_bounded_field(
                                &mut pk_fields,
                                "user_name",
                                FieldType::Text,
                                un,
                                idx,
                            )?;
                        }
                        if let Some(cd) = cred.creation_date.as_deref().filter(|s| s.len() >= 10) {
                            push_bounded_field(
                                &mut pk_fields,
                                "created_day",
                                FieldType::Date,
                                &cd[..10],
                                idx,
                            )?;
                        }
                        Ok(())
                    });
                if pk_ok.is_ok() {
                    let pk_title = if item.name.is_empty() {
                        format!("passkey-{rp_id}")
                    } else {
                        format!("{} (passkey)", item.name)
                    };
                    if pk_title.len() <= MAX_IMPORT_TITLE_BYTES {
                        passkeys_to_add.push(ImportItem {
                            kind: ItemKind::Passkey,
                            title: pk_title,
                            fields: pk_fields,
                            tags: Vec::new(),
                            url_match: None,
                        });
                    }
                }
            }
        }

        if !row_failed
            && let Some(card) = item.card {
                let pairs = [
                    ("cardholder", FieldType::Text, card.cardholder_name.as_deref()),
                    ("brand", FieldType::Text, card.brand.as_deref()),
                    ("number", FieldType::Secret, card.number.as_deref()),
                    ("exp-month", FieldType::Text, card.exp_month.as_deref()),
                    ("exp-year", FieldType::Text, card.exp_year.as_deref()),
                    ("cvv", FieldType::Secret, card.code.as_deref()),
                ];
                for (k, ft, v) in pairs {
                    if let Some(s) = v.filter(|s| !s.is_empty())
                        && let Err(e) = push_bounded_field(&mut fields, k, ft, s, idx) {
                            res.rejected.push(e);
                            row_failed = true;
                            break;
                        }
                }
            }

        if !row_failed
            && let Some(ident) = item.identity {
                let pairs = [
                    ("first-name", FieldType::Text, ident.first_name.as_deref()),
                    ("last-name", FieldType::Text, ident.last_name.as_deref()),
                    ("username", FieldType::Text, ident.username.as_deref()),
                    ("company", FieldType::Text, ident.company.as_deref()),
                    ("email", FieldType::Email, ident.email.as_deref()),
                    ("phone", FieldType::Text, ident.phone.as_deref()),
                    ("address", FieldType::Text, ident.address1.as_deref()),
                    ("city", FieldType::Text, ident.city.as_deref()),
                    ("country", FieldType::Text, ident.country.as_deref()),
                ];
                for (k, ft, v) in pairs {
                    if let Some(s) = v.filter(|s| !s.is_empty())
                        && let Err(e) = push_bounded_field(&mut fields, k, ft, s, idx) {
                            res.rejected.push(e);
                            row_failed = true;
                            break;
                        }
                }
            }

        if !row_failed
            && let Some(ssh) = item.ssh_key {
                let pairs = [
                    ("private-key", FieldType::Secret, ssh.private_key.as_deref()),
                    ("public-key", FieldType::Text, ssh.public_key.as_deref()),
                    ("fingerprint", FieldType::Text, ssh.key_fingerprint.as_deref()),
                ];
                for (k, ft, v) in pairs {
                    if let Some(s) = v.filter(|s| !s.is_empty())
                        && let Err(e) = push_bounded_field(&mut fields, k, ft, s, idx) {
                            res.rejected.push(e);
                            row_failed = true;
                            break;
                        }
                }
            }

        if !row_failed {
            for cf in item.fields {
                let Some(name) = cf.name.as_deref().map(str::trim).filter(|s| !s.is_empty()) else {
                    continue;
                };
                let Some(val) = cf.value.as_deref().filter(|s| !s.is_empty()) else {
                    continue;
                };
                let ft = match cf.field_type {
                    1 => FieldType::Secret,
                    _ => FieldType::Text,
                };
                if let Err(e) = push_bounded_field(&mut fields, name, ft, val, idx) {
                    res.rejected.push(e);
                    row_failed = true;
                    break;
                }
            }
        }

        if row_failed {
            continue;
        }
        let tags = match clamp_tags(raw_tags, idx) {
            Ok(t) => t,
            Err(e) => {
                res.rejected.push(e);
                continue;
            }
        };
        let title = if item.name.is_empty() {
            format!("bitwarden-item-{idx}")
        } else {
            item.name
        };
        res.items.push(ImportItem {
            kind,
            title,
            fields,
            tags: tags.clone(),
            url_match,
        });
        for mut pk in passkeys_to_add {
            if res.items.len() >= MAX_IMPORT_ITEMS {
                return Err(ImportRowError {
                    index: idx,
                    field: "items",
                    reason: ImportErrorReason::TooManyItems,
                });
            }
            pk.tags = tags.clone();
            res.items.push(pk);
        }
    }

    Ok(res)
}
