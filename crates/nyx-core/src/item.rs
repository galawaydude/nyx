#![forbid(unsafe_code)]

//! Vault item schemas, typed fields, tags (OR-Set), lifecycle metadata, and causal `DataOp`s.

use crate::{CoreError, Result};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

pub const MAX_FILE_BYTES: usize = 10 * 1024 * 1024; // 10 MiB
pub const MAX_TAG_LEN: usize = 128;
pub const MAX_TAGS_PER_ITEM: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct ItemId(pub [u8; 16]);

impl ItemId {
    pub fn random() -> Self {
        let mut b = [0u8; 16];
        OsRng.fill_bytes(&mut b);
        Self(b)
    }

    pub fn to_hex(&self) -> String {
        hex::encode(self.0)
    }

    pub fn short_hex(&self) -> String {
        hex::encode(&self.0[..4])
    }

    pub fn from_hex(s: &str) -> Result<Self> {
        let bytes = hex::decode(s).map_err(|e| CoreError::Item(e.to_string()))?;
        let arr: [u8; 16] = bytes
            .try_into()
            .map_err(|_| CoreError::Item("item id must be 16 bytes".into()))?;
        Ok(Self(arr))
    }
}

impl std::fmt::Display for ItemId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.to_hex())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ItemKind {
    Login,
    Card,
    Note,
    Ssh,
    Identity,
    Passkey,
    Api,
    Database,
    Server,
    Wifi,
    License,
    Bank,
    Document,
    Passport,
    DriverLicense,
    Membership,
    Crypto,
    IdDocument,
}

impl ItemKind {
    pub fn parse(s: &str) -> Result<Self> {
        match s.to_ascii_lowercase().as_str() {
            "login" => Ok(Self::Login),
            "card" => Ok(Self::Card),
            "note" => Ok(Self::Note),
            "ssh" => Ok(Self::Ssh),
            "identity" => Ok(Self::Identity),
            "passkey" => Ok(Self::Passkey),
            "api" => Ok(Self::Api),
            "database" | "db" => Ok(Self::Database),
            "server" => Ok(Self::Server),
            "wifi" => Ok(Self::Wifi),
            "license" => Ok(Self::License),
            "bank" => Ok(Self::Bank),
            "document" | "doc" => Ok(Self::Document),
            "passport" => Ok(Self::Passport),
            "driver-license" | "dl" => Ok(Self::DriverLicense),
            "membership" => Ok(Self::Membership),
            "crypto" => Ok(Self::Crypto),
            "id-document" | "id" => Ok(Self::IdDocument),
            other => Err(CoreError::Item(format!("unknown item kind: {other}"))),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Login => "login",
            Self::Card => "card",
            Self::Note => "note",
            Self::Ssh => "ssh",
            Self::Identity => "identity",
            Self::Passkey => "passkey",
            Self::Api => "api",
            Self::Database => "database",
            Self::Server => "server",
            Self::Wifi => "wifi",
            Self::License => "license",
            Self::Bank => "bank",
            Self::Document => "document",
            Self::Passport => "passport",
            Self::DriverLicense => "driver-license",
            Self::Membership => "membership",
            Self::Crypto => "crypto",
            Self::IdDocument => "id-document",
        }
    }

    /// Default field type for known fields on each item schema.
    pub fn default_field_type(self, name: &str) -> FieldType {
        match (self, name) {
            (_, "password" | "cvv" | "pin" | "passphrase" | "private-key" | "private_key" | "credential" | "license-key" | "recovery-phrase" | "connection-string") => FieldType::Secret,
            (Self::Card | Self::Bank | Self::Passport | Self::DriverLicense | Self::IdDocument, "number" | "account-number" | "iban") => FieldType::Secret,
            (Self::Note, "notes") => FieldType::Secret,
            (_, "url" | "admin-console") => FieldType::Url,
            (_, "email") => FieldType::Email,
            (_, "otp" | "totp") => FieldType::Otp,
            (_, "expires" | "expiry" | "birthday" | "issued" | "purchased") => FieldType::Date,
            (_, "file") => FieldType::File,
            (_, "notes") => FieldType::Note,
            _ => FieldType::Text,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum FieldType {
    Text,
    Secret,
    Url,
    Email,
    Otp,
    Month,
    Date,
    Note,
    File,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FieldValue {
    pub field_type: FieldType,
    pub value: Vec<u8>,
    pub filename: Option<String>,
}

impl FieldValue {
    pub fn text(s: impl Into<String>) -> Self {
        Self {
            field_type: FieldType::Text,
            value: s.into().into_bytes(),
            filename: None,
        }
    }

    pub fn secret(s: impl Into<String>) -> Self {
        Self {
            field_type: FieldType::Secret,
            value: s.into().into_bytes(),
            filename: None,
        }
    }

    pub fn typed(field_type: FieldType, s: impl Into<String>) -> Self {
        Self {
            field_type,
            value: s.into().into_bytes(),
            filename: None,
        }
    }

    pub fn file(filename: impl Into<String>, bytes: Vec<u8>) -> Self {
        Self {
            field_type: FieldType::File,
            value: bytes,
            filename: Some(filename.into()),
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        std::str::from_utf8(&self.value).ok()
    }

    pub fn is_secret(&self) -> bool {
        matches!(self.field_type, FieldType::Secret | FieldType::Otp)
    }
}

/// Normalize a hierarchical tag like `"Work / AWS"` -> `("work/aws", "Work/AWS")`.
pub fn normalize_tag(raw: &str) -> Result<(String, String)> {
    let trimmed = raw.trim().trim_start_matches('#');
    if trimmed.is_empty() || trimmed.len() > MAX_TAG_LEN {
        return Err(CoreError::Item("tag length invalid".into()));
    }
    let parts: Vec<&str> = trimmed
        .split('/')
        .map(str::trim)
        .filter(|p| !p.is_empty())
        .collect();
    if parts.is_empty() {
        return Err(CoreError::Item("empty tag segments".into()));
    }
    let display = parts.join("/");
    let folded = display.to_ascii_lowercase();
    Ok((folded, display))
}

/// Causal operations encrypted inside `Data` frames.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum DataOp {
    CreateItem {
        id: ItemId,
        kind: ItemKind,
        title: String,
        fields: BTreeMap<String, FieldValue>,
        tags: Vec<String>,
        favorite: bool,
        created_day: Option<String>,
        expires_day: Option<String>,
        rotation_days: Option<u32>,
    },
    SetTitle {
        id: ItemId,
        title: String,
    },
    SetField {
        id: ItemId,
        name: String,
        value: FieldValue,
        /// Optional YYYY-MM-DD day stamp (for breach/rotation checks; never used for merge ordering).
        changed_day: Option<String>,
    },
    DeleteField {
        id: ItemId,
        name: String,
    },
    SetFavorite {
        id: ItemId,
        favorite: bool,
    },
    TagAdd {
        id: ItemId,
        tag: String,
        /// Unique tag instance token for add-wins Observed-Remove Set semantics.
        token: [u8; 8],
    },
    TagRemove {
        id: ItemId,
        tag: String,
        /// Observed tokens removed by this op; concurrent `TagAdd` with unseen token survives.
        observed_tokens: BTreeSet<[u8; 8]>,
    },
    SetLifecycle {
        id: ItemId,
        expires_day: Option<String>,
        rotation_days: Option<u32>,
    },
    IgnoreFinding {
        id: ItemId,
        kind: String,
        /// Bound hash of the password/field version so a password change automatically clears the ignore.
        bound_hash: [u8; 32],
    },
    UnignoreFinding {
        id: ItemId,
        kind: String,
    },
    SoftDelete {
        id: ItemId,
        deleted_day: Option<String>,
    },
    Restore {
        id: ItemId,
    },
}

/// Historical revision of a single field (encrypted inside the log, materialized in memory on demand).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FieldRevision {
    pub author: nyx_crypto::keys::KeyId,
    pub seq: u64,
    pub value: Option<FieldValue>,
    pub changed_day: Option<String>,
}

/// Materialized view of an item after causal folding.
#[derive(Debug, Clone)]
pub struct ItemView {
    pub id: ItemId,
    pub kind: ItemKind,
    pub title: String,
    pub fields: BTreeMap<String, FieldValue>,
    pub history: BTreeMap<String, Vec<FieldRevision>>,
    pub favorite: bool,
    pub tags: BTreeMap<String, String>, // folded -> display
    pub tag_tokens: BTreeMap<String, BTreeSet<[u8; 8]>>,
    pub deleted: bool,
    pub deleted_day: Option<String>,
    pub password_changed_day: Option<String>,
    pub expires_day: Option<String>,
    pub rotation_days: Option<u32>,
    pub ignored_findings: BTreeMap<String, [u8; 32]>,
}

impl ItemView {
    /// Effective URL matching rule for this item (stored in optional field `url_match`, default `Domain`).
    pub fn url_match_rule(&self) -> crate::origin::MatchRule {
        self.fields
            .get("url_match")
            .and_then(FieldValue::as_str)
            .and_then(crate::origin::MatchRule::parse)
            .unwrap_or_default()
    }

    /// Iterate all URL values on this item (`url`, `url2`, ..., excluding `url_match`).
    pub fn url_values(&self) -> impl Iterator<Item = &str> {
        self.fields.iter().filter_map(|(k, v)| {
            if k != "url_match" && (k == "url" || k.starts_with("url") || v.field_type == FieldType::Url) {
                v.as_str().filter(|s| !s.trim().is_empty())
            } else {
                None
            }
        })
    }

    pub fn display_label(&self) -> String {
        if !self.title.is_empty() {
            return self.title.clone();
        }
        for key in ["username", "email", "url", "host", "ssid"] {
            if let Some(v) = self.fields.get(key).and_then(FieldValue::as_str)
                && !v.is_empty() {
                    return v.to_string();
                }
        }
        format!("{}-{}", self.kind.as_str(), self.id.short_hex())
    }

    /// Match a query containing plain words, `#tag`, and `is:favorite`.
    pub fn matches_query(&self, query: &str) -> bool {
        if query.trim().is_empty() {
            return true;
        }
        for token in query.split_whitespace() {
            if token.eq_ignore_ascii_case("is:favorite") || token.eq_ignore_ascii_case("is:fav") {
                if !self.favorite {
                    return false;
                }
                continue;
            }
            if let Some(tag_q) = token.strip_prefix('#') {
                let folded = tag_q.to_ascii_lowercase();
                let prefix = format!("{folded}/");
                let hit = self
                    .tags
                    .keys()
                    .any(|t| t == &folded || t.starts_with(&prefix));
                if !hit {
                    return false;
                }
                continue;
            }
            let needle = token.to_ascii_lowercase();
            let in_id = self.id.to_hex().starts_with(&needle);
            let in_title = self.title.to_ascii_lowercase().contains(&needle);
            let in_kind = self.kind.as_str().contains(&needle);
            let in_tags = self.tags.keys().any(|t| t.contains(&needle));
            let in_non_secret_fields = self.fields.iter().any(|(_, fv)| {
                !fv.is_secret()
                    && fv.field_type != FieldType::File
                    && fv
                        .as_str()
                        .is_some_and(|s| s.to_ascii_lowercase().contains(&needle))
            });
            if !(in_id || in_title || in_kind || in_tags || in_non_secret_fields) {
                return false;
            }
        }
        true
    }
}
