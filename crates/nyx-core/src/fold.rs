#![forbid(unsafe_code)]

//! Clockless deterministic CRDT folding for `Data` frames and `nyx://` secret reference parsing.

use crate::frame::{DeltaClock, FrameBody, FrameHash, SignedFrame, VaultId};
use crate::item::{DataOp, FieldRevision, FieldValue, ItemId, ItemView, normalize_tag};
use crate::membership::MembershipState;
use crate::{CoreError, Result};
use nyx_crypto::keys::KeyId;
use std::collections::{BTreeMap, BTreeSet};
use zeroize::Zeroizing;

/// Total causal rank for LWW registers without wall clocks.
#[derive(Debug, Clone, PartialEq, Eq)]
struct OpOrder {
    clock: DeltaClock,
    author: KeyId,
    seq: u64,
    frame_hash: FrameHash,
    op_index: usize,
}

impl OpOrder {
    fn beats(&self, current: &Self) -> bool {
        if self.clock.dominates(&current.clock) {
            return true;
        }
        if current.clock.dominates(&self.clock) {
            return false;
        }
        // Concurrent: deterministic total tie-break.
        (self.author, self.seq, self.frame_hash, self.op_index)
            > (current.author, current.seq, current.frame_hash, current.op_index)
    }
}

struct Register<T> {
    value: T,
    order: OpOrder,
}

impl<T> Register<T> {
    fn new(value: T, order: OpOrder) -> Self {
        Self { value, order }
    }

    fn update(&mut self, value: T, order: OpOrder) -> bool {
        if order.beats(&self.order) {
            self.value = value;
            self.order = order;
            true
        } else {
            false
        }
    }
}

struct ItemAccumulator {
    id: ItemId,
    kind: crate::item::ItemKind,
    title: Register<String>,
    fields: BTreeMap<String, Register<Option<FieldValue>>>,
    history: BTreeMap<String, Vec<(OpOrder, FieldRevision)>>,
    favorite: Register<bool>,
    tag_added: BTreeMap<String, BTreeMap<[u8; 8], String>>, // folded -> (token -> display)
    tag_removed: BTreeMap<String, BTreeSet<[u8; 8]>>,
    deleted: Register<(bool, Option<String>)>,
    password_changed: Register<Option<String>>,
    lifecycle: Register<(Option<String>, Option<u32>)>,
    ignored: BTreeMap<String, Register<Option<[u8; 32]>>>,
}

/// Folded vault state ready for queries, health checks, and secret brokering.
#[derive(Debug, Clone)]
pub struct VaultView {
    pub vault_id: VaultId,
    pub vault_name: String,
    pub items: BTreeMap<ItemId, ItemView>,
    pub clock: DeltaClock,
    pub heads: BTreeSet<FrameHash>,
    pub undecrypted_frames: usize,
}

impl VaultView {
    /// Deterministically fold encrypted `Data` frames under resolved `MembershipState` and unlocked epoch keys.
    /// Completely order-independent: shuffling `data_frames` always produces the identical `VaultView`.
    pub fn fold(
        membership: &MembershipState,
        data_frames: &[SignedFrame],
        epoch_keys: &BTreeMap<u64, Zeroizing<[u8; 32]>>,
    ) -> Result<Self> {
        let mut decoded_frames: Vec<(FrameHash, &SignedFrame, DeltaClock, Vec<DataOp>)> = Vec::new();
        let mut seen = BTreeSet::new();
        let mut vault_clock = DeltaClock::default();
        let mut heads = BTreeSet::new();
        let mut all_parents = BTreeSet::new();
        let mut undecrypted = 0usize;

        for f in data_frames {
            if f.payload.vault_id != membership.vault_id {
                continue;
            }
            let FrameBody::Data(ref d) = f.payload.body else {
                continue;
            };
            let h = f.verify()?;
            if !seen.insert(h) {
                continue;
            }
            // Enforce RBAC + anti-equivocation: only Owners/Editors (and RecoveryRoot) not quarantined can write data.
            if membership.quarantined_authors.contains(&f.payload.author) {
                continue;
            }
            let can_write = membership
                .role_of(f.payload.author)
                .is_some_and(|r| r.can_write_items());
            // Note: historical frames from previously active authors whose epoch we hold still fold,
            // unless their role is explicitly Reader/BrokerOnly or quarantined.
            if membership.active_members.contains_key(&f.payload.author) && !can_write {
                continue;
            }

            heads.insert(h);
            for p in &f.payload.parents {
                all_parents.insert(*p);
            }

            let Some(ek) = epoch_keys.get(&d.epoch) else {
                undecrypted += 1;
                continue;
            };
            let ops = match f.decrypt_data_ops(ek) {
                Ok(o) => o,
                Err(_) => {
                    undecrypted += 1;
                    continue;
                }
            };
            vault_clock.merge(&d.clock);
            vault_clock.tick(f.payload.author, f.payload.seq);
            decoded_frames.push((h, f, d.clock.clone(), ops));
        }

        for p in all_parents {
            heads.remove(&p);
        }

        // Canonical sort of frames so creation happens before mutations even in arbitrary arrival order.
        decoded_frames.sort_by_key(|(h, f, _, _)| (f.payload.seq, f.payload.author, *h));

        let mut accs: BTreeMap<ItemId, ItemAccumulator> = BTreeMap::new();

        // Pass 1: apply CreateItem ops first so item kind & base registers exist regardless of arrival order.
        for (h, f, clock, ops) in &decoded_frames {
            for (idx, op) in ops.iter().enumerate() {
                if let DataOp::CreateItem {
                    id,
                    kind,
                    title,
                    fields,
                    tags,
                    favorite,
                    created_day,
                    expires_day,
                    rotation_days,
                } = op
                {
                    let ord = OpOrder {
                        clock: clock.clone(),
                        author: f.payload.author,
                        seq: f.payload.seq,
                        frame_hash: *h,
                        op_index: idx,
                    };
                    accs.entry(*id).or_insert_with(|| {
                        let mut f_map = BTreeMap::new();
                        let mut h_map = BTreeMap::new();
                        for (k, v) in fields {
                            f_map.insert(k.clone(), Register::new(Some(v.clone()), ord.clone()));
                            h_map.insert(
                                k.clone(),
                                vec![(
                                    ord.clone(),
                                    FieldRevision {
                                        author: f.payload.author,
                                        seq: f.payload.seq,
                                        value: Some(v.clone()),
                                        changed_day: created_day.clone(),
                                    },
                                )],
                            );
                        }
                        let mut tag_added: BTreeMap<String, BTreeMap<[u8; 8], String>> = BTreeMap::new();
                        for (ti, raw_tag) in tags.iter().enumerate() {
                            if let Ok((folded, display)) = normalize_tag(raw_tag) {
                                let mut tok = [0u8; 8];
                                tok[..6].copy_from_slice(&h.0[..6]);
                                tok[6..8].copy_from_slice(&(ti as u16).to_le_bytes());
                                tag_added.entry(folded).or_default().insert(tok, display);
                            }
                        }
                        let pw_day = if fields.contains_key("password") {
                            created_day.clone()
                        } else {
                            None
                        };
                        ItemAccumulator {
                            id: *id,
                            kind: *kind,
                            title: Register::new(title.clone(), ord.clone()),
                            fields: f_map,
                            history: h_map,
                            favorite: Register::new(*favorite, ord.clone()),
                            tag_added,
                            tag_removed: BTreeMap::new(),
                            deleted: Register::new((false, None), ord.clone()),
                            password_changed: Register::new(pw_day, ord.clone()),
                            lifecycle: Register::new((expires_day.clone(), *rotation_days), ord),
                            ignored: BTreeMap::new(),
                        }
                    });
                }
            }
        }

        // Pass 2: apply all mutation ops deterministically via LWW/OR-Set rules.
        for (h, f, clock, ops) in &decoded_frames {
            for (idx, op) in ops.iter().enumerate() {
                let ord = OpOrder {
                    clock: clock.clone(),
                    author: f.payload.author,
                    seq: f.payload.seq,
                    frame_hash: *h,
                    op_index: idx,
                };
                match op {
                    DataOp::CreateItem { .. } => {}
                    DataOp::SetTitle { id, title } => {
                        if let Some(a) = accs.get_mut(id) {
                            a.title.update(title.clone(), ord);
                        }
                    }
                    DataOp::SetField {
                        id,
                        name,
                        value,
                        changed_day,
                    } => {
                        if let Some(a) = accs.get_mut(id) {
                            a.history.entry(name.clone()).or_default().push((
                                ord.clone(),
                                FieldRevision {
                                    author: f.payload.author,
                                    seq: f.payload.seq,
                                    value: Some(value.clone()),
                                    changed_day: changed_day.clone(),
                                },
                            ));
                            if name == "password" && changed_day.is_some() {
                                a.password_changed.update(changed_day.clone(), ord.clone());
                            }
                            match a.fields.get_mut(name) {
                                Some(reg) => {
                                    reg.update(Some(value.clone()), ord);
                                }
                                None => {
                                    a.fields
                                        .insert(name.clone(), Register::new(Some(value.clone()), ord));
                                }
                            }
                        }
                    }
                    DataOp::DeleteField { id, name } => {
                        if let Some(a) = accs.get_mut(id) {
                            a.history.entry(name.clone()).or_default().push((
                                ord.clone(),
                                FieldRevision {
                                    author: f.payload.author,
                                    seq: f.payload.seq,
                                    value: None,
                                    changed_day: None,
                                },
                            ));
                            match a.fields.get_mut(name) {
                                Some(reg) => {
                                    reg.update(None, ord);
                                }
                                None => {
                                    a.fields.insert(name.clone(), Register::new(None, ord));
                                }
                            }
                        }
                    }
                    DataOp::SetFavorite { id, favorite } => {
                        if let Some(a) = accs.get_mut(id) {
                            a.favorite.update(*favorite, ord);
                        }
                    }
                    DataOp::TagAdd { id, tag, token } => {
                        if let (Some(a), Ok((folded, display))) = (accs.get_mut(id), normalize_tag(tag)) {
                            a.tag_added.entry(folded).or_default().insert(*token, display);
                        }
                    }
                    DataOp::TagRemove {
                        id,
                        tag,
                        observed_tokens,
                    } => {
                        if let (Some(a), Ok((folded, _))) = (accs.get_mut(id), normalize_tag(tag)) {
                            a.tag_removed
                                .entry(folded)
                                .or_default()
                                .extend(observed_tokens.iter().copied());
                        }
                    }
                    DataOp::SetLifecycle {
                        id,
                        expires_day,
                        rotation_days,
                    } => {
                        if let Some(a) = accs.get_mut(id) {
                            a.lifecycle
                                .update((expires_day.clone(), *rotation_days), ord);
                        }
                    }
                    DataOp::IgnoreFinding {
                        id,
                        kind,
                        bound_hash,
                    } => {
                        if let Some(a) = accs.get_mut(id) {
                            match a.ignored.get_mut(kind) {
                                Some(reg) => {
                                    reg.update(Some(*bound_hash), ord);
                                }
                                None => {
                                    a.ignored
                                        .insert(kind.clone(), Register::new(Some(*bound_hash), ord));
                                }
                            }
                        }
                    }
                    DataOp::UnignoreFinding { id, kind } => {
                        if let Some(a) = accs.get_mut(id) {
                            match a.ignored.get_mut(kind) {
                                Some(reg) => {
                                    reg.update(None, ord);
                                }
                                None => {
                                    a.ignored.insert(kind.clone(), Register::new(None, ord));
                                }
                            }
                        }
                    }
                    DataOp::SoftDelete { id, deleted_day } => {
                        if let Some(a) = accs.get_mut(id) {
                            a.deleted.update((true, deleted_day.clone()), ord);
                        }
                    }
                    DataOp::Restore { id } => {
                        if let Some(a) = accs.get_mut(id) {
                            a.deleted.update((false, None), ord);
                        }
                    }
                }
            }
        }

        // Materialize ItemViews.
        let mut items = BTreeMap::new();
        for (id, acc) in accs {
            let mut fields = BTreeMap::new();
            for (k, reg) in acc.fields {
                if let Some(v) = reg.value {
                    fields.insert(k, v);
                }
            }
            let mut history = BTreeMap::new();
            for (k, mut revs) in acc.history {
                revs.sort_by(|(a, _), (b, _)| {
                    if a.beats(b) {
                        std::cmp::Ordering::Greater
                    } else if b.beats(a) {
                        std::cmp::Ordering::Less
                    } else {
                        std::cmp::Ordering::Equal
                    }
                });
                history.insert(k, revs.into_iter().map(|(_, r)| r).collect());
            }

            let mut tags = BTreeMap::new();
            let mut tag_tokens = BTreeMap::new();
            for (folded, added_map) in acc.tag_added {
                let removed = acc.tag_removed.get(&folded);
                let mut live = BTreeSet::new();
                let mut display = String::new();
                for (tok, disp) in added_map {
                    if !removed.is_some_and(|r| r.contains(&tok)) {
                        live.insert(tok);
                        display = disp;
                    }
                }
                if !live.is_empty() {
                    tags.insert(folded.clone(), display);
                    tag_tokens.insert(folded, live);
                }
            }

            let mut ignored_findings = BTreeMap::new();
            for (k, reg) in acc.ignored {
                if let Some(bh) = reg.value {
                    ignored_findings.insert(k, bh);
                }
            }

            items.insert(
                id,
                ItemView {
                    id: acc.id,
                    kind: acc.kind,
                    title: acc.title.value,
                    fields,
                    history,
                    favorite: acc.favorite.value,
                    tags,
                    tag_tokens,
                    deleted: acc.deleted.value.0,
                    deleted_day: acc.deleted.value.1,
                    password_changed_day: acc.password_changed.value,
                    expires_day: acc.lifecycle.value.0,
                    rotation_days: acc.lifecycle.value.1,
                    ignored_findings,
                },
            );
        }

        Ok(Self {
            vault_id: membership.vault_id,
            vault_name: membership.vault_name.clone(),
            items,
            clock: vault_clock,
            heads,
            undecrypted_frames: undecrypted,
        })
    }

    pub fn live_items(&self) -> Vec<&ItemView> {
        let mut list: Vec<&ItemView> = self.items.values().filter(|i| !i.deleted).collect();
        list.sort_by(|a, b| {
            b.favorite
                .cmp(&a.favorite)
                .then_with(|| a.display_label().to_ascii_lowercase().cmp(&b.display_label().to_ascii_lowercase()))
        });
        list
    }

    pub fn deleted_items(&self) -> Vec<&ItemView> {
        self.items.values().filter(|i| i.deleted).collect()
    }

    /// Resolve a unique live item by exact title (case-insensitive) or hex ID prefix (>= 4 hex chars).
    pub fn find_item(&self, query: &str) -> Result<&ItemView> {
        let q = query.trim();
        let q_lower = q.to_ascii_lowercase();
        let mut matches: Vec<&ItemView> = self
            .items
            .values()
            .filter(|i| !i.deleted)
            .filter(|i| {
                i.title.eq_ignore_ascii_case(q)
                    || (q.len() >= 4 && i.id.to_hex().starts_with(&q_lower))
            })
            .collect();
        match matches.len() {
            0 => Err(CoreError::Item(format!("no item matching '{query}'"))),
            1 => Ok(matches.remove(0)),
            _ => {
                let ids: Vec<String> = matches
                    .iter()
                    .map(|i| format!("{} ({})", i.display_label(), i.id.short_hex()))
                    .collect();
                Err(CoreError::Item(format!(
                    "ambiguous item '{query}', candidates: {}",
                    ids.join(", ")
                )))
            }
        }
    }
}

/// Parsed `nyx://[vault/]item/field` secret reference.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecretRef {
    pub vault: Option<String>,
    pub item: String,
    pub field: String,
}

impl SecretRef {
    pub fn parse(raw: &str) -> Result<Self> {
        let rest = raw
            .strip_prefix("nyx://")
            .ok_or_else(|| CoreError::InvalidRef(format!("reference must start with nyx://: {raw}")))?;
        let parts: Vec<String> = rest
            .split('/')
            .map(percent_decode)
            .collect::<Result<Vec<_>>>()?;
        match parts.as_slice() {
            [item, field] if !item.is_empty() && !field.is_empty() => Ok(Self {
                vault: None,
                item: item.clone(),
                field: field.clone(),
            }),
            [vault, item, field] if !vault.is_empty() && !item.is_empty() && !field.is_empty() => {
                Ok(Self {
                    vault: Some(vault.clone()),
                    item: item.clone(),
                    field: field.clone(),
                })
            }
            _ => Err(CoreError::InvalidRef(format!(
                "expected nyx://[vault/]item/field, got: {raw}"
            ))),
        }
    }

    pub fn is_ref(raw: &str) -> bool {
        raw.starts_with("nyx://")
    }
}

fn percent_decode(s: &str) -> Result<String> {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err(CoreError::InvalidRef("incomplete percent escape".into()));
            }
            let hex_str = std::str::from_utf8(&bytes[i + 1..i + 3])
                .map_err(|_| CoreError::InvalidRef("invalid utf-8 in percent escape".into()))?;
            let val = u8::from_str_radix(hex_str, 16)
                .map_err(|_| CoreError::InvalidRef("invalid hex in percent escape".into()))?;
            out.push(val);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| CoreError::InvalidRef("non-utf8 reference".into()))
}
