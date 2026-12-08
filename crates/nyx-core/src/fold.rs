#![forbid(unsafe_code)]

//! Clockless, DAG-causal CRDT folding fixing C1 and H4:
//! - Rejects any author who was not an Owner/Editor as-of the frame's `member_heads` (or past removal cutoff)
//! - Derives causality strictly from verified `parents: Vec<FrameHash>` DAG (no trusted embedded clock!)
//! - Merges every LWW register via maximal causal frontier + ONE strict total order `(frame_hash, op_index)`
//!   so causally overwritten values can NEVER resurrect and `sort_by` is mathematically guaranteed transitive.

use crate::frame::{EpochId, FrameBody, FrameHash, FramePayload, SignedFrame, VaultId};
use crate::item::{DataOp, FieldRevision, FieldValue, ItemId, ItemKind, ItemView, normalize_tag};
use crate::membership::MembershipState;
use crate::{CoreError, Result};
use nyx_crypto::keys::KeyId;
use std::collections::{BTreeMap, BTreeSet};
use zeroize::Zeroizing;

/// Unique coordinate of an operation within the verified Data DAG.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct OpId {
    frame: FrameHash,
    op_index: usize,
}

/// Causal LWW register storing the maximal (concurrent) causal frontier.
/// Eliminates non-transitivity completely: any op with a causal descendant is dropped,
/// and remaining concurrent ops break ties via ONE strict total order `OpId`.
struct CausalRegister<T> {
    entries: Vec<(OpId, T)>,
}

impl<T> Default for CausalRegister<T> {
    fn default() -> Self {
        Self {
            entries: Vec::new(),
        }
    }
}

impl<T: Clone> CausalRegister<T> {
    fn insert(&mut self, id: OpId, val: T) {
        self.entries.push((id, val));
    }

    fn resolve(
        &self,
        ancestors: &BTreeMap<FrameHash, BTreeSet<FrameHash>>,
    ) -> Option<T> {
        if self.entries.is_empty() {
            return None;
        }
        // Keep only maximal elements: drop `a` if any `b` causally dominates `a`.
        let mut best: Option<&(OpId, T)> = None;
        for cand in &self.entries {
            let dominated = self.entries.iter().any(|other| {
                if other.0 == cand.0 {
                    return false;
                }
                if other.0.frame == cand.0.frame {
                    other.0.op_index > cand.0.op_index
                } else {
                    ancestors
                        .get(&other.0.frame)
                        .is_some_and(|anc| anc.contains(&cand.0.frame))
                }
            });
            if dominated {
                continue;
            }
            best = match best {
                None => Some(cand),
                Some(cur) if cand.0 > cur.0 => Some(cand),
                Some(cur) => Some(cur),
            };
        }
        best.map(|(_, v)| v.clone())
    }
}

struct ItemAccumulator {
    id: ItemId,
    kind: ItemKind,
    title: CausalRegister<String>,
    fields: BTreeMap<String, CausalRegister<Option<FieldValue>>>,
    history: BTreeMap<String, Vec<(OpId, FieldRevision)>>,
    favorite: CausalRegister<bool>,
    tag_added: BTreeMap<String, BTreeMap<[u8; 8], String>>,
    tag_removed: BTreeMap<String, BTreeSet<[u8; 8]>>,
    deleted: CausalRegister<(bool, Option<String>)>,
    password_changed: CausalRegister<Option<String>>,
    lifecycle: CausalRegister<(Option<String>, Option<u32>)>,
    ignored: BTreeMap<String, CausalRegister<Option<[u8; 32]>>>,
}

/// Folded vault state ready for queries, health checks, and secret brokering.
#[derive(Debug, Clone)]
pub struct VaultView {
    pub vault_id: VaultId,
    pub vault_name: String,
    pub items: BTreeMap<ItemId, ItemView>,
    pub max_author_seq: BTreeMap<KeyId, u64>,
    pub heads: BTreeSet<FrameHash>,
    pub undecrypted_frames: usize,
    pub rejected_frames: usize,
}

impl VaultView {
    /// Deterministically fold encrypted `Data` frames under resolved `MembershipState` and unlocked epoch keys.
    /// Completely order-independent: any permutation of `data_frames` produces the identical `VaultView`.
    pub fn fold(
        membership: &MembershipState,
        data_frames: &[SignedFrame],
        epoch_keys: &BTreeMap<EpochId, Zeroizing<[u8; 32]>>,
    ) -> Result<Self> {
        // Pass 0: Verify signatures on ALL data frames FIRST and record their signed plaintext
        // parent edges BEFORE decryption filtering so undecrypted `cutoff_data_head` pins still
        // preserve pre-demotion ancestors in unlocked epochs (fixes 6C!).
        let mut all_data_parents: BTreeMap<FrameHash, Vec<FrameHash>> = BTreeMap::new();
        let mut raw_verified: BTreeMap<FrameHash, (FramePayload, Vec<DataOp>)> = BTreeMap::new();
        let mut undecrypted = 0usize;
        let mut rejected = 0usize;

        for f in data_frames {
            let Ok((h, payload)) = f.verify_and_decode() else {
                rejected += 1;
                continue;
            };
            if payload.vault_id != membership.vault_id {
                rejected += 1;
                continue;
            }
            let FrameBody::Data(ref d) = payload.body else {
                continue;
            };
            if all_data_parents.contains_key(&h) {
                continue;
            }
            all_data_parents.insert(h, payload.parents.clone());

            if !membership.can_author_data_at_frontier(payload.author, &d.member_heads) {
                rejected += 1;
                continue;
            }
            // Enforce FrontierSnapshot.max_epoch: `member_heads` cannot lag behind `epoch_id.epoch` (6D)!
            let max_frontier_epoch = d
                .member_heads
                .iter()
                .filter_map(|mh| membership.frame_snapshots.get(mh).map(|s| s.max_epoch))
                .max()
                .unwrap_or(0);
            if d.epoch_id.epoch > max_frontier_epoch {
                rejected += 1;
                continue;
            }
            let Some(ek) = epoch_keys.get(&d.epoch_id) else {
                undecrypted += 1;
                continue;
            };
            let ops = match f.decrypt_data_ops(&payload, ek) {
                Ok(o) => o,
                Err(_) => {
                    undecrypted += 1;
                    continue;
                }
            };
            raw_verified.insert(h, (payload, ops));
        }

        // Compute raw data DAG ancestors across ALL signature-verified Data frames (even undecrypted ones!).
        let raw_ancestors = compute_parent_ancestors(&all_data_parents);

        // Enforce R5, R6, N6 & 6A:
        // 1. For EVERY historical `DemotionGap` recorded for `payload.author`, the data frame MUST
        //    satisfy EITHER:
        //      (a) pre-demotion: `h == pin_h || h ∈ raw_ancestors[pin_h]` (for `cutoff_data_head = Some(pin_h)`), OR
        //      (b) post-repromotion: `repromote_frame = Some(prom_h)` AND `member_heads >= prom_h`!
        //    This keeps demotion gaps permanently sealed even after re-promotion (fixes N6)!
        // 2. Enforce data-plane `(author, seq)` uniqueness without cross-namespace comparison against
        //    membership `equivocation_seq` (6A): drop ALL frames with `seq >= min_dup_data_seq`!
        let mut cutoff_filtered: BTreeMap<FrameHash, (FramePayload, Vec<DataOp>)> = BTreeMap::new();
        let mut seen_data_seq: BTreeMap<(KeyId, u64), FrameHash> = BTreeMap::new();
        let mut min_dup_data_seq: BTreeMap<KeyId, u64> = BTreeMap::new();

        for (h, (payload, ops)) in raw_verified {
            let FrameBody::Data(ref d) = payload.body else {
                continue;
            };
            if let Some(gaps) = membership.writer_demotion_gaps.get(&payload.author) {
                let mut ok = true;
                for gap in gaps {
                    let before_demote = match gap.cutoff_data_head {
                        None => false,
                        Some(pin_h) => {
                            h == pin_h
                                || raw_ancestors
                                    .get(&pin_h)
                                    .is_some_and(|anc| anc.contains(&h))
                        }
                    };
                    let after_repromote = gap.repromote_frame.is_some_and(|prom_h| {
                        membership.frontier_is_at_or_after(&d.member_heads, prom_h)
                    });
                    if !before_demote && !after_repromote {
                        ok = false;
                        break;
                    }
                }
                if !ok {
                    rejected += 1;
                    continue;
                }
            }
            if let Some(&prev_h) = seen_data_seq.get(&(payload.author, payload.seq)) {
                if prev_h != h {
                    let e = min_dup_data_seq
                        .entry(payload.author)
                        .or_insert(payload.seq);
                    if payload.seq < *e {
                        *e = payload.seq;
                    }
                }
            } else {
                seen_data_seq.insert((payload.author, payload.seq), h);
            }
            cutoff_filtered.insert(h, (payload, ops));
        }

        // Reject any data frame from a data-equivocating author at or after `min_dup_data_seq` (R5 & 6A)!
        let mut verified: BTreeMap<FrameHash, (FramePayload, Vec<DataOp>)> = BTreeMap::new();
        let mut heads = BTreeSet::new();
        let mut all_parents = BTreeSet::new();
        let mut max_author_seq: BTreeMap<KeyId, u64> = BTreeMap::new();

        for (h, (payload, ops)) in cutoff_filtered {
            if min_dup_data_seq
                .get(&payload.author)
                .is_some_and(|&min_s| payload.seq >= min_s)
            {
                rejected += 1;
                continue;
            }
            heads.insert(h);
            for p in &payload.parents {
                all_parents.insert(*p);
            }
            let e = max_author_seq.entry(payload.author).or_insert(0);
            if payload.seq > *e {
                *e = payload.seq;
            }
            verified.insert(h, (payload, ops));
        }

        for p in all_parents {
            heads.remove(&p);
        }

        // H4: Compute final transitive causal ancestor sets strictly from verified `parents: Vec<FrameHash>`!
        let (topo_order, ancestors, depth) = compute_data_dag(&verified);

        let mut accs: BTreeMap<ItemId, ItemAccumulator> = BTreeMap::new();

        // Pass 1: Process CreateItem ops deterministically in topological order.
        for &h in &topo_order {
            let (payload, ops) = &verified[&h];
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
                    let op_id = OpId {
                        frame: h,
                        op_index: idx,
                    };
                    let acc = accs.entry(*id).or_insert_with(|| ItemAccumulator {
                        id: *id,
                        kind: *kind,
                        title: CausalRegister::default(),
                        fields: BTreeMap::new(),
                        history: BTreeMap::new(),
                        favorite: CausalRegister::default(),
                        tag_added: BTreeMap::new(),
                        tag_removed: BTreeMap::new(),
                        deleted: CausalRegister::default(),
                        password_changed: CausalRegister::default(),
                        lifecycle: CausalRegister::default(),
                        ignored: BTreeMap::new(),
                    });
                    acc.title.insert(op_id, title.clone());
                    acc.favorite.insert(op_id, *favorite);
                    acc.deleted.insert(op_id, (false, None));
                    acc.lifecycle
                        .insert(op_id, (expires_day.clone(), *rotation_days));
                    for (k, v) in fields {
                        acc.fields
                            .entry(k.clone())
                            .or_default()
                            .insert(op_id, Some(v.clone()));
                        acc.history.entry(k.clone()).or_default().push((
                            op_id,
                            FieldRevision {
                                author: payload.author,
                                seq: payload.seq,
                                value: Some(v.clone()),
                                changed_day: created_day.clone(),
                            },
                        ));
                    }
                    if fields.contains_key("password") {
                        acc.password_changed.insert(op_id, created_day.clone());
                    }
                    for (ti, raw_tag) in tags.iter().enumerate() {
                        if let Ok((folded, display)) = normalize_tag(raw_tag) {
                            let mut tok = [0u8; 8];
                            tok[..6].copy_from_slice(&h.0[..6]);
                            tok[6..8].copy_from_slice(&(ti as u16).to_le_bytes());
                            acc.tag_added.entry(folded).or_default().insert(tok, display);
                        }
                    }
                }
            }
        }

        // Pass 2: Insert all mutations into causal registers & OR-Sets.
        for &h in &topo_order {
            let (payload, ops) = &verified[&h];
            for (idx, op) in ops.iter().enumerate() {
                let op_id = OpId {
                    frame: h,
                    op_index: idx,
                };
                match op {
                    DataOp::CreateItem { .. } => {}
                    DataOp::SetTitle { id, title } => {
                        if let Some(a) = accs.get_mut(id) {
                            a.title.insert(op_id, title.clone());
                        }
                    }
                    DataOp::SetField {
                        id,
                        name,
                        value,
                        changed_day,
                    } => {
                        if let Some(a) = accs.get_mut(id) {
                            a.fields
                                .entry(name.clone())
                                .or_default()
                                .insert(op_id, Some(value.clone()));
                            a.history.entry(name.clone()).or_default().push((
                                op_id,
                                FieldRevision {
                                    author: payload.author,
                                    seq: payload.seq,
                                    value: Some(value.clone()),
                                    changed_day: changed_day.clone(),
                                },
                            ));
                            if name == "password" && changed_day.is_some() {
                                a.password_changed.insert(op_id, changed_day.clone());
                            }
                        }
                    }
                    DataOp::DeleteField { id, name } => {
                        if let Some(a) = accs.get_mut(id) {
                            a.fields
                                .entry(name.clone())
                                .or_default()
                                .insert(op_id, None);
                            a.history.entry(name.clone()).or_default().push((
                                op_id,
                                FieldRevision {
                                    author: payload.author,
                                    seq: payload.seq,
                                    value: None,
                                    changed_day: None,
                                },
                            ));
                        }
                    }
                    DataOp::SetFavorite { id, favorite } => {
                        if let Some(a) = accs.get_mut(id) {
                            a.favorite.insert(op_id, *favorite);
                        }
                    }
                    DataOp::TagAdd { id, tag, token } => {
                        if let (Some(a), Ok((folded, display))) =
                            (accs.get_mut(id), normalize_tag(tag))
                        {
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
                                .insert(op_id, (expires_day.clone(), *rotation_days));
                        }
                    }
                    DataOp::IgnoreFinding {
                        id,
                        kind,
                        bound_hash,
                    } => {
                        if let Some(a) = accs.get_mut(id) {
                            a.ignored
                                .entry(kind.clone())
                                .or_default()
                                .insert(op_id, Some(*bound_hash));
                        }
                    }
                    DataOp::UnignoreFinding { id, kind } => {
                        if let Some(a) = accs.get_mut(id) {
                            a.ignored
                                .entry(kind.clone())
                                .or_default()
                                .insert(op_id, None);
                        }
                    }
                    DataOp::SoftDelete { id, deleted_day } => {
                        if let Some(a) = accs.get_mut(id) {
                            a.deleted.insert(op_id, (true, deleted_day.clone()));
                        }
                    }
                    DataOp::Restore { id } => {
                        if let Some(a) = accs.get_mut(id) {
                            a.deleted.insert(op_id, (false, None));
                        }
                    }
                }
            }
        }

        // Materialize ItemViews using causal frontier resolution and strict total ordering for history.
        let mut items = BTreeMap::new();
        for (id, acc) in accs {
            let mut fields = BTreeMap::new();
            for (k, reg) in acc.fields {
                if let Some(Some(v)) = reg.resolve(&ancestors) {
                    fields.insert(k, v);
                }
            }
            let mut history = BTreeMap::new();
            for (k, mut revs) in acc.history {
                // Strict total order: (DAG depth, frame_hash, op_index) — guaranteed transitive!
                revs.sort_by_key(|(op_id, _)| {
                    (depth.get(&op_id.frame).copied().unwrap_or(0), *op_id)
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
                if let Some(Some(bh)) = reg.resolve(&ancestors) {
                    ignored_findings.insert(k, bh);
                }
            }

            let (deleted, deleted_day) = acc.deleted.resolve(&ancestors).unwrap_or((false, None));
            let (expires_day, rotation_days) =
                acc.lifecycle.resolve(&ancestors).unwrap_or((None, None));

            items.insert(
                id,
                ItemView {
                    id: acc.id,
                    kind: acc.kind,
                    title: acc.title.resolve(&ancestors).unwrap_or_default(),
                    fields,
                    history,
                    favorite: acc.favorite.resolve(&ancestors).unwrap_or(false),
                    tags,
                    tag_tokens,
                    deleted,
                    deleted_day,
                    password_changed_day: acc.password_changed.resolve(&ancestors).flatten(),
                    expires_day,
                    rotation_days,
                    ignored_findings,
                },
            );
        }

        Ok(Self {
            vault_id: membership.vault_id,
            vault_name: membership.vault_name.clone(),
            items,
            max_author_seq,
            heads,
            undecrypted_frames: undecrypted,
            rejected_frames: rejected,
        })
    }

    pub fn next_seq(&self, author: KeyId) -> Result<u64> {
        self.max_author_seq
            .get(&author)
            .copied()
            .unwrap_or(0)
            .checked_add(1)
            .ok_or_else(|| CoreError::InvalidFrame("data sequence overflow".into()))
    }

    pub fn live_items(&self) -> Vec<&ItemView> {
        let mut list: Vec<&ItemView> = self.items.values().filter(|i| !i.deleted).collect();
        list.sort_by(|a, b| {
            b.favorite.cmp(&a.favorite).then_with(|| {
                a.display_label()
                    .to_ascii_lowercase()
                    .cmp(&b.display_label().to_ascii_lowercase())
            })
        });
        list
    }

    pub fn deleted_items(&self) -> Vec<&ItemView> {
        self.items.values().filter(|i| i.deleted).collect()
    }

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

/// Compute full ancestor closure over signed plaintext `parents` edges (works even for undecrypted frames).
fn compute_parent_ancestors(
    parents_map: &BTreeMap<FrameHash, Vec<FrameHash>>,
) -> BTreeMap<FrameHash, BTreeSet<FrameHash>> {
    let mut placed = BTreeSet::new();
    let mut ancestors: BTreeMap<FrameHash, BTreeSet<FrameHash>> = BTreeMap::new();
    loop {
        let mut ready: Vec<FrameHash> = parents_map
            .iter()
            .filter(|(h, pars)| {
                !placed.contains(*h)
                    && pars
                        .iter()
                        .all(|p| !parents_map.contains_key(p) || placed.contains(p))
            })
            .map(|(h, _)| *h)
            .collect();
        if ready.is_empty() {
            break;
        }
        ready.sort();
        for h in ready {
            let mut anc = BTreeSet::new();
            for p in &parents_map[&h] {
                if parents_map.contains_key(p) {
                    anc.insert(*p);
                    if let Some(pa) = ancestors.get(p) {
                        anc.extend(pa.iter().copied());
                    }
                }
            }
            ancestors.insert(h, anc);
            placed.insert(h);
        }
    }
    ancestors
}

type DataDagLayout = (
    Vec<FrameHash>,
    BTreeMap<FrameHash, BTreeSet<FrameHash>>,
    BTreeMap<FrameHash, usize>,
);

/// Topological sort, transitive ancestor sets, and DAG depths strictly from verified `parents`.
fn compute_data_dag(verified: &BTreeMap<FrameHash, (FramePayload, Vec<DataOp>)>) -> DataDagLayout {
    let mut order = Vec::with_capacity(verified.len());
    let mut placed = BTreeSet::new();
    let mut ancestors: BTreeMap<FrameHash, BTreeSet<FrameHash>> = BTreeMap::new();
    let mut depth: BTreeMap<FrameHash, usize> = BTreeMap::new();

    while placed.len() < verified.len() {
        let mut ready: Vec<FrameHash> = verified
            .iter()
            .filter(|(h, (p, _))| {
                !placed.contains(*h)
                    && p.parents
                        .iter()
                        .all(|par| !verified.contains_key(par) || placed.contains(par))
            })
            .map(|(h, _)| *h)
            .collect();

        if ready.is_empty() {
            // Break any theoretical hash cycle deterministically by smallest hash.
            if let Some(&h) = verified.keys().find(|h| !placed.contains(*h)) {
                ready.push(h);
            } else {
                break;
            }
        }
        ready.sort();

        for h in ready {
            let (p, _) = &verified[&h];
            let mut anc = BTreeSet::new();
            let mut d = 0usize;
            for par in &p.parents {
                if placed.contains(par) {
                    anc.insert(*par);
                    if let Some(pa) = ancestors.get(par) {
                        anc.extend(pa.iter().copied());
                    }
                    d = d.max(depth.get(par).copied().unwrap_or(0) + 1);
                }
            }
            ancestors.insert(h, anc);
            depth.insert(h, d);
            placed.insert(h);
            order.push(h);
        }
    }

    (order, ancestors, depth)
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
