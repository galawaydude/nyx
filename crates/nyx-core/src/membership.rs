#![forbid(unsafe_code)]

//! Deterministic causal membership DAG resolver fixing C2, C3, H1-H3, H5, R1-R6, and N1, N4, N6:
//! - Authority-stratified cut-off resolution (N1): cut-offs are accepted strictly from highest
//!   authority first (`tier = 0 RecoveryRoot` > senior Owner > junior Owner), so a cut-off author's
//!   backdated `Remove`/`SetRole` NEVER cuts anyone else.
//! - `RotateRecovery` cut-off & anti-backdating (N4): retires the old recovery key, preferring the
//!   causally deeper / higher-epoch rotation (NEVER attacker-chosen `seq`), and parks on same-frontier forks.
//! - Historical `DemotionGap` preservation across re-promotion (N6): re-promoting a demoted writer
//!   keeps the old `cutoff_data_head` closed and requires post-promotion writes to cite `>= repromote_frame`.

use crate::frame::{
    EpochBundle, EpochId, FrameBody, FrameHash, FramePayload, MemberOp, MemberRole, SignedFrame,
    VaultId, verify_join_consent, wrap_aad,
};
use crate::{CoreError, Result};
use nyx_crypto::kem::{HybridKemPublic, HybridKemSecret, HybridWrapped, hybrid_open};
use nyx_crypto::keys::{KeyId, MemberPublicBundle};
use nyx_crypto::mem::ct_eq;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use zeroize::Zeroizing;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MemberRecord {
    pub bundle: MemberPublicBundle,
    pub role: MemberRole,
    pub device_name: String,
    pub seniority: u64,
    pub added_by: KeyId,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FraudProof {
    pub author: KeyId,
    pub seq: u64,
    pub frame_a: FrameHash,
    pub frame_b: FrameHash,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParkingReason {
    EquivocationDetected(Vec<FraudProof>),
    NeedsCleanTipRotation,
    AwaitingEpochKey(EpochId),
    DeviceRemoved,
}

/// True ancestor-only membership snapshot at a frame `FrameHash`.
#[derive(Debug, Clone, Default)]
pub struct FrontierSnapshot {
    pub roles: BTreeMap<KeyId, MemberRole>,
    pub seniorities: BTreeMap<KeyId, u64>,
    pub recovery_key: Option<KeyId>,
    pub max_epoch: u64,
}

/// A historical demotion or removal gap for an author (N6).
/// Any data frame by this author MUST be either:
/// - `<= cutoff_data_head` (strict ancestor of or equal to the pre-demotion pin), OR
/// - citing `member_heads >= repromote_frame` (strictly after a subsequent re-promotion).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DemotionGap {
    pub demote_frame: FrameHash,
    pub cutoff_data_head: Option<FrameHash>,
    pub repromote_frame: Option<FrameHash>,
}

/// Resolved membership & epoch state computed deterministically from a set of `Member` frames.
#[derive(Debug, Clone)]
pub struct MembershipState {
    pub vault_id: VaultId,
    pub genesis_hash: FrameHash,
    pub vault_name: String,
    pub recovery_root: MemberPublicBundle,
    pub active_members: BTreeMap<KeyId, MemberRecord>,
    pub removed_members: BTreeSet<KeyId>,
    /// Historical demotion & removal gaps per author (preserved across re-promotion, fixes N6 & R5/R6).
    pub writer_demotion_gaps: BTreeMap<KeyId, Vec<DemotionGap>>,
    /// Member ancestors map over verified membership frames (used by `fold` for N6 re-promotion frontier check).
    pub member_ancestors: BTreeMap<FrameHash, BTreeSet<FrameHash>>,
    pub equivocation_seq: BTreeMap<KeyId, u64>,
    pub fraud_proofs: Vec<FraudProof>,
    pub current_epoch_id: EpochId,
    pub epoch_bundles: BTreeMap<EpochId, EpochBundle>,
    pub extra_wraps: BTreeMap<EpochId, Vec<HybridWrapped>>,
    pub needs_rotation: bool,
    pub heads: BTreeSet<FrameHash>,
    pub max_seq: BTreeMap<KeyId, u64>,
    pub frame_snapshots: BTreeMap<FrameHash, FrontierSnapshot>,
}

#[derive(Debug, Clone)]
struct EvalState {
    vault_id: VaultId,
    genesis_hash: FrameHash,
    vault_name: String,
    recovery_root: MemberPublicBundle,
    retired_recovery_keys: BTreeSet<KeyId>,
    active_members: BTreeMap<KeyId, MemberRecord>,
    removed_members: BTreeSet<KeyId>,
    writer_demotion_gaps: BTreeMap<KeyId, Vec<DemotionGap>>,
    current_epoch_id: EpochId,
    epoch_bundles: BTreeMap<EpochId, EpochBundle>,
    extra_wraps: BTreeMap<EpochId, Vec<HybridWrapped>>,
    heads: BTreeSet<FrameHash>,
    max_seq: BTreeMap<KeyId, u64>,
    cleared_fraud: BTreeSet<KeyId>,
    max_epoch: u64,
    next_seniority: u64,
}

impl EvalState {
    fn from_genesis(genesis_hash: FrameHash, genesis: &FramePayload) -> Result<Self> {
        let vault_id = VaultId::from_genesis_hash(genesis_hash);
        let FrameBody::Member(MemberOp::Create {
            vault_name,
            creator,
            creator_name,
            recovery,
            initial_epoch,
            ..
        }) = &genesis.body
        else {
            return Err(CoreError::InvalidFrame("expected Create genesis".into()));
        };
        if genesis.author != creator.sign_key && genesis.author != recovery.sign_key {
            return Err(CoreError::Unauthorized(
                "Create frame author must be creator or recovery root".into(),
            ));
        }
        if initial_epoch.epoch != 0 {
            return Err(CoreError::InvalidFrame("genesis epoch must be 0".into()));
        }
        let mut active_members = BTreeMap::new();
        active_members.insert(
            creator.sign_key,
            MemberRecord {
                bundle: creator.clone(),
                role: MemberRole::Owner,
                device_name: creator_name.clone(),
                seniority: 1,
                added_by: genesis.author,
            },
        );
        let mut epoch_bundles = BTreeMap::new();
        epoch_bundles.insert(initial_epoch.id(), initial_epoch.clone());
        let mut heads = BTreeSet::new();
        heads.insert(genesis_hash);
        let mut max_seq = BTreeMap::new();
        max_seq.insert(genesis.author, genesis.seq);

        Ok(Self {
            vault_id,
            genesis_hash,
            vault_name: vault_name.clone(),
            recovery_root: recovery.clone(),
            retired_recovery_keys: BTreeSet::new(),
            active_members,
            removed_members: BTreeSet::new(),
            writer_demotion_gaps: BTreeMap::new(),
            current_epoch_id: initial_epoch.id(),
            epoch_bundles,
            extra_wraps: BTreeMap::new(),
            heads,
            max_seq,
            cleared_fraud: BTreeSet::new(),
            max_epoch: 0,
            next_seniority: 2,
        })
    }

    fn snapshot(&self) -> FrontierSnapshot {
        FrontierSnapshot {
            roles: self.active_members.iter().map(|(&k, m)| (k, m.role)).collect(),
            seniorities: self
                .active_members
                .iter()
                .map(|(&k, m)| (k, m.seniority))
                .collect(),
            recovery_key: Some(self.recovery_root.sign_key),
            max_epoch: self.max_epoch,
        }
    }

    /// Authority rank `(tier, seniority)` of `author` in this state:
    /// `(0, 0)` for current recovery root, `(1, seniority)` for active Owners, `None` otherwise.
    fn authority_rank(&self, author: KeyId) -> Option<(u8, u64)> {
        if author == self.recovery_root.sign_key {
            return Some((0, 0));
        }
        let rec = self.active_members.get(&author)?;
        if rec.role.can_manage_members() {
            Some((1, rec.seniority))
        } else {
            None
        }
    }

    fn can_act_on_target(&self, author: KeyId, target: KeyId) -> bool {
        if target == self.recovery_root.sign_key {
            return false;
        }
        if author == self.recovery_root.sign_key {
            return true;
        }
        let Some(author_rec) = self.active_members.get(&author) else {
            return false;
        };
        if !author_rec.role.can_manage_members() {
            return false;
        }
        let Some(target_rec) = self.active_members.get(&target) else {
            return false;
        };
        if target_rec.role == MemberRole::Owner {
            author_rec.seniority < target_rec.seniority
        } else {
            true
        }
    }

    fn is_owner_or_recovery(&self, author: KeyId) -> bool {
        self.authority_rank(author).is_some()
    }

    fn authorizes(&self, p: &FramePayload) -> bool {
        let is_rec = p.author == self.recovery_root.sign_key;
        let FrameBody::Member(ref op) = p.body else {
            return false;
        };
        match op {
            MemberOp::Create { .. } => false,
            MemberOp::Add {
                member,
                role,
                join_consent,
                ..
            } => {
                self.is_owner_or_recovery(p.author)
                    && !self.removed_members.contains(&member.sign_key)
                    && !self.active_members.contains_key(&member.sign_key)
                    && verify_join_consent(member.sign_key, self.vault_id, *role, join_consent)
                        .is_ok()
            }
            MemberOp::SetRole { target, .. } => self.can_act_on_target(p.author, *target),
            MemberOp::Remove {
                target, new_epoch, ..
            } => {
                let Some(expected_ep) = self.max_epoch.checked_add(1) else {
                    return false;
                };
                new_epoch.epoch == expected_ep && self.can_act_on_target(p.author, *target)
            }
            MemberOp::RotateEpoch { new_epoch } => {
                let Some(expected_ep) = self.max_epoch.checked_add(1) else {
                    return false;
                };
                new_epoch.epoch == expected_ep && self.is_owner_or_recovery(p.author)
            }
            MemberOp::Rewrap { epoch_id, .. } => {
                self.is_owner_or_recovery(p.author) && self.epoch_bundles.contains_key(epoch_id)
            }
            MemberOp::RotateRecovery {
                new_recovery,
                new_epoch,
            } => {
                let Some(expected_ep) = self.max_epoch.checked_add(1) else {
                    return false;
                };
                is_rec
                    && new_epoch.epoch == expected_ep
                    && !self.retired_recovery_keys.contains(&new_recovery.sign_key)
            }
            MemberOp::ClearFraud { .. } => is_rec,
        }
    }

    fn apply(&mut self, h: FrameHash, p: &FramePayload) -> bool {
        let is_rec = p.author == self.recovery_root.sign_key;
        let FrameBody::Member(ref op) = p.body else {
            return false;
        };
        let mut applied = false;
        match op {
            MemberOp::Create { .. } => {}
            MemberOp::Add {
                member,
                role,
                device_name,
                join_consent,
                rewrap,
            } => {
                if self.is_owner_or_recovery(p.author)
                    && !self.removed_members.contains(&member.sign_key)
                    && !self.active_members.contains_key(&member.sign_key)
                    && verify_join_consent(member.sign_key, self.vault_id, *role, join_consent)
                        .is_ok()
                {
                    let sen = self.next_seniority;
                    self.next_seniority += 1;
                    self.active_members.insert(
                        member.sign_key,
                        MemberRecord {
                            bundle: member.clone(),
                            role: *role,
                            device_name: device_name.clone(),
                            seniority: sen,
                            added_by: p.author,
                        },
                    );
                    if role.can_read_raw_secrets() {
                        if let Some((ep_id, wrapped)) = rewrap {
                            if self.epoch_bundles.contains_key(ep_id) {
                                self.extra_wraps
                                    .entry(*ep_id)
                                    .or_default()
                                    .push(wrapped.clone());
                            }
                        }
                    }
                    applied = true;
                }
            }
            MemberOp::SetRole {
                target,
                role,
                cutoff_data_head,
            } => {
                if self.can_act_on_target(p.author, *target) {
                    if let Some(rec) = self.active_members.get_mut(target) {
                        let was_writer = rec.role.can_write_items();
                        rec.role = *role;
                        if was_writer && !role.can_write_items() {
                            // N6: Append a permanent DemotionGap with cutoff_data_head!
                            self.writer_demotion_gaps
                                .entry(*target)
                                .or_default()
                                .push(DemotionGap {
                                    demote_frame: h,
                                    cutoff_data_head: *cutoff_data_head,
                                    repromote_frame: None,
                                });
                        } else if !was_writer && role.can_write_items() {
                            // N6: On re-promotion, KEEP the old pin and close the gap at `repromote_frame = Some(h)`!
                            if let Some(gaps) = self.writer_demotion_gaps.get_mut(target) {
                                for g in gaps.iter_mut() {
                                    if g.repromote_frame.is_none() {
                                        g.repromote_frame = Some(h);
                                    }
                                }
                            }
                        }
                        applied = true;
                    }
                }
            }
            MemberOp::Remove {
                target,
                cutoff_data_head,
                new_epoch,
            } => {
                if self.can_act_on_target(p.author, *target)
                    && self.active_members.remove(target).is_some()
                {
                    self.removed_members.insert(*target);
                    self.writer_demotion_gaps
                        .entry(*target)
                        .or_default()
                        .push(DemotionGap {
                            demote_frame: h,
                            cutoff_data_head: *cutoff_data_head,
                            repromote_frame: None,
                        });
                    let eid = new_epoch.id();
                    self.epoch_bundles.insert(eid, new_epoch.clone());
                    if new_epoch.epoch > self.max_epoch {
                        self.max_epoch = new_epoch.epoch;
                    }
                    if (eid.epoch, eid.commit)
                        > (self.current_epoch_id.epoch, self.current_epoch_id.commit)
                    {
                        self.current_epoch_id = eid;
                    }
                    applied = true;
                }
            }
            MemberOp::RotateEpoch { new_epoch } => {
                if self.is_owner_or_recovery(p.author) {
                    let eid = new_epoch.id();
                    self.epoch_bundles.insert(eid, new_epoch.clone());
                    if new_epoch.epoch > self.max_epoch {
                        self.max_epoch = new_epoch.epoch;
                    }
                    if (eid.epoch, eid.commit)
                        > (self.current_epoch_id.epoch, self.current_epoch_id.commit)
                    {
                        self.current_epoch_id = eid;
                    }
                    applied = true;
                }
            }
            MemberOp::Rewrap { epoch_id, wraps } => {
                if self.is_owner_or_recovery(p.author) && self.epoch_bundles.contains_key(epoch_id)
                {
                    self.extra_wraps
                        .entry(*epoch_id)
                        .or_default()
                        .extend(wraps.iter().cloned());
                    applied = true;
                }
            }
            MemberOp::RotateRecovery {
                new_recovery,
                new_epoch,
            } => {
                if is_rec && !self.retired_recovery_keys.contains(&new_recovery.sign_key) {
                    self.retired_recovery_keys
                        .insert(self.recovery_root.sign_key);
                    self.recovery_root = new_recovery.clone();
                    let eid = new_epoch.id();
                    self.epoch_bundles.insert(eid, new_epoch.clone());
                    if new_epoch.epoch > self.max_epoch {
                        self.max_epoch = new_epoch.epoch;
                    }
                    if (eid.epoch, eid.commit)
                        > (self.current_epoch_id.epoch, self.current_epoch_id.commit)
                    {
                        self.current_epoch_id = eid;
                    }
                    applied = true;
                }
            }
            MemberOp::ClearFraud { target } => {
                if is_rec {
                    self.cleared_fraud.insert(*target);
                    applied = true;
                }
            }
        }
        if applied {
            for par in &p.parents {
                self.heads.remove(par);
            }
            self.heads.insert(h);
            let se = self.max_seq.entry(p.author).or_insert(0);
            if p.seq > *se {
                *se = p.seq;
            }
        }
        applied
    }
}

#[derive(Debug, Clone)]
enum CutoffKind {
    Remove { target: KeyId },
    DemoteOwner { target: KeyId },
    RotateRecovery { old_recovery: KeyId, parent_epoch: u64, anc_count: usize },
}

impl MembershipState {
    pub fn resolve(frames: &[SignedFrame]) -> Result<Self> {
        Self::resolve_for_vault(None, frames)
    }

    pub fn resolve_for_vault(
        expected_vault_id: Option<VaultId>,
        frames: &[SignedFrame],
    ) -> Result<Self> {
        let mut by_hash: BTreeMap<FrameHash, FramePayload> = BTreeMap::new();
        for f in frames {
            let Ok((h, p)) = f.verify_and_decode() else {
                continue;
            };
            if matches!(p.body, FrameBody::Member(_)) {
                by_hash.entry(h).or_insert(p);
            }
        }

        let mut creates: Vec<(FrameHash, &FramePayload)> = by_hash
            .iter()
            .filter(|(_, p)| matches!(p.body, FrameBody::Member(MemberOp::Create { .. })))
            .map(|(h, p)| (*h, p))
            .collect();
        creates.sort_by_key(|(h, _)| *h);

        let (genesis_hash, genesis_payload) = match expected_vault_id {
            Some(vid) => creates
                .into_iter()
                .find(|(h, _)| VaultId::from_genesis_hash(*h) == vid)
                .ok_or_else(|| {
                    CoreError::InvalidFrame(format!("missing pinned genesis for vault {vid}"))
                })?,
            None => {
                if creates.len() != 1 {
                    return Err(CoreError::InvalidFrame(format!(
                        "expected exactly 1 genesis Create frame, found {}",
                        creates.len()
                    )));
                }
                creates[0]
            }
        };

        let vault_id = VaultId::from_genesis_hash(genesis_hash);
        let mut valid_nodes: BTreeMap<FrameHash, FramePayload> = BTreeMap::new();
        valid_nodes.insert(genesis_hash, genesis_payload.clone());
        for (h, p) in &by_hash {
            if *h == genesis_hash
                || matches!(p.body, FrameBody::Member(MemberOp::Create { .. }))
                || p.vault_id != vault_id
            {
                continue;
            }
            valid_nodes.insert(*h, p.clone());
        }

        // Topological sort NEVER uses attacker-chosen `seq` (fixes N4 ordering bias)!
        let (topo, ancestors) = topological_dag(genesis_hash, &valid_nodes);

        let mut active_set: BTreeSet<FrameHash> = topo.iter().copied().collect();
        let mut equivocation_seq: BTreeMap<KeyId, u64> = BTreeMap::new();
        let mut fraud_proofs: Vec<FraudProof> = Vec::new();
        let mut final_eval = EvalState::from_genesis(genesis_hash, genesis_payload)?;
        let mut snapshots: BTreeMap<FrameHash, FrontierSnapshot> = BTreeMap::new();

        for _round in 0..8 {
            // 1. Evaluate true ancestor-only authorization & authority rank for every frame in `active_set`.
            let mut locally_valid: BTreeSet<FrameHash> = BTreeSet::new();
            let mut author_rank_at: BTreeMap<FrameHash, (u8, u64)> = BTreeMap::new();
            let mut parent_epoch_at: BTreeMap<FrameHash, u64> = BTreeMap::new();
            locally_valid.insert(genesis_hash);

            for &h in &topo {
                if h == genesis_hash || !active_set.contains(&h) {
                    continue;
                }
                let p = &valid_nodes[&h];
                let anc_subset: BTreeSet<FrameHash> = ancestors[&h]
                    .iter()
                    .copied()
                    .filter(|a| locally_valid.contains(a))
                    .collect();
                let anc_state = replay_subset(
                    genesis_hash,
                    genesis_payload,
                    &topo,
                    &valid_nodes,
                    &anc_subset,
                )?;
                if anc_state.authorizes(p) {
                    if let Some(rank) = anc_state.authority_rank(p.author) {
                        author_rank_at.insert(h, rank);
                        parent_epoch_at.insert(h, anc_state.max_epoch);
                        locally_valid.insert(h);
                    }
                }
            }

            // 2. Collect candidate cut-offs from `locally_valid` and resolve them in STRICT AUTHORITY
            //    ORDER (highest authority first, NEVER attacker-chosen `seq`!), so a cut-off author's
            //    frames NEVER cut anyone else (fixes N1 & N4)!
            let mut cutoff_candidates: Vec<(FrameHash, (u8, u64), KeyId, CutoffKind)> = Vec::new();
            let mut promote_owner_frames: BTreeMap<KeyId, Vec<FrameHash>> = BTreeMap::new();

            for &h in &topo {
                if h == genesis_hash || !locally_valid.contains(&h) {
                    continue;
                }
                let p = &valid_nodes[&h];
                let Some(&rank) = author_rank_at.get(&h) else {
                    continue;
                };
                match &p.body {
                    FrameBody::Member(MemberOp::Remove { target, .. }) => {
                        cutoff_candidates.push((h, rank, p.author, CutoffKind::Remove { target: *target }));
                    }
                    FrameBody::Member(MemberOp::SetRole { target, role, .. }) => {
                        if !role.can_manage_members() {
                            cutoff_candidates.push((
                                h,
                                rank,
                                p.author,
                                CutoffKind::DemoteOwner { target: *target },
                            ));
                        } else {
                            promote_owner_frames.entry(*target).or_default().push(h);
                        }
                    }
                    FrameBody::Member(MemberOp::RotateRecovery { .. }) => {
                        cutoff_candidates.push((
                            h,
                            rank,
                            p.author,
                            CutoffKind::RotateRecovery {
                                old_recovery: p.author,
                                parent_epoch: parent_epoch_at[&h],
                                anc_count: ancestors[&h].len(),
                            },
                        ));
                    }
                    _ => {}
                }
            }

            // Strict total sort key (guaranteed transitive!):
            // 1. Highest authority rank first (`(0, 0)` recovery root, then creator `(1, 1)`, ...)
            // 2. Within the same rank, `RotateRecovery` first ordered by deepest `(Reverse(parent_epoch), Reverse(anc_count))`
            //    so legitimate newer recovery rotations ALWAYS beat backdated ones (N4)
            // 3. Then `Remove` / `DemoteOwner` ordered deterministically by `(anc_count, hash)`
            cutoff_candidates.sort_by_key(|(ch, rank, _, kind)| match kind {
                CutoffKind::RotateRecovery {
                    parent_epoch,
                    anc_count,
                    ..
                } => (
                    rank.0,
                    rank.1,
                    0u8,
                    std::cmp::Reverse(*parent_epoch),
                    std::cmp::Reverse(*anc_count),
                    *ch,
                ),
                CutoffKind::Remove { .. } | CutoffKind::DemoteOwner { .. } => (
                    rank.0,
                    rank.1,
                    1u8,
                    std::cmp::Reverse(0u64),
                    std::cmp::Reverse(ancestors[ch].len()),
                    *ch,
                ),
            });

            let mut accepted_removes: BTreeMap<KeyId, Vec<FrameHash>> = BTreeMap::new();
            let mut accepted_demotes: BTreeMap<KeyId, Vec<FrameHash>> = BTreeMap::new();
            let mut accepted_rec_rotations: BTreeMap<KeyId, Vec<(FrameHash, u64, usize)>> =
                BTreeMap::new();
            let mut recovery_fork_proofs: Vec<FraudProof> = Vec::new();

            for (ch, _rank, author, kind) in cutoff_candidates {
                // N1: Check whether `author` is ALREADY cut off by a higher-authority accepted cut-off!
                if is_frame_cut_off(
                    ch,
                    author,
                    &ancestors,
                    &accepted_removes,
                    &accepted_demotes,
                    &promote_owner_frames,
                    &accepted_rec_rotations,
                ) {
                    continue;
                }
                match kind {
                    CutoffKind::Remove { target } => {
                        accepted_removes.entry(target).or_default().push(ch);
                    }
                    CutoffKind::DemoteOwner { target } => {
                        accepted_demotes.entry(target).or_default().push(ch);
                    }
                    CutoffKind::RotateRecovery {
                        old_recovery,
                        parent_epoch,
                        anc_count,
                    } => {
                        // N4: If `old_recovery` already has a winning RotateRecovery at the EXACT
                        // same `(parent_epoch, anc_count)` (true simultaneous fork by compromised
                        // recovery key), flag recovery equivocation loudly instead of picking silently!
                        if let Some(prev_list) = accepted_rec_rotations.get(&old_recovery) {
                            if let Some(&(prev_h, prev_ep, prev_ac)) = prev_list.first() {
                                if prev_ep == parent_epoch && prev_ac == anc_count && prev_h != ch {
                                    recovery_fork_proofs.push(FraudProof {
                                        author: old_recovery,
                                        seq: valid_nodes[&ch].seq,
                                        frame_a: prev_h,
                                        frame_b: ch,
                                    });
                                }
                                // Either way, `prev_h` already retired `old_recovery` -> do not accept `ch`!
                                continue;
                            }
                        }
                        accepted_rec_rotations.entry(old_recovery).or_default().push((
                            ch,
                            parent_epoch,
                            anc_count,
                        ));
                    }
                }
            }

            // 3. Filter `locally_valid` using ONLY surviving accepted cut-offs!
            let mut pruned = BTreeSet::new();
            pruned.insert(genesis_hash);
            for &h in &topo {
                if h == genesis_hash || !locally_valid.contains(&h) {
                    continue;
                }
                let p = &valid_nodes[&h];
                if is_frame_cut_off(
                    h,
                    p.author,
                    &ancestors,
                    &accepted_removes,
                    &accepted_demotes,
                    &promote_owner_frames,
                    &accepted_rec_rotations,
                ) {
                    continue;
                }
                pruned.insert(h);
            }

            // 4. Member-scoped equivocation detection ONLY over surviving non-cut-off frames (R4).
            let mut seen_author_seq: BTreeMap<(KeyId, u64), FrameHash> = BTreeMap::new();
            let mut new_eq_seq: BTreeMap<KeyId, u64> = BTreeMap::new();
            let mut new_fraud: Vec<FraudProof> = recovery_fork_proofs;
            for &h in &topo {
                if !pruned.contains(&h) {
                    continue;
                }
                let p = &valid_nodes[&h];
                let key = (p.author, p.seq);
                if let Some(&prev_h) = seen_author_seq.get(&key) {
                    if prev_h != h {
                        new_fraud.push(FraudProof {
                            author: p.author,
                            seq: p.seq,
                            frame_a: prev_h,
                            frame_b: h,
                        });
                        let e = new_eq_seq.entry(p.author).or_insert(p.seq);
                        if p.seq < *e {
                            *e = p.seq;
                        }
                    }
                } else {
                    seen_author_seq.insert(key, h);
                }
            }

            let mut final_pruned = BTreeSet::new();
            for &h in &pruned {
                let p = &valid_nodes[&h];
                if new_eq_seq.get(&p.author).is_some_and(|&fs| p.seq >= fs) {
                    continue;
                }
                final_pruned.insert(h);
            }

            equivocation_seq = new_eq_seq;
            fraud_proofs = new_fraud;

            if final_pruned == active_set {
                final_eval = replay_subset(
                    genesis_hash,
                    genesis_payload,
                    &topo,
                    &valid_nodes,
                    &final_pruned,
                )?;
                snapshots.clear();
                for &h in &topo {
                    if !final_pruned.contains(&h) {
                        continue;
                    }
                    let mut incl_set: BTreeSet<FrameHash> = ancestors[&h]
                        .iter()
                        .copied()
                        .filter(|a| final_pruned.contains(a))
                        .collect();
                    incl_set.insert(h);
                    let st = replay_subset(
                        genesis_hash,
                        genesis_payload,
                        &topo,
                        &valid_nodes,
                        &incl_set,
                    )?;
                    snapshots.insert(h, st.snapshot());
                }
                break;
            }
            active_set = final_pruned;
        }

        let active_fraud: Vec<FraudProof> = fraud_proofs
            .into_iter()
            .filter(|fp| !final_eval.cleared_fraud.contains(&fp.author))
            .collect();

        let mut state = Self {
            vault_id: final_eval.vault_id,
            genesis_hash: final_eval.genesis_hash,
            vault_name: final_eval.vault_name,
            recovery_root: final_eval.recovery_root,
            active_members: final_eval.active_members,
            removed_members: final_eval.removed_members,
            writer_demotion_gaps: final_eval.writer_demotion_gaps,
            member_ancestors: ancestors,
            equivocation_seq,
            fraud_proofs: active_fraud,
            current_epoch_id: final_eval.current_epoch_id,
            epoch_bundles: final_eval.epoch_bundles,
            extra_wraps: final_eval.extra_wraps,
            needs_rotation: false,
            heads: final_eval.heads,
            max_seq: final_eval.max_seq,
            frame_snapshots: snapshots,
        };

        let allowed_fps: BTreeSet<[u8; 32]> = state
            .active_kem_recipients()
            .into_iter()
            .map(HybridKemPublic::fingerprint)
            .collect();
        if let Some(cur_bundle) = state.epoch_bundles.get(&state.current_epoch_id) {
            let extra = state
                .extra_wraps
                .get(&state.current_epoch_id)
                .into_iter()
                .flat_map(|v| v.iter());
            state.needs_rotation = cur_bundle
                .wraps
                .iter()
                .chain(extra)
                .any(|w| !allowed_fps.contains(&w.recipient_fp));
        }

        Ok(state)
    }

    pub fn current_epoch(&self) -> u64 {
        self.current_epoch_id.epoch
    }

    pub fn is_active_member(&self, key: KeyId) -> bool {
        self.active_members.contains_key(&key) || key == self.recovery_root.sign_key
    }

    pub fn is_active_net_peer(&self, net_key: KeyId) -> bool {
        self.active_members
            .values()
            .any(|m| m.bundle.net_key == net_key)
    }

    pub fn role_of(&self, key: KeyId) -> Option<MemberRole> {
        if key == self.recovery_root.sign_key {
            return Some(MemberRole::Owner);
        }
        self.active_members.get(&key).map(|m| m.role)
    }

    pub fn can_author_data_at_frontier(&self, author: KeyId, member_heads: &[FrameHash]) -> bool {
        if member_heads.is_empty() {
            return false;
        }
        for mh in member_heads {
            let Some(snap) = self.frame_snapshots.get(mh) else {
                return false;
            };
            let allowed = snap.recovery_key == Some(author)
                || snap
                    .roles
                    .get(&author)
                    .is_some_and(|r| r.can_write_items());
            if !allowed {
                return false;
            }
        }
        true
    }

    /// True if every `mh` in `member_heads` is equal to or descends from `required_frame` (N6).
    pub fn frontier_is_at_or_after(
        &self,
        member_heads: &[FrameHash],
        required_frame: FrameHash,
    ) -> bool {
        !member_heads.is_empty()
            && member_heads.iter().all(|&mh| {
                mh == required_frame
                    || self
                        .member_ancestors
                        .get(&mh)
                        .is_some_and(|anc| anc.contains(&required_frame))
            })
    }

    pub fn next_seq(&self, author: KeyId) -> Result<u64> {
        self.max_seq
            .get(&author)
            .copied()
            .unwrap_or(0)
            .checked_add(1)
            .ok_or_else(|| CoreError::InvalidFrame("sequence number overflow".into()))
    }

    pub fn active_kem_recipients(&self) -> Vec<&HybridKemPublic> {
        let mut out: Vec<&HybridKemPublic> = self
            .active_members
            .values()
            .filter(|m| m.role.can_read_raw_secrets())
            .map(|m| &m.bundle.kem_key)
            .collect();
        out.push(&self.recovery_root.kem_key);
        out
    }

    pub fn derive_epoch_keys(
        &self,
        kem_secret: &HybridKemSecret,
    ) -> BTreeMap<EpochId, Zeroizing<[u8; 32]>> {
        let mut keys: BTreeMap<EpochId, Zeroizing<[u8; 32]>> = BTreeMap::new();
        let my_fp = kem_secret.public().fingerprint();

        for (&ep_id, bundle) in &self.epoch_bundles {
            let aad = wrap_aad(ep_id);
            let all_wraps = bundle
                .wraps
                .iter()
                .chain(self.extra_wraps.get(&ep_id).into_iter().flat_map(|v| v.iter()));
            for w in all_wraps {
                if !ct_eq(&w.recipient_fp, &my_fp) {
                    continue;
                }
                if let Ok(pt) = hybrid_open(kem_secret, &aad, w) {
                    if let Ok(arr) = <[u8; 32]>::try_from(pt.as_slice()) {
                        let check = EpochBundle::compute_commit(ep_id.epoch, &arr);
                        if ct_eq(&check, &ep_id.commit) {
                            keys.insert(ep_id, Zeroizing::new(arr));
                            break;
                        }
                    }
                }
            }
        }

        loop {
            let mut newly_found = Vec::new();
            for (&ep_id, cur_key) in &keys {
                if let Some(bundle) = self.epoch_bundles.get(&ep_id) {
                    if let Ok(Some((prev_id, prev_key))) = bundle.unwrap_backlink(cur_key) {
                        if !keys.contains_key(&prev_id) {
                            let check = EpochBundle::compute_commit(prev_id.epoch, &prev_key);
                            if ct_eq(&check, &prev_id.commit) {
                                newly_found.push((prev_id, prev_key));
                            }
                        }
                    }
                }
            }
            if newly_found.is_empty() {
                break;
            }
            for (pid, pk) in newly_found {
                keys.insert(pid, pk);
            }
        }

        keys
    }

    pub fn check_parking(
        &self,
        my_id: KeyId,
        unlocked_epochs: &BTreeMap<EpochId, Zeroizing<[u8; 32]>>,
    ) -> Option<ParkingReason> {
        if !self.fraud_proofs.is_empty() {
            return Some(ParkingReason::EquivocationDetected(
                self.fraud_proofs.clone(),
            ));
        }
        if !self.is_active_member(my_id) {
            return Some(ParkingReason::DeviceRemoved);
        }
        if self.needs_rotation {
            return Some(ParkingReason::NeedsCleanTipRotation);
        }
        if !unlocked_epochs.contains_key(&self.current_epoch_id) {
            return Some(ParkingReason::AwaitingEpochKey(self.current_epoch_id));
        }
        None
    }
}

#[allow(clippy::too_many_arguments)]
fn is_frame_cut_off(
    h: FrameHash,
    author: KeyId,
    ancestors: &BTreeMap<FrameHash, BTreeSet<FrameHash>>,
    accepted_removes: &BTreeMap<KeyId, Vec<FrameHash>>,
    accepted_demotes: &BTreeMap<KeyId, Vec<FrameHash>>,
    promote_owner_frames: &BTreeMap<KeyId, Vec<FrameHash>>,
    accepted_rec_rotations: &BTreeMap<KeyId, Vec<(FrameHash, u64, usize)>>,
) -> bool {
    if accepted_removes
        .get(&author)
        .is_some_and(|rms| rms.iter().any(|rm_h| !ancestors[rm_h].contains(&h)))
    {
        return true;
    }
    if accepted_demotes.get(&author).is_some_and(|dms| {
        dms.iter().any(|dm_h| {
            let predates_demote = ancestors[dm_h].contains(&h);
            let repromoted_before_h = promote_owner_frames.get(&author).is_some_and(|proms| {
                proms
                    .iter()
                    .any(|ph| ancestors[ph].contains(dm_h) && ancestors[&h].contains(ph))
            });
            !predates_demote && !repromoted_before_h
        })
    }) {
        return true;
    }
    // N4: Once `author` rotated recovery at `rot_h`, any frame by `author` that is NOT `rot_h`
    // itself and NOT a strict ancestor of `rot_h` is cut off!
    if accepted_rec_rotations
        .get(&author)
        .is_some_and(|rots| rots.iter().any(|(rot_h, _, _)| *rot_h != h && !ancestors[rot_h].contains(&h)))
    {
        return true;
    }
    false
}

fn replay_subset(
    genesis_hash: FrameHash,
    genesis_payload: &FramePayload,
    topo: &[FrameHash],
    nodes: &BTreeMap<FrameHash, FramePayload>,
    subset: &BTreeSet<FrameHash>,
) -> Result<EvalState> {
    let mut st = EvalState::from_genesis(genesis_hash, genesis_payload)?;
    for &h in topo {
        if h == genesis_hash || !subset.contains(&h) {
            continue;
        }
        let p = &nodes[&h];
        st.apply(h, p);
    }
    Ok(st)
}

/// Deterministic topological order using ONLY `(ancestors_count, FrameHash)` — NEVER attacker-chosen `seq` (N4).
fn topological_dag(
    genesis: FrameHash,
    nodes: &BTreeMap<FrameHash, FramePayload>,
) -> (Vec<FrameHash>, BTreeMap<FrameHash, BTreeSet<FrameHash>>) {
    let mut order = Vec::new();
    let mut placed = BTreeSet::new();
    let mut ancestors: BTreeMap<FrameHash, BTreeSet<FrameHash>> = BTreeMap::new();

    order.push(genesis);
    placed.insert(genesis);
    ancestors.insert(genesis, BTreeSet::new());

    loop {
        let mut ready: Vec<FrameHash> = nodes
            .iter()
            .filter(|(h, p)| {
                !placed.contains(*h)
                    && !p.parents.is_empty()
                    && p.parents.iter().all(|par| placed.contains(par))
            })
            .map(|(h, _)| *h)
            .collect();
        if ready.is_empty() {
            break;
        }
        ready.sort();
        for h in ready {
            let mut anc = BTreeSet::new();
            for par in &nodes[&h].parents {
                anc.insert(*par);
                if let Some(par_anc) = ancestors.get(par) {
                    anc.extend(par_anc.iter().copied());
                }
            }
            ancestors.insert(h, anc);
            placed.insert(h);
            order.push(h);
        }
    }

    (order, ancestors)
}
