#![forbid(unsafe_code)]

//! Deterministic causal membership DAG resolver with immutable `MemberRank`,
//! true recomputing fixpoint cut-offs, and pinned recovery-rotation conflict detection:
//!
//! - **Immutable `MemberRank` (`N7`):** Each member's authority rank is `(tier, depth, add_path)`
//!   derived purely from its causal `Add` chain from genesis—never a replay-order counter.
//!   Because every `FrameHash` is unique, `MemberRank` is a strict total order with ZERO ties,
//!   invariant across every subgraph.
//! - **True Recomputing Fixpoint (`N1`, `N7`):** Cut-offs are recomputed from the full DAG every
//!   round in strict `MemberRank` order (NEVER using attacker-controllable `anc_count`, `parent_epoch`,
//!   or `seq` as tie-breaks). A frame temporarily suppressed by a discarded cut-off automatically
//!   recovers in the next round.
//! - **Recovery Rotation Pinning & Mandatory Conflict Detection (`N4b`):** A stolen top-authority
//!   recovery key cannot be settled by DAG padding rules. Any two distinct locally valid
//!   `RotateRecovery` frames from the same `old_recovery` key ALWAYS emit a `FraudProof` and park
//!   the vault for human resolution; devices pin the first rotation they accept (`pinned_rotations`).
//! - **Retired Recovery Cutoff:** A retired recovery key is permanently barred from future data writes.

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

/// Cryptographically immutable authority rank derived solely from the member's `Add` path from genesis.
/// Strict total order (lower = higher authority) with ZERO ties and ZERO dependence on replay order!
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct MemberRank {
    /// `0` = recovery root, `1` = ordinary device.
    pub tier: u8,
    /// Number of hops from genesis (`0` for recovery, `1` for creator, `adder.depth + 1` for added).
    pub depth: u32,
    /// Exact sequence of `FrameHash`es along the `Add` chain from genesis to this member.
    pub add_path: Vec<FrameHash>,
}

impl MemberRank {
    pub fn recovery() -> Self {
        Self {
            tier: 0,
            depth: 0,
            add_path: Vec::new(),
        }
    }

    pub fn creator(genesis_hash: FrameHash) -> Self {
        Self {
            tier: 1,
            depth: 1,
            add_path: vec![genesis_hash],
        }
    }

    pub fn child(adder_rank: &Self, add_frame_hash: FrameHash) -> Self {
        let mut path = adder_rank.add_path.clone();
        path.push(add_frame_hash);
        Self {
            tier: 1,
            depth: adder_rank.depth.saturating_add(1),
            add_path: path,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MemberRecord {
    pub bundle: MemberPublicBundle,
    pub role: MemberRole,
    pub device_name: String,
    pub rank: MemberRank,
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

#[derive(Debug, Clone, Default)]
pub struct FrontierSnapshot {
    pub roles: BTreeMap<KeyId, MemberRole>,
    pub ranks: BTreeMap<KeyId, MemberRank>,
    pub recovery_key: Option<KeyId>,
    pub max_epoch: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DemotionGap {
    pub demote_frame: FrameHash,
    pub cutoff_data_head: Option<FrameHash>,
    pub repromote_frame: Option<FrameHash>,
}

#[derive(Debug, Clone)]
pub struct MembershipState {
    pub vault_id: VaultId,
    pub genesis_hash: FrameHash,
    pub vault_name: String,
    pub recovery_root: MemberPublicBundle,
    pub retired_recovery_keys: BTreeSet<KeyId>,
    /// Map of `old_recovery_key -> accepted RotateRecovery frame hash` for device-local pinning (N4b).
    pub accepted_recovery_rotations: BTreeMap<KeyId, FrameHash>,
    pub active_members: BTreeMap<KeyId, MemberRecord>,
    pub removed_members: BTreeSet<KeyId>,
    pub writer_demotion_gaps: BTreeMap<KeyId, Vec<DemotionGap>>,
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
    accepted_recovery_rotations: BTreeMap<KeyId, FrameHash>,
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
                rank: MemberRank::creator(genesis_hash),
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
            accepted_recovery_rotations: BTreeMap::new(),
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
        })
    }

    fn snapshot(&self) -> FrontierSnapshot {
        FrontierSnapshot {
            roles: self.active_members.iter().map(|(&k, m)| (k, m.role)).collect(),
            ranks: self
                .active_members
                .iter()
                .map(|(&k, m)| (k, m.rank.clone()))
                .collect(),
            recovery_key: Some(self.recovery_root.sign_key),
            max_epoch: self.max_epoch,
        }
    }

    fn authority_rank(&self, author: KeyId) -> Option<MemberRank> {
        if author == self.recovery_root.sign_key {
            return Some(MemberRank::recovery());
        }
        let rec = self.active_members.get(&author)?;
        if rec.role.can_manage_members() {
            Some(rec.rank.clone())
        } else {
            None
        }
    }

    /// Strict total-order authority check using immutable `MemberRank` (fixes N7):
    /// - `RecoveryRoot` beats everyone.
    /// - Any `Owner` beats any non-`Owner`.
    /// - Between two `Owner`s, `author.rank < target.rank` (strict, zero ties, replay-order invariant!).
    fn can_act_on_target(&self, author: KeyId, target: KeyId) -> bool {
        if target == self.recovery_root.sign_key {
            return false;
        }
        if author == self.recovery_root.sign_key {
            return self.active_members.contains_key(&target);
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
            author_rec.rank < target_rec.rank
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
                if let Some(adder_rank) = self.authority_rank(p.author) {
                    if !self.removed_members.contains(&member.sign_key)
                        && !self.active_members.contains_key(&member.sign_key)
                        && verify_join_consent(member.sign_key, self.vault_id, *role, join_consent)
                            .is_ok()
                    {
                        self.active_members.insert(
                            member.sign_key,
                            MemberRecord {
                                bundle: member.clone(),
                                role: *role,
                                device_name: device_name.clone(),
                                rank: MemberRank::child(&adder_rank, h),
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
                            self.writer_demotion_gaps
                                .entry(*target)
                                .or_default()
                                .push(DemotionGap {
                                    demote_frame: h,
                                    cutoff_data_head: *cutoff_data_head,
                                    repromote_frame: None,
                                });
                        } else if !was_writer && role.can_write_items() {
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
                    let old_rec = self.recovery_root.sign_key;
                    self.retired_recovery_keys.insert(old_rec);
                    self.accepted_recovery_rotations.insert(old_rec, h);
                    // Permanently close data-write ability for the retired recovery key too!
                    self.writer_demotion_gaps
                        .entry(old_rec)
                        .or_default()
                        .push(DemotionGap {
                            demote_frame: h,
                            cutoff_data_head: None,
                            repromote_frame: None,
                        });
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

#[derive(Debug, Clone, PartialEq, Eq)]
struct ActiveCutoffs {
    removes: BTreeMap<KeyId, BTreeSet<FrameHash>>,
    demotes: BTreeMap<KeyId, BTreeSet<FrameHash>>,
    promotes: BTreeMap<KeyId, BTreeSet<FrameHash>>,
    /// `old_recovery -> winning RotateRecovery frame` (pinned or unique).
    rec_rotations: BTreeMap<KeyId, FrameHash>,
    /// Conflicting RotateRecovery frames rejected because of unpinned conflict or mismatch with local pin.
    blocked_rec_rotations: BTreeSet<FrameHash>,
}

impl Default for ActiveCutoffs {
    fn default() -> Self {
        Self {
            removes: BTreeMap::new(),
            demotes: BTreeMap::new(),
            promotes: BTreeMap::new(),
            rec_rotations: BTreeMap::new(),
            blocked_rec_rotations: BTreeSet::new(),
        }
    }
}

impl ActiveCutoffs {
    fn cuts_off(
        &self,
        h: FrameHash,
        author: KeyId,
        ancestors: &BTreeMap<FrameHash, BTreeSet<FrameHash>>,
    ) -> bool {
        if self.blocked_rec_rotations.contains(&h) {
            return true;
        }
        if self
            .removes
            .get(&author)
            .is_some_and(|rms| rms.iter().any(|rm_h| !ancestors[rm_h].contains(&h)))
        {
            return true;
        }
        if self.demotes.get(&author).is_some_and(|dms| {
            dms.iter().any(|dm_h| {
                let predates_demote = ancestors[dm_h].contains(&h);
                let repromoted_before_h = self.promotes.get(&author).is_some_and(|proms| {
                    proms
                        .iter()
                        .any(|ph| ancestors[ph].contains(dm_h) && ancestors[&h].contains(ph))
                });
                !predates_demote && !repromoted_before_h
            })
        }) {
            return true;
        }
        if let Some(&rot_h) = self.rec_rotations.get(&author) {
            if h != rot_h && !ancestors[&rot_h].contains(&h) {
                return true;
            }
        }
        false
    }
}

impl MembershipState {
    pub fn resolve(frames: &[SignedFrame]) -> Result<Self> {
        Self::resolve_with_pins(None, frames, &BTreeMap::new())
    }

    pub fn resolve_for_vault(
        expected_vault_id: Option<VaultId>,
        frames: &[SignedFrame],
    ) -> Result<Self> {
        Self::resolve_with_pins(expected_vault_id, frames, &BTreeMap::new())
    }

    /// Resolve membership with optional device-local `pinned_recovery_rotations` (`old_rec -> accepted_rot_hash`, N4b).
    pub fn resolve_with_pins(
        expected_vault_id: Option<VaultId>,
        frames: &[SignedFrame],
        pinned_recovery_rotations: &BTreeMap<KeyId, FrameHash>,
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

        let (topo, ancestors) = topological_dag(genesis_hash, &valid_nodes);

        // True recomputing fixpoint (N1, N4b, N7):
        // Every round starts from the FULL `topo` set and filters ONLY by `current_cutoffs` so
        // no frame is ever permanently harmed by a cut-off that itself gets discarded!
        let mut current_cutoffs = ActiveCutoffs::default();
        let mut persisted_rec_forks: BTreeMap<(FrameHash, FrameHash), FraudProof> = BTreeMap::new();
        let mut persisted_blocked_rec: BTreeSet<FrameHash> = BTreeSet::new();
        let mut persisted_pinned_rec: BTreeMap<KeyId, FrameHash> = BTreeMap::new();
        let mut final_pruned: BTreeSet<FrameHash> = BTreeSet::new();
        let mut equivocation_seq: BTreeMap<KeyId, u64> = BTreeMap::new();
        let mut all_fraud_proofs: Vec<FraudProof> = Vec::new();

        for _round in 0..16 {
            // 1. Recompute locally valid frames from ALL of `topo` minus `current_cutoffs`.
            let mut locally_valid: BTreeSet<FrameHash> = BTreeSet::new();
            let mut author_rank_at: BTreeMap<FrameHash, MemberRank> = BTreeMap::new();
            locally_valid.insert(genesis_hash);

            for &h in &topo {
                if h == genesis_hash {
                    continue;
                }
                let p = &valid_nodes[&h];
                if current_cutoffs.cuts_off(h, p.author, &ancestors) {
                    continue;
                }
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
                        locally_valid.insert(h);
                    }
                }
            }

            // 2. Collect ALL locally valid RotateRecovery frames grouped by `old_recovery` (N4b):
            //    NEVER use `parent_epoch` or `anc_count` to pick a winner!
            //    - If 1 rotation exists for `old_rec` -> accept it.
            //    - If >1 distinct rotations exist for `old_rec` -> ALWAYS emit FraudProof(s)!
            //      * If device has a local pin `pinned_recovery_rotations[old_rec] == Some(pin_h)`
            //        (and `pin_h` is present), `pin_h` is accepted and all others are blocked!
            //      * Otherwise (unpinned simultaneous conflict), block ALL conflicting rotations
            //        and park the vault loudly for human resolution!
            let mut rec_rots_by_key: BTreeMap<KeyId, Vec<FrameHash>> = BTreeMap::new();
            for &h in &topo {
                if h == genesis_hash || !locally_valid.contains(&h) {
                    continue;
                }
                let p = &valid_nodes[&h];
                if matches!(p.body, FrameBody::Member(MemberOp::RotateRecovery { .. })) {
                    rec_rots_by_key.entry(p.author).or_default().push(h);
                }
            }

            let mut next_cutoffs = ActiveCutoffs::default();
            next_cutoffs
                .blocked_rec_rotations
                .extend(persisted_blocked_rec.iter().copied());
            for (&k, &h) in &persisted_pinned_rec {
                next_cutoffs.rec_rotations.insert(k, h);
            }

            for (old_rec, mut rots) in rec_rots_by_key {
                rots.sort();
                if rots.len() == 1 && !persisted_pinned_rec.contains_key(&old_rec) {
                    next_cutoffs.rec_rotations.insert(old_rec, rots[0]);
                } else if rots.len() > 1 {
                    let first = rots[0];
                    for &other in &rots[1..] {
                        persisted_rec_forks.insert(
                            (first, other),
                            FraudProof {
                                author: old_rec,
                                seq: valid_nodes[&other].seq,
                                frame_a: first,
                                frame_b: other,
                            },
                        );
                    }
                    if let Some(&pin_h) = pinned_recovery_rotations.get(&old_rec) {
                        if rots.contains(&pin_h) {
                            persisted_pinned_rec.insert(old_rec, pin_h);
                            next_cutoffs.rec_rotations.insert(old_rec, pin_h);
                            for r in rots {
                                if r != pin_h {
                                    persisted_blocked_rec.insert(r);
                                    next_cutoffs.blocked_rec_rotations.insert(r);
                                }
                            }
                            continue;
                        }
                    }
                    // Unpinned conflict: block ALL conflicting rotations & park loudly for human!
                    next_cutoffs.rec_rotations.remove(&old_rec);
                    for r in rots {
                        persisted_blocked_rec.insert(r);
                        next_cutoffs.blocked_rec_rotations.insert(r);
                    }
                }
            }

            // 3. Collect Remove / SetRole candidates ordered STRICTLY by immutable `MemberRank` (NO anc_count/epoch/seq!).
            let mut candidates: Vec<(MemberRank, FrameHash, KeyId)> = Vec::new();
            for &h in &topo {
                if h == genesis_hash || !locally_valid.contains(&h) {
                    continue;
                }
                let p = &valid_nodes[&h];
                let Some(rank) = author_rank_at.get(&h) else {
                    continue;
                };
                match &p.body {
                    FrameBody::Member(MemberOp::Remove { .. })
                    | FrameBody::Member(MemberOp::SetRole { .. }) => {
                        candidates.push((rank.clone(), h, p.author));
                    }
                    _ => {}
                }
            }
            // Strict total order: immutable `MemberRank` (zero ties between distinct authors!), then hash.
            candidates.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));

            for (_rank, ch, author) in candidates {
                if next_cutoffs.cuts_off(ch, author, &ancestors) {
                    continue;
                }
                match &valid_nodes[&ch].body {
                    FrameBody::Member(MemberOp::Remove { target, .. }) => {
                        next_cutoffs.removes.entry(*target).or_default().insert(ch);
                    }
                    FrameBody::Member(MemberOp::SetRole { target, role, .. }) => {
                        if !role.can_manage_members() {
                            next_cutoffs.demotes.entry(*target).or_default().insert(ch);
                        } else {
                            next_cutoffs.promotes.entry(*target).or_default().insert(ch);
                        }
                    }
                    _ => {}
                }
            }

            // 4. Filter `locally_valid` by `next_cutoffs` and run member-scoped equivocation check.
            let mut pruned = BTreeSet::new();
            pruned.insert(genesis_hash);
            for &h in &topo {
                if h == genesis_hash || !locally_valid.contains(&h) {
                    continue;
                }
                let p = &valid_nodes[&h];
                if next_cutoffs.cuts_off(h, p.author, &ancestors) {
                    continue;
                }
                pruned.insert(h);
            }

            let mut seen_author_seq: BTreeMap<(KeyId, u64), FrameHash> = BTreeMap::new();
            let mut new_eq_seq: BTreeMap<KeyId, u64> = BTreeMap::new();
            let mut new_fraud: Vec<FraudProof> = persisted_rec_forks.values().cloned().collect();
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

            let mut eq_filtered = BTreeSet::new();
            for &h in &pruned {
                let p = &valid_nodes[&h];
                if new_eq_seq.get(&p.author).is_some_and(|&fs| p.seq >= fs) {
                    continue;
                }
                eq_filtered.insert(h);
            }

            equivocation_seq = new_eq_seq;
            all_fraud_proofs = new_fraud;
            final_pruned = eq_filtered;

            if next_cutoffs == current_cutoffs {
                break;
            }
            current_cutoffs = next_cutoffs;
        }

        // Compute final EvalState & true ancestor-only snapshots from the converged fixpoint!
        let final_eval = replay_subset(
            genesis_hash,
            genesis_payload,
            &topo,
            &valid_nodes,
            &final_pruned,
        )?;
        let mut snapshots: BTreeMap<FrameHash, FrontierSnapshot> = BTreeMap::new();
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
            let st = replay_subset(genesis_hash, genesis_payload, &topo, &valid_nodes, &incl_set)?;
            snapshots.insert(h, st.snapshot());
        }

        let active_fraud: Vec<FraudProof> = all_fraud_proofs
            .into_iter()
            .filter(|fp| !final_eval.cleared_fraud.contains(&fp.author))
            .collect();

        let mut state = Self {
            vault_id: final_eval.vault_id,
            genesis_hash: final_eval.genesis_hash,
            vault_name: final_eval.vault_name,
            recovery_root: final_eval.recovery_root,
            retired_recovery_keys: final_eval.retired_recovery_keys,
            accepted_recovery_rotations: final_eval.accepted_recovery_rotations,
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
        if member_heads.is_empty() || self.retired_recovery_keys.contains(&author) {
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
