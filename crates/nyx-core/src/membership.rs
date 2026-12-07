#![forbid(unsafe_code)]

//! Deterministic causal membership DAG resolver (least-fixpoint stratified by immutable `MemberRank`):
//!
//! - **Immutable `MemberRank` (`N7`):** `(tier, depth, add_path)` derived solely from the causal
//!   `Add` chain from genesis—strict total order with zero ties, invariant across every subgraph.
//! - **True Least-Fixpoint with Ancestor-Survival Verification (`N1`, `N7`, `N8`):**
//!   Cut-offs are accepted in strict `MemberRank` order ONLY IF re-evaluating the candidate's
//!   ancestors *after* all already-accepted higher-rank cut-offs STILL authorizes the candidate!
//!   Thus a backdated sockpuppet (`Add(X)` by removed `B`) cannot authorize `X`'s `Remove(W)`
//!   because `B.Add(X)` is cut off by `Remove(B)`, so `X` does not exist in `anc_state`!
//! - **Fail-Closed Non-Convergence:** If the fixpoint ever fails to converge within the round cap,
//!   returns `Err(CoreError::InvalidFrame(...))` rather than silently using an unconverged state.
//! - **Recovery Rotation Pinning & Compromise Quarantine (`N4b`):**
//!   Any two distinct locally valid `RotateRecovery` frames from the same `old_recovery` key
//!   ALWAYS emit a `FraudProof` and park the vault. With a device-local pin, the pinned rotation
//!   wins and cuts off `old_recovery`. Without a pin, ALL conflicting rotations AND any frame by
//!   `old_recovery` that is not a common ancestor of all conflicting rotations are blocked so the
//!   compromised recovery key cannot evict the creator on unpinned/offline devices.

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

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct MemberRank {
    pub tier: u8,
    pub depth: u32,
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
    pub quarantined_recovery_keys: BTreeSet<KeyId>,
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
    ever_owner: BTreeSet<KeyId>,
    removed_members: BTreeSet<KeyId>,
    writer_demotion_gaps: BTreeMap<KeyId, Vec<DemotionGap>>,
    current_epoch_id: EpochId,
    epoch_bundles: BTreeMap<EpochId, EpochBundle>,
    extra_wraps: BTreeMap<EpochId, Vec<HybridWrapped>>,
    heads: BTreeSet<FrameHash>,
    max_seq: BTreeMap<KeyId, u64>,
    cleared_fraud_frames: BTreeMap<KeyId, Vec<FrameHash>>,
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

        let mut ever_owner = BTreeSet::new();
        ever_owner.insert(creator.sign_key);

        Ok(Self {
            vault_id,
            genesis_hash,
            vault_name: vault_name.clone(),
            recovery_root: recovery.clone(),
            retired_recovery_keys: BTreeSet::new(),
            accepted_recovery_rotations: BTreeMap::new(),
            active_members,
            ever_owner,
            removed_members: BTreeSet::new(),
            writer_demotion_gaps: BTreeMap::new(),
            current_epoch_id: initial_epoch.id(),
            epoch_bundles,
            extra_wraps: BTreeMap::new(),
            heads,
            max_seq,
            cleared_fraud_frames: BTreeMap::new(),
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

    fn can_act_on_target(
        &self,
        author: KeyId,
        target: KeyId,
        new_role: Option<MemberRole>,
    ) -> bool {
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
        // Prevent rank escalation & demotion reversal (2A & 2B):
        // Acting on an Owner, promoting anyone to Owner, OR acting on any former Owner (`ever_owner`)
        // strictly requires `author_rec.rank < target_rec.rank`!
        if target_rec.role == MemberRole::Owner
            || new_role == Some(MemberRole::Owner)
            || self.ever_owner.contains(&target)
        {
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
                let duplicate_net_key = self
                    .active_members
                    .values()
                    .any(|r| r.bundle.net_key == member.net_key);
                self.is_owner_or_recovery(p.author)
                    && member.sign_key != self.recovery_root.sign_key
                    && !self.retired_recovery_keys.contains(&member.sign_key)
                    && !self.removed_members.contains(&member.sign_key)
                    && !self.active_members.contains_key(&member.sign_key)
                    && !duplicate_net_key
                    && verify_join_consent(member, self.vault_id, *role, join_consent).is_ok()
            }
            MemberOp::SetRole { target, role, .. } => {
                self.can_act_on_target(p.author, *target, Some(*role))
                    && self
                        .active_members
                        .get(target)
                        .is_some_and(|r| r.role != *role)
            }
            MemberOp::Remove {
                target, new_epoch, ..
            } => {
                let Some(expected_ep) = self.max_epoch.checked_add(1) else {
                    return false;
                };
                new_epoch.epoch == expected_ep && self.can_act_on_target(p.author, *target, None)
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
                    && new_recovery.sign_key != self.recovery_root.sign_key
                    && !self.retired_recovery_keys.contains(&new_recovery.sign_key)
                    && !self.active_members.contains_key(&new_recovery.sign_key)
                    && !self.removed_members.contains(&new_recovery.sign_key)
            }
            MemberOp::ClearFraud { target } => is_rec && *target != p.author,
        }
    }

    fn apply(
        &mut self,
        h: FrameHash,
        p: &FramePayload,
        ancestors: &BTreeMap<FrameHash, BTreeSet<FrameHash>>,
    ) -> bool {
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
                    let duplicate_net_key = self
                        .active_members
                        .values()
                        .any(|r| r.bundle.net_key == member.net_key);
                    if member.sign_key != self.recovery_root.sign_key
                        && !self.retired_recovery_keys.contains(&member.sign_key)
                        && !self.removed_members.contains(&member.sign_key)
                        && !self.active_members.contains_key(&member.sign_key)
                        && !duplicate_net_key
                        && verify_join_consent(member, self.vault_id, *role, join_consent).is_ok()
                    {
                        if *role == MemberRole::Owner {
                            self.ever_owner.insert(member.sign_key);
                        }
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
                if self.can_act_on_target(p.author, *target, Some(*role)) {
                    if let Some(rec) = self.active_members.get_mut(target) {
                        if rec.role != *role || !role.can_write_items() {
                            let was_writer = rec.role.can_write_items();
                            rec.role = *role;
                            if *role == MemberRole::Owner {
                                self.ever_owner.insert(*target);
                            }
                            if !role.can_write_items() {
                                // Record DemotionGap even on concurrent demotions (6B)!
                                self.writer_demotion_gaps
                                    .entry(*target)
                                    .or_default()
                                    .push(DemotionGap {
                                        demote_frame: h,
                                        cutoff_data_head: *cutoff_data_head,
                                        repromote_frame: None,
                                    });
                            } else if !was_writer && role.can_write_items() {
                                // Only close DemotionGaps that `h` causally descends from (6B)!
                                let h_anc = ancestors.get(&h);
                                if let Some(gaps) = self.writer_demotion_gaps.get_mut(target) {
                                    for g in gaps.iter_mut() {
                                        if g.repromote_frame.is_none()
                                            && h_anc.is_some_and(|a| a.contains(&g.demote_frame))
                                        {
                                            g.repromote_frame = Some(h);
                                        }
                                    }
                                }
                            }
                            applied = true;
                        }
                    }
                }
            }
            MemberOp::Remove {
                target,
                cutoff_data_head,
                new_epoch,
            } => {
                if new_epoch.epoch <= self.max_epoch.saturating_add(1)
                    && self.can_act_on_target(p.author, *target, None)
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
                if new_epoch.epoch <= self.max_epoch.saturating_add(1)
                    && self.is_owner_or_recovery(p.author)
                {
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
                if is_rec
                    && new_epoch.epoch <= self.max_epoch.saturating_add(1)
                    && new_recovery.sign_key != self.recovery_root.sign_key
                    && !self.retired_recovery_keys.contains(&new_recovery.sign_key)
                    && !self.active_members.contains_key(&new_recovery.sign_key)
                    && !self.removed_members.contains(&new_recovery.sign_key)
                {
                    let old_rec = self.recovery_root.sign_key;
                    self.retired_recovery_keys.insert(old_rec);
                    self.accepted_recovery_rotations.insert(old_rec, h);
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
                if is_rec && *target != p.author {
                    self.cleared_fraud_frames
                        .entry(*target)
                        .or_default()
                        .push(h);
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

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct ActiveCutoffs {
    /// Explicitly blocked frames: lower-rank causal-paradox cut-offs (Section 4) and losing
    /// concurrent `Add(X)` frames (Section 3B/3C).
    blocked_frames: BTreeSet<FrameHash>,
    /// Monotone member-scoped equivocation cut-offs (`author -> min equivocating seq`, Section 1A).
    equivocation_seq: BTreeMap<KeyId, u64>,
    removes: BTreeMap<KeyId, BTreeSet<FrameHash>>,
    /// Accepted demotions (to non-Owner): cuts off frames CONCURRENT with the demotion
    /// (`!ancestors[dm].contains(h) && !ancestors[h].contains(dm)`). Frames causally AFTER `dm`
    /// (`dm ∈ ancestors[h]`) are authorized directly by `anc_state` (which sees `dm` and any
    /// surviving re-promotion after `dm`), keeping `ActiveCutoffs` 100% monotonic!
    demotes: BTreeMap<KeyId, BTreeSet<FrameHash>>,
    /// `old_recovery -> pinned or unique accepted RotateRecovery frame`.
    rec_rotations: BTreeMap<KeyId, FrameHash>,
    /// Conflicting RotateRecovery frames blocked due to unpinned conflict or pin mismatch.
    blocked_rec_rotations: BTreeSet<FrameHash>,
    /// Unpinned forked recovery keys: `old_rec -> common ancestors of all conflicting rotations`.
    /// Any frame by `old_rec` NOT in `common_ancestors` is blocked so the compromised key cannot
    /// evict active devices (like the creator) on an unpinned/offline replica!
    forked_recovery_common_anc: BTreeMap<KeyId, BTreeSet<FrameHash>>,
}

impl ActiveCutoffs {
    fn cuts_off(
        &self,
        h: FrameHash,
        author: KeyId,
        seq: u64,
        ancestors: &BTreeMap<FrameHash, BTreeSet<FrameHash>>,
    ) -> bool {
        if self.blocked_frames.contains(&h) || self.blocked_rec_rotations.contains(&h) {
            return true;
        }
        if self
            .equivocation_seq
            .get(&author)
            .is_some_and(|&fs| seq >= fs)
        {
            return true;
        }
        if let Some(common_anc) = self.forked_recovery_common_anc.get(&author) {
            if !common_anc.contains(&h) {
                return true;
            }
        }
        if self
            .removes
            .get(&author)
            .is_some_and(|rms| rms.iter().any(|rm_h| !ancestors[rm_h].contains(&h)))
        {
            return true;
        }
        if self.demotes.get(&author).is_some_and(|dms| {
            dms.iter()
                .any(|dm_h| !ancestors[dm_h].contains(&h) && !ancestors[&h].contains(dm_h))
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

/// Compute the least-fixpoint set of causally valid frames under `cutoffs` (starting from `{genesis}`
/// and adding `h` in topological order ONLY when `h` is not cut off, obeys same-author seq monotonicity
/// along ancestors, and its surviving ancestors authorize `h`).
/// If `scope` is provided, it MUST be downward-closed (e.g., `ancestors[ch] ∪ {ch}`); frames outside `scope` are skipped.
fn compute_surviving_valid(
    genesis_hash: FrameHash,
    genesis_payload: &FramePayload,
    topo: &[FrameHash],
    valid_nodes: &BTreeMap<FrameHash, FramePayload>,
    ancestors: &BTreeMap<FrameHash, BTreeSet<FrameHash>>,
    cutoffs: &ActiveCutoffs,
    scope: Option<&BTreeSet<FrameHash>>,
) -> Result<(BTreeSet<FrameHash>, BTreeMap<FrameHash, MemberRank>)> {
    let mut surviving = BTreeSet::new();
    let mut ranks = BTreeMap::new();
    surviving.insert(genesis_hash);

    for &h in topo {
        if h == genesis_hash {
            continue;
        }
        if let Some(sc) = scope {
            if !sc.contains(&h) {
                continue;
            }
        }
        let p = &valid_nodes[&h];
        if cutoffs.cuts_off(h, p.author, p.seq, ancestors) {
            continue;
        }
        // Reject non-monotonic seq relative to same-author surviving ancestors (Section 1A)!
        let seq_monotonic = ancestors[&h].iter().all(|a| {
            if !surviving.contains(a) {
                return true;
            }
            let ap = &valid_nodes[a];
            ap.author != p.author || p.seq > ap.seq
        });
        if !seq_monotonic {
            continue;
        }
        let anc_subset: BTreeSet<FrameHash> = ancestors[&h]
            .iter()
            .copied()
            .filter(|a| surviving.contains(a))
            .collect();
        let anc_state = replay_subset(
            genesis_hash,
            genesis_payload,
            topo,
            valid_nodes,
            ancestors,
            &anc_subset,
        )?;
        if anc_state.authorizes(p) {
            if let Some(rank) = anc_state.authority_rank(p.author) {
                ranks.insert(h, rank);
                surviving.insert(h);
            }
        }
    }

    Ok((surviving, ranks))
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

    /// Resolve membership with device-local `pinned_recovery_rotations` (`old_rec -> accepted_rot_hash`).
    /// Fails closed if the fixpoint ever fails to converge.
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
        let topo_pos: BTreeMap<FrameHash, usize> =
            topo.iter().enumerate().map(|(i, &h)| (h, i)).collect();

        // Stratified least-fixpoint resolution with Monotone Higher-Rank Preservation & in-loop
        // Equivocation (fixes N1, N4b, N7, N8, Section 1-6):
        let mut persisted_rec_forks: BTreeMap<(FrameHash, FrameHash), FraudProof> = BTreeMap::new();
        let mut persisted_equiv_proofs: BTreeMap<(FrameHash, FrameHash), FraudProof> =
            BTreeMap::new();
        let mut persisted_blocked: BTreeSet<FrameHash> = BTreeSet::new();
        let mut persisted_equiv_seq: BTreeMap<KeyId, u64> = BTreeMap::new();
        let mut current_cutoffs = ActiveCutoffs::default();
        let mut converged = false;
        let max_rounds = topo.len().saturating_mul(2).saturating_add(16);

        for _round in 0..max_rounds {
            let prev_blocked_len = persisted_blocked.len();
            let prev_equiv_snapshot = persisted_equiv_seq.clone();

            // Step A: Top-down generation-by-generation recovery-rotation resolution (Section 5B & 5D).
            // Only rotates recovery keys whose enabling chain survives; checks `pinned_recovery_rotations`
            // BEFORE branching on `rots.len() == 1` so a relay cannot bypass a pin by withholding!
            let mut rec_cutoffs = ActiveCutoffs {
                blocked_frames: persisted_blocked.clone(),
                equivocation_seq: persisted_equiv_seq.clone(),
                ..Default::default()
            };
            let mut round_rec_forks: BTreeMap<(FrameHash, FrameHash), FraudProof> = BTreeMap::new();
            let mut resolved_rec_keys: BTreeSet<KeyId> = BTreeSet::new();

            for _gen in 0..topo.len().saturating_add(2) {
                let (gen_surviving, _) = compute_surviving_valid(
                    genesis_hash,
                    genesis_payload,
                    &topo,
                    &valid_nodes,
                    &ancestors,
                    &rec_cutoffs,
                    None,
                )?;
                let mut rec_rots_by_key: BTreeMap<KeyId, BTreeSet<FrameHash>> = BTreeMap::new();
                for &h in &topo {
                    if h == genesis_hash || !gen_surviving.contains(&h) {
                        continue;
                    }
                    let p = &valid_nodes[&h];
                    if matches!(p.body, FrameBody::Member(MemberOp::RotateRecovery { .. }))
                        && !resolved_rec_keys.contains(&p.author)
                    {
                        rec_rots_by_key.entry(p.author).or_default().insert(h);
                    }
                }
                if rec_rots_by_key.is_empty() {
                    break;
                }
                for (old_rec, rot_set) in rec_rots_by_key {
                    resolved_rec_keys.insert(old_rec);
                    let rots: Vec<FrameHash> = rot_set.into_iter().collect();

                    // Check device-local pin FIRST (even when `rots.len() == 1` — fixes 5B!).
                    if let Some(&pin_h) = pinned_recovery_rotations.get(&old_rec) {
                        let has_foreign = rots.iter().any(|&r| r != pin_h);
                        if has_foreign {
                            for &r in &rots {
                                if r != pin_h {
                                    let (fa, fb) = if pin_h < r { (pin_h, r) } else { (r, pin_h) };
                                    round_rec_forks.insert(
                                        (fa, fb),
                                        FraudProof {
                                            author: old_rec,
                                            seq: valid_nodes[&r].seq,
                                            frame_a: fa,
                                            frame_b: fb,
                                        },
                                    );
                                    rec_cutoffs.blocked_rec_rotations.insert(r);
                                }
                            }
                        }
                        if rots.contains(&pin_h) {
                            rec_cutoffs.rec_rotations.insert(old_rec, pin_h);
                        } else if has_foreign {
                            // Relay withheld `pin_h` and served an unpinned rotation -> quarantine `old_rec`!
                            rec_cutoffs
                                .forked_recovery_common_anc
                                .insert(old_rec, BTreeSet::new());
                        }
                        continue;
                    }

                    if rots.len() == 1 {
                        rec_cutoffs.rec_rotations.insert(old_rec, rots[0]);
                    } else if rots.len() > 1 {
                        let first = rots[0];
                        for &other in &rots[1..] {
                            round_rec_forks.insert(
                                (first, other),
                                FraudProof {
                                    author: old_rec,
                                    seq: valid_nodes[&other].seq,
                                    frame_a: first,
                                    frame_b: other,
                                },
                            );
                        }
                        let mut common_anc = ancestors[&rots[0]].clone();
                        for &r in &rots[1..] {
                            common_anc.retain(|a| ancestors[&r].contains(a));
                        }
                        rec_cutoffs
                            .forked_recovery_common_anc
                            .insert(old_rec, common_anc);
                        for r in rots {
                            rec_cutoffs.blocked_rec_rotations.insert(r);
                        }
                    }
                }
            }

            let mut next_cutoffs = rec_cutoffs;

            // Step B: Resolve surviving frames under recovery cut-offs, and deterministically pick
            // a single winning `Add(X)` by highest authority rank (lowest `(adder_rank, h)`) so
            // concurrent `Add`s cannot hijack rank or split roles into `frame_snapshots` (3B & 3C)!
            let (surviving_base, ranks_base) = compute_surviving_valid(
                genesis_hash,
                genesis_payload,
                &topo,
                &valid_nodes,
                &ancestors,
                &next_cutoffs,
                None,
            )?;
            let mut adds_by_target: BTreeMap<KeyId, Vec<(MemberRank, FrameHash)>> = BTreeMap::new();
            for &h in &topo {
                if !surviving_base.contains(&h) {
                    continue;
                }
                if let FrameBody::Member(MemberOp::Add { member, .. }) = &valid_nodes[&h].body {
                    if let Some(rank) = ranks_base.get(&h) {
                        adds_by_target
                            .entry(member.sign_key)
                            .or_default()
                            .push((rank.clone(), h));
                    }
                }
            }
            let mut pruned_losing_add = false;
            for (_target, mut list) in adds_by_target {
                if list.len() > 1 {
                    list.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
                    for (_, loser_h) in list.into_iter().skip(1) {
                        next_cutoffs.blocked_frames.insert(loser_h);
                        pruned_losing_add = true;
                    }
                }
            }

            let (surviving_rec, ranks_rec) = if pruned_losing_add {
                compute_surviving_valid(
                    genesis_hash,
                    genesis_payload,
                    &topo,
                    &valid_nodes,
                    &ancestors,
                    &next_cutoffs,
                    None,
                )?
            } else {
                (surviving_base, ranks_base)
            };

            // Also inspect frames surviving under `current_cutoffs` (with latest blocked/equiv/rec
            // cutoffs merged) so any lower-rank cut-off unblocked by a higher-rank cut-off (such as
            // `H_cut` in a 3-cycle paradox) is guaranteed to be tested by Higher-Rank Preservation
            // and permanently blocked instead of slipping into `final_pruned`!
            let mut cur_with_blocks = current_cutoffs.clone();
            cur_with_blocks
                .blocked_frames
                .extend(next_cutoffs.blocked_frames.iter().copied());
            cur_with_blocks
                .equivocation_seq
                .extend(next_cutoffs.equivocation_seq.iter().map(|(&k, &v)| (k, v)));
            let (surviving_cur, ranks_cur) = compute_surviving_valid(
                genesis_hash,
                genesis_payload,
                &topo,
                &valid_nodes,
                &ancestors,
                &cur_with_blocks,
                None,
            )?;

            // Step C: Build Remove/SetRole cut-offs strictly in immutable `(MemberRank, topo_pos, hash)`
            // order with Higher-Rank Preservation (kills N8 sockpuppets AND Section 4 3-cycle DoS!):
            // A lower-rank candidate `ch` is accepted ONLY IF (1) `ch` survives under `next_cutoffs` AND
            // (2) EVERY already-accepted higher-rank cut-off STILL survives under `next_cutoffs ∪ {ch}`.
            // Otherwise `ch` is permanently added to `persisted_blocked` (guaranteed monotone termination!).
            let mut candidates: Vec<(MemberRank, usize, FrameHash, KeyId)> = Vec::new();
            for &h in &topo {
                if h == genesis_hash {
                    continue;
                }
                let rank = if surviving_cur.contains(&h) {
                    ranks_cur.get(&h)
                } else if surviving_rec.contains(&h) {
                    ranks_rec.get(&h)
                } else {
                    None
                };
                let Some(rank) = rank else {
                    continue;
                };
                let p = &valid_nodes[&h];
                if matches!(p.body, FrameBody::Member(MemberOp::Remove { .. }))
                    || matches!(
                        p.body,
                        FrameBody::Member(MemberOp::SetRole { role, .. }) if !role.can_manage_members()
                    )
                {
                    candidates.push((rank.clone(), topo_pos[&h], h, p.author));
                }
            }
            candidates.sort_by(|a, b| {
                a.0.cmp(&b.0)
                    .then_with(|| a.1.cmp(&b.1))
                    .then_with(|| a.2.cmp(&b.2))
            });

            let mut accepted_in_round: Vec<FrameHash> = Vec::new();
            for (_rank, _pos, ch, author) in candidates {
                let ch_seq = valid_nodes[&ch].seq;
                if next_cutoffs.cuts_off(ch, author, ch_seq, &ancestors) {
                    continue;
                }
                // Check (1): Does `ch` survive under `next_cutoffs`?
                let mut scope = ancestors[&ch].clone();
                scope.insert(ch);
                let (anc_surviving, _) = compute_surviving_valid(
                    genesis_hash,
                    genesis_payload,
                    &topo,
                    &valid_nodes,
                    &ancestors,
                    &next_cutoffs,
                    Some(&scope),
                )?;
                if !anc_surviving.contains(&ch) {
                    continue;
                }

                // Check (2): Higher-Rank Preservation — adding `ch` MUST NOT invalidate any
                // already-accepted higher-rank cut-off!
                let mut trial = next_cutoffs.clone();
                match &valid_nodes[&ch].body {
                    FrameBody::Member(MemberOp::Remove { target, .. }) => {
                        trial.removes.entry(*target).or_default().insert(ch);
                    }
                    FrameBody::Member(MemberOp::SetRole { target, role, .. })
                        if !role.can_manage_members() =>
                    {
                        trial.demotes.entry(*target).or_default().insert(ch);
                    }
                    _ => continue,
                }
                let mut preserves_higher = true;
                for &prev_h in &accepted_in_round {
                    let mut prev_scope = ancestors[&prev_h].clone();
                    prev_scope.insert(prev_h);
                    let (prev_surv, _) = compute_surviving_valid(
                        genesis_hash,
                        genesis_payload,
                        &topo,
                        &valid_nodes,
                        &ancestors,
                        &trial,
                        Some(&prev_scope),
                    )?;
                    if !prev_surv.contains(&prev_h) {
                        preserves_higher = false;
                        break;
                    }
                }
                if preserves_higher {
                    next_cutoffs = trial;
                    accepted_in_round.push(ch);
                } else {
                    persisted_blocked.insert(ch);
                    next_cutoffs.blocked_frames.insert(ch);
                }
            }

            // Step D: In-loop member-scoped equivocation detection (Section 1A & 1B)!
            // Any author with two distinct surviving frames at the same `seq` gets excluded from
            // `seq >= fs` INSIDE the fixpoint so invalidated cut-offs leave zero phantom damage!
            let (post_surviving, _) = compute_surviving_valid(
                genesis_hash,
                genesis_payload,
                &topo,
                &valid_nodes,
                &ancestors,
                &next_cutoffs,
                None,
            )?;
            let mut seen_author_seq: BTreeMap<(KeyId, u64), FrameHash> = BTreeMap::new();
            for &h in &topo {
                if !post_surviving.contains(&h) {
                    continue;
                }
                let p = &valid_nodes[&h];
                let key = (p.author, p.seq);
                if let Some(&prev_h) = seen_author_seq.get(&key) {
                    if prev_h != h {
                        let (fa, fb) = if prev_h < h { (prev_h, h) } else { (h, prev_h) };
                        persisted_equiv_proofs.insert(
                            (fa, fb),
                            FraudProof {
                                author: p.author,
                                seq: p.seq,
                                frame_a: fa,
                                frame_b: fb,
                            },
                        );
                        let e = persisted_equiv_seq.entry(p.author).or_insert(p.seq);
                        if p.seq < *e {
                            *e = p.seq;
                        }
                    }
                } else {
                    seen_author_seq.insert(key, h);
                }
            }
            next_cutoffs.equivocation_seq = persisted_equiv_seq.clone();

            persisted_rec_forks = round_rec_forks;

            if next_cutoffs == current_cutoffs
                && persisted_blocked.len() == prev_blocked_len
                && persisted_equiv_seq == prev_equiv_snapshot
            {
                converged = true;
                break;
            }
            current_cutoffs = next_cutoffs;
        }

        // Fail CLOSED on non-convergence — NEVER fall through to an unconverged state!
        if !converged {
            return Err(CoreError::InvalidFrame(
                "membership DAG fixpoint failed to converge".into(),
            ));
        }

        // Final surviving valid set under converged `current_cutoffs` (including equivocation exclusions!).
        let (final_pruned, _) = compute_surviving_valid(
            genesis_hash,
            genesis_payload,
            &topo,
            &valid_nodes,
            &ancestors,
            &current_cutoffs,
            None,
        )?;

        let all_fraud_proofs: Vec<FraudProof> = persisted_rec_forks
            .values()
            .chain(persisted_equiv_proofs.values())
            .cloned()
            .collect();
        let equivocation_seq = current_cutoffs.equivocation_seq.clone();
        let quarantined_recovery_keys: BTreeSet<KeyId> = current_cutoffs
            .forked_recovery_common_anc
            .keys()
            .copied()
            .collect();

        let final_eval = replay_subset(
            genesis_hash,
            genesis_payload,
            &topo,
            &valid_nodes,
            &ancestors,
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
            let st = replay_subset(
                genesis_hash,
                genesis_payload,
                &topo,
                &valid_nodes,
                &ancestors,
                &incl_set,
            )?;
            snapshots.insert(h, st.snapshot());
        }

        // ClearFraud can ONLY clear a FraudProof if a surviving ClearFraud frame causally descends
        // from at least one of the fraud frames AND is NOT an ancestor of either fraud frame (prevents pre-clearing, 5C!).
        let active_fraud: Vec<FraudProof> = all_fraud_proofs
            .into_iter()
            .filter(|fp| {
                let cleared = final_eval
                    .cleared_fraud_frames
                    .get(&fp.author)
                    .is_some_and(|cfs| {
                        cfs.iter().any(|&ch| {
                            let ch_anc = ancestors.get(&ch);
                            let descends = ch_anc.is_some_and(|a| {
                                a.contains(&fp.frame_a) || a.contains(&fp.frame_b)
                            });
                            let precedes = ancestors
                                .get(&fp.frame_a)
                                .is_some_and(|a| a.contains(&ch))
                                || ancestors
                                    .get(&fp.frame_b)
                                    .is_some_and(|a| a.contains(&ch));
                            descends && !precedes
                        })
                    });
                !cleared
            })
            .collect();

        let mut state = Self {
            vault_id: final_eval.vault_id,
            genesis_hash: final_eval.genesis_hash,
            vault_name: final_eval.vault_name,
            recovery_root: final_eval.recovery_root,
            retired_recovery_keys: final_eval.retired_recovery_keys,
            quarantined_recovery_keys,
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
            let wrapped_fps: BTreeSet<[u8; 32]> = cur_bundle
                .wraps
                .iter()
                .chain(extra)
                .map(|w| w.recipient_fp)
                .collect();
            // Flag needs_rotation if ANY unauthorized recipient is wrapped OR ANY active recipient is missing (6D)!
            state.needs_rotation = wrapped_fps.iter().any(|fp| !allowed_fps.contains(fp))
                || allowed_fps.iter().any(|fp| !wrapped_fps.contains(fp));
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
        if member_heads.is_empty()
            || self.retired_recovery_keys.contains(&author)
            || self.quarantined_recovery_keys.contains(&author)
        {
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
    ancestors: &BTreeMap<FrameHash, BTreeSet<FrameHash>>,
    subset: &BTreeSet<FrameHash>,
) -> Result<EvalState> {
    let mut st = EvalState::from_genesis(genesis_hash, genesis_payload)?;
    for &h in topo {
        if h == genesis_hash || !subset.contains(&h) {
            continue;
        }
        let p = &nodes[&h];
        st.apply(h, p, ancestors);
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
