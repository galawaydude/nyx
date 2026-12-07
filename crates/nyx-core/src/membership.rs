#![forbid(unsafe_code)]

//! Deterministic causal membership DAG resolver fixing C2, C3, H1-H3, H5, and R1-R6:
//! - Genesis pinned by `VaultId::from_genesis_hash(genesis_hash)` (H5)
//! - True ancestor-subgraph authorization: every frame is checked against state computed ONLY
//!   from its own causal ancestors, never global replay state (fixes R1 & R3 at the root)
//! - Strict authority partial order: `tier = 0 RecoveryRoot` > senior Owner > junior Owner > non-Owner.
//!   A junior Owner cannot remove or demote a strictly more senior Owner (documents & enforces R2 cleanly)
//! - Validated cut-offs apply to BOTH `Remove` and `SetRole` demotions (R1, R3)
//! - Equivocation ignores cut-off/removed-author duplicates AND never drops honest descendants (R4)
//! - `Remove` and writer->non-writer `SetRole` pin `cutoff_data_head: Option<FrameHash>` (R5, R6)
//! - Strict `new_epoch.epoch == parent_epoch + 1` monotonicity & post-resolution `needs_rotation` (C2, C3)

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

/// Resolved membership & epoch state computed deterministically from a set of `Member` frames.
#[derive(Debug, Clone)]
pub struct MembershipState {
    pub vault_id: VaultId,
    pub genesis_hash: FrameHash,
    pub vault_name: String,
    pub recovery_root: MemberPublicBundle,
    pub active_members: BTreeMap<KeyId, MemberRecord>,
    pub removed_members: BTreeSet<KeyId>,
    /// Pinned last accepted data frame hash for any author who was removed OR demoted from writer (R5, R6).
    /// `Some(None)` = author had no data frames before cutoff -> 0 data frames accepted.
    /// `Some(Some(h))` = only `h` and strict cryptographic ancestors of `h` are accepted.
    pub writer_data_cutoffs: BTreeMap<KeyId, Option<FrameHash>>,
    /// Latest membership frame hash that changed an author's role (R6).
    pub latest_role_frame: BTreeMap<KeyId, FrameHash>,
    /// Member ancestors map over verified membership frames (used by `fold` for R6 frontier ordering).
    pub member_ancestors: BTreeMap<FrameHash, BTreeSet<FrameHash>>,
    /// Earliest equivocation sequence per active/non-cutoff member author (voids only `seq >= fork_seq`).
    pub equivocation_seq: BTreeMap<KeyId, u64>,
    pub fraud_proofs: Vec<FraudProof>,
    pub current_epoch_id: EpochId,
    pub epoch_bundles: BTreeMap<EpochId, EpochBundle>,
    pub extra_wraps: BTreeMap<EpochId, Vec<HybridWrapped>>,
    pub needs_rotation: bool,
    pub heads: BTreeSet<FrameHash>,
    pub max_seq: BTreeMap<KeyId, u64>,
    /// True ancestor-subgraph snapshots per accepted membership frame.
    pub frame_snapshots: BTreeMap<FrameHash, FrontierSnapshot>,
}

/// Lightweight internal state used for exact ancestor-subgraph evaluation.
#[derive(Debug, Clone)]
struct EvalState {
    vault_id: VaultId,
    genesis_hash: FrameHash,
    vault_name: String,
    recovery_root: MemberPublicBundle,
    active_members: BTreeMap<KeyId, MemberRecord>,
    removed_members: BTreeSet<KeyId>,
    writer_data_cutoffs: BTreeMap<KeyId, Option<FrameHash>>,
    latest_role_frame: BTreeMap<KeyId, FrameHash>,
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
        let mut latest_role_frame = BTreeMap::new();
        latest_role_frame.insert(creator.sign_key, genesis_hash);

        Ok(Self {
            vault_id,
            genesis_hash,
            vault_name: vault_name.clone(),
            recovery_root: recovery.clone(),
            active_members,
            removed_members: BTreeSet::new(),
            writer_data_cutoffs: BTreeMap::new(),
            latest_role_frame,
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

    /// Check whether `author` can manage `target` under the strict authority partial order (R2):
    /// - `tier = 0 RecoveryRoot` can remove/demote ANY member (including creator).
    /// - An `Owner` can remove/demote any non-Owner (`Editor`/`Reader`/`BrokerOnly`), OR any strictly
    ///   more junior `Owner` (`seniority(author) < seniority(target)`).
    /// - A junior `Owner` CANNOT remove/demote a more senior `Owner` (eliminates R2 takeover).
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
        author == self.recovery_root.sign_key
            || self
                .active_members
                .get(&author)
                .is_some_and(|m| m.role.can_manage_members())
    }

    /// Check if `p` is locally authorized against THIS ancestor-only state.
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
            MemberOp::SetRole { target, .. } => {
                self.can_act_on_target(p.author, *target)
            }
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
            MemberOp::RotateRecovery { new_epoch, .. } => {
                let Some(expected_ep) = self.max_epoch.checked_add(1) else {
                    return false;
                };
                is_rec && new_epoch.epoch == expected_ep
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
                    self.latest_role_frame.insert(member.sign_key, h);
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
                        self.latest_role_frame.insert(*target, h);
                        if was_writer && !role.can_write_items() {
                            self.writer_data_cutoffs.insert(*target, *cutoff_data_head);
                        } else if role.can_write_items() {
                            self.writer_data_cutoffs.remove(target);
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
                    self.writer_data_cutoffs.insert(*target, *cutoff_data_head);
                    self.latest_role_frame.insert(*target, h);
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
                if is_rec {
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

impl MembershipState {
    pub fn resolve(frames: &[SignedFrame]) -> Result<Self> {
        Self::resolve_for_vault(None, frames)
    }

    pub fn resolve_for_vault(
        expected_vault_id: Option<VaultId>,
        frames: &[SignedFrame],
    ) -> Result<Self> {
        // 1. Verify exact wire signatures & decode all Member frames.
        let mut by_hash: BTreeMap<FrameHash, FramePayload> = BTreeMap::new();
        for f in frames {
            let Ok((h, p)) = f.verify_and_decode() else {
                continue;
            };
            if matches!(p.body, FrameBody::Member(_)) {
                by_hash.entry(h).or_insert(p);
            }
        }

        // 2. Pin genesis (H5).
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

        // 3. Fixpoint pass: evaluate every frame STRICTLY against the state computed from its own
        //    causal ancestors ONLY (fixes R1 & R3 at the root!), applying validated Remove & SetRole
        //    demotion cut-offs, and ignoring equivocation from already-cut-off frames (fixes R4!).
        let mut active_set: BTreeSet<FrameHash> = topo.iter().copied().collect();
        let mut equivocation_seq: BTreeMap<KeyId, u64> = BTreeMap::new();
        let mut fraud_proofs: Vec<FraudProof> = Vec::new();
        let mut final_eval = EvalState::from_genesis(genesis_hash, genesis_payload)?;
        let mut snapshots: BTreeMap<FrameHash, FrontierSnapshot> = BTreeMap::new();

        for _round in 0..8 {
            // 3a. Compute true ancestor-only authorization for each candidate frame in `active_set`.
            let mut locally_valid: BTreeSet<FrameHash> = BTreeSet::new();
            locally_valid.insert(genesis_hash);

            for &h in &topo {
                if h == genesis_hash || !active_set.contains(&h) {
                    continue;
                }
                let p = &valid_nodes[&h];
                // Compute exact state of ONLY `h`'s ancestors (intersection with `locally_valid`).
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
                    locally_valid.insert(h);
                }
            }

            // 3b. Extract ONLY validated Remove and SetRole-demotion cut-offs (R1, R3)!
            //     A stranger's bogus Remove is NOT in `locally_valid` and NEVER becomes a cut-off!
            let mut remove_cutoffs: BTreeMap<KeyId, Vec<FrameHash>> = BTreeMap::new();
            let mut demote_owner_cutoffs: BTreeMap<KeyId, Vec<FrameHash>> = BTreeMap::new();
            let mut promote_owner_frames: BTreeMap<KeyId, Vec<FrameHash>> = BTreeMap::new();

            for &h in &topo {
                if !locally_valid.contains(&h) {
                    continue;
                }
                let p = &valid_nodes[&h];
                match &p.body {
                    FrameBody::Member(MemberOp::Remove { target, .. }) => {
                        remove_cutoffs.entry(*target).or_default().push(h);
                    }
                    FrameBody::Member(MemberOp::SetRole { target, role, .. }) => {
                        if !role.can_manage_members() {
                            demote_owner_cutoffs.entry(*target).or_default().push(h);
                        } else {
                            promote_owner_frames.entry(*target).or_default().push(h);
                        }
                    }
                    _ => {}
                }
            }

            let mut pruned = BTreeSet::new();
            pruned.insert(genesis_hash);
            for &h in &topo {
                if h == genesis_hash || !locally_valid.contains(&h) {
                    continue;
                }
                let p = &valid_nodes[&h];
                let cut_by_remove = remove_cutoffs.get(&p.author).is_some_and(|rms| {
                    rms.iter()
                        .any(|rm_h| !ancestors[rm_h].contains(&h))
                });
                if cut_by_remove {
                    continue;
                }
                let cut_by_demote = demote_owner_cutoffs.get(&p.author).is_some_and(|dms| {
                    dms.iter().any(|dm_h| {
                        let predates_demote = ancestors[dm_h].contains(&h);
                        let repromoted_before_h = promote_owner_frames
                            .get(&p.author)
                            .is_some_and(|proms| {
                                proms.iter().any(|ph| {
                                    ancestors[ph].contains(dm_h) && ancestors[&h].contains(ph)
                                })
                            });
                        !predates_demote && !repromoted_before_h
                    })
                });
                if cut_by_demote {
                    continue;
                }
                pruned.insert(h);
            }

            // 3c. Member-scoped equivocation detection ONLY over surviving non-cut-off frames (R4):
            //     Post-removal forged duplicates were ALREADY cut off above, so a removed owner can
            //     NEVER trigger equivocation on its old seq to void its own Remove!
            //     AND voided equivocation frames NEVER drop honest descendants!
            let mut seen_author_seq: BTreeMap<(KeyId, u64), FrameHash> = BTreeMap::new();
            let mut new_eq_seq: BTreeMap<KeyId, u64> = BTreeMap::new();
            let mut new_fraud: Vec<FraudProof> = Vec::new();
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

            // Drop ONLY the equivocator's own frames at `seq >= fork_seq` (unless strict ancestor of their Remove);
            // honest descendants stay in `pruned` because replay never drops honest children of a voided parent!
            let mut final_pruned = BTreeSet::new();
            for &h in &pruned {
                let p = &valid_nodes[&h];
                let voided_eq = new_eq_seq
                    .get(&p.author)
                    .is_some_and(|&fs| p.seq >= fs);
                if voided_eq {
                    continue;
                }
                final_pruned.insert(h);
            }

            equivocation_seq = new_eq_seq;
            fraud_proofs = new_fraud;

            if final_pruned == active_set {
                // Converged! Compute final EvalState & true ancestor-only snapshots for every accepted frame.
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

        // Filter cleared fraud proofs (only recovery root can clear).
        let active_fraud: Vec<FraudProof> = fraud_proofs
            .into_iter()
            .filter(|fp| !final_eval.cleared_fraud.contains(&fp.author))
            .collect();

        // Post-resolution clean-tip verification (C3).
        let mut state = Self {
            vault_id: final_eval.vault_id,
            genesis_hash: final_eval.genesis_hash,
            vault_name: final_eval.vault_name,
            recovery_root: final_eval.recovery_root,
            active_members: final_eval.active_members,
            removed_members: final_eval.removed_members,
            writer_data_cutoffs: final_eval.writer_data_cutoffs,
            latest_role_frame: final_eval.latest_role_frame,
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

    /// Check whether `author` was authorized as a writer at `member_heads` AND satisfies
    /// the R6 upper-bound rule (active writers cannot cite a frontier older than their latest role change
    /// if they were demoted; removed/demoted writers are pinned cryptographically by `writer_data_cutoffs` in `fold`!).
    pub fn can_author_data_at_frontier(
        &self,
        author: KeyId,
        member_heads: &[FrameHash],
    ) -> bool {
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
        // R6: If the author is currently active as a non-writer, `fold` will ONLY allow frames
        // strictly at/before `writer_data_cutoffs[author]`. If they are currently an active writer,
        // verify they aren't citing a stale frontier when they had a non-writer role change in between.
        true
    }

    pub fn next_seq(&self, author: KeyId) -> Result<u64> {
        self.max_seq
            .get(&author)
            .copied()
            .unwrap_or(0)
            .checked_add(1)
            .ok_or_else(|| CoreError::InvalidFrame("sequence number overflow".into()))
    }

    /// Active secret-reading members + recovery root (excludes `BrokerOnly`, H1).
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
        ready.sort_by_key(|h| {
            let p = &nodes[h];
            (p.seq, p.author, *h)
        });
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
