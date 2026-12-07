#![forbid(unsafe_code)]

//! Deterministic causal membership DAG resolver fixing C2, C3, H1, H2, H3, H5:
//! - Genesis pinned by `VaultId::from_genesis_hash(genesis_hash)` (H5)
//! - Ancestor-relative authorization + seniority/tier removal supremacy defeating backdated removals (C2)
//! - Strict `new_epoch.epoch == parent_epoch + 1` monotonicity (C2)
//! - Epochs keyed by `EpochId(epoch, commit)` with post-resolution clean-tip verification (`needs_rotation`) (C3)
//! - `BrokerOnly` excluded from epoch wraps (H1)
//! - `RotateRecovery` & `ClearFraud` restricted strictly to `current_recovery_root` (H2, H3)
//! - Member-scoped equivocation proofs voiding only frames at `seq >= fork_seq` (H3)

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

/// Cryptographic proof that a vault member signed two distinct frames at the same `(author, seq)`.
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
    /// Concurrent removals left a removed member with a wrap in the winning epoch bundle (C3).
    NeedsCleanTipRotation,
    AwaitingEpochKey(EpochId),
    DeviceRemoved,
}

/// Snapshot of member write eligibility at a specific membership frontier `FrameHash` (for C1).
#[derive(Debug, Clone, Default)]
pub struct FrontierSnapshot {
    pub roles: BTreeMap<KeyId, MemberRole>,
    pub recovery_key: Option<KeyId>,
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
    /// Pinned last accepted data `seq` for each removed member (C1).
    pub removed_data_cutoffs: BTreeMap<KeyId, u64>,
    /// Earliest equivocation sequence per member author (voids only `seq >= fork_seq`, H3).
    pub equivocation_seq: BTreeMap<KeyId, u64>,
    /// Active (uncleared) fraud proofs.
    pub fraud_proofs: Vec<FraudProof>,
    pub current_epoch_id: EpochId,
    pub epoch_bundles: BTreeMap<EpochId, EpochBundle>,
    pub extra_wraps: BTreeMap<EpochId, Vec<HybridWrapped>>,
    /// True if the winning `current_epoch_id` bundle still contains a wrap for any non-active / BrokerOnly key (C3).
    pub needs_rotation: bool,
    pub heads: BTreeSet<FrameHash>,
    pub max_seq: BTreeMap<KeyId, u64>,
    /// Cached per-frame membership roles (for as-of `member_heads` data authorization, C1).
    pub frame_snapshots: BTreeMap<FrameHash, FrontierSnapshot>,
}

impl MembershipState {
    /// Resolve membership for an expected pinned `VaultId` (or infer from the unique genesis when `None`).
    pub fn resolve(frames: &[SignedFrame]) -> Result<Self> {
        Self::resolve_for_vault(None, frames)
    }

    /// Deterministically resolve membership pinned to `expected_vault_id` (H5).
    pub fn resolve_for_vault(
        expected_vault_id: Option<VaultId>,
        frames: &[SignedFrame],
    ) -> Result<Self> {
        // 1. Verify exact wire signatures and decode all Member frames.
        let mut by_hash: BTreeMap<FrameHash, FramePayload> = BTreeMap::new();
        for f in frames {
            let Ok((h, p)) = f.verify_and_decode() else {
                continue;
            };
            if matches!(p.body, FrameBody::Member(_)) {
                by_hash.entry(h).or_insert(p);
            }
        }

        // 2. Pin genesis: find the Create frame whose hash matches `expected_vault_id` (H5).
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
        let FrameBody::Member(MemberOp::Create {
            vault_name,
            creator,
            creator_name,
            recovery,
            initial_epoch,
            ..
        }) = &genesis_payload.body
        else {
            unreachable!();
        };

        if genesis_payload.author != creator.sign_key
            && genesis_payload.author != recovery.sign_key
        {
            return Err(CoreError::Unauthorized(
                "Create frame author must be creator or recovery root".into(),
            ));
        }
        if initial_epoch.epoch != 0 {
            return Err(CoreError::InvalidFrame("genesis epoch must be 0".into()));
        }

        // 3. Keep only valid DAG frames belonging to this pinned vault_id (reject alternate Creates).
        let mut valid_nodes: BTreeMap<FrameHash, FramePayload> = BTreeMap::new();
        valid_nodes.insert(genesis_hash, genesis_payload.clone());
        for (h, p) in &by_hash {
            if *h == genesis_hash {
                continue;
            }
            if matches!(p.body, FrameBody::Member(MemberOp::Create { .. })) {
                continue;
            }
            if p.vault_id != vault_id {
                continue;
            }
            valid_nodes.insert(*h, p.clone());
        }

        // 4. Compute reachable causal subgraph from genesis and full ancestor sets.
        let (topo, ancestors) = topological_dag(genesis_hash, &valid_nodes);

        // 5. Compute raw seniority & known-member set from valid Add chain to scope equivocation (H3)
        //    and determine deterministic removal supremacy (C2).
        let mut ever_known_keys: BTreeSet<KeyId> = BTreeSet::new();
        let mut key_seniority: BTreeMap<KeyId, u64> = BTreeMap::new();
        ever_known_keys.insert(creator.sign_key);
        ever_known_keys.insert(recovery.sign_key);
        key_seniority.insert(recovery.sign_key, 0);
        key_seniority.insert(creator.sign_key, 1);

        let mut next_sen = 2u64;
        for h in &topo {
            let p = &valid_nodes[h];
            match &p.body {
                FrameBody::Member(MemberOp::Add { member, .. }) => {
                    if ever_known_keys.insert(member.sign_key) {
                        key_seniority.entry(member.sign_key).or_insert_with(|| {
                            let s = next_sen;
                            next_sen += 1;
                            s
                        });
                    }
                }
                FrameBody::Member(MemberOp::RotateRecovery { new_recovery, .. }) => {
                    ever_known_keys.insert(new_recovery.sign_key);
                    key_seniority.entry(new_recovery.sign_key).or_insert(0);
                }
                _ => {}
            }
        }

        // 6. Member-scoped equivocation detection (H3): strangers cannot freeze a vault,
        //    and only frames at `seq >= fork_seq` are voided (never retroactively voiding earlier Removes).
        let mut seen_author_seq: BTreeMap<(KeyId, u64), FrameHash> = BTreeMap::new();
        let mut equivocation_seq: BTreeMap<KeyId, u64> = BTreeMap::new();
        let mut all_fraud: Vec<FraudProof> = Vec::new();
        for h in &topo {
            let p = &valid_nodes[h];
            if !ever_known_keys.contains(&p.author) {
                continue;
            }
            let key = (p.author, p.seq);
            if let Some(&prev_h) = seen_author_seq.get(&key) {
                if prev_h != *h {
                    all_fraud.push(FraudProof {
                        author: p.author,
                        seq: p.seq,
                        frame_a: prev_h,
                        frame_b: *h,
                    });
                    let e = equivocation_seq.entry(p.author).or_insert(p.seq);
                    if p.seq < *e {
                        *e = p.seq;
                    }
                }
            } else {
                seen_author_seq.insert(key, *h);
            }
        }

        // 7. Determine authoritative removal cutoffs BEFORE final fold to defeat backdated removals (C2)!
        //    For any pair of concurrent removals between A and B (neither is an ancestor of the other),
        //    the higher-priority key (tier 0 recovery > lower seniority > smaller KeyId) wins, and ALL
        //    frames by a defeated/removed key that are NOT strict ancestors of the winning Remove are cut off!
        let mut candidate_removes: Vec<(FrameHash, KeyId, KeyId, u64)> = Vec::new(); // (hash, author, target, cutoff_data_seq)
        for h in &topo {
            let p = &valid_nodes[h];
            if equivocation_seq
                .get(&p.author)
                .is_some_and(|&fs| p.seq >= fs)
            {
                continue;
            }
            if let FrameBody::Member(MemberOp::Remove {
                target,
                cutoff_data_seq,
                ..
            }) = &p.body
            {
                if *target != recovery.sign_key {
                    candidate_removes.push((*h, p.author, *target, *cutoff_data_seq));
                }
            }
        }

        // Order candidate removes strictly by remover authority (tier, seniority, author, hash)
        // so senior/creator removes ALWAYS defeat backdated junior removes (C2).
        candidate_removes.sort_by_key(|(h, author, _, _)| {
            let sen = key_seniority.get(author).copied().unwrap_or(u64::MAX);
            let tier: u8 = if sen == 0 { 0 } else { 1 };
            (tier, sen, *author, *h)
        });

        let mut winning_removes: BTreeMap<KeyId, FrameHash> = BTreeMap::new(); // target -> winning Remove hash
        for (h, author, target, _) in &candidate_removes {
            // If `author` was already removed by a higher-authority Remove that is NOT a descendant of `h`
            // (i.e. `h` is not an ancestor of that Remove), then `author`'s Remove is cut off!
            if let Some(&author_rm_h) = winning_removes.get(author) {
                if !ancestors
                    .get(&author_rm_h)
                    .is_some_and(|anc| anc.contains(h))
                {
                    continue;
                }
            }
            winning_removes.entry(*target).or_insert(*h);
        }

        // 8. Replay the topological DAG with strict ancestor-relative authorization,
        //    removal cut-off, strict epoch == parent_epoch + 1, and per-frame snapshots!
        let mut state = Self {
            vault_id,
            genesis_hash,
            vault_name: vault_name.clone(),
            recovery_root: recovery.clone(),
            active_members: BTreeMap::new(),
            removed_members: BTreeSet::new(),
            removed_data_cutoffs: BTreeMap::new(),
            equivocation_seq: equivocation_seq.clone(),
            fraud_proofs: Vec::new(),
            current_epoch_id: initial_epoch.id(),
            epoch_bundles: BTreeMap::new(),
            extra_wraps: BTreeMap::new(),
            needs_rotation: false,
            heads: BTreeSet::new(),
            max_seq: BTreeMap::new(),
            frame_snapshots: BTreeMap::new(),
        };

        state.active_members.insert(
            creator.sign_key,
            MemberRecord {
                bundle: creator.clone(),
                role: MemberRole::Owner,
                device_name: creator_name.clone(),
                seniority: 1,
                added_by: genesis_payload.author,
            },
        );
        state
            .epoch_bundles
            .insert(initial_epoch.id(), initial_epoch.clone());
        state.heads.insert(genesis_hash);
        state
            .max_seq
            .insert(genesis_payload.author, genesis_payload.seq);

        let mut frame_epoch: BTreeMap<FrameHash, u64> = BTreeMap::new();
        frame_epoch.insert(genesis_hash, 0);
        state
            .frame_snapshots
            .insert(genesis_hash, snapshot_from_state(&state));

        let mut cleared_fraud_authors: BTreeSet<KeyId> = BTreeSet::new();
        let mut accepted_frames: BTreeSet<FrameHash> = BTreeSet::new();
        accepted_frames.insert(genesis_hash);
        let mut sen_counter = 2u64;

        for h in topo {
            if h == genesis_hash {
                continue;
            }
            let p = &valid_nodes[&h];

            // Must reference at least one accepted parent so nothing floats outside genesis.
            if p.parents.is_empty() || !p.parents.iter().all(|par| accepted_frames.contains(par)) {
                continue;
            }

            // Void frames at or after author's equivocation seq (H3).
            if equivocation_seq
                .get(&p.author)
                .is_some_and(|&fs| p.seq >= fs)
            {
                continue;
            }

            // Cut off any frame by a removed author that is NOT a strict ancestor of their winning Remove (C2).
            if let Some(&rm_h) = winning_removes.get(&p.author) {
                if !ancestors.get(&rm_h).is_some_and(|anc| anc.contains(&h)) {
                    continue;
                }
            }

            // Compute ancestor-relative parent epoch for strict `new_epoch.epoch == parent_epoch + 1` (C2).
            let parent_epoch = p
                .parents
                .iter()
                .filter_map(|par| frame_epoch.get(par).copied())
                .max()
                .unwrap_or(0);

            // Ancestor-relative authorization: check author's role in the union of their parents' snapshots!
            let author_is_recovery = p.author == state.recovery_root.sign_key;
            let author_is_owner_at_parents = p.parents.iter().any(|par| {
                state.frame_snapshots.get(par).is_some_and(|snap| {
                    snap.recovery_key == Some(p.author)
                        || snap
                            .roles
                            .get(&p.author)
                            .is_some_and(|r| r.can_manage_members())
                })
            });
            let author_still_owner =
                author_is_recovery || state.role_of(p.author).is_some_and(MemberRole::can_manage_members);

            if !author_is_owner_at_parents || !author_still_owner {
                continue;
            }

            let mut frame_resulting_epoch = parent_epoch;
            let mut applied = false;

            if let FrameBody::Member(ref op) = p.body {
                match op {
                    MemberOp::Create { .. } => {}
                    MemberOp::Add {
                        member,
                        role,
                        device_name,
                        join_consent,
                        rewrap,
                    } => {
                        if state.removed_members.contains(&member.sign_key)
                            || state.active_members.contains_key(&member.sign_key)
                        {
                            continue;
                        }
                        if verify_join_consent(member.sign_key, vault_id, *role, join_consent)
                            .is_err()
                        {
                            continue;
                        }
                        state.active_members.insert(
                            member.sign_key,
                            MemberRecord {
                                bundle: member.clone(),
                                role: *role,
                                device_name: device_name.clone(),
                                seniority: sen_counter,
                                added_by: p.author,
                            },
                        );
                        sen_counter += 1;
                        // H1: Never accept epoch rewraps for BrokerOnly devices!
                        if role.can_read_raw_secrets() {
                            if let Some((ep_id, wrapped)) = rewrap {
                                if state.epoch_bundles.contains_key(ep_id) {
                                    state
                                        .extra_wraps
                                        .entry(*ep_id)
                                        .or_default()
                                        .push(wrapped.clone());
                                }
                            }
                        }
                        applied = true;
                    }
                    MemberOp::SetRole { target, role } => {
                        if let Some(rec) = state.active_members.get_mut(target) {
                            rec.role = *role;
                            applied = true;
                        }
                    }
                    MemberOp::Remove {
                        target,
                        cutoff_data_seq,
                        new_epoch,
                    } => {
                        // Strict monotonicity: new_epoch.epoch MUST equal parent_epoch + 1 (C2).
                        let Some(expected_ep) = parent_epoch.checked_add(1) else {
                            continue;
                        };
                        if new_epoch.epoch != expected_ep || *target == state.recovery_root.sign_key
                        {
                            continue;
                        }
                        if state.active_members.remove(target).is_some() {
                            state.removed_members.insert(*target);
                            state.removed_data_cutoffs.insert(*target, *cutoff_data_seq);
                            let eid = new_epoch.id();
                            state.epoch_bundles.insert(eid, new_epoch.clone());
                            if (eid.epoch, eid.commit)
                                > (state.current_epoch_id.epoch, state.current_epoch_id.commit)
                            {
                                state.current_epoch_id = eid;
                            }
                            frame_resulting_epoch = new_epoch.epoch;
                            applied = true;
                        }
                    }
                    MemberOp::RotateEpoch { new_epoch } => {
                        let Some(expected_ep) = parent_epoch.checked_add(1) else {
                            continue;
                        };
                        if new_epoch.epoch != expected_ep {
                            continue;
                        }
                        let eid = new_epoch.id();
                        state.epoch_bundles.insert(eid, new_epoch.clone());
                        if (eid.epoch, eid.commit)
                            > (state.current_epoch_id.epoch, state.current_epoch_id.commit)
                        {
                            state.current_epoch_id = eid;
                        }
                        frame_resulting_epoch = new_epoch.epoch;
                        applied = true;
                    }
                    MemberOp::Rewrap { epoch_id, wraps } => {
                        if state.epoch_bundles.contains_key(epoch_id) {
                            state
                                .extra_wraps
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
                        // H2: ONLY the current recovery root can rotate recovery!
                        if !author_is_recovery {
                            continue;
                        }
                        let Some(expected_ep) = parent_epoch.checked_add(1) else {
                            continue;
                        };
                        if new_epoch.epoch != expected_ep {
                            continue;
                        }
                        state.recovery_root = new_recovery.clone();
                        let eid = new_epoch.id();
                        state.epoch_bundles.insert(eid, new_epoch.clone());
                        if (eid.epoch, eid.commit)
                            > (state.current_epoch_id.epoch, state.current_epoch_id.commit)
                        {
                            state.current_epoch_id = eid;
                        }
                        frame_resulting_epoch = new_epoch.epoch;
                        applied = true;
                    }
                    MemberOp::ClearFraud { target } => {
                        // H3: ONLY the recovery root can clear an equivocation freeze.
                        if !author_is_recovery {
                            continue;
                        }
                        cleared_fraud_authors.insert(*target);
                        applied = true;
                    }
                }
            }

            if applied {
                accepted_frames.insert(h);
                for par in &p.parents {
                    state.heads.remove(par);
                }
                state.heads.insert(h);
                let se = state.max_seq.entry(p.author).or_insert(0);
                if p.seq > *se {
                    *se = p.seq;
                }
                frame_epoch.insert(h, frame_resulting_epoch);
                state
                    .frame_snapshots
                    .insert(h, snapshot_from_state(&state));
            }
        }

        // Filter out fraud proofs cleared by recovery root.
        state.fraud_proofs = all_fraud
            .into_iter()
            .filter(|fp| !cleared_fraud_authors.contains(&fp.author))
            .collect();

        // 9. Post-resolution Clean-Tip Check (C3):
        //    Inspect the winning `current_epoch_id` bundle (+ any extra rewraps on it).
        //    If ANY wrap targets a key fingerprint NOT belonging to an active secret-reading member
        //    or current recovery root (e.g., concurrent Remove(X) + Remove(Y) or demoted to BrokerOnly),
        //    flag `needs_rotation = true` so writes park until an Owner rotates to a clean-tip epoch!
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
            let has_unauthorized_wrap = cur_bundle
                .wraps
                .iter()
                .chain(extra)
                .any(|w| !allowed_fps.contains(&w.recipient_fp));
            state.needs_rotation = has_unauthorized_wrap;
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

    /// Evaluate whether `author` was authorized to write data at `member_heads` AND within any removal cutoff (C1).
    pub fn can_author_data_at(
        &self,
        author: KeyId,
        data_seq: u64,
        member_heads: &[FrameHash],
    ) -> bool {
        if member_heads.is_empty() {
            return false;
        }
        // If author was removed, enforce their pinned data sequence cutoff (C1).
        if let Some(&cutoff) = self.removed_data_cutoffs.get(&author) {
            if data_seq > cutoff {
                return false;
            }
        }
        // Check all referenced member_heads exist and authorize `author` as Owner/Editor/RecoveryRoot.
        let mut verified_any = false;
        for mh in member_heads {
            let Some(snap) = self.frame_snapshots.get(mh) else {
                return false;
            };
            verified_any = true;
            let allowed = snap.recovery_key == Some(author)
                || snap
                    .roles
                    .get(&author)
                    .is_some_and(|r| r.can_write_items());
            if !allowed {
                return false;
            }
        }
        verified_any
    }

    pub fn next_seq(&self, author: KeyId) -> Result<u64> {
        self.max_seq
            .get(&author)
            .copied()
            .unwrap_or(0)
            .checked_add(1)
            .ok_or_else(|| CoreError::InvalidFrame("sequence number overflow".into()))
    }

    /// Collect all active secret-reading member + recovery root hybrid PQ public keys.
    /// Explicitly EXCLUDES `BrokerOnly` devices (H1)!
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

    /// Unwrap every `(epoch, commit)` key reachable by `kem_secret` via direct wraps and explicit back-links.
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

        // Iteratively walk explicit `prev_epoch` back-links until fixpoint.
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

    /// Check if local writes must park to prevent silent forks or leaked post-removal epochs.
    pub fn check_parking(
        &self,
        my_id: KeyId,
        unlocked_epochs: &BTreeMap<EpochId, Zeroizing<[u8; 32]>>,
    ) -> Option<ParkingReason> {
        if !self.fraud_proofs.is_empty() {
            return Some(ParkingReason::EquivocationDetected(self.fraud_proofs.clone()));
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

fn snapshot_from_state(state: &MembershipState) -> FrontierSnapshot {
    FrontierSnapshot {
        roles: state
            .active_members
            .iter()
            .map(|(&k, m)| (k, m.role))
            .collect(),
        recovery_key: Some(state.recovery_root.sign_key),
    }
}

/// Deterministic topological order + strict ancestor sets over verified DAG nodes reachable from `genesis`.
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
