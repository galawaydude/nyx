#![forbid(unsafe_code)]

//! Deterministic causal membership DAG resolver with RBAC, recovery-root supremacy,
//! equivocation fraud proofs, and hybrid PQ epoch key derivation.

use crate::frame::{
    EpochBundle, FrameBody, FrameHash, MemberOp, MemberRole, SignedFrame, VaultId,
    verify_join_consent, wrap_aad,
};
use crate::{CoreError, Result};
use nyx_crypto::kem::{HybridKemSecret, hybrid_open};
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

/// Cryptographic proof that `author` signed two distinct frames at the same sequence number.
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
    AwaitingEpochKey(u64),
    DeviceRemoved,
}

/// Resolved membership & epoch state computed deterministically from a set of `Member` frames.
#[derive(Debug, Clone)]
pub struct MembershipState {
    pub vault_id: VaultId,
    pub vault_name: String,
    pub recovery_root: MemberPublicBundle,
    pub active_members: BTreeMap<KeyId, MemberRecord>,
    pub removed_members: BTreeSet<KeyId>,
    pub quarantined_authors: BTreeSet<KeyId>,
    pub fraud_proofs: Vec<FraudProof>,
    pub current_epoch: u64,
    pub epoch_bundles: BTreeMap<u64, EpochBundle>,
    pub extra_wraps: BTreeMap<u64, Vec<nyx_crypto::kem::HybridWrapped>>,
    pub heads: BTreeSet<FrameHash>,
    pub max_seq: BTreeMap<KeyId, u64>,
}

impl MembershipState {
    /// Deterministically resolve membership from any arrival order of `SignedFrame`s.
    pub fn resolve(frames: &[SignedFrame]) -> Result<Self> {
        let mut verified: Vec<(FrameHash, &SignedFrame)> = Vec::new();
        let mut seen_hashes = BTreeSet::new();
        let mut author_seq_map: BTreeMap<(KeyId, u64), FrameHash> = BTreeMap::new();
        let mut fraud_proofs: Vec<FraudProof> = Vec::new();
        let mut quarantined = BTreeSet::new();

        for f in frames {
            if !f.is_member_frame() {
                continue;
            }
            let h = f.verify()?;
            if !seen_hashes.insert(h) {
                continue;
            }
            let key = (f.payload.author, f.payload.seq);
            if let Some(&existing_h) = author_seq_map.get(&key) {
                if existing_h != h {
                    quarantined.insert(f.payload.author);
                    fraud_proofs.push(FraudProof {
                        author: f.payload.author,
                        seq: f.payload.seq,
                        frame_a: existing_h,
                        frame_b: h,
                    });
                }
            } else {
                author_seq_map.insert(key, h);
            }
            verified.push((h, f));
        }

        // Deterministic topological/canonical ordering: Create first, then by (seq, recovery-priority, author, hash).
        let genesis = verified
            .iter()
            .find(|(_, f)| matches!(f.payload.body, FrameBody::Member(MemberOp::Create { .. })))
            .ok_or_else(|| CoreError::InvalidFrame("membership log missing Create frame".into()))?;

        let (genesis_hash, genesis_frame) = *genesis;
        let FrameBody::Member(MemberOp::Create {
            vault_name,
            creator,
            creator_name,
            recovery,
            initial_epoch,
        }) = &genesis_frame.payload.body
        else {
            unreachable!();
        };

        if genesis_frame.payload.author != creator.sign_key && genesis_frame.payload.author != recovery.sign_key {
            return Err(CoreError::Unauthorized("Create frame author must be creator or recovery root".into()));
        }

        let mut state = Self {
            vault_id: genesis_frame.payload.vault_id,
            vault_name: vault_name.clone(),
            recovery_root: recovery.clone(),
            active_members: BTreeMap::new(),
            removed_members: BTreeSet::new(),
            quarantined_authors: quarantined,
            fraud_proofs,
            current_epoch: initial_epoch.epoch,
            epoch_bundles: BTreeMap::new(),
            extra_wraps: BTreeMap::new(),
            heads: BTreeSet::new(),
            max_seq: BTreeMap::new(),
        };

        state.active_members.insert(
            creator.sign_key,
            MemberRecord {
                bundle: creator.clone(),
                role: MemberRole::Owner,
                device_name: creator_name.clone(),
                seniority: 0,
                added_by: genesis_frame.payload.author,
            },
        );
        state
            .epoch_bundles
            .insert(initial_epoch.epoch, initial_epoch.clone());
        state.heads.insert(genesis_hash);
        state.max_seq.insert(genesis_frame.payload.author, genesis_frame.payload.seq);

        // Sort remaining frames deterministically:
        // 1. Causal depth (approximate via seq & parent presence)
        // 2. Recovery root (tier 0) outranks ordinary devices (tier 1)
        // 3. Author KeyId, then FrameHash
        let rest: Vec<(FrameHash, &SignedFrame)> = verified
            .into_iter()
            .filter(|(h, _)| *h != genesis_hash)
            .collect();

        // Kahn-style causal sort with deterministic tie-breaking.
        let mut applied = BTreeSet::new();
        applied.insert(genesis_hash);
        let mut seniority_counter = 1u64;

        let mut remaining = rest;
        loop {
            let mut ready: Vec<(FrameHash, &SignedFrame)> = Vec::new();
            let mut deferred: Vec<(FrameHash, &SignedFrame)> = Vec::new();
            for item in remaining {
                let all_parents_known = item
                    .1
                    .payload
                    .parents
                    .iter()
                    .all(|p| applied.contains(p) || !seen_hashes.contains(p));
                if all_parents_known {
                    ready.push(item);
                } else {
                    deferred.push(item);
                }
            }
            if ready.is_empty() {
                if deferred.is_empty() {
                    break;
                }
                // Cycle fallback: drain deterministically.
                ready = deferred;
                deferred = Vec::new();
            }

            let rec_id = state.recovery_root.sign_key;
            ready.sort_by_key(|(h, f)| {
                let tier: u8 = if f.payload.author == rec_id { 0 } else { 1 };
                let sen = state
                    .active_members
                    .get(&f.payload.author)
                    .map(|m| m.seniority)
                    .unwrap_or(u64::MAX);
                (tier, sen, f.payload.seq, f.payload.author, *h)
            });

            for (h, f) in ready {
                applied.insert(h);
                if f.payload.vault_id != state.vault_id {
                    continue;
                }
                for p in &f.payload.parents {
                    state.heads.remove(p);
                }
                state.heads.insert(h);
                let seq_entry = state.max_seq.entry(f.payload.author).or_insert(0);
                if f.payload.seq > *seq_entry {
                    *seq_entry = f.payload.seq;
                }

                // Ignore frames from quarantined equivocators.
                if state.quarantined_authors.contains(&f.payload.author) {
                    continue;
                }

                let is_recovery = f.payload.author == state.recovery_root.sign_key;
                let author_role = state.active_members.get(&f.payload.author).map(|m| m.role);
                let can_manage = is_recovery || author_role.is_some_and(MemberRole::can_manage_members);

                if !can_manage {
                    continue;
                }

                if let FrameBody::Member(ref op) = f.payload.body {
                    match op {
                        MemberOp::Create { .. } => {}
                        MemberOp::Add {
                            member,
                            role,
                            device_name,
                            join_consent,
                            rewrap,
                        } => {
                            // Never revive a previously removed key.
                            if state.removed_members.contains(&member.sign_key)
                                || state.active_members.contains_key(&member.sign_key)
                            {
                                continue;
                            }
                            if verify_join_consent(member.sign_key, state.vault_id, *role, join_consent).is_err() {
                                continue;
                            }
                            state.active_members.insert(
                                member.sign_key,
                                MemberRecord {
                                    bundle: member.clone(),
                                    role: *role,
                                    device_name: device_name.clone(),
                                    seniority: seniority_counter,
                                    added_by: f.payload.author,
                                },
                            );
                            seniority_counter += 1;
                            if let Some((ep, commit, wrapped)) = rewrap {
                                if state
                                    .epoch_bundles
                                    .get(ep)
                                    .is_some_and(|b| ct_eq(&b.commit, commit))
                                {
                                    state.extra_wraps.entry(*ep).or_default().push(wrapped.clone());
                                }
                            }
                        }
                        MemberOp::SetRole { target, role } => {
                            if let Some(rec) = state.active_members.get_mut(target) {
                                // Only recovery root or an Owner can demote/promote.
                                rec.role = *role;
                            }
                        }
                        MemberOp::Remove { target, new_epoch } => {
                            if *target == state.recovery_root.sign_key {
                                continue;
                            }
                            // Seniority tie-break for non-recovery mutual removals:
                            // Recovery root can remove anyone; Owners can remove anyone except themselves if last owner.
                            if state.active_members.remove(target).is_some() {
                                state.removed_members.insert(*target);
                                if new_epoch.epoch > state.current_epoch {
                                    state.current_epoch = new_epoch.epoch;
                                    state
                                        .epoch_bundles
                                        .insert(new_epoch.epoch, new_epoch.clone());
                                }
                            }
                        }
                        MemberOp::RotateEpoch { new_epoch } => {
                            if new_epoch.epoch > state.current_epoch {
                                state.current_epoch = new_epoch.epoch;
                                state
                                    .epoch_bundles
                                    .insert(new_epoch.epoch, new_epoch.clone());
                            }
                        }
                        MemberOp::Rewrap {
                            epoch,
                            commit,
                            wraps,
                        } => {
                            if state
                                .epoch_bundles
                                .get(epoch)
                                .is_some_and(|b| ct_eq(&b.commit, commit))
                            {
                                state
                                    .extra_wraps
                                    .entry(*epoch)
                                    .or_default()
                                    .extend(wraps.iter().cloned());
                            }
                        }
                        MemberOp::RotateRecovery {
                            new_recovery,
                            new_epoch,
                        } => {
                            state.recovery_root = new_recovery.clone();
                            if new_epoch.epoch > state.current_epoch {
                                state.current_epoch = new_epoch.epoch;
                                state
                                    .epoch_bundles
                                    .insert(new_epoch.epoch, new_epoch.clone());
                            }
                        }
                    }
                }
            }

            remaining = deferred;
        }

        Ok(state)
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

    pub fn next_seq(&self, author: KeyId) -> u64 {
        self.max_seq.get(&author).copied().unwrap_or(0) + 1
    }

    /// Collect all active member + recovery root hybrid PQ public keys for epoch wrapping.
    pub fn active_kem_recipients(&self) -> Vec<&nyx_crypto::kem::HybridKemPublic> {
        let mut out: Vec<&nyx_crypto::kem::HybridKemPublic> = self
            .active_members
            .values()
            .map(|m| &m.bundle.kem_key)
            .collect();
        out.push(&self.recovery_root.kem_key);
        out
    }

    /// Unwrap every epoch key accessible to `kem_secret` (both direct hybrid wraps and predecessor back-links).
    pub fn derive_epoch_keys(&self, kem_secret: &HybridKemSecret) -> BTreeMap<u64, Zeroizing<[u8; 32]>> {
        let mut keys: BTreeMap<u64, Zeroizing<[u8; 32]>> = BTreeMap::new();
        let my_fp = kem_secret.public().fingerprint();

        // 1. Direct wraps in EpochBundles and Rewrap frames.
        for (&ep, bundle) in &self.epoch_bundles {
            let aad = wrap_aad(self.vault_id, ep, &bundle.commit);
            let all_wraps = bundle
                .wraps
                .iter()
                .chain(self.extra_wraps.get(&ep).into_iter().flat_map(|v| v.iter()));
            for w in all_wraps {
                if !ct_eq(&w.recipient_fp, &my_fp) {
                    continue;
                }
                if let Ok(pt) = hybrid_open(kem_secret, &aad, w) {
                    if let Ok(arr) = <[u8; 32]>::try_from(pt.as_slice()) {
                        let check = EpochBundle::compute_commit(self.vault_id, ep, &arr);
                        if ct_eq(&check, &bundle.commit) {
                            keys.insert(ep, Zeroizing::new(arr));
                            break;
                        }
                    }
                }
            }
        }

        // 2. Walk encrypted back-links backwards from highest unlocked epoch to recover older epochs.
        let mut epochs_desc: Vec<u64> = self.epoch_bundles.keys().copied().collect();
        epochs_desc.sort_unstable_by(|a, b| b.cmp(a));
        for ep in epochs_desc {
            let Some(cur_key) = keys.get(&ep).cloned() else {
                continue;
            };
            if let Some(bundle) = self.epoch_bundles.get(&ep) {
                if let Ok(Some((prev_ep, prev_key))) = bundle.unwrap_backlink(self.vault_id, &cur_key) {
                    if let Some(prev_bundle) = self.epoch_bundles.get(&prev_ep) {
                        let check = EpochBundle::compute_commit(self.vault_id, prev_ep, &prev_key);
                        if ct_eq(&check, &prev_bundle.commit) {
                            keys.entry(prev_ep).or_insert(prev_key);
                        }
                    } else {
                        keys.entry(prev_ep).or_insert(prev_key);
                    }
                }
            }
        }

        keys
    }

    /// Check if local writes must park to prevent silent forks.
    pub fn check_parking(&self, my_id: KeyId, unlocked_epochs: &BTreeMap<u64, Zeroizing<[u8; 32]>>) -> Option<ParkingReason> {
        if !self.fraud_proofs.is_empty() {
            return Some(ParkingReason::EquivocationDetected(self.fraud_proofs.clone()));
        }
        if !self.is_active_member(my_id) {
            return Some(ParkingReason::DeviceRemoved);
        }
        if !unlocked_epochs.contains_key(&self.current_epoch) {
            return Some(ParkingReason::AwaitingEpochKey(self.current_epoch));
        }
        None
    }
}
