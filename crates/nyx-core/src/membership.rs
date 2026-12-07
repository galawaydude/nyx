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

    fn apply(
        &mut self,
        h: FrameHash,
        p: &FramePayload,
        consent_ok: bool,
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
                rewrap,
                ..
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
                        && consent_ok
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

/// Compact bitset over topological node indices `0..N`.
#[derive(Debug, Clone, PartialEq, Eq)]
struct BitSet {
    words: Vec<u64>,
}

impl BitSet {
    fn new(len: usize) -> Self {
        Self {
            words: vec![0u64; (len + 63) / 64],
        }
    }

    #[inline]
    fn set(&mut self, idx: usize) {
        self.words[idx >> 6] |= 1u64 << (idx & 63);
    }

    #[inline]
    fn contains(&self, idx: usize) -> bool {
        (self.words[idx >> 6] & (1u64 << (idx & 63))) != 0
    }

    #[inline]
    fn or_assign(&mut self, other: &Self) {
        for (a, &b) in self.words.iter_mut().zip(other.words.iter()) {
            *a |= b;
        }
    }

    #[inline]
    fn intersects(&self, other: &Self) -> bool {
        self.words
            .iter()
            .zip(other.words.iter())
            .any(|(&a, &b)| (a & b) != 0)
    }

    #[inline]
    fn is_empty(&self) -> bool {
        self.words.iter().all(|&w| w == 0)
    }
}

/// Precomputed indexed DAG for `O(1)` bitset ancestor tests, pre-verified `join_consent`,
/// and incremental single-parent replay without cloning ML-KEM keys or `EpochBundle`s.
struct IndexedDag<'a> {
    hashes: Vec<FrameHash>,
    payloads: Vec<&'a FramePayload>,
    consent_ok: Vec<bool>,
    anc_bits: Vec<BitSet>,
    /// Single dominant parent `p` when `anc_bits[i] == anc_bits[p] ∪ {p}` (enables `O(1)` incremental replay).
    dominant_parent: Vec<Option<usize>>,
    /// Same-author ancestors `a < i` with `seq(i) <= seq(a)` (empty in honest DAGs -> `O(1)` check).
    bad_seq_anc: Vec<Vec<usize>>,
    frames_by_author: BTreeMap<KeyId, Vec<usize>>,
}

impl<'a> IndexedDag<'a> {
    fn build(
        vault_id: VaultId,
        topo: &[FrameHash],
        valid_nodes: &'a BTreeMap<FrameHash, FramePayload>,
    ) -> Self {
        let n = topo.len();
        let mut pos_of: BTreeMap<FrameHash, usize> = BTreeMap::new();
        for (i, &h) in topo.iter().enumerate() {
            pos_of.insert(h, i);
        }

        let mut payloads = Vec::with_capacity(n);
        let mut consent_ok = Vec::with_capacity(n);
        let mut anc_bits = Vec::with_capacity(n);
        let mut dominant_parent = Vec::with_capacity(n);
        let mut bad_seq_anc = Vec::with_capacity(n);
        let mut frames_by_author: BTreeMap<KeyId, Vec<usize>> = BTreeMap::new();

        for (i, &h) in topo.iter().enumerate() {
            let p = &valid_nodes[&h];
            payloads.push(p);

            let ok = match &p.body {
                FrameBody::Member(MemberOp::Add {
                    member,
                    role,
                    join_consent,
                    ..
                }) => verify_join_consent(member, vault_id, *role, join_consent).is_ok(),
                _ => true,
            };
            consent_ok.push(ok);

            let mut pars: Vec<usize> = p
                .parents
                .iter()
                .filter_map(|par| pos_of.get(par).copied())
                .collect();
            pars.sort_unstable();
            pars.dedup();

            let mut bits = BitSet::new(n);
            for &par in &pars {
                bits.set(par);
                bits.or_assign(&anc_bits[par]);
            }

            let dom = if pars.len() == 1 {
                Some(pars[0])
            } else {
                pars.iter().copied().find(|&cand| {
                    pars.iter()
                        .all(|&other| other == cand || anc_bits[cand].contains(other))
                })
            };

            let mut bad = Vec::new();
            if let Some(prev_by_author) = frames_by_author.get(&p.author) {
                for &a in prev_by_author {
                    if bits.contains(a) && p.seq <= payloads[a].seq {
                        bad.push(a);
                    }
                }
            }
            frames_by_author.entry(p.author).or_default().push(i);

            anc_bits.push(bits);
            dominant_parent.push(dom);
            bad_seq_anc.push(bad);
        }

        Self {
            hashes: topo.to_vec(),
            payloads,
            consent_ok,
            anc_bits,
            dominant_parent,
            bad_seq_anc,
            frames_by_author,
        }
    }

    fn build_ancestor_map(&self) -> BTreeMap<FrameHash, BTreeSet<FrameHash>> {
        let mut out = BTreeMap::new();
        for (i, &h) in self.hashes.iter().enumerate() {
            let mut set = BTreeSet::new();
            for (w_idx, &word) in self.anc_bits[i].words.iter().enumerate() {
                let mut w = word;
                while w != 0 {
                    let tz = w.trailing_zeros() as usize;
                    set.insert(self.hashes[(w_idx << 6) + tz]);
                    w &= w - 1;
                }
            }
            out.insert(h, set);
        }
        out
    }
}

#[derive(Debug, Clone)]
struct AuthMember {
    role: MemberRole,
    rank: MemberRank,
    net_key: KeyId,
}

/// Lightweight authorization-only projection of `EvalState` (zero ML-KEM / `EpochBundle` clones).
/// Semantically 100% identical to `EvalState::authorizes` and `EvalState::snapshot`.
#[derive(Debug, Clone)]
struct AuthState {
    recovery_key: KeyId,
    retired_recovery_keys: BTreeSet<KeyId>,
    active_members: BTreeMap<KeyId, AuthMember>,
    ever_owner: BTreeSet<KeyId>,
    removed_members: BTreeSet<KeyId>,
    epoch_ids: BTreeSet<EpochId>,
    max_epoch: u64,
}

impl AuthState {
    fn from_genesis(genesis_hash: FrameHash, genesis: &FramePayload) -> Result<Self> {
        let FrameBody::Member(MemberOp::Create {
            creator,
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
            AuthMember {
                role: MemberRole::Owner,
                rank: MemberRank::creator(genesis_hash),
                net_key: creator.net_key,
            },
        );
        let mut ever_owner = BTreeSet::new();
        ever_owner.insert(creator.sign_key);
        let mut epoch_ids = BTreeSet::new();
        epoch_ids.insert(initial_epoch.id());

        Ok(Self {
            recovery_key: recovery.sign_key,
            retired_recovery_keys: BTreeSet::new(),
            active_members,
            ever_owner,
            removed_members: BTreeSet::new(),
            epoch_ids,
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
            recovery_key: Some(self.recovery_key),
            max_epoch: self.max_epoch,
        }
    }

    fn authority_rank(&self, author: KeyId) -> Option<MemberRank> {
        if author == self.recovery_key {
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
        if target == self.recovery_key {
            return false;
        }
        if author == self.recovery_key {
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

    fn authorizes(&self, idx: usize, dag: &IndexedDag<'_>) -> bool {
        let p = dag.payloads[idx];
        let is_rec = p.author == self.recovery_key;
        let FrameBody::Member(ref op) = p.body else {
            return false;
        };
        match op {
            MemberOp::Create { .. } => false,
            MemberOp::Add { member, .. } => {
                dag.consent_ok[idx]
                    && self.is_owner_or_recovery(p.author)
                    && member.sign_key != self.recovery_key
                    && !self.retired_recovery_keys.contains(&member.sign_key)
                    && !self.removed_members.contains(&member.sign_key)
                    && !self.active_members.contains_key(&member.sign_key)
                    && !self
                        .active_members
                        .values()
                        .any(|r| r.net_key == member.net_key)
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
                self.is_owner_or_recovery(p.author) && self.epoch_ids.contains(epoch_id)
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
                    && new_recovery.sign_key != self.recovery_key
                    && !self.retired_recovery_keys.contains(&new_recovery.sign_key)
                    && !self.active_members.contains_key(&new_recovery.sign_key)
                    && !self.removed_members.contains(&new_recovery.sign_key)
            }
            MemberOp::ClearFraud { target } => is_rec && *target != p.author,
        }
    }

    fn apply(&mut self, idx: usize, dag: &IndexedDag<'_>) {
        let h = dag.hashes[idx];
        let p = dag.payloads[idx];
        let is_rec = p.author == self.recovery_key;
        let FrameBody::Member(ref op) = p.body else {
            return;
        };
        match op {
            MemberOp::Create { .. } | MemberOp::Rewrap { .. } | MemberOp::ClearFraud { .. } => {}
            MemberOp::Add { member, role, .. } => {
                if dag.consent_ok[idx] {
                    if let Some(adder_rank) = self.authority_rank(p.author) {
                        if member.sign_key != self.recovery_key
                            && !self.retired_recovery_keys.contains(&member.sign_key)
                            && !self.removed_members.contains(&member.sign_key)
                            && !self.active_members.contains_key(&member.sign_key)
                            && !self
                                .active_members
                                .values()
                                .any(|r| r.net_key == member.net_key)
                        {
                            if *role == MemberRole::Owner {
                                self.ever_owner.insert(member.sign_key);
                            }
                            self.active_members.insert(
                                member.sign_key,
                                AuthMember {
                                    role: *role,
                                    rank: MemberRank::child(&adder_rank, h),
                                    net_key: member.net_key,
                                },
                            );
                        }
                    }
                }
            }
            MemberOp::SetRole { target, role, .. } => {
                if self.can_act_on_target(p.author, *target, Some(*role)) {
                    if let Some(rec) = self.active_members.get_mut(target) {
                        if rec.role != *role || !role.can_write_items() {
                            rec.role = *role;
                            if *role == MemberRole::Owner {
                                self.ever_owner.insert(*target);
                            }
                        }
                    }
                }
            }
            MemberOp::Remove {
                target, new_epoch, ..
            } => {
                if new_epoch.epoch <= self.max_epoch.saturating_add(1)
                    && self.can_act_on_target(p.author, *target, None)
                    && self.active_members.remove(target).is_some()
                {
                    self.removed_members.insert(*target);
                    self.epoch_ids.insert(new_epoch.id());
                    if new_epoch.epoch > self.max_epoch {
                        self.max_epoch = new_epoch.epoch;
                    }
                }
            }
            MemberOp::RotateEpoch { new_epoch } => {
                if new_epoch.epoch <= self.max_epoch.saturating_add(1)
                    && self.is_owner_or_recovery(p.author)
                {
                    self.epoch_ids.insert(new_epoch.id());
                    if new_epoch.epoch > self.max_epoch {
                        self.max_epoch = new_epoch.epoch;
                    }
                }
            }
            MemberOp::RotateRecovery {
                new_recovery,
                new_epoch,
            } => {
                if is_rec
                    && new_epoch.epoch <= self.max_epoch.saturating_add(1)
                    && new_recovery.sign_key != self.recovery_key
                    && !self.retired_recovery_keys.contains(&new_recovery.sign_key)
                    && !self.active_members.contains_key(&new_recovery.sign_key)
                    && !self.removed_members.contains(&new_recovery.sign_key)
                {
                    self.retired_recovery_keys.insert(self.recovery_key);
                    self.recovery_key = new_recovery.sign_key;
                    self.epoch_ids.insert(new_epoch.id());
                    if new_epoch.epoch > self.max_epoch {
                        self.max_epoch = new_epoch.epoch;
                    }
                }
            }
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct ActiveCutoffs {
    /// Explicitly blocked frame indices (lower-rank causal-paradox cut-offs & losing concurrent Adds).
    blocked_frames: BTreeSet<usize>,
    /// Monotone member-scoped equivocation cut-offs (`author -> min equivocating seq`).
    equivocation_seq: BTreeMap<KeyId, u64>,
    removes: BTreeMap<KeyId, BTreeSet<usize>>,
    /// Accepted demotions (to non-Owner): cuts off frames CONCURRENT with the demotion.
    demotes: BTreeMap<KeyId, BTreeSet<usize>>,
    /// `old_recovery -> pinned or unique accepted RotateRecovery frame index`.
    rec_rotations: BTreeMap<KeyId, usize>,
    /// Conflicting RotateRecovery frame indices blocked due to unpinned conflict or pin mismatch.
    blocked_rec_rotations: BTreeSet<usize>,
    /// Unpinned forked recovery keys: `old_rec -> common ancestor bitset of all conflicting rotations`.
    forked_recovery_common_anc: BTreeMap<KeyId, BitSet>,
}

impl ActiveCutoffs {
    #[inline]
    fn cuts_off_idx(&self, idx: usize, author: KeyId, seq: u64, anc_bits: &[BitSet]) -> bool {
        if self.blocked_frames.contains(&idx) || self.blocked_rec_rotations.contains(&idx) {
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
            if !common_anc.contains(idx) {
                return true;
            }
        }
        if self
            .removes
            .get(&author)
            .is_some_and(|rms| rms.iter().any(|&rm_i| !anc_bits[rm_i].contains(idx)))
        {
            return true;
        }
        if self.demotes.get(&author).is_some_and(|dms| {
            dms.iter()
                .any(|&dm_i| !anc_bits[dm_i].contains(idx) && !anc_bits[idx].contains(dm_i))
        }) {
            return true;
        }
        if let Some(&rot_i) = self.rec_rotations.get(&author) {
            if idx != rot_i && !anc_bits[rot_i].contains(idx) {
                return true;
            }
        }
        false
    }
}

struct SurvivingResult {
    surviving: BitSet,
    ranks: Vec<Option<MemberRank>>,
    /// Incremental `AuthState` after each surviving node (for `O(N)` `frame_snapshots`!).
    states: Vec<AuthState>,
    state_slot: Vec<Option<usize>>,
}

/// Replay `AuthState` over `anc_bits[idx] ∩ surviving` (fallback for true multi-branch diamond merges).
fn replay_auth_subset(
    genesis_auth: &AuthState,
    dag: &IndexedDag<'_>,
    anc: &BitSet,
    surviving: &BitSet,
) -> AuthState {
    let mut st = genesis_auth.clone();
    for (w_idx, (&a, &s)) in anc.words.iter().zip(surviving.words.iter()).enumerate() {
        let mut mask = a & s;
        while mask != 0 {
            let tz = mask.trailing_zeros() as usize;
            let j = (w_idx << 6) + tz;
            if j > 0 {
                st.apply(j, dag);
            }
            mask &= mask - 1;
        }
    }
    st
}

/// Incremental least-fixpoint evaluator: carries `AuthState` forward in `O(1)` along single-parent
/// / dominant-parent chains and falls back to exact bitset replay only at true diamond merges.
/// Semantically 100% identical to full per-node replay from genesis.
fn compute_surviving_fast(
    genesis_auth: &AuthState,
    dag: &IndexedDag<'_>,
    cutoffs: &ActiveCutoffs,
    scope: Option<&BitSet>,
) -> SurvivingResult {
    let n = dag.hashes.len();
    let mut surviving = BitSet::new(n);
    let mut ranks = vec![None; n];
    let mut states = Vec::with_capacity(n.min(64));
    let mut state_slot = vec![None; n];

    surviving.set(0);
    states.push(genesis_auth.clone());
    state_slot[0] = Some(0);

    for i in 1..n {
        if let Some(sc) = scope {
            if !sc.contains(i) {
                continue;
            }
        }
        let p = dag.payloads[i];
        let cut = cutoffs.cuts_off_idx(i, p.author, p.seq, &dag.anc_bits);
        let seq_ok = !cut
            && dag.bad_seq_anc[i]
                .iter()
                .all(|&a| !surviving.contains(a));

        if !seq_ok {
            if let Some(dp) = dag.dominant_parent[i] {
                state_slot[i] = state_slot[dp];
            }
            continue;
        }

        // Fast O(1) incremental lookup when `i` has a single dominant parent with cached state;
        // exact bitset replay only for true multi-branch diamond merges!
        let owned_diamond: Option<AuthState>;
        let anc_state: &AuthState = match dag.dominant_parent[i].and_then(|dp| state_slot[dp]) {
            Some(slot) => &states[slot],
            None => {
                owned_diamond = Some(replay_auth_subset(
                    genesis_auth,
                    dag,
                    &dag.anc_bits[i],
                    &surviving,
                ));
                owned_diamond.as_ref().unwrap()
            }
        };

        if anc_state.authorizes(i, dag) {
            if let Some(rank) = anc_state.authority_rank(p.author) {
                let mut next_st = anc_state.clone();
                next_st.apply(i, dag);
                let slot = states.len();
                states.push(next_st);
                state_slot[i] = Some(slot);
                ranks[i] = Some(rank);
                surviving.set(i);
                continue;
            }
        }

        if let Some(dp) = dag.dominant_parent[i] {
            state_slot[i] = state_slot[dp];
        }
    }

    SurvivingResult {
        surviving,
        ranks,
        states,
        state_slot,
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

        let topo = topological_dag(genesis_hash, &valid_nodes);
        let dag = IndexedDag::build(vault_id, &topo, &valid_nodes);
        let n = dag.hashes.len();
        let genesis_auth = AuthState::from_genesis(genesis_hash, genesis_payload)?;

        // Stratified least-fixpoint resolution with Monotone Higher-Rank Preservation, in-loop
        // Equivocation, incremental AuthState replay, and exact dependency-filtered Step C:
        let mut persisted_rec_forks: BTreeMap<(FrameHash, FrameHash), FraudProof> = BTreeMap::new();
        let mut persisted_equiv_proofs: BTreeMap<(FrameHash, FrameHash), FraudProof> =
            BTreeMap::new();
        let mut persisted_blocked: BTreeSet<usize> = BTreeSet::new();
        let mut persisted_equiv_seq: BTreeMap<KeyId, u64> = BTreeMap::new();
        let mut current_cutoffs = ActiveCutoffs::default();
        let mut converged = false;
        let max_rounds = n.saturating_mul(2).saturating_add(16);

        for _round in 0..max_rounds {
            let prev_blocked_len = persisted_blocked.len();
            let prev_equiv_snapshot = persisted_equiv_seq.clone();

            // Step A: Top-down generation-by-generation recovery-rotation resolution (Section 5B & 5D).
            let mut rec_cutoffs = ActiveCutoffs {
                blocked_frames: persisted_blocked.clone(),
                equivocation_seq: persisted_equiv_seq.clone(),
                ..Default::default()
            };
            let mut round_rec_forks: BTreeMap<(FrameHash, FrameHash), FraudProof> = BTreeMap::new();
            let mut resolved_rec_keys: BTreeSet<KeyId> = BTreeSet::new();
            let mut last_gen_res: Option<SurvivingResult> = None;

            for _gen in 0..n.saturating_add(2) {
                let gen_res = compute_surviving_fast(&genesis_auth, &dag, &rec_cutoffs, None);
                let mut rec_rots_by_key: BTreeMap<KeyId, Vec<usize>> = BTreeMap::new();
                for i in 1..n {
                    if !gen_res.surviving.contains(i) {
                        continue;
                    }
                    let p = dag.payloads[i];
                    if matches!(p.body, FrameBody::Member(MemberOp::RotateRecovery { .. }))
                        && !resolved_rec_keys.contains(&p.author)
                    {
                        rec_rots_by_key.entry(p.author).or_default().push(i);
                    }
                }
                if rec_rots_by_key.is_empty() {
                    last_gen_res = Some(gen_res);
                    break;
                }
                for (old_rec, mut rots) in rec_rots_by_key {
                    resolved_rec_keys.insert(old_rec);
                    rots.sort_by_key(|&idx| dag.hashes[idx]);

                    // Check device-local pin FIRST (even when `rots.len() == 1` — fixes 5B!).
                    if let Some(&pin_h) = pinned_recovery_rotations.get(&old_rec) {
                        let pin_idx = rots.iter().copied().find(|&r| dag.hashes[r] == pin_h);
                        let has_foreign = rots.iter().any(|&r| dag.hashes[r] != pin_h);
                        if has_foreign {
                            for &r in &rots {
                                let rh = dag.hashes[r];
                                if rh != pin_h {
                                    let (fa, fb) = if pin_h < rh { (pin_h, rh) } else { (rh, pin_h) };
                                    round_rec_forks.insert(
                                        (fa, fb),
                                        FraudProof {
                                            author: old_rec,
                                            seq: dag.payloads[r].seq,
                                            frame_a: fa,
                                            frame_b: fb,
                                        },
                                    );
                                    rec_cutoffs.blocked_rec_rotations.insert(r);
                                }
                            }
                        }
                        if let Some(pi) = pin_idx {
                            rec_cutoffs.rec_rotations.insert(old_rec, pi);
                        } else if has_foreign {
                            rec_cutoffs
                                .forked_recovery_common_anc
                                .insert(old_rec, BitSet::new(n));
                        }
                        continue;
                    }

                    if rots.len() == 1 {
                        rec_cutoffs.rec_rotations.insert(old_rec, rots[0]);
                    } else if rots.len() > 1 {
                        let first_h = dag.hashes[rots[0]];
                        for &other in &rots[1..] {
                            let other_h = dag.hashes[other];
                            round_rec_forks.insert(
                                (first_h, other_h),
                                FraudProof {
                                    author: old_rec,
                                    seq: dag.payloads[other].seq,
                                    frame_a: first_h,
                                    frame_b: other_h,
                                },
                            );
                        }
                        let mut common_anc = dag.anc_bits[rots[0]].clone();
                        for &r in &rots[1..] {
                            for (a, &b) in common_anc
                                .words
                                .iter_mut()
                                .zip(dag.anc_bits[r].words.iter())
                            {
                                *a &= b;
                            }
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

            // Step B: Resolve surviving frames under recovery cut-offs (reusing Step A's converged pass!),
            // and pick a single winning `Add(X)` by lowest `(adder_rank, hash)` (3B & 3C).
            let base_res = last_gen_res.unwrap_or_else(|| {
                compute_surviving_fast(&genesis_auth, &dag, &next_cutoffs, None)
            });
            let mut adds_by_target: BTreeMap<KeyId, Vec<(MemberRank, FrameHash, usize)>> =
                BTreeMap::new();
            for i in 1..n {
                if !base_res.surviving.contains(i) {
                    continue;
                }
                if let FrameBody::Member(MemberOp::Add { member, .. }) = &dag.payloads[i].body {
                    if let Some(ref rank) = base_res.ranks[i] {
                        adds_by_target
                            .entry(member.sign_key)
                            .or_default()
                            .push((rank.clone(), dag.hashes[i], i));
                    }
                }
            }
            let mut pruned_losing_add = false;
            for (_target, mut list) in adds_by_target {
                if list.len() > 1 {
                    list.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
                    for (_, _, loser_i) in list.into_iter().skip(1) {
                        next_cutoffs.blocked_frames.insert(loser_i);
                        pruned_losing_add = true;
                    }
                }
            }

            let rec_res = if pruned_losing_add {
                compute_surviving_fast(&genesis_auth, &dag, &next_cutoffs, None)
            } else {
                base_res
            };

            let mut cur_with_blocks = current_cutoffs.clone();
            cur_with_blocks
                .blocked_frames
                .extend(next_cutoffs.blocked_frames.iter().copied());
            cur_with_blocks
                .equivocation_seq
                .extend(next_cutoffs.equivocation_seq.iter().map(|(&k, &v)| (k, v)));
            let cur_res = if cur_with_blocks == next_cutoffs {
                None
            } else {
                Some(compute_surviving_fast(
                    &genesis_auth,
                    &dag,
                    &cur_with_blocks,
                    None,
                ))
            };

            // Step C: Build Remove/SetRole cut-offs strictly in immutable `(MemberRank, topo_pos, hash)`
            // order with Higher-Rank Preservation AND exact bitset dependency filtering!
            let mut candidates: Vec<(MemberRank, usize, FrameHash, KeyId)> = Vec::new();
            for i in 1..n {
                let rank = if let Some(ref cr) = cur_res {
                    if cr.surviving.contains(i) {
                        cr.ranks[i].as_ref()
                    } else if rec_res.surviving.contains(i) {
                        rec_res.ranks[i].as_ref()
                    } else {
                        None
                    }
                } else if rec_res.surviving.contains(i) {
                    rec_res.ranks[i].as_ref()
                } else {
                    None
                };
                let Some(rank) = rank else {
                    continue;
                };
                let p = dag.payloads[i];
                if matches!(p.body, FrameBody::Member(MemberOp::Remove { .. }))
                    || matches!(
                        p.body,
                        FrameBody::Member(MemberOp::SetRole { role, .. }) if !role.can_manage_members()
                    )
                {
                    candidates.push((rank.clone(), i, dag.hashes[i], p.author));
                }
            }
            candidates.sort_by(|a, b| {
                a.0.cmp(&b.0)
                    .then_with(|| a.1.cmp(&b.1))
                    .then_with(|| a.2.cmp(&b.2))
            });

            // Exact bitset of frames newly cut off during Step C (relative to `rec_res`)!
            let mut step_c_newly_cut = BitSet::new(n);
            let mut accepted_in_round: Vec<usize> = Vec::new();

            for (_rank, ch_i, _ch_h, author) in candidates {
                let ch_seq = dag.payloads[ch_i].seq;
                if next_cutoffs.cuts_off_idx(ch_i, author, ch_seq, &dag.anc_bits) {
                    continue;
                }

                // Check (1): Does `ch_i` survive under `next_cutoffs`?
                // Fast exact skip: if `ch_i` already survived under `rec_cutoffs` AND ZERO frames
                // in `anc_bits[ch_i] ∪ {ch_i}` were newly cut off during Step C, `ch_i` is
                // mathematically guaranteed to survive without re-running `compute_surviving_fast`!
                let ch_needs_recheck = !rec_res.surviving.contains(ch_i)
                    || step_c_newly_cut.contains(ch_i)
                    || step_c_newly_cut.intersects(&dag.anc_bits[ch_i]);
                if ch_needs_recheck {
                    let mut scope = dag.anc_bits[ch_i].clone();
                    scope.set(ch_i);
                    let anc_res =
                        compute_surviving_fast(&genesis_auth, &dag, &next_cutoffs, Some(&scope));
                    if !anc_res.surviving.contains(ch_i) {
                        continue;
                    }
                }

                // Identify the EXACT set of frames `ch_cuts` newly cut off by accepting `ch_i`!
                let (target, is_remove) = match &dag.payloads[ch_i].body {
                    FrameBody::Member(MemberOp::Remove { target, .. }) => (*target, true),
                    FrameBody::Member(MemberOp::SetRole { target, role, .. })
                        if !role.can_manage_members() =>
                    {
                        (*target, false)
                    }
                    _ => continue,
                };
                let mut ch_cuts: Vec<usize> = Vec::new();
                if let Some(target_frames) = dag.frames_by_author.get(&target) {
                    for &f_i in target_frames {
                        let cut_by_ch = if is_remove {
                            !dag.anc_bits[ch_i].contains(f_i)
                        } else {
                            !dag.anc_bits[ch_i].contains(f_i) && !dag.anc_bits[f_i].contains(ch_i)
                        };
                        if cut_by_ch
                            && !next_cutoffs.cuts_off_idx(
                                f_i,
                                target,
                                dag.payloads[f_i].seq,
                                &dag.anc_bits,
                            )
                        {
                            ch_cuts.push(f_i);
                        }
                    }
                }

                // Check (2): Higher-Rank Preservation — ONLY re-check already-accepted `prev_i`
                // whose scope (`anc_bits[prev_i] ∪ {prev_i}`) actually contains a frame in `ch_cuts`!
                // If `ch_cuts` is empty (or disjoint from every `prev_i`), `preserves_higher` is
                // mathematically guaranteed `true` in O(1)!
                if ch_cuts.is_empty() {
                    if is_remove {
                        next_cutoffs.removes.entry(target).or_default().insert(ch_i);
                    } else {
                        next_cutoffs.demotes.entry(target).or_default().insert(ch_i);
                    }
                    accepted_in_round.push(ch_i);
                    continue;
                }

                let mut trial = next_cutoffs.clone();
                if is_remove {
                    trial.removes.entry(target).or_default().insert(ch_i);
                } else {
                    trial.demotes.entry(target).or_default().insert(ch_i);
                }

                let mut preserves_higher = true;
                for &prev_i in &accepted_in_round {
                    let affected = ch_cuts
                        .iter()
                        .any(|&f_i| f_i == prev_i || dag.anc_bits[prev_i].contains(f_i));
                    if !affected {
                        continue;
                    }
                    let mut prev_scope = dag.anc_bits[prev_i].clone();
                    prev_scope.set(prev_i);
                    let prev_res =
                        compute_surviving_fast(&genesis_auth, &dag, &trial, Some(&prev_scope));
                    if !prev_res.surviving.contains(prev_i) {
                        preserves_higher = false;
                        break;
                    }
                }
                if preserves_higher {
                    next_cutoffs = trial;
                    accepted_in_round.push(ch_i);
                    for &f_i in &ch_cuts {
                        step_c_newly_cut.set(f_i);
                    }
                } else {
                    persisted_blocked.insert(ch_i);
                    next_cutoffs.blocked_frames.insert(ch_i);
                    step_c_newly_cut.set(ch_i);
                }
            }

            // Step D: In-loop member-scoped equivocation detection (reusing `rec_res` when Step C cut nothing!).
            let post_res = if step_c_newly_cut.is_empty() {
                rec_res
            } else {
                compute_surviving_fast(&genesis_auth, &dag, &next_cutoffs, None)
            };
            let mut seen_author_seq: BTreeMap<(KeyId, u64), FrameHash> = BTreeMap::new();
            for i in 0..n {
                if !post_res.surviving.contains(i) {
                    continue;
                }
                let h = dag.hashes[i];
                let p = dag.payloads[i];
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

        // Final surviving valid set + incremental `FrontierSnapshot`s in O(N)!
        let final_res = compute_surviving_fast(&genesis_auth, &dag, &current_cutoffs, None);
        let ancestors = dag.build_ancestor_map();

        let mut snapshots: BTreeMap<FrameHash, FrontierSnapshot> = BTreeMap::new();
        for i in 0..n {
            if !final_res.surviving.contains(i) {
                continue;
            }
            if let Some(slot) = final_res.state_slot[i] {
                snapshots.insert(dag.hashes[i], final_res.states[slot].snapshot());
            } else {
                let mut st = replay_auth_subset(
                    &genesis_auth,
                    &dag,
                    &dag.anc_bits[i],
                    &final_res.surviving,
                );
                st.apply(i, &dag);
                snapshots.insert(dag.hashes[i], st.snapshot());
            }
        }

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

        let mut final_eval = EvalState::from_genesis(genesis_hash, genesis_payload)?;
        for i in 1..n {
            if final_res.surviving.contains(i) {
                final_eval.apply(dag.hashes[i], dag.payloads[i], dag.consent_ok[i], &ancestors);
            }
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

/// Layer-by-layer Kahn's topological sort producing the exact canonical `(depth, FrameHash)` order in `O((V + E) log V)`.
fn topological_dag(
    genesis: FrameHash,
    nodes: &BTreeMap<FrameHash, FramePayload>,
) -> Vec<FrameHash> {
    let mut children: BTreeMap<FrameHash, Vec<FrameHash>> = BTreeMap::new();
    let mut remaining_deps: BTreeMap<FrameHash, usize> = BTreeMap::new();

    for (&h, p) in nodes {
        if h == genesis || p.parents.is_empty() {
            continue;
        }
        let mut uniq: Vec<FrameHash> = p.parents.clone();
        uniq.sort_unstable();
        uniq.dedup();
        if !uniq.iter().all(|par| nodes.contains_key(par)) {
            continue;
        }
        remaining_deps.insert(h, uniq.len());
        for par in uniq {
            children.entry(par).or_default().push(h);
        }
    }

    let mut order = Vec::with_capacity(nodes.len());
    order.push(genesis);

    let mut frontier = Vec::new();
    if let Some(kids) = children.get(&genesis) {
        for &c in kids {
            if let Some(rem) = remaining_deps.get_mut(&c) {
                *rem -= 1;
                if *rem == 0 {
                    frontier.push(c);
                }
            }
        }
    }

    while !frontier.is_empty() {
        frontier.sort_unstable();
        let mut next_frontier = Vec::new();
        for h in frontier {
            order.push(h);
            if let Some(kids) = children.get(&h) {
                for &c in kids {
                    if let Some(rem) = remaining_deps.get_mut(&c) {
                        *rem -= 1;
                        if *rem == 0 {
                            next_frontier.push(c);
                        }
                    }
                }
            }
        }
        frontier = next_frontier;
    }

    order
}
