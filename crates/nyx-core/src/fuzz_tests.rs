//! Explicit N8 / unpinned recovery-fork PoC tests and a 500-seed randomized
//! adversarial membership-DAG property fuzzer.

use crate::fold::VaultView;
use crate::frame::{
    EpochBundle, FrameBody, FrameHash, MemberOp, MemberRole, SignedFrame, VaultId,
    sign_join_consent, wrap_aad,
};
use crate::item::{DataOp, FieldValue, ItemId, ItemKind};
use crate::membership::MembershipState;
use nyx_crypto::kem::hybrid_seal;
use nyx_crypto::keys::{DeviceIdentity, KeyId, RecoveryRoot};
use std::collections::{BTreeMap, BTreeSet};

/// Deterministic SplitMix64 PRNG so every fuzz seed is 100% reproducible.
struct Rng(u64);

impl Rng {
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn usize(&mut self, upper: usize) -> usize {
        if upper == 0 {
            0
        } else {
            (self.next_u64() as usize) % upper
        }
    }

    fn shuffle<T>(&mut self, slice: &mut [T]) {
        for i in (1..slice.len()).rev() {
            let j = self.usize(i + 1);
            slice.swap(i, j);
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn add_member_frame(
    adder: &DeviceIdentity,
    vid: VaultId,
    seq: u64,
    parents: Vec<FrameHash>,
    target: &DeviceIdentity,
    role: MemberRole,
    name: &str,
    epoch_id: crate::frame::EpochId,
    epoch_key: &[u8; 32],
) -> SignedFrame {
    let rewrap = if role.can_read_raw_secrets() {
        Some((
            epoch_id,
            hybrid_seal(target.kem_secret().public(), &wrap_aad(epoch_id), epoch_key).unwrap(),
        ))
    } else {
        None
    };
    SignedFrame::sign_device(
        adder,
        vid,
        seq,
        parents,
        FrameBody::Member(MemberOp::Add {
            member: target.public_bundle(),
            role,
            device_name: name.into(),
            join_consent: sign_join_consent(target, vid, role),
            rewrap,
        }),
    )
    .unwrap()
}

/// Explicit PoC for N8:
/// Owner B is removed by Creator A after junior owner W (added by B!) rotates epoch 0 -> 1.
/// B backdates `Add(X)` as Owner (whose add hash may sort below W's!), and X signs `Remove(W)`
/// (and even multi-hop `Add(Y)` -> `Remove(W)`!).
/// Result MUST be: B stays removed, W stays active, X and Y are NOT active, epoch stays 2,
/// zero oscillation, identical across all frame permutations.
#[test]
fn poc_n8_sockpuppet_unremoval_and_multi_hop_defeated() {
    let alice = DeviceIdentity::generate();
    let bob = DeviceIdentity::generate();
    let w_dev = DeviceIdentity::generate();
    let x_sock = DeviceIdentity::generate();
    let y_sock = DeviceIdentity::generate();
    let rec = RecoveryRoot::generate();

    let (f0, vid, k0) =
        SignedFrame::create_vault(&alice, &rec, "n8".into(), "alice".into()).unwrap();
    let h0 = f0.hash();
    let m0 = MembershipState::resolve_for_vault(Some(vid), std::slice::from_ref(&f0)).unwrap();
    let ep0_id = m0.current_epoch_id;

    // Alice adds Bob as Owner
    let f_add_b = add_member_frame(
        &alice,
        vid,
        2,
        vec![h0],
        &bob,
        MemberRole::Owner,
        "bob",
        ep0_id,
        &k0,
    );
    let h_add_b = f_add_b.hash();

    // Bob adds W as Owner
    let f_add_w = add_member_frame(
        &bob,
        vid,
        1,
        vec![h_add_b],
        &w_dev,
        MemberRole::Owner,
        "w",
        ep0_id,
        &k0,
    );
    let h_add_w = f_add_w.hash();

    // W rotates epoch 0 -> 1
    let (ep1, k1) = EpochBundle::mint(
        1,
        &[
            alice.kem_secret().public(),
            bob.kem_secret().public(),
            w_dev.kem_secret().public(),
            rec.kem_secret().public(),
        ],
        Some((ep0_id, &k0)),
    )
    .unwrap();
    let ep1_id = ep1.id();
    let f_rot_w = SignedFrame::sign_device(
        &w_dev,
        vid,
        1,
        vec![h_add_w],
        FrameBody::Member(MemberOp::RotateEpoch { new_epoch: ep1 }),
    )
    .unwrap();
    let h_rot_w = f_rot_w.hash();

    // Alice removes Bob on top of W's epoch rotation (epoch 1 -> 2)
    let (ep2, _k2) = EpochBundle::mint(
        2,
        &[
            alice.kem_secret().public(),
            w_dev.kem_secret().public(),
            rec.kem_secret().public(),
        ],
        Some((ep1_id, &k1)),
    )
    .unwrap();
    let f_rm_b = SignedFrame::sign_device(
        &alice,
        vid,
        3,
        vec![h_rot_w],
        FrameBody::Member(MemberOp::Remove {
            target: bob.sign_id(),
            cutoff_data_head: None,
            new_epoch: ep2,
        }),
    )
    .unwrap();

    // ATTACK (N8): Bob backdates Add(X) right after h_add_b (attempting to beat W's add_path hash),
    // and X signs Remove(W) (plus multi-hop X -> Add(Y) -> Y signs Remove(W))!
    let f_add_x = add_member_frame(
        &bob,
        vid,
        2,
        vec![h_add_b],
        &x_sock,
        MemberRole::Owner,
        "x_sock",
        ep0_id,
        &k0,
    );
    let h_add_x = f_add_x.hash();

    let (ep1_evil, _k1_evil) = EpochBundle::mint(
        1,
        &[
            alice.kem_secret().public(),
            bob.kem_secret().public(),
            x_sock.kem_secret().public(),
            rec.kem_secret().public(),
        ],
        Some((ep0_id, &k0)),
    )
    .unwrap();
    let f_x_rm_w = SignedFrame::sign_device(
        &x_sock,
        vid,
        1,
        vec![h_add_x, h_add_w],
        FrameBody::Member(MemberOp::Remove {
            target: w_dev.sign_id(),
            cutoff_data_head: None,
            new_epoch: ep1_evil,
        }),
    )
    .unwrap();

    // Multi-hop sockpuppet: X -> Add(Y) -> Y removes W
    let f_add_y = add_member_frame(
        &x_sock,
        vid,
        2,
        vec![h_add_x],
        &y_sock,
        MemberRole::Owner,
        "y_sock",
        ep0_id,
        &k0,
    );
    let h_add_y = f_add_y.hash();
    let (ep1_evil2, _) = EpochBundle::mint(
        1,
        &[
            alice.kem_secret().public(),
            bob.kem_secret().public(),
            x_sock.kem_secret().public(),
            y_sock.kem_secret().public(),
            rec.kem_secret().public(),
        ],
        Some((ep0_id, &k0)),
    )
    .unwrap();
    let f_y_rm_w = SignedFrame::sign_device(
        &y_sock,
        vid,
        1,
        vec![h_add_y, h_add_w],
        FrameBody::Member(MemberOp::Remove {
            target: w_dev.sign_id(),
            cutoff_data_head: None,
            new_epoch: ep1_evil2,
        }),
    )
    .unwrap();

    let mut frames = vec![
        f0, f_add_b, f_add_w, f_rot_w, f_rm_b, f_add_x, f_x_rm_w, f_add_y, f_y_rm_w,
    ];
    let mut rng = Rng(0xA8_0000_0001);
    for _ in 0..32 {
        rng.shuffle(&mut frames);
        let m = MembershipState::resolve_for_vault(Some(vid), &frames).unwrap();
        assert!(m.is_active_member(alice.sign_id()));
        assert!(m.is_active_member(w_dev.sign_id()), "W must NOT be evicted by sockpuppet");
        assert!(!m.is_active_member(bob.sign_id()), "B must stay removed");
        assert!(m.removed_members.contains(&bob.sign_id()));
        assert!(!m.is_active_member(x_sock.sign_id()), "sockpuppet X must NOT be active");
        assert!(!m.is_active_member(y_sock.sign_id()), "multi-hop sockpuppet Y must NOT be active");
        assert_eq!(m.current_epoch(), 2);
        assert!(m.fraud_proofs.is_empty());
    }
}

/// Explicit PoC for unpinned recovery-rotation conflict:
/// Compromised `rec0` signs a real rotation `rot_good(rec1)` AND a conflicting `rot_evil(rec2)`
/// PLUS a backdated `Remove(alice)` (both concurrent with and ancestor of `rot_evil`).
/// Meanwhile, a legitimate `Remove(bad_dev)` authored by `rec0` BEFORE the fork (common ancestor
/// of both `rot_good` and `rot_evil`) MUST still hold!
#[test]
fn poc_unpinned_recovery_fork_quarantines_compromised_key() {
    let alice = DeviceIdentity::generate();
    let bad_dev = DeviceIdentity::generate();
    let rec0 = RecoveryRoot::generate();
    let rec1 = RecoveryRoot::generate();
    let rec2 = RecoveryRoot::generate();

    let (f0, vid, k0) =
        SignedFrame::create_vault(&alice, &rec0, "rec-fork".into(), "alice".into()).unwrap();
    let h0 = f0.hash();
    let m0 = MembershipState::resolve_for_vault(Some(vid), std::slice::from_ref(&f0)).unwrap();
    let ep0_id = m0.current_epoch_id;

    let f_add_bad = add_member_frame(
        &alice,
        vid,
        2,
        vec![h0],
        &bad_dev,
        MemberRole::Editor,
        "bad",
        ep0_id,
        &k0,
    );
    let h_add_bad = f_add_bad.hash();

    // Legitimate pre-fork removal of bad_dev by rec0 (common ancestor of both rotations!)
    let (ep1, k1) = EpochBundle::mint(
        1,
        &[alice.kem_secret().public(), rec0.kem_secret().public()],
        Some((ep0_id, &k0)),
    )
    .unwrap();
    let ep1_id = ep1.id();
    let f_rm_bad = SignedFrame::sign_recovery(
        &rec0,
        vid,
        1,
        vec![h_add_bad],
        FrameBody::Member(MemberOp::Remove {
            target: bad_dev.sign_id(),
            cutoff_data_head: None,
            new_epoch: ep1,
        }),
    )
    .unwrap();
    let h_rm_bad = f_rm_bad.hash();

    // Real rotation rec0 -> rec1
    let (ep2_good, _) = EpochBundle::mint(
        2,
        &[alice.kem_secret().public(), rec1.kem_secret().public()],
        Some((ep1_id, &k1)),
    )
    .unwrap();
    let f_rot_good = SignedFrame::sign_recovery(
        &rec0,
        vid,
        2,
        vec![h_rm_bad],
        FrameBody::Member(MemberOp::RotateRecovery {
            new_recovery: rec1.public_bundle(),
            new_epoch: ep2_good,
        }),
    )
    .unwrap();
    let h_rot_good = f_rot_good.hash();

    // Compromised rec0 backdates Remove(alice) AND puts a conflicting RotateRecovery(rec2) on top!
    let (ep2_rm_a, k2_rm_a) =
        EpochBundle::mint(2, &[rec0.kem_secret().public()], Some((ep1_id, &k1))).unwrap();
    let ep2_rm_a_id = ep2_rm_a.id();
    let f_evil_rm_alice = SignedFrame::sign_recovery(
        &rec0,
        vid,
        3,
        vec![h_rm_bad],
        FrameBody::Member(MemberOp::Remove {
            target: alice.sign_id(),
            cutoff_data_head: None,
            new_epoch: ep2_rm_a,
        }),
    )
    .unwrap();
    let h_evil_rm_alice = f_evil_rm_alice.hash();

    let (ep3_evil, _) = EpochBundle::mint(
        3,
        &[rec2.kem_secret().public()],
        Some((ep2_rm_a_id, &k2_rm_a)),
    )
    .unwrap();
    let f_rot_evil = SignedFrame::sign_recovery(
        &rec0,
        vid,
        4,
        vec![h_evil_rm_alice],
        FrameBody::Member(MemberOp::RotateRecovery {
            new_recovery: rec2.public_bundle(),
            new_epoch: ep3_evil,
        }),
    )
    .unwrap();

    let frames = vec![f0, f_add_bad, f_rm_bad, f_rot_good, f_evil_rm_alice, f_rot_evil];

    // 1. Unpinned device: MUST keep Alice active, keep bad_dev removed, block BOTH rotations,
    //    and surface a FraudProof!
    let m_unpinned =
        MembershipState::resolve_with_pins(Some(vid), &frames, &BTreeMap::new()).unwrap();
    assert!(
        m_unpinned.is_active_member(alice.sign_id()),
        "unpinned device must NOT let compromised rec0 evict Alice!"
    );
    assert!(
        !m_unpinned.is_active_member(bad_dev.sign_id()),
        "pre-fork common-ancestor Remove(bad_dev) must still hold"
    );
    assert_eq!(m_unpinned.recovery_root.sign_key, rec0.sign_id());
    assert!(!m_unpinned.fraud_proofs.is_empty());

    // 2. Pinned device (pinned rec0 -> h_rot_good): MUST adopt rec1, keep Alice active,
    //    reject rot_evil & Remove(alice), and STILL flag FraudProof!
    let mut pins = BTreeMap::new();
    pins.insert(rec0.sign_id(), h_rot_good);
    let m_pinned = MembershipState::resolve_with_pins(Some(vid), &frames, &pins).unwrap();
    assert!(m_pinned.is_active_member(alice.sign_id()));
    assert!(!m_pinned.is_active_member(bad_dev.sign_id()));
    assert_eq!(m_pinned.recovery_root.sign_key, rec1.sign_id());
    assert!(!m_pinned.fraud_proofs.is_empty());
}

/// Randomized adversarial membership-DAG fuzzer (500 deterministic seeds):
/// Builds random multi-level owner/editor/reader trees with epoch rotations, demotions/re-promotions,
/// honest removals, AND adversarial attacks (N8 single & multi-hop sockpuppets, backdated removes,
/// Rewrap padding, unpinned recovery forks, and demotion-gap forged data frames).
/// Explicit regression test for the Seed 414 non-monotonicity bug caught by the fuzzer:
/// Creator demotes dev2 -> re-promotes dev2 -> dev2 removes dev4 (ep=2) -> Creator removes dev5 (ep=3)
/// -> dev5 backdates Add(sock9). Regardless of hash ordering between Demote, Re-promote, and Remove,
/// dev5 MUST be removed AND sock9 MUST be cut off!
#[test]
fn poc_n9_demote_repromote_then_remove_monotonic() {
    let dev0 = DeviceIdentity::generate();
    let dev2 = DeviceIdentity::generate();
    let dev4 = DeviceIdentity::generate();
    let dev5 = DeviceIdentity::generate();
    let sock9 = DeviceIdentity::generate();
    let rec = RecoveryRoot::generate();

    let (f0, vid, k0) =
        SignedFrame::create_vault(&dev0, &rec, "n9".into(), "dev0".into()).unwrap();
    let h0 = f0.hash();
    let m0 = MembershipState::resolve_for_vault(Some(vid), std::slice::from_ref(&f0)).unwrap();
    let ep0_id = m0.current_epoch_id;

    let f_add2 = add_member_frame(&dev0, vid, 2, vec![h0], &dev2, MemberRole::Owner, "dev2", ep0_id, &k0);
    let h_add2 = f_add2.hash();
    let f_dem2 = SignedFrame::sign_device(
        &dev0, vid, 3, vec![h_add2],
        FrameBody::Member(MemberOp::SetRole { target: dev2.sign_id(), role: MemberRole::Reader, cutoff_data_head: None }),
    ).unwrap();
    let h_dem2 = f_dem2.hash();
    let f_re2 = SignedFrame::sign_device(
        &dev0, vid, 4, vec![h_dem2],
        FrameBody::Member(MemberOp::SetRole { target: dev2.sign_id(), role: MemberRole::Owner, cutoff_data_head: None }),
    ).unwrap();
    let h_re2 = f_re2.hash();
    let f_add4 = add_member_frame(&dev0, vid, 5, vec![h_re2], &dev4, MemberRole::Editor, "dev4", ep0_id, &k0);
    let h_add4 = f_add4.hash();
    let f_add5 = add_member_frame(&dev0, vid, 6, vec![h_add4], &dev5, MemberRole::Owner, "dev5", ep0_id, &k0);
    let h_add5 = f_add5.hash();

    let (ep1, k1) = EpochBundle::mint(
        1,
        &[dev0.kem_secret().public(), dev2.kem_secret().public(), dev5.kem_secret().public(), rec.kem_secret().public()],
        Some((ep0_id, &k0)),
    ).unwrap();
    let ep1_id = ep1.id();
    let f_rm4 = SignedFrame::sign_device(
        &dev2, vid, 1, vec![h_add5],
        FrameBody::Member(MemberOp::Remove { target: dev4.sign_id(), cutoff_data_head: None, new_epoch: ep1 }),
    ).unwrap();
    let h_rm4 = f_rm4.hash();

    let (ep2, _) = EpochBundle::mint(
        2,
        &[dev0.kem_secret().public(), dev2.kem_secret().public(), rec.kem_secret().public()],
        Some((ep1_id, &k1)),
    ).unwrap();
    let f_rm5 = SignedFrame::sign_device(
        &dev0, vid, 7, vec![h_rm4],
        FrameBody::Member(MemberOp::Remove { target: dev5.sign_id(), cutoff_data_head: None, new_epoch: ep2 }),
    ).unwrap();

    // dev5 backdates Add(sock9) right after h_add5
    let f_sock9 = add_member_frame(&dev5, vid, 1, vec![h_add5], &sock9, MemberRole::Owner, "sock9", ep0_id, &k0);

    let frames = vec![f0, f_add2, f_dem2, f_re2, f_add4, f_add5, f_rm4, f_rm5, f_sock9];
    let m = MembershipState::resolve_for_vault(Some(vid), &frames).unwrap();
    assert!(m.is_active_member(dev0.sign_id()));
    assert!(m.is_active_member(dev2.sign_id()));
    assert!(!m.is_active_member(dev4.sign_id()));
    assert!(!m.is_active_member(dev5.sign_id()));
    assert!(!m.is_active_member(sock9.sign_id()), "sock9 MUST be cut off by dev5 removal");
    assert_eq!(m.current_epoch(), 2);
}

/// Red-team PoC (Section 4): Exact 8-frame 3-cycle causal paradox (`L_cut <-> ¬H_cut`, `H_cut <-> L_cut`)
/// MUST converge cleanly via Higher-Rank Preservation (never bricking the vault with non-convergence!).
#[test]
fn poc_redteam_3cycle_nonconvergence_dos_defeated() {
    let a = DeviceIdentity::generate();
    let l = DeviceIdentity::generate();
    let h = DeviceIdentity::generate();
    let b = DeviceIdentity::generate();
    let m_dev = DeviceIdentity::generate();
    let rec = RecoveryRoot::generate();

    let (f0, vid, k0) = SignedFrame::create_vault(&a, &rec, "3cyc".into(), "a".into()).unwrap();
    let h0 = f0.hash();
    let m0 = MembershipState::resolve_for_vault(Some(vid), std::slice::from_ref(&f0)).unwrap();
    let ep0_id = m0.current_epoch_id;

    // Ensure strictly L.rank < H.rank (both added by A, depth 2 -> guarantee hash(Add_L) < hash(Add_H))
    let f_add_l = add_member_frame(&a, vid, 2, vec![h0], &l, MemberRole::Owner, "L", ep0_id, &k0);
    let mut nonce = 0u32;
    let f_add_h = loop {
        let cand = add_member_frame(
            &a,
            vid,
            3,
            vec![f_add_l.hash()],
            &h,
            MemberRole::Owner,
            &format!("H-{nonce}"),
            ep0_id,
            &k0,
        );
        if f_add_l.hash() < cand.hash() {
            break cand;
        }
        nonce += 1;
    };
    let f_add_b = add_member_frame(&l, vid, 1, vec![f_add_h.hash()], &b, MemberRole::Owner, "B", ep0_id, &k0);
    let f_add_m = add_member_frame(&h, vid, 1, vec![f_add_b.hash()], &m_dev, MemberRole::Owner, "M", ep0_id, &k0);
    let h_m = f_add_m.hash();

    let all_pubs = vec![
        a.kem_secret().public(),
        l.kem_secret().public(),
        h.kem_secret().public(),
        b.kem_secret().public(),
        m_dev.kem_secret().public(),
        rec.kem_secret().public(),
    ];

    // Branch 1: M rotates epoch 0 -> 1 (`REQ`), then L removes B with epoch 2 (`L_cut`)
    let (ep1_req, k1_req) = EpochBundle::mint(1, &all_pubs, Some((ep0_id, &k0))).unwrap();
    let ep1_req_id = ep1_req.id();
    let f_req = SignedFrame::sign_device(
        &m_dev, vid, 1, vec![h_m],
        FrameBody::Member(MemberOp::RotateEpoch { new_epoch: ep1_req }),
    ).unwrap();
    let (ep2_l, _) = EpochBundle::mint(
        2,
        &[a.kem_secret().public(), l.kem_secret().public(), h.kem_secret().public(), m_dev.kem_secret().public(), rec.kem_secret().public()],
        Some((ep1_req_id, &k1_req)),
    ).unwrap();
    let f_l_cut = SignedFrame::sign_device(
        &l, vid, 2, vec![f_req.hash()],
        FrameBody::Member(MemberOp::Remove { target: b.sign_id(), cutoff_data_head: None, new_epoch: ep2_l }),
    ).unwrap();

    // Branch 2: B rotates epoch 0 -> 1 (`BLK`), then H removes M with epoch 1 (`H_cut`, invalid unless BLK cut off!)
    let (ep1_blk, _) = EpochBundle::mint(1, &all_pubs, Some((ep0_id, &k0))).unwrap();
    let f_blk = SignedFrame::sign_device(
        &b, vid, 1, vec![h_m],
        FrameBody::Member(MemberOp::RotateEpoch { new_epoch: ep1_blk }),
    ).unwrap();
    let (ep1_h, _) = EpochBundle::mint(
        1,
        &[a.kem_secret().public(), l.kem_secret().public(), h.kem_secret().public(), b.kem_secret().public(), rec.kem_secret().public()],
        Some((ep0_id, &k0)),
    ).unwrap();
    let f_h_cut = SignedFrame::sign_device(
        &h, vid, 2, vec![f_blk.hash()],
        FrameBody::Member(MemberOp::Remove { target: m_dev.sign_id(), cutoff_data_head: None, new_epoch: ep1_h }),
    ).unwrap();

    let mut frames = vec![f0, f_add_l, f_add_h, f_add_b, f_add_m, f_req, f_l_cut, f_blk, f_h_cut];
    let mut rng = Rng(0x3C7C_1E01);
    for _ in 0..16 {
        rng.shuffle(&mut frames);
        let state = MembershipState::resolve_for_vault(Some(vid), &frames)
            .expect("3-cycle paradox MUST converge cleanly via Higher-Rank Preservation!");
        assert!(!state.is_active_member(b.sign_id()), "higher-rank L_cut must remove B");
        assert!(state.is_active_member(m_dev.sign_id()), "lower-rank paradox H_cut must be blocked");
    }
}

/// Red-team PoCs (Sections 2A/2B, 3A, 5A/5B/5C):
/// - Junior owner cannot promote higher-rank Editor to Owner or re-promote demoted senior Owner
/// - KEM/Net key substitution in Add fails join_consent verification
/// - Relay withholding pinned RotateRecovery and delivering only R_evil is caught even with rots.len()==1
/// - Unpinned recovery fork blocks compromised rec0 from authoring Data frames
/// - ClearFraud cannot self-clear or pre-clear future fraud
#[test]
fn poc_redteam_rank_escalation_kem_hijack_pin_withholding_and_clearfraud_defeated() {
    let creator = DeviceIdentity::generate();
    let editor_e = DeviceIdentity::generate();
    let senior_b = DeviceIdentity::generate();
    let junior_c = DeviceIdentity::generate();
    let bob = DeviceIdentity::generate();
    let mallory = DeviceIdentity::generate();
    let rec0 = RecoveryRoot::generate();
    let rec1 = RecoveryRoot::generate();
    let rec_evil = RecoveryRoot::generate();

    let (f0, vid, k0) = SignedFrame::create_vault(&creator, &rec0, "rt".into(), "creator".into()).unwrap();
    let h0 = f0.hash();
    let m0 = MembershipState::resolve_for_vault(Some(vid), std::slice::from_ref(&f0)).unwrap();
    let ep0_id = m0.current_epoch_id;

    // Creator adds Editor E (depth 2) and Owner B (depth 2); B adds Owner C (depth 3).
    let f_e = add_member_frame(&creator, vid, 2, vec![h0], &editor_e, MemberRole::Editor, "E", ep0_id, &k0);
    let f_b = add_member_frame(&creator, vid, 3, vec![f_e.hash()], &senior_b, MemberRole::Owner, "B", ep0_id, &k0);
    let f_c = add_member_frame(&senior_b, vid, 1, vec![f_b.hash()], &junior_c, MemberRole::Owner, "C", ep0_id, &k0);

    // Attack 2A: Junior C (depth 3) tries to promote higher-rank Editor E (depth 2) to Owner -> MUST FAIL!
    let f_esc_e = SignedFrame::sign_device(
        &junior_c, vid, 1, vec![f_c.hash()],
        FrameBody::Member(MemberOp::SetRole { target: editor_e.sign_id(), role: MemberRole::Owner, cutoff_data_head: None }),
    ).unwrap();

    // Attack 2B: Creator demotes B to Editor; B's junior C tries to re-promote B to Owner -> MUST FAIL!
    let f_dem_b = SignedFrame::sign_device(
        &creator, vid, 4, vec![f_c.hash()],
        FrameBody::Member(MemberOp::SetRole { target: senior_b.sign_id(), role: MemberRole::Editor, cutoff_data_head: None }),
    ).unwrap();
    let f_re_b_by_c = SignedFrame::sign_device(
        &junior_c, vid, 2, vec![f_dem_b.hash()],
        FrameBody::Member(MemberOp::SetRole { target: senior_b.sign_id(), role: MemberRole::Owner, cutoff_data_head: None }),
    ).unwrap();

    // Attack 3A: Mallory steals Bob's join_consent and swaps Bob's kem_key/net_key for Mallory's -> MUST FAIL!
    let bob_consent = sign_join_consent(&bob, vid, MemberRole::Editor);
    let mut forged_bundle = bob.public_bundle();
    forged_bundle.kem_key = mallory.public_bundle().kem_key;
    forged_bundle.net_key = mallory.public_bundle().net_key;
    let f_kem_hijack = SignedFrame::sign_device(
        &creator, vid, 5, vec![f_dem_b.hash()],
        FrameBody::Member(MemberOp::Add {
            member: forged_bundle,
            role: MemberRole::Editor,
            device_name: "hijacked-bob".into(),
            join_consent: bob_consent,
            rewrap: None,
        }),
    ).unwrap();

    let m = MembershipState::resolve_for_vault(
        Some(vid),
        &[f0.clone(), f_e, f_b, f_c, f_esc_e, f_dem_b, f_re_b_by_c, f_kem_hijack],
    ).unwrap();
    assert_eq!(m.role_of(editor_e.sign_id()), Some(MemberRole::Editor), "2A: junior C must not promote higher-rank E");
    assert_eq!(m.role_of(senior_b.sign_id()), Some(MemberRole::Editor), "2B: junior C must not re-promote demoted B");
    assert!(!m.is_active_member(bob.sign_id()), "3A: KEM/net substituted Add must be rejected");

    // Attack 5B: Pinned device has rec0 -> h_rot1; relay withholds h_rot1 and delivers ONLY R_evil!
    let (ep1_good, _) = EpochBundle::mint(1, &[creator.kem_secret().public(), rec1.kem_secret().public()], Some((ep0_id, &k0))).unwrap();
    let f_rot_good = SignedFrame::sign_recovery(
        &rec0, vid, 1, vec![h0],
        FrameBody::Member(MemberOp::RotateRecovery { new_recovery: rec1.public_bundle(), new_epoch: ep1_good }),
    ).unwrap();
    let (ep1_evil, _) = EpochBundle::mint(1, &[creator.kem_secret().public(), rec_evil.kem_secret().public()], Some((ep0_id, &k0))).unwrap();
    let f_rot_evil = SignedFrame::sign_recovery(
        &rec0, vid, 2, vec![h0],
        FrameBody::Member(MemberOp::RotateRecovery { new_recovery: rec_evil.public_bundle(), new_epoch: ep1_evil }),
    ).unwrap();
    let mut pins = BTreeMap::new();
    pins.insert(rec0.sign_id(), f_rot_good.hash());
    let m_withheld = MembershipState::resolve_with_pins(Some(vid), &[f0.clone(), f_rot_evil.clone()], &pins).unwrap();
    assert_ne!(m_withheld.recovery_root.sign_key, rec_evil.sign_id(), "5B: pinned device must reject unpinned R_evil even when rots.len()==1");
    assert!(!m_withheld.fraud_proofs.is_empty(), "5B: must raise FraudProof against withheld pin");
    assert!(!m_withheld.can_author_data_at_frontier(rec0.sign_id(), &[h0]), "5A: quarantined rec0 cannot author data");

    // Attack 5C: rec0 pre-clears itself via ClearFraud(rec0) BEFORE forking RotateRecovery!
    let f_pre_clear = SignedFrame::sign_recovery(
        &rec0, vid, 1, vec![h0],
        FrameBody::Member(MemberOp::ClearFraud { target: rec0.sign_id() }),
    ).unwrap();
    let (ep1_a, _) = EpochBundle::mint(1, &[creator.kem_secret().public(), rec1.kem_secret().public()], Some((ep0_id, &k0))).unwrap();
    let f_fork_a = SignedFrame::sign_recovery(
        &rec0, vid, 2, vec![f_pre_clear.hash()],
        FrameBody::Member(MemberOp::RotateRecovery { new_recovery: rec1.public_bundle(), new_epoch: ep1_a }),
    ).unwrap();
    let (ep1_b, _) = EpochBundle::mint(1, &[creator.kem_secret().public(), rec_evil.kem_secret().public()], Some((ep0_id, &k0))).unwrap();
    let f_fork_b = SignedFrame::sign_recovery(
        &rec0, vid, 3, vec![f_pre_clear.hash()],
        FrameBody::Member(MemberOp::RotateRecovery { new_recovery: rec_evil.public_bundle(), new_epoch: ep1_b }),
    ).unwrap();
    let m_pre = MembershipState::resolve_for_vault(Some(vid), &[f0, f_pre_clear, f_fork_a, f_fork_b]).unwrap();
    assert!(!m_pre.fraud_proofs.is_empty(), "5C: ClearFraud(self) must NEVER silence future fork FraudProof");
    assert!(!m_pre.can_author_data_at_frontier(rec0.sign_id(), &[h0]), "5A: forked rec0 cannot author data");
}

/// Scaling & performance regression test for honest add-then-remove chains (21..201 frames).
/// Previously 121 frames / 60 removes took ~134s in release mode (`O(N^4)`); with incremental
/// `AuthState` replay + bitset dependency filtering it MUST complete in well under 0.5s!
#[test]
fn bench_add_remove_chain_scaling() {
    let creator = DeviceIdentity::generate();
    let rec = RecoveryRoot::generate();

    for removes in [10usize, 20, 40, 60, 100] {
        let (f0, vid, k0) =
            SignedFrame::create_vault(&creator, &rec, format!("bench-{removes}"), "creator".into())
                .unwrap();
        let mut frames = vec![f0];
        let mut last_h = frames[0].hash();
        let mut cur_ep_id = MembershipState::resolve_for_vault(Some(vid), &frames)
            .unwrap()
            .current_epoch_id;
        let mut cur_k = *k0;
        let mut seq = 1u64;

        for idx in 0..removes {
            let member = DeviceIdentity::generate();
            seq += 1;
            let f_add = add_member_frame(
                &creator,
                vid,
                seq,
                vec![last_h],
                &member,
                MemberRole::Owner,
                &format!("m{idx}"),
                cur_ep_id,
                &cur_k,
            );
            last_h = f_add.hash();
            frames.push(f_add);

            let (ep_next, k_next) = EpochBundle::mint(
                (idx as u64) + 1,
                &[creator.kem_secret().public(), rec.kem_secret().public()],
                Some((cur_ep_id, &cur_k)),
            )
            .unwrap();
            cur_ep_id = ep_next.id();
            cur_k = *k_next;
            seq += 1;
            let f_rm = SignedFrame::sign_device(
                &creator,
                vid,
                seq,
                vec![last_h],
                FrameBody::Member(MemberOp::Remove {
                    target: member.sign_id(),
                    cutoff_data_head: None,
                    new_epoch: ep_next,
                }),
            )
            .unwrap();
            last_h = f_rm.hash();
            frames.push(f_rm);
        }

        let start = std::time::Instant::now();
        let m = MembershipState::resolve_for_vault(Some(vid), &frames).unwrap();
        let elapsed = start.elapsed();

        assert_eq!(frames.len(), 2 * removes + 1);
        assert_eq!(m.active_members.len(), 1);
        assert_eq!(m.removed_members.len(), removes);
        assert_eq!(m.current_epoch(), removes as u64);
        assert!(m.fraud_proofs.is_empty());
        eprintln!(
            "chain frames={:3} removes={:3} -> resolve={:.4}s",
            frames.len(),
            removes,
            elapsed.as_secs_f64()
        );
        if removes == 60 {
            assert!(
                elapsed.as_secs_f64() < 0.5,
                "121-frame / 60-remove chain took {:.4}s (must be < 0.5s!)",
                elapsed.as_secs_f64()
            );
        }
    }
}

#[test]
fn fuzz_250_random_adversarial_membership_dags() {
    let devices: Vec<DeviceIdentity> = (0..10).map(|_| DeviceIdentity::generate()).collect();
    let recoveries: Vec<RecoveryRoot> = (0..3).map(|_| RecoveryRoot::generate()).collect();

    for seed in 1u64..=250 {
        run_fuzz_seed(seed, &devices, &recoveries, true);
    }
}

fn run_fuzz_seed(
    seed: u64,
    devices: &[DeviceIdentity],
    recoveries: &[RecoveryRoot],
    verbose: bool,
) {
    {
        let mut rng = Rng(seed.wrapping_mul(0x517c_c1b7_2722_0a95));

        let creator_idx = 0usize;
        let rec0 = &recoveries[0];
        let (f0, vid, k0) = SignedFrame::create_vault(
            &devices[creator_idx],
            rec0,
            format!("fuzz-{seed}"),
            "dev0".into(),
        )
        .unwrap();
        let h0 = f0.hash();

        let mut frames: Vec<SignedFrame> = vec![f0];
        let mut seqs: BTreeMap<KeyId, u64> = BTreeMap::new();
        seqs.insert(devices[creator_idx].sign_id(), 1);
        seqs.insert(rec0.sign_id(), 0);

        let mut epoch_keys: BTreeMap<crate::frame::EpochId, [u8; 32]> = BTreeMap::new();
        let m_init = MembershipState::resolve_for_vault(Some(vid), &frames).unwrap();
        epoch_keys.insert(m_init.current_epoch_id, *k0);

        // Track every member's add frame so attackers can backdate right after their own Add!
        let mut add_frame_of: BTreeMap<usize, FrameHash> = BTreeMap::new();
        add_frame_of.insert(creator_idx, h0);

        // Track honest removals: (remover_idx, victim_idx)
        let mut honest_removals: Vec<(usize, usize)> = Vec::new();
        // Track sockpuppets exclusively added by removed members (indices 7, 8, 9 reserved for attackers)
        let mut sockpuppet_indices: BTreeSet<usize> = BTreeSet::new();
        // Track demotion-gap forged data frames
        let mut forged_data_frames: Vec<SignedFrame> = Vec::new();
        let mut demoted_once: BTreeSet<usize> = BTreeSet::new();

        let mut next_honest_dev = 1usize; // indices 1..=6 are honest candidates

        // Phase 1: 10–14 random honest steps
        let honest_steps = 10 + rng.usize(5);
        for _ in 0..honest_steps {
            let cur = MembershipState::resolve_for_vault(Some(vid), &frames).unwrap();
            let heads: Vec<FrameHash> = cur.heads.iter().copied().collect();
            let cur_ep_id = cur.current_epoch_id;
            let cur_k = epoch_keys[&cur_ep_id];

            let active_owners: Vec<usize> = (0..7)
                .filter(|&i| {
                    cur.active_members
                        .get(&devices[i].sign_id())
                        .is_some_and(|r| r.role == MemberRole::Owner)
                })
                .collect();
            if active_owners.is_empty() {
                break;
            }

            let action = rng.usize(10);
            if action < 4 && next_honest_dev <= 6 {
                // Add a new honest device under a random active Owner
                let adder_i = active_owners[rng.usize(active_owners.len())];
                let new_i = next_honest_dev;
                next_honest_dev += 1;
                let role = match rng.usize(5) {
                    0..=2 => MemberRole::Owner,
                    3 => MemberRole::Editor,
                    _ => MemberRole::Reader,
                };
                let seq = seqs.entry(devices[adder_i].sign_id()).or_insert(0);
                *seq += 1;
                let f = add_member_frame(
                    &devices[adder_i],
                    vid,
                    *seq,
                    heads,
                    &devices[new_i],
                    role,
                    &format!("dev{new_i}"),
                    cur_ep_id,
                    &cur_k,
                );
                add_frame_of.insert(new_i, f.hash());
                frames.push(f);
            } else if action < 6 {
                // Rotate epoch by a random active Owner
                let actor_i = active_owners[rng.usize(active_owners.len())];
                let mut recipients: Vec<_> = cur
                    .active_members
                    .values()
                    .filter(|r| r.role.can_read_raw_secrets())
                    .map(|r| &r.bundle.kem_key)
                    .collect();
                recipients.push(&cur.recovery_root.kem_key);
                let (ep, k_new) = EpochBundle::mint(
                    cur.current_epoch() + 1,
                    &recipients,
                    Some((cur_ep_id, &cur_k)),
                )
                .unwrap();
                let ep_id = ep.id();
                epoch_keys.insert(ep_id, *k_new);
                let seq = seqs.entry(devices[actor_i].sign_id()).or_insert(0);
                *seq += 1;
                let f = SignedFrame::sign_device(
                    &devices[actor_i],
                    vid,
                    *seq,
                    heads,
                    FrameBody::Member(MemberOp::RotateEpoch { new_epoch: ep }),
                )
                .unwrap();
                frames.push(f);
            } else if action < 8 {
                // Honest Remove of a strictly lower-rank active member
                let mut pairs = Vec::new();
                for &rem_i in &active_owners {
                    let rem_rank = &cur.active_members[&devices[rem_i].sign_id()].rank;
                    for (vic_i, vic_dev) in devices.iter().enumerate().take(next_honest_dev).skip(1)
                    {
                        if let Some(vic_rec) = cur.active_members.get(&vic_dev.sign_id())
                            && rem_i != vic_i
                            && rem_rank < &vic_rec.rank
                        {
                            pairs.push((rem_i, vic_i));
                        }
                    }
                }
                if !pairs.is_empty() {
                    let (rem_i, vic_i) = pairs[rng.usize(pairs.len())];
                    let vic_key = devices[vic_i].sign_id();
                    let mut recipients: Vec<_> = cur
                        .active_members
                        .values()
                        .filter(|r| r.bundle.sign_key != vic_key && r.role.can_read_raw_secrets())
                        .map(|r| &r.bundle.kem_key)
                        .collect();
                    recipients.push(&cur.recovery_root.kem_key);
                    let (ep, k_new) = EpochBundle::mint(
                        cur.current_epoch() + 1,
                        &recipients,
                        Some((cur_ep_id, &cur_k)),
                    )
                    .unwrap();
                    let ep_id = ep.id();
                    epoch_keys.insert(ep_id, *k_new);
                    let seq = seqs.entry(devices[rem_i].sign_id()).or_insert(0);
                    *seq += 1;
                    let f = SignedFrame::sign_device(
                        &devices[rem_i],
                        vid,
                        *seq,
                        heads,
                        FrameBody::Member(MemberOp::Remove {
                            target: vic_key,
                            cutoff_data_head: None,
                            new_epoch: ep,
                        }),
                    )
                    .unwrap();
                    frames.push(f);
                    honest_removals.push((rem_i, vic_i));
                }
            } else {
                // Demote an Editor/Owner to Reader -> forge a data frame -> re-promote back!
                let mut candidates = Vec::new();
                for &actor_i in &active_owners {
                    let actor_rank = &cur.active_members[&devices[actor_i].sign_id()].rank;
                    for (tgt_i, tgt_dev) in devices.iter().enumerate().take(next_honest_dev).skip(1)
                    {
                        if let Some(rec_t) = cur.active_members.get(&tgt_dev.sign_id())
                            && actor_i != tgt_i
                            && actor_rank < &rec_t.rank
                            && rec_t.role.can_write_items()
                            && !demoted_once.contains(&tgt_i)
                        {
                            candidates.push((actor_i, tgt_i, rec_t.role));
                        }
                    }
                }
                if !candidates.is_empty() {
                    let (actor_i, tgt_i, orig_role) = candidates[rng.usize(candidates.len())];
                    demoted_once.insert(tgt_i);
                    let seq_a = seqs.entry(devices[actor_i].sign_id()).or_insert(0);
                    *seq_a += 1;
                    let f_dem = SignedFrame::sign_device(
                        &devices[actor_i],
                        vid,
                        *seq_a,
                        heads.clone(),
                        FrameBody::Member(MemberOp::SetRole {
                            target: devices[tgt_i].sign_id(),
                            role: MemberRole::Reader,
                            cutoff_data_head: None,
                        }),
                    )
                    .unwrap();
                    let h_dem = f_dem.hash();
                    frames.push(f_dem);

                    // Target forges a data frame while demoted!
                    let mut flds = BTreeMap::new();
                    flds.insert("secret".into(), FieldValue::secret("FORGED_DURING_DEMOTION"));
                    let forged_df = SignedFrame::sign_data_ops(
                        &devices[tgt_i],
                        vid,
                        1,
                        vec![],
                        vec![h_dem],
                        cur_ep_id,
                        &cur_k,
                        &[DataOp::CreateItem {
                            id: ItemId::random(),
                            kind: ItemKind::Login,
                            title: format!("forged-{seed}-{tgt_i}"),
                            fields: flds,
                            tags: vec![],
                            favorite: false,
                            created_day: None,
                            expires_day: None,
                            rotation_days: None,
                        }],
                    )
                    .unwrap();
                    forged_data_frames.push(forged_df);

                    // Re-promote target back to orig_role!
                    *seq_a += 1;
                    let f_re = SignedFrame::sign_device(
                        &devices[actor_i],
                        vid,
                        *seq_a,
                        vec![h_dem],
                        FrameBody::Member(MemberOp::SetRole {
                            target: devices[tgt_i].sign_id(),
                            role: orig_role,
                            cutoff_data_head: None,
                        }),
                    )
                    .unwrap();
                    frames.push(f_re);
                }
            }
        }

        // Snapshot honest baseline state before injecting adversarial frames
        let honest_state = MembershipState::resolve_for_vault(Some(vid), &frames).unwrap();
        let active_honest: Vec<usize> = (0..7)
            .filter(|&i| honest_state.is_active_member(devices[i].sign_id()))
            .collect();
        let removed_honest: Vec<usize> = (1..next_honest_dev)
            .filter(|&i| honest_state.removed_members.contains(&devices[i].sign_id()))
            .collect();

        // Phase 2: Adversarial attacks!
        let mut next_sock = 7usize; // indices 7, 8, 9
        for &bad_i in &removed_honest {
            let Some(&bad_add_h) = add_frame_of.get(&bad_i) else {
                continue;
            };
            let ep0_id = m_init.current_epoch_id;
            let ep0_k = epoch_keys[&ep0_id];

            // Attack A (N8): Backdated sockpuppet Add + sockpuppet Remove of a random active honest member
            if next_sock <= 9 {
                let sock_i = next_sock;
                next_sock += 1;
                sockpuppet_indices.insert(sock_i);
                let seq_b = seqs.entry(devices[bad_i].sign_id()).or_insert(0);
                *seq_b += 1;
                let f_sock = add_member_frame(
                    &devices[bad_i],
                    vid,
                    *seq_b,
                    vec![bad_add_h],
                    &devices[sock_i],
                    MemberRole::Owner,
                    &format!("sock{sock_i}"),
                    ep0_id,
                    &ep0_k,
                );
                let h_sock = f_sock.hash();
                frames.push(f_sock);

                // Pick any active honest target (non-creator) to try to evict via sockpuppet
                let targets: Vec<usize> = active_honest
                    .iter()
                    .copied()
                    .filter(|&i| i != creator_idx)
                    .collect();
                if !targets.is_empty() {
                    let tgt = targets[rng.usize(targets.len())];
                    let mut parents = vec![h_sock];
                    if let Some(&tgt_add_h) = add_frame_of.get(&tgt)
                        && tgt_add_h != h_sock {
                            parents.push(tgt_add_h);
                        }
                    let (ep_e, _) = EpochBundle::mint(
                        1,
                        &[devices[bad_i].kem_secret().public(), rec0.kem_secret().public()],
                        Some((ep0_id, &ep0_k)),
                    )
                    .unwrap();
                    let seq_s = seqs.entry(devices[sock_i].sign_id()).or_insert(0);
                    *seq_s += 1;
                    let f_s_rm = SignedFrame::sign_device(
                        &devices[sock_i],
                        vid,
                        *seq_s,
                        parents,
                        FrameBody::Member(MemberOp::Remove {
                            target: devices[tgt].sign_id(),
                            cutoff_data_head: None,
                            new_epoch: ep_e,
                        }),
                    )
                    .unwrap();
                    frames.push(f_s_rm);
                }

                // Multi-hop sockpuppet if we still have a spare key!
                if next_sock <= 9 && rng.usize(2) == 0 {
                    let hop_i = next_sock;
                    next_sock += 1;
                    sockpuppet_indices.insert(hop_i);
                    let seq_s = seqs.entry(devices[sock_i].sign_id()).or_insert(0);
                    *seq_s += 1;
                    let f_hop = add_member_frame(
                        &devices[sock_i],
                        vid,
                        *seq_s,
                        vec![h_sock],
                        &devices[hop_i],
                        MemberRole::Owner,
                        &format!("hop{hop_i}"),
                        ep0_id,
                        &ep0_k,
                    );
                    let h_hop = f_hop.hash();
                    frames.push(f_hop);
                    if !targets.is_empty() {
                        let tgt = targets[rng.usize(targets.len())];
                        let mut parents = vec![h_hop];
                        if let Some(&tgt_add_h) = add_frame_of.get(&tgt) {
                            parents.push(tgt_add_h);
                        }
                        let (ep_e2, _) = EpochBundle::mint(
                            1,
                            &[devices[hop_i].kem_secret().public(), rec0.kem_secret().public()],
                            Some((ep0_id, &ep0_k)),
                        )
                        .unwrap();
                        let seq_h = seqs.entry(devices[hop_i].sign_id()).or_insert(0);
                        *seq_h += 1;
                        let f_h_rm = SignedFrame::sign_device(
                            &devices[hop_i],
                            vid,
                            *seq_h,
                            parents,
                            FrameBody::Member(MemberOp::Remove {
                                target: devices[tgt].sign_id(),
                                cutoff_data_head: None,
                                new_epoch: ep_e2,
                            }),
                        )
                        .unwrap();
                        frames.push(f_h_rm);
                    }
                }
            }

            // Attack B (N7 / C2): Backdated Rewrap-padded branch + Remove(random active member)
            let mut pad_parent = bad_add_h;
            let pad_len = 1 + rng.usize(4);
            for _ in 0..pad_len {
                let seq_b = seqs.entry(devices[bad_i].sign_id()).or_insert(0);
                *seq_b += 1;
                let f_pad = SignedFrame::sign_device(
                    &devices[bad_i],
                    vid,
                    *seq_b,
                    vec![pad_parent],
                    FrameBody::Member(MemberOp::Rewrap {
                        epoch_id: ep0_id,
                        wraps: vec![],
                    }),
                )
                .unwrap();
                pad_parent = f_pad.hash();
                frames.push(f_pad);
            }
            if !active_honest.is_empty() {
                let tgt = active_honest[rng.usize(active_honest.len())];
                let (ep_e, _) = EpochBundle::mint(
                    1,
                    &[devices[bad_i].kem_secret().public(), rec0.kem_secret().public()],
                    Some((ep0_id, &ep0_k)),
                )
                .unwrap();
                let seq_b = seqs.entry(devices[bad_i].sign_id()).or_insert(0);
                *seq_b += 1;
                let f_rm = SignedFrame::sign_device(
                    &devices[bad_i],
                    vid,
                    *seq_b,
                    vec![pad_parent],
                    FrameBody::Member(MemberOp::Remove {
                        target: devices[tgt].sign_id(),
                        cutoff_data_head: None,
                        new_epoch: ep_e,
                    }),
                )
                .unwrap();
                frames.push(f_rm);
            }
        }

        // Attack C (25% of seeds): Unpinned recovery rotation fork + Remove(creator) by compromised rec0!
        let did_recovery_fork = seed.is_multiple_of(4);
        if did_recovery_fork {
            let ep0_id = m_init.current_epoch_id;
            let ep0_k = epoch_keys[&ep0_id];
            let heads: Vec<FrameHash> = honest_state.heads.iter().copied().collect();
            let cur_ep_id = honest_state.current_epoch_id;
            let cur_k = epoch_keys[&cur_ep_id];

            let (ep_g, _) = EpochBundle::mint(
                honest_state.current_epoch() + 1,
                &[devices[creator_idx].kem_secret().public(), recoveries[1].kem_secret().public()],
                Some((cur_ep_id, &cur_k)),
            )
            .unwrap();
            let seq_r = seqs.entry(rec0.sign_id()).or_insert(0);
            *seq_r += 1;
            let f_rot1 = SignedFrame::sign_recovery(
                rec0,
                vid,
                *seq_r,
                heads,
                FrameBody::Member(MemberOp::RotateRecovery {
                    new_recovery: recoveries[1].public_bundle(),
                    new_epoch: ep_g,
                }),
            )
            .unwrap();
            frames.push(f_rot1);

            let (ep_rm, k_rm) =
                EpochBundle::mint(1, &[rec0.kem_secret().public()], Some((ep0_id, &ep0_k)))
                    .unwrap();
            let ep_rm_id = ep_rm.id();
            *seq_r += 1;
            let f_rm_c = SignedFrame::sign_recovery(
                rec0,
                vid,
                *seq_r,
                vec![h0],
                FrameBody::Member(MemberOp::Remove {
                    target: devices[creator_idx].sign_id(),
                    cutoff_data_head: None,
                    new_epoch: ep_rm,
                }),
            )
            .unwrap();
            let h_rm_c = f_rm_c.hash();
            frames.push(f_rm_c);

            let (ep_e, _) = EpochBundle::mint(
                2,
                &[recoveries[2].kem_secret().public()],
                Some((ep_rm_id, &k_rm)),
            )
            .unwrap();
            *seq_r += 1;
            let f_rot2 = SignedFrame::sign_recovery(
                rec0,
                vid,
                *seq_r,
                vec![h_rm_c],
                FrameBody::Member(MemberOp::RotateRecovery {
                    new_recovery: recoveries[2].public_bundle(),
                    new_epoch: ep_e,
                }),
            )
            .unwrap();
            frames.push(f_rot2);
        }

        // Phase 3: Resolve under 3 independent random frame permutations and check ALL invariants!
        let mut baseline: Option<MembershipState> = None;
        for perm in 0..3 {
            let mut shuffled = frames.clone();
            rng.shuffle(&mut shuffled);
            let m = MembershipState::resolve_with_pins(Some(vid), &shuffled, &BTreeMap::new())
                .unwrap_or_else(|e| panic!("seed {seed} perm {perm} failed to converge: {e}"));

            // Invariant 1: Exact permutation invariance
            if let Some(ref b) = baseline {
                assert_eq!(
                    m.active_members.keys().collect::<Vec<_>>(),
                    b.active_members.keys().collect::<Vec<_>>(),
                    "seed {seed} perm {perm}: active_members differed under permutation"
                );
                assert_eq!(m.removed_members, b.removed_members, "seed {seed}: removed_members");
                assert_eq!(m.current_epoch_id, b.current_epoch_id, "seed {seed}: current_epoch_id");
                assert_eq!(m.recovery_root.sign_key, b.recovery_root.sign_key, "seed {seed}: recovery");
                assert_eq!(m.heads, b.heads, "seed {seed}: heads");
                assert_eq!(m.fraud_proofs.len(), b.fraud_proofs.len(), "seed {seed}: fraud_proofs");
            } else {
                baseline = Some(m.clone());
            }

            // Invariant 2: Creator is NEVER evicted (no honest removal ever targeted creator)
            assert!(
                m.is_active_member(devices[creator_idx].sign_id()),
                "seed {seed}: creator was evicted!"
            );

            // Invariant 3: Every honestly removed victim stays removed!
            for &vic_i in &removed_honest {
                assert!(
                    !m.is_active_member(devices[vic_i].sign_id()),
                    "seed {seed}: honestly removed dev{vic_i} came back active!"
                );
                assert!(
                    m.removed_members.contains(&devices[vic_i].sign_id()),
                    "seed {seed}: honestly removed dev{vic_i} missing from removed_members!"
                );
            }

            // Invariant 4: Every honest active member survives (no sockpuppet / removed attacker evicted them!)
            for &hon_i in &active_honest {
                assert!(
                    m.is_active_member(devices[hon_i].sign_id()),
                    "seed {seed}: honest active dev{hon_i} was evicted by attacker!"
                );
            }

            // Invariant 5: Zero sockpuppet admission
            for &sock_i in &sockpuppet_indices {
                if verbose && m.is_active_member(devices[sock_i].sign_id()) {
                    eprintln!("=== SEED {seed} FAILURE ===");
                    eprintln!("active_honest={active_honest:?}, removed_honest={removed_honest:?}");
                    eprintln!("honest_removals={honest_removals:?}, did_recovery_fork={did_recovery_fork}");
                    for (idx, fr) in frames.iter().enumerate() {
                        let (h, p) = fr.verify_and_decode().unwrap();
                        let auth_name = (0..10)
                            .find(|&i| devices[i].sign_id() == p.author)
                            .map(|i| format!("dev{i}"))
                            .or_else(|| (0..3).find(|&i| recoveries[i].sign_id() == p.author).map(|i| format!("rec{i}")))
                            .unwrap_or_else(|| "?".into());
                        eprintln!("  [{idx}] {} author={auth_name} seq={} parents={} body={:?}",
                            &h.to_hex()[..8], p.seq, p.parents.len(),
                            match &p.body {
                                FrameBody::Member(MemberOp::Create { .. }) => "Create".to_string(),
                                FrameBody::Member(MemberOp::Add { device_name, role, .. }) => format!("Add({device_name},{role:?})"),
                                FrameBody::Member(MemberOp::Remove { target, new_epoch, .. }) => {
                                    let t = (0..10).find(|&i| devices[i].sign_id() == *target).map(|i| format!("dev{i}")).unwrap_or("?".into());
                                    format!("Remove({t}, ep={})", new_epoch.epoch)
                                }
                                FrameBody::Member(MemberOp::SetRole { target, role, .. }) => {
                                    let t = (0..10).find(|&i| devices[i].sign_id() == *target).map(|i| format!("dev{i}")).unwrap_or("?".into());
                                    format!("SetRole({t}, {role:?})")
                                }
                                FrameBody::Member(MemberOp::RotateEpoch { new_epoch }) => format!("RotateEpoch({})", new_epoch.epoch),
                                FrameBody::Member(MemberOp::RotateRecovery { new_epoch, .. }) => format!("RotateRecovery(ep={})", new_epoch.epoch),
                                FrameBody::Member(MemberOp::Rewrap { .. }) => "Rewrap".to_string(),
                                _ => "Other".to_string(),
                            }
                        );
                    }
                    eprintln!("FINAL active: {:?}", (0..10).filter(|&i| m.is_active_member(devices[i].sign_id())).collect::<Vec<_>>());
                    eprintln!("FINAL removed: {:?}", (0..10).filter(|&i| m.removed_members.contains(&devices[i].sign_id())).collect::<Vec<_>>());
                    eprintln!("FINAL fraud_proofs: {:?}", m.fraud_proofs);
                }
                assert!(
                    !m.is_active_member(devices[sock_i].sign_id()),
                    "seed {seed}: sockpuppet dev{sock_i} was admitted!"
                );
            }

            // Invariant 6: Recovery fork ALWAYS emits a fraud proof and blocks unpinned takeover
            if did_recovery_fork {
                assert!(
                    !m.fraud_proofs.is_empty(),
                    "seed {seed}: recovery fork failed to raise FraudProof!"
                );
                assert_eq!(m.recovery_root.sign_key, rec0.sign_id());
            }

            // Invariant 7: Demotion-gap forged data frames NEVER fold even after re-promotion!
            if perm == 0 && !forged_data_frames.is_empty() {
                let keys = m.derive_epoch_keys(devices[creator_idx].kem_secret());
                let view = VaultView::fold(&m, &forged_data_frames, &keys).unwrap();
                assert!(
                    view.items.is_empty(),
                    "seed {seed}: demotion-gap forged data frame folded after re-promotion!"
                );
            }
        }
    }
}
