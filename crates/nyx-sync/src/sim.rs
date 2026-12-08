#![forbid(unsafe_code)]

//! Deterministic multi-device adversarial fault-injection simulator.
//!
//! Tests:
//! - 5-word SPAKE2 pairing + concurrent offline edits + convergence
//! - Clean-tip PQ revocation + removal confidentiality
//! - C4: Stranger peer rejected BEFORE leaking any member or data frames
//! - H9: Blind remote data withholding detection + corrupt remote object quarantine (no DoS)

#[cfg(test)]
mod tests {
    use crate::pairing::{PairingOffer, run_approver};
    use crate::protocol::run_sync_session;
    use crate::remote::{BlindObjectStore, MemoryObjectStore, sync_with_remote};
    use nyx_core::fold::VaultView;
    use nyx_core::frame::{
        EpochBundle, FrameBody, FrameHash, MemberOp, MemberRole, SignedFrame, VaultId,
    };
    use nyx_core::item::{DataOp, FieldValue, ItemId, ItemKind};
    use nyx_core::membership::MembershipState;
    use nyx_crypto::keys::{DeviceIdentity, KeyId, RecoveryRoot};
    use nyx_store::device::RemoteAnchor;
    use nyx_store::vault_store::VaultStore;
    use std::collections::BTreeMap;

    struct SimNode {
        _dir: tempfile::TempDir,
        id: DeviceIdentity,
        store: VaultStore,
        pins: BTreeMap<KeyId, FrameHash>,
    }

    impl SimNode {
        fn new(vid: VaultId) -> Self {
            let dir = tempfile::tempdir().unwrap();
            let id = DeviceIdentity::generate();
            let store = VaultStore::open(dir.path(), vid).unwrap();
            Self {
                _dir: dir,
                id,
                store,
                pins: BTreeMap::new(),
            }
        }

        fn membership(&self) -> MembershipState {
            MembershipState::resolve_with_pins(
                Some(self.store.vault_id()),
                &self.store.read_member_frames().unwrap(),
                &self.pins,
            )
            .unwrap()
        }

        fn view(&self) -> VaultView {
            let m = self.membership();
            let keys = m.derive_epoch_keys(self.id.kem_secret());
            VaultView::fold(&m, &self.store.read_data_frames().unwrap(), &keys).unwrap()
        }
    }

    #[tokio::test]
    async fn sim_spake2_pair_concurrent_edits_revoke_c4_gate_and_h9_remote() {
        let rec = RecoveryRoot::generate();
        let alice_id = DeviceIdentity::generate();
        let (create, vid, _k0) =
            SignedFrame::create_vault(&alice_id, &rec, "ops".into(), "alice".into()).unwrap();

        let alice_dir = tempfile::tempdir().unwrap();
        let alice_store = VaultStore::open(alice_dir.path(), vid).unwrap();
        alice_store.append_member_frame(&create).unwrap();
        let mut alice = SimNode {
            _dir: alice_dir,
            id: alice_id,
            store: alice_store,
            pins: BTreeMap::new(),
        };
        let mut bob = SimNode::new(vid);
        let mut charlie = SimNode::new(vid);
        let mut stranger = SimNode::new(vid);

        // 1. Pair Bob (Editor) & Charlie (Owner) over duplex streams using 5-word SPAKE2!
        for (node, name, role) in [
            (&mut bob, "bob", MemberRole::Editor),
            (&mut charlie, "charlie", MemberRole::Owner),
        ] {
            let mut offer = PairingOffer::new();
            let code = offer.code.clone();
            let (mut s_join, mut s_app) = tokio::io::duplex(64 * 1024);
            let binding = b"sim-tls-exporter";
            let (welcome, _) = tokio::try_join!(
                offer.run_joiner(
                    &mut s_join,
                    &node.id,
                    name.into(),
                    &mut node.pins,
                    binding
                ),
                run_approver(
                    &mut s_app,
                    node.id.net_id(),
                    &code,
                    &alice.id,
                    &alice.store,
                    &mut alice.pins,
                    role,
                    binding
                )
            )
            .unwrap();
            for mf in &welcome.member_frames {
                node.store.append_member_frame(mf).unwrap();
            }
            for df in &welcome.data_frames {
                node.store.append_data_frame(df).unwrap();
            }
        }

        // 2. C4: Stranger attempts to sync with Alice -> rejected IMMEDIATELY before receiving any frame!
        {
            let (mut s1, mut s2) = tokio::io::duplex(64 * 1024);
            // Alice sees authenticated transport identity = stranger.id.net_id()
            let (r_a, _r_s) = tokio::join!(
                run_sync_session(
                    &mut s1,
                    stranger.id.net_id(),
                    &alice.store,
                    &mut alice.pins,
                    false
                ),
                run_sync_session(
                    &mut s2,
                    alice.id.net_id(),
                    &stranger.store,
                    &mut stranger.pins,
                    true
                ),
            );
            assert!(r_a.is_err());
            assert!(stranger.store.read_member_frames().unwrap().is_empty());
            assert!(stranger.store.read_data_frames().unwrap().is_empty());
        }

        // 3. Offline partition: Alice and Bob write concurrently!
        let item_shared = ItemId::random();
        let m_a = alice.membership();
        let k_a = m_a.derive_epoch_keys(alice.id.kem_secret());
        let mut fields = BTreeMap::new();
        fields.insert("password".into(), FieldValue::secret("SECRET_BEFORE_REVOKE_111"));
        let da1 = SignedFrame::sign_data_ops(
            &alice.id,
            vid,
            1,
            vec![],
            m_a.heads.iter().copied().collect(),
            m_a.current_epoch_id,
            &k_a[&m_a.current_epoch_id],
            &[DataOp::CreateItem {
                id: item_shared,
                kind: ItemKind::Login,
                title: "AWS Root".into(),
                fields,
                tags: vec!["Prod".into()],
                favorite: true,
                created_day: Some("2026-12-07".into()),
                expires_day: None,
                rotation_days: None,
            }],
        )
        .unwrap();
        alice.store.append_data_frame(&da1).unwrap();

        let item_bob = ItemId::random();
        let m_b = bob.membership();
        let k_b = m_b.derive_epoch_keys(bob.id.kem_secret());
        let mut fb = BTreeMap::new();
        fb.insert("credential".into(), FieldValue::secret("BOB_API_TOKEN_222"));
        let db1 = SignedFrame::sign_data_ops(
            &bob.id,
            vid,
            1,
            vec![],
            m_b.heads.iter().copied().collect(),
            m_b.current_epoch_id,
            &k_b[&m_b.current_epoch_id],
            &[DataOp::CreateItem {
                id: item_bob,
                kind: ItemKind::Api,
                title: "OpenAI".into(),
                fields: fb,
                tags: vec![],
                favorite: false,
                created_day: None,
                expires_day: None,
                rotation_days: None,
            }],
        )
        .unwrap();
        bob.store.append_data_frame(&db1).unwrap();

        // 4. Heal partition: authenticated pairwise sync!
        {
            let (mut s1, mut s2) = tokio::io::duplex(64 * 1024);
            tokio::try_join!(
                run_sync_session(&mut s1, bob.id.net_id(), &alice.store, &mut alice.pins, true),
                run_sync_session(&mut s2, alice.id.net_id(), &bob.store, &mut bob.pins, false),
            )
            .unwrap();
            let (mut s1, mut s2) = tokio::io::duplex(64 * 1024);
            tokio::try_join!(
                run_sync_session(&mut s1, charlie.id.net_id(), &alice.store, &mut alice.pins, true),
                run_sync_session(&mut s2, alice.id.net_id(), &charlie.store, &mut charlie.pins, false),
            )
            .unwrap();
            let (mut s1, mut s2) = tokio::io::duplex(64 * 1024);
            tokio::try_join!(
                run_sync_session(&mut s1, charlie.id.net_id(), &bob.store, &mut bob.pins, true),
                run_sync_session(&mut s2, bob.id.net_id(), &charlie.store, &mut charlie.pins, false),
            )
            .unwrap();
        }
        assert_eq!(alice.view().items.len(), 2);
        assert_eq!(bob.view().items.len(), 2);
        assert_eq!(charlie.view().items.len(), 2);

        // 5. Alice revokes Bob (pinning Bob's cutoff_data_seq = 1) & writes post-revocation secret!
        let m_before = alice.membership();
        let old_keys = m_before.derive_epoch_keys(alice.id.kem_secret());
        let survivors: Vec<_> = m_before
            .active_members
            .values()
            .filter(|r| r.bundle.sign_key != bob.id.sign_id())
            .map(|r| &r.bundle.kem_key)
            .chain(std::iter::once(&m_before.recovery_root.kem_key))
            .collect();
        let (ep1, k1) = EpochBundle::mint(
            m_before.current_epoch() + 1,
            &survivors,
            Some((
                m_before.current_epoch_id,
                &old_keys[&m_before.current_epoch_id],
            )),
        )
        .unwrap();
        let ep1_id = ep1.id();
        let rm_frame = SignedFrame::sign_device(
            &alice.id,
            vid,
            m_before.next_seq(alice.id.sign_id()).unwrap(),
            m_before.heads.iter().copied().collect(),
            FrameBody::Member(MemberOp::Remove {
                target: bob.id.sign_id(),
                cutoff_data_head: Some(db1.hash()),
                new_epoch: ep1,
            }),
        )
        .unwrap();
        alice.store.append_member_frame(&rm_frame).unwrap();

        let m_after = alice.membership();
        let post_secret_id = ItemId::random();
        let mut fp = BTreeMap::new();
        fp.insert(
            "password".into(),
            FieldValue::secret("POST_REVOKE_ULTRA_SECRET_999"),
        );
        let d_post = SignedFrame::sign_data_ops(
            &alice.id,
            vid,
            2,
            alice.view().heads.into_iter().collect(),
            m_after.heads.iter().copied().collect(),
            ep1_id,
            &k1,
            &[DataOp::CreateItem {
                id: post_secret_id,
                kind: ItemKind::Login,
                title: "Nuclear Codes".into(),
                fields: fp,
                tags: vec![],
                favorite: false,
                created_day: None,
                expires_day: None,
                rotation_days: None,
            }],
        )
        .unwrap();
        alice.store.append_data_frame(&d_post).unwrap();

        // 6. Removal confidentiality: Bob's sync rejected immediately & Bob cannot decrypt stolen frame!
        {
            let (mut s1, mut s2) = tokio::io::duplex(64 * 1024);
            let (r1, _r2) = tokio::join!(
                run_sync_session(&mut s1, bob.id.net_id(), &alice.store, &mut alice.pins, true),
                run_sync_session(&mut s2, alice.id.net_id(), &bob.store, &mut bob.pins, false),
            );
            assert!(r1.is_err());
        }
        // Even if Bob steals the encrypted post-revocation frame (and even the Remove frame!),
        // Bob is rejected before rm_frame arrives and STILL cannot decrypt ep1 after rm_frame arrives!
        bob.store.append_data_frame(&d_post).unwrap();
        let bv1 = bob.view();
        assert!(!bv1.items.contains_key(&post_secret_id));
        assert_eq!(bv1.rejected_frames, 1);

        bob.store.append_member_frame(&rm_frame).unwrap();
        let bv2 = bob.view();
        assert!(!bv2.items.contains_key(&post_secret_id));
        assert_eq!(bv2.undecrypted_frames, 1);

        // Charlie syncs cleanly and decrypts post-revocation secret!
        {
            let (mut s3, mut s4) = tokio::io::duplex(64 * 1024);
            tokio::try_join!(
                run_sync_session(&mut s3, charlie.id.net_id(), &alice.store, &mut alice.pins, true),
                run_sync_session(&mut s4, alice.id.net_id(), &charlie.store, &mut charlie.pins, false),
            )
            .unwrap();
        }
        assert_eq!(
            charlie.view().items[&post_secret_id].fields["password"].as_str(),
            Some("POST_REVOKE_ULTRA_SECRET_999")
        );

        // 7. H9: Blind remote sync with signed DeviceHead statements — detects corrupt objects,
        //    known-frame deletion, AND withholding of unseen frames declared by a peer's signed head!
        let mut remote = MemoryObjectStore::default();
        let mut alice_anchor = RemoteAnchor::default();
        let rep = sync_with_remote(
            &alice.store,
            &mut remote,
            &mut alice_anchor,
            &mut alice.pins,
            Some(&alice.id),
        )
        .unwrap();
        assert!(rep.pushed_members >= 3 && rep.pushed_data >= 3);

        // Inject a corrupt poison object on remote -> sync MUST succeed and quarantine it!
        let poison_bytes = b"not-a-valid-frame";
        let poison_hash = hex::encode(nyx_crypto::kdf::hash_32(poison_bytes));
        remote
            .put_if_absent(&format!("{}/d/{poison_hash}.nyx", vid.to_hex()), poison_bytes)
            .unwrap();
        let rep2 = sync_with_remote(
            &alice.store,
            &mut remote,
            &mut alice_anchor,
            &mut alice.pins,
            Some(&alice.id),
        )
        .unwrap();
        assert_eq!(rep2.quarantined_objects, 1);

        // Remote deletes ONE data frame -> Alice detects rollback against her anchor,
        // AND a fresh Charlie (empty anchor, never saw the frame!) sees Alice's missing ref in `missing_peer_refs`
        // without being DoS'd if a rogue peer advertises a nonexistent hash!
        let d_keys = remote.list(&format!("{}/d/", vid.to_hex())).unwrap();
        let real_d_key = d_keys
            .iter()
            .find(|k| !k.contains(&poison_hash))
            .unwrap()
            .clone();
        remote.delete(&real_d_key).unwrap();
        let err_a = sync_with_remote(
            &alice.store,
            &mut remote,
            &mut alice_anchor,
            &mut alice.pins,
            Some(&alice.id),
        );
        assert!(matches!(
            err_a,
            Err(crate::SyncError::RemoteRollbackDetected(_))
        ));

        let mut fresh_charlie_anchor = RemoteAnchor::default();
        let mut charlie_fresh = SimNode::new(vid);
        charlie_fresh.store.append_member_frame(&create).unwrap();
        let rep_c = sync_with_remote(
            &charlie_fresh.store,
            &mut remote,
            &mut fresh_charlie_anchor,
            &mut charlie_fresh.pins,
            None,
        )
        .unwrap();
        assert!(!rep_c.missing_peer_refs.is_empty());

        // Remote deletes Alice's signed head file -> Charlie detects head deletion via anchored `device_max_seq`!
        let alice_head_key = format!("{}/h/{}.head", vid.to_hex(), alice.id.sign_id().to_hex());
        remote.delete(&alice_head_key).unwrap();
        let err_del_head = sync_with_remote(
            &charlie_fresh.store,
            &mut remote,
            &mut fresh_charlie_anchor,
            &mut charlie_fresh.pins,
            None,
        );
        assert!(matches!(
            err_del_head,
            Err(crate::SyncError::RemoteRollbackDetected(_))
        ));
    }
}
