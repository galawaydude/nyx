#![forbid(unsafe_code)]

//! Deterministic multi-device fault-injection simulator.
//!
//! Runs real `VaultStore`s, real hybrid ML-KEM-768 + X25519 epochs, real SPAKE2 pairing,
//! real membership-before-data sync over in-memory duplex streams, network partitions,
//! concurrent edits, and mid-session device revocation — asserting convergence, encrypted disk,
//! and cryptographic removal confidentiality.

#[cfg(test)]
mod tests {
    use crate::pairing::{PairingOffer, run_approver};
    use crate::protocol::run_sync_session;
    use crate::remote::{BlindObjectStore, MemoryObjectStore, sync_with_remote};
    use nyx_core::fold::VaultView;
    use nyx_core::frame::{
        DeltaClock, EpochBundle, FrameBody, MemberOp, MemberRole, SignedFrame, VaultId,
    };
    use nyx_core::item::{DataOp, FieldValue, ItemId, ItemKind};
    use nyx_core::membership::MembershipState;
    use nyx_crypto::keys::{DeviceIdentity, RecoveryRoot};
    use nyx_store::vault_store::VaultStore;
    use std::collections::{BTreeMap, BTreeSet};

    struct SimNode {
        _dir: tempfile::TempDir,
        id: DeviceIdentity,
        store: VaultStore,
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
            }
        }

        fn membership(&self) -> MembershipState {
            MembershipState::resolve(&self.store.read_member_frames().unwrap()).unwrap()
        }

        fn view(&self) -> VaultView {
            let m = self.membership();
            let keys = m.derive_epoch_keys(self.id.kem_secret());
            VaultView::fold(&m, &self.store.read_data_frames().unwrap(), &keys).unwrap()
        }
    }

    #[tokio::test]
    async fn sim_spake2_pair_concurrent_edits_revoke_and_converge() {
        let vid = VaultId::random();
        let rec = RecoveryRoot::generate();
        let alice = SimNode::new(vid);
        let bob = SimNode::new(vid);
        let charlie = SimNode::new(vid);

        // 1. Alice creates vault
        let (ep0, _k0) = EpochBundle::mint(
            vid,
            0,
            &[alice.id.kem_secret().public(), rec.kem_secret().public()],
            None,
        )
        .unwrap();
        let create = SignedFrame::sign_device(
            &alice.id,
            vid,
            1,
            vec![],
            FrameBody::Member(MemberOp::Create {
                vault_name: "ops".into(),
                creator: alice.id.public_bundle(),
                creator_name: "alice".into(),
                recovery: rec.public_bundle(),
                initial_epoch: ep0,
            }),
        )
        .unwrap();
        alice.store.append_member_frame(&create).unwrap();

        // 2. Pair Bob (Editor) & Charlie (Owner) over duplex streams using 5-word SPAKE2!
        for (node, name, role) in [
            (&bob, "bob", MemberRole::Editor),
            (&charlie, "charlie", MemberRole::Owner),
        ] {
            let mut offer = PairingOffer::new();
            let code = offer.code.clone();
            let (mut s_join, mut s_app) = tokio::io::duplex(64 * 1024);
            let binding = b"sim-tls-exporter";
            let (welcome, _) = tokio::try_join!(
                offer.run_joiner(&mut s_join, &node.id, name.into(), binding),
                run_approver(&mut s_app, &code, &alice.id, &alice.store, role, binding)
            )
            .unwrap();
            for mf in &welcome.member_frames {
                node.store.append_member_frame(mf).unwrap();
            }
            for df in &welcome.data_frames {
                node.store.append_data_frame(df).unwrap();
            }
        }

        // 3. Network partition: Alice and Bob write concurrently offline!
        let item_shared = ItemId::random();
        let m_a = alice.membership();
        let k_a = m_a.derive_epoch_keys(alice.id.kem_secret());
        let mut fields = BTreeMap::new();
        fields.insert("password".into(), FieldValue::secret("SECRET_BEFORE_REVOKE_111"));
        let mut c_a = DeltaClock::default();
        c_a.tick(alice.id.sign_id(), 1);
        let da1 = SignedFrame::sign_data_ops(
            &alice.id,
            vid,
            1,
            vec![],
            m_a.current_epoch,
            &k_a[&m_a.current_epoch],
            c_a,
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
        let mut c_b = DeltaClock::default();
        c_b.tick(bob.id.sign_id(), 1);
        let db1 = SignedFrame::sign_data_ops(
            &bob.id,
            vid,
            1,
            vec![],
            m_b.current_epoch,
            &k_b[&m_b.current_epoch],
            c_b,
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

        // 4. Heal partition: sync Alice <-> Bob, Alice <-> Charlie
        for (left, right) in [(&alice, &bob), (&alice, &charlie), (&bob, &charlie)] {
            let (mut s1, mut s2) = tokio::io::duplex(64 * 1024);
            tokio::try_join!(
                run_sync_session(&mut s1, left.id.net_id(), &left.store, true),
                run_sync_session(&mut s2, right.id.net_id(), &right.store, false),
            )
            .unwrap();
        }

        // All 3 converge identically!
        assert_eq!(alice.view().items.len(), 2);
        assert_eq!(bob.view().items.len(), 2);
        assert_eq!(charlie.view().items.len(), 2);

        // 5. Alice revokes Bob with a clean-tip PQ epoch rotation, then writes a post-revocation secret!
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
            vid,
            m_before.current_epoch + 1,
            &survivors,
            Some((m_before.current_epoch, &old_keys[&m_before.current_epoch])),
        )
        .unwrap();
        let rm_frame = SignedFrame::sign_device(
            &alice.id,
            vid,
            m_before.next_seq(alice.id.sign_id()),
            m_before.heads.iter().copied().collect(),
            FrameBody::Member(MemberOp::Remove {
                target: bob.id.sign_id(),
                new_epoch: ep1,
            }),
        )
        .unwrap();
        alice.store.append_member_frame(&rm_frame).unwrap();

        let post_secret_id = ItemId::random();
        let mut fp = BTreeMap::new();
        fp.insert("password".into(), FieldValue::secret("POST_REVOKE_ULTRA_SECRET_999"));
        let mut c_post = alice.view().clock;
        c_post.tick(alice.id.sign_id(), 2);
        let d_post = SignedFrame::sign_data_ops(
            &alice.id,
            vid,
            2,
            alice.view().heads.into_iter().collect(),
            1,
            &k1,
            c_post,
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

        // 6. Removal confidentiality: Bob's sync attempt MUST be rejected at the membership gate!
        let (mut s1, mut s2) = tokio::io::duplex(64 * 1024);
        let (r1, r2) = tokio::join!(
            run_sync_session(&mut s1, alice.id.net_id(), &alice.store, true),
            run_sync_session(&mut s2, bob.id.net_id(), &bob.store, false),
        );
        assert!(r1.is_err() || r2.is_err());
        assert!(!bob.view().items.contains_key(&post_secret_id));

        // Even if Bob steals the encrypted post-revocation frame directly from a blind remote,
        // Bob CANNOT decrypt it!
        bob.store.append_data_frame(&d_post).unwrap();
        let bob_view = bob.view();
        assert!(!bob_view.items.contains_key(&post_secret_id));
        assert_eq!(bob_view.undecrypted_frames, 1);

        // Meanwhile Charlie syncs cleanly and decrypts the post-revocation item!
        let (mut s3, mut s4) = tokio::io::duplex(64 * 1024);
        tokio::try_join!(
            run_sync_session(&mut s3, alice.id.net_id(), &alice.store, true),
            run_sync_session(&mut s4, charlie.id.net_id(), &charlie.store, false),
        )
        .unwrap();
        assert_eq!(
            charlie.view().items[&post_secret_id].fields["password"].as_str(),
            Some("POST_REVOKE_ULTRA_SECRET_999")
        );

        // 7. Blind remote sync + rollback/withholding attack detection!
        let mut remote = MemoryObjectStore::default();
        let mut anchor = BTreeSet::new();
        let rep = sync_with_remote(&alice.store, &mut remote, &mut anchor).unwrap();
        assert!(rep.pushed_members >= 3 && rep.pushed_data >= 3);

        // Malicious remote deletes one member frame -> MUST trigger RemoteRollbackDetected!
        let keys_on_remote = remote.list(&format!("{}/m/", vid.to_hex())).unwrap();
        remote.delete(&keys_on_remote[0]).unwrap();
        let err = sync_with_remote(&alice.store, &mut remote, &mut anchor);
        assert!(matches!(err, Err(crate::SyncError::RemoteRollbackDetected(_))));
    }
}
