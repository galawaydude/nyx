#![forbid(unsafe_code)]

//! Offline password health auditing (zxcvbn strength, ephemeral-key reuse clustering,
//! missing 2FA, expiration & rotation lifecycle alerts) and CSPRNG password generator.

use crate::item::{ItemId, ItemKind, ItemView};
use nyx_crypto::kdf::keyed_mac_32;
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use zeroize::Zeroizing;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum FindingKind {
    WeakPassword,
    ReusedPassword,
    PwnedPassword,
    MissingTwoFactor,
    Expired,
    ExpiringSoon,
    RotationDue,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Severity {
    Info,
    Warn,
    Critical,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HealthFinding {
    pub item_id: ItemId,
    pub item_label: String,
    pub kind: FindingKind,
    pub severity: Severity,
    pub detail: String,
    #[serde(default)]
    pub pwned_count: Option<u64>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct HealthReport {
    pub total_items: usize,
    pub critical: usize,
    pub warnings: usize,
    pub info: usize,
    pub findings: Vec<HealthFinding>,
}

/// Audit a slice of live items 100% offline. Never exposes password values or persistent hashes.
pub fn audit_items(items: &[&ItemView], today_ymd: &str) -> HealthReport {
    let mut reuse_key = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(&mut *reuse_key);

    let mut reuse_clusters: BTreeMap<[u8; 32], Vec<(ItemId, String)>> = BTreeMap::new();
    let mut findings = Vec::new();

    for item in items {
        let label = item.display_label();

        // 1. Score password strength on eligible schemas only (never PINs/API tokens).
        let pw_field = match item.kind {
            ItemKind::Login
            | ItemKind::Database
            | ItemKind::Server
            | ItemKind::Wifi
            | ItemKind::Crypto => Some("password"),
            ItemKind::Ssh => Some("passphrase"),
            _ => None,
        };

        if let Some(fname) = pw_field
            && let Some(pw) = item.fields.get(fname).and_then(|f| f.as_str())
                && !pw.is_empty() {
                    let mut ctx: Vec<&str> = Vec::new();
                    if !item.title.is_empty() {
                        ctx.push(&item.title);
                    }
                    if let Some(u) = item.fields.get("username").and_then(|f| f.as_str()) {
                        ctx.push(u);
                    }
                    if let Some(u) = item.fields.get("url").and_then(|f| f.as_str()) {
                        ctx.push(u);
                    }
                    let score = {
                        let est = zxcvbn::zxcvbn(pw, &ctx);
                        u8::from(est.score())
                    };
                    if score <= 2 {
                        let sev = if score <= 1 { Severity::Critical } else { Severity::Warn };
                        findings.push(HealthFinding {
                            item_id: item.id,
                            item_label: label.clone(),
                            kind: FindingKind::WeakPassword,
                            severity: sev,
                            detail: format!("zxcvbn strength score {score}/4"),
                            pwned_count: None,
                        });
                    }

                    // Ephemeral keyed MAC for exact reuse clustering (excluding wifi/ssh passphrase).
                    if !matches!(item.kind, ItemKind::Wifi | ItemKind::Ssh) {
                        let tag = keyed_mac_32(&reuse_key, pw.as_bytes());
                        reuse_clusters
                            .entry(tag)
                            .or_default()
                            .push((item.id, label.clone()));
                    }
                }

        // 2. Missing 2FA check for logins that have a password + URL but no OTP.
        if item.kind == ItemKind::Login
            && item.fields.contains_key("password")
            && item.fields.contains_key("url")
            && !item.fields.contains_key("otp")
            && !item.fields.contains_key("totp")
        {
            findings.push(HealthFinding {
                item_id: item.id,
                item_label: label.clone(),
                kind: FindingKind::MissingTwoFactor,
                severity: Severity::Info,
                detail: "no TOTP configured for login".into(),
                pwned_count: None,
            });
        }

        // 3. Expiration & rotation lifecycle checks.
        if let Some(ref exp) = item.expires_day
            && let (Some(t), Some(e)) = (parse_ymd_days(today_ymd), parse_ymd_days(exp)) {
                if e < t {
                    findings.push(HealthFinding {
                        item_id: item.id,
                        item_label: label.clone(),
                        kind: FindingKind::Expired,
                        severity: Severity::Critical,
                        detail: format!("expired on {exp}"),
                        pwned_count: None,
                    });
                } else if e - t <= 14 {
                    findings.push(HealthFinding {
                        item_id: item.id,
                        item_label: label.clone(),
                        kind: FindingKind::ExpiringSoon,
                        severity: Severity::Warn,
                        detail: format!("expires in {} days ({exp})", e - t),
                        pwned_count: None,
                    });
                }
            }
        if let (Some(rot_days), Some(changed)) = (item.rotation_days, item.password_changed_day.as_deref())
            && let (Some(t), Some(c)) = (parse_ymd_days(today_ymd), parse_ymd_days(changed))
                && t.saturating_sub(c) >= i64::from(rot_days) {
                    findings.push(HealthFinding {
                        item_id: item.id,
                        item_label: label.clone(),
                        kind: FindingKind::RotationDue,
                        severity: Severity::Warn,
                        detail: format!("last rotated {changed} (policy: every {rot_days}d)"),
                        pwned_count: None,
                    });
                }
    }

    // Emit reuse findings without leaking any digests.
    for cluster in reuse_clusters.values() {
        if cluster.len() > 1 {
            for (id, label) in cluster {
                findings.push(HealthFinding {
                    item_id: *id,
                    item_label: label.clone(),
                    kind: FindingKind::ReusedPassword,
                    severity: Severity::Critical,
                    detail: format!("reused across {} items", cluster.len()),
                    pwned_count: None,
                });
            }
        }
    }

    let critical = findings.iter().filter(|f| f.severity == Severity::Critical).count();
    let warnings = findings.iter().filter(|f| f.severity == Severity::Warn).count();
    let info = findings.iter().filter(|f| f.severity == Severity::Info).count();

    HealthReport {
        total_items: items.len(),
        critical,
        warnings,
        info,
        findings,
    }
}

/// Cryptographically unbiased password generator.
pub fn generate_password(length: usize, symbols: bool) -> Zeroizing<String> {
    const LOWER: &[u8] = b"abcdefghijkmnopqrstuvwxyz";
    const UPPER: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ";
    const DIGITS: &[u8] = b"23456789";
    const SYMBOLS: &[u8] = b"!@#$%^&*()-_=+[]{}";

    let len = length.clamp(12, 128);
    let mut alphabet = Vec::new();
    alphabet.extend_from_slice(LOWER);
    alphabet.extend_from_slice(UPPER);
    alphabet.extend_from_slice(DIGITS);
    if symbols {
        alphabet.extend_from_slice(SYMBOLS);
    }

    // Guarantee at least one character from each enabled class, then Fisher-Yates shuffle.
    let mut chars = Vec::with_capacity(len);
    chars.push(pick_uniform(LOWER));
    chars.push(pick_uniform(UPPER));
    chars.push(pick_uniform(DIGITS));
    if symbols {
        chars.push(pick_uniform(SYMBOLS));
    }
    while chars.len() < len {
        chars.push(pick_uniform(&alphabet));
    }
    for i in (1..chars.len()).rev() {
        let j = random_usize(i + 1);
        chars.swap(i, j);
    }
    Zeroizing::new(String::from_utf8(chars).expect("ASCII alphabet"))
}

fn pick_uniform(set: &[u8]) -> u8 {
    set[random_usize(set.len())]
}

fn random_usize(bound: usize) -> usize {
    let bound_u64 = bound as u64;
    let zone = u64::MAX - (u64::MAX % bound_u64);
    loop {
        let mut buf = [0u8; 8];
        OsRng.fill_bytes(&mut buf);
        let v = u64::from_le_bytes(buf);
        if v < zone {
            return (v % bound_u64) as usize;
        }
    }
}

/// Convert `YYYY-MM-DD` to monotonic civil day number (Howard Hinnant's algorithm).
fn parse_ymd_days(ymd: &str) -> Option<i64> {
    let mut parts = ymd.split('-');
    let y: i64 = parts.next()?.parse().ok()?;
    let m: i64 = parts.next()?.parse().ok()?;
    let d: i64 = parts.next()?.parse().ok()?;
    if !(1..=12).contains(&m) || !(1..=31).contains(&d) {
        return None;
    }
    let y = y - i64::from(m <= 2);
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    Some(era * 146_097 + doe - 719_468)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fold::{SecretRef, VaultView};
    use crate::frame::{
        EpochBundle, FrameBody, MemberOp, MemberRole, SignedFrame, sign_join_consent, wrap_aad,
    };
    use crate::item::{DataOp, FieldValue, ItemId, ItemKind};
    use crate::membership::{MembershipState, ParkingReason};
    use crate::totp::TotpConfig;
    use nyx_crypto::keys::{DeviceIdentity, RecoveryRoot};
    use std::collections::BTreeMap;

    #[test]
    fn clean_tip_revocation_and_backlinks_work() {
        let alice = DeviceIdentity::generate();
        let bob = DeviceIdentity::generate();
        let charlie = DeviceIdentity::generate();
        let recovery = RecoveryRoot::generate();

        let (f0, vid, k0) =
            SignedFrame::create_vault(&alice, &recovery, "prod".into(), "laptop".into()).unwrap();
        let h0 = f0.hash();
        let m0 = MembershipState::resolve_for_vault(Some(vid), std::slice::from_ref(&f0)).unwrap();
        let ep0_id = m0.current_epoch_id;

        // Add Bob as Editor with epoch 0 rewrap
        let consent_b = sign_join_consent(&bob, vid, MemberRole::Editor);
        let rewrap_b =
            nyx_crypto::kem::hybrid_seal(bob.kem_secret().public(), &wrap_aad(ep0_id), &*k0)
                .unwrap();
        let f1 = SignedFrame::sign_device(
            &alice,
            vid,
            2,
            vec![h0],
            FrameBody::Member(MemberOp::Add {
                member: bob.public_bundle(),
                role: MemberRole::Editor,
                device_name: "workstation".into(),
                join_consent: consent_b,
                rewrap: Some((ep0_id, rewrap_b)),
            }),
        )
        .unwrap();
        let h1 = f1.hash();

        // Remove Bob -> rotates to Epoch 1 (clean-tip: wrapped only to Alice + Recovery, back-linked to Epoch 0)
        let (ep1, k1) = EpochBundle::mint(
            1,
            &[alice.kem_secret().public(), recovery.kem_secret().public()],
            Some((ep0_id, &k0)),
        )
        .unwrap();
        let ep1_id = ep1.id();
        let f2 = SignedFrame::sign_device(
            &alice,
            vid,
            3,
            vec![h1],
            FrameBody::Member(MemberOp::Remove {
                target: bob.sign_id(),
                cutoff_data_head: None,
                new_epoch: ep1,
            }),
        )
        .unwrap();
        let h2 = f2.hash();

        // Add Charlie after Bob was removed, rewrapping Epoch 1 -> Charlie recovers BOTH Epoch 1 AND Epoch 0 via back-link!
        let consent_c = sign_join_consent(&charlie, vid, MemberRole::Reader);
        let rewrap_c =
            nyx_crypto::kem::hybrid_seal(charlie.kem_secret().public(), &wrap_aad(ep1_id), &*k1)
                .unwrap();
        let f3 = SignedFrame::sign_device(
            &alice,
            vid,
            4,
            vec![h2],
            FrameBody::Member(MemberOp::Add {
                member: charlie.public_bundle(),
                role: MemberRole::Reader,
                device_name: "reader".into(),
                join_consent: consent_c,
                rewrap: Some((ep1_id, rewrap_c)),
            }),
        )
        .unwrap();

        let state =
            MembershipState::resolve_for_vault(Some(vid), &[f3, f1, f2, f0]).unwrap();
        assert!(state.is_active_member(alice.sign_id()));
        assert!(!state.is_active_member(bob.sign_id()));
        assert!(state.is_active_member(charlie.sign_id()));
        assert!(!state.needs_rotation);

        let bob_keys = state.derive_epoch_keys(bob.kem_secret());
        assert!(bob_keys.contains_key(&ep0_id));
        assert!(!bob_keys.contains_key(&ep1_id)); // Bob locked out of Epoch 1

        let charlie_keys = state.derive_epoch_keys(charlie.kem_secret());
        assert!(charlie_keys.contains_key(&ep1_id));
        assert!(charlie_keys.contains_key(&ep0_id)); // Charlie unlocked Epoch 0 via back-link

        let rec_keys = state.derive_epoch_keys(recovery.kem_secret());
        assert!(rec_keys.contains_key(&ep1_id) && rec_keys.contains_key(&ep0_id));
    }

    #[test]
    fn poc_c1_c2_c3_h1_h2_h3_h4_h5_all_defeated() {
        let alice = DeviceIdentity::generate();
        let bob = DeviceIdentity::generate();
        let carol = DeviceIdentity::generate();
        let broker_dev = DeviceIdentity::generate();
        let stranger = DeviceIdentity::generate();
        let recovery = RecoveryRoot::generate();

        let (f0, vid, k0) =
            SignedFrame::create_vault(&alice, &recovery, "sec".into(), "alice".into()).unwrap();
        let h0 = f0.hash();
        let m0 = MembershipState::resolve_for_vault(Some(vid), std::slice::from_ref(&f0)).unwrap();
        let ep0_id = m0.current_epoch_id;

        // H5: Forged Create frame placed FIRST in slice MUST be ignored when vault_id is pinned!
        let (forged_create, _, _) =
            SignedFrame::create_vault(&stranger, &recovery, "evil".into(), "evil".into()).unwrap();
        let m_pinned =
            MembershipState::resolve_for_vault(Some(vid), &[forged_create, f0.clone()]).unwrap();
        assert_eq!(m_pinned.vault_name, "sec");
        assert!(m_pinned.is_active_member(alice.sign_id()));
        assert!(!m_pinned.is_active_member(stranger.sign_id()));

        // Add Bob (Owner), Carol (Reader), and BrokerDev (BrokerOnly)
        let f_add_bob = SignedFrame::sign_device(
            &alice,
            vid,
            2,
            vec![h0],
            FrameBody::Member(MemberOp::Add {
                member: bob.public_bundle(),
                role: MemberRole::Owner,
                device_name: "bob".into(),
                join_consent: sign_join_consent(&bob, vid, MemberRole::Owner),
                rewrap: Some((
                    ep0_id,
                    nyx_crypto::kem::hybrid_seal(bob.kem_secret().public(), &wrap_aad(ep0_id), &*k0)
                        .unwrap(),
                )),
            }),
        )
        .unwrap();
        let h_bob = f_add_bob.hash();

        let f_add_carol = SignedFrame::sign_device(
            &alice,
            vid,
            3,
            vec![h_bob],
            FrameBody::Member(MemberOp::Add {
                member: carol.public_bundle(),
                role: MemberRole::Reader,
                device_name: "carol".into(),
                join_consent: sign_join_consent(&carol, vid, MemberRole::Reader),
                rewrap: Some((
                    ep0_id,
                    nyx_crypto::kem::hybrid_seal(
                        carol.kem_secret().public(),
                        &wrap_aad(ep0_id),
                        &*k0,
                    )
                    .unwrap(),
                )),
            }),
        )
        .unwrap();
        let h_carol = f_add_carol.hash();

        // H1: Even if someone attaches a rewrap for BrokerOnly, resolver ignores it and active_kem_recipients excludes it!
        let f_add_broker = SignedFrame::sign_device(
            &alice,
            vid,
            4,
            vec![h_carol],
            FrameBody::Member(MemberOp::Add {
                member: broker_dev.public_bundle(),
                role: MemberRole::BrokerOnly,
                device_name: "ci-broker".into(),
                join_consent: sign_join_consent(&broker_dev, vid, MemberRole::BrokerOnly),
                rewrap: Some((
                    ep0_id,
                    nyx_crypto::kem::hybrid_seal(
                        broker_dev.kem_secret().public(),
                        &wrap_aad(ep0_id),
                        &*k0,
                    )
                    .unwrap(),
                )),
            }),
        )
        .unwrap();
        let h_broker = f_add_broker.hash();

        // H2: Ordinary owner Bob tries to hijack recovery root -> MUST be ignored!
        let fake_rec = RecoveryRoot::generate();
        let (ep_hijack, _) = EpochBundle::mint(
            1,
            &[bob.kem_secret().public(), fake_rec.kem_secret().public()],
            Some((ep0_id, &k0)),
        )
        .unwrap();
        let f_hijack_rec = SignedFrame::sign_device(
            &bob,
            vid,
            1,
            vec![h_broker],
            FrameBody::Member(MemberOp::RotateRecovery {
                new_recovery: fake_rec.public_bundle(),
                new_epoch: ep_hijack,
            }),
        )
        .unwrap();

        // H3: Stranger publishes two frames at same (stranger, seq=1) -> MUST NOT freeze vault!
        let fake_ep = EpochBundle::mint(1, &[stranger.kem_secret().public()], None).unwrap().0;
        let s1 = SignedFrame::sign_device(
            &stranger,
            vid,
            1,
            vec![h_broker],
            FrameBody::Member(MemberOp::RotateEpoch { new_epoch: fake_ep.clone() }),
        )
        .unwrap();
        let s2 = SignedFrame::sign_device(
            &stranger,
            vid,
            1,
            vec![h_broker],
            FrameBody::Member(MemberOp::ClearFraud { target: alice.sign_id() }),
        )
        .unwrap();

        let m_base = MembershipState::resolve_for_vault(
            Some(vid),
            &[
                f0.clone(),
                f_add_bob.clone(),
                f_add_carol.clone(),
                f_add_broker.clone(),
                f_hijack_rec,
                s1,
                s2,
            ],
        )
        .unwrap();
        assert_eq!(m_base.recovery_root.sign_key, recovery.sign_id()); // H2 defeated
        assert!(m_base.fraud_proofs.is_empty()); // H3 stranger cannot freeze
        assert!(m_base.derive_epoch_keys(broker_dev.kem_secret()).is_empty()); // H1 BrokerOnly has zero epoch keys

        // C2: Alice removes Bob; Bob tries to BACKDATE Remove(Alice) pointing at [h_bob] with epoch=u64::MAX!
        let (ep1_clean, _) = EpochBundle::mint(
            1,
            &[
                alice.kem_secret().public(),
                carol.kem_secret().public(),
                recovery.kem_secret().public(),
            ],
            Some((ep0_id, &k0)),
        )
        .unwrap();
        let f_alice_rm_bob = SignedFrame::sign_device(
            &alice,
            vid,
            5,
            vec![h_broker],
            FrameBody::Member(MemberOp::Remove {
                target: bob.sign_id(),
                cutoff_data_head: None,
                new_epoch: ep1_clean,
            }),
        )
        .unwrap();

        let (ep_dos, _) = EpochBundle::mint(u64::MAX, &[bob.kem_secret().public()], None).unwrap();
        let f_bob_backdate = SignedFrame::sign_device(
            &bob,
            vid,
            2,
            vec![h_bob],
            FrameBody::Member(MemberOp::Remove {
                target: alice.sign_id(),
                cutoff_data_head: None,
                new_epoch: ep_dos,
            }),
        )
        .unwrap();
        let (ep_bob_ok, _) = EpochBundle::mint(1, &[bob.kem_secret().public()], None).unwrap();
        let f_bob_backdate_ep1 = SignedFrame::sign_device(
            &bob,
            vid,
            3,
            vec![h_bob],
            FrameBody::Member(MemberOp::Remove {
                target: alice.sign_id(),
                cutoff_data_head: None,
                new_epoch: ep_bob_ok,
            }),
        )
        .unwrap();

        let m_c2 = MembershipState::resolve_for_vault(
            Some(vid),
            &[
                f_bob_backdate,
                f_bob_backdate_ep1,
                f_alice_rm_bob.clone(),
                f_add_broker.clone(),
                f_add_carol.clone(),
                f_add_bob.clone(),
                f0.clone(),
            ],
        )
        .unwrap();
        assert!(m_c2.is_active_member(alice.sign_id())); // C2 defeated!
        assert!(!m_c2.is_active_member(bob.sign_id()));
        assert_eq!(m_c2.current_epoch(), 1); // u64::MAX DoS defeated!

        // C3: Concurrent removals — Alice removes Carol AND Bob removes BrokerDev concurrently at epoch 1!
        let (ep_a, _) = EpochBundle::mint(
            1,
            &[
                alice.kem_secret().public(),
                bob.kem_secret().public(),
                recovery.kem_secret().public(),
            ],
            Some((ep0_id, &k0)),
        )
        .unwrap();
        let rm_carol = SignedFrame::sign_device(
            &alice,
            vid,
            5,
            vec![h_broker],
            FrameBody::Member(MemberOp::Remove {
                target: carol.sign_id(),
                cutoff_data_head: None,
                new_epoch: ep_a,
            }),
        )
        .unwrap();
        // Bob concurrently removes Alice? No, Bob removes Carol? Let's have Alice remove Bob AND Bob remove Carol!
        let (ep_b_with_carol, _) = EpochBundle::mint(
            1,
            &[
                alice.kem_secret().public(),
                carol.kem_secret().public(),
                recovery.kem_secret().public(),
            ],
            Some((ep0_id, &k0)),
        )
        .unwrap();
        // Actually add a second Owner Dave so Alice removes Carol (wraps to Dave) and Dave removes Bob (wraps to Carol)!
        let dave = DeviceIdentity::generate();
        let f_add_dave = SignedFrame::sign_device(
            &alice,
            vid,
            5,
            vec![h_broker],
            FrameBody::Member(MemberOp::Add {
                member: dave.public_bundle(),
                role: MemberRole::Owner,
                device_name: "dave".into(),
                join_consent: sign_join_consent(&dave, vid, MemberRole::Owner),
                rewrap: Some((
                    ep0_id,
                    nyx_crypto::kem::hybrid_seal(dave.kem_secret().public(), &wrap_aad(ep0_id), &*k0)
                        .unwrap(),
                )),
            }),
        )
        .unwrap();
        let h_dave = f_add_dave.hash();
        let (ep_rm_bob, _) = EpochBundle::mint(
            1,
            &[
                alice.kem_secret().public(),
                dave.kem_secret().public(),
                carol.kem_secret().public(), // still wrapped to Carol!
                recovery.kem_secret().public(),
            ],
            Some((ep0_id, &k0)),
        )
        .unwrap();
        let (ep_rm_carol, _) = EpochBundle::mint(
            1,
            &[
                alice.kem_secret().public(),
                dave.kem_secret().public(),
                bob.kem_secret().public(), // still wrapped to Bob!
                recovery.kem_secret().public(),
            ],
            Some((ep0_id, &k0)),
        )
        .unwrap();
        let f_a_rm_bob = SignedFrame::sign_device(
            &alice,
            vid,
            6,
            vec![h_dave],
            FrameBody::Member(MemberOp::Remove {
                target: bob.sign_id(),
                cutoff_data_head: None,
                new_epoch: ep_rm_bob,
            }),
        )
        .unwrap();
        let f_d_rm_carol = SignedFrame::sign_device(
            &dave,
            vid,
            1,
            vec![h_dave],
            FrameBody::Member(MemberOp::Remove {
                target: carol.sign_id(),
                cutoff_data_head: None,
                new_epoch: ep_rm_carol,
            }),
        )
        .unwrap();
        let _ = (rm_carol, ep_b_with_carol);
        let m_c3 = MembershipState::resolve_for_vault(
            Some(vid),
            &[
                f0.clone(),
                f_add_bob.clone(),
                f_add_carol.clone(),
                f_add_broker.clone(),
                f_add_dave,
                f_a_rm_bob,
                f_d_rm_carol,
            ],
        )
        .unwrap();
        assert!(!m_c3.is_active_member(bob.sign_id()));
        assert!(!m_c3.is_active_member(carol.sign_id()));
        // C3 defeated: winning epoch still has a wrap for a removed member -> needs_rotation == true & writes parked!
        assert!(m_c3.needs_rotation);
        let a_keys = m_c3.derive_epoch_keys(alice.kem_secret());
        assert_eq!(
            m_c3.check_parking(alice.sign_id(), &a_keys),
            Some(ParkingReason::NeedsCleanTipRotation)
        );

        // C1: Throwaway key OR Reader Carol signing a Data frame under k0 MUST be rejected by VaultView::fold!
        let throwaway = DeviceIdentity::generate();
        let item_id = ItemId::random();
        let mut fields = BTreeMap::new();
        fields.insert("password".into(), FieldValue::secret("initial"));
        let d_valid = SignedFrame::sign_data_ops(
            &alice,
            vid,
            1,
            vec![],
            vec![h_broker],
            ep0_id,
            &k0,
            &[DataOp::CreateItem {
                id: item_id,
                kind: ItemKind::Login,
                title: "GitHub".into(),
                fields,
                tags: vec![],
                favorite: false,
                created_day: Some("2026-01-01".into()),
                expires_day: None,
                rotation_days: None,
            }],
        )
        .unwrap();
        let d_throwaway = SignedFrame::sign_data_ops(
            &throwaway,
            vid,
            1,
            vec![d_valid.hash()],
            vec![h_broker],
            ep0_id,
            &k0,
            &[DataOp::SetField {
                id: item_id,
                name: "password".into(),
                value: FieldValue::secret("PWNED_BY_THROWAWAY"),
                changed_day: None,
            }],
        )
        .unwrap();
        let d_reader = SignedFrame::sign_data_ops(
            &carol,
            vid,
            1,
            vec![d_valid.hash()],
            vec![h_broker],
            ep0_id,
            &k0,
            &[DataOp::SetField {
                id: item_id,
                name: "password".into(),
                value: FieldValue::secret("PWNED_BY_READER"),
                changed_day: None,
            }],
        )
        .unwrap();

        let keys_base = m_base.derive_epoch_keys(alice.kem_secret());
        let view_c1 =
            VaultView::fold(&m_base, &[d_valid.clone(), d_throwaway, d_reader], &keys_base)
                .unwrap();
        assert_eq!(view_c1.rejected_frames, 2);
        assert_eq!(
            view_c1.items[&item_id].fields["password"].as_str(),
            Some("initial")
        );

        // H4: Causal overwrite (`d_valid -> d_alice_v2`) can NEVER be resurrected by a concurrent 3rd write (`d_bob_concurrent`)!
        let d_alice_v2 = SignedFrame::sign_data_ops(
            &alice,
            vid,
            2,
            vec![d_valid.hash()],
            vec![h_broker],
            ep0_id,
            &k0,
            &[DataOp::SetField {
                id: item_id,
                name: "password".into(),
                value: FieldValue::secret("alice-v2"),
                changed_day: None,
            }],
        )
        .unwrap();
        let d_bob_concurrent = SignedFrame::sign_data_ops(
            &bob,
            vid,
            1,
            vec![d_valid.hash()],
            vec![h_broker],
            ep0_id,
            &k0,
            &[DataOp::SetField {
                id: item_id,
                name: "password".into(),
                value: FieldValue::secret("bob-v2"),
                changed_day: None,
            }],
        )
        .unwrap();
        // Test all 6 permutations of the 3 frames — MUST produce identical winner AND never "initial"!
        let perms = [
            vec![d_valid.clone(), d_alice_v2.clone(), d_bob_concurrent.clone()],
            vec![d_valid.clone(), d_bob_concurrent.clone(), d_alice_v2.clone()],
            vec![d_alice_v2.clone(), d_valid.clone(), d_bob_concurrent.clone()],
            vec![d_alice_v2.clone(), d_bob_concurrent.clone(), d_valid.clone()],
            vec![d_bob_concurrent.clone(), d_valid.clone(), d_alice_v2.clone()],
            vec![d_bob_concurrent, d_alice_v2, d_valid],
        ];
        let mut expected = None;
        for p in perms {
            let v = VaultView::fold(&m_base, &p, &keys_base).unwrap();
            let val = v.items[&item_id].fields["password"].as_str().unwrap().to_string();
            assert_ne!(val, "initial", "causally overwritten value must NEVER resurrect!");
            match &expected {
                None => expected = Some(val),
                Some(e) => assert_eq!(e, &val, "fold must be 100% order-independent"),
            }
        }

        // RFC 6238 TOTP & SecretRef & Generator checks
        let totp = TotpConfig::parse(
            "otpauth://totp/Test?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&digits=8&period=30",
        )
        .unwrap();
        assert_eq!(totp.generate_at(59).code, "94287082");

        let r = SecretRef::parse("nyx://personal/GitHub/password").unwrap();
        assert_eq!(r.vault.as_deref(), Some("personal"));
        assert_eq!(r.item, "GitHub");
        assert_eq!(r.field, "password");

        let gp = generate_password(24, true);
        assert_eq!(gp.len(), 24);
        assert_eq!(u8::from(zxcvbn::zxcvbn(&gp, &[]).score()), 4);
    }

    #[test]
    fn poc_r1_r2_r3_r4_r5_r6_all_defeated() {
        let alice = DeviceIdentity::generate();
        let bob = DeviceIdentity::generate();
        let carol = DeviceIdentity::generate();
        let stranger = DeviceIdentity::generate();
        let recovery = RecoveryRoot::generate();

        let (f0, vid, k0) =
            SignedFrame::create_vault(&alice, &recovery, "fortress".into(), "alice".into())
                .unwrap();
        let h0 = f0.hash();
        let m0 = MembershipState::resolve_for_vault(Some(vid), std::slice::from_ref(&f0)).unwrap();
        let ep0_id = m0.current_epoch_id;

        let f_add_bob = SignedFrame::sign_device(
            &alice,
            vid,
            2,
            vec![h0],
            FrameBody::Member(MemberOp::Add {
                member: bob.public_bundle(),
                role: MemberRole::Owner,
                device_name: "bob".into(),
                join_consent: sign_join_consent(&bob, vid, MemberRole::Owner),
                rewrap: Some((
                    ep0_id,
                    nyx_crypto::kem::hybrid_seal(bob.kem_secret().public(), &wrap_aad(ep0_id), &*k0)
                        .unwrap(),
                )),
            }),
        )
        .unwrap();
        let h_bob = f_add_bob.hash();

        // R1 PoC: Stranger signs bogus Remove{target: alice (creator)}!
        // MUST be completely ignored and MUST NOT evict Bob (who Alice added)!
        let (ep_fake, _) = EpochBundle::mint(1, &[stranger.kem_secret().public()], None).unwrap();
        let f_stranger_rm = SignedFrame::sign_device(
            &stranger,
            vid,
            1,
            vec![h0],
            FrameBody::Member(MemberOp::Remove {
                target: alice.sign_id(),
                cutoff_data_head: None,
                new_epoch: ep_fake,
            }),
        )
        .unwrap();
        let m_r1 = MembershipState::resolve_for_vault(
            Some(vid),
            &[f0.clone(), f_stranger_rm, f_add_bob.clone()],
        )
        .unwrap();
        assert!(m_r1.is_active_member(alice.sign_id()));
        assert!(m_r1.is_active_member(bob.sign_id())); // R1 defeated!

        // R2 PoC: Junior Owner Bob tries to remove Senior Creator Alice -> REJECTED!
        // Meanwhile tier=0 RecoveryRoot CAN remove Senior Creator Alice!
        let (ep_b_rm_a, _) = EpochBundle::mint(
            1,
            &[bob.kem_secret().public(), recovery.kem_secret().public()],
            Some((ep0_id, &k0)),
        )
        .unwrap();
        let f_bob_rm_alice = SignedFrame::sign_device(
            &bob,
            vid,
            1,
            vec![h_bob],
            FrameBody::Member(MemberOp::Remove {
                target: alice.sign_id(),
                cutoff_data_head: None,
                new_epoch: ep_b_rm_a,
            }),
        )
        .unwrap();
        let m_r2_junior = MembershipState::resolve_for_vault(
            Some(vid),
            &[f0.clone(), f_add_bob.clone(), f_bob_rm_alice],
        )
        .unwrap();
        assert!(m_r2_junior.is_active_member(alice.sign_id())); // Junior cannot remove senior!

        let (ep_rec_rm_a, _) = EpochBundle::mint(
            1,
            &[bob.kem_secret().public(), recovery.kem_secret().public()],
            Some((ep0_id, &k0)),
        )
        .unwrap();
        let f_rec_rm_alice = SignedFrame::sign_recovery(
            &recovery,
            vid,
            1,
            vec![h_bob],
            FrameBody::Member(MemberOp::Remove {
                target: alice.sign_id(),
                cutoff_data_head: None,
                new_epoch: ep_rec_rm_a,
            }),
        )
        .unwrap();
        let m_r2_rec = MembershipState::resolve_for_vault(
            Some(vid),
            &[f0.clone(), f_add_bob.clone(), f_rec_rm_alice],
        )
        .unwrap();
        assert!(!m_r2_rec.is_active_member(alice.sign_id())); // RecoveryRoot CAN remove stolen creator!

        // R3 PoC: Alice demotes Owner Bob -> Reader; Bob backdates Add(Carol) / Remove(Carol) at [h_bob]!
        let f_demote_bob = SignedFrame::sign_device(
            &alice,
            vid,
            3,
            vec![h_bob],
            FrameBody::Member(MemberOp::SetRole {
                target: bob.sign_id(),
                role: MemberRole::Reader,
                cutoff_data_head: None,
            }),
        )
        .unwrap();
        let f_bob_backdated_add = SignedFrame::sign_device(
            &bob,
            vid,
            1,
            vec![h_bob],
            FrameBody::Member(MemberOp::Add {
                member: carol.public_bundle(),
                role: MemberRole::Owner,
                device_name: "evil-carol".into(),
                join_consent: sign_join_consent(&carol, vid, MemberRole::Owner),
                rewrap: None,
            }),
        )
        .unwrap();
        let m_r3 = MembershipState::resolve_for_vault(
            Some(vid),
            &[f0.clone(), f_add_bob.clone(), f_bob_backdated_add, f_demote_bob],
        )
        .unwrap();
        assert_eq!(m_r3.role_of(bob.sign_id()), Some(MemberRole::Reader));
        assert!(!m_r3.is_active_member(carol.sign_id())); // R3 defeated!

        // R4 PoC: Bob legitimately adds Carol at seq=1, then Alice removes Bob (descending from Bob's seq=1).
        // Revoked Bob then signs a SECOND frame at seq=1 to trigger equivocation -> MUST NOT void Bob's Remove!
        let f_bob_add_carol = SignedFrame::sign_device(
            &bob,
            vid,
            1,
            vec![h_bob],
            FrameBody::Member(MemberOp::Add {
                member: carol.public_bundle(),
                role: MemberRole::Editor,
                device_name: "carol".into(),
                join_consent: sign_join_consent(&carol, vid, MemberRole::Editor),
                rewrap: Some((
                    ep0_id,
                    nyx_crypto::kem::hybrid_seal(
                        carol.kem_secret().public(),
                        &wrap_aad(ep0_id),
                        &*k0,
                    )
                    .unwrap(),
                )),
            }),
        )
        .unwrap();
        let h_carol = f_bob_add_carol.hash();
        let (ep1, k1) = EpochBundle::mint(
            1,
            &[
                alice.kem_secret().public(),
                carol.kem_secret().public(),
                recovery.kem_secret().public(),
            ],
            Some((ep0_id, &k0)),
        )
        .unwrap();
        let ep1_id = ep1.id();
        let f_rm_bob = SignedFrame::sign_device(
            &alice,
            vid,
            3,
            vec![h_carol],
            FrameBody::Member(MemberOp::Remove {
                target: bob.sign_id(),
                cutoff_data_head: None,
                new_epoch: ep1,
            }),
        )
        .unwrap();
        let f_bob_equivocate = SignedFrame::sign_device(
            &bob,
            vid,
            1,
            vec![h_bob],
            FrameBody::Member(MemberOp::SetRole {
                target: bob.sign_id(),
                role: MemberRole::Owner,
                cutoff_data_head: None,
            }),
        )
        .unwrap();
        let m_r4 = MembershipState::resolve_for_vault(
            Some(vid),
            &[
                f0.clone(),
                f_add_bob.clone(),
                f_bob_add_carol.clone(),
                f_rm_bob.clone(),
                f_bob_equivocate,
            ],
        )
        .unwrap();
        assert!(!m_r4.is_active_member(bob.sign_id())); // R4 defeated: Bob stays removed!
        assert_eq!(m_r4.current_epoch(), 1);
        assert!(m_r4.fraud_proofs.is_empty());

        // R5 PoC: Carol writes d_carol_1 (seq=1), Alice removes Carol pinning cutoff_data_head=Some(d_carol_1.hash()),
        // then revoked Carol forges a brand-new frame at seq=1 under k0 to overwrite post-revocation data!
        let item_id = ItemId::random();
        let mut init_f = BTreeMap::new();
        init_f.insert("password".into(), FieldValue::secret("carol-legit-v1"));
        let d_carol_1 = SignedFrame::sign_data_ops(
            &carol,
            vid,
            1,
            vec![],
            vec![h_carol],
            ep0_id,
            &k0,
            &[DataOp::CreateItem {
                id: item_id,
                kind: ItemKind::Login,
                title: "Bank".into(),
                fields: init_f,
                tags: vec![],
                favorite: false,
                created_day: None,
                expires_day: None,
                rotation_days: None,
            }],
        )
        .unwrap();

        let (ep2, k2) = EpochBundle::mint(
            2,
            &[alice.kem_secret().public(), recovery.kem_secret().public()],
            Some((ep1_id, &k1)),
        )
        .unwrap();
        let ep2_id = ep2.id();
        let f_rm_carol = SignedFrame::sign_device(
            &alice,
            vid,
            4,
            vec![f_rm_bob.hash()],
            FrameBody::Member(MemberOp::Remove {
                target: carol.sign_id(),
                cutoff_data_head: Some(d_carol_1.hash()),
                new_epoch: ep2,
            }),
        )
        .unwrap();
        let h_rm_carol = f_rm_carol.hash();

        let d_alice_post = SignedFrame::sign_data_ops(
            &alice,
            vid,
            1,
            vec![d_carol_1.hash()],
            vec![h_rm_carol],
            ep2_id,
            &k2,
            &[DataOp::SetField {
                id: item_id,
                name: "password".into(),
                value: FieldValue::secret("alice-post-revoke-v2"),
                changed_day: None,
            }],
        )
        .unwrap();

        // Carol reuses seq=1 with a forged frame trying to overwrite!
        let d_carol_forged_seq1 = SignedFrame::sign_data_ops(
            &carol,
            vid,
            1,
            vec![d_carol_1.hash()],
            vec![h_carol],
            ep0_id,
            &k0,
            &[DataOp::SetField {
                id: item_id,
                name: "password".into(),
                value: FieldValue::secret("CAROL_R5_OVERWRITE"),
                changed_day: None,
            }],
        )
        .unwrap();

        let m_r5 = MembershipState::resolve_for_vault(
            Some(vid),
            &[f0.clone(), f_add_bob.clone(), f_bob_add_carol.clone(), f_rm_bob.clone(), f_rm_carol],
        )
        .unwrap();
        let a_keys_r5 = m_r5.derive_epoch_keys(alice.kem_secret());
        let v_r5 = VaultView::fold(
            &m_r5,
            &[d_carol_1.clone(), d_alice_post, d_carol_forged_seq1],
            &a_keys_r5,
        )
        .unwrap();
        assert_eq!(v_r5.rejected_frames, 1);
        assert_eq!(
            v_r5.items[&item_id].fields["password"].as_str(),
            Some("alice-post-revoke-v2")
        ); // R5 defeated!

        // R6 PoC: Alice demotes Editor Carol -> Reader pinning cutoff_data_head=Some(d_carol_1.hash()).
        // Carol tries to keep writing by citing old member_heads=[h_carol] -> MUST be rejected while d_carol_1 survives!
        let f_demote_carol = SignedFrame::sign_device(
            &alice,
            vid,
            4,
            vec![f_rm_bob.hash()],
            FrameBody::Member(MemberOp::SetRole {
                target: carol.sign_id(),
                role: MemberRole::Reader,
                cutoff_data_head: Some(d_carol_1.hash()),
            }),
        )
        .unwrap();
        let d_carol_post_demote = SignedFrame::sign_data_ops(
            &carol,
            vid,
            2,
            vec![d_carol_1.hash()],
            vec![h_carol], // citing old frontier!
            ep0_id,
            &k0,
            &[DataOp::SetField {
                id: item_id,
                name: "password".into(),
                value: FieldValue::secret("CAROL_R6_DEMOTED_WRITE"),
                changed_day: None,
            }],
        )
        .unwrap();
        let m_r6 = MembershipState::resolve_for_vault(
            Some(vid),
            &[f0, f_add_bob, f_bob_add_carol, f_rm_bob, f_demote_carol],
        )
        .unwrap();
        let a_keys_r6 = m_r6.derive_epoch_keys(alice.kem_secret());
        let v_r6 = VaultView::fold(&m_r6, &[d_carol_1, d_carol_post_demote], &a_keys_r6).unwrap();
        assert_eq!(v_r6.rejected_frames, 1);
        assert_eq!(
            v_r6.items[&item_id].fields["password"].as_str(),
            Some("carol-legit-v1")
        ); // R6 defeated & pre-demotion edit preserved!
    }

    #[test]
    fn poc_n1_n4_n6_all_defeated() {
        let alice = DeviceIdentity::generate();
        let bob = DeviceIdentity::generate();
        let carol = DeviceIdentity::generate();
        let rec0 = RecoveryRoot::generate();
        let rec1 = RecoveryRoot::generate();
        let rec_evil = RecoveryRoot::generate();

        let (f0, vid, k0) =
            SignedFrame::create_vault(&alice, &rec0, "citadel".into(), "alice".into()).unwrap();
        let h0 = f0.hash();
        let m0 = MembershipState::resolve_for_vault(Some(vid), std::slice::from_ref(&f0)).unwrap();
        let ep0_id = m0.current_epoch_id;

        // Alice adds Bob as Owner
        let f_add_bob = SignedFrame::sign_device(
            &alice,
            vid,
            2,
            vec![h0],
            FrameBody::Member(MemberOp::Add {
                member: bob.public_bundle(),
                role: MemberRole::Owner,
                device_name: "bob".into(),
                join_consent: sign_join_consent(&bob, vid, MemberRole::Owner),
                rewrap: Some((
                    ep0_id,
                    nyx_crypto::kem::hybrid_seal(bob.kem_secret().public(), &wrap_aad(ep0_id), &*k0)
                        .unwrap(),
                )),
            }),
        )
        .unwrap();
        let h_bob = f_add_bob.hash();

        // Bob adds Carol (Editor) AND rotates to Epoch 1!
        let f_bob_add_carol = SignedFrame::sign_device(
            &bob,
            vid,
            1,
            vec![h_bob],
            FrameBody::Member(MemberOp::Add {
                member: carol.public_bundle(),
                role: MemberRole::Editor,
                device_name: "carol".into(),
                join_consent: sign_join_consent(&carol, vid, MemberRole::Editor),
                rewrap: Some((
                    ep0_id,
                    nyx_crypto::kem::hybrid_seal(
                        carol.kem_secret().public(),
                        &wrap_aad(ep0_id),
                        &*k0,
                    )
                    .unwrap(),
                )),
            }),
        )
        .unwrap();
        let h_carol = f_bob_add_carol.hash();

        let (ep1, k1) = EpochBundle::mint(
            1,
            &[
                alice.kem_secret().public(),
                bob.kem_secret().public(),
                carol.kem_secret().public(),
                rec0.kem_secret().public(),
            ],
            Some((ep0_id, &k0)),
        )
        .unwrap();
        let ep1_id = ep1.id();
        let f_bob_rot1 = SignedFrame::sign_device(
            &bob,
            vid,
            2,
            vec![h_carol],
            FrameBody::Member(MemberOp::RotateEpoch { new_epoch: ep1 }),
        )
        .unwrap();
        let h_rot1 = f_bob_rot1.hash();

        // RecoveryRoot removes Alice at Epoch 2 (descending from Bob's Epoch 1 rotation!)
        let (ep2, k2) = EpochBundle::mint(
            2,
            &[
                bob.kem_secret().public(),
                carol.kem_secret().public(),
                rec0.kem_secret().public(),
            ],
            Some((ep1_id, &k1)),
        )
        .unwrap();
        let ep2_id = ep2.id();
        let f_rec_rm_alice = SignedFrame::sign_recovery(
            &rec0,
            vid,
            1,
            vec![h_rot1],
            FrameBody::Member(MemberOp::Remove {
                target: alice.sign_id(),
                cutoff_data_head: None,
                new_epoch: ep2,
            }),
        )
        .unwrap();
        let h_rm_alice = f_rec_rm_alice.hash();

        // N1 PoC: Revoked Creator Alice backdates Remove(Bob) at [h_bob] (epoch 1)!
        // MUST NOT void Bob's epoch 1 rotation, MUST NOT evict Carol, MUST NOT revive Alice!
        let (ep_alice_evil, _) =
            EpochBundle::mint(1, &[alice.kem_secret().public(), rec0.kem_secret().public()], Some((ep0_id, &k0)))
                .unwrap();
        let f_alice_backdate_rm_bob = SignedFrame::sign_device(
            &alice,
            vid,
            3,
            vec![h_bob],
            FrameBody::Member(MemberOp::Remove {
                target: bob.sign_id(),
                cutoff_data_head: None,
                new_epoch: ep_alice_evil,
            }),
        )
        .unwrap();

        let m_n1 = MembershipState::resolve_for_vault(
            Some(vid),
            &[
                f0.clone(),
                f_add_bob.clone(),
                f_bob_add_carol.clone(),
                f_bob_rot1.clone(),
                f_rec_rm_alice.clone(),
                f_alice_backdate_rm_bob,
            ],
        )
        .unwrap();
        assert!(!m_n1.is_active_member(alice.sign_id())); // N1 defeated: Alice stays removed!
        assert!(m_n1.is_active_member(bob.sign_id())); // Bob survives!
        assert!(m_n1.is_active_member(carol.sign_id())); // Carol (added by Bob) survives!
        assert_eq!(m_n1.current_epoch(), 2);

        // N4 & N4b PoC: rec0 legitimately rotates recovery to rec1 at [h_rm_alice].
        // Compromised rec0 pads a backdated RotateEpoch + RotateRecovery(rec_evil) on top of [h0] to
        // inflate epoch & ancestor count!
        // 1. Without a local pin: conflicting rotations MUST emit a FraudProof, park writes, and
        //    NEVER silently hand the recovery root to rec_evil!
        // 2. With a device-local pin on `f_rot_rec_good`: `rec1` stays recovery root AND FraudProof is surfaced!
        let (ep3, _k3) = EpochBundle::mint(
            3,
            &[
                bob.kem_secret().public(),
                carol.kem_secret().public(),
                rec1.kem_secret().public(),
            ],
            Some((ep2_id, &k2)),
        )
        .unwrap();
        let f_rot_rec_good = SignedFrame::sign_recovery(
            &rec0,
            vid,
            10,
            vec![h_rm_alice],
            FrameBody::Member(MemberOp::RotateRecovery {
                new_recovery: rec1.public_bundle(),
                new_epoch: ep3,
            }),
        )
        .unwrap();
        // Attacker pads 3 epochs on a backdated fork off [h0] so its parent_epoch (3) > real parent_epoch (2)!
        let mut pad_parent = h0;
        let mut pad_frames = Vec::new();
        let mut prev_ep = (ep0_id, k0.clone());
        for ep_num in 1..=3u64 {
            let (ep_p, kp) = EpochBundle::mint(
                ep_num,
                &[alice.kem_secret().public(), rec0.kem_secret().public()],
                Some((prev_ep.0, &prev_ep.1)),
            )
            .unwrap();
            let ep_p_id = ep_p.id();
            let fp = SignedFrame::sign_recovery(
                &rec0,
                vid,
                ep_num,
                vec![pad_parent],
                FrameBody::Member(MemberOp::RotateEpoch { new_epoch: ep_p }),
            )
            .unwrap();
            pad_parent = fp.hash();
            pad_frames.push(fp);
            prev_ep = (ep_p_id, kp);
        }
        let (ep_rec_evil, _) = EpochBundle::mint(
            4,
            &[alice.kem_secret().public(), rec_evil.kem_secret().public()],
            Some((prev_ep.0, &prev_ep.1)),
        )
        .unwrap();
        let f_rot_rec_backdate = SignedFrame::sign_recovery(
            &rec0,
            vid,
            4,
            vec![pad_parent],
            FrameBody::Member(MemberOp::RotateRecovery {
                new_recovery: rec_evil.public_bundle(),
                new_epoch: ep_rec_evil,
            }),
        )
        .unwrap();

        let mut n4b_frames = vec![
            f0.clone(),
            f_add_bob.clone(),
            f_bob_add_carol.clone(),
            f_bob_rot1.clone(),
            f_rec_rm_alice.clone(),
            f_rot_rec_good.clone(),
            f_rot_rec_backdate,
        ];
        n4b_frames.extend(pad_frames);

        // Unpinned: MUST emit FraudProof, park vault, and NEVER accept rec_evil!
        let m_n4b_unpinned =
            MembershipState::resolve_for_vault(Some(vid), &n4b_frames).unwrap();
        assert_ne!(m_n4b_unpinned.recovery_root.sign_key, rec_evil.sign_id());
        assert!(!m_n4b_unpinned.fraud_proofs.is_empty());

        // Pinned to legitimate first rotation: rec1 wins AND FraudProof is still surfaced!
        let mut pins = BTreeMap::new();
        pins.insert(rec0.sign_id(), f_rot_rec_good.hash());
        let m_n4b_pinned =
            MembershipState::resolve_with_pins(Some(vid), &n4b_frames, &pins).unwrap();
        assert_eq!(m_n4b_pinned.recovery_root.sign_key, rec1.sign_id());
        assert!(!m_n4b_pinned.fraud_proofs.is_empty());
        assert!(m_n4b_pinned.retired_recovery_keys.contains(&rec0.sign_id()));
        assert!(!m_n4b_pinned.can_author_data_at_frontier(rec0.sign_id(), &[h0]));

        // N7 PoC: Two owners (o1, o2) added concurrently by Alice; junior owner j added by the
        // higher-ranked owner rotates epoch 1; higher-ranked owner removes the lower-ranked owner at epoch 2.
        // The removed lower-ranked owner pads 12 empty Rewrap frames and backdates Remove(j) at epoch 1!
        // Immutable MemberRank + fixpoint MUST reject the padded backdated Remove and keep the removed owner evicted!
        let o1 = DeviceIdentity::generate();
        let o2 = DeviceIdentity::generate();
        let junior = DeviceIdentity::generate();
        let f_add_o1 = SignedFrame::sign_device(
            &alice,
            vid,
            20,
            vec![h0],
            FrameBody::Member(MemberOp::Add {
                member: o1.public_bundle(),
                role: MemberRole::Owner,
                device_name: "o1".into(),
                join_consent: sign_join_consent(&o1, vid, MemberRole::Owner),
                rewrap: Some((
                    ep0_id,
                    nyx_crypto::kem::hybrid_seal(o1.kem_secret().public(), &wrap_aad(ep0_id), &*k0)
                        .unwrap(),
                )),
            }),
        )
        .unwrap();
        let f_add_o2 = SignedFrame::sign_device(
            &alice,
            vid,
            21,
            vec![h0],
            FrameBody::Member(MemberOp::Add {
                member: o2.public_bundle(),
                role: MemberRole::Owner,
                device_name: "o2".into(),
                join_consent: sign_join_consent(&o2, vid, MemberRole::Owner),
                rewrap: Some((
                    ep0_id,
                    nyx_crypto::kem::hybrid_seal(o2.kem_secret().public(), &wrap_aad(ep0_id), &*k0)
                        .unwrap(),
                )),
            }),
        )
        .unwrap();
        // Identify strictly senior vs junior between concurrent o1 & o2 by immutable add_hash!
        let (senior, h_sen, victim, h_vic) = if f_add_o1.hash() < f_add_o2.hash() {
            (&o1, f_add_o1.hash(), &o2, f_add_o2.hash())
        } else {
            (&o2, f_add_o2.hash(), &o1, f_add_o1.hash())
        };
        let f_add_j = SignedFrame::sign_device(
            senior,
            vid,
            1,
            vec![h_sen, h_vic],
            FrameBody::Member(MemberOp::Add {
                member: junior.public_bundle(),
                role: MemberRole::Owner,
                device_name: "junior".into(),
                join_consent: sign_join_consent(&junior, vid, MemberRole::Owner),
                rewrap: Some((
                    ep0_id,
                    nyx_crypto::kem::hybrid_seal(
                        junior.kem_secret().public(),
                        &wrap_aad(ep0_id),
                        &*k0,
                    )
                    .unwrap(),
                )),
            }),
        )
        .unwrap();
        let h_j = f_add_j.hash();
        let (ep1_n7, k1_n7) = EpochBundle::mint(
            1,
            &[
                alice.kem_secret().public(),
                senior.kem_secret().public(),
                victim.kem_secret().public(),
                junior.kem_secret().public(),
                rec0.kem_secret().public(),
            ],
            Some((ep0_id, &k0)),
        )
        .unwrap();
        let ep1_n7_id = ep1_n7.id();
        let f_j_rot1 = SignedFrame::sign_device(
            &junior,
            vid,
            1,
            vec![h_j],
            FrameBody::Member(MemberOp::RotateEpoch { new_epoch: ep1_n7 }),
        )
        .unwrap();
        let h_j_rot1 = f_j_rot1.hash();
        let (ep2_n7, _) = EpochBundle::mint(
            2,
            &[
                alice.kem_secret().public(),
                senior.kem_secret().public(),
                junior.kem_secret().public(),
                rec0.kem_secret().public(),
            ],
            Some((ep1_n7_id, &k1_n7)),
        )
        .unwrap();
        let f_sen_rm_vic = SignedFrame::sign_device(
            senior,
            vid,
            2,
            vec![h_j_rot1],
            FrameBody::Member(MemberOp::Remove {
                target: victim.sign_id(),
                cutoff_data_head: None,
                new_epoch: ep2_n7,
            }),
        )
        .unwrap();

        // Removed `victim` pads 12 empty Rewrap frames on [h_j] then backdates Remove(junior) at epoch 1!
        let mut n7_frames = vec![
            f0.clone(),
            f_add_o1,
            f_add_o2,
            f_add_j,
            f_j_rot1,
            f_sen_rm_vic,
        ];
        let mut v_par = h_j;
        for i in 1..=12u64 {
            let rw = SignedFrame::sign_device(
                victim,
                vid,
                i,
                vec![v_par],
                FrameBody::Member(MemberOp::Rewrap {
                    epoch_id: ep0_id,
                    wraps: vec![],
                }),
            )
            .unwrap();
            v_par = rw.hash();
            n7_frames.push(rw);
        }
        let (ep1_vic_evil, _) = EpochBundle::mint(
            1,
            &[victim.kem_secret().public(), rec0.kem_secret().public()],
            Some((ep0_id, &k0)),
        )
        .unwrap();
        let f_vic_rm_j = SignedFrame::sign_device(
            victim,
            vid,
            13,
            vec![v_par],
            FrameBody::Member(MemberOp::Remove {
                target: junior.sign_id(),
                cutoff_data_head: None,
                new_epoch: ep1_vic_evil,
            }),
        )
        .unwrap();
        n7_frames.push(f_vic_rm_j);

        let m_n7 = MembershipState::resolve_for_vault(Some(vid), &n7_frames).unwrap();
        assert!(!m_n7.is_active_member(victim.sign_id())); // N7 defeated!
        assert!(m_n7.is_active_member(junior.sign_id())); // Junior survives!
        assert_eq!(m_n7.current_epoch(), 2);

        // N6 PoC: Editor Carol writes d1, Bob demotes Carol -> Reader (pinning d1), Carol forges
        // d_forged while demoted (citing old member_heads=[h_carol]), then Bob promotes Carol BACK to Editor!
        // d_forged MUST remain rejected, while d1 (before demotion) and d_after_prom (citing >= h_prom) MUST succeed!
        let item_id = ItemId::random();
        let mut f_init = BTreeMap::new();
        f_init.insert("password".into(), FieldValue::secret("carol-before-demote"));
        let d1 = SignedFrame::sign_data_ops(
            &carol,
            vid,
            1,
            vec![],
            vec![h_carol],
            ep0_id,
            &k0,
            &[DataOp::CreateItem {
                id: item_id,
                kind: ItemKind::Login,
                title: "Cloud".into(),
                fields: f_init,
                tags: vec![],
                favorite: false,
                created_day: None,
                expires_day: None,
                rotation_days: None,
            }],
        )
        .unwrap();

        let f_demote_carol = SignedFrame::sign_device(
            &bob,
            vid,
            3,
            vec![h_rm_alice],
            FrameBody::Member(MemberOp::SetRole {
                target: carol.sign_id(),
                role: MemberRole::Reader,
                cutoff_data_head: Some(d1.hash()),
            }),
        )
        .unwrap();
        let h_demote = f_demote_carol.hash();

        // Forged write while demoted citing old frontier [h_carol]
        let d_forged_while_demoted = SignedFrame::sign_data_ops(
            &carol,
            vid,
            2,
            vec![d1.hash()],
            vec![h_carol],
            ep0_id,
            &k0,
            &[DataOp::SetField {
                id: item_id,
                name: "password".into(),
                value: FieldValue::secret("FORGED_DURING_DEMOTION_N6"),
                changed_day: None,
            }],
        )
        .unwrap();

        // Bob promotes Carol BACK to Editor
        let f_promote_carol = SignedFrame::sign_device(
            &bob,
            vid,
            4,
            vec![h_demote],
            FrameBody::Member(MemberOp::SetRole {
                target: carol.sign_id(),
                role: MemberRole::Editor,
                cutoff_data_head: None,
            }),
        )
        .unwrap();
        let h_promote = f_promote_carol.hash();

        let m_n6 = MembershipState::resolve_for_vault(
            Some(vid),
            &[
                f0,
                f_add_bob,
                f_bob_add_carol,
                f_bob_rot1,
                f_rec_rm_alice,
                f_demote_carol,
                f_promote_carol,
            ],
        )
        .unwrap();
        let bob_keys = m_n6.derive_epoch_keys(bob.kem_secret());

        // Check WITHOUT any post-promotion write: d_forged MUST stay rejected even after re-promotion!
        let v_n6_a =
            VaultView::fold(&m_n6, &[d1.clone(), d_forged_while_demoted.clone()], &bob_keys)
                .unwrap();
        assert_eq!(v_n6_a.rejected_frames, 1);
        assert_eq!(
            v_n6_a.items[&item_id].fields["password"].as_str(),
            Some("carol-before-demote")
        ); // N6 defeated!

        // Legitimate write AFTER re-promotion citing [h_promote] succeeds!
        let d_legit_after_prom = SignedFrame::sign_data_ops(
            &carol,
            vid,
            3,
            vec![d1.hash()],
            vec![h_promote],
            ep2_id,
            &k2,
            &[DataOp::SetField {
                id: item_id,
                name: "password".into(),
                value: FieldValue::secret("carol-after-repromotion"),
                changed_day: None,
            }],
        )
        .unwrap();
        let v_n6_b = VaultView::fold(
            &m_n6,
            &[d1, d_forged_while_demoted, d_legit_after_prom],
            &bob_keys,
        )
        .unwrap();
        assert_eq!(v_n6_b.rejected_frames, 1);
        assert_eq!(
            v_n6_b.items[&item_id].fields["password"].as_str(),
            Some("carol-after-repromotion")
        );
    }
}
