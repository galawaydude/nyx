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

        if let Some(fname) = pw_field {
            if let Some(pw) = item.fields.get(fname).and_then(|f| f.as_str()) {
                if !pw.is_empty() {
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
            });
        }

        // 3. Expiration & rotation lifecycle checks.
        if let Some(ref exp) = item.expires_day {
            if let (Some(t), Some(e)) = (parse_ymd_days(today_ymd), parse_ymd_days(exp)) {
                if e < t {
                    findings.push(HealthFinding {
                        item_id: item.id,
                        item_label: label.clone(),
                        kind: FindingKind::Expired,
                        severity: Severity::Critical,
                        detail: format!("expired on {exp}"),
                    });
                } else if e - t <= 14 {
                    findings.push(HealthFinding {
                        item_id: item.id,
                        item_label: label.clone(),
                        kind: FindingKind::ExpiringSoon,
                        severity: Severity::Warn,
                        detail: format!("expires in {} days ({exp})", e - t),
                    });
                }
            }
        }
        if let (Some(rot_days), Some(changed)) = (item.rotation_days, item.password_changed_day.as_deref()) {
            if let (Some(t), Some(c)) = (parse_ymd_days(today_ymd), parse_ymd_days(changed)) {
                if t.saturating_sub(c) >= i64::from(rot_days) {
                    findings.push(HealthFinding {
                        item_id: item.id,
                        item_label: label.clone(),
                        kind: FindingKind::RotationDue,
                        severity: Severity::Warn,
                        detail: format!("last rotated {changed} (policy: every {rot_days}d)"),
                    });
                }
            }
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
        DeltaClock, EpochBundle, FrameBody, MemberOp, MemberRole, SignedFrame, VaultId,
        sign_join_consent,
    };
    use crate::item::{DataOp, FieldValue, ItemId, ItemKind};
    use crate::membership::MembershipState;
    use crate::totp::TotpConfig;
    use nyx_crypto::keys::{DeviceIdentity, RecoveryRoot};
    use std::collections::BTreeMap;

    #[test]
    fn clean_tip_revocation_and_backlinks_work() {
        let alice = DeviceIdentity::generate();
        let bob = DeviceIdentity::generate();
        let charlie = DeviceIdentity::generate();
        let recovery = RecoveryRoot::generate();
        let vid = VaultId::random();

        // Epoch 0: Alice + Recovery
        let (ep0, k0) = EpochBundle::mint(
            vid,
            0,
            &[alice.kem_secret().public(), recovery.kem_secret().public()],
            None,
        )
        .unwrap();
        let f0 = SignedFrame::sign_device(
            &alice,
            vid,
            1,
            vec![],
            FrameBody::Member(MemberOp::Create {
                vault_name: "prod".into(),
                creator: alice.public_bundle(),
                creator_name: "laptop".into(),
                recovery: recovery.public_bundle(),
                initial_epoch: ep0.clone(),
            }),
        )
        .unwrap();
        let h0 = f0.hash().unwrap();

        // Add Bob as Editor with epoch 0 rewrap
        let consent_b = sign_join_consent(&bob, vid, MemberRole::Editor);
        let rewrap_b = nyx_crypto::kem::hybrid_seal(
            bob.kem_secret().public(),
            &crate::frame::wrap_aad(vid, 0, &ep0.commit),
            &*k0,
        )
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
                rewrap: Some((0, ep0.commit, rewrap_b)),
            }),
        )
        .unwrap();
        let h1 = f1.hash().unwrap();

        // Remove Bob -> rotates to Epoch 1 (clean-tip: wrapped only to Alice + Recovery, back-linked to Epoch 0)
        let (ep1, k1) = EpochBundle::mint(
            vid,
            1,
            &[alice.kem_secret().public(), recovery.kem_secret().public()],
            Some((0, &k0)),
        )
        .unwrap();
        let f2 = SignedFrame::sign_device(
            &alice,
            vid,
            3,
            vec![h1],
            FrameBody::Member(MemberOp::Remove {
                target: bob.sign_id(),
                new_epoch: ep1.clone(),
            }),
        )
        .unwrap();
        let h2 = f2.hash().unwrap();

        // Add Charlie after Bob was removed, rewrapping Epoch 1 -> Charlie recovers BOTH Epoch 1 AND Epoch 0 via back-link!
        let consent_c = sign_join_consent(&charlie, vid, MemberRole::Reader);
        let rewrap_c = nyx_crypto::kem::hybrid_seal(
            charlie.kem_secret().public(),
            &crate::frame::wrap_aad(vid, 1, &ep1.commit),
            &*k1,
        )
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
                rewrap: Some((1, ep1.commit, rewrap_c)),
            }),
        )
        .unwrap();

        let state = MembershipState::resolve(&[f3.clone(), f1.clone(), f2.clone(), f0.clone()]).unwrap();
        assert!(state.is_active_member(alice.sign_id()));
        assert!(!state.is_active_member(bob.sign_id()));
        assert!(state.is_active_member(charlie.sign_id()));

        let bob_keys = state.derive_epoch_keys(bob.kem_secret());
        assert!(bob_keys.contains_key(&0));
        assert!(!bob_keys.contains_key(&1)); // Bob cryptographically locked out of Epoch 1!

        let charlie_keys = state.derive_epoch_keys(charlie.kem_secret());
        assert!(charlie_keys.contains_key(&1));
        assert!(charlie_keys.contains_key(&0)); // Charlie unlocked Epoch 0 via encrypted back-link!

        let rec_keys = state.derive_epoch_keys(recovery.kem_secret());
        assert!(rec_keys.contains_key(&1) && rec_keys.contains_key(&0));
    }

    #[test]
    fn equivocation_detection_and_order_independent_crdt_fold() {
        let alice = DeviceIdentity::generate();
        let recovery = RecoveryRoot::generate();
        let vid = VaultId::random();
        let (ep0, k0) = EpochBundle::mint(
            vid,
            0,
            &[alice.kem_secret().public(), recovery.kem_secret().public()],
            None,
        )
        .unwrap();
        let f0 = SignedFrame::sign_device(
            &alice,
            vid,
            1,
            vec![],
            FrameBody::Member(MemberOp::Create {
                vault_name: "personal".into(),
                creator: alice.public_bundle(),
                creator_name: "main".into(),
                recovery: recovery.public_bundle(),
                initial_epoch: ep0,
            }),
        )
        .unwrap();
        let m = MembershipState::resolve(&[f0]).unwrap();
        let keys = m.derive_epoch_keys(alice.kem_secret());

        let item_id = ItemId::random();
        let mut fields = BTreeMap::new();
        fields.insert("username".into(), FieldValue::text("galaway"));
        fields.insert("password".into(), FieldValue::secret("hunter2"));
        fields.insert("url".into(), FieldValue::typed(crate::item::FieldType::Url, "https://github.com"));

        let mut c1 = DeltaClock::default();
        c1.tick(alice.sign_id(), 1);
        let d1 = SignedFrame::sign_data_ops(
            &alice,
            vid,
            1,
            vec![],
            0,
            &k0,
            c1.clone(),
            &[DataOp::CreateItem {
                id: item_id,
                kind: ItemKind::Login,
                title: "GitHub".into(),
                fields,
                tags: vec!["Work/Infra".into()],
                favorite: true,
                created_day: Some("2026-01-01".into()),
                expires_day: Some("2026-12-10".into()),
                rotation_days: Some(90),
            }],
        )
        .unwrap();

        let mut c2 = c1.clone();
        c2.tick(alice.sign_id(), 2);
        let d2 = SignedFrame::sign_data_ops(
            &alice,
            vid,
            2,
            vec![d1.hash().unwrap()],
            0,
            &k0,
            c2,
            &[DataOp::SetField {
                id: item_id,
                name: "password".into(),
                value: FieldValue::secret("Str0ng!Pass#2026-Nyx"),
                changed_day: Some("2026-02-01".into()),
            }],
        )
        .unwrap();

        // Fold in both forward and reversed order -> must match identically!
        let v_fwd = VaultView::fold(&m, &[d1.clone(), d2.clone()], &keys).unwrap();
        let v_rev = VaultView::fold(&m, &[d2, d1], &keys).unwrap();
        assert_eq!(
            v_fwd.items[&item_id].fields["password"].as_str(),
            Some("Str0ng!Pass#2026-Nyx")
        );
        assert_eq!(
            v_fwd.items[&item_id].fields["password"],
            v_rev.items[&item_id].fields["password"]
        );
        assert_eq!(v_fwd.items[&item_id].history["password"].len(), 2);

        // Health audit checks expiring soon & rotation due
        let live = v_fwd.live_items();
        let report = audit_items(&live, "2026-12-07");
        assert!(report.findings.iter().any(|f| f.kind == FindingKind::ExpiringSoon));
        assert!(report.findings.iter().any(|f| f.kind == FindingKind::RotationDue));

        // RFC 6238 test vector (SHA1, secret "12345678901234567890" = GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ, t=59 -> 94287082)
        let totp = TotpConfig::parse("otpauth://totp/Test?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&digits=8&period=30").unwrap();
        assert_eq!(totp.generate_at(59).code, "94287082");

        // SecretRef parse
        let r = SecretRef::parse("nyx://personal/GitHub/password").unwrap();
        assert_eq!(r.vault.as_deref(), Some("personal"));
        assert_eq!(r.item, "GitHub");
        assert_eq!(r.field, "password");

        // Generated password always scores 4/4
        let gp = generate_password(24, true);
        assert_eq!(gp.len(), 24);
        assert_eq!(u8::from(zxcvbn::zxcvbn(&gp, &[]).score()), 4);
    }
}
