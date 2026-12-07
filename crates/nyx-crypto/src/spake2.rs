#![forbid(unsafe_code)]

//! Ristretto255 SPAKE2 PAKE and 5-word BIP-39 pairing code utilities.
//!
//! Provides a balanced PAKE bound to peer identities and optional transport channel binding
//! (such as a TLS exporter secret), with mutual HMAC-SHA256 key confirmation.

use crate::kdf::derive_key_parts;
use crate::mem::ct_eq;
use crate::{CryptoError, Result};
use bip39::Language;
use curve25519_dalek::constants::RISTRETTO_BASEPOINT_POINT as G;
use curve25519_dalek::ristretto::{CompressedRistretto, RistrettoPoint};
use curve25519_dalek::scalar::Scalar;
use hmac::{Hmac, Mac};
use rand_core::{OsRng, RngCore};
use sha2::{Sha256, Sha512};
use zeroize::{Zeroize, Zeroizing};

type HmacSha256 = Hmac<Sha256>;

/// Number of BIP-39 English words in a pairing code (5 * 11 = 55 bits of entropy).
pub const PAIRING_WORD_COUNT: usize = 5;

/// Generate a single-use 5-word pairing code from BIP-39's 2,048-word English list.
pub fn generate_pairing_code() -> String {
    let words = Language::English.word_list();
    let mut picked = Vec::with_capacity(PAIRING_WORD_COUNT);
    for _ in 0..PAIRING_WORD_COUNT {
        let mut buf = [0u8; 2];
        OsRng.fill_bytes(&mut buf);
        let idx = (u16::from_le_bytes(buf) & 0x07FF) as usize; // 0..2048 uniform
        picked.push(words[idx]);
    }
    picked.join("-")
}

/// Normalize and validate a 5-word pairing code.
pub fn normalize_pairing_code(raw: &str) -> Result<String> {
    let words = Language::English.word_list();
    let parts: Vec<String> = raw
        .trim()
        .split(|c: char| c == '-' || c.is_whitespace())
        .filter(|s| !s.is_empty())
        .map(|s| s.to_ascii_lowercase())
        .collect();
    if parts.len() != PAIRING_WORD_COUNT {
        return Err(CryptoError::Spake2(format!(
            "expected {PAIRING_WORD_COUNT} words, got {}",
            parts.len()
        )));
    }
    for w in &parts {
        if words.binary_search(&w.as_str()).is_err() {
            return Err(CryptoError::Spake2(format!("unknown pairing word: {w}")));
        }
    }
    Ok(parts.join("-"))
}

fn generator_m() -> RistrettoPoint {
    RistrettoPoint::hash_from_bytes::<Sha512>(b"nyx/v1/spake2/ristretto255/M")
}

fn generator_n() -> RistrettoPoint {
    RistrettoPoint::hash_from_bytes::<Sha512>(b"nyx/v1/spake2/ristretto255/N")
}

fn password_scalar(password: &[u8]) -> Scalar {
    let wide = blake3::Hasher::new_derive_key("nyx/v1/spake2/password-scalar")
        .update(password)
        .finalize_xof();
    let mut buf = [0u8; 64];
    let mut reader = wide;
    reader.fill(&mut buf);
    let s = Scalar::from_bytes_mod_order_wide(&buf);
    buf.zeroize();
    s
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Spake2Role {
    /// The joining (new) device.
    Initiator,
    /// The approving (existing) device.
    Responder,
}

/// In-progress SPAKE2 state holding the ephemeral scalar and blinded share.
pub struct Spake2State {
    role: Spake2Role,
    scalar: Scalar,
    w: Scalar,
    outbound: [u8; 32],
    initiator_id: Vec<u8>,
    responder_id: Vec<u8>,
}

impl Drop for Spake2State {
    fn drop(&mut self) {
        self.scalar.zeroize();
        self.w.zeroize();
    }
}

/// Completed SPAKE2 session keys (transport key + confirmation tags).
pub struct Spake2Session {
    pub shared_key: Zeroizing<[u8; 32]>,
    pub initiator_confirm: [u8; 32],
    pub responder_confirm: [u8; 32],
}

impl Spake2Session {
    pub fn verify_peer_confirm(&self, peer_role: Spake2Role, tag: &[u8; 32]) -> Result<()> {
        let expected = match peer_role {
            Spake2Role::Initiator => &self.initiator_confirm,
            Spake2Role::Responder => &self.responder_confirm,
        };
        if ct_eq(expected, tag) {
            Ok(())
        } else {
            Err(CryptoError::Spake2("PAKE key confirmation failed".into()))
        }
    }
}

impl Spake2State {
    pub fn start(
        role: Spake2Role,
        password: &[u8],
        initiator_id: &[u8],
        responder_id: &[u8],
    ) -> (Self, [u8; 32]) {
        let mut r_bytes = [0u8; 64];
        OsRng.fill_bytes(&mut r_bytes);
        let scalar = Scalar::from_bytes_mod_order_wide(&r_bytes);
        r_bytes.zeroize();
        Self::start_with_scalar(role, password, initiator_id, responder_id, scalar)
    }

    /// Deterministic constructor for reproducible simulation tests.
    pub fn start_deterministic(
        role: Spake2Role,
        password: &[u8],
        initiator_id: &[u8],
        responder_id: &[u8],
        seed: &[u8; 32],
    ) -> (Self, [u8; 32]) {
        let mut xof = blake3::Hasher::new_derive_key("nyx/v1/spake2/det-scalar")
            .update(seed)
            .finalize_xof();
        let mut buf = [0u8; 64];
        xof.fill(&mut buf);
        let scalar = Scalar::from_bytes_mod_order_wide(&buf);
        buf.zeroize();
        Self::start_with_scalar(role, password, initiator_id, responder_id, scalar)
    }

    fn start_with_scalar(
        role: Spake2Role,
        password: &[u8],
        initiator_id: &[u8],
        responder_id: &[u8],
        scalar: Scalar,
    ) -> (Self, [u8; 32]) {
        let w = password_scalar(password);
        let blind = match role {
            Spake2Role::Initiator => generator_m() * w,
            Spake2Role::Responder => generator_n() * w,
        };
        let point = (G * scalar) + blind;
        let outbound = point.compress().to_bytes();
        (
            Self {
                role,
                scalar,
                w,
                outbound,
                initiator_id: initiator_id.to_vec(),
                responder_id: responder_id.to_vec(),
            },
            outbound,
        )
    }

    /// Complete the SPAKE2 exchange with the peer's 32-byte blinded point and channel binding.
    pub fn finish(
        mut self,
        peer_msg: &[u8; 32],
        channel_binding: &[u8],
    ) -> Result<Spake2Session> {
        let peer_point = CompressedRistretto(*peer_msg)
            .decompress()
            .ok_or_else(|| CryptoError::Spake2("invalid Ristretto255 point".into()))?;

        let (msg_a, msg_b, unblinded) = match self.role {
            Spake2Role::Initiator => (&self.outbound, peer_msg, peer_point - (generator_n() * self.w)),
            Spake2Role::Responder => (peer_msg, &self.outbound, peer_point - (generator_m() * self.w)),
        };

        let shared_point = (unblinded * self.scalar).compress().to_bytes();
        let w_bytes = self.w.to_bytes();

        let master = derive_key_parts(
            "nyx/v1/spake2/transcript",
            &[
                &self.initiator_id,
                &self.responder_id,
                msg_a,
                msg_b,
                &shared_point,
                &w_bytes,
                channel_binding,
            ],
        );

        let shared_key = Zeroizing::new(derive_key_parts("nyx/v1/spake2/session-key", &[&master]));
        let confirm_key = Zeroizing::new(derive_key_parts("nyx/v1/spake2/confirm-key", &[&master]));

        let initiator_confirm = hmac_tag(&confirm_key, b"initiator-confirm", channel_binding);
        let responder_confirm = hmac_tag(&confirm_key, b"responder-confirm", channel_binding);

        self.scalar.zeroize();
        self.w.zeroize();

        Ok(Spake2Session {
            shared_key,
            initiator_confirm,
            responder_confirm,
        })
    }
}

fn hmac_tag(key: &[u8; 32], label: &[u8], binding: &[u8]) -> [u8; 32] {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC accepts any key size");
    mac.update(label);
    mac.update(binding);
    let mut out = [0u8; 32];
    out.copy_from_slice(&mac.finalize().into_bytes());
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::aead::{open_padded, seal_padded};
    use crate::kdf::{Argon2Config, open_with_passphrase, seal_with_passphrase};
    use crate::kem::{HybridKemSecret, hybrid_open, hybrid_seal};
    use crate::keys::{DeviceIdentity, RecoveryRoot};
    use crate::shamir::{combine_shares, split_secret};

    #[test]
    fn hybrid_pq_kem_roundtrip_and_tamper() {
        let alice = HybridKemSecret::random();
        let bob = HybridKemSecret::random();
        let wrapped = hybrid_seal(alice.public(), b"epoch-1", b"super-secret-epoch-key-32-bytes!").unwrap();
        let opened = hybrid_open(&alice, b"epoch-1", &wrapped).unwrap();
        assert_eq!(opened.as_slice(), b"super-secret-epoch-key-32-bytes!");
        assert!(hybrid_open(&bob, b"epoch-1", &wrapped).is_err());
        assert!(hybrid_open(&alice, b"epoch-2", &wrapped).is_err());
    }

    #[test]
    fn shamir_m_of_n_recovery_roundtrip() {
        let root = RecoveryRoot::generate();
        let shares = split_secret(root.entropy_bytes(), 3, 5).unwrap();
        assert_eq!(shares.len(), 5);
        let encoded: Vec<String> = shares.iter().map(|s| s.encode()).collect();
        let decoded: Vec<_> = encoded.iter().map(|e| crate::shamir::RecoveryShare::decode(e).unwrap()).collect();

        // Any 3 shares reconstruct identically
        let rec1 = combine_shares(&[decoded[0].clone(), decoded[2].clone(), decoded[4].clone()]).unwrap();
        let rec2 = combine_shares(&[decoded[1].clone(), decoded[3].clone(), decoded[4].clone()]).unwrap();
        assert_eq!(rec1.as_slice(), root.entropy_bytes());
        assert_eq!(rec2.as_slice(), root.entropy_bytes());

        // 2 shares must fail
        assert!(combine_shares(&[decoded[0].clone(), decoded[1].clone()]).is_err());
    }

    #[test]
    fn recovery_mnemonic_roundtrip() {
        let root = RecoveryRoot::generate();
        let phrase = root.to_mnemonic().unwrap();
        assert_eq!(phrase.split_whitespace().count(), 24);
        let restored = RecoveryRoot::from_mnemonic(&phrase).unwrap();
        assert_eq!(root.sign_id(), restored.sign_id());
        assert_eq!(root.public_bundle().kem_key, restored.public_bundle().kem_key);
    }

    #[test]
    fn spake2_pairing_succeeds_and_rejects_wrong_code() {
        let code = generate_pairing_code();
        let norm = normalize_pairing_code(&code.to_uppercase()).unwrap();
        assert_eq!(code, norm);

        let (init, msg_a) = Spake2State::start(Spake2Role::Initiator, code.as_bytes(), b"dev-new", b"dev-old");
        let (resp, msg_b) = Spake2State::start(Spake2Role::Responder, code.as_bytes(), b"dev-new", b"dev-old");

        let s_a = init.finish(&msg_b, b"tls-exporter-xyz").unwrap();
        let s_b = resp.finish(&msg_a, b"tls-exporter-xyz").unwrap();
        assert_eq!(s_a.shared_key.as_slice(), s_b.shared_key.as_slice());
        s_a.verify_peer_confirm(Spake2Role::Responder, &s_b.responder_confirm).unwrap();
        s_b.verify_peer_confirm(Spake2Role::Initiator, &s_a.initiator_confirm).unwrap();

        // Wrong code fails confirmation
        let (init2, msg_a2) = Spake2State::start(Spake2Role::Initiator, b"wrong-code", b"dev-new", b"dev-old");
        let (resp2, msg_b2) = Spake2State::start(Spake2Role::Responder, code.as_bytes(), b"dev-new", b"dev-old");
        let s_a2 = init2.finish(&msg_b2, b"tls-exporter-xyz").unwrap();
        let s_b2 = resp2.finish(&msg_a2, b"tls-exporter-xyz").unwrap();
        assert!(s_a2.verify_peer_confirm(Spake2Role::Responder, &s_b2.responder_confirm).is_err());
    }

    #[test]
    fn padme_aead_and_argon2_roundtrip() {
        // H6 regression: verify exact Padmé known-answer lengths (not raw_len + 4!)
        assert_eq!(crate::kdf::padme_len(10), 256);
        assert_eq!(crate::kdf::padme_len(252), 256);
        assert_eq!(crate::kdf::padme_len(253), 272);   // n=257, step 16 -> 272
        assert_eq!(crate::kdf::padme_len(1000), 1024); // n=1004, step 32 -> 1024
        assert_eq!(crate::kdf::padme_len(1021), 1088); // n=1025, step 64 -> 1088
        assert_eq!(crate::kdf::padme_len(4096), 4352); // n=4100, step 256 -> 4352

        // Argon2id parameter clamping rejects OOM-bomb configs
        let bad = Argon2Config {
            memory_kib: u32::MAX,
            iterations: 1,
            parallelism: 1,
        };
        assert!(bad.derive(b"pw", b"0123456789abcdef").is_err());

        let key = [42u8; 32];
        let ct = seal_padded(&key, b"frame-aad", b"hello nyx").unwrap();
        assert_eq!(ct.len(), 256 + 24 + 16);
        let pt = open_padded(&key, b"frame-aad", &ct).unwrap();
        assert_eq!(pt.as_slice(), b"hello nyx");

        let sealed = seal_with_passphrase(b"correct horse battery", b"root", b"device-seed", Argon2Config::fast_for_tests()).unwrap();
        let opened = open_with_passphrase(b"correct horse battery", b"root", &sealed).unwrap();
        assert_eq!(opened.as_slice(), b"device-seed");
        assert!(open_with_passphrase(b"wrong", b"root", &sealed).is_err());

        let dev = DeviceIdentity::generate();
        let sig = dev.sign("nyx/v1/test", b"payload");
        dev.sign_id().verify("nyx/v1/test", b"payload", &sig).unwrap();
        assert!(dev.sign_id().verify("nyx/v1/test", b"tampered", &sig).is_err());
    }
}
