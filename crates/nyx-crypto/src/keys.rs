#![forbid(unsafe_code)]

//! Device identity keys and `tier = 0` 24-word BIP-39 recovery root keys.

use crate::kdf::derive_key_parts;
use crate::kem::{HybridKemPublic, HybridKemSecret};
use crate::mem::LockedSecret;
use crate::{CryptoError, Result};
use bip39::{Language, Mnemonic};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

/// 32-byte Ed25519 public key identifier for an author (device or recovery root).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct KeyId(pub [u8; 32]);

impl KeyId {
    pub fn short_hex(&self) -> String {
        hex::encode(&self.0[..6])
    }

    pub fn to_hex(&self) -> String {
        hex::encode(self.0)
    }

    pub fn verifying_key(&self) -> Result<VerifyingKey> {
        VerifyingKey::from_bytes(&self.0)
            .map_err(|e| CryptoError::InvalidEncoding(e.to_string()))
    }

    pub fn verify(&self, domain: &str, message: &[u8], sig_bytes: &[u8; 64]) -> Result<()> {
        let vk = self.verifying_key()?;
        let sig = Signature::from_bytes(sig_bytes);
        let digest = derive_key_parts(domain, &[message]);
        vk.verify_strict(&digest, &sig)
            .map_err(|_| CryptoError::InvalidSignature)
    }
}

impl std::fmt::Display for KeyId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.short_hex())
    }
}

/// Public bundle representing a device or recovery root in a vault's membership log.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MemberPublicBundle {
    pub sign_key: KeyId,
    pub kem_key: HybridKemPublic,
    pub net_key: KeyId,
}

/// Deterministic device identity derived from a single 32-byte `DeviceSeed`.
pub struct DeviceIdentity {
    seed: LockedSecret<32>,
    sign_key: SigningKey,
    kem_key: HybridKemSecret,
    net_key: SigningKey,
}

impl DeviceIdentity {
    pub fn generate() -> Self {
        let seed = LockedSecret::<32>::random();
        Self::from_seed(*seed.as_bytes())
    }

    pub fn from_seed(mut seed: [u8; 32]) -> Self {
        let mut sign_seed = derive_key_parts("nyx/v1/device/sign", &[&seed]);
        let mut kem_seed = derive_key_parts("nyx/v1/device/kem", &[&seed]);
        let mut net_seed = derive_key_parts("nyx/v1/device/net", &[&seed]);

        let locked = LockedSecret::new(seed);
        seed.zeroize();
        let sign_key = SigningKey::from_bytes(&sign_seed);
        sign_seed.zeroize();
        let kem_key = HybridKemSecret::from_seed(kem_seed);
        kem_seed.zeroize();
        let net_key = SigningKey::from_bytes(&net_seed);
        net_seed.zeroize();

        Self {
            seed: locked,
            sign_key,
            kem_key,
            net_key,
        }
    }

    pub fn seed_bytes(&self) -> &[u8; 32] {
        self.seed.as_bytes()
    }

    pub fn sign_id(&self) -> KeyId {
        KeyId(self.sign_key.verifying_key().to_bytes())
    }

    pub fn net_id(&self) -> KeyId {
        KeyId(self.net_key.verifying_key().to_bytes())
    }

    pub fn kem_secret(&self) -> &HybridKemSecret {
        &self.kem_key
    }

    pub fn public_bundle(&self) -> MemberPublicBundle {
        MemberPublicBundle {
            sign_key: self.sign_id(),
            kem_key: self.kem_key.public().clone(),
            net_key: self.net_id(),
        }
    }

    pub fn sign(&self, domain: &str, message: &[u8]) -> [u8; 64] {
        let digest = derive_key_parts(domain, &[message]);
        self.sign_key.sign(&digest).to_bytes()
    }

    /// Plain Ed25519 signature over raw `msg` (no domain hash), used strictly for
    /// TLS 1.3 `CertificateVerify` without exporting `net_key` private bytes.
    pub fn net_sign_raw(&self, msg: &[u8]) -> [u8; 64] {
        self.net_key.sign(msg).to_bytes()
    }
}

impl std::fmt::Debug for DeviceIdentity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DeviceIdentity")
            .field("sign_id", &self.sign_id().short_hex())
            .finish_non_exhaustive()
    }
}

/// `tier = 0` 256-bit recovery root backed by a 24-word BIP-39 mnemonic (and splittable via Shamir M-of-N).
pub struct RecoveryRoot {
    entropy: LockedSecret<32>,
    sign_key: SigningKey,
    kem_key: HybridKemSecret,
}

impl RecoveryRoot {
    pub fn generate() -> Self {
        let entropy = LockedSecret::<32>::random();
        Self::from_entropy(*entropy.as_bytes())
    }

    pub fn from_entropy(entropy: [u8; 32]) -> Self {
        let sign_seed = derive_key_parts("nyx/v1/recovery/sign", &[&entropy]);
        let kem_seed = derive_key_parts("nyx/v1/recovery/kem", &[&entropy]);
        Self {
            entropy: LockedSecret::new(entropy),
            sign_key: SigningKey::from_bytes(&sign_seed),
            kem_key: HybridKemSecret::from_seed(kem_seed),
        }
    }

    pub fn from_mnemonic(phrase: &str) -> Result<Self> {
        let mnemonic = Mnemonic::parse_in_normalized(Language::English, phrase)
            .map_err(|e| CryptoError::InvalidEncoding(format!("invalid BIP-39 mnemonic: {e}")))?;
        let raw = mnemonic.to_entropy();
        let arr: [u8; 32] = raw
            .try_into()
            .map_err(|_| CryptoError::InvalidEncoding("expected 24-word (256-bit) mnemonic".into()))?;
        Ok(Self::from_entropy(arr))
    }

    pub fn to_mnemonic(&self) -> Result<zeroize::Zeroizing<String>> {
        let m = Mnemonic::from_entropy_in(Language::English, self.entropy.as_bytes())
            .map_err(|e| CryptoError::InvalidEncoding(e.to_string()))?;
        Ok(zeroize::Zeroizing::new(m.to_string()))
    }

    pub fn entropy_bytes(&self) -> &[u8; 32] {
        self.entropy.as_bytes()
    }

    pub fn sign_id(&self) -> KeyId {
        KeyId(self.sign_key.verifying_key().to_bytes())
    }

    pub fn kem_secret(&self) -> &HybridKemSecret {
        &self.kem_key
    }

    pub fn public_bundle(&self) -> MemberPublicBundle {
        // Recovery root does not run a network transport endpoint; net_key mirrors sign_key.
        MemberPublicBundle {
            sign_key: self.sign_id(),
            kem_key: self.kem_key.public().clone(),
            net_key: self.sign_id(),
        }
    }

    pub fn sign(&self, domain: &str, message: &[u8]) -> [u8; 64] {
        let digest = derive_key_parts(domain, &[message]);
        self.sign_key.sign(&digest).to_bytes()
    }
}

impl std::fmt::Debug for RecoveryRoot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RecoveryRoot")
            .field("sign_id", &self.sign_id().short_hex())
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn net_sign_raw_verifies_under_net_id_only() {
        let id = DeviceIdentity::generate();
        let msg = b"tls-certificate-verify-transcript";
        let raw_sig = id.net_sign_raw(msg);
        let sig = Signature::from_bytes(&raw_sig);

        id.net_id()
            .verifying_key()
            .unwrap()
            .verify_strict(msg, &sig)
            .expect("net_sign_raw must verify under net_id");

        assert!(
            id.sign_id()
                .verifying_key()
                .unwrap()
                .verify_strict(msg, &sig)
                .is_err(),
            "net_sign_raw must NOT verify under sign_id"
        );
    }
}
