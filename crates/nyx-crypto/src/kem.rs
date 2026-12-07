#![forbid(unsafe_code)]

//! Hybrid Post-Quantum Key Encapsulation: ML-KEM-768 (FIPS 203) + X25519.
//!
//! Combines both classical ECDH (X25519) and post-quantum lattice KEM (ML-KEM-768)
//! using an X-Wing-inspired domain-separated BLAKE3 combiner so confidentiality holds
//! if *either* primitive remains secure.

use crate::aead::{open, seal};
use crate::kdf::derive_key_parts;
use crate::mem::LockedSecret;
use crate::{CryptoError, Result};
use ml_kem::kem::{Decapsulate, Encapsulate};
use ml_kem::{B32, EncodedSizeUser, KemCore, MlKem768, MlKem768Params};
use rand_core::OsRng;
use serde::{Deserialize, Serialize};
use x25519_dalek::{EphemeralSecret, PublicKey as X25519Public, StaticSecret as X25519Static};
use zeroize::Zeroizing;

pub type MlKemEk = ml_kem::kem::EncapsulationKey<MlKem768Params>;
pub type MlKemDk = ml_kem::kem::DecapsulationKey<MlKem768Params>;

/// Public half of a Hybrid Post-Quantum KEM keypair.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Hash)]
pub struct HybridKemPublic {
    pub x25519: [u8; 32],
    pub ml_kem_768: Vec<u8>,
}

impl HybridKemPublic {
    /// Short stable 32-byte key identifier.
    pub fn fingerprint(&self) -> [u8; 32] {
        derive_key_parts(
            "nyx/v1/hybrid-kem-fingerprint",
            &[&self.x25519, &self.ml_kem_768],
        )
    }

    /// Encapsulate a fresh 32-byte hybrid shared secret to this public key.
    pub fn encapsulate(&self) -> Result<(HybridCiphertext, Zeroizing<[u8; 32]>)> {
        let ek_arr = ml_kem::Encoded::<MlKemEk>::try_from(self.ml_kem_768.as_slice())
            .map_err(|_| CryptoError::Kem("invalid ML-KEM-768 public key length".into()))?;
        let ek = MlKemEk::from_bytes(&ek_arr);

        let (pq_ct, pq_ss) = ek
            .encapsulate(&mut OsRng)
            .map_err(|_| CryptoError::Kem("ML-KEM-768 encapsulation failed".into()))?;

        let eph_sk = EphemeralSecret::random_from_rng(OsRng);
        let eph_pk = X25519Public::from(&eph_sk);
        let recipient_x = X25519Public::from(self.x25519);
        let x_ss = eph_sk.diffie_hellman(&recipient_x);

        let ct = HybridCiphertext {
            x25519_ephemeral: *eph_pk.as_bytes(),
            ml_kem_768_ct: pq_ct.as_slice().to_vec(),
        };
        let combined = combine_shared_secrets(
            pq_ss.as_slice(),
            x_ss.as_bytes(),
            &ct.x25519_ephemeral,
            &self.x25519,
            &ct.ml_kem_768_ct,
        );
        Ok((ct, Zeroizing::new(combined)))
    }
}

/// Secret half of a Hybrid Post-Quantum KEM keypair, deterministically derived from a 32-byte seed.
pub struct HybridKemSecret {
    seed: LockedSecret<32>,
    x25519: X25519Static,
    ml_kem_dk: MlKemDk,
    public: HybridKemPublic,
}

impl HybridKemSecret {
    /// Deterministically derive an X25519 + ML-KEM-768 keypair from a 32-byte seed.
    pub fn from_seed(seed: [u8; 32]) -> Self {
        let x_bytes = derive_key_parts("nyx/v1/kem/x25519", &[&seed]);
        let d_bytes = derive_key_parts("nyx/v1/kem/mlkem768/d", &[&seed]);
        let z_bytes = derive_key_parts("nyx/v1/kem/mlkem768/z", &[&seed]);

        let x25519 = X25519Static::from(x_bytes);
        let x_pk = X25519Public::from(&x25519);

        let d = B32::from(d_bytes);
        let z = B32::from(z_bytes);
        let (ml_kem_dk, ml_kem_ek) = MlKem768::generate_deterministic(&d, &z);

        let public = HybridKemPublic {
            x25519: *x_pk.as_bytes(),
            ml_kem_768: ml_kem_ek.as_bytes().as_slice().to_vec(),
        };

        Self {
            seed: LockedSecret::new(seed),
            x25519,
            ml_kem_dk,
            public,
        }
    }

    pub fn random() -> Self {
        let s = LockedSecret::<32>::random();
        Self::from_seed(*s.as_bytes())
    }

    pub fn public(&self) -> &HybridKemPublic {
        &self.public
    }

    pub fn decapsulate(&self, ct: &HybridCiphertext) -> Result<Zeroizing<[u8; 32]>> {
        let pq_ct_arr = ml_kem::Ciphertext::<MlKem768>::try_from(ct.ml_kem_768_ct.as_slice())
            .map_err(|_| CryptoError::Kem("invalid ML-KEM-768 ciphertext length".into()))?;
        let pq_ss = self
            .ml_kem_dk
            .decapsulate(&pq_ct_arr)
            .map_err(|_| CryptoError::Kem("ML-KEM-768 decapsulation failed".into()))?;

        let eph_pk = X25519Public::from(ct.x25519_ephemeral);
        let x_ss = self.x25519.diffie_hellman(&eph_pk);

        let combined = combine_shared_secrets(
            pq_ss.as_slice(),
            x_ss.as_bytes(),
            &ct.x25519_ephemeral,
            &self.public.x25519,
            &ct.ml_kem_768_ct,
        );
        Ok(Zeroizing::new(combined))
    }

    pub fn clone_from_seed(&self) -> Self {
        Self::from_seed(*self.seed.as_bytes())
    }
}

impl std::fmt::Debug for HybridKemSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HybridKemSecret")
            .field("fingerprint", &hex::encode(&self.public.fingerprint()[..8]))
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HybridCiphertext {
    pub x25519_ephemeral: [u8; 32],
    pub ml_kem_768_ct: Vec<u8>,
}

/// An epoch key or secret payload wrapped to a recipient's `HybridKemPublic`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HybridWrapped {
    pub recipient_fp: [u8; 32],
    pub kem_ct: HybridCiphertext,
    pub sealed_payload: Vec<u8>,
}

/// Wrap an arbitrary secret payload (e.g. a 32-byte epoch key) to a hybrid PQ recipient.
pub fn hybrid_seal(
    recipient: &HybridKemPublic,
    aad: &[u8],
    plaintext: &[u8],
) -> Result<HybridWrapped> {
    let (kem_ct, shared) = recipient.encapsulate()?;
    let wrap_key = derive_key_parts(
        "nyx/v1/hybrid-wrap-aead",
        &[shared.as_slice(), aad, &recipient.fingerprint()],
    );
    let sealed_payload = seal(&wrap_key, aad, plaintext)?;
    Ok(HybridWrapped {
        recipient_fp: recipient.fingerprint(),
        kem_ct,
        sealed_payload,
    })
}

/// Unwrap a hybrid PQ sealed payload.
pub fn hybrid_open(
    recipient: &HybridKemSecret,
    aad: &[u8],
    wrapped: &HybridWrapped,
) -> Result<Zeroizing<Vec<u8>>> {
    let fp = recipient.public().fingerprint();
    if !crate::mem::ct_eq(&fp, &wrapped.recipient_fp) {
        return Err(CryptoError::AuthFailed);
    }
    let shared = recipient.decapsulate(&wrapped.kem_ct)?;
    let wrap_key = derive_key_parts("nyx/v1/hybrid-wrap-aead", &[shared.as_slice(), aad, &fp]);
    open(&wrap_key, aad, &wrapped.sealed_payload)
}

fn combine_shared_secrets(
    pq_ss: &[u8],
    x_ss: &[u8; 32],
    ct_x: &[u8; 32],
    pk_x: &[u8; 32],
    ct_pq: &[u8],
) -> [u8; 32] {
    derive_key_parts(
        "nyx/v1/hybrid-kem-xwing-combiner",
        &[pq_ss, x_ss, ct_x, pk_x, ct_pq],
    )
}
