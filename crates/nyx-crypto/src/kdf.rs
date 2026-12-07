#![forbid(unsafe_code)]

//! Domain-separated BLAKE3 KDF, Argon2id passphrase sealing, and Padmé length padding.

use crate::aead::{open, seal};
use crate::{CryptoError, Result};
use argon2::{Algorithm, Argon2, Params, Version};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

/// Minimum Padmé padded payload size in bytes.
pub const PADME_FLOOR: usize = 256;

/// BLAKE3 hash returning 32 bytes.
pub fn hash_32(data: &[u8]) -> [u8; 32] {
    *blake3::hash(data).as_bytes()
}

/// Domain-separated BLAKE3 KDF returning 32 bytes.
pub fn derive_key_32(context: &str, key_material: &[u8]) -> [u8; 32] {
    blake3::derive_key(context, key_material)
}

/// Domain-separated BLAKE3 KDF over multiple length-prefixed parts so concatenation is unambiguous.
pub fn derive_key_parts(context: &str, parts: &[&[u8]]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new_derive_key(context);
    for p in parts {
        hasher.update(&(p.len() as u64).to_le_bytes());
        hasher.update(p);
    }
    *hasher.finalize().as_bytes()
}

/// BLAKE3 keyed MAC (PRF) returning 32 bytes.
pub fn keyed_mac_32(key: &[u8; 32], data: &[u8]) -> [u8; 32] {
    *blake3::keyed_hash(key, data).as_bytes()
}

/// Argon2id parameters stored alongside passphrase-wrapped key material.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub struct Argon2Config {
    pub memory_kib: u32,
    pub iterations: u32,
    pub parallelism: u32,
}

impl Default for Argon2Config {
    fn default() -> Self {
        Self {
            memory_kib: 65_536, // 64 MiB
            iterations: 3,
            parallelism: 1,
        }
    }
}

pub const MIN_ARGON2_MEMORY_KIB: u32 = 4_096;
pub const MAX_ARGON2_MEMORY_KIB: u32 = 1_048_576; // 1 GiB cap prevents OOM DoS
pub const MIN_ARGON2_ITERATIONS: u32 = 1;
pub const MAX_ARGON2_ITERATIONS: u32 = 32;
pub const MAX_ARGON2_PARALLELISM: u32 = 16;

impl Argon2Config {
    /// Fast parameters strictly for unit/simulation tests.
    pub fn fast_for_tests() -> Self {
        Self {
            memory_kib: 4_096,
            iterations: 1,
            parallelism: 1,
        }
    }

    pub fn validate(&self) -> Result<()> {
        if !(MIN_ARGON2_MEMORY_KIB..=MAX_ARGON2_MEMORY_KIB).contains(&self.memory_kib) {
            return Err(CryptoError::Kdf(format!(
                "argon2 memory_kib {} outside safe bounds",
                self.memory_kib
            )));
        }
        if !(MIN_ARGON2_ITERATIONS..=MAX_ARGON2_ITERATIONS).contains(&self.iterations) {
            return Err(CryptoError::Kdf(format!(
                "argon2 iterations {} outside safe bounds",
                self.iterations
            )));
        }
        if !(1..=MAX_ARGON2_PARALLELISM).contains(&self.parallelism) {
            return Err(CryptoError::Kdf(format!(
                "argon2 parallelism {} outside safe bounds",
                self.parallelism
            )));
        }
        Ok(())
    }

    pub fn derive(&self, passphrase: &[u8], salt: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
        self.validate()?;
        let params = Params::new(self.memory_kib, self.iterations, self.parallelism, Some(32))
            .map_err(|e| CryptoError::Kdf(e.to_string()))?;
        let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
        let mut out = Zeroizing::new([0u8; 32]);
        argon
            .hash_password_into(passphrase, salt, &mut *out)
            .map_err(|e| CryptoError::Kdf(e.to_string()))?;
        Ok(out)
    }
}

/// A secret blob sealed under a passphrase via Argon2id + XChaCha20-Poly1305.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PassphraseSealed {
    pub params: Argon2Config,
    pub salt: [u8; 16],
    pub ciphertext: Vec<u8>,
}

pub fn seal_with_passphrase(
    passphrase: &[u8],
    aad: &[u8],
    plaintext: &[u8],
    params: Argon2Config,
) -> Result<PassphraseSealed> {
    let mut salt = [0u8; 16];
    OsRng.fill_bytes(&mut salt);
    let key = params.derive(passphrase, &salt)?;
    let ciphertext = seal(&key, aad, plaintext)?;
    Ok(PassphraseSealed {
        params,
        salt,
        ciphertext,
    })
}

pub fn open_with_passphrase(
    passphrase: &[u8],
    aad: &[u8],
    sealed: &PassphraseSealed,
) -> Result<Zeroizing<Vec<u8>>> {
    let key = sealed.params.derive(passphrase, &sealed.salt)?;
    open(&key, aad, &sealed.ciphertext)
}

/// Compute Padmé padded length (Nikolic / PURB length-hiding padding) with floor.
/// Guarantees <= 12% overhead while leaking only O(log log L) bits of length.
pub fn padme_len(raw_len: usize) -> usize {
    let min_needed = raw_len.saturating_add(4); // 4-byte LE length prefix
    let n = min_needed.max(PADME_FLOOR);
    if n <= 2 {
        return n;
    }
    let e = (usize::BITS - 1 - n.leading_zeros()) as u32;
    let s = u32::BITS - e.leading_zeros();
    let z = e.saturating_sub(s);
    let mask = (1usize << z) - 1;
    (n + mask) & !mask
}

/// Pad plaintext using Padmé length-hiding scheme: `u32_le(len) || plaintext || 0x00...`.
pub fn padme_pad(plaintext: &[u8]) -> Result<Vec<u8>> {
    let len = u32::try_from(plaintext.len())
        .map_err(|_| CryptoError::InvalidEncoding("payload exceeds u32".into()))?;
    let target = padme_len(plaintext.len());
    let mut out = vec![0u8; target];
    out[..4].copy_from_slice(&len.to_le_bytes());
    out[4..4 + plaintext.len()].copy_from_slice(plaintext);
    Ok(out)
}

/// Unpad a Padmé-padded buffer, verifying canonical length and zero trailing bytes.
pub fn padme_unpad(padded: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    if padded.len() < 4 {
        return Err(CryptoError::InvalidPadding);
    }
    let len = u32::from_le_bytes([padded[0], padded[1], padded[2], padded[3]]) as usize;
    let expected = padme_len(len);
    if padded.len() != expected || 4 + len > padded.len() {
        return Err(CryptoError::InvalidPadding);
    }
    // Verify all trailing padding bytes are zero.
    if padded[4 + len..].iter().any(|&b| b != 0) {
        return Err(CryptoError::InvalidPadding);
    }
    Ok(Zeroizing::new(padded[4..4 + len].to_vec()))
}
