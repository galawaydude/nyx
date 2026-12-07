//! Clean-room cryptographic primitives for Nyx:
//! - Hybrid post-quantum KEM (ML-KEM-768 + X25519)
//! - Ed25519 signatures & BLAKE3 domain-separated KDFs
//! - XChaCha20-Poly1305 AEAD with Padmé length-hiding padding
//! - Argon2id passphrase sealing
//! - 24-word BIP-39 recovery root + GF(256) Shamir M-of-N threshold secret sharing
//! - Ristretto255 SPAKE2 PAKE for 5-word device pairing
//! - Page-locked, zeroize-on-drop secret buffers

pub mod aead;
pub mod kdf;
pub mod kem;
pub mod keys;
pub mod mem;
pub mod shamir;
pub mod spake2;

use thiserror::Error;

#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("authentication failed or ciphertext corrupted")]
    AuthFailed,
    #[error("invalid key or encoding: {0}")]
    InvalidEncoding(String),
    #[error("invalid padding")]
    InvalidPadding,
    #[error("kdf error: {0}")]
    Kdf(String),
    #[error("kem error: {0}")]
    Kem(String),
    #[error("shamir recovery error: {0}")]
    Shamir(String),
    #[error("spake2 pairing error: {0}")]
    Spake2(String),
    #[error("signature verification failed")]
    InvalidSignature,
}

pub type Result<T> = std::result::Result<T, CryptoError>;
