#![forbid(unsafe_code)]

//! Synchronization engine (`nyx-sync`):
//! - Membership-before-data peer sync with transport membership gating & geometric prefix commits
//! - 5-word Ristretto255 SPAKE2 device pairing with burn-on-failure & in-memory welcome verification
//! - Blind remote object-store planner with rollback/withholding detection
//! - Deterministic multi-device fault-injection simulator

pub mod pairing;
pub mod protocol;
pub mod remote;
pub mod sim;

use thiserror::Error;

#[derive(Debug, Error)]
pub enum SyncError {
    #[error("crypto error: {0}")]
    Crypto(#[from] nyx_crypto::CryptoError),
    #[error("core error: {0}")]
    Core(#[from] nyx_core::CoreError),
    #[error("store error: {0}")]
    Store(#[from] nyx_store::StoreError),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("codec error: {0}")]
    Codec(String),
    #[error("peer rejected: {0}")]
    Rejected(String),
    #[error("pairing code expired or burned")]
    PairingBurned,
    #[error("remote rollback or frame withholding detected: missing {0}")]
    RemoteRollbackDetected(String),
}

pub type Result<T> = std::result::Result<T, SyncError>;
