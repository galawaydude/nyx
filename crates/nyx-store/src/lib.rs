#![forbid(unsafe_code)]

//! Crash-safe append-only storage engine (`nyx-store`):
//! - Create-only / append-only / delete-only log & pack files (no in-place overwrites)
//! - CRC32-framed records with fsync commit boundary and torn-tail truncation
//! - Immutable checkpoint packs with lockless readers and write-before-delete compaction
//! - Argon2id-wrapped device root, sealed device metadata, and encrypted activity audit log

pub mod activity;
pub mod device;
pub mod log;
pub mod vault_store;

use thiserror::Error;

#[derive(Debug, Error)]
pub enum StoreError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("corrupt log at byte offset {offset}: {reason}")]
    CorruptLog { offset: u64, reason: String },
    #[error("corrupt pack: {0}")]
    CorruptPack(String),
    #[error("crypto error: {0}")]
    Crypto(#[from] nyx_crypto::CryptoError),
    #[error("core error: {0}")]
    Core(#[from] nyx_core::CoreError),
    #[error("codec error: {0}")]
    Codec(String),
    #[error("device not initialized")]
    NotInitialized,
    #[error("vault not found: {0}")]
    VaultNotFound(String),
}

pub type Result<T> = std::result::Result<T, StoreError>;

/// Ensure directory exists with `0700` permissions on Unix.
pub fn ensure_private_dir(path: &std::path::Path) -> Result<()> {
    std::fs::create_dir_all(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

/// Set file permissions to `0600` on Unix.
pub fn restrict_file_mode(path: &std::path::Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}
