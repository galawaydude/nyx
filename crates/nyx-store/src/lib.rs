//! Crash-safe append-only storage engine (`nyx-store`):
//! - Per-vault exclusive `flock` for writers; lockless readers NEVER truncate
//! - Single-write CRC32-framed records with fsync + directory fsync
//! - Writer-only torn-tail recovery (handles zero-filled power-loss tails; mid-log fails closed)
//! - Immutable checkpoint packs with fail-closed verification
//! - Generation-bound AEAD device state with newest-to-oldest fallback & hash-chained activity log

pub mod activity;
pub mod device;
pub mod lock;
pub mod log;
pub mod vault_store;

use std::path::Path;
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

pub fn ensure_private_dir(path: &Path) -> Result<()> {
    std::fs::create_dir_all(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

pub fn restrict_file_mode(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

/// Fsync a directory so file creations and unlinks are durable across power loss.
pub fn fsync_dir(dir: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        if let Ok(f) = std::fs::File::open(dir) {
            let _ = f.sync_all();
        }
    }
    #[cfg(not(unix))]
    {
        let _ = dir;
    }
    Ok(())
}
