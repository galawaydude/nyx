#![forbid(unsafe_code)]

//! Core Nyx vault engine:
//! - Canonical signed `NYX1` frames
//! - Causal RBAC membership DAG with equivocation proofs & hybrid PQ clean-tip epochs
//! - Clockless CRDT item folding with version history, tags OR-Set, and secret lifecycle
//! - RFC 6238 TOTP, password generator, `nyx://` URI resolver, and offline password health auditor

pub mod fold;
pub mod frame;
#[cfg(test)]
mod fuzz_tests;
pub mod health;
pub mod item;
pub mod membership;
pub mod origin;
pub mod totp;

use thiserror::Error;

#[derive(Debug, Error)]
pub enum CoreError {
    #[error("crypto error: {0}")]
    Crypto(#[from] nyx_crypto::CryptoError),
    #[error("codec error: {0}")]
    Codec(String),
    #[error("invalid frame: {0}")]
    InvalidFrame(String),
    #[error("unauthorized action: {0}")]
    Unauthorized(String),
    #[error("epoch {0} key unavailable")]
    MissingEpochKey(u64),
    #[error("vault write parked: {0}")]
    Parked(String),
    #[error("item error: {0}")]
    Item(String),
    #[error("invalid reference: {0}")]
    InvalidRef(String),
    #[error("totp error: {0}")]
    Totp(String),
}

pub type Result<T> = std::result::Result<T, CoreError>;
