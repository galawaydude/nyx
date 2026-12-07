//! Zero-trust secret broker (`nyx-broker`):
//! - Process hardening (`RLIMIT_CORE = 0`, `PR_SET_DUMPABLE = 0`) & `(pid, start_time)` ancestry tainting
//! - Canonical path, GraphQL, and JSON-RPC semantic policy engine
//! - Loopback HTTP & Ephemeral Loopback TLS reverse proxy with Bearer/Header/AWS SigV4 re-signing
//! - Reflected secret redaction (raw, URL-encoded, Base64) & per-request audit trail
//! - Ephemeral OpenSSH Ed25519 agent broker over Unix socket

pub mod http_broker;
pub mod policy;
pub mod proc_guard;
pub mod ssh_agent;

use thiserror::Error;

#[derive(Debug, Error)]
pub enum BrokerError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("policy denied: {0}")]
    PolicyDenied(String),
    #[error("invalid route configuration: {0}")]
    InvalidConfig(String),
    #[error("TLS error: {0}")]
    Tls(String),
    #[error("HTTP error: {0}")]
    Http(String),
    #[error("SSH agent error: {0}")]
    Ssh(String),
}

pub type Result<T> = std::result::Result<T, BrokerError>;
