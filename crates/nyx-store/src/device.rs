#![forbid(unsafe_code)]

//! Local device state: Argon2id-wrapped 256-bit device root, generation-bound AEAD AAD,
//! newest-to-oldest crash fallback, directory fsync, and per-remote rollback anchors.

use crate::lock::FileLock;
use crate::{Result, StoreError, ensure_private_dir, fsync_dir, restrict_file_mode};
use nyx_core::frame::{FrameHash, VaultId};
use nyx_crypto::aead::{open, seal};
use nyx_crypto::kdf::{
    Argon2Config, PassphraseSealed, derive_key_parts, open_with_passphrase, seal_with_passphrase,
};
use nyx_crypto::keys::{DeviceIdentity, KeyId};
use nyx_crypto::mem::LockedSecret;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};

const ROOT_AAD: &[u8] = b"nyx/v2/device-root-wrap";

/// Verify a candidate unlock passphrase against a sealed passphrase slot and expected device root
/// in constant time without mutating disk state.
pub fn verify_passphrase_slot(
    slot: &PassphraseSealed,
    expected_root: &[u8; 32],
    passphrase: &[u8],
) -> bool {
    let Ok(unsealed) = open_with_passphrase(passphrase, ROOT_AAD, slot) else {
        return false;
    };
    unsealed.len() == 32 && nyx_crypto::mem::ct_eq(&unsealed, expected_root)
}

fn state_aad(generation: u64) -> Vec<u8> {
    let mut a = b"nyx/v2/device-state:".to_vec();
    a.extend_from_slice(&generation.to_le_bytes());
    a
}

/// Reserved hardware/platform unlock slot formats (Step 4; ignored during Step 3 unlock).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum UnlockSlot {
    Fido2HmacSecret {
        cred_id: Vec<u8>,
        salt: [u8; 32],
        wrapped_root: Vec<u8>,
    },
    Tpm2 {
        public: Vec<u8>,
        private: Vec<u8>,
        wrapped_root: Vec<u8>,
    },
}

/// Outer cleartext envelope holding unlock slots and sealed device payload.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SealedDeviceFile {
    pub version: u8,
    pub generation: u64,
    pub passphrase_slot: PassphraseSealed,
    #[serde(default)]
    pub extra_slots: Vec<UnlockSlot>,
    pub sealed_payload: Vec<u8>,
}

/// Per-remote, per-vault rollback & withholding anchor (H9).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RemoteAnchor {
    pub member_hashes: Vec<FrameHash>,
    pub data_hashes: Vec<FrameHash>,
    pub device_max_seq: BTreeMap<KeyId, u64>,
}

/// How a peer network address was learned.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum AddrSource {
    Manual,
    Pairing,
    Lan,
}

/// Network endpoint for a peer device.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerAddr {
    pub host: String,
    pub port: u16,
    pub source: AddrSource,
    pub last_ok_day: Option<u32>,
}

/// Stored metadata and bounded address book for a known peer device.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerEntry {
    pub sign_key: KeyId,
    pub device_name: String,
    pub addrs: Vec<PeerAddr>,
}

impl PeerEntry {
    pub const MAX_ADDRS: usize = 8;

    /// Insert or refresh a peer address, keeping at most 8 addresses.
    pub fn upsert_addr(&mut self, addr: PeerAddr) {
        if let Some(idx) = self
            .addrs
            .iter()
            .position(|a| a.host == addr.host && a.port == addr.port)
        {
            let mut existing = self.addrs.remove(idx);
            // Prefer Manual < Pairing < Lan when upgrading source; preserve higher priority
            // when only refreshing last_ok_day.
            existing.source = existing.source.min(addr.source);
            existing.last_ok_day = match (existing.last_ok_day, addr.last_ok_day) {
                (Some(a), Some(b)) => Some(a.max(b)),
                (None, Some(b)) => Some(b),
                (a, None) => a,
            };
            self.addrs.insert(0, existing);
            return;
        }

        self.addrs.insert(0, addr);
        while self.addrs.len() > Self::MAX_ADDRS {
            if let Some((evict_idx, _)) = self.addrs.iter().enumerate().max_by_key(|(i, a)| {
                (a.source, std::cmp::Reverse(a.last_ok_day), *i)
            }) {
                self.addrs.remove(evict_idx);
            } else {
                break;
            }
        }
    }
}

/// Authenticated remote blind-object-store configuration.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteConfig {
    pub url: String,
    pub token: String,
    /// Explicitly allow private RFC 1918 / CGNAT / IPv6 ULA targets (e.g. a LAN NAS).
    #[serde(default)]
    pub allow_private: bool,
    /// Optional SPKI SHA-256 certificate pin (32 bytes) for self-signed / pinned HTTPS remotes.
    #[serde(default)]
    pub tls_pin_sha256: Option<[u8; 32]>,
    #[serde(default)]
    pub s3: Option<S3Settings>,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct S3Settings {
    pub bucket: String,
    pub region: String,
    #[serde(default)]
    pub prefix: String,
    #[serde(default)]
    pub virtual_hosted: bool,
    pub access_key_id: String,
    #[serde(default)]
    pub session_token: Option<String>,
}

impl Drop for RemoteConfig {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.token.zeroize();
        if let Some(t) = self.s3.as_mut().and_then(|s| s.session_token.as_mut()) {
            t.zeroize();
        }
    }
}

impl std::fmt::Debug for S3Settings {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("S3Settings")
            .field("bucket", &self.bucket)
            .field("region", &self.region)
            .field("prefix", &self.prefix)
            .field("virtual_hosted", &self.virtual_hosted)
            .field("access_key_id", &self.access_key_id)
            .field("session_token", &self.session_token.as_ref().map(|_| "[REDACTED]"))
            .finish()
    }
}

impl std::fmt::Debug for RemoteConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RemoteConfig")
            .field("url", &self.url)
            .field("token", &"[REDACTED]")
            .field("allow_private", &self.allow_private)
            .field("tls_pin_sha256", &self.tls_pin_sha256.map(hex::encode))
            .field("s3", &self.s3)
            .finish()
    }
}

/// Background auto-sync scheduler configuration persisted in device state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AutoSyncConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_auto_sync_interval")]
    pub interval_secs: u32,
    #[serde(default = "default_true")]
    pub peers: bool,
    #[serde(default)]
    pub remotes: Vec<String>,
}

fn default_auto_sync_interval() -> u32 {
    300
}

fn default_true() -> bool {
    true
}

impl Default for AutoSyncConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            interval_secs: 300,
            peers: true,
            remotes: Vec::new(),
        }
    }
}

/// Sensitive device state encrypted under the 256-bit `device_root`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceStatePayload {
    pub device_name: String,
    pub device_seed: [u8; 32],
    pub default_vault: Option<VaultId>,
    pub vault_names: BTreeMap<VaultId, String>,
    /// Keyed by `(remote_id, vault_id)` so multiple remotes never trigger false rollback alarms (H9).
    pub remote_anchors: BTreeMap<(String, VaultId), RemoteAnchor>,
    /// Per-vault device-local pinned recovery rotations (`vault_id -> (old_recovery_key -> accepted_rot_hash)`, N4b).
    #[serde(default)]
    pub pinned_recovery_rotations: BTreeMap<VaultId, BTreeMap<KeyId, FrameHash>>,
    pub auto_approve_vaults: Vec<String>,
    pub unlock_timeout_secs: u64,
    #[serde(default)]
    pub peers: BTreeMap<KeyId, PeerEntry>,
    #[serde(default)]
    pub remotes: BTreeMap<String, RemoteConfig>,
    #[serde(default)]
    pub listen_addrs: Vec<String>,
    #[serde(default)]
    pub auto_sync: AutoSyncConfig,
    /// Require user approval for MCP `ResolveRefs` requests (default: true).
    #[serde(default = "default_true")]
    pub approve_mcp: bool,
    /// Allow tainted callers to request interactive approval for `ResolveRefs` (default: false).
    #[serde(default)]
    pub approve_tainted: bool,
    #[serde(default)]
    pub approval_prompt: bool,
    #[serde(default)]
    pub never_save_origins: BTreeSet<String>,
}

pub struct DeviceStore {
    root_dir: PathBuf,
    device_dir: PathBuf,
}

/// Result of unlocking `DeviceStore`, including whether a corrupt newer state generation was
/// skipped during fallback.
pub struct UnlockOutcome {
    pub device_root: LockedSecret<32>,
    pub identity: DeviceIdentity,
    pub state: DeviceStatePayload,
    pub generation: u64,
    pub passphrase_slot: PassphraseSealed,
    /// `true` when an on-disk `state-<g>.sealed` with `g > generation` existed but failed
    /// validation/decryption, forcing fallback to an older committed generation.
    pub fell_back_past_newer_state: bool,
}

impl DeviceStore {
    pub fn new(root_dir: impl Into<PathBuf>) -> Result<Self> {
        let root_dir = root_dir.into();
        let device_dir = root_dir.join("device");
        ensure_private_dir(&root_dir)?;
        ensure_private_dir(&device_dir)?;
        Ok(Self {
            root_dir,
            device_dir,
        })
    }

    pub fn root_dir(&self) -> &Path {
        &self.root_dir
    }

    pub fn device_dir(&self) -> &Path {
        &self.device_dir
    }

    fn lock(&self) -> Result<FileLock> {
        FileLock::acquire_exclusive(&self.device_dir.join("LOCK"))
    }

    fn read_lock(&self) -> Result<FileLock> {
        FileLock::acquire_shared(&self.device_dir.join("LOCK"))
    }

    pub fn is_initialized(&self) -> bool {
        self.list_state_files().ok().is_some_and(|v| !v.is_empty())
    }

    pub fn init(
        &self,
        device_name: String,
        passphrase: &[u8],
        argon2: Argon2Config,
    ) -> Result<(LockedSecret<32>, DeviceIdentity, DeviceStatePayload)> {
        let _guard = self.lock()?;
        if !self.list_state_files()?.is_empty() {
            return Err(StoreError::Codec("device store already initialized".into()));
        }
        let device_root = LockedSecret::<32>::random();
        let identity = DeviceIdentity::generate();
        let payload = DeviceStatePayload {
            device_name,
            device_seed: *identity.seed_bytes(),
            default_vault: None,
            vault_names: BTreeMap::new(),
            remote_anchors: BTreeMap::new(),
            pinned_recovery_rotations: BTreeMap::new(),
            auto_approve_vaults: Vec::new(),
            unlock_timeout_secs: 900,
            peers: BTreeMap::new(),
            remotes: BTreeMap::new(),
            listen_addrs: Vec::new(),
            auto_sync: AutoSyncConfig::default(),
            approve_mcp: true,
            approve_tainted: false,
            approval_prompt: false,
            never_save_origins: BTreeSet::new(),
        };
        let passphrase_slot =
            seal_with_passphrase(passphrase, ROOT_AAD, device_root.as_bytes(), argon2)?;
        self.write_new_generation(1, passphrase_slot, &device_root, &payload)?;
        Ok((device_root, identity, payload))
    }

    /// Unlock the device trying `state-<gen>.sealed` newest-to-oldest so a torn newest write
    /// falls back cleanly to the last intact committed generation.
    pub fn unlock(
        &self,
        passphrase: &[u8],
    ) -> Result<(LockedSecret<32>, DeviceIdentity, DeviceStatePayload, u64, PassphraseSealed)> {
        let out = self.unlock_checked(passphrase)?;
        Ok((
            out.device_root,
            out.identity,
            out.state,
            out.generation,
            out.passphrase_slot,
        ))
    }

    /// Unlock the device and report whether unlock fell back past a corrupt newer state generation.
    pub fn unlock_checked(&self, passphrase: &[u8]) -> Result<UnlockOutcome> {
        let _guard = self.read_lock()?;
        let mut files = self.list_state_files()?;
        if files.is_empty() {
            return Err(StoreError::NotInitialized);
        }
        files.reverse();
        let max_on_disk_gen = files.first().map(|(g, _)| *g).unwrap_or(0);
        let mut last_err: Option<StoreError> = None;

        for (expected_gen, path) in files {
            let raw = match std::fs::read(&path) {
                Ok(b) => b,
                Err(e) => {
                    last_err = Some(e.into());
                    continue;
                }
            };
            let file: SealedDeviceFile = match ciborium::from_reader(raw.as_slice()) {
                Ok(f) => f,
                Err(e) => {
                    last_err = Some(StoreError::Codec(e.to_string()));
                    continue;
                }
            };
            if file.generation != expected_gen {
                last_err = Some(StoreError::Codec("state generation mismatch".into()));
                continue;
            }
            let root_vec = match open_with_passphrase(passphrase, ROOT_AAD, &file.passphrase_slot) {
                Ok(v) => v,
                Err(e) => {
                    // Wrong passphrase on an intact file fails immediately rather than falling back.
                    return Err(e.into());
                }
            };
            let root_arr: [u8; 32] = root_vec
                .as_slice()
                .try_into()
                .map_err(|_| StoreError::Codec("invalid device root length".into()))?;
            let device_root = LockedSecret::new(root_arr);
            let state_key = derive_key_parts("nyx/v2/device-state-key", &[device_root.as_bytes()]);
            let aad = state_aad(file.generation);
            match open(&state_key, &aad, &file.sealed_payload) {
                Ok(pt) => {
                    let payload: DeviceStatePayload = ciborium::from_reader(pt.as_slice())
                        .map_err(|e| StoreError::Codec(e.to_string()))?;
                    let identity = DeviceIdentity::from_seed(payload.device_seed);
                    return Ok(UnlockOutcome {
                        device_root,
                        identity,
                        state: payload,
                        generation: expected_gen,
                        passphrase_slot: file.passphrase_slot,
                        fell_back_past_newer_state: expected_gen < max_on_disk_gen,
                    });
                }
                Err(e) => {
                    last_err = Some(e.into());
                    continue;
                }
            }
        }

        Err(last_err.unwrap_or(StoreError::NotInitialized))
    }

    pub fn save_state(
        &self,
        prev_gen: u64,
        passphrase_slot: PassphraseSealed,
        device_root: &LockedSecret<32>,
        payload: &DeviceStatePayload,
    ) -> Result<u64> {
        let _guard = self.lock()?;
        // Verify no newer committed valid generation exists (CAS check prevents lost updates!).
        let existing = self.list_state_files()?;
        for (g, p) in &existing {
            if *g > prev_gen
                && let Ok(raw) = std::fs::read(p)
                    && let Ok(file) = ciborium::from_reader::<SealedDeviceFile, _>(raw.as_slice())
                        && file.generation == *g {
                            let state_key =
                                derive_key_parts("nyx/v2/device-state-key", &[device_root.as_bytes()]);
                            if open(&state_key, &state_aad(file.generation), &file.sealed_payload)
                                .is_ok()
                            {
                                return Err(StoreError::Codec(format!(
                                    "stale state generation {prev_gen} (on-disk generation {g} is newer)"
                                )));
                            }
                        }
        }
        let next_gen = prev_gen
            .checked_add(1)
            .ok_or_else(|| StoreError::Codec("state generation overflow".into()))?;
        self.write_new_generation(next_gen, passphrase_slot, device_root, payload)?;
        for (g, p) in self.list_state_files()? {
            if g != next_gen {
                drop(std::fs::remove_file(p));
            }
        }
        fsync_dir(&self.device_dir)?;
        Ok(next_gen)
    }

    fn write_new_generation(
        &self,
        generation: u64,
        passphrase_slot: PassphraseSealed,
        device_root: &LockedSecret<32>,
        payload: &DeviceStatePayload,
    ) -> Result<()> {
        let mut pt = zeroize::Zeroizing::new(Vec::new());
        ciborium::into_writer(payload, &mut *pt).map_err(|e| StoreError::Codec(e.to_string()))?;
        let state_key = derive_key_parts("nyx/v2/device-state-key", &[device_root.as_bytes()]);
        let aad = state_aad(generation);
        let sealed_payload = seal(&state_key, &aad, &pt)?;

        let file = SealedDeviceFile {
            version: 2,
            generation,
            passphrase_slot,
            extra_slots: Vec::new(),
            sealed_payload,
        };
        let mut encoded = Vec::new();
        ciborium::into_writer(&file, &mut encoded)
            .map_err(|e| StoreError::Codec(e.to_string()))?;

        let path = self.device_dir.join(format!("state-{generation}.sealed"));
        let tmp = self.device_dir.join(format!("state-{generation}.sealed.tmp"));
        drop(std::fs::remove_file(&tmp));
        let mut opts = OpenOptions::new();
        opts.create_new(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts.open(&tmp)?;
        f.write_all(&encoded)?;
        f.sync_all()?;
        drop(f);
        restrict_file_mode(&tmp)?;
        std::fs::rename(&tmp, &path)?;
        fsync_dir(&self.device_dir)?;
        Ok(())
    }

    fn list_state_files(&self) -> Result<Vec<(u64, PathBuf)>> {
        let mut out = Vec::new();
        for entry in std::fs::read_dir(&self.device_dir)? {
            let entry = entry?;
            let name = entry.file_name();
            let s = name.to_string_lossy();
            if let Some(rest) = s
                .strip_prefix("state-")
                .and_then(|r| r.strip_suffix(".sealed"))
                && let Ok(generation) = rest.parse::<u64>() {
                    out.push((generation, entry.path()));
                }
        }
        out.sort_by_key(|(g, _)| *g);
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backwards_compatible_cbor_deserializes_new_fields_as_empty() {
        #[derive(Serialize)]
        struct LegacyPayload {
            device_name: String,
            device_seed: [u8; 32],
            default_vault: Option<VaultId>,
            vault_names: BTreeMap<VaultId, String>,
            remote_anchors: BTreeMap<(String, VaultId), RemoteAnchor>,
            pinned_recovery_rotations: BTreeMap<VaultId, BTreeMap<KeyId, FrameHash>>,
            auto_approve_vaults: Vec<String>,
            unlock_timeout_secs: u64,
        }

        let legacy = LegacyPayload {
            device_name: "laptop".into(),
            device_seed: [7u8; 32],
            default_vault: None,
            vault_names: BTreeMap::new(),
            remote_anchors: BTreeMap::new(),
            pinned_recovery_rotations: BTreeMap::new(),
            auto_approve_vaults: vec!["main".into()],
            unlock_timeout_secs: 900,
        };
        let mut buf = Vec::new();
        ciborium::into_writer(&legacy, &mut buf).unwrap();

        let decoded: DeviceStatePayload = ciborium::from_reader(buf.as_slice()).unwrap();
        assert_eq!(decoded.device_name, "laptop");
        assert_eq!(decoded.device_seed, [7u8; 32]);
        assert!(decoded.peers.is_empty());
        assert!(decoded.remotes.is_empty());
        assert!(decoded.listen_addrs.is_empty());
    }

    #[test]
    fn remote_config_debug_redacts_token_and_peer_entry_caps_at_8() {
        let rc = RemoteConfig {
            url: "https://vault.example".into(),
            token: "super-secret-bearer-token".into(),
            allow_private: false,
            tls_pin_sha256: None,
            s3: Some(S3Settings {
                bucket: "b".into(),
                region: "auto".into(),
                prefix: String::new(),
                virtual_hosted: false,
                access_key_id: "AKIA".into(),
                session_token: Some("sts-token-value".into()),
            }),
        };
        let dbg = format!("{rc:?}");
        assert!(!dbg.contains("sts-token-value"));
        assert!(dbg.contains("https://vault.example"));
        assert!(dbg.contains("[REDACTED]"));
        assert!(!dbg.contains("super-secret-bearer-token"));

        let mut peer = PeerEntry {
            sign_key: KeyId([1u8; 32]),
            device_name: "peer-1".into(),
            addrs: Vec::new(),
        };
        for i in 0..10u16 {
            peer.upsert_addr(PeerAddr {
                host: format!("10.0.0.{i}"),
                port: 4000 + i,
                source: if i == 0 {
                    AddrSource::Manual
                } else {
                    AddrSource::Lan
                },
                last_ok_day: Some(100 + u32::from(i)),
            });
        }
        assert_eq!(peer.addrs.len(), 8);
        assert!(peer.addrs.iter().any(|a| a.host == "10.0.0.0" && a.source == AddrSource::Manual));

        // Upserting existing address with Lan preserves Manual and moves to front.
        peer.upsert_addr(PeerAddr {
            host: "10.0.0.0".into(),
            port: 4000,
            source: AddrSource::Lan,
            last_ok_day: Some(200),
        });
        assert_eq!(peer.addrs.len(), 8);
        assert_eq!(peer.addrs[0].host, "10.0.0.0");
        assert_eq!(peer.addrs[0].source, AddrSource::Manual);
        assert_eq!(peer.addrs[0].last_ok_day, Some(200));
    }
}
