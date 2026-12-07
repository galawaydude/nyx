#![forbid(unsafe_code)]

//! Local device state: Argon2id-wrapped 256-bit device root, alternating create-only
//! `state-<gen>.sealed` files (never overwritten in place), and per-vault rollback anchors.

use crate::{Result, StoreError, ensure_private_dir, restrict_file_mode};
use nyx_core::frame::{FrameHash, VaultId};
use nyx_crypto::aead::{open, seal};
use nyx_crypto::kdf::{Argon2Config, PassphraseSealed, derive_key_parts, open_with_passphrase, seal_with_passphrase};
use nyx_crypto::keys::DeviceIdentity;
use nyx_crypto::mem::LockedSecret;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};

const STATE_AAD: &[u8] = b"nyx/v1/device-state";
const ROOT_AAD: &[u8] = b"nyx/v1/device-root-wrap";

/// Outer cleartext envelope holding unlock slots and sealed device payload.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SealedDeviceFile {
    pub version: u8,
    pub generation: u64,
    pub passphrase_slot: PassphraseSealed,
    pub sealed_payload: Vec<u8>,
}

/// Sensitive device state encrypted under the 256-bit `device_root`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceStatePayload {
    pub device_name: String,
    pub device_seed: [u8; 32],
    pub default_vault: Option<VaultId>,
    pub vault_names: BTreeMap<VaultId, String>,
    /// Per-vault highest known epoch / head anchor to detect remote rollback attacks.
    pub rollback_anchors: BTreeMap<VaultId, (u64, Vec<FrameHash>)>,
    /// Vault names approved for silent brokering (AI agents still never see raw values).
    pub auto_approve_vaults: Vec<String>,
    pub unlock_timeout_secs: u64,
}

pub struct DeviceStore {
    root_dir: PathBuf,
    device_dir: PathBuf,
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

    pub fn is_initialized(&self) -> bool {
        self.latest_state_file().ok().flatten().is_some()
    }

    /// Initialize a brand-new device with a random 256-bit device root wrapped under `passphrase`.
    pub fn init(
        &self,
        device_name: String,
        passphrase: &[u8],
        argon2: Argon2Config,
    ) -> Result<(LockedSecret<32>, DeviceIdentity, DeviceStatePayload)> {
        let device_root = LockedSecret::<32>::random();
        let identity = DeviceIdentity::generate();
        let payload = DeviceStatePayload {
            device_name,
            device_seed: *identity.seed_bytes(),
            default_vault: None,
            vault_names: BTreeMap::new(),
            rollback_anchors: BTreeMap::new(),
            auto_approve_vaults: Vec::new(),
            unlock_timeout_secs: 900,
        };
        let passphrase_slot = seal_with_passphrase(passphrase, ROOT_AAD, device_root.as_bytes(), argon2)?;
        self.write_new_generation(1, passphrase_slot, &device_root, &payload)?;
        Ok((device_root, identity, payload))
    }

    /// Unlock the device using its master passphrase, returning the page-locked device root and decrypted state.
    pub fn unlock(
        &self,
        passphrase: &[u8],
    ) -> Result<(LockedSecret<32>, DeviceIdentity, DeviceStatePayload, u64, PassphraseSealed)> {
        let Some((generation, path)) = self.latest_state_file()? else {
            return Err(StoreError::NotInitialized);
        };
        let raw = std::fs::read(&path)?;
        let file: SealedDeviceFile =
            ciborium::from_reader(raw.as_slice()).map_err(|e| StoreError::Codec(e.to_string()))?;
        let root_vec = open_with_passphrase(passphrase, ROOT_AAD, &file.passphrase_slot)?;
        let root_arr: [u8; 32] = root_vec
            .as_slice()
            .try_into()
            .map_err(|_| StoreError::Codec("invalid device root length".into()))?;
        let device_root = LockedSecret::new(root_arr);
        let state_key = derive_key_parts("nyx/v1/device-state-key", &[device_root.as_bytes()]);
        let pt = open(&state_key, STATE_AAD, &file.sealed_payload)?;
        let payload: DeviceStatePayload =
            ciborium::from_reader(pt.as_slice()).map_err(|e| StoreError::Codec(e.to_string()))?;
        let identity = DeviceIdentity::from_seed(payload.device_seed);
        Ok((device_root, identity, payload, generation, file.passphrase_slot))
    }

    /// Persist updated device state into a brand-new `state-<gen+1>.sealed` file before removing old generations.
    pub fn save_state(
        &self,
        prev_gen: u64,
        passphrase_slot: PassphraseSealed,
        device_root: &LockedSecret<32>,
        payload: &DeviceStatePayload,
    ) -> Result<u64> {
        let next_gen = prev_gen + 1;
        self.write_new_generation(next_gen, passphrase_slot, device_root, payload)?;
        // Clean up older generations strictly after new generation is fsynced.
        for (g, p) in self.list_state_files()? {
            if g < next_gen {
                let _ = std::fs::remove_file(p);
            }
        }
        Ok(next_gen)
    }

    fn write_new_generation(
        &self,
        generation: u64,
        passphrase_slot: PassphraseSealed,
        device_root: &LockedSecret<32>,
        payload: &DeviceStatePayload,
    ) -> Result<()> {
        let mut pt = Vec::new();
        ciborium::into_writer(payload, &mut pt).map_err(|e| StoreError::Codec(e.to_string()))?;
        let state_key = derive_key_parts("nyx/v1/device-state-key", &[device_root.as_bytes()]);
        let sealed_payload = seal(&state_key, STATE_AAD, &pt)?;

        let file = SealedDeviceFile {
            version: 1,
            generation,
            passphrase_slot,
            sealed_payload,
        };
        let mut encoded = Vec::new();
        ciborium::into_writer(&file, &mut encoded).map_err(|e| StoreError::Codec(e.to_string()))?;

        let path = self.device_dir.join(format!("state-{generation}.sealed"));
        let mut f = OpenOptions::new().create_new(true).write(true).open(&path)?;
        f.write_all(&encoded)?;
        f.sync_all()?;
        restrict_file_mode(&path)?;
        Ok(())
    }

    fn list_state_files(&self) -> Result<Vec<(u64, PathBuf)>> {
        let mut out = Vec::new();
        for entry in std::fs::read_dir(&self.device_dir)? {
            let entry = entry?;
            let name = entry.file_name();
            let s = name.to_string_lossy();
            if let Some(rest) = s.strip_prefix("state-").and_then(|r| r.strip_suffix(".sealed")) {
                if let Ok(generation) = rest.parse::<u64>() {
                    out.push((generation, entry.path()));
                }
            }
        }
        out.sort_by_key(|(g, _)| *g);
        Ok(out)
    }

    fn latest_state_file(&self) -> Result<Option<(u64, PathBuf)>> {
        Ok(self.list_state_files()?.into_iter().last())
    }
}
