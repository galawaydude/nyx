use anyhow::{Result, bail};
use nyx_core::frame::SignedFrame;
use nyx_crypto::kdf::Argon2Config;
use nyx_crypto::keys::RecoveryRoot;
use nyx_store::device::DeviceStore;
use nyx_store::vault_store::VaultStore;
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

pub const MIN_PASSPHRASE_CHARS: usize = 8;

pub fn default_data_dir() -> PathBuf {
    if let Ok(dir) = std::env::var("NYX_DATA_DIR")
        && !dir.is_empty()
    {
        return PathBuf::from(dir);
    }
    if let Ok(xdg) = std::env::var("XDG_DATA_HOME")
        && !xdg.is_empty()
    {
        return PathBuf::from(xdg).join("nyx");
    }
    let home = std::env::var("HOME").unwrap_or_else(|_| ".".into());
    PathBuf::from(home).join(".local/share/nyx")
}

pub fn is_initialized(data_dir: &Path) -> Result<bool> {
    Ok(DeviceStore::new(data_dir)?.is_initialized())
}

pub struct Initialized {
    pub device_short_id: String,
    pub vault: Option<CreatedVault>,
}

pub struct CreatedVault {
    pub name: String,
    pub short_id: String,
    pub recovery_root: RecoveryRoot,
    pub mnemonic: Zeroizing<String>,
}

pub fn init_device(
    data_dir: &Path,
    device: &str,
    vault: Option<&str>,
    passphrase: &[u8],
    kdf: Argon2Config,
) -> Result<Initialized> {
    let ds = DeviceStore::new(data_dir)?;
    if ds.is_initialized() {
        bail!("nyx device is already initialized at {}", data_dir.display());
    }
    if passphrase.len() < MIN_PASSPHRASE_CHARS {
        bail!("passphrase must be at least {MIN_PASSPHRASE_CHARS} characters");
    }
    let (root, identity, mut state) = ds.init(device.to_string(), passphrase, kdf)?;
    let device_short_id = identity.sign_id().short_hex();
    let created = match vault {
        Some(name) => {
            let rec = RecoveryRoot::generate();
            let mnemonic = rec.to_mnemonic()?;
            let (create, vid, _) = SignedFrame::create_vault(&identity, &rec, name.to_string(), device.to_string())?;
            let vs = VaultStore::open(data_dir, vid)?;
            vs.append_member_frame(&create)?;
            state.default_vault = Some(vid);
            state.vault_names.insert(vid, name.to_string());
            let (_, _, _, generation, slot) = ds.unlock(passphrase)?;
            ds.save_state(generation, slot, &root, &state)?;
            Some(CreatedVault {
                name: name.to_string(),
                short_id: vid.short_hex(),
                recovery_root: rec,
                mnemonic,
            })
        }
        None => None,
    };
    Ok(Initialized {
        device_short_id,
        vault: created,
    })
}
