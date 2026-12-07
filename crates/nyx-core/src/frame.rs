#![forbid(unsafe_code)]

//! Canonical signed `NYX1` frames, hybrid PQ epoch bundles, and causal vector clocks.

use crate::item::DataOp;
use crate::{CoreError, Result};
use nyx_crypto::aead::{open, open_padded, seal, seal_padded};
use nyx_crypto::kdf::{derive_key_parts, hash_32};
use nyx_crypto::kem::{HybridKemPublic, HybridWrapped, hybrid_seal};
use nyx_crypto::keys::{DeviceIdentity, KeyId, MemberPublicBundle, RecoveryRoot};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use zeroize::Zeroizing;

pub const FRAME_MAGIC: [u8; 4] = *b"NYX1";
pub const FRAME_VERSION: u8 = 1;
const FRAME_SIGN_DOMAIN: &str = "nyx/v1/frame-signature";
const JOIN_CONSENT_DOMAIN: &str = "nyx/v1/join-consent";

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct VaultId(pub [u8; 16]);

impl VaultId {
    pub fn random() -> Self {
        let mut b = [0u8; 16];
        OsRng.fill_bytes(&mut b);
        Self(b)
    }

    pub fn to_hex(&self) -> String {
        hex::encode(self.0)
    }

    pub fn short_hex(&self) -> String {
        hex::encode(&self.0[..4])
    }

    pub fn from_hex(s: &str) -> Result<Self> {
        let bytes = hex::decode(s).map_err(|e| CoreError::Codec(e.to_string()))?;
        let arr: [u8; 16] = bytes
            .try_into()
            .map_err(|_| CoreError::Codec("vault id must be 16 bytes".into()))?;
        Ok(Self(arr))
    }
}

impl std::fmt::Display for VaultId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.to_hex())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct FrameHash(pub [u8; 32]);

impl FrameHash {
    pub fn to_hex(&self) -> String {
        hex::encode(self.0)
    }

    pub fn short_hex(&self) -> String {
        hex::encode(&self.0[..6])
    }
}

/// Role-based access control for shared and agent-scoped vaults.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum MemberRole {
    /// Full control: add/remove members, rotate epochs, read/write items.
    Owner,
    /// Read and write items, cannot modify membership.
    Editor,
    /// Read-only access to items and secrets.
    Reader,
    /// Broker-only access (CI / AI agents): can resolve scoped broker routes, cannot author vault mutations.
    BrokerOnly,
}

impl MemberRole {
    pub fn can_manage_members(self) -> bool {
        matches!(self, Self::Owner)
    }

    pub fn can_write_items(self) -> bool {
        matches!(self, Self::Owner | Self::Editor)
    }

    pub fn can_read_raw_secrets(self) -> bool {
        matches!(self, Self::Owner | Self::Editor | Self::Reader)
    }

    pub fn parse(s: &str) -> Result<Self> {
        match s.to_ascii_lowercase().as_str() {
            "owner" => Ok(Self::Owner),
            "editor" => Ok(Self::Editor),
            "reader" => Ok(Self::Reader),
            "broker" | "broker-only" | "brokeronly" => Ok(Self::BrokerOnly),
            other => Err(CoreError::InvalidFrame(format!("unknown role: {other}"))),
        }
    }
}

/// Causal vector clock mapping each author's `KeyId` to highest observed sequence number.
/// Replaces wall clocks completely so skewed/malicious peers cannot poison merges.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeltaClock(pub BTreeMap<KeyId, u64>);

impl DeltaClock {
    pub fn tick(&mut self, author: KeyId, seq: u64) {
        let entry = self.0.entry(author).or_insert(0);
        if seq > *entry {
            *entry = seq;
        }
    }

    pub fn merge(&mut self, other: &Self) {
        for (&k, &v) in &other.0 {
            self.tick(k, v);
        }
    }

    /// True if `self` strictly dominates `other` (happens-after).
    pub fn dominates(&self, other: &Self) -> bool {
        let mut strictly_greater = false;
        for (&k, &ov) in &other.0 {
            let sv = self.0.get(&k).copied().unwrap_or(0);
            if sv < ov {
                return false;
            }
            if sv > ov {
                strictly_greater = true;
            }
        }
        if !strictly_greater {
            for (&k, &sv) in &self.0 {
                let ov = other.0.get(&k).copied().unwrap_or(0);
                if sv > ov {
                    strictly_greater = true;
                    break;
                }
            }
        }
        strictly_greater
    }
}

/// Hybrid PQ epoch key distribution bundle with key commitment and encrypted predecessor back-link.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EpochBundle {
    pub epoch: u64,
    pub commit: [u8; 32],
    pub wraps: Vec<HybridWrapped>,
    /// Predecessor epoch key `K_{epoch-1}` sealed under `K_back(epoch)` so authorized/newly joined
    /// devices can decrypt historical frames without rewriting logs.
    pub back_link: Option<Vec<u8>>,
}

impl EpochBundle {
    pub fn compute_commit(vault_id: VaultId, epoch: u64, epoch_key: &[u8; 32]) -> [u8; 32] {
        derive_key_parts(
            "nyx/v1/epoch-commit",
            &[&vault_id.0, &epoch.to_le_bytes(), epoch_key],
        )
    }

    pub fn derive_data_key(vault_id: VaultId, epoch: u64, epoch_key: &[u8; 32]) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(derive_key_parts(
            "nyx/v1/epoch-data-key",
            &[&vault_id.0, &epoch.to_le_bytes(), epoch_key],
        ))
    }

    pub fn derive_backlink_key(vault_id: VaultId, epoch: u64, epoch_key: &[u8; 32]) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(derive_key_parts(
            "nyx/v1/epoch-backlink-key",
            &[&vault_id.0, &epoch.to_le_bytes(), epoch_key],
        ))
    }

    /// Mint a brand-new random 256-bit epoch key wrapped to all recipients via Hybrid ML-KEM-768 + X25519.
    pub fn mint(
        vault_id: VaultId,
        epoch: u64,
        recipients: &[&HybridKemPublic],
        prev_epoch: Option<(u64, &[u8; 32])>,
    ) -> Result<(Self, Zeroizing<[u8; 32]>)> {
        let mut key = Zeroizing::new([0u8; 32]);
        OsRng.fill_bytes(&mut *key);

        let commit = Self::compute_commit(vault_id, epoch, &key);
        let aad = wrap_aad(vault_id, epoch, &commit);

        let mut wraps = Vec::with_capacity(recipients.len());
        let mut seen = std::collections::BTreeSet::new();
        for pk in recipients {
            let fp = pk.fingerprint();
            if seen.insert(fp) {
                wraps.push(hybrid_seal(pk, &aad, &*key)?);
            }
        }

        let back_link = if let Some((prev_ep, prev_key)) = prev_epoch {
            let bk = Self::derive_backlink_key(vault_id, epoch, &key);
            let bl_aad = backlink_aad(vault_id, epoch, prev_ep);
            Some(seal(&bk, &bl_aad, prev_key)?)
        } else {
            None
        };

        Ok((
            Self {
                epoch,
                commit,
                wraps,
                back_link,
            },
            key,
        ))
    }

    pub fn unwrap_backlink(
        &self,
        vault_id: VaultId,
        current_key: &[u8; 32],
    ) -> Result<Option<(u64, Zeroizing<[u8; 32]>)>> {
        let Some(ref blob) = self.back_link else {
            return Ok(None);
        };
        if self.epoch == 0 {
            return Ok(None);
        }
        let prev_ep = self.epoch - 1;
        let bk = Self::derive_backlink_key(vault_id, self.epoch, current_key);
        let bl_aad = backlink_aad(vault_id, self.epoch, prev_ep);
        let pt = open(&bk, &bl_aad, blob)?;
        let arr: [u8; 32] = pt
            .as_slice()
            .try_into()
            .map_err(|_| CoreError::InvalidFrame("invalid backlink key size".into()))?;
        Ok(Some((prev_ep, Zeroizing::new(arr))))
    }
}

pub fn wrap_aad(vault_id: VaultId, epoch: u64, commit: &[u8; 32]) -> Vec<u8> {
    let mut aad = Vec::with_capacity(16 + 8 + 32 + 12);
    aad.extend_from_slice(b"nyx/v1/wrap:");
    aad.extend_from_slice(&vault_id.0);
    aad.extend_from_slice(&epoch.to_le_bytes());
    aad.extend_from_slice(commit);
    aad
}

fn backlink_aad(vault_id: VaultId, epoch: u64, prev_epoch: u64) -> Vec<u8> {
    let mut aad = Vec::with_capacity(16 + 16 + 16);
    aad.extend_from_slice(b"nyx/v1/backlink:");
    aad.extend_from_slice(&vault_id.0);
    aad.extend_from_slice(&epoch.to_le_bytes());
    aad.extend_from_slice(&prev_epoch.to_le_bytes());
    aad
}

fn data_aad(vault_id: VaultId, author: KeyId, seq: u64, epoch: u64) -> Vec<u8> {
    let mut aad = Vec::with_capacity(12 + 16 + 32 + 8 + 8);
    aad.extend_from_slice(b"nyx/v1/data:");
    aad.extend_from_slice(&vault_id.0);
    aad.extend_from_slice(&author.0);
    aad.extend_from_slice(&seq.to_le_bytes());
    aad.extend_from_slice(&epoch.to_le_bytes());
    aad
}

/// Signed membership log operations (`members.log`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum MemberOp {
    Create {
        vault_name: String,
        creator: MemberPublicBundle,
        creator_name: String,
        recovery: MemberPublicBundle,
        initial_epoch: EpochBundle,
    },
    Add {
        member: MemberPublicBundle,
        role: MemberRole,
        device_name: String,
        /// Joiner's signature over `(vault_id || member.sign_key || role)` proving consent.
        join_consent: Vec<u8>,
        /// Optional epoch rewrap delivering current epoch key to the newly added member.
        rewrap: Option<(u64, [u8; 32], HybridWrapped)>,
    },
    SetRole {
        target: KeyId,
        role: MemberRole,
    },
    /// Clean-tip revocation: removes `target` and rotates to a fresh epoch wrapped only to survivors.
    Remove {
        target: KeyId,
        new_epoch: EpochBundle,
    },
    RotateEpoch {
        new_epoch: EpochBundle,
    },
    Rewrap {
        epoch: u64,
        commit: [u8; 32],
        wraps: Vec<HybridWrapped>,
    },
    RotateRecovery {
        new_recovery: MemberPublicBundle,
        new_epoch: EpochBundle,
    },
}

/// Encrypted data frame payload (`wal-<n>.log`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EncryptedDataBody {
    pub epoch: u64,
    pub clock: DeltaClock,
    pub ciphertext: Vec<u8>,
}

/// Checkpoint descriptor referencing an immutable compacted pack.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CheckpointBody {
    pub generation: u64,
    pub pack_hash: [u8; 32],
    pub covered_heads: Vec<FrameHash>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum FrameBody {
    Member(MemberOp),
    Data(EncryptedDataBody),
    Checkpoint(CheckpointBody),
}

/// Unsigned payload hashed & signed to create a canonical `SignedFrame`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FramePayload {
    pub magic: [u8; 4],
    pub version: u8,
    pub vault_id: VaultId,
    pub author: KeyId,
    pub seq: u64,
    pub parents: Vec<FrameHash>,
    pub body: FrameBody,
}

impl FramePayload {
    pub fn canonical_bytes(&self) -> Result<Vec<u8>> {
        let mut buf = Vec::new();
        ciborium::into_writer(self, &mut buf).map_err(|e| CoreError::Codec(e.to_string()))?;
        Ok(buf)
    }

    pub fn hash(&self) -> Result<FrameHash> {
        let bytes = self.canonical_bytes()?;
        Ok(FrameHash(hash_32(&bytes)))
    }
}

/// A canonical, Ed25519-signed `NYX1` frame.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SignedFrame {
    pub payload: FramePayload,
    pub signature: Vec<u8>,
}

impl SignedFrame {
    pub fn sign_device(
        device: &DeviceIdentity,
        vault_id: VaultId,
        seq: u64,
        parents: Vec<FrameHash>,
        body: FrameBody,
    ) -> Result<Self> {
        let payload = FramePayload {
            magic: FRAME_MAGIC,
            version: FRAME_VERSION,
            vault_id,
            author: device.sign_id(),
            seq,
            parents,
            body,
        };
        let raw = payload.canonical_bytes()?;
        let sig = device.sign(FRAME_SIGN_DOMAIN, &raw);
        Ok(Self {
            payload,
            signature: sig.to_vec(),
        })
    }

    pub fn sign_recovery(
        recovery: &RecoveryRoot,
        vault_id: VaultId,
        seq: u64,
        parents: Vec<FrameHash>,
        body: FrameBody,
    ) -> Result<Self> {
        let payload = FramePayload {
            magic: FRAME_MAGIC,
            version: FRAME_VERSION,
            vault_id,
            author: recovery.sign_id(),
            seq,
            parents,
            body,
        };
        let raw = payload.canonical_bytes()?;
        let sig = recovery.sign(FRAME_SIGN_DOMAIN, &raw);
        Ok(Self {
            payload,
            signature: sig.to_vec(),
        })
    }

    /// Build and encrypt a `Data` frame containing one or more causal `DataOp`s.
    pub fn sign_data_ops(
        device: &DeviceIdentity,
        vault_id: VaultId,
        seq: u64,
        parents: Vec<FrameHash>,
        epoch: u64,
        epoch_key: &[u8; 32],
        clock: DeltaClock,
        ops: &[DataOp],
    ) -> Result<Self> {
        let mut pt = Vec::new();
        ciborium::into_writer(ops, &mut pt).map_err(|e| CoreError::Codec(e.to_string()))?;
        let data_key = EpochBundle::derive_data_key(vault_id, epoch, epoch_key);
        let aad = data_aad(vault_id, device.sign_id(), seq, epoch);
        let ciphertext = seal_padded(&data_key, &aad, &pt)?;
        Self::sign_device(
            device,
            vault_id,
            seq,
            parents,
            FrameBody::Data(EncryptedDataBody {
                epoch,
                clock,
                ciphertext,
            }),
        )
    }

    /// Decrypt `DataOp`s from a verified `Data` frame using the epoch key.
    pub fn decrypt_data_ops(&self, epoch_key: &[u8; 32]) -> Result<Vec<DataOp>> {
        let FrameBody::Data(ref data) = self.payload.body else {
            return Err(CoreError::InvalidFrame("not a data frame".into()));
        };
        let data_key = EpochBundle::derive_data_key(self.payload.vault_id, data.epoch, epoch_key);
        let aad = data_aad(
            self.payload.vault_id,
            self.payload.author,
            self.payload.seq,
            data.epoch,
        );
        let pt = open_padded(&data_key, &aad, &data.ciphertext)?;
        let ops: Vec<DataOp> =
            ciborium::from_reader(pt.as_slice()).map_err(|e| CoreError::Codec(e.to_string()))?;
        Ok(ops)
    }

    pub fn verify(&self) -> Result<FrameHash> {
        if self.payload.magic != FRAME_MAGIC {
            return Err(CoreError::InvalidFrame("bad NYX1 magic".into()));
        }
        if self.payload.version != FRAME_VERSION {
            return Err(CoreError::InvalidFrame(format!(
                "unsupported frame version {}",
                self.payload.version
            )));
        }
        let sig: [u8; 64] = self
            .signature
            .as_slice()
            .try_into()
            .map_err(|_| CoreError::InvalidFrame("signature must be 64 bytes".into()))?;
        let raw = self.payload.canonical_bytes()?;
        self.payload.author.verify(FRAME_SIGN_DOMAIN, &raw, &sig)?;
        Ok(FrameHash(hash_32(&raw)))
    }

    pub fn hash(&self) -> Result<FrameHash> {
        self.payload.hash()
    }

    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        let mut buf = Vec::new();
        ciborium::into_writer(self, &mut buf).map_err(|e| CoreError::Codec(e.to_string()))?;
        Ok(buf)
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        ciborium::from_reader(bytes).map_err(|e| CoreError::Codec(e.to_string()))
    }

    pub fn is_member_frame(&self) -> bool {
        matches!(self.payload.body, FrameBody::Member(_))
    }
}

/// Produce a joiner's cryptographic consent signature proving they intentionally joined this vault.
pub fn sign_join_consent(device: &DeviceIdentity, vault_id: VaultId, role: MemberRole) -> Vec<u8> {
    let msg = join_consent_message(vault_id, device.sign_id(), role);
    device.sign(JOIN_CONSENT_DOMAIN, &msg).to_vec()
}

pub fn verify_join_consent(
    joiner: KeyId,
    vault_id: VaultId,
    role: MemberRole,
    sig_bytes: &[u8],
) -> Result<()> {
    let sig: [u8; 64] = sig_bytes
        .try_into()
        .map_err(|_| CoreError::InvalidFrame("invalid join consent signature length".into()))?;
    let msg = join_consent_message(vault_id, joiner, role);
    joiner.verify(JOIN_CONSENT_DOMAIN, &msg, &sig)?;
    Ok(())
}

fn join_consent_message(vault_id: VaultId, joiner: KeyId, role: MemberRole) -> Vec<u8> {
    let mut m = Vec::with_capacity(16 + 32 + 1);
    m.extend_from_slice(&vault_id.0);
    m.extend_from_slice(&joiner.0);
    m.push(match role {
        MemberRole::Owner => 0,
        MemberRole::Editor => 1,
        MemberRole::Reader => 2,
        MemberRole::BrokerOnly => 3,
    });
    m
}
