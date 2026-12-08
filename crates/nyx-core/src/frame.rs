#![forbid(unsafe_code)]

//! Canonical signed `NYX1` frames over exact wire bytes, pinned genesis `VaultId`,
//! hybrid PQ `EpochBundle`s identified by `(epoch, commit)`, and explicit `member_heads`.

use crate::item::DataOp;
use crate::{CoreError, Result};
use nyx_crypto::aead::{open, open_padded, seal, seal_padded};
use nyx_crypto::kdf::{derive_key_parts, hash_32};
use nyx_crypto::kem::{HybridKemPublic, HybridWrapped, hybrid_seal};
use nyx_crypto::keys::{DeviceIdentity, KeyId, MemberPublicBundle, RecoveryRoot};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

pub const FRAME_MAGIC: [u8; 4] = *b"NYX1";
pub const FRAME_VERSION: u8 = 2;
const FRAME_SIGN_DOMAIN: &str = "nyx/v2/frame-signature";
const JOIN_CONSENT_DOMAIN: &str = "nyx/v2/join-consent";

/// Cryptographically pinned vault identifier derived from the genesis `Create` frame hash.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct VaultId(pub [u8; 16]);

impl VaultId {
    /// Sentinel value placed inside the genesis `Create` frame before hashing.
    pub const GENESIS_SENTINEL: Self = Self([0u8; 16]);

    /// Derive the authoritative `VaultId` from the genesis frame's BLAKE3 hash (H5).
    pub fn from_genesis_hash(hash: FrameHash) -> Self {
        let mut id = [0u8; 16];
        id.copy_from_slice(&hash.0[..16]);
        Self(id)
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

/// Unique epoch identifier combining epoch number and cryptographic key commitment (C3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct EpochId {
    pub epoch: u64,
    pub commit: [u8; 32],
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
    /// Broker-only access: NEVER receives vault epoch keys directly (H1).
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

/// Hybrid PQ epoch key distribution bundle with key commitment and explicit predecessor back-link.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct EpochBundle {
    pub epoch: u64,
    pub commit: [u8; 32],
    pub wraps: Vec<HybridWrapped>,
    /// Explicit predecessor `EpochId` so skipped or concurrent epochs never break back-links.
    pub prev_epoch: Option<EpochId>,
    /// Predecessor epoch key sealed under `K_back(epoch, commit)`.
    pub back_link: Option<Vec<u8>>,
}

impl EpochBundle {
    pub fn id(&self) -> EpochId {
        EpochId {
            epoch: self.epoch,
            commit: self.commit,
        }
    }

    pub fn compute_commit(epoch: u64, epoch_key: &[u8; 32]) -> [u8; 32] {
        derive_key_parts("nyx/v2/epoch-commit", &[&epoch.to_le_bytes(), epoch_key])
    }

    pub fn derive_data_key(
        vault_id: VaultId,
        epoch_id: EpochId,
        epoch_key: &[u8; 32],
    ) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(derive_key_parts(
            "nyx/v2/epoch-data-key",
            &[
                &vault_id.0,
                &epoch_id.epoch.to_le_bytes(),
                &epoch_id.commit,
                epoch_key,
            ],
        ))
    }

    pub fn derive_backlink_key(
        epoch_id: EpochId,
        epoch_key: &[u8; 32],
    ) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(derive_key_parts(
            "nyx/v2/epoch-backlink-key",
            &[&epoch_id.epoch.to_le_bytes(), &epoch_id.commit, epoch_key],
        ))
    }

    /// Mint a fresh 256-bit epoch key wrapped to all `recipients` via Hybrid ML-KEM-768 + X25519.
    pub fn mint(
        epoch: u64,
        recipients: &[&HybridKemPublic],
        prev: Option<(EpochId, &[u8; 32])>,
    ) -> Result<(Self, Zeroizing<[u8; 32]>)> {
        let mut key = Zeroizing::new([0u8; 32]);
        OsRng.fill_bytes(&mut *key);

        let commit = Self::compute_commit(epoch, &key);
        let id = EpochId { epoch, commit };
        let aad = wrap_aad(id);

        let mut wraps = Vec::with_capacity(recipients.len());
        let mut seen = std::collections::BTreeSet::new();
        for pk in recipients {
            let fp = pk.fingerprint();
            if seen.insert(fp) {
                wraps.push(hybrid_seal(pk, &aad, &*key)?);
            }
        }

        let (prev_epoch, back_link) = if let Some((prev_id, prev_key)) = prev {
            let bk = Self::derive_backlink_key(id, &key);
            let bl_aad = backlink_aad(id, prev_id);
            (Some(prev_id), Some(seal(&bk, &bl_aad, prev_key)?))
        } else {
            (None, None)
        };

        Ok((
            Self {
                epoch,
                commit,
                wraps,
                prev_epoch,
                back_link,
            },
            key,
        ))
    }

    pub fn unwrap_backlink(
        &self,
        current_key: &[u8; 32],
    ) -> Result<Option<(EpochId, Zeroizing<[u8; 32]>)>> {
        let (Some(prev_id), Some(blob)) = (self.prev_epoch, self.back_link.as_ref()) else {
            return Ok(None);
        };
        let bk = Self::derive_backlink_key(self.id(), current_key);
        let bl_aad = backlink_aad(self.id(), prev_id);
        let pt = open(&bk, &bl_aad, blob)?;
        let arr: [u8; 32] = pt
            .as_slice()
            .try_into()
            .map_err(|_| CoreError::InvalidFrame("invalid backlink key size".into()))?;
        Ok(Some((prev_id, Zeroizing::new(arr))))
    }
}

pub fn wrap_aad(epoch_id: EpochId) -> Vec<u8> {
    let mut aad = Vec::with_capacity(12 + 8 + 32);
    aad.extend_from_slice(b"nyx/v2/wrap:");
    aad.extend_from_slice(&epoch_id.epoch.to_le_bytes());
    aad.extend_from_slice(&epoch_id.commit);
    aad
}

fn backlink_aad(current: EpochId, prev: EpochId) -> Vec<u8> {
    let mut aad = Vec::with_capacity(16 + 40 + 40);
    aad.extend_from_slice(b"nyx/v2/backlink:");
    aad.extend_from_slice(&current.epoch.to_le_bytes());
    aad.extend_from_slice(&current.commit);
    aad.extend_from_slice(&prev.epoch.to_le_bytes());
    aad.extend_from_slice(&prev.commit);
    aad
}

fn data_aad(
    vault_id: VaultId,
    author: KeyId,
    seq: u64,
    epoch_id: EpochId,
    member_heads: &[FrameHash],
) -> Vec<u8> {
    let mut aad = Vec::with_capacity(12 + 16 + 32 + 8 + 40 + member_heads.len() * 32);
    aad.extend_from_slice(b"nyx/v2/data:");
    aad.extend_from_slice(&vault_id.0);
    aad.extend_from_slice(&author.0);
    aad.extend_from_slice(&seq.to_le_bytes());
    aad.extend_from_slice(&epoch_id.epoch.to_le_bytes());
    aad.extend_from_slice(&epoch_id.commit);
    for h in member_heads {
        aad.extend_from_slice(&h.0);
    }
    aad
}

/// Signed membership log operations (`members.log`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub enum MemberOp {
    Create {
        vault_name: String,
        creator: MemberPublicBundle,
        creator_name: String,
        recovery: MemberPublicBundle,
        initial_epoch: EpochBundle,
        /// Random 16-byte genesis salt so two vaults with identical names get distinct pinned `VaultId`s.
        genesis_nonce: [u8; 16],
    },
    Add {
        member: MemberPublicBundle,
        role: MemberRole,
        device_name: String,
        /// Joiner's signature over `(vault_id || member.sign_key || role)` proving consent.
        join_consent: Vec<u8>,
        /// Optional epoch rewrap (must be `None` for `BrokerOnly` members).
        rewrap: Option<(EpochId, HybridWrapped)>,
    },
    SetRole {
        target: KeyId,
        role: MemberRole,
        /// When demoting a writer to non-writer (`Reader`/`BrokerOnly`), pins their last accepted data frame hash (R6).
        cutoff_data_head: Option<FrameHash>,
    },
    /// Clean-tip revocation: removes `target`, pins their last accepted data frame hash (R5), and rotates to `epoch + 1`.
    Remove {
        target: KeyId,
        cutoff_data_head: Option<FrameHash>,
        new_epoch: EpochBundle,
    },
    RotateEpoch {
        new_epoch: EpochBundle,
    },
    Rewrap {
        epoch_id: EpochId,
        wraps: Vec<HybridWrapped>,
    },
    /// Restricted strictly to `author == current_recovery_root` (H2).
    RotateRecovery {
        new_recovery: MemberPublicBundle,
        new_epoch: EpochBundle,
    },
    /// Restricted strictly to `author == current_recovery_root` (H3): unparks a vault after equivocation.
    ClearFraud {
        target: KeyId,
    },
}

/// Encrypted data frame payload (`wal-<n>.log`).
/// Causality is derived strictly from verified `FramePayload.parents` (no embedded untrusted clock).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct EncryptedDataBody {
    pub epoch_id: EpochId,
    /// Membership frontier this data frame was authored against (C1).
    pub member_heads: Vec<FrameHash>,
    pub ciphertext: Vec<u8>,
}

/// Checkpoint descriptor referencing an immutable compacted pack.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CheckpointBody {
    pub generation: u64,
    pub pack_hash: [u8; 32],
    pub covered_heads: Vec<FrameHash>,
}

#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub enum FrameBody {
    Member(MemberOp),
    Data(EncryptedDataBody),
    Checkpoint(CheckpointBody),
}

/// Unsigned payload serialized into `SignedFrame.raw_payload`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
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
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        let mut buf = Vec::new();
        ciborium::into_writer(self, &mut buf).map_err(|e| CoreError::Codec(e.to_string()))?;
        Ok(buf)
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        ciborium::from_reader(bytes).map_err(|e| CoreError::Codec(e.to_string()))
    }
}

/// A canonical, Ed25519-signed `NYX1` frame whose hash & signature bind exact `raw_payload` wire bytes.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SignedFrame {
    pub raw_payload: Vec<u8>,
    pub signature: Vec<u8>,
}

impl SignedFrame {
    /// Create a pinned genesis `Create` frame and return `(frame, pinned_vault_id, initial_epoch_key)`.
    pub fn create_vault(
        creator: &DeviceIdentity,
        recovery: &RecoveryRoot,
        vault_name: String,
        creator_name: String,
    ) -> Result<(Self, VaultId, Zeroizing<[u8; 32]>)> {
        let (ep0, k0) = EpochBundle::mint(
            0,
            &[creator.kem_secret().public(), recovery.kem_secret().public()],
            None,
        )?;
        let mut genesis_nonce = [0u8; 16];
        OsRng.fill_bytes(&mut genesis_nonce);

        let frame = Self::sign_device(
            creator,
            VaultId::GENESIS_SENTINEL,
            1,
            vec![],
            FrameBody::Member(MemberOp::Create {
                vault_name,
                creator: creator.public_bundle(),
                creator_name,
                recovery: recovery.public_bundle(),
                initial_epoch: ep0,
                genesis_nonce,
            }),
        )?;
        let vid = VaultId::from_genesis_hash(frame.hash());
        Ok((frame, vid, k0))
    }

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
        let raw_payload = payload.to_bytes()?;
        let sig = device.sign(FRAME_SIGN_DOMAIN, &raw_payload);
        Ok(Self {
            raw_payload,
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
        let raw_payload = payload.to_bytes()?;
        let sig = recovery.sign(FRAME_SIGN_DOMAIN, &raw_payload);
        Ok(Self {
            raw_payload,
            signature: sig.to_vec(),
        })
    }

    /// Build and encrypt a `Data` frame bound to `member_heads` and `(epoch, commit)`.
    #[allow(clippy::too_many_arguments)]
    pub fn sign_data_ops(
        device: &DeviceIdentity,
        vault_id: VaultId,
        seq: u64,
        parents: Vec<FrameHash>,
        member_heads: Vec<FrameHash>,
        epoch_id: EpochId,
        epoch_key: &[u8; 32],
        ops: &[DataOp],
    ) -> Result<Self> {
        let mut pt = Vec::new();
        ciborium::into_writer(ops, &mut pt).map_err(|e| CoreError::Codec(e.to_string()))?;
        let data_key = EpochBundle::derive_data_key(vault_id, epoch_id, epoch_key);
        let aad = data_aad(vault_id, device.sign_id(), seq, epoch_id, &member_heads);
        let ciphertext = seal_padded(&data_key, &aad, &pt)?;
        Self::sign_device(
            device,
            vault_id,
            seq,
            parents,
            FrameBody::Data(EncryptedDataBody {
                epoch_id,
                member_heads,
                ciphertext,
            }),
        )
    }

    /// Decrypt `DataOp`s from a verified `Data` frame using its `(epoch, commit)` key.
    pub fn decrypt_data_ops(&self, payload: &FramePayload, epoch_key: &[u8; 32]) -> Result<Vec<DataOp>> {
        let FrameBody::Data(ref data) = payload.body else {
            return Err(CoreError::InvalidFrame("not a data frame".into()));
        };
        let data_key = EpochBundle::derive_data_key(payload.vault_id, data.epoch_id, epoch_key);
        let aad = data_aad(
            payload.vault_id,
            payload.author,
            payload.seq,
            data.epoch_id,
            &data.member_heads,
        );
        let pt = open_padded(&data_key, &aad, &data.ciphertext)?;
        let ops: Vec<DataOp> =
            ciborium::from_reader(pt.as_slice()).map_err(|e| CoreError::Codec(e.to_string()))?;
        Ok(ops)
    }

    /// Exact hash over received `raw_payload` wire bytes (never re-encoded).
    pub fn hash(&self) -> FrameHash {
        FrameHash(hash_32(&self.raw_payload))
    }

    /// Verify signature over exact `raw_payload` bytes (using strict Ed25519 verification) and decode payload.
    pub fn verify_and_decode(&self) -> Result<(FrameHash, FramePayload)> {
        let payload = FramePayload::from_bytes(&self.raw_payload)?;
        if payload.magic != FRAME_MAGIC {
            return Err(CoreError::InvalidFrame("bad NYX1 magic".into()));
        }
        if payload.version != FRAME_VERSION {
            return Err(CoreError::InvalidFrame(format!(
                "unsupported frame version {}",
                payload.version
            )));
        }
        let sig: [u8; 64] = self
            .signature
            .as_slice()
            .try_into()
            .map_err(|_| CoreError::InvalidFrame("signature must be 64 bytes".into()))?;
        payload
            .author
            .verify(FRAME_SIGN_DOMAIN, &self.raw_payload, &sig)?;
        Ok((self.hash(), payload))
    }

    pub fn verify(&self) -> Result<FrameHash> {
        Ok(self.verify_and_decode()?.0)
    }

    pub fn decode_payload(&self) -> Result<FramePayload> {
        FramePayload::from_bytes(&self.raw_payload)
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
        self.decode_payload()
            .is_ok_and(|p| matches!(p.body, FrameBody::Member(_)))
    }
}

/// Produce a joiner's cryptographic consent signature proving they intentionally joined this vault
/// with their exact `(sign_key, kem_key, net_key)` bundle and `role` (prevents KEM/Net key substitution!).
pub fn sign_join_consent(device: &DeviceIdentity, vault_id: VaultId, role: MemberRole) -> Vec<u8> {
    let bundle = device.public_bundle();
    let msg = join_consent_message(vault_id, &bundle, role);
    device.sign(JOIN_CONSENT_DOMAIN, &msg).to_vec()
}

pub fn verify_join_consent(
    member: &MemberPublicBundle,
    vault_id: VaultId,
    role: MemberRole,
    sig_bytes: &[u8],
) -> Result<()> {
    let sig: [u8; 64] = sig_bytes
        .try_into()
        .map_err(|_| CoreError::InvalidFrame("invalid join consent signature length".into()))?;
    let msg = join_consent_message(vault_id, member, role);
    member.sign_key.verify(JOIN_CONSENT_DOMAIN, &msg, &sig)?;
    Ok(())
}

fn join_consent_message(vault_id: VaultId, member: &MemberPublicBundle, role: MemberRole) -> Vec<u8> {
    let kem_fp = member.kem_key.fingerprint();
    let mut m = Vec::with_capacity(16 + 32 + 32 + 32 + 1);
    m.extend_from_slice(&vault_id.0);
    m.extend_from_slice(&member.sign_key.0);
    m.extend_from_slice(&kem_fp);
    m.extend_from_slice(&member.net_key.0);
    m.push(match role {
        MemberRole::Owner => 0,
        MemberRole::Editor => 1,
        MemberRole::Reader => 2,
        MemberRole::BrokerOnly => 3,
    });
    m
}
