#![forbid(unsafe_code)]

//! 5-word SPAKE2 device pairing protocol (`nyx/pair/1`).
//!
//! - Single-use 5-word BIP-39 code (55 bits), 5-minute TTL.
//! - Burns immediately on a single failed PAKE confirmation (`2^-55` online guess chance).
//! - Streams verified vault welcome bundle encrypted under the SPAKE2 session key.

use crate::{Result, SyncError};
use nyx_core::frame::{
    EpochBundle, FrameBody, MemberOp, MemberRole, SignedFrame, VaultId, sign_join_consent, wrap_aad,
};
use nyx_core::membership::MembershipState;
use nyx_crypto::aead::{open, seal};
use nyx_crypto::kem::hybrid_seal;
use nyx_crypto::keys::{DeviceIdentity, MemberPublicBundle};
use nyx_crypto::spake2::{Spake2Role, Spake2State, normalize_pairing_code};
use serde::{Deserialize, Serialize};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub const PAIRING_TTL: Duration = Duration::from_secs(300);
const PAIRING_AAD: &[u8] = b"nyx/v1/pairing-payload";

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PairingWire {
    pake_msg: [u8; 32],
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ConfirmWire {
    tag: [u8; 32],
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct JoinRequest {
    member: MemberPublicBundle,
    device_name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ConsentChallenge {
    vault_id: VaultId,
    vault_name: String,
    role: MemberRole,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ConsentReply {
    join_consent: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WelcomeBundle {
    pub vault_id: VaultId,
    pub vault_name: String,
    pub member_frames: Vec<SignedFrame>,
    pub data_frames: Vec<SignedFrame>,
}

async fn send_cbor<W: AsyncWrite + Unpin, T: Serialize>(w: &mut W, val: &T) -> Result<()> {
    let mut buf = Vec::new();
    ciborium::into_writer(val, &mut buf).map_err(|e| SyncError::Codec(e.to_string()))?;
    let len = u32::try_from(buf.len()).map_err(|_| SyncError::Codec("too large".into()))?;
    w.write_all(&len.to_le_bytes()).await?;
    w.write_all(&buf).await?;
    w.flush().await?;
    Ok(())
}

async fn recv_cbor<R: AsyncRead + Unpin, T: for<'de> Deserialize<'de>>(r: &mut R) -> Result<T> {
    let mut len_buf = [0u8; 4];
    r.read_exact(&mut len_buf).await?;
    let len = u32::from_le_bytes(len_buf) as usize;
    if len > 32 * 1024 * 1024 {
        return Err(SyncError::Codec("pairing frame too large".into()));
    }
    let mut buf = vec![0u8; len];
    r.read_exact(&mut buf).await?;
    ciborium::from_reader(buf.as_slice()).map_err(|e| SyncError::Codec(e.to_string()))
}

/// Active pairing offer held by a joining device; burns after first attempt or 5 minutes.
pub struct PairingOffer {
    pub code: String,
    created_at: Instant,
    consumed: bool,
}

impl PairingOffer {
    pub fn new() -> Self {
        Self {
            code: nyx_crypto::spake2::generate_pairing_code(),
            created_at: Instant::now(),
            consumed: false,
        }
    }

    pub fn is_valid(&self) -> bool {
        !self.consumed && self.created_at.elapsed() < PAIRING_TTL
    }

    /// Execute the joiner (initiator) side of pairing over `stream`.
    /// Verifies the received membership DAG & signatures in memory before returning `WelcomeBundle`.
    pub async fn run_joiner<S: AsyncRead + AsyncWrite + Unpin>(
        &mut self,
        stream: &mut S,
        joiner: &DeviceIdentity,
        device_name: String,
        channel_binding: &[u8],
    ) -> Result<WelcomeBundle> {
        if !self.is_valid() {
            return Err(SyncError::PairingBurned);
        }
        // Single-use: burn immediately on first attempt.
        self.consumed = true;

        let (state, msg_a) = Spake2State::start(
            Spake2Role::Initiator,
            self.code.as_bytes(),
            b"nyx-joiner",
            b"nyx-approver",
        );
        send_cbor(stream, &PairingWire { pake_msg: msg_a }).await?;
        let peer: PairingWire = recv_cbor(stream).await?;
        let session = state.finish(&peer.pake_msg, channel_binding)?;

        send_cbor(
            stream,
            &ConfirmWire {
                tag: session.initiator_confirm,
            },
        )
        .await?;
        let peer_confirm: ConfirmWire = recv_cbor(stream).await?;
        session.verify_peer_confirm(Spake2Role::Responder, &peer_confirm.tag)?;

        // Send encrypted JoinRequest
        let req = JoinRequest {
            member: joiner.public_bundle(),
            device_name,
        };
        let mut req_raw = Vec::new();
        ciborium::into_writer(&req, &mut req_raw).map_err(|e| SyncError::Codec(e.to_string()))?;
        let sealed_req = seal(&session.shared_key, PAIRING_AAD, &req_raw)?;
        send_cbor(stream, &sealed_req).await?;

        // Receive ConsentChallenge and sign explicit join consent
        let sealed_ch: Vec<u8> = recv_cbor(stream).await?;
        let ch_pt = open(&session.shared_key, PAIRING_AAD, &sealed_ch)?;
        let ch: ConsentChallenge =
            ciborium::from_reader(ch_pt.as_slice()).map_err(|e| SyncError::Codec(e.to_string()))?;

        let consent = sign_join_consent(joiner, ch.vault_id, ch.role);
        let reply = ConsentReply {
            join_consent: consent,
        };
        let mut rep_raw = Vec::new();
        ciborium::into_writer(&reply, &mut rep_raw).map_err(|e| SyncError::Codec(e.to_string()))?;
        let sealed_rep = seal(&session.shared_key, PAIRING_AAD, &rep_raw)?;
        send_cbor(stream, &sealed_rep).await?;

        // Receive WelcomeBundle and verify every frame in memory before touching disk!
        let sealed_welcome: Vec<u8> = recv_cbor(stream).await?;
        let welcome_pt = open(&session.shared_key, PAIRING_AAD, &sealed_welcome)?;
        let welcome: WelcomeBundle = ciborium::from_reader(welcome_pt.as_slice())
            .map_err(|e| SyncError::Codec(e.to_string()))?;

        let membership = MembershipState::resolve(&welcome.member_frames)?;
        if !membership.is_active_member(joiner.sign_id()) {
            return Err(SyncError::Rejected(
                "welcome bundle does not admit this device".into(),
            ));
        }
        let keys = membership.derive_epoch_keys(joiner.kem_secret());
        if !keys.contains_key(&membership.current_epoch) {
            return Err(SyncError::Rejected(
                "welcome bundle did not wrap current epoch key to this device".into(),
            ));
        }
        for df in &welcome.data_frames {
            let _ = df.verify()?;
        }

        Ok(welcome)
    }
}

impl Default for PairingOffer {
    fn default() -> Self {
        Self::new()
    }
}

/// Execute the approver (existing Owner device) side of 5-word SPAKE2 pairing.
/// Appends the signed `MemberOp::Add` (with PQ hybrid rewrap of the current epoch key) to `store`.
pub async fn run_approver<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    raw_code: &str,
    approver: &DeviceIdentity,
    store: &nyx_store::vault_store::VaultStore,
    role: MemberRole,
    channel_binding: &[u8],
) -> Result<(MemberPublicBundle, String)> {
    let code = normalize_pairing_code(raw_code)?;
    let (state, msg_b) = Spake2State::start(
        Spake2Role::Responder,
        code.as_bytes(),
        b"nyx-joiner",
        b"nyx-approver",
    );

    let peer: PairingWire = recv_cbor(stream).await?;
    send_cbor(stream, &PairingWire { pake_msg: msg_b }).await?;
    let session = state.finish(&peer.pake_msg, channel_binding)?;

    let peer_confirm: ConfirmWire = recv_cbor(stream).await?;
    session.verify_peer_confirm(Spake2Role::Initiator, &peer_confirm.tag)?;
    send_cbor(
        stream,
        &ConfirmWire {
            tag: session.responder_confirm,
        },
    )
    .await?;

    // Receive JoinRequest
    let sealed_req: Vec<u8> = recv_cbor(stream).await?;
    let req_pt = open(&session.shared_key, PAIRING_AAD, &sealed_req)?;
    let req: JoinRequest =
        ciborium::from_reader(req_pt.as_slice()).map_err(|e| SyncError::Codec(e.to_string()))?;

    let member_frames = store.read_member_frames()?;
    let membership = MembershipState::resolve(&member_frames)?;
    let my_keys = membership.derive_epoch_keys(approver.kem_secret());
    let cur_ep = membership.current_epoch;
    let cur_key = my_keys
        .get(&cur_ep)
        .ok_or_else(|| SyncError::Rejected("approver missing current epoch key".into()))?;
    let cur_bundle = membership
        .epoch_bundles
        .get(&cur_ep)
        .ok_or_else(|| SyncError::Rejected("missing current epoch bundle".into()))?;

    // Send ConsentChallenge
    let ch = ConsentChallenge {
        vault_id: membership.vault_id,
        vault_name: membership.vault_name.clone(),
        role,
    };
    let mut ch_raw = Vec::new();
    ciborium::into_writer(&ch, &mut ch_raw).map_err(|e| SyncError::Codec(e.to_string()))?;
    send_cbor(stream, &seal(&session.shared_key, PAIRING_AAD, &ch_raw)?).await?;

    // Receive ConsentReply
    let sealed_rep: Vec<u8> = recv_cbor(stream).await?;
    let rep_pt = open(&session.shared_key, PAIRING_AAD, &sealed_rep)?;
    let rep: ConsentReply =
        ciborium::from_reader(rep_pt.as_slice()).map_err(|e| SyncError::Codec(e.to_string()))?;

    // Idempotent check: if already added on a prior interrupted join, skip duplicate Add.
    if !membership.is_active_member(req.member.sign_key) {
        let aad = wrap_aad(membership.vault_id, cur_ep, &cur_bundle.commit);
        let rewrap = hybrid_seal(&req.member.kem_key, &aad, cur_key.as_slice())?;
        let add_frame = SignedFrame::sign_device(
            approver,
            membership.vault_id,
            membership.next_seq(approver.sign_id()),
            membership.heads.iter().copied().collect(),
            FrameBody::Member(MemberOp::Add {
                member: req.member.clone(),
                role,
                device_name: req.device_name.clone(),
                join_consent: rep.join_consent,
                rewrap: Some((cur_ep, cur_bundle.commit, rewrap)),
            }),
        )?;
        store.append_member_frame(&add_frame)?;
    }

    let updated_members = store.read_member_frames()?;
    let data_frames = store.read_data_frames()?;
    let welcome = WelcomeBundle {
        vault_id: membership.vault_id,
        vault_name: membership.vault_name,
        member_frames: updated_members,
        data_frames,
    };
    let mut w_raw = Vec::new();
    ciborium::into_writer(&welcome, &mut w_raw).map_err(|e| SyncError::Codec(e.to_string()))?;
    send_cbor(stream, &seal(&session.shared_key, PAIRING_AAD, &w_raw)?).await?;

    // Keep EpochBundle referenced cleanly
    let _ = EpochBundle::compute_commit(membership.vault_id, cur_ep, cur_key);

    Ok((req.member, req.device_name))
}
