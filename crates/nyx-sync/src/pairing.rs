#![forbid(unsafe_code)]

//! 5-word SPAKE2 device pairing protocol (`nyx/pair/2`):
//! - Role & step-counter bound AEAD AAD prevents message reflection attacks
//! - Chunked streaming Welcome delivery handles arbitrarily large vaults (H11)
//! - Never wraps epoch keys to `BrokerOnly` devices (H1)

use crate::{Result, SyncError};
use nyx_core::frame::{
    FrameBody, MemberOp, MemberRole, SignedFrame, VaultId, sign_join_consent, verify_join_consent,
    wrap_aad,
};
use nyx_core::membership::MembershipState;
use nyx_crypto::aead::{open, seal};
use nyx_crypto::kem::hybrid_seal;
use nyx_crypto::keys::{DeviceIdentity, KeyId, MemberPublicBundle};
use std::collections::BTreeMap;
use nyx_crypto::spake2::{Spake2Role, Spake2State, normalize_pairing_code};
use serde::{Deserialize, Serialize};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub const PAIRING_TTL: Duration = Duration::from_secs(300);
const MAX_PAIR_WIRE: usize = 16 * 1024 * 1024;
const CHUNK_TARGET_BYTES: usize = 4 * 1024 * 1024;
const MAX_ADVERTISED_SYNC_ADDRS: usize = 8;
const MAX_ADVERTISED_ADDR_LEN: usize = 256;

fn sanitize_sync_addrs(addrs: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for a in addrs {
        let trimmed = a.trim();
        if trimmed.is_empty() || trimmed.len() > MAX_ADVERTISED_ADDR_LEN {
            continue;
        }
        if !out.iter().any(|existing: &String| existing == trimmed) {
            out.push(trimmed.to_string());
            if out.len() >= MAX_ADVERTISED_SYNC_ADDRS {
                break;
            }
        }
    }
    out
}

fn pairing_aad(sender: &str, step: u32) -> Vec<u8> {
    format!("nyx/v2/pairing:{sender}:step-{step}").into_bytes()
}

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
    #[serde(default)]
    sync_listen_addrs: Vec<String>,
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
enum WelcomeChunk {
    Meta {
        vault_id: VaultId,
        vault_name: String,
        role: MemberRole,
        #[serde(default)]
        sync_listen_addrs: Vec<String>,
    },
    Members(Vec<SignedFrame>),
    Data(Vec<SignedFrame>),
    End,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WelcomeBundle {
    pub vault_id: VaultId,
    pub vault_name: String,
    pub member_frames: Vec<SignedFrame>,
    pub data_frames: Vec<SignedFrame>,
    #[serde(default)]
    pub approver_sync_addrs: Vec<String>,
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
    if len > MAX_PAIR_WIRE {
        return Err(SyncError::Codec("pairing frame too large".into()));
    }
    let mut buf = vec![0u8; len];
    r.read_exact(&mut buf).await?;
    ciborium::from_reader(buf.as_slice()).map_err(|e| SyncError::Codec(e.to_string()))
}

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

    pub fn from_code(raw: &str) -> Result<Self> {
        let code = normalize_pairing_code(raw)?;
        Ok(Self {
            code,
            created_at: Instant::now(),
            consumed: false,
        })
    }

    pub fn is_valid(&self) -> bool {
        !self.consumed && self.created_at.elapsed() < PAIRING_TTL
    }

    pub async fn run_joiner<S: AsyncRead + AsyncWrite + Unpin>(
        &mut self,
        stream: &mut S,
        joiner: &DeviceIdentity,
        device_name: String,
        pinned_recovery_rotations: &mut BTreeMap<KeyId, nyx_core::frame::FrameHash>,
        channel_binding: &[u8],
    ) -> Result<WelcomeBundle> {
        self.run_joiner_inner(
            stream,
            joiner,
            device_name,
            &[],
            pinned_recovery_rotations,
            channel_binding,
            None,
        )
        .await
    }

    pub async fn run_joiner_verified<S: AsyncRead + AsyncWrite + Unpin>(
        &mut self,
        stream: &mut S,
        joiner: &DeviceIdentity,
        device_name: String,
        pinned_recovery_rotations: &mut BTreeMap<KeyId, nyx_core::frame::FrameHash>,
        channel_binding: &[u8],
        authenticated_server_net_id: KeyId,
    ) -> Result<WelcomeBundle> {
        self.run_joiner_inner(
            stream,
            joiner,
            device_name,
            &[],
            pinned_recovery_rotations,
            channel_binding,
            Some(authenticated_server_net_id),
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn run_joiner_verified_with_addrs<S: AsyncRead + AsyncWrite + Unpin>(
        &mut self,
        stream: &mut S,
        joiner: &DeviceIdentity,
        device_name: String,
        joiner_sync_addrs: &[String],
        pinned_recovery_rotations: &mut BTreeMap<KeyId, nyx_core::frame::FrameHash>,
        channel_binding: &[u8],
        authenticated_server_net_id: KeyId,
    ) -> Result<WelcomeBundle> {
        self.run_joiner_inner(
            stream,
            joiner,
            device_name,
            joiner_sync_addrs,
            pinned_recovery_rotations,
            channel_binding,
            Some(authenticated_server_net_id),
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn run_joiner_inner<S: AsyncRead + AsyncWrite + Unpin>(
        &mut self,
        stream: &mut S,
        joiner: &DeviceIdentity,
        device_name: String,
        joiner_sync_addrs: &[String],
        pinned_recovery_rotations: &mut BTreeMap<KeyId, nyx_core::frame::FrameHash>,
        channel_binding: &[u8],
        expected_approver_net_id: Option<KeyId>,
    ) -> Result<WelcomeBundle> {
        if !self.is_valid() {
            return Err(SyncError::PairingBurned);
        }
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

        // Step 1 (joiner -> approver): JoinRequest
        let req = JoinRequest {
            member: joiner.public_bundle(),
            device_name,
            sync_listen_addrs: sanitize_sync_addrs(joiner_sync_addrs),
        };
        let mut req_raw = Vec::new();
        ciborium::into_writer(&req, &mut req_raw).map_err(|e| SyncError::Codec(e.to_string()))?;
        send_cbor(
            stream,
            &seal(&session.shared_key, &pairing_aad("joiner", 1), &req_raw)?,
        )
        .await?;

        // Step 2 (approver -> joiner): ConsentChallenge
        let sealed_ch: Vec<u8> = recv_cbor(stream).await?;
        let ch_pt = open(&session.shared_key, &pairing_aad("approver", 2), &sealed_ch)?;
        let ch: ConsentChallenge =
            ciborium::from_reader(ch_pt.as_slice()).map_err(|e| SyncError::Codec(e.to_string()))?;

        // Step 3 (joiner -> approver): ConsentReply
        let consent = sign_join_consent(joiner, ch.vault_id, ch.role);
        let reply = ConsentReply {
            join_consent: consent,
        };
        let mut rep_raw = Vec::new();
        ciborium::into_writer(&reply, &mut rep_raw).map_err(|e| SyncError::Codec(e.to_string()))?;
        send_cbor(
            stream,
            &seal(&session.shared_key, &pairing_aad("joiner", 3), &rep_raw)?,
        )
        .await?;

        // Step 4+ (approver -> joiner): Chunked Welcome stream
        let mut step = 4u32;
        let vault_id = ch.vault_id;
        let vault_name = ch.vault_name;
        let admitted_role = ch.role;
        let mut approver_sync_addrs = Vec::new();
        let mut member_frames = Vec::new();
        let mut data_frames = Vec::new();
        let mut total_bytes = 0usize;

        loop {
            let sealed_chunk: Vec<u8> = recv_cbor(stream).await?;
            total_bytes = total_bytes.saturating_add(sealed_chunk.len());
            if total_bytes > 128 * 1024 * 1024 {
                return Err(SyncError::Rejected("welcome bundle exceeds session byte cap".into()));
            }
            let chunk_pt = open(
                &session.shared_key,
                &pairing_aad("approver", step),
                &sealed_chunk,
            )?;
            step += 1;
            let chunk: WelcomeChunk = ciborium::from_reader(chunk_pt.as_slice())
                .map_err(|e| SyncError::Codec(e.to_string()))?;
            match chunk {
                WelcomeChunk::Meta {
                    vault_id: vid,
                    vault_name: vn,
                    role,
                    sync_listen_addrs,
                } => {
                    if vid != vault_id || vn != vault_name || role != admitted_role {
                        return Err(SyncError::Rejected(
                            "welcome Meta does not match signed ConsentChallenge".into(),
                        ));
                    }
                    approver_sync_addrs = sanitize_sync_addrs(&sync_listen_addrs);
                }
                WelcomeChunk::Members(m) => member_frames.extend(m),
                WelcomeChunk::Data(d) => data_frames.extend(d),
                WelcomeChunk::End => break,
            }
        }

        // Verify pinned genesis, admission, exact consented role, epoch key wrap, AND data frames
        // BEFORE updating `pinned_recovery_rotations`!
        let membership = MembershipState::resolve_with_pins(
            Some(vault_id),
            &member_frames,
            pinned_recovery_rotations,
        )?;
        if membership.role_of(joiner.sign_id()) != Some(admitted_role) {
            return Err(SyncError::Rejected(
                "welcome bundle does not admit this device with the consented role".into(),
            ));
        }
        if let Some(server_net_id) = expected_approver_net_id {
            let rec = membership.active_members.get(&joiner.sign_id()).ok_or_else(|| {
                SyncError::Rejected("welcome bundle missing joiner member record".into())
            })?;
            let adder = membership.active_members.get(&rec.added_by);
            if !adder.is_some_and(|m| m.bundle.net_key == server_net_id) {
                return Err(SyncError::Rejected(
                    "welcome bundle Add author net_key does not match authenticated server".into(),
                ));
            }
        }
        if admitted_role.can_read_raw_secrets() {
            let keys = membership.derive_epoch_keys(joiner.kem_secret());
            if !keys.contains_key(&membership.current_epoch_id) {
                return Err(SyncError::Rejected(
                    "welcome bundle did not wrap current epoch key to this device".into(),
                ));
            }
        }
        for df in &data_frames {
            let (_, p) = df.verify_and_decode()?;
            if p.vault_id != vault_id || !matches!(p.body, FrameBody::Data(_)) {
                return Err(SyncError::Rejected("data frame vault/body mismatch".into()));
            }
        }
        for (old_rec, rot_h) in &membership.accepted_recovery_rotations {
            if !membership.fraud_proofs.iter().any(|fp| fp.author == *old_rec) {
                pinned_recovery_rotations.entry(*old_rec).or_insert(*rot_h);
            }
        }

        Ok(WelcomeBundle {
            vault_id,
            vault_name,
            member_frames,
            data_frames,
            approver_sync_addrs,
        })
    }
}

impl Default for PairingOffer {
    fn default() -> Self {
        Self::new()
    }
}

#[allow(clippy::too_many_arguments)]
pub async fn run_approver<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    authenticated_peer_net_id: KeyId,
    raw_code: &str,
    approver: &DeviceIdentity,
    store: &nyx_store::vault_store::VaultStore,
    pinned_recovery_rotations: &mut BTreeMap<KeyId, nyx_core::frame::FrameHash>,
    role: MemberRole,
    channel_binding: &[u8],
) -> Result<(MemberPublicBundle, String)> {
    let (member, device_name, _joiner_sync_addrs) = run_approver_with_addrs(
        stream,
        authenticated_peer_net_id,
        raw_code,
        approver,
        store,
        pinned_recovery_rotations,
        role,
        channel_binding,
        &[],
    )
    .await?;
    Ok((member, device_name))
}

#[allow(clippy::too_many_arguments)]
pub async fn run_approver_with_addrs<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    authenticated_peer_net_id: KeyId,
    raw_code: &str,
    approver: &DeviceIdentity,
    store: &nyx_store::vault_store::VaultStore,
    pinned_recovery_rotations: &mut BTreeMap<KeyId, nyx_core::frame::FrameHash>,
    role: MemberRole,
    channel_binding: &[u8],
    approver_sync_addrs: &[String],
) -> Result<(MemberPublicBundle, String, Vec<String>)> {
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

    // Step 1: JoinRequest
    let sealed_req: Vec<u8> = recv_cbor(stream).await?;
    let req_pt = open(&session.shared_key, &pairing_aad("joiner", 1), &sealed_req)?;
    let req: JoinRequest =
        ciborium::from_reader(req_pt.as_slice()).map_err(|e| SyncError::Codec(e.to_string()))?;
    if req.member.net_key != authenticated_peer_net_id {
        return Err(SyncError::Rejected(
            "join request net_key does not match authenticated transport peer".into(),
        ));
    }
    let joiner_sync_addrs = sanitize_sync_addrs(&req.sync_listen_addrs);

    let vid = store.vault_id();
    // Fast pre-flight validation before sending ConsentChallenge.
    // The authoritative re-read, re-resolve, seq allocation, signing, and append happen
    // atomically under `store.lock_exclusive()` at Step 3 after `ConsentReply` arrives.
    let pre_membership = {
        let member_frames = store.read_member_frames()?;
        let membership = MembershipState::resolve_with_pins(
            Some(vid),
            &member_frames,
            pinned_recovery_rotations,
        )?;
        for (old_rec, rot_h) in &membership.accepted_recovery_rotations {
            if !membership.fraud_proofs.iter().any(|fp| fp.author == *old_rec) {
                pinned_recovery_rotations.entry(*old_rec).or_insert(*rot_h);
            }
        }
        validate_approver_admission(&membership, approver, &req.member, role)?;
        membership
    };

    // Step 2: ConsentChallenge
    let ch = ConsentChallenge {
        vault_id: pre_membership.vault_id,
        vault_name: pre_membership.vault_name.clone(),
        role,
    };
    let mut ch_raw = Vec::new();
    ciborium::into_writer(&ch, &mut ch_raw).map_err(|e| SyncError::Codec(e.to_string()))?;
    send_cbor(
        stream,
        &seal(&session.shared_key, &pairing_aad("approver", 2), &ch_raw)?,
    )
    .await?;

    // Step 3: ConsentReply
    let sealed_rep: Vec<u8> = recv_cbor(stream).await?;
    let rep_pt = open(&session.shared_key, &pairing_aad("joiner", 3), &sealed_rep)?;
    let rep: ConsentReply =
        ciborium::from_reader(rep_pt.as_slice()).map_err(|e| SyncError::Codec(e.to_string()))?;
    verify_join_consent(&req.member, vid, role, &rep.join_consent)
        .map_err(|e| SyncError::Rejected(format!("invalid join consent: {e}")))?;

    // Atomic exclusive-locked transaction: re-read members.log, re-resolve membership,
    // compute fresh `(seq, parents)` and current epoch key, sign `Add`, and append before
    // releasing the vault lock so concurrent member writes can NEVER produce duplicate seqs.
    let (vault_id, vault_name, updated_members, data_frames) = {
        let locked = store.lock_exclusive()?;
        let mut member_frames = locked.read_member_frames()?;
        let membership = MembershipState::resolve_with_pins(
            Some(vid),
            &member_frames,
            pinned_recovery_rotations,
        )?;
        for (old_rec, rot_h) in &membership.accepted_recovery_rotations {
            if !membership.fraud_proofs.iter().any(|fp| fp.author == *old_rec) {
                pinned_recovery_rotations.entry(*old_rec).or_insert(*rot_h);
            }
        }
        validate_approver_admission(&membership, approver, &req.member, role)?;

        if !membership.is_active_member(req.member.sign_key) {
            let my_keys = membership.derive_epoch_keys(approver.kem_secret());
            let cur_ep_id = membership.current_epoch_id;
            // H1: Never wrap epoch key to BrokerOnly devices!
            let rewrap = if role.can_read_raw_secrets() {
                let cur_key = my_keys
                    .get(&cur_ep_id)
                    .ok_or_else(|| SyncError::Rejected("approver missing current epoch key".into()))?;
                let aad = wrap_aad(cur_ep_id);
                Some((
                    cur_ep_id,
                    hybrid_seal(&req.member.kem_key, &aad, cur_key.as_slice())?,
                ))
            } else {
                None
            };
            let add_frame = SignedFrame::sign_device(
                approver,
                membership.vault_id,
                membership.next_seq(approver.sign_id())?,
                membership.heads.iter().copied().collect(),
                FrameBody::Member(MemberOp::Add {
                    member: req.member.clone(),
                    role,
                    device_name: req.device_name.clone(),
                    join_consent: rep.join_consent,
                    rewrap,
                }),
            )?;
            locked.append_member_frame(&add_frame)?;
            member_frames.push(add_frame);
        }

        // H1/C4: Never stream encrypted vault data frames to BrokerOnly joiners!
        let data_frames = if role.can_read_raw_secrets() {
            locked.read_data_frames()?
        } else {
            Vec::new()
        };
        (
            membership.vault_id,
            membership.vault_name,
            member_frames,
            data_frames,
        )
    };

    // Step 4+: Stream Welcome in bounded chunks (H11)
    let mut step = 4u32;
    let send_chunk = |chunk: &WelcomeChunk, s_num: u32| -> Result<Vec<u8>> {
        let mut raw = Vec::new();
        ciborium::into_writer(chunk, &mut raw).map_err(|e| SyncError::Codec(e.to_string()))?;
        Ok(seal(
            &session.shared_key,
            &pairing_aad("approver", s_num),
            &raw,
        )?)
    };

    send_cbor(
        stream,
        &send_chunk(
            &WelcomeChunk::Meta {
                vault_id,
                vault_name,
                role,
                sync_listen_addrs: sanitize_sync_addrs(approver_sync_addrs),
            },
            step,
        )?,
    )
    .await?;
    step += 1;

    for chunk in chunk_frames(&updated_members) {
        send_cbor(stream, &send_chunk(&WelcomeChunk::Members(chunk), step)?).await?;
        step += 1;
    }
    for chunk in chunk_frames(&data_frames) {
        send_cbor(stream, &send_chunk(&WelcomeChunk::Data(chunk), step)?).await?;
        step += 1;
    }
    send_cbor(stream, &send_chunk(&WelcomeChunk::End, step)?).await?;

    Ok((req.member, req.device_name, joiner_sync_addrs))
}

fn validate_approver_admission(
    membership: &MembershipState,
    approver: &DeviceIdentity,
    joiner_member: &MemberPublicBundle,
    role: MemberRole,
) -> Result<()> {
    if !membership.fraud_proofs.is_empty() {
        return Err(SyncError::Rejected(
            "cannot pair new member while vault has active fraud proofs".into(),
        ));
    }
    if !membership
        .role_of(approver.sign_id())
        .is_some_and(|r| r.can_manage_members())
    {
        return Err(SyncError::Rejected(
            "approver does not have permission to add members".into(),
        ));
    }
    if membership.removed_members.contains(&joiner_member.sign_key) {
        return Err(SyncError::Rejected(
            "cannot pair a previously removed device".into(),
        ));
    }
    if !membership.is_active_member(joiner_member.sign_key)
        && membership.is_active_net_peer(joiner_member.net_key)
    {
        return Err(SyncError::Rejected(
            "join request net_key is already in use by another active member".into(),
        ));
    }
    if joiner_member.sign_key == membership.recovery_root.sign_key
        || membership.retired_recovery_keys.contains(&joiner_member.sign_key)
    {
        return Err(SyncError::Rejected(
            "join request sign_key conflicts with recovery root key".into(),
        ));
    }
    if role.can_read_raw_secrets() {
        let my_keys = membership.derive_epoch_keys(approver.kem_secret());
        if !my_keys.contains_key(&membership.current_epoch_id) {
            return Err(SyncError::Rejected(
                "approver missing current epoch key".into(),
            ));
        }
    }
    Ok(())
}

fn chunk_frames(frames: &[SignedFrame]) -> Vec<Vec<SignedFrame>> {
    let mut chunks = Vec::new();
    let mut cur = Vec::new();
    let mut cur_bytes = 0usize;
    for f in frames {
        let est = f.raw_payload.len() + f.signature.len() + 64;
        if !cur.is_empty() && cur_bytes + est > CHUNK_TARGET_BYTES {
            chunks.push(std::mem::take(&mut cur));
            cur_bytes = 0;
        }
        cur.push(f.clone());
        cur_bytes += est;
    }
    if !cur.is_empty() {
        chunks.push(cur);
    }
    chunks
}

#[cfg(test)]
mod tests {
    use super::*;
    use nyx_core::frame::SignedFrame;
    use nyx_crypto::keys::RecoveryRoot;
    use nyx_store::vault_store::VaultStore;

    #[test]
    fn pairing_offer_from_code_normalizes_and_validates() {
        let generated = PairingOffer::new();
        let parsed = PairingOffer::from_code(&generated.code.to_uppercase()).unwrap();
        assert_eq!(parsed.code, generated.code);
        assert!(parsed.is_valid());
        assert!(PairingOffer::from_code("not-a-valid-code").is_err());
    }

    #[tokio::test]
    async fn run_approver_rejects_net_key_mismatch_and_run_joiner_verified_checks_author() {
        let rec = RecoveryRoot::generate();
        let alice = DeviceIdentity::generate();
        let (create, vid, _k0) =
            SignedFrame::create_vault(&alice, &rec, "vault".into(), "alice".into()).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let store = VaultStore::open(dir.path(), vid).unwrap();
        store.append_member_frame(&create).unwrap();

        let bob = DeviceIdentity::generate();
        let wrong_peer = DeviceIdentity::generate();

        // Approver must reject when authenticated transport net_id != req.member.net_key.
        {
            let mut offer = PairingOffer::new();
            let code = offer.code.clone();
            let mut join_pins = BTreeMap::new();
            let mut app_pins = BTreeMap::new();
            let (s_join, s_app) = tokio::io::duplex(64 * 1024);
            let alice_net_id = alice.net_id();
            let wrong_net_id = wrong_peer.net_id();
            let (jr, ar) = tokio::join!(
                async {
                    let mut s_join = s_join;
                    offer
                        .run_joiner_verified(
                            &mut s_join,
                            &bob,
                            "bob".into(),
                            &mut join_pins,
                            b"binding",
                            alice_net_id,
                        )
                        .await
                },
                async {
                    let mut s_app = s_app;
                    run_approver(
                        &mut s_app,
                        wrong_net_id,
                        &code,
                        &alice,
                        &store,
                        &mut app_pins,
                        MemberRole::Editor,
                        b"binding",
                    )
                    .await
                }
            );
            assert!(ar.is_err());
            assert!(jr.is_err());
        }

        // Joiner must reject if authenticated_server_net_id != Add author's net_key.
        {
            let mut offer = PairingOffer::new();
            let code = offer.code.clone();
            let mut join_pins = BTreeMap::new();
            let mut app_pins = BTreeMap::new();
            let (mut s_join, mut s_app) = tokio::io::duplex(64 * 1024);
            let (jr, ar) = tokio::join!(
                offer.run_joiner_verified(
                    &mut s_join,
                    &bob,
                    "bob".into(),
                    &mut join_pins,
                    b"binding",
                    wrong_peer.net_id(),
                ),
                run_approver(
                    &mut s_app,
                    bob.net_id(),
                    &code,
                    &alice,
                    &store,
                    &mut app_pins,
                    MemberRole::Editor,
                    b"binding",
                )
            );
            assert!(ar.is_ok());
            assert!(matches!(jr, Err(SyncError::Rejected(_))));
            // Pins must not be updated on rejection.
            assert!(join_pins.is_empty());
        }
    }

    #[tokio::test]
    async fn run_approver_re_resolves_under_lock_on_concurrent_member_op_and_exchanges_sync_addrs() {
        use nyx_core::frame::EpochBundle;
        use std::sync::Arc;
        use tokio::sync::Notify;

        let rec = RecoveryRoot::generate();
        let alice = DeviceIdentity::generate();
        let (create, vid, k0) =
            SignedFrame::create_vault(&alice, &rec, "race-vault".into(), "alice".into()).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(VaultStore::open(dir.path(), vid).unwrap());
        store.append_member_frame(&create).unwrap();

        let bob = DeviceIdentity::generate();
        let mut offer = PairingOffer::new();
        let code = offer.code.clone();

        // Proxy between joiner and approver that pauses right after approver sends Step 2
        // (ConsentChallenge) and before joiner's Step 3 (ConsentReply) reaches approver.
        let (mut j_end, mut p_join) = tokio::io::duplex(64 * 1024);
        let (mut p_app, mut a_end) = tokio::io::duplex(64 * 1024);

        let paused_before_consent = Arc::new(Notify::new());
        let resume_consent = Arc::new(Notify::new());
        let paused_bg = paused_before_consent.clone();
        let resume_bg = resume_consent.clone();

        let proxy = tokio::spawn(async move {
            async fn fwd_one(
                r: &mut tokio::io::DuplexStream,
                w: &mut tokio::io::DuplexStream,
            ) -> std::io::Result<()> {
                let mut len_buf = [0u8; 4];
                r.read_exact(&mut len_buf).await?;
                let len = u32::from_le_bytes(len_buf) as usize;
                let mut payload = vec![0u8; len];
                r.read_exact(&mut payload).await?;
                w.write_all(&len_buf).await?;
                w.write_all(&payload).await?;
                w.flush().await?;
                Ok(())
            }

            // SPAKE2 + confirm + Step 1 JoinRequest + Step 2 ConsentChallenge
            fwd_one(&mut p_join, &mut p_app).await.unwrap(); // msg_a
            fwd_one(&mut p_app, &mut p_join).await.unwrap(); // msg_b
            fwd_one(&mut p_join, &mut p_app).await.unwrap(); // confirm_a
            fwd_one(&mut p_app, &mut p_join).await.unwrap(); // confirm_b
            fwd_one(&mut p_join, &mut p_app).await.unwrap(); // Step 1 JoinRequest
            fwd_one(&mut p_app, &mut p_join).await.unwrap(); // Step 2 ConsentChallenge

            // Hold Step 3 ConsentReply until the concurrent member op finishes!
            paused_bg.notify_one();
            resume_bg.notified().await;

            // Forward ConsentReply and remaining Welcome chunks bidirectionally.
            let _ = tokio::io::copy_bidirectional(&mut p_join, &mut p_app).await;
        });

        let alice_sync_addrs = vec!["127.0.0.1:47475".to_string()];
        let bob_sync_addrs = vec!["127.0.0.1:48485".to_string()];
        let store_bg = store.clone();
        let alice_seed = *alice.seed_bytes();

        let concurrent_op = tokio::spawn(async move {
            paused_before_consent.notified().await;
            let alice_op = DeviceIdentity::from_seed(alice_seed);
            let locked = store_bg.lock_exclusive().unwrap();
            let mf = locked.read_member_frames().unwrap();
            let m = MembershipState::resolve_with_pins(Some(vid), &mf, &BTreeMap::new()).unwrap();
            let recipients = m.active_kem_recipients();
            let (ep1, _) = EpochBundle::mint(
                m.current_epoch() + 1,
                &recipients,
                Some((m.current_epoch_id, &*k0)),
            )
            .unwrap();
            let rot = SignedFrame::sign_device(
                &alice_op,
                vid,
                m.next_seq(alice_op.sign_id()).unwrap(),
                m.heads.iter().copied().collect(),
                FrameBody::Member(MemberOp::RotateEpoch { new_epoch: ep1 }),
            )
            .unwrap();
            locked.append_member_frame(&rot).unwrap();
            drop(locked);
            resume_consent.notify_one();
        });

        let mut join_pins = BTreeMap::new();
        let mut app_pins = BTreeMap::new();
        let (jr, ar) = tokio::join!(
            offer.run_joiner_verified_with_addrs(
                &mut j_end,
                &bob,
                "bob".into(),
                &bob_sync_addrs,
                &mut join_pins,
                b"binding",
                alice.net_id(),
            ),
            run_approver_with_addrs(
                &mut a_end,
                bob.net_id(),
                &code,
                &alice,
                &store,
                &mut app_pins,
                MemberRole::Editor,
                b"binding",
                &alice_sync_addrs,
            )
        );
        concurrent_op.await.unwrap();
        proxy.abort();

        let welcome = jr.expect("joiner must succeed despite concurrent member op");
        let (member, device_name, received_bob_addrs) =
            ar.expect("approver must succeed without seq collision");
        assert_eq!(member.sign_key, bob.sign_id());
        assert_eq!(device_name, "bob");
        assert_eq!(welcome.approver_sync_addrs, alice_sync_addrs);
        assert_eq!(received_bob_addrs, bob_sync_addrs);

        // Verify ZERO equivocation / fraud proofs and monotonic seqs on disk!
        let final_members = store.read_member_frames().unwrap();
        let final_state =
            MembershipState::resolve_with_pins(Some(vid), &final_members, &BTreeMap::new())
                .unwrap();
        assert!(
            final_state.fraud_proofs.is_empty(),
            "concurrent pairing + rotate must never cause equivocation: {:?}",
            final_state.fraud_proofs
        );
        assert_eq!(final_state.current_epoch(), 1);
        assert_eq!(final_state.role_of(bob.sign_id()), Some(MemberRole::Editor));
        let bob_keys = final_state.derive_epoch_keys(bob.kem_secret());
        assert!(
            bob_keys.contains_key(&final_state.current_epoch_id),
            "Add frame must wrap the newly rotated epoch 1 key to Bob"
        );
    }
}
