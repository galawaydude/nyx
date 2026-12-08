#![forbid(unsafe_code)]

//! Transport-authenticated, membership-gated, chunked sync protocol (fixes C4 & H11).
//!
//! - Peer identity (`authenticated_peer_net_id`) MUST come from the authenticated transport
//!   (mutual TLS/QUIC), NEVER from a self-declared Hello field.
//! - Unrecognized peers receive ZERO frames until they prove admission via verified member frames
//!   checked in memory against the pinned `vault_id`.
//! - Frames stream in bounded chunks (`<= 4 MiB` per batch) so large attachments sync cleanly.

use crate::{Result, SyncError};
use nyx_core::frame::{FrameHash, SignedFrame, VaultId};
use nyx_core::membership::MembershipState;
use nyx_crypto::keys::KeyId;
use nyx_store::vault_store::VaultStore;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub const MAX_WIRE_MSG: usize = 16 * 1024 * 1024;
const CHUNK_TARGET_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_SESSION_BYTES: usize = 128 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum SyncMsg {
    Hello {
        vault_id: VaultId,
        known_member_hashes: Vec<FrameHash>,
    },
    MemberChunk {
        frames: Vec<SignedFrame>,
    },
    MemberEnd,
    DataHave {
        known_data_hashes: Vec<FrameHash>,
    },
    DataChunk {
        frames: Vec<SignedFrame>,
    },
    DataEnd,
    Done,
    Reject {
        reason: String,
    },
}

#[derive(Debug, Clone, Default)]
pub struct SyncStats {
    pub members_received: usize,
    pub members_sent: usize,
    pub data_received: usize,
    pub data_sent: usize,
}

async fn write_msg<W: AsyncWrite + Unpin>(w: &mut W, msg: &SyncMsg) -> Result<()> {
    let mut buf = Vec::new();
    ciborium::into_writer(msg, &mut buf).map_err(|e| SyncError::Codec(e.to_string()))?;
    let len = u32::try_from(buf.len()).map_err(|_| SyncError::Codec("msg too big".into()))?;
    w.write_all(&len.to_le_bytes()).await?;
    w.write_all(&buf).await?;
    w.flush().await?;
    Ok(())
}

async fn read_msg<R: AsyncRead + Unpin>(r: &mut R) -> Result<SyncMsg> {
    let mut len_buf = [0u8; 4];
    r.read_exact(&mut len_buf).await?;
    let len = u32::from_le_bytes(len_buf) as usize;
    if len > MAX_WIRE_MSG {
        return Err(SyncError::Codec("wire message exceeds limit".into()));
    }
    let mut buf = vec![0u8; len];
    r.read_exact(&mut buf).await?;
    ciborium::from_reader(buf.as_slice()).map_err(|e| SyncError::Codec(e.to_string()))
}

async fn send_chunked_members<W: AsyncWrite + Unpin>(
    w: &mut W,
    frames: &[SignedFrame],
) -> Result<()> {
    let mut batch = Vec::new();
    let mut batch_bytes = 0usize;
    for f in frames {
        let est = f.raw_payload.len() + f.signature.len() + 64;
        if !batch.is_empty() && batch_bytes + est > CHUNK_TARGET_BYTES {
            write_msg(w, &SyncMsg::MemberChunk { frames: std::mem::take(&mut batch) }).await?;
            batch_bytes = 0;
        }
        batch.push(f.clone());
        batch_bytes += est;
    }
    if !batch.is_empty() {
        write_msg(w, &SyncMsg::MemberChunk { frames: batch }).await?;
    }
    write_msg(w, &SyncMsg::MemberEnd).await
}

async fn recv_chunked_members<R: AsyncRead + Unpin>(r: &mut R) -> Result<Vec<SignedFrame>> {
    let mut out = Vec::new();
    let mut total_bytes = 0usize;
    loop {
        match read_msg(r).await? {
            SyncMsg::MemberChunk { frames } => {
                for f in frames {
                    total_bytes = total_bytes.saturating_add(f.raw_payload.len() + f.signature.len());
                    if total_bytes > MAX_SESSION_BYTES {
                        return Err(SyncError::Rejected("member sync exceeds session byte cap".into()));
                    }
                    out.push(f);
                }
            }
            SyncMsg::MemberEnd => return Ok(out),
            SyncMsg::Reject { reason } => return Err(SyncError::Rejected(reason)),
            _ => return Err(SyncError::Rejected("unexpected message during member sync".into())),
        }
    }
}

async fn send_chunked_data<W: AsyncWrite + Unpin>(
    w: &mut W,
    frames: &[SignedFrame],
) -> Result<()> {
    let mut batch = Vec::new();
    let mut batch_bytes = 0usize;
    for f in frames {
        let est = f.raw_payload.len() + f.signature.len() + 64;
        if !batch.is_empty() && batch_bytes + est > CHUNK_TARGET_BYTES {
            write_msg(w, &SyncMsg::DataChunk { frames: std::mem::take(&mut batch) }).await?;
            batch_bytes = 0;
        }
        batch.push(f.clone());
        batch_bytes += est;
    }
    if !batch.is_empty() {
        write_msg(w, &SyncMsg::DataChunk { frames: batch }).await?;
    }
    write_msg(w, &SyncMsg::DataEnd).await
}

async fn recv_chunked_data<R: AsyncRead + Unpin>(r: &mut R) -> Result<Vec<SignedFrame>> {
    let mut out = Vec::new();
    let mut total_bytes = 0usize;
    loop {
        match read_msg(r).await? {
            SyncMsg::DataChunk { frames } => {
                for f in frames {
                    total_bytes = total_bytes.saturating_add(f.raw_payload.len() + f.signature.len());
                    if total_bytes > MAX_SESSION_BYTES {
                        return Err(SyncError::Rejected("data sync exceeds session byte cap".into()));
                    }
                    out.push(f);
                }
            }
            SyncMsg::DataEnd => return Ok(out),
            SyncMsg::Reject { reason } => return Err(SyncError::Rejected(reason)),
            _ => return Err(SyncError::Rejected("unexpected message during data sync".into())),
        }
    }
}

/// Run one bidirectional sync session over `stream`.
/// `authenticated_peer_net_id` MUST come from the authenticated transport layer (never self-declared).
/// `pinned_recovery_rotations` is consulted and updated with any newly accepted conflict-free rotation.
pub async fn run_sync_session<S>(
    stream: &mut S,
    authenticated_peer_net_id: KeyId,
    store: &VaultStore,
    pinned_recovery_rotations: &mut BTreeMap<KeyId, FrameHash>,
    is_initiator: bool,
) -> Result<SyncStats>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut stats = SyncStats::default();
    let vid = store.vault_id();
    let local_members = store.read_member_frames()?;
    let local_membership =
        MembershipState::resolve_with_pins(Some(vid), &local_members, pinned_recovery_rotations)?;
    for (old_rec, rot_h) in &local_membership.accepted_recovery_rotations {
        if !local_membership.fraud_proofs.iter().any(|fp| fp.author == *old_rec) {
            pinned_recovery_rotations.entry(*old_rec).or_insert(*rot_h);
        }
    }
    let peer_already_active = local_membership.is_active_net_peer(authenticated_peer_net_id);

    // C4: If peer is NOT an active member locally, refuse immediately without leaking vault metadata!
    if !peer_already_active {
        drop(
            write_msg(
                stream,
                &SyncMsg::Reject {
                    reason: "peer is not an active member".into(),
                },
            )
            .await,
        );
        return Err(SyncError::Rejected("peer is not an active member".into()));
    }

    let mut local_member_set: BTreeSet<FrameHash> = local_members.iter().map(SignedFrame::hash).collect();
    let hello = SyncMsg::Hello {
        vault_id: vid,
        known_member_hashes: local_member_set.iter().copied().collect(),
    };

    // Responder validates peer Hello (vault_id == vid) BEFORE leaking local Hello!
    let peer_member_set = if is_initiator {
        write_msg(stream, &hello).await?;
        match read_msg(stream).await? {
            SyncMsg::Hello {
                vault_id,
                known_member_hashes,
            } => {
                if vault_id != vid {
                    drop(
                        write_msg(
                            stream,
                            &SyncMsg::Reject {
                                reason: "vault mismatch".into(),
                            },
                        )
                        .await,
                    );
                    return Err(SyncError::Rejected("vault mismatch".into()));
                }
                known_member_hashes.into_iter().collect::<BTreeSet<_>>()
            }
            SyncMsg::Reject { reason } => return Err(SyncError::Rejected(reason)),
            _ => return Err(SyncError::Rejected("expected Hello".into())),
        }
    } else {
        let set = match read_msg(stream).await? {
            SyncMsg::Hello {
                vault_id,
                known_member_hashes,
            } => {
                if vault_id != vid {
                    drop(
                        write_msg(
                            stream,
                            &SyncMsg::Reject {
                                reason: "vault mismatch".into(),
                            },
                        )
                        .await,
                    );
                    return Err(SyncError::Rejected("vault mismatch".into()));
                }
                known_member_hashes.into_iter().collect::<BTreeSet<_>>()
            }
            SyncMsg::Reject { reason } => return Err(SyncError::Rejected(reason)),
            _ => return Err(SyncError::Rejected("expected Hello".into())),
        };
        write_msg(stream, &hello).await?;
        set
    };

    let members_to_send: Vec<SignedFrame> = local_members
        .iter()
        .filter(|f| !peer_member_set.contains(&f.hash()))
        .cloned()
        .collect();

    let incoming_members = if is_initiator {
        stats.members_sent = members_to_send.len();
        send_chunked_members(stream, &members_to_send).await?;
        recv_chunked_members(stream).await?
    } else {
        // Responder receives, validates, merges, and checks post-merge membership BEFORE sending!
        recv_chunked_members(stream).await?
    };

    // C4: Buffer and validate ALL incoming member frames IN MEMORY before persisting a single byte!
    let mut validated_incoming = Vec::new();
    for f in incoming_members {
        let Ok((h, payload)) = f.verify_and_decode() else {
            continue;
        };
        if !matches!(payload.body, nyx_core::frame::FrameBody::Member(_)) {
            continue;
        }
        // Only accept non-Create frames matching our pinned vault_id
        if payload.vault_id != vid && h != local_membership.genesis_hash {
            continue;
        }
        if !local_member_set.contains(&h) {
            validated_incoming.push(f);
        }
    }

    // Recompute merged membership in memory first with device-local recovery pins!
    let mut candidate_all = local_members;
    candidate_all.extend(validated_incoming.iter().cloned());
    let merged_membership =
        MembershipState::resolve_with_pins(Some(vid), &candidate_all, pinned_recovery_rotations)?;
    for (old_rec, rot_h) in &merged_membership.accepted_recovery_rotations {
        if !merged_membership.fraud_proofs.iter().any(|fp| fp.author == *old_rec) {
            pinned_recovery_rotations.entry(*old_rec).or_insert(*rot_h);
        }
    }

    // Persist validated member frames (including any Remove that legitimately revoked the peer).
    for f in &validated_incoming {
        let h = f.hash();
        if local_member_set.insert(h) {
            store.append_member_frame(f)?;
            stats.members_received += 1;
        }
    }

    // Enforce post-merge membership gate BEFORE responder sends member frames OR either side sends data!
    if !merged_membership.is_active_net_peer(authenticated_peer_net_id) {
        drop(
            write_msg(
                stream,
                &SyncMsg::Reject {
                    reason: "peer revoked in merged membership".into(),
                },
            )
            .await,
        );
        return Err(SyncError::Rejected("peer revoked in merged membership".into()));
    }

    if !is_initiator {
        stats.members_sent = members_to_send.len();
        send_chunked_members(stream, &members_to_send).await?;
    }

    // H1/C4: Never stream encrypted vault data frames to BrokerOnly peers!
    let peer_can_read_data = merged_membership
        .active_members
        .values()
        .any(|r| r.bundle.net_key == authenticated_peer_net_id && r.role.can_read_raw_secrets());

    if peer_can_read_data {
        // Phase 2: Exchange data frames in bounded chunks.
        let local_data = store.read_data_frames()?;
        let mut local_data_set: BTreeSet<FrameHash> = local_data.iter().map(SignedFrame::hash).collect();

        let have_msg = SyncMsg::DataHave {
            known_data_hashes: local_data_set.iter().copied().collect(),
        };
        let peer_data_set: BTreeSet<FrameHash> = if is_initiator {
            write_msg(stream, &have_msg).await?;
            match read_msg(stream).await? {
                SyncMsg::DataHave { known_data_hashes } => known_data_hashes.into_iter().collect(),
                SyncMsg::Done => return Ok(stats),
                SyncMsg::Reject { reason } => return Err(SyncError::Rejected(reason)),
                _ => return Err(SyncError::Rejected("expected DataHave".into())),
            }
        } else {
            match read_msg(stream).await? {
                SyncMsg::DataHave { known_data_hashes } => {
                    write_msg(stream, &have_msg).await?;
                    known_data_hashes.into_iter().collect()
                }
                SyncMsg::Done => {
                    write_msg(stream, &SyncMsg::Done).await?;
                    return Ok(stats);
                }
                SyncMsg::Reject { reason } => return Err(SyncError::Rejected(reason)),
                _ => return Err(SyncError::Rejected("expected DataHave".into())),
            }
        };

        let data_to_send: Vec<SignedFrame> = local_data
            .iter()
            .filter(|f| !peer_data_set.contains(&f.hash()))
            .cloned()
            .collect();
        stats.data_sent = data_to_send.len();

        let incoming_data = if is_initiator {
            send_chunked_data(stream, &data_to_send).await?;
            recv_chunked_data(stream).await?
        } else {
            let d = recv_chunked_data(stream).await?;
            send_chunked_data(stream, &data_to_send).await?;
            d
        };

        for f in incoming_data {
            let Ok((h, payload)) = f.verify_and_decode() else {
                continue;
            };
            if payload.vault_id != vid || !matches!(payload.body, nyx_core::frame::FrameBody::Data(_)) {
                continue;
            }
            let known_author = merged_membership.active_members.contains_key(&payload.author)
                || merged_membership.removed_members.contains(&payload.author)
                || merged_membership.recovery_root.sign_key == payload.author
                || merged_membership.retired_recovery_keys.contains(&payload.author);
            if !known_author {
                continue;
            }
            if local_data_set.insert(h) {
                store.append_data_frame(&f)?;
                stats.data_received += 1;
            }
        }
    }

    if is_initiator {
        write_msg(stream, &SyncMsg::Done).await?;
        match read_msg(stream).await? {
            SyncMsg::Done => {}
            SyncMsg::Reject { reason } => return Err(SyncError::Rejected(reason)),
            _ => return Err(SyncError::Rejected("expected Done".into())),
        }
    } else {
        match read_msg(stream).await? {
            SyncMsg::Done | SyncMsg::DataHave { .. } => {}
            SyncMsg::Reject { reason } => return Err(SyncError::Rejected(reason)),
            _ => return Err(SyncError::Rejected("expected Done".into())),
        }
        write_msg(stream, &SyncMsg::Done).await?;
    }

    Ok(stats)
}

#[cfg(test)]
mod tests {
    use super::*;
    use nyx_core::frame::{FrameBody, MemberOp, MemberRole, sign_join_consent};
    use nyx_core::item::{DataOp, FieldValue, ItemId, ItemKind};
    use nyx_crypto::keys::{DeviceIdentity, RecoveryRoot};

    #[tokio::test]
    async fn broker_only_and_owner_sync_symmetric_without_leaking_data() {
        let rec = RecoveryRoot::generate();
        let alice = DeviceIdentity::generate();
        let bob = DeviceIdentity::generate();

        let (create, vid, k0) =
            SignedFrame::create_vault(&alice, &rec, "v".into(), "alice".into()).unwrap();
        let m0 =
            MembershipState::resolve_for_vault(Some(vid), std::slice::from_ref(&create)).unwrap();
        let consent = sign_join_consent(&bob, vid, MemberRole::BrokerOnly);
        let add_bob = SignedFrame::sign_device(
            &alice,
            vid,
            2,
            vec![create.hash()],
            FrameBody::Member(MemberOp::Add {
                member: bob.public_bundle(),
                role: MemberRole::BrokerOnly,
                device_name: "bob".into(),
                join_consent: consent,
                rewrap: None,
            }),
        )
        .unwrap();

        let d1 = SignedFrame::sign_data_ops(
            &alice,
            vid,
            1,
            vec![],
            vec![add_bob.hash()],
            m0.current_epoch_id,
            &k0,
            &[DataOp::CreateItem {
                id: ItemId::random(),
                kind: ItemKind::Login,
                title: "Secret".into(),
                fields: BTreeMap::from([("pw".into(), FieldValue::secret("topsecret"))]),
                tags: vec![],
                favorite: false,
                created_day: None,
                expires_day: None,
                rotation_days: None,
            }],
        )
        .unwrap();

        let dir_a = tempfile::tempdir().unwrap();
        let dir_b = tempfile::tempdir().unwrap();
        let store_a = VaultStore::open(dir_a.path(), vid).unwrap();
        store_a.append_member_frame(&create).unwrap();
        store_a.append_member_frame(&add_bob).unwrap();
        store_a.append_data_frame(&d1).unwrap();

        let store_b = VaultStore::open(dir_b.path(), vid).unwrap();
        store_b.append_member_frame(&create).unwrap();
        store_b.append_member_frame(&add_bob).unwrap();

        // 1. BrokerOnly (bob) as initiator, Owner (alice) as responder
        {
            let (mut s_bob, mut s_alice) = tokio::io::duplex(64 * 1024);
            let mut pins_a = BTreeMap::new();
            let mut pins_b = BTreeMap::new();
            let (res_b, res_a) = tokio::join!(
                run_sync_session(&mut s_bob, alice.net_id(), &store_b, &mut pins_b, true),
                run_sync_session(&mut s_alice, bob.net_id(), &store_a, &mut pins_a, false),
            );
            let st_b = res_b.expect("BrokerOnly initiator sync must succeed");
            let st_a = res_a.expect("Owner responder sync must succeed");
            assert_eq!(st_b.data_received, 0);
            assert_eq!(st_a.data_sent, 0);
            assert!(store_b.read_data_frames().unwrap().is_empty());
        }

        // 2. Owner (alice) as initiator, BrokerOnly (bob) as responder
        {
            let (mut s_alice, mut s_bob) = tokio::io::duplex(64 * 1024);
            let mut pins_a = BTreeMap::new();
            let mut pins_b = BTreeMap::new();
            let (res_a, res_b) = tokio::join!(
                run_sync_session(&mut s_alice, bob.net_id(), &store_a, &mut pins_a, true),
                run_sync_session(&mut s_bob, alice.net_id(), &store_b, &mut pins_b, false),
            );
            let st_a = res_a.expect("Owner initiator sync must succeed");
            let st_b = res_b.expect("BrokerOnly responder sync must succeed");
            assert_eq!(st_a.data_sent, 0);
            assert_eq!(st_b.data_received, 0);
            assert!(store_b.read_data_frames().unwrap().is_empty());
        }
    }
}
