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
use std::collections::BTreeSet;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

const MAX_WIRE_MSG: usize = 16 * 1024 * 1024;
const CHUNK_TARGET_BYTES: usize = 4 * 1024 * 1024;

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
    loop {
        match read_msg(r).await? {
            SyncMsg::MemberChunk { frames } => out.extend(frames),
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
    loop {
        match read_msg(r).await? {
            SyncMsg::DataChunk { frames } => out.extend(frames),
            SyncMsg::DataEnd => return Ok(out),
            SyncMsg::Reject { reason } => return Err(SyncError::Rejected(reason)),
            _ => return Err(SyncError::Rejected("unexpected message during data sync".into())),
        }
    }
}

/// Run one bidirectional sync session over `stream`.
/// `authenticated_peer_net_id` MUST come from the authenticated transport layer (never self-declared).
pub async fn run_sync_session<S>(
    stream: &mut S,
    authenticated_peer_net_id: KeyId,
    store: &VaultStore,
    is_initiator: bool,
) -> Result<SyncStats>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut stats = SyncStats::default();
    let vid = store.vault_id();
    let local_members = store.read_member_frames()?;
    let local_membership = MembershipState::resolve_for_vault(Some(vid), &local_members)?;
    let peer_already_active = local_membership.is_active_net_peer(authenticated_peer_net_id);

    // C4: If peer is NOT an active member locally, refuse immediately without leaking vault metadata!
    // (A brand-new device joins via SPAKE2 pairing first, or an existing peer pushes its Add first.)
    if !peer_already_active {
        let _ = write_msg(
            stream,
            &SyncMsg::Reject {
                reason: "peer is not an active member".into(),
            },
        )
        .await;
        return Err(SyncError::Rejected("peer is not an active member".into()));
    }

    let mut local_member_set: BTreeSet<FrameHash> = local_members.iter().map(SignedFrame::hash).collect();
    let hello = SyncMsg::Hello {
        vault_id: vid,
        known_member_hashes: local_member_set.iter().copied().collect(),
    };

    let peer_hello = if is_initiator {
        write_msg(stream, &hello).await?;
        read_msg(stream).await?
    } else {
        let m = read_msg(stream).await?;
        write_msg(stream, &hello).await?;
        m
    };

    let peer_member_set = match peer_hello {
        SyncMsg::Hello {
            vault_id,
            known_member_hashes,
        } => {
            if vault_id != vid {
                let _ = write_msg(
                    stream,
                    &SyncMsg::Reject {
                        reason: "vault mismatch".into(),
                    },
                )
                .await;
                return Err(SyncError::Rejected("vault mismatch".into()));
            }
            known_member_hashes.into_iter().collect::<BTreeSet<_>>()
        }
        SyncMsg::Reject { reason } => return Err(SyncError::Rejected(reason)),
        _ => return Err(SyncError::Rejected("expected Hello".into())),
    };

    let members_to_send: Vec<SignedFrame> = local_members
        .iter()
        .filter(|f| !peer_member_set.contains(&f.hash()))
        .cloned()
        .collect();
    stats.members_sent = members_to_send.len();

    let incoming_members = if is_initiator {
        send_chunked_members(stream, &members_to_send).await?;
        recv_chunked_members(stream).await?
    } else {
        let m = recv_chunked_members(stream).await?;
        send_chunked_members(stream, &members_to_send).await?;
        m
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

    // Recompute merged membership in memory first!
    let mut candidate_all = local_members;
    candidate_all.extend(validated_incoming.iter().cloned());
    let merged_membership = MembershipState::resolve_for_vault(Some(vid), &candidate_all)?;

    // Persist validated member frames (including any Remove that legitimately revoked the peer).
    for f in &validated_incoming {
        let h = f.hash();
        if local_member_set.insert(h) {
            store.append_member_frame(f)?;
            stats.members_received += 1;
        }
    }

    // Enforce post-merge membership gate BEFORE exchanging ANY data frames!
    if !merged_membership.is_active_net_peer(authenticated_peer_net_id) {
        let _ = write_msg(
            stream,
            &SyncMsg::Reject {
                reason: "peer revoked in merged membership".into(),
            },
        )
        .await;
        return Err(SyncError::Rejected("peer revoked in merged membership".into()));
    }

    // Phase 2: Exchange data frames in bounded chunks.
    let local_data = store.read_data_frames()?;
    let mut local_data_set: BTreeSet<FrameHash> = local_data.iter().map(SignedFrame::hash).collect();

    let have_msg = SyncMsg::DataHave {
        known_data_hashes: local_data_set.iter().copied().collect(),
    };
    let peer_have = if is_initiator {
        write_msg(stream, &have_msg).await?;
        read_msg(stream).await?
    } else {
        let m = read_msg(stream).await?;
        write_msg(stream, &have_msg).await?;
        m
    };

    let peer_data_set: BTreeSet<FrameHash> = match peer_have {
        SyncMsg::DataHave { known_data_hashes } => known_data_hashes.into_iter().collect(),
        SyncMsg::Reject { reason } => return Err(SyncError::Rejected(reason)),
        _ => return Err(SyncError::Rejected("expected DataHave".into())),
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
        if payload.vault_id != vid {
            continue;
        }
        if local_data_set.insert(h) {
            store.append_data_frame(&f)?;
            stats.data_received += 1;
        }
    }

    if is_initiator {
        write_msg(stream, &SyncMsg::Done).await?;
        let _ = read_msg(stream).await?;
    } else {
        let _ = read_msg(stream).await?;
        write_msg(stream, &SyncMsg::Done).await?;
    }

    Ok(stats)
}
