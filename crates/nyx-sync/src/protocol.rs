#![forbid(unsafe_code)]

//! Membership-before-data sync protocol over any async byte stream (QUIC, TCP, Unix, in-memory duplex).

use crate::{Result, SyncError};
use nyx_core::frame::{FrameHash, SignedFrame, VaultId};
use nyx_core::membership::MembershipState;
use nyx_crypto::keys::KeyId;
use nyx_store::vault_store::VaultStore;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

const MAX_WIRE_MSG: usize = 32 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum SyncMsg {
    Hello {
        vault_id: VaultId,
        peer_net_id: KeyId,
        known_member_hashes: Vec<FrameHash>,
    },
    MemberBatch {
        frames: Vec<SignedFrame>,
    },
    DataHave {
        known_data_hashes: Vec<FrameHash>,
    },
    DataBatch {
        frames: Vec<SignedFrame>,
    },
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

/// Persist frames in geometric prefix batches (`1, 2, 4, 8, ...`) so interrupted transfers
/// always make durable forward progress.
fn commit_geometric<F>(frames: &[SignedFrame], mut persist: F) -> Result<usize>
where
    F: FnMut(&SignedFrame) -> Result<bool>,
{
    let mut committed = 0usize;
    let mut batch_cap = 1usize;
    let mut idx = 0usize;
    while idx < frames.len() {
        let end = (idx + batch_cap).min(frames.len());
        for f in &frames[idx..end] {
            if persist(f)? {
                committed += 1;
            }
        }
        idx = end;
        batch_cap = batch_cap.saturating_mul(2).min(64);
    }
    Ok(committed)
}

/// Run one bidirectional sync session over `stream`, enforcing membership-before-data gating.
pub async fn run_sync_session<S>(
    stream: &mut S,
    my_net_id: KeyId,
    store: &VaultStore,
    is_initiator: bool,
) -> Result<SyncStats>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut stats = SyncStats::default();
    let local_members = store.read_member_frames()?;
    let mut local_member_set: BTreeSet<FrameHash> = BTreeSet::new();
    for f in &local_members {
        local_member_set.insert(f.hash()?);
    }

    let hello = SyncMsg::Hello {
        vault_id: store.vault_id(),
        peer_net_id: my_net_id,
        known_member_hashes: local_member_set.iter().copied().collect(),
    };

    // Phase 1: Exchange Hello & sync membership BEFORE any data leaves the device.
    let peer_hello = if is_initiator {
        write_msg(stream, &hello).await?;
        read_msg(stream).await?
    } else {
        let m = read_msg(stream).await?;
        write_msg(stream, &hello).await?;
        m
    };

    let (peer_net_id, peer_member_set) = match peer_hello {
        SyncMsg::Hello {
            vault_id,
            peer_net_id,
            known_member_hashes,
        } => {
            if vault_id != store.vault_id() {
                let _ = write_msg(
                    stream,
                    &SyncMsg::Reject {
                        reason: "vault mismatch".into(),
                    },
                )
                .await;
                return Err(SyncError::Rejected("vault mismatch".into()));
            }
            (peer_net_id, known_member_hashes.into_iter().collect::<BTreeSet<_>>())
        }
        SyncMsg::Reject { reason } => return Err(SyncError::Rejected(reason)),
        _ => return Err(SyncError::Rejected("expected Hello".into())),
    };

    // Determine missing member frames to send to peer.
    let mut members_to_send = Vec::new();
    for f in &local_members {
        let h = f.hash()?;
        if !peer_member_set.contains(&h) {
            members_to_send.push(f.clone());
        }
    }
    stats.members_sent = members_to_send.len();

    let incoming_members = if is_initiator {
        write_msg(
            stream,
            &SyncMsg::MemberBatch {
                frames: members_to_send,
            },
        )
        .await?;
        read_msg(stream).await?
    } else {
        let m = read_msg(stream).await?;
        write_msg(
            stream,
            &SyncMsg::MemberBatch {
                frames: members_to_send,
            },
        )
        .await?;
        m
    };

    if let SyncMsg::MemberBatch { frames } = incoming_members {
        stats.members_received = commit_geometric(&frames, |f| {
            let h = f.verify()?;
            if local_member_set.insert(h) {
                store.append_member_frame(f)?;
                Ok(true)
            } else {
                Ok(false)
            }
        })?;
    } else if let SyncMsg::Reject { reason } = incoming_members {
        return Err(SyncError::Rejected(reason));
    }

    // Recompute authoritative membership state and enforce the transport gate!
    let all_members = store.read_member_frames()?;
    let membership = MembershipState::resolve(&all_members)?;
    if !membership.is_active_net_peer(peer_net_id) {
        let _ = write_msg(
            stream,
            &SyncMsg::Reject {
                reason: "peer is not an active member".into(),
            },
        )
        .await;
        return Err(SyncError::Rejected("peer is not an active member".into()));
    }

    // Phase 2: Peer is verified active; exchange data frame hashes & stream missing data.
    let local_data = store.read_data_frames()?;
    let mut local_data_set: BTreeSet<FrameHash> = BTreeSet::new();
    for f in &local_data {
        local_data_set.insert(f.hash()?);
    }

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

    let mut data_to_send = Vec::new();
    for f in &local_data {
        let h = f.hash()?;
        if !peer_data_set.contains(&h) {
            data_to_send.push(f.clone());
        }
    }
    stats.data_sent = data_to_send.len();

    let incoming_data = if is_initiator {
        write_msg(
            stream,
            &SyncMsg::DataBatch {
                frames: data_to_send,
            },
        )
        .await?;
        read_msg(stream).await?
    } else {
        let m = read_msg(stream).await?;
        write_msg(
            stream,
            &SyncMsg::DataBatch {
                frames: data_to_send,
            },
        )
        .await?;
        m
    };

    if let SyncMsg::DataBatch { frames } = incoming_data {
        stats.data_received = commit_geometric(&frames, |f| {
            let h = f.verify()?;
            if local_data_set.insert(h) {
                store.append_data_frame(f)?;
                Ok(true)
            } else {
                Ok(false)
            }
        })?;
    } else if let SyncMsg::Reject { reason } = incoming_data {
        return Err(SyncError::Rejected(reason));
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
