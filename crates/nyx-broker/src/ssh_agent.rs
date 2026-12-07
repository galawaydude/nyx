#![forbid(unsafe_code)]

//! Ephemeral OpenSSH Agent Broker (`SSH_AUTH_SOCK`) for Ed25519 vault keys.
//!
//! Child processes and AI agents can authenticate to Git/SSH servers using vault keys
//! without private key material ever leaving memory or touching disk.

use crate::proc_guard::{ProcId, is_descendant_checked};
use crate::Result;
use ed25519_dalek::{Signer, SigningKey};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixListener;
use tokio::sync::oneshot;

const SSH_AGENT_FAILURE: u8 = 5;
const SSH_AGENTC_REQUEST_IDENTITIES: u8 = 11;
const SSH_AGENT_IDENTITIES_ANSWER: u8 = 12;
const SSH_AGENTC_SIGN_REQUEST: u8 = 13;
const SSH_AGENT_SIGN_RESPONSE: u8 = 14;

pub struct BrokeredSshKey {
    pub comment: String,
    pub signing_key: SigningKey,
}

impl BrokeredSshKey {
    /// Wire-format OpenSSH `ssh-ed25519` public key blob.
    pub fn public_key_blob(&self) -> Vec<u8> {
        let mut out = Vec::new();
        write_ssh_string(&mut out, b"ssh-ed25519");
        write_ssh_string(&mut out, self.signing_key.verifying_key().as_bytes());
        out
    }
}

pub type SshSignAudit = Arc<dyn Fn(&str, Option<u32>) + Send + Sync>;

pub struct RunningSshAgent {
    pub socket_path: PathBuf,
    shutdown_tx: Option<oneshot::Sender<()>>,
}

impl RunningSshAgent {
    pub fn shutdown(mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        let _ = std::fs::remove_file(&self.socket_path);
    }
}

impl Drop for RunningSshAgent {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        let _ = std::fs::remove_file(&self.socket_path);
    }
}

/// Bind a `0600` Unix socket inside a private `0700` parent directory speaking OpenSSH agent
/// protocol for `keys`, enforcing `SO_PEERCRED` UID + optional process-tree ancestry.
pub async fn start_ssh_agent(
    socket_path: impl AsRef<Path>,
    keys: Vec<BrokeredSshKey>,
    allowed_root: Option<ProcId>,
    audit: Option<SshSignAudit>,
) -> Result<RunningSshAgent> {
    let path = socket_path.as_ref().to_path_buf();
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700))?;
        }
    }
    if path.exists() {
        let _ = std::fs::remove_file(&path);
    }
    let listener = UnixListener::bind(&path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
    }

    let keys = Arc::new(keys);
    let (tx, mut rx) = oneshot::channel::<()>();

    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut rx => break,
                res = listener.accept() => {
                    let Ok((mut stream, _)) = res else { continue };
                    let Ok(cred) = stream.peer_cred() else { continue };
                    #[cfg(unix)]
                    {
                        let my_uid = std::fs::metadata("/proc/self")
                            .map(|m| {
                                use std::os::unix::fs::MetadataExt;
                                m.uid()
                            })
                            .ok();
                        if let Some(uid) = my_uid {
                            if cred.uid() != uid {
                                continue;
                            }
                        }
                    }
                    let Some(peer_pid) = cred.pid().map(|p| p as u32) else {
                        continue;
                    };
                    if let Some(root) = allowed_root {
                        if is_descendant_checked(peer_pid, root) != Some(true) {
                            continue;
                        }
                    }
                    let keys = keys.clone();
                    let audit = audit.clone();
                    tokio::spawn(async move {
                        let _ = serve_ssh_client(&mut stream, &keys, Some(peer_pid), audit.as_ref()).await;
                    });
                }
            }
        }
    });

    Ok(RunningSshAgent {
        socket_path: path,
        shutdown_tx: Some(tx),
    })
}

async fn serve_ssh_client(
    stream: &mut tokio::net::UnixStream,
    keys: &[BrokeredSshKey],
    peer_pid: Option<u32>,
    audit: Option<&SshSignAudit>,
) -> Result<()> {
    loop {
        let mut len_buf = [0u8; 4];
        if stream.read_exact(&mut len_buf).await.is_err() {
            return Ok(());
        }
        let len = u32::from_be_bytes(len_buf) as usize;
        if len == 0 || len > 1024 * 1024 {
            return Ok(());
        }
        let mut msg = vec![0u8; len];
        stream.read_exact(&mut msg).await?;

        let reply = match msg[0] {
            SSH_AGENTC_REQUEST_IDENTITIES => {
                let mut resp = Vec::new();
                resp.push(SSH_AGENT_IDENTITIES_ANSWER);
                resp.extend_from_slice(&(keys.len() as u32).to_be_bytes());
                for k in keys {
                    write_ssh_string(&mut resp, &k.public_key_blob());
                    write_ssh_string(&mut resp, k.comment.as_bytes());
                }
                resp
            }
            SSH_AGENTC_SIGN_REQUEST => {
                handle_sign_request(&msg[1..], keys, peer_pid, audit)
            }
            _ => vec![SSH_AGENT_FAILURE],
        };

        stream
            .write_all(&(reply.len() as u32).to_be_bytes())
            .await?;
        stream.write_all(&reply).await?;
        stream.flush().await?;
    }
}

fn handle_sign_request(
    payload: &[u8],
    keys: &[BrokeredSshKey],
    peer_pid: Option<u32>,
    audit: Option<&SshSignAudit>,
) -> Vec<u8> {
    let mut cur = payload;
    let Some(key_blob) = read_ssh_string(&mut cur) else {
        return vec![SSH_AGENT_FAILURE];
    };
    let Some(data) = read_ssh_string(&mut cur) else {
        return vec![SSH_AGENT_FAILURE];
    };

    for k in keys {
        if k.public_key_blob().as_slice() == key_blob {
            let sig = k.signing_key.sign(data);
            if let Some(cb) = audit {
                cb(&k.comment, peer_pid);
            }
            let mut sig_blob = Vec::new();
            write_ssh_string(&mut sig_blob, b"ssh-ed25519");
            write_ssh_string(&mut sig_blob, &sig.to_bytes());

            let mut resp = Vec::new();
            resp.push(SSH_AGENT_SIGN_RESPONSE);
            write_ssh_string(&mut resp, &sig_blob);
            return resp;
        }
    }
    vec![SSH_AGENT_FAILURE]
}

fn write_ssh_string(buf: &mut Vec<u8>, bytes: &[u8]) {
    buf.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
    buf.extend_from_slice(bytes);
}

fn read_ssh_string<'a>(cur: &mut &'a [u8]) -> Option<&'a [u8]> {
    if cur.len() < 4 {
        return None;
    }
    let len = u32::from_be_bytes([cur[0], cur[1], cur[2], cur[3]]) as usize;
    *cur = &cur[4..];
    if cur.len() < len {
        return None;
    }
    let (head, tail) = cur.split_at(len);
    *cur = tail;
    Some(head)
}
