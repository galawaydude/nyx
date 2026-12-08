#![forbid(unsafe_code)]

//! Ephemeral OpenSSH Agent Broker (`SSH_AUTH_SOCK`) for Ed25519 vault keys.
//!
//! Child processes and AI agents can authenticate to Git/SSH servers using vault keys
//! without private key material ever leaving memory or touching disk.

use crate::proc_guard::{ProcId, is_descendant_checked};
use crate::{BrokerError, Result};
use ed25519_dalek::{Signer, SigningKey};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixListener;
use tokio::sync::oneshot;
use zeroize::Zeroizing;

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

    /// Parse an unencrypted Ed25519 private key from OpenSSH PEM, PKCS#8 PEM,
    /// 64/128-char hex, or base64 32-byte seed. Encrypted keys are rejected.
    pub fn parse_ed25519_private_key(raw: &str, comment: String) -> Result<Self> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(BrokerError::Ssh("empty SSH private key".into()));
        }

        if trimmed.contains("-----BEGIN ENCRYPTED PRIVATE KEY-----")
            || trimmed.contains("Proc-Type: 4,ENCRYPTED")
        {
            return Err(BrokerError::Ssh(
                "encrypted SSH private keys are not supported; store an unencrypted key in Nyx"
                    .into(),
            ));
        }

        if let Some(body) = extract_pem_body(
            trimmed,
            "-----BEGIN OPENSSH PRIVATE KEY-----",
            "-----END OPENSSH PRIVATE KEY-----",
        )? {
            return parse_openssh_ed25519(&body, comment);
        }

        if let Some(body) = extract_pem_body(
            trimmed,
            "-----BEGIN PRIVATE KEY-----",
            "-----END PRIVATE KEY-----",
        )? {
            return parse_pkcs8_ed25519(&body, comment);
        }

        if trimmed.contains("-----BEGIN ") {
            return Err(BrokerError::Ssh(
                "unsupported PEM private key format; expected unencrypted OpenSSH or PKCS#8 Ed25519 key"
                    .into(),
            ));
        }

        if (trimmed.len() == 64 || trimmed.len() == 128)
            && trimmed.bytes().all(|b| b.is_ascii_hexdigit())
        {
            let decoded = Zeroizing::new(
                hex::decode(trimmed)
                    .map_err(|e| BrokerError::Ssh(format!("invalid hex private key: {e}")))?,
            );
            let mut seed = Zeroizing::new([0u8; 32]);
            seed.copy_from_slice(&decoded[..32]);
            let signing_key = SigningKey::from_bytes(&seed);
            if decoded.len() == 64
                && signing_key.verifying_key().as_bytes() != &decoded[32..64]
            {
                return Err(BrokerError::Ssh(
                    "64-byte Ed25519 private key public half does not match seed".into(),
                ));
            }
            return Ok(Self {
                comment,
                signing_key,
            });
        }

        let cleaned: Zeroizing<String> = Zeroizing::new(
            trimmed
                .chars()
                .filter(|c| !c.is_ascii_whitespace())
                .collect(),
        );
        let decoded = Zeroizing::new(
            data_encoding::BASE64
                .decode(cleaned.as_bytes())
                .map_err(|_| {
                    BrokerError::Ssh(
                        "unrecognized Ed25519 private key format (expected OpenSSH PEM, PKCS#8 PEM, hex, or 32-byte base64)"
                            .into(),
                    )
                })?,
        );
        if decoded.len() != 32 {
            return Err(BrokerError::Ssh(format!(
                "expected 32-byte raw Ed25519 seed, got {} bytes",
                decoded.len()
            )));
        }
        let mut seed = Zeroizing::new([0u8; 32]);
        seed.copy_from_slice(&decoded);
        let signing_key = SigningKey::from_bytes(&seed);
        Ok(Self {
            comment,
            signing_key,
        })
    }
}

fn extract_pem_body(
    raw: &str,
    begin_marker: &str,
    end_marker: &str,
) -> Result<Option<Zeroizing<String>>> {
    let Some(start) = raw.find(begin_marker) else {
        return Ok(None);
    };
    let after_begin = &raw[start + begin_marker.len()..];
    let Some(end) = after_begin.find(end_marker) else {
        return Err(BrokerError::Ssh(format!(
            "malformed PEM block: missing {end_marker}"
        )));
    };
    let body: Zeroizing<String> = Zeroizing::new(
        after_begin[..end]
            .chars()
            .filter(|c| !c.is_ascii_whitespace())
            .collect(),
    );
    Ok(Some(body))
}

fn parse_openssh_ed25519(b64_body: &str, comment: String) -> Result<BrokeredSshKey> {
    const MAGIC: &[u8] = b"openssh-key-v1\0";
    let decoded = Zeroizing::new(
        data_encoding::BASE64
            .decode(b64_body.as_bytes())
            .map_err(|e| BrokerError::Ssh(format!("invalid OpenSSH PEM base64: {e}")))?,
    );
    if !decoded.starts_with(MAGIC) {
        return Err(BrokerError::Ssh(
            "invalid OpenSSH private key magic header".into(),
        ));
    }
    let mut cur = &decoded[MAGIC.len()..];
    let ciphername = read_ssh_string(&mut cur)
        .ok_or_else(|| BrokerError::Ssh("truncated OpenSSH ciphername".into()))?;
    let kdfname = read_ssh_string(&mut cur)
        .ok_or_else(|| BrokerError::Ssh("truncated OpenSSH kdfname".into()))?;
    let _kdfoptions = read_ssh_string(&mut cur)
        .ok_or_else(|| BrokerError::Ssh("truncated OpenSSH kdfoptions".into()))?;

    if ciphername != b"none" || kdfname != b"none" {
        return Err(BrokerError::Ssh(
            "encrypted SSH private keys are not supported; store an unencrypted key in Nyx".into(),
        ));
    }

    let nkeys = read_ssh_u32(&mut cur)
        .ok_or_else(|| BrokerError::Ssh("truncated OpenSSH key count".into()))?;
    if nkeys != 1 {
        return Err(BrokerError::Ssh(format!(
            "expected exactly 1 OpenSSH private key, found {nkeys}"
        )));
    }
    let _pub_blob = read_ssh_string(&mut cur)
        .ok_or_else(|| BrokerError::Ssh("truncated OpenSSH public key blob".into()))?;
    let mut priv_blob = read_ssh_string(&mut cur)
        .ok_or_else(|| BrokerError::Ssh("truncated OpenSSH private key section".into()))?;

    let checkint1 = read_ssh_u32(&mut priv_blob)
        .ok_or_else(|| BrokerError::Ssh("truncated OpenSSH checkint1".into()))?;
    let checkint2 = read_ssh_u32(&mut priv_blob)
        .ok_or_else(|| BrokerError::Ssh("truncated OpenSSH checkint2".into()))?;
    if checkint1 != checkint2 {
        return Err(BrokerError::Ssh(
            "OpenSSH private key checkint mismatch".into(),
        ));
    }

    let keytype = read_ssh_string(&mut priv_blob)
        .ok_or_else(|| BrokerError::Ssh("truncated OpenSSH key type".into()))?;
    if keytype != b"ssh-ed25519" {
        return Err(BrokerError::Ssh(format!(
            "unsupported OpenSSH key type (expected ssh-ed25519): {}",
            String::from_utf8_lossy(keytype)
        )));
    }

    let pubkey = read_ssh_string(&mut priv_blob)
        .ok_or_else(|| BrokerError::Ssh("truncated OpenSSH public key".into()))?;
    if pubkey.len() != 32 {
        return Err(BrokerError::Ssh(
            "invalid OpenSSH ssh-ed25519 public key length".into(),
        ));
    }

    let privkey = read_ssh_string(&mut priv_blob)
        .ok_or_else(|| BrokerError::Ssh("truncated OpenSSH private key bytes".into()))?;
    if privkey.len() != 64 {
        return Err(BrokerError::Ssh(
            "invalid OpenSSH ssh-ed25519 private key length".into(),
        ));
    }
    if &privkey[32..64] != pubkey {
        return Err(BrokerError::Ssh(
            "OpenSSH ssh-ed25519 public half mismatch".into(),
        ));
    }

    let mut seed = Zeroizing::new([0u8; 32]);
    seed.copy_from_slice(&privkey[..32]);
    let signing_key = SigningKey::from_bytes(&seed);
    if signing_key.verifying_key().as_bytes() != pubkey {
        return Err(BrokerError::Ssh(
            "OpenSSH ssh-ed25519 verifying key mismatch".into(),
        ));
    }

    Ok(BrokeredSshKey {
        comment,
        signing_key,
    })
}

fn parse_pkcs8_ed25519(b64_body: &str, comment: String) -> Result<BrokeredSshKey> {
    const PKCS8_ED25519_PREFIX: [u8; 16] = [
        0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04,
        0x20,
    ];
    let der = Zeroizing::new(
        data_encoding::BASE64
            .decode(b64_body.as_bytes())
            .map_err(|e| BrokerError::Ssh(format!("invalid PKCS#8 PEM base64: {e}")))?,
    );
    if der.len() != 48 || der[..16] != PKCS8_ED25519_PREFIX {
        return Err(BrokerError::Ssh(
            "invalid PKCS#8 Ed25519 private key encoding".into(),
        ));
    }
    let mut seed = Zeroizing::new([0u8; 32]);
    seed.copy_from_slice(&der[16..48]);
    let signing_key = SigningKey::from_bytes(&seed);
    Ok(BrokeredSshKey {
        comment,
        signing_key,
    })
}

fn read_ssh_u32(cur: &mut &[u8]) -> Option<u32> {
    if cur.len() < 4 {
        return None;
    }
    let v = u32::from_be_bytes([cur[0], cur[1], cur[2], cur[3]]);
    *cur = &cur[4..];
    Some(v)
}

pub type SshSignAudit = Arc<dyn Fn(&str, Option<u32>) + Send + Sync>;

pub struct RunningSshAgent {
    pub socket_path: PathBuf,
    shutdown_tx: Option<oneshot::Sender<()>>,
}

impl RunningSshAgent {
    pub fn shutdown(mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            tx.send(()).ok();
        }
        drop(std::fs::remove_file(&self.socket_path));
    }
}

impl Drop for RunningSshAgent {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            tx.send(()).ok();
        }
        drop(std::fs::remove_file(&self.socket_path));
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
        drop(std::fs::remove_file(&path));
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
                        if let Some(uid) = my_uid
                            && cred.uid() != uid {
                                continue;
                            }
                    }
                    let Some(peer_pid) = cred.pid().map(|p| p as u32) else {
                        continue;
                    };
                    if let Some(root) = allowed_root
                        && is_descendant_checked(peer_pid, root) != Some(true) {
                            continue;
                        }
                    let keys = keys.clone();
                    let audit = audit.clone();
                    tokio::spawn(async move {
                        drop(
                            serve_ssh_client(&mut stream, &keys, Some(peer_pid), audit.as_ref())
                                .await,
                        );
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

#[cfg(test)]
mod tests {
    use super::*;

    fn build_openssh_ed25519_pem(seed: &[u8; 32], cipher: &[u8], kdf: &[u8]) -> String {
        let sk = SigningKey::from_bytes(seed);
        let vk = sk.verifying_key();

        let mut pub_blob = Vec::new();
        write_ssh_string(&mut pub_blob, b"ssh-ed25519");
        write_ssh_string(&mut pub_blob, vk.as_bytes());

        let mut priv_section = Vec::new();
        priv_section.extend_from_slice(&0x11223344u32.to_be_bytes());
        priv_section.extend_from_slice(&0x11223344u32.to_be_bytes());
        write_ssh_string(&mut priv_section, b"ssh-ed25519");
        write_ssh_string(&mut priv_section, vk.as_bytes());
        let mut sk64 = Vec::with_capacity(64);
        sk64.extend_from_slice(seed);
        sk64.extend_from_slice(vk.as_bytes());
        write_ssh_string(&mut priv_section, &sk64);
        write_ssh_string(&mut priv_section, b"test-comment");
        let pad_len = (8 - (priv_section.len() % 8)) % 8;
        for i in 1..=pad_len {
            priv_section.push(i as u8);
        }

        let mut blob = Vec::new();
        blob.extend_from_slice(b"openssh-key-v1\0");
        write_ssh_string(&mut blob, cipher);
        write_ssh_string(&mut blob, kdf);
        write_ssh_string(&mut blob, b"");
        blob.extend_from_slice(&1u32.to_be_bytes());
        write_ssh_string(&mut blob, &pub_blob);
        write_ssh_string(&mut blob, &priv_section);

        let b64 = data_encoding::BASE64.encode(&blob);
        let wrapped: Vec<&str> = b64
            .as_bytes()
            .chunks(70)
            .map(|c| std::str::from_utf8(c).unwrap())
            .collect();
        format!(
            "-----BEGIN OPENSSH PRIVATE KEY-----\n{}\n-----END OPENSSH PRIVATE KEY-----\n",
            wrapped.join("\n")
        )
    }

    #[test]
    fn parse_ed25519_private_key_formats_and_rejects_encrypted() {
        let seed = [0x42u8; 32];
        let expected_vk = SigningKey::from_bytes(&seed).verifying_key();

        // 1. OpenSSH private key PEM (wrapped lines)
        let openssh_pem = build_openssh_ed25519_pem(&seed, b"none", b"none");
        let k1 = BrokeredSshKey::parse_ed25519_private_key(&openssh_pem, "openssh".into()).unwrap();
        assert_eq!(k1.signing_key.verifying_key(), expected_vk);

        // Encrypted OpenSSH PEM must be rejected clearly
        let enc_openssh_pem = build_openssh_ed25519_pem(&seed, b"aes256-ctr", b"bcrypt");
        let err = BrokeredSshKey::parse_ed25519_private_key(&enc_openssh_pem, "enc".into())
            .err()
            .expect("encrypted OpenSSH key must fail");
        assert!(err.to_string().contains("encrypted SSH private keys"));

        // 2. PKCS#8 PEM
        let mut der = vec![
            0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22,
            0x04, 0x20,
        ];
        der.extend_from_slice(&seed);
        let pkcs8_pem = format!(
            "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----",
            data_encoding::BASE64.encode(&der)
        );
        let k2 = BrokeredSshKey::parse_ed25519_private_key(&pkcs8_pem, "pkcs8".into()).unwrap();
        assert_eq!(k2.signing_key.verifying_key(), expected_vk);

        // 3. 64-hex and 128-hex
        let hex64 = hex::encode(seed);
        let k3 = BrokeredSshKey::parse_ed25519_private_key(&hex64, "hex64".into()).unwrap();
        assert_eq!(k3.signing_key.verifying_key(), expected_vk);

        let mut full64 = seed.to_vec();
        full64.extend_from_slice(expected_vk.as_bytes());
        let hex128 = hex::encode(full64);
        let k4 = BrokeredSshKey::parse_ed25519_private_key(&hex128, "hex128".into()).unwrap();
        assert_eq!(k4.signing_key.verifying_key(), expected_vk);

        // 4. Base64 32-byte seed
        let b64_seed = data_encoding::BASE64.encode(&seed);
        let k5 = BrokeredSshKey::parse_ed25519_private_key(&b64_seed, "b64".into()).unwrap();
        assert_eq!(k5.signing_key.verifying_key(), expected_vk);

        // PKCS#8 encrypted header rejected
        let enc_pkcs8 = "-----BEGIN ENCRYPTED PRIVATE KEY-----\nAAAA\n-----END ENCRYPTED PRIVATE KEY-----";
        assert!(BrokeredSshKey::parse_ed25519_private_key(enc_pkcs8, "enc".into()).is_err());
    }
}
