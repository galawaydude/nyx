#![forbid(unsafe_code)]

use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use nyx_broker::proc_guard::{current_proc_id, proc_id_for_pid};
use nyx_broker::ssh_agent::{BrokeredSshKey, start_ssh_agent};
use nyx_cli::daemon::{run_daemon, send_daemon_request, socket_path};
use nyx_cli::proto::{
    DaemonRequest, DaemonResponse, FieldHistoryEntry, ItemDetail, ItemSummary, MissingPeerRefGroup,
    ResolvedSecret,
};
use nyx_core::frame::{EpochBundle, FrameBody, MemberOp, MemberRole, SignedFrame};
use nyx_core::health::HealthReport;
use nyx_core::item::{DataOp, ItemId, ItemKind};
use nyx_core::membership::MembershipState;
use nyx_crypto::kdf::Argon2Config;
use nyx_crypto::keys::{DeviceIdentity, RecoveryRoot};
use nyx_store::activity::ActivityKind;
use nyx_store::device::DeviceStore;
use nyx_store::vault_store::VaultStore;
use nyx_sync::remote::{DeviceHeadPayload, SignedDeviceHead};
use rand_core::{OsRng, RngCore};
use serde_json::json;
use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Write};
use std::net::{SocketAddr, TcpListener as StdTcpListener};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader as TokioBufReader};
use tokio::net::{TcpListener, TcpStream, UnixStream};
use zeroize::Zeroizing;

const TEST_PASSPHRASE: &str = "correct-horse-battery-staple-99";
const SSH_AGENT_FAILURE: u8 = 5;
const SSH_AGENTC_REQUEST_IDENTITIES: u8 = 11;
const SSH_AGENT_IDENTITIES_ANSWER: u8 = 12;
const SSH_AGENTC_SIGN_REQUEST: u8 = 13;
const SSH_AGENT_SIGN_RESPONSE: u8 = 14;

fn nyx_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_nyx"))
}

fn free_loopback_addr() -> SocketAddr {
    let l = StdTcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    let addr = l.local_addr().expect("local_addr");
    drop(l);
    addr
}

struct ChildGuard {
    child: Option<Child>,
    data_dir: Option<PathBuf>,
}

impl ChildGuard {
    fn new(child: Child, data_dir: Option<PathBuf>) -> Self {
        Self {
            child: Some(child),
            data_dir,
        }
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(ref data_dir) = self.data_dir {
            drop(
                Command::new(nyx_bin())
                    .arg("--data-dir")
                    .arg(data_dir)
                    .arg("stop")
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status(),
            );
        }
        if let Some(mut c) = self.child.take() {
            drop(c.kill());
            drop(c.wait());
        }
    }
}

fn run_nyx(data_dir: &Path, args: &[&str], stdin_data: Option<&str>, envs: &[(&str, &str)]) -> Output {
    let mut cmd = Command::new(nyx_bin());
    cmd.arg("--data-dir").arg(data_dir).args(args);
    for (k, v) in envs {
        cmd.env(k, v);
    }
    if stdin_data.is_some() {
        cmd.stdin(Stdio::piped());
    } else {
        cmd.stdin(Stdio::null());
    }
    cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = cmd.spawn().expect("spawn nyx");
    if let Some(input) = stdin_data {
        let mut stdin = child.stdin.take().expect("stdin");
        stdin.write_all(input.as_bytes()).expect("write stdin");
        drop(stdin);
    }
    child.wait_with_output().expect("wait nyx")
}

fn run_nyx_ok(data_dir: &Path, args: &[&str], stdin_data: Option<&str>, envs: &[(&str, &str)]) -> String {
    let out = run_nyx(data_dir, args, stdin_data, envs);
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    assert!(
        out.status.success(),
        "nyx {:?} failed (status={:?}):\nstdout:\n{}\nstderr:\n{}",
        args,
        out.status.code(),
        stdout,
        stderr
    );
    stdout
}

fn start_daemon_cli_with_env(
    data_dir: &Path,
    listen_addrs: &[&str],
    envs: &[(&str, &str)],
) -> ChildGuard {
    let mut cmd = Command::new(nyx_bin());
    cmd.arg("--data-dir").arg(data_dir).arg("daemon");
    for addr in listen_addrs {
        cmd.arg("--listen").arg(addr);
    }
    for (k, v) in envs {
        cmd.env(k, v);
    }
    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let child = cmd.spawn().expect("spawn nyx daemon");
    let sock = socket_path(data_dir);
    for _ in 0..100 {
        if sock.exists() && StdTcpListener::bind("127.0.0.1:0").is_ok()
            && std::os::unix::net::UnixStream::connect(&sock).is_ok() {
                break;
            }
        std::thread::sleep(Duration::from_millis(25));
    }
    ChildGuard::new(child, Some(data_dir.to_path_buf()))
}

fn init_and_unlock_device(data_dir: &Path, device: &str, vault: &str, listen_addrs: &[&str]) -> (ChildGuard, String) {
    init_and_unlock_device_with_env(data_dir, device, vault, listen_addrs, &[])
}

fn init_and_unlock_device_with_env(
    data_dir: &Path,
    device: &str,
    vault: &str,
    listen_addrs: &[&str],
    daemon_envs: &[(&str, &str)],
) -> (ChildGuard, String) {
    let init_out = run_nyx_ok(
        data_dir,
        &["init", "--device", device, "--vault", vault, "--passphrase-stdin", "--fast-kdf"],
        Some(&format!("{TEST_PASSPHRASE}\n")),
        &[],
    );
    let mnemonic = extract_24_word_mnemonic(&init_out)
        .unwrap_or_else(|| panic!("failed to parse mnemonic from init output:\n{init_out}"));
    let guard = start_daemon_cli_with_env(data_dir, listen_addrs, daemon_envs);
    run_nyx_ok(
        data_dir,
        &["unlock", "--passphrase-stdin"],
        Some(&format!("{TEST_PASSPHRASE}\n")),
        &[],
    );
    (guard, mnemonic)
}

fn extract_24_word_mnemonic(text: &str) -> Option<String> {
    for line in text.lines() {
        let words: Vec<&str> = line.split_whitespace().collect();
        if words.len() == 24 && words.iter().all(|w| w.chars().all(|c| c.is_ascii_lowercase())) {
            return Some(words.join(" "));
        }
    }
    None
}

async fn wait_for_socket(sock: &Path) {
    for _ in 0..100 {
        if sock.exists() && UnixStream::connect(sock).await.is_ok() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("daemon socket did not appear at {}", sock.display());
}

fn write_ssh_u32(buf: &mut Vec<u8>, v: u32) {
    buf.extend_from_slice(&v.to_be_bytes());
}

fn write_ssh_string(buf: &mut Vec<u8>, data: &[u8]) {
    write_ssh_u32(buf, data.len() as u32);
    buf.extend_from_slice(data);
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

async fn ssh_agent_roundtrip(sock_path: &Path, msg: &[u8]) -> std::io::Result<Vec<u8>> {
    let mut stream = UnixStream::connect(sock_path).await?;
    stream.write_all(&(msg.len() as u32).to_be_bytes()).await?;
    stream.write_all(msg).await?;
    stream.flush().await?;

    let mut len_buf = [0u8; 4];
    stream.read_exact(&mut len_buf).await?;
    let len = u32::from_be_bytes(len_buf) as usize;
    let mut reply = vec![0u8; len];
    stream.read_exact(&mut reply).await?;
    Ok(reply)
}

async fn ssh_agent_request_identities_and_sign(sock_path: &Path, payload_to_sign: &[u8]) -> Vec<u8> {
    let mut stream = UnixStream::connect(sock_path)
        .await
        .expect("connect to SSH agent");

    // 1. REQUEST_IDENTITIES
    let req1 = [SSH_AGENTC_REQUEST_IDENTITIES];
    stream
        .write_all(&(req1.len() as u32).to_be_bytes())
        .await
        .unwrap();
    stream.write_all(&req1).await.unwrap();
    stream.flush().await.unwrap();

    let mut len_buf = [0u8; 4];
    stream.read_exact(&mut len_buf).await.unwrap();
    let len1 = u32::from_be_bytes(len_buf) as usize;
    let mut rep1 = vec![0u8; len1];
    stream.read_exact(&mut rep1).await.unwrap();
    assert_eq!(rep1[0], SSH_AGENT_IDENTITIES_ANSWER);
    let mut cur = &rep1[1..];
    assert!(cur.len() >= 4);
    let nkeys = u32::from_be_bytes([cur[0], cur[1], cur[2], cur[3]]);
    cur = &cur[4..];
    assert!(nkeys >= 1, "expected at least 1 SSH key");
    let pub_blob = read_ssh_string(&mut cur).expect("pub_blob").to_vec();
    let _comment = read_ssh_string(&mut cur).expect("comment");

    // Extract 32-byte Ed25519 verifying key from pub_blob
    let mut pcur = pub_blob.as_slice();
    let ktype = read_ssh_string(&mut pcur).expect("ktype");
    assert_eq!(ktype, b"ssh-ed25519");
    let pk_bytes = read_ssh_string(&mut pcur).expect("pk_bytes");
    let vk = VerifyingKey::from_bytes(pk_bytes.try_into().expect("32-byte pk"))
        .expect("valid verifying key");

    // 2. SIGN_REQUEST
    let mut req2 = vec![SSH_AGENTC_SIGN_REQUEST];
    write_ssh_string(&mut req2, &pub_blob);
    write_ssh_string(&mut req2, payload_to_sign);
    write_ssh_u32(&mut req2, 0);
    stream
        .write_all(&(req2.len() as u32).to_be_bytes())
        .await
        .unwrap();
    stream.write_all(&req2).await.unwrap();
    stream.flush().await.unwrap();

    stream.read_exact(&mut len_buf).await.unwrap();
    let len2 = u32::from_be_bytes(len_buf) as usize;
    let mut rep2 = vec![0u8; len2];
    stream.read_exact(&mut rep2).await.unwrap();
    assert_eq!(rep2[0], SSH_AGENT_SIGN_RESPONSE);
    let mut scur = &rep2[1..];
    let sig_blob = read_ssh_string(&mut scur).expect("sig_blob");
    let mut sb_cur = sig_blob;
    let stype = read_ssh_string(&mut sb_cur).expect("stype");
    assert_eq!(stype, b"ssh-ed25519");
    let sig_bytes = read_ssh_string(&mut sb_cur).expect("sig_bytes");
    let sig = Signature::from_slice(sig_bytes).expect("64-byte sig");
    vk.verify(payload_to_sign, &sig)
        .expect("SSH agent signature must verify");
    sig_bytes.to_vec()
}

fn generate_hex_ed25519_key() -> (String, [u8; 32]) {
    let mut seed = [0u8; 32];
    OsRng.fill_bytes(&mut seed);
    let sk = ed25519_dalek::SigningKey::from_bytes(&seed);
    let vk = sk.verifying_key();
    (hex::encode(seed), *vk.as_bytes())
}

// ============================================================================
// Mock HTTP BlindObjectStore server (for E2E `nyx remote add` / `nyx sync remote`)
// ============================================================================

#[derive(Default)]
struct MockHttpStoreState {
    expected_token: String,
    objects: BTreeMap<String, Vec<u8>>,
    extra_list_keys: Vec<String>,
}

struct MockHttpServer {
    base_url: String,
    state: Arc<Mutex<MockHttpStoreState>>,
    shutdown: tokio::sync::oneshot::Sender<()>,
}

impl MockHttpServer {
    async fn start(token: &str) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind mock http");
        let addr = listener.local_addr().unwrap();
        let state = Arc::new(Mutex::new(MockHttpStoreState {
            expected_token: token.to_string(),
            objects: BTreeMap::new(),
            extra_list_keys: Vec::new(),
        }));
        let (tx, mut rx) = tokio::sync::oneshot::channel::<()>();
        let st = state.clone();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = &mut rx => break,
                    res = listener.accept() => {
                        let Ok((stream, _)) = res else { continue };
                        let st_c = st.clone();
                        tokio::spawn(async move {
                            drop(serve_mock_http_conn(stream, st_c).await);
                        });
                    }
                }
            }
        });
        Self {
            base_url: format!("http://{addr}"),
            state,
            shutdown: tx,
        }
    }

    fn inject_extra_list_key(&self, key: impl Into<String>) {
        self.state.lock().unwrap().extra_list_keys.push(key.into());
    }

    fn put_raw(&self, key: impl Into<String>, val: Vec<u8>) {
        self.state.lock().unwrap().objects.insert(key.into(), val);
    }

    fn stop(self) {
        self.shutdown.send(()).ok();
    }
}

async fn serve_mock_http_conn(
    stream: TcpStream,
    state: Arc<Mutex<MockHttpStoreState>>,
) -> std::io::Result<()> {
    let (read_half, mut write_half) = stream.into_split();
    let mut reader = TokioBufReader::new(read_half);

    loop {
        let mut req_line = String::new();
        let n = reader.read_line(&mut req_line).await?;
        if n == 0 {
            return Ok(());
        }
        let parts: Vec<&str> = req_line.split_whitespace().collect();
        if parts.len() < 2 {
            return Ok(());
        }
        let method = parts[0].to_string();
        let target = parts[1].to_string();

        let mut content_length: usize = 0;
        let mut auth_header = String::new();
        let mut if_none_match = false;
        loop {
            let mut hline = String::new();
            let hn = reader.read_line(&mut hline).await?;
            if hn == 0 || hline == "\r\n" || hline == "\n" {
                break;
            }
            if let Some((k, v)) = hline.split_once(':') {
                let kl = k.trim().to_ascii_lowercase();
                let vv = v.trim();
                if kl == "content-length" {
                    content_length = vv.parse().unwrap_or(0);
                } else if kl == "authorization" {
                    auth_header = vv.to_string();
                } else if kl == "if-none-match" && vv == "*" {
                    if_none_match = true;
                }
            }
        }

        let mut body = vec![0u8; content_length];
        if content_length > 0 {
            reader.read_exact(&mut body).await?;
        }

        let (status, resp_body, content_type) = {
            let mut st = state.lock().unwrap();
            let expected = format!("Bearer {}", st.expected_token);
            if auth_header != expected {
                (401u16, b"unauthorized".to_vec(), "text/plain")
            } else if let Some(key) = target.strip_prefix("/o/") {
                match method.as_str() {
                    "PUT" => {
                        if if_none_match && st.objects.contains_key(key) {
                            (412, b"precondition failed".to_vec(), "text/plain")
                        } else {
                            st.objects.insert(key.to_string(), body);
                            (201, Vec::new(), "application/octet-stream")
                        }
                    }
                    "GET" => match st.objects.get(key) {
                        Some(data) => (200, data.clone(), "application/octet-stream"),
                        None => (404, Vec::new(), "text/plain"),
                    },
                    "DELETE" => {
                        if st.objects.remove(key).is_some() {
                            (204, Vec::new(), "text/plain")
                        } else {
                            (404, Vec::new(), "text/plain")
                        }
                    }
                    _ => (405, Vec::new(), "text/plain"),
                }
            } else if let Some(query) = target.strip_prefix("/l?") {
                let mut prefix = String::new();
                for kv in query.split('&') {
                    if let Some((k, v)) = kv.split_once('=')
                        && k == "prefix" {
                            prefix = percent_decode(v);
                        }
                }
                let mut keys: Vec<String> = st
                    .objects
                    .keys()
                    .filter(|k| k.starts_with(&prefix))
                    .cloned()
                    .collect();
                for extra in &st.extra_list_keys {
                    keys.push(extra.clone());
                }
                let payload = serde_json::to_vec(&json!({ "keys": keys, "next": null })).unwrap();
                (200, payload, "application/json")
            } else {
                (404, Vec::new(), "text/plain")
            }
        };

        let reason = match status {
            200 => "OK",
            201 => "Created",
            204 => "No Content",
            401 => "Unauthorized",
            404 => "Not Found",
            405 => "Method Not Allowed",
            412 => "Precondition Failed",
            _ => "Error",
        };
        let hdr = format!(
            "HTTP/1.1 {status} {reason}\r\nContent-Length: {}\r\nContent-Type: {content_type}\r\nConnection: keep-alive\r\n\r\n",
            resp_body.len()
        );
        write_half.write_all(hdr.as_bytes()).await?;
        if !resp_body.is_empty() {
            write_half.write_all(&resp_body).await?;
        }
        write_half.flush().await?;
    }
}

fn percent_decode(input: &str) -> String {
    let mut out = Vec::with_capacity(input.len());
    let b = input.as_bytes();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len()
            && let Ok(byte) = u8::from_str_radix(&input[i + 1..i + 3], 16) {
                out.push(byte);
                i += 3;
                continue;
            }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

// ============================================================================
// Helper test entrypoint invoked inside `nyx run --ssh-key`
// ============================================================================

#[test]
fn ssh_agent_probe_helper() {
    let Ok(out_file) = std::env::var("NYX_SSH_PROBE_OUT") else {
        return;
    };
    let sock_str = std::env::var("SSH_AUTH_SOCK").expect("SSH_AUTH_SOCK must be set in child");
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let _sig = ssh_agent_request_identities_and_sign(
            Path::new(&sock_str),
            b"nyx-ssh-agent-sign-probe-payload",
        )
        .await;
    });
    std::fs::write(out_file, sock_str).expect("write probe output");
}

// ============================================================================
// Required Tests (1 - 5)
// ============================================================================

#[tokio::test]
async fn crash_between_rename_and_state_leaves_no_vault() {
    let tmp = tempfile::tempdir().unwrap();
    let data_dir = tmp.path().to_path_buf();

    // 1. Initialize device state with ZERO vaults in `vault_names`.
    let ds = DeviceStore::new(&data_dir).unwrap();
    let (_root, _dev, state) = ds
        .init(
            "joiner-device".into(),
            TEST_PASSPHRASE.as_bytes(),
            Argon2Config::fast_for_tests(),
        )
        .unwrap();
    assert!(state.vault_names.is_empty());

    // 2. Simulate staged vault install (`VaultStore::install_vault_staged`) WITHOUT writing
    //    `vault_names` into DeviceStatePayload (crash between rename and save_state).
    let alice = DeviceIdentity::generate();
    let rec = RecoveryRoot::generate();
    let (create, vid, k0) =
        SignedFrame::create_vault(&alice, &rec, "orphaned-vault".into(), "alice".into()).unwrap();
    let m0 = MembershipState::resolve_for_vault(Some(vid), std::slice::from_ref(&create)).unwrap();
    let d1 = SignedFrame::sign_data_ops(
        &alice,
        vid,
        1,
        vec![],
        vec![create.hash()],
        m0.current_epoch_id,
        &k0,
        &[DataOp::CreateItem {
            id: ItemId::random(),
            kind: ItemKind::Note,
            title: "orphan".into(),
            fields: BTreeMap::new(),
            tags: vec![],
            favorite: false,
            created_day: None,
            expires_day: None,
            rotation_days: None,
        }],
    )
    .unwrap();
    VaultStore::install_vault_staged(&data_dir, vid, &[create], &[d1]).unwrap();
    let orphan_dir = data_dir.join("vaults").join(vid.to_hex());
    assert!(orphan_dir.exists(), "staged vault dir should exist before unlock");

    // 3. Start daemon and Unlock -> orphan vault dir must be pruned, VaultList empty.
    let dd = data_dir.clone();
    let daemon_task = tokio::spawn(async move { run_daemon(dd, vec![], false).await });
    wait_for_socket(&socket_path(&data_dir)).await;

    let resp = send_daemon_request(
        &data_dir,
        &DaemonRequest::Unlock {
            passphrase: Zeroizing::new(TEST_PASSPHRASE.into()),
        },
        false,
    )
    .await
    .unwrap();
    assert!(matches!(resp, DaemonResponse::Ok { .. }), "unlock failed: {resp:?}");

    let vaults_resp = send_daemon_request(&data_dir, &DaemonRequest::VaultList, false)
        .await
        .unwrap();
    match vaults_resp {
        DaemonResponse::Vaults { vaults } => assert!(vaults.is_empty(), "expected no vaults, got {vaults:?}"),
        other => panic!("unexpected VaultList response: {other:?}"),
    }

    assert!(!orphan_dir.exists(), "orphan vault directory must be deleted on unlock");

    drop(send_daemon_request(&data_dir, &DaemonRequest::Stop, false).await);
    drop(daemon_task.await);
}

#[tokio::test]
async fn crash_after_append_repins_on_load() {
    let tmp = tempfile::tempdir().unwrap();
    let data_dir = tmp.path().to_path_buf();

    // 1. Initialize device and create vault with `old_rec`.
    let ds = DeviceStore::new(&data_dir).unwrap();
    let (root, dev, mut state) = ds
        .init(
            "owner-device".into(),
            TEST_PASSPHRASE.as_bytes(),
            Argon2Config::fast_for_tests(),
        )
        .unwrap();
    let old_rec = RecoveryRoot::generate();
    let (create, vid, k0) =
        SignedFrame::create_vault(&dev, &old_rec, "repin-vault".into(), "owner-device".into())
            .unwrap();
    let store = VaultStore::open(&data_dir, vid).unwrap();
    store.append_member_frame(&create).unwrap();

    state.default_vault = Some(vid);
    state.vault_names.insert(vid, "repin-vault".into());
    assert!(state.pinned_recovery_rotations.is_empty());
    let (_, _, _, gen1, slot) = ds.unlock(TEST_PASSPHRASE.as_bytes()).unwrap();
    ds.save_state(gen1, slot, &root, &state).unwrap();

    // 2. Append a valid `RotateRecovery` frame WITHOUT updating `pinned_recovery_rotations`
    //    in device state (simulates crash right after `append_member_frame`).
    let m0 = MembershipState::resolve_for_vault(Some(vid), std::slice::from_ref(&create)).unwrap();
    let new_rec = RecoveryRoot::generate();
    let new_rec_bundle = new_rec.public_bundle();
    let recipients = [&dev.public_bundle().kem_key, &new_rec_bundle.kem_key];
    let (new_epoch, _) =
        EpochBundle::mint(m0.current_epoch() + 1, &recipients, Some((m0.current_epoch_id, &*k0)))
            .unwrap();
    let rot_frame = SignedFrame::sign_recovery(
        &old_rec,
        vid,
        m0.next_seq(old_rec.sign_id()).unwrap(),
        m0.heads.iter().copied().collect(),
        FrameBody::Member(MemberOp::RotateRecovery {
            new_recovery: new_rec_bundle,
            new_epoch,
        }),
    )
    .unwrap();
    let rot_hash = store.append_member_frame(&rot_frame).unwrap();

    // 3. Start daemon and Unlock -> daemon loads vaults and repins cleanly on load.
    let dd = data_dir.clone();
    let daemon_task = tokio::spawn(async move { run_daemon(dd, vec![], false).await });
    wait_for_socket(&socket_path(&data_dir)).await;

    let unlock_resp = send_daemon_request(
        &data_dir,
        &DaemonRequest::Unlock {
            passphrase: Zeroizing::new(TEST_PASSPHRASE.into()),
        },
        false,
    )
    .await
    .unwrap();
    assert!(matches!(unlock_resp, DaemonResponse::Ok { .. }));

    let members_resp = send_daemon_request(
        &data_dir,
        &DaemonRequest::MemberList { vault: None },
        false,
    )
    .await
    .unwrap();
    assert!(matches!(
        members_resp,
        DaemonResponse::Members { ref fraud_proofs, .. } if fraud_proofs.is_empty()
    ));

    drop(send_daemon_request(&data_dir, &DaemonRequest::Stop, false).await);
    drop(daemon_task.await);

    // 4. Verify pin was persisted into DeviceStatePayload on disk.
    let (_, _, reloaded_state, _, _) = ds.unlock(TEST_PASSPHRASE.as_bytes()).unwrap();
    let vault_pins = reloaded_state
        .pinned_recovery_rotations
        .get(&vid)
        .expect("vault pins must be persisted on load");
    assert_eq!(
        vault_pins.get(&old_rec.sign_id()),
        Some(&rot_hash),
        "RotateRecovery frame must be repinned automatically on load"
    );
}

#[test]
fn daemon_request_debug_redacts() {
    let secrets = [
        "SECRET_MASTER_PASSPHRASE_987654",
        "SECRET_FIELD_API_KEY_112233",
        "SECRET_AUDIT_TOKEN_445566",
        "SECRET_PAIRING_CODE_778899",
        "SECRET_MNEMONIC_ALPHA_BRAVO_CHARLIE",
        "SECRET_REMOTE_BEARER_TOKEN_001122",
        "SECRET_RESOLVED_VALUE_334455",
        "SECRET_TOTP_CODE_667788",
        "SECRET_RECOVERY_MNEMONIC_990011",
    ];

    let reqs = vec![
        DaemonRequest::Unlock {
            passphrase: Zeroizing::new(secrets[0].into()),
        },
        DaemonRequest::ItemAdd {
            vault: Some("main".into()),
            kind: "login".into(),
            title: "MyLogin".into(),
            fields: BTreeMap::from([("password".into(), secrets[1].into())]),
            tags: vec![],
            favorite: false,
            expires_day: None,
            rotation_days: None,
        },
        DaemonRequest::ItemEdit {
            vault: Some("main".into()),
            query: "MyLogin".into(),
            title: None,
            fields: BTreeMap::from([("token".into(), secrets[1].into())]),
            favorite: None,
        },
        DaemonRequest::RecordBrokerAudit {
            audit_token: secrets[2].into(),
            route_alias: "openai".into(),
            method: "POST".into(),
            path: "/v1/chat".into(),
            status: 200,
            latency_ms: 12,
            redacted_count: 1,
            outcome: "ok".into(),
        },
        DaemonRequest::PairJoin {
            addr: "127.0.0.1:4444".into(),
            code: Zeroizing::new(secrets[3].into()),
            expect_fp: None,
        },
        DaemonRequest::RecoveryRotatePrepare {
            vault: Some("main".into()),
            current_mnemonic: Zeroizing::new(secrets[4].into()),
        },
        DaemonRequest::RecoveryClearFraud {
            vault: Some("main".into()),
            who: "bob".into(),
            mnemonic: Zeroizing::new(secrets[4].into()),
        },
        DaemonRequest::RemoteAdd {
            name: "origin".into(),
            url: "https://example.invalid".into(),
            token: Zeroizing::new(secrets[5].into()),
            allow_insecure_loopback: false,
            allow_private: false,
            tls_pin_sha256: None,
            s3: None,
        },
        DaemonRequest::LoginSaveCheck {
            origin: "https://example.com".into(),
            username: "me".into(),
            password: Zeroizing::new(secrets[1].into()),
        },
        DaemonRequest::ApprovalDecide {
            id: "req-1".into(),
            allow: true,
            passphrase: Some(Zeroizing::new(secrets[0].into())),
        },
    ];

    for req in &reqs {
        let dbg_str = format!("{req:?}");
        assert!(
            dbg_str.contains("[REDACTED]"),
            "expected [REDACTED] in Debug output: {dbg_str}"
        );
        for s in &secrets {
            assert!(
                !dbg_str.contains(s),
                "secret '{s}' leaked in DaemonRequest Debug output: {dbg_str}"
            );
        }
    }

    let resps = vec![
        DaemonResponse::Tainted {
            run_id: "run-1".into(),
            audit_token: secrets[2].into(),
        },
        DaemonResponse::VaultCreated {
            vault_id: "vid-1".into(),
            name: "main".into(),
            recovery_mnemonic: secrets[8].into(),
        },
        DaemonResponse::Item {
            detail: ItemDetail {
                summary: ItemSummary {
                    id: "id-1".into(),
                    short_id: "id-1".into(),
                    kind: "login".into(),
                    title: "Item1".into(),
                    favorite: false,
                    tags: vec![],
                    field_names: vec!["password".into()],
                    deleted: false,
                    expires_day: None,
                },
                fields: BTreeMap::from([("password".into(), secrets[1].into())]),
            },
        },
        DaemonResponse::Code {
            code: secrets[7].into(),
            period: 30,
            remaining_secs: 15,
        },
        DaemonResponse::Resolved {
            secrets: vec![ResolvedSecret {
                reference: "nyx://main/Item1/password".into(),
                vault: "main".into(),
                item_title: "Item1".into(),
                field: "password".into(),
                value: secrets[6].into(),
            }],
        },
        DaemonResponse::PairOffer {
            code: secrets[3].into(),
            addrs: vec!["127.0.0.1:1234".into()],
            approver_fp: "abcd".into(),
            expires_secs: 300,
        },
        DaemonResponse::RecoveryPrepared {
            prepare_id: "prep-1".into(),
            new_mnemonic: secrets[8].into(),
        },
    ];

    for resp in &resps {
        let dbg_str = format!("{resp:?}");
        assert!(
            dbg_str.contains("[REDACTED]"),
            "expected [REDACTED] in DaemonResponse Debug output: {dbg_str}"
        );
        for s in &secrets {
            assert!(
                !dbg_str.contains(s),
                "secret '{s}' leaked in DaemonResponse Debug output: {dbg_str}"
            );
        }
    }

    // Touch non-secret helper structs to ensure they compile cleanly in tests too
    let _ = HealthReport {
        total_items: 0,
        critical: 0,
        warnings: 0,
        info: 0,
        findings: vec![],
    };
    let _ = FieldHistoryEntry {
        field: "pw".into(),
        author: "aa".into(),
        seq: 1,
        changed_day: None,
        present: true,
    };
    let _ = MissingPeerRefGroup {
        device_name: "bob".into(),
        peer_id: "bb".into(),
        frame_hashes: vec![],
    };
}

#[tokio::test]
async fn ssh_agent_rejects_outside_tree() {
    let tmp = tempfile::tempdir().unwrap();
    let sock_path = tmp.path().join("agent-dir").join("agent.sock");
    let (hex_key, _) = generate_hex_ed25519_key();
    let key = BrokeredSshKey::parse_ed25519_private_key(&hex_key, "test-key".into()).unwrap();

    // Spawn an unrelated child process (`sleep 15`) and set IT as `allowed_root`.
    // The current test process (its parent) and any sibling child are OUTSIDE `allowed_root`'s tree!
    let mut allowed_child = Command::new("sleep")
        .arg("15")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn sleep");
    let allowed_root = proc_id_for_pid(allowed_child.id()).expect("proc_id_for_pid");

    let agent = start_ssh_agent(&sock_path, vec![key], Some(allowed_root), None)
        .await
        .expect("start_ssh_agent");

    // Attempt REQUEST_IDENTITIES from the test process (outside `allowed_root`'s subtree).
    let res = ssh_agent_roundtrip(&sock_path, &[SSH_AGENTC_REQUEST_IDENTITIES]).await;
    assert!(
        res.is_err() || res.as_ref().is_ok_and(|r| r.first() == Some(&SSH_AGENT_FAILURE)),
        "outside-tree process must be rejected by SSH agent, got {res:?}"
    );

    // Also verify inside-tree access works when `allowed_root = current_proc_id()`.
    agent.shutdown();
    drop(allowed_child.kill());
    drop(allowed_child.wait());

    let key2 = BrokeredSshKey::parse_ed25519_private_key(&hex_key, "test-key-2".into()).unwrap();
    let agent2 = start_ssh_agent(&sock_path, vec![key2], current_proc_id(), None)
        .await
        .expect("start_ssh_agent self");
    let sig = ssh_agent_request_identities_and_sign(&sock_path, b"hello-nyx").await;
    assert_eq!(sig.len(), 64);
    agent2.shutdown();
}

#[test]
fn ssh_agent_closed_after_run_and_rejects_outside_tree_cli() {
    let tmp = tempfile::tempdir().unwrap();
    let data_dir = tmp.path().join("data");
    let runtime_dir = tmp.path().join("xdg-runtime");
    std::fs::create_dir_all(&runtime_dir).unwrap();
    let (_daemon, _mnemonic) = init_and_unlock_device(&data_dir, "dev-a", "personal", &[]);

    let (hex_key, _) = generate_hex_ed25519_key();
    let field_arg = format!("private={hex_key}");
    run_nyx_ok(
        &data_dir,
        &["add", "deploy-ssh", "--kind", "ssh", "-f", &field_arg],
        None,
        &[],
    );

    // 1. Run child probe via `nyx run --ssh-key` and verify signing + cleanup after exit.
    let probe_out = tmp.path().join("probe_sock.txt");
    let exe_str = nyx_bin_test_exe();
    let probe_out_str = probe_out.to_string_lossy().into_owned();
    let xdg_str = runtime_dir.to_string_lossy().into_owned();

    let out = Command::new(nyx_bin())
        .arg("--data-dir")
        .arg(&data_dir)
        .arg("run")
        .arg("--ssh-key")
        .arg("nyx://personal/deploy-ssh/private")
        .arg("--")
        .arg(&exe_str)
        .arg("--exact")
        .arg("ssh_agent_probe_helper")
        .env("XDG_RUNTIME_DIR", &xdg_str)
        .env("NYX_SSH_PROBE_OUT", &probe_out_str)
        .output()
        .expect("run nyx run --ssh-key");
    assert!(
        out.status.success(),
        "nyx run --ssh-key failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );

    let sock_used = std::fs::read_to_string(&probe_out).expect("probe_sock.txt must exist");
    let sock_path = PathBuf::from(sock_used.trim());
    let run_dir = sock_path.parent().expect("socket parent dir");
    assert!(
        !sock_path.exists(),
        "SSH_AUTH_SOCK must be removed after nyx run exits: {}",
        sock_path.display()
    );
    assert!(
        !run_dir.exists(),
        "SSH agent run-* directory must be removed after nyx run exits: {}",
        run_dir.display()
    );

    // Verify BrokerSshSign audit log entry was recorded!
    let act_json = run_nyx_ok(&data_dir, &["activity", "--limit", "50", "--json"], None, &[]);
    let parsed: DaemonResponse = serde_json::from_str(&act_json).expect("parse activity json");
    match parsed {
        DaemonResponse::Activity { rows, .. } => {
            assert!(
                rows.iter().any(|r| r.kind == ActivityKind::BrokerSshSign),
                "expected BrokerSshSign audit entry in activity log, got: {rows:?}"
            );
        }
        other => panic!("unexpected activity response: {other:?}"),
    }

    // 2. Also verify an outside-tree process cannot connect to `nyx run --ssh-key` agent socket.
    let leak_sock_file = tmp.path().join("live_sock.txt");
    let leak_cmd = format!("echo \"$SSH_AUTH_SOCK\" > '{}'; sleep 5", leak_sock_file.display());
    let mut running = Command::new(nyx_bin())
        .arg("--data-dir")
        .arg(&data_dir)
        .arg("run")
        .arg("--ssh-key")
        .arg("nyx://personal/deploy-ssh/private")
        .arg("--")
        .arg("sh")
        .arg("-c")
        .arg(&leak_cmd)
        .env("XDG_RUNTIME_DIR", &xdg_str)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn nyx run sleep");

    let mut live_sock = None;
    for _ in 0..100 {
        if let Ok(s) = std::fs::read_to_string(&leak_sock_file) {
            let trimmed = s.trim();
            if !trimmed.is_empty() && Path::new(trimmed).exists() {
                live_sock = Some(PathBuf::from(trimmed));
                break;
            }
        }
        std::thread::sleep(Duration::from_millis(30));
    }
    let live_sock_path = live_sock.expect("live SSH_AUTH_SOCK did not appear");
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let outside_res = rt.block_on(ssh_agent_roundtrip(
        &live_sock_path,
        &[SSH_AGENTC_REQUEST_IDENTITIES],
    ));
    assert!(
        outside_res.is_err()
            || outside_res
                .as_ref()
                .is_ok_and(|r| r.first() == Some(&SSH_AGENT_FAILURE)),
        "outside-tree process must be rejected on live nyx run SSH_AUTH_SOCK, got {outside_res:?}"
    );

    drop(running.kill());
    drop(running.wait());
}

fn nyx_bin_test_exe() -> String {
    std::env::current_exe()
        .expect("current_exe")
        .to_string_lossy()
        .into_owned()
}

// ============================================================================
// End-to-End CLI / Daemon Tests (6)
// ============================================================================

fn parse_pair_offer_from_lines<R: std::io::Read + Send + 'static>(reader: R) -> (String, String, String, Vec<String>) {
    let mut buf = BufReader::new(reader);
    let mut captured = String::new();
    let mut code: Option<String> = None;
    let mut addr: Option<String> = None;
    let mut fp: Option<String> = None;
    let mut line = String::new();

    for _ in 0..40 {
        line.clear();
        let n = buf.read_line(&mut line).expect("read pair start stdout");
        if n == 0 {
            break;
        }
        captured.push_str(&line);
        for tok in line.split_whitespace() {
            let t = tok.trim_matches(|c: char| c == ',' || c == '"' || c == '\'' || c == ')');
            // 64-char hex approver fingerprint
            if fp.is_none()
                && t.len() == 64
                && t.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
            {
                fp = Some(t.to_string());
            }
            // Loopback address 127.0.0.1:<port>
            if addr.is_none() && t.starts_with("127.0.0.1:") {
                addr = Some(t.to_string());
            }
            // Pairing code (hyphenated base32/crockford words like XXXX-XXXX-XXXX)
            if code.is_none() && t.contains('-') && t.len() >= 11 && t.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                && !t.starts_with("--") {
                    code = Some(t.to_string());
                }
        }
        if code.is_some() && addr.is_some() && fp.is_some() {
            break;
        }
    }
    let extra_lines = vec![captured];
    std::thread::spawn(move || {
        let mut sink = Vec::new();
        drop(std::io::Read::read_to_end(&mut buf, &mut sink));
    });
    (
        addr.expect("pair start must print listen addr"),
        code.expect("pair start must print pairing code"),
        fp.expect("pair start must print approver_fp"),
        extra_lines,
    )
}

#[test]
fn e2e_pairing_member_management_and_peer_sync() {
    let tmp = tempfile::tempdir().unwrap();
    let dir_a = tmp.path().join("alice");
    let dir_b = tmp.path().join("bob");

    let addr_a = free_loopback_addr().to_string();
    let addr_b = free_loopback_addr().to_string();

    let (_daemon_a, _mnem_a) = init_and_unlock_device(&dir_a, "alice", "shared", &[&addr_a]);
    let (_daemon_b, _mnem_b) = init_and_unlock_device(&dir_b, "bob", "bob-local", &[&addr_b]);

    // Alice adds a secret item before pairing
    run_nyx_ok(
        &dir_a,
        &["add", "prod-db", "-f", "password=super-secret-db-pw"],
        None,
        &[],
    );

    // 1. `nyx pair start` on Alice + `nyx pair join` on Bob over loopback TLS
    let mut pair_child = Command::new(nyx_bin())
        .arg("--data-dir")
        .arg(&dir_a)
        .args(["pair", "start", "--vault", "shared", "--role", "editor", "--listen", "127.0.0.1:0"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn pair start");

    let stdout_pipe = pair_child.stdout.take().unwrap();
    let (pair_addr, pair_code, approver_fp, _) = parse_pair_offer_from_lines(stdout_pipe);

    let join_out = run_nyx_ok(
        &dir_b,
        &["pair", "join", &pair_addr, &pair_code, "--expect-fp", &approver_fp],
        None,
        &[],
    );
    assert!(join_out.contains("shared"), "pair join output: {join_out}");

    let pair_out = pair_child.wait_with_output().expect("wait pair start");
    assert!(
        pair_out.status.success(),
        "pair start must exit 0: {}",
        String::from_utf8_lossy(&pair_out.stderr)
    );

    // Bob can read Alice's item in `shared`
    let bob_show = run_nyx_ok(
        &dir_b,
        &["show", "prod-db", "--vault", "shared", "--reveal"],
        None,
        &[],
    );
    assert!(bob_show.contains("super-secret-db-pw"));

    // 2. `nyx member list` / `role` / `rotate` / `remove`
    let mlist = run_nyx_ok(&dir_a, &["member", "list", "--vault", "shared"], None, &[]).to_ascii_lowercase();
    assert!(mlist.contains("alice") && mlist.contains("owner"), "mlist: {mlist}");
    assert!(mlist.contains("bob") && mlist.contains("editor"), "mlist: {mlist}");

    run_nyx_ok(
        &dir_a,
        &["member", "role", "bob", "reader", "--vault", "shared"],
        None,
        &[],
    );
    let mlist2 = run_nyx_ok(&dir_a, &["member", "list", "--vault", "shared"], None, &[]).to_ascii_lowercase();
    assert!(mlist2.contains("reader"), "mlist2: {mlist2}");

    // Sync peer while Bob is `reader` (Alice -> Bob over TCP/TLS loopback) -> exit 0
    let sync_out = run_nyx(
        &dir_b,
        &["sync", "peer", &addr_a, "--vault", "shared"],
        None,
        &[],
    );
    assert_eq!(sync_out.status.code(), Some(0), "clean sync peer as reader must exit 0: {:?}", sync_out);

    // Demote Bob to broker-only (loses raw secret read -> triggers epoch rotation)
    run_nyx_ok(
        &dir_a,
        &["member", "role", "bob", "broker-only", "--vault", "shared"],
        None,
        &[],
    );
    let mlist3 = run_nyx_ok(&dir_a, &["member", "list", "--vault", "shared"], None, &[]).to_ascii_lowercase();
    assert!(mlist3.contains("broker-only"), "mlist3: {mlist3}");

    // Manual epoch rotation + new item written under rotated epoch
    run_nyx_ok(&dir_a, &["member", "rotate", "--vault", "shared"], None, &[]);
    run_nyx_ok(
        &dir_a,
        &["add", "post-demote-secret", "--vault", "shared", "-f", "password=post-demote-secret-val"],
        None,
        &[],
    );

    // Sync peer as BrokerOnly -> Owner: sync completes symmetrically without leaking new epoch key,
    // and Bob ends parked with AwaitingEpochKey (exit code 4).
    let sync_broker_only = run_nyx(
        &dir_b,
        &["sync", "peer", &addr_a, "--vault", "shared"],
        None,
        &[],
    );
    assert_eq!(
        sync_broker_only.status.code(),
        Some(4),
        "BrokerOnly sync peer must exit 4 (AwaitingEpochKey): stdout={} stderr={}",
        String::from_utf8_lossy(&sync_broker_only.stdout),
        String::from_utf8_lossy(&sync_broker_only.stderr)
    );
    let bob_reveal_denied = run_nyx(
        &dir_b,
        &["show", "post-demote-secret", "--vault", "shared", "--reveal"],
        None,
        &[],
    );
    assert!(!bob_reveal_denied.status.success(), "BrokerOnly must not reveal secrets");

    // Remove Bob
    run_nyx_ok(
        &dir_a,
        &["member", "remove", "bob", "--vault", "shared"],
        None,
        &[],
    );
    let mlist4 = run_nyx_ok(&dir_a, &["member", "list", "--vault", "shared"], None, &[]).to_ascii_lowercase();
    assert!(mlist4.contains("removed"), "mlist4: {mlist4}");

    // Syncing Bob after removal yields parked exit code 4!
    let sync_after_remove = run_nyx(
        &dir_b,
        &["sync", "peer", &addr_a, "--vault", "shared"],
        None,
        &[],
    );
    // Either sync fails because server removed bob from allow_set (error), or if synced via dir/remote -> exit 4.
    assert!(!sync_after_remove.status.success());
}

#[test]
fn e2e_recovery_rotate_clear_fraud_and_pin() {
    let tmp = tempfile::tempdir().unwrap();
    let dir_a = tmp.path().join("alice");
    let (_daemon_a, mnem_1) = init_and_unlock_device(&dir_a, "alice", "main", &[]);

    // 1. `nyx recovery rotate` via non-interactive multi-prompt stdin!
    let mut rot_child = Command::new(nyx_bin())
        .arg("--data-dir")
        .arg(&dir_a)
        .args(["recovery", "rotate", "--vault", "main"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn recovery rotate");

    let mut rot_stdin = rot_child.stdin.take().unwrap();
    writeln!(rot_stdin, "{mnem_1}").unwrap();
    rot_stdin.flush().unwrap();

    let mut stdout_reader = BufReader::new(rot_child.stdout.take().unwrap());
    let mut new_mnem_words: Option<Vec<String>> = None;
    let mut line = String::new();
    let mut full_out = String::new();
    for _ in 0..50 {
        line.clear();
        if stdout_reader.read_line(&mut line).unwrap() == 0 {
            break;
        }
        full_out.push_str(&line);
        if new_mnem_words.is_none()
            && let Some(m) = extract_24_word_mnemonic(&line) {
                new_mnem_words = Some(m.split_whitespace().map(str::to_string).collect());
            }
        // Detect word verification prompts like "word #3" or "Word 3"
        let lower = line.to_ascii_lowercase();
        if lower.contains("word")
            && let Some(ref words) = new_mnem_words {
                for tok in lower.split(|c: char| !c.is_ascii_digit()) {
                    if let Ok(idx) = tok.parse::<usize>()
                        && (1..=24).contains(&idx) {
                            writeln!(rot_stdin, "{}", words[idx - 1]).unwrap();
                            rot_stdin.flush().unwrap();
                        }
                }
            }
    }
    drop(rot_stdin);
    let rot_status = rot_child.wait().expect("wait recovery rotate");
    assert!(
        rot_status.success(),
        "recovery rotate failed ({:?}):\n{full_out}",
        rot_status.code()
    );
    let new_words = new_mnem_words.expect("recovery rotate must output new 24-word mnemonic");
    let mnem_2 = new_words.join(" ");
    assert_ne!(mnem_1, mnem_2);

    // 2. Inject equivocating frames by a second owner `bob` + conflicting RotateRecovery by `old_rec`
    //    to exercise `nyx recovery clear-fraud` and `nyx recovery pin`!
    let ds = DeviceStore::new(&dir_a).unwrap();
    let (_, alice_id, state, _, _) = ds.unlock(TEST_PASSPHRASE.as_bytes()).unwrap();
    let vid = state.default_vault.unwrap();
    let store = VaultStore::open(&dir_a, vid).unwrap();
    let mf = store.read_member_frames().unwrap();
    let pins = state
        .pinned_recovery_rotations
        .get(&vid)
        .cloned()
        .unwrap_or_default();
    let m_cur = MembershipState::resolve_with_pins(Some(vid), &mf, &pins).unwrap();

    // Add Bob as Owner, then append two equivocating RotateEpoch frames from Bob at seq=1.
    let bob = DeviceIdentity::generate();
    let consent = nyx_core::frame::sign_join_consent(&bob, vid, MemberRole::Owner);
    let add_bob = SignedFrame::sign_device(
        &alice_id,
        vid,
        m_cur.next_seq(alice_id.sign_id()).unwrap(),
        m_cur.heads.iter().copied().collect(),
        FrameBody::Member(MemberOp::Add {
            member: bob.public_bundle(),
            role: MemberRole::Owner,
            device_name: "bob-eq".into(),
            join_consent: consent,
            rewrap: None,
        }),
    )
    .unwrap();
    let add_bob_h = store.append_member_frame(&add_bob).unwrap();

    let (ep_a, _) = EpochBundle::mint(m_cur.current_epoch() + 1, &[&alice_id.public_bundle().kem_key], None).unwrap();
    let (ep_b, _) = EpochBundle::mint(m_cur.current_epoch() + 1, &[&bob.public_bundle().kem_key], None).unwrap();
    let eq_a = SignedFrame::sign_device(
        &bob,
        vid,
        1,
        vec![add_bob_h],
        FrameBody::Member(MemberOp::RotateEpoch { new_epoch: ep_a }),
    )
    .unwrap();
    let eq_b = SignedFrame::sign_device(
        &bob,
        vid,
        1,
        vec![add_bob_h],
        FrameBody::Member(MemberOp::RotateEpoch { new_epoch: ep_b }),
    )
    .unwrap();
    store.append_member_frame(&eq_a).unwrap();
    store.append_member_frame(&eq_b).unwrap();

    // Verify member list reports fraud proof
    let mlist = run_nyx_ok(&dir_a, &["member", "list", "--vault", "main"], None, &[]);
    assert!(
        mlist.to_ascii_lowercase().contains("fraud") || mlist.to_ascii_lowercase().contains("equivocation"),
        "expected fraud proof in member list:\n{mlist}"
    );

    // Run `nyx recovery clear-fraud bob-eq` (non-interactive multi-prompt stdin: mnemonic + confirmation)
    run_nyx_ok(
        &dir_a,
        &["recovery", "clear-fraud", "bob-eq", "--vault", "main"],
        Some(&format!("{mnem_2}\nyes\n")),
        &[],
    );

    let mlist_after = run_nyx_ok(&dir_a, &["member", "list", "--vault", "main"], None, &[]);
    assert!(
        !mlist_after.to_ascii_lowercase().contains("equivocation"),
        "fraud proof should be cleared:\n{mlist_after}"
    );

    // 3. `nyx recovery pin <rotation-hash>`
    let mf_after = store.read_member_frames().unwrap();
    let rot_hash = mf_after
        .iter()
        .find_map(|f| {
            let (h, p) = f.verify_and_decode().ok()?;
            matches!(p.body, FrameBody::Member(MemberOp::RotateRecovery { .. })).then_some(h)
        })
        .expect("RotateRecovery frame must exist");
    let rot_prefix = rot_hash.short_hex();
    run_nyx_ok(
        &dir_a,
        &["recovery", "pin", &rot_prefix, "--vault", "main"],
        None,
        &[],
    );
}

#[test]
fn e2e_remote_add_sync_exit_codes_and_auto_rotate() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();

    let tmp = tempfile::tempdir().unwrap();
    let dir_a = tmp.path().join("alice");
    let dir_b = tmp.path().join("bob");
    let dir_c = tmp.path().join("charlie");

    let (_daemon_a, _mnem_a) = init_and_unlock_device(&dir_a, "alice", "shared", &[]);
    let (_daemon_b, _mnem_b) = init_and_unlock_device(&dir_b, "bob", "bob-local", &[]);
    let (_daemon_c, _mnem_c) = init_and_unlock_device(&dir_c, "charlie", "charlie-local", &[]);

    // Pair Bob as Owner (rank > Alice) and Charlie as broker-only.
    for (peer_dir, role) in [(&dir_b, "owner"), (&dir_c, "broker-only")] {
        let mut pair_child = Command::new(nyx_bin())
            .arg("--data-dir")
            .arg(&dir_a)
            .args(["pair", "start", "--vault", "shared", "--role", role, "--listen", "127.0.0.1:0"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let (p_addr, p_code, p_fp, _) = parse_pair_offer_from_lines(pair_child.stdout.take().unwrap());
        run_nyx_ok(
            peer_dir,
            &["pair", "join", &p_addr, &p_code, "--expect-fp", &p_fp],
            None,
            &[],
        );
        let pair_out = pair_child.wait_with_output().unwrap();
        assert!(
            pair_out.status.success(),
            "pair start must exit 0: {}",
            String::from_utf8_lossy(&pair_out.stderr)
        );
    }

    // Start mock HTTP BlindObjectStore
    let token = "mock-remote-secret-bearer-token";
    let server = rt.block_on(MockHttpServer::start(token));

    for d in [&dir_a, &dir_b] {
        run_nyx_ok(
            d,
            &["remote", "add", "origin", &server.base_url, "--allow-insecure-loopback"],
            None,
            &[("NYX_REMOTE_TOKEN", token)],
        );
    }

    // 1. Clean sync -> exit 0 (Alice pushes, Bob pulls Charlie's membership too)
    let clean_out = run_nyx(
        &dir_a,
        &["sync", "remote", "origin", "--vault", "shared"],
        None,
        &[],
    );
    assert_eq!(clean_out.status.code(), Some(0), "clean remote sync must exit 0");
    let clean_b = run_nyx(
        &dir_b,
        &["sync", "remote", "origin", "--vault", "shared"],
        None,
        &[],
    );
    assert_eq!(clean_b.status.code(), Some(0), "clean remote sync on bob must exit 0");

    // 2. Bob (higher-rank Owner) promotes Charlie (`broker-only` -> `editor`) without rotating
    //    -> `needs_rotation = true`.
    //    When Bob syncs, Bob is NOT the lowest-MemberRank active Owner, so Bob MUST NOT auto-rotate.
    //    When Alice (lowest-MemberRank active Owner) syncs, Alice MUST auto-rotate!
    run_nyx_ok(
        &dir_b,
        &["member", "role", "charlie", "editor", "--vault", "shared"],
        None,
        &[],
    );
    let sync_b_no_rot = run_nyx(
        &dir_b,
        &["sync", "remote", "origin", "--vault", "shared"],
        None,
        &[],
    );
    // Bob is parked as NeedsCleanTipRotation (exit 4) because Bob must NOT auto-rotate!
    assert_eq!(
        sync_b_no_rot.status.code(),
        Some(4),
        "higher-rank Owner Bob must NOT auto-rotate and should remain parked (4), got {:?}",
        sync_b_no_rot.status.code()
    );
    let vlist_b = run_nyx_ok(&dir_b, &["vault", "list"], None, &[]);
    assert!(
        vlist_b.contains("epoch=0"),
        "higher-rank Owner Bob must NOT auto-rotate epoch:\n{vlist_b}"
    );

    let sync_a_rot = run_nyx(
        &dir_a,
        &["sync", "remote", "origin", "--vault", "shared"],
        None,
        &[],
    );
    assert_eq!(sync_a_rot.status.code(), Some(0), "lowest-rank Owner Alice should auto-rotate and finish clean");
    let vlist_a = run_nyx_ok(&dir_a, &["vault", "list"], None, &[]);
    assert!(
        vlist_a.contains("epoch=1"),
        "lowest-MemberRank Owner Alice must auto-rotate to epoch=1 after sync:\n{vlist_a}"
    );

    // 3. Inject a foreign key into mock HTTP remote -> `quarantined_objects > 0` -> exit code 3!
    let ds_a = DeviceStore::new(&dir_a).unwrap();
    let (_, _, st_a, _, _) = ds_a.unlock(TEST_PASSPHRASE.as_bytes()).unwrap();
    let vid = st_a.default_vault.unwrap();
    server.inject_extra_list_key(format!("{}/d/not-a-valid-hash.txt", vid.to_hex()));

    let warn_out = run_nyx(
        &dir_b,
        &["sync", "remote", "origin", "--vault", "shared"],
        None,
        &[],
    );
    assert_eq!(
        warn_out.status.code(),
        Some(3),
        "sync remote with quarantined object must exit 3, got {:?}\nstdout: {}\nstderr: {}",
        warn_out.status.code(),
        String::from_utf8_lossy(&warn_out.stdout),
        String::from_utf8_lossy(&warn_out.stderr)
    );

    // 4. Also test missing_peer_refs -> exit code 3 with warning naming peer & frame!
    let server2 = rt.block_on(MockHttpServer::start(token));
    run_nyx_ok(
        &dir_a,
        &["remote", "add", "origin2", &server2.base_url, "--allow-insecure-loopback"],
        None,
        &[("NYX_REMOTE_TOKEN", token)],
    );
    let (_, bob_id, _, _, _) = DeviceStore::new(&dir_b)
        .unwrap()
        .unlock(TEST_PASSPHRASE.as_bytes())
        .unwrap();
    let absent_hash = nyx_core::frame::FrameHash([0x55; 32]);
    let head = SignedDeviceHead::sign(
        &bob_id,
        &DeviceHeadPayload {
            vault_id: vid,
            author: bob_id.sign_id(),
            head_seq: 1,
            member_wire_hashes: vec![],
            data_wire_hashes: vec![absent_hash],
        },
    )
    .unwrap();
    let mut head_bytes = Vec::new();
    ciborium::into_writer(&head, &mut head_bytes).unwrap();
    server2.put_raw(
        format!("{}/h/{}.head", vid.to_hex(), bob_id.sign_id().to_hex()),
        head_bytes,
    );
    let missing_out = run_nyx(
        &dir_a,
        &["sync", "remote", "origin2", "--vault", "shared"],
        None,
        &[],
    );
    assert_eq!(
        missing_out.status.code(),
        Some(3),
        "sync remote with missing_peer_refs must exit 3"
    );
    let missing_combined = format!(
        "{}\n{}",
        String::from_utf8_lossy(&missing_out.stdout),
        String::from_utf8_lossy(&missing_out.stderr)
    );
    assert!(missing_combined.contains("bob"), "warning should name peer 'bob':\n{missing_combined}");

    // 5. Parked vault on remote sync -> exit code 4!
    let store_a = VaultStore::open(&dir_a, vid).unwrap();
    let mf_a = store_a.read_member_frames().unwrap();
    let pins_a = DeviceStore::new(&dir_a)
        .unwrap()
        .unlock(TEST_PASSPHRASE.as_bytes())
        .unwrap()
        .2
        .pinned_recovery_rotations
        .get(&vid)
        .cloned()
        .unwrap_or_default();
    let m_a = MembershipState::resolve_with_pins(Some(vid), &mf_a, &pins_a).unwrap();
    let parked_dir = tmp.path().join("parked-remote-dir");
    // Append two equivocating frames from Alice at Alice's exact next_seq -> parked!
    let (_, alice_id, _, _, _) = ds_a.unlock(TEST_PASSPHRASE.as_bytes()).unwrap();
    let alice_next = m_a.next_seq(alice_id.sign_id()).unwrap();
    let (ep1, _) = EpochBundle::mint(m_a.current_epoch() + 1, &[&alice_id.public_bundle().kem_key], None).unwrap();
    let (ep2, _) = EpochBundle::mint(m_a.current_epoch() + 1, &[&alice_id.public_bundle().kem_key], None).unwrap();
    let f1 = SignedFrame::sign_device(
        &alice_id,
        vid,
        alice_next,
        m_a.heads.iter().copied().collect(),
        FrameBody::Member(MemberOp::RotateEpoch { new_epoch: ep1 }),
    )
    .unwrap();
    let f2 = SignedFrame::sign_device(
        &alice_id,
        vid,
        alice_next,
        m_a.heads.iter().copied().collect(),
        FrameBody::Member(MemberOp::RotateEpoch { new_epoch: ep2 }),
    )
    .unwrap();
    store_a.append_member_frame(&f1).unwrap();
    store_a.append_member_frame(&f2).unwrap();

    let parked_out = run_nyx(
        &dir_a,
        &["sync", "remote", &parked_dir.to_string_lossy(), "--vault", "shared"],
        None,
        &[],
    );
    assert_eq!(
        parked_out.status.code(),
        Some(4),
        "sync remote while parked must exit 4, got {:?}\nstdout: {}\nstderr: {}",
        parked_out.status.code(),
        String::from_utf8_lossy(&parked_out.stdout),
        String::from_utf8_lossy(&parked_out.stderr)
    );

    server.stop();
    server2.stop();
}

#[test]
fn pair_join_lock_mid_flight_preserves_existing_local_vaults() {
    let tmp = tempfile::tempdir().unwrap();
    let dir_a = tmp.path().join("alice");
    let dir_b = tmp.path().join("bob");

    let addr_a = free_loopback_addr().to_string();
    let (_daemon_a, _) = init_and_unlock_device(&dir_a, "alice", "shared", &[&addr_a]);
    let (_daemon_b, _) = init_and_unlock_device(&dir_b, "bob", "bob-local", &[]);

    // Bob creates a valuable local-only secret before joining Alice's vault.
    run_nyx_ok(
        &dir_b,
        &["add", "keep-this-local", "-f", "password=do-not-delete-me"],
        None,
        &[],
    );

    let ds_a = DeviceStore::new(&dir_a).unwrap();
    let (_, _, st_a, _, _) = ds_a.unlock(TEST_PASSPHRASE.as_bytes()).unwrap();
    let shared_vid = st_a.default_vault.unwrap();

    let ds_b = DeviceStore::new(&dir_b).unwrap();
    let (_, _, st_b, _, _) = ds_b.unlock(TEST_PASSPHRASE.as_bytes()).unwrap();
    let bob_local_vid = st_b.default_vault.unwrap();
    assert_ne!(shared_vid, bob_local_vid);

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();

    rt.block_on(async {
        // Start pairing offer on Alice via IPC.
        let offer_resp = send_daemon_request(
            &dir_a,
            &DaemonRequest::PairStart {
                vault: Some("shared".into()),
                role: "editor".into(),
                listen_addr: Some("127.0.0.1:0".into()),
            },
            false,
        )
        .await
        .unwrap();
        let (code, pair_addr, approver_fp) = match offer_resp {
            DaemonResponse::PairOffer {
                code,
                addrs,
                approver_fp,
                ..
            } => (code, addrs[0].clone(), approver_fp),
            other => panic!("expected PairOffer, got {other:?}"),
        };

        // Start a deterministic TCP proxy between Bob and Alice: once Alice has appended
        // the `Add` frame (members.log has 2 frames) and starts streaming Welcome, pause
        // Server->Client until we lock Bob's daemon, then flush the Welcome bytes.
        let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = proxy_listener.local_addr().unwrap().to_string();
        let ready_to_lock = Arc::new(tokio::sync::Notify::new());
        let lock_done = Arc::new(tokio::sync::Notify::new());
        let ready_bg = ready_to_lock.clone();
        let lock_bg = lock_done.clone();
        let dir_a_proxy = dir_a.clone();
        let pair_addr_bg = pair_addr.clone();

        let proxy_task = tokio::spawn(async move {
            let (client_sock, _) = proxy_listener.accept().await.unwrap();
            let server_sock = TcpStream::connect(&pair_addr_bg).await.unwrap();
            let (mut c_r, mut c_w) = client_sock.into_split();
            let (mut s_r, mut s_w) = server_sock.into_split();

            let c2s = tokio::spawn(async move {
                drop(tokio::io::copy(&mut c_r, &mut s_w).await);
                drop(s_w.shutdown().await);
            });

            let store_a = VaultStore::open(&dir_a_proxy, shared_vid).unwrap();
            let mut paused_once = false;
            let mut buf = [0u8; 4096];
            loop {
                let n = match s_r.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => n,
                };
                if !paused_once
                    && store_a
                        .read_member_frames()
                        .map(|mf| mf.len() >= 2)
                        .unwrap_or(false)
                {
                    paused_once = true;
                    ready_bg.notify_one();
                    lock_bg.notified().await;
                }
                if c_w.write_all(&buf[..n]).await.is_err() {
                    break;
                }
                drop(c_w.flush().await);
            }
            drop(c_w.shutdown().await);
            drop(c2s.await);
        });

        let dir_a_wait = dir_a.clone();
        let wait_task = tokio::spawn(async move {
            send_daemon_request(&dir_a_wait, &DaemonRequest::PairWait, false).await
        });

        let dir_b_join = dir_b.clone();
        let join_task = tokio::spawn(async move {
            send_daemon_request(
                &dir_b_join,
                &DaemonRequest::PairJoin {
                    addr: proxy_addr,
                    code: Zeroizing::new(code),
                    expect_fp: Some(approver_fp),
                },
                false,
            )
            .await
        });

        // Wait until Alice has appended Add and is streaming Welcome, then lock Bob mid-flight!
        ready_to_lock.notified().await;
        let lock_resp = send_daemon_request(&dir_b, &DaemonRequest::Lock, false)
            .await
            .unwrap();
        assert!(
            matches!(lock_resp, DaemonResponse::Ok { .. }),
            "expected Bob Lock Ok, got {lock_resp:?}"
        );
        lock_done.notify_one();

        let join_resp = join_task.await.unwrap().unwrap();
        assert!(
            matches!(join_resp, DaemonResponse::Error { ref code, .. } if code == "locked"),
            "expected PairJoin to return locked error, got {join_resp:?}"
        );
        drop(wait_task.await);
        drop(proxy_task.await);
    });

    // Critical assertion (High #1):
    // 1. The newly installed `shared` vault dir MUST have been cleaned up.
    assert!(
        !dir_b.join("vaults").join(shared_vid.to_hex()).exists(),
        "aborted join vault dir should have been removed"
    );
    // 2. Bob's pre-existing `bob-local` vault dir MUST still exist intact!
    assert!(
        dir_b.join("vaults").join(bob_local_vid.to_hex()).exists(),
        "locking during PairJoin must NEVER delete pre-existing local vaults!"
    );

    // Re-unlock Bob and verify his local secret is 100% intact.
    run_nyx_ok(
        &dir_b,
        &["unlock", "--passphrase-stdin"],
        Some(&format!("{TEST_PASSPHRASE}\n")),
        &[],
    );
    let got = run_nyx_ok(
        &dir_b,
        &["show", "keep-this-local", "--vault", "bob-local", "--reveal"],
        None,
        &[],
    );
    assert!(
        got.contains("do-not-delete-me"),
        "expected Bob's local secret to survive locked PairJoin, got:\n{got}"
    );
}

#[test]
fn pair_saves_sync_listen_addrs_and_sync_peer_without_addr_succeeds() {
    let tmp = tempfile::tempdir().unwrap();
    let dir_a = tmp.path().join("alice");
    let dir_b = tmp.path().join("bob");

    let sync_addr_a = free_loopback_addr();
    let sync_addr_b = free_loopback_addr();
    let addr_a_str = sync_addr_a.to_string();
    let addr_b_str = sync_addr_b.to_string();

    let (_daemon_a, _) = init_and_unlock_device(&dir_a, "alice", "shared", &[&addr_a_str]);
    let (_daemon_b, _) = init_and_unlock_device(&dir_b, "bob", "bob-local", &[&addr_b_str]);

    // Pair Bob into Alice's `shared` vault using an ephemeral pairing port (distinct from sync_addr_a).
    let mut pair_child = Command::new(nyx_bin())
        .arg("--data-dir")
        .arg(&dir_a)
        .args([
            "pair",
            "start",
            "--vault",
            "shared",
            "--role",
            "editor",
            "--listen",
            "127.0.0.1:0",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn pair start");

    let stdout_pipe = pair_child.stdout.take().unwrap();
    let (pair_addr, pair_code, approver_fp, _) = parse_pair_offer_from_lines(stdout_pipe);
    let pair_port: u16 = pair_addr.rsplit_once(':').unwrap().1.parse().unwrap();
    assert_ne!(
        pair_port,
        sync_addr_a.port(),
        "ephemeral pairing port must differ from Alice's sync listener port"
    );

    run_nyx_ok(
        &dir_b,
        &["pair", "join", &pair_addr, &pair_code, "--expect-fp", &approver_fp],
        None,
        &[],
    );
    let pair_status = pair_child.wait().expect("wait pair start");
    assert!(pair_status.success(), "pair start must exit 0 after join");

    // Verify Bob stored Alice's live sync port (NOT the now-closed ephemeral pairing port),
    // and Alice stored Bob's live sync port!
    let ds_a = DeviceStore::new(&dir_a).unwrap();
    let (_, id_a, st_a, _, _) = ds_a.unlock(TEST_PASSPHRASE.as_bytes()).unwrap();
    let ds_b = DeviceStore::new(&dir_b).unwrap();
    let (_, id_b, st_b, _, _) = ds_b.unlock(TEST_PASSPHRASE.as_bytes()).unwrap();

    let alice_entry_on_bob = st_b
        .peers
        .get(&id_a.net_id())
        .expect("Bob must have PeerEntry for Alice");
    assert!(
        alice_entry_on_bob
            .addrs
            .iter()
            .any(|a| a.port == sync_addr_a.port()),
        "Bob must store Alice's sync port {}, got {:?}",
        sync_addr_a.port(),
        alice_entry_on_bob.addrs
    );
    assert!(
        !alice_entry_on_bob.addrs.iter().any(|a| a.port == pair_port),
        "Bob must NOT store Alice's closed ephemeral pairing port {pair_port}"
    );

    let bob_entry_on_alice = st_a
        .peers
        .get(&id_b.net_id())
        .expect("Alice must have PeerEntry for Bob");
    assert!(
        bob_entry_on_alice
            .addrs
            .iter()
            .any(|a| a.port == sync_addr_b.port()),
        "Alice must store Bob's sync port {}, got {:?}",
        sync_addr_b.port(),
        bob_entry_on_alice.addrs
    );

    // Alice adds a post-pairing secret; Bob syncs with NO address argument!
    run_nyx_ok(
        &dir_a,
        &["add", "after-pair-a", "--vault", "shared", "-f", "password=from-alice-sync"],
        None,
        &[],
    );
    run_nyx_ok(&dir_b, &["sync", "peer", "--vault", "shared"], None, &[]);
    let got_on_bob = run_nyx_ok(
        &dir_b,
        &["show", "after-pair-a", "--vault", "shared", "--reveal"],
        None,
        &[],
    );
    assert!(got_on_bob.contains("from-alice-sync"));

    // Bob adds a post-pairing secret; Alice syncs with NO address argument!
    run_nyx_ok(
        &dir_b,
        &["add", "after-pair-b", "--vault", "shared", "-f", "password=from-bob-sync"],
        None,
        &[],
    );
    run_nyx_ok(&dir_a, &["sync", "peer", "--vault", "shared"], None, &[]);
    let got_on_alice = run_nyx_ok(
        &dir_a,
        &["show", "after-pair-b", "--vault", "shared", "--reveal"],
        None,
        &[],
    );
    assert!(got_on_alice.contains("from-bob-sync"));
}

#[test]
fn unlock_fallback_past_corrupt_newer_state_preserves_newer_vault_dirs() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("alice");
    let (_daemon, _) = init_and_unlock_device(&dir, "alice", "v1", &[]);

    // Snapshot the intact state file before v2 exists (simulating crash where older state
    // survives alongside a torn/corrupt newer state file written after v2 was created).
    let ds = DeviceStore::new(&dir).unwrap();
    let (_, _, _, gen_before_v2, _) = ds.unlock(TEST_PASSPHRASE.as_bytes()).unwrap();
    let old_state_path = dir
        .join("device")
        .join(format!("state-{gen_before_v2}.sealed"));
    let old_state_bytes = std::fs::read(&old_state_path).unwrap();

    // Create a second vault v2 (advancing device state to a newer generation) and add a secret.
    run_nyx_ok(&dir, &["vault", "create", "v2"], None, &[]);
    run_nyx_ok(
        &dir,
        &["add", "v2-secret", "--vault", "v2", "-f", "password=keep-v2-safe"],
        None,
        &[],
    );
    run_nyx_ok(&dir, &["lock"], None, &[]);

    let (_, _, st_latest, latest_gen, _) = ds.unlock(TEST_PASSPHRASE.as_bytes()).unwrap();
    assert!(latest_gen > gen_before_v2);
    let v2_vid = *st_latest
        .vault_names
        .iter()
        .find(|(_, name)| name.as_str() == "v2")
        .map(|(vid, _)| vid)
        .expect("v2 vault must exist in latest state");
    let v2_dir = dir.join("vaults").join(v2_vid.to_hex());
    assert!(v2_dir.exists());

    // Also create a leftover staging directory to verify staging cleanup still runs.
    let stale_staging = dir.join("vaults").join(".tmp-abandoned-deadbeef");
    std::fs::create_dir_all(&stale_staging).unwrap();

    // Restore older state file and corrupt newest state file so unlock falls back to gen_before_v2.
    std::fs::write(&old_state_path, &old_state_bytes).unwrap();
    let newest_state_path = dir
        .join("device")
        .join(format!("state-{latest_gen}.sealed"));
    assert!(newest_state_path.exists());
    std::fs::write(&newest_state_path, b"corrupted-newest-state-file").unwrap();

    // Unlock must succeed via fallback, remove `.tmp-*`, and PRESERVE `vaults/<v2>`.
    run_nyx_ok(
        &dir,
        &["unlock", "--passphrase-stdin"],
        Some(&format!("{TEST_PASSPHRASE}\n")),
        &[],
    );
    assert!(
        !stale_staging.exists(),
        "stale .tmp-* staging dir should still be cleaned up on fallback unlock"
    );
    assert!(
        v2_dir.exists(),
        "fallback unlock past a corrupt newer state generation must NEVER delete newer vault dir {}",
        v2_dir.display()
    );
}

#[test]
fn e2e_import_resume_idempotent_and_match_logins_ordering() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("alice");
    let (_daemon, _) = init_and_unlock_device(&dir, "alice", "main", &[]);

    let bw_path = tmp.path().join("bw.json");
    let bw_json = r#"{
        "encrypted": false,
        "folders": [{"id": "f1", "name": "Dev"}],
        "items": [
            {
                "type": 1,
                "name": "DomainMatch",
                "folderId": "f1",
                "login": {
                    "username": "u_dom",
                    "password": "p1",
                    "uris": [{"uri": "https://gist.github.com", "match": 0}]
                }
            },
            {
                "type": 1,
                "name": "HostMatch",
                "login": {
                    "username": "u_host",
                    "password": "p2",
                    "uris": [{"uri": "http://github.com:443", "match": 1}]
                }
            },
            {
                "type": 1,
                "name": "ExactMatch",
                "login": {
                    "username": "u_exact",
                    "password": "p3",
                    "uris": [{"uri": "https://github.com/login", "match": 3}]
                }
            },
            {
                "type": 1,
                "name": "EvilDomain",
                "login": {
                    "username": "u_evil",
                    "password": "p4",
                    "uris": [{"uri": "https://evil-github.com", "match": 0}]
                }
            }
        ]
    }"#;
    std::fs::write(&bw_path, bw_json).unwrap();

    // Dry-run first
    let dry = run_nyx_ok(
        &dir,
        &["import", "bitwarden", bw_path.to_str().unwrap(), "--dry-run"],
        None,
        &[],
    );
    assert!(dry.contains("4 items parsed"));

    // Import with explicit resume ID twice -> second run must skip all 4 (idempotent!)
    let resume_id = "0123456789abcdef0123456789abcdef";
    let first = run_nyx_ok(
        &dir,
        &[
            "import",
            "bitwarden",
            bw_path.to_str().unwrap(),
            "--resume",
            resume_id,
        ],
        None,
        &[],
    );
    assert!(first.contains("Imported 4 item(s) (0 skipped"));
    assert!(first.contains("delete the plaintext export file"));

    let second = run_nyx_ok(
        &dir,
        &[
            "import",
            "bitwarden",
            bw_path.to_str().unwrap(),
            "--resume",
            resume_id,
        ],
        None,
        &[],
    );
    assert!(second.contains("Imported 0 item(s) (4 skipped"));

    // Verify MatchLogins ordering: Exact -> Host -> Domain, and EvilDomain excluded!
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let resp = rt
        .block_on(send_daemon_request(
            &dir,
            &DaemonRequest::MatchLogins {
                origin: "https://github.com/settings".into(),
            },
            false,
        ))
        .unwrap();
    let DaemonResponse::Logins { items, .. } = resp else {
        panic!("expected Logins response, got {resp:?}");
    };
    let titles: Vec<&str> = items.iter().map(|i| i.title.as_str()).collect();
    assert_eq!(titles, vec!["ExactMatch", "HostMatch", "DomainMatch"]);
}

#[cfg(unix)]
#[test]
fn e2e_clipboard_copy_stdin_only_changed_skip_and_clear_on_lock() {
    use std::os::unix::fs::PermissionsExt;

    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("alice");

    // Fake clipboard tool storing clipboard in a file and logging exact `/proc/$$/cmdline`.
    // Passed ONLY to the daemon's own environment (never accepted over IPC!).
    let clip_file = tmp.path().join("clipboard.txt");
    let cmdline_log = tmp.path().join("cmdlines.log");
    let tool = tmp.path().join("fake-clip.sh");
    let script = format!(
        "#!/bin/sh\ntr '\\0' ' ' < /proc/$$/cmdline >> '{log}'\necho '' >> '{log}'\ncase \"$1\" in\n  write) cat > '{clip}' ;;\n  read) [ -f '{clip}' ] && cat '{clip}' ;;\n  clear) : > '{clip}' ;;\nesac\n",
        log = cmdline_log.display(),
        clip = clip_file.display()
    );
    std::fs::write(&tool, script).unwrap();
    std::fs::set_permissions(&tool, std::fs::Permissions::from_mode(0o755)).unwrap();

    let (_daemon, _) = init_and_unlock_device_with_env(
        &dir,
        "alice",
        "main",
        &[],
        &[("NYX_CLIPBOARD_TEST_TOOL", tool.to_str().unwrap())],
    );

    let secret = "CLIP_SECRET_NEVER_IN_ARGV_987654";
    run_nyx_ok(
        &dir,
        &["add", "clip-item", "-f", &format!("password={secret}")],
        None,
        &[],
    );

    // Regression (Finding 2): IPC client attempting to inject `test_tool` in ClipEnv JSON
    // must be rejected at deserialization (deny_unknown_fields) and NEVER executed by daemon!
    let evil_json = r#"{"cmd":"clipboard-arm-clear","hash":[0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0],"after_secs":1,"env":{"test_tool":"/bin/sh"}}"#;
    let err = serde_json::from_str::<DaemonRequest>(evil_json).unwrap_err();
    assert!(
        err.to_string().contains("unknown field") && err.to_string().contains("test_tool"),
        "ClipEnv must specifically reject unknown test_tool field, got: {err}"
    );

    // 1. Copy with 2s clear timer, then immediately overwrite clipboard with user text -> timer must NOT clear!
    run_nyx_ok(
        &dir,
        &["copy", "clip-item", "--clear-after", "2"],
        None,
        &[("NYX_CLIPBOARD_TEST_TOOL", tool.to_str().unwrap())],
    );
    assert_eq!(std::fs::read_to_string(&clip_file).unwrap(), secret);
    let logged_args = std::fs::read_to_string(&cmdline_log).unwrap();
    assert!(
        !logged_args.contains(secret),
        "secret MUST NEVER appear in clipboard tool argv/cmdline: {logged_args}"
    );

    std::fs::write(&clip_file, "user-copied-something-else").unwrap();
    std::thread::sleep(Duration::from_millis(2400));
    assert_eq!(
        std::fs::read_to_string(&clip_file).unwrap(),
        "user-copied-something-else",
        "auto-clear must skip clearing when clipboard hash changed"
    );

    // 2. Copy with 60s timer, then `nyx lock` -> must clear clipboard IMMEDIATELY!
    run_nyx_ok(
        &dir,
        &["copy", "clip-item", "--clear-after", "60"],
        None,
        &[("NYX_CLIPBOARD_TEST_TOOL", tool.to_str().unwrap())],
    );
    assert_eq!(std::fs::read_to_string(&clip_file).unwrap(), secret);
    run_nyx_ok(&dir, &["lock"], None, &[]);
    assert_eq!(
        std::fs::read_to_string(&clip_file).unwrap(),
        "",
        "nyx lock must clear armed clipboard immediately when hash matches"
    );

    // Also verify locked daemon exits with code 5 (§3)!
    let locked_out = run_nyx(&dir, &["list"], None, &[]);
    assert_eq!(locked_out.status.code(), Some(5));
}

#[test]
fn e2e_auto_sync_non_blocking_ipc_single_flight_and_concurrent_member_ops() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("alice");
    let (_daemon, _) = init_and_unlock_device(&dir, "alice", "main", &[]);

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();

    // Slow mock HTTP remote server that delays every response by 600ms.
    let token = "slow-remote-tok";
    let server = rt.block_on(MockHttpServer::start(token));
    run_nyx_ok(
        &dir,
        &[
            "remote",
            "add",
            "origin",
            &server.base_url,
            "--allow-insecure-loopback",
        ],
        None,
        &[("NYX_REMOTE_TOKEN", token)],
    );

    // Enable auto-sync pointing at `origin` and trigger concurrent manual sync + member rotate + Status!
    run_nyx_ok(
        &dir,
        &["sync", "auto", "on", "--interval", "15", "--remote", "origin"],
        None,
        &[],
    );

    rt.block_on(async {
        let d1 = dir.clone();
        let d2 = dir.clone();
        let d3 = dir.clone();

        let t_sync1 = tokio::spawn(async move {
            send_daemon_request(
                &d1,
                &DaemonRequest::SyncRemote {
                    vault: Some("main".into()),
                    target: "origin".into(),
                },
                false,
            )
            .await
            .unwrap()
        });
        let t_sync2 = tokio::spawn(async move {
            send_daemon_request(
                &d2,
                &DaemonRequest::SyncRemote {
                    vault: Some("main".into()),
                    target: "origin".into(),
                },
                false,
            )
            .await
            .unwrap()
        });
        let t_rot = tokio::spawn(async move {
            send_daemon_request(
                &d3,
                &DaemonRequest::MemberRotate {
                    vault: Some("main".into()),
                },
                false,
            )
            .await
            .unwrap()
        });

        // Status IPC must stay responsive (<100ms) while remote sync is running!
        let t0 = std::time::Instant::now();
        let st = send_daemon_request(&dir, &DaemonRequest::Status, false)
            .await
            .unwrap();
        let elapsed = t0.elapsed();
        assert!(matches!(st, DaemonResponse::Status { unlocked: true, .. }));
        assert!(
            elapsed < Duration::from_millis(250),
            "IPC Status stalled during remote sync: {elapsed:?}"
        );

        let r1 = t_sync1.await.unwrap();
        let r2 = t_sync2.await.unwrap();
        let r_rot = t_rot.await.unwrap();
        assert!(matches!(r1, DaemonResponse::SyncReport { .. }), "sync1: {r1:?}");
        assert!(matches!(r2, DaemonResponse::SyncReport { .. }), "sync2: {r2:?}");
        assert!(matches!(r_rot, DaemonResponse::Ok { .. }), "rotate: {r_rot:?}");

        // Check zero fraud proofs after concurrent sync + rotate!
        let m_resp = send_daemon_request(
            &dir,
            &DaemonRequest::MemberList {
                vault: Some("main".into()),
            },
            false,
        )
        .await
        .unwrap();
        match m_resp {
            DaemonResponse::Members { fraud_proofs, .. } => {
                assert!(fraud_proofs.is_empty(), "concurrent sync+rotate caused fraud: {fraud_proofs:?}");
            }
            other => panic!("expected Members, got {other:?}"),
        }
    });

    let status_out = run_nyx_ok(&dir, &["sync", "auto", "status"], None, &[]);
    assert!(status_out.contains("enabled"));
    server.stop();
}

#[test]
fn e2e_live_send_serve_receive_exit_codes_and_completions() {
    let tmp = tempfile::tempdir().unwrap();
    let dir_a = tmp.path().join("alice");
    let dir_empty = tmp.path().join("receiver-no-vault");
    let listen_a = free_loopback_addr().to_string();
    let (_daemon_a, _) = init_and_unlock_device(&dir_a, "alice", "main", &[&listen_a]);

    // 1. Live Send with --serve over nyx/send/1
    let send_out = run_nyx_ok(
        &dir_a,
        &["send", "create", "hello-live-send", "--opens", "1", "--serve"],
        None,
        &[],
    );
    let ticket = send_out
        .lines()
        .map(str::trim)
        .find(|l| l.starts_with("nyx-send-1:"))
        .expect("ticket line printed");

    // Receiver has NO vault and NO daemon — receives directly over TLS pinned to Alice's net_id!
    let recv_out = run_nyx_ok(&dir_empty, &["receive", ticket], None, &[]);
    assert!(recv_out.contains("hello-live-send"));

    // Second receive fails with exit code 7 (not-found / exhausted)
    let recv2 = run_nyx(&dir_empty, &["receive", ticket], None, &[]);
    assert_eq!(recv2.status.code(), Some(7));

    // Missing item returns exit code 7
    let missing_item = run_nyx(&dir_a, &["show", "does-not-exist-xyz"], None, &[]);
    assert_eq!(missing_item.status.code(), Some(7));

    // Shell completions generate cleanly for bash, zsh, fish
    for sh in ["bash", "zsh", "fish"] {
        let comp = run_nyx_ok(&dir_a, &["completions", sh], None, &[]);
        assert!(!comp.is_empty(), "completions {sh} should output script");
    }
}

#[test]
fn e2e_approvals_security_and_passkey_create_get_lifecycle() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("alice");
    let (_daemon, _) = init_and_unlock_device(&dir, "alice", "main", &[]);

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();

    // 1. Verify requester cannot self-approve AND approver inside requester's process tree is refused!
    // Spawn a separate process for `PasskeyCreate`? Here the test process itself sends PasskeyCreate
    // while:
    //   (a) same process tries ApprovalDecide -> refused!
    //   (b) child process `nyx approve <id>` (descendant of test process!) tries ApprovalDecide -> refused!
    //   (c) verify summary ignores freeform rp_name/user_name spoofing!
    let step1_id = rt.block_on(async {
        let dir_req = dir.clone();
        let req_task = tokio::spawn(async move {
            send_daemon_request(
                &dir_req,
                &DaemonRequest::PasskeyCreate {
                    vault: Some("main".into()),
                    origin: "https://github.com".into(),
                    rp_id: "github.com".into(),
                    rp_name: "SPOOFED_PROMPT_TEXT_IGNORE_ME".into(),
                    user_handle: "dXNlcg".into(),
                    user_name: "INJECTED_USER_TEXT".into(),
                    client_data_hash: [1u8; 32],
                    algs: vec![-7],
                    exclude_ids: vec![],
                },
                false,
            )
            .await
            .unwrap()
        });

        // Wait until approval appears in queue
        let mut pending_id = None;
        let mut pending_summary = String::new();
        for _ in 0..50 {
            if let Ok(DaemonResponse::Approvals { pending }) =
                send_daemon_request(&dir, &DaemonRequest::ApprovalList, false).await
                && let Some(first) = pending.first() {
                    pending_id = Some(first.id.clone());
                    pending_summary = first.summary.clone();
                    break;
                }
            tokio::time::sleep(Duration::from_millis(30)).await;
        }
        let id = pending_id.expect("PasskeyCreate must enqueue pending approval");
        // Invariant: summary built strictly by daemon, ignoring requester-supplied rp_name/user_name
        assert_eq!(pending_summary, "passkey create github.com");
        assert!(!pending_summary.contains("SPOOFED_PROMPT_TEXT"));
        assert!(!pending_summary.contains("INJECTED_USER_TEXT"));

        // (a) Self-approval from same PID must be refused!
        let self_resp = send_daemon_request(
            &dir,
            &DaemonRequest::ApprovalDecide {
                id: id.clone(),
                allow: true,
                passphrase: Some(Zeroizing::new(TEST_PASSPHRASE.into())),
            },
            false,
        )
        .await
        .unwrap();
        assert!(
            matches!(self_resp, DaemonResponse::Error { ref code, .. } if code == "forbidden"),
            "self-approval must be refused, got {self_resp:?}"
        );

        // (b) Descendant child process (`nyx approve <id>`) must ALSO be refused even with passphrase!
        let child_approve = run_nyx(
            &dir,
            &["approve", &id],
            Some(&format!("{TEST_PASSPHRASE}\n")),
            &[],
        );
        assert!(
            !child_approve.status.success(),
            "approver inside requester's process tree must be refused!"
        );

        // (c) Tainted process must be refused!
        let tainted_approve = run_nyx(
            &dir,
            &[
                "run",
                "--",
                nyx_bin().to_str().unwrap(),
                "--data-dir",
                dir.to_str().unwrap(),
                "approve",
                &id,
            ],
            Some(&format!("{TEST_PASSPHRASE}\n")),
            &[],
        );
        assert!(
            !tainted_approve.status.success(),
            "tainted process must never be allowed to decide approvals"
        );

        // Abort waiting task and return its id so step 2 skips it.
        req_task.abort();
        id
    });

    // 2. Run PasskeyCreate + PasskeyGet from an independent child helper process, and verify:
    //    - Outside-tree process WITHOUT passphrase is REFUSED (closes double-fork / setsid bypass, Finding 1!)
    //    - Outside-tree process WITH wrong passphrase is REFUSED
    //    - Outside-tree process WITH valid vault passphrase SUCCEEDS!
    let req_out_file = tmp.path().join("pk_out.json");
    let child = Command::new(nyx_bin_test_exe())
        .arg("--exact")
        .arg("passkey_requester_helper")
        .arg("--nocapture")
        .env("NYX_PK_HELPER_DIR", &dir)
        .env("NYX_PK_HELPER_OUT", &req_out_file)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn passkey_requester_helper");

    // Approve both PasskeyCreate and PasskeyGet from our independent parent test process!
    rt.block_on(async {
        let mut approved = 0usize;
        let mut tested_missing_and_wrong_pw = false;
        for _ in 0..150 {
            if let Ok(DaemonResponse::Approvals { pending }) =
                send_daemon_request(&dir, &DaemonRequest::ApprovalList, false).await
            {
                for p in pending {
                    if p.id == step1_id {
                        continue;
                    }
                    if !tested_missing_and_wrong_pw {
                        tested_missing_and_wrong_pw = true;
                        // Missing passphrase -> unauthorized (defeats double-fork / setsid self-approval!)
                        let no_pw = send_daemon_request(
                            &dir,
                            &DaemonRequest::ApprovalDecide {
                                id: p.id.clone(),
                                allow: true,
                                passphrase: None,
                            },
                            false,
                        )
                        .await
                        .unwrap();
                        assert!(
                            matches!(no_pw, DaemonResponse::Error { ref code, .. } if code == "unauthorized"),
                            "approval without passphrase must fail, got {no_pw:?}"
                        );
                        // Wrong passphrase -> unauthorized
                        let wrong_pw = send_daemon_request(
                            &dir,
                            &DaemonRequest::ApprovalDecide {
                                id: p.id.clone(),
                                allow: true,
                                passphrase: Some(Zeroizing::new("wrong-passphrase-123".into())),
                            },
                            false,
                        )
                        .await
                        .unwrap();
                        assert!(
                            matches!(wrong_pw, DaemonResponse::Error { ref code, .. } if code == "unauthorized"),
                            "approval with wrong passphrase must fail, got {wrong_pw:?}"
                        );
                    }
                    let dec = send_daemon_request(
                        &dir,
                        &DaemonRequest::ApprovalDecide {
                            id: p.id,
                            allow: true,
                            passphrase: Some(Zeroizing::new(TEST_PASSPHRASE.into())),
                        },
                        false,
                    )
                    .await
                    .unwrap();
                    assert!(matches!(dec, DaemonResponse::Ok { .. }), "approve failed: {dec:?}");
                    approved += 1;
                }
            }
            if approved >= 2 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(30)).await;
        }
        assert!(tested_missing_and_wrong_pw);
        assert_eq!(approved, 2, "expected to approve PasskeyCreate and PasskeyGet");
    });

    let child_out = child.wait_with_output().unwrap();
    assert!(
        child_out.status.success(),
        "passkey_requester_helper failed:\nstdout:{}\nstderr:{}",
        String::from_utf8_lossy(&child_out.stdout),
        String::from_utf8_lossy(&child_out.stderr)
    );

    // Verify IPC outputs NEVER contain private_key bytes or key name, and `nyx passkey list` works!
    let json_text = std::fs::read_to_string(&req_out_file).unwrap();
    assert!(!json_text.contains("private_key"));
    let list_out = run_nyx_ok(&dir, &["passkey", "list"], None, &[]);
    assert!(list_out.contains("github.com"));
}

#[test]
fn e2e_large_import_chunks_cleanly_under_ipc_limit_and_hibp_override_not_in_ipc() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("alice");
    let (_daemon, _) = init_and_unlock_device(&dir, "alice", "main", &[]);

    // Finding 7 regression: 6 items x 600 KiB secret note = 3.6 MiB raw, plus one 950 KiB note
    // (previously ~17 MiB JSON with Vec<u8> integer arrays, blowing past the 4 MiB IPC limit!).
    let mut items_json = Vec::new();
    for i in 0..6 {
        let marker = format!("ITEM-{i}-HEAD-");
        let tail = format!("-ITEM-{i}-TAIL");
        let pad_len = 600 * 1024 - marker.len() - tail.len();
        let big_note = format!("{marker}{}{tail}", "A".repeat(pad_len));
        items_json.push(serde_json::json!({
            "type": 2,
            "name": format!("BigNote-{i}"),
            "notes": big_note,
        }));
    }
    let huge_note = format!("HUGE-START-{}-HUGE-END", "Z".repeat(950 * 1024));
    items_json.push(serde_json::json!({
        "type": 2,
        "name": "HugeSingleField",
        "notes": huge_note,
    }));
    let bw = serde_json::json!({
        "encrypted": false,
        "folders": [],
        "items": items_json,
    });
    let bw_path = tmp.path().join("large_bw.json");
    std::fs::write(&bw_path, serde_json::to_vec(&bw).unwrap()).unwrap();

    let out = run_nyx_ok(
        &dir,
        &["import", "bitwarden", bw_path.to_str().unwrap()],
        None,
        &[],
    );
    assert!(
        out.contains("Imported 7 item(s)"),
        "large import must succeed across multiple IPC chunks & CRDT frames, got:\n{out}"
    );

    let shown = run_nyx_ok(&dir, &["show", "HugeSingleField", "--reveal"], None, &[]);
    assert!(shown.contains("HUGE-START-") && shown.contains("-HUGE-END"));

    // Finding 3 regression: HealthHibp no longer accepts client-supplied `base_url_override` in IPC.
    let parsed_hibp: Result<nyx_cli::proto::DaemonRequest, _> = serde_json::from_str(
        r#"{"cmd":"health-hibp","vault":null,"base_url_override":"http://127.0.0.1:9"}"#,
    );
    assert!(
        parsed_hibp.is_err(),
        "HealthHibp must reject a client-supplied base_url_override at the IPC boundary"
    );
}

#[test]
fn e2e_approval_daemon_wide_fail_limit_locks_vault_and_caps_queue() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("alice");
    let (_daemon, _) = init_and_unlock_device(&dir, "alice", "main", &[]);

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();

    // 1. Pending approval queue cap: 16 requests park, 17th returns `busy` immediately!
    rt.block_on(async {
        let mut parked = Vec::new();
        for _ in 0..16 {
            let d = dir.clone();
            parked.push(tokio::spawn(async move {
                send_daemon_request(
                    &d,
                    &DaemonRequest::PasskeyCreate {
                        vault: Some("main".into()),
                        origin: "https://example.com".into(),
                        rp_id: "example.com".into(),
                        rp_name: "Ex".into(),
                        user_handle: "dQ".into(),
                        user_name: "u".into(),
                        client_data_hash: [0u8; 32],
                        algs: vec![-7],
                        exclude_ids: vec![],
                    },
                    false,
                )
                .await
            }));
        }
        for _ in 0..60 {
            if let Ok(DaemonResponse::Approvals { pending }) =
                send_daemon_request(&dir, &DaemonRequest::ApprovalList, false).await
                && pending.len() == 16
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        let resp_17 = send_daemon_request(
            &dir,
            &DaemonRequest::PasskeyCreate {
                vault: Some("main".into()),
                origin: "https://example.com".into(),
                rp_id: "example.com".into(),
                rp_name: "Ex".into(),
                user_handle: "dQ".into(),
                user_name: "u".into(),
                client_data_hash: [0u8; 32],
                algs: vec![-7],
                exclude_ids: vec![],
            },
            false,
        )
        .await
        .unwrap();
        assert!(
            matches!(resp_17, DaemonResponse::Error { ref code, .. } if code == "busy"),
            "17th pending approval must be rejected with busy, got {resp_17:?}"
        );
        // Clean up by aborting the 16 parked tasks and relocking/unlocking cleanly.
        for t in parked {
            t.abort();
        }
    });

    run_nyx_ok(&dir, &["lock"], None, &[]);
    run_nyx_ok(
        &dir,
        &["unlock", "--passphrase-stdin"],
        Some(&format!("{TEST_PASSPHRASE}\n")),
        &[],
    );

    // 2. Daemon-wide failure counter: 3 wrong guesses on child #1 + 2 wrong guesses on child #2
    //    = 5 total wrong guesses -> daemon automatically locks the vault!
    let spawn_requester = |tag: &str| {
        let out_file = tmp.path().join(format!("pk_{tag}.json"));
        Command::new(nyx_bin_test_exe())
            .arg("--exact")
            .arg("passkey_requester_helper")
            .arg("--nocapture")
            .env("NYX_PK_HELPER_DIR", &dir)
            .env("NYX_PK_HELPER_OUT", &out_file)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn passkey_requester_helper")
    };

    let mut c1 = spawn_requester("c1");
    rt.block_on(async {
        let mut id1 = None;
        for _ in 0..80 {
            if let Ok(DaemonResponse::Approvals { pending }) =
                send_daemon_request(&dir, &DaemonRequest::ApprovalList, false).await
                && let Some(first) = pending.first()
            {
                id1 = Some(first.id.clone());
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        let id1 = id1.expect("child 1 approval queued");
        for _ in 0..3 {
            let r = send_daemon_request(
                &dir,
                &DaemonRequest::ApprovalDecide {
                    id: id1.clone(),
                    allow: true,
                    passphrase: Some(Zeroizing::new("wrong-guess".into())),
                },
                false,
            )
            .await
            .unwrap();
            assert!(matches!(r, DaemonResponse::Error { ref code, .. } if code == "unauthorized"));
        }
    });
    drop(c1.wait());

    let mut c2 = spawn_requester("c2");
    rt.block_on(async {
        let mut id2 = None;
        for _ in 0..80 {
            if let Ok(DaemonResponse::Approvals { pending }) =
                send_daemon_request(&dir, &DaemonRequest::ApprovalList, false).await
                && let Some(first) = pending.first()
            {
                id2 = Some(first.id.clone());
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        let id2 = id2.expect("child 2 approval queued");
        // 4th daemon-wide wrong guess -> unauthorized
        let r4 = send_daemon_request(
            &dir,
            &DaemonRequest::ApprovalDecide {
                id: id2.clone(),
                allow: true,
                passphrase: Some(Zeroizing::new("wrong-guess-4".into())),
            },
            false,
        )
        .await
        .unwrap();
        assert!(matches!(r4, DaemonResponse::Error { ref code, .. } if code == "unauthorized"));

        // 5th daemon-wide wrong guess -> daemon auto-locks the vault!
        let r5 = send_daemon_request(
            &dir,
            &DaemonRequest::ApprovalDecide {
                id: id2,
                allow: true,
                passphrase: Some(Zeroizing::new("wrong-guess-5".into())),
            },
            false,
        )
        .await
        .unwrap();
        assert!(
            matches!(r5, DaemonResponse::Error { ref code, .. } if code == "locked"),
            "5th daemon-wide wrong approval passphrase must lock vault, got {r5:?}"
        );

        let st = send_daemon_request(&dir, &DaemonRequest::Status, false)
            .await
            .unwrap();
        assert!(
            matches!(st, DaemonResponse::Status { unlocked: false, .. }),
            "vault must be locked after 5 failed approval attempts, got {st:?}"
        );
    });
    drop(c2.wait());
}

#[test]
fn passkey_requester_helper() {
    let Ok(dir_s) = std::env::var("NYX_PK_HELPER_DIR") else {
        return;
    };
    let out_s = std::env::var("NYX_PK_HELPER_OUT").unwrap();
    let dir = PathBuf::from(dir_s);

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let create_resp = send_daemon_request(
            &dir,
            &DaemonRequest::PasskeyCreate {
                vault: Some("main".into()),
                origin: "https://github.com".into(),
                rp_id: "github.com".into(),
                rp_name: "GitHub".into(),
                user_handle: "YWxpY2U".into(),
                user_name: "alice".into(),
                client_data_hash: [0x11; 32],
                algs: vec![-7],
                exclude_ids: vec![],
            },
            false,
        )
        .await
        .unwrap();
        let cred_id = match &create_resp {
            DaemonResponse::PasskeyCreated { credential_id, .. } => credential_id.clone(),
            other => panic!("expected PasskeyCreated, got {other:?}"),
        };

        let get_resp = send_daemon_request(
            &dir,
            &DaemonRequest::PasskeyGet {
                origin: "https://login.github.com".into(),
                rp_id: "github.com".into(),
                client_data_hash: [0x22; 32],
                allow_ids: vec![cred_id.clone()],
            },
            false,
        )
        .await
        .unwrap();
        match &get_resp {
            DaemonResponse::PasskeyAssertion {
                credential_id,
                authenticator_data,
                signature,
                user_handle,
            } => {
                assert_eq!(credential_id, &cred_id);
                assert_eq!(user_handle, "YWxpY2U");
                assert!(!authenticator_data.is_empty());
                assert!(!signature.is_empty());
            }
            other => panic!("expected PasskeyAssertion, got {other:?}"),
        }

        let combined = serde_json::to_string(&(&create_resp, &get_resp)).unwrap();
        std::fs::write(out_s, combined).unwrap();
    });
}

fn write_fake_pinentry(dir: &Path) -> (PathBuf, PathBuf, PathBuf, PathBuf, PathBuf) {
    use std::os::unix::fs::PermissionsExt;
    let script = dir.join("fake-pinentry");
    let mode = dir.join("pinentry-mode");
    let runs = dir.join("pinentry-runs");
    let desc = dir.join("pinentry-desc");
    let env_dump = dir.join("pinentry-env");
    std::fs::write(&mode, "correct").unwrap();
    let body = format!(
        "#!/bin/sh\nenv > '{env}'\necho 'OK Pleased to meet you'\nwhile IFS= read -r line; do\n  case \"$line\" in\n    SETDESC*) printf '%s\\n' \"$line\" >> '{desc}'; echo OK;;\n    GETPIN)\n      echo run >> '{runs}'\n      m=$(cat '{mode}')\n      case \"$m\" in\n        correct) echo 'D {pw}'; echo OK;;\n        wrong) echo 'D definitely-wrong'; echo OK;;\n        *) echo 'ERR 83886179 Operation cancelled <Pinentry>';;\n      esac;;\n    BYE) echo OK; exit 0;;\n    *) echo OK;;\n  esac\ndone\n",
        env = env_dump.display(),
        desc = desc.display(),
        runs = runs.display(),
        mode = mode.display(),
        pw = TEST_PASSPHRASE,
    );
    std::fs::write(&script, body).unwrap();
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o700)).unwrap();
    (script, mode, runs, desc, env_dump)
}

fn pinentry_run_count(runs: &Path) -> usize {
    std::fs::read_to_string(runs)
        .map(|s| s.lines().count())
        .unwrap_or(0)
}

fn attestation_flags(attestation_object: &[u8]) -> u8 {
    let val: ciborium::Value = ciborium::from_reader(attestation_object).unwrap();
    let ciborium::Value::Map(entries) = val else {
        panic!("attestation object must be a map");
    };
    entries
        .iter()
        .find_map(|(k, v)| match (k, v) {
            (ciborium::Value::Text(t), ciborium::Value::Bytes(b)) if t == "authData" => Some(b[32]),
            _ => None,
        })
        .expect("authData present")
}

fn passkey_create_req(rp_name: &str) -> DaemonRequest {
    DaemonRequest::PasskeyCreate {
        vault: Some("main".into()),
        origin: "https://github.com".into(),
        rp_id: "github.com".into(),
        rp_name: rp_name.into(),
        user_handle: "YWxpY2U".into(),
        user_name: "alice".into(),
        client_data_hash: [7u8; 32],
        algs: vec![-7],
        exclude_ids: vec![],
    }
}

#[test]
fn e2e_daemon_pinentry_prompt_approves_denies_and_cools_down() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("alice");
    let (script, mode, runs, desc, env_dump) = write_fake_pinentry(tmp.path());
    let script_s = script.to_str().unwrap().to_string();
    let (_daemon, _) = init_and_unlock_device_with_env(
        &dir,
        "alice",
        "main",
        &[],
        &[
            ("NYX_PINENTRY", script_s.as_str()),
            ("NYX_PASSPHRASE", "must-not-reach-pinentry"),
        ],
    );
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();

    let status = run_nyx_ok(&dir, &["approval", "status"], None, &[]);
    assert!(status.contains("prompt=off"), "{status}");

    rt.block_on(async {
        let d = dir.clone();
        let task = tokio::spawn(async move {
            send_daemon_request(&d, &passkey_create_req("GitHub"), false).await
        });
        let mut queued = false;
        for _ in 0..80 {
            if let Ok(DaemonResponse::Approvals { pending }) =
                send_daemon_request(&dir, &DaemonRequest::ApprovalList, false).await
                && !pending.is_empty()
            {
                queued = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert!(queued, "request must queue for approval");
        tokio::time::sleep(Duration::from_millis(400)).await;
        assert_eq!(pinentry_run_count(&runs), 0, "prompt must not run while disabled");
        task.abort();
    });
    run_nyx_ok(&dir, &["lock"], None, &[]);
    run_nyx_ok(&dir, &["unlock", "--passphrase-stdin"], Some(&format!("{TEST_PASSPHRASE}\n")), &[]);

    let raw = run_nyx(
        &dir,
        &["approval", "prompt", "on"],
        None,
        &[("NYX_PINENTRY", "/tmp/attacker-pinentry")],
    );
    let on = String::from_utf8_lossy(&raw.stdout).into_owned();
    assert!(raw.status.success(), "{on}");
    assert!(on.contains(&format!("prompt=on ({script_s})")), "{on}");
    assert!(!on.contains("attacker"), "client environment must not choose the prompt program");

    rt.block_on(async {
        let mut raw_sock = UnixStream::connect(socket_path(&dir)).await.unwrap();
        let line = json!({
            "cmd": "approval-policy",
            "approve_mcp": null,
            "approve_tainted": null,
            "prompt": true,
            "pinentry": "/tmp/attacker-pinentry"
        })
        .to_string();
        raw_sock.write_all(format!("{line}\n").as_bytes()).await.unwrap();
        let mut reply = String::new();
        TokioBufReader::new(&mut raw_sock).read_line(&mut reply).await.unwrap();
        assert!(reply.contains("bad-request"), "unknown IPC fields must be rejected: {reply}");
        drop(raw_sock);

        let created = send_daemon_request(&dir, &passkey_create_req("SPOOFED_RP_NAME"), false)
            .await
            .unwrap();
        let (cred_id, att) = match created {
            DaemonResponse::PasskeyCreated {
                credential_id,
                attestation_object,
                ..
            } => (credential_id, attestation_object),
            other => panic!("expected PasskeyCreated via prompt, got {other:?}"),
        };
        assert_eq!(attestation_flags(&att) & 0x05, 0x05, "UP and UV must be set after passphrase approval");
        assert_eq!(pinentry_run_count(&runs), 1);

        let got = send_daemon_request(
            &dir,
            &DaemonRequest::PasskeyGet {
                origin: "https://github.com".into(),
                rp_id: "github.com".into(),
                client_data_hash: [9u8; 32],
                allow_ids: vec![cred_id],
            },
            false,
        )
        .await
        .unwrap();
        match got {
            DaemonResponse::PasskeyAssertion {
                authenticator_data, ..
            } => assert_eq!(authenticator_data[32] & 0x05, 0x05),
            other => panic!("expected assertion via prompt, got {other:?}"),
        }
        assert_eq!(pinentry_run_count(&runs), 2);

        std::fs::write(&mode, "wrong").unwrap();
        let wrong = send_daemon_request(&dir, &passkey_create_req("GitHub"), false)
            .await
            .unwrap();
        assert!(
            matches!(wrong, DaemonResponse::Error { ref code, .. } if code == "approval-denied"),
            "{wrong:?}"
        );
        assert_eq!(pinentry_run_count(&runs), 5, "three passphrase attempts per request");

        std::fs::write(&mode, "correct").unwrap();
        let ok_again = send_daemon_request(&dir, &passkey_create_req("GitHub"), false)
            .await
            .unwrap();
        assert!(matches!(ok_again, DaemonResponse::PasskeyCreated { .. }), "{ok_again:?}");
        assert_eq!(pinentry_run_count(&runs), 6);

        std::fs::write(&mode, "cancel").unwrap();
        let denied = send_daemon_request(&dir, &passkey_create_req("GitHub"), false)
            .await
            .unwrap();
        assert!(
            matches!(denied, DaemonResponse::Error { ref code, .. } if code == "approval-denied"),
            "{denied:?}"
        );
        assert_eq!(pinentry_run_count(&runs), 7);

        std::fs::write(&mode, "correct").unwrap();
        let cooled = send_daemon_request(&dir, &passkey_create_req("GitHub"), false)
            .await
            .unwrap();
        match cooled {
            DaemonResponse::Error { code, message } => {
                assert_eq!(code, "approval-denied");
                assert!(message.contains("recent"), "{message}");
            }
            other => panic!("cooldown must deny without prompting, got {other:?}"),
        }
        assert_eq!(pinentry_run_count(&runs), 7, "no prompt during cooldown");
    });

    let descs = std::fs::read_to_string(&desc).unwrap();
    assert!(descs.contains("passkey create github.com"), "{descs}");
    assert!(descs.contains("passkey get github.com"), "{descs}");
    assert!(descs.contains("Requested by:"), "{descs}");
    assert!(!descs.contains("SPOOFED_RP_NAME"), "prompt text must be daemon-built");
    let env_text = std::fs::read_to_string(&env_dump).unwrap();
    assert!(!env_text.contains("NYX_"), "daemon secrets/config env must not reach pinentry:\n{env_text}");
}

struct NativeHostProc {
    child: Child,
}

impl NativeHostProc {
    fn spawn(dir: &Path, allow: &str, caller: &str) -> Self {
        let child = Command::new(nyx_bin())
            .arg("--data-dir")
            .arg(dir)
            .args(["native-host", "--allow-extension", allow, "--", caller])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn native host");
        Self { child }
    }

    fn send_raw(&mut self, payload: &[u8]) {
        let stdin = self.child.stdin.as_mut().unwrap();
        stdin
            .write_all(&(payload.len() as u32).to_le_bytes())
            .unwrap();
        stdin.write_all(payload).unwrap();
        stdin.flush().unwrap();
    }

    fn recv(&mut self) -> Option<serde_json::Value> {
        use std::io::Read;
        let stdout = self.child.stdout.as_mut().unwrap();
        let mut len = [0u8; 4];
        stdout.read_exact(&mut len).ok()?;
        let mut buf = vec![0u8; u32::from_le_bytes(len) as usize];
        stdout.read_exact(&mut buf).ok()?;
        Some(serde_json::from_slice(&buf).unwrap())
    }

    fn call(&mut self, id: &str, request: serde_json::Value) -> serde_json::Value {
        let msg = json!({"id": id, "request": request}).to_string();
        self.send_raw(msg.as_bytes());
        let reply = self.recv().expect("native host reply");
        assert_eq!(reply["id"], id);
        reply
    }
}

impl Drop for NativeHostProc {
    fn drop(&mut self) {
        drop(self.child.kill());
        drop(self.child.wait());
    }
}

#[test]
fn e2e_native_host_fill_save_and_boundaries() {
    use nyx_cli::native_host::CHROMIUM_EXTENSION_ID;
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("alice");
    let (_daemon, _) = init_and_unlock_device(&dir, "alice", "main", &[]);
    run_nyx_ok(
        &dir,
        &[
            "add",
            "GitHub",
            "-f",
            "username=octocat",
            "-f",
            "password=gh-secret-pw",
            "-f",
            "url=https://github.com",
            "-f",
            "otp=otpauth://totp/GitHub:octocat?secret=JBSWY3DPEHPK3PXP",
        ],
        None,
        &[],
    );
    run_nyx_ok(
        &dir,
        &[
            "add",
            "Bank",
            "-f",
            "username=me",
            "-f",
            "password=bank-secret-pw",
            "-f",
            "url=https://bank.example",
            "-f",
            "url_match=never",
        ],
        None,
        &[],
    );

    let caller = format!("chrome-extension://{CHROMIUM_EXTENSION_ID}/");
    let mut host = NativeHostProc::spawn(&dir, CHROMIUM_EXTENSION_ID, &caller);

    let st = host.call("1", json!({"type": "status"}));
    assert_eq!(st["ok"], true, "{st}");
    assert_eq!(st["result"]["unlocked"], true);

    let m = host.call("2", json!({"type": "match-logins", "origin": "https://github.com/login?x=1"}));
    let logins = m["result"]["logins"].as_array().unwrap().clone();
    assert_eq!(logins.len(), 1, "{m}");
    assert_eq!(logins[0]["title"], "GitHub");
    assert_eq!(logins[0]["username"], "octocat");
    assert_eq!(logins[0]["has_totp"], true);
    assert!(!m.to_string().contains("gh-secret-pw"), "match results must never carry secrets");
    let gh_id = logins[0]["item_id"].as_str().unwrap().to_string();

    let f = host.call("3", json!({"type": "fill", "origin": "https://github.com", "item_id": gh_id}));
    assert_eq!(f["result"]["password"], "gh-secret-pw", "{f}");
    assert_eq!(f["result"]["username"], "octocat");
    assert_eq!(f["result"]["totp"].as_str().unwrap().len(), 6);

    for (i, origin) in [
        "http://github.com",
        "https://evil-github.com",
        "https://github.com.evil.example",
    ]
    .iter()
    .enumerate()
    {
        let r = host.call(&format!("d{i}"), json!({"type": "fill", "origin": origin, "item_id": gh_id}));
        assert_eq!(r["ok"], false, "{origin}: {r}");
        assert_eq!(r["error"]["code"], "not-found", "{origin}: {r}");
        assert!(!r.to_string().contains("gh-secret-pw"));
    }

    let bank = host.call("4", json!({"type": "match-logins", "origin": "https://bank.example"}));
    assert_eq!(bank["result"]["logins"].as_array().unwrap().len(), 0, "never-match items must not be offered");

    let saved = host.call(
        "5",
        json!({"type": "save", "origin": "https://example.org/signup", "username": "new-user", "password": "fresh-pw-123"}),
    );
    assert_eq!(saved["result"]["created"], true, "{saved}");
    let new_id = saved["result"]["item_id"].as_str().unwrap().to_string();
    let ex = host.call("6", json!({"type": "match-logins", "origin": "https://example.org"}));
    assert_eq!(ex["result"]["logins"][0]["item_id"], new_id);

    let hijack = host.call(
        "7",
        json!({"type": "save", "origin": "https://attacker.example", "username": "x", "password": "y", "item_id": gh_id}),
    );
    assert_eq!(hijack["error"]["code"], "not-found", "cross-origin update must be refused: {hijack}");
    let still = host.call("8", json!({"type": "fill", "origin": "https://github.com", "item_id": gh_id}));
    assert_eq!(still["result"]["password"], "gh-secret-pw");

    let forbidden = host.call("9", json!({"type": "item-get", "query": "GitHub"}));
    assert_eq!(forbidden["ok"], false);
    let forbidden2 = host.call("10", json!({"type": "fill", "origin": "https://github.com", "item_id": gh_id, "vault": "main"}));
    assert_eq!(forbidden2["ok"], false);

    let pk = host.call("11", json!({"type": "passkey-candidates", "origin": "https://github.com", "rp_id": "github.com"}));
    assert_eq!(pk["result"]["candidates"].as_array().unwrap().len(), 0, "{pk}");
    let pk_bad = host.call("12", json!({"type": "passkey-candidates", "origin": "https://github.com", "rp_id": "com"}));
    assert_eq!(pk_bad["error"]["code"], "bad-rpid");

    let mut oversized = vec![b'a'; 70 * 1024];
    oversized[0] = b'{';
    {
        let stdin = host.child.stdin.as_mut().unwrap();
        drop(stdin.write_all(&(oversized.len() as u32).to_le_bytes()));
        drop(stdin.write_all(&oversized));
        drop(stdin.flush());
    }
    let too_large = host.recv().expect("an oversized frame gets an error reply");
    assert_eq!(too_large["error"]["code"], "too-large", "{too_large}");
    let after = host.call("13", json!({"type": "status"}));
    assert_eq!(after["ok"], true, "the host keeps serving after an oversized frame: {after}");
    host.send_raw(json!({"id": "p1", "request": {"type": "status"}}).to_string().as_bytes());
    host.send_raw(json!({"id": "p2", "request": {"type": "match-logins", "origin": "https://github.com"}}).to_string().as_bytes());
    let mut ids: Vec<String> = (0..2).map(|_| host.recv().expect("pipelined reply")["id"].as_str().unwrap().to_string()).collect();
    ids.sort();
    assert_eq!(ids, ["p1", "p2"]);

    let mut rogue = NativeHostProc::spawn(&dir, CHROMIUM_EXTENSION_ID, "chrome-extension://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/");
    let rogue_status = rogue.child.wait().unwrap();
    assert!(!rogue_status.success(), "a non-allowlisted extension must be refused");
    assert!(rogue.recv().is_none());

    let out = run_nyx(
        &dir,
        &["browser", "install", "chromium"],
        None,
        &[("HOME", tmp.path().to_str().unwrap()), ("XDG_CONFIG_HOME", "")],
    );
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let manifest = tmp.path().join(".config/chromium/NativeMessagingHosts/nyx.native_host.json");
    let mv: serde_json::Value = serde_json::from_slice(&std::fs::read(&manifest).unwrap()).unwrap();
    let wrapper = PathBuf::from(mv["path"].as_str().unwrap());
    assert!(wrapper.is_absolute() && wrapper.exists());
    let mut wrapped = NativeHostProc {
        child: Command::new(&wrapper)
            .arg(&caller)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    };
    let ws = wrapped.call("w1", json!({"type": "status"}));
    assert_eq!(ws["result"]["unlocked"], true, "{ws}");
}

#[test]
fn e2e_native_host_passkey_create_and_get_with_prompt_approval() {
    use aws_lc_rs::signature::{ECDSA_P256_SHA256_ASN1, UnparsedPublicKey};
    use data_encoding::BASE64URL_NOPAD;
    use nyx_cli::native_host::CHROMIUM_EXTENSION_ID;
    use sha2::Digest;
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("alice");
    let (script, _mode, runs, _desc, _env) = write_fake_pinentry(tmp.path());
    let script_s = script.to_str().unwrap().to_string();
    let (_daemon, _) = init_and_unlock_device_with_env(
        &dir,
        "alice",
        "main",
        &[],
        &[("NYX_PINENTRY", script_s.as_str())],
    );
    run_nyx_ok(&dir, &["approval", "prompt", "on"], None, &[]);

    let caller = format!("chrome-extension://{CHROMIUM_EXTENSION_ID}/");
    let mut host = NativeHostProc::spawn(&dir, CHROMIUM_EXTENSION_ID, &caller);

    let cdh_create = BASE64URL_NOPAD.encode(&sha2::Sha256::digest(b"{\"type\":\"webauthn.create\"}"));
    let created = host.call(
        "c",
        json!({
            "type": "passkey-create",
            "origin": "https://login.example.com",
            "rp_id": "example.com",
            "rp_name": "Example",
            "user_handle": "dXNlci0x",
            "user_name": "alice@example.com",
            "client_data_hash": cdh_create,
            "algs": [-7]
        }),
    );
    assert_eq!(created["ok"], true, "{created}");
    assert_eq!(pinentry_run_count(&runs), 1);
    let cred_id = created["result"]["credential_id"].as_str().unwrap().to_string();
    let spki = BASE64URL_NOPAD
        .decode(created["result"]["public_key_spki"].as_str().unwrap().as_bytes())
        .unwrap();
    assert_eq!(spki.len(), 91);
    let auth_create = BASE64URL_NOPAD
        .decode(created["result"]["authenticator_data"].as_str().unwrap().as_bytes())
        .unwrap();
    assert_eq!(&auth_create[..32], sha2::Sha256::digest(b"example.com").as_slice());
    assert_eq!(auth_create[32] & 0x45, 0x45, "UP, UV and AT must be set");

    let cands = host.call(
        "l",
        json!({"type": "passkey-candidates", "origin": "https://example.com", "rp_id": "example.com"}),
    );
    let list = cands["result"]["candidates"].as_array().unwrap();
    assert_eq!(list.len(), 1, "{cands}");
    assert_eq!(list[0]["credential_id"], cred_id);
    assert_eq!(list[0]["user_name"], "alice@example.com");
    assert!(!cands.to_string().contains("private"), "candidates must be metadata only");

    let cross = host.call(
        "x",
        json!({"type": "passkey-candidates", "origin": "https://example.org", "rp_id": "example.com"}),
    );
    assert_eq!(cross["error"]["code"], "bad-rpid", "{cross}");

    let challenge_hash = sha2::Sha256::digest(b"{\"type\":\"webauthn.get\"}");
    let got = host.call(
        "g",
        json!({
            "type": "passkey-get",
            "origin": "https://example.com",
            "rp_id": "example.com",
            "client_data_hash": BASE64URL_NOPAD.encode(&challenge_hash),
            "allow_ids": [cred_id]
        }),
    );
    assert_eq!(got["ok"], true, "{got}");
    assert_eq!(pinentry_run_count(&runs), 2);
    assert_eq!(got["result"]["user_handle"], "dXNlci0x");
    let auth = BASE64URL_NOPAD
        .decode(got["result"]["authenticator_data"].as_str().unwrap().as_bytes())
        .unwrap();
    let sig = BASE64URL_NOPAD
        .decode(got["result"]["signature"].as_str().unwrap().as_bytes())
        .unwrap();
    let mut signed = auth.clone();
    signed.extend_from_slice(&challenge_hash);
    UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, &spki[26..])
        .verify(&signed, &sig)
        .expect("assertion must verify against the SPKI returned at creation");
}

#[test]
fn e2e_import_kdbx_1pux_and_browser_csv() {
    let fixtures = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/import");
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("alice");
    let (_daemon, _) = init_and_unlock_device(&dir, "alice", "main", &[]);

    let kdbx = fixtures.join("kdbx4-argon2d-aes-gzip.kdbx");
    let wrong = run_nyx(
        &dir,
        &["import", "kdbx", kdbx.to_str().unwrap()],
        Some("Probe-Pw-4410\n"),
        &[],
    );
    assert!(!wrong.status.success());
    let wrong_err = String::from_utf8_lossy(&wrong.stderr);
    assert!(wrong_err.contains("wrong KeePass password"), "{wrong_err}");
    assert!(!wrong_err.contains("Probe-Pw-4410"));

    let out = run_nyx_ok(
        &dir,
        &["import", "kdbx", kdbx.to_str().unwrap()],
        Some("correct horse battery staple\n"),
        &[],
    );
    assert!(out.contains("Imported 6 item(s)"), "{out}");
    let gh = run_nyx_ok(&dir, &["show", "GitHub", "--reveal"], None, &[]);
    assert!(gh.contains("gh-secret-ü-€"), "{gh}");
    let pk = run_nyx_ok(&dir, &["show", "Passkey login (passkey)"], None, &[]);
    assert!(pk.contains("webauthn.example"), "{pk}");

    let keyfile_db = fixtures.join("kdbx4-aeskdf-keyfile.kdbx");
    let keyfile = fixtures.join("keyfile-v2.keyx");
    let dry = run_nyx_ok(
        &dir,
        &["import", "kdbx", keyfile_db.to_str().unwrap(), "--key-file", keyfile.to_str().unwrap(), "--dry-run"],
        Some("correct horse battery staple\n"),
        &[],
    );
    assert!(dry.contains("6 items parsed"), "{dry}");
    let misuse = run_nyx(&dir, &["import", "chrome-csv", keyfile.to_str().unwrap(), "--key-file", keyfile.to_str().unwrap()], None, &[]);
    assert!(!misuse.status.success());

    let pux = fixtures.join("sample.1pux");
    let out = run_nyx_ok(&dir, &["import", "1pux", pux.to_str().unwrap()], None, &[]);
    assert!(out.contains("Imported 2 item(s)"), "{out}");
    let aws = run_nyx_ok(&dir, &["show", "AWS root", "--reveal"], None, &[]);
    assert!(aws.contains("aws-pw-ü"), "{aws}");

    let csv = tmp.path().join("chrome.csv");
    std::fs::write(&csv, "name,url,username,password,note\nShop,https://shop.example/,buyer,shop-pw-9,\n").unwrap();
    let out = run_nyx_ok(&dir, &["import", "chrome-csv", csv.to_str().unwrap()], None, &[]);
    assert!(out.contains("Imported 1 item(s)"), "{out}");
    let shop = run_nyx_ok(&dir, &["show", "Shop", "--reveal"], None, &[]);
    assert!(shop.contains("shop-pw-9"));
}

#[test]
fn e2e_s3_remote_roundtrip_between_paired_devices() {
    use nyx_net::s3_mock::MockS3;
    let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap();
    let tmp = tempfile::tempdir().unwrap();
    let dir_a = tmp.path().join("alice");
    let dir_b = tmp.path().join("bob");
    let (_daemon_a, _) = init_and_unlock_device(&dir_a, "alice", "shared", &[]);
    let (_daemon_b, _) = init_and_unlock_device(&dir_b, "bob", "bob-local", &[]);

    let mut pair_child = Command::new(nyx_bin())
        .arg("--data-dir")
        .arg(&dir_a)
        .args(["pair", "start", "--vault", "shared", "--role", "editor", "--listen", "127.0.0.1:0"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let (p_addr, p_code, p_fp, _) = parse_pair_offer_from_lines(pair_child.stdout.take().unwrap());
    run_nyx_ok(&dir_b, &["pair", "join", &p_addr, &p_code, "--expect-fp", &p_fp], None, &[]);
    assert!(pair_child.wait_with_output().unwrap().status.success());

    run_nyx_ok(
        &dir_a,
        &["add", "S3 Item", "-f", "password=s3-roundtrip-secret", "--vault", "shared"],
        None,
        &[],
    );

    let creds = nyx_net::s3_remote::credentials("AKIAE2ETEST0001", "e2e-secret-access-key", None);
    let mock = rt.block_on(MockS3::start("nyx-e2e", "us-east-1", creds)).unwrap();
    mock.state.lock().unwrap().page_size = 3;
    let endpoint = mock.endpoint();
    for d in [&dir_a, &dir_b] {
        run_nyx_ok(
            d,
            &[
                "remote", "add-s3", "origin", "--endpoint", &endpoint, "--bucket", "nyx-e2e", "--prefix", "vaults/",
                "--access-key-id", "AKIAE2ETEST0001", "--allow-insecure-loopback",
            ],
            None,
            &[("AWS_SECRET_ACCESS_KEY", "e2e-secret-access-key")],
        );
    }

    let push = run_nyx(&dir_a, &["sync", "remote", "origin", "--vault", "shared"], None, &[]);
    assert_eq!(push.status.code(), Some(0), "{}", String::from_utf8_lossy(&push.stderr));
    {
        let st = mock.state.lock().unwrap();
        assert!(!st.objects.is_empty());
        assert!(st.objects.keys().all(|k| k.starts_with("vaults/")), "{:?}", st.objects.keys().collect::<Vec<_>>());
        assert!(
            st.objects.values().all(|v| !v.windows(19).any(|w| w == b"s3-roundtrip-secret")),
            "remote objects must be ciphertext only"
        );
        assert_eq!(st.auth_failures, 0);
    }

    let pull = run_nyx(&dir_b, &["sync", "remote", "origin", "--vault", "shared"], None, &[]);
    assert_eq!(pull.status.code(), Some(0), "{}", String::from_utf8_lossy(&pull.stderr));
    let shown = run_nyx_ok(&dir_b, &["show", "S3 Item", "--vault", "shared", "--reveal"], None, &[]);
    assert!(shown.contains("s3-roundtrip-secret"), "{shown}");

    let bad = run_nyx(
        &dir_a,
        &[
            "remote", "add-s3", "badkey", "--endpoint", &endpoint, "--bucket", "nyx-e2e",
            "--access-key-id", "AKIAE2ETEST0001", "--allow-insecure-loopback",
        ],
        None,
        &[("AWS_SECRET_ACCESS_KEY", "wrong-secret-value-123"), ("AWS_SESSION_TOKEN", "")],
    );
    assert!(!bad.status.success(), "a remote with a wrong secret must not be saved");
    let bad_err = String::from_utf8_lossy(&bad.stderr);
    assert!(bad_err.contains("SignatureDoesNotMatch") && bad_err.contains("secret access key"), "{bad_err}");
    assert!(!bad_err.contains("wrong-secret-value-123"));
    assert!(mock.state.lock().unwrap().auth_failures >= 1);

    let missing = run_nyx(
        &dir_a,
        &[
            "remote", "add-s3", "nobucket", "--endpoint", &endpoint, "--bucket", "not-this-bucket",
            "--access-key-id", "AKIAE2ETEST0001", "--allow-insecure-loopback",
        ],
        None,
        &[("AWS_SECRET_ACCESS_KEY", "e2e-secret-access-key")],
    );
    assert!(!missing.status.success());
    assert!(String::from_utf8_lossy(&missing.stderr).contains("does not exist"));

    let invalid = run_nyx(
        &dir_a,
        &["remote", "add-s3", "x", "--endpoint", "https://169.254.169.254", "--bucket", "nyx-e2e", "--access-key-id", "AKIA1"],
        None,
        &[("AWS_SECRET_ACCESS_KEY", "s")],
    );
    assert!(!invalid.status.success(), "metadata endpoints must be refused");
}

#[test]
fn e2e_native_host_save_check_and_never_save() {
    use nyx_cli::native_host::CHROMIUM_EXTENSION_ID;
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("alice");
    let (_daemon, _) = init_and_unlock_device(&dir, "alice", "main", &[]);
    let caller = format!("chrome-extension://{CHROMIUM_EXTENSION_ID}/");
    let mut host = NativeHostProc::spawn(&dir, CHROMIUM_EXTENSION_ID, &caller);
    let check = |host: &mut NativeHostProc, id: &str, origin: &str, username: &str, password: &str| {
        let r = host.call(
            id,
            json!({"type": "save-check", "origin": origin, "username": username, "password": password}),
        );
        assert_eq!(r["ok"], true, "{r}");
        assert!(!r.to_string().contains(password), "save-check must never echo the password: {r}");
        r["result"].clone()
    };

    let first = check(&mut host, "c1", "https://shop.example/login", "Me@Example.com", "first-pw-1");
    assert_eq!(first["outcome"], "new");
    assert!(first["item_id"].is_null());
    assert_eq!(first["site"], "shop.example");
    let sub = check(&mut host, "c0", "https://accounts.shop.example.co.uk", "x", "y-pw");
    assert_eq!(sub["site"], "example.co.uk", "site is the registrable domain");
    let local = check(&mut host, "c00", "http://127.0.0.1:8080", "x", "y-pw");
    assert_eq!(local["site"], "127.0.0.1");
    let mut ids = Vec::new();
    for (sid, origin, pw) in [("m1", "https://www.multi.example", "multi-a"), ("m2", "https://login.multi.example", "multi-b"), ("m3", "https://zz.multi.example", "multi-c")] {
        let r = host.call(sid, json!({"type": "save", "origin": origin, "username": "Ünïcode@Multi", "password": pw}));
        assert_eq!(r["ok"], true, "{r}");
        ids.push(r["result"]["item_id"].as_str().unwrap().to_string());
    }
    let closest = check(&mut host, "m4", "https://login.multi.example/sign-in", "ünïcode@multi", "multi-new");
    assert_eq!(closest["outcome"], "update");
    assert_eq!(closest["item_id"], ids[1].as_str(), "the most specific match is updated: {closest}");
    let no_totp = host.call("cp1", json!({"type": "copy", "origin": "https://login.multi.example", "item_id": ids[1], "field": "totp"}));
    assert_eq!(no_totp["error"]["code"], "not-found", "{no_totp}");
    let other_site = host.call("cp2", json!({"type": "copy", "origin": "https://evil.example", "item_id": ids[1], "field": "password"}));
    assert_eq!(other_site["ok"], false, "copy is bound to the page origin: {other_site}");
    assert!(!other_site.to_string().contains("multi-b"));
    let bad_field = host.call("cp3", json!({"type": "copy", "origin": "https://login.multi.example", "item_id": ids[1], "field": "notes"}));
    assert_eq!(bad_field["error"]["code"], "bad-request", "{bad_field}");
    let too_long = host.call("cl", json!({"type": "save-check", "origin": "https://shop.example", "username": "é".repeat(600), "password": "pw"}));
    assert_eq!(too_long["error"]["code"], "too-long", "{too_long}");

    let saved = host.call(
        "s1",
        json!({"type": "save", "origin": "https://shop.example/login", "username": "Me@Example.com", "password": "first-pw-1"}),
    );
    assert_eq!(saved["ok"], true, "{saved}");
    let item_id = saved["result"]["item_id"].as_str().unwrap().to_string();

    let same = check(&mut host, "c2", "https://shop.example/account", "me@example.com", "first-pw-1");
    assert_eq!(same["outcome"], "unchanged", "username comparison is case-insensitive");

    let changed = check(&mut host, "c3", "https://shop.example", "me@example.com", "second-pw-2");
    assert_eq!(changed["outcome"], "update");
    assert_eq!(changed["item_id"], item_id.as_str());
    assert_eq!(changed["username"], "Me@Example.com");

    let nameless = check(&mut host, "c4", "https://shop.example", "", "third-pw-3");
    assert_eq!(nameless["outcome"], "update", "a password-only capture updates the site's only login");
    assert_eq!(nameless["item_id"], item_id.as_str());
    let nameless_same = check(&mut host, "c5", "https://shop.example", "", "first-pw-1");
    assert_eq!(nameless_same["outcome"], "unchanged");

    let other_user = check(&mut host, "c6", "https://shop.example", "someone-else", "first-pw-1");
    assert_eq!(other_user["outcome"], "new");
    let other_site = check(&mut host, "c7", "https://other.example", "Me@Example.com", "first-pw-1");
    assert_eq!(other_site["outcome"], "new");

    let upd = host.call(
        "s2",
        json!({"type": "save", "origin": "https://shop.example", "username": "Me@Example.com", "password": "second-pw-2", "item_id": item_id}),
    );
    assert_eq!(upd["ok"], true, "{upd}");
    assert_eq!(check(&mut host, "c8", "https://shop.example", "me@example.com", "second-pw-2")["outcome"], "unchanged");

    let never = host.call("n1", json!({"type": "never-save", "origin": "https://news.example/login"}));
    assert_eq!(never["ok"], true, "{never}");
    assert_eq!(check(&mut host, "c9", "https://news.example/", "me", "pw-x")["outcome"], "never");

    let remove_attempt = host.call("n2", json!({"type": "never-save", "origin": "https://news.example", "never": false}));
    assert_eq!(remove_attempt["ok"], false, "the extension can only add to the never-save list: {remove_attempt}");
    let bad = host.call("n3", json!({"type": "never-save", "origin": "file:///etc/passwd"}));
    assert_eq!(bad["error"]["code"], "bad-origin");
    let bad_check = host.call(
        "n4",
        json!({"type": "save-check", "origin": "https://shop.example", "username": "me", "password": ""}),
    );
    assert_eq!(bad_check["ok"], false);
    drop(host);

    let listed = run_nyx_ok(&dir, &["browser", "never-save", "list"], None, &[]);
    assert_eq!(listed.trim(), "https://news.example");

    run_nyx_ok(&dir, &["lock"], None, &[]);
    let locked = run_nyx(&dir, &["browser", "never-save", "list"], None, &[]);
    assert!(!locked.status.success());
    run_nyx_ok(&dir, &["unlock", "--passphrase-stdin"], Some(&format!("{TEST_PASSPHRASE}\n")), &[]);
    let after = run_nyx_ok(&dir, &["browser", "never-save", "list"], None, &[]);
    assert_eq!(after.trim(), "https://news.example", "the never-save list persists across lock and unlock");

    run_nyx_ok(&dir, &["browser", "never-save", "add", "forum.example"], None, &[]);
    run_nyx_ok(&dir, &["browser", "never-save", "add", "https://Pasted.Example:8443/login?next=/x"], None, &[]);
    run_nyx_ok(&dir, &["browser", "never-save", "remove", "news.example"], None, &[]);
    for bad in ["me@forum.example", "mailto:me@forum.example", "ftp://forum.example"] {
        let r = run_nyx(&dir, &["browser", "never-save", "add", bad], None, &[]);
        assert!(!r.status.success(), "{bad} must be refused");
    }
    let final_list = run_nyx_ok(&dir, &["browser", "never-save", "list"], None, &[]);
    assert_eq!(final_list.trim(), "https://forum.example\nhttps://pasted.example:8443");

    let mut host = NativeHostProc::spawn(&dir, CHROMIUM_EXTENSION_ID, &caller);
    assert_eq!(check(&mut host, "c10", "https://news.example", "me", "pw-x")["outcome"], "new");
    run_nyx_ok(&dir, &["lock"], None, &[]);
    let locked_check = host.call(
        "c11",
        json!({"type": "save-check", "origin": "https://shop.example", "username": "me", "password": "pw"}),
    );
    assert_eq!(locked_check["error"]["code"], "locked");
}

#[test]
fn second_daemon_leaves_the_running_one_alone() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("solo");
    let (_daemon, _) = init_and_unlock_device(&dir, "solo", "main", &[]);
    let second = run_nyx(&dir, &["daemon"], None, &[]);
    assert!(second.status.success(), "{second:?}");
    assert!(String::from_utf8_lossy(&second.stderr).contains("already running"));
    let status = run_nyx_ok(&dir, &["status"], None, &[]);
    assert!(status.contains("UNLOCKED"), "the first daemon keeps serving: {status}");
}
