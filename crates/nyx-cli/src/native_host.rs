#![forbid(unsafe_code)]

use crate::daemon::send_daemon_request;
use crate::proto::{DaemonRequest, DaemonResponse, FilledCredential};
use anyhow::{Context, Result, bail};
use data_encoding::BASE64URL_NOPAD;
use nyx_core::origin::NormalizedOrigin;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::io::{ErrorKind, Read, Write};
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

pub const HOST_NAME: &str = "nyx.native_host";
pub const CHROMIUM_EXTENSION_ID: &str = "cefpimjdhoajpionmpnehpljoijdbnfc";
pub const FIREFOX_EXTENSION_ID: &str = "nyx-extension@nyx.invalid";
pub const MAX_INBOUND_BYTES: usize = 64 * 1024;
pub const MAX_OUTBOUND_BYTES: usize = 1024 * 1024;
const MAX_ID_CHARS: usize = 64;
const MAX_IN_FLIGHT: usize = 16;
const MAX_TEXT_CHARS: usize = 256;
const MAX_LIST_LEN: usize = 64;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostEnvelope {
    pub id: String,
    pub request: HostRequest,
}

#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case", deny_unknown_fields)]
pub enum HostRequest {
    Hello {},
    Status {},
    MatchLogins {
        origin: String,
    },
    Fill {
        origin: String,
        item_id: String,
    },
    Copy {
        origin: String,
        item_id: String,
        field: CopyField,
    },
    Save {
        origin: String,
        username: String,
        #[serde(with = "crate::proto::serde_zeroizing_string")]
        password: Zeroizing<String>,
        #[serde(default)]
        item_id: Option<String>,
    },
    SaveCheck {
        origin: String,
        username: String,
        #[serde(with = "crate::proto::serde_zeroizing_string")]
        password: Zeroizing<String>,
    },
    NeverSave {
        origin: String,
    },
    PasskeyCandidates {
        origin: String,
        rp_id: String,
    },
    PasskeyCreate {
        origin: String,
        rp_id: String,
        rp_name: String,
        user_handle: String,
        user_name: String,
        client_data_hash: String,
        algs: Vec<i32>,
        #[serde(default)]
        exclude_ids: Vec<String>,
    },
    PasskeyGet {
        origin: String,
        rp_id: String,
        client_data_hash: String,
        #[serde(default)]
        allow_ids: Vec<String>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CopyField {
    Username,
    Password,
    Totp,
}

impl CopyField {
    fn as_str(self) -> &'static str {
        match self {
            Self::Username => "username",
            Self::Password => "password",
            Self::Totp => "totp",
        }
    }
}

const COPY_CLEAR_AFTER_SECS: u64 = 30;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Status,
    MatchLogins,
    Fill,
    Save,
    SaveCheck,
    NeverSave,
    PasskeyCandidates,
    PasskeyCreate,
    PasskeyGet,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostError {
    pub code: String,
    pub message: String,
}

fn host_err(code: &str, message: &str) -> HostError {
    HostError {
        code: code.into(),
        message: message.into(),
    }
}

fn web_origin(raw: &str) -> Result<String, HostError> {
    match NormalizedOrigin::parse(raw) {
        Some(o) if o.is_web() => Ok(o.origin_string()),
        _ => Err(host_err("bad-origin", "origin must be an http or https web origin")),
    }
}

fn bounded(s: &str, max: usize, what: &str) -> Result<String, HostError> {
    if s.len() > max {
        return Err(host_err("too-long", &format!("{what} is too long")));
    }
    Ok(s.to_string())
}

fn bounded_list(v: &[String], what: &str) -> Result<Vec<String>, HostError> {
    if v.len() > MAX_LIST_LEN {
        return Err(host_err("bad-request", &format!("too many {what}")));
    }
    v.iter().map(|s| bounded(s, MAX_TEXT_CHARS, what)).collect()
}

fn client_data_hash(raw: &str) -> Result<[u8; 32], HostError> {
    BASE64URL_NOPAD
        .decode(raw.trim_end_matches('=').as_bytes())
        .ok()
        .and_then(|v| <[u8; 32]>::try_from(v.as_slice()).ok())
        .ok_or_else(|| host_err("bad-request", "client_data_hash must be 32 bytes base64url"))
}

fn translate(req: &HostRequest) -> Result<(Kind, DaemonRequest), HostError> {
    Ok(match req {
        HostRequest::Hello {} | HostRequest::Status {} => (Kind::Status, DaemonRequest::Status),
        HostRequest::MatchLogins { origin } => (
            Kind::MatchLogins,
            DaemonRequest::MatchLogins {
                origin: web_origin(origin)?,
            },
        ),
        HostRequest::Fill { origin, item_id } => (
            Kind::Fill,
            DaemonRequest::FillCredential {
                origin: web_origin(origin)?,
                item_id: bounded(item_id, MAX_ID_CHARS, "item_id")?,
            },
        ),
        HostRequest::Copy { origin, item_id, .. } => (
            Kind::Fill,
            DaemonRequest::FillCredential {
                origin: web_origin(origin)?,
                item_id: bounded(item_id, MAX_ID_CHARS, "item_id")?,
            },
        ),
        HostRequest::Save {
            origin,
            username,
            password,
            item_id,
        } => (
            Kind::Save,
            DaemonRequest::SaveLogin {
                vault: None,
                origin: web_origin(origin)?,
                username: bounded(username, 1024, "username")?,
                password: password.clone(),
                item_id: item_id
                    .as_deref()
                    .map(|s| bounded(s, MAX_ID_CHARS, "item_id"))
                    .transpose()?,
            },
        ),
        HostRequest::SaveCheck {
            origin,
            username,
            password,
        } => (
            Kind::SaveCheck,
            DaemonRequest::LoginSaveCheck {
                origin: web_origin(origin)?,
                username: bounded(username, 1024, "username")?,
                password: password.clone(),
            },
        ),
        HostRequest::NeverSave { origin } => (
            Kind::NeverSave,
            DaemonRequest::NeverSave {
                origin: web_origin(origin)?,
                never: true,
            },
        ),
        HostRequest::PasskeyCandidates { origin, rp_id } => (
            Kind::PasskeyCandidates,
            DaemonRequest::PasskeyCandidates {
                origin: web_origin(origin)?,
                rp_id: bounded(rp_id, MAX_TEXT_CHARS, "rp_id")?,
            },
        ),
        HostRequest::PasskeyCreate {
            origin,
            rp_id,
            rp_name,
            user_handle,
            user_name,
            client_data_hash: cdh,
            algs,
            exclude_ids,
        } => {
            if algs.len() > 16 {
                return Err(host_err("bad-request", "too many algorithms"));
            }
            (
                Kind::PasskeyCreate,
                DaemonRequest::PasskeyCreate {
                    vault: None,
                    origin: web_origin(origin)?,
                    rp_id: bounded(rp_id, MAX_TEXT_CHARS, "rp_id")?,
                    rp_name: bounded(rp_name, MAX_TEXT_CHARS, "rp_name")?,
                    user_handle: bounded(user_handle, MAX_TEXT_CHARS, "user_handle")?,
                    user_name: bounded(user_name, MAX_TEXT_CHARS, "user_name")?,
                    client_data_hash: client_data_hash(cdh)?,
                    algs: algs.clone(),
                    exclude_ids: bounded_list(exclude_ids, "exclude_ids")?,
                },
            )
        }
        HostRequest::PasskeyGet {
            origin,
            rp_id,
            client_data_hash: cdh,
            allow_ids,
        } => (
            Kind::PasskeyGet,
            DaemonRequest::PasskeyGet {
                origin: web_origin(origin)?,
                rp_id: bounded(rp_id, MAX_TEXT_CHARS, "rp_id")?,
                client_data_hash: client_data_hash(cdh)?,
                allow_ids: bounded_list(allow_ids, "allow_ids")?,
            },
        ),
    })
}

#[derive(Serialize)]
struct CredentialOut<'a> {
    item_id: &'a str,
    title: &'a str,
    username: Option<&'a str>,
    password: Option<&'a str>,
    totp: Option<&'a str>,
    totp_remaining_secs: Option<u64>,
}

impl<'a> From<&'a FilledCredential> for CredentialOut<'a> {
    fn from(c: &'a FilledCredential) -> Self {
        Self {
            item_id: &c.item_id,
            title: &c.title,
            username: c.username.as_deref(),
            password: c.password.as_deref(),
            totp: c.totp.as_deref(),
            totp_remaining_secs: c.totp_remaining_secs,
        }
    }
}

#[derive(Serialize)]
#[serde(untagged)]
enum ResultOut<'a> {
    Value(Value),
    Credential(CredentialOut<'a>),
}

#[derive(Serialize)]
struct Reply<'a> {
    id: &'a str,
    ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    result: Option<ResultOut<'a>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<Value>,
}

fn b64(v: &[u8]) -> String {
    BASE64URL_NOPAD.encode(v)
}

fn render(kind: Kind, resp: &DaemonResponse) -> Result<ResultOut<'_>, HostError> {
    if let DaemonResponse::Error { code, message } = resp {
        return Err(host_err(code, message));
    }
    let v = match (kind, resp) {
        (
            Kind::Status,
            DaemonResponse::Status {
                protocol_version,
                initialized,
                unlocked,
                ..
            },
        ) => json!({
            "protocol_version": protocol_version,
            "initialized": initialized,
            "unlocked": unlocked,
        }),
        (Kind::MatchLogins, DaemonResponse::Logins { items, details }) => {
            let logins: Vec<Value> = details
                .iter()
                .map(|d| {
                    let title = items
                        .iter()
                        .find(|i| i.id == d.item_id)
                        .map(|i| i.title.clone())
                        .unwrap_or_default();
                    json!({
                        "item_id": d.item_id,
                        "title": title,
                        "username": d.username,
                        "match": d.match_kind,
                        "has_totp": d.has_totp,
                    })
                })
                .collect();
            json!({ "logins": logins })
        }
        (Kind::Fill, DaemonResponse::Credential { credential }) => {
            return Ok(ResultOut::Credential(CredentialOut::from(credential)));
        }
        (Kind::Save, DaemonResponse::LoginSaved { item_id, created }) => {
            json!({ "item_id": item_id, "created": created })
        }
        (
            Kind::SaveCheck,
            DaemonResponse::SaveCheck {
                outcome,
                item_id,
                username,
                site,
            },
        ) => json!({ "outcome": outcome.as_str(), "item_id": item_id, "username": username, "site": site }),
        (Kind::NeverSave, DaemonResponse::Ok { .. }) => json!({ "never": true }),
        (Kind::PasskeyCandidates, DaemonResponse::PasskeyCandidates { candidates }) => {
            json!({ "candidates": candidates })
        }
        (
            Kind::PasskeyCreate,
            DaemonResponse::PasskeyCreated {
                credential_id,
                attestation_object,
                public_key_spki,
                authenticator_data,
                alg,
                ..
            },
        ) => json!({
            "credential_id": credential_id,
            "attestation_object": b64(attestation_object),
            "authenticator_data": b64(authenticator_data),
            "public_key_spki": b64(public_key_spki),
            "alg": alg,
        }),
        (
            Kind::PasskeyGet,
            DaemonResponse::PasskeyAssertion {
                credential_id,
                authenticator_data,
                signature,
                user_handle,
            },
        ) => json!({
            "credential_id": credential_id,
            "authenticator_data": b64(authenticator_data),
            "signature": b64(signature),
            "user_handle": user_handle,
        }),
        _ => return Err(host_err("unexpected-response", "daemon returned an unexpected response")),
    };
    Ok(ResultOut::Value(v))
}

fn encode_reply(id: &str, outcome: Result<ResultOut<'_>, HostError>) -> Zeroizing<Vec<u8>> {
    let reply = match outcome {
        Ok(result) => Reply {
            id,
            ok: true,
            result: Some(result),
            error: None,
        },
        Err(e) => Reply {
            id,
            ok: false,
            result: None,
            error: Some(json!({ "code": e.code, "message": e.message })),
        },
    };
    let mut buf = Zeroizing::new(Vec::new());
    if serde_json::to_writer(&mut *buf, &reply).is_err() || buf.len() > MAX_OUTBOUND_BYTES {
        buf.clear();
        let fallback = Reply {
            id,
            ok: false,
            result: None,
            error: Some(json!({ "code": "too-large", "message": "response exceeds native messaging limit" })),
        };
        drop(serde_json::to_writer(&mut *buf, &fallback));
    }
    buf
}

pub fn read_frame<R: Read>(r: &mut R) -> Result<Option<Zeroizing<Vec<u8>>>> {
    let mut len_buf = [0u8; 4];
    match r.read_exact(&mut len_buf) {
        Ok(()) => {}
        Err(e) if e.kind() == ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e.into()),
    }
    let len = u32::from_le_bytes(len_buf) as usize;
    if len == 0 || len > MAX_INBOUND_BYTES {
        bail!("native message length {len} outside 1..={MAX_INBOUND_BYTES}");
    }
    let mut buf = Zeroizing::new(vec![0u8; len]);
    r.read_exact(&mut buf).context("truncated native message")?;
    Ok(Some(buf))
}

pub enum Inbound {
    Frame(Zeroizing<Vec<u8>>),
    Oversized,
}

pub fn read_inbound<R: Read>(r: &mut R) -> Result<Option<Inbound>> {
    let mut len_buf = [0u8; 4];
    match r.read_exact(&mut len_buf) {
        Ok(()) => {}
        Err(e) if e.kind() == ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e.into()),
    }
    let len = u32::from_le_bytes(len_buf) as usize;
    if len == 0 {
        return Ok(Some(Inbound::Oversized));
    }
    if len > MAX_INBOUND_BYTES {
        let skipped = std::io::copy(&mut r.take(len as u64), &mut std::io::sink())?;
        if skipped as usize != len {
            bail!("truncated native message");
        }
        return Ok(Some(Inbound::Oversized));
    }
    let mut buf = Zeroizing::new(vec![0u8; len]);
    r.read_exact(&mut buf).context("truncated native message")?;
    Ok(Some(Inbound::Frame(buf)))
}

pub fn write_frame<W: Write>(w: &mut W, payload: &[u8]) -> Result<()> {
    let len = u32::try_from(payload.len()).context("native message too large")?;
    w.write_all(&len.to_le_bytes())?;
    w.write_all(payload)?;
    w.flush()?;
    Ok(())
}

pub fn is_chromium_extension_id(id: &str) -> bool {
    id.len() == 32 && id.bytes().all(|b| (b'a'..=b'p').contains(&b))
}

pub fn is_gecko_extension_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 80
        && (id.contains('@') || (id.starts_with('{') && id.ends_with('}')))
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'@' | b'{' | b'}'))
}

pub fn is_valid_extension_id(id: &str) -> bool {
    is_chromium_extension_id(id) || is_gecko_extension_id(id)
}

pub fn caller_extension(browser_args: &[String]) -> Option<String> {
    for a in browser_args {
        if let Some(rest) = a.strip_prefix("chrome-extension://") {
            return Some(rest.trim_end_matches('/').to_string());
        }
    }
    if browser_args.len() >= 2 && browser_args[0].ends_with(".json") {
        return Some(browser_args[1].clone());
    }
    None
}

pub fn verify_caller(browser_args: &[String], allowed: &[String]) -> Result<String> {
    let Some(caller) = caller_extension(browser_args) else {
        bail!("native host was not started by a browser extension");
    };
    if !is_valid_extension_id(&caller) || !allowed.iter().any(|a| a == &caller) {
        bail!("extension is not allowed to use this native host");
    }
    Ok(caller)
}

async fn handle_frame(data_dir: &Path, frame: &[u8]) -> Zeroizing<Vec<u8>> {
    let env: HostEnvelope = match serde_json::from_slice(frame) {
        Ok(e) => e,
        Err(_) => {
            let id = serde_json::from_slice::<Value>(frame)
                .ok()
                .and_then(|v| v.get("id").and_then(Value::as_str).map(str::to_string))
                .filter(|id| id.chars().count() <= MAX_ID_CHARS)
                .unwrap_or_default();
            return encode_reply(&id, Err(host_err("bad-request", "malformed or unsupported request")));
        }
    };
    if env.id.chars().count() > MAX_ID_CHARS {
        return encode_reply("", Err(host_err("bad-request", "request id too long")));
    }
    let (kind, req) = match translate(&env.request) {
        Ok(t) => t,
        Err(e) => return encode_reply(&env.id, Err(e)),
    };
    let resp = match send_daemon_request(data_dir, &req, false).await {
        Ok(r) => r,
        Err(_) => {
            return encode_reply(
                &env.id,
                Err(host_err("daemon-unavailable", "nyx daemon is not running")),
            );
        }
    };
    if let HostRequest::Copy { field, .. } = &env.request {
        return encode_reply(&env.id, copy_to_clipboard(data_dir, resp, *field).await);
    }
    encode_reply(&env.id, render(kind, &resp))
}

async fn copy_to_clipboard(data_dir: &Path, resp: DaemonResponse, field: CopyField) -> Result<ResultOut<'static>, HostError> {
    let credential = match resp {
        DaemonResponse::Credential { credential } => credential,
        DaemonResponse::Error { code, message } => return Err(host_err(&code, &message)),
        _ => return Err(host_err("internal", "unexpected daemon response")),
    };
    let value = Zeroizing::new(match field {
        CopyField::Username => credential.username.clone(),
        CopyField::Password => credential.password.clone(),
        CopyField::Totp => credential.totp.clone(),
    });
    let Some(value) = value.as_ref().filter(|v| !v.is_empty()).map(|v| Zeroizing::new(v.clone())) else {
        return Err(host_err("not-found", &format!("this login has no {}", field.as_str())));
    };
    let env = crate::clipboard::ClipEnv::from_current_env();
    let env_write = env.clone();
    let hash = tokio::task::spawn_blocking(move || crate::clipboard::write_clipboard(value.as_bytes(), &env_write))
        .await
        .map_err(|_| host_err("internal", "clipboard task failed"))?
        .map_err(|e| host_err("clipboard-unavailable", &e.to_string()))?;
    if field != CopyField::Username {
        let armed = send_daemon_request(
            data_dir,
            &DaemonRequest::ClipboardArmClear {
                hash,
                after_secs: COPY_CLEAR_AFTER_SECS,
                env,
                item_label: Some(credential.title.clone()),
                field: Some(field.as_str().to_string()),
            },
            false,
        )
        .await;
        if !matches!(armed, Ok(DaemonResponse::Ok { .. })) {
            drop(tokio::task::spawn_blocking(move || {
                crate::clipboard::clear_clipboard_if_hash_matches(&hash, &crate::clipboard::ClipEnv::from_current_env())
            }));
            return Err(host_err("clipboard-unavailable", "could not arm the clipboard clear timer"));
        }
    }
    Ok(ResultOut::Value(json!({ "copied": field.as_str(), "clear_after_secs": COPY_CLEAR_AFTER_SECS })))
}

pub async fn run_native_host(
    data_dir: PathBuf,
    allowed: Vec<String>,
    browser_args: Vec<String>,
) -> Result<()> {
    verify_caller(&browser_args, &allowed)?;
    let (tx, mut rx) = tokio::sync::mpsc::channel::<Zeroizing<Vec<u8>>>(MAX_IN_FLIGHT);
    let writer = tokio::task::spawn_blocking(move || -> Result<()> {
        while let Some(reply) = rx.blocking_recv() {
            write_frame(&mut std::io::stdout().lock(), &reply)?;
        }
        Ok(())
    });
    let permits = std::sync::Arc::new(tokio::sync::Semaphore::new(MAX_IN_FLIGHT));
    let data_dir = std::sync::Arc::new(data_dir);
    loop {
        let inbound = tokio::task::spawn_blocking(|| read_inbound(&mut std::io::stdin().lock()))
            .await
            .context("native host reader task failed")??;
        let Some(inbound) = inbound else {
            break;
        };
        let permit = permits.clone().acquire_owned().await.context("native host shutting down")?;
        let tx = tx.clone();
        let data_dir = data_dir.clone();
        tokio::spawn(async move {
            let reply = match inbound {
                Inbound::Frame(frame) => handle_frame(&data_dir, &frame).await,
                Inbound::Oversized => {
                    encode_reply("", Err(host_err("too-large", "request exceeds native messaging limit")))
                }
            };
            drop(permit);
            drop(tx.send(reply).await);
        });
        if writer.is_finished() {
            break;
        }
    }
    drop(tx);
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BrowserTarget {
    Chromium,
    Chrome,
    Brave,
    Firefox,
}

impl BrowserTarget {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "chromium" => Some(Self::Chromium),
            "chrome" => Some(Self::Chrome),
            "brave" => Some(Self::Brave),
            "firefox" => Some(Self::Firefox),
            _ => None,
        }
    }

    pub fn is_firefox(self) -> bool {
        self == Self::Firefox
    }

    pub fn default_extension_id(self) -> &'static str {
        if self.is_firefox() {
            FIREFOX_EXTENSION_ID
        } else {
            CHROMIUM_EXTENSION_ID
        }
    }

    pub fn manifest_dir(self, home: &Path, xdg_config: Option<&Path>) -> PathBuf {
        let config = xdg_config
            .map(Path::to_path_buf)
            .unwrap_or_else(|| home.join(".config"));
        if cfg!(target_os = "macos") {
            let support = home.join("Library/Application Support");
            return match self {
                Self::Chromium => support.join("Chromium/NativeMessagingHosts"),
                Self::Chrome => support.join("Google/Chrome/NativeMessagingHosts"),
                Self::Brave => support.join("BraveSoftware/Brave-Browser/NativeMessagingHosts"),
                Self::Firefox => support.join("Mozilla/NativeMessagingHosts"),
            };
        }
        match self {
            Self::Chromium => config.join("chromium/NativeMessagingHosts"),
            Self::Chrome => config.join("google-chrome/NativeMessagingHosts"),
            Self::Brave => config.join("BraveSoftware/Brave-Browser/NativeMessagingHosts"),
            Self::Firefox => home.join(".mozilla/native-messaging-hosts"),
        }
    }
}

fn shell_quote(raw: &str) -> String {
    format!("'{}'", raw.replace('\'', "'\\''"))
}

pub fn wrapper_script(nyx_exe: &Path, data_dir: &Path, allowed: &[String]) -> String {
    let mut s = format!(
        "#!/bin/sh\nexec {} --data-dir {} native-host",
        shell_quote(&nyx_exe.to_string_lossy()),
        shell_quote(&data_dir.to_string_lossy())
    );
    for id in allowed {
        s.push_str(" --allow-extension ");
        s.push_str(&shell_quote(id));
    }
    s.push_str(" -- \"$@\"\n");
    s
}

pub fn host_manifest(target: BrowserTarget, wrapper: &Path, allowed: &[String]) -> Value {
    let mut m = json!({
        "name": HOST_NAME,
        "description": "Nyx password manager native messaging host",
        "path": wrapper.to_string_lossy(),
        "type": "stdio",
    });
    if target.is_firefox() {
        m["allowed_extensions"] = json!(allowed);
    } else {
        let origins: Vec<String> = allowed
            .iter()
            .map(|id| format!("chrome-extension://{id}/"))
            .collect();
        m["allowed_origins"] = json!(origins);
    }
    m
}

pub struct InstallPaths {
    pub wrapper: PathBuf,
    pub manifest: PathBuf,
}

pub fn install_host(
    target: BrowserTarget,
    nyx_exe: &Path,
    data_dir: &Path,
    home: &Path,
    xdg_config: Option<&Path>,
    extension_ids: &[String],
) -> Result<InstallPaths> {
    use std::os::unix::fs::PermissionsExt;
    let allowed: Vec<String> = if extension_ids.is_empty() {
        vec![target.default_extension_id().to_string()]
    } else {
        extension_ids.to_vec()
    };
    for id in &allowed {
        let ok = if target.is_firefox() {
            is_gecko_extension_id(id)
        } else {
            is_chromium_extension_id(id)
        };
        if !ok {
            bail!("invalid extension id for {target:?}: {id}");
        }
    }
    if !nyx_exe.is_absolute() || !data_dir.is_absolute() {
        bail!("nyx executable and data directory must be absolute paths");
    }
    let host_dir = data_dir.join("native-host");
    std::fs::create_dir_all(&host_dir)?;
    std::fs::set_permissions(&host_dir, std::fs::Permissions::from_mode(0o700))?;
    let wrapper = host_dir.join(if target.is_firefox() {
        "nyx-native-host-firefox"
    } else {
        "nyx-native-host-chromium"
    });
    let tmp = wrapper.with_extension("tmp");
    std::fs::write(&tmp, wrapper_script(nyx_exe, data_dir, &allowed))?;
    std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o700))?;
    std::fs::rename(&tmp, &wrapper)?;

    let manifest_dir = target.manifest_dir(home, xdg_config);
    std::fs::create_dir_all(&manifest_dir)?;
    let manifest = manifest_dir.join(format!("{HOST_NAME}.json"));
    let body = serde_json::to_vec_pretty(&host_manifest(target, &wrapper, &allowed))?;
    let tmp_m = manifest.with_extension("json.tmp");
    std::fs::write(&tmp_m, body)?;
    std::fs::set_permissions(&tmp_m, std::fs::Permissions::from_mode(0o644))?;
    std::fs::rename(&tmp_m, &manifest)?;
    Ok(InstallPaths { wrapper, manifest })
}

pub fn uninstall_host(
    target: BrowserTarget,
    home: &Path,
    xdg_config: Option<&Path>,
) -> Result<Option<PathBuf>> {
    let manifest = target
        .manifest_dir(home, xdg_config)
        .join(format!("{HOST_NAME}.json"));
    match std::fs::remove_file(&manifest) {
        Ok(()) => Ok(Some(manifest)),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proto::{ItemSummary, LoginMatchDetail};

    fn frame(payload: &[u8]) -> Vec<u8> {
        let mut v = (payload.len() as u32).to_le_bytes().to_vec();
        v.extend_from_slice(payload);
        v
    }

    fn parse_env(v: Value) -> std::result::Result<HostEnvelope, serde_json::Error> {
        serde_json::from_value(v)
    }

    #[test]
    fn frame_roundtrip_and_limits() {
        let mut cur = std::io::Cursor::new(frame(b"{\"a\":1}"));
        assert_eq!(read_frame(&mut cur).unwrap().unwrap().as_slice(), b"{\"a\":1}");
        assert!(read_frame(&mut cur).unwrap().is_none());

        let mut zero = std::io::Cursor::new(0u32.to_le_bytes().to_vec());
        assert!(read_frame(&mut zero).is_err());

        let mut big = std::io::Cursor::new(((MAX_INBOUND_BYTES + 1) as u32).to_le_bytes().to_vec());
        assert!(read_frame(&mut big).is_err());

        let mut truncated = std::io::Cursor::new({
            let mut v = 10u32.to_le_bytes().to_vec();
            v.extend_from_slice(b"abc");
            v
        });
        assert!(read_frame(&mut truncated).is_err());

        let mut partial_len = std::io::Cursor::new(vec![1u8, 0]);
        assert!(read_frame(&mut partial_len).unwrap().is_none());

        let mut stream = ((MAX_INBOUND_BYTES + 5) as u32).to_le_bytes().to_vec();
        stream.extend(std::iter::repeat_n(b'x', MAX_INBOUND_BYTES + 5));
        stream.extend(frame(b"{\"b\":2}"));
        let mut cur = std::io::Cursor::new(stream);
        assert!(matches!(read_inbound(&mut cur).unwrap(), Some(Inbound::Oversized)));
        match read_inbound(&mut cur).unwrap() {
            Some(Inbound::Frame(f)) => assert_eq!(f.as_slice(), b"{\"b\":2}"),
            _ => panic!("frame after an oversized one was not read"),
        }
        assert!(read_inbound(&mut cur).unwrap().is_none());
        let mut zero = std::io::Cursor::new(0u32.to_le_bytes().to_vec());
        assert!(matches!(read_inbound(&mut zero).unwrap(), Some(Inbound::Oversized)));

        let mut out = Vec::new();
        write_frame(&mut out, b"xyz").unwrap();
        assert_eq!(out, frame(b"xyz"));
    }

    #[test]
    fn caller_verification() {
        let allowed = vec![CHROMIUM_EXTENSION_ID.to_string(), FIREFOX_EXTENSION_ID.to_string()];
        let chrome = vec![format!("chrome-extension://{CHROMIUM_EXTENSION_ID}/")];
        assert_eq!(verify_caller(&chrome, &allowed).unwrap(), CHROMIUM_EXTENSION_ID);
        let chrome_win = vec![
            format!("chrome-extension://{CHROMIUM_EXTENSION_ID}/"),
            "--parent-window=0".into(),
        ];
        assert!(verify_caller(&chrome_win, &allowed).is_ok());
        let firefox = vec![
            "/home/u/.mozilla/native-messaging-hosts/nyx.native_host.json".into(),
            FIREFOX_EXTENSION_ID.into(),
        ];
        assert_eq!(verify_caller(&firefox, &allowed).unwrap(), FIREFOX_EXTENSION_ID);
        let other = vec!["chrome-extension://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/".to_string()];
        assert!(verify_caller(&other, &allowed).is_err());
        assert!(verify_caller(&[], &allowed).is_err());
        let evil = vec![
            "/x/m.json".to_string(),
            "evil'; rm -rf ~ #@x".to_string(),
        ];
        assert!(verify_caller(&evil, &[evil[1].clone()]).is_err());
    }

    #[test]
    fn only_allowlisted_operations_parse() {
        for forbidden in [
            "item-get",
            "item-list",
            "resolve-refs",
            "approval-decide",
            "approval-policy",
            "unlock",
            "stop",
        ] {
            let r = parse_env(json!({"id": "1", "request": {"type": forbidden}}));
            assert!(r.is_err(), "{forbidden} must not be reachable through the native host");
        }
        assert!(parse_env(json!({"id": "1", "request": {"type": "status"}})).is_ok());
        assert!(
            parse_env(json!({"id": "1", "request": {"type": "status", "cmd": "item-get"}})).is_err(),
            "unknown fields must be rejected"
        );
        assert!(parse_env(json!({"id": "1", "extra": 1, "request": {"type": "status"}})).is_err());
    }

    #[test]
    fn origins_are_validated_and_canonicalized() {
        for bad in [
            "javascript:alert(1)",
            "file:///etc/passwd",
            "chrome://settings",
            "ftp://example.com",
            "data:text/html,hi",
            "",
            "not a url",
        ] {
            let req = HostRequest::Fill {
                origin: bad.into(),
                item_id: "a".repeat(32),
            };
            assert_eq!(translate(&req).unwrap_err().code, "bad-origin", "{bad}");
        }
        let req = HostRequest::MatchLogins {
            origin: "HTTPS://Accounts.Example.com/login?next=/".into(),
        };
        match translate(&req).unwrap() {
            (Kind::MatchLogins, DaemonRequest::MatchLogins { origin }) => {
                assert_eq!(origin, "https://accounts.example.com");
            }
            _ => panic!("wrong translation"),
        }
    }

    #[test]
    fn passkey_inputs_are_bounded() {
        let good_hash = BASE64URL_NOPAD.encode(&[1u8; 32]);
        let mk = |cdh: String, name: String, ids: Vec<String>| HostRequest::PasskeyGet {
            origin: "https://example.com".into(),
            rp_id: name,
            client_data_hash: cdh,
            allow_ids: ids,
        };
        assert!(translate(&mk(good_hash.clone(), "example.com".into(), vec![])).is_ok());
        assert!(translate(&mk(BASE64URL_NOPAD.encode(&[1u8; 31]), "example.com".into(), vec![])).is_err());
        assert!(translate(&mk("!!".into(), "example.com".into(), vec![])).is_err());
        assert!(translate(&mk(good_hash.clone(), "x".repeat(300), vec![])).is_err());
        assert!(translate(&mk(good_hash, "example.com".into(), vec!["a".into(); 65])).is_err());
    }

    #[test]
    fn render_rejects_mismatched_responses_and_passes_errors() {
        let cred = DaemonResponse::Credential {
            credential: FilledCredential {
                item_id: "i".into(),
                title: "t".into(),
                username: Some("u".into()),
                password: Some("p4ss".into()),
                totp: None,
                totp_remaining_secs: None,
            },
        };
        assert_eq!(
            render(Kind::MatchLogins, &cred).err().unwrap().code,
            "unexpected-response"
        );
        let bytes = encode_reply("7", render(Kind::Fill, &cred));
        let v: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(v["id"], "7");
        assert_eq!(v["result"]["password"], "p4ss");
        let err = DaemonResponse::Error {
            code: "locked".into(),
            message: "vault is locked".into(),
        };
        let bytes = encode_reply("8", render(Kind::Fill, &err));
        let v: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(v["ok"], false);
        assert_eq!(v["error"]["code"], "locked");
    }

    #[test]
    fn match_logins_render_uses_details_only() {
        let resp = DaemonResponse::Logins {
            items: vec![ItemSummary {
                id: "abc".into(),
                short_id: "abc".into(),
                kind: "login".into(),
                title: "GitHub".into(),
                favorite: false,
                tags: vec![],
                field_names: vec!["password".into()],
                deleted: false,
                expires_day: None,
            }],
            details: vec![LoginMatchDetail {
                item_id: "abc".into(),
                username: Some("octocat".into()),
                match_kind: "exact".into(),
                has_totp: true,
            }],
        };
        let bytes = encode_reply("1", render(Kind::MatchLogins, &resp));
        let v: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(v["result"]["logins"][0]["title"], "GitHub");
        assert_eq!(v["result"]["logins"][0]["username"], "octocat");
        assert!(v["result"]["logins"][0].get("field_names").is_none());
    }

    #[test]
    fn installer_writes_pinned_manifests_and_safe_wrapper() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().join("home");
        let data = tmp.path().join("da'ta");
        std::fs::create_dir_all(&home).unwrap();
        let exe = Path::new("/usr/bin/nyx");
        let paths = install_host(BrowserTarget::Chromium, exe, &data, &home, None, &[]).unwrap();
        assert_eq!(
            paths.manifest,
            home.join(".config/chromium/NativeMessagingHosts/nyx.native_host.json")
        );
        let m: Value = serde_json::from_slice(&std::fs::read(&paths.manifest).unwrap()).unwrap();
        assert_eq!(m["name"], HOST_NAME);
        assert_eq!(m["type"], "stdio");
        assert_eq!(
            m["allowed_origins"][0],
            format!("chrome-extension://{CHROMIUM_EXTENSION_ID}/")
        );
        assert!(m.get("allowed_extensions").is_none());
        let wrapper = std::fs::read_to_string(&paths.wrapper).unwrap();
        assert!(wrapper.contains("'/usr/bin/nyx'"));
        assert!(wrapper.contains("'da'\\''ta'") || wrapper.contains("da'\\''ta"));
        assert!(wrapper.contains(&format!("--allow-extension '{CHROMIUM_EXTENSION_ID}'")));
        let mode = std::fs::metadata(&paths.wrapper).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o700);

        let ff = install_host(BrowserTarget::Firefox, exe, &data, &home, None, &[]).unwrap();
        assert_eq!(ff.manifest, home.join(".mozilla/native-messaging-hosts/nyx.native_host.json"));
        let fm: Value = serde_json::from_slice(&std::fs::read(&ff.manifest).unwrap()).unwrap();
        assert_eq!(fm["allowed_extensions"][0], FIREFOX_EXTENSION_ID);

        let xdg = tmp.path().join("xdg");
        let brave = install_host(BrowserTarget::Brave, exe, &data, &home, Some(&xdg), &[]).unwrap();
        assert!(brave.manifest.starts_with(&xdg));

        assert!(install_host(BrowserTarget::Chromium, exe, &data, &home, None, &["bad id'".into()]).is_err());
        assert!(install_host(BrowserTarget::Chromium, exe, &data, &home, None, &[FIREFOX_EXTENSION_ID.into()]).is_err());
        assert!(install_host(BrowserTarget::Firefox, exe, &data, &home, None, &[CHROMIUM_EXTENSION_ID.into()]).is_err());
        assert!(install_host(BrowserTarget::Chromium, Path::new("nyx"), &data, &home, None, &[]).is_err());

        assert_eq!(uninstall_host(BrowserTarget::Chromium, &home, None).unwrap(), Some(paths.manifest.clone()));
        assert!(!paths.manifest.exists());
        assert_eq!(uninstall_host(BrowserTarget::Chromium, &home, None).unwrap(), None);
    }
}
