use anyhow::{Context, Result, anyhow, bail};
use nyx_cli::clipboard::{ClipEnv, write_clipboard};
use nyx_cli::proto::{
    AutoSyncTargetStatus, DaemonRequest, DaemonResponse, ItemDetail, ItemSummary, MemberSummary, PendingApprovalSummary,
    VaultSummary,
};
use nyx_cli::send_daemon_request;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;
use zeroize::Zeroizing;

pub const COPY_CLEAR_SECS: u64 = 30;

#[derive(Debug, Clone)]
pub struct Client {
    pub data_dir: PathBuf,
}

#[derive(Debug, Clone)]
pub struct Status {
    pub initialized: bool,
    pub unlocked: bool,
    pub device_name: Option<String>,
}

#[derive(Debug, Clone)]
pub struct Code {
    pub code: String,
    pub remaining: u64,
}

#[derive(Debug, Clone)]
pub struct PairOffer {
    pub link: String,
    pub expires_secs: u64,
}

#[derive(Debug, Clone)]
pub struct SyncInfo {
    pub auto_enabled: bool,
    pub interval_secs: u32,
    pub targets: Vec<AutoSyncTargetStatus>,
}

#[derive(Debug, Clone)]
pub struct SyncResult {
    pub pulled: usize,
    pub pushed: usize,
}

const PAIR_LINK_PREFIX: &str = "nyx-pair:";

pub fn nyx_binary() -> PathBuf {
    if let Some(p) = std::env::var_os("NYX_BIN") {
        return PathBuf::from(p);
    }
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        let sibling = dir.join("nyx");
        if sibling.is_file() {
            return sibling;
        }
    }
    PathBuf::from("nyx")
}

fn error_of(resp: DaemonResponse) -> anyhow::Error {
    match resp {
        DaemonResponse::Error { code, message } => anyhow!(friendly(&code, &message)),
        other => anyhow!("unexpected answer from Nyx: {}", variant_name(&other)),
    }
}

fn variant_name(resp: &DaemonResponse) -> String {
    let dbg = format!("{resp:?}");
    dbg.split([' ', '{', '(']).next().unwrap_or("").to_string()
}

pub fn friendly(code: &str, message: &str) -> String {
    match code {
        "locked" => "Nyx is locked.".into(),
        "unlock-failed" | "bad-passphrase" => "That passphrase is not right.".into(),
        "not-found" => "That item no longer exists.".into(),
        "forbidden" => format!("This device is not allowed to do that ({message})."),
        _ => {
            let m = message.trim();
            if m.is_empty() {
                code.to_string()
            } else {
                let mut c = m.chars();
                match c.next() {
                    Some(f) => f.to_uppercase().collect::<String>() + c.as_str(),
                    None => code.to_string(),
                }
            }
        }
    }
}

pub fn encode_pair_link(addr: &str, code: &str, fp: &str) -> String {
    format!("{PAIR_LINK_PREFIX}{addr}/{code}/{fp}")
}

pub fn decode_pair_link(link: &str) -> Result<(String, Zeroizing<String>, String)> {
    let rest = link
        .trim()
        .strip_prefix(PAIR_LINK_PREFIX)
        .context("this is not a Nyx pairing code; copy the whole line from the other device")?;
    let mut parts = rest.rsplitn(3, '/');
    let fp = parts.next().unwrap_or_default().to_string();
    let code = Zeroizing::new(parts.next().unwrap_or_default().to_string());
    let addr = parts.next().unwrap_or_default().to_string();
    if addr.is_empty() || code.is_empty() || fp.len() != 64 || !fp.bytes().all(|b| b.is_ascii_hexdigit()) {
        bail!("this pairing code is incomplete; copy the whole line from the other device");
    }
    Ok((addr, code, fp))
}

impl Client {
    pub fn new(data_dir: PathBuf) -> Self {
        Self { data_dir }
    }

    fn dir(&self) -> &Path {
        &self.data_dir
    }

    async fn call(&self, req: DaemonRequest) -> Result<DaemonResponse> {
        match send_daemon_request(self.dir(), &req, false).await {
            Ok(r) => Ok(r),
            Err(_) => {
                self.start_daemon().await?;
                send_daemon_request(self.dir(), &req, false).await
            }
        }
    }

    async fn start_daemon(&self) -> Result<()> {
        std::process::Command::new(nyx_binary())
            .arg("--data-dir")
            .arg(self.dir())
            .arg("daemon")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .context("could not start the Nyx service; is the `nyx` program installed?")?;
        for _ in 0..75 {
            tokio::time::sleep(Duration::from_millis(40)).await;
            if send_daemon_request(self.dir(), &DaemonRequest::Status, false).await.is_ok() {
                return Ok(());
            }
        }
        bail!("the Nyx service did not start")
    }

    pub async fn status(&self) -> Result<Status> {
        if !nyx_cli::setup::is_initialized(self.dir())? {
            return Ok(Status {
                initialized: false,
                unlocked: false,
                device_name: None,
            });
        }
        match self.call(DaemonRequest::Status).await? {
            DaemonResponse::Status {
                initialized,
                unlocked,
                device_name,
                ..
            } => Ok(Status {
                initialized,
                unlocked,
                device_name,
            }),
            other => Err(error_of(other)),
        }
    }

    pub async fn unlock(&self, passphrase: Zeroizing<String>) -> Result<()> {
        match self.call(DaemonRequest::Unlock { passphrase }).await? {
            DaemonResponse::Ok { .. } => Ok(()),
            other => Err(error_of(other)),
        }
    }

    pub async fn lock(&self) -> Result<()> {
        match self.call(DaemonRequest::Lock).await? {
            DaemonResponse::Ok { .. } => Ok(()),
            other => Err(error_of(other)),
        }
    }

    pub async fn vaults(&self) -> Result<Vec<VaultSummary>> {
        match self.call(DaemonRequest::VaultList).await? {
            DaemonResponse::Vaults { vaults } => Ok(vaults),
            other => Err(error_of(other)),
        }
    }

    pub async fn items(&self, vault: Option<String>) -> Result<Vec<ItemSummary>> {
        match self
            .call(DaemonRequest::ItemList {
                vault,
                query: None,
                deleted: false,
            })
            .await?
        {
            DaemonResponse::Items { mut items } => {
                items.sort_by(|a, b| b.favorite.cmp(&a.favorite).then_with(|| a.title.to_lowercase().cmp(&b.title.to_lowercase())));
                Ok(items)
            }
            other => Err(error_of(other)),
        }
    }

    pub async fn item(&self, vault: Option<String>, id: String, reveal: bool) -> Result<ItemDetail> {
        match self.call(DaemonRequest::ItemGet { vault, query: id, reveal }).await? {
            DaemonResponse::Item { detail } => Ok(detail),
            other => Err(error_of(other)),
        }
    }

    pub async fn code(&self, vault: Option<String>, id: String) -> Result<Code> {
        match self.call(DaemonRequest::ItemCode { vault, query: id }).await? {
            DaemonResponse::Code { code, remaining_secs, .. } => Ok(Code {
                code,
                remaining: remaining_secs,
            }),
            other => Err(error_of(other)),
        }
    }

    pub async fn copy_field(&self, vault: Option<String>, id: String, field: String) -> Result<String> {
        let value = if field == "otp" {
            Zeroizing::new(self.code(vault, id.clone()).await?.code)
        } else {
            let detail = self.item(vault, id, true).await?;
            let v = detail
                .fields
                .get(&field)
                .with_context(|| format!("this item has no {field}"))?;
            Zeroizing::new(v.clone())
        };
        let env = ClipEnv::from_current_env();
        let secret = value;
        let env2 = env.clone();
        let hash = tokio::task::spawn_blocking(move || write_clipboard(secret.as_bytes(), &env2))
            .await
            .context("clipboard task failed")??;
        let armed = self
            .call(DaemonRequest::ClipboardArmClear {
                hash,
                after_secs: COPY_CLEAR_SECS,
                env,
                item_label: None,
                field: Some(field.clone()),
            })
            .await;
        match armed {
            Ok(DaemonResponse::Ok { .. }) => Ok(field),
            _ => Ok(field),
        }
    }

    pub async fn add_item(
        &self,
        vault: Option<String>,
        kind: String,
        title: String,
        fields: BTreeMap<String, String>,
    ) -> Result<String> {
        match self
            .call(DaemonRequest::ItemAdd {
                vault,
                kind,
                title,
                fields,
                tags: Vec::new(),
                favorite: false,
                expires_day: None,
                rotation_days: None,
            })
            .await?
        {
            DaemonResponse::ItemAdded { id, .. } => Ok(id),
            other => Err(error_of(other)),
        }
    }

    pub async fn edit_item(
        &self,
        vault: Option<String>,
        id: String,
        title: Option<String>,
        fields: BTreeMap<String, String>,
    ) -> Result<()> {
        match self
            .call(DaemonRequest::ItemEdit {
                vault,
                query: id,
                title,
                fields,
                favorite: None,
            })
            .await?
        {
            DaemonResponse::Ok { .. } | DaemonResponse::ItemAdded { .. } => Ok(()),
            other => Err(error_of(other)),
        }
    }

    pub async fn set_favorite(&self, vault: Option<String>, id: String, favorite: bool) -> Result<()> {
        match self
            .call(DaemonRequest::ItemEdit {
                vault,
                query: id,
                title: None,
                fields: BTreeMap::new(),
                favorite: Some(favorite),
            })
            .await?
        {
            DaemonResponse::Ok { .. } | DaemonResponse::ItemAdded { .. } => Ok(()),
            other => Err(error_of(other)),
        }
    }

    pub async fn delete_item(&self, vault: Option<String>, id: String) -> Result<()> {
        match self.call(DaemonRequest::ItemDelete { vault, query: id }).await? {
            DaemonResponse::Ok { .. } => Ok(()),
            other => Err(error_of(other)),
        }
    }

    pub async fn members(&self, vault: Option<String>) -> Result<Vec<MemberSummary>> {
        match self.call(DaemonRequest::MemberList { vault }).await? {
            DaemonResponse::Members { members, .. } => Ok(members),
            other => Err(error_of(other)),
        }
    }

    pub async fn pair_start(&self, vault: Option<String>) -> Result<PairOffer> {
        match self
            .call(DaemonRequest::PairStart {
                vault,
                role: "owner".into(),
                listen_addr: None,
            })
            .await?
        {
            DaemonResponse::PairOffer {
                code,
                addrs,
                approver_fp,
                expires_secs,
            } => {
                let addr = addrs
                    .iter()
                    .find(|a| !a.starts_with("127.") && !a.starts_with("[::1]"))
                    .or(addrs.first())
                    .context("this computer has no network address to pair over")?;
                Ok(PairOffer {
                    link: encode_pair_link(addr, &code, &approver_fp),
                    expires_secs,
                })
            }
            other => Err(error_of(other)),
        }
    }

    pub async fn pair_wait(&self) -> Result<String> {
        match send_daemon_request(self.dir(), &DaemonRequest::PairWait, false).await? {
            DaemonResponse::Paired { device_name, .. } => Ok(device_name),
            other => Err(error_of(other)),
        }
    }

    pub async fn pair_cancel(&self) -> Result<()> {
        drop(self.call(DaemonRequest::PairCancel).await?);
        Ok(())
    }

    pub async fn pair_join(&self, link: String) -> Result<String> {
        let (addr, code, fp) = decode_pair_link(&link)?;
        match self
            .call(DaemonRequest::PairJoin {
                addr,
                code,
                expect_fp: Some(fp),
            })
            .await?
        {
            DaemonResponse::Joined { vault_name, .. } => Ok(vault_name),
            other => Err(error_of(other)),
        }
    }

    pub async fn sync_info(&self) -> Result<SyncInfo> {
        match self.call(DaemonRequest::SyncStatus).await? {
            DaemonResponse::AutoSyncStatus {
                enabled,
                interval_secs,
                per_target,
            } => Ok(SyncInfo {
                auto_enabled: enabled,
                interval_secs,
                targets: per_target,
            }),
            other => Err(error_of(other)),
        }
    }

    pub async fn set_auto_sync(&self, enabled: bool) -> Result<()> {
        match self
            .call(DaemonRequest::SyncAutoConfig {
                enabled: Some(enabled),
                interval_secs: None,
                peers: Some(true),
                remotes: None,
            })
            .await?
        {
            DaemonResponse::Ok { .. } => Ok(()),
            other => Err(error_of(other)),
        }
    }

    pub async fn sync_now(&self, vault: Option<String>) -> Result<SyncResult> {
        match self
            .call(DaemonRequest::SyncPeer {
                vault,
                addr: None,
                expect_fp: None,
            })
            .await?
        {
            DaemonResponse::SyncReport {
                pushed_members,
                pulled_members,
                pushed_data,
                pulled_data,
                ..
            } => Ok(SyncResult {
                pulled: pulled_members + pulled_data,
                pushed: pushed_members + pushed_data,
            }),
            other => Err(error_of(other)),
        }
    }

    pub async fn approvals(&self) -> Result<Vec<PendingApprovalSummary>> {
        match self.call(DaemonRequest::ApprovalList).await? {
            DaemonResponse::Approvals { pending } => Ok(pending),
            other => Err(error_of(other)),
        }
    }

    pub async fn decide(&self, id: String, allow: bool) -> Result<()> {
        match self
            .call(DaemonRequest::ApprovalDecide {
                id,
                allow,
                passphrase: None,
            })
            .await?
        {
            DaemonResponse::Ok { .. } => Ok(()),
            other => Err(error_of(other)),
        }
    }

    pub async fn connect_browser(&self, target: &'static str) -> Result<()> {
        let out = tokio::process::Command::new(nyx_binary())
            .arg("--data-dir")
            .arg(self.dir())
            .args(["browser", "install", target])
            .stdin(Stdio::null())
            .output()
            .await
            .context("could not run `nyx browser install`")?;
        if out.status.success() {
            Ok(())
        } else {
            let err = String::from_utf8_lossy(&out.stderr);
            bail!("{}", err.lines().last().unwrap_or("browser setup failed").trim_start_matches("Error: "))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pair_links_round_trip_and_reject_partial_input() {
        let fp = "ab".repeat(32);
        let link = encode_pair_link("192.168.1.4:47475", "7Q4M-2KXD", &fp);
        let (addr, code, got_fp) = decode_pair_link(&format!("  {link}\n")).unwrap();
        assert_eq!(addr, "192.168.1.4:47475");
        assert_eq!(code.as_str(), "7Q4M-2KXD");
        assert_eq!(got_fp, fp);
        let (v6, _, _) = decode_pair_link(&encode_pair_link("[fe80::1]:47475", "c", &fp)).unwrap();
        assert_eq!(v6, "[fe80::1]:47475");
        assert!(decode_pair_link("192.168.1.4:47475/abc").is_err());
        assert!(decode_pair_link(&format!("nyx-pair:/code/{fp}")).is_err());
        assert!(decode_pair_link("nyx-pair:host:1/code/nothex").is_err());
    }

    async fn stop(c: &Client) {
        drop(send_daemon_request(c.dir(), &DaemonRequest::Stop, false).await);
    }

    #[tokio::test]
    #[ignore = "needs NYX_BIN and a free local port; run by hand"]
    async fn the_desktop_flows_work_against_real_daemons() {
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../target/desktop-flow");
        drop(std::fs::remove_dir_all(&root));
        let a = Client::new(root.join("a"));
        let b = Client::new(root.join("b"));
        let fast = nyx_crypto::kdf::Argon2Config { memory_kib: 8 * 1024, iterations: 1, parallelism: 1 };
        let res = async {
            assert!(!a.status().await?.initialized);
            let made = nyx_cli::setup::init_device(a.dir(), "alpha", Some("personal"), b"correct horse", fast)?;
            assert_eq!(made.vault.as_ref().map(|v| v.mnemonic.split_whitespace().count()), Some(24));
            let st = a.status().await?;
            assert!(st.initialized && !st.unlocked);
            assert!(a.unlock(Zeroizing::new("wrong passphrase".into())).await.unwrap_err().to_string().contains("not right"));
            a.unlock(Zeroizing::new("correct horse".into())).await?;
            assert!(a.status().await?.unlocked);
            let vaults = a.vaults().await?;
            assert_eq!(vaults.len(), 1);
            let mut fields = BTreeMap::new();
            fields.insert("username".to_string(), "me@example.com".to_string());
            fields.insert("password".to_string(), "hunter22".to_string());
            fields.insert("url".to_string(), "https://example.com".to_string());
            let id = a.add_item(None, "login".into(), "Example".into(), fields).await?;
            let items = a.items(None).await?;
            assert_eq!(items.len(), 1);
            let masked = a.item(None, id.clone(), false).await?;
            assert_eq!(masked.fields["password"], "••••••••");
            let shown = a.item(None, id.clone(), true).await?;
            assert_eq!(shown.fields["password"], "hunter22");
            let mut edit = BTreeMap::new();
            edit.insert("password".to_string(), "hunter23".to_string());
            a.edit_item(None, id.clone(), Some("Example 2".into()), edit).await?;
            a.set_favorite(None, id.clone(), true).await?;
            let after = a.item(None, id.clone(), true).await?;
            assert_eq!(after.summary.title, "Example 2");
            assert!(after.summary.favorite);
            assert_eq!(after.fields["password"], "hunter23");
            assert_eq!(after.fields["username"], "me@example.com");

            nyx_cli::setup::init_device(b.dir(), "beta", None, b"other pass", fast)?;
            b.unlock(Zeroizing::new("other pass".into())).await?;
            let offer = a.pair_start(None).await?;
            let waiter = {
                let a = a.clone();
                tokio::spawn(async move { a.pair_wait().await })
            };
            let joined = b.pair_join(offer.link.clone()).await?;
            assert_eq!(joined, "personal");
            assert_eq!(waiter.await??, "beta");
            let members = a.members(None).await?;
            assert_eq!(members.len(), 2);
            b.sync_now(None).await?;
            let on_b = b.items(None).await?;
            assert_eq!(on_b.len(), 1, "item synced to the new device");
            a.delete_item(None, id).await?;
            assert!(a.items(None).await?.is_empty());
            a.lock().await?;
            assert!(!a.status().await?.unlocked);
            anyhow::Ok(())
        }
        .await;
        stop(&a).await;
        stop(&b).await;
        drop(std::fs::remove_dir_all(&root));
        res.unwrap();
    }

    #[test]
    fn daemon_errors_read_as_sentences() {
        assert_eq!(friendly("locked", "vault is locked"), "Nyx is locked.");
        assert_eq!(friendly("store", "disk full"), "Disk full");
        assert_eq!(friendly("weird", ""), "weird");
    }
}
