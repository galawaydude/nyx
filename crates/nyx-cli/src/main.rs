#![forbid(unsafe_code)]

//! `nyx` — Post-quantum local-first vault & zero-trust secret broker CLI.

use anyhow::{Context, Result, bail};
use clap::{CommandFactory, Parser, Subcommand};
use clap_complete::Shell;
use nyx_broker::http_broker::{BrokerRoute, RouteAuth, generate_placeholder, start_broker};
use nyx_broker::policy::{RoutePolicy, build_secret_patterns, redact_with_patterns};
use nyx_broker::proc_guard::{current_proc_id, enable_child_subreaper, terminate_all_descendants};
use nyx_broker::ssh_agent::{BrokeredSshKey, SshSignAudit, start_ssh_agent};
use nyx_cli::clipboard::{ClipEnv, write_clipboard};
use nyx_cli::import::{
    ImportFormat, ImportSecrets, chunk_import_items, parse_import_file_with,
    read_bounded_regular_file_bytes,
};
use nyx_cli::{daemon, mcp, proto, send_daemon_request};
use nyx_core::fold::SecretRef;
use nyx_core::frame::SignedFrame;
use nyx_core::health::{FindingKind, generate_password};
use nyx_crypto::kdf::Argon2Config;
use nyx_crypto::keys::RecoveryRoot;
use nyx_crypto::shamir::{RecoveryShare, combine_shares, split_secret};
use nyx_net::limits::NetLimits;
use nyx_net::send_transport::dial_and_pickup;
use nyx_send::{
    ReverseRequestToken, ReverseSubmission, SendBundle, SendEntry, SendStore, SendTicket,
    create_reverse_request, fulfill_reverse_request, open_bundle, open_reverse_submission,
};
use nyx_store::device::DeviceStore;
use nyx_store::vault_store::VaultStore;
use proto::{DaemonRequest, DaemonResponse};
use rand_core::{OsRng, RngCore};
use std::collections::BTreeMap;
use std::io::{BufRead, IsTerminal, Read, Write};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::process::Command;
use zeroize::Zeroizing;

#[derive(Parser)]
#[command(
    name = "nyx",
    version,
    about = "Post-quantum decentralized secrets vault & zero-trust secret broker"
)]
struct Cli {
    /// Override data directory (defaults to $NYX_DATA_DIR or ~/.local/share/nyx)
    #[arg(long, global = true)]
    data_dir: Option<PathBuf>,

    #[command(subcommand)]
    cmd: Commands,
}

#[derive(Subcommand)]
enum Commands {
    Init {
        #[arg(long, default_value = "default-device")]
        device: String,
        #[arg(long, default_value = "personal")]
        vault: String,
        #[arg(long)]
        passphrase_stdin: bool,
        #[arg(long)]
        shamir: Option<String>,
        #[arg(long, hide = true)]
        fast_kdf: bool,
    },
    Daemon {
        #[arg(long, num_args = 0..=1, default_missing_value = "0.0.0.0:47475")]
        listen: Option<String>,
        #[arg(long)]
        lan: bool,
    },
    Status {
        #[arg(long)]
        json: bool,
    },
    Unlock {
        #[arg(long)]
        passphrase_stdin: bool,
    },
    Lock,
    Stop,
    Vault {
        #[command(subcommand)]
        sub: VaultCmd,
    },
    Add {
        title: String,
        #[arg(long, default_value = "login")]
        kind: String,
        #[arg(long)]
        vault: Option<String>,
        /// Field entries as KEY=VALUE (use KEY=- to read from stdin)
        #[arg(short = 'f', long = "field")]
        fields: Vec<String>,
        #[arg(short = 't', long = "tag")]
        tags: Vec<String>,
        #[arg(long)]
        favorite: bool,
        #[arg(long)]
        expires: Option<String>,
        #[arg(long)]
        rotate_days: Option<u32>,
    },
    List {
        query: Option<String>,
        #[arg(long)]
        vault: Option<String>,
        #[arg(long)]
        deleted: bool,
        #[arg(long)]
        json: bool,
    },
    Show {
        query: String,
        #[arg(long)]
        vault: Option<String>,
        #[arg(long)]
        reveal: bool,
        #[arg(long)]
        json: bool,
    },
    Edit {
        query: String,
        #[arg(long)]
        vault: Option<String>,
        #[arg(long)]
        title: Option<String>,
        #[arg(short = 'f', long = "field")]
        fields: Vec<String>,
        #[arg(long)]
        favorite: Option<bool>,
    },
    Rm {
        query: String,
        #[arg(long)]
        vault: Option<String>,
    },
    Restore {
        query: String,
        #[arg(long)]
        vault: Option<String>,
    },
    History {
        query: String,
        #[arg(long)]
        vault: Option<String>,
    },
    Code {
        query: String,
        #[arg(long)]
        vault: Option<String>,
    },
    Gen {
        #[arg(short = 'l', long, default_value_t = 24)]
        length: usize,
        #[arg(long)]
        no_symbols: bool,
    },
    Health {
        #[arg(long)]
        vault: Option<String>,
        /// Opt-in Have I Been Pwned k-anonymity check (5-char SHA-1 prefixes only)
        #[arg(long)]
        hibp: bool,
        #[arg(long)]
        json: bool,
    },
    Copy {
        query: String,
        #[arg(long)]
        vault: Option<String>,
        #[arg(long, default_value = "password")]
        field: String,
        #[arg(long = "clear-after", default_value_t = 20)]
        clear_after: u64,
    },
    Import {
        #[arg(help = "bitwarden, 1password-csv, 1pux, keepassxc-csv, kdbx, chrome-csv, firefox-csv, or env")]
        format: String,
        file: PathBuf,
        #[arg(long = "key-file")]
        key_file: Option<PathBuf>,
        #[arg(long)]
        vault: Option<String>,
        #[arg(short = 't', long = "tag")]
        tags: Vec<String>,
        #[arg(long)]
        dry_run: bool,
        #[arg(long)]
        resume: Option<String>,
    },
    Read { reference: String },
    Inject {
        #[arg(short = 'i', long)]
        input: Option<PathBuf>,
        #[arg(short = 'o', long)]
        output: Option<PathBuf>,
        #[arg(long)]
        force: bool,
    },
    Run {
        #[arg(long = "env")]
        envs: Vec<String>,
        #[arg(long)]
        env_file: Option<PathBuf>,
        #[arg(long)]
        broker: bool,
        #[arg(long)]
        tls: bool,
        #[arg(long = "route")]
        routes: Vec<String>,
        #[arg(long = "ssh-key")]
        ssh_keys: Vec<String>,
        #[arg(long)]
        no_mask: bool,
        #[arg(last = true, required = true)]
        command: Vec<String>,
    },
    Send {
        #[command(subcommand)]
        sub: SendCmd,
    },
    Receive {
        ticket: String,
    },
    Request {
        #[command(subcommand)]
        sub: RequestCmd,
    },
    Pair {
        #[command(subcommand)]
        sub: PairCmd,
    },
    Member {
        #[command(subcommand)]
        sub: MemberCmd,
    },
    Recovery {
        #[command(subcommand)]
        sub: RecoveryCmd,
    },
    Remote {
        #[command(subcommand)]
        sub: RemoteCmd,
    },
    Sync {
        #[command(subcommand)]
        sub: SyncCmd,
    },
    Activity {
        #[arg(long, default_value_t = 25)]
        limit: usize,
        #[arg(long)]
        json: bool,
    },
    Approvals {
        #[arg(long)]
        json: bool,
    },
    Approve {
        id: Option<String>,
    },
    Deny {
        id: String,
    },
    Passkey {
        #[command(subcommand)]
        sub: PasskeyCmd,
    },
    Approval {
        #[command(subcommand)]
        sub: ApprovalCmd,
    },
    Browser {
        #[command(subcommand)]
        sub: BrowserCmd,
    },
    #[command(hide = true)]
    NativeHost {
        #[arg(long = "allow-extension")]
        allow: Vec<String>,
        #[arg(last = true)]
        browser_args: Vec<String>,
    },
    Completions {
        shell: String,
    },
    Mcp,
}

#[derive(Subcommand)]
enum VaultCmd {
    List,
    Create { name: String },
    Compact {
        #[arg(long)]
        vault: Option<String>,
    },
}

#[derive(Subcommand)]
enum SendCmd {
    Create {
        value: Option<String>,
        #[arg(long)]
        file: Option<PathBuf>,
        #[arg(long)]
        title: Option<String>,
        #[arg(long)]
        note: Option<String>,
        #[arg(long, default_value_t = 3600)]
        ttl: u64,
        #[arg(long, default_value_t = 1)]
        opens: u32,
        /// Prompt for a passphrase to lock the share content key
        #[arg(long)]
        passphrase: bool,
        /// Serve share live over the daemon's sync/send TLS listener (`nyx/send/1`)
        #[arg(long)]
        serve: bool,
    },
    Ls,
    Revoke { id: String },
}

#[derive(Subcommand)]
enum RequestCmd {
    Create {
        #[arg(long)]
        title: String,
        #[arg(long, default_value_t = 3600)]
        ttl: u64,
    },
    Fulfill {
        token: String,
        value: String,
        #[arg(long, default_value = "secret")]
        name: String,
    },
    Open { submission: String },
}

#[derive(Subcommand)]
enum PairCmd {
    Start {
        #[arg(long)]
        vault: Option<String>,
        #[arg(long, default_value = "editor")]
        role: String,
        #[arg(long)]
        listen: Option<String>,
    },
    Join {
        addr: String,
        code: Option<String>,
        #[arg(long = "expect-fp")]
        expect_fp: Option<String>,
    },
}

#[derive(Subcommand)]
enum MemberCmd {
    List {
        #[arg(long)]
        vault: Option<String>,
        #[arg(long)]
        json: bool,
    },
    Role {
        who: String,
        role: String,
        #[arg(long)]
        vault: Option<String>,
    },
    Remove {
        who: String,
        #[arg(long)]
        vault: Option<String>,
    },
    Rotate {
        #[arg(long)]
        vault: Option<String>,
    },
}

#[derive(Subcommand)]
enum RemoteCmd {
    Add {
        name: String,
        url: String,
        #[arg(long = "pin-sha256")]
        pin_sha256: Option<String>,
        #[arg(long)]
        allow_insecure_loopback: bool,
        #[arg(long)]
        allow_private: bool,
    },
    AddS3 {
        name: String,
        #[arg(long)]
        endpoint: String,
        #[arg(long)]
        bucket: String,
        #[arg(long, default_value = "us-east-1")]
        region: String,
        #[arg(long, default_value = "")]
        prefix: String,
        #[arg(long = "access-key-id")]
        access_key_id: Option<String>,
        #[arg(long)]
        virtual_hosted: bool,
        #[arg(long = "pin-sha256")]
        pin_sha256: Option<String>,
        #[arg(long)]
        allow_insecure_loopback: bool,
        #[arg(long)]
        allow_private: bool,
    },
}

#[derive(Subcommand)]
enum SyncCmd {
    Peer {
        addr: Option<String>,
        #[arg(long = "expect-fp")]
        expect_fp: Option<String>,
        #[arg(long)]
        vault: Option<String>,
    },
    Remote {
        target: String,
        #[arg(long)]
        vault: Option<String>,
    },
    Auto {
        /// Action: on, off, or status
        action: String,
        #[arg(long)]
        interval: Option<u32>,
        #[arg(long = "remote")]
        remotes: Vec<String>,
        #[arg(long)]
        no_peers: bool,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand)]
enum BrowserCmd {
    Install {
        #[arg(value_parser = ["chromium", "chrome", "brave", "firefox"])]
        target: String,
        #[arg(long = "extension-id")]
        extension_ids: Vec<String>,
    },
    Uninstall {
        #[arg(value_parser = ["chromium", "chrome", "brave", "firefox"])]
        target: String,
    },
    NeverSave {
        #[command(subcommand)]
        sub: NeverSaveCmd,
    },
}

#[derive(Subcommand)]
enum NeverSaveCmd {
    List,
    Add { site: String },
    Remove { site: String },
}

fn site_origin(site: &str) -> Result<String> {
    let t = site.trim();
    let raw = if t.contains("://") { t.to_string() } else { format!("https://{t}") };
    let url = url::Url::parse(&raw).map_err(|_| anyhow::anyhow!("'{site}' is not a website address"))?;
    if !matches!(url.scheme(), "https" | "http")
        || url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
    {
        bail!("'{site}' is not a website address; use a form like example.com or https://login.example.com:8443");
    }
    Ok(url.origin().ascii_serialization())
}

#[derive(Subcommand)]
enum ApprovalCmd {
    Status,
    Prompt {
        #[arg(value_parser = ["on", "off"])]
        mode: String,
    },
    Policy {
        #[arg(long, value_parser = ["on", "off"])]
        mcp: Option<String>,
        #[arg(long, value_parser = ["on", "off"])]
        tainted: Option<String>,
    },
}

#[derive(Subcommand)]
enum PasskeyCmd {
    List {
        #[arg(long)]
        vault: Option<String>,
        #[arg(long)]
        json: bool,
    },
    Rm {
        query: String,
        #[arg(long)]
        vault: Option<String>,
    },
}

#[derive(Subcommand)]
enum RecoveryCmd {
    Split {
        #[arg(short = 'm', long, default_value_t = 3)]
        threshold: u8,
        #[arg(short = 'n', long, default_value_t = 5)]
        shares: u8,
        #[arg(long)]
        mnemonic: Option<String>,
    },
    Combine {
        #[arg(required = true)]
        shards: Vec<String>,
    },
    Rotate {
        #[arg(long)]
        vault: Option<String>,
    },
    ClearFraud {
        who: String,
        #[arg(long)]
        vault: Option<String>,
    },
    Pin {
        rotation_hash: String,
        #[arg(long)]
        vault: Option<String>,
    },
}

fn default_data_dir() -> PathBuf {
    if let Ok(dir) = std::env::var("NYX_DATA_DIR")
        && !dir.is_empty() {
            return PathBuf::from(dir);
        }
    if let Ok(xdg) = std::env::var("XDG_DATA_HOME")
        && !xdg.is_empty() {
            return PathBuf::from(xdg).join("nyx");
        }
    let home = std::env::var("HOME").unwrap_or_else(|_| ".".into());
    PathBuf::from(home).join(".local/share/nyx")
}

fn read_secret_line(prompt: &str) -> Result<Zeroizing<String>> {
    if std::io::stdin().is_terminal() {
        let pw = rpassword::prompt_password(prompt)?;
        return Ok(Zeroizing::new(pw));
    }
    eprint!("{prompt}");
    drop(std::io::stderr().flush());
    let mut line = Zeroizing::new(String::new());
    let n = std::io::stdin().lock().read_line(&mut line)?;
    if n == 0 {
        bail!("unexpected EOF while reading prompt");
    }
    Ok(Zeroizing::new(
        line.trim_end_matches(&['\r', '\n'][..]).to_string(),
    ))
}

fn read_prompt_line(prompt: &str) -> Result<String> {
    eprint!("{prompt}");
    drop(std::io::stderr().flush());
    let mut line = String::new();
    let n = std::io::stdin().lock().read_line(&mut line)?;
    if n == 0 {
        bail!("unexpected EOF while reading prompt");
    }
    Ok(line.trim_end_matches(&['\r', '\n'][..]).to_string())
}

fn read_passphrase(from_stdin: bool, prompt: &str) -> Result<Zeroizing<String>> {
    if let Ok(env_pw) = std::env::var("NYX_PASSPHRASE")
        && !env_pw.is_empty() {
            return Ok(Zeroizing::new(env_pw));
        }
    let val = if from_stdin || !std::io::stdin().is_terminal() {
        eprint!("{prompt}");
        drop(std::io::stderr().flush());
        let mut line = Zeroizing::new(String::new());
        let n = std::io::stdin().lock().read_line(&mut line)?;
        if n == 0 {
            bail!("empty passphrase on stdin");
        }
        Zeroizing::new(line.trim_end_matches(&['\r', '\n'][..]).to_string())
    } else {
        Zeroizing::new(rpassword::prompt_password(prompt)?)
    };
    if val.is_empty() {
        bail!("empty passphrase on stdin");
    }
    Ok(val)
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    let data_dir = cli.data_dir.unwrap_or_else(default_data_dir);

    match cli.cmd {
        Commands::Daemon { listen, lan } => {
            let listen_addrs: Vec<String> = listen.into_iter().collect();
            daemon::run_daemon(data_dir, listen_addrs, lan).await?;
        }
        Commands::Init {
            device,
            vault,
            passphrase_stdin,
            shamir,
            fast_kdf,
        } => {
            let ds = DeviceStore::new(&data_dir)?;
            if ds.is_initialized() {
                bail!(
                    "nyx device is already initialized at {}",
                    data_dir.display()
                );
            }
            let pw = read_passphrase(passphrase_stdin, "Create master passphrase: ")?;
            if pw.len() < 8 {
                bail!("passphrase must be at least 8 characters");
            }
            let kdf = if fast_kdf {
                Argon2Config::fast_for_tests()
            } else {
                Argon2Config::default()
            };
            let (root, identity, mut state) = ds.init(device.clone(), pw.as_bytes(), kdf)?;

            let rec = RecoveryRoot::generate();
            let mnemonic = rec.to_mnemonic()?;
            let (create, vid, _) =
                SignedFrame::create_vault(&identity, &rec, vault.clone(), device.clone())?;
            let vs = VaultStore::open(&data_dir, vid)?;
            vs.append_member_frame(&create)?;

            state.default_vault = Some(vid);
            state.vault_names.insert(vid, vault.clone());
            let (_, _, _, generation, slot) = ds.unlock(pw.as_bytes())?;
            ds.save_state(generation, slot, &root, &state)?;

            println!(
                "Initialized Nyx device '{device}' ({})",
                identity.sign_id().short_hex()
            );
            println!("Created hybrid PQ vault '{vault}' ({})", vid.short_hex());
            println!(
                "\n24-WORD RECOVERY KIT (store offline; never transmitted):\n  {}",
                *mnemonic
            );

            if let Some(spec) = shamir {
                let (m_str, n_str) = spec
                    .split_once('/')
                    .context("shamir must be formatted as M/N, e.g. 3/5")?;
                let m: u8 = m_str.parse()?;
                let n: u8 = n_str.parse()?;
                let shards = split_secret(rec.entropy_bytes(), m, n)?;
                println!("\nSHAMIR {m}-OF-{n} RECOVERY SHARDS:");
                for s in shards {
                    println!("  [{}] {}", s.index, s.encode());
                }
            }
        }
        Commands::Status { json } => {
            let resp = send_daemon_request(&data_dir, &DaemonRequest::Status, true).await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&resp)?);
            } else if let DaemonResponse::Status {
                protocol_version,
                initialized,
                unlocked,
                device_name,
                device_id,
                vault_count,
            } = resp
            {
                println!("nyx daemon v{protocol_version}");
                println!("  initialized: {initialized}");
                println!(
                    "  state:       {}",
                    if unlocked { "UNLOCKED" } else { "LOCKED" }
                );
                if let Some(name) = device_name {
                    println!("  device:      {name} ({})", device_id.unwrap_or_default());
                    println!("  vaults:      {vault_count}");
                }
            }
        }
        Commands::Unlock { passphrase_stdin } => {
            let pw = read_passphrase(passphrase_stdin, "Master passphrase: ")?;
            let resp = send_daemon_request(
                &data_dir,
                &DaemonRequest::Unlock { passphrase: pw },
                true,
            )
            .await?;
            print_ok_or_err(resp)?;
        }
        Commands::Lock => {
            let resp = send_daemon_request(&data_dir, &DaemonRequest::Lock, true).await?;
            print_ok_or_err(resp)?;
        }
        Commands::Stop => {
            let resp = send_daemon_request(&data_dir, &DaemonRequest::Stop, false).await?;
            print_ok_or_err(resp)?;
        }
        Commands::Vault { sub } => match sub {
            VaultCmd::List => {
                let resp = send_daemon_request(&data_dir, &DaemonRequest::VaultList, true).await?;
                match resp {
                    DaemonResponse::Vaults { vaults } => {
                        for v in vaults {
                            let star = if v.is_default { "*" } else { " " };
                            println!(
                                "{star} {}  ({})  items={}  epoch={}  members={}",
                                v.name,
                                &v.id[..8],
                                v.item_count,
                                v.current_epoch,
                                v.member_count
                            );
                        }
                    }
                    other => print_ok_or_err(other)?,
                }
            }
            VaultCmd::Create { name } => {
                let resp =
                    send_daemon_request(&data_dir, &DaemonRequest::VaultCreate { name }, true)
                        .await?;
                match resp {
                    DaemonResponse::VaultCreated {
                        vault_id,
                        name,
                        recovery_mnemonic,
                    } => {
                        println!("Created vault '{name}' ({})", &vault_id[..8]);
                        println!("Recovery kit:\n  {recovery_mnemonic}");
                    }
                    other => print_ok_or_err(other)?,
                }
            }
            VaultCmd::Compact { vault } => {
                let resp =
                    send_daemon_request(&data_dir, &DaemonRequest::VaultCompact { vault }, true)
                        .await?;
                print_ok_or_err(resp)?;
            }
        },
        Commands::Add {
            title,
            kind,
            vault,
            fields,
            tags,
            favorite,
            expires,
            rotate_days,
        } => {
            let mut field_map = BTreeMap::new();
            for kv in fields {
                let (k, v) = kv.split_once('=').context("fields must be KEY=VALUE")?;
                let val = if v == "-" {
                    let mut s = String::new();
                    std::io::stdin().read_to_string(&mut s)?;
                    s.trim_end_matches(&['\r', '\n'][..]).to_string()
                } else {
                    v.to_string()
                };
                field_map.insert(k.to_string(), val);
            }
            let resp = send_daemon_request(
                &data_dir,
                &DaemonRequest::ItemAdd {
                    vault,
                    kind,
                    title,
                    fields: field_map,
                    tags,
                    favorite,
                    expires_day: expires,
                    rotation_days: rotate_days,
                },
                true,
            )
            .await?;
            match resp {
                DaemonResponse::ItemAdded { id, title } => {
                    println!("Added '{title}' ({})", &id[..8]);
                }
                other => print_ok_or_err(other)?,
            }
        }
        Commands::List {
            query,
            vault,
            deleted,
            json,
        } => {
            let resp = send_daemon_request(
                &data_dir,
                &DaemonRequest::ItemList {
                    vault,
                    query,
                    deleted,
                },
                true,
            )
            .await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&resp)?);
            } else if let DaemonResponse::Items { items } = resp {
                for it in items {
                    let fav = if it.favorite { "★" } else { " " };
                    let tags = if it.tags.is_empty() {
                        String::new()
                    } else {
                        format!(
                            "  [{}]",
                            it.tags
                                .iter()
                                .map(|t| format!("#{t}"))
                                .collect::<Vec<_>>()
                                .join(" ")
                        )
                    };
                    println!("{fav} {}  [{:8}]  {}{tags}", it.short_id, it.kind, it.title);
                }
            } else {
                print_ok_or_err(resp)?;
            }
        }
        Commands::Show {
            query,
            vault,
            reveal,
            json,
        } => {
            let resp = send_daemon_request(
                &data_dir,
                &DaemonRequest::ItemGet {
                    vault,
                    query,
                    reveal,
                },
                true,
            )
            .await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&resp)?);
            } else if let DaemonResponse::Item { detail } = resp {
                println!(
                    "{} [{}] ({})",
                    detail.summary.title, detail.summary.kind, detail.summary.short_id
                );
                if !detail.summary.tags.is_empty() {
                    println!("  tags: {}", detail.summary.tags.join(", "));
                }
                for (k, v) in detail.fields {
                    println!("  {k}: {v}");
                }
            } else {
                print_ok_or_err(resp)?;
            }
        }
        Commands::Edit {
            query,
            vault,
            title,
            fields,
            favorite,
        } => {
            let mut field_map = BTreeMap::new();
            for kv in fields {
                let (k, v) = kv.split_once('=').context("fields must be KEY=VALUE")?;
                field_map.insert(k.to_string(), v.to_string());
            }
            let resp = send_daemon_request(
                &data_dir,
                &DaemonRequest::ItemEdit {
                    vault,
                    query,
                    title,
                    fields: field_map,
                    favorite,
                },
                true,
            )
            .await?;
            print_ok_or_err(resp)?;
        }
        Commands::Rm { query, vault } => {
            let resp =
                send_daemon_request(&data_dir, &DaemonRequest::ItemDelete { vault, query }, true)
                    .await?;
            print_ok_or_err(resp)?;
        }
        Commands::Restore { query, vault } => {
            let resp =
                send_daemon_request(&data_dir, &DaemonRequest::ItemRestore { vault, query }, true)
                    .await?;
            print_ok_or_err(resp)?;
        }
        Commands::History { query, vault } => {
            let resp =
                send_daemon_request(&data_dir, &DaemonRequest::ItemHistory { vault, query }, true)
                    .await?;
            match resp {
                DaemonResponse::History { entries } => {
                    for e in entries {
                        let op = if e.present { "set" } else { "del" };
                        println!(
                            "seq={:<4} author={} field={:<16} {op} day={}",
                            e.seq,
                            e.author,
                            e.field,
                            e.changed_day.unwrap_or_else(|| "-".into())
                        );
                    }
                }
                other => print_ok_or_err(other)?,
            }
        }
        Commands::Code { query, vault } => {
            let resp =
                send_daemon_request(&data_dir, &DaemonRequest::ItemCode { vault, query }, true)
                    .await?;
            match resp {
                DaemonResponse::Code {
                    code,
                    period,
                    remaining_secs,
                } => {
                    println!("{code}  ({remaining_secs}s / {period}s)");
                }
                other => print_ok_or_err(other)?,
            }
        }
        Commands::Gen { length, no_symbols } => {
            let pw = generate_password(length, !no_symbols);
            println!("{}", *pw);
        }
        Commands::Health { vault, hibp, json } => {
            let req = if hibp {
                DaemonRequest::HealthHibp { vault }
            } else {
                DaemonRequest::Health { vault }
            };
            let resp = send_daemon_request(&data_dir, &req, true).await?;
            let mut has_pwned = false;
            if json {
                if let DaemonResponse::Health { ref report } = resp {
                    has_pwned = report
                        .findings
                        .iter()
                        .any(|f| f.kind == FindingKind::PwnedPassword);
                }
                println!("{}", serde_json::to_string_pretty(&resp)?);
            } else if let DaemonResponse::Health { report } = resp {
                has_pwned = report
                    .findings
                    .iter()
                    .any(|f| f.kind == FindingKind::PwnedPassword);
                println!(
                    "Audited {} items — critical: {}, warnings: {}, info: {}",
                    report.total_items, report.critical, report.warnings, report.info
                );
                for f in report.findings {
                    println!(
                        "  [{:?}] {} — {:?}: {}",
                        f.severity, f.item_label, f.kind, f.detail
                    );
                }
            } else {
                print_ok_or_err(resp)?;
            }
            if has_pwned {
                std::process::exit(3);
            }
        }
        Commands::Copy {
            query,
            vault,
            field,
            clear_after,
        } => {
            let resp = send_daemon_request(
                &data_dir,
                &DaemonRequest::ItemGet {
                    vault,
                    query,
                    reveal: true,
                },
                true,
            )
            .await?;
            match resp {
                DaemonResponse::Item { detail } => {
                    let Some(val) = detail.fields.get(&field) else {
                        eprintln!("Error: not-found: field '{field}' not present on '{}'", detail.summary.title);
                        std::process::exit(7);
                    };
                    let secret = Zeroizing::new(val.clone());
                    let env = ClipEnv::from_current_env();
                    let hash = write_clipboard(secret.as_bytes(), &env)?;
                    let arm_resp = send_daemon_request(
                        &data_dir,
                        &DaemonRequest::ClipboardArmClear {
                            hash,
                            after_secs: clear_after,
                            env,
                            item_label: Some(detail.summary.title.clone()),
                            field: Some(field.clone()),
                        },
                        false,
                    )
                    .await?;
                    if let DaemonResponse::Error { code, message } = arm_resp {
                        eprintln!("Warning: clipboard clear timer failed ({code}: {message})");
                    }
                    println!(
                        "Copied '{}' ({field}) to clipboard (auto-clear in {clear_after}s if unchanged).",
                        detail.summary.title
                    );
                }
                other => print_ok_or_err(other)?,
            }
        }
        Commands::Import {
            format,
            file,
            vault,
            tags,
            dry_run,
            resume,
            key_file,
        } => {
            let Some(fmt) = ImportFormat::parse(&format) else {
                bail!(
                    "unsupported import format '{format}'; expected bitwarden, 1password-csv, 1pux, keepassxc-csv, kdbx, chrome-csv, firefox-csv, or env"
                );
            };
            let secrets = if fmt == ImportFormat::Kdbx {
                let kdbx_key_file = key_file
                    .as_deref()
                    .map(read_bounded_regular_file_bytes)
                    .transpose()
                    .map_err(|e| anyhow::anyhow!("key file: {e}"))?;
                ImportSecrets {
                    kdbx_password: Some(read_secret_line("KeePass database password: ")?),
                    kdbx_key_file,
                }
            } else {
                if key_file.is_some() {
                    bail!("--key-file only applies to kdbx imports");
                }
                ImportSecrets::default()
            };
            let parsed = parse_import_file_with(fmt, &file, &tags, &secrets)
                .map_err(|e| anyhow::anyhow!("import failed: {e}"))?;
            drop(secrets);
            let rejected_count = parsed.rejected.len();

            if dry_run {
                let mut by_kind: BTreeMap<&'static str, usize> = BTreeMap::new();
                for item in &parsed.items {
                    *by_kind.entry(item.kind.as_str()).or_insert(0) += 1;
                }
                println!("Dry-run summary ({} items parsed, {rejected_count} rejected):", parsed.items.len());
                for (k, count) in by_kind {
                    println!("  {k}: {count}");
                }
                for err in &parsed.rejected {
                    eprintln!("  rejected: {err}");
                }
                if rejected_count > 0 {
                    std::process::exit(3);
                }
                return Ok(());
            }

            let import_id: [u8; 16] = match resume {
                Some(ref hex_id) => {
                    let bytes = hex::decode(hex_id.trim())
                        .context("--resume ID must be 32 hex characters")?;
                    bytes
                        .try_into()
                        .map_err(|_| anyhow::anyhow!("--resume ID must be 32 hex characters (16 bytes)"))?
                }
                None => {
                    let mut id = [0u8; 16];
                    OsRng.fill_bytes(&mut id);
                    id
                }
            };
            println!("Import ID (use --resume {} if interrupted)", hex::encode(import_id));

            let chunks = chunk_import_items(parsed.items);
            let mut total_created = 0usize;
            let mut total_skipped = 0usize;
            for (start_index, chunk_items) in chunks {
                let resp = send_daemon_request(
                    &data_dir,
                    &DaemonRequest::ImportChunk {
                        vault: vault.clone(),
                        import_id,
                        start_index,
                        items: chunk_items,
                    },
                    true,
                )
                .await?;
                match resp {
                    DaemonResponse::ImportProgress { created, skipped } => {
                        total_created += created;
                        total_skipped += skipped;
                    }
                    other => print_ok_or_err(other)?,
                }
            }

            for err in &parsed.rejected {
                eprintln!("  rejected: {err}");
            }
            println!("Imported {total_created} item(s) ({total_skipped} skipped as existing, {rejected_count} rejected).");
            println!(
                "Security reminder: securely delete the plaintext export file '{}' now.",
                file.display()
            );
            if rejected_count > 0 {
                std::process::exit(3);
            }
        }
        Commands::Read { reference } => {
            let resp = send_daemon_request(
                &data_dir,
                &DaemonRequest::ResolveRefs {
                    refs: vec![reference],
                    purpose: "read".into(),
                },
                true,
            )
            .await?;
            match resp {
                DaemonResponse::Resolved { mut secrets } => {
                    if let Some(s) = secrets.pop() {
                        println!("{}", s.value);
                    }
                }
                other => print_ok_or_err(other)?,
            }
        }
        Commands::Inject {
            input,
            output,
            force,
        } => {
            let tpl = match input {
                Some(p) => std::fs::read_to_string(p)?,
                None => {
                    let mut s = String::new();
                    std::io::stdin().read_to_string(&mut s)?;
                    s
                }
            };
            let refs = extract_template_refs(&tpl);
            let mut rendered = tpl.clone();
            if !refs.is_empty() {
                let resp = send_daemon_request(
                    &data_dir,
                    &DaemonRequest::ResolveRefs {
                        refs: refs.clone(),
                        purpose: "inject".into(),
                    },
                    true,
                )
                .await?;
                match resp {
                    DaemonResponse::Resolved { secrets } => {
                        for s in secrets {
                            rendered = replace_template_ref(&rendered, &s.reference, &s.value);
                        }
                    }
                    other => {
                        print_ok_or_err(other)?;
                        return Ok(());
                    }
                }
            }
            match output {
                Some(out_path) => {
                    if out_path.exists() && !force {
                        bail!("output file exists (use --force to overwrite)");
                    }
                    write_private_file_atomic(&out_path, rendered.as_bytes())?;
                    eprintln!("Injected secrets into {} (mode 0600)", out_path.display());
                }
                None => print!("{rendered}"),
            }
        }
        Commands::Run {
            envs,
            env_file,
            broker,
            tls,
            routes,
            ssh_keys,
            no_mask,
            command,
        } => {
            run_sandboxed_command(
                &data_dir, envs, env_file, broker, tls, routes, ssh_keys, no_mask, command,
            )
            .await?;
        }
        Commands::Send { sub } => {
            let store = SendStore::open(data_dir.join("send"))?;
            match sub {
                SendCmd::Create {
                    value,
                    file,
                    title,
                    note,
                    ttl,
                    opens,
                    passphrase,
                    serve,
                } => {
                    let serve_endpoint = if serve {
                        let resp =
                            send_daemon_request(&data_dir, &DaemonRequest::SendServeInfo, false)
                                .await?;
                        match resp {
                            DaemonResponse::SendServeInfo { endpoint } => Some(endpoint),
                            other => {
                                print_ok_or_err(other)?;
                                return Ok(());
                            }
                        }
                    } else {
                        None
                    };
                    let mut entries = Vec::new();
                    if let Some(v) = value {
                        let actual = if v == "-" {
                            let mut s = String::new();
                            std::io::stdin().read_to_string(&mut s)?;
                            s.trim_end_matches(&['\r', '\n'][..]).to_string()
                        } else {
                            v
                        };
                        entries.push(SendEntry::Text {
                            name: "secret".into(),
                            value: actual,
                        });
                    }
                    if let Some(p) = file {
                        let fname = p
                            .file_name()
                            .map(|s| s.to_string_lossy().into_owned())
                            .unwrap_or_else(|| "file".into());
                        let bytes = std::fs::read(&p)?;
                        entries.push(SendEntry::File {
                            filename: fname,
                            bytes,
                        });
                    }
                    if entries.is_empty() {
                        bail!("provide a secret value (or `-` for stdin) or --file");
                    }
                    let pw_prompted = if passphrase {
                        Some(read_secret_line("Share passphrase: ")?)
                    } else {
                        None
                    };
                    let bundle = SendBundle {
                        title,
                        note,
                        entries,
                    };
                    let (share, mut ticket) = store.create_share(
                        &bundle,
                        daemon::now_unix(),
                        ttl,
                        opens,
                        pw_prompted.as_ref().map(|s| s.as_bytes()),
                        Argon2Config::default(),
                    )?;
                    if let Some(ep) = serve_endpoint {
                        ticket.endpoint = Some(ep);
                    }
                    println!("Share created: id={} opens={}", share.id, share.max_opens);
                    println!("Ticket:\n  {}", ticket.encode()?);
                }
                SendCmd::Ls => {
                    let now = daemon::now_unix();
                    for s in store.list()? {
                        let st = if s.revoked {
                            "REVOKED"
                        } else if now > s.expires_unix {
                            "EXPIRED"
                        } else if s.opens_used >= s.max_opens {
                            "USED"
                        } else {
                            "ACTIVE"
                        };
                        println!(
                            "{}  [{st:7}]  opens={}/{}  title={}",
                            s.id,
                            s.opens_used,
                            s.max_opens,
                            s.title.unwrap_or_else(|| "-".into())
                        );
                    }
                }
                SendCmd::Revoke { id } => {
                    store.revoke(&id)?;
                    println!("Revoked and purged share {id}");
                }
            }
        }
        Commands::Receive { ticket } => {
            let t = SendTicket::decode(&ticket)?;
            let local_attempt = SendStore::open(data_dir.join("send"))
                .ok()
                .and_then(|st| st.pickup(&t.share_id, &t.access_secret, daemon::now_unix()).ok());
            let sealed = match local_attempt {
                Some(b) => b,
                None if t.endpoint.is_some() => match dial_and_pickup(&t, &NetLimits::default()).await {
                    Ok(b) => b,
                    Err(nyx_net::NetError::Rejected(msg)) => {
                        eprintln!("Error: not-found: {msg}");
                        std::process::exit(7);
                    }
                    Err(e) => {
                        eprintln!("Error: remote-error: {e}");
                        std::process::exit(8);
                    }
                },
                None => {
                    eprintln!("Error: not-found: share not found locally and ticket has no network endpoint");
                    std::process::exit(7);
                }
            };
            let pw = if sealed.passphrase_wrapped_key.is_some() {
                Some(read_secret_line("Share passphrase: ")?)
            } else {
                None
            };
            let bundle = open_bundle(
                &sealed,
                &t.content_key,
                pw.as_ref().map(|s| s.as_bytes()),
            )?;
            for entry in &bundle.entries {
                match entry {
                    SendEntry::Text { name, value } => println!("{name}\t{value}"),
                    SendEntry::File { filename, bytes } => {
                        println!("<file {filename}: {} bytes>", bytes.len());
                    }
                }
            }
        }
        Commands::Request { sub } => {
            let req_dir = data_dir.join("requests");
            nyx_store::ensure_private_dir(&req_dir)?;
            match sub {
                RequestCmd::Create { title, ttl } => {
                    let expires = daemon::now_unix().saturating_add(ttl);
                    let (tok, seed) = create_reverse_request(title, expires);
                    let seed_path = req_dir.join(format!("{}.seed", tok.request_id));
                    // Store `expires(u64 LE) || seed(32)` atomically at mode 0600 with zeroization!
                    let mut rec = Zeroizing::new(Vec::with_capacity(40));
                    rec.extend_from_slice(&expires.to_le_bytes());
                    rec.extend_from_slice(seed.as_slice());
                    write_private_file_atomic(&seed_path, &rec)?;
                    println!("Reverse PQ secret request created (id={}):", tok.request_id);
                    println!("  {}", tok.encode()?);
                }
                RequestCmd::Fulfill { token, value, name } => {
                    let tok = ReverseRequestToken::decode(&token)?;
                    let bundle = SendBundle {
                        title: Some(tok.title.clone()),
                        note: None,
                        entries: vec![SendEntry::Text { name, value }],
                    };
                    let sub = fulfill_reverse_request(&tok, &bundle, daemon::now_unix())?;
                    println!("Encrypted submission (only requester can decrypt):");
                    println!("  {}", sub.encode()?);
                }
                RequestCmd::Open { submission } => {
                    let sub = ReverseSubmission::decode(&submission)?;
                    if sub.request_id.is_empty()
                        || sub.request_id.len() > 32
                        || !sub.request_id.chars().all(|c| c.is_ascii_hexdigit())
                    {
                        bail!("invalid request_id in submission");
                    }
                    let _lock =
                        nyx_store::lock::FileLock::acquire_exclusive(&req_dir.join("LOCK"))?;
                    let seed_path = req_dir.join(format!("{}.seed", sub.request_id));
                    let raw = Zeroizing::new(
                        std::fs::read(&seed_path)
                            .context("matching request private key not found locally")?,
                    );
                    if raw.len() != 40 {
                        bail!("corrupt request key file");
                    }
                    let expires = u64::from_le_bytes(raw[..8].try_into().unwrap());
                    if daemon::now_unix() > expires {
                        drop(std::fs::remove_file(&seed_path));
                        bail!("reverse secret request has expired");
                    }
                    let seed = Zeroizing::new(<[u8; 32]>::try_from(&raw[8..40]).unwrap());
                    let bundle = open_reverse_submission(&sub, &seed)?;
                    // Delete ephemeral request key immediately on open (propagate errors)!
                    std::fs::remove_file(&seed_path)?;
                    drop(nyx_store::fsync_dir(&req_dir));
                    for entry in &bundle.entries {
                        if let SendEntry::Text { name, value } = entry {
                            println!("{name}\t{value}");
                        }
                    }
                }
            }
        }
        Commands::Pair { sub } => match sub {
            PairCmd::Start {
                vault,
                role,
                listen,
            } => {
                let resp = send_daemon_request(
                    &data_dir,
                    &DaemonRequest::PairStart {
                        vault,
                        role,
                        listen_addr: listen,
                    },
                    true,
                )
                .await?;
                match resp {
                    DaemonResponse::PairOffer {
                        code,
                        addrs,
                        approver_fp,
                        expires_secs,
                    } => {
                        println!("Pairing offer active (expires in {expires_secs}s):");
                        println!("  code:        {code}");
                        println!("  approver_fp: {approver_fp}");
                        for a in &addrs {
                            println!("  addr:        {a}");
                        }
                        println!("Waiting for joining device (Ctrl-C to cancel)...");
                        drop(std::io::stdout().flush());

                        tokio::select! {
                            res = send_daemon_request(&data_dir, &DaemonRequest::PairWait, false) => {
                                match res? {
                                    DaemonResponse::Paired {
                                        device_name,
                                        sign_key,
                                        net_key,
                                    } => {
                                        drop(writeln!(
                                            std::io::stdout(),
                                            "Paired device '{device_name}' (sign_key={sign_key}, net_key={net_key})"
                                        ));
                                    }
                                    other => print_ok_or_err(other)?,
                                }
                            }
                            _ = tokio::signal::ctrl_c() => {
                                drop(send_daemon_request(&data_dir, &DaemonRequest::PairCancel, false).await);
                                drop(writeln!(std::io::stdout(), "Pairing cancelled."));
                            }
                        }
                    }
                    other => print_ok_or_err(other)?,
                }
            }
            PairCmd::Join {
                addr,
                code,
                expect_fp,
            } => {
                let secret_code = match code {
                    Some(c) => Zeroizing::new(c),
                    None => read_secret_line("Enter pairing code: ")?,
                };
                let resp = send_daemon_request(
                    &data_dir,
                    &DaemonRequest::PairJoin {
                        addr,
                        code: secret_code,
                        expect_fp,
                    },
                    true,
                )
                .await?;
                match resp {
                    DaemonResponse::Joined {
                        vault_id,
                        vault_name,
                        role,
                    } => {
                        println!("Joined vault '{vault_name}' ({vault_id}) as {role}");
                    }
                    other => print_ok_or_err(other)?,
                }
            }
        },
        Commands::Member { sub } => match sub {
            MemberCmd::List { vault, json } => {
                let resp =
                    send_daemon_request(&data_dir, &DaemonRequest::MemberList { vault }, true)
                        .await?;
                if json {
                    println!("{}", serde_json::to_string_pretty(&resp)?);
                } else if let DaemonResponse::Members {
                    vault_id,
                    vault_name,
                    members,
                    needs_rotation,
                    parking_reason,
                    fraud_proofs,
                } = resp
                {
                    println!("Vault '{vault_name}' ({vault_id})");
                    if needs_rotation {
                        println!("  status: needs epoch rotation");
                    }
                    if let Some(ref reason) = parking_reason {
                        println!("  PARKED: {reason}");
                    }
                    for m in &members {
                        let state = if m.active { "active" } else { "removed" };
                        println!(
                            "  {:<16}  role={:<11}  state={:<7}  sign={}  net={}",
                            m.device_name, m.role, state, m.sign_key, m.net_key
                        );
                    }
                    if !fraud_proofs.is_empty() {
                        println!("  Fraud proofs:");
                        for fp in &fraud_proofs {
                            println!(
                                "    author={}  seq={}  frame_a={}  frame_b={}",
                                fp.author, fp.seq, fp.frame_a, fp.frame_b
                            );
                        }
                    }
                } else {
                    print_ok_or_err(resp)?;
                }
            }
            MemberCmd::Role { who, role, vault } => {
                let resp = send_daemon_request(
                    &data_dir,
                    &DaemonRequest::MemberSetRole { vault, who, role },
                    true,
                )
                .await?;
                print_ok_or_err(resp)?;
            }
            MemberCmd::Remove { who, vault } => {
                let resp = send_daemon_request(
                    &data_dir,
                    &DaemonRequest::MemberRemove { vault, who },
                    true,
                )
                .await?;
                print_ok_or_err(resp)?;
            }
            MemberCmd::Rotate { vault } => {
                let resp =
                    send_daemon_request(&data_dir, &DaemonRequest::MemberRotate { vault }, true)
                        .await?;
                print_ok_or_err(resp)?;
            }
        },
        Commands::Recovery { sub } => match sub {
            RecoveryCmd::Split {
                threshold,
                shares,
                mnemonic,
            } => {
                let phrase = match mnemonic {
                    Some(m) => Zeroizing::new(m),
                    None => read_secret_line("Enter 24-word recovery mnemonic: ")?,
                };
                let root = RecoveryRoot::from_mnemonic(&phrase)?;
                let shards = split_secret(root.entropy_bytes(), threshold, shares)?;
                for s in shards {
                    println!("{}", s.encode());
                }
            }
            RecoveryCmd::Combine { shards } => {
                let decoded: Vec<RecoveryShare> = shards
                    .iter()
                    .map(|s| RecoveryShare::decode(s))
                    .collect::<std::result::Result<_, _>>()?;
                let entropy = combine_shares(&decoded)?;
                let arr: [u8; 32] = entropy
                    .as_slice()
                    .try_into()
                    .map_err(|_| anyhow::anyhow!("expected 32-byte recovery entropy"))?;
                let root = RecoveryRoot::from_entropy(arr);
                println!("{}", *root.to_mnemonic()?);
            }
            RecoveryCmd::Rotate { vault } => {
                let current_mnemonic =
                    read_secret_line("Enter current 24-word recovery mnemonic: ")?;
                let resp = send_daemon_request(
                    &data_dir,
                    &DaemonRequest::RecoveryRotatePrepare {
                        vault,
                        current_mnemonic,
                    },
                    true,
                )
                .await?;
                let (prepare_id, new_mnemonic) = match resp {
                    DaemonResponse::RecoveryPrepared {
                        prepare_id,
                        new_mnemonic,
                    } => (prepare_id, Zeroizing::new(new_mnemonic)),
                    other => {
                        print_ok_or_err(other)?;
                        return Ok(());
                    }
                };
                let words: Vec<&str> = new_mnemonic.split_whitespace().collect();
                if words.len() < 2 {
                    bail!("unexpected recovery mnemonic word count");
                }
                let mut i1 = (OsRng.next_u32() as usize) % words.len();
                let mut i2 = (OsRng.next_u32() as usize) % words.len();
                while i2 == i1 {
                    i2 = (OsRng.next_u32() as usize) % words.len();
                }
                if i1 > i2 {
                    std::mem::swap(&mut i1, &mut i2);
                }
                println!("New 24-word recovery mnemonic (store offline; never transmitted):");
                println!("{}", *new_mnemonic);
                drop(std::io::stdout().flush());

                for idx in [i1, i2] {
                    let prompt = format!("Retype word #{}: ", idx + 1);
                    println!("{prompt}");
                    drop(std::io::stdout().flush());
                    let entered = read_secret_line(&prompt)?;
                    if entered.trim() != words[idx] {
                        bail!("confirmation word #{} did not match", idx + 1);
                    }
                }
                let commit_resp = send_daemon_request(
                    &data_dir,
                    &DaemonRequest::RecoveryRotateCommit { prepare_id },
                    true,
                )
                .await?;
                print_ok_or_err(commit_resp)?;
            }
            RecoveryCmd::ClearFraud { who, vault } => {
                let list_resp = send_daemon_request(
                    &data_dir,
                    &DaemonRequest::MemberList {
                        vault: vault.clone(),
                    },
                    true,
                )
                .await?;
                let (members, fraud_proofs) = match list_resp {
                    DaemonResponse::Members {
                        members,
                        fraud_proofs,
                        ..
                    } => (members, fraud_proofs),
                    other => {
                        print_ok_or_err(other)?;
                        return Ok(());
                    }
                };
                let q_lower = who.trim().to_ascii_lowercase();
                let matching_fps: Vec<_> = fraud_proofs
                    .into_iter()
                    .filter(|fp| {
                        fp.author.starts_with(&q_lower)
                            || members.iter().any(|m| {
                                m.sign_key == fp.author
                                    && (m.device_name.eq_ignore_ascii_case(who.trim())
                                        || (!q_lower.is_empty() && m.sign_key.starts_with(&q_lower)))
                            })
                    })
                    .collect();
                if matching_fps.is_empty() {
                    bail!("no active fraud proofs matching '{who}'");
                }
                println!("Active fraud proof(s) for '{who}':");
                for fp in &matching_fps {
                    println!(
                        "  author={}  seq={}  frame_a={}  frame_b={}",
                        fp.author, fp.seq, fp.frame_a, fp.frame_b
                    );
                }
                drop(std::io::stdout().flush());

                let mnemonic = read_secret_line("Enter 24-word recovery mnemonic: ")?;
                println!("Type 'yes' to clear these fraud proof(s):");
                drop(std::io::stdout().flush());

                let confirm = read_prompt_line("Confirm: ")?;
                if !matches!(
                    confirm.trim().to_ascii_lowercase().as_str(),
                    "yes" | "confirm"
                ) {
                    bail!("fraud proof clearing aborted");
                }
                let resp = send_daemon_request(
                    &data_dir,
                    &DaemonRequest::RecoveryClearFraud {
                        vault,
                        who,
                        mnemonic,
                    },
                    true,
                )
                .await?;
                print_ok_or_err(resp)?;
            }
            RecoveryCmd::Pin {
                rotation_hash,
                vault,
            } => {
                let resp = send_daemon_request(
                    &data_dir,
                    &DaemonRequest::RecoveryPin {
                        vault,
                        rotation_hash,
                    },
                    true,
                )
                .await?;
                print_ok_or_err(resp)?;
            }
        },
        Commands::Remote { sub } => match sub {
            RemoteCmd::Add {
                name,
                url,
                pin_sha256,
                allow_insecure_loopback,
                allow_private,
            } => {
                let token = match std::env::var("NYX_REMOTE_TOKEN") {
                    Ok(t) if !t.is_empty() => Zeroizing::new(t),
                    _ => read_secret_line("Remote bearer token: ")?,
                };
                let resp = send_daemon_request(
                    &data_dir,
                    &DaemonRequest::RemoteAdd {
                        name,
                        url,
                        token,
                        allow_insecure_loopback,
                        allow_private,
                        tls_pin_sha256: pin_sha256,
                        s3: None,
                    },
                    true,
                )
                .await?;
                print_ok_or_err(resp)?;
            }
            RemoteCmd::AddS3 {
                name,
                endpoint,
                bucket,
                region,
                prefix,
                access_key_id,
                virtual_hosted,
                pin_sha256,
                allow_insecure_loopback,
                allow_private,
            } => {
                let access_key_id = match access_key_id {
                    Some(k) => k,
                    None => std::env::var("AWS_ACCESS_KEY_ID")
                        .ok()
                        .filter(|k| !k.is_empty())
                        .map_or_else(|| read_prompt_line("Access key ID: "), Ok)?,
                };
                let (secret, from_env) = match std::env::var("AWS_SECRET_ACCESS_KEY") {
                    Ok(t) if !t.is_empty() => (Zeroizing::new(t), true),
                    _ => (read_secret_line("Secret access key: ")?, false),
                };
                let session_token = if from_env {
                    std::env::var("AWS_SESSION_TOKEN").ok().filter(|t| !t.is_empty()).map(Zeroizing::new)
                } else {
                    None
                };
                if session_token.is_some() {
                    eprintln!("Using AWS_SESSION_TOKEN. Temporary credentials expire; add the remote again when they do.");
                }
                let resp = send_daemon_request(
                    &data_dir,
                    &DaemonRequest::RemoteAdd {
                        name,
                        url: endpoint,
                        token: secret,
                        allow_insecure_loopback,
                        allow_private,
                        tls_pin_sha256: pin_sha256,
                        s3: Some(nyx_cli::proto::S3RemoteSpec {
                            bucket,
                            region,
                            prefix,
                            virtual_hosted,
                            access_key_id,
                            session_token,
                        }),
                    },
                    true,
                )
                .await?;
                print_ok_or_err(resp)?;
            }
        },
        Commands::Sync { sub } => match sub {
            SyncCmd::Peer {
                addr,
                expect_fp,
                vault,
            } => {
                let resp = send_daemon_request(
                    &data_dir,
                    &DaemonRequest::SyncPeer {
                        vault,
                        addr,
                        expect_fp,
                    },
                    true,
                )
                .await?;
                handle_sync_report(resp)?;
            }
            SyncCmd::Remote { target, vault } => {
                let resp = send_daemon_request(
                    &data_dir,
                    &DaemonRequest::SyncRemote { vault, target },
                    true,
                )
                .await?;
                handle_sync_report(resp)?;
            }
            SyncCmd::Auto {
                action,
                interval,
                remotes,
                no_peers,
                json,
            } => match action.to_ascii_lowercase().as_str() {
                "on" => {
                    let resp = send_daemon_request(
                        &data_dir,
                        &DaemonRequest::SyncAutoConfig {
                            enabled: Some(true),
                            interval_secs: interval,
                            peers: if no_peers { Some(false) } else { Some(true) },
                            remotes: if remotes.is_empty() { None } else { Some(remotes) },
                        },
                        true,
                    )
                    .await?;
                    print_ok_or_err(resp)?;
                }
                "off" => {
                    let resp = send_daemon_request(
                        &data_dir,
                        &DaemonRequest::SyncAutoConfig {
                            enabled: Some(false),
                            interval_secs: interval,
                            peers: None,
                            remotes: None,
                        },
                        true,
                    )
                    .await?;
                    print_ok_or_err(resp)?;
                }
                "status" => {
                    let resp =
                        send_daemon_request(&data_dir, &DaemonRequest::SyncStatus, true).await?;
                    if json {
                        println!("{}", serde_json::to_string_pretty(&resp)?);
                    } else if let DaemonResponse::AutoSyncStatus {
                        enabled,
                        interval_secs,
                        per_target,
                    } = resp
                    {
                        println!(
                            "Auto-sync: {} (interval={}s)",
                            if enabled { "enabled" } else { "disabled" },
                            interval_secs
                        );
                        for t in per_target {
                            println!(
                                "  {:<28}  last_ok={:?}  next={:?}  err={}",
                                t.target,
                                t.last_ok_unix,
                                t.next_attempt_unix,
                                t.last_err.unwrap_or_else(|| "-".into())
                            );
                        }
                    } else {
                        print_ok_or_err(resp)?;
                    }
                }
                other => bail!("unknown `nyx sync auto` action '{other}'; expected on, off, or status"),
            },
        },
        Commands::Activity { limit, json } => {
            let resp =
                send_daemon_request(&data_dir, &DaemonRequest::Activity { limit }, true).await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&resp)?);
            } else if let DaemonResponse::Activity { rows, chain_gaps } = resp {
                if chain_gaps > 0 {
                    eprintln!("WARNING: detected {chain_gaps} activity log hash-chain gaps!");
                }
                for r in rows {
                    println!(
                        "{}  {:?}  pid={:?}  {}  [{}] {}",
                        r.timestamp_unix, r.kind, r.caller_pid, r.target, r.outcome, r.detail
                    );
                }
            } else {
                print_ok_or_err(resp)?;
            }
        }
        Commands::Approvals { json } => {
            let resp =
                send_daemon_request(&data_dir, &DaemonRequest::ApprovalList, true).await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&resp)?);
            } else if let DaemonResponse::Approvals { pending } = resp {
                if pending.is_empty() {
                    println!("No pending approval requests.");
                } else {
                    for p in pending {
                        println!("{}  ({}s ago)  {}", p.id, p.age_secs, p.summary);
                    }
                }
            } else {
                print_ok_or_err(resp)?;
            }
        }
        Commands::Approve { id } => {
            let target_id = match id {
                Some(explicit) => explicit,
                None => {
                    let resp =
                        send_daemon_request(&data_dir, &DaemonRequest::ApprovalList, true).await?;
                    let pending = match resp {
                        DaemonResponse::Approvals { pending } => pending,
                        other => {
                            print_ok_or_err(other)?;
                            return Ok(());
                        }
                    };
                    if pending.is_empty() {
                        println!("No pending approval requests.");
                        return Ok(());
                    }
                    for (idx, p) in pending.iter().enumerate() {
                        println!("[{}] {}  ({}s ago)  {}", idx + 1, p.id, p.age_secs, p.summary);
                    }
                    let pick = if pending.len() == 1 {
                        0
                    } else {
                        let s = read_prompt_line("Select request number: ")?;
                        let n: usize = s.trim().parse().context("invalid selection")?;
                        if n == 0 || n > pending.len() {
                            bail!("selection out of range");
                        }
                        n - 1
                    };
                    let confirm = read_prompt_line(&format!(
                        "Approve '{}' ({})? [y/N]: ",
                        pending[pick].summary, pending[pick].id
                    ))?;
                    if !matches!(confirm.trim().to_ascii_lowercase().as_str(), "y" | "yes") {
                        drop(
                            send_daemon_request(
                                &data_dir,
                                &DaemonRequest::ApprovalDecide {
                                    id: pending[pick].id.clone(),
                                    allow: false,
                                    passphrase: None,
                                },
                                false,
                            )
                            .await,
                        );
                        println!("Denied.");
                        return Ok(());
                    }
                    pending[pick].id.clone()
                }
            };
            // Always prompt directly (TTY or stdin; never from NYX_PASSPHRASE env) to prove human presence.
            let passphrase = read_secret_line("Vault passphrase to approve: ")?;
            let resp = send_daemon_request(
                &data_dir,
                &DaemonRequest::ApprovalDecide {
                    id: target_id,
                    allow: true,
                    passphrase: Some(passphrase),
                },
                true,
            )
            .await?;
            print_ok_or_err(resp)?;
        }
        Commands::Approval { sub } => {
            let on = |v: &str| v == "on";
            let req = match sub {
                ApprovalCmd::Status => DaemonRequest::ApprovalPolicy {
                    approve_mcp: None,
                    approve_tainted: None,
                    prompt: None,
                },
                ApprovalCmd::Prompt { mode } => DaemonRequest::ApprovalPolicy {
                    approve_mcp: None,
                    approve_tainted: None,
                    prompt: Some(on(&mode)),
                },
                ApprovalCmd::Policy { mcp, tainted } => DaemonRequest::ApprovalPolicy {
                    approve_mcp: mcp.as_deref().map(on),
                    approve_tainted: tainted.as_deref().map(on),
                    prompt: None,
                },
            };
            let resp = send_daemon_request(&data_dir, &req, true).await?;
            print_ok_or_err(resp)?;
        }
        Commands::NativeHost {
            allow,
            browser_args,
        } => {
            nyx_cli::native_host::run_native_host(data_dir, allow, browser_args).await?;
        }
        Commands::Browser { sub } => {
            use nyx_cli::native_host::{BrowserTarget, install_host, uninstall_host};
            let home = std::env::var_os("HOME")
                .map(PathBuf::from)
                .filter(|p| p.is_absolute())
                .context("HOME must be set to an absolute path")?;
            let xdg = std::env::var_os("XDG_CONFIG_HOME")
                .map(PathBuf::from)
                .filter(|p| p.is_absolute());
            match sub {
                BrowserCmd::Install {
                    target,
                    extension_ids,
                } => {
                    let t = BrowserTarget::parse(&target).context("unknown browser")?;
                    let exe = std::env::current_exe()?.canonicalize()?;
                    std::fs::create_dir_all(&data_dir)?;
                    let data_abs = data_dir.canonicalize()?;
                    let paths = install_host(t, &exe, &data_abs, &home, xdg.as_deref(), &extension_ids)?;
                    println!("native host wrapper: {}", paths.wrapper.display());
                    println!("browser manifest:    {}", paths.manifest.display());
                }
                BrowserCmd::Uninstall { target } => {
                    let t = BrowserTarget::parse(&target).context("unknown browser")?;
                    match uninstall_host(t, &home, xdg.as_deref())? {
                        Some(p) => println!("removed {}", p.display()),
                        None => println!("no native host manifest installed for {target}"),
                    }
                }
                BrowserCmd::NeverSave { sub } => {
                    let req = match sub {
                        NeverSaveCmd::List => DaemonRequest::NeverSaveList,
                        NeverSaveCmd::Add { site } => DaemonRequest::NeverSave {
                            origin: site_origin(&site)?,
                            never: true,
                        },
                        NeverSaveCmd::Remove { site } => DaemonRequest::NeverSave {
                            origin: site_origin(&site)?,
                            never: false,
                        },
                    };
                    match send_daemon_request(&data_dir, &req, true).await? {
                        DaemonResponse::NeverSaveList { origins } => {
                            if origins.is_empty() {
                                println!("no sites on the never-save list");
                            }
                            for o in origins {
                                println!("{o}");
                            }
                        }
                        other => print_ok_or_err(other)?,
                    }
                }
            }
        }
        Commands::Deny { id } => {
            let resp = send_daemon_request(
                &data_dir,
                &DaemonRequest::ApprovalDecide {
                    id,
                    allow: false,
                    passphrase: None,
                },
                true,
            )
            .await?;
            print_ok_or_err(resp)?;
        }
        Commands::Passkey { sub } => match sub {
            PasskeyCmd::List { vault, json } => {
                let resp = send_daemon_request(
                    &data_dir,
                    &DaemonRequest::PasskeyList { vault },
                    true,
                )
                .await?;
                if json {
                    println!("{}", serde_json::to_string_pretty(&resp)?);
                } else if let DaemonResponse::Items { items } = resp {
                    for it in items {
                        println!("{}  {:<32}  {}", it.short_id, it.title, it.kind);
                    }
                } else {
                    print_ok_or_err(resp)?;
                }
            }
            PasskeyCmd::Rm { query, vault } => {
                let resp = send_daemon_request(
                    &data_dir,
                    &DaemonRequest::PasskeyRemove { vault, query },
                    true,
                )
                .await?;
                print_ok_or_err(resp)?;
            }
        },
        Commands::Completions { shell } => {
            let sh = match shell.trim().to_ascii_lowercase().as_str() {
                "bash" => Shell::Bash,
                "zsh" => Shell::Zsh,
                "fish" => Shell::Fish,
                other => bail!("unsupported shell '{other}'; expected bash, zsh, or fish"),
            };
            let mut cmd = Cli::command();
            clap_complete::generate(sh, &mut cmd, "nyx", &mut std::io::stdout());
        }
        Commands::Mcp => {
            mcp::run_mcp_stdio(&data_dir).await?;
        }
    }

    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn run_sandboxed_command(
    data_dir: &Path,
    envs: Vec<String>,
    env_file: Option<PathBuf>,
    enable_broker: bool,
    enable_tls: bool,
    route_specs: Vec<String>,
    ssh_keys: Vec<String>,
    no_mask: bool,
    command: Vec<String>,
) -> Result<()> {
    nyx_broker::proc_guard::harden_current_process();
    // C5(b): Reparent double-forked/orphaned descendants back to `nyx run` instead of init!
    enable_child_subreaper();

    let mut env_pairs: BTreeMap<String, String> = BTreeMap::new();
    if let Some(path) = env_file {
        let raw = std::fs::read_to_string(path)?;
        for line in raw.lines() {
            let t = line.trim();
            if t.is_empty() || t.starts_with('#') {
                continue;
            }
            let t = t.strip_prefix("export ").unwrap_or(t);
            if let Some((k, v)) = t.split_once('=') {
                let v = v.trim().trim_matches('"').trim_matches('\'');
                env_pairs.insert(k.trim().to_string(), v.to_string());
            }
        }
    }
    for e in envs {
        let (k, v) = e.split_once('=').context("--env must be NAME=VALUE")?;
        env_pairs.insert(k.to_string(), v.to_string());
    }

    let mut refs_to_resolve: Vec<String> = Vec::new();
    for v in env_pairs.values() {
        if SecretRef::is_ref(v) {
            refs_to_resolve.push(v.clone());
        }
    }

    let parsed_routes = parse_route_specs(&route_specs)?;
    for pr in &parsed_routes {
        if SecretRef::is_ref(&pr.secret_ref) {
            refs_to_resolve.push(pr.secret_ref.clone());
        }
    }

    let mut resolved_map: BTreeMap<String, String> = BTreeMap::new();
    if !refs_to_resolve.is_empty() {
        refs_to_resolve.sort();
        refs_to_resolve.dedup();
        let resp = send_daemon_request(
            data_dir,
            &DaemonRequest::ResolveRefs {
                refs: refs_to_resolve,
                purpose: "run".into(),
            },
            true,
        )
        .await?;
        match resp {
            DaemonResponse::Resolved { secrets } => {
                for s in secrets {
                    resolved_map.insert(s.reference, s.value);
                }
            }
            DaemonResponse::Error { code, message } => bail!("{code}: {message}"),
            _ => bail!("unexpected daemon response"),
        }
    }

    // Resolve `--ssh-key` references via a separate `ResolveRefs { purpose: "ssh-agent" }` call
    // BEFORE `RunTaint` (never placed into `child_env` or `mask_secrets`).
    let mut ssh_resolved: Vec<(String, Zeroizing<String>)> = Vec::new();
    if !ssh_keys.is_empty() {
        let mut unique_ssh_refs = ssh_keys;
        unique_ssh_refs.sort();
        unique_ssh_refs.dedup();
        let resp = send_daemon_request(
            data_dir,
            &DaemonRequest::ResolveRefs {
                refs: unique_ssh_refs,
                purpose: "ssh-agent".into(),
            },
            true,
        )
        .await?;
        match resp {
            DaemonResponse::Resolved { mut secrets } => {
                for mut s in secrets.drain(..) {
                    let comment = format!("{}/{}", s.item_title, s.field);
                    let val = Zeroizing::new(std::mem::take(&mut s.value));
                    ssh_resolved.push((comment, val));
                }
            }
            DaemonResponse::Error { code, message } => bail!("{code}: {message}"),
            _ => bail!("unexpected daemon response"),
        }
    }

    // C5: Register process-tree taint strictly via SO_PEERCRED & FAIL CLOSED if registration fails!
    let (run_id, audit_token) =
        match send_daemon_request(data_dir, &DaemonRequest::RunTaint, true).await? {
            DaemonResponse::Tainted {
                run_id,
                audit_token,
            } => (run_id, audit_token),
            DaemonResponse::Error { code, message } => {
                bail!("failed to establish taint boundary ({code}): {message}")
            }
            _ => bail!("unexpected daemon response during taint registration"),
        };

    let mut child_env: BTreeMap<String, String> = BTreeMap::new();
    let mut mask_secrets: Vec<Zeroizing<String>> = Vec::new();

    for (k, v) in env_pairs {
        if let Some(real) = resolved_map.get(&v) {
            mask_secrets.push(Zeroizing::new(real.clone()));
            child_env.insert(k, real.clone());
        } else {
            child_env.insert(k, v);
        }
    }

    let ssh_audit_handles: Arc<Mutex<Vec<tokio::task::JoinHandle<()>>>> =
        Arc::new(Mutex::new(Vec::new()));
    let mut running_ssh_agent = None;
    let mut ssh_sock_dir: Option<PathBuf> = None;
    let mut ca_temp_path: Option<PathBuf> = None;
    let mut running_broker = None;

    let run_result: Result<i32> = async {
        if !ssh_resolved.is_empty() {
            let mut parsed_keys = Vec::with_capacity(ssh_resolved.len());
            for (comment, raw_key) in ssh_resolved.drain(..) {
                parsed_keys.push(BrokeredSshKey::parse_ed25519_private_key(
                    raw_key.as_str(),
                    comment,
                )?);
            }

            let base_runtime_dir = match std::env::var("XDG_RUNTIME_DIR") {
                Ok(dir) if !dir.trim().is_empty() => PathBuf::from(dir).join("nyx"),
                _ => PathBuf::from(format!("/tmp/nyx-{}", current_uid())),
            };
            nyx_store::ensure_private_dir(&base_runtime_dir)?;
            let sock_dir = base_runtime_dir.join(format!("run-{run_id}"));
            let sock_path = sock_dir.join("agent.sock");
            ssh_sock_dir = Some(sock_dir);

            let audit_dir = data_dir.to_path_buf();
            let audit_tok = audit_token.clone();
            let handles_ref = ssh_audit_handles.clone();
            let ssh_audit_cb: SshSignAudit =
                Arc::new(move |comment: &str, peer_pid: Option<u32>| {
                    let d = audit_dir.clone();
                    let tok = audit_tok.clone();
                    let key_comment = comment.to_string();
                    let pid_str = peer_pid
                        .map(|p| format!("pid={p}"))
                        .unwrap_or_else(|| "pid=?".into());
                    let jh = tokio::spawn(async move {
                        drop(
                            send_daemon_request(
                                &d,
                                &DaemonRequest::RecordBrokerAudit {
                                    audit_token: tok,
                                    route_alias: "ssh-agent".into(),
                                    method: "SIGN".into(),
                                    path: format!("{key_comment} ({pid_str})"),
                                    status: 200,
                                    latency_ms: 0,
                                    redacted_count: 0,
                                    outcome: "ok".into(),
                                },
                                false,
                            )
                            .await,
                        );
                    });
                    if let Ok(mut guard) = handles_ref.lock() {
                        guard.push(jh);
                    }
                });

            let agent = start_ssh_agent(
                &sock_path,
                parsed_keys,
                current_proc_id(),
                Some(ssh_audit_cb),
            )
            .await?;
            child_env.insert(
                "SSH_AUTH_SOCK".into(),
                agent.socket_path.to_string_lossy().into_owned(),
            );
            running_ssh_agent = Some(agent);
        }

        if enable_broker && !parsed_routes.is_empty() {
            let mut broker_routes = Vec::new();
            let mut route_env_exports = Vec::new();

            for pr in parsed_routes {
                let real_secret = resolved_map
                    .get(&pr.secret_ref)
                    .cloned()
                    .unwrap_or(pr.secret_ref);
                let placeholder = generate_placeholder();
                let auth = match pr.header_name {
                    Some(h) => RouteAuth::Header {
                        header_name: h,
                        placeholder: placeholder.clone(),
                        secret: real_secret,
                    },
                    None => RouteAuth::Bearer {
                        placeholder: placeholder.clone(),
                        secret: real_secret,
                    },
                };
                route_env_exports.push((
                    pr.alias.clone(),
                    pr.env_var,
                    pr.base_env_var,
                    placeholder,
                ));
                broker_routes.push(BrokerRoute {
                    alias: pr.alias,
                    upstream_base: pr.upstream,
                    auth,
                    policy: pr.policy,
                });
            }

            let audit_dir = data_dir.to_path_buf();
            let audit_tok = audit_token.clone();
            let audit_cb = Arc::new(move |ev: nyx_broker::http_broker::BrokerAuditEvent| {
                let d = audit_dir.clone();
                let tok = audit_tok.clone();
                tokio::spawn(async move {
                    drop(
                        send_daemon_request(
                            &d,
                            &DaemonRequest::RecordBrokerAudit {
                                audit_token: tok,
                                route_alias: ev.route_alias,
                                method: ev.method,
                                path: ev.path,
                                status: ev.status,
                                latency_ms: ev.latency_ms,
                                redacted_count: ev.redacted_count,
                                outcome: ev.outcome,
                            },
                            false,
                        )
                        .await,
                    );
                });
            });

            let rb =
                start_broker(broker_routes, enable_tls, current_proc_id(), Some(audit_cb)).await?;
            let base_url = rb.base_url();
            child_env.insert("NYX_BROKER_URL".into(), base_url.clone());

            if let Some(ref pem) = rb.ca_pem {
                // C5: Independent random filename (NEVER contains run_id!)
                // Medium: Append ephemeral CA onto system trust bundle so non-broker HTTPS still works!
                let mut rand_name = [0u8; 16];
                OsRng.fill_bytes(&mut rand_name);
                let ca_path =
                    std::env::temp_dir().join(format!("nyx-ca-{}.pem", hex::encode(rand_name)));
                let mut combined = String::new();
                for sys_bundle in [
                    "/etc/ssl/certs/ca-certificates.crt",
                    "/etc/pki/tls/certs/ca-bundle.crt",
                    "/etc/ssl/cert.pem",
                ] {
                    if let Ok(existing) = std::fs::read_to_string(sys_bundle) {
                        combined.push_str(&existing);
                        combined.push('\n');
                        break;
                    }
                }
                combined.push_str(pem);
                std::fs::write(&ca_path, combined)?;
                nyx_store::restrict_file_mode(&ca_path)?;
                let ca_str = ca_path.to_string_lossy().into_owned();
                child_env.insert("SSL_CERT_FILE".into(), ca_str.clone());
                child_env.insert("NODE_EXTRA_CA_CERTS".into(), ca_str.clone());
                child_env.insert("REQUESTS_CA_BUNDLE".into(), ca_str);
                ca_temp_path = Some(ca_path);
            }

            for (alias, env_var, base_env_var, placeholder) in route_env_exports {
                if let Some(ev) = env_var {
                    child_env.insert(ev, placeholder);
                }
                if let Some(bev) = base_env_var {
                    child_env.insert(bev, format!("{base_url}/{alias}"));
                }
            }
            running_broker = Some(rb);
        }

        let mut cmd = Command::new(&command[0]);
        cmd.args(&command[1..]);
        for (k, v) in &child_env {
            cmd.env(k, v);
        }

        let code = if no_mask || mask_secrets.is_empty() {
            let mut child = cmd.spawn().context("spawn command")?;
            wait_child_or_signal(&mut child).await
        } else {
            cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
            let mut child = cmd.spawn().context("spawn command")?;
            let out = child.stdout.take().unwrap();
            let err = child.stderr.take().unwrap();
            let patterns = Arc::new(build_secret_patterns(&mask_secrets));
            let p1 = patterns.clone();
            let p2 = patterns;

            // Streaming redaction with holdback window (no unbounded read_to_end OOM!)
            let t_out = tokio::spawn(async move {
                drop(stream_redact(out, tokio::io::stdout(), &p1).await);
            });
            let t_err = tokio::spawn(async move {
                drop(stream_redact(err, tokio::io::stderr(), &p2).await);
            });
            let code = wait_child_or_signal(&mut child).await;
            drop(
                tokio::time::timeout(std::time::Duration::from_secs(2), async {
                    drop(tokio::join!(t_out, t_err));
                })
                .await,
            );
            code
        };
        Ok(code)
    }
    .await;

    // C5(b): Terminate & reap subreaped descendants, shut down SSH agent + broker, remove
    // ephemeral socket/CA paths, flush pending SSH audit tasks, AND ALWAYS call `RunUntaint`
    // even if `Command::spawn()` failed or `terminate_all_descendants` reports survivors!
    if let Some(me) = current_proc_id() {
        let _ = terminate_all_descendants(me);
    }
    if let Some(agent) = running_ssh_agent {
        agent.shutdown();
    }
    if let Some(dir) = ssh_sock_dir {
        drop(std::fs::remove_dir_all(&dir));
    }
    if let Some(rb) = running_broker {
        rb.shutdown();
    }
    if let Some(p) = ca_temp_path {
        drop(std::fs::remove_file(p));
    }
    let pending_audits = ssh_audit_handles
        .lock()
        .map(|mut g| std::mem::take(&mut *g))
        .unwrap_or_default();
    for jh in pending_audits {
        drop(tokio::time::timeout(std::time::Duration::from_secs(2), jh).await);
    }
    drop(send_daemon_request(data_dir, &DaemonRequest::RunUntaint { run_id }, false).await);

    let exit_code = run_result?;
    if exit_code != 0 {
        std::process::exit(exit_code);
    }
    Ok(())
}

fn current_uid() -> u32 {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if let Ok(meta) = std::fs::metadata("/proc/self") {
            return meta.uid();
        }
    }
    0
}

fn handle_sync_report(resp: DaemonResponse) -> Result<()> {
    match resp {
        DaemonResponse::SyncReport {
            pushed_members,
            pulled_members,
            pushed_data,
            pulled_data,
            quarantined_objects,
            missing_peer_refs,
            parking_reason,
        } => {
            println!(
                "Sync complete: members (+{pushed_members} / -{pulled_members}), data (+{pushed_data} / -{pulled_data}), quarantined={quarantined_objects}"
            );
            if quarantined_objects > 0 {
                eprintln!(
                    "WARNING: {quarantined_objects} invalid/quarantined remote object(s) ignored"
                );
            }
            for group in &missing_peer_refs {
                eprintln!(
                    "WARNING: missing referenced frame(s) from device '{}' ({}): {}",
                    group.device_name,
                    group.peer_id,
                    group.frame_hashes.join(", ")
                );
            }
            if let Some(ref reason) = parking_reason {
                eprintln!("WARNING: vault writes are parked: {reason}");
                std::process::exit(4);
            }
            if quarantined_objects > 0 || !missing_peer_refs.is_empty() {
                std::process::exit(3);
            }
            Ok(())
        }
        other => print_ok_or_err(other),
    }
}

/// Stream `reader` -> `writer` incrementally while holding back at most `max_pattern_len` trailing
/// bytes so secrets split across chunk boundaries are redacted without buffering entire output.
async fn stream_redact<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    mut reader: R,
    mut writer: W,
    patterns: &[Vec<u8>],
) -> Result<()> {
    let holdback = patterns.iter().map(Vec::len).max().unwrap_or(0);
    let mut pending: Vec<u8> = Vec::new();
    let mut chunk = [0u8; 8192];

    loop {
        let n = reader.read(&mut chunk).await?;
        if n == 0 {
            if !pending.is_empty() {
                let (clean, _) = redact_with_patterns(&pending, patterns, false);
                writer.write_all(&clean).await?;
                writer.flush().await?;
            }
            break;
        }
        pending.extend_from_slice(&chunk[..n]);
        if pending.len() > holdback {
            let (clean, _) = redact_with_patterns(&pending, patterns, false);
            if clean.len() > holdback {
                let emit_len = clean.len() - holdback;
                writer.write_all(&clean[..emit_len]).await?;
                writer.flush().await?;
                pending = clean[emit_len..].to_vec();
            } else {
                pending = clean;
            }
        }
    }
    Ok(())
}

struct ParsedRouteSpec {
    alias: String,
    upstream: String,
    secret_ref: String,
    header_name: Option<String>,
    env_var: Option<String>,
    base_env_var: Option<String>,
    policy: RoutePolicy,
}

fn parse_route_specs(specs: &[String]) -> Result<Vec<ParsedRouteSpec>> {
    let mut out = Vec::new();
    for raw in specs {
        let mut parts = raw.split(',');
        let first = parts.next().context("empty --route")?;
        let (alias, upstream) = first
            .split_once('=')
            .context("route must start with ALIAS=UPSTREAM_URL")?;
        let mut secret_ref = String::new();
        let mut header_name = None;
        let mut env_var = None;
        let mut base_env_var = None;
        let mut policy = RoutePolicy::default();
        let mut custom_methods = Vec::new();

        for kv in parts {
            let (k, v) = kv.split_once('=').context("route option must be KEY=VALUE")?;
            match k {
                "bearer" => secret_ref = v.to_string(),
                "header" => {
                    let (hn, sr) = v
                        .split_once(':')
                        .context("header option must be header=HEADER_NAME:nyx://...")?;
                    header_name = Some(hn.to_string());
                    secret_ref = sr.to_string();
                }
                "env" => env_var = Some(v.to_string()),
                "base-env" => base_env_var = Some(v.to_string()),
                "method" => custom_methods.push(v.to_ascii_uppercase()),
                "prefix" => policy.allowed_prefixes.push(v.to_string()),
                "glob" => policy.allowed_globs.push(v.to_string()),
                "graphql-ro" => policy.graphql_read_only = v == "true" || v == "1",
                "graphql-op" => policy.graphql_operations.push(v.to_string()),
                "graphql-hash" => policy.graphql_hashes.push(v.to_string()),
                "jsonrpc" => policy.jsonrpc_methods.push(v.to_string()),
                "max-requests" => policy.max_requests = Some(v.parse()?),
                other => bail!("unknown route key: {other}"),
            }
        }
        if !custom_methods.is_empty() {
            policy.allowed_methods = custom_methods;
        }
        out.push(ParsedRouteSpec {
            alias: alias.to_string(),
            upstream: upstream.to_string(),
            secret_ref,
            header_name,
            env_var,
            base_env_var,
            policy,
        });
    }
    Ok(out)
}

fn extract_template_refs(tpl: &str) -> Vec<String> {
    let mut refs = Vec::new();
    let mut rest = tpl;
    while let Some(start) = rest.find("{{") {
        rest = &rest[start + 2..];
        let Some(end) = rest.find("}}") else { break };
        let inner = rest[..end].trim();
        if SecretRef::is_ref(inner) {
            refs.push(inner.to_string());
        }
        rest = &rest[end + 2..];
    }
    refs.sort();
    refs.dedup();
    refs
}

fn replace_template_ref(tpl: &str, target_ref: &str, value: &str) -> String {
    let mut out = String::with_capacity(tpl.len());
    let mut rest = tpl;
    while let Some(start) = rest.find("{{") {
        out.push_str(&rest[..start]);
        let after_open = &rest[start + 2..];
        let Some(end) = after_open.find("}}") else {
            out.push_str("{{");
            rest = after_open;
            break;
        };
        let inner = after_open[..end].trim();
        if inner == target_ref {
            out.push_str(value);
        } else {
            out.push_str("{{");
            out.push_str(&after_open[..end]);
            out.push_str("}}");
        }
        rest = &after_open[end + 2..];
    }
    out.push_str(rest);
    out
}

fn print_ok_or_err(resp: DaemonResponse) -> Result<()> {
    match resp {
        DaemonResponse::Ok { message } => {
            if let Some(m) = message {
                println!("{m}");
            }
            Ok(())
        }
        DaemonResponse::Error { code, message } => {
            eprintln!("Error: {code}: {message}");
            std::process::exit(exit_code_for_daemon_error(&code));
        }
        other => {
            println!("{}", serde_json::to_string_pretty(&other)?);
            Ok(())
        }
    }
}

fn exit_code_for_daemon_error(code: &str) -> i32 {
    match code {
        "parked" => 4,
        "locked" => 5,
        "approval-denied" => 6,
        "not-found" => 7,
        "remote-error" | "remote-invalid" | "sync-error" | "net" | "pair-failed" => 8,
        _ => 1,
    }
}

/// Write sensitive file atomically via a `0600` temp file + `sync_all` + `rename` + dir `fsync`
/// (eliminates world-readable TOCTOU window and symlink-follow issues).
fn write_private_file_atomic(dest: &Path, data: &[u8]) -> Result<()> {
    use std::io::Write;
    let parent = dest.parent().unwrap_or_else(|| Path::new("."));
    let mut nonce = [0u8; 8];
    OsRng.fill_bytes(&mut nonce);
    let tmp = parent.join(format!(".nyx-tmp-{}.tmp", hex::encode(nonce)));
    let mut opts = std::fs::OpenOptions::new();
    opts.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(&tmp)?;
    f.write_all(data)?;
    f.sync_all()?;
    drop(f);
    std::fs::rename(&tmp, dest)?;
    drop(nyx_store::fsync_dir(parent));
    Ok(())
}

/// Wait for `child` while catching `SIGINT`/`SIGTERM` so `nyx run` ALWAYS runs
/// `terminate_all_descendants` + `RunUntaint` cleanly instead of dying mid-flight (C5(b)).
async fn wait_child_or_signal(child: &mut tokio::process::Child) -> i32 {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut sigterm = signal(SignalKind::terminate()).ok();
        let mut sigint = signal(SignalKind::interrupt()).ok();
        tokio::select! {
            res = child.wait() => res.ok().and_then(|s| s.code()).unwrap_or(1),
            _ = async {
                if let Some(ref mut s) = sigterm {
                    s.recv().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {
                drop(child.kill().await);
                drop(child.wait().await);
                143
            }
            _ = async {
                if let Some(ref mut s) = sigint {
                    s.recv().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {
                drop(child.kill().await);
                drop(child.wait().await);
                130
            }
        }
    }
    #[cfg(not(unix))]
    {
        child.wait().await.ok().and_then(|s| s.code()).unwrap_or(1)
    }
}
