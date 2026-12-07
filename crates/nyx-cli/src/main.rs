#![forbid(unsafe_code)]

//! `nyx` — Post-quantum local-first vault & zero-trust secret broker CLI.

mod daemon;
mod mcp;
mod proto;

use crate::proto::{DaemonRequest, DaemonResponse};
use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use nyx_broker::http_broker::{BrokerRoute, RouteAuth, generate_placeholder, start_broker};
use nyx_broker::policy::{RoutePolicy, build_secret_patterns, redact_with_patterns};
use nyx_broker::proc_guard::{current_proc_id, enable_child_subreaper, terminate_all_descendants};
use nyx_core::fold::SecretRef;
use nyx_core::frame::SignedFrame;
use nyx_core::health::generate_password;
use nyx_crypto::kdf::Argon2Config;
use nyx_crypto::keys::RecoveryRoot;
use nyx_crypto::shamir::{RecoveryShare, combine_shares, split_secret};
use nyx_send::{
    ReverseRequestToken, ReverseSubmission, SendBundle, SendEntry, SendStore, SendTicket,
    create_reverse_request, fulfill_reverse_request, open_bundle, open_reverse_submission,
};
use nyx_store::device::DeviceStore;
use nyx_store::vault_store::VaultStore;
use rand_core::{OsRng, RngCore};
use std::collections::BTreeMap;
use std::io::{IsTerminal, Read};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;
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
    Daemon,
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
        #[arg(long)]
        json: bool,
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
        #[arg(long)]
        passphrase: Option<String>,
    },
    Request {
        #[command(subcommand)]
        sub: RequestCmd,
    },
    Recovery {
        #[command(subcommand)]
        sub: RecoveryCmd,
    },
    Sync {
        remote_dir: PathBuf,
        #[arg(long)]
        vault: Option<String>,
    },
    Activity {
        #[arg(long, default_value_t = 25)]
        limit: usize,
        #[arg(long)]
        json: bool,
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
        #[arg(long)]
        passphrase: Option<String>,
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
}

fn default_data_dir() -> PathBuf {
    if let Ok(dir) = std::env::var("NYX_DATA_DIR") {
        if !dir.is_empty() {
            return PathBuf::from(dir);
        }
    }
    if let Ok(xdg) = std::env::var("XDG_DATA_HOME") {
        if !xdg.is_empty() {
            return PathBuf::from(xdg).join("nyx");
        }
    }
    let home = std::env::var("HOME").unwrap_or_else(|_| ".".into());
    PathBuf::from(home).join(".local/share/nyx")
}

fn read_passphrase(from_stdin: bool, prompt: &str) -> Result<Zeroizing<String>> {
    if let Ok(env_pw) = std::env::var("NYX_PASSPHRASE") {
        if !env_pw.is_empty() {
            return Ok(Zeroizing::new(env_pw));
        }
    }
    if from_stdin || !std::io::stdin().is_terminal() {
        let mut s = String::new();
        std::io::stdin().read_to_string(&mut s)?;
        let trimmed = s.trim_end_matches(&['\r', '\n'][..]).to_string();
        if trimmed.is_empty() {
            bail!("empty passphrase on stdin");
        }
        return Ok(Zeroizing::new(trimmed));
    }
    let pw = rpassword::prompt_password(prompt)?;
    Ok(Zeroizing::new(pw))
}

pub async fn send_daemon_request(
    data_dir: &Path,
    req: &DaemonRequest,
    auto_start: bool,
) -> Result<DaemonResponse> {
    let sock = daemon::socket_path(data_dir);
    let stream = match UnixStream::connect(&sock).await {
        Ok(s) => s,
        Err(_) if auto_start => {
            spawn_background_daemon(data_dir)?;
            let mut connected = None;
            for _ in 0..50 {
                tokio::time::sleep(std::time::Duration::from_millis(40)).await;
                if let Ok(s) = UnixStream::connect(&sock).await {
                    connected = Some(s);
                    break;
                }
            }
            connected.context("failed to connect to auto-started nyx daemon")?
        }
        Err(e) => return Err(e).context("nyx daemon not running"),
    };

    let (read_half, mut write_half) = stream.into_split();
    let mut payload = serde_json::to_string(req)?;
    payload.push('\n');
    write_half.write_all(payload.as_bytes()).await?;
    write_half.flush().await?;

    let mut reader = BufReader::new(read_half);
    let mut line = String::new();
    reader.read_line(&mut line).await?;
    let resp: DaemonResponse =
        serde_json::from_str(line.trim()).context("invalid daemon response")?;
    Ok(resp)
}

fn spawn_background_daemon(data_dir: &Path) -> Result<()> {
    let exe = std::env::current_exe()?;
    std::process::Command::new(exe)
        .arg("--data-dir")
        .arg(data_dir)
        .arg("daemon")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .context("spawn background nyx daemon")?;
    Ok(())
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    let data_dir = cli.data_dir.unwrap_or_else(default_data_dir);

    match cli.cmd {
        Commands::Daemon => {
            daemon::run_daemon(data_dir).await?;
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
                &DaemonRequest::Unlock {
                    passphrase: pw.to_string(),
                },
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
        Commands::Health { vault, json } => {
            let resp =
                send_daemon_request(&data_dir, &DaemonRequest::Health { vault }, true).await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&resp)?);
            } else if let DaemonResponse::Health { report } = resp {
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
            no_mask,
            command,
        } => {
            run_sandboxed_command(
                &data_dir, envs, env_file, broker, tls, routes, no_mask, command,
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
                } => {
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
                    let bundle = SendBundle {
                        title,
                        note,
                        entries,
                    };
                    let (share, ticket) = store.create_share(
                        &bundle,
                        daemon::now_unix(),
                        ttl,
                        opens,
                        passphrase.as_deref().map(str::as_bytes),
                        Argon2Config::default(),
                    )?;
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
        Commands::Receive { ticket, passphrase } => {
            let store = SendStore::open(data_dir.join("send"))?;
            let t = SendTicket::decode(&ticket)?;
            let sealed = store.pickup(&t.share_id, &t.access_secret, daemon::now_unix())?;
            let bundle = open_bundle(
                &sealed,
                &t.content_key,
                passphrase.as_deref().map(str::as_bytes),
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
                        let _ = std::fs::remove_file(&seed_path);
                        bail!("reverse secret request has expired");
                    }
                    let seed = Zeroizing::new(<[u8; 32]>::try_from(&raw[8..40]).unwrap());
                    let bundle = open_reverse_submission(&sub, &seed)?;
                    // Delete ephemeral request key immediately on open (propagate errors)!
                    std::fs::remove_file(&seed_path)?;
                    let _ = nyx_store::fsync_dir(&req_dir);
                    for entry in &bundle.entries {
                        if let SendEntry::Text { name, value } = entry {
                            println!("{name}\t{value}");
                        }
                    }
                }
            }
        }
        Commands::Recovery { sub } => match sub {
            RecoveryCmd::Split {
                threshold,
                shares,
                mnemonic,
            } => {
                let phrase = match mnemonic {
                    Some(m) => Zeroizing::new(m),
                    None => read_passphrase(false, "Enter 24-word recovery mnemonic: ")?,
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
        },
        Commands::Sync { remote_dir, vault } => {
            let resp = send_daemon_request(
                &data_dir,
                &DaemonRequest::SyncRemoteDir {
                    vault,
                    remote_dir: remote_dir.to_string_lossy().into_owned(),
                },
                true,
            )
            .await?;
            match resp {
                DaemonResponse::SyncReport {
                    pushed_members,
                    pulled_members,
                    pushed_data,
                    pulled_data,
                    quarantined_objects,
                } => {
                    println!(
                        "Sync complete: members (+{pushed_members} / -{pulled_members}), data (+{pushed_data} / -{pulled_data}), quarantined={quarantined_objects}"
                    );
                }
                other => print_ok_or_err(other)?,
            }
        }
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

    let mut ca_temp_path: Option<PathBuf> = None;
    let running_broker = if enable_broker && !parsed_routes.is_empty() {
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
            route_env_exports.push((pr.alias.clone(), pr.env_var, pr.base_env_var, placeholder));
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
                let _ = send_daemon_request(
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
                .await;
            });
        });

        let rb = start_broker(broker_routes, enable_tls, current_proc_id(), Some(audit_cb)).await?;
        let base_url = rb.base_url();
        child_env.insert("NYX_BROKER_URL".into(), base_url.clone());

        if let Some(ref pem) = rb.ca_pem {
            // C5: Independent random filename (NEVER contains run_id!)
            // Medium: Append ephemeral CA onto system trust bundle so non-broker HTTPS still works!
            let mut rand_name = [0u8; 16];
            OsRng.fill_bytes(&mut rand_name);
            let ca_path = std::env::temp_dir().join(format!("nyx-ca-{}.pem", hex::encode(rand_name)));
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
        Some(rb)
    } else {
        None
    };

    let mut cmd = Command::new(&command[0]);
    cmd.args(&command[1..]);
    for (k, v) in &child_env {
        cmd.env(k, v);
    }

    let exit_code = if no_mask || mask_secrets.is_empty() {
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
            let _ = stream_redact(out, tokio::io::stdout(), &p1).await;
        });
        let t_err = tokio::spawn(async move {
            let _ = stream_redact(err, tokio::io::stderr(), &p2).await;
        });
        let code = wait_child_or_signal(&mut child).await;
        let _ = tokio::time::timeout(std::time::Duration::from_secs(2), async {
            let _ = tokio::join!(t_out, t_err);
        })
        .await;
        code
    };

    // C5(b): Terminate & reap subreaped descendants, AND ALWAYS call `RunUntaint` before exiting
    // so the daemon snapshots and records any stubborn survivors BEFORE our root process exits!
    if let Some(me) = current_proc_id() {
        let _ = terminate_all_descendants(me);
    }
    if let Some(rb) = running_broker {
        rb.shutdown();
    }
    if let Some(p) = ca_temp_path {
        let _ = std::fs::remove_file(p);
    }
    let _ = send_daemon_request(data_dir, &DaemonRequest::RunUntaint { run_id }, false).await;

    if exit_code != 0 {
        std::process::exit(exit_code);
    }
    Ok(())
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
        DaemonResponse::Error { code, message } => bail!("{code}: {message}"),
        other => {
            println!("{}", serde_json::to_string_pretty(&other)?);
            Ok(())
        }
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
    let _ = nyx_store::fsync_dir(parent);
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
                let _ = child.kill().await;
                let _ = child.wait().await;
                143
            }
            _ = async {
                if let Some(ref mut s) = sigint {
                    s.recv().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {
                let _ = child.kill().await;
                let _ = child.wait().await;
                130
            }
        }
    }
    #[cfg(not(unix))]
    {
        child.wait().await.ok().and_then(|s| s.code()).unwrap_or(1)
    }
}
