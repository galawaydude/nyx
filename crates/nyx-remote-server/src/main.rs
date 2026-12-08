#![forbid(unsafe_code)]

use anyhow::{Result, bail};
use clap::Parser;
use nyx_remote_server::{
    RemoteServerConfig, TlsSource, load_token_hashes, start_remote_server,
};
use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::path::PathBuf;

#[derive(Parser)]
#[command(
    name = "nyx-remote-server",
    about = "Minimal hardened blind HTTP/TLS object store server for Nyx"
)]
struct Args {
    #[arg(long)]
    listen: SocketAddr,
    #[arg(long)]
    data_dir: PathBuf,
    #[arg(long)]
    token_file: PathBuf,
    #[arg(long)]
    tls_cert: Option<PathBuf>,
    #[arg(long)]
    tls_key: Option<PathBuf>,
    #[arg(long)]
    self_signed: bool,
    #[arg(long)]
    max_bytes: Option<u64>,
    #[arg(long = "allow-prefix")]
    allow_prefixes: Vec<String>,
}

#[tokio::main]
async fn main() -> Result<()> {
    let args = Args::parse();
    let tls = match (args.self_signed, args.tls_cert, args.tls_key) {
        (true, None, None) => TlsSource::SelfSigned,
        (false, Some(cert_path), Some(key_path)) => TlsSource::PemFiles {
            cert_path,
            key_path,
        },
        _ => bail!("specify either --self-signed OR both --tls-cert and --tls-key"),
    };

    let token_hashes = load_token_hashes(&args.token_file)?;
    let allow_prefixes: BTreeSet<String> = args
        .allow_prefixes
        .into_iter()
        .map(|s| s.trim().to_ascii_lowercase())
        .collect();

    let handle = start_remote_server(RemoteServerConfig {
        listen: args.listen,
        data_dir: args.data_dir,
        token_hashes,
        tls,
        max_bytes: args.max_bytes,
        allow_prefixes,
    })
    .await?;

    println!("listening: {}", handle.local_addr);
    println!("spki-sha256: {}", hex::encode(handle.spki_sha256));

    tokio::signal::ctrl_c().await?;
    handle.shutdown();
    handle.join().await;
    Ok(())
}
