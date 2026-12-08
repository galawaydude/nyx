#![forbid(unsafe_code)]

mod app;
mod client;
mod style;
mod tray;
mod view;

use app::App;
use std::io::Write;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;

fn instance_socket(data_dir: &std::path::Path) -> PathBuf {
    let base = std::env::var("XDG_RUNTIME_DIR").map(PathBuf::from).unwrap_or_else(|_| data_dir.to_path_buf());
    let tag: u32 = data_dir.to_string_lossy().bytes().fold(2166136261u32, |h, b| (h ^ u32::from(b)).wrapping_mul(16777619));
    base.join(format!("nyx-desktop-{tag:08x}.sock"))
}

fn claim_instance(data_dir: &std::path::Path) -> Option<UnixListener> {
    let sock = instance_socket(data_dir);
    if let Ok(mut s) = UnixStream::connect(&sock) {
        drop(s.write_all(b"show\n"));
        return None;
    }
    drop(std::fs::remove_file(&sock));
    match UnixListener::bind(&sock) {
        Ok(l) => Some(l),
        Err(_) => Some(UnixListener::bind(std::env::temp_dir().join(format!("nyx-desktop-{}.sock", std::process::id()))).ok()?),
    }
}

fn main() -> iced::Result {
    let mut start_hidden = false;
    let mut data_dir: Option<PathBuf> = None;
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        match a.as_str() {
            "--hidden" => start_hidden = true,
            "--data-dir" => data_dir = args.next().map(PathBuf::from),
            "--version" => {
                println!("nyx-desktop {}", env!("CARGO_PKG_VERSION"));
                return Ok(());
            }
            _ => {}
        }
    }
    let data_dir = data_dir.unwrap_or_else(nyx_cli::setup::default_data_dir);
    let Some(listener) = claim_instance(&data_dir) else {
        return Ok(());
    };
    drop(app::SHOW_LISTENER.set(std::sync::Mutex::new(Some(listener))));

    iced::daemon(move || App::boot(data_dir.clone(), start_hidden), App::update, App::view)
        .title(App::title)
        .theme(|_: &App, _| style::theme())
        .subscription(App::subscription)
        .antialiasing(true)
        .run()
}
