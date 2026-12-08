#![forbid(unsafe_code)]

//! Subprocess-based clipboard backend (`wl-copy`/`wl-paste`, `xclip`, `xsel`, `pbcopy`/`pbpaste`)
//! with BLAKE3 hash-checked auto-clear. Never places secret values in argv.

use anyhow::{Result, bail};
use nyx_crypto::mem::ct_eq;
use serde::{Deserialize, Serialize};
use std::io::Write;
use std::process::{Command, Stdio};
use zeroize::Zeroizing;

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ClipEnv {
    pub wayland_display: Option<String>,
    pub display: Option<String>,
    pub xdg_runtime_dir: Option<String>,
    /// Optional test-only override pointing to a mock clipboard script implementing
    /// `write` (stdin), `read` (stdout), and `clear`.
    #[serde(default)]
    pub test_tool: Option<String>,
}

impl ClipEnv {
    pub fn from_current_env() -> Self {
        Self {
            wayland_display: std::env::var("WAYLAND_DISPLAY").ok().filter(|s| !s.is_empty()),
            display: std::env::var("DISPLAY").ok().filter(|s| !s.is_empty()),
            xdg_runtime_dir: std::env::var("XDG_RUNTIME_DIR").ok().filter(|s| !s.is_empty()),
            test_tool: std::env::var("NYX_CLIPBOARD_TEST_TOOL")
                .ok()
                .filter(|s| !s.is_empty()),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Backend {
    TestTool(String),
    Wayland,
    Xclip,
    Xsel,
    MacOs,
}

fn command_exists(bin: &str) -> bool {
    let Some(path_var) = std::env::var_os("PATH") else {
        return false;
    };
    std::env::split_paths(&path_var).any(|dir| {
        let p = dir.join(bin);
        p.is_file()
    })
}

fn detect_backend(env: &ClipEnv) -> Result<Backend> {
    if let Some(ref tool) = env.test_tool {
        return Ok(Backend::TestTool(tool.clone()));
    }
    if env.wayland_display.is_some() && command_exists("wl-copy") && command_exists("wl-paste") {
        return Ok(Backend::Wayland);
    }
    if env.display.is_some() {
        if command_exists("xclip") {
            return Ok(Backend::Xclip);
        }
        if command_exists("xsel") {
            return Ok(Backend::Xsel);
        }
    }
    #[cfg(target_os = "macos")]
    if command_exists("pbcopy") && command_exists("pbpaste") {
        return Ok(Backend::MacOs);
    }
    // Fallback probe even if DISPLAY/WAYLAND_DISPLAY wasn't exported on macOS or headless check
    if command_exists("wl-copy") && command_exists("wl-paste") && env.wayland_display.is_some() {
        return Ok(Backend::Wayland);
    }
    if command_exists("pbcopy") && command_exists("pbpaste") {
        return Ok(Backend::MacOs);
    }
    bail!(
        "no supported clipboard tool found; install wl-clipboard (Wayland: wl-copy/wl-paste), xclip or xsel (X11), or use pbcopy/pbpaste on macOS"
    )
}

fn apply_clip_env(cmd: &mut Command, env: &ClipEnv) {
    if let Some(ref v) = env.wayland_display {
        cmd.env("WAYLAND_DISPLAY", v);
    }
    if let Some(ref v) = env.display {
        cmd.env("DISPLAY", v);
    }
    if let Some(ref v) = env.xdg_runtime_dir {
        cmd.env("XDG_RUNTIME_DIR", v);
    }
}

fn run_write(program: &str, args: &[&str], env: &ClipEnv, data: &[u8]) -> Result<()> {
    let mut cmd = Command::new(program);
    cmd.args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    apply_clip_env(&mut cmd, env);
    let mut child = cmd.spawn()?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(data)?;
        stdin.flush()?;
    }
    let status = child.wait()?;
    if !status.success() {
        bail!("clipboard command '{program}' exited with status {status}");
    }
    Ok(())
}

fn run_read(program: &str, args: &[&str], env: &ClipEnv) -> Result<Zeroizing<Vec<u8>>> {
    let mut cmd = Command::new(program);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    apply_clip_env(&mut cmd, env);
    let out = cmd.output()?;
    if !out.status.success() {
        return Ok(Zeroizing::new(Vec::new()));
    }
    Ok(Zeroizing::new(out.stdout))
}

/// Write `secret` strictly via stdin to the active platform clipboard tool.
pub fn write_clipboard(secret: &[u8], env: &ClipEnv) -> Result<[u8; 32]> {
    let backend = detect_backend(env)?;
    match backend {
        Backend::TestTool(ref t) => run_write(t, &["write"], env, secret)?,
        Backend::Wayland => run_write("wl-copy", &[], env, secret)?,
        Backend::Xclip => run_write("xclip", &["-selection", "clipboard"], env, secret)?,
        Backend::Xsel => run_write("xsel", &["-bi"], env, secret)?,
        Backend::MacOs => run_write("pbcopy", &[], env, secret)?,
    }
    Ok(*blake3::hash(secret).as_bytes())
}

/// Read current clipboard contents into a `Zeroizing` buffer.
pub fn read_clipboard(env: &ClipEnv) -> Result<Zeroizing<Vec<u8>>> {
    let backend = detect_backend(env)?;
    match backend {
        Backend::TestTool(ref t) => run_read(t, &["read"], env),
        Backend::Wayland => run_read("wl-paste", &["-n"], env),
        Backend::Xclip => run_read("xclip", &["-o", "-selection", "clipboard"], env),
        Backend::Xsel => run_read("xsel", &["-bo"], env),
        Backend::MacOs => run_read("pbpaste", &[], env),
    }
}

/// Clear the clipboard unconditionally.
pub fn clear_clipboard(env: &ClipEnv) -> Result<()> {
    let backend = detect_backend(env)?;
    match backend {
        Backend::TestTool(ref t) => run_write(t, &["clear"], env, &[]),
        Backend::Wayland => run_write("wl-copy", &["--clear"], env, &[]),
        Backend::Xclip => run_write("xclip", &["-selection", "clipboard"], env, &[]),
        Backend::Xsel => run_write("xsel", &["-bi"], env, &[]),
        Backend::MacOs => run_write("pbcopy", &[], env, &[]),
    }
}

/// Read the clipboard back and clear it ONLY if its BLAKE3 hash still matches `expected_hash`.
/// Returns `true` if the clipboard matched and was cleared, `false` if skipped (user copied something else).
pub fn clear_clipboard_if_hash_matches(expected_hash: &[u8; 32], env: &ClipEnv) -> bool {
    let Ok(current) = read_clipboard(env) else {
        return false;
    };
    let actual_hash = blake3::hash(&current);
    if ct_eq(actual_hash.as_bytes(), expected_hash) {
        drop(clear_clipboard(env));
        true
    } else {
        false
    }
}
