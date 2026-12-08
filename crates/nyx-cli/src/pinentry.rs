#![forbid(unsafe_code)]

use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, mpsc};
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

const MAX_LINE_BYTES: usize = 8 * 1024;
const MAX_PIN_BYTES: usize = 4 * 1024;
const MAX_TEXT_CHARS: usize = 2_000;
const GPG_ERR_CANCELED: u32 = 99;

const PASSTHROUGH_ENV: &[&str] = &[
    "HOME",
    "PATH",
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "LC_MESSAGES",
    "DISPLAY",
    "WAYLAND_DISPLAY",
    "XDG_RUNTIME_DIR",
    "XDG_SESSION_TYPE",
    "XDG_CURRENT_DESKTOP",
    "XAUTHORITY",
    "DBUS_SESSION_BUS_ADDRESS",
    "QT_QPA_PLATFORM",
    "QT_QPA_PLATFORMTHEME",
    "GTK_THEME",
];

const CANDIDATES: &[&str] = &[
    "/usr/bin/pinentry-qt",
    "/usr/bin/pinentry-qt5",
    "/usr/bin/pinentry-gnome3",
    "/usr/bin/pinentry-gtk",
    "/usr/bin/pinentry-gtk-2",
    "/usr/bin/pinentry-fltk",
    "/usr/local/bin/pinentry-qt",
    "/usr/local/bin/pinentry-gnome3",
    "/opt/homebrew/bin/pinentry-mac",
    "/usr/local/bin/pinentry-mac",
    "/usr/bin/pinentry",
];

pub struct PinPrompt<'a> {
    pub title: &'a str,
    pub description: &'a str,
    pub prompt: &'a str,
    pub ok: &'a str,
    pub cancel: &'a str,
    pub error: Option<&'a str>,
}

pub enum PinOutcome {
    Pin(Zeroizing<String>),
    Cancelled,
    Failed(String),
}

impl std::fmt::Debug for PinOutcome {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Pin(_) => f.write_str("Pin([REDACTED])"),
            Self::Cancelled => f.write_str("Cancelled"),
            Self::Failed(e) => f.debug_tuple("Failed").field(e).finish(),
        }
    }
}

pub fn resolve_pinentry() -> Option<PathBuf> {
    if let Some(raw) = std::env::var_os("NYX_PINENTRY") {
        let p = PathBuf::from(raw);
        return is_usable_program(&p).then_some(p);
    }
    CANDIDATES
        .iter()
        .map(PathBuf::from)
        .find(|p| is_usable_program(p))
}

fn is_usable_program(p: &Path) -> bool {
    p.is_absolute() && std::fs::metadata(p).is_ok_and(|m| m.is_file())
}

pub fn yama_ptrace_scope() -> Option<u8> {
    std::fs::read_to_string("/proc/sys/kernel/yama/ptrace_scope")
        .ok()
        .and_then(|s| s.trim().parse().ok())
}

pub fn sanitize_display(raw: &str, max_chars: usize) -> String {
    raw.chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .take(max_chars)
        .collect()
}

pub fn assuan_escape(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for c in raw.chars().take(MAX_TEXT_CHARS) {
        match c {
            '%' => out.push_str("%25"),
            '\n' => out.push_str("%0A"),
            '\r' => out.push_str("%0D"),
            c if (c as u32) < 0x20 || c == '\u{7f}' => {}
            c => out.push(c),
        }
    }
    out
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn assuan_unescape_into(data: &[u8], out: &mut Zeroizing<Vec<u8>>) -> bool {
    let mut i = 0;
    while i < data.len() {
        if data[i] == b'%' {
            let (Some(hi), Some(lo)) = (
                data.get(i + 1).copied().and_then(hex_val),
                data.get(i + 2).copied().and_then(hex_val),
            ) else {
                return false;
            };
            out.push((hi << 4) | lo);
            i += 3;
        } else {
            out.push(data[i]);
            i += 1;
        }
        if out.len() > MAX_PIN_BYTES {
            return false;
        }
    }
    true
}

enum Reply {
    Ok,
    Err(u32),
}

struct Conversation<R: BufRead, W: Write> {
    reader: R,
    writer: W,
}

impl<R: BufRead, W: Write> Conversation<R, W> {
    fn read_line(&mut self) -> Option<Zeroizing<Vec<u8>>> {
        let mut buf = Zeroizing::new(Vec::new());
        let n = (&mut self.reader)
            .take((MAX_LINE_BYTES + 1) as u64)
            .read_until(b'\n', &mut buf)
            .ok()?;
        if n == 0 || buf.len() > MAX_LINE_BYTES || buf.last() != Some(&b'\n') {
            return None;
        }
        buf.pop();
        if buf.last() == Some(&b'\r') {
            buf.pop();
        }
        Some(buf)
    }

    fn send(&mut self, line: &str) -> bool {
        self.writer.write_all(line.as_bytes()).is_ok()
            && self.writer.write_all(b"\n").is_ok()
            && self.writer.flush().is_ok()
    }

    fn await_reply(&mut self, data: Option<&mut Zeroizing<Vec<u8>>>) -> Option<Reply> {
        let mut data = data;
        loop {
            let line = self.read_line()?;
            if line.as_slice() == b"OK" || line.starts_with(b"OK ") {
                return Some(Reply::Ok);
            }
            if line.as_slice() == b"ERR" || line.starts_with(b"ERR ") {
                let code = std::str::from_utf8(&line[3..])
                    .ok()
                    .and_then(|s| s.split_whitespace().next())
                    .and_then(|s| s.parse::<u32>().ok())
                    .unwrap_or(0);
                return Some(Reply::Err(code));
            }
            if line.starts_with(b"#") || line.starts_with(b"S ") || line.as_slice() == b"S" {
                continue;
            }
            if let Some(rest) = line.strip_prefix(b"D ") {
                let sink = data.as_deref_mut()?;
                if !assuan_unescape_into(rest, sink) {
                    return None;
                }
                continue;
            }
            return None;
        }
    }

    fn command(&mut self, line: &str) -> Option<Reply> {
        if !self.send(line) {
            return None;
        }
        self.await_reply(None)
    }
}

fn converse<R: BufRead, W: Write>(
    conv: &mut Conversation<R, W>,
    prompt: &PinPrompt<'_>,
    timeout: Duration,
) -> PinOutcome {
    match conv.await_reply(None) {
        Some(Reply::Ok) => {}
        _ => return PinOutcome::Failed("pinentry did not greet".into()),
    }
    let mut optional = vec![
        format!("SETTITLE {}", assuan_escape(prompt.title)),
        format!("SETPROMPT {}", assuan_escape(prompt.prompt)),
        format!("SETOK {}", assuan_escape(prompt.ok)),
        format!("SETCANCEL {}", assuan_escape(prompt.cancel)),
        format!("SETTIMEOUT {}", timeout.as_secs().max(1)),
    ];
    if let Some(e) = prompt.error {
        optional.push(format!("SETERROR {}", assuan_escape(e)));
    }
    match conv.command(&format!("SETDESC {}", assuan_escape(prompt.description))) {
        Some(Reply::Ok) => {}
        _ => return PinOutcome::Failed("pinentry rejected SETDESC".into()),
    }
    for cmd in &optional {
        if conv.command(cmd).is_none() {
            return PinOutcome::Failed("pinentry closed during setup".into());
        }
    }
    if !conv.send("GETPIN") {
        return PinOutcome::Failed("pinentry closed before GETPIN".into());
    }
    let mut pin = Zeroizing::new(Vec::new());
    let reply = conv.await_reply(Some(&mut pin));
    conv.send("BYE");
    match reply {
        Some(Reply::Ok) => match String::from_utf8(std::mem::take(&mut *pin)) {
            Ok(s) => PinOutcome::Pin(Zeroizing::new(s)),
            Err(e) => {
                let mut bytes = e.into_bytes();
                zeroize::Zeroize::zeroize(&mut bytes);
                PinOutcome::Failed("pinentry returned non-UTF-8 data".into())
            }
        },
        Some(Reply::Err(code)) if code & 0xFFFF == GPG_ERR_CANCELED => PinOutcome::Cancelled,
        Some(Reply::Err(_)) => PinOutcome::Failed("pinentry reported an error".into()),
        None => PinOutcome::Failed("pinentry protocol error".into()),
    }
}

fn spawn_pinentry(program: &Path) -> std::io::Result<(Child, ChildStdin, ChildStdout)> {
    let mut cmd = Command::new(program);
    cmd.env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    for key in PASSTHROUGH_ENV {
        if let Some(v) = std::env::var_os(key) {
            cmd.env(key, v);
        }
    }
    let mut attempt = 0;
    let mut child = loop {
        match cmd.spawn() {
            Ok(c) => break c,
            Err(e) if e.raw_os_error() == Some(26) && attempt < 5 => {
                attempt += 1;
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(e) => return Err(e),
        }
    };
    let stdin = child.stdin.take();
    let stdout = child.stdout.take();
    match (stdin, stdout) {
        (Some(i), Some(o)) => Ok((child, i, o)),
        _ => {
            drop(child.kill());
            drop(child.wait());
            Err(std::io::Error::other("pinentry pipes unavailable"))
        }
    }
}

pub fn get_pin(
    program: &Path,
    prompt: &PinPrompt<'_>,
    timeout: Duration,
    cancel: &Arc<AtomicBool>,
) -> PinOutcome {
    let (mut child, stdin, stdout) = match spawn_pinentry(program) {
        Ok(t) => t,
        Err(_) => return PinOutcome::Failed("failed to start pinentry".into()),
    };
    let texts = [
        prompt.title.to_string(),
        prompt.description.to_string(),
        prompt.prompt.to_string(),
        prompt.ok.to_string(),
        prompt.cancel.to_string(),
    ];
    let error = prompt.error.map(str::to_string);
    let (tx, rx) = mpsc::channel::<PinOutcome>();
    std::thread::spawn(move || {
        let owned = PinPrompt {
            title: &texts[0],
            description: &texts[1],
            prompt: &texts[2],
            ok: &texts[3],
            cancel: &texts[4],
            error: error.as_deref(),
        };
        let mut conv = Conversation {
            reader: BufReader::new(stdout),
            writer: stdin,
        };
        drop(tx.send(converse(&mut conv, &owned, timeout)));
    });
    let deadline = Instant::now() + timeout;
    let outcome = loop {
        match rx.recv_timeout(Duration::from_millis(100)) {
            Ok(o) => break o,
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                break PinOutcome::Failed("pinentry conversation ended unexpectedly".into());
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {
                if Instant::now() >= deadline || cancel.load(Ordering::SeqCst) {
                    break PinOutcome::Failed("pinentry timed out or was cancelled".into());
                }
            }
        }
    };
    drop(child.kill());
    drop(child.wait());
    outcome
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn script(dir: &Path, name: &str, body: &str) -> PathBuf {
        let p = dir.join(name);
        std::fs::write(&p, format!("#!/bin/sh\n{body}")).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o700)).unwrap();
        p
    }

    fn prompt() -> PinPrompt<'static> {
        PinPrompt {
            title: "Nyx",
            description: "line1\nline2 100%",
            prompt: "Passphrase:",
            ok: "Approve",
            cancel: "Deny",
            error: None,
        }
    }

    const LOOP_HEAD: &str = "echo 'OK Pleased to meet you'\nwhile IFS= read -r line; do\n case \"$line\" in\n";
    const LOOP_TAIL: &str = "  BYE) echo OK; exit 0;;\n  *) echo OK;;\n esac\ndone\n";

    #[test]
    fn escape_and_unescape_roundtrip() {
        assert_eq!(assuan_escape("a%b\nc\rd\u{1}e"), "a%25b%0Ac%0Dde");
        let mut out = Zeroizing::new(Vec::new());
        assert!(assuan_unescape_into(b"pa%25ss%0Aw", &mut out));
        assert_eq!(out.as_slice(), b"pa%ss\nw");
        let mut bad = Zeroizing::new(Vec::new());
        assert!(!assuan_unescape_into(b"bad%zz", &mut bad));
        let mut short = Zeroizing::new(Vec::new());
        assert!(!assuan_unescape_into(b"bad%2", &mut short));
    }

    #[test]
    fn returns_decoded_pin() {
        let dir = tempfile::tempdir().unwrap();
        let p = script(
            dir.path(),
            "pe",
            &format!("{LOOP_HEAD}  GETPIN) echo '# comment'; echo 'S PROGRESS x'; echo 'D pa%25ss'; echo 'D word'; echo OK;;\n{LOOP_TAIL}"),
        );
        let cancel = Arc::new(AtomicBool::new(false));
        match get_pin(&p, &prompt(), Duration::from_secs(10), &cancel) {
            PinOutcome::Pin(pin) => assert_eq!(pin.as_str(), "pa%ssword"),
            other => panic!("expected pin, got {other:?}"),
        }
    }

    #[test]
    fn cancel_and_errors_are_distinguished() {
        let dir = tempfile::tempdir().unwrap();
        let cancel_pe = script(
            dir.path(),
            "cancel",
            &format!("{LOOP_HEAD}  GETPIN) echo 'ERR 83886179 Operation cancelled <Pinentry>';;\n{LOOP_TAIL}"),
        );
        let timeout_pe = script(
            dir.path(),
            "tmo",
            &format!("{LOOP_HEAD}  GETPIN) echo 'ERR 83886142 Timeout <Pinentry>';;\n{LOOP_TAIL}"),
        );
        let garbage_pe = script(dir.path(), "garbage", "echo 'HELLO'\n");
        let no_desc_pe = script(
            dir.path(),
            "nodesc",
            &format!("{LOOP_HEAD}  SETDESC*) echo 'ERR 1 nope';;\n{LOOP_TAIL}"),
        );
        let cancel = Arc::new(AtomicBool::new(false));
        assert!(matches!(
            get_pin(&cancel_pe, &prompt(), Duration::from_secs(10), &cancel),
            PinOutcome::Cancelled
        ));
        assert!(matches!(
            get_pin(&timeout_pe, &prompt(), Duration::from_secs(10), &cancel),
            PinOutcome::Failed(_)
        ));
        assert!(matches!(
            get_pin(&garbage_pe, &prompt(), Duration::from_secs(10), &cancel),
            PinOutcome::Failed(_)
        ));
        assert!(matches!(
            get_pin(&no_desc_pe, &prompt(), Duration::from_secs(10), &cancel),
            PinOutcome::Failed(_)
        ));
        assert!(matches!(
            get_pin(Path::new("/nonexistent/pinentry"), &prompt(), Duration::from_secs(10), &cancel),
            PinOutcome::Failed(_)
        ));
    }

    #[test]
    fn oversized_or_unterminated_data_fails() {
        let dir = tempfile::tempdir().unwrap();
        let huge = script(
            dir.path(),
            "huge",
            &format!("{LOOP_HEAD}  GETPIN) head -c 20000 /dev/zero | tr '\\0' 'a'; echo; echo OK;;\n{LOOP_TAIL}"),
        );
        let cancel = Arc::new(AtomicBool::new(false));
        assert!(matches!(
            get_pin(&huge, &prompt(), Duration::from_secs(10), &cancel),
            PinOutcome::Failed(_)
        ));
    }

    #[test]
    fn hung_pinentry_is_killed_on_timeout_and_on_cancel() {
        let dir = tempfile::tempdir().unwrap();
        let hang = script(
            dir.path(),
            "hang",
            &format!("{LOOP_HEAD}  GETPIN) sleep 30;;\n{LOOP_TAIL}"),
        );
        let cancel = Arc::new(AtomicBool::new(false));
        let start = Instant::now();
        assert!(matches!(
            get_pin(&hang, &prompt(), Duration::from_millis(500), &cancel),
            PinOutcome::Failed(_)
        ));
        assert!(start.elapsed() < Duration::from_secs(5));

        let flag = Arc::new(AtomicBool::new(false));
        let setter = Arc::clone(&flag);
        let t = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(300));
            setter.store(true, Ordering::SeqCst);
        });
        let start = Instant::now();
        assert!(matches!(
            get_pin(&hang, &prompt(), Duration::from_secs(30), &flag),
            PinOutcome::Failed(_)
        ));
        assert!(start.elapsed() < Duration::from_secs(5));
        t.join().unwrap();
    }

    #[test]
    fn environment_is_scrubbed_and_description_escaped() {
        let dir = tempfile::tempdir().unwrap();
        let env_out = dir.path().join("env.txt");
        let desc_out = dir.path().join("desc.txt");
        let p = script(
            dir.path(),
            "envdump",
            &format!(
                "env > '{}'\n{LOOP_HEAD}  SETDESC*) printf '%s\\n' \"$line\" > '{}'; echo OK;;\n  GETPIN) echo 'D x'; echo OK;;\n{LOOP_TAIL}",
                env_out.display(),
                desc_out.display()
            ),
        );
        let cancel = Arc::new(AtomicBool::new(false));
        assert!(matches!(
            get_pin(&p, &prompt(), Duration::from_secs(10), &cancel),
            PinOutcome::Pin(_)
        ));
        let env_dump = std::fs::read_to_string(&env_out).unwrap();
        for line in env_dump.lines() {
            let key = line.split('=').next().unwrap_or("");
            assert!(
                PASSTHROUGH_ENV.contains(&key) || key == "PWD" || key == "SHLVL" || key == "_" || key == "OLDPWD",
                "unexpected env var leaked to pinentry: {key}"
            );
        }
        let desc = std::fs::read_to_string(&desc_out).unwrap();
        assert_eq!(desc.trim_end(), "SETDESC line1%0Aline2 100%25");
    }

    #[test]
    fn debug_redacts_pin() {
        let s = format!("{:?}", PinOutcome::Pin(Zeroizing::new("hunter2".into())));
        assert!(!s.contains("hunter2"));
    }
}
