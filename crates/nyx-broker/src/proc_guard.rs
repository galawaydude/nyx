//! Process hardening (`RLIMIT_CORE=0`, `PR_SET_DUMPABLE=0`) and `(pid, start_time)`
//! process-tree taint verification on Linux.

use std::collections::BTreeMap;

/// Identity of a process pinned by both PID and kernel start time (prevents PID reuse attacks).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ProcId {
    pub pid: u32,
    pub start_time: u64,
}

/// Disable core dumps and ptrace attachment on the current process.
pub fn harden_current_process() {
    #[cfg(unix)]
    unsafe {
        let zero = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        let _ = libc::setrlimit(libc::RLIMIT_CORE, &zero);
    }
    #[cfg(target_os = "linux")]
    unsafe {
        let _ = libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0);
    }
}

/// Read `(ppid, start_time)` for `pid` from `/proc/<pid>/stat` on Linux.
#[cfg(target_os = "linux")]
pub fn read_proc_stat(pid: u32) -> Option<(u32, u64)> {
    let raw = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    // Fields after the last ')' handle comm names containing spaces or parens.
    let close = raw.rfind(')')?;
    let rest = raw.get(close + 2..)?;
    let fields: Vec<&str> = rest.split_whitespace().collect();
    // After ')': index 0 = state, 1 = ppid, ..., 19 = starttime
    let ppid: u32 = fields.get(1)?.parse().ok()?;
    let start_time: u64 = fields.get(19)?.parse().ok()?;
    Some((ppid, start_time))
}

#[cfg(not(target_os = "linux"))]
pub fn read_proc_stat(_pid: u32) -> Option<(u32, u64)> {
    None
}

pub fn current_proc_id() -> Option<ProcId> {
    let pid = std::process::id();
    let (_, start_time) = read_proc_stat(pid)?;
    Some(ProcId { pid, start_time })
}

pub fn proc_exe_name(pid: u32) -> Option<String> {
    #[cfg(target_os = "linux")]
    {
        if let Ok(path) = std::fs::read_link(format!("/proc/{pid}/exe")) {
            if let Some(name) = path.file_name() {
                return Some(name.to_string_lossy().into_owned());
            }
        }
        std::fs::read_to_string(format!("/proc/{pid}/comm"))
            .ok()
            .map(|s| s.trim().to_string())
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = pid;
        None
    }
}

/// Walk `/proc` ancestry from `pid` upwards; returns true if `pid` equals or descends from `ancestor`.
pub fn is_descendant_of(pid: u32, ancestor: ProcId) -> bool {
    let mut cur = pid;
    for _ in 0..128 {
        let Some((ppid, st)) = read_proc_stat(cur) else {
            return false;
        };
        if cur == ancestor.pid && st == ancestor.start_time {
            return true;
        }
        if ppid == 0 || ppid == cur {
            return false;
        }
        cur = ppid;
    }
    false
}

/// Registry of active tainted `nyx run` roots maintained by the daemon.
#[derive(Debug, Default)]
pub struct TaintTable {
    runs: BTreeMap<String, ProcId>,
}

impl TaintTable {
    pub fn register(&mut self, run_id: String, root: ProcId) {
        self.prune_dead();
        self.runs.insert(run_id, root);
    }

    /// Only the originating `(pid, start_time)` process can end its own taint entry.
    pub fn unregister(&mut self, run_id: &str, caller: ProcId) -> bool {
        if self.runs.get(run_id).is_some_and(|p| *p == caller) {
            self.runs.remove(run_id);
            true
        } else {
            false
        }
    }

    /// Returns true if `caller_pid` is any tainted `nyx run` process or descendant thereof.
    pub fn is_tainted(&mut self, caller_pid: u32) -> bool {
        self.prune_dead();
        self.runs
            .values()
            .any(|&root| is_descendant_of(caller_pid, root))
    }

    fn prune_dead(&mut self) {
        self.runs.retain(|_, root| {
            read_proc_stat(root.pid).is_some_and(|(_, st)| st == root.start_time)
        });
    }
}
