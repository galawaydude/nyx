//! Process hardening (`RLIMIT_CORE=0`, `PR_SET_DUMPABLE=0`), `(pid, start_time)` process-tree
//! tainting, authenticated broker audit tokens (C5), and Linux loopback TCP socket-owner check (H10).

use std::collections::BTreeMap;
use std::net::SocketAddr;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ProcId {
    pub pid: u32,
    pub start_time: u64,
}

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

/// Become a Linux child subreaper (`PR_SET_CHILD_SUBREAPER`) so double-forked / orphaned
/// grandchildren inside `nyx run` reparent back to `nyx run` instead of escaping to PID 1 (C5(b)).
pub fn enable_child_subreaper() {
    #[cfg(target_os = "linux")]
    unsafe {
        let _ = libc::prctl(libc::PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0);
    }
}

/// Collect all live descendant PIDs of `root` (excluding `root.pid` itself).
#[cfg(target_os = "linux")]
pub fn list_live_descendants(root: ProcId) -> Vec<u32> {
    let mut pids = Vec::new();
    let Ok(proc_dir) = std::fs::read_dir("/proc") else {
        return pids;
    };
    for entry in proc_dir.flatten() {
        let Ok(pid) = entry.file_name().to_string_lossy().parse::<u32>() else {
            continue;
        };
        if pid != root.pid && is_descendant_of(pid, root) {
            pids.push(pid);
        }
    }
    pids
}

#[cfg(not(target_os = "linux"))]
pub fn list_live_descendants(_root: ProcId) -> Vec<u32> {
    Vec::new()
}

/// Terminate (SIGTERM, then SIGKILL) and reap every surviving subreaped descendant of `root`.
/// Returns `true` only when ZERO live descendants remain (C5(b)).
#[cfg(target_os = "linux")]
pub fn terminate_all_descendants(root: ProcId) -> bool {
    let reap = || unsafe {
        while libc::waitpid(-1, std::ptr::null_mut(), libc::WNOHANG) > 0 {}
    };

    reap();
    let pids = list_live_descendants(root);
    if pids.is_empty() {
        return true;
    }
    for &pid in &pids {
        unsafe {
            let _ = libc::kill(pid as libc::pid_t, libc::SIGTERM);
        }
    }
    for _ in 0..4 {
        std::thread::sleep(std::time::Duration::from_millis(25));
        reap();
        if list_live_descendants(root).is_empty() {
            return true;
        }
    }
    for _ in 0..5 {
        let remaining = list_live_descendants(root);
        if remaining.is_empty() {
            return true;
        }
        for pid in remaining {
            unsafe {
                let _ = libc::kill(pid as libc::pid_t, libc::SIGKILL);
            }
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
        reap();
    }
    list_live_descendants(root).is_empty()
}

#[cfg(not(target_os = "linux"))]
pub fn terminate_all_descendants(_root: ProcId) -> bool {
    true
}

#[cfg(target_os = "linux")]
pub fn read_proc_stat(pid: u32) -> Option<(u32, u64)> {
    let raw = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let close = raw.rfind(')')?;
    let rest = raw.get(close + 2..)?;
    let fields: Vec<&str> = rest.split_whitespace().collect();
    let ppid: u32 = fields.get(1)?.parse().ok()?;
    let start_time: u64 = fields.get(19)?.parse().ok()?;
    Some((ppid, start_time))
}

#[cfg(not(target_os = "linux"))]
pub fn read_proc_stat(_pid: u32) -> Option<(u32, u64)> {
    None
}

pub fn proc_id_for_pid(pid: u32) -> Option<ProcId> {
    let (_, start_time) = read_proc_stat(pid)?;
    Some(ProcId { pid, start_time })
}

pub fn current_proc_id() -> Option<ProcId> {
    proc_id_for_pid(std::process::id())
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

/// On Linux, verify whether a loopback TCP connection from `peer` to `local` belongs to `root`
/// or one of its descendants by resolving the client socket inode in `/proc/net/tcp` and scanning
/// matching descendant `/proc/<pid>/fd` entries (H10).
#[cfg(target_os = "linux")]
pub fn verify_loopback_peer_in_tree(peer: SocketAddr, local: SocketAddr, root: ProcId) -> bool {
    let (SocketAddr::V4(p4), SocketAddr::V4(l4)) = (peer, local) else {
        return false;
    };
    let Some(inode) = find_tcp_socket_inode(p4.port(), l4.port()) else {
        return false;
    };
    let needle = format!("socket:[{inode}]");
    let Ok(proc_dir) = std::fs::read_dir("/proc") else {
        return false;
    };
    for entry in proc_dir.flatten() {
        let Ok(pid) = entry.file_name().to_string_lossy().parse::<u32>() else {
            continue;
        };
        if !is_descendant_of(pid, root) {
            continue;
        }
        let Ok(fds) = std::fs::read_dir(format!("/proc/{pid}/fd")) else {
            continue;
        };
        for fd in fds.flatten() {
            if let Ok(link) = std::fs::read_link(fd.path()) {
                if link.to_string_lossy() == needle {
                    // Re-verify process identity to defend against mid-check PID reuse.
                    return is_descendant_of(pid, root);
                }
            }
        }
    }
    false
}

#[cfg(not(target_os = "linux"))]
pub fn verify_loopback_peer_in_tree(_peer: SocketAddr, _local: SocketAddr, _root: ProcId) -> bool {
    true
}

#[cfg(target_os = "linux")]
fn find_tcp_socket_inode(client_port: u16, server_port: u16) -> Option<u64> {
    let raw = std::fs::read_to_string("/proc/net/tcp").ok()?;
    let want_local = format!("0100007F:{client_port:04X}");
    let want_remote = format!("0100007F:{server_port:04X}");
    for line in raw.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() >= 10 && cols[1] == want_local && cols[2] == want_remote {
            return cols[9].parse::<u64>().ok();
        }
    }
    None
}

struct TaintEntry {
    root: ProcId,
    /// Surviving descendants observed by the daemon; keeps the taint entry alive even if `root`
    /// exits early while a stubborn descendant is still running (C5(b)).
    tracked_descendants: Vec<ProcId>,
    audit_token: String,
}

/// Registry of active tainted `nyx run` roots maintained by the daemon.
/// Both registration and untainting are strictly bound to `SO_PEERCRED`-verified `ProcId`s (C5).
#[derive(Default)]
pub struct TaintTable {
    runs: BTreeMap<String, TaintEntry>,
}

impl TaintTable {
    pub fn register(&mut self, run_id: String, root: ProcId, audit_token: String) {
        self.prune_dead();
        self.runs.insert(
            run_id,
            TaintEntry {
                root,
                tracked_descendants: Vec::new(),
                audit_token,
            },
        );
    }

    /// Record any currently live descendants of `root` before checking/unregistering.
    fn snapshot_descendants(entry: &mut TaintEntry) {
        for pid in list_live_descendants(entry.root) {
            if let Some(id) = proc_id_for_pid(pid) {
                if !entry.tracked_descendants.contains(&id) {
                    entry.tracked_descendants.push(id);
                }
            }
        }
    }

    /// Only the exact `SO_PEERCRED`-verified `(pid, start_time)` process that registered `run_id` can end it,
    /// AND only when ZERO tracked/live descendants remain (C5(b))!
    pub fn unregister(&mut self, run_id: &str, verified_caller: ProcId) -> bool {
        self.prune_dead();
        let Some(entry) = self.runs.get_mut(run_id) else {
            return false;
        };
        if entry.root != verified_caller {
            return false;
        }
        Self::snapshot_descendants(entry);
        entry
            .tracked_descendants
            .retain(|d| is_proc_alive(*d));
        if !entry.tracked_descendants.is_empty() {
            // Keep taint alive while any descendant is still running!
            return false;
        }
        self.runs.remove(run_id);
        true
    }

    /// Verify a broker audit token in constant time so tainted children cannot forge audit entries.
    pub fn verify_audit_token(&mut self, token: &str) -> bool {
        self.prune_dead();
        self.runs
            .values()
            .any(|e| nyx_crypto::mem::ct_eq(e.audit_token.as_bytes(), token.as_bytes()))
    }

    /// Check whether `caller_pid` belongs to any tainted run's root OR any surviving tracked descendant.
    /// Automatically records newly observed descendants so they stay tainted even if `root` exits!
    pub fn is_tainted(&mut self, caller_pid: u32) -> bool {
        self.prune_dead();
        let caller_id = proc_id_for_pid(caller_pid);
        let mut hit = false;
        for entry in self.runs.values_mut() {
            Self::snapshot_descendants(entry);
            let under_root = is_proc_alive(entry.root) && is_descendant_of(caller_pid, entry.root);
            let under_tracked = entry
                .tracked_descendants
                .iter()
                .any(|&d| is_proc_alive(d) && is_descendant_of(caller_pid, d));
            if under_root || under_tracked {
                if let Some(cid) = caller_id {
                    if cid != entry.root && !entry.tracked_descendants.contains(&cid) {
                        entry.tracked_descendants.push(cid);
                    }
                }
                hit = true;
            }
        }
        hit
    }

    fn prune_dead(&mut self) {
        self.runs.retain(|_, e| {
            Self::snapshot_descendants(e);
            e.tracked_descendants.retain(|d| is_proc_alive(*d));
            is_proc_alive(e.root) || !e.tracked_descendants.is_empty()
        });
    }
}

fn is_proc_alive(p: ProcId) -> bool {
    read_proc_stat(p.pid).is_some_and(|(_, st)| st == p.start_time)
}
