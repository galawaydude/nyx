//! Advisory file locks (`flock`) serializing writers (`LOCK_EX`) and coordinating readers (`LOCK_SH`).

use crate::Result;
use std::fs::{File, OpenOptions};
use std::path::Path;

pub struct FileLock {
    _file: File,
}

impl FileLock {
    pub fn acquire_exclusive(lock_path: &Path) -> Result<Self> {
        Self::acquire(lock_path, true)
    }

    pub fn acquire_shared(lock_path: &Path) -> Result<Self> {
        Self::acquire(lock_path, false)
    }

    fn acquire(lock_path: &Path, exclusive: bool) -> Result<Self> {
        let mut opts = OpenOptions::new();
        opts.create(true).read(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let file = opts.open(lock_path)?;
        #[cfg(unix)]
        {
            use std::os::unix::io::AsRawFd;
            let op = if exclusive {
                libc::LOCK_EX
            } else {
                libc::LOCK_SH
            };
            loop {
                let rc = unsafe { libc::flock(file.as_raw_fd(), op) };
                if rc == 0 {
                    break;
                }
                let err = std::io::Error::last_os_error();
                if err.kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(err.into());
            }
        }
        #[cfg(not(unix))]
        {
            let _ = exclusive;
        }
        Ok(Self { _file: file })
    }
}
