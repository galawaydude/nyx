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

    pub fn try_acquire_exclusive(lock_path: &Path) -> Result<Option<Self>> {
        let file = Self::open(lock_path)?;
        #[cfg(unix)]
        {
            use std::os::unix::io::AsRawFd;
            loop {
                let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
                if rc == 0 {
                    break;
                }
                let err = std::io::Error::last_os_error();
                match err.kind() {
                    std::io::ErrorKind::Interrupted => continue,
                    std::io::ErrorKind::WouldBlock => return Ok(None),
                    _ => return Err(err.into()),
                }
            }
        }
        Ok(Some(Self { _file: file }))
    }

    fn open(lock_path: &Path) -> Result<File> {
        let mut opts = OpenOptions::new();
        opts.create(true).read(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        Ok(opts.open(lock_path)?)
    }

    fn acquire(lock_path: &Path, exclusive: bool) -> Result<Self> {
        let file = Self::open(lock_path)?;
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

#[cfg(test)]
mod tests {
    use super::FileLock;

    #[test]
    fn try_exclusive_fails_while_held_and_succeeds_after_release() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("x.lock");
        let held = FileLock::try_acquire_exclusive(&path).unwrap();
        assert!(held.is_some());
        assert!(FileLock::try_acquire_exclusive(&path).unwrap().is_none());
        drop(held);
        assert!(FileLock::try_acquire_exclusive(&path).unwrap().is_some());
    }
}
