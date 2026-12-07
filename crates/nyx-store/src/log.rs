#![forbid(unsafe_code)]

//! Append-only framed record log with single-write CRC32 records, directory fsync,
//! and writer-only torn-tail recovery (readers NEVER truncate).

use crate::{Result, StoreError, fsync_dir, restrict_file_mode};
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

const RECORD_MAGIC: [u8; 4] = *b"NYXR";
const HEADER_LEN: usize = 12; // magic(4) + len(4) + crc32(4)
const MAX_RECORD_LEN: usize = 32 * 1024 * 1024; // 32 MiB

/// Append-only framed record file.
pub struct RecordLog {
    path: PathBuf,
}

impl RecordLog {
    pub fn open_or_create(path: impl Into<PathBuf>) -> Result<Self> {
        let path = path.into();
        if !path.exists() {
            let mut opts = OpenOptions::new();
            opts.create_new(true).write(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            match opts.open(&path) {
                Ok(f) => {
                    f.sync_all()?;
                    restrict_file_mode(&path)?;
                    if let Some(parent) = path.parent() {
                        fsync_dir(parent)?;
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(e) => return Err(e.into()),
            }
        }
        Ok(Self { path })
    }

    pub fn open_readonly(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Append a single framed record in ONE `write_all` call and `sync_data()`.
    /// Caller MUST hold the per-vault/device `FileLock`.
    pub fn append(&self, payload: &[u8]) -> Result<()> {
        if payload.len() > MAX_RECORD_LEN {
            return Err(StoreError::Codec("record exceeds max length".into()));
        }
        let len = payload.len() as u32;
        let crc = crc32fast::hash(payload);

        let mut frame = Vec::with_capacity(HEADER_LEN + payload.len());
        frame.extend_from_slice(&RECORD_MAGIC);
        frame.extend_from_slice(&len.to_le_bytes());
        frame.extend_from_slice(&crc.to_le_bytes());
        frame.extend_from_slice(payload);

        let mut f = OpenOptions::new().append(true).open(&self.path)?;
        f.write_all(&frame)?;
        f.sync_data()?;
        Ok(())
    }

    /// Lockless read-only scan: NEVER truncates the file.
    /// If an in-flight writer is halfway through appending a trailing record, skips the partial tail
    /// without mutating disk; mid-log corruption fails closed with `CorruptLog`.
    pub fn read_all_readonly(&self) -> Result<Vec<Vec<u8>>> {
        self.scan_internal(false)
    }

    /// Writer-only recovery scan (caller MUST hold `FileLock`): truncates any torn/zero-filled
    /// trailing record at EOF; mid-log corruption fails closed with `CorruptLog`.
    pub fn repair_and_read_all(&self) -> Result<Vec<Vec<u8>>> {
        self.scan_internal(true)
    }

    fn scan_internal(&self, allow_truncate: bool) -> Result<Vec<Vec<u8>>> {
        if !self.path.exists() {
            return Ok(Vec::new());
        }
        let mut f = File::open(&self.path)?;
        let total_len = f.metadata()?.len();
        let mut offset = 0u64;
        let mut records = Vec::new();

        while offset < total_len {
            let remaining = total_len - offset;
            if remaining < HEADER_LEN as u64 {
                if allow_truncate {
                    self.truncate_tail(offset)?;
                }
                break;
            }

            let mut header = [0u8; HEADER_LEN];
            f.read_exact(&mut header)?;
            if header[0..4] != RECORD_MAGIC {
                // Zero-filled power-loss tail (all remaining bytes are 0x00) -> torn tail!
                // Check header first and scan remaining bytes in a fixed 4 KiB buffer (no unbounded alloc).
                let mut all_zero = header.iter().all(|&b| b == 0);
                if all_zero {
                    let mut rem = (remaining as usize) - HEADER_LEN;
                    let mut buf = [0u8; 4096];
                    while rem > 0 {
                        let to_read = rem.min(buf.len());
                        f.read_exact(&mut buf[..to_read])?;
                        if !buf[..to_read].iter().all(|&b| b == 0) {
                            all_zero = false;
                            break;
                        }
                        rem -= to_read;
                    }
                }
                if all_zero {
                    if allow_truncate {
                        self.truncate_tail(offset)?;
                    }
                    break;
                }
                return Err(StoreError::CorruptLog {
                    offset,
                    reason: "invalid record magic".into(),
                });
            }

            let payload_len =
                u32::from_le_bytes([header[4], header[5], header[6], header[7]]) as usize;
            let expected_crc = u32::from_le_bytes([header[8], header[9], header[10], header[11]]);
            if payload_len > MAX_RECORD_LEN {
                return Err(StoreError::CorruptLog {
                    offset,
                    reason: format!("record length {payload_len} exceeds limit"),
                });
            }

            let record_end = offset + HEADER_LEN as u64 + payload_len as u64;
            if record_end > total_len {
                // Torn trailing payload (or in-flight append on readonly scan)
                if allow_truncate {
                    self.truncate_tail(offset)?;
                }
                break;
            }

            let mut payload = vec![0u8; payload_len];
            f.read_exact(&mut payload)?;
            let actual_crc = crc32fast::hash(&payload);
            if actual_crc != expected_crc {
                // Under writer lock (`allow_truncate`), a full-length but partially-flushed FINAL
                // record at exact EOF is truncated cleanly; mid-log corruption ALWAYS fails closed!
                if allow_truncate && record_end == total_len {
                    self.truncate_tail(offset)?;
                    break;
                }
                return Err(StoreError::CorruptLog {
                    offset,
                    reason: "CRC32 checksum mismatch".into(),
                });
            }

            records.push(payload);
            offset = record_end;
        }

        Ok(records)
    }

    pub fn byte_len(&self) -> Result<u64> {
        Ok(std::fs::metadata(&self.path)?.len())
    }

    fn truncate_tail(&self, valid_end: u64) -> Result<()> {
        let mut f = OpenOptions::new().write(true).open(&self.path)?;
        f.set_len(valid_end)?;
        f.seek(SeekFrom::End(0))?;
        f.sync_all()?;
        Ok(())
    }
}
