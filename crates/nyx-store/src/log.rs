#![forbid(unsafe_code)]

//! Append-only framed record log with CRC32 integrity, fsync commit, and torn-tail recovery.

use crate::{Result, StoreError, restrict_file_mode};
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
            let f = OpenOptions::new().create_new(true).write(true).open(&path)?;
            f.sync_all()?;
            restrict_file_mode(&path)?;
        }
        Ok(Self { path })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Append a single record and fsync to establish the durable commit point.
    pub fn append(&self, payload: &[u8]) -> Result<()> {
        if payload.len() > MAX_RECORD_LEN {
            return Err(StoreError::Codec("record exceeds max length".into()));
        }
        let len = payload.len() as u32;
        let crc = crc32fast::hash(payload);

        let mut f = OpenOptions::new().append(true).open(&self.path)?;
        let mut header = [0u8; HEADER_LEN];
        header[0..4].copy_from_slice(&RECORD_MAGIC);
        header[4..8].copy_from_slice(&len.to_le_bytes());
        header[8..12].copy_from_slice(&crc.to_le_bytes());
        f.write_all(&header)?;
        f.write_all(payload)?;
        f.sync_data()?;
        Ok(())
    }

    /// Read all valid records. If a torn trailing record is encountered at EOF, truncate it
    /// cleanly (when `repair_tail` is true). Earlier corruption always fails closed.
    pub fn read_all(&self, repair_tail: bool) -> Result<Vec<Vec<u8>>> {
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
                // Torn trailing header
                if repair_tail {
                    self.truncate_tail(offset)?;
                    break;
                } else {
                    return Err(StoreError::CorruptLog {
                        offset,
                        reason: "truncated trailing header".into(),
                    });
                }
            }

            let mut header = [0u8; HEADER_LEN];
            f.read_exact(&mut header)?;
            if header[0..4] != RECORD_MAGIC {
                return Err(StoreError::CorruptLog {
                    offset,
                    reason: "invalid record magic".into(),
                });
            }
            let payload_len = u32::from_le_bytes([header[4], header[5], header[6], header[7]]) as usize;
            let expected_crc = u32::from_le_bytes([header[8], header[9], header[10], header[11]]);
            if payload_len > MAX_RECORD_LEN {
                return Err(StoreError::CorruptLog {
                    offset,
                    reason: format!("record length {payload_len} exceeds limit"),
                });
            }

            let record_end = offset + HEADER_LEN as u64 + payload_len as u64;
            if record_end > total_len {
                // Torn trailing payload
                if repair_tail {
                    self.truncate_tail(offset)?;
                    break;
                } else {
                    return Err(StoreError::CorruptLog {
                        offset,
                        reason: "truncated trailing payload".into(),
                    });
                }
            }

            let mut payload = vec![0u8; payload_len];
            f.read_exact(&mut payload)?;
            let actual_crc = crc32fast::hash(&payload);
            if actual_crc != expected_crc {
                if record_end == total_len && repair_tail {
                    // Partial flush at exact EOF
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
