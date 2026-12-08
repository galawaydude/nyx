#![forbid(unsafe_code)]

use super::{ImportErrorReason, ImportRowError};
use std::io::Read;
use zeroize::Zeroizing;

const EOCD_SIG: u32 = 0x0605_4b50;
const CDH_SIG: u32 = 0x0201_4b50;
const LFH_SIG: u32 = 0x0403_4b50;
const EOCD_LEN: usize = 22;
const CDH_LEN: usize = 46;
const LFH_LEN: usize = 30;
const MAX_ENTRIES: usize = 100_000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZipEntry {
    pub name: String,
    flags: u16,
    method: u16,
    crc32: u32,
    compressed_size: u64,
    uncompressed_size: u64,
    local_offset: u64,
}

fn bad() -> ImportRowError {
    ImportRowError {
        index: 0,
        field: "archive",
        reason: ImportErrorReason::InvalidArchive,
    }
}

fn limit() -> ImportRowError {
    ImportRowError {
        index: 0,
        field: "archive",
        reason: ImportErrorReason::ArchiveLimit,
    }
}

fn u16_at(d: &[u8], at: usize) -> Result<u16, ImportRowError> {
    d.get(at..at + 2)
        .map(|b| u16::from_le_bytes([b[0], b[1]]))
        .ok_or_else(bad)
}

fn u32_at(d: &[u8], at: usize) -> Result<u32, ImportRowError> {
    d.get(at..at + 4)
        .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
        .ok_or_else(bad)
}

pub struct ZipArchive<'a> {
    data: &'a [u8],
    entries: Vec<ZipEntry>,
}

impl<'a> ZipArchive<'a> {
    pub fn parse(data: &'a [u8]) -> Result<Self, ImportRowError> {
        if data.len() < EOCD_LEN {
            return Err(bad());
        }
        let search_from = data.len().saturating_sub(EOCD_LEN + u16::MAX as usize);
        let eocd = (search_from..=data.len() - EOCD_LEN)
            .rev()
            .find(|&i| {
                u32_at(data, i).ok() == Some(EOCD_SIG)
                    && u16_at(data, i + 20).ok().map(|c| i + EOCD_LEN + c as usize) == Some(data.len())
            })
            .ok_or_else(bad)?;
        let disk = u16_at(data, eocd + 4)?;
        let cd_disk = u16_at(data, eocd + 6)?;
        let on_disk = u16_at(data, eocd + 8)?;
        let total = u16_at(data, eocd + 10)?;
        let cd_size = u32_at(data, eocd + 12)?;
        let cd_offset = u32_at(data, eocd + 16)?;
        if disk != 0 || cd_disk != 0 || on_disk != total {
            return Err(bad());
        }
        if total == u16::MAX || cd_size == u32::MAX || cd_offset == u32::MAX {
            return Err(limit());
        }
        let cd_start = cd_offset as usize;
        let cd_end = cd_start.checked_add(cd_size as usize).ok_or_else(bad)?;
        if cd_end > eocd {
            return Err(bad());
        }
        let total = total as usize;
        if total > MAX_ENTRIES {
            return Err(limit());
        }
        let mut entries = Vec::with_capacity(total);
        let mut p = cd_start;
        for _ in 0..total {
            if p + CDH_LEN > cd_end || u32_at(data, p)? != CDH_SIG {
                return Err(bad());
            }
            let flags = u16_at(data, p + 8)?;
            let method = u16_at(data, p + 10)?;
            let crc32 = u32_at(data, p + 16)?;
            let csize = u32_at(data, p + 20)?;
            let usize_ = u32_at(data, p + 24)?;
            let name_len = u16_at(data, p + 28)? as usize;
            let extra_len = u16_at(data, p + 30)? as usize;
            let comment_len = u16_at(data, p + 32)? as usize;
            let local = u32_at(data, p + 42)?;
            if csize == u32::MAX || usize_ == u32::MAX || local == u32::MAX {
                return Err(limit());
            }
            let name_end = p + CDH_LEN + name_len;
            let next = name_end + extra_len + comment_len;
            if next > cd_end {
                return Err(bad());
            }
            let name = std::str::from_utf8(&data[p + CDH_LEN..name_end])
                .map_err(|_| bad())?
                .to_string();
            entries.push(ZipEntry {
                name,
                flags,
                method,
                crc32,
                compressed_size: u64::from(csize),
                uncompressed_size: u64::from(usize_),
                local_offset: u64::from(local),
            });
            p = next;
        }
        Ok(Self { data, entries })
    }

    pub fn entries(&self) -> &[ZipEntry] {
        &self.entries
    }

    pub fn find(&self, name: &str) -> Option<&ZipEntry> {
        self.entries.iter().find(|e| e.name == name)
    }

    pub fn read(&self, entry: &ZipEntry, max: u64) -> Result<Zeroizing<Vec<u8>>, ImportRowError> {
        if entry.flags & 0x0001 != 0 {
            return Err(ImportRowError {
                index: 0,
                field: "archive",
                reason: ImportErrorReason::EncryptedExport,
            });
        }
        if entry.uncompressed_size > max {
            return Err(limit());
        }
        let lo = usize::try_from(entry.local_offset).map_err(|_| bad())?;
        if lo + LFH_LEN > self.data.len() || u32_at(self.data, lo)? != LFH_SIG {
            return Err(bad());
        }
        let name_len = u16_at(self.data, lo + 26)? as usize;
        let extra_len = u16_at(self.data, lo + 28)? as usize;
        let start = lo + LFH_LEN + name_len + extra_len;
        let end = start
            .checked_add(usize::try_from(entry.compressed_size).map_err(|_| bad())?)
            .ok_or_else(bad)?;
        let raw = self.data.get(start..end).ok_or_else(bad)?;
        let out = match entry.method {
            0 => {
                if entry.compressed_size != entry.uncompressed_size {
                    return Err(bad());
                }
                Zeroizing::new(raw.to_vec())
            }
            8 => {
                let mut out = Zeroizing::new(Vec::with_capacity(entry.uncompressed_size as usize));
                flate2::read::DeflateDecoder::new(raw)
                    .take(entry.uncompressed_size + 1)
                    .read_to_end(&mut out)
                    .map_err(|_| bad())?;
                out
            }
            _ => {
                return Err(ImportRowError {
                    index: 0,
                    field: "archive",
                    reason: ImportErrorReason::UnsupportedFormat,
                });
            }
        };
        if out.len() as u64 != entry.uncompressed_size {
            return Err(bad());
        }
        let mut h = crc32fast::Hasher::new();
        h.update(&out);
        if h.finalize() != entry.crc32 {
            return Err(bad());
        }
        Ok(out)
    }
}

#[cfg(test)]
pub(crate) mod tests_support {
    use super::*;
    use std::io::Write;

    fn crc(d: &[u8]) -> u32 {
        let mut h = crc32fast::Hasher::new();
        h.update(d);
        h.finalize()
    }

    pub fn build_zip(entries: &[(&str, &[u8], bool)]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut cd = Vec::new();
        for (name, data, deflate) in entries {
            let payload = if *deflate {
                let mut e = flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
                e.write_all(data).unwrap();
                e.finish().unwrap()
            } else {
                data.to_vec()
            };
            let method: u16 = if *deflate { 8 } else { 0 };
            let off = out.len() as u32;
            out.extend_from_slice(&LFH_SIG.to_le_bytes());
            out.extend_from_slice(&20u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&method.to_le_bytes());
            out.extend_from_slice(&[0; 4]);
            out.extend_from_slice(&crc(data).to_le_bytes());
            out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
            out.extend_from_slice(&(data.len() as u32).to_le_bytes());
            out.extend_from_slice(&(name.len() as u16).to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(name.as_bytes());
            out.extend_from_slice(&payload);
            cd.extend_from_slice(&CDH_SIG.to_le_bytes());
            cd.extend_from_slice(&20u16.to_le_bytes());
            cd.extend_from_slice(&20u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&method.to_le_bytes());
            cd.extend_from_slice(&[0; 4]);
            cd.extend_from_slice(&crc(data).to_le_bytes());
            cd.extend_from_slice(&(payload.len() as u32).to_le_bytes());
            cd.extend_from_slice(&(data.len() as u32).to_le_bytes());
            cd.extend_from_slice(&(name.len() as u16).to_le_bytes());
            cd.extend_from_slice(&[0; 12]);
            cd.extend_from_slice(&off.to_le_bytes());
            cd.extend_from_slice(name.as_bytes());
        }
        let cd_off = out.len() as u32;
        out.extend_from_slice(&cd);
        out.extend_from_slice(&EOCD_SIG.to_le_bytes());
        out.extend_from_slice(&[0; 4]);
        out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        out.extend_from_slice(&(cd.len() as u32).to_le_bytes());
        out.extend_from_slice(&cd_off.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out
    }

}

#[cfg(test)]
mod tests {
    use super::tests_support::build_zip as build;
    use super::*;

    #[test]
    fn reads_stored_and_deflated_entries() {
        let big = vec![b'x'; 10_000];
        let z = build(&[("a.txt", b"hello", false), ("dir/b.json", &big, true)]);
        let a = ZipArchive::parse(&z).unwrap();
        assert_eq!(a.entries().len(), 2);
        assert_eq!(a.read(a.find("a.txt").unwrap(), 100).unwrap().as_slice(), b"hello");
        assert_eq!(a.read(a.find("dir/b.json").unwrap(), 10_000).unwrap().len(), 10_000);
        assert_eq!(a.read(a.find("dir/b.json").unwrap(), 9_999).unwrap_err().reason, ImportErrorReason::ArchiveLimit);
        assert!(a.find("missing").is_none());
    }

    #[test]
    fn rejects_corruption_bombs_and_encryption() {
        let z = build(&[("a.txt", b"hello world", false)]);
        let mut flipped = z.clone();
        let pos = flipped.windows(5).position(|w| w == b"hello").unwrap();
        flipped[pos] ^= 1;
        let a = ZipArchive::parse(&flipped).unwrap();
        assert_eq!(a.read(a.find("a.txt").unwrap(), 100).unwrap_err().reason, ImportErrorReason::InvalidArchive);

        let bomb_src = vec![0u8; 1 << 20];
        let mut bomb = build(&[("x", &bomb_src, true)]);
        let a = ZipArchive::parse(&bomb).unwrap();
        let e = a.find("x").unwrap().clone();
        assert_eq!(a.read(&e, 1 << 19).unwrap_err().reason, ImportErrorReason::ArchiveLimit);
        let cd = bomb.windows(4).rposition(|w| w == CDH_SIG.to_le_bytes()).unwrap();
        bomb[cd + 24..cd + 28].copy_from_slice(&100u32.to_le_bytes());
        let a = ZipArchive::parse(&bomb).unwrap();
        assert_eq!(a.read(a.find("x").unwrap(), 1 << 30).unwrap_err().reason, ImportErrorReason::InvalidArchive);

        let mut enc = build(&[("s", b"secret", false)]);
        let cd = enc.windows(4).rposition(|w| w == CDH_SIG.to_le_bytes()).unwrap();
        enc[cd + 8] |= 1;
        let a = ZipArchive::parse(&enc).unwrap();
        assert_eq!(a.read(a.find("s").unwrap(), 100).unwrap_err().reason, ImportErrorReason::EncryptedExport);

        for len in [0, 10, 21] {
            assert!(ZipArchive::parse(&z[..len.min(z.len())]).is_err());
        }
        let mut truncated_cd = z.clone();
        let eocd = truncated_cd.len() - EOCD_LEN;
        truncated_cd[eocd + 16..eocd + 20].copy_from_slice(&(eocd as u32).to_le_bytes());
        assert!(ZipArchive::parse(&truncated_cd).is_err());
    }

    #[test]
    fn fuzz_never_panics() {
        let base = build(&[("export.data", b"{\"accounts\":[]}", true), ("files/a", b"zz", false)]);
        let mut s: u64 = 0x1234_5678_9abc_def0;
        for _ in 0..2000 {
            let mut z = base.clone();
            for _ in 0..4 {
                s ^= s << 13;
                s ^= s >> 7;
                s ^= s << 17;
                let i = (s as usize) % z.len();
                z[i] = (s >> 32) as u8;
            }
            if let Ok(a) = ZipArchive::parse(&z) {
                for e in a.entries().to_vec() {
                    drop(a.read(&e, 1 << 16));
                }
            }
        }
    }
}
