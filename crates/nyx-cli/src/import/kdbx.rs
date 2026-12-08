#![forbid(unsafe_code)]

use super::salsa20::Salsa20;
use super::{
    ImportErrorReason, ImportItem, ImportParseResult, ImportRowError, ImportSecrets,
    MAX_IMPORT_ITEMS, MAX_IMPORT_TITLE_BYTES, lenient_tags, push_bounded_field, sanitize_field_key,
    unique_field_key, url_host,
};
use aes::Aes256;
use aes::cipher::generic_array::GenericArray;
use aes::cipher::{BlockDecrypt, BlockEncrypt, KeyInit};
use chacha20::ChaCha20;
use chacha20::cipher::{KeyIvInit, StreamCipher};
use data_encoding::{BASE64, HEXLOWER_PERMISSIVE};
use hmac::{Hmac, Mac};
use nyx_core::item::{FieldType, FieldValue, ItemKind};
use sha2::{Digest, Sha256, Sha512};
use std::collections::{BTreeMap, HashMap};
use std::io::Read;
use zeroize::{Zeroize, Zeroizing};

const SIG1: u32 = 0x9AA2_D903;
const SIG2: u32 = 0xB54B_FB67;
const CIPHER_AES256: [u8; 16] = hex16("31c1f2e6bf714350be5805216afc5aff");
const CIPHER_CHACHA20: [u8; 16] = hex16("d6038a2b8b6f4cb5a524339a31dbb59a");
const KDF_AES_KDBX3: [u8; 16] = hex16("c9d9f39a628a4460bf740d08c18a4fea");
const KDF_AES_KDBX4: [u8; 16] = hex16("7c02bb8279a74ac0927d114a00648238");
const KDF_ARGON2D: [u8; 16] = hex16("ef636ddf8c29444b91f7a9a403e30a0c");
const KDF_ARGON2ID: [u8; 16] = hex16("9e298b1956db4773b23dfc3ec6f0a1e6");
const SALSA20_IV: [u8; 8] = [0xE8, 0x30, 0x09, 0x4B, 0x97, 0x20, 0x5D, 0x2A];
const MAX_AES_ROUNDS: u64 = 1_000_000_000;
const MAX_ARGON2_MEMORY: u64 = 2 * 1024 * 1024 * 1024;
const MAX_ARGON2_ITERATIONS: u64 = 1000;
const MAX_ARGON2_PARALLELISM: u32 = 64;
const MAX_PLAINTEXT: u64 = 256 * 1024 * 1024;
const SKIPPED_KEYS: &[&str] = &[
    "TOTP Settings",
    "KeePassXC-Browser Settings",
    "KeePassHttp Settings",
    "TimeOtp-Length",
    "TimeOtp-Period",
    "TimeOtp-Algorithm",
];

const fn hex16(s: &str) -> [u8; 16] {
    let b = s.as_bytes();
    let mut out = [0u8; 16];
    let mut i = 0;
    while i < 16 {
        out[i] = (nib(b[i * 2]) << 4) | nib(b[i * 2 + 1]);
        i += 1;
    }
    out
}

const fn nib(c: u8) -> u8 {
    match c {
        b'0'..=b'9' => c - b'0',
        b'a'..=b'f' => c - b'a' + 10,
        _ => panic!("bad hex"),
    }
}

fn err(reason: ImportErrorReason) -> ImportRowError {
    ImportRowError {
        index: 0,
        field: "kdbx",
        reason,
    }
}

fn bad() -> ImportRowError {
    err(ImportErrorReason::InvalidKdbx)
}

struct Cur<'a> {
    d: &'a [u8],
    p: usize,
}

impl<'a> Cur<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], ImportRowError> {
        let end = self.p.checked_add(n).ok_or_else(bad)?;
        let s = self.d.get(self.p..end).ok_or_else(bad)?;
        self.p = end;
        Ok(s)
    }
    fn u8(&mut self) -> Result<u8, ImportRowError> {
        Ok(self.take(1)?[0])
    }
    fn u16(&mut self) -> Result<u16, ImportRowError> {
        Ok(u16::from_le_bytes(self.take(2)?.try_into().map_err(|_| bad())?))
    }
    fn u32(&mut self) -> Result<u32, ImportRowError> {
        Ok(u32::from_le_bytes(self.take(4)?.try_into().map_err(|_| bad())?))
    }
}

fn le_u32(b: &[u8]) -> Result<u32, ImportRowError> {
    Ok(u32::from_le_bytes(b.try_into().map_err(|_| bad())?))
}

fn le_u64(b: &[u8]) -> Result<u64, ImportRowError> {
    Ok(u64::from_le_bytes(b.try_into().map_err(|_| bad())?))
}

enum Kdf {
    Aes {
        seed: [u8; 32],
        rounds: u64,
    },
    Argon2 {
        algorithm: argon2::Algorithm,
        salt: Vec<u8>,
        memory: u64,
        iterations: u64,
        parallelism: u32,
        version: u32,
    },
}

#[derive(Default)]
struct Header {
    major: u16,
    cipher: Option<[u8; 16]>,
    compressed: bool,
    master_seed: Option<[u8; 32]>,
    iv: Vec<u8>,
    transform_seed: Option<[u8; 32]>,
    transform_rounds: Option<u64>,
    kdf_params: Option<Vec<u8>>,
    protected_stream_key: Option<Zeroizing<Vec<u8>>>,
    stream_start: Option<[u8; 32]>,
    inner_stream_id: Option<u32>,
    end: usize,
}

fn parse_header(d: &[u8]) -> Result<Header, ImportRowError> {
    let mut c = Cur { d, p: 0 };
    if c.u32()? != SIG1 {
        return Err(bad());
    }
    if c.u32()? != SIG2 {
        return Err(err(ImportErrorReason::UnsupportedFormat));
    }
    let version = c.u32()?;
    let major = (version >> 16) as u16;
    if major != 3 && major != 4 {
        return Err(err(ImportErrorReason::UnsupportedFormat));
    }
    let mut h = Header {
        major,
        ..Header::default()
    };
    loop {
        let id = c.u8()?;
        let len = if major >= 4 { c.u32()? as usize } else { c.u16()? as usize };
        let v = c.take(len)?;
        let arr32 = || <[u8; 32]>::try_from(v).map_err(|_| bad());
        match id {
            0 => break,
            2 => h.cipher = Some(<[u8; 16]>::try_from(v).map_err(|_| bad())?),
            3 => {
                h.compressed = match le_u32(v)? {
                    0 => false,
                    1 => true,
                    _ => return Err(err(ImportErrorReason::UnsupportedFormat)),
                }
            }
            4 => h.master_seed = Some(arr32()?),
            5 if major == 3 => h.transform_seed = Some(arr32()?),
            6 if major == 3 => h.transform_rounds = Some(le_u64(v)?),
            7 => h.iv = v.to_vec(),
            8 if major == 3 => h.protected_stream_key = Some(Zeroizing::new(v.to_vec())),
            9 if major == 3 => h.stream_start = Some(arr32()?),
            10 if major == 3 => h.inner_stream_id = Some(le_u32(v)?),
            11 if major >= 4 => h.kdf_params = Some(v.to_vec()),
            _ => {}
        }
    }
    h.end = c.p;
    Ok(h)
}

fn parse_variant_dict(d: &[u8]) -> Result<BTreeMap<String, (u8, Vec<u8>)>, ImportRowError> {
    let mut c = Cur { d, p: 0 };
    let version = c.u16()?;
    if version & 0xFF00 != 0x0100 {
        return Err(err(ImportErrorReason::UnsupportedFormat));
    }
    let mut out = BTreeMap::new();
    loop {
        let t = c.u8()?;
        if t == 0 {
            break;
        }
        let klen = c.u32()? as usize;
        let key = std::str::from_utf8(c.take(klen)?).map_err(|_| bad())?.to_string();
        let vlen = c.u32()? as usize;
        let val = c.take(vlen)?.to_vec();
        out.insert(key, (t, val));
    }
    Ok(out)
}

fn kdf_from_header(h: &Header) -> Result<Kdf, ImportRowError> {
    if h.major == 3 {
        return Ok(Kdf::Aes {
            seed: h.transform_seed.ok_or_else(bad)?,
            rounds: h.transform_rounds.ok_or_else(bad)?,
        });
    }
    let dict = parse_variant_dict(h.kdf_params.as_deref().ok_or_else(bad)?)?;
    let get = |k: &str| dict.get(k).map(|(_, v)| v.as_slice()).ok_or_else(bad);
    let uuid = <[u8; 16]>::try_from(get("$UUID")?).map_err(|_| bad())?;
    if uuid == KDF_AES_KDBX3 || uuid == KDF_AES_KDBX4 {
        return Ok(Kdf::Aes {
            seed: <[u8; 32]>::try_from(get("S")?).map_err(|_| bad())?,
            rounds: le_u64(get("R")?)?,
        });
    }
    let algorithm = if uuid == KDF_ARGON2D {
        argon2::Algorithm::Argon2d
    } else if uuid == KDF_ARGON2ID {
        argon2::Algorithm::Argon2id
    } else {
        return Err(err(ImportErrorReason::UnsupportedFormat));
    };
    Ok(Kdf::Argon2 {
        algorithm,
        salt: get("S")?.to_vec(),
        memory: le_u64(get("M")?)?,
        iterations: le_u64(get("I")?)?,
        parallelism: le_u32(get("P")?)?,
        version: dict.get("V").map(|(_, v)| le_u32(v)).transpose()?.unwrap_or(0x13),
    })
}

fn check_kdf_cost(kdf: &Kdf) -> Result<(), ImportRowError> {
    let ok = match kdf {
        Kdf::Aes { rounds, .. } => *rounds <= MAX_AES_ROUNDS,
        Kdf::Argon2 {
            memory,
            iterations,
            parallelism,
            ..
        } => {
            *memory <= MAX_ARGON2_MEMORY
                && *memory >= 8 * 1024
                && (1..=MAX_ARGON2_ITERATIONS).contains(iterations)
                && (1..=MAX_ARGON2_PARALLELISM).contains(parallelism)
        }
    };
    if ok {
        Ok(())
    } else {
        Err(err(ImportErrorReason::KdfTooExpensive))
    }
}

fn transform(kdf: &Kdf, composite: &[u8; 32]) -> Result<Zeroizing<[u8; 32]>, ImportRowError> {
    let mut out = Zeroizing::new([0u8; 32]);
    match kdf {
        Kdf::Aes { seed, rounds } => {
            let cipher = Aes256::new(GenericArray::from_slice(seed));
            let mut blocks = [
                GenericArray::clone_from_slice(&composite[..16]),
                GenericArray::clone_from_slice(&composite[16..]),
            ];
            for _ in 0..*rounds {
                cipher.encrypt_blocks(&mut blocks);
            }
            let mut h = Sha256::new();
            h.update(blocks[0]);
            h.update(blocks[1]);
            out.copy_from_slice(&h.finalize());
            for b in &mut blocks {
                b.as_mut_slice().zeroize();
            }
        }
        Kdf::Argon2 {
            algorithm,
            salt,
            memory,
            iterations,
            parallelism,
            version,
        } => {
            let version = match version {
                0x10 => argon2::Version::V0x10,
                0x13 => argon2::Version::V0x13,
                _ => return Err(err(ImportErrorReason::UnsupportedFormat)),
            };
            let params = argon2::Params::new(
                (*memory / 1024) as u32,
                *iterations as u32,
                *parallelism,
                Some(32),
            )
            .map_err(|_| err(ImportErrorReason::KdfTooExpensive))?;
            argon2::Argon2::new(*algorithm, version, params)
                .hash_password_into(composite, salt, &mut *out)
                .map_err(|_| bad())?;
        }
    }
    Ok(out)
}

fn key_file_key(raw: &[u8]) -> Result<Zeroizing<Vec<u8>>, ImportRowError> {
    let key_err = || err(ImportErrorReason::InvalidKeyFile);
    let trimmed = raw.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(raw);
    if let Ok(text) = std::str::from_utf8(trimmed)
        && text.trim_start().starts_with('<')
        && let Ok(doc) = roxmltree::Document::parse(text)
        && doc.root_element().has_tag_name("KeyFile")
    {
        let find = |path: &[&str]| {
            let mut n = doc.root_element();
            for p in path {
                n = n.children().find(|c| c.has_tag_name(*p))?;
            }
            Some(n)
        };
        let version = find(&["Meta", "Version"]).and_then(|n| n.text()).unwrap_or("").trim().to_string();
        let data = find(&["Key", "Data"]).ok_or_else(key_err)?;
        let body = data.text().unwrap_or("");
        if version.starts_with("2.") {
            let hex: String = body.chars().filter(|c| !c.is_whitespace()).collect();
            let key = Zeroizing::new(HEXLOWER_PERMISSIVE.decode(hex.as_bytes()).map_err(|_| key_err())?);
            if let Some(hash) = data.attribute("Hash") {
                let expected = HEXLOWER_PERMISSIVE.decode(hash.as_bytes()).map_err(|_| key_err())?;
                if Sha256::digest(&*key)[..expected.len().min(32)] != expected[..] {
                    return Err(key_err());
                }
            }
            return Ok(key);
        }
        return Ok(Zeroizing::new(BASE64.decode(body.trim().as_bytes()).map_err(|_| key_err())?));
    }
    if trimmed.len() == 32 {
        return Ok(Zeroizing::new(trimmed.to_vec()));
    }
    if trimmed.len() == 64
        && let Ok(k) = HEXLOWER_PERMISSIVE.decode(trimmed)
    {
        return Ok(Zeroizing::new(k));
    }
    Ok(Zeroizing::new(Sha256::digest(raw).to_vec()))
}

fn composite_key(secrets: &ImportSecrets) -> Result<Zeroizing<[u8; 32]>, ImportRowError> {
    let pw = secrets.kdbx_password.as_deref().map(String::as_str).unwrap_or("");
    let mut h = Sha256::new();
    if !pw.is_empty() || secrets.kdbx_key_file.is_none() {
        h.update(Sha256::digest(pw.as_bytes()));
    }
    if let Some(kf) = &secrets.kdbx_key_file {
        h.update(&*key_file_key(kf)?);
    }
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(&h.finalize());
    Ok(out)
}

fn decrypt(
    cipher: &[u8; 16],
    key: &[u8; 32],
    iv: &[u8],
    data: &[u8],
    pad_error: ImportErrorReason,
) -> Result<Zeroizing<Vec<u8>>, ImportRowError> {
    if *cipher == CIPHER_AES256 {
        if iv.len() != 16 || data.is_empty() || !data.len().is_multiple_of(16) {
            return Err(bad());
        }
        let aes = Aes256::new(GenericArray::from_slice(key));
        let mut out = Zeroizing::new(data.to_vec());
        let mut prev = [0u8; 16];
        prev.copy_from_slice(iv);
        for block in out.as_chunks_mut::<16>().0 {
            let c = *block;
            aes.decrypt_block(GenericArray::from_mut_slice(block));
            for (b, p) in block.iter_mut().zip(prev.iter()) {
                *b ^= p;
            }
            prev = c;
        }
        let pad = *out.last().ok_or_else(bad)? as usize;
        if pad == 0 || pad > 16 || out[out.len() - pad..].iter().any(|&b| b as usize != pad) {
            return Err(err(pad_error));
        }
        let keep = out.len() - pad;
        out.truncate(keep);
        Ok(out)
    } else if *cipher == CIPHER_CHACHA20 {
        let nonce = <[u8; 12]>::try_from(iv).map_err(|_| bad())?;
        let mut out = Zeroizing::new(data.to_vec());
        ChaCha20::new(key.into(), &nonce.into()).apply_keystream(&mut out);
        Ok(out)
    } else {
        Err(err(ImportErrorReason::UnsupportedFormat))
    }
}

fn gunzip(data: &[u8]) -> Result<Zeroizing<Vec<u8>>, ImportRowError> {
    let mut out = Zeroizing::new(Vec::new());
    flate2::read::GzDecoder::new(data)
        .take(MAX_PLAINTEXT + 1)
        .read_to_end(&mut out)
        .map_err(|_| bad())?;
    if out.len() as u64 > MAX_PLAINTEXT {
        return Err(err(ImportErrorReason::ArchiveLimit));
    }
    Ok(out)
}

enum InnerStream {
    Plain,
    Salsa(Box<Salsa20>),
    ChaCha(Box<ChaCha20>),
}

impl InnerStream {
    fn new(id: u32, key: &[u8]) -> Result<Self, ImportRowError> {
        match id {
            0 => Ok(Self::Plain),
            2 => {
                let k: [u8; 32] = Sha256::digest(key).into();
                Ok(Self::Salsa(Box::new(Salsa20::new(&k, &SALSA20_IV))))
            }
            3 => {
                let h = Sha512::digest(key);
                let k = <[u8; 32]>::try_from(&h[..32]).map_err(|_| bad())?;
                let n = <[u8; 12]>::try_from(&h[32..44]).map_err(|_| bad())?;
                Ok(Self::ChaCha(Box::new(ChaCha20::new(&k.into(), &n.into()))))
            }
            _ => Err(err(ImportErrorReason::UnsupportedFormat)),
        }
    }

    fn apply(&mut self, data: &mut [u8]) {
        match self {
            Self::Plain => {}
            Self::Salsa(s) => s.apply_keystream(data),
            Self::ChaCha(c) => c.apply_keystream(data),
        }
    }
}

type HmacSha256 = Hmac<Sha256>;

fn block_hmac_key(index: u64, base: &[u8]) -> Zeroizing<Vec<u8>> {
    let mut h = Sha512::new();
    h.update(index.to_le_bytes());
    h.update(base);
    Zeroizing::new(h.finalize().to_vec())
}

fn decrypt_kdbx4(
    d: &[u8],
    h: &Header,
    composite: &[u8; 32],
) -> Result<(Zeroizing<Vec<u8>>, InnerStream), ImportRowError> {
    let header = &d[..h.end];
    let mut c = Cur { d, p: h.end };
    let sha = c.take(32)?;
    if Sha256::digest(header).as_slice() != sha {
        return Err(bad());
    }
    let stored_mac = c.take(32)?;
    let kdf = kdf_from_header(h)?;
    check_kdf_cost(&kdf)?;
    let transformed = transform(&kdf, composite)?;
    let seed = h.master_seed.ok_or_else(bad)?;
    let mut base_h = Sha512::new();
    base_h.update(seed);
    base_h.update(*transformed);
    base_h.update([1u8]);
    let base = Zeroizing::new(base_h.finalize().to_vec());
    let mut mac = <HmacSha256 as Mac>::new_from_slice(&block_hmac_key(u64::MAX, &base)).map_err(|_| bad())?;
    mac.update(header);
    mac.verify_slice(stored_mac).map_err(|_| err(ImportErrorReason::KdbxAuth))?;

    let mut ciphertext = Vec::new();
    let mut index = 0u64;
    loop {
        let block_mac = c.take(32)?;
        let size = c.u32()?;
        let data = c.take(size as usize)?;
        let mut m = <HmacSha256 as Mac>::new_from_slice(&block_hmac_key(index, &base)).map_err(|_| bad())?;
        m.update(&index.to_le_bytes());
        m.update(&size.to_le_bytes());
        m.update(data);
        m.verify_slice(block_mac).map_err(|_| bad())?;
        if size == 0 {
            break;
        }
        if (ciphertext.len() + data.len()) as u64 > MAX_PLAINTEXT {
            return Err(err(ImportErrorReason::ArchiveLimit));
        }
        ciphertext.extend_from_slice(data);
        index += 1;
    }
    let mut key_h = Sha256::new();
    key_h.update(seed);
    key_h.update(*transformed);
    let key: Zeroizing<[u8; 32]> = Zeroizing::new(key_h.finalize().into());
    let plain = decrypt(&h.cipher.ok_or_else(bad)?, &key, &h.iv, &ciphertext, ImportErrorReason::InvalidKdbx)?;
    let plain = if h.compressed { gunzip(&plain)? } else { plain };

    let mut ic = Cur { d: &plain, p: 0 };
    let mut stream_id = None;
    let mut stream_key: Option<Zeroizing<Vec<u8>>> = None;
    loop {
        let id = ic.u8()?;
        let len = ic.u32()? as usize;
        let v = ic.take(len)?;
        match id {
            0 => break,
            1 => stream_id = Some(le_u32(v)?),
            2 => stream_key = Some(Zeroizing::new(v.to_vec())),
            _ => {}
        }
    }
    let inner = InnerStream::new(stream_id.ok_or_else(bad)?, stream_key.as_deref().map(|v| v.as_slice()).unwrap_or(&[]))?;
    Ok((Zeroizing::new(plain[ic.p..].to_vec()), inner))
}

fn decrypt_kdbx3(
    d: &[u8],
    h: &Header,
    composite: &[u8; 32],
) -> Result<(Zeroizing<Vec<u8>>, InnerStream), ImportRowError> {
    let kdf = kdf_from_header(h)?;
    check_kdf_cost(&kdf)?;
    let transformed = transform(&kdf, composite)?;
    let seed = h.master_seed.ok_or_else(bad)?;
    let mut key_h = Sha256::new();
    key_h.update(seed);
    key_h.update(*transformed);
    let key: Zeroizing<[u8; 32]> = Zeroizing::new(key_h.finalize().into());
    let plain = decrypt(&h.cipher.ok_or_else(bad)?, &key, &h.iv, &d[h.end..], ImportErrorReason::KdbxAuth)?;
    let start = h.stream_start.ok_or_else(bad)?;
    if plain.len() < 32 || plain[..32] != start {
        return Err(err(ImportErrorReason::KdbxAuth));
    }
    let mut c = Cur { d: &plain, p: 32 };
    let mut out = Zeroizing::new(Vec::new());
    let mut expected = 0u32;
    loop {
        if c.u32()? != expected {
            return Err(bad());
        }
        let hash = c.take(32)?;
        let size = c.u32()? as usize;
        if size == 0 {
            if hash.iter().any(|&b| b != 0) {
                return Err(bad());
            }
            break;
        }
        let data = c.take(size)?;
        if Sha256::digest(data).as_slice() != hash {
            return Err(bad());
        }
        out.extend_from_slice(data);
        expected = expected.checked_add(1).ok_or_else(bad)?;
    }
    let xml = if h.compressed { gunzip(&out)? } else { out };
    let inner = InnerStream::new(
        h.inner_stream_id.ok_or_else(bad)?,
        h.protected_stream_key.as_deref().map(|v| v.as_slice()).ok_or_else(bad)?,
    )?;
    Ok((xml, inner))
}

fn child<'a, 'i>(n: roxmltree::Node<'a, 'i>, name: &str) -> Option<roxmltree::Node<'a, 'i>> {
    n.children().find(|c| c.has_tag_name(name))
}

fn child_text<'a>(n: roxmltree::Node<'a, '_>, name: &str) -> &'a str {
    child(n, name).and_then(|c| c.text()).unwrap_or("")
}

struct EntryStrings {
    values: Vec<(String, Zeroizing<String>, bool)>,
}

impl EntryStrings {
    fn get(&self, key: &str) -> Option<&str> {
        self.values
            .iter()
            .find(|(k, _, _)| k == key)
            .map(|(_, v, _)| v.as_str())
            .filter(|v| !v.is_empty())
    }
}

fn pem_body(pem: &str) -> Option<String> {
    let body: String = pem
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with("-----"))
        .collect();
    BASE64.decode(body.as_bytes()).ok().map(|_| body)
}

fn passkey_item(s: &EntryStrings, title: &str, idx: usize) -> Option<ImportItem> {
    let pem = s.get("KPEX_PASSKEY_PRIVATE_KEY_PEM")?;
    let cred = s.get("KPEX_PASSKEY_CREDENTIAL_ID")?;
    let rp = s.get("KPEX_PASSKEY_RELYING_PARTY")?;
    let body = pem_body(pem)?;
    let der = Zeroizing::new(BASE64.decode(body.as_bytes()).ok()?);
    let alg = if der.windows(5).any(|w| w == [0x06, 0x03, 0x2B, 0x65, 0x70]) { "-8" } else { "-7" };
    let mut fields = BTreeMap::new();
    push_bounded_field(&mut fields, "rp_id", FieldType::Text, rp, idx).ok()?;
    push_bounded_field(&mut fields, "credential_id", FieldType::Text, cred, idx).ok()?;
    push_bounded_field(&mut fields, "private_key", FieldType::Secret, &body, idx).ok()?;
    push_bounded_field(&mut fields, "alg", FieldType::Text, alg, idx).ok()?;
    if let Some(uh) = s.get("KPEX_PASSKEY_USER_HANDLE") {
        push_bounded_field(&mut fields, "user_handle", FieldType::Text, uh, idx).ok()?;
    }
    if let Some(un) = s.get("KPEX_PASSKEY_USERNAME") {
        push_bounded_field(&mut fields, "user_name", FieldType::Text, un, idx).ok()?;
    }
    let t = format!("{title} (passkey)");
    (t.len() <= MAX_IMPORT_TITLE_BYTES).then(|| ImportItem {
        kind: ItemKind::Passkey,
        title: t,
        fields,
        tags: Vec::new(),
        url_match: None,
    })
}

fn entry_items(
    s: &EntryStrings,
    tags_text: &str,
    group_path: &str,
    idx: usize,
) -> Result<Vec<ImportItem>, ImportRowError> {
    let mut fields: BTreeMap<String, FieldValue> = BTreeMap::new();
    let title_raw = s.get("Title").unwrap_or("").trim().to_string();
    let url = s.get("URL");
    let mut push = |base: &str, t: FieldType, v: &str| {
        let key = unique_field_key(&fields, base);
        push_bounded_field(&mut fields, &key, t, v, idx)
    };
    if let Some(v) = s.get("UserName") {
        push("username", FieldType::Text, v)?;
    }
    if let Some(v) = s.get("Password") {
        push("password", FieldType::Secret, v)?;
    }
    if let Some(v) = url {
        push("url", FieldType::Url, v)?;
    }
    let otp = s
        .get("otp")
        .or_else(|| s.get("TimeOtp-Secret-Base32"))
        .or_else(|| s.get("TOTP Seed"));
    if let Some(v) = otp {
        push("otp", FieldType::Otp, v)?;
    }
    for (k, v, protected) in &s.values {
        if v.is_empty()
            || matches!(
                k.as_str(),
                "Title" | "UserName" | "Password" | "URL" | "Notes" | "otp" | "TimeOtp-Secret-Base32" | "TOTP Seed"
            )
            || SKIPPED_KEYS.contains(&k.as_str())
            || k.starts_with("KPEX_PASSKEY_")
        {
            continue;
        }
        let t = if *protected { FieldType::Secret } else { FieldType::Text };
        push(&sanitize_field_key(k, "field"), t, v)?;
    }
    if let Some(v) = s.get("Notes") {
        push("notes", FieldType::Note, v)?;
    }
    let title = if !title_raw.is_empty() {
        title_raw
    } else {
        url.and_then(url_host).unwrap_or_else(|| format!("imported-entry-{idx}"))
    };
    if title.len() > MAX_IMPORT_TITLE_BYTES {
        return Err(ImportRowError {
            index: idx,
            field: "title",
            reason: ImportErrorReason::TitleTooLarge,
        });
    }
    let mut raw_tags: Vec<String> = tags_text
        .split([';', ','])
        .map(str::trim)
        .filter(|t| !t.is_empty())
        .map(str::to_string)
        .collect();
    if !group_path.is_empty() {
        raw_tags.push(group_path.to_string());
    }
    let tags = lenient_tags(raw_tags);
    let mut out = Vec::new();
    let passkey = passkey_item(s, &title, idx);
    let loginish = ["username", "password", "url", "otp"].iter().any(|k| fields.contains_key(*k));
    if !fields.is_empty() || passkey.is_none() {
        out.push(ImportItem {
            kind: if loginish || fields.is_empty() { ItemKind::Login } else { ItemKind::Note },
            title,
            fields,
            tags: tags.clone(),
            url_match: None,
        });
    }
    if let Some(mut p) = passkey {
        p.tags = tags;
        out.push(p);
    }
    Ok(out)
}

fn map_xml(xml: &[u8], mut inner: InnerStream) -> Result<ImportParseResult, ImportRowError> {
    let text = std::str::from_utf8(xml).map_err(|_| bad())?;
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let doc = roxmltree::Document::parse_with_options(
        text,
        roxmltree::ParsingOptions {
            allow_dtd: false,
            ..roxmltree::ParsingOptions::default()
        },
    )
    .map_err(|_| bad())?;
    let mut protected: HashMap<roxmltree::NodeId, Zeroizing<String>> = HashMap::new();
    for n in doc.descendants() {
        if n.is_element() && n.attribute("Protected").is_some_and(|v| v.eq_ignore_ascii_case("true")) {
            let b64: String = n.text().unwrap_or("").chars().filter(|c| !c.is_whitespace()).collect();
            let mut bytes = Zeroizing::new(BASE64.decode(b64.as_bytes()).map_err(|_| bad())?);
            inner.apply(&mut bytes);
            protected.insert(n.id(), Zeroizing::new(String::from_utf8_lossy(&bytes).into_owned()));
        }
    }
    let root_el = doc.root_element();
    if !root_el.has_tag_name("KeePassFile") {
        return Err(bad());
    }
    let meta = child(root_el, "Meta");
    let recycle = meta
        .filter(|m| child_text(*m, "RecycleBinEnabled").eq_ignore_ascii_case("true"))
        .map(|m| child_text(m, "RecycleBinUUID").trim().to_string())
        .filter(|u| !u.is_empty() && u != "AAAAAAAAAAAAAAAAAAAAAA==");
    let top = child(root_el, "Root").and_then(|r| child(r, "Group")).ok_or_else(bad)?;
    let mut res = ImportParseResult::default();
    let mut stack: Vec<(roxmltree::Node, String)> = vec![(top, String::new())];
    let mut idx = 0usize;
    while let Some((group, parent_path)) = stack.pop() {
        if recycle.as_deref() == Some(child_text(group, "UUID").trim()) {
            continue;
        }
        let name = child_text(group, "Name").trim();
        let path = match (parent_path.is_empty(), name.is_empty()) {
            (true, _) => name.to_string(),
            (false, true) => parent_path.clone(),
            (false, false) => format!("{parent_path}/{name}"),
        };
        for entry in group.children().filter(|c| c.has_tag_name("Entry")) {
            idx += 1;
            if res.items.len() >= MAX_IMPORT_ITEMS {
                return Err(ImportRowError {
                    index: idx,
                    field: "entry",
                    reason: ImportErrorReason::TooManyItems,
                });
            }
            let mut values = Vec::new();
            for s in entry.children().filter(|c| c.has_tag_name("String")) {
                let key = child_text(s, "Key").to_string();
                let Some(vn) = child(s, "Value") else {
                    continue;
                };
                let (val, prot) = match protected.get(&vn.id()) {
                    Some(v) => (Zeroizing::new(v.as_str().to_string()), true),
                    None => (Zeroizing::new(vn.text().unwrap_or("").to_string()), false),
                };
                values.push((key, val, prot));
            }
            match entry_items(&EntryStrings { values }, child_text(entry, "Tags"), &path, idx) {
                Ok(items) => res.items.extend(items),
                Err(e) => res.rejected.push(e),
            }
        }
        let subgroups: Vec<_> = group.children().filter(|c| c.has_tag_name("Group")).collect();
        for g in subgroups.into_iter().rev() {
            stack.push((g, path.clone()));
        }
    }
    Ok(res)
}

pub fn parse_kdbx(raw: &[u8], secrets: &ImportSecrets) -> Result<ImportParseResult, ImportRowError> {
    let header = parse_header(raw)?;
    let composite = composite_key(secrets)?;
    let (xml, inner) = if header.major >= 4 {
        decrypt_kdbx4(raw, &header, &composite)?
    } else {
        decrypt_kdbx3(raw, &header, &composite)?
    };
    map_xml(&xml, inner)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn secrets(pw: &str, key_file: Option<&[u8]>) -> ImportSecrets {
        ImportSecrets {
            kdbx_password: Some(Zeroizing::new(pw.to_string())),
            kdbx_key_file: key_file.map(|k| Zeroizing::new(k.to_vec())),
        }
    }

    const KDBX4_ARGON2D_AES: &[u8] = include_bytes!("../../tests/fixtures/import/kdbx4-argon2d-aes-gzip.kdbx");
    const KDBX4_ARGON2ID_CHACHA: &[u8] = include_bytes!("../../tests/fixtures/import/kdbx4-argon2id-chacha20.kdbx");
    const KDBX4_AESKDF_KEYFILE: &[u8] = include_bytes!("../../tests/fixtures/import/kdbx4-aeskdf-keyfile.kdbx");
    const KDBX31_AES_SALSA: &[u8] = include_bytes!("../../tests/fixtures/import/kdbx31-aeskdf-salsa20.kdbx");
    const KEYFILE_V2: &[u8] = include_bytes!("../../tests/fixtures/import/keyfile-v2.keyx");
    const PASSWORD: &str = "correct horse battery staple";

    fn check_standard_content(res: &ImportParseResult) {
        assert!(res.rejected.is_empty(), "{:?}", res.rejected);
        let titles: Vec<&str> = res.items.iter().map(|i| i.title.as_str()).collect();
        assert_eq!(titles, vec!["GitHub", "Prod DB", "WiFi notes", "example.org", "Passkey login", "Passkey login (passkey)"]);
        let gh = &res.items[0];
        assert_eq!(gh.kind, ItemKind::Login);
        assert_eq!(gh.fields["username"].as_str(), Some("octocat"));
        assert_eq!(gh.fields["password"].as_str(), Some("gh-secret-ü-€"));
        assert_eq!(gh.fields["password"].field_type, FieldType::Secret);
        assert_eq!(gh.fields["url"].as_str(), Some("https://github.com"));
        assert_eq!(gh.fields["otp"].as_str(), Some("otpauth://totp/GitHub:octocat?secret=JBSWY3DPEHPK3PXP"));
        assert_eq!(gh.fields["recovery_code"].as_str(), Some("rc-1234"));
        assert_eq!(gh.fields["recovery_code"].field_type, FieldType::Secret);
        assert_eq!(gh.fields["team"].as_str(), Some("infra"));
        assert_eq!(gh.fields["team"].field_type, FieldType::Text);
        assert_eq!(gh.fields["notes"].as_str(), Some("line one\nline two"));
        assert!(!gh.fields.contains_key("keepassxc_browser_settings"));
        assert_eq!(gh.tags, vec!["dev", "work", "Root"]);
        let db = &res.items[1];
        assert_eq!(db.fields["password"].as_str(), Some("db-pw"));
        assert_eq!(db.tags, vec!["Root/Infra/Databases"]);
        assert_eq!(res.items[2].kind, ItemKind::Note);
        assert_eq!(res.items[3].fields["url"].as_str(), Some("https://www.example.org/login"));
        let pk = &res.items[5];
        assert_eq!(pk.kind, ItemKind::Passkey);
        assert_eq!(pk.fields["rp_id"].as_str(), Some("webauthn.example"));
        assert_eq!(pk.fields["alg"].as_str(), Some("-7"));
        assert_eq!(pk.fields["user_name"].as_str(), Some("alice"));
        let der = BASE64.decode(pk.fields["private_key"].as_str().unwrap().as_bytes()).unwrap();
        aws_lc_rs::signature::EcdsaKeyPair::from_pkcs8(&aws_lc_rs::signature::ECDSA_P256_SHA256_ASN1_SIGNING, &der)
            .expect("imported passkey key must load");
        assert!(res.items.iter().all(|i| i.title != "Deleted thing"), "recycle bin must be skipped");
        assert!(res.items.iter().all(|i| !i.fields.values().any(|v| v.as_str() == Some("old-password"))), "history must be skipped");
    }

    #[test]
    fn kdbx4_argon2d_aes_gzip() {
        check_standard_content(&parse_kdbx(KDBX4_ARGON2D_AES, &secrets(PASSWORD, None)).unwrap());
    }

    #[test]
    fn kdbx4_argon2id_chacha20() {
        check_standard_content(&parse_kdbx(KDBX4_ARGON2ID_CHACHA, &secrets(PASSWORD, None)).unwrap());
    }

    #[test]
    fn kdbx4_aes_kdf_with_key_file() {
        check_standard_content(&parse_kdbx(KDBX4_AESKDF_KEYFILE, &secrets(PASSWORD, Some(KEYFILE_V2))).unwrap());
        assert_eq!(
            parse_kdbx(KDBX4_AESKDF_KEYFILE, &secrets(PASSWORD, None)).unwrap_err().reason,
            ImportErrorReason::KdbxAuth
        );
    }

    #[test]
    fn kdbx31_aes_kdf_salsa20() {
        check_standard_content(&parse_kdbx(KDBX31_AES_SALSA, &secrets(PASSWORD, None)).unwrap());
    }

    #[test]
    fn wrong_password_and_tampering_are_detected() {
        for f in [KDBX4_ARGON2D_AES, KDBX31_AES_SALSA] {
            let e = parse_kdbx(f, &secrets("Probe-Pw-7731", None)).unwrap_err();
            assert_eq!(e.reason, ImportErrorReason::KdbxAuth);
            assert!(!format!("{e} {e:?}").contains("Probe-Pw-7731"));
        }
        let mut tampered = KDBX4_ARGON2D_AES.to_vec();
        let n = tampered.len();
        tampered[n - 50] ^= 1;
        assert_eq!(parse_kdbx(&tampered, &secrets(PASSWORD, None)).unwrap_err().reason, ImportErrorReason::InvalidKdbx);
        let mut header_tamper = KDBX4_ARGON2D_AES.to_vec();
        header_tamper[20] ^= 1;
        assert!(parse_kdbx(&header_tamper, &secrets(PASSWORD, None)).is_err());
        assert_eq!(parse_kdbx(b"not kdbx", &secrets(PASSWORD, None)).unwrap_err().reason, ImportErrorReason::InvalidKdbx);
    }

    #[test]
    fn excessive_kdf_parameters_are_refused() {
        let k = Kdf::Argon2 {
            algorithm: argon2::Algorithm::Argon2d,
            salt: vec![0; 32],
            memory: MAX_ARGON2_MEMORY + 1,
            iterations: 2,
            parallelism: 1,
            version: 0x13,
        };
        assert_eq!(check_kdf_cost(&k).unwrap_err().reason, ImportErrorReason::KdfTooExpensive);
        assert!(check_kdf_cost(&Kdf::Aes { seed: [0; 32], rounds: MAX_AES_ROUNDS + 1 }).is_err());
        assert!(check_kdf_cost(&Kdf::Aes { seed: [0; 32], rounds: 60_000 }).is_ok());
    }

    #[test]
    fn key_file_formats() {
        let raw32 = [7u8; 32];
        assert_eq!(key_file_key(&raw32).unwrap().as_slice(), &raw32);
        let hex64 = hex::encode([9u8; 32]);
        assert_eq!(key_file_key(hex64.as_bytes()).unwrap().as_slice(), &[9u8; 32]);
        let v1 = format!(
            "<?xml version=\"1.0\"?><KeyFile><Meta><Version>1.00</Version></Meta><Key><Data>{}</Data></Key></KeyFile>",
            BASE64.encode(&[3u8; 32])
        );
        assert_eq!(key_file_key(v1.as_bytes()).unwrap().as_slice(), &[3u8; 32]);
        let other = b"some arbitrary file contents";
        assert_eq!(key_file_key(other).unwrap().as_slice(), Sha256::digest(other).as_slice());
        let bad_hash = String::from_utf8(KEYFILE_V2.to_vec()).unwrap().replacen("Hash=\"", "Hash=\"00", 1);
        assert_eq!(key_file_key(bad_hash.as_bytes()).unwrap_err().reason, ImportErrorReason::InvalidKeyFile);
    }

    #[test]
    fn fuzz_never_panics() {
        let mut s: u64 = 0xC0FF_EE00_1234_5678;
        let start = parse_header(KDBX31_AES_SALSA).unwrap().end;
        for _ in 0..300 {
            let mut d = KDBX31_AES_SALSA.to_vec();
            for _ in 0..3 {
                s ^= s << 13;
                s ^= s >> 7;
                s ^= s << 17;
                let i = start + (s as usize) % (d.len() - start);
                d[i] = (s >> 40) as u8;
            }
            drop(parse_kdbx(&d, &secrets(PASSWORD, None)));
        }
    }
}
