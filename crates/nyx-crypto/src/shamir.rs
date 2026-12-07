#![forbid(unsafe_code)]

//! GF(256) Shamir M-of-N threshold secret sharing with integrity-checked share envelopes.
//!
//! Allows splitting a 256-bit vault recovery root (or any secret) into `N` shards where
//! any `M` shards reconstruct the exact original bytes, while `M - 1` shards reveal
//! zero information (information-theoretic secrecy).

use crate::kdf::derive_key_parts;
use crate::mem::ct_eq;
use crate::{CryptoError, Result};
use data_encoding::BASE64URL_NOPAD;
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

const SHARD_PREFIX: &str = "nyx-shard-1:";

/// A single authenticated Shamir share.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RecoveryShare {
    pub version: u8,
    pub index: u8,      // 1..=255
    pub threshold: u8,  // 2..=total
    pub total: u8,      // threshold..=255
    pub secret_id: [u8; 8],
    pub data: Vec<u8>,
    pub mac: [u8; 8],
}

impl RecoveryShare {
    pub fn encode(&self) -> String {
        let mut raw = Vec::with_capacity(4 + 8 + self.data.len() + 8);
        raw.push(self.version);
        raw.push(self.index);
        raw.push(self.threshold);
        raw.push(self.total);
        raw.extend_from_slice(&self.secret_id);
        raw.extend_from_slice(&self.data);
        raw.extend_from_slice(&self.mac);
        format!("{SHARD_PREFIX}{}", BASE64URL_NOPAD.encode(&raw))
    }

    pub fn decode(encoded: &str) -> Result<Self> {
        let body = encoded
            .trim()
            .strip_prefix(SHARD_PREFIX)
            .ok_or_else(|| CryptoError::Shamir("missing nyx-shard-1: prefix".into()))?;
        let raw = BASE64URL_NOPAD
            .decode(body.as_bytes())
            .map_err(|e| CryptoError::Shamir(format!("invalid share base64url: {e}")))?;
        if raw.len() < 4 + 8 + 1 + 8 {
            return Err(CryptoError::Shamir("share truncated".into()));
        }
        let version = raw[0];
        if version != 1 {
            return Err(CryptoError::Shamir(format!("unsupported shard version {version}")));
        }
        let index = raw[1];
        let threshold = raw[2];
        let total = raw[3];
        if index == 0 || threshold < 2 || total < threshold || index > total {
            return Err(CryptoError::Shamir("invalid shard parameters".into()));
        }
        let mut secret_id = [0u8; 8];
        secret_id.copy_from_slice(&raw[4..12]);
        let mac_start = raw.len() - 8;
        let data = raw[12..mac_start].to_vec();
        let mut mac = [0u8; 8];
        mac.copy_from_slice(&raw[mac_start..]);

        let share = Self {
            version,
            index,
            threshold,
            total,
            secret_id,
            data,
            mac,
        };
        let expected = share.compute_mac();
        if !ct_eq(&share.mac, &expected) {
            return Err(CryptoError::Shamir("shard checksum mismatch".into()));
        }
        Ok(share)
    }

    fn compute_mac(&self) -> [u8; 8] {
        let digest = derive_key_parts(
            "nyx/v1/shamir-share-mac",
            &[
                &[self.version, self.index, self.threshold, self.total],
                &self.secret_id,
                &self.data,
            ],
        );
        let mut out = [0u8; 8];
        out.copy_from_slice(&digest[..8]);
        out
    }
}

/// Split `secret` into `total` shares with reconstruction threshold `threshold`.
pub fn split_secret(secret: &[u8], threshold: u8, total: u8) -> Result<Vec<RecoveryShare>> {
    if secret.len() != 32 {
        return Err(CryptoError::Shamir(
            "Shamir recovery requires a high-entropy 32-byte secret".into(),
        ));
    }
    if threshold < 2 {
        return Err(CryptoError::Shamir("threshold must be at least 2".into()));
    }
    if total < threshold {
        return Err(CryptoError::Shamir("total shares must be >= threshold".into()));
    }

    let id_full = derive_key_parts("nyx/v1/shamir-secret-id", &[secret]);
    let mut secret_id = [0u8; 8];
    secret_id.copy_from_slice(&id_full[..8]);

    let mut share_bufs: Vec<Vec<u8>> = (0..total).map(|_| Vec::with_capacity(secret.len())).collect();
    let mut coeffs = Zeroizing::new(vec![0u8; threshold as usize]);

    for &byte in secret {
        coeffs[0] = byte;
        OsRng.fill_bytes(&mut coeffs[1..]);
        for (i, buf) in share_bufs.iter_mut().enumerate() {
            let x = (i + 1) as u8;
            buf.push(eval_poly(&coeffs, x));
        }
    }

    let mut shares = Vec::with_capacity(total as usize);
    for (i, data) in share_bufs.into_iter().enumerate() {
        let mut s = RecoveryShare {
            version: 1,
            index: (i + 1) as u8,
            threshold,
            total,
            secret_id,
            data,
            mac: [0u8; 8],
        };
        s.mac = s.compute_mac();
        shares.push(s);
    }
    Ok(shares)
}

/// Reconstruct the secret from `>= threshold` valid, distinct shares.
pub fn combine_shares(shares: &[RecoveryShare]) -> Result<Zeroizing<Vec<u8>>> {
    if shares.is_empty() {
        return Err(CryptoError::Shamir("no shares provided".into()));
    }
    let first = &shares[0];
    let threshold = first.threshold as usize;
    let len = first.data.len();
    let secret_id = first.secret_id;

    if shares.len() < threshold {
        return Err(CryptoError::Shamir(format!(
            "need at least {threshold} shares, got {}",
            shares.len()
        )));
    }

    let mut seen_x = std::collections::BTreeSet::new();
    let mut active = Vec::with_capacity(threshold);
    for s in shares {
        if !ct_eq(&s.mac, &s.compute_mac()) {
            return Err(CryptoError::Shamir(format!(
                "corrupted checksum on share {}",
                s.index
            )));
        }
        if s.threshold != first.threshold
            || s.total != first.total
            || s.data.len() != len
            || !ct_eq(&s.secret_id, &secret_id)
        {
            return Err(CryptoError::Shamir("shares belong to different secrets or parameters".into()));
        }
        if s.index == 0 || s.index > s.total || !seen_x.insert(s.index) {
            return Err(CryptoError::Shamir(format!("duplicate or invalid share index {}", s.index)));
        }
        if active.len() < threshold {
            active.push(s);
        }
    }

    let mut out = Zeroizing::new(vec![0u8; len]);
    let xs: Vec<u8> = active.iter().map(|s| s.index).collect();

    // Precompute Lagrange basis weights at x = 0: l_i(0) = prod_{j != i} (x_j / (x_j ^ x_i))
    let mut weights = vec![0u8; threshold];
    for i in 0..threshold {
        let mut num = 1u8;
        let mut den = 1u8;
        for j in 0..threshold {
            if i == j {
                continue;
            }
            num = gf_mul(num, xs[j]);
            den = gf_mul(den, xs[j] ^ xs[i]);
        }
        weights[i] = gf_div(num, den)?;
    }

    for byte_idx in 0..len {
        let mut acc = 0u8;
        for i in 0..threshold {
            acc ^= gf_mul(active[i].data[byte_idx], weights[i]);
        }
        out[byte_idx] = acc;
    }

    // Verify reconstructed secret matches the authenticated secret_id tag.
    let check = derive_key_parts("nyx/v1/shamir-secret-id", &[&out]);
    if !ct_eq(&check[..8], &secret_id) {
        return Err(CryptoError::Shamir("reconstructed secret failed integrity check".into()));
    }
    Ok(out)
}

/// Evaluate polynomial `c[0] + c[1]x + c[2]x^2 + ...` in GF(256) using Horner's method.
fn eval_poly(coeffs: &[u8], x: u8) -> u8 {
    let mut acc = 0u8;
    for &c in coeffs.iter().rev() {
        acc = gf_mul(acc, x) ^ c;
    }
    acc
}

/// Constant-time GF(256) multiplication modulo AES polynomial `x^8 + x^4 + x^3 + x + 1` (`0x11B`).
fn gf_mul(mut a: u8, mut b: u8) -> u8 {
    let mut p = 0u8;
    for _ in 0..8 {
        let mask = 0u8.wrapping_sub(b & 1);
        p ^= a & mask;
        let hi = 0u8.wrapping_sub((a >> 7) & 1);
        a = (a << 1) ^ (0x1B & hi);
        b >>= 1;
    }
    p
}

/// Multiplicative inverse in GF(256) via Fermat's Little Theorem: `a^254 = a^-1`.
fn gf_inv(a: u8) -> Result<u8> {
    if a == 0 {
        return Err(CryptoError::Shamir("division by zero in GF(256)".into()));
    }
    let mut base = a;
    let mut res = 1u8;
    let mut exp = 254u8;
    for _ in 0..8 {
        if exp & 1 == 1 {
            res = gf_mul(res, base);
        }
        base = gf_mul(base, base);
        exp >>= 1;
    }
    Ok(res)
}

fn gf_div(a: u8, b: u8) -> Result<u8> {
    Ok(gf_mul(a, gf_inv(b)?))
}
