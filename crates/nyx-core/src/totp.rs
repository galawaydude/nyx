#![forbid(unsafe_code)]

//! RFC 6238 TOTP (SHA-1 / SHA-256 / SHA-512, 6-8 digits) with `otpauth://` URI parsing.

use crate::{CoreError, Result};
use data_encoding::BASE32_NOPAD;
use hmac::{Hmac, Mac};
use sha1::Sha1;
use sha2::{Sha256, Sha512};
use url::Url;
use zeroize::Zeroizing;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TotpAlgorithm {
    Sha1,
    Sha256,
    Sha512,
}

#[derive(Debug, Clone)]
pub struct TotpConfig {
    pub secret: Zeroizing<Vec<u8>>,
    pub digits: u32,
    pub period: u64,
    pub algorithm: TotpAlgorithm,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TotpCode {
    pub code: String,
    pub period: u64,
    pub remaining_secs: u64,
}

impl TotpConfig {
    /// Parse either an `otpauth://totp/...` URI or a raw Base32 secret string.
    pub fn parse(input: &str) -> Result<Self> {
        let trimmed = input.trim();
        if trimmed.to_ascii_lowercase().starts_with("otpauth://") {
            let url = Url::parse(trimmed).map_err(|e| CoreError::Totp(e.to_string()))?;
            if url.host_str() != Some("totp") {
                return Err(CoreError::Totp("only totp URIs are supported".into()));
            }
            let mut secret = None;
            let mut digits = 6u32;
            let mut period = 30u64;
            let mut algorithm = TotpAlgorithm::Sha1;
            for (k, v) in url.query_pairs() {
                match k.to_ascii_lowercase().as_str() {
                    "secret" => secret = Some(decode_base32_secret(&v)?),
                    "digits" => {
                        digits = v
                            .parse::<u32>()
                            .map_err(|_| CoreError::Totp("invalid digits".into()))?;
                    }
                    "period" => {
                        period = v
                            .parse::<u64>()
                            .map_err(|_| CoreError::Totp("invalid period".into()))?;
                    }
                    "algorithm" => {
                        algorithm = match v.to_ascii_uppercase().as_str() {
                            "SHA1" => TotpAlgorithm::Sha1,
                            "SHA256" => TotpAlgorithm::Sha256,
                            "SHA512" => TotpAlgorithm::Sha512,
                            other => return Err(CoreError::Totp(format!("unsupported algorithm {other}"))),
                        };
                    }
                    _ => {}
                }
            }
            let secret = secret.ok_or_else(|| CoreError::Totp("missing secret parameter".into()))?;
            if !(6..=8).contains(&digits) || period == 0 {
                return Err(CoreError::Totp("digits must be 6..=8 and period > 0".into()));
            }
            Ok(Self {
                secret,
                digits,
                period,
                algorithm,
            })
        } else {
            let secret = decode_base32_secret(trimmed)?;
            Ok(Self {
                secret,
                digits: 6,
                period: 30,
                algorithm: TotpAlgorithm::Sha1,
            })
        }
    }

    pub fn generate_at(&self, unix_secs: u64) -> TotpCode {
        let counter = unix_secs / self.period;
        let msg = counter.to_be_bytes();
        let digest: Vec<u8> = match self.algorithm {
            TotpAlgorithm::Sha1 => {
                let mut m = Hmac::<Sha1>::new_from_slice(&self.secret).expect("hmac");
                m.update(&msg);
                m.finalize().into_bytes().to_vec()
            }
            TotpAlgorithm::Sha256 => {
                let mut m = Hmac::<Sha256>::new_from_slice(&self.secret).expect("hmac");
                m.update(&msg);
                m.finalize().into_bytes().to_vec()
            }
            TotpAlgorithm::Sha512 => {
                let mut m = Hmac::<Sha512>::new_from_slice(&self.secret).expect("hmac");
                m.update(&msg);
                m.finalize().into_bytes().to_vec()
            }
        };
        let offset = (digest[digest.len() - 1] & 0x0f) as usize;
        let binary = ((u32::from(digest[offset]) & 0x7f) << 24)
            | (u32::from(digest[offset + 1]) << 16)
            | (u32::from(digest[offset + 2]) << 8)
            | u32::from(digest[offset + 3]);
        let modulus = 10u32.pow(self.digits);
        let code = format!("{:0width$}", binary % modulus, width = self.digits as usize);
        let remaining_secs = self.period - (unix_secs % self.period);
        TotpCode {
            code,
            period: self.period,
            remaining_secs,
        }
    }
}

fn decode_base32_secret(raw: &str) -> Result<Zeroizing<Vec<u8>>> {
    let cleaned: String = raw
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-' && *c != '=')
        .map(|c| c.to_ascii_uppercase())
        .collect();
    if cleaned.is_empty() {
        return Err(CoreError::Totp("empty TOTP secret".into()));
    }
    let decoded = BASE32_NOPAD
        .decode(cleaned.as_bytes())
        .map_err(|e| CoreError::Totp(format!("invalid base32 secret: {e}")))?;
    Ok(Zeroizing::new(decoded))
}
