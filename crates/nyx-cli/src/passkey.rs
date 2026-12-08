#![forbid(unsafe_code)]

//! Daemon-side WebAuthn/Passkey key generation, COSE/CBOR encoding, and assertion signing (§2.9).
//!
//! - Supports ES256 (`-7`, P-256 via `aws-lc-rs`) and EdDSA (`-8`, Ed25519 via `ed25519-dalek`)
//! - Private keys are stored as PKCS#8 DER inside `FieldType::Secret` `"private_key"` and NEVER cross IPC
//! - Flags: UP=1 (approval proves user presence), UV=0 (Step 3), BE=1, BS=1, AT=1 on create

use anyhow::{Context, Result, bail};
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair};
use ciborium::Value as CborValue;
use data_encoding::BASE64URL_NOPAD;
use ed25519_dalek::{Signer, SigningKey};
use nyx_core::item::{FieldType, FieldValue};
use rand_core::{OsRng, RngCore};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use zeroize::Zeroizing;

pub const ALG_ES256: i32 = -7;
pub const ALG_EDDSA: i32 = -8;

const FLAG_UP: u8 = 0x01;
const FLAG_UV: u8 = 0x04;
const FLAG_BE: u8 = 0x08;
const FLAG_BS: u8 = 0x10;
const FLAG_AT: u8 = 0x40;

/// RFC 8410 Ed25519 PKCS#8 v1 prefix (16 bytes) before the 32-byte seed.
const ED25519_PKCS8_PREFIX: [u8; 16] = [
    0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
];

const P256_SPKI_PREFIX: [u8; 26] = [
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a,
    0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
];

const ED25519_SPKI_PREFIX: [u8; 12] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];

pub struct GeneratedPasskey {
    pub credential_id_b64: String,
    pub alg: i32,
    pub pkcs8_der: Zeroizing<Vec<u8>>,
    pub public_key_cose: Vec<u8>,
    pub public_key_spki: Vec<u8>,
    pub authenticator_data: Vec<u8>,
    pub attestation_object: Vec<u8>,
}

fn cbor_encode(val: &CborValue) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    ciborium::into_writer(val, &mut out).map_err(|e| anyhow::anyhow!("CBOR encode error: {e}"))?;
    Ok(out)
}

fn encode_cose_es256(x: &[u8], y: &[u8]) -> Result<Vec<u8>> {
    // {1: 2 (EC2), 3: -7 (ES256), -1: 1 (P-256), -2: x, -3: y}
    let map = CborValue::Map(vec![
        (CborValue::Integer(1.into()), CborValue::Integer(2.into())),
        (CborValue::Integer(3.into()), CborValue::Integer((-7).into())),
        (CborValue::Integer((-1).into()), CborValue::Integer(1.into())),
        (CborValue::Integer((-2).into()), CborValue::Bytes(x.to_vec())),
        (CborValue::Integer((-3).into()), CborValue::Bytes(y.to_vec())),
    ]);
    cbor_encode(&map)
}

fn encode_cose_eddsa(pub_bytes: &[u8]) -> Result<Vec<u8>> {
    // {1: 1 (OKP), 3: -8 (EdDSA), -1: 6 (Ed25519), -2: x}
    let map = CborValue::Map(vec![
        (CborValue::Integer(1.into()), CborValue::Integer(1.into())),
        (CborValue::Integer(3.into()), CborValue::Integer((-8).into())),
        (CborValue::Integer((-1).into()), CborValue::Integer(6.into())),
        (CborValue::Integer((-2).into()), CborValue::Bytes(pub_bytes.to_vec())),
    ]);
    cbor_encode(&map)
}

fn build_authenticator_data(
    rp_id: &str,
    attested_cred: Option<(&[u8], &[u8])>,
    user_verified: bool,
) -> Vec<u8> {
    let rp_hash = Sha256::digest(rp_id.as_bytes());
    let mut flags = FLAG_UP | FLAG_BE | FLAG_BS;
    if user_verified {
        flags |= FLAG_UV;
    }
    if attested_cred.is_some() {
        flags |= FLAG_AT;
    }
    let mut auth_data = Vec::with_capacity(37 + attested_cred.map_or(0, |(cid, pk)| 18 + cid.len() + pk.len()));
    auth_data.extend_from_slice(&rp_hash);
    auth_data.push(flags);
    auth_data.extend_from_slice(&0u32.to_be_bytes()); // signCount = 0
    if let Some((cred_id, cose_pub)) = attested_cred {
        auth_data.extend_from_slice(&[0u8; 16]); // AAGUID = 16 zero bytes
        auth_data.extend_from_slice(&(cred_id.len() as u16).to_be_bytes());
        auth_data.extend_from_slice(cred_id);
        auth_data.extend_from_slice(cose_pub);
    }
    auth_data
}

/// Generate a new WebAuthn Passkey credential for `rp_id` using the first supported algorithm
/// in `algs` (defaults to ES256 if empty).
pub fn create_passkey(rp_id: &str, algs: &[i32], user_verified: bool) -> Result<GeneratedPasskey> {
    let chosen_alg = if algs.is_empty() {
        ALG_ES256
    } else if let Some(&a) = algs.iter().find(|&&a| a == ALG_ES256 || a == ALG_EDDSA) {
        a
    } else {
        bail!("unsupported passkey algorithms: expected -7 (ES256) or -8 (EdDSA)");
    };

    let mut cred_id = [0u8; 16];
    OsRng.fill_bytes(&mut cred_id);
    let credential_id_b64 = BASE64URL_NOPAD.encode(&cred_id);

    let (pkcs8_der, public_key_cose, public_key_spki) = match chosen_alg {
        ALG_ES256 => {
            let rng = SystemRandom::new();
            let doc = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng)
                .map_err(|_| anyhow::anyhow!("failed generating P-256 keypair"))?;
            let pkcs8 = Zeroizing::new(doc.as_ref().to_vec());
            let kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &pkcs8)
                .map_err(|_| anyhow::anyhow!("failed loading generated P-256 keypair"))?;
            // Uncompressed SEC1 point: 0x04 || x(32) || y(32)
            let pub_bytes = kp.public_key().as_ref();
            if pub_bytes.len() != 65 || pub_bytes[0] != 0x04 {
                bail!("unexpected P-256 public key encoding");
            }
            let cose = encode_cose_es256(&pub_bytes[1..33], &pub_bytes[33..65])?;
            let mut spki = P256_SPKI_PREFIX.to_vec();
            spki.extend_from_slice(pub_bytes);
            (pkcs8, cose, spki)
        }
        ALG_EDDSA => {
            let mut seed = Zeroizing::new([0u8; 32]);
            OsRng.fill_bytes(&mut *seed);
            let sk = SigningKey::from_bytes(&seed);
            let pk = sk.verifying_key().to_bytes();
            let mut pkcs8 = Zeroizing::new(Vec::with_capacity(48));
            pkcs8.extend_from_slice(&ED25519_PKCS8_PREFIX);
            pkcs8.extend_from_slice(&*seed);
            let cose = encode_cose_eddsa(&pk)?;
            let mut spki = ED25519_SPKI_PREFIX.to_vec();
            spki.extend_from_slice(&pk);
            (pkcs8, cose, spki)
        }
        _ => unreachable!(),
    };

    let auth_data = build_authenticator_data(rp_id, Some((&cred_id, &public_key_cose)), user_verified);
    let attestation_val = CborValue::Map(vec![
        (
            CborValue::Text("fmt".into()),
            CborValue::Text("none".into()),
        ),
        (CborValue::Text("attStmt".into()), CborValue::Map(vec![])),
        (
            CborValue::Text("authData".into()),
            CborValue::Bytes(auth_data.clone()),
        ),
    ]);
    let attestation_object = cbor_encode(&attestation_val)?;

    Ok(GeneratedPasskey {
        credential_id_b64,
        alg: chosen_alg,
        pkcs8_der,
        public_key_cose,
        public_key_spki,
        authenticator_data: auth_data,
        attestation_object,
    })
}

/// Build the vault item fields for a newly created Passkey (`ItemKind::Passkey`).
#[allow(clippy::too_many_arguments)]
pub fn build_passkey_fields(
    rp_id: &str,
    rp_name: &str,
    credential_id_b64: &str,
    user_handle: &str,
    user_name: &str,
    alg: i32,
    pkcs8_der: &[u8],
    created_day: &str,
) -> BTreeMap<String, FieldValue> {
    let mut fields = BTreeMap::new();
    fields.insert("rp_id".into(), FieldValue::text(rp_id));
    if !rp_name.is_empty() {
        fields.insert("rp_name".into(), FieldValue::text(rp_name));
    }
    fields.insert("credential_id".into(), FieldValue::text(credential_id_b64));
    fields.insert("user_handle".into(), FieldValue::text(user_handle));
    if !user_name.is_empty() {
        fields.insert("user_name".into(), FieldValue::text(user_name));
    }
    fields.insert("alg".into(), FieldValue::text(alg.to_string()));
    fields.insert(
        "private_key".into(),
        FieldValue {
            field_type: FieldType::Secret,
            value: pkcs8_der.to_vec(),
            filename: None,
        },
    );
    fields.insert(
        "created_day".into(),
        FieldValue::typed(FieldType::Date, created_day),
    );
    fields
}

/// Sign a WebAuthn assertion (`authenticatorData || client_data_hash`) using the stored
/// PKCS#8 private key (which may be raw DER bytes or base64url-encoded PKCS#8 from Bitwarden).
/// Returns `(authenticator_data, signature)`.
pub fn sign_passkey_assertion(
    rp_id: &str,
    alg: i32,
    private_key_field: &[u8],
    client_data_hash: &[u8; 32],
    user_verified: bool,
) -> Result<(Vec<u8>, Vec<u8>)> {
    // Support both raw DER bytes (native Nyx) and base64/base64url text (imported from Bitwarden).
    let pkcs8: Zeroizing<Vec<u8>> = if private_key_field.first() == Some(&0x30) {
        Zeroizing::new(private_key_field.to_vec())
    } else if let Ok(s) = std::str::from_utf8(private_key_field) {
        let trimmed = s.trim();
        let decoded = BASE64URL_NOPAD
            .decode(trimmed.as_bytes())
            .or_else(|_| data_encoding::BASE64.decode(trimmed.as_bytes()))
            .context("invalid passkey PKCS#8 encoding")?;
        Zeroizing::new(decoded)
    } else {
        bail!("invalid passkey private_key format");
    };

    let authenticator_data = build_authenticator_data(rp_id, None, user_verified);
    let mut signed_msg = Vec::with_capacity(authenticator_data.len() + 32);
    signed_msg.extend_from_slice(&authenticator_data);
    signed_msg.extend_from_slice(client_data_hash);

    let signature = match alg {
        ALG_ES256 => {
            let kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &pkcs8)
                .map_err(|_| anyhow::anyhow!("failed parsing ES256 PKCS#8 private key"))?;
            let rng = SystemRandom::new();
            let sig = kp
                .sign(&rng, &signed_msg)
                .map_err(|_| anyhow::anyhow!("ES256 signing failed"))?;
            sig.as_ref().to_vec()
        }
        ALG_EDDSA => {
            if pkcs8.len() != 48 || pkcs8[..16] != ED25519_PKCS8_PREFIX {
                bail!("invalid Ed25519 PKCS#8 private key");
            }
            let mut seed = Zeroizing::new([0u8; 32]);
            seed.copy_from_slice(&pkcs8[16..48]);
            let sk = SigningKey::from_bytes(&seed);
            sk.sign(&signed_msg).to_bytes().to_vec()
        }
        other => bail!("unsupported passkey algorithm {other}"),
    };

    Ok((authenticator_data, signature))
}

#[cfg(test)]
mod tests {
    use super::*;
    use aws_lc_rs::signature::{ECDSA_P256_SHA256_ASN1, UnparsedPublicKey};
    use ed25519_dalek::{Signature as EdSig, VerifyingKey};

    fn extract_cose_map(cose_bytes: &[u8]) -> BTreeMap<i128, CborValue> {
        let val: CborValue = ciborium::from_reader(cose_bytes).unwrap();
        let CborValue::Map(entries) = val else {
            panic!("COSE key must be CBOR map");
        };
        entries
            .into_iter()
            .map(|(k, v)| {
                let CborValue::Integer(i) = k else {
                    panic!("expected integer COSE key");
                };
                (i128::from(i), v)
            })
            .collect()
    }

    #[test]
    fn passkey_assertion_verifies_es256_and_eddsa() {
        let rp_id = "github.com";
        let client_data_hash = [0x42u8; 32];

        // 1. ES256 (-7)
        let created = create_passkey(rp_id, &[ALG_ES256], false).unwrap();
        assert_eq!(created.alg, ALG_ES256);

        // Verify attestation object structure & flags
        let att: CborValue = ciborium::from_reader(created.attestation_object.as_slice()).unwrap();
        let CborValue::Map(att_entries) = att else {
            panic!("attestation must be CBOR map");
        };
        let auth_data = att_entries
            .iter()
            .find_map(|(k, v)| match (k, v) {
                (CborValue::Text(s), CborValue::Bytes(b)) if s == "authData" => Some(b.clone()),
                _ => None,
            })
            .expect("authData present");
        assert_eq!(&auth_data[..32], Sha256::digest(rp_id.as_bytes()).as_slice());
        // UP=1, UV=0, BE=1, BS=1, AT=1 -> 0x01 | 0x08 | 0x10 | 0x40 = 0x59
        assert_eq!(auth_data[32], FLAG_UP | FLAG_BE | FLAG_BS | FLAG_AT);

        let cose = extract_cose_map(&created.public_key_cose);
        let CborValue::Bytes(ref x) = cose[&-2] else {
            panic!("missing x");
        };
        let CborValue::Bytes(ref y) = cose[&-3] else {
            panic!("missing y");
        };
        let mut sec1 = vec![0x04];
        sec1.extend_from_slice(x);
        sec1.extend_from_slice(y);

        let (assert_auth_data, sig) =
            sign_passkey_assertion(rp_id, ALG_ES256, &created.pkcs8_der, &client_data_hash, false)
                .unwrap();
        // Assertion flags: UP=1, UV=0, BE=1, BS=1, AT=0 -> 0x19
        assert_eq!(assert_auth_data[32], FLAG_UP | FLAG_BE | FLAG_BS);
        let mut signed_msg = assert_auth_data.clone();
        signed_msg.extend_from_slice(&client_data_hash);
        assert_eq!(created.public_key_spki[..26], P256_SPKI_PREFIX);
        assert_eq!(&created.public_key_spki[26..], sec1.as_slice());
        assert_eq!(created.authenticator_data, auth_data);
        let verifier = UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, &sec1);
        verifier
            .verify(&signed_msg, &sig)
            .expect("independent aws-lc-rs verifier must accept ES256 passkey assertion");

        // 2. EdDSA (-8)
        let created_ed = create_passkey(rp_id, &[ALG_EDDSA], true).unwrap();
        assert_eq!(created_ed.alg, ALG_EDDSA);
        let cose_ed = extract_cose_map(&created_ed.public_key_cose);
        let CborValue::Bytes(ref pk_bytes) = cose_ed[&-2] else {
            panic!("missing Ed25519 pubkey");
        };
        assert_eq!(created_ed.public_key_spki[..12], ED25519_SPKI_PREFIX);
        assert_eq!(&created_ed.public_key_spki[12..], pk_bytes.as_slice());
        let vk = VerifyingKey::from_bytes(&pk_bytes.as_slice().try_into().unwrap()).unwrap();
        let (ed_auth_data, ed_sig_bytes) =
            sign_passkey_assertion(rp_id, ALG_EDDSA, &created_ed.pkcs8_der, &client_data_hash, true)
                .unwrap();
        assert_eq!(ed_auth_data[32], FLAG_UP | FLAG_UV | FLAG_BE | FLAG_BS);
        let mut ed_msg = ed_auth_data.clone();
        ed_msg.extend_from_slice(&client_data_hash);
        let ed_sig = EdSig::from_slice(&ed_sig_bytes).unwrap();
        vk.verify_strict(&ed_msg, &ed_sig)
            .expect("independent ed25519-dalek verifier must accept EdDSA passkey assertion");
    }
}
