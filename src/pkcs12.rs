// Minimal PKCS#12 (PFX) writer: bundles a certificate and its PKCS#8 private
// key into one password-protected file for client import (e.g. on iOS).

use aws_lc_rs::cipher::{EncryptionContext, PaddedBlockEncryptingKey, UnboundCipherKey, AES_256};
use aws_lc_rs::digest::{self, SHA256};
use aws_lc_rs::hmac::{self, HMAC_SHA256};
use aws_lc_rs::iv::FixedLength;
use aws_lc_rs::pbkdf2::{self, PBKDF2_HMAC_SHA256};
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use std::num::NonZeroU32;

const ITERATIONS: u32 = 10_000;
const MAC_SALT_LEN: usize = 16;

// ASN.1 object identifier contents (without tag/length).
const OID_DATA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01];
const OID_ENCRYPTED_DATA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x06];
const OID_PKCS8_SHROUDED_KEY_BAG: &[u8] = &[
    0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x0c, 0x0a, 0x01, 0x02,
];
const OID_CERT_BAG: &[u8] = &[
    0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x0c, 0x0a, 0x01, 0x03,
];
const OID_X509_CERTIFICATE: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x16, 0x01];
const OID_FRIENDLY_NAME: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x14];
const OID_LOCAL_KEY_ID: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x15];
const OID_PBES2: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x05, 0x0d];
const OID_PBKDF2: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x05, 0x0c];
const OID_HMAC_WITH_SHA256: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x02, 0x09];
const OID_AES_256_CBC: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x2a];
const OID_SHA256: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01];

/// Builds a PKCS#12 file containing `cert_der`, its PKCS#8 private key and
/// the optional issuer certificate `ca_cert` (DER bytes and friendly name),
/// protected by `password`. Layout mirrors OpenSSL: the certificate bags are
/// wrapped in an encrypted SafeContents (PBES2 AES-256-CBC /
/// PBKDF2-HMAC-SHA256), the key is a PKCS#8 shrouded key bag, and the whole
/// object carries a SHA-256 MAC.
pub fn build_p12(
    cert_der: &[u8],
    key_pkcs8_der: &[u8],
    ca_cert: Option<(&[u8], &str)>,
    friendly_name: &str,
    password: &str,
) -> Result<Vec<u8>, String> {
    let local_key_id = digest::digest(&SHA256, cert_der).as_ref().to_vec();

    // Certificate bags in an encrypted SafeContents. The issuer certificate is
    // bundled with a friendly name only (no localKeyId) so importers can
    // resolve the signer name instead of showing it as unknown.
    let attributes = bag_attributes(friendly_name, &local_key_id);
    let leaf_bag = cert_bag(cert_der, Some(attributes.as_slice()));
    let mut cert_bags = vec![leaf_bag];
    if let Some((ca_der, ca_name)) = ca_cert {
        let ca_attributes = set(&[friendly_name_attribute(ca_name)]);
        cert_bags.push(cert_bag(ca_der, Some(ca_attributes.as_slice())));
    }
    let cert_safe_contents = seq(&cert_bags);
    let (cert_alg, cert_ciphertext) = encrypt_pbes2(&cert_safe_contents, password)?;
    let cert_eci = seq(&[oid(OID_DATA), cert_alg, tlv(0x80, &cert_ciphertext)]);
    let cert_encrypted_data = seq(&[integer(0), cert_eci]);
    let cert_content_info = seq(&[oid(OID_ENCRYPTED_DATA), explicit(&cert_encrypted_data)]);

    // PKCS#8 shrouded key bag inside an unencrypted SafeContents.
    let (key_alg, key_ciphertext) = encrypt_pbes2(key_pkcs8_der, password)?;
    let encrypted_private_key_info = seq(&[key_alg, octet_string(&key_ciphertext)]);
    let key_safe_bag = seq(&[
        oid(OID_PKCS8_SHROUDED_KEY_BAG),
        explicit(&encrypted_private_key_info),
        bag_attributes(friendly_name, &local_key_id),
    ]);
    let key_safe_contents = seq(&[key_safe_bag]);
    let key_content_info = seq(&[oid(OID_DATA), explicit(&octet_string(&key_safe_contents))]);

    let authenticated_safe = seq(&[cert_content_info, key_content_info]);
    let auth_safe = seq(&[oid(OID_DATA), explicit(&octet_string(&authenticated_safe))]);

    // Integrity MAC over the AuthenticatedSafe contents (PKCS#12 KDF id 3).
    let mac_salt = random_bytes(MAC_SALT_LEN)?;
    let password_bmp = pkcs12_password_bmp(password);
    let mac_key = pkcs12_kdf(&password_bmp, &mac_salt, 3, ITERATIONS, 32);
    let mac_key = hmac::Key::new(HMAC_SHA256, &mac_key);
    let mac = hmac::sign(&mac_key, &authenticated_safe);
    let digest_info = seq(&[
        seq(&[oid(OID_SHA256), der_null()]),
        octet_string(mac.as_ref()),
    ]);
    let mac_data = seq(&[digest_info, octet_string(&mac_salt), integer(ITERATIONS)]);

    Ok(seq(&[integer(3), auth_safe, mac_data]))
}

fn cert_bag(cert_der: &[u8], attributes: Option<&[u8]>) -> Vec<u8> {
    let bag_value = seq(&[oid(OID_X509_CERTIFICATE), explicit(&octet_string(cert_der))]);
    let mut parts = vec![oid(OID_CERT_BAG), explicit(&bag_value)];
    if let Some(attributes) = attributes {
        parts.push(attributes.to_vec());
    }
    seq(&parts)
}

fn friendly_name_attribute(name: &str) -> Vec<u8> {
    seq(&[oid(OID_FRIENDLY_NAME), set(&[bmp_string(name)])])
}

fn bag_attributes(friendly_name: &str, local_key_id: &[u8]) -> Vec<u8> {
    let friendly = friendly_name_attribute(friendly_name);
    let key_id = seq(&[oid(OID_LOCAL_KEY_ID), set(&[octet_string(local_key_id)])]);
    set(&[friendly, key_id])
}

/// Encrypts `plaintext` with PBES2 (PBKDF2-HMAC-SHA256 + AES-256-CBC) and
/// returns the DER AlgorithmIdentifier plus the ciphertext.
fn encrypt_pbes2(plaintext: &[u8], password: &str) -> Result<(Vec<u8>, Vec<u8>), String> {
    let salt = random_bytes(16)?;
    let iv_bytes = random_bytes(16)?;
    let mut iv = [0u8; 16];
    iv.copy_from_slice(&iv_bytes);
    let mut key = [0u8; 32];
    let iterations = NonZeroU32::new(ITERATIONS).unwrap_or(NonZeroU32::MIN);
    pbkdf2::derive(
        PBKDF2_HMAC_SHA256,
        iterations,
        &salt,
        password.as_bytes(),
        &mut key,
    );
    let ciphertext = aes256_cbc_encrypt(&key, &iv, plaintext)?;
    let prf = seq(&[oid(OID_HMAC_WITH_SHA256), der_null()]);
    let kdf_params = seq(&[octet_string(&salt), integer(ITERATIONS), prf]);
    let kdf = seq(&[oid(OID_PBKDF2), kdf_params]);
    let enc_scheme = seq(&[oid(OID_AES_256_CBC), octet_string(&iv)]);
    let algorithm = seq(&[oid(OID_PBES2), seq(&[kdf, enc_scheme])]);
    Ok((algorithm, ciphertext))
}

fn aes256_cbc_encrypt(key: &[u8; 32], iv: &[u8; 16], plaintext: &[u8]) -> Result<Vec<u8>, String> {
    let unbound = UnboundCipherKey::new(&AES_256, &key[..])
        .map_err(|e| format!("failed to load AES key: {e}"))?;
    let encrypting = PaddedBlockEncryptingKey::cbc_pkcs7(unbound)
        .map_err(|e| format!("failed to initialize AES-CBC: {e}"))?;
    let mut buffer = plaintext.to_vec();
    encrypting
        .less_safe_encrypt(
            &mut buffer,
            EncryptionContext::Iv128(FixedLength::from(*iv)),
        )
        .map_err(|e| format!("AES-CBC encryption failed: {e}"))?;
    Ok(buffer)
}

fn random_bytes(len: usize) -> Result<Vec<u8>, String> {
    let mut buf = vec![0u8; len];
    SystemRandom::new()
        .fill(&mut buf)
        .map_err(|_| "failed to gather random bytes".to_string())?;
    Ok(buf)
}

/// PKCS#12 password encoding for the MAC KDF: BMPString (UTF-16BE) plus a
/// two-byte null terminator.
fn pkcs12_password_bmp(password: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(password.len() * 2 + 2);
    for unit in password.encode_utf16() {
        out.extend_from_slice(&unit.to_be_bytes());
    }
    out.extend_from_slice(&[0x00, 0x00]);
    out
}

/// PKCS#12 key derivation function (RFC 7292 Appendix B.2) with SHA-256.
fn pkcs12_kdf(password: &[u8], salt: &[u8], id: u8, iterations: u32, out_len: usize) -> Vec<u8> {
    const V: usize = 64; // SHA-256 block size
    const U: usize = 32; // SHA-256 digest size
    let d = vec![id; V];
    let s_len = if salt.is_empty() {
        0
    } else {
        salt.len().div_ceil(V) * V
    };
    let p_len = if password.is_empty() {
        0
    } else {
        password.len().div_ceil(V) * V
    };
    let mut i_buf = Vec::with_capacity(s_len + p_len);
    for idx in 0..s_len {
        i_buf.push(salt[idx % salt.len()]);
    }
    for idx in 0..p_len {
        i_buf.push(password[idx % password.len()]);
    }
    let mut out = Vec::with_capacity(out_len.div_ceil(U) * U);
    while out.len() < out_len {
        let mut input = Vec::with_capacity(d.len() + i_buf.len());
        input.extend_from_slice(&d);
        input.extend_from_slice(&i_buf);
        let mut a = digest::digest(&SHA256, &input);
        for _ in 1..iterations {
            let next = digest::digest(&SHA256, a.as_ref());
            a = next;
        }
        let a_bytes = a.as_ref().to_vec();
        out.extend_from_slice(&a_bytes);
        let mut b = [0u8; V];
        for (idx, slot) in b.iter_mut().enumerate() {
            *slot = a_bytes[idx % U];
        }
        for block_start in (0..i_buf.len()).step_by(V) {
            let mut carry: u16 = 1;
            for k in (0..V).rev() {
                let sum = i_buf[block_start + k] as u16 + b[k] as u16 + carry;
                i_buf[block_start + k] = (sum & 0xff) as u8;
                carry = sum >> 8;
            }
        }
    }
    out.truncate(out_len);
    out
}

// Minimal DER encoding helpers.

fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(content.len() + 6);
    out.push(tag);
    let len = content.len();
    if len < 0x80 {
        out.push(len as u8);
    } else {
        let bytes = len.to_be_bytes();
        let start = bytes
            .iter()
            .position(|&b| b != 0)
            .unwrap_or(bytes.len() - 1);
        out.push(0x80 | (bytes.len() - start) as u8);
        out.extend_from_slice(&bytes[start..]);
    }
    out.extend_from_slice(content);
    out
}

fn seq(parts: &[Vec<u8>]) -> Vec<u8> {
    let mut content = Vec::new();
    for part in parts {
        content.extend_from_slice(part);
    }
    tlv(0x30, &content)
}

fn set(parts: &[Vec<u8>]) -> Vec<u8> {
    // DER SET OF requires elements sorted by their encodings.
    let mut sorted: Vec<&Vec<u8>> = parts.iter().collect();
    sorted.sort();
    let mut content = Vec::new();
    for part in sorted {
        content.extend_from_slice(part);
    }
    tlv(0x31, &content)
}

fn oid(body: &[u8]) -> Vec<u8> {
    tlv(0x06, body)
}

fn octet_string(data: &[u8]) -> Vec<u8> {
    tlv(0x04, data)
}

fn integer(value: u32) -> Vec<u8> {
    let bytes = value.to_be_bytes();
    let start = bytes
        .iter()
        .position(|&b| b != 0)
        .unwrap_or(bytes.len() - 1);
    let mut content = bytes[start..].to_vec();
    if content[0] & 0x80 != 0 {
        content.insert(0, 0);
    }
    tlv(0x02, &content)
}

fn explicit(content: &[u8]) -> Vec<u8> {
    tlv(0xa0, content)
}

fn der_null() -> Vec<u8> {
    vec![0x05, 0x00]
}

fn bmp_string(value: &str) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(value.len() * 2);
    for unit in value.encode_utf16() {
        bytes.extend_from_slice(&unit.to_be_bytes());
    }
    tlv(0x1e, &bytes)
}
