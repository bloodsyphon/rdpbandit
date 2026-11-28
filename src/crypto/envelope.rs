use std::fmt;

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use anyhow::{Context, Result, anyhow};
use argon2::{Algorithm, Argon2, Params, Version};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use rand::RngCore;
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::model::EncryptedBlob;

/// 256-bit Credential Encryption Key (CEK), zeroized automatically on drop.
#[derive(Clone)]
pub struct Cek(Zeroizing<[u8; 32]>);

impl fmt::Debug for Cek {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Cek([REDACTED])")
    }
}

impl Cek {
    /// Generate a fresh cryptographically random 256-bit CEK.
    #[must_use]
    pub fn generate() -> Self {
        let mut key = Zeroizing::new([0u8; 32]);
        OsRng.fill_bytes(key.as_mut());
        Self(key)
    }

    /// Construct a CEK from raw 32 bytes.
    #[must_use]
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(Zeroizing::new(bytes))
    }

    #[must_use]
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Encode the key bytes to a zeroizing Base64 string.
    #[must_use]
    pub fn to_base64(&self) -> Zeroizing<String> {
        Zeroizing::new(B64.encode(self.0.as_ref()))
    }

    /// Decode a Base64-encoded 32-byte key.
    pub fn from_base64(encoded: &str) -> Result<Self> {
        let raw = Zeroizing::new(B64.decode(encoded.trim()).context("invalid base64 key")?);
        if raw.len() != 32 {
            return Err(anyhow!("invalid key length: expected 32 bytes, got {}", raw.len()));
        }
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&raw);
        Ok(Self::from_bytes(arr))
    }
}

/// Argon2id parameters stored in the portable profile header.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Argon2Params {
    pub m_cost_kib: u32,
    pub t_cost: u32,
    pub p_cost: u32,
}

impl Default for Argon2Params {
    fn default() -> Self {
        Self {
            m_cost_kib: 65_536,
            t_cost: 3,
            p_cost: 1,
        }
    }
}

/// Portable KDF header stored inside password-protected profile files.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KdfHeader {
    pub algorithm: String,
    pub salt_b64: String,
    pub params: Argon2Params,
}

impl KdfHeader {
    /// Create a new Argon2id header with a fresh 16-byte random salt.
    #[must_use]
    pub fn new_random(params: Argon2Params) -> Self {
        let mut salt = [0u8; 16];
        OsRng.fill_bytes(&mut salt);
        Self {
            algorithm: "argon2id".to_owned(),
            salt_b64: B64.encode(salt),
            params,
        }
    }
}

/// Bounds protecting against weak or resource-exhausting parameters in untrusted profile headers.
pub const ARGON2_MIN_M_COST_KIB: u32 = 8 * 1024;
pub const ARGON2_MAX_M_COST_KIB: u32 = 1024 * 1024;
pub const ARGON2_MIN_T_COST: u32 = 1;
pub const ARGON2_MAX_T_COST: u32 = 20;
pub const ARGON2_MAX_P_COST: u32 = 16;
pub const ARGON2_MIN_SALT_LEN: usize = 16;

fn validate_kdf_params(p: &Argon2Params, salt_len: usize) -> Result<()> {
    if !(ARGON2_MIN_M_COST_KIB..=ARGON2_MAX_M_COST_KIB).contains(&p.m_cost_kib) {
        return Err(anyhow!(
            "Argon2 memory cost {} KiB outside allowed range {}-{}",
            p.m_cost_kib,
            ARGON2_MIN_M_COST_KIB,
            ARGON2_MAX_M_COST_KIB
        ));
    }
    if !(ARGON2_MIN_T_COST..=ARGON2_MAX_T_COST).contains(&p.t_cost) {
        return Err(anyhow!("Argon2 time cost {} outside allowed range", p.t_cost));
    }
    if p.p_cost == 0 || p.p_cost > ARGON2_MAX_P_COST {
        return Err(anyhow!("Argon2 parallelism {} outside allowed range", p.p_cost));
    }
    if salt_len < ARGON2_MIN_SALT_LEN {
        return Err(anyhow!("Argon2 salt too short ({salt_len} bytes)"));
    }
    Ok(())
}

/// Derive a 256-bit Key Encryption Key (KEK) from a master password and KDF header.
pub fn derive_kek(password: &str, kdf: &KdfHeader) -> Result<Zeroizing<[u8; 32]>> {
    if kdf.algorithm != "argon2id" {
        return Err(anyhow!("unsupported KDF algorithm: {}", kdf.algorithm));
    }
    let salt = B64
        .decode(kdf.salt_b64.trim())
        .context("invalid base64 salt in KDF header")?;
    validate_kdf_params(&kdf.params, salt.len())?;
    let params = Params::new(
        kdf.params.m_cost_kib,
        kdf.params.t_cost,
        kdf.params.p_cost,
        Some(32),
    )
    .map_err(|e| anyhow!("invalid Argon2 parameters: {e}"))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut kek = Zeroizing::new([0u8; 32]);
    argon2
        .hash_password_into(password.as_bytes(), &salt, kek.as_mut())
        .map_err(|e| anyhow!("Argon2id key derivation failed: {e}"))?;
    Ok(kek)
}

/// Encrypt arbitrary bytes using AES-256-GCM with a fresh random 96-bit nonce.
pub fn encrypt_bytes(key: &[u8; 32], plaintext: &[u8]) -> Result<EncryptedBlob> {
    let cipher = Aes256Gcm::new_from_slice(key).context("failed to initialize AES-256-GCM")?;
    let mut nonce_bytes = [0u8; 12];
    OsRng.fill_bytes(&mut nonce_bytes);
    let nonce = Nonce::from_slice(&nonce_bytes);
    let ciphertext = cipher
        .encrypt(nonce, plaintext)
        .map_err(|e| anyhow!("AES-256-GCM encryption failed: {e}"))?;
    Ok(EncryptedBlob {
        nonce_b64: B64.encode(nonce_bytes),
        ciphertext_b64: B64.encode(ciphertext),
    })
}

/// Decrypt an AES-256-GCM blob into a zeroizing byte vector.
pub fn decrypt_bytes(key: &[u8; 32], blob: &EncryptedBlob) -> Result<Zeroizing<Vec<u8>>> {
    let nonce_raw = B64
        .decode(blob.nonce_b64.trim())
        .context("invalid base64 nonce")?;
    if nonce_raw.len() != 12 {
        return Err(anyhow!("invalid AES-GCM nonce length"));
    }
    let ciphertext = B64
        .decode(blob.ciphertext_b64.trim())
        .context("invalid base64 ciphertext")?;
    let cipher = Aes256Gcm::new_from_slice(key).context("failed to initialize AES-256-GCM")?;
    let nonce = Nonce::from_slice(&nonce_raw);
    let plaintext = cipher
        .decrypt(nonce, ciphertext.as_ref())
        .map_err(|_| anyhow!("decryption failed (wrong password or corrupted data)"))?;
    Ok(Zeroizing::new(plaintext))
}

/// Encrypt a single RDP password string with the profile's CEK.
pub fn encrypt_secret(cek: &Cek, plaintext: &str) -> Result<EncryptedBlob> {
    encrypt_bytes(cek.as_bytes(), plaintext.as_bytes())
}

/// Decrypt a single RDP password blob into a zeroizing UTF-8 string.
pub fn decrypt_secret(cek: &Cek, blob: &EncryptedBlob) -> Result<Zeroizing<String>> {
    let raw = decrypt_bytes(cek.as_bytes(), blob)?;
    let s = String::from_utf8(raw.to_vec()).context("decrypted credential is not valid UTF-8")?;
    Ok(Zeroizing::new(s))
}

/// Wrap the profile CEK under the password-derived KEK.
pub fn wrap_cek(kek: &[u8; 32], cek: &Cek) -> Result<EncryptedBlob> {
    encrypt_bytes(kek, cek.as_bytes())
}

/// Unwrap the profile CEK using the password-derived KEK.
pub fn unwrap_cek(kek: &[u8; 32], wrapped: &EncryptedBlob) -> Result<Cek> {
    let bytes = decrypt_bytes(kek, wrapped)?;
    if bytes.len() != 32 {
        return Err(anyhow!("unwrapped CEK has invalid length {}", bytes.len()));
    }
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&bytes);
    Ok(Cek::from_bytes(arr))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hdr(m: u32, t: u32, p: u32) -> KdfHeader {
        let mut h = KdfHeader::new_random(Argon2Params::default());
        h.params = Argon2Params { m_cost_kib: m, t_cost: t, p_cost: p };
        h
    }

    #[test]
    fn rejects_out_of_range_kdf_params() {
        assert!(derive_kek("pw", &hdr(u32::MAX, 3, 1)).is_err());
        assert!(derive_kek("pw", &hdr(8, 1, 1)).is_err());
        assert!(derive_kek("pw", &hdr(65_536, 0, 1)).is_err());
        assert!(derive_kek("pw", &hdr(65_536, 3, 0)).is_err());
        assert!(derive_kek("pw", &hdr(65_536, 3, 1000)).is_err());
    }

    #[test]
    fn wrong_kek_fails_to_unwrap() {
        let cek = Cek::generate();
        let h = hdr(8 * 1024, 1, 1);
        let k1 = derive_kek("right", &h).unwrap();
        let k2 = derive_kek("wrong", &h).unwrap();
        let w = wrap_cek(&k1, &cek).unwrap();
        assert!(unwrap_cek(&k2, &w).is_err());
        assert_eq!(unwrap_cek(&k1, &w).unwrap().as_bytes(), cek.as_bytes());
    }
}
