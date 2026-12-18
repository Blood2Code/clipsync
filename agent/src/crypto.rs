//! AES-256-GCM, fresh random 12-byte nonce per message.
//! Wire format: standard base64( nonce(12) || ciphertext || tag(16) ). The server never sees the key.

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use rand::RngExt;

pub const KEY_LEN: usize = 32;
const NONCE_LEN: usize = 12;
const TAG_LEN: usize = 16;

pub type Key = [u8; KEY_LEN];

#[derive(Debug, PartialEq, Eq)]
pub enum CryptoError {
    BadKey(String),
    BadPayload(&'static str),
    Decrypt,
}

impl std::fmt::Display for CryptoError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CryptoError::BadKey(m) => write!(f, "invalid key: {m}"),
            CryptoError::BadPayload(m) => write!(f, "invalid payload: {m}"),
            CryptoError::Decrypt => write!(f, "decryption failed (wrong key or tampered data)"),
        }
    }
}

impl std::error::Error for CryptoError {}

pub fn generate_key() -> Key {
    let mut k = [0u8; KEY_LEN];
    rand::rng().fill(&mut k);
    k
}

pub fn key_to_b64url(key: &Key) -> String {
    URL_SAFE_NO_PAD.encode(key)
}

pub fn key_from_b64url(s: &str) -> Result<Key, CryptoError> {
    let raw = URL_SAFE_NO_PAD
        .decode(s.trim())
        .map_err(|_| CryptoError::BadKey("not base64url".into()))?;
    raw.try_into()
        .map_err(|v: Vec<u8>| CryptoError::BadKey(format!("must be {KEY_LEN} bytes, got {}", v.len())))
}

pub fn encrypt(key: &Key, text: &str) -> String {
    encrypt_bytes(key, text.as_bytes())
}

/// AES-256-GCM over raw bytes; also used to wrap keys.
pub fn encrypt_bytes(key: &Key, plain: &[u8]) -> String {
    let mut nonce = [0u8; NONCE_LEN];
    rand::rng().fill(&mut nonce);
    encrypt_with_nonce(key, &nonce, plain)
}

fn encrypt_with_nonce(key: &Key, nonce: &[u8; NONCE_LEN], plain: &[u8]) -> String {
    let cipher = Aes256Gcm::new_from_slice(key).expect("32-byte key");
    let ct = cipher
        .encrypt(&Nonce::try_from(&nonce[..]).expect("12-byte nonce"), plain)
        .expect("AES-GCM encryption cannot fail for in-memory data");
    let mut out = Vec::with_capacity(NONCE_LEN + ct.len());
    out.extend_from_slice(nonce);
    out.extend_from_slice(&ct);
    STANDARD.encode(out)
}

pub fn decrypt(key: &Key, payload: &str) -> Result<String, CryptoError> {
    String::from_utf8(decrypt_bytes(key, payload)?).map_err(|_| CryptoError::BadPayload("not utf-8"))
}

pub fn decrypt_bytes(key: &Key, payload: &str) -> Result<Vec<u8>, CryptoError> {
    let raw = STANDARD
        .decode(payload)
        .map_err(|_| CryptoError::BadPayload("not base64"))?;
    if raw.len() < NONCE_LEN + TAG_LEN {
        return Err(CryptoError::BadPayload("too short"));
    }
    let (nonce, ct) = raw.split_at(NONCE_LEN);
    let cipher = Aes256Gcm::new_from_slice(key).expect("32-byte key");
    cipher
        .decrypt(&Nonce::try_from(&nonce[..]).expect("12-byte nonce"), ct)
        .map_err(|_| CryptoError::Decrypt)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    fn vectors() -> Value {
        serde_json::from_str(include_str!("../../tests/vectors/crypto.json")).unwrap()
    }

    #[test]
    fn decrypts_shared_vectors() {
        let v = vectors();
        let key = key_from_b64url(v["keyBase64Url"].as_str().unwrap()).unwrap();
        for c in v["vectors"].as_array().unwrap() {
            let got = decrypt(&key, c["payload"].as_str().unwrap()).unwrap();
            assert_eq!(got, c["plaintext"].as_str().unwrap(), "{}", c["name"]);
        }
    }

    #[test]
    fn reproduces_shared_vectors_byte_for_byte() {
        let v = vectors();
        let key = key_from_b64url(v["keyBase64Url"].as_str().unwrap()).unwrap();
        for c in v["vectors"].as_array().unwrap() {
            let nonce: [u8; 12] = hex(c["nonceHex"].as_str().unwrap()).try_into().unwrap();
            let got = encrypt_with_nonce(&key, &nonce, c["plaintext"].as_str().unwrap().as_bytes());
            assert_eq!(got, c["payload"].as_str().unwrap(), "{}", c["name"]);
        }
    }

    #[test]
    fn rejects_invalid_payloads() {
        let v = vectors();
        let key = key_from_b64url(v["keyBase64Url"].as_str().unwrap()).unwrap();
        for c in v["invalid"].as_array().unwrap() {
            assert!(decrypt(&key, c["payload"].as_str().unwrap()).is_err(), "{}", c["name"]);
        }
    }

    #[test]
    fn round_trip_with_unique_nonces() {
        let key = generate_key();
        let a = encrypt(&key, "same");
        let b = encrypt(&key, "same");
        assert_ne!(a, b);
        assert_eq!(decrypt(&key, &a).unwrap(), "same");
        assert_eq!(STANDARD.decode(&a).unwrap().len(), 12 + 4 + 16);
    }

    #[test]
    fn wrong_key_fails() {
        let a = generate_key();
        let b = generate_key();
        assert_eq!(decrypt(&b, &encrypt(&a, "x")), Err(CryptoError::Decrypt));
    }

    #[test]
    fn key_parsing() {
        let k = generate_key();
        assert_eq!(key_from_b64url(&key_to_b64url(&k)).unwrap(), k);
        assert!(key_from_b64url("c2hvcnQ").is_err());
        assert!(key_from_b64url("***").is_err());
    }

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
    }
}
