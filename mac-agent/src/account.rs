//! Account keys (v2). The password never leaves this Mac:
//!   password --NFKC--> Argon2id --> master key --HKDF--> auth key (proves identity to the server)
//!                                            \--HKDF--> kek      (unwraps the account key; stays here)
//! The account key is stored on the server wrapped with the kek; every group key is wrapped with the account key.
//! `tests/vectors/account.json` pins each step, shared with the web page and Android.

use crate::crypto::{self, CryptoError, Key};
use argon2::{Algorithm, Argon2, Params, Version};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use hkdf::Hkdf;
use sha2::Sha256;
use unicode_normalization::UnicodeNormalization;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Kdf {
    pub memory_kib: u32,
    pub iterations: u32,
    pub parallelism: u32,
}

pub const DEFAULT_KDF: Kdf = Kdf { memory_kib: 65536, iterations: 3, parallelism: 1 };

impl Kdf {
    /// A server that asks for weaker parameters than ours would make the password cheaper to guess.
    pub fn check(&self) -> Result<(), String> {
        if self.memory_kib < DEFAULT_KDF.memory_kib || self.iterations < DEFAULT_KDF.iterations {
            return Err("the server asked for weaker password hashing than this app allows".into());
        }
        if self.memory_kib > 1_048_576 || self.iterations > 20 || self.parallelism == 0 || self.parallelism > 8 {
            return Err("the server asked for unreasonable password hashing settings".into());
        }
        Ok(())
    }
}

pub struct Derived {
    pub master_key: [u8; 32],
    /// base64url, sent to the server as the "password"
    pub auth_key: String,
    pub kek: Key,
}

fn hkdf32(master: &[u8; 32], info: &str) -> [u8; 32] {
    let mut out = [0u8; 32];
    Hkdf::<Sha256>::new(None, master).expand(info.as_bytes(), &mut out).expect("32 bytes is a valid HKDF length");
    out
}

/// Slow on purpose (64 MiB, about a second): call it off the UI thread.
pub fn derive_keys(password: &str, salt_b64url: &str, kdf: Kdf) -> Result<Derived, String> {
    kdf.check()?;
    let salt = URL_SAFE_NO_PAD.decode(salt_b64url).map_err(|_| "the salt is not base64url".to_string())?;
    let params = Params::new(kdf.memory_kib, kdf.iterations, kdf.parallelism, Some(32)).map_err(|e| e.to_string())?;
    let mut master = [0u8; 32];
    let normalized: String = password.nfkc().collect();
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(normalized.as_bytes(), &salt, &mut master)
        .map_err(|e| e.to_string())?;
    Ok(Derived {
        master_key: master,
        auth_key: URL_SAFE_NO_PAD.encode(hkdf32(&master, "clipsync/v2/auth")),
        kek: hkdf32(&master, "clipsync/v2/kek"),
    })
}

/// wrapped = base64(nonce || AES-GCM(wrapper, key) || tag)
pub fn wrap_key(wrapper: &Key, key: &Key) -> String {
    crypto::encrypt_bytes(wrapper, key)
}

pub fn unwrap_key(wrapper: &Key, wrapped: &str) -> Result<Key, CryptoError> {
    crypto::decrypt_bytes(wrapper, wrapped)?
        .try_into()
        .map_err(|_| CryptoError::BadPayload("a wrapped key must hold 32 bytes"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    fn v() -> Value {
        serde_json::from_str(include_str!("../../tests/vectors/account.json")).unwrap()
    }

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
    }

    fn key(s: &str) -> Key {
        hex(s).try_into().unwrap()
    }

    #[test]
    fn reproduces_every_shared_vector() {
        let v = v();
        let salt = v["saltBase64Url"].as_str().unwrap();
        for c in v["vectors"].as_array().unwrap() {
            let d = derive_keys(c["password"].as_str().unwrap(), salt, DEFAULT_KDF).unwrap();
            let name = c["name"].as_str().unwrap();
            assert_eq!(d.master_key.to_vec(), hex(c["masterKeyHex"].as_str().unwrap()), "{name} master key");
            assert_eq!(d.auth_key, c["authKey"].as_str().unwrap(), "{name} auth key");
            assert_eq!(d.kek.to_vec(), hex(c["kekHex"].as_str().unwrap()), "{name} kek");
            let account = unwrap_key(&d.kek, c["wrappedAccountKey"].as_str().unwrap()).unwrap();
            assert_eq!(account.to_vec(), hex(v["accountKeyHex"].as_str().unwrap()), "{name} account key");
        }
    }

    #[test]
    fn unwraps_the_shared_group_key() {
        let v = v();
        let group = unwrap_key(&key(v["accountKeyHex"].as_str().unwrap()), v["wrappedGroupKey"].as_str().unwrap()).unwrap();
        assert_eq!(group.to_vec(), hex(v["groupKeyHex"].as_str().unwrap()));
    }

    #[test]
    fn wrong_password_cannot_unwrap() {
        let v = v();
        let d = derive_keys("not the password at all", v["saltBase64Url"].as_str().unwrap(), DEFAULT_KDF).unwrap();
        assert!(unwrap_key(&d.kek, v["vectors"][0]["wrappedAccountKey"].as_str().unwrap()).is_err());
    }

    #[test]
    fn composed_and_decomposed_passwords_match() {
        let salt = v()["saltBase64Url"].as_str().unwrap().to_string();
        let a = derive_keys("caf\u{e9} \u{2460}", &salt, DEFAULT_KDF).unwrap();
        let b = derive_keys("cafe\u{301} 1", &salt, DEFAULT_KDF).unwrap();
        assert_eq!(a.auth_key, b.auth_key);
    }

    #[test]
    fn refuses_weak_or_absurd_server_parameters() {
        assert!(Kdf { memory_kib: 1024, iterations: 1, parallelism: 1 }.check().is_err());
        assert!(Kdf { memory_kib: 65536, iterations: 3, parallelism: 1 }.check().is_ok());
        assert!(Kdf { memory_kib: 8_000_000, iterations: 3, parallelism: 1 }.check().is_err());
    }
}
