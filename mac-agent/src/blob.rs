//! Encrypted blob format "CSB1" (images now, files later). Defined byte for byte in scripts/gen-blob-vectors.mjs:
//!   blob  = "CSB1" || salt(16) || chunk_0 || ... || chunk_n
//!   key   = HKDF-SHA256(group key, salt, "clipsync/v2/blob")
//!   chunk = AES-256-GCM(key, nonce = 11-byte big-endian counter || final flag, aad = blob id as lowercase text, up to 64 KiB) -> ciphertext || tag
//! The blob id as AAD binds the ciphertext to the clip that announces it: a server cannot swap in another image.
//! The final flag makes a cut-off or reordered blob fail authentication instead of decoding to a shorter image.

use crate::crypto::Key;
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use hkdf::Hkdf;
use rand::RngExt;
use serde::{Deserialize, Serialize};
use sha2::Sha256;

const MAGIC: &[u8; 4] = b"CSB1";
const SALT_LEN: usize = 16;
const HEADER: usize = 4 + SALT_LEN;
pub const CHUNK: usize = 65536;
const TAG: usize = 16;

fn blob_cipher(group_key: &Key, salt: &[u8]) -> Aes256Gcm {
    let mut key = [0u8; 32];
    Hkdf::<Sha256>::new(Some(salt), group_key)
        .expand(b"clipsync/v2/blob", &mut key)
        .expect("32 bytes is a valid HKDF length");
    Aes256Gcm::new_from_slice(&key).expect("32-byte key")
}

fn nonce(index: u64, last: bool) -> [u8; 12] {
    let mut n = [0u8; 12];
    n[3..11].copy_from_slice(&index.to_be_bytes());
    n[11] = last as u8;
    n
}

pub fn seal(group_key: &Key, blob_id: &str, plain: &[u8]) -> Vec<u8> {
    let mut salt = [0u8; SALT_LEN];
    rand::rng().fill(&mut salt);
    seal_with_salt(group_key, blob_id, plain, &salt)
}

pub fn seal_with_salt(group_key: &Key, blob_id: &str, plain: &[u8], salt: &[u8; SALT_LEN]) -> Vec<u8> {
    let aad = blob_id.to_ascii_lowercase();
    let cipher = blob_cipher(group_key, salt);
    let count = plain.len().div_ceil(CHUNK).max(1);
    let mut out = Vec::with_capacity(HEADER + plain.len() + count * TAG);
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(salt);
    for i in 0..count {
        let part = &plain[(i * CHUNK).min(plain.len())..((i + 1) * CHUNK).min(plain.len())];
        let n = nonce(i as u64, i == count - 1);
        out.extend_from_slice(&cipher.encrypt(&Nonce::try_from(&n[..]).expect("12 bytes"), Payload { msg: part, aad: aad.as_bytes() }).expect("in-memory AES-GCM"));
    }
    out
}

pub fn open(group_key: &Key, blob_id: &str, blob: &[u8]) -> Result<Vec<u8>, &'static str> {
    let aad = blob_id.to_ascii_lowercase();
    if blob.len() < HEADER + TAG || &blob[..4] != MAGIC {
        return Err("not an encrypted blob");
    }
    let cipher = blob_cipher(group_key, &blob[4..HEADER]);
    let body = &blob[HEADER..];
    let full = CHUNK + TAG;
    let count = body.len().div_ceil(full).max(1);
    let mut out = Vec::with_capacity(body.len());
    for i in 0..count {
        let part = &body[i * full..((i + 1) * full).min(body.len())];
        let n = nonce(i as u64, i == count - 1);
        let plain = cipher
            .decrypt(&Nonce::try_from(&n[..]).expect("12 bytes"), Payload { msg: part, aad: aad.as_bytes() })
            .map_err(|_| "image is damaged or the key is wrong")?;
        out.extend_from_slice(&plain);
    }
    Ok(out)
}

// ---- the clip that announces an image: an ordinary encrypted text clip, prefix + JSON ----

pub const IMAGE_PREFIX: &str = "clipsync:image:v1:";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImageMeta {
    pub blob: String,
    pub mime: String,
    pub w: u32,
    pub h: u32,
    pub size: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub thumb: Option<String>,
    #[serde(default, rename = "thumbMime", skip_serializing_if = "Option::is_none")]
    pub thumb_mime: Option<String>,
}

pub fn encode_image_meta(m: &ImageMeta) -> String {
    format!("{IMAGE_PREFIX}{}", serde_json::to_string(m).expect("serializable"))
}

pub fn parse_image_meta(text: &str) -> Option<ImageMeta> {
    let m: ImageMeta = serde_json::from_str(text.strip_prefix(IMAGE_PREFIX)?).ok()?;
    let id_ok = m.blob.len() == 36 && m.blob.chars().all(|c| c.is_ascii_hexdigit() || c == '-');
    let mime_ok = matches!(m.mime.as_str(), "image/webp" | "image/jpeg" | "image/png" | "image/gif");
    (id_ok && mime_ok && m.size <= 10 * 1024 * 1024).then_some(m)
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::Digest;

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len() / 2).map(|i| u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).unwrap()).collect()
    }
    fn hex_of(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }
    fn pattern(len: usize) -> Vec<u8> {
        (0..len).map(|i| ((i * 7 + 3) % 256) as u8).collect()
    }
    fn vectors() -> serde_json::Value {
        serde_json::from_str(include_str!("../../tests/vectors/blob.json")).unwrap()
    }

    #[test]
    fn reproduces_the_shared_vectors() {
        let v = vectors();
        let key: Key = hex(v["groupKeyHex"].as_str().unwrap()).try_into().unwrap();
        let salt: [u8; 16] = hex(v["saltHex"].as_str().unwrap()).try_into().unwrap();
        let id = v["blobId"].as_str().unwrap();
        for c in v["vectors"].as_array().unwrap() {
            let name = c["name"].as_str().unwrap();
            let plain = pattern(c["plaintextLength"].as_u64().unwrap() as usize);
            let blob = seal_with_salt(&key, id, &plain, &salt);
            assert_eq!(blob.len() as u64, c["blobLength"].as_u64().unwrap(), "{name}");
            assert_eq!(hex_of(&Sha256::digest(&blob)), c["blobSha256"].as_str().unwrap(), "{name}");
            assert_eq!(open(&key, id, &blob).unwrap(), plain, "{name}");
        }
    }

    #[test]
    fn rejects_truncation_tampering_and_wrong_key() {
        let key = [9u8; 32];
        let id = "123e4567-e89b-12d3-a456-426614174000";
        let blob = seal(&key, id, &pattern(150_000));
        let full = CHUNK + TAG;
        assert!(open(&key, id, &blob[..blob.len() - full]).is_err(), "last chunk cut off");
        assert!(open(&key, id, &blob[..HEADER + full]).is_err(), "only the first chunk");
        let mut flipped = blob.clone();
        flipped[100] ^= 1;
        assert!(open(&key, id, &flipped).is_err());
        assert!(open(&[1u8; 32], id, &blob).is_err());
        assert!(open(&key, id, &[0u8; 40]).is_err());
        assert!(open(&key, "00000000-0000-0000-0000-000000000000", &blob).is_err(), "announced under another id");
    }

    #[test]
    fn image_meta_round_trip_and_validation() {
        let m = ImageMeta { blob: "123e4567-e89b-12d3-a456-426614174000".into(), mime: "image/webp".into(), w: 800, h: 600, size: 1234, thumb: None, thumb_mime: None };
        assert_eq!(parse_image_meta(&encode_image_meta(&m)), Some(m));
        assert_eq!(parse_image_meta("hello"), None);
        assert_eq!(parse_image_meta(r#"clipsync:image:v1:{"blob":"../x","mime":"image/webp","w":1,"h":1,"size":1}"#), None);
        assert_eq!(parse_image_meta(r#"clipsync:image:v1:{"blob":"123e4567-e89b-12d3-a456-426614174000","mime":"text/html","w":1,"h":1,"size":1}"#), None);
    }
}
