//! Content of the pairing QR: server URL + one-time code + the account key.
//! The key only ever travels inside this QR, never to the server. The new device then asks the server for the
//! wrapped key of its group and unwraps it with the account key.

use crate::crypto::{key_to_b64url, Key};

fn enc(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

pub fn pair_uri(server_url: &str, code: &str, key: &Key) -> String {
    format!("clipsync://pair?s={}&c={}&k={}", enc(server_url), enc(code), key_to_b64url(key))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uri_shape() {
        let key = [7u8; 32];
        let u = pair_uri("https://clip.example.com", "abc_DEF-123", &key);
        assert!(u.starts_with("clipsync://pair?s=https%3A%2F%2Fclip.example.com&c=abc_DEF-123&k="));
        assert!(u.ends_with(&key_to_b64url(&key)));
    }
}
