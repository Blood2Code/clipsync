//! Content of the pairing QR: server URL + one-time code + encryption key.
//! The key only ever travels inside this QR / the web URL fragment, never to the server.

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

/// The page reads `#k=` once, stores the key and removes it from the address bar.
pub fn web_url(server_url: &str, key: &Key) -> String {
    format!("{}/#k={}", server_url.trim_end_matches('/'), key_to_b64url(key))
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
        assert_eq!(web_url("https://x/", &key), format!("https://x/#k={}", key_to_b64url(&key)));
    }
}
