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

fn dec(s: &str) -> Option<String> {
    let b = s.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' {
            let h = std::str::from_utf8(b.get(i + 1..i + 3)?).ok()?;
            out.push(u8::from_str_radix(h, 16).ok()?);
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

/// A pairing link (the QR text, or the `clipsync://` link the web page opens): server, one-time code, account key.
pub fn parse_pair_uri(uri: &str) -> Result<(String, String, Key), String> {
    let query = uri.strip_prefix("clipsync://pair?").ok_or("not a ClipSync pairing link")?;
    let (mut s, mut c, mut k) = (None, None, None);
    for part in query.split('&') {
        let (name, value) = part.split_once('=').ok_or("malformed pairing link")?;
        match name {
            "s" => s = dec(value),
            "c" => c = dec(value),
            "k" => k = Some(value.to_string()),
            _ => {}
        }
    }
    let server = crate::config::normalize_server_url(&s.ok_or("the link has no server")?)?;
    let code = c.filter(|c| !c.is_empty() && c.len() <= 200).ok_or("the link has no code")?;
    let key = crate::crypto::key_from_b64url(&k.ok_or("the link has no key")?).map_err(|_| "the link has a bad key")?;
    Ok((server, code, key))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_round_trip_and_rejects() {
        let key = [9u8; 32];
        let u = pair_uri("https://clip.example.com", "abc_DEF-123", &key);
        let (s, c, k) = parse_pair_uri(&u).unwrap();
        assert_eq!((s.as_str(), c.as_str(), k), ("https://clip.example.com", "abc_DEF-123", key));
        assert!(parse_pair_uri("clipsync://pair?s=http%3A%2F%2Fevil.example&c=x&k=AAAA").is_err());
        assert!(parse_pair_uri("https://x/pair?s=1").is_err());
        assert!(parse_pair_uri("clipsync://pair?s=https%3A%2F%2Fa.b&c=&k=AAAA").is_err());
    }

    #[test]
    fn uri_shape() {
        let key = [7u8; 32];
        let u = pair_uri("https://clip.example.com", "abc_DEF-123", &key);
        assert!(u.starts_with("clipsync://pair?s=https%3A%2F%2Fclip.example.com&c=abc_DEF-123&k="));
        assert!(u.ends_with(&key_to_b64url(&key)));
    }
}
