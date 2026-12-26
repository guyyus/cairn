//! Decodes wRTC share links, the same formats as the wRTC Android client:
//!   wrtctun://wtcfg1:<base64url>   XOR-obfuscated JSON (salted, key below)
//!   wrtctun://<base64url>          plain base64url JSON
//! The JSON carries: room, pass, host, udp, mode, profile, workers, dns, name.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;

use crate::wrtc_proto::{json_raw, json_str};

const PROTECTED_KEY: [u8; 32] = [
    0x57, 0x72, 0x74, 0x63, 0x54, 0x75, 0x6E, 0x2D, 0x32, 0x30, 0x32, 0x36, 0x2D, 0x53, 0x65, 0x63,
    0x72, 0x65, 0x74, 0x2D, 0x4B, 0x65, 0x79, 0x2D, 0x56, 0x31, 0x21, 0x40, 0x23, 0x24, 0x25, 0x5E,
];

/// The fields of a share link that the core needs.
#[derive(Debug, Clone, PartialEq)]
pub struct WrtcLink {
    pub room: String,
    pub pass: String,
    /// VPS address the wRTC server listens on, `ip` or `ip:port`.
    pub server: String,
    pub mode: String,
    pub profile: String,
    pub name: String,
}

fn unprotect(payload: &[u8]) -> Option<Vec<u8>> {
    if payload.len() <= 4 {
        return None;
    }
    let salt = &payload[..4];
    let body = &payload[4..];
    Some(
        body.iter()
            .enumerate()
            .map(|(i, b)| {
                let k = PROTECTED_KEY[i % PROTECTED_KEY.len()] ^ salt[i % 4] ^ ((i * 31) as u8);
                b ^ k
            })
            .collect(),
    )
}

/// Parses a `wrtctun://` link. Returns None if the link is malformed.
pub fn parse(link: &str) -> Option<WrtcLink> {
    let trimmed = link.trim();
    let body = trimmed.strip_prefix("wrtctun://").unwrap_or(trimmed);
    let json_bytes = if let Some(b64) = body.strip_prefix("wtcfg1:") {
        let raw = URL_SAFE_NO_PAD.decode(b64.trim_end_matches('=')).ok()?;
        unprotect(&raw)?
    } else {
        URL_SAFE_NO_PAD.decode(body.trim_end_matches('=')).ok()?
    };
    let text = String::from_utf8(json_bytes).ok()?;
    let host = json_str(&text, "host").unwrap_or_default();
    let udp = json_str(&text, "udp").unwrap_or_default();
    // Prefer the explicit UDP endpoint, as the Android client does.
    let server = if !udp.is_empty() { udp } else { host };
    let room = json_str(&text, "room")?;
    if room.is_empty() {
        return None;
    }
    Some(WrtcLink {
        room,
        pass: json_str(&text, "pass").unwrap_or_default(),
        server,
        mode: json_str(&text, "mode").unwrap_or_else(|| json_raw(&text, "mode").unwrap_or_default()),
        profile: json_str(&text, "profile").unwrap_or_default(),
        name: json_str(&text, "name").unwrap_or_default(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Builds a protected link from a JSON string, the way the Android client does.
    fn protect(json: &str, salt: [u8; 4]) -> String {
        let raw = json.as_bytes();
        let mut out = salt.to_vec();
        for (i, b) in raw.iter().enumerate() {
            let k = PROTECTED_KEY[i % PROTECTED_KEY.len()] ^ salt[i % 4] ^ ((i * 31) as u8);
            out.push(b ^ k);
        }
        format!("wrtctun://wtcfg1:{}", URL_SAFE_NO_PAD.encode(out))
    }

    const SAMPLE: &str = r#"{"room":"wrtc://example.test/room1","pass":"p@ss","host":"203.0.113.5","udp":"203.0.113.5:51821","mode":"all","profile":"direct","workers":4,"name":"test"}"#;

    #[test]
    fn decodes_protected_link() {
        let link = protect(SAMPLE, [1, 2, 3, 4]);
        let got = parse(&link).expect("parse");
        assert_eq!(got.room, "wrtc://example.test/room1");
        assert_eq!(got.pass, "p@ss");
        assert_eq!(got.server, "203.0.113.5:51821");
        assert_eq!(got.mode, "all");
        assert_eq!(got.profile, "direct");
        assert_eq!(got.name, "test");
    }

    #[test]
    fn decodes_plain_link() {
        let link = format!("wrtctun://{}", URL_SAFE_NO_PAD.encode(SAMPLE));
        assert_eq!(parse(&link).unwrap().room, "wrtc://example.test/room1");
    }

    #[test]
    fn rejects_garbage() {
        assert!(parse("wrtctun://wtcfg1:!!!").is_none());
        assert!(parse("not a link").is_none());
    }
}
