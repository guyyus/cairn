//! wRTC direct-UDP client framing, matching `pkg/tunnel/turn_direct.go` on the server.
//!
//! Connect uses WDTT's method: mint TURN credentials, pick the fastest relay, allocate, and
//! create a permission for the server's UDP port (51821 by default).
//!
//! Each datagram on the wire:
//!   [RTP header 12B][client tag 2B][nonce 12B][ciphertext + Poly1305 tag 16B]
//!   - RTP: V=2, PT=96 (video, payloads > 180B) or PT=111 (small), seq, timestamp, SSRC.
//!   - AEAD: ChaCha20-Poly1305, key = SHA-256("wrtctun:astp:v1:" || password), AAD = client tag.
//!   - Auth request and reply use tag 0x0000. Data uses the tag from the auth reply.
//! Plaintext is one IP packet, or a micro-batch [0x00][len u16 BE][pkt]...
//! Control plaintext: [0x01] keepalive, [0x02] bye.

use std::io;
use std::net::SocketAddr;
use std::time::Duration;

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use rand_core::{OsRng, RngCore};
use sha2::{Digest, Sha256};

use crate::core::TurnClient;

const RTP_HDR: usize = 12;
const NONCE_LEN: usize = 12;
const TAG_LEN: usize = 16;
const CLIENT_TAG_LEN: usize = 2;
const DEFAULT_PORT: u16 = 51821;
const BATCH_MARKER: u8 = 0x00;
const KEEPALIVE: u8 = 0x01;
const BYE: u8 = 0x02;
const UNTAGGED: u16 = 0x0000;

/// ASTP cipher for one password.
pub struct Astp {
    aead: ChaCha20Poly1305,
}

impl Astp {
    pub fn new(password: &str) -> Astp {
        let mut h = Sha256::new();
        h.update(b"wrtctun:astp:v1:");
        h.update(password.as_bytes());
        let key = h.finalize();
        Astp {
            aead: ChaCha20Poly1305::new(&key),
        }
    }

    /// Builds one wire datagram: RTP header, client tag, nonce, ciphertext.
    pub fn seal(&self, tag: u16, seq: u16, ssrc: u32, plaintext: &[u8]) -> Result<Vec<u8>, String> {
        let aad = tag.to_be_bytes();
        let mut nonce = [0u8; NONCE_LEN];
        OsRng.fill_bytes(&mut nonce);
        let ct = self
            .aead
            .encrypt(Nonce::from_slice(&nonce), Payload { msg: plaintext, aad: &aad })
            .map_err(|_| "astp: seal failed".to_string())?;
        let mut out = Vec::with_capacity(RTP_HDR + CLIENT_TAG_LEN + NONCE_LEN + ct.len());
        out.extend_from_slice(&rtp_header(seq, ssrc, plaintext.len() > 180));
        out.extend_from_slice(&aad);
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&ct);
        Ok(out)
    }

    /// Opens one wire datagram. Returns (client tag, plaintext).
    pub fn open(&self, pkt: &[u8]) -> Result<(u16, Vec<u8>), String> {
        if pkt.len() < RTP_HDR + CLIENT_TAG_LEN + NONCE_LEN + TAG_LEN || (pkt[0] & 0xC0) != 0x80 {
            return Err("astp: packet too short or not RTP".into());
        }
        let body = &pkt[RTP_HDR..];
        let tag = u16::from_be_bytes([body[0], body[1]]);
        let aad = tag.to_be_bytes();
        let nonce = &body[2..2 + NONCE_LEN];
        let ct = &body[2 + NONCE_LEN..];
        let pt = self
            .aead
            .decrypt(Nonce::from_slice(nonce), Payload { msg: ct, aad: &aad })
            .map_err(|_| "astp: authentication failed".to_string())?;
        Ok((tag, pt))
    }
}

fn rtp_header(seq: u16, ssrc: u32, video: bool) -> [u8; RTP_HDR] {
    let mut h = [0u8; RTP_HDR];
    h[0] = 0x80;
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u32)
        .unwrap_or(0);
    if video {
        h[1] = 0xE0;
        h[4..8].copy_from_slice(&now_ms.wrapping_mul(90).to_be_bytes());
    } else {
        h[1] = 0x6F;
        h[4..8].copy_from_slice(&now_ms.wrapping_mul(48).to_be_bytes());
    }
    h[2..4].copy_from_slice(&seq.to_be_bytes());
    h[8..12].copy_from_slice(&ssrc.to_be_bytes());
    h
}

/// One IP packet is sent as is; several are packed as [0x00][len u16 BE][pkt]...
pub fn pack(packets: &[Vec<u8>]) -> Vec<u8> {
    if packets.len() == 1 {
        return packets[0].clone();
    }
    let mut out = vec![BATCH_MARKER];
    for p in packets {
        out.extend_from_slice(&(p.len() as u16).to_be_bytes());
        out.extend_from_slice(p);
    }
    out
}

/// Inverse of [`pack`].
pub fn unpack(payload: &[u8]) -> Result<Vec<Vec<u8>>, String> {
    if payload.is_empty() {
        return Err("batch: empty".into());
    }
    if payload[0] != BATCH_MARKER {
        return Ok(vec![payload.to_vec()]);
    }
    let mut pos = 1;
    let mut out = Vec::new();
    while pos < payload.len() {
        if pos + 2 > payload.len() {
            return Err("batch: truncated length".into());
        }
        let n = u16::from_be_bytes([payload[pos], payload[pos + 1]]) as usize;
        pos += 2;
        if n == 0 || pos + n > payload.len() {
            return Err("batch: bad item length".into());
        }
        out.push(payload[pos..pos + n].to_vec());
        pos += n;
    }
    if out.is_empty() {
        return Err("batch: no items".into());
    }
    Ok(out)
}

/// Pulls a string value out of a flat JSON object: `"key":"value"`.
pub(crate) fn json_str(s: &str, key: &str) -> Option<String> {
    let rest = value_after(s, key)?;
    let rest = rest.strip_prefix('"')?;
    Some(rest[..rest.find('"')?].to_string())
}

/// Pulls a bare value (number or bool) out of a flat JSON object.
pub(crate) fn json_raw(s: &str, key: &str) -> Option<String> {
    let rest = value_after(s, key)?;
    let end = rest.find(|c: char| c == ',' || c == '}').unwrap_or(rest.len());
    Some(rest[..end].trim().to_string())
}

fn value_after<'a>(s: &'a str, key: &str) -> Option<&'a str> {
    let at = s.find(&format!("\"{key}\""))?;
    let rest = s[at + key.len() + 2..].trim_start();
    rest.strip_prefix(':').map(|r| r.trim_start())
}

/// The server's reply to the auth request.
struct Auth {
    tag: u16,
    tun_ip: String,
    mtu: u16,
}

/// A wRTC link over one WDTT TURN relay.
pub struct Link {
    turn: TurnClient,
    peer: SocketAddr,
    cipher: Astp,
    tag: u16,
    ssrc: u32,
    seq: u16,
    pub tun_ip: String,
    pub mtu: u16,
}

/// Connects the way WDTT does, then authenticates with the wRTC server.
/// `server` is `ip` or `ip:port`; the port defaults to 51821.
pub fn connect(password: &str, client_id: &str, server: &str) -> Result<Link, String> {
    let server = if server.contains(':') { server.to_string() } else { format!("{server}:{DEFAULT_PORT}") };
    let peer: SocketAddr = server.parse().map_err(|_| "неверный адрес сервера, нужен ip или ip:port".to_string())?;
    let creds = crate::core::mint_with_retry()?;
    let (turn_addr, _rtt) =
        crate::core::pick_fastest_turn(&creds.server_addrs).ok_or("нет доступного TURN-сервера")?;
    let mut turn = TurnClient::new(turn_addr, &creds.username, &creds.password).map_err(|e| e.to_string())?;
    turn.allocate()?;
    turn.create_permission(peer)?;
    turn.set_read_timeout(Some(Duration::from_secs(2))).map_err(|e| e.to_string())?;

    let mut link = Link {
        turn,
        peer,
        cipher: Astp::new(password),
        tag: UNTAGGED,
        ssrc: {
            let mut b = [0u8; 4];
            OsRng.fill_bytes(&mut b);
            u32::from_be_bytes(b)
        },
        seq: 0,
        tun_ip: String::new(),
        mtu: 1340,
    };
    let auth = link.authenticate(client_id)?;
    link.tag = auth.tag;
    link.tun_ip = auth.tun_ip;
    link.mtu = auth.mtu;
    Ok(link)
}


/// One TURN server from the room: address (host:port), and its credentials.
#[derive(Clone, Debug)]
pub struct TurnSpec {
    pub addr: String,
    pub user: String,
    pub pass: String,
}

/// Connects with a room's TURN list: resolve, pick the fastest, allocate, allow the server, auth.
pub fn connect_with(turns: &[TurnSpec], password: &str, server: &str, client_id: &str) -> Result<Link, String> {
    let server = if server.contains(':') { server.to_string() } else { format!("{server}:{DEFAULT_PORT}") };
    let peer: SocketAddr = server.parse().map_err(|_| "неверный адрес сервера, нужен ip или ip:port".to_string())?;

    let mut resolved: Vec<(SocketAddr, TurnSpec)> = Vec::new();
    for t in turns {
        let (host, port) = match t.addr.rsplit_once(':') {
            Some((h, p)) => (h.to_string(), p.parse::<u16>().unwrap_or(3478)),
            None => (t.addr.clone(), 3478),
        };
        if let Ok(addrs) = crate::room_turn::resolve_host(&host, port) {
            if let Some(first) = addrs.first() {
                resolved.push((*first, t.clone()));
            }
        }
    }
    let strings: Vec<String> = resolved.iter().map(|(a, _)| a.to_string()).collect();
    let (turn_addr, _rtt) = crate::core::pick_fastest_turn(&strings).ok_or("нет доступного TURN-сервера")?;
    let spec = resolved
        .iter()
        .find(|(a, _)| *a == turn_addr)
        .map(|(_, t)| t.clone())
        .ok_or("выбранный TURN не найден")?;

    let mut turn = TurnClient::new(turn_addr, &spec.user, &spec.pass).map_err(|e| e.to_string())?;
    turn.allocate()?;
    turn.create_permission(peer)?;
    turn.set_read_timeout(Some(Duration::from_secs(2))).map_err(|e| e.to_string())?;

    let mut link = Link {
        turn,
        peer,
        cipher: Astp::new(password),
        tag: UNTAGGED,
        ssrc: {
            let mut b = [0u8; 4];
            OsRng.fill_bytes(&mut b);
            u32::from_be_bytes(b)
        },
        seq: 0,
        tun_ip: String::new(),
        mtu: 1340,
    };
    let auth = link.authenticate(client_id)?;
    link.tag = auth.tag;
    link.tun_ip = auth.tun_ip;
    link.mtu = auth.mtu;
    Ok(link)
}

impl Link {
    fn next_seq(&mut self) -> u16 {
        self.seq = self.seq.wrapping_add(1);
        self.seq
    }

    fn send_raw(&mut self, tag: u16, plaintext: &[u8]) -> Result<(), String> {
        let seq = self.next_seq();
        let wire = self.cipher.seal(tag, seq, self.ssrc, plaintext)?;
        self.turn.send_to_peer(self.peer, &wire).map_err(|e| e.to_string())
    }

    /// Sends the auth request (untagged) and waits for the reply, retrying a few times.
    fn authenticate(&mut self, client_id: &str) -> Result<Auth, String> {
        let req = format!("{{\"client_id\":\"{client_id}\"}}");
        for _ in 0..5 {
            self.send_raw(UNTAGGED, req.as_bytes())?;
            for _ in 0..4 {
                let data = match self.turn.recv_from_peer() {
                    Ok(Some((from, d))) if from == self.peer => d,
                    Ok(_) => continue,
                    Err(e) if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut) => break,
                    Err(e) => return Err(e.to_string()),
                };
                let Ok((tag, pt)) = self.cipher.open(&data) else { continue };
                if tag != UNTAGGED {
                    continue;
                }
                let text = String::from_utf8_lossy(&pt).to_string();
                if json_raw(&text, "ok").as_deref() != Some("true") {
                    let err = json_str(&text, "error").unwrap_or_else(|| "отказ сервера".into());
                    return Err(err);
                }
                let tag = json_raw(&text, "client_tag")
                    .and_then(|v| v.parse::<u16>().ok())
                    .ok_or("ответ сервера без client_tag")?;
                return Ok(Auth {
                    tag,
                    tun_ip: json_str(&text, "tun_ip").unwrap_or_default(),
                    mtu: json_raw(&text, "mtu").and_then(|v| v.parse().ok()).unwrap_or(1340),
                });
            }
        }
        Err("сервер не ответил на авторизацию".into())
    }

    pub fn turn_mut(&mut self) -> &mut TurnClient {
        &mut self.turn
    }

    pub fn peer(&self) -> SocketAddr {
        self.peer
    }

    /// One non-blocking receive (the caller sets a short read timeout). Returns the data packets,
    /// or None for nothing, control frames, or anything that fails to open.
    pub fn poll(&mut self) -> Option<Vec<Vec<u8>>> {
        let (from, data) = match self.turn.recv_from_peer() {
            Ok(Some(v)) => v,
            _ => return None,
        };
        if from != self.peer {
            return None;
        }
        let (tag, pt) = self.cipher.open(&data).ok()?;
        if tag != self.tag || pt.is_empty() || pt[0] == KEEPALIVE || pt[0] == BYE {
            return None;
        }
        unpack(&pt).ok()
    }

    /// Sends IP packets as one datagram (batched if several).
    pub fn send(&mut self, packets: &[Vec<u8>]) -> Result<(), String> {
        let body = pack(packets);
        let tag = self.tag;
        self.send_raw(tag, &body)
    }

    /// Keeps the server's peer entry alive. Call every few seconds.
    pub fn keepalive(&mut self) -> Result<(), String> {
        let tag = self.tag;
        self.send_raw(tag, &[KEEPALIVE])
    }

    /// Tells the server this client is leaving.
    pub fn bye(&mut self) -> Result<(), String> {
        let tag = self.tag;
        self.send_raw(tag, &[BYE])
    }

    /// Waits for the next data datagram and returns its IP packets. Control frames are skipped.
    pub fn recv(&mut self) -> Result<Vec<Vec<u8>>, String> {
        loop {
            let data = match self.turn.recv_from_peer() {
                Ok(Some((from, d))) if from == self.peer => d,
                Ok(_) => continue,
                Err(e) => return Err(e.to_string()),
            };
            let Ok((tag, pt)) = self.cipher.open(&data) else { continue };
            if tag != self.tag || pt.is_empty() || pt[0] == KEEPALIVE || pt[0] == BYE {
                continue;
            }
            return unpack(&pt);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_batch() {
        let a = Astp::new("pw");
        let body = pack(&[vec![0x45, 1, 2], vec![0x60, 3]]);
        let wire = a.seal(0x1234, 7, 99, &body).unwrap();
        assert_eq!(wire[0], 0x80);
        let (tag, pt) = a.open(&wire).unwrap();
        assert_eq!(tag, 0x1234);
        assert_eq!(unpack(&pt).unwrap(), vec![vec![0x45, 1, 2], vec![0x60, 3]]);
    }

    #[test]
    fn wrong_password_fails() {
        let wire = Astp::new("a").seal(0, 1, 1, b"x").unwrap();
        assert!(Astp::new("b").open(&wire).is_err());
    }

    #[test]
    fn parses_auth_reply() {
        let s = r#"{"ok":true,"session_id":"x","tun_ip":"172.112.224.100","mtu":1340,"client_tag":57344}"#;
        assert_eq!(json_raw(s, "ok").as_deref(), Some("true"));
        assert_eq!(json_str(s, "tun_ip").as_deref(), Some("172.112.224.100"));
        assert_eq!(json_raw(s, "client_tag").as_deref(), Some("57344"));
    }
}
