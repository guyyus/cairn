//! Fetches TURN servers for a wRTC room on KonturTalk (*.ktalk.ru).
//! Mirrors providers/providers.go (bootstrapKonturTalk) and xmpp/session.go (Connect, handshake,
//! extdisco) from the wRTC server tree.
//!
//! Flow: HTTPS authorize -> HTTPS room lookup -> wss XMPP (anonymous SASL, bind, extdisco,
//! MUC join) -> collect <service> entries with TURN credentials.

use std::io;
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use rand_core::{OsRng, RngCore};
use tungstenite::http::HeaderValue;
use tungstenite::stream::MaybeTlsStream;
use tungstenite::{Message, WebSocket};

use crate::wrtc_proto::json_str;

/// Same browser identity as providers.BrowserProfile in the wRTC server (Windows Chrome 131).
const UA: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";
const SEC_CH_UA: &str = r#""Chromium";v="131", "Not_A Brand";v="24", "Google Chrome";v="131""#;
const ACCEPT_LANGUAGE: &str = "ru-RU,ru;q=0.9,en-US;q=0.8,en;q=0.7";
const PORT_HOP_ATTEMPTS: usize = 8;
const PORT_HOP_TIMEOUT: Duration = Duration::from_millis(1000);
const XMPP_DOMAIN: &str = "meet.jitsi";
const MUC_DOMAIN: &str = "muc.meet.jitsi";
const IO_TIMEOUT: Duration = Duration::from_secs(5);

/// One TURN server from the room's extdisco list.
#[derive(Debug, Clone, PartialEq)]
pub struct IceServer {
    pub typ: String,
    pub host: String,
    pub port: u16,
    pub username: String,
    pub password: String,
    pub transport: String,
}

/// The TURN servers for one room, plus the domain used as the TURN realm.
#[derive(Debug, Clone)]
pub struct RoomTurn {
    pub domain: String,
    pub udp: Vec<IceServer>,
    pub tcp: Vec<IceServer>,
}


/// Cookies received from the room server, sent back on later requests (cookiejar equivalent).
#[derive(Default)]
struct Jar {
    cookies: Mutex<Vec<(String, String)>>,
}

impl Jar {
    fn header(&self) -> String {
        let jar = self.cookies.lock().unwrap_or_else(|e| e.into_inner());
        jar.iter().map(|(n, v)| format!("{n}={v}")).collect::<Vec<_>>().join("; ")
    }
}

/// Random display name, as in providers.NewBrowserProfile.
fn random_display_name() -> String {
    const NAMES: &[&str] = &[
        "Sanya", "Artem", "Maxon", "Diman", "Serega", "Vova", "Denchik", "Kirill", "Pasha", "Vlad", "Egor",
        "Andryuha", "Misha", "Nikita", "Alex", "Ruslan", "Zhenya", "Ilya", "Roma", "Kostya", "Oleg", "Anton",
        "Igor", "Stas", "Danil", "Timur", "Vadim", "Gleb", "Yura", "Slava", "Lena", "Nastya", "Dasha", "Olya",
        "Alina", "Katya", "Vika", "Sveta", "Tanya", "Marina", "Polina", "Anya", "Lera", "Ira", "Den", "Tolyan",
        "Vitya", "Lesha", "Sasha", "Grisha", "Matvey", "Stepan", "Bogdan", "Danya", "Tima", "Vanya", "Masha",
        "Sonya", "Diana", "Yana", "Rita", "Vera", "Nika", "Liza", "Eva", "Alisa",
    ];
    const SUFFIXES: &[&str] = &[
        "123", "77", "99", "007", "21", "13", "01", "777", "95", "98", "05", "44", "2004", "2002", "88", "66",
        "_k", "_m", "_pro", "_msk", "_spb", "_1", "_99", "_07", "", "", "", "",
    ];
    let mut b = [0u8; 2];
    OsRng.fill_bytes(&mut b);
    let base = NAMES[b[0] as usize % NAMES.len()];
    let suf = SUFFIXES[b[1] as usize % SUFFIXES.len()];
    format!("{base}{suf}")
}

const YANDEX_DOT: [&str; 2] = ["77.88.8.8:853", "77.88.8.1:853"];
const YANDEX_UDP: [&str; 2] = ["77.88.8.8:53", "77.88.8.1:53"];
const YANDEX_DOT_SNI: &str = "common.dot.dns.yandex.net";
const KEEPALIVE: Duration = Duration::from_secs(15);
static DNS_IDX: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);

/// Builds a DNS A-record query for `host`.
fn dns_query(id: u16, host: &str) -> Vec<u8> {
    let mut q = Vec::new();
    q.extend_from_slice(&id.to_be_bytes());
    q.extend_from_slice(&[0x01, 0x00]); // RD
    q.extend_from_slice(&[0, 1, 0, 0, 0, 0, 0, 0]); // 1 question
    for label in host.trim_end_matches('.').split('.') {
        q.push(label.len() as u8);
        q.extend_from_slice(label.as_bytes());
    }
    q.push(0);
    q.extend_from_slice(&[0, 1, 0, 1]); // A, IN
    q
}

/// Reads the IPv4 addresses out of a DNS response.
fn dns_answers(msg: &[u8]) -> Vec<std::net::Ipv4Addr> {
    let mut out = Vec::new();
    if msg.len() < 12 {
        return out;
    }
    let qd = u16::from_be_bytes([msg[4], msg[5]]) as usize;
    let an = u16::from_be_bytes([msg[6], msg[7]]) as usize;
    let mut pos = 12;
    let skip_name = |mut p: usize| -> Option<usize> {
        loop {
            let len = *msg.get(p)?;
            if len & 0xC0 == 0xC0 {
                return Some(p + 2);
            }
            if len == 0 {
                return Some(p + 1);
            }
            p += 1 + len as usize;
        }
    };
    for _ in 0..qd {
        pos = skip_name(pos).unwrap_or(msg.len());
        pos += 4;
    }
    for _ in 0..an {
        pos = match skip_name(pos) {
            Some(p) => p,
            None => break,
        };
        if pos + 10 > msg.len() {
            break;
        }
        let typ = u16::from_be_bytes([msg[pos], msg[pos + 1]]);
        let rdlen = u16::from_be_bytes([msg[pos + 8], msg[pos + 9]]) as usize;
        pos += 10;
        if pos + rdlen > msg.len() {
            break;
        }
        if typ == 1 && rdlen == 4 {
            out.push(std::net::Ipv4Addr::new(msg[pos], msg[pos + 1], msg[pos + 2], msg[pos + 3]));
        }
        pos += rdlen;
    }
    out
}

/// Yandex DNS lookup, as providers/dns.go: DNS over TLS on 853 first, then UDP 53.
fn yandex_lookup(host: &str) -> Result<Vec<std::net::IpAddr>, String> {
    use std::io::{Read, Write};
    use std::sync::Arc;
    let i = DNS_IDX.fetch_add(1, std::sync::atomic::Ordering::Relaxed) as usize;
    let mut id_bytes = [0u8; 2];
    OsRng.fill_bytes(&mut id_bytes);
    let id = u16::from_be_bytes(id_bytes);
    let query = dns_query(id, host);

    // DNS over TLS
    let dot = YANDEX_DOT[i % YANDEX_DOT.len()];
    if let Ok(addr) = dot.parse::<std::net::SocketAddr>() {
        if let Ok(tcp) = TcpStream::connect_timeout(&addr, Duration::from_secs(2)) {
            let _ = tcp.set_read_timeout(Some(Duration::from_secs(2)));
            let _ = tcp.set_write_timeout(Some(Duration::from_secs(2)));
            let mut roots = rustls::RootCertStore::empty();
            roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            let cfg = rustls::ClientConfig::builder().with_root_certificates(roots).with_no_client_auth();
            if let Ok(name) = rustls::pki_types::ServerName::try_from(YANDEX_DOT_SNI) {
                if let Ok(conn) = rustls::ClientConnection::new(Arc::new(cfg), name) {
                    let mut tls = rustls::StreamOwned::new(conn, tcp);
                    let mut framed = (query.len() as u16).to_be_bytes().to_vec();
                    framed.extend_from_slice(&query);
                    if tls.write_all(&framed).is_ok() {
                        let mut lenb = [0u8; 2];
                        if tls.read_exact(&mut lenb).is_ok() {
                            let mut resp = vec![0u8; u16::from_be_bytes(lenb) as usize];
                            if tls.read_exact(&mut resp).is_ok() {
                                let ips: Vec<std::net::IpAddr> =
                                    dns_answers(&resp).into_iter().map(std::net::IpAddr::V4).collect();
                                if !ips.is_empty() {
                                    return Ok(ips);
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    // UDP 53
    let udp_srv = YANDEX_UDP[i % YANDEX_UDP.len()];
    let sock = std::net::UdpSocket::bind("0.0.0.0:0").map_err(|e| e.to_string())?;
    sock.set_read_timeout(Some(Duration::from_secs(2))).map_err(|e| e.to_string())?;
    sock.connect(udp_srv).map_err(|e| e.to_string())?;
    sock.send(&query).map_err(|e| e.to_string())?;
    let mut buf = [0u8; 1500];
    let n = sock.recv(&mut buf).map_err(|e| e.to_string())?;
    let ips: Vec<std::net::IpAddr> = dns_answers(&buf[..n]).into_iter().map(std::net::IpAddr::V4).collect();
    if ips.is_empty() {
        return Err(format!("DNS {host}: нет A-записей"));
    }
    Ok(ips)
}

/// Resolves `host`: system resolver first, then Yandex, as in providers.DialTCPWithPortHop.
pub(crate) fn resolve_host(host: &str, port: u16) -> Result<Vec<std::net::SocketAddr>, String> {
    if let Ok(addrs) = (host, port).to_socket_addrs() {
        let v: Vec<std::net::SocketAddr> = addrs.collect();
        if !v.is_empty() {
            return Ok(v);
        }
    }
    let ips = yandex_lookup(host)?;
    Ok(ips.into_iter().map(|ip| std::net::SocketAddr::new(ip, port)).collect())
}

/// Dials `host:port` with up to PORT_HOP_ATTEMPTS fresh TCP connections. Each attempt uses a new
/// source port, as in providers.DialTCPWithPortHop. IPv4 is preferred. TCP keepalive is 15s.
fn port_hop_connect(host: &str, port: u16) -> Result<TcpStream, String> {
    let addrs = resolve_host(host, port)?;
    let target = addrs
        .iter()
        .find(|a| a.is_ipv4())
        .or_else(|| addrs.first())
        .copied()
        .ok_or_else(|| format!("DNS {host}: нет адресов"))?;
    let mut last = String::new();
    for _ in 0..PORT_HOP_ATTEMPTS {
        match TcpStream::connect_timeout(&target, PORT_HOP_TIMEOUT) {
            Ok(s) => {
                let _ = s.set_nodelay(true);
                let ka = socket2::TcpKeepalive::new().with_time(KEEPALIVE).with_interval(KEEPALIVE);
                let _ = socket2::SockRef::from(&s).set_tcp_keepalive(&ka);
                return Ok(s);
            }
            Err(e) => last = e.to_string(),
        }
    }
    Err(format!("tcp port-hop failed after {PORT_HOP_ATTEMPTS} attempts ({host}:{port}): {last}"))
}

/// Parses `wrtc://<domain>/<room>` (or a bare `<domain>/<room>`).
pub fn parse_room(raw: &str) -> Result<(String, String), String> {
    let body = raw.trim().strip_prefix("wrtc://").unwrap_or(raw.trim());
    let mut parts = body.splitn(2, '/');
    let domain = parts.next().unwrap_or("").to_ascii_lowercase();
    let room = parts.next().unwrap_or("").trim_matches('/').to_string();
    if domain.is_empty() || room.is_empty() {
        return Err("неверная ссылка комнаты, нужна wrtc://домен/комната".into());
    }
    Ok((domain, room))
}

/// Percent-encodes a query value, keeping unreserved characters.
fn enc(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || b"-_.~".contains(&b) {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn xml_unescape(s: &str) -> String {
    s.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&amp;", "&")
}

/// Reads one attribute value from an XML start tag.
fn attr(tag: &str, name: &str) -> String {
    let key = format!("{name}=\"");
    match tag.find(&key) {
        Some(p) => {
            let rest = &tag[p + key.len()..];
            xml_unescape(&rest[..rest.find('"').unwrap_or(0)])
        }
        None => String::new(),
    }
}

/// Collects every `<service .../>` element in a frame.
fn parse_services(frame: &str, out: &mut Vec<IceServer>) {
    let mut rest = frame;
    while let Some(i) = rest.find("<service ") {
        let tail = &rest[i..];
        let end = tail.find('>').map(|e| e + 1).unwrap_or(tail.len());
        let tag = &tail[..end];
        out.push(IceServer {
            typ: attr(tag, "type").to_ascii_lowercase(),
            host: attr(tag, "host"),
            port: attr(tag, "port").parse().unwrap_or(0),
            username: attr(tag, "username"),
            password: attr(tag, "password"),
            transport: attr(tag, "transport").to_ascii_lowercase(),
        });
        rest = &tail[end..];
    }
}

fn set_timeouts(ws: &mut WebSocket<MaybeTlsStream<TcpStream>>, d: Duration) {
    match ws.get_mut() {
        MaybeTlsStream::Plain(s) => {
            let _ = s.set_read_timeout(Some(d));
            let _ = s.set_write_timeout(Some(d));
        }
        MaybeTlsStream::Rustls(s) => {
            let t = s.get_ref();
            let _ = t.set_read_timeout(Some(d));
            let _ = t.set_write_timeout(Some(d));
        }
        _ => {}
    }
}

fn send_xml(ws: &mut WebSocket<MaybeTlsStream<TcpStream>>, xml: &str) -> Result<(), String> {
    ws.send(Message::Text(xml.to_string().into())).map_err(|e| e.to_string())
}

/// Returns the next text frame, or Err on timeout or close.
fn next_frame(ws: &mut WebSocket<MaybeTlsStream<TcpStream>>, until: Instant) -> Result<String, String> {
    loop {
        if Instant::now() >= until {
            return Err("таймаут XMPP".into());
        }
        match ws.read() {
            Ok(Message::Text(t)) => return Ok(t.to_string()),
            Ok(Message::Close(_)) => return Err("XMPP: сервер закрыл соединение".into()),
            Ok(_) => continue,
            Err(tungstenite::Error::Io(e)) if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut) => {
                continue;
            }
            Err(e) => return Err(e.to_string()),
        }
    }
}

/// Waits for a frame matching `pred`. Errors on `<failure` during SASL.
fn wait_for(
    ws: &mut WebSocket<MaybeTlsStream<TcpStream>>,
    until: Instant,
    what: &str,
    pred: impl Fn(&str) -> bool,
) -> Result<(), String> {
    loop {
        let f = next_frame(ws, until).map_err(|e| format!("{what}: {e}"))?;
        if f.contains("<failure") {
            return Err(format!("{what}: отказ сервера"));
        }
        if pred(&f) {
            return Ok(());
        }
    }
}

/// Runs one XMPP session over an already-chosen wss URL and returns its extdisco TURN servers.
fn run_session(url: &str, domain: &str, cookies: &str, conf: &str, budget: Duration) -> Result<Vec<IceServer>, String> {
    use tungstenite::client::IntoClientRequest;
    let parsed = url::Url::parse(url).map_err(|e| e.to_string())?;
    let host = parsed.host_str().ok_or("wss: нет хоста")?.to_string();
    let port = parsed.port_or_known_default().unwrap_or(443);
    let tcp = port_hop_connect(&host, port)?;
    tcp.set_read_timeout(Some(IO_TIMEOUT)).map_err(|e| e.to_string())?;
    tcp.set_write_timeout(Some(IO_TIMEOUT)).map_err(|e| e.to_string())?;

    let mut req = url.into_client_request().map_err(|e| e.to_string())?;
    {
        let h = req.headers_mut();
        h.insert("Sec-WebSocket-Protocol", HeaderValue::from_static("xmpp"));
        h.insert("User-Agent", HeaderValue::from_static(UA));
        h.insert("Accept-Language", HeaderValue::from_static(ACCEPT_LANGUAGE));
        h.insert(
            "Origin",
            HeaderValue::from_str(&format!("https://{domain}")).map_err(|e| e.to_string())?,
        );
        if !cookies.is_empty() {
            h.insert("Cookie", HeaderValue::from_str(cookies).map_err(|e| e.to_string())?);
        }
    }
    let (mut ws, _resp) = tungstenite::client_tls(req, tcp).map_err(|e| format!("wss: {e}"))?;
    set_timeouts(&mut ws, IO_TIMEOUT);

    let until = Instant::now() + budget;
    let mut endpoint_bytes = [0u8; 4];
    OsRng.fill_bytes(&mut endpoint_bytes);
    let endpoint: String = format!("wrtctun-{}", endpoint_bytes.iter().map(|b| format!("{b:02x}")).collect::<String>());
    let room_jid = format!("{}@{}", conf.to_ascii_lowercase(), MUC_DOMAIN);

    let open = format!(r#"<open xmlns="urn:ietf:params:xml:ns:xmpp-framing" to="{XMPP_DOMAIN}" version="1.0"/>"#);
    send_xml(&mut ws, &open)?;
    wait_for(&mut ws, until, "open", |f| f.contains("<open"))?;

    send_xml(&mut ws, r#"<auth xmlns="urn:ietf:params:xml:ns:xmpp-sasl" mechanism="ANONYMOUS"/>"#)?;
    wait_for(&mut ws, until, "sasl", |f| f.contains("<success"))?;

    send_xml(&mut ws, &open)?;
    wait_for(&mut ws, until, "post-sasl open", |f| f.contains("<open"))?;

    send_xml(
        &mut ws,
        &format!(
            r#"<iq xmlns="jabber:client" id="_bind_auth_2" type="set"><bind xmlns="urn:ietf:params:xml:ns:xmpp-bind"><resource>{endpoint}</resource></bind></iq>"#
        ),
    )?;
    wait_for(&mut ws, until, "bind", |f| f.contains("_bind_auth_2") || f.contains("<jid>"))?;

    send_xml(
        &mut ws,
        &format!(r#"<iq xmlns="jabber:client" id="extdisco_1" to="{XMPP_DOMAIN}" type="get"><services xmlns="urn:xmpp:extdisco:2"/></iq>"#),
    )?;
    send_xml(
        &mut ws,
        &format!(
            r#"<presence xmlns="jabber:client" to="{room_jid}/{endpoint}"><x xmlns="http://jabber.org/protocol/muc"/><nick xmlns="http://jabber.org/protocol/nick">{nick}</nick><audiomuted>false</audiomuted><videomuted>false</videomuted><c xmlns="http://jabber.org/protocol/caps" node="http://jitsi.org/jitsimeet" ver="2.1-wrtctun"/></presence>"#,
            nick = random_display_name()
        ),
    )?;

    // Collect services until the join is confirmed and at least one service arrived,
    // then give the rest of the list a short grace period.
    let mut services: Vec<IceServer> = Vec::new();
    let mut self_seen = false;
    let mut first_ice: Option<Instant> = None;
    loop {
        if Instant::now() >= until {
            break;
        }
        let f = match next_frame(&mut ws, until) {
            Ok(f) => f,
            Err(_) => break,
        };
        if f.contains("<services") {
            parse_services(&f, &mut services);
            first_ice.get_or_insert_with(Instant::now);
        }
        if f.contains("code=\"110\"") || (f.contains("<presence") && f.contains(&format!("/{endpoint}\""))) {
            self_seen = true;
        }
        if let Some(t) = first_ice {
            if self_seen || t.elapsed() > Duration::from_secs(3) {
                break;
            }
        }
    }

    let _ = send_xml(&mut ws, r#"<close xmlns="urn:ietf:params:xml:ns:xmpp-framing"/>"#);
    let _ = ws.close(None);

    services.retain(|s| !s.username.is_empty());
    Ok(services)
}

/// One HTTPS/1.1 request over the port-hop dialer, with the browser headers and the cookie jar.
/// Connection: close, so the body runs to EOF. Non-2xx status is an error.
fn https_request(jar: &Jar, method: &str, host: &str, path: &str, extra: &[(&str, String)], ctype: &str, body: Option<&str>) -> Result<String, String> {
    use std::io::{Read, Write};
    use std::sync::Arc;

    let tcp = port_hop_connect(host, 443)?;
    tcp.set_read_timeout(Some(Duration::from_secs(15))).map_err(|e| e.to_string())?;
    tcp.set_write_timeout(Some(Duration::from_secs(15))).map_err(|e| e.to_string())?;

    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let cfg = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let name = rustls::pki_types::ServerName::try_from(host.to_string()).map_err(|e| e.to_string())?;
    let conn = rustls::ClientConnection::new(Arc::new(cfg), name).map_err(|e| e.to_string())?;
    let mut tls = rustls::StreamOwned::new(conn, tcp);

    let mut req = format!("{method} {path} HTTP/1.1\r\nHost: {host}\r\n");
    req.push_str(&format!("User-Agent: {UA}\r\n"));
    req.push_str(&format!("Accept-Language: {ACCEPT_LANGUAGE}\r\n"));
    req.push_str(&format!("sec-ch-ua: {SEC_CH_UA}\r\nsec-ch-ua-mobile: ?0\r\nsec-ch-ua-platform: \"Windows\"\r\n"));
    req.push_str("Accept: application/json, text/plain, */*\r\n");
    req.push_str("Sec-Fetch-Dest: empty\r\nSec-Fetch-Mode: cors\r\nSec-Fetch-Site: same-origin\r\n");
    let cookies = jar.header();
    if !cookies.is_empty() {
        req.push_str(&format!("Cookie: {cookies}\r\n"));
    }
    for (k, v) in extra {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    if let Some(b) = body {
        req.push_str(&format!("Content-Type: {ctype}\r\n"));
        req.push_str(&format!("Content-Length: {}\r\n", b.len()));
    }
    req.push_str("Connection: close\r\n\r\n");
    if let Some(b) = body {
        req.push_str(b);
    }
    tls.write_all(req.as_bytes()).map_err(|e| format!("{method} {host}{path}: {e}"))?;

    let mut raw = Vec::new();
    tls.read_to_end(&mut raw).map_err(|e| format!("{method} {host}{path}: {e}"))?;

    let split = raw.windows(4).position(|w| w == b"\r\n\r\n").ok_or("HTTP: нет заголовков")?;
    let head = String::from_utf8_lossy(&raw[..split]).to_string();
    let body_bytes = &raw[split + 4..];
    let status: u16 = head
        .split_whitespace()
        .nth(1)
        .and_then(|c| c.parse().ok())
        .ok_or("HTTP: нет статуса")?;

    for line in head.lines().skip(1) {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("set-cookie") {
                let pair = v.trim().split(';').next().unwrap_or("");
                if let Some((n, val)) = pair.split_once('=') {
                    let mut jar_ = jar.cookies.lock().unwrap_or_else(|e| e.into_inner());
                    let n = n.trim().to_string();
                    jar_.retain(|(x, _)| *x != n);
                    jar_.push((n, val.trim().to_string()));
                }
            }
        }
    }

    let chunked = head.lines().any(|l| {
        l.to_ascii_lowercase().starts_with("transfer-encoding:") && l.to_ascii_lowercase().contains("chunked")
    });
    let body_out = if chunked { dechunk(body_bytes)? } else { body_bytes.to_vec() };

    if !(200..300).contains(&status) {
        return Err(format!("{method} {host}{path} HTTP {status}: {}", String::from_utf8_lossy(&body_out)));
    }
    String::from_utf8(body_out).map_err(|e| e.to_string())
}

/// Decodes a chunked HTTP body.
fn dechunk(mut b: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    loop {
        let line_end = b.windows(2).position(|w| w == b"\r\n").ok_or("chunked: нет размера")?;
        let size_str = String::from_utf8_lossy(&b[..line_end]).to_string();
        let size = usize::from_str_radix(size_str.split(';').next().unwrap_or("").trim(), 16)
            .map_err(|_| "chunked: плохой размер")?;
        b = &b[line_end + 2..];
        if size == 0 {
            return Ok(out);
        }
        if b.len() < size {
            return Err("chunked: обрезано".into());
        }
        out.extend_from_slice(&b[..size]);
        b = &b[size..];
        if b.starts_with(b"\r\n") {
            b = &b[2..];
        }
    }
}

fn api_get(jar: &Jar, host: &str, path: &str, bearer: Option<&str>) -> Result<String, String> {
    let mut extra: Vec<(&str, String)> = Vec::new();
    if let Some(b) = bearer {
        extra.push(("Authorization", b.to_string()));
    }
    https_request(jar, "GET", host, path, &extra, "", None)
}

fn api_post(jar: &Jar, host: &str, path: &str, body: &str) -> Result<String, String> {
    https_request(jar, "POST", host, path, &[], "application/json", Some(body))
}

/// Fetches the TURN servers of a KonturTalk room. `room` is `wrtc://domain/room`.
pub fn fetch_ktalk(room: &str, budget_secs: u64) -> Result<RoomTurn, String> {
    let (domain, short) = parse_room(room)?;
    if !domain.ends_with(".ktalk.ru") {
        return Err("пока поддерживается только ktalk.ru (dion и Jitsi не портированы)".into());
    }
    if !short.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_') {
        return Err("неверное имя комнаты".into());
    }
    let jar = Jar::default();
    let mut secret = [0u8; 8];
    OsRng.fill_bytes(&mut secret);
    let anon: String = secret.iter().map(|b| format!("{b:02x}")).collect();
    let name = random_display_name();
    let auth_body = format!(r#"{{"name":"{name}","anonymousSecret":"{anon}","consentOnCreate":true}}"#);
    let auth_resp = api_post(&jar, &domain, "/api/authorize/session", &auth_body)?;
    let token = json_str(&auth_resp, "token")
        .filter(|t| !t.is_empty())
        .ok_or("ktalk: в ответе нет token")?;

    let room_resp = api_get(&jar, &domain, &format!("/api/rooms/{short}"), Some(&format!("Session {token}")))?;
    let conf = json_str(&room_resp, "conferenceId")
        .filter(|c| !c.is_empty())
        .ok_or("ktalk: в ответе нет conferenceId")?;

    let budget = Duration::from_secs(budget_secs.max(5));
    let cookies = jar.header();
    let primary = format!("wss://{domain}/jitsi/xmpp-websocket?room={}&sessionToken={}", enc(&conf), enc(&token));
    let fallback = format!("wss://{domain}/xmpp-websocket?room={}&token={}&lists=true", enc(&conf), enc(&token));
    let mut last_err = String::from("нет попыток");
    for url in [primary, fallback] {
        match run_session(&url, &domain, &cookies, &conf, budget) {
            Ok(list) => {
                let udp: Vec<IceServer> = list
                    .iter()
                    .filter(|s| s.typ == "turn" && (s.transport == "udp" || s.transport.is_empty()))
                    .cloned()
                    .collect();
                let tcp: Vec<IceServer> = list
                    .iter()
                    .filter(|s| s.typ == "turns" || (s.typ == "turn" && s.transport == "tcp"))
                    .cloned()
                    .collect();
                if udp.is_empty() && tcp.is_empty() {
                    last_err = format!("нет TURN-серверов в комнате {domain}");
                    continue;
                }
                return Ok(RoomTurn { domain, udp, tcp });
            }
            Err(e) => last_err = e,
        }
    }
    Err(last_err)
}

/// Reads the value of `key` from a Jitsi config.js, as the first match of `key\s*:\s*['"]value['"]`.
fn config_value(js: &str, key: &str) -> Option<String> {
    let mut from = 0;
    while let Some(pos) = js[from..].find(key) {
        let start = from + pos + key.len();
        let rest = js[start..].trim_start();
        if let Some(after) = rest.strip_prefix(':') {
            let after = after.trim_start();
            if let Some(q) = after.chars().next().filter(|c| *c == '\'' || *c == '"') {
                let body = &after[1..];
                if let Some(end) = body.find(q) {
                    if end > 0 {
                        return Some(body[..end].to_string());
                    }
                }
            }
        }
        from = start;
    }
    None
}

/// Attribute value from a BOSH/XMPP reply, either quote style.
fn xml_attr(text: &str, name: &str) -> Option<String> {
    for q in ['\'', '"'] {
        let key = format!("{name}={q}");
        if let Some(p) = text.find(&key) {
            let rest = &text[p + key.len()..];
            if let Some(end) = rest.find(q) {
                return Some(rest[..end].to_string());
            }
        }
    }
    None
}

/// TURN servers from a Jitsi BOSH endpoint (postgrespro.ru rooms), as providers/bosh_turn.go.
pub fn fetch_bosh(domain: &str, room: &str, jar: &Jar) -> Result<Vec<IceServer>, String> {
    let config = https_request(jar, "GET", domain, "/config.js", &[], "", None).unwrap_or_default();
    let main_dom = config_value(&config, "domain").unwrap_or_else(|| domain.to_string());
    let anon_dom = config_value(&config, "anonymousdomain").unwrap_or_else(|| format!("guest.{domain}"));
    let mut bosh = config_value(&config, "bosh").unwrap_or_else(|| "/http-bind".to_string());
    if bosh.starts_with("//") {
        bosh = format!("https:{bosh}");
    }
    let bosh_url = if bosh.starts_with("http") {
        bosh
    } else {
        format!("https://{domain}{}", if bosh.starts_with('/') { bosh } else { format!("/{bosh}") })
    };
    let mut url = url::Url::parse(&bosh_url).map_err(|e| format!("bosh url: {e}"))?;
    let host = url.host_str().ok_or("bosh url: нет хоста")?.to_string();
    url.query_pairs_mut().append_pair("room", room);
    let path = match url.query() {
        Some(q) => format!("{}?{q}", url.path()),
        None => url.path().to_string(),
    };

    let mut rid: u64 = 1_000_000_000 + (OsRng.next_u64() % 900_000_000);
    let post = |xml: &str| https_request(jar, "POST", &host, &path, &[], "text/xml; charset=utf-8", Some(xml));

    let init = format!(
        "<body content='text/xml; charset=utf-8' hold='1' rid='{rid}' to='{anon_dom}' ver='1.6' wait='15' ack='1' xml:lang='en' xmlns='http://jabber.org/protocol/httpbind' xmlns:xmpp='urn:xmpp:xbosh' xmpp:version='1.0'/>"
    );
    let raw1 = post(&init).map_err(|e| format!("bosh init: {e}"))?;
    let sid = xml_attr(&raw1, "sid").filter(|s| !s.is_empty()).ok_or("bosh init: нет sid")?;

    rid += 1;
    let auth = format!(
        "<body rid='{rid}' sid='{sid}' xmlns='http://jabber.org/protocol/httpbind'><auth xmlns='urn:ietf:params:xml:ns:xmpp-sasl' mechanism='ANONYMOUS'/></body>"
    );
    let raw2 = post(&auth).map_err(|e| format!("bosh sasl: {e}"))?;
    if !raw2.contains("<success") {
        return Err("bosh sasl: отказ сервера".into());
    }

    rid += 1;
    let restart = format!(
        "<body rid='{rid}' sid='{sid}' to='{anon_dom}' xml:lang='en' xmpp:restart='true' xmlns='http://jabber.org/protocol/httpbind' xmlns:xmpp='urn:xmpp:xbosh'/>"
    );
    post(&restart).map_err(|e| format!("bosh restart: {e}"))?;

    rid += 1;
    let bind = format!(
        "<body rid='{rid}' sid='{sid}' xmlns='http://jabber.org/protocol/httpbind'><iq id='_bind_auth_2' type='set' xmlns='jabber:client'><bind xmlns='urn:ietf:params:xml:ns:xmpp-bind'/></iq></body>"
    );
    let raw4 = post(&bind).map_err(|e| format!("bosh bind: {e}"))?;
    if !raw4.contains("<jid") {
        return Err("bosh bind: нет jid".into());
    }

    rid += 1;
    let disco = format!(
        "<body rid='{rid}' sid='{sid}' xmlns='http://jabber.org/protocol/httpbind'><iq type='get' to='{main_dom}' id='e1' xmlns='jabber:client'><services xmlns='urn:xmpp:extdisco:2'/></iq></body>"
    );
    let raw5 = post(&disco).map_err(|e| format!("bosh extdisco: {e}"))?;
    let mut services = Vec::new();
    parse_services(&raw5, &mut services);

    let out: Vec<IceServer> = services
        .into_iter()
        .filter(|s| !s.host.is_empty() && !s.username.is_empty())
        .map(|mut s| {
            if s.port == 0 {
                s.port = if s.typ == "turns" { 5349 } else { 3478 };
            }
            s
        })
        .collect();
    if out.is_empty() {
        return Err(format!("bosh extdisco: нет TURN-серверов в {main_dom}"));
    }
    Ok(out)
}

/// Fetches TURN servers for any supported room: postgrespro.ru uses BOSH, ktalk.ru uses the ktalk bootstrap.
pub fn fetch_room(room: &str, budget_secs: u64) -> Result<RoomTurn, String> {
    let (domain, short) = parse_room(room)?;
    if domain.contains("postgrespro.ru") {
        let jar = Jar::default();
        let list = fetch_bosh(&domain, &short, &jar)?;
        let udp: Vec<IceServer> = list
            .iter()
            .filter(|s| s.typ == "turn" && (s.transport == "udp" || s.transport.is_empty()))
            .cloned()
            .collect();
        let tcp: Vec<IceServer> = list
            .iter()
            .filter(|s| s.typ == "turns" || (s.typ == "turn" && s.transport == "tcp"))
            .cloned()
            .collect();
        return Ok(RoomTurn { domain, udp, tcp });
    }
    fetch_ktalk(room, budget_secs)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_room_url() {
        assert_eq!(
            parse_room("wrtc://n4h2vol5.ktalk.ru/brx1aoj3inyn").unwrap(),
            ("n4h2vol5.ktalk.ru".to_string(), "brx1aoj3inyn".to_string())
        );
        assert!(parse_room("wrtc://nohost").is_err());
    }

    #[test]
    fn parses_services() {
        let frame = r#"<iq id="extdisco_1"><services><service type="turn" host="1.2.3.4" port="3478" transport="udp" username="u&amp;1" password="p"/><service type="turns" host="h" port="5349" transport="tcp" username="u2" password="p2"/></services></iq>"#;
        let mut out = Vec::new();
        parse_services(frame, &mut out);
        assert_eq!(out.len(), 2);
        assert_eq!(out[0].host, "1.2.3.4");
        assert_eq!(out[0].port, 3478);
        assert_eq!(out[0].username, "u&1");
        assert_eq!(out[1].typ, "turns");
    }
}
