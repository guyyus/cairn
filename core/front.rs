//! Soar front. Users connect to 127.0.0.1:9334 (SOCKS5, SOCKS4/4a, HTTP CONNECT, or an absolute-URI
//! HTTP request). Every connection opens its own Soar session.
//!
//! Cairn drives traffic through the control endpoint 127.0.0.2:9334. It sends "host:port\n", then
//! the bytes to send. The reply is "OK\n" or "ERR <reason>\n". After OK, bytes flow both ways until
//! either side closes.
//!
//! Nothing here starts a process. A panic is caught and reported as the state "core crashed: …",
//! so the app stays open.

use std::any::Any;
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::raw::{c_char, c_int};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::Engine;
use ed25519_dalek::VerifyingKey;

use crate::soar::client::{Client, ClientConfig, Conn, TcpMode};
use crate::soar::net::{TcpListener, TcpStream};
use crate::soar::rt;

/// Where users connect.
pub const LISTEN: &str = "127.0.0.1:9334";
/// Control endpoint: Cairn sends "host:port\n", then the bytes to send.
pub const CONTROL: &str = "127.0.0.2:9334";

/// Settings for the Soar backend. Each connection builds its own client from these.
#[derive(Clone)]
pub struct SoarArgs {
    pub zone: String,
    /// Base64 Ed25519 server key.
    pub pubkey: String,
    /// Comma-separated resolver addresses.
    pub resolvers: String,
    /// auto | on | only | off
    pub tcp: String,
    pub discover: bool,
    pub country: String,
}

struct Run {
    stop: Arc<AtomicBool>,
}

static RUN: Mutex<Option<Run>> = Mutex::new(None);
static STATE: Mutex<String> = Mutex::new(String::new());

fn set_state(s: &str) {
    if let Ok(mut g) = STATE.lock() {
        *g = s.to_owned();
    }
}

/// Text of a caught panic payload.
pub fn panic_text(p: Box<dyn Any + Send>) -> String {
    if let Some(s) = p.downcast_ref::<&str>() {
        return (*s).to_owned();
    }
    if let Some(s) = p.downcast_ref::<String>() {
        return s.clone();
    }
    "unknown panic".to_owned()
}

fn soar_cfg(a: &SoarArgs) -> Result<ClientConfig, String> {
    let key_bytes = base64::engine::general_purpose::STANDARD
        .decode(a.pubkey.trim())
        .map_err(|_| "pubkey: не base64".to_string())?;
    let key_arr = <[u8; 32]>::try_from(key_bytes.as_slice())
        .map_err(|_| "pubkey: нужно 32 байта".to_string())?;
    let key = VerifyingKey::from_bytes(&key_arr).map_err(|_| "pubkey: не ключ Ed25519".to_string())?;
    let resolvers: Vec<String> = a
        .resolvers
        .split(',')
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .collect();
    if resolvers.is_empty() {
        return Err("нет resolvers".into());
    }
    let refs: Vec<&str> = resolvers.iter().map(String::as_str).collect();
    let mut cfg = ClientConfig::new(&a.zone, key, &refs);
    cfg.tcp = match a.tcp.as_str() {
        "on" => TcpMode::On,
        "only" => TcpMode::Only,
        "off" => TcpMode::Off,
        _ => TcpMode::Auto,
    };
    cfg.discovery.enabled = a.discover;
    cfg.discovery.country = a.country.clone();
    Ok(cfg)
}

/// Starts the front. Fails if it is already running or the settings are invalid.
pub fn start(a: SoarArgs) -> Result<(), String> {
    soar_cfg(&a)?;
    let mut guard = RUN.lock().unwrap_or_else(|e| e.into_inner());
    if guard.is_some() {
        return Err("уже запущено".into());
    }
    let stop = Arc::new(AtomicBool::new(false));
    let stop_thread = stop.clone();
    set_state("starting");
    let spawned = std::thread::Builder::new().name("front".into()).spawn(move || {
        match catch_unwind(AssertUnwindSafe(|| rt::block_on(serve(a, stop_thread)))) {
            Ok(Ok(())) => set_state("stopped"),
            Ok(Err(e)) => {
                crate::core::log_err(format!("front: {e}"));
                set_state(&format!("error: {e}"));
            }
            Err(p) => {
                let m = format!("core crashed: {}", panic_text(p));
                crate::core::log_err(&m);
                set_state(&m);
            }
        }
        if let Ok(mut g) = RUN.lock() {
            *g = None;
        }
    });
    if let Err(e) = spawned {
        set_state(&format!("error: поток: {e}"));
        return Err(e.to_string());
    }
    *guard = Some(Run { stop });
    Ok(())
}

/// Asks the front to stop. Listeners close within about half a second.
pub fn stop() {
    let running = if let Ok(g) = RUN.lock() {
        match g.as_ref() {
            Some(r) => {
                r.stop.store(true, Ordering::SeqCst);
                true
            }
            None => false,
        }
    } else {
        false
    };
    if running {
        set_state("stopping");
    }
}

pub fn is_running() -> bool {
    RUN.lock().map(|g| g.is_some()).unwrap_or(false)
}

/// Current state: starting, listening, stopping, stopped, "error: …", or "core crashed: …".
pub fn state() -> String {
    STATE.lock().map(|s| s.clone()).unwrap_or_default()
}

// ---------------- server ----------------

async fn serve(a: SoarArgs, stop: Arc<AtomicBool>) -> Result<(), String> {
    let ln = TcpListener::bind(LISTEN)
        .await
        .map_err(|e| format!("bind {LISTEN}: {e}"))?;
    let ctl = TcpListener::bind(CONTROL)
        .await
        .map_err(|e| format!("bind {CONTROL}: {e}"))?;
    let cfg = soar_cfg(&a)?;
    let client = Arc::new(Client::new(cfg).await.map_err(|e| format!("клиент Soar: {e}"))?);
    set_state("listening");
    crate::core::log_info(format!("front: {LISTEN}, control {CONTROL}"));
    rt::spawn(control_loop(ctl, client.clone(), stop.clone()));
    while !stop.load(Ordering::SeqCst) {
        match rt::timeout(Duration::from_millis(500), ln.accept()).await {
            Err(_) => {}
            Ok(Ok((s, _))) => {
                rt::spawn(handle(s, client.clone()));
            }
            Ok(Err(e)) => {
                crate::core::log_warn(format!("front: accept: {e}"));
                rt::sleep(Duration::from_millis(200)).await;
            }
        }
    }
    crate::core::log_info("front: остановлен");
    Ok(())
}

async fn control_loop(ctl: TcpListener, client: Arc<Client>, stop: Arc<AtomicBool>) {
    while !stop.load(Ordering::SeqCst) {
        if let Ok(Ok((s, _))) = rt::timeout(Duration::from_millis(500), ctl.accept()).await {
            rt::spawn(control(s, client.clone()));
        }
    }
}

/// Cairn's traffic channel: "host:port\n", then the bytes to send through Soar.
async fn control(s: TcpStream, client: Arc<Client>) {
    let mut f = Front {
        s,
        buf: Vec::new(),
        pos: 0,
    };
    let line = match f.take_until(b"\n", 512).await {
        Ok(l) => l,
        Err(e) => {
            let _ = f.s.write_all(format!("ERR {e}\n").as_bytes()).await;
            return;
        }
    };
    let target = String::from_utf8_lossy(&line).trim().to_string();
    if !target.contains(':') {
        let _ = f.s.write_all(b"ERR want host:port\n").await;
        return;
    }
    let tunnel = match dial(&client, &target).await {
        Ok(t) => t,
        Err(e) => {
            let _ = f.s.write_all(format!("ERR {e}\n").as_bytes()).await;
            crate::core::log_warn(format!("control: {target}: {e}"));
            return;
        }
    };
    if f.s.write_all(b"OK\n").await.is_err() {
        return;
    }
    crate::core::log_info(format!("control → {target}"));
    let prefix = f.rest();
    relay(f.s, Arc::new(tunnel), prefix).await;
}

// ---------------- one client connection ----------------

/// Buffered reader over one client socket. Bytes read past a request are kept for the tunnel.
struct Front {
    s: TcpStream,
    buf: Vec<u8>,
    pos: usize,
}

impl Front {
    async fn fill(&mut self) -> io::Result<()> {
        let mut tmp = [0u8; 2048];
        let n = self.s.read(&mut tmp).await?;
        if n == 0 {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "client closed"));
        }
        self.buf.extend_from_slice(&tmp[..n]);
        Ok(())
    }

    async fn peek(&mut self) -> io::Result<u8> {
        while self.buf.len() == self.pos {
            self.fill().await?;
        }
        Ok(self.buf[self.pos])
    }

    async fn take(&mut self, n: usize) -> io::Result<Vec<u8>> {
        while self.buf.len() - self.pos < n {
            self.fill().await?;
        }
        let v = self.buf[self.pos..self.pos + n].to_vec();
        self.pos += n;
        Ok(v)
    }

    async fn take_until(&mut self, delim: &[u8], max: usize) -> io::Result<Vec<u8>> {
        loop {
            if let Some(i) = find(&self.buf[self.pos..], delim) {
                let end = self.pos + i + delim.len();
                let v = self.buf[self.pos..end].to_vec();
                self.pos = end;
                return Ok(v);
            }
            if self.buf.len() - self.pos > max {
                return Err(io::Error::other("request too long"));
            }
            self.fill().await?;
        }
    }

    /// Everything buffered but not consumed.
    fn rest(&mut self) -> Vec<u8> {
        let v = self.buf[self.pos..].to_vec();
        self.buf.clear();
        self.pos = 0;
        v
    }
}

fn find(h: &[u8], n: &[u8]) -> Option<usize> {
    h.windows(n.len()).position(|w| w == n)
}

/// A parsed client request: protocol, destination, and bytes to send to the tunnel first.
struct Req {
    proto: &'static str,
    target: String,
    prefix: Vec<u8>,
}

async fn parse(f: &mut Front) -> io::Result<Req> {
    match f.peek().await? {
        5 => parse_socks5(f).await,
        4 => parse_socks4(f).await,
        _ => parse_http(f).await,
    }
}

async fn parse_socks5(f: &mut Front) -> io::Result<Req> {
    f.take(1).await?; // version
    let n = f.take(1).await?[0] as usize;
    let methods = f.take(n).await?;
    if !methods.contains(&0) {
        let _ = f.s.write_all(&[5, 0xFF]).await;
        return Err(io::Error::other("socks5: no auth method"));
    }
    f.s.write_all(&[5, 0]).await?;
    let h = f.take(4).await?; // ver cmd rsv atyp
    if h[1] != 1 {
        let _ = f.s.write_all(&[5, 7, 0, 1, 0, 0, 0, 0, 0, 0]).await;
        return Err(io::Error::other("socks5: only CONNECT"));
    }
    let host = match h[3] {
        1 => Ipv4Addr::from(<[u8; 4]>::try_from(f.take(4).await?.as_slice()).unwrap_or([0; 4])).to_string(),
        3 => {
            let len = f.take(1).await?[0] as usize;
            String::from_utf8(f.take(len).await?).map_err(io::Error::other)?
        }
        4 => {
            let a = <[u8; 16]>::try_from(f.take(16).await?.as_slice()).unwrap_or([0; 16]);
            format!("[{}]", Ipv6Addr::from(a))
        }
        t => return Err(io::Error::other(format!("socks5: address type {t}"))),
    };
    let p = f.take(2).await?;
    let port = u16::from_be_bytes([p[0], p[1]]);
    let host = if host.contains(':') && !host.starts_with('[') { format!("[{host}]") } else { host };
    Ok(Req {
        proto: "socks5",
        target: format!("{host}:{port}"),
        prefix: f.rest(),
    })
}

async fn parse_socks4(f: &mut Front) -> io::Result<Req> {
    let h = f.take(8).await?; // VN CD port(2) ip(4)
    if h[1] != 1 {
        let _ = f.s.write_all(&[0, 0x5B, 0, 0, 0, 0, 0, 0]).await;
        return Err(io::Error::other("socks4: only CONNECT"));
    }
    let port = u16::from_be_bytes([h[2], h[3]]);
    let ip = [h[4], h[5], h[6], h[7]];
    f.take_until(&[0], 512).await?; // user id, ignored
    let host = if ip[0] == 0 && ip[1] == 0 && ip[2] == 0 && ip[3] != 0 {
        // SOCKS4a: the destination is a domain name after the user id.
        let d = f.take_until(&[0], 512).await?;
        String::from_utf8(d[..d.len() - 1].to_vec()).map_err(io::Error::other)?
    } else {
        Ipv4Addr::from(ip).to_string()
    };
    Ok(Req {
        proto: "socks4",
        target: format!("{host}:{port}"),
        prefix: f.rest(),
    })
}

async fn parse_http(f: &mut Front) -> io::Result<Req> {
    let head = f.take_until(b"\r\n\r\n", 16384).await?;
    let text = String::from_utf8_lossy(&head).to_string();
    let first_end = text.find("\r\n").unwrap_or(text.len());
    let parts: Vec<&str> = text[..first_end].split_whitespace().collect();
    if parts.len() < 3 {
        return Err(io::Error::other("http: bad request line"));
    }
    let (method, url, version) = (parts[0], parts[1], parts[2]);
    if method.eq_ignore_ascii_case("CONNECT") {
        let target = if url.contains(':') { url.to_owned() } else { format!("{url}:443") };
        return Ok(Req {
            proto: "http-connect",
            target,
            prefix: f.rest(),
        });
    }
    // Plain request with an absolute URI: http://host[:port]/path
    let rest = url
        .strip_prefix("http://")
        .ok_or_else(|| io::Error::other("http: only absolute http:// URLs"))?;
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    let target = if authority.contains(':') { authority.to_owned() } else { format!("{authority}:80") };
    // Origin-form request line, headers unchanged.
    let mut prefix = format!("{method} {path} {version}").into_bytes();
    prefix.extend_from_slice(&text.as_bytes()[first_end..]);
    prefix.extend_from_slice(&f.rest());
    Ok(Req {
        proto: "http",
        target,
        prefix,
    })
}

// ---------------- tunnel ----------------

/// One stream on the shared Soar session.
pub struct Tunnel {
    conn: Conn,
}

impl Tunnel {
    async fn read(&self, b: &mut [u8]) -> io::Result<usize> {
        self.conn.read(b).await
    }

    async fn write_all(&self, b: &[u8]) -> io::Result<()> {
        self.conn.write_all(b).await
    }

    async fn finish(&self) {
        let _ = self.conn.shutdown().await;
    }
}

/// Opens a stream to target on the shared session. Many streams share one session.
async fn dial(client: &Client, target: &str) -> io::Result<Tunnel> {
    let conn = client.connect(target).await?;
    Ok(Tunnel { conn })
}

async fn ok_reply(proto: &str, s: &TcpStream) -> io::Result<()> {
    let bytes: Vec<u8> = match proto {
        "socks5" => vec![5, 0, 0, 1, 0, 0, 0, 0, 0, 0],
        "socks4" => vec![0, 0x5A, 0, 0, 0, 0, 0, 0],
        "http-connect" => b"HTTP/1.1 200 Connection established\r\n\r\n".to_vec(),
        _ => Vec::new(),
    };
    if bytes.is_empty() {
        Ok(())
    } else {
        s.write_all(&bytes).await
    }
}

async fn fail_reply(proto: &str, s: &TcpStream) {
    let bytes: &[u8] = match proto {
        "socks5" => &[5, 1, 0, 1, 0, 0, 0, 0, 0, 0],
        "socks4" => &[0, 0x5B, 0, 0, 0, 0, 0, 0],
        _ => b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n",
    };
    let _ = s.write_all(bytes).await;
}

async fn handle(s: TcpStream, client: Arc<Client>) {
    let mut f = Front {
        s,
        buf: Vec::new(),
        pos: 0,
    };
    let req = match parse(&mut f).await {
        Ok(r) => r,
        Err(e) => {
            crate::core::log_warn(format!("front: {e}"));
            return;
        }
    };
    let tunnel = match dial(&client, &req.target).await {
        Ok(t) => t,
        Err(e) => {
            fail_reply(req.proto, &f.s).await;
            crate::core::log_warn(format!("front: {} {}: {e}", req.proto, req.target));
            return;
        }
    };
    if ok_reply(req.proto, &f.s).await.is_err() {
        return;
    }
    crate::core::log_info(format!("front: {} → {}", req.proto, req.target));
    relay(f.s, Arc::new(tunnel), req.prefix).await;
}

/// Sends the bytes read ahead, then copies both ways until both sides are done.
async fn relay(local: TcpStream, tunnel: Arc<Tunnel>, prefix: Vec<u8>) {
    if !prefix.is_empty() && tunnel.write_all(&prefix).await.is_err() {
        return;
    }
    let local = Arc::new(local);
    let (l1, t1) = (local.clone(), tunnel.clone());
    let up = rt::spawn(async move {
        let mut buf = vec![0u8; 16384];
        loop {
            let n = match l1.read(&mut buf).await {
                Ok(n) => n,
                Err(_) => break,
            };
            if n == 0 || t1.write_all(&buf[..n]).await.is_err() {
                break;
            }
        }
        t1.finish().await;
    });
    let (l2, t2) = (local.clone(), tunnel.clone());
    let down = rt::spawn(async move {
        let mut buf = vec![0u8; 16384];
        loop {
            let n = match t2.read(&mut buf).await {
                Ok(n) => n,
                Err(_) => break,
            };
            if n == 0 || l2.write_all(&buf[..n]).await.is_err() {
                break;
            }
        }
        let _ = l2.shutdown_write();
    });
    let _ = up.await;
    let _ = down.await;
}

// ---------------- C ABI ----------------

fn code(r: Result<(), String>) -> c_int {
    match r {
        Ok(()) => 0,
        Err(e) => {
            if !is_running() {
                set_state(&format!("error: {e}"));
            }
            -1
        }
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn cairn_front_start_soar(
    zone: *const c_char,
    pubkey: *const c_char,
    resolvers: *const c_char,
    tcp: *const c_char,
    discover: c_int,
    country: *const c_char,
) -> c_int {
    match (
        crate::ffi::read(zone),
        crate::ffi::read(pubkey),
        crate::ffi::read(resolvers),
        crate::ffi::read(tcp),
        crate::ffi::read(country),
    ) {
        (Some(z), Some(p), Some(r), Some(t), Some(c)) => code(start(SoarArgs {
            zone: z,
            pubkey: p,
            resolvers: r,
            tcp: t,
            discover: discover != 0,
            country: c,
        })),
        _ => -1,
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn cairn_front_stop() {
    stop();
}

#[unsafe(no_mangle)]
pub extern "C" fn cairn_front_state() -> *mut c_char {
    crate::ffi::to_c(state())
}

// ---------------- JNI ----------------

#[cfg(target_os = "android")]
mod jni_front {
    use jni::objects::{JObject, JString};
    use jni::sys::{jint, jstring};
    use jni::JNIEnv;

    fn text(env: &mut JNIEnv, s: &JString) -> Option<String> {
        let j = env.get_string(s).ok()?;
        let out: String = j.into();
        Some(out)
    }

    #[unsafe(no_mangle)]
    pub extern "system" fn Java_github_guyyus_cairn_Cairn_frontStartSoar(
        mut env: JNIEnv,
        _this: JObject,
        zone: JString,
        pubkey: JString,
        resolvers: JString,
        tcp: JString,
        discover: jint,
        country: JString,
    ) -> jint {
        match (
            text(&mut env, &zone),
            text(&mut env, &pubkey),
            text(&mut env, &resolvers),
            text(&mut env, &tcp),
            text(&mut env, &country),
        ) {
            (Some(z), Some(p), Some(r), Some(t), Some(c)) => super::code(super::start(super::SoarArgs {
                zone: z,
                pubkey: p,
                resolvers: r,
                tcp: t,
                discover: discover != 0,
                country: c,
            })),
            _ => -1,
        }
    }

    #[unsafe(no_mangle)]
    pub extern "system" fn Java_github_guyyus_cairn_Cairn_frontStop(_env: JNIEnv, _this: JObject) {
        super::stop();
    }

    #[unsafe(no_mangle)]
    pub extern "system" fn Java_github_guyyus_cairn_Cairn_frontRunning(_env: JNIEnv, _this: JObject) -> jint {
        super::is_running() as jint
    }

    #[unsafe(no_mangle)]
    pub extern "system" fn Java_github_guyyus_cairn_Cairn_frontState(mut env: JNIEnv, _this: JObject) -> jstring {
        match env.new_string(super::state()) {
            Ok(j) => j.into_raw(),
            Err(_) => std::ptr::null_mut(),
        }
    }
}
