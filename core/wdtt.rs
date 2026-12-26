// SPDX-License-Identifier: GPL-3.0-only
/*
 * Cairn Core — Copyright (C) 2026 GuYyus (@r_FFR_r)
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, version 3 of the License.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <https://www.gnu.org/licenses/>.
 */

// library: core
#[macro_use]
pub mod core {

#![allow(dead_code)]

/// clog!(36, ..) info (cyan), clog!(33, ..) warning (yellow), clog!(31, ..) error (red).
macro_rules! clog {
    ($color:expr, $($arg:tt)*) => {
        $crate::core::emit($color, &format!($($arg)*))
    };
}

/// Debug line (gray), printed only with --debug. Packet contents and passwords are never printed, only sizes.
macro_rules! dlog {
    ($tag:expr, $($arg:tt)*) => {
        if $crate::core::debug_on() {
            $crate::core::emit(90, &format!("[{}] {}", $tag, format!($($arg)*)));
        }
    };
}

use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU64, AtomicUsize, Ordering};
use std::sync::Mutex;

/// Steps shown in the handshake progress bar.
pub const HANDSHAKE_STEPS: usize = 8;

/// Internal/private local bridge addresses (never exposed as user-facing SOCKS5).
pub const WG_LOCAL: &str = "127.0.0.2:9334";
pub const TUN_BRIDGE_LOCAL: &str = "127.0.0.2:9335";

static DEBUG_ON: AtomicBool = AtomicBool::new(false);
static COLOR_ON: AtomicBool = AtomicBool::new(true);
static SPIN_ON: AtomicBool = AtomicBool::new(false);
static SPIN_TICK: AtomicUsize = AtomicUsize::new(0);
static UDP_NOTED: AtomicBool = AtomicBool::new(false);
static OUT_LOCK: Mutex<()> = Mutex::new(());
static PROGRESS: Mutex<Option<(usize, String)>> = Mutex::new(None);

/// Android TUN file descriptor (-1 when not active) and TUN mode flag.
static TUN_FD: AtomicI32 = AtomicI32::new(-1);
static TUN_MODE: AtomicBool = AtomicBool::new(false);

pub fn set_tun_fd(fd: i32) {
    TUN_FD.store(fd, Ordering::SeqCst);
}

pub fn tun_fd() -> i32 {
    TUN_FD.load(Ordering::SeqCst)
}

pub fn set_tun_mode(on: bool) {
    TUN_MODE.store(on, Ordering::SeqCst);
}

pub fn tun_mode() -> bool {
    TUN_MODE.load(Ordering::SeqCst)
}

#[cfg(target_os = "android")]
pub fn protect_socket<T: std::os::unix::io::AsRawFd>(sock: &T) {
    let raw = sock.as_raw_fd();
    if raw >= 0 {
        crate::ffi::jni_glue::call_protect_fd(raw);
    }
}

#[cfg(not(target_os = "android"))]
pub fn protect_socket<T: std::os::unix::io::AsRawFd>(_sock: &T) {}

/// Set by cairn_stop. The accept loop, the retry loop and the tunnel loop check it.
pub static STOP: AtomicBool = AtomicBool::new(false);

pub fn request_stop() {
    STOP.store(true, Ordering::SeqCst);
}

pub fn reset_stop() {
    STOP.store(false, Ordering::SeqCst);
}

pub fn stop_requested() -> bool {
    STOP.load(Ordering::SeqCst)
}

/// How many TURN links the tunnel runs in parallel (one allocation each).
static LINKS: AtomicUsize = AtomicUsize::new(8);

pub fn set_links(n: usize) {
    LINKS.store(n.clamp(1, 128), Ordering::Relaxed);
}

pub fn links() -> usize {
    LINKS.load(Ordering::Relaxed)
}

/// How many links came up in the last connect_links run, and whether that run has finished.
static LINKS_UP: AtomicUsize = AtomicUsize::new(0);
static LINKS_DONE: AtomicBool = AtomicBool::new(false);

pub fn set_links_result(up: usize) {
    CONNECT_PHASE.store(false, Ordering::Relaxed);
    TUNNEL_READY.store(up > 0, Ordering::SeqCst);
    LINKS_UP.store(up, Ordering::SeqCst);
    LINKS_DONE.store(true, Ordering::SeqCst);
}

pub fn links_result() -> Option<usize> {
    if LINKS_DONE.load(Ordering::SeqCst) {
        Some(LINKS_UP.load(Ordering::SeqCst))
    } else {
        None
    }
}

pub fn links_reset() {
    LINKS_DONE.store(false, Ordering::SeqCst);
    LINKS_UP.store(0, Ordering::SeqCst);
}

static CI_JSON: AtomicBool = AtomicBool::new(false);

pub fn set_ci(on: bool) {
    CI_JSON.store(on, Ordering::Relaxed);
}

pub fn set_debug(on: bool) {
    DEBUG_ON.store(on, Ordering::Relaxed);
}

pub fn debug_on() -> bool {
    DEBUG_ON.load(Ordering::Relaxed)
}

pub fn set_color(on: bool) {
    COLOR_ON.store(on, Ordering::Relaxed);
}

struct Streak {
    ts: String,
    text: String,
    color: u8,
    count: u64,
}

static STREAK: Mutex<Option<Streak>> = Mutex::new(None);
static SEEN_PROTO: Mutex<Vec<&'static str>> = Mutex::new(Vec::new());

pub fn note_protocol(name: &'static str) {
    let mut seen = SEEN_PROTO.lock().unwrap_or_else(|e| e.into_inner());
    if !seen.contains(&name) {
        seen.push(name);
        drop(seen);
        log_info(format!("Подключено по [{name}]"));
    }
}

static PROGRESS_SEEN: Mutex<Option<(usize, std::time::Instant)>> = Mutex::new(None);
static CONNECT_PHASE: AtomicBool = AtomicBool::new(false);
static STALL_STRIKES: AtomicUsize = AtomicUsize::new(0);
static OWN_ADDRS: Mutex<Vec<std::net::IpAddr>> = Mutex::new(Vec::new());

fn note_own_addr(ip: std::net::IpAddr) {
    if let Ok(mut v) = OWN_ADDRS.lock() {
        if !v.contains(&ip) {
            v.push(ip);
        }
    }
}

fn is_own_addr(ip: std::net::IpAddr) -> bool {
    OWN_ADDRS.lock().map(|v| v.contains(&ip)).unwrap_or(false)
}

static TUNNEL_READY: AtomicBool = AtomicBool::new(false);
static OWN_RECENT: Mutex<Vec<(String, std::time::Instant)>> = Mutex::new(Vec::new());

fn note_recent(key: String) {
    if let Ok(mut v) = OWN_RECENT.lock() {
        v.retain(|(_, at)| at.elapsed() < Duration::from_secs(10));
        v.push((key, std::time::Instant::now()));
    }
}

fn is_recent(key: &str) -> bool {
    OWN_RECENT
        .lock()
        .map(|v| v.iter().any(|(k, at)| k == key && at.elapsed() < Duration::from_secs(10)))
        .unwrap_or(false)
}

fn host_of(url: &str) -> String {
    let rest = url.split("://").nth(1).unwrap_or(url);
    rest.split(|c: char| c == '/' || c == ':').next().unwrap_or("").to_lowercase()
}

fn own_target(dst: &Dst) -> bool {
    match dst {
        Dst::Ip(ip, _) => is_own_addr(std::net::IpAddr::V4(*ip)) || is_recent(&format!("ip:{ip}")),
        Dst::Name(host, _) => is_recent(&format!("host:{}", host.to_lowercase())),
    }
}

fn route(client: TcpStream, dst: Dst, reply: Reply, jobs: &mpsc::Sender<Job>) -> io::Result<()> {
    if own_target(&dst) {
        loop_stop();
    }
    if TUNNEL_READY.load(Ordering::SeqCst) {
        return jobs.send(Job { dst, client, udp: None, reply }).map_err(|_| other("цикл туннеля остановлен"));
    }
    serve_direct(client, dst, reply)
}

fn serve_direct(mut client: TcpStream, dst: Dst, reply: Reply) -> io::Result<()> {
    use std::net::ToSocketAddrs;
    let addr = match &dst {
        Dst::Ip(ip, port) => SocketAddr::new(std::net::IpAddr::V4(*ip), *port),
        Dst::Name(host, port) => {
            match (host.as_str(), *port).to_socket_addrs().ok().and_then(|mut it| it.find(|a| a.is_ipv4())) {
                Some(a) => a,
                None => {
                    send_reply(&mut client, reply, 0x04)?;
                    return Err(other("нет IPv4-адреса цели"));
                }
            }
        }
    };
    note_recent(format!("ip:{}", addr.ip()));
    if let Dst::Name(host, _) = &dst {
        note_recent(format!("host:{}", host.to_lowercase()));
    }
    let upstream = match TcpStream::connect_timeout(&addr, Duration::from_secs(10)) {
        Ok(u) => {
            protect_socket(&u);
            u
        }
        Err(e) => {
            send_reply(&mut client, reply, 0x05)?;
            return Err(e);
        }
    };
    send_reply(&mut client, reply, 0)?;
    client.set_read_timeout(None)?;
    let mut up_src = client.try_clone()?;
    let mut up_dst = upstream.try_clone()?;
    thread::spawn(move || {
        let _ = io::copy(&mut up_src, &mut up_dst);
        let _ = up_dst.shutdown(std::net::Shutdown::Write);
    });
    let mut down_src = upstream;
    let _ = io::copy(&mut down_src, &mut client);
    let _ = client.shutdown(std::net::Shutdown::Write);
    Ok(())
}

pub fn set_ready(on: bool) {
    TUNNEL_READY.store(on, Ordering::Relaxed);
}

fn refuse_if_not_ready(c: &mut TcpStream, how: Reply) -> bool {
    if TUNNEL_READY.load(Ordering::Relaxed) {
        return false;
    }
    dlog!("proxy", "туннель ещё не готов, запрос отклонён");
    let _ = send_reply(c, how, 0x01);
    true
}

fn loop_stop() -> ! {
    spinner_stop();
    log_err("Cairn остановлен.");
    log_err("Причина: Зацикленный трафик");
    log_err("Как исправить: Добавьте Cairn (или Termux) в исключения Вашего клиента.");
    std::process::exit(1);
}

fn connect_stalled() -> bool {
    if !CONNECT_PHASE.load(Ordering::Relaxed) {
        return false;
    }
    let done: usize = LINK_STEPS.lock().map(|v| v.iter().sum::<usize>()).unwrap_or(0);
    let total = LINK_STEPS.lock().map(|v| v.len().max(1)).unwrap_or(1) * HANDSHAKE_STEPS;
    if done >= total {
        *PROGRESS_SEEN.lock().unwrap_or_else(|e| e.into_inner()) = None;
        STALL_STRIKES.store(0, Ordering::Relaxed);
        return false;
    }
    let stuck = {
        let mut g = PROGRESS_SEEN.lock().unwrap_or_else(|e| e.into_inner());
        match g.as_mut() {
            Some((seen, at)) if *seen == done => {
                if at.elapsed() >= Duration::from_secs(20) {
                    *at = std::time::Instant::now();
                    true
                } else {
                    false
                }
            }
            _ => {
                *g = Some((done, std::time::Instant::now()));
                STALL_STRIKES.store(0, Ordering::Relaxed);
                false
            }
        }
    };
    if !stuck {
        return false;
    }
    if STALL_STRIKES.fetch_add(1, Ordering::Relaxed) == 0 {
        log_warn(format!("Подключение застряло на {done}/{total}, жду ещё 20 с"));
        return false;
    }
    true
}

fn stop_stalled() -> ! {
    spinner_stop();
    log_err("Этот сервер/профиль нерабочий, пожалуйста, попробуйте другой");
    log_err("Если это случается с каждым сервером, проверьте свой интернет");
    std::process::exit(1);
}

static LOG_FILE: Mutex<Option<std::fs::File>> = Mutex::new(None);
pub static REBUILDS: AtomicU64 = AtomicU64::new(0);
static FASTEST_MS: AtomicU64 = AtomicU64::new(0);
static TZ_OFFSET: std::sync::atomic::AtomicI64 = std::sync::atomic::AtomicI64::new(0);

pub fn set_fastest(ms: u128) {
    FASTEST_MS.store(ms as u64, Ordering::Relaxed);
}

fn detect_offset() {
    if let Ok(o) = std::process::Command::new("date").arg("+%z").output() {
        let t = String::from_utf8_lossy(&o.stdout).trim().to_string();
        if t.len() == 5 {
            let sign: i64 = if t.starts_with('-') { -1 } else { 1 };
            let h: i64 = t[1..3].parse().unwrap_or(0);
            let m: i64 = t[3..5].parse().unwrap_or(0);
            TZ_OFFSET.store(sign * (h * 3600 + m * 60), Ordering::Relaxed);
        }
    }
}

fn clock() -> String {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0);
    let secs = (now + TZ_OFFSET.load(Ordering::Relaxed)).rem_euclid(86_400);
    format!("{:02}:{:02}:{:02}", secs / 3600, (secs / 60) % 60, secs % 60)
}

fn is_tty() -> bool {
    use std::io::IsTerminal;
    io::stderr().is_terminal()
}

static LOG_RING: Mutex<std::collections::VecDeque<(&'static str, String)>> = Mutex::new(std::collections::VecDeque::new());

pub fn logs_json() -> String {
    let g = LOG_RING.lock().unwrap_or_else(|e| e.into_inner());
    let items: Vec<String> = g
        .iter()
        .map(|(level, line)| format!("{{\"level\":{},\"line\":{}}}", jstr(level), jstr(line)))
        .collect();
    format!("[{}]", items.join(","))
}

pub fn clear_proxy_auth() {
    if let Ok(mut g) = PROXY_AUTH.lock() {
        *g = None;
    }
}

fn level_name(color: u8) -> &'static str {
    match color {
        31 => "error",
        33 => "warn",
        90 => "debug",
        _ => "info",
    }
}

fn log_file_line(level: &'static str, line: &str) {
    if let Ok(mut r) = LOG_RING.lock() {
        r.push_back((level, line.to_string()));
        while r.len() > 5000 {
            r.pop_front();
        }
    }
    if let Ok(mut g) = LOG_FILE.lock() {
        if let Some(f) = g.as_mut() {
            let _ = writeln!(f, "{line}");
        }
    }
}

pub fn open_log(path: &str) {
    detect_offset();
    if let Ok(f) = std::fs::OpenOptions::new().create(true).append(true).open(path) {
        if let Ok(mut g) = LOG_FILE.lock() {
            *g = Some(f);
        }
        log_file_line("info", &format!("=== Cairn ядро v{} запуск {} ===", crate::CORE_VERSION, clock()));
    }
}

fn term_line(color: u8, ts: &str, text: &str, count: u64) -> String {
    let sym = match color {
        31 | 33 => "!!",
        90 => "·",
        _ => "•",
    };
    let suffix = if count > 1 { format!(" x{count}") } else { String::new() };
    if COLOR_ON.load(Ordering::Relaxed) {
        let text_color = if color == 36 { 0 } else { color };
        format!("\x1b[90m{ts}\x1b[0m {sym} \x1b[{text_color}m{text}\x1b[0m\x1b[90m{suffix}\x1b[0m")
    } else {
        format!("{ts} {sym} {text}{suffix}")
    }
}

pub fn emit(color: u8, msg: &str) {
    let text = sentence_case(msg);
    let ts = clock();
    if CI_JSON.load(Ordering::Relaxed) {
        let level = match color {
            31 => "error",
            33 => "warning",
            90 => "debug",
            _ => "info",
        };
        let _guard = OUT_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let mut out = io::stdout().lock();
        let _ = writeln!(out, "{{\"time\":{},\"level\":{},\"msg\":{}}}", jstr(&ts), jstr(level), jstr(&text));
        log_file_line(level_name(color), &format!("{ts} {text}"));
        return;
    }
    let _guard = OUT_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut streak = STREAK.lock().unwrap_or_else(|e| e.into_inner());
    let tty = is_tty();
    let mut out = io::stderr().lock();
    if tty {
        if let Some(s) = streak.as_mut() {
            if s.text == text {
                s.count += 1;
                let _ = write!(out, "\r\x1b[2K\x1b[1A\r\x1b[2K");
                let _ = writeln!(out, "{}", term_line(s.color, &s.ts, &s.text, s.count));
                let _ = out.flush();
                return;
            }
        }
    }
    if let Some(prev) = streak.take() {
        if prev.count > 1 {
            log_file_line(level_name(prev.color), &format!("    повторено x{}", prev.count));
        }
    }
    let line = format!("{ts} {text}");
    log_file_line(level_name(color), &line);
    if SPIN_ON.load(Ordering::Relaxed) {
        let _ = write!(out, "\r\x1b[2K");
    }
    if tty {
        let _ = writeln!(out, "{}", term_line(color, &ts, &text, 1));
    } else {
        let _ = writeln!(out, "{line}");
    }
    let _ = out.flush();
    *streak = Some(Streak { ts, text, color, count: 1 });
}

pub fn log_info(msg: impl AsRef<str>) {
    emit(36, msg.as_ref());
}

pub fn log_warn(msg: impl AsRef<str>) {
    emit(33, msg.as_ref());
}

pub fn log_err(msg: impl AsRef<str>) {
    emit(31, msg.as_ref());
}

static LINK_STEPS: Mutex<Vec<usize>> = Mutex::new(Vec::new());
static CURRENT: Mutex<String> = Mutex::new(String::new());

pub fn set_current(addr: &str) {
    if let Ok(mut c) = CURRENT.lock() {
        *c = addr.to_string();
    }
}

thread_local! {
    static LINK_SLOT: std::cell::Cell<usize> = std::cell::Cell::new(0);
}

pub fn set_link_slot(i: usize) {
    LINK_SLOT.with(|s| s.set(i));
}

pub fn progress_begin(slots: usize) {
    CONNECT_PHASE.store(true, Ordering::Relaxed);
    if let Ok(mut v) = LINK_STEPS.lock() {
        *v = vec![0; slots.max(1)];
    }
    if let Ok(mut p) = PROGRESS.lock() {
        *p = None;
    }
}

pub fn set_progress(step: usize, label: &str) {
    let slot = LINK_SLOT.with(|s| s.get());
    if let Ok(mut v) = LINK_STEPS.lock() {
        if v.len() <= slot {
            v.resize(slot + 1, 0);
        }
        v[slot] = v[slot].max(step);
    }
    if let Ok(mut p) = PROGRESS.lock() {
        *p = Some((step, label.to_string()));
    }
    if CI_JSON.load(Ordering::Relaxed) {
        let done: usize = LINK_STEPS.lock().map(|v| v.iter().sum::<usize>()).unwrap_or(0);
        let slots = LINK_STEPS.lock().map(|v| v.len().max(1)).unwrap_or(1);
        let _guard = OUT_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let mut out = io::stdout().lock();
        let _ = writeln!(
            out,
            "{{\"level\":\"progress\",\"done\":{},\"total\":{},\"label\":{}}}",
            done,
            slots * HANDSHAKE_STEPS,
            jstr(label)
        );
    }
}

pub fn spinner_start() {
    SPIN_ON.store(true, Ordering::Relaxed);
}

pub fn spinner_active() -> bool {
    SPIN_ON.load(Ordering::Relaxed)
}

pub fn spinner_stop() {
    let _guard = OUT_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    if SPIN_ON.swap(false, Ordering::Relaxed) {
        let mut out = io::stderr().lock();
        let _ = write!(out, "\r\x1b[2K");
        let _ = out.flush();
    }
}

pub fn spinner_tick() {
    if SPIN_ON.load(Ordering::Relaxed) && connect_stalled() {
        stop_stalled();
    }
    let _guard = OUT_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    if !SPIN_ON.load(Ordering::Relaxed) {
        return;
    }
    const FRAMES: [char; 4] = ['|', '/', '-', '\\'];
    let frame = FRAMES[SPIN_TICK.fetch_add(1, Ordering::Relaxed) % FRAMES.len()];
    let done: usize = LINK_STEPS.lock().map(|v| v.iter().sum::<usize>()).unwrap_or(0);
    let slots = LINK_STEPS.lock().map(|v| v.len().max(1)).unwrap_or(1);
    let total = slots * HANDSHAKE_STEPS;
    let label = PROGRESS.lock().ok().and_then(|g| g.clone().map(|(_, l)| l));
    let status = match label {
        Some(_) if done >= total => String::from("Общаемся с сервером"),
        Some(_) => {
            let width = 12usize;
            let filled = (done * width / total.max(1)).min(width);
            format!("{}> {}/{}", "-".repeat(filled), done, total)
        }
        None => String::from("Настройка"),
    };
    let mut out = io::stderr().lock();
    let _ = write!(out, "\r\x1b[2K{} {}", frame, sentence_case(&status));
    let _ = out.flush();
}

pub fn sentence_case(msg: &str) -> String {
    let first_word = msg.split_whitespace().next().unwrap_or("");
    let letters: String = first_word.chars().filter(|c| c.is_ascii_alphabetic()).collect();
    let plain = !letters.is_empty() && letters.chars().all(|c| c.is_ascii_lowercase());
    let mut chars = msg.chars();
    match chars.next() {
        Some(c) if plain => c.to_uppercase().chain(chars).collect(),
        _ => msg.to_string(),
    }
}

pub static BYTES_UP: AtomicU64 = AtomicU64::new(0);
pub static BYTES_DOWN: AtomicU64 = AtomicU64::new(0);
static CONN_ACTIVE: AtomicU64 = AtomicU64::new(0);
static CONN_TOTAL: AtomicU64 = AtomicU64::new(0);
static INFO: Mutex<Vec<(&'static str, String)>> = Mutex::new(Vec::new());

pub fn set_info(key: &'static str, value: impl Into<String>) {
    let value: String = value.into();
    if let Ok(mut v) = INFO.lock() {
        match v.iter().position(|(k, _)| *k == key) {
            Some(pos) => v[pos].1 = value,
            None => v.push((key, value)),
        }
    }
}

pub fn get_info(key: &str) -> String {
    match INFO.lock() {
        Ok(v) => v
            .iter()
            .find(|(k, _)| *k == key)
            .map(|(_, val)| val.clone())
            .unwrap_or_default(),
        Err(_) => String::new(),
    }
}

pub fn status_json() -> String {
    format!(
        "{{\"app\":{},\"version\":{},\"core_version\":{},\"state\":{},\"server\":{},\"tunnel_ip\":{},\"socks\":{},\"bytes_up\":{},\"bytes_down\":{},\"active\":{},\"total\":{}}}",
        jstr("Cairn"),
        jstr(crate::VERSION),
        jstr(crate::CORE_VERSION),
        jstr(&get_info("state")),
        jstr(&get_info("server")),
        jstr(&get_info("tunnel_ip")),
        jstr(&get_info("socks")),
        BYTES_UP.load(Ordering::Relaxed),
        BYTES_DOWN.load(Ordering::Relaxed),
        CONN_ACTIVE.load(Ordering::Relaxed),
        CONN_TOTAL.load(Ordering::Relaxed),
    )
}

pub fn note_udp_unsupported() {
    if !UDP_NOTED.swap(true, Ordering::Relaxed) {}
}

use hmac::{Hmac, Mac};
use md5::{Digest, Md5};
use sha1::Sha1;
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream, ToSocketAddrs, UdpSocket};
use std::os::unix::io::{AsRawFd, FromRawFd};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

// Plain C `read(2)`, declared here so the crate does not depend on the libc crate.
unsafe extern "C" {
    #[link_name = "read"]
    fn c_read(fd: i32, buf: *mut std::ffi::c_void, count: usize) -> isize;
}

// ---------------------------------------------------------------- JSON (minimal)

#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    Null,
    Bool(bool),
    Num(f64),
    Str(String),
    Arr(Vec<Value>),
    Obj(Vec<(String, Value)>),
}

impl Value {
    pub fn get(&self, key: &str) -> Option<&Value> {
        match self {
            Value::Obj(items) => items.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            Value::Str(s) => Some(s),
            _ => None,
        }
    }
}

pub fn parse(s: &str) -> Result<Value, String> {
    let mut p = Parser { b: s.as_bytes(), i: 0 };
    let v = p.value()?;
    p.ws();
    if p.i != p.b.len() {
        return Err("лишние данные после JSON".into());
    }
    Ok(v)
}

struct Parser<'a> {
    b: &'a [u8],
    i: usize,
}

impl Parser<'_> {
    fn ws(&mut self) {
        while self.i < self.b.len() && matches!(self.b[self.i], b' ' | b'\t' | b'\n' | b'\r') {
            self.i += 1;
        }
    }

    fn peek(&self) -> Option<u8> {
        self.b.get(self.i).copied()
    }

    fn expect(&mut self, c: u8) -> Result<(), String> {
        if self.peek() == Some(c) {
            self.i += 1;
            Ok(())
        } else {
            Err(format!("expected '{}' at byte {}", c as char, self.i))
        }
    }

    fn lit(&mut self, word: &str, v: Value) -> Result<Value, String> {
        if self.b[self.i..].starts_with(word.as_bytes()) {
            self.i += word.len();
            Ok(v)
        } else {
            Err(format!("bad literal at byte {}", self.i))
        }
    }

    fn value(&mut self) -> Result<Value, String> {
        self.ws();
        match self.peek() {
            None => Err("неожиданный конец JSON".into()),
            Some(b'{') => {
                self.i += 1;
                let mut items = Vec::new();
                self.ws();
                if self.peek() == Some(b'}') {
                    self.i += 1;
                    return Ok(Value::Obj(items));
                }
                loop {
                    self.ws();
                    let key = self.string()?;
                    self.ws();
                    self.expect(b':')?;
                    let v = self.value()?;
                    items.push((key, v));
                    self.ws();
                    match self.peek() {
                        Some(b',') => self.i += 1,
                        Some(b'}') => {
                            self.i += 1;
                            return Ok(Value::Obj(items));
                        }
                        _ => return Err(format!("bad object at byte {}", self.i)),
                    }
                }
            }
            Some(b'[') => {
                self.i += 1;
                let mut items = Vec::new();
                self.ws();
                if self.peek() == Some(b']') {
                    self.i += 1;
                    return Ok(Value::Arr(items));
                }
                loop {
                    items.push(self.value()?);
                    self.ws();
                    match self.peek() {
                        Some(b',') => self.i += 1,
                        Some(b']') => {
                            self.i += 1;
                            return Ok(Value::Arr(items));
                        }
                        _ => return Err(format!("bad array at byte {}", self.i)),
                    }
                }
            }
            Some(b'"') => Ok(Value::Str(self.string()?)),
            Some(b't') => self.lit("true", Value::Bool(true)),
            Some(b'f') => self.lit("false", Value::Bool(false)),
            Some(b'n') => self.lit("null", Value::Null),
            Some(_) => self.number(),
        }
    }

    fn number(&mut self) -> Result<Value, String> {
        let start = self.i;
        while self.i < self.b.len()
            && matches!(self.b[self.i], b'0'..=b'9' | b'-' | b'+' | b'.' | b'e' | b'E')
        {
            self.i += 1;
        }
        let text = std::str::from_utf8(&self.b[start..self.i]).map_err(|e| e.to_string())?;
        text.parse::<f64>()
            .map(Value::Num)
            .map_err(|_| format!("bad number at byte {}", start))
    }

    fn string(&mut self) -> Result<String, String> {
        self.expect(b'"')?;
        let mut out: Vec<u8> = Vec::new();
        loop {
            let c = *self.b.get(self.i).ok_or("незакрытая строка")?;
            self.i += 1;
            match c {
                b'"' => break,
                b'\\' => {
                    let e = *self.b.get(self.i).ok_or("неверный escape")?;
                    self.i += 1;
                    match e {
                        b'"' => out.push(b'"'),
                        b'\\' => out.push(b'\\'),
                        b'/' => out.push(b'/'),
                        b'b' => out.push(8),
                        b'f' => out.push(12),
                        b'n' => out.push(b'\n'),
                        b'r' => out.push(b'\r'),
                        b't' => out.push(b'\t'),
                        b'u' => {
                            let hex = self.b.get(self.i..self.i + 4).ok_or("bad \\u escape")?;
                            let hex = std::str::from_utf8(hex).map_err(|e| e.to_string())?;
                            let cp = u32::from_str_radix(hex, 16).map_err(|e| e.to_string())?;
                            self.i += 4;
                            let ch = char::from_u32(cp).unwrap_or('\u{FFFD}');
                            let mut buf = [0u8; 4];
                            out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
                        }
                        _ => return Err("неизвестный escape".into()),
                    }
                }
                other => out.push(other),
            }
        }
        String::from_utf8(out).map_err(|e| e.to_string())
    }
}

// ---------------------------------------------------------------- HTTPS POST

pub const USER_AGENT: &str = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";

pub struct Response {
    pub body: String,
    pub date: Option<String>,
}

fn step_name(url: &str) -> &str {
    url.rsplit('/').next().unwrap_or(url)
}

pub fn post(
    url: &str,
    content_type: &str,
    body: &str,
    extra_headers: &[(&str, &str)],
) -> Result<Response, String> {
    let started = std::time::Instant::now();
    dlog!("handshaking", "запрос Teams {}, {} байт", step_name(url), body.len());
    note_recent(format!("host:{}", host_of(url)));
    let mut req = ureq::post(url)
        .timeout(Duration::from_secs(20))
        .set("User-Agent", USER_AGENT)
        .set("Accept", "*/*")
        .set("Content-Type", content_type)
        .set("Origin", "https://myteam.mail.ru")
        .set("Referer", "https://myteam.mail.ru/");
    for (k, v) in extra_headers {
        req = req.set(*k, *v);
    }
    let (status, resp) = match req.send_string(body) {
        Ok(r) => (r.status(), r),
        Err(ureq::Error::Status(code, r)) => (code, r),
        Err(e) => return Err(format!("https: {e}")),
    };
    let date_hdr = resp.header("date").unwrap_or("").to_string();
    let body_text = resp.into_string().map_err(|e| format!("чтение HTTPS: {e}"))?;
    let text = format!("date: {date_hdr}\r\n\r\n{body_text}");
    dlog!("handshaking", "ответ Teams {} (http {}), {} байт, {} мс", step_name(url), status, body_text.len(), started.elapsed().as_millis());
    let (head, body) = match text.find("\r\n\r\n") {
        Some(i) => (&text[..i], text[i + 4..].to_string()),
        None => (text.as_str(), String::new()),
    };
    let date = head.lines().find_map(|l| {
        let (k, v) = l.split_once(':')?;
        k.trim().eq_ignore_ascii_case("date").then(|| v.trim().to_string())
    });
    Ok(Response { body, date })
}

// ---------------------------------------------------------------- VK Teams credentials

pub const BASE_URL: &str = "https://u.myteam.vmailru.net/api/v149";
pub const OK_URL: &str = "https://calls.okcdn.ru/fb.do";
pub const APP_KEY: &str = "CIAPPDKGDIHBABABA";
pub const WIM_KEY: &str = "ic1zmlWFTdkiTnkL";

const CREDENTIAL_LIFETIME: i64 = 600;
const CACHE_SAFETY_MARGIN: i64 = 60;
const EXPIRY_MARGIN: i64 = 600;

#[derive(Debug, Clone)]
pub struct TurnCreds {
    pub username: String,
    pub password: String,
    pub server_addrs: Vec<String>,
    pub expires_at_unix: i64,
}

pub fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

pub fn mint_with_retry() -> Result<TurnCreds, String> {
    let mut last = String::from("no attempt");
    for attempt in 1..=3u64 {
        if attempt > 1 {
            std::thread::sleep(Duration::from_secs(attempt - 1));
        }
        match mint() {
            Ok(c) => return Ok(c),
            Err(e) => {
                let rate_limited = e.to_lowercase().contains("rate limit");
                last = e;
                if rate_limited {
                    break;
                }
            }
        }
    }
    Err(last)
}

pub fn mint() -> Result<TurnCreds, String> {
    let device_id = uuid_v4()?;
    let now = now_unix();

    set_progress(1, "Teams: гость");
    let guest_name = guest_name()?;
    let guest_body = format!(
        r#"{{"reqId":{},"params":{{"name":{},"scopes":["calls/probe"]}}}}"#,
        jstr(&format!("78200-{now}")),
        jstr(&guest_name)
    );
    let (resp, _) = call_json("guest", &format!("{BASE_URL}/rapi/auth/guest"), &guest_body, &[])?;
    let guest_token = need(&resp, "token", "guest")?;
    let sn = need(&resp, "sn", "guest")?;

    set_progress(2, "Teams: сессия");
    let ts = now.to_string();
    let session_form = form(&[
        ("ts", &ts),
        ("a", &guest_token),
        ("userSn", &sn),
        ("k", WIM_KEY),
        ("view", "online"),
        ("clientName", "webVKTeams"),
        ("language", "en-US"),
        ("deviceId", &device_id),
        ("sessionTimeout", "2592000"),
        ("assertCaps", "094613584C7F11D18222444553540000,0946135C4C7F11D18222444553540000"),
        ("events", "myInfo,presence,webrtcMsg"),
    ]);
    let (resp, _) = call_form("startSession", &format!("{BASE_URL}/wim/aim/startSession"), &session_form, &[])?;
    let aimsid = need(&resp, "aimsid", "startSession")?;

    set_progress(3, "Teams: токен звонка");
    let auth_body = format!(
        r#"{{"reqId":{},"aimsid":{}}}"#,
        jstr(&format!("10711-{now}")),
        jstr(&aimsid)
    );
    let (resp, _) = call_json(
        "getAuthToken",
        &format!("{BASE_URL}/rapi/okcalls/getAuthToken"),
        &auth_body,
        &[("X-Teams-Aimsid", &aimsid)],
    )?;
    let auth_token = need(&resp, "token", "getAuthToken")?;

    set_progress(4, "OK: анонимный вход");
    let session_data = format!(
        r#"{{"version":3,"device_id":{},"client_version":"1.1","client_type":"SDK_JS","auth_token":{}}}"#,
        jstr(&device_id),
        jstr(&auth_token)
    );
    let anon_form = form(&[
        ("method", "auth.anonymLogin"),
        ("application_key", APP_KEY),
        ("format", "JSON"),
        ("session_data", &session_data),
    ]);
    let (resp, server_date) = call_form("anonymLogin", OK_URL, &anon_form, &[])?;
    let session_key = need(&resp, "session_key", "anonymLogin")?;

    set_progress(5, "OK: начало звонка");
    let conv_id = uuid_v4()?;
    let conv_form = form(&[
        ("method", "vchat.startConversation"),
        ("application_key", APP_KEY),
        ("format", "JSON"),
        ("session_key", &session_key),
        ("anonymToken", &auth_token),
        ("conversationId", &conv_id),
        ("isVideo", "false"),
        ("protocolVersion", "6"),
        ("createJoinLink", "true"),
    ]);
    let (resp, _) = call_form("startConversation", OK_URL, &conv_form, &[])?;
    let turn = find(&resp, "turn_server")
        .filter(|v| matches!(v, Value::Obj(_)))
        .ok_or_else(|| format!("startConversation: no turn_server ({})", summary(&resp)))?;

    let username = turn.get("username").and_then(Value::as_str).unwrap_or("").to_string();
    let password = turn.get("credential").and_then(Value::as_str).unwrap_or("").to_string();
    let urls: Vec<String> = match turn.get("urls") {
        Some(Value::Arr(items)) => items.iter().filter_map(Value::as_str).map(str::to_string).collect(),
        _ => Vec::new(),
    };
    let server_addrs = turn_urls_to_addresses(&urls);
    if username.is_empty() || password.is_empty() || server_addrs.is_empty() {
        return Err(String::from("startConversation: неполный turn_server"));
    }

    let expires_at_unix = expiry(&username, server_date.as_deref(), now);
    Ok(TurnCreds {
        username,
        password,
        server_addrs,
        expires_at_unix,
    })
}

pub fn turn_urls_to_addresses(urls: &[String]) -> Vec<String> {
    urls.iter()
        .filter_map(|u| {
            let clean = u.trim().split('?').next().unwrap_or("");
            let addr = clean
                .strip_prefix("turn:")
                .or_else(|| clean.strip_prefix("turns:"))
                .unwrap_or(clean);
            (!addr.is_empty()).then(|| addr.to_string())
        })
        .collect()
}

fn expiry(username: &str, server_date: Option<&str>, now: i64) -> i64 {
    let fallback = now + CREDENTIAL_LIFETIME - CACHE_SAFETY_MARGIN;
    let head = username.split(':').next().unwrap_or("");
    let Ok(unix) = head.parse::<i64>() else {
        return fallback;
    };
    let server_now = server_date.and_then(parse_http_date).unwrap_or(now);
    let left = unix - server_now - EXPIRY_MARGIN;
    if left <= 0 || left > 48 * 3600 {
        fallback
    } else {
        now + left
    }
}

pub fn parse_http_date(s: &str) -> Option<i64> {
    let parts: Vec<&str> = s.split_whitespace().collect();
    if parts.len() < 5 {
        return None;
    }
    let day: i64 = parts[1].parse().ok()?;
    let month = match parts[2] {
        "Jan" => 1, "Feb" => 2, "Mar" => 3, "Apr" => 4, "May" => 5, "Jun" => 6,
        "Jul" => 7, "Aug" => 8, "Sep" => 9, "Oct" => 10, "Nov" => 11, "Dec" => 12,
        _ => return None,
    };
    let year: i64 = parts[3].parse().ok()?;
    let hms: Vec<i64> = parts[4].split(':').filter_map(|x| x.parse().ok()).collect();
    if hms.len() != 3 {
        return None;
    }
    Some(days_from_civil(year, month, day) * 86400 + hms[0] * 3600 + hms[1] * 60 + hms[2])
}

fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

fn call_json(step: &str, url: &str, body: &str, headers: &[(&str, &str)]) -> Result<(Value, Option<String>), String> {
    let r = post(url, "application/json", body, headers).map_err(|e| format!("{step}: {e}"))?;
    let v = parse(&r.body).map_err(|_| format!("{step}: response is not JSON"))?;
    Ok((v, r.date))
}

fn call_form(step: &str, url: &str, body: &str, headers: &[(&str, &str)]) -> Result<(Value, Option<String>), String> {
    let r = post(url, "application/x-www-form-urlencoded", body, headers).map_err(|e| format!("{step}: {e}"))?;
    let v = parse(&r.body).map_err(|_| format!("{step}: response is not JSON"))?;
    Ok((v, r.date))
}

fn need(resp: &Value, key: &str, step: &str) -> Result<String, String> {
    match find(resp, key).and_then(Value::as_str) {
        Some(s) if !s.is_empty() => Ok(s.to_string()),
        _ => Err(format!("{step}: no {key} in response ({})", summary(resp))),
    }
}

pub fn find<'a>(node: &'a Value, key: &str) -> Option<&'a Value> {
    match node {
        Value::Obj(items) => {
            for (k, v) in items {
                if k == key && usable(v) {
                    return Some(v);
                }
            }
            items.iter().find_map(|(_, v)| find(v, key))
        }
        Value::Arr(items) => items.iter().find_map(|v| find(v, key)),
        _ => None,
    }
}

fn usable(v: &Value) -> bool {
    match v {
        Value::Null => false,
        Value::Str(s) => !s.is_empty(),
        _ => true,
    }
}

fn summary(resp: &Value) -> String {
    let mut parts = Vec::new();
    for key in ["error_code", "error_msg", "code", "statusCode", "statusText", "reason"] {
        match find(resp, key) {
            Some(Value::Str(s)) => parts.push(format!("{key}={}", s.chars().take(120).collect::<String>())),
            Some(Value::Num(n)) => parts.push(format!("{key}={}", *n as i64)),
            _ => {}
        }
    }
    if parts.is_empty() {
        "нет кода ошибки".into()
    } else {
        parts.join(", ")
    }
}

fn guest_name() -> Result<String, String> {
    Ok(format!("Guest{}", &hex(&random_bytes(2)?)))
}

fn uuid_v4() -> Result<String, String> {
    let mut b = random_bytes(16)?;
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    let h = hex(&b);
    Ok(format!("{}-{}-{}-{}-{}", &h[0..8], &h[8..12], &h[12..16], &h[16..20], &h[20..32]))
}

fn random_bytes(n: usize) -> Result<Vec<u8>, String> {
    use std::io::Read;
    let mut buf = vec![0u8; n];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut buf))
        .map_err(|e| format!("random: {e}"))?;
    Ok(buf)
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn jstr(s: &str) -> String {
    let mut o = String::with_capacity(s.len() + 2);
    o.push('"');
    for c in s.chars() {
        match c {
            '"' => o.push_str("\\\""),
            '\\' => o.push_str("\\\\"),
            '\n' => o.push_str("\\n"),
            '\r' => o.push_str("\\r"),
            '\t' => o.push_str("\\t"),
            c if (c as u32) < 0x20 => o.push_str(&format!("\\u{:04x}", c as u32)),
            c => o.push(c),
        }
    }
    o.push('"');
    o
}

fn form(pairs: &[(&str, &str)]) -> String {
    pairs
        .iter()
        .map(|(k, v)| format!("{}={}", pct(k), pct(v)))
        .collect::<Vec<_>>()
        .join("&")
}

fn pct(s: &str) -> String {
    s.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => (b as char).to_string(),
            b' ' => "+".to_string(),
            _ => format!("%{b:02X}"),
        })
        .collect()
}

// ---------------------------------------------------------------- SOCKS5 server (127.0.0.1 user-facing)

pub fn serve(listen: &str) -> io::Result<()> {
    let listener = TcpListener::bind(listen)?;
    clog!(36, "listening {listen} (no auth)");
    for conn in listener.incoming() {
        match conn {
            Ok(stream) => {
                thread::spawn(move || {
                    if let Err(e) = handle(stream) {
                        clog!(36, "{e}");
                    }
                });
            }
            Err(e) => clog!(36, "accept: {e}"),
        }
    }
    Ok(())
}

fn other(msg: &str) -> io::Error {
    io::Error::new(io::ErrorKind::Other, msg.to_string())
}

fn handle(mut c: TcpStream) -> io::Result<()> {
    c.set_read_timeout(Some(Duration::from_secs(10)))?;
    c.set_write_timeout(Some(Duration::from_secs(10)))?;

    let mut hdr = [0u8; 2];
    c.read_exact(&mut hdr)?;
    if hdr[0] != 5 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "неверная версия SOCKS"));
    }
    let mut methods = vec![0u8; hdr[1] as usize];
    c.read_exact(&mut methods)?;
    let auth = crate::core::proxy_auth();
    if auth.is_none() && methods.contains(&0x00) {
        c.write_all(&[5, 0])?;
    } else if methods.contains(&0x02) {
        c.write_all(&[5, 2])?;
        let mut ah = [0u8; 2];
        c.read_exact(&mut ah)?;
        let mut user = vec![0u8; ah[1] as usize];
        c.read_exact(&mut user)?;
        let mut pl = [0u8; 1];
        c.read_exact(&mut pl)?;
        let mut pass = vec![0u8; pl[0] as usize];
        c.read_exact(&mut pass)?;
        let ok = match &auth {
            Some((u, p)) => user == u.as_bytes() && pass == p.as_bytes(),
            None => true,
        };
        c.write_all(&[1, if ok { 0 } else { 1 }])?;
        if !ok {
            return Err(other("неверный логин или пароль SOCKS5"));
        }
    } else {
        c.write_all(&[5, 0xFF])?;
        return Err(other("клиент не предложил подходящий способ входа"));
    }

    let mut req = [0u8; 4];
    c.read_exact(&mut req)?;
    if req[1] != 1 {
        c.write_all(&[5, 7, 0, 1, 0, 0, 0, 0, 0, 0])?;
        return Err(other("поддерживается только CONNECT"));
    }

    let (host, port): (String, u16) = match req[3] {
        1 => {
            let mut ip = [0u8; 4];
            c.read_exact(&mut ip)?;
            let mut p = [0u8; 2];
            c.read_exact(&mut p)?;
            (Ipv4Addr::from(ip).to_string(), u16::from_be_bytes(p))
        }
        3 => {
            let mut len = [0u8; 1];
            c.read_exact(&mut len)?;
            let mut name = vec![0u8; len[0] as usize];
            c.read_exact(&mut name)?;
            let mut p = [0u8; 2];
            c.read_exact(&mut p)?;
            (String::from_utf8_lossy(&name).into_owned(), u16::from_be_bytes(p))
        }
        4 => {
            let mut skip = [0u8; 18];
            c.read_exact(&mut skip)?;
            c.write_all(&[5, 2, 0, 1, 0, 0, 0, 0, 0, 0])?;
            return Err(other("IPv6 не поддерживается"));
        }
        _ => {
            c.write_all(&[5, 8, 0, 1, 0, 0, 0, 0, 0, 0])?;
            return Err(other("неподдерживаемый тип адреса"));
        }
    };

    let target: Option<SocketAddr> = (host.as_str(), port).to_socket_addrs()?.find(|a| a.is_ipv4());
    let Some(target) = target else {
        c.write_all(&[5, 4, 0, 1, 0, 0, 0, 0, 0, 0])?;
        return Err(other("у цели нет IPv4-адреса"));
    };

    let mut remote = match TcpStream::connect_timeout(&target, Duration::from_secs(8)) {
        Ok(s) => {
            protect_socket(&s);
            s
        }
        Err(e) => {
            c.write_all(&[5, 5, 0, 1, 0, 0, 0, 0, 0, 0])?;
            return Err(e);
        }
    };
    c.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0])?;

    c.set_read_timeout(None)?;
    c.set_write_timeout(None)?;
    let mut c_read = c.try_clone()?;
    let mut r_write = remote.try_clone()?;
    let t = thread::spawn(move || {
        let _ = io::copy(&mut c_read, &mut r_write);
        let _ = r_write.shutdown(Shutdown::Write);
    });
    let _ = io::copy(&mut remote, &mut c);
    let _ = c.shutdown(Shutdown::Write);
    let _ = t.join();
    Ok(())
}

// ---------------------------------------------------------------- TURN client (RFC 5766)

const MAGIC: u32 = 0x2112_A442;

const ALLOCATE_REQ: u16 = 0x0003;
const ALLOCATE_OK: u16 = 0x0103;
const ALLOCATE_ERR: u16 = 0x0113;
const REFRESH_REQ: u16 = 0x0004;
const REFRESH_OK: u16 = 0x0104;
const CREATE_PERM_REQ: u16 = 0x0008;
const CREATE_PERM_OK: u16 = 0x0108;
const CHANNEL_BIND_REQ: u16 = 0x0009;
const CHANNEL_BIND_OK: u16 = 0x0109;
const SEND_IND: u16 = 0x0016;
const DATA_IND: u16 = 0x0017;

const A_USERNAME: u16 = 0x0006;
const A_MI: u16 = 0x0008;
const A_ERROR_CODE: u16 = 0x0009;
const A_LIFETIME: u16 = 0x000D;
const A_CHANNEL: u16 = 0x000C;
const A_XOR_PEER: u16 = 0x0012;
const A_DATA: u16 = 0x0013;
const A_REALM: u16 = 0x0014;
const A_NONCE: u16 = 0x0015;
const A_XOR_RELAYED: u16 = 0x0016;
const A_REQ_TRANSPORT: u16 = 0x0019;

fn turn_method(t: u16) -> &'static str {
    match t & !0x0110 {
        0x0001 => "binding",
        0x0003 => "allocate",
        0x0004 => "refresh",
        0x0006 => "send",
        0x0007 => "data",
        0x0008 => "create permission",
        0x0009 => "channel bind",
        _ => "unknown",
    }
}

fn turn_reason(m: &Msg) -> String {
    m.attr(A_ERROR_CODE)
        .and_then(|v| v.get(4..))
        .and_then(|r| std::str::from_utf8(r).ok())
        .unwrap_or("")
        .to_string()
}

pub struct Msg {
    pub typ: u16,
    pub txid: [u8; 12],
    pub attrs: Vec<(u16, Vec<u8>)>,
}

impl Msg {
    pub fn attr(&self, t: u16) -> Option<&[u8]> {
        self.attrs.iter().find(|(k, _)| *k == t).map(|(_, v)| v.as_slice())
    }
}

fn stun_header(typ: u16, body_len: usize, txid: &[u8; 12]) -> Vec<u8> {
    let mut h = Vec::with_capacity(20);
    h.extend_from_slice(&typ.to_be_bytes());
    h.extend_from_slice(&(body_len as u16).to_be_bytes());
    h.extend_from_slice(&MAGIC.to_be_bytes());
    h.extend_from_slice(txid);
    h
}

fn push_attr(out: &mut Vec<u8>, t: u16, v: &[u8]) {
    out.extend_from_slice(&t.to_be_bytes());
    out.extend_from_slice(&(v.len() as u16).to_be_bytes());
    out.extend_from_slice(v);
    while out.len() % 4 != 0 {
        out.push(0);
    }
}

pub fn encode(typ: u16, txid: [u8; 12], attrs: &[(u16, Vec<u8>)], integrity: Option<&[u8]>) -> Vec<u8> {
    let mut body = Vec::new();
    for (t, v) in attrs {
        push_attr(&mut body, *t, v);
    }
    if let Some(key) = integrity {
        let mut covered = stun_header(typ, body.len() + 24, &txid);
        covered.extend_from_slice(&body);
        let mut mac = <Hmac<Sha1> as Mac>::new_from_slice(key).expect("hmac key");
        mac.update(&covered);
        let tag = mac.finalize().into_bytes();
        push_attr(&mut body, A_MI, &tag);
    }
    let mut out = stun_header(typ, body.len(), &txid);
    out.extend_from_slice(&body);
    out
}

pub fn decode(buf: &[u8]) -> Option<Msg> {
    if buf.len() < 20 {
        return None;
    }
    let typ = u16::from_be_bytes([buf[0], buf[1]]);
    let len = u16::from_be_bytes([buf[2], buf[3]]) as usize;
    if u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]) != MAGIC || buf.len() < 20 + len {
        return None;
    }
    let mut txid = [0u8; 12];
    txid.copy_from_slice(&buf[8..20]);
    let end = 20 + len;
    let mut attrs = Vec::new();
    let mut i = 20;
    while i + 4 <= end {
        let t = u16::from_be_bytes([buf[i], buf[i + 1]]);
        let l = u16::from_be_bytes([buf[i + 2], buf[i + 3]]) as usize;
        if i + 4 + l > end {
            return None;
        }
        attrs.push((t, buf[i + 4..i + 4 + l].to_vec()));
        i += 4 + ((l + 3) & !3);
    }
    Some(Msg { typ, txid, attrs })
}

fn xor_addr_encode(addr: SocketAddr) -> Option<Vec<u8>> {
    match addr {
        SocketAddr::V4(a) => {
            let mut v = vec![0u8, 1];
            v.extend_from_slice(&(a.port() ^ (MAGIC >> 16) as u16).to_be_bytes());
            v.extend_from_slice(&(u32::from(*a.ip()) ^ MAGIC).to_be_bytes());
            Some(v)
        }
        SocketAddr::V6(_) => None,
    }
}

fn xor_addr_decode(v: &[u8]) -> Option<SocketAddr> {
    if v.len() < 8 || v[1] != 1 {
        return None;
    }
    let port = u16::from_be_bytes([v[2], v[3]]) ^ (MAGIC >> 16) as u16;
    let ip = u32::from_be_bytes([v[4], v[5], v[6], v[7]]) ^ MAGIC;
    Some(SocketAddr::from((Ipv4Addr::from(ip), port)))
}

fn random12() -> io::Result<[u8; 12]> {
    let mut b = [0u8; 12];
    std::fs::File::open("/dev/urandom")?.read_exact(&mut b)?;
    Ok(b)
}

pub struct TurnClient {
    sock: UdpSocket,
    server: SocketAddr,
    username: String,
    password: String,
    realm: String,
    nonce: std::cell::RefCell<String>,
    key: Vec<u8>,
    pub relayed: Option<SocketAddr>,
}

impl TurnClient {
    pub fn new(server: SocketAddr, username: &str, password: &str) -> io::Result<Self> {
        let sock = UdpSocket::bind("0.0.0.0:0")?;
        protect_socket(&sock);
        sock.set_read_timeout(Some(Duration::from_secs(5)))?;
        Ok(Self {
            sock,
            server,
            username: username.to_string(),
            password: password.to_string(),
            realm: String::new(),
            nonce: std::cell::RefCell::new(String::new()),
            key: Vec::new(),
            relayed: None,
        })
    }

    fn transact(&self, typ: u16, attrs: &[(u16, Vec<u8>)], integrity: Option<&[u8]>) -> Result<Msg, String> {
        let txid = random12().map_err(|e| e.to_string())?;
        let pkt = encode(typ, txid, attrs, integrity);
        dlog!("handshaking", "TURN {} запрос, {} байт", turn_method(typ), pkt.len());
        self.sock.send_to(&pkt, self.server).map_err(|e| e.to_string())?;
        let mut buf = [0u8; 2048];
        let mut timeouts: u32 = 0;
        loop {
            match self.sock.recv_from(&mut buf) {
                Ok((n, from)) => {
                    if from != self.server {
                        continue;
                    }
                    if let Some(m) = decode(&buf[..n]) {
                        if m.txid == txid {
                            if m.typ & 0x0110 == 0x0110 {
                                let reason = turn_reason(&m);
                                let reason = if reason.is_empty() { "не указана" } else { reason.as_str() };
                                dlog!("handshaking", "TURN {} ошибка: {}, причина: {}, {} байт", turn_method(m.typ), error_text(&m), reason, n);
                            } else {
                                dlog!("handshaking", "TURN {} ответ, {} байт", turn_method(m.typ), n);
                            }
                            return Ok(m);
                        }
                    }
                }
                Err(e) if is_no_data(&e) => {
                    timeouts += 1;
                    if timeouts > 4 {
                        return Err(format!("TURN, приём: нет ответа от сервера после {} повторов", timeouts - 1));
                    }
                    dlog!("handshaking", "TURN {} нет ответа, повтор {}", turn_method(typ), timeouts);
                    self.sock.send_to(&pkt, self.server).map_err(|e| e.to_string())?;
                }
                Err(e) if is_interrupted(&e) => continue,
                Err(e) => return Err(format!("TURN, приём: {e}")),
            }
        }
    }

    fn auth_attrs(&self) -> Vec<(u16, Vec<u8>)> {
        vec![
            (A_USERNAME, self.username.as_bytes().to_vec()),
            (A_REALM, self.realm.as_bytes().to_vec()),
            (A_NONCE, self.nonce.borrow().as_bytes().to_vec()),
        ]
    }

    fn set_long_term_key(&mut self) {
        let mut h = Md5::new();
        h.update(format!("{}:{}:{}", self.username, self.realm, self.password).as_bytes());
        self.key = h.finalize().to_vec();
    }

    pub fn allocate(&mut self) -> Result<SocketAddr, String> {
        let transport = (A_REQ_TRANSPORT, vec![17, 0, 0, 0]);
        let first = self.transact(ALLOCATE_REQ, &[transport.clone()], None)?;
        let reply = if first.typ == ALLOCATE_ERR {
            self.realm = String::from_utf8_lossy(first.attr(A_REALM).ok_or("401 without REALM")?).into_owned();
            *self.nonce.borrow_mut() = String::from_utf8_lossy(first.attr(A_NONCE).ok_or("401 without NONCE")?).into_owned();
            self.set_long_term_key();
            let mut attrs = vec![transport];
            attrs.extend(self.auth_attrs());
            let key = self.key.clone();
            self.transact(ALLOCATE_REQ, &attrs, Some(&key))?
        } else {
            first
        };
        if reply.typ != ALLOCATE_OK {
            return Err(error_text(&reply));
        }
        let relayed = reply
            .attr(A_XOR_RELAYED)
            .and_then(xor_addr_decode)
            .ok_or("Allocate OK without XOR-RELAYED-ADDRESS")?;
        self.relayed = Some(relayed);
        Ok(relayed)
    }

    pub fn create_permission(&self, peer: SocketAddr) -> Result<(), String> {
        let r = self.auth_request(
            CREATE_PERM_REQ,
            vec![(A_XOR_PEER, xor_addr_encode(peer).ok_or("IPv6-узел не поддерживается")?)],
        )?;
        if r.typ == CREATE_PERM_OK { Ok(()) } else { Err(error_text(&r)) }
    }

    pub fn channel_bind(&self, channel: u16, peer: SocketAddr) -> Result<(), String> {
        let mut ch = channel.to_be_bytes().to_vec();
        ch.extend_from_slice(&[0, 0]);
        let r = self.auth_request(
            CHANNEL_BIND_REQ,
            vec![
                (A_CHANNEL, ch),
                (A_XOR_PEER, xor_addr_encode(peer).ok_or("IPv6-узел не поддерживается")?),
            ],
        )?;
        if r.typ == CHANNEL_BIND_OK { Ok(()) } else { Err(error_text(&r)) }
    }

    fn auth_request(&self, typ: u16, extra: Vec<(u16, Vec<u8>)>) -> Result<Msg, String> {
        let mut attrs = self.auth_attrs();
        attrs.extend(extra.iter().cloned());
        let r = self.transact(typ, &attrs, Some(&self.key))?;
        if r.typ & 0x0110 == 0x0110 && self.learn_nonce(&r) {
            dlog!("turn", "устаревший nonce, повтор с новым");
            let mut attrs = self.auth_attrs();
            attrs.extend(extra);
            return self.transact(typ, &attrs, Some(&self.key));
        }
        Ok(r)
    }

    fn learn_nonce(&self, m: &Msg) -> bool {
        let code = m
            .attr(A_ERROR_CODE)
            .filter(|v| v.len() >= 4)
            .map(|v| v[2] as u16 * 100 + v[3] as u16);
        if code != Some(438) {
            return false;
        }
        match m.attr(A_NONCE) {
            Some(v) => {
                *self.nonce.borrow_mut() = String::from_utf8_lossy(v).into_owned();
                true
            }
            None => false,
        }
    }

    pub fn refresh(&self, lifetime_secs: u32) -> Result<(), String> {
        let r = self.auth_request(REFRESH_REQ, vec![(A_LIFETIME, lifetime_secs.to_be_bytes().to_vec())])?;
        if r.typ == REFRESH_OK { Ok(()) } else { Err(error_text(&r)) }
    }

    pub fn send_to_peer(&self, peer: SocketAddr, data: &[u8]) -> io::Result<()> {
        let txid = random12()?;
        let peer_attr = xor_addr_encode(peer)
            .ok_or_else(|| io::Error::new(io::ErrorKind::Unsupported, "IPv6 peer"))?;
        let attrs = vec![(A_XOR_PEER, peer_attr), (A_DATA, data.to_vec())];
        self.sock.send_to(&encode(SEND_IND, txid, &attrs, None), self.server)?;
        Ok(())
    }

    pub fn recv_from_peer(&self) -> io::Result<Option<(SocketAddr, Vec<u8>)>> {
        let mut buf = [0u8; 2048];
        let (n, from) = self.sock.recv_from(&mut buf)?;
        if from != self.server {
            return Ok(None);
        }
        let Some(m) = decode(&buf[..n]) else { return Ok(None) };
        if m.typ != DATA_IND {
            return Ok(None);
        }
        match (m.attr(A_XOR_PEER).and_then(xor_addr_decode), m.attr(A_DATA)) {
            (Some(peer), Some(data)) => Ok(Some((peer, data.to_vec()))),
            _ => Ok(None),
        }
    }
}

fn is_no_data(e: &io::Error) -> bool {
    matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut)
        || matches!(e.raw_os_error(), Some(11) | Some(110))
}

fn is_interrupted(e: &io::Error) -> bool {
    e.kind() == io::ErrorKind::Interrupted || e.raw_os_error() == Some(4)
}

fn error_text(m: &Msg) -> String {
    match m.attr(A_ERROR_CODE) {
        Some(v) if v.len() >= 4 => {
            let code = v[2] as u16 * 100 + v[3] as u16;
            match code {
                401 => "TURN: нет доступа (401)".to_string(),
                403 => "TURN: запрещено (403)".to_string(),
                437 => "TURN: выделение не найдено (437)".to_string(),
                438 => "TURN: устаревший nonce (438)".to_string(),
                486 => "TURNAllocateLimitReached".to_string(),
                508 => "TURN: нет ёмкости (508)".to_string(),
                c => format!("TURN error {c}"),
            }
        }
        _ => format!("TURN message type 0x{:04x}", m.typ),
    }
}

// ---------------------------------------------------------------- Wrap key + RTP obfuscation

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};

const OBFS_AUDIO_PT: u8 = 111;
const OBFS_PAD_MAX_AUDIO: usize = 24;
const OBFS_PAD_PAYLOAD_LIMIT: usize = 1000;
const OPUS_TICKS: u32 = 960;
const RTP_HDR: usize = 12;
const AEAD_TAG: usize = 16;

pub fn derive_wrap_key(password: &str) -> Result<[u8; 32], String> {
    if password.is_empty() {
        return Err("пустой пароль".into());
    }
    let hk = hkdf::Hkdf::<sha2::Sha256>::new(Some(b"WDTT-WRAP-v1"), password.as_bytes());
    let mut key = [0u8; 32];
    hk.expand(b"rtp-obfs/chacha20poly1305", &mut key)
        .map_err(|e| e.to_string())?;
    Ok(key)
}

fn urandom(n: usize) -> io::Result<Vec<u8>> {
    let mut b = vec![0u8; n];
    std::fs::File::open("/dev/urandom")?.read_exact(&mut b)?;
    Ok(b)
}

fn obfs_nonce(ssrc: u32, seq: u16, ts: u32) -> [u8; 12] {
    let mut n = [0u8; 12];
    n[0..4].copy_from_slice(&ssrc.to_be_bytes());
    n[4..6].copy_from_slice(&seq.to_be_bytes());
    n[8..12].copy_from_slice(&ts.to_be_bytes());
    n
}

pub struct ObfsSender {
    ssrc: u32,
    init_seq: u16,
    init_ts: u32,
    count: u64,
    marker_left: u32,
}

impl ObfsSender {
    pub fn new() -> io::Result<Self> {
        let r = urandom(10)?;
        Ok(Self {
            ssrc: u32::from_be_bytes([r[0], r[1], r[2], r[3]]),
            init_seq: u16::from_be_bytes([r[4], r[5]]),
            init_ts: u32::from_be_bytes([r[6], r[7], r[8], r[9]]),
            count: 0,
            marker_left: 10,
        })
    }

    fn next_header(&mut self) -> (u16, u32, bool) {
        let c = self.count;
        self.count += 1;
        let seq = self.init_seq.wrapping_add(c as u16);
        let ts = self
            .init_ts
            .wrapping_add((c as u32).wrapping_mul(OPUS_TICKS))
            .wrapping_add((c >> 16) as u32);
        let marker = self.marker_left > 0;
        if marker {
            self.marker_left -= 1;
        }
        (seq, ts, marker)
    }

    pub fn wrap(&mut self, key: &[u8; 32], payload: &[u8]) -> Result<Vec<u8>, String> {
        if payload.is_empty() {
            return Err("obfs: пустые данные".into());
        }
        let (seq, ts, marker) = self.next_header();
        let rnd = urandom(1).map_err(|e| e.to_string())?[0] as usize;
        let pad_total = if payload.len() >= OBFS_PAD_PAYLOAD_LIMIT {
            0
        } else {
            rnd % (OBFS_PAD_MAX_AUDIO + 1)
        };

        let mut hdr = [0u8; RTP_HDR];
        hdr[0] = 0x80 | if pad_total > 0 { 0x20 } else { 0 };
        hdr[1] = (OBFS_AUDIO_PT & 0x7F) | if marker { 0x80 } else { 0 };
        hdr[2..4].copy_from_slice(&seq.to_be_bytes());
        hdr[4..8].copy_from_slice(&ts.to_be_bytes());
        hdr[8..12].copy_from_slice(&self.ssrc.to_be_bytes());

        let cipher = ChaCha20Poly1305::new_from_slice(key).map_err(|e| e.to_string())?;
        let sealed = cipher
            .encrypt(
                Nonce::from_slice(&obfs_nonce(self.ssrc, seq, ts)),
                Payload { msg: payload, aad: &hdr },
            )
            .map_err(|_| "obfs: ошибка шифрования".to_string())?;

        let mut out = Vec::with_capacity(RTP_HDR + sealed.len() + pad_total);
        out.extend_from_slice(&hdr);
        out.extend_from_slice(&sealed);
        if pad_total > 0 {
            if pad_total > 1 {
                out.extend_from_slice(&urandom(pad_total - 1).map_err(|e| e.to_string())?);
            }
            out.push(pad_total as u8);
        }
        Ok(out)
    }
}

pub fn unwrap_rtp(key: &[u8; 32], wire: &[u8]) -> Result<Vec<u8>, String> {
    if wire.len() < RTP_HDR + 1 {
        return Err("obfs: пакет слишком короткий".into());
    }
    if wire[0] >> 6 != 2 {
        return Err("obfs: не RTP v2".into());
    }
    let hdr_len = if wire[0] & 0x10 == 0 {
        RTP_HDR
    } else {
        if wire.len() < RTP_HDR + 4 {
            return Err("obfs: пакет короче заявленного расширения".into());
        }
        RTP_HDR + 4 + 4 * u16::from_be_bytes([wire[14], wire[15]]) as usize
    };
    if wire.len() < hdr_len + 1 {
        return Err("obfs: пакет короче заявленного расширения".into());
    }
    let mut end = wire.len();
    if wire[0] & 0x20 != 0 {
        let pad = wire[wire.len() - 1] as usize;
        if pad == 0 || pad > end - hdr_len {
            return Err("obfs: неверная длина заполнения".into());
        }
        end -= pad;
    }
    if end - hdr_len <= AEAD_TAG {
        return Err("obfs: нет данных после заголовка".into());
    }
    let seq = u16::from_be_bytes([wire[2], wire[3]]);
    let ts = u32::from_be_bytes([wire[4], wire[5], wire[6], wire[7]]);
    let ssrc = u32::from_be_bytes([wire[8], wire[9], wire[10], wire[11]]);
    let cipher = ChaCha20Poly1305::new_from_slice(key).map_err(|e| e.to_string())?;
    cipher
        .decrypt(
            Nonce::from_slice(&obfs_nonce(ssrc, seq, ts)),
            Payload { msg: &wire[hdr_len..end], aad: &wire[..hdr_len] },
        )
        .map_err(|_| "obfs: ошибка проверки подписи".to_string())
}

pub struct ObfsLink {
    pub turn: TurnClient,
    pub peer: SocketAddr,
    key: [u8; 32],
    tx: ObfsSender,
    pub rtt: Duration,
}

impl ObfsLink {
    pub fn new(turn: TurnClient, peer: SocketAddr, password: &str) -> Result<Self, String> {
        Ok(Self {
            turn,
            peer,
            key: derive_wrap_key(password)?,
            tx: ObfsSender::new().map_err(|e| e.to_string())?,
            rtt: Duration::from_secs(3600),
        })
    }

    pub fn send(&mut self, payload: &[u8]) -> Result<(), String> {
        self.send_tagged("туннель, отправка", payload)
    }

    pub fn send_tagged(&mut self, tag: &str, payload: &[u8]) -> Result<(), String> {
        let pkt = self.tx.wrap(&self.key, payload)?;
        dlog!(tag, "отправка {} байт (в обёртке {} байт)", payload.len(), pkt.len());
        self.turn.send_to_peer(self.peer, &pkt).map_err(|e| e.to_string())
    }

    pub fn recv(&mut self) -> Result<Vec<u8>, String> {
        let mut dropped: u64 = 0;
        loop {
            let got = match self.turn.recv_from_peer() {
                Ok(v) => v,
                Err(e) if is_no_data(&e) => {
                    return Err("сервер не ответил (таймаут)".into());
                }
                Err(e) if is_interrupted(&e) => continue,
                Err(e) => return Err(format!("receive: {e}")),
            };
            if let Some((from, data)) = got {
                match unwrap_rtp(&self.key, &data) {
                    Ok(plain) => return Ok(plain),
                    Err(err) => {
                        dropped += 1;
                        if dropped == 1 || dropped % 50 == 0 {
                            dlog!("отброс пакетов", "отброшено пакетов: {} от {}: {}", dropped, from, err);
                        }
                    }
                }
            }
        }
    }
}

pub struct RawConf {
    pub ip: String,
    pub dns: String,
    pub mtu: u16,
}

pub fn request_raw_config(link: &mut ObfsLink, device_id: &str, password: &str) -> Result<RawConf, String> {
    let _ = link.turn.set_read_timeout(Some(Duration::from_secs(15)));
    link.send_tagged("raw config transfer", format!("GETCONF_RAW:{device_id}|{password}").as_bytes())?;
    let raw = link.recv().map_err(|e| if e.contains("таймаут") { format!("RAW_UNSUPPORTED: {e}") } else { e })?;
    let reply = String::from_utf8_lossy(&raw).trim().to_string();
    dlog!("raw config transfer", "ответ {}, {} байт", reply.split(':').next().unwrap_or(""), raw.len());
    if reply == "NOCONF" {
        return Err("критическая ошибка сервера при рукопожатии: адрес туннеля ещё не получен, повтор".into());
    }
    if let Some(reason) = reply.strip_prefix("DENIED:") {
        let text = match reason {
            "wrong_password" => "неверный пароль",
            "expired" => "срок пароля истёк",
            "device_mismatch" => "устройство не совпадает",
            other => other,
        };
        return Err(format!("критическая ошибка сервера при рукопожатии: Пароль отклонён сервером: {text}"));
    }
    let rest = reply
        .strip_prefix("RAWCONF:")
        .ok_or_else(|| format!("RAW_UNSUPPORTED: неожиданный ответ, {} байт", reply.len()))?;
    let parts: Vec<&str> = rest.split('|').collect();
    if parts.len() != 3 {
        return Err("неверный формат RAWCONF".into());
    }
    let mtu: u16 = parts[2].trim().parse().map_err(|_| "неверный MTU в RAWCONF".to_string())?;
    Ok(RawConf {
        ip: parts[0].trim().to_string(),
        dns: parts[1].trim().to_string(),
        mtu,
    })
}

// ---------------------------------------------------------------- Tunnel + TUN bridge (smoltcp)

use smoltcp::iface::{Config, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::{tcp, udp};
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, IpEndpoint, Ipv4Address};
use std::collections::VecDeque;
use std::sync::mpsc;

impl TurnClient {
    pub fn set_read_timeout(&self, d: Option<Duration>) -> io::Result<()> {
        self.sock.set_read_timeout(d)
    }
}

impl ObfsLink {
    pub fn try_recv(&mut self) -> Option<Vec<u8>> {
        match self.turn.recv_from_peer() {
            Ok(Some((_from, data))) => unwrap_rtp(&self.key, &data).ok(),
            _ => None,
        }
    }
}

fn probe_rtt(addr: SocketAddr) -> Option<Duration> {
    let sock = UdpSocket::bind("0.0.0.0:0").ok()?;
    protect_socket(&sock);
    sock.set_read_timeout(Some(Duration::from_millis(800))).ok()?;
    let txid = random12().ok()?;
    let pkt = encode(0x0001, txid, &[], None);
    let start = std::time::Instant::now();
    sock.send_to(&pkt, addr).ok()?;
    let mut buf = [0u8; 512];
    loop {
        let (n, from) = sock.recv_from(&mut buf).ok()?;
        if from != addr {
            continue;
        }
        if let Some(m) = decode(&buf[..n]) {
            if m.txid == txid {
                return Some(start.elapsed());
            }
        }
    }
}

pub(crate) fn pick_fastest_turn(addrs: &[String]) -> Option<(SocketAddr, Duration)> {
    let parsed: Vec<SocketAddr> = addrs.iter().filter_map(|a| a.parse().ok()).collect();
    if parsed.len() <= 1 {
        return parsed.first().map(|a| (*a, Duration::from_secs(3600)));
    }
    let handles: Vec<_> = parsed
        .iter()
        .map(|&addr| thread::spawn(move || (addr, probe_rtt(addr))))
        .collect();
    let mut best: Option<(SocketAddr, Duration)> = None;
    for h in handles {
        let Ok((addr, rtt)) = h.join() else { continue };
        match rtt {
            Some(r) => {
                dlog!("turn", "проба {} ответила за {} мс", addr, r.as_millis());
                if best.map_or(true, |(_, b)| r < b) {
                    best = Some((addr, r));
                }
            }
            None => dlog!("turn", "проба {} не ответила", addr),
        }
    }
    best.or_else(|| parsed.first().map(|a| (*a, Duration::from_secs(3600))))
}

static TUNNEL_PARAMS: Mutex<Option<(String, String, String)>> = Mutex::new(None);
static PROXY_AUTH: Mutex<Option<(String, String)>> = Mutex::new(None);

pub fn set_proxy_auth(user: &str, pass: &str) {
    if let Ok(mut g) = PROXY_AUTH.lock() {
        *g = Some((user.to_string(), pass.to_string()));
    }
}

pub fn proxy_auth() -> Option<(String, String)> {
    PROXY_AUTH.lock().ok().and_then(|g| g.clone())
}

pub fn connect_tunnel(password: &str, server: &str, device_id: &str) -> Result<(ObfsLink, RawConf), String> {
    if let Ok(mut g) = TUNNEL_PARAMS.lock() {
        *g = Some((password.to_string(), server.to_string(), device_id.to_string()));
    }
    let peer: SocketAddr = server
        .parse()
        .map_err(|_| "неверный адрес сервера, нужен ip:port".to_string())?;
    set_info("state", "connecting");
    set_info("server", peer.to_string());
    set_progress(0, "Подключение");
    dlog!("handshaking", "подключение к {}", peer);

    let creds = mint_with_retry()
        .map_err(|e| format!("критическая ошибка сервера при рукопожатии: {e}"))?;
    let (turn_addr, probe_rtt): (SocketAddr, Duration) = pick_fastest_turn(&creds.server_addrs)
        .ok_or("критическая ошибка сервера при рукопожатии: no usable TURN address")?;
    let mut turn = TurnClient::new(turn_addr, &creds.username, &creds.password)
        .map_err(|e| e.to_string())?;

    set_current(&turn_addr.to_string());
    dlog!("handshaking", "подключение через {}", turn_addr);
    note_own_addr(peer.ip());
    note_own_addr(turn_addr.ip());
    set_progress(6, "TURN: выделение");
    turn.allocate().map_err(|e| {
        if e.contains("TURNAllocateLimitReached") {
            format!("критическая ошибка сервера при рукопожатии: {e}\nсовет: закройте другие клиенты, которые используют этот сервер")
        } else {
            format!("критическая ошибка сервера при рукопожатии: {e}")
        }
    })?;

    set_progress(7, "TURN: разрешение");
    if let Err(e) = turn.create_permission(peer) {
        let _ = turn.refresh(0);
        return Err(format!("критическая ошибка сервера при рукопожатии: {e}"));
    }

    set_progress(8, "RAW: конфигурация");
    let mut link = ObfsLink::new(turn, peer, password)?;
    link.rtt = probe_rtt;
    let conf = match request_raw_config(&mut link, device_id, password) {
        Ok(c) => c,
        Err(e) => {
            let _ = link.turn.refresh(0);
            if e.starts_with("RAW_UNSUPPORTED") {
                return Err(e);
            }
            return Err(match e.strip_prefix("FATAL_AUTH: ") {
                Some(reason) => format!("критическая ошибка сервера при рукопожатии: Пароль отклонён сервером: {reason}"),
                None => format!("критическая ошибка сервера при рукопожатии: {e}"),
            });
        }
    };
    dlog!("handshaking", "IP туннеля {}, MTU {}", conf.ip, conf.mtu);
    set_info("tunnel_ip", conf.ip.clone());
    Ok((link, conf))
}

// ---------------------------------------------------------------- WireGuard bridge (127.0.0.2:9334)

static WG_CONF: Mutex<Option<String>> = Mutex::new(None);
static WG_REQUESTED: AtomicBool = AtomicBool::new(false);
static WG_AUTO_FALLBACK: AtomicBool = AtomicBool::new(true);

pub fn set_wg(on: bool) {
    WG_REQUESTED.store(on, Ordering::SeqCst);
}

pub fn wg_requested() -> bool {
    WG_REQUESTED.load(Ordering::SeqCst)
}

pub fn set_wg_auto_fallback(on: bool) {
    WG_AUTO_FALLBACK.store(on, Ordering::SeqCst);
}

pub fn wg_auto_fallback() -> bool {
    WG_AUTO_FALLBACK.load(Ordering::SeqCst)
}

pub fn wg_config() -> String {
    WG_CONF.lock().ok().and_then(|g| g.clone()).unwrap_or_default()
}

fn wg_endpoint_local(ini: &str) -> String {
    ini.lines()
        .map(|l| {
            if l.trim_start().to_ascii_lowercase().starts_with("endpoint") {
                format!("Endpoint = {WG_LOCAL}")
            } else {
                l.trim_end().to_string()
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn wg_request_config(link: &mut ObfsLink, device_id: &str, password: &str) -> Result<String, String> {
    let _ = link.turn.set_read_timeout(Some(Duration::from_secs(45)));
    link.send_tagged("wg config transfer", format!("GETCONF:9334|{device_id}|{password}").as_bytes())?;
    let raw = link.recv()?;
    let reply = String::from_utf8_lossy(&raw).trim().to_string();
    if reply == "NOCONF" {
        return Err("адрес туннеля ещё не получен, повтор".into());
    }
    if let Some(reason) = reply.strip_prefix("DENIED:") {
        return Err(format!("FATAL_AUTH: {reason}"));
    }
    if !reply.starts_with("[Interface]") {
        return Err(format!("неожиданный ответ WireGuard, {} байт", reply.len()));
    }
    Ok(reply)
}

fn open_wg_link(password: &str, server: &str) -> Result<ObfsLink, String> {
    let peer: SocketAddr = server
        .parse()
        .map_err(|_| "неверный адрес сервера, нужен ip:port".to_string())?;
    let creds = mint_with_retry().map_err(|e| format!("критическая ошибка сервера при рукопожатии: {e}"))?;
    let (turn_addr, probe_rtt) = pick_fastest_turn(&creds.server_addrs)
        .ok_or("критическая ошибка сервера при рукопожатии: no usable TURN address")?;
    let mut turn = TurnClient::new(turn_addr, &creds.username, &creds.password).map_err(|e| e.to_string())?;
    set_current(&turn_addr.to_string());
    note_own_addr(peer.ip());
    note_own_addr(turn_addr.ip());
    turn.allocate()
        .map_err(|e| format!("критическая ошибка сервера при рукопожатии: {e}"))?;
    if let Err(e) = turn.create_permission(peer) {
        let _ = turn.refresh(0);
        return Err(format!("критическая ошибка сервера при рукопожатии: {e}"));
    }
    let mut link = ObfsLink::new(turn, peer, password)?;
    link.rtt = probe_rtt;
    Ok(link)
}

pub fn run_wg(password: &str, server: &str, device_id: &str) -> Result<(), String> {
    let mut attempt: u64 = 1;
    loop {
        if stop_requested() {
            return Ok(());
        }
        set_info("mode", "wireguard");
        set_progress(8, "WireGuard: конфигурация");
        let res = open_wg_link(password, server).and_then(|mut link| {
            let ini = wg_request_config(&mut link, device_id, password)?;
            Ok((link, ini))
        });
        match res {
            Ok((link, ini)) => {
                if let Ok(mut g) = WG_CONF.lock() {
                    *g = Some(wg_endpoint_local(&ini));
                }
                set_info("state", "connected");
                set_ready(true);
                log_info("WireGuard: конфиг получен, туннель поднят");
                let res = bridge_wg(link, device_id, password);
                if let Ok(mut g) = WG_CONF.lock() {
                    *g = None;
                }
                set_ready(false);
                if stop_requested() {
                    return Ok(());
                }
                log_err(format!("WireGuard-мост остановлен: {}", res.err().unwrap_or_default()));
            }
            Err(e) => {
                if let Some(reason) = e.strip_prefix("FATAL_AUTH: ") {
                    return Err(format!("критическая ошибка сервера при рукопожатии: Пароль отклонён сервером: {reason}"));
                }
                for line in e.lines() {
                    log_err(line);
                }
            }
        }
        set_info("state", "retrying");
        log_info(format!("повтор (попытка {attempt})"));
        attempt += 1;
        std::thread::sleep(Duration::from_secs(3));
    }
}

fn bridge_wg(mut link: ObfsLink, device_id: &str, password: &str) -> Result<(), String> {
    let udp = UdpSocket::bind(WG_LOCAL).map_err(|e| format!("не удалось занять {WG_LOCAL}: {e}"))?;
    udp.set_read_timeout(Some(Duration::from_millis(5))).map_err(|e| e.to_string())?;
    let _ = link.turn.set_read_timeout(Some(Duration::from_millis(5)));
    link.send_tagged("wg auth", format!("AUTH:{device_id}|{password}").as_bytes())?;
    let mut buf = vec![0u8; 2048];
    let mut wg_peer: Option<SocketAddr> = None;
    loop {
        if stop_requested() {
            return Ok(());
        }
        match udp.recv_from(&mut buf) {
            Ok((n, from)) => {
                wg_peer = Some(from);
                link.send(&buf[..n])?;
            }
            Err(e) if is_no_data(&e) || is_interrupted(&e) => {}
            Err(e) => return Err(format!("udp: {e}")),
        }
        match link.recv() {
            Ok(pkt) => {
                if let Some(to) = wg_peer {
                    let _ = udp.send_to(&pkt, to);
                }
            }
            Err(e) if e.contains("таймаут") => {}
            Err(e) => return Err(e),
        }
    }
}

pub fn run_tun_bridge<C: Carrier>(
    links: Vec<C>,
    tunnel_ip: Ipv4Addr,
    mtu: usize,
    _dns_ip: Ipv4Addr,
    raw_tun_fd: i32,
) -> Result<(), String> {
    if raw_tun_fd < 0 {
        return Err("invalid TUN file descriptor".into());
    }
    let mut tun_file = unsafe { std::fs::File::from_raw_fd(raw_tun_fd) };
    let _internal_bridge = UdpSocket::bind(TUN_BRIDGE_LOCAL)
        .map_err(|e| format!("не удалось занять {TUN_BRIDGE_LOCAL}: {e}"))?;
    let _ = _internal_bridge.set_nonblocking(true);

    let mut link = LinkPool::start(links)?;
    let mut dev = QueueDevice {
        rx: VecDeque::new(),
        tx: Vec::new(),
        mtu,
    };
    let start = std::time::Instant::now();
    let now = || smoltcp::time::Instant::from_millis(start.elapsed().as_millis() as i64);

    let mut iface = Interface::new(Config::new(HardwareAddress::Ip), &mut dev, now());
    let local = Ipv4Address::from_bytes(&tunnel_ip.octets());
    iface.update_ip_addrs(|addrs| {
        let _ = addrs.push(IpCidr::new(IpAddress::Ipv4(local), 32));
    });
    let _ = iface.routes_mut().add_default_ipv4_route(local);

    let mut sockets = SocketSet::new(vec![]);
    let mut pkt_buf = vec![0u8; mtu.max(1500) + 64];

    loop {
        if stop_requested() || tun_fd() < 0 {
            let _ = std::mem::ManuallyDrop::new(tun_file);
            return Ok(());
        }

        let mut busy = false;
        while let Some(pkt) = link.try_recv() {
            busy = true;
            if !pkt.is_empty() && (pkt[0] >> 4) == 4 {
                let _ = tun_file.write_all(&pkt);
            }
            dev.rx.push_back(pkt);
        }

        let n = unsafe {
            c_read(
                tun_file.as_raw_fd(),
                pkt_buf.as_mut_ptr() as *mut std::ffi::c_void,
                pkt_buf.len(),
            )
        };
        if n > 0 {
            busy = true;
            let raw_pkt = pkt_buf[..(n as usize)].to_vec();
            if raw_pkt.len() >= 20 && (raw_pkt[0] >> 4) == 4 {
                let dst_ip = Ipv4Addr::new(raw_pkt[16], raw_pkt[17], raw_pkt[18], raw_pkt[19]);
                if is_own_addr(std::net::IpAddr::V4(dst_ip)) {
                    let _ = std::mem::ManuallyDrop::new(tun_file);
                    loop_stop();
                }
                dev.rx.push_back(raw_pkt);
            }
        }

        iface.poll(now(), &mut dev, &mut sockets);

        for pkt in dev.tx.drain(..) {
            busy = true;
            let sent = if is_urgent(&pkt) {
                link.send_redundant(&pkt)
            } else {
                link.send(&pkt)
            };
            if let Err(e) = sent {
                if e.contains("все каналы остановлены") {
                    let _ = std::mem::ManuallyDrop::new(tun_file);
                    return Err(e);
                }
            }
        }

        for e in link.drain_errors() {
            log_err(e);
        }

        if !busy {
            thread::sleep(Duration::from_millis(5));
        }
    }
}

struct QueueDevice {
    rx: VecDeque<Vec<u8>>,
    tx: Vec<Vec<u8>>,
    mtu: usize,
}

struct RxTok(Vec<u8>);

impl RxToken for RxTok {
    fn consume<R, F>(mut self, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        f(&mut self.0)
    }
}

struct TxTok<'a>(&'a mut Vec<Vec<u8>>);

impl<'a> TxToken for TxTok<'a> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut buf = vec![0u8; len];
        let r = f(&mut buf);
        self.0.push(buf);
        r
    }
}

impl Device for QueueDevice {
    type RxToken<'a> = RxTok where Self: 'a;
    type TxToken<'a> = TxTok<'a> where Self: 'a;

    fn receive(&mut self, _ts: smoltcp::time::Instant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let pkt = self.rx.pop_front()?;
        Some((RxTok(pkt), TxTok(&mut self.tx)))
    }

    fn transmit(&mut self, _ts: smoltcp::time::Instant) -> Option<Self::TxToken<'_>> {
        Some(TxTok(&mut self.tx))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = self.mtu;
        caps
    }
}

pub enum Dst {
    Ip(Ipv4Addr, u16),
    Name(String, u16),
}

pub struct Job {
    pub dst: Dst,
    pub client: TcpStream,
    pub reply: Reply,
    pub udp: Option<UdpSocket>,
}

struct UdpAssoc {
    local: UdpSocket,
    ctl: TcpStream,
    handle: SocketHandle,
    app: Option<SocketAddr>,
    last: std::time::Instant,
}

fn parse_socks_udp(p: &[u8]) -> Option<(Ipv4Addr, u16, &[u8])> {
    if p.len() < 10 || p[2] != 0 || p[3] != 1 {
        return None;
    }
    Some((Ipv4Addr::new(p[4], p[5], p[6], p[7]), u16::from_be_bytes([p[8], p[9]]), &p[10..]))
}

#[derive(Clone, Copy)]
pub enum Reply {
    Socks5,
    Socks4,
    Http,
}

fn send_reply(s: &mut TcpStream, how: Reply, code: u8) -> io::Result<()> {
    match how {
        Reply::Socks5 => s.write_all(&[5, code, 0, 1, 0, 0, 0, 0, 0, 0]),
        Reply::Socks4 => s.write_all(&[0, if code == 0 { 90 } else { 91 }, 0, 0, 0, 0, 0, 0]),
        Reply::Http => {
            if code == 0 {
                s.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            } else {
                s.write_all(b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
            }
        }
    }
}

struct Conn {
    id: u64,
    reply: Reply,
    dst: (Ipv4Addr, u16),
    started: std::time::Instant,
    up: u64,
    down: u64,
    handle: SocketHandle,
    client: TcpStream,
    replied: bool,
    pending_up: Vec<u8>,
    pending_down: Vec<u8>,
    client_eof: bool,
}

struct PendingDns {
    reply: Reply,
    host: String,
    txid: u16,
    port: u16,
    client: TcpStream,
    started: std::time::Instant,
}

fn socks_reply(s: &mut TcpStream, code: u8) -> io::Result<()> {
    s.write_all(&[5, code, 0, 1, 0, 0, 0, 0, 0, 0])
}

fn dns_query(txid: u16, host: &str) -> Option<Vec<u8>> {
    let mut q = Vec::with_capacity(32 + host.len());
    q.extend_from_slice(&txid.to_be_bytes());
    q.extend_from_slice(&[0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]);
    for label in host.trim_end_matches('.').split('.') {
        if label.is_empty() || label.len() > 63 {
            return None;
        }
        q.push(label.len() as u8);
        q.extend_from_slice(label.as_bytes());
    }
    q.push(0);
    q.extend_from_slice(&[0, 1, 0, 1]);
    Some(q)
}

fn dns_skip_name(resp: &[u8], mut i: usize) -> Option<usize> {
    loop {
        let len = *resp.get(i)? as usize;
        if len & 0xC0 == 0xC0 {
            return Some(i + 2);
        }
        if len == 0 {
            return Some(i + 1);
        }
        i += 1 + len;
    }
}

fn dns_first_a(resp: &[u8], txid: u16) -> Option<Ipv4Addr> {
    if resp.len() < 12 || u16::from_be_bytes([resp[0], resp[1]]) != txid {
        return None;
    }
    let qd = u16::from_be_bytes([resp[4], resp[5]]) as usize;
    let an = u16::from_be_bytes([resp[6], resp[7]]) as usize;
    let mut i = 12;
    for _ in 0..qd {
        i = dns_skip_name(resp, i)? + 4;
    }
    for _ in 0..an {
        i = dns_skip_name(resp, i)?;
        let typ = u16::from_be_bytes([*resp.get(i)?, *resp.get(i + 1)?]);
        let rdlen = u16::from_be_bytes([*resp.get(i + 8)?, *resp.get(i + 9)?]) as usize;
        let rdata = i + 10;
        if typ == 1 && rdlen == 4 {
            let b = resp.get(rdata..rdata + 4)?;
            return Some(Ipv4Addr::new(b[0], b[1], b[2], b[3]));
        }
        i = rdata + rdlen;
    }
    None
}

pub fn serve_tunnel(listener: TcpListener, jobs: mpsc::Sender<Job>) -> io::Result<()> {
    listener.set_nonblocking(true)?;
    loop {
        if stop_requested() {
            return Ok(());
        }
        match listener.accept() {
            Ok((stream, _)) => {
                let _ = stream.set_nonblocking(false);
                let jobs = jobs.clone();
                thread::spawn(move || {
                    if let Err(e) = accept_one(stream, jobs) {
                        dlog!("socks", "{}", e);
                    }
                });
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => thread::sleep(Duration::from_millis(50)),
            Err(_) => thread::sleep(Duration::from_millis(50)),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Proto {
    Socks,
    Socks4,
    Http,
    Ssh,
    Telnet,
    Tls,
    Unknown,
}

fn sniff(first: &[u8]) -> Proto {
    let methods: [&[u8]; 9] = [
        b"GET ", b"POST ", b"HEAD ", b"PUT ", b"DELETE ", b"OPTIONS ", b"CONNECT ", b"PATCH ", b"TRACE ",
    ];
    if first.first() == Some(&5) {
        return Proto::Socks;
    }
    if first.first() == Some(&4) {
        return Proto::Socks4;
    }
    if methods.iter().any(|m| first.starts_with(*m)) {
        return Proto::Http;
    }
    if first.starts_with(b"SSH-") {
        return Proto::Ssh;
    }
    if first.first() == Some(&0xFF) {
        return Proto::Telnet;
    }
    if first.len() >= 2 && first[0] == 0x16 && first[1] == 0x03 {
        return Proto::Tls;
    }
    Proto::Unknown
}

fn http_reply(c: &mut TcpStream, status: &str, content_type: &str, body: &str) -> io::Result<()> {
    let resp = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    c.write_all(resp.as_bytes())?;
    c.flush()
}

fn b64_encode(data: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = *chunk.get(1).unwrap_or(&0) as u32;
        let b2 = *chunk.get(2).unwrap_or(&0) as u32;
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(T[(n >> 18) as usize & 63] as char);
        out.push(T[(n >> 12) as usize & 63] as char);
        out.push(if chunk.len() > 1 { T[(n >> 6) as usize & 63] as char } else { '=' });
        out.push(if chunk.len() > 2 { T[n as usize & 63] as char } else { '=' });
    }
    out
}

fn read_cstr(c: &mut TcpStream) -> io::Result<String> {
    let mut out = Vec::new();
    let mut b = [0u8; 1];
    loop {
        c.read_exact(&mut b)?;
        if b[0] == 0 {
            break;
        }
        if out.len() > 255 {
            return Err(other("строка SOCKS4 слишком длинная"));
        }
        out.push(b[0]);
    }
    Ok(String::from_utf8_lossy(&out).into_owned())
}

fn serve_socks4(mut c: TcpStream, jobs: mpsc::Sender<Job>) -> io::Result<()> {
    let mut h = [0u8; 8];
    c.read_exact(&mut h)?;
    let cmd = h[1];
    let port = u16::from_be_bytes([h[2], h[3]]);
    let ip = [h[4], h[5], h[6], h[7]];
    let userid = read_cstr(&mut c)?;
    if let Some((user, _)) = crate::core::proxy_auth() {
        if userid != user {
            c.write_all(&[0, 91, 0, 0, 0, 0, 0, 0])?;
            return Err(other("неверный user ID SOCKS4"));
        }
    }
    if cmd != 1 {
        c.write_all(&[0, 91, 0, 0, 0, 0, 0, 0])?;
        return Err(other("команда SOCKS4 не поддерживается"));
    }
    let dst = if ip[0] == 0 && ip[1] == 0 && ip[2] == 0 && ip[3] != 0 {
        Dst::Name(read_cstr(&mut c)?, port)
    } else {
        Dst::Ip(Ipv4Addr::from(ip), port)
    };
    let client = c.try_clone()?;
    if refuse_if_not_ready(&mut c, Reply::Socks4) {
        return Ok(());
    }
    crate::core::note_protocol(if matches!(dst, Dst::Name(..)) { "socks4a" } else { "socks4" });
    route(client, dst, Reply::Socks4, &jobs)?;
    Ok(())
}

fn serve_http(mut c: TcpStream, jobs: mpsc::Sender<Job>) -> io::Result<()> {
    let mut head: Vec<u8> = Vec::new();
    let mut b = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        if head.len() > 8192 {
            return http_reply(&mut c, "431 Request Header Fields Too Large", "text/plain; charset=utf-8", "заголовки слишком большие");
        }
        if c.read(&mut b)? == 0 {
            break;
        }
        head.push(b[0]);
    }
    let text = String::from_utf8_lossy(&head).into_owned();
    let mut lines = text.split("\r\n");
    let first = lines.next().unwrap_or("");
    let mut parts = first.split_whitespace();
    let method = parts.next().unwrap_or("").to_string();
    let target = parts.next().unwrap_or("/").to_string();
    let auth_header = lines.find_map(|l| {
        l.split_once(':')
            .filter(|(k, _)| k.trim().eq_ignore_ascii_case("proxy-authorization"))
            .map(|(_, v)| v.trim().to_string())
    });
    dlog!("http", "{} {}", method, target);

    if method == "CONNECT" {
        if let Some((user, pass)) = crate::core::proxy_auth() {
            let want = format!("Basic {}", b64_encode(format!("{user}:{pass}").as_bytes()));
            if auth_header.as_deref() != Some(want.as_str()) {
                return c.write_all(
                    b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"Cairn\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                );
            }
        }
        if refuse_if_not_ready(&mut c, Reply::Http) {
            return Ok(());
        }
        let (host, port) = match target.rsplit_once(':') {
            Some((h, p)) => match p.parse::<u16>() {
                Ok(p) if !h.is_empty() && !h.starts_with('[') => (h.to_string(), p),
                _ => return http_reply(&mut c, "400 Bad Request", "text/plain; charset=utf-8", "неверная цель"),
            },
            None => return http_reply(&mut c, "400 Bad Request", "text/plain; charset=utf-8", "неверная цель"),
        };
        let dst = match host.parse::<Ipv4Addr>() {
            Ok(ip) => Dst::Ip(ip, port),
            Err(_) => Dst::Name(host, port),
        };
        let client = c.try_clone()?;
        crate::core::note_protocol("http");
        route(client, dst, Reply::Http, &jobs)?;
        return Ok(());
    }

    if method == "GET" {
        return c.write_all(b"HTTP/1.1 302 Found\r\nLocation: tg://resolve?domain=r_FFR_r\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
    }
    http_reply(&mut c, "405 Method Not Allowed", "text/plain; charset=utf-8", "метод не поддерживается")
}

fn accept_one(mut c: TcpStream, jobs: mpsc::Sender<Job>) -> io::Result<()> {
    c.set_read_timeout(Some(Duration::from_secs(10)))?;
    let mut peek = [0u8; 8];
    let n = c.peek(&mut peek)?;
    if n == 0 {
        return Ok(());
    }
    match sniff(&peek[..n]) {
        Proto::Socks => {}
        Proto::Socks4 => return serve_socks4(c, jobs),
        Proto::Http => return serve_http(c, jobs),
        Proto::Ssh => {
            log_warn("Подключение по SSH к порту 9334 отклонено. Этот порт работает как SOCKS5 и HTTP, а не SSH-сервер.");
            return Ok(());
        }
        Proto::Telnet => {
            log_warn("Подключение по Telnet к порту 9334 отклонено. Этот порт работает как SOCKS5 и HTTP, а не Telnet-сервер.");
            return Ok(());
        }
        Proto::Tls => {
            log_warn("Подключение по TLS к порту 9334 отклонено. Используйте на этом порту HTTP или SOCKS5, а не HTTPS напрямую.");
            return Ok(());
        }
        Proto::Unknown => {
            dlog!("socks", "неизвестный протокол, первые байты {:02x?}", &peek[..n]);
            return Err(other("неизвестный протокол"));
        }
    }

    let mut hdr = [0u8; 2];
    c.read_exact(&mut hdr)?;
    if hdr[0] != 5 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "неверная версия SOCKS"));
    }
    let mut methods = vec![0u8; hdr[1] as usize];
    c.read_exact(&mut methods)?;

    if methods.contains(&0x00) {
        c.write_all(&[5, 0])?;
    } else if methods.contains(&0x02) {
        c.write_all(&[5, 2])?;
        let mut ah = [0u8; 2];
        c.read_exact(&mut ah)?;
        let mut ub = vec![0u8; ah[1] as usize];
        c.read_exact(&mut ub)?;
        let mut pl = [0u8; 1];
        c.read_exact(&mut pl)?;
        let mut pb = vec![0u8; pl[0] as usize];
        c.read_exact(&mut pb)?;
        c.write_all(&[1, 0])?;
    } else {
        c.write_all(&[5, 0xFF])?;
        return Err(other("клиент не предложил подходящий способ входа"));
    }

    let mut req = [0u8; 4];
    c.read_exact(&mut req)?;
    if req[1] != 1 && req[1] != 3 {
        socks_reply(&mut c, 0x07)?;
        return Err(other("команда не поддерживается туннелем"));
    }

    let dst = match req[3] {
        1 => {
            let mut ip = [0u8; 4];
            c.read_exact(&mut ip)?;
            let mut p = [0u8; 2];
            c.read_exact(&mut p)?;
            Dst::Ip(Ipv4Addr::from(ip), u16::from_be_bytes(p))
        }
        3 => {
            let mut len = [0u8; 1];
            c.read_exact(&mut len)?;
            let mut name = vec![0u8; len[0] as usize];
            c.read_exact(&mut name)?;
            let mut p = [0u8; 2];
            c.read_exact(&mut p)?;
            Dst::Name(String::from_utf8_lossy(&name).into_owned(), u16::from_be_bytes(p))
        }
        4 => {
            socks_reply(&mut c, 0x08)?;
            return Err(other("IPv6 не поддерживается, туннель только IPv4"));
        }
        _ => {
            socks_reply(&mut c, 0x08)?;
            return Err(other("неизвестный тип адреса"));
        }
    };

    if req[1] == 3 && !TUNNEL_READY.load(Ordering::SeqCst) {
        socks_reply(&mut c, 0x07)?;
        return Ok(());
    }
    if refuse_if_not_ready(&mut c, Reply::Socks5) {
        return Ok(());
    }
    if req[1] == 3 {
        let local = UdpSocket::bind("127.0.0.1:0")?;
        let port = local.local_addr()?.port();
        c.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, (port >> 8) as u8, port as u8])?;
        c.set_read_timeout(None)?;
        let dst = Dst::Ip(Ipv4Addr::UNSPECIFIED, 0);
        crate::core::note_protocol("socks5");
        jobs.send(Job { dst, client: c, udp: Some(local), reply: Reply::Socks5 }).map_err(|_| other("цикл туннеля остановлен"))?;
        return Ok(());
    }

    let client = c.try_clone()?;
    crate::core::note_protocol("socks5");
    route(client, dst, Reply::Socks5, &jobs)?;
    Ok(())
}

fn is_urgent(pkt: &[u8]) -> bool {
    if pkt.len() < 20 || pkt[0] >> 4 != 4 {
        return false;
    }
    let ihl = ((pkt[0] & 0x0f) as usize) * 4;
    if pkt.len() < ihl + 4 {
        return false;
    }
    match pkt[9] {
        6 if pkt.len() > ihl + 13 => pkt[ihl + 13] & 0x12 == 0x02,
        17 => u16::from_be_bytes([pkt[ihl + 2], pkt[ihl + 3]]) == 53,
        _ => false,
    }
}

const SPILL_AT: usize = 32;

pub trait Carrier: Send + 'static {
    fn send_pkt(&mut self, pkt: &[u8]) -> Result<(), String>;
    fn try_recv_pkt(&mut self) -> Option<Vec<u8>>;
    fn turn(&mut self) -> &mut TurnClient;
    fn peer(&self) -> SocketAddr;
    fn rtt(&self) -> Duration;
    fn keepalive(&mut self) -> Result<(), String> {
        Ok(())
    }
    fn rebuild(&mut self, idx: usize, why: &str) -> bool;
}

impl Carrier for ObfsLink {
    fn send_pkt(&mut self, pkt: &[u8]) -> Result<(), String> {
        self.send(pkt)
    }
    fn try_recv_pkt(&mut self) -> Option<Vec<u8>> {
        self.try_recv()
    }
    fn turn(&mut self) -> &mut TurnClient {
        &mut self.turn
    }
    fn peer(&self) -> SocketAddr {
        self.peer
    }
    fn rtt(&self) -> Duration {
        self.rtt
    }
    fn rebuild(&mut self, idx: usize, why: &str) -> bool {
        rebuild_link(idx, self, why)
    }
}

/// Parameters needed to build (or rebuild) a wRTC link.
#[derive(Clone)]
pub struct WrtcParams {
    pub turns: Vec<crate::wrtc_proto::TurnSpec>,
    pub password: String,
    pub server: String,
    pub client_id: String,
}

/// One wRTC link over a room TURN relay, shaped like ObfsLink for the tunnel pool.
pub struct WrtcCarrier {
    link: crate::wrtc_proto::Link,
    pending: VecDeque<Vec<u8>>,
    rtt: Duration,
    params: WrtcParams,
    last_ka: std::time::Instant,
}

impl WrtcCarrier {
    pub fn connect(params: WrtcParams) -> Result<Self, String> {
        let link = crate::wrtc_proto::connect_with(&params.turns, &params.password, &params.server, &params.client_id)?;
        Ok(Self {
            link,
            pending: VecDeque::new(),
            rtt: Duration::from_millis(50),
            params,
            last_ka: std::time::Instant::now(),
        })
    }

    pub fn tun_ip(&self) -> String {
        self.link.tun_ip.clone()
    }

    pub fn mtu(&self) -> u16 {
        self.link.mtu
    }
}

impl Carrier for WrtcCarrier {
    fn send_pkt(&mut self, pkt: &[u8]) -> Result<(), String> {
        self.link.send(&[pkt.to_vec()])
    }
    fn try_recv_pkt(&mut self) -> Option<Vec<u8>> {
        if let Some(p) = self.pending.pop_front() {
            return Some(p);
        }
        if let Some(batch) = self.link.poll() {
            self.pending.extend(batch);
        }
        self.pending.pop_front()
    }
    fn turn(&mut self) -> &mut TurnClient {
        self.link.turn_mut()
    }
    fn peer(&self) -> SocketAddr {
        self.link.peer()
    }
    fn rtt(&self) -> Duration {
        self.rtt
    }
    fn keepalive(&mut self) -> Result<(), String> {
        if self.last_ka.elapsed() < Duration::from_secs(5) {
            return Ok(());
        }
        self.last_ka = std::time::Instant::now();
        self.link.keepalive()
    }
    fn rebuild(&mut self, idx: usize, why: &str) -> bool {
        match WrtcCarrier::connect(self.params.clone()) {
            Ok(fresh) => {
                self.link = fresh.link;
                self.pending.clear();
                self.last_ka = std::time::Instant::now();
                REBUILDS.fetch_add(1, Ordering::Relaxed);
                log_warn(format!("Канал {} пересоздан: {why}", idx + 1));
                true
            }
            Err(e) => {
                log_warn(format!("Канал {}: пересоздание не удалось, пробую снова: {e}", idx + 1));
                false
            }
        }
    }
}

pub struct LinkPool {
    outs: Vec<mpsc::Sender<Vec<u8>>>,
    loads: Vec<std::sync::Arc<std::sync::atomic::AtomicUsize>>,
    order: Vec<usize>,
    ins: mpsc::Receiver<Vec<u8>>,
    errors: mpsc::Receiver<String>,
}

impl LinkPool {
    pub fn start<C: Carrier>(links: Vec<C>) -> Result<Self, String> {
        if links.is_empty() {
            return Err("ни один канал не поднят".into());
        }
        let rtts: Vec<Duration> = links.iter().map(|l| l.rtt()).collect();
        let mut order: Vec<usize> = (0..links.len()).collect();
        order.sort_by_key(|&i| rtts[i]);
        let (in_tx, in_rx) = mpsc::channel::<Vec<u8>>();
        let (err_tx, err_rx) = mpsc::channel::<String>();
        let mut outs = Vec::new();
        let mut loads = Vec::new();
        for (idx, link) in links.into_iter().enumerate() {
            let (out_tx, out_rx) = mpsc::channel::<Vec<u8>>();
            let in_tx = in_tx.clone();
            let err_tx = err_tx.clone();
            let load = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let load_w = load.clone();
            outs.push(out_tx);
            loads.push(load);
            thread::spawn(move || link_worker(idx, link, out_rx, in_tx, err_tx, load_w));
        }
        Ok(Self { outs, loads, order, ins: in_rx, errors: err_rx })
    }

    pub fn send(&mut self, pkt: &[u8]) -> Result<(), String> {
        use std::sync::atomic::Ordering;
        let n = self.outs.len();
        let first = self
            .order
            .iter()
            .copied()
            .find(|&i| self.loads[i].load(Ordering::Relaxed) < SPILL_AT)
            .or_else(|| (0..n).min_by_key(|&i| self.loads[i].load(Ordering::Relaxed)))
            .unwrap_or(0);
        let rest = self.order.clone();
        for i in std::iter::once(first).chain(rest) {
            self.loads[i].fetch_add(1, Ordering::Relaxed);
            if self.outs[i].send(pkt.to_vec()).is_ok() {
                return Ok(());
            }
            self.loads[i].fetch_sub(1, Ordering::Relaxed);
        }
        Err("все каналы остановлены".into())
    }

    pub fn send_redundant(&mut self, pkt: &[u8]) -> Result<(), String> {
        use std::sync::atomic::Ordering;
        let mut sent = 0;
        for &i in self.order.iter().take(2) {
            self.loads[i].fetch_add(1, Ordering::Relaxed);
            if self.outs[i].send(pkt.to_vec()).is_ok() {
                sent += 1;
            } else {
                self.loads[i].fetch_sub(1, Ordering::Relaxed);
            }
        }
        if sent > 0 {
            Ok(())
        } else {
            Err("все каналы остановлены".into())
        }
    }

    pub fn try_recv(&mut self) -> Option<Vec<u8>> {
        self.ins.try_recv().ok()
    }

    pub fn drain_errors(&mut self) -> Vec<String> {
        self.errors.try_iter().collect()
    }
}

fn rebuild_link(idx: usize, link: &mut ObfsLink, why: &str) -> bool {
    let params = TUNNEL_PARAMS.lock().ok().and_then(|g| g.clone());
    let Some((password, server, device_id)) = params else {
        return false;
    };
    let rtt = link.rtt;
    match connect_tunnel(&password, &server, &device_id) {
        Ok((mut fresh, _)) => {
            fresh.rtt = rtt;
            *link = fresh;
            REBUILDS.fetch_add(1, Ordering::Relaxed);
            set_info("state", "connected");
            log_warn(format!("Канал {} пересоздан: {why}", idx + 1));
            true
        }
        Err(e) => {
            log_warn(format!("Канал {}: пересоздание не удалось, пробую снова: {e}", idx + 1));
            false
        }
    }
}

fn is_dead_allocation(e: &str) -> bool {
    e.contains("(437)") || e.contains("TURN error 400") || e.contains("(403)")
}

/// Sends the link's keepalive. Returns true if it failed, which marks the link broken.
fn last_ka_check<C: Carrier>(link: &mut C, idx: usize, broken: &mut bool) -> bool {
    if let Err(e) = link.keepalive() {
        log_warn(format!("Канал {}: keepalive: {e}", idx + 1));
        *broken = true;
        return true;
    }
    false
}

fn link_worker<C: Carrier>(
    idx: usize,
    mut link: C,
    out_rx: mpsc::Receiver<Vec<u8>>,
    in_tx: mpsc::Sender<Vec<u8>>,
    err_tx: mpsc::Sender<String>,
    load: std::sync::Arc<std::sync::atomic::AtomicUsize>,
) {
    let _ = link.turn().set_read_timeout(Some(Duration::from_millis(1)));
    let mut last_maint = std::time::Instant::now();
    let mut broken = false;
    let mut retry_rebuild = false;
    let mut retry_at = std::time::Instant::now();
    loop {
        if stop_requested() {
            let _ = link.turn().refresh(0);
            return;
        }
        if retry_rebuild && retry_at.elapsed() >= Duration::from_secs(1) {
            retry_at = std::time::Instant::now();
            if link.rebuild(idx, "повторная попытка") {
                retry_rebuild = false;
            }
        }
        while let Ok(pkt) = out_rx.try_recv() {
            let result = link.send_pkt(&pkt);
            load.fetch_sub(1, Ordering::Relaxed);
            if let Err(e) = result {
                let _ = err_tx.send(format!("Канал {}: ошибка отправки: {e}", idx + 1));
                broken = true;
            }
        }
        let _ = last_ka_check(&mut link, idx, &mut broken);
        while let Some(pkt) = link.try_recv_pkt() {
            if in_tx.send(pkt).is_err() {
                return;
            }
        }
        if broken || last_maint.elapsed() > Duration::from_secs(120) {
            last_maint = std::time::Instant::now();
            let forced = broken;
            broken = false;
            let peer = link.peer();
            let _ = link.turn().set_read_timeout(Some(Duration::from_millis(1000)));
            let mut dead = forced;
            match link.turn().create_permission(peer) {
                Ok(()) => dlog!("turn", "канал {} разрешение продлено", idx + 1),
                Err(e) if e.contains("os error 11") || e.contains("os error 4") => dlog!("turn", "канал {} продление разрешения: таймаут: {e}", idx + 1),
                Err(e) => {
                    dead |= is_dead_allocation(&e);
                    log_warn(format!("Канал {}: продление разрешения не удалось: {e}", idx + 1));
                }
            }
            match link.turn().refresh(600) {
                Ok(()) => dlog!("turn", "канал {} выделение обновлено", idx + 1),
                Err(e) if e.contains("os error 11") || e.contains("os error 4") => dlog!("turn", "канал {} обновление выделения: таймаут: {e}", idx + 1),
                Err(e) => {
                    dead |= is_dead_allocation(&e);
                    log_warn(format!("Канал {}: обновление выделения не удалось: {e}", idx + 1));
                }
            }
            let _ = link.turn().set_read_timeout(Some(Duration::from_millis(1)));
            let why = if forced { "ошибка отправки" } else { "сервер сбросил выделение" };
            if dead && !link.rebuild(idx, why) {
                retry_rebuild = true;
                retry_at = std::time::Instant::now();
            }
        }
    }
}

pub fn run_tunnel<C: Carrier>(
    links: Vec<C>,
    tunnel_ip: Ipv4Addr,
    mtu: usize,
    dns_ip: Ipv4Addr,
    jobs: mpsc::Receiver<Job>,
) -> Result<(), String> {
    let mut link = LinkPool::start(links)?;

    let mut dev = QueueDevice {
        rx: VecDeque::new(),
        tx: Vec::new(),
        mtu,
    };
    let start = std::time::Instant::now();
    let now = || smoltcp::time::Instant::from_millis(start.elapsed().as_millis() as i64);

    let mut iface = Interface::new(Config::new(HardwareAddress::Ip), &mut dev, now());
    let local = Ipv4Address::from_bytes(&tunnel_ip.octets());
    iface.update_ip_addrs(|addrs| {
        let _ = addrs.push(IpCidr::new(IpAddress::Ipv4(local), 32));
    });
    let _ = iface.routes_mut().add_default_ipv4_route(local);

    let mut sockets = SocketSet::new(vec![]);
    let udp_handle: SocketHandle = {
        let mut s = udp::Socket::new(
            udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 8], vec![0u8; 8192]),
            udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 8], vec![0u8; 8192]),
        );
        s.bind(53535u16).map_err(|e| format!("UDP bind: {e:?}"))?;
        sockets.add(s)
    };
    let dns_endpoint = IpEndpoint::new(IpAddress::Ipv4(Ipv4Address::from_bytes(&dns_ip.octets())), 53);

    let mut conns: Vec<Conn> = Vec::new();
    let mut udp_assocs: Vec<UdpAssoc> = Vec::new();
    let mut connects: Vec<(Ipv4Addr, u16, TcpStream, Reply)> = Vec::new();
    let mut pending: Vec<PendingDns> = Vec::new();
    let mut dns_cache: std::collections::HashMap<String, (Ipv4Addr, std::time::Instant)> =
        std::collections::HashMap::new();
    let mut next_port: u16 = 49152;
    let mut txid: u16 = urandom(2).map(|b| u16::from_be_bytes([b[0], b[1]])).unwrap_or(0x5a5a);
    let mut send_errors: u64 = 0;

    loop {
        if stop_requested() {
            return Ok(());
        }
        let mut busy = false;
        while let Ok(mut job) = jobs.try_recv() {
            busy = true;
            if let Some(local) = job.udp.take() {
                let _ = local.set_nonblocking(true);
                let _ = job.client.set_nonblocking(true);
                let port = next_port;
                next_port = if next_port == u16::MAX { 49152 } else { next_port + 1 };
                let mut s = udp::Socket::new(
                    udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 16], vec![0u8; 32768]),
                    udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 16], vec![0u8; 32768]),
                );
                if s.bind(port).is_ok() {
                    let handle = sockets.add(s);
                    udp_assocs.push(UdpAssoc { local, ctl: job.client, handle, app: None, last: std::time::Instant::now() });
                    dlog!("udp", "UDP-сессия открыта, порт {}", port);
                }
                continue;
            }
            match job.dst {
                Dst::Ip(ip, port) => connects.push((ip, port, job.client, job.reply)),
                Dst::Name(host, port) => {
                    let mut client = job.client;
                    let reply = job.reply;
                    if let Some((ip, at)) = dns_cache.get(&host) {
                        if at.elapsed() < Duration::from_secs(300) {
                            connects.push((*ip, port, client, reply));
                            continue;
                        }
                    }
                    txid = txid.wrapping_add(1);
                    match dns_query(txid, &host) {
                        Some(q) => {
                            dlog!("dns", "DNS-запрос {} ({} байт) через туннель", host, q.len());
                            let s = sockets.get_mut::<udp::Socket>(udp_handle);
                            let _ = s.send_slice(&q, dns_endpoint);
                            pending.push(PendingDns {
                                reply,
                                host: host.clone(),
                                txid,
                                port,
                                client,
                                started: std::time::Instant::now(),
                            });
                        }
                        None => {
                            let _ = send_reply(&mut client, reply, 0x04);
                        }
                    }
                }
            }
        }

        for e in link.drain_errors() {
            log_err(e);
        }
        while let Some(pkt) = link.try_recv() {
            busy = true;
            dlog!("tunnel rx", "{} байт", pkt.len());
            dev.rx.push_back(pkt);
        }
        iface.poll(now(), &mut dev, &mut sockets);
        if !dev.tx.is_empty() {
            busy = true;
        }
        for pkt in dev.tx.drain(..) {
            let sent = if is_urgent(&pkt) {
                link.send_redundant(&pkt)
            } else {
                link.send(&pkt)
            };
            if let Err(e) = sent {
                if e.contains("все каналы остановлены") {
                    return Err(e);
                }
                send_errors += 1;
                if send_errors == 1 || send_errors % 1000 == 0 {
                    log_err(format!("ошибка передачи трафика: {e}"));
                }
            }
        }

        let mut k = 0;
        while k < udp_assocs.len() {
            let drop_it = {
                let a = &mut udp_assocs[k];
                let mut probe = [0u8; 1];
                let mut gone = match a.ctl.read(&mut probe) {
                    Ok(0) => true,
                    Ok(_) => false,
                    Err(e) => e.kind() != io::ErrorKind::WouldBlock,
                };
                gone |= a.last.elapsed() > Duration::from_secs(120);
                if !gone {
                    let mut buf = [0u8; 2048];
                    while let Ok((n, from)) = a.local.recv_from(&mut buf) {
                        a.app = Some(from);
                        a.last = std::time::Instant::now();
                        busy = true;
                        match parse_socks_udp(&buf[..n]) {
                            Some((ip, port, data)) if data.len() <= 1200 => {
                                if is_own_addr(std::net::IpAddr::V4(ip)) {
                                    loop_stop();
                                }
                                let ep = IpEndpoint::new(IpAddress::Ipv4(Ipv4Address::from_bytes(&ip.octets())), port);
                                let s = sockets.get_mut::<udp::Socket>(a.handle);
                                let _ = s.send_slice(data, ep);
                            }
                            Some(_) => dlog!("udp", "датаграмма слишком большая, отброшена"),
                            None => dlog!("udp", "неподдерживаемый SOCKS UDP-запрос, отброшен"),
                        }
                    }
                    let s = sockets.get_mut::<udp::Socket>(a.handle);
                    while let Ok((data, meta)) = s.recv() {
                        busy = true;
                        a.last = std::time::Instant::now();
                        if let (Some(app), IpAddress::Ipv4(src)) = (a.app, meta.endpoint.addr) {
                            let mut out = Vec::with_capacity(10 + data.len());
                            out.extend_from_slice(&[0, 0, 0, 1]);
                            out.extend_from_slice(src.as_bytes());
                            out.extend_from_slice(&meta.endpoint.port.to_be_bytes());
                            out.extend_from_slice(data);
                            let _ = a.local.send_to(&out, app);
                        }
                    }
                }
                gone
            };
            if drop_it {
                let a = udp_assocs.swap_remove(k);
                let _ = sockets.remove(a.handle);
                dlog!("udp", "UDP-сессия закрыта");
            } else {
                k += 1;
            }
        }

        let answers: Vec<Vec<u8>> = {
            let s = sockets.get_mut::<udp::Socket>(udp_handle);
            let mut v = Vec::new();
            while let Ok((data, _meta)) = s.recv() {
                v.push(data.to_vec());
            }
            v
        };
        for resp in answers {
            if resp.len() < 2 {
                continue;
            }
            let id = u16::from_be_bytes([resp[0], resp[1]]);
            if let Some(pos) = pending.iter().position(|p| p.txid == id) {
                let mut p = pending.swap_remove(pos);
                match dns_first_a(&resp, id) {
                    Some(ip) => {
                        dns_cache.insert(p.host.clone(), (ip, std::time::Instant::now()));
                        connects.push((ip, p.port, p.client, p.reply));
                    }
                    None => {
                        let _ = send_reply(&mut p.client, p.reply, 0x04);
                    }
                }
            }
        }

        let mut k = 0;
        while k < pending.len() {
            if pending[k].started.elapsed() > Duration::from_secs(8) {
                let mut p = pending.swap_remove(k);
                let _ = send_reply(&mut p.client, p.reply, 0x04);
            } else {
                k += 1;
            }
        }

        for (ip, port, mut client, reply) in connects.drain(..) {
            if is_own_addr(std::net::IpAddr::V4(ip)) {
                loop_stop();
            }
            let mut sock = tcp::Socket::new(
                tcp::SocketBuffer::new(vec![0u8; 65536]),
                tcp::SocketBuffer::new(vec![0u8; 65536]),
            );
            next_port = if next_port == u16::MAX { 49152 } else { next_port + 1 };
            sock.set_nagle_enabled(false);
            sock.set_ack_delay(None);
            let remote = (IpAddress::Ipv4(Ipv4Address::from_bytes(&ip.octets())), port);
            if sock.connect(iface.context(), remote, next_port).is_err() {
                let _ = send_reply(&mut client, reply, 0x05);
                continue;
            }
            let handle = sockets.add(sock);
            CONN_ACTIVE.fetch_add(1, Ordering::Relaxed);
            let id = CONN_TOTAL.fetch_add(1, Ordering::Relaxed) + 1;
            dlog!("tunnel", "соединение {} открыто к {}:{}", id, ip, port);
            conns.push(Conn {
                id,
                reply,
                dst: (ip, port),
                started: std::time::Instant::now(),
                up: 0,
                down: 0,
                handle,
                client,
                replied: false,
                pending_up: Vec::new(),
                pending_down: Vec::new(),
                client_eof: false,
            });
        }

        let mut dead: Vec<SocketHandle> = Vec::new();
        conns.retain_mut(|c| {
            let sock = sockets.get_mut::<tcp::Socket>(c.handle);
            let mut alive = true;

            if !c.replied {
                match sock.state() {
                    tcp::State::Established => {
                        let _ = c.client.set_nonblocking(false);
                        let ok = send_reply(&mut c.client, c.reply, 0x00).is_ok();
                        let _ = c.client.set_nonblocking(true);
                        if ok {
                            c.replied = true;
                        } else {
                            alive = false;
                        }
                    }
                    tcp::State::Closed => {
                        let _ = c.client.set_nonblocking(false);
                        let _ = send_reply(&mut c.client, c.reply, 0x05);
                        alive = false;
                    }
                    _ => {}
                }
            }

            if alive && c.replied {
                if c.pending_up.is_empty() && !c.client_eof {
                    let mut buf = [0u8; 4096];
                    match c.client.read(&mut buf) {
                        Ok(0) => {
                            c.client_eof = true;
                            sock.close();
                        }
                        Ok(n) => {
                            BYTES_UP.fetch_add(n as u64, Ordering::Relaxed);
                            c.up += n as u64;
                            c.pending_up.extend_from_slice(&buf[..n]);
                        }
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                        Err(_) => alive = false,
                    }
                }
                if !c.pending_up.is_empty() && sock.can_send() {
                    if let Ok(n) = sock.send_slice(&c.pending_up) {
                        c.pending_up.drain(..n);
                    }
                }

                if c.pending_down.is_empty() && sock.can_recv() {
                    let mut buf = [0u8; 4096];
                    if let Ok(n) = sock.recv_slice(&mut buf) {
                        BYTES_DOWN.fetch_add(n as u64, Ordering::Relaxed);
                        c.down += n as u64;
                        c.pending_down.extend_from_slice(&buf[..n]);
                    }
                }
                if !c.pending_down.is_empty() {
                    match c.client.write(&c.pending_down) {
                        Ok(n) => {
                            c.pending_down.drain(..n);
                        }
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                        Err(_) => alive = false,
                    }
                }
                if !sock.may_recv() && c.pending_down.is_empty() {
                    let _ = c.client.shutdown(Shutdown::Write);
                }
                if !sock.is_open() && c.pending_down.is_empty() {
                    alive = false;
                }
            }

            if !alive {
                dlog!("tunnel", "соединение {} закрыто ({}:{}), вверх {} байт, вниз {} байт, {} мс", c.id, c.dst.0, c.dst.1, c.up, c.down, c.started.elapsed().as_millis());
                dead.push(c.handle);
            }
            alive
        });
        CONN_ACTIVE.fetch_sub(dead.len() as u64, Ordering::Relaxed);
        for h in dead {
            sockets.remove(h);
        }

        if !busy {
            thread::sleep(Duration::from_micros(200));
        }
    }
}
}

// ===================== library: ffi =====================
pub mod soar;
mod front;
mod room_turn;
mod wrtc_link;
mod wrtc_proto;
#[cfg(target_os = "android")]
#[path = "soar/compat/api16.rs"]
mod api16;
#[cfg(target_os = "android")]
#[path = "soar/compat/alloc_compat.rs"]
mod alloc_compat;

pub mod ffi {
use std::ffi::{CStr, CString};
use std::os::raw::{c_char, c_int};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;

use crate::{core, session};

static RUNNING: AtomicBool = AtomicBool::new(false);
static LAST_ERROR: Mutex<String> = Mutex::new(String::new());

pub fn start_rust(target: String, listen: String, device_id: String) -> c_int {
    if RUNNING.swap(true, Ordering::SeqCst) {
        return 1;
    }
    core::reset_stop();
    core::set_color(false);
    if let Ok(mut last) = LAST_ERROR.lock() {
        last.clear();
    }
    std::thread::spawn(move || {
        let run = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            session::run_session(&target, session::DEFAULT_SERVER_PORT, &listen, &device_id)
        }));
        let result = match run {
            Ok(r) => r,
            Err(p) => Err(format!("core crashed: {}", crate::front::panic_text(p))),
        };
        if let Err(e) = result {
            if let Ok(mut last) = LAST_ERROR.lock() {
                *last = e;
            }
        }
        RUNNING.store(false, Ordering::SeqCst);
    });
    0
}

pub fn stop_rust() {
    core::request_stop();
}

pub fn status_rust() -> String {
    core::status_json()
}

pub fn last_error_rust() -> String {
    LAST_ERROR.lock().map(|s| s.clone()).unwrap_or_default()
}

pub(crate) fn read(p: *const c_char) -> Option<String> {
    if p.is_null() {
        return None;
    }
    unsafe { CStr::from_ptr(p) }.to_str().ok().map(str::to_owned)
}

pub(crate) fn to_c(s: String) -> *mut c_char {
    CString::new(s).map(CString::into_raw).unwrap_or(std::ptr::null_mut())
}

#[unsafe(no_mangle)]
pub extern "C" fn cairn_start(target: *const c_char, listen: *const c_char, device_id: *const c_char) -> c_int {
    match (read(target), read(listen), read(device_id)) {
        (Some(t), Some(l), Some(d)) => start_rust(t, l, d),
        _ => -1,
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn cairn_stop() {
    stop_rust();
}

#[unsafe(no_mangle)]
pub extern "C" fn cairn_set_debug(on: c_int) {
    core::set_debug(on != 0);
}

#[unsafe(no_mangle)]
pub extern "C" fn cairn_set_tun_fd(fd: c_int) {
    core::set_tun_fd(fd);
}

#[unsafe(no_mangle)]
pub extern "C" fn cairn_set_tun_mode(on: c_int) {
    core::set_tun_mode(on != 0);
}

#[unsafe(no_mangle)]
pub extern "C" fn cairn_status_json() -> *mut c_char {
    to_c(status_rust())
}

#[unsafe(no_mangle)]
pub extern "C" fn cairn_last_error() -> *mut c_char {
    to_c(last_error_rust())
}

#[unsafe(no_mangle)]
pub extern "C" fn cairn_free_string(p: *mut c_char) {
    if p.is_null() {
        return;
    }
    unsafe { drop(CString::from_raw(p)) };
}

#[cfg(target_os = "android")]
pub(crate) mod jni_glue {
    use jni::objects::{JObject, JString, JValue};
    use jni::sys::{jint, jstring};
    use jni::{JNIEnv, JavaVM};
    use std::sync::atomic::{AtomicPtr, Ordering};

    static JVM_PTR: AtomicPtr<jni::sys::JavaVM> = AtomicPtr::new(std::ptr::null_mut());

    #[unsafe(no_mangle)]
    pub extern "system" fn JNI_OnLoad(vm: *mut jni::sys::JavaVM, _reserved: *mut std::ffi::c_void) -> jint {
        JVM_PTR.store(vm, Ordering::SeqCst);
        jni::sys::JNI_VERSION_1_6
    }

    static SERVICE_CLASS: std::sync::Mutex<Option<jni::objects::GlobalRef>> = std::sync::Mutex::new(None);

    /// Keeps a global reference to CairnService. Native threads cannot find app classes by name.
    #[unsafe(no_mangle)]
    pub extern "system" fn Java_github_guyyus_cairn_Cairn_setServiceClass(
        mut env: JNIEnv,
        _this: JObject,
        cls: jni::objects::JClass,
    ) {
        if let Ok(g) = env.new_global_ref(&cls) {
            if let Ok(mut slot) = SERVICE_CLASS.lock() {
                *slot = Some(g);
            }
        }
    }

    pub fn call_protect_fd(fd: i32) {
        let ptr = JVM_PTR.load(Ordering::SeqCst);
        if ptr.is_null() {
            return;
        }
        let raw = match SERVICE_CLASS.lock().ok().and_then(|g| g.as_ref().map(|r| r.as_raw())) {
            Some(r) => r,
            None => return,
        };
        unsafe {
            if let Ok(vm) = JavaVM::from_raw(ptr) {
                if let Ok(mut guard) = vm.attach_current_thread() {
                    let cls = jni::objects::JClass::from(jni::objects::JObject::from_raw(raw));
                    let _ = guard.call_static_method(
                        cls,
                        "protectSocketFd",
                        "(I)Z",
                        &[JValue::Int(fd)],
                    );
                }
            }
        }
    }

    fn text(env: &mut JNIEnv, s: &JString) -> Option<String> {
        let j = env.get_string(s).ok()?;
        let out: String = j.into();
        Some(out)
    }

    fn java_string(env: &mut JNIEnv, s: String) -> jstring {
        match env.new_string(s.as_str()) {
            Ok(j) => j.into_raw(),
            Err(_) => std::ptr::null_mut(),
        }
    }

    #[unsafe(no_mangle)]
    pub extern "system" fn Java_github_guyyus_cairn_Cairn_start(
        mut env: JNIEnv,
        _this: JObject,
        target: JString,
        listen: JString,
        device_id: JString,
    ) -> jint {
        match (text(&mut env, &target), text(&mut env, &listen), text(&mut env, &device_id)) {
            (Some(t), Some(l), Some(d)) => super::start_rust(t, l, d),
            _ => -1,
        }
    }

    #[unsafe(no_mangle)]
    pub extern "system" fn Java_github_guyyus_cairn_Cairn_stop(_env: JNIEnv, _this: JObject) {
        super::stop_rust();
    }

    #[unsafe(no_mangle)]
    pub extern "system" fn Java_github_guyyus_cairn_Cairn_setDebug(_env: JNIEnv, _this: JObject, on: jint) {
        crate::core::set_debug(on != 0);
    }

    #[unsafe(no_mangle)]
    pub extern "system" fn Java_github_guyyus_cairn_Cairn_setWg(_env: JNIEnv, _this: JObject, on: jint) {
        crate::core::set_wg(on != 0);
    }

    #[unsafe(no_mangle)]
    pub extern "system" fn Java_github_guyyus_cairn_Cairn_setTunFd(_env: JNIEnv, _this: JObject, fd: jint) {
        crate::core::set_tun_fd(fd);
    }

    #[unsafe(no_mangle)]
    pub extern "system" fn Java_github_guyyus_cairn_Cairn_setTunMode(_env: JNIEnv, _this: JObject, on: jint) {
        crate::core::set_tun_mode(on != 0);
    }

    #[unsafe(no_mangle)]
    pub extern "system" fn Java_github_guyyus_cairn_Cairn_statusJson(mut env: JNIEnv, _this: JObject) -> jstring {
        let s = super::status_rust();
        java_string(&mut env, s)
    }

    #[unsafe(no_mangle)]
    pub extern "system" fn Java_github_guyyus_cairn_Cairn_setLinks(mut _env: JNIEnv, _this: JObject, n: jint) {
        crate::core::set_links(n.max(1) as usize);
    }

    #[unsafe(no_mangle)]
    pub extern "system" fn Java_github_guyyus_cairn_Cairn_setAuth(mut env: JNIEnv, _this: JObject, user: JString, pass: JString) {
        match (text(&mut env, &user), text(&mut env, &pass)) {
            (Some(u), Some(p)) if !u.is_empty() => crate::core::set_proxy_auth(&u, &p),
            _ => crate::core::clear_proxy_auth(),
        }
    }

    #[unsafe(no_mangle)]
    pub extern "system" fn Java_github_guyyus_cairn_Cairn_logsJson(mut env: JNIEnv, _this: JObject) -> jstring {
        java_string(&mut env, crate::core::logs_json())
    }

    #[unsafe(no_mangle)]
    pub extern "system" fn Java_github_guyyus_cairn_Cairn_wgConfig(mut env: JNIEnv, _this: JObject) -> jstring {
        java_string(&mut env, crate::core::wg_config())
    }

    #[unsafe(no_mangle)]
    pub extern "system" fn Java_github_guyyus_cairn_Cairn_lastError(mut env: JNIEnv, _this: JObject) -> jstring {
        let s = super::last_error_rust();
        java_string(&mut env, s)
    }
}
}

// ===================== library: session =====================
pub mod session {
use std::net::{Ipv4Addr, SocketAddr, TcpListener, ToSocketAddrs};
use std::thread;
use std::time::Duration;

use crate::core;

pub const DEFAULT_SERVER_PORT: u16 = 56003;
pub const DEFAULT_LISTEN: &str = "127.0.0.1:9334";
pub const DEFAULT_DEVICE_ID: &str = "pwdtt-cli";

pub fn parse_target(spec: &str, default_port: u16) -> Result<(String, String, u16), String> {
    let (password, endpoint) = spec
        .rsplit_once('@')
        .ok_or_else(|| "цель должна быть в виде <пароль>@<сервер[:порт]>".to_string())?;
    if password.is_empty() {
        return Err("пароль не может быть пустым".into());
    }
    if endpoint.is_empty() {
        return Err("адрес сервера не может быть пустым".into());
    }
    if let Some(rest) = endpoint.strip_prefix('[') {
        let (host, after) = rest.split_once(']').ok_or_else(|| "незакрытая скобка IPv6".to_string())?;
        let port = match after.strip_prefix(':') {
            Some(p) => p.parse().map_err(|_| format!("неверный порт {p:?}"))?,
            None if after.is_empty() => default_port,
            None => return Err(format!("неверный суффикс IPv6 {after:?}")),
        };
        return Ok((password.to_string(), host.to_string(), port));
    }
    match endpoint.rsplit_once(':') {
        Some((host, p)) if !host.is_empty() => {
            let port = p.parse().map_err(|_| format!("неверный порт {p:?}"))?;
            Ok((password.to_string(), host.to_string(), port))
        }
        _ => Ok((password.to_string(), endpoint.to_string(), default_port)),
    }
}

pub fn resolve(host: &str, port: u16) -> Result<SocketAddr, String> {
    (host, port)
        .to_socket_addrs()
        .map_err(|e| format!("resolve {host}: {e}"))?
        .find(|a| a.is_ipv4())
        .ok_or_else(|| format!("нет IPv4-адреса для {host}"))
}

pub fn validate_peer(peer: SocketAddr) -> Result<(), String> {
    if peer.ip().is_unspecified() {
        return Err(format!("адрес сервера {} не подходит", peer.ip()));
    }
    if peer.port() == 0 {
        return Err(String::from("порт сервера 0 не подходит"));
    }
    Ok(())
}

pub fn connect_with_retry(
    password: &str,
    peer: &str,
    device_id: &str,
) -> Result<(core::ObfsLink, core::RawConf), String> {
    let mut attempt: u64 = 1;
    loop {
        if core::stop_requested() {
            return Err("stopped".into());
        }
        match core::connect_tunnel(password, peer, device_id) {
            Ok(v) => return Ok(v),
            Err(e) if e.contains("Пароль отклонён") => return Err(e),
            Err(e) if e.starts_with("RAW_UNSUPPORTED") => return Err(e),
            Err(e) => {
                core::set_info("state", "retrying");
                for line in e.lines() {
                    core::log_err(line);
                }
                if e.contains("TURNAllocateLimitReached") {
                    core::set_progress(0, "Ожидание 60 с из-за лимита сервера");
                    core::log_info(format!("повтор через 60 с (попытка {attempt})"));
                    thread::sleep(Duration::from_secs(60));
                } else {
                    core::log_info(format!("повтор (попытка {attempt})"));
                }
                attempt += 1;
            }
        }
    }
}

pub fn connect_links(
    password: &str,
    peer: &str,
    device_id: &str,
) -> Result<(Vec<core::ObfsLink>, core::RawConf), String> {
    const BATCH: usize = 16;
    let wanted = core::links();
    core::progress_begin(wanted);
    core::set_link_slot(0);
    let (first, conf) = connect_with_retry(password, peer, device_id)?;
    let mut links = vec![first];
    let mut next = 2;
    while next <= wanted && !core::stop_requested() {
        let end = (next + BATCH - 1).min(wanted);
        let handles: Vec<_> = (next..=end)
            .map(|i| {
                let (pw, pe, dv) = (password.to_string(), peer.to_string(), device_id.to_string());
                thread::spawn(move || {
                    core::set_link_slot(i - 1);
                    (i, core::connect_tunnel(&pw, &pe, &dv))
                })
            })
            .collect();
        for h in handles {
            if let Ok((i, res)) = h.join() {
                match res {
                    Ok((link, _)) => links.push(link),
                    Err(e) => core::log_err(format!("канал {i} не запущен: {}", e.lines().next().unwrap_or(""))),
                }
            }
        }
        next = end + 1;
    }
    core::set_info("links", format!("{}/{}", links.len(), wanted));
    core::set_links_result(links.len());
    core::set_ready(true);
    if !links.is_empty() {
        let mut rtts: Vec<u128> = links.iter().map(|l| l.rtt.as_millis()).collect();
        rtts.sort();
        core::set_fastest(rtts[0]);
        let _ = rtts[rtts.len() / 2];
    }
    core::set_info("state", "connected");
    Ok((links, conf))
}

/// wRTC session: room TURN (ktalk) + WDTT-style relay + wRTC framing, then the same tunnel.
fn run_wrtc_session(link_str: &str, listen: &str, device_id: &str) -> Result<(), String> {
    let cfg = crate::wrtc_link::parse(link_str).ok_or("неверная ссылка wRTC")?;
    core::log_info(format!("wRTC: комната {}", cfg.room));
    let room = crate::room_turn::fetch_ktalk(&cfg.room, 20)?;
    let turns: Vec<crate::wrtc_proto::TurnSpec> = room
        .udp
        .iter()
        .map(|s| crate::wrtc_proto::TurnSpec {
            addr: format!("{}:{}", s.host, s.port),
            user: s.username.clone(),
            pass: s.password.clone(),
        })
        .collect();
    if turns.is_empty() {
        return Err("в комнате нет UDP TURN".into());
    }
    let params = core::WrtcParams {
        turns,
        password: cfg.pass.clone(),
        server: cfg.server.clone(),
        client_id: device_id.to_string(),
    };
    let carrier = core::WrtcCarrier::connect(params)?;
    let ip: Ipv4Addr = carrier
        .tun_ip()
        .parse()
        .map_err(|_| "сервер не выдал адрес туннеля".to_string())?;
    let mtu = carrier.mtu() as usize;
    let dns_ip = Ipv4Addr::new(77, 88, 8, 8);

    let listener = TcpListener::bind(listen).map_err(|e| format!("не удалось занять {listen}: {e}"))?;
    core::log_info(format!("{listen} | SOCKS5,4+A, HTTP"));
    core::set_info("socks", listen.to_string());
    let (tx, rx) = std::sync::mpsc::channel::<core::Job>();
    thread::spawn(move || {
        if let Err(e) = core::serve_tunnel(listener, tx) {
            core::log_err(format!("SOCKS-слушатель остановлен: {e}"));
        }
    });
    core::set_info("links", "1/1");
    core::set_links_result(1);
    core::set_ready(true);
    core::spinner_stop();
    core::set_info("state", "connected");
    core::log_info("Готово, подключайтесь");

    if core::tun_mode() && core::tun_fd() >= 0 {
        return core::run_tun_bridge(vec![carrier], ip, mtu, dns_ip, core::tun_fd());
    }
    core::run_tunnel(vec![carrier], ip, mtu, dns_ip, rx)
}

pub fn run_session(target: &str, default_port: u16, listen: &str, device_id: &str) -> Result<(), String> {
    if target.trim().starts_with("wrtctun://") {
        return run_wrtc_session(target.trim(), listen, device_id);
    }
    let spec = if target.contains("://") {
        crate::tester::parse_line(target)
            .ok_or("неподдерживаемая ссылка: используйте wdtt://, qwdtt:// или пароль@ip")?
    } else {
        target.to_string()
    };
    let (password, host, server_port) = parse_target(&spec, default_port)?;
    let peer = resolve(&host, server_port)?;
    validate_peer(peer)?;
    if core::wg_requested() {
        return core::run_wg(&password, &peer.to_string(), device_id);
    }

    let listener = TcpListener::bind(listen).map_err(|e| format!("не удалось занять {listen}: {e}"))?;
    core::log_info(format!("{listen} | SOCKS5,4+A, HTTP"));
    core::set_info("socks", listen.to_string());

    let (tx, rx) = std::sync::mpsc::channel::<core::Job>();
    thread::spawn(move || {
        if let Err(e) = core::serve_tunnel(listener, tx) {
            core::log_err(format!("SOCKS-слушатель остановлен: {e}"));
        }
    });

    let links_res = connect_links(&password, &peer.to_string(), device_id);
    let (links, conf) = match links_res {
        Ok(v) => v,
        Err(e) if e.starts_with("RAW_UNSUPPORTED") && core::wg_auto_fallback() => {
            core::log_warn("Сервер без raw-режима (бета), переключаюсь на WireGuard (основной режим qWDTT)");
            return core::run_wg(&password, &peer.to_string(), device_id);
        }
        Err(e) => {
            return Err(e.replace("RAW_UNSUPPORTED", "сервер без raw-режима: включите TUN (WireGuard)"));
        }
    };
    core::spinner_stop();
    core::log_info("Готово, подключайтесь");

    let ip: Ipv4Addr = conf
        .ip
        .parse()
        .map_err(|_| "критическая ошибка сервера при рукопожатии: bad tunnel IP".to_string())?;
    let dns_ip: Ipv4Addr = conf
        .dns
        .split(',')
        .filter_map(|s| s.trim().parse().ok())
        .next()
        .unwrap_or(Ipv4Addr::new(77, 88, 8, 8));

    if core::tun_mode() && core::tun_fd() >= 0 {
        return core::run_tun_bridge(links, ip, conf.mtu as usize, dns_ip, core::tun_fd());
    }
    core::run_tunnel(links, ip, conf.mtu as usize, dns_ip, rx)
}
}

// ===================== library: tester =====================
pub mod tester {
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::thread;
use std::time::{Duration, Instant};

use crate::{core, session};

const TEST_TIMEOUT: Duration = Duration::from_secs(60);
const EXIT_LOOKUP_HOST: &str = "ip-api.com";

pub struct Row {
    pub link: String,
    pub input_ip: String,
    pub country: String,
    pub exit_ip: String,
    pub status: String,
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => out.push(b' '),
            b'%' if i + 2 < bytes.len() => {
                let hex = std::str::from_utf8(&bytes[i + 1..i + 3]).ok();
                match hex.and_then(|h| u8::from_str_radix(h, 16).ok()) {
                    Some(b) => {
                        out.push(b);
                        i += 2;
                    }
                    None => out.push(b'%'),
                }
            }
            b => out.push(b),
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn query_param(query: &str, key: &str) -> Option<String> {
    query
        .split('&')
        .filter_map(|pair| pair.split_once('='))
        .find(|(k, _)| *k == key)
        .map(|(_, v)| percent_decode(v))
}

pub fn parse_line(line: &str) -> Option<String> {
    let line = line.trim();
    if line.is_empty() {
        return None;
    }
    if let Some(rest) = line.strip_prefix("wdtt://") {
        let parts: Vec<&str> = rest.split(':').collect();
        if parts.len() < 5 || parts[0].is_empty() || parts[4].is_empty() {
            return None;
        }
        return Some(format!("{}@{}", parts[4], parts[0]));
    }
    if line.starts_with("qwdtt://config") || line.starts_with("qwdtt:config") {
        let query = line.split_once('?')?.1.split('#').next().unwrap_or("");
        let peer = query_param(query, "peer")?;
        let pass = query_param(query, "pass").or_else(|| query_param(query, "password"))?;
        let host = peer.rsplit_once(':').map_or(peer.as_str(), |(h, _)| h);
        if pass.is_empty() || host.is_empty() {
            return None;
        }
        return Some(format!("{pass}@{host}"));
    }
    if line.contains("://") {
        return None;
    }
    let (pass, host) = line.rsplit_once('@')?;
    if pass.is_empty() || host.is_empty() {
        return None;
    }
    Some(line.to_string())
}

pub fn profiles_from_text(text: &str) -> Vec<String> {
    text.lines().filter_map(parse_line).collect()
}

pub fn clipboard_text() -> Result<String, String> {
    let out = std::process::Command::new("termux-clipboard-get")
        .output()
        .map_err(|e| format!("буфер обмена требует Termux:API (termux-clipboard-get): {e}"))?;
    if !out.status.success() {
        return Err("termux-clipboard-get не сработал".into());
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

fn free_port() -> Result<u16, String> {
    TcpListener::bind("127.0.0.1:0")
        .and_then(|l| l.local_addr())
        .map(|a| a.port())
        .map_err(|e| format!("нет свободного локального порта: {e}"))
}

fn query_exit(listen: &str) -> Result<(String, String), String> {
    let io = |e: std::io::Error| format!("socks: {e}");
    let mut s = TcpStream::connect(listen).map_err(io)?;
    s.set_read_timeout(Some(Duration::from_secs(25))).map_err(io)?;
    s.write_all(&[5, 1, 0]).map_err(io)?;
    let mut method = [0u8; 2];
    s.read_exact(&mut method).map_err(io)?;
    if method[1] != 0 {
        return Err("SOCKS: отказ без входа".into());
    }

    let host = EXIT_LOOKUP_HOST.as_bytes();
    let mut req = vec![5, 1, 0, 3, host.len() as u8];
    req.extend_from_slice(host);
    req.extend_from_slice(&80u16.to_be_bytes());
    s.write_all(&req).map_err(io)?;

    let mut head = [0u8; 4];
    s.read_exact(&mut head).map_err(io)?;
    if head[1] != 0 {
        return Err(format!("туннель отказал в проверке выхода (ответ SOCKS 0x{:02x})", head[1]));
    }
    let skip = match head[3] {
        1 => 4,
        4 => 16,
        3 => {
            let mut l = [0u8; 1];
            s.read_exact(&mut l).map_err(io)?;
            l[0] as usize
        }
        _ => return Err("SOCKS: неверный адрес в ответе".into()),
    };
    let mut bound = vec![0u8; skip + 2];
    s.read_exact(&mut bound).map_err(io)?;

    let get = format!(
        "GET /json/?fields=status,country,countryCode,query HTTP/1.0\r\nHost: {EXIT_LOOKUP_HOST}\r\nUser-Agent: cairn-test\r\nConnection: close\r\n\r\n"
    );
    s.write_all(get.as_bytes()).map_err(io)?;
    let mut reply = Vec::new();
    s.read_to_end(&mut reply).map_err(io)?;

    let text = String::from_utf8_lossy(&reply).into_owned();
    let body = text.split_once("\r\n\r\n").map_or("", |(_, b)| b).trim();
    let v = core::parse(body).map_err(|_| "проверка выхода: ответ не JSON".to_string())?;
    let status = core::find(&v, "status").and_then(core::Value::as_str).unwrap_or("");
    if status != "success" {
        return Err(format!("проверка выхода: {}", if status.is_empty() { "нет статуса" } else { status }));
    }
    let exit_ip = core::find(&v, "query").and_then(core::Value::as_str).unwrap_or("").to_string();
    let country = core::find(&v, "country").and_then(core::Value::as_str).unwrap_or("").to_string();
    Ok((country, exit_ip))
}

fn test_one(link: &str, listen: &str) -> Result<(String, String), String> {
    core::set_info("state", "starting");
    core::reset_stop();
    let target = link.to_string();
    let listen_owned = listen.to_string();
    let handle = thread::spawn(move || {
        session::run_session(&target, session::DEFAULT_SERVER_PORT, &listen_owned, session::DEFAULT_DEVICE_ID)
    });

    let deadline = Instant::now() + TEST_TIMEOUT;
    let result: Result<(String, String), String> = loop {
        if core::get_info("state") == "connected" {
            break query_exit(listen);
        }
        if handle.is_finished() {
            break Err("туннель остановлен".to_string());
        }
        if Instant::now() > deadline {
            break Err(format!("нет туннеля за {} с", TEST_TIMEOUT.as_secs()));
        }
        thread::sleep(Duration::from_millis(200));
    };

    core::request_stop();
    let thread_err = match handle.join() {
        Ok(Err(e)) => Some(e),
        _ => None,
    };
    match (result, thread_err) {
        (Err(_), Some(e)) => Err(e),
        (r, _) => r,
    }
}

fn esc(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

const PAGE_HEAD: &str = r#"<!doctype html>
<html lang="ru">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Cairn test results</title>
<style>
:root{--bg:#f6f3f1;--fg:#2b211d;--muted:#7a6a62;--line:#e0d6d0;--ok:#1f7a3d;--bad:#b3261e;--btn:#6b3f2e;--btnfg:#fff}
@media (prefers-color-scheme: dark){:root:not([data-theme="light"]){--bg:#1b1412;--fg:#f1e6df;--muted:#c9b4a8;--line:#3a2d28;--ok:#7ad39a;--bad:#ff8a80;--btn:#c08a6e;--btnfg:#1b1412}}
:root[data-theme="dark"]{--bg:#1b1412;--fg:#f1e6df;--muted:#c9b4a8;--line:#3a2d28;--ok:#7ad39a;--bad:#ff8a80;--btn:#c08a6e;--btnfg:#1b1412}
body{margin:0;padding:16px;background:var(--bg);color:var(--fg);font-family:system-ui,sans-serif}
h1{font-size:20px;margin:0 0 4px}
.sub{color:var(--muted);margin:0 0 14px;font-size:14px}
.wrap{overflow-x:auto}
table{border-collapse:collapse;width:100%;min-width:620px}
th,td{padding:8px;border-bottom:1px solid var(--line);text-align:left;vertical-align:top}
th{color:var(--muted);font-weight:600;font-size:13px}
code{word-break:break-all;font-size:13px}
.ok{color:var(--ok)} .bad{color:var(--bad)}
button{background:var(--btn);color:var(--btnfg);border:0;border-radius:6px;padding:7px 12px;font-size:14px;cursor:pointer}
</style>
</head>
<body>
<h1>Cairn test results</h1>
"#;

const PAGE_TAIL: &str = r#"<script>
document.querySelectorAll('button.copy').forEach(function (b) {
  b.addEventListener('click', function () {
    var text = b.getAttribute('data-link');
    var done = function () {
      b.textContent = 'Copied';
      setTimeout(function () { b.textContent = 'Copy'; }, 1200);
    };
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(done, function () { fallback(text); done(); });
    } else {
      fallback(text);
      done();
    }
  });
});
function fallback(text) {
  var t = document.createElement('textarea');
  t.value = text;
  document.body.appendChild(t);
  t.select();
  try { document.execCommand('copy'); } catch (e) {}
  t.remove();
}
</script>
</body>
</html>
"#;

fn write_html(path: &str, rows: &[Row]) -> std::io::Result<()> {
    let ok = rows.iter().filter(|r| r.status == "ok").count();
    let mut html = String::from(PAGE_HEAD);
    html.push_str(&format!(
        "<p class=\"sub\">{} servers tested, {} working, {} failed</p>\n<div class=\"wrap\">\n<table>\n<tr><th>Exit country</th><th>Exit node IP</th><th>Input IP</th><th>Status</th><th>Cairn link</th><th></th></tr>\n",
        rows.len(),
        ok,
        rows.len() - ok
    ));
    for r in rows {
        let (class, status) = if r.status == "ok" { ("ok", "ok") } else { ("bad", r.status.as_str()) };
        let country = if r.country.is_empty() { "-" } else { r.country.as_str() };
        let exit = if r.exit_ip.is_empty() { "-" } else { r.exit_ip.as_str() };
        html.push_str(&format!(
            "<tr><td>{}</td><td>{}</td><td>{}</td><td class=\"{}\">{}</td><td><code>{}</code></td><td><button class=\"copy\" data-link=\"{}\">Copy</button></td></tr>\n",
            esc(country),
            esc(exit),
            esc(&r.input_ip),
            class,
            esc(status),
            esc(&r.link),
            esc(&r.link),
        ));
    }
    html.push_str("</table>\n</div>\n");
    html.push_str(PAGE_TAIL);
    std::fs::write(path, html)
}

pub fn run(input: &str, output: &str) -> Result<usize, String> {
    let text = std::fs::read_to_string(input).map_err(|e| format!("не удалось прочитать {input}: {e}"))?;
    let links: Vec<String> = text.lines().filter_map(parse_line).collect();
    if links.is_empty() {
        return Err(format!("в {input} нет строк wdtt://, qwdtt:// или пароль@ip"));
    }
    core::log_info(format!("проверка серверов: {} из {input}", links.len()));

    let mut rows: Vec<Row> = Vec::new();
    for (i, link) in links.iter().enumerate() {
        let input_ip = link.rsplit_once('@').map_or(String::new(), |(_, h)| h.to_string());
        core::log_info(format!("[{}/{}] {}", i + 1, links.len(), input_ip));
        let listen = format!("127.0.0.1:{}", free_port()?);
        match test_one(link, &listen) {
            Ok((country, exit_ip)) => {
                core::log_info(format!("  {} через выход {}", if country.is_empty() { "страна неизвестна" } else { country.as_str() }, exit_ip));
                rows.push(Row { link: link.clone(), input_ip, country, exit_ip, status: "ok".into() });
            }
            Err(e) => {
                core::log_err(format!("  {e}"));
                rows.push(Row { link: link.clone(), input_ip, country: String::new(), exit_ip: String::new(), status: e });
            }
        }
    }

    write_html(output, &rows).map_err(|e| format!("не удалось записать {output}: {e}"))?;
    core::log_info(format!("записано {output}"));
    Ok(rows.len())
}

const LADDER: [usize; 8] = [1, 2, 4, 8, 16, 32, 64, 128];
const SAMPLES: usize = 5;

fn http_latency(listen: &str) -> Result<Duration, String> {
    let io = |e: std::io::Error| format!("socks: {e}");
    let start = Instant::now();
    let mut s = TcpStream::connect(listen).map_err(io)?;
    s.set_read_timeout(Some(Duration::from_secs(25))).map_err(io)?;
    s.write_all(&[5, 1, 0]).map_err(io)?;
    let mut method = [0u8; 2];
    s.read_exact(&mut method).map_err(io)?;
    if method[1] != 0 {
        return Err("SOCKS: отказ без входа".into());
    }
    let host = EXIT_LOOKUP_HOST.as_bytes();
    let mut req = vec![5, 1, 0, 3, host.len() as u8];
    req.extend_from_slice(host);
    req.extend_from_slice(&80u16.to_be_bytes());
    s.write_all(&req).map_err(io)?;
    let mut head = [0u8; 4];
    s.read_exact(&mut head).map_err(io)?;
    if head[1] != 0 {
        return Err(format!("туннель отказал (ответ SOCKS 0x{:02x})", head[1]));
    }
    let skip = match head[3] {
        1 => 4,
        4 => 16,
        3 => {
            let mut l = [0u8; 1];
            s.read_exact(&mut l).map_err(io)?;
            l[0] as usize
        }
        _ => return Err("SOCKS: неверный адрес в ответе".into()),
    };
    let mut bound = vec![0u8; skip + 2];
    s.read_exact(&mut bound).map_err(io)?;
    s.write_all(
        format!("GET /json/?fields=status HTTP/1.0\r\nHost: {EXIT_LOOKUP_HOST}\r\nUser-Agent: cairn-test\r\nConnection: close\r\n\r\n")
            .as_bytes(),
    )
    .map_err(io)?;
    let mut first = [0u8; 1];
    s.read_exact(&mut first).map_err(io)?;
    Ok(start.elapsed())
}

struct Rung {
    wanted: usize,
    up: usize,
    median_ms: Option<f64>,
    min_ms: Option<f64>,
    max_ms: Option<f64>,
    note: String,
}

pub fn latency_ladder(target: &str, default_port: u16) -> Result<(), String> {
    let mut rungs: Vec<Rung> = Vec::new();
    for &n in LADDER.iter() {
        core::set_links(n);
        core::set_info("links", "0");
        core::set_info("state", "starting");
        core::reset_stop();
        core::log_info(format!("каналов {n}: подключение"));
        let listen = format!("127.0.0.1:{}", free_port()?);
        core::links_reset();
        let (t, l) = (target.to_string(), listen.clone());
        let handle = thread::spawn(move || session::run_session(&t, default_port, &l, session::DEFAULT_DEVICE_ID));

        let deadline = Instant::now() + Duration::from_secs(180);
        let ready: Result<(), String> = loop {
            if core::links_result().is_some() {
                break Ok(());
            }
            if handle.is_finished() {
                break Err("туннель остановлен".to_string());
            }
            if Instant::now() > deadline {
                break Err("время вышло".to_string());
            }
            thread::sleep(Duration::from_millis(200));
        };
        let up = core::links_result().unwrap_or(0);

        let mut rung = Rung { wanted: n, up, median_ms: None, min_ms: None, max_ms: None, note: String::new() };
        match ready {
            Err(e) => rung.note = e,
            Ok(()) => {
                let mut samples: Vec<f64> = Vec::new();
                for _ in 0..SAMPLES {
                    match http_latency(&listen) {
                        Ok(d) => samples.push(d.as_secs_f64() * 1000.0),
                        Err(e) => rung.note = e,
                    }
                    thread::sleep(Duration::from_millis(200));
                }
                if !samples.is_empty() {
                    samples.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
                    rung.median_ms = Some(samples[samples.len() / 2]);
                    rung.min_ms = Some(samples[0]);
                    rung.max_ms = Some(samples[samples.len() - 1]);
                }
            }
        }
        core::request_stop();
        let _ = handle.join();

        match rung.median_ms {
            Some(m) => core::log_info(format!("каналов {n}: поднято {up}, медиана {m:.0} мс")),
            None => core::log_err(format!("каналов {n}: {}", if rung.note.is_empty() { "нет замеров" } else { &rung.note })),
        }
        let stop_here = up < n;
        rungs.push(rung);
        if stop_here {
            core::log_warn(format!("поднято только {up} из {n} каналов, лесенка остановлена"));
            break;
        }
    }

    println!();
    println!("{:>6} {:>6} {:>10} {:>10} {:>10}", "каналы", "поднято", "медиана", "мин", "макс");
    for r in &rungs {
        let f = |v: Option<f64>| v.map_or("-".to_string(), |x| format!("{x:.0} ms"));
        println!("{:>6} {:>6} {:>10} {:>10} {:>10}", r.wanted, r.up, f(r.median_ms), f(r.min_ms), f(r.max_ms));
        if !r.note.is_empty() && r.median_ms.is_none() {
            println!("       {}", r.note);
        }
    }
    let best = rungs
        .iter()
        .filter_map(|r| r.median_ms.map(|m| (r, m)))
        .min_by(|a, b| a.1.partial_cmp(&b.1).unwrap_or(std::cmp::Ordering::Equal));
    println!();
    match best {
        Some((r, m)) => {
            let word = if r.wanted == 1 { "link" } else { "links" };
            println!("Быстрее всего: {} {} (медиана {:.0} мс). Используйте --links {}", r.wanted, word, m, r.wanted);
        }
        None => println!("Ни одно число каналов не дало замера задержки."),
    }
    Ok(())
}
}

// ===================== command line =====================

use std::io::{self, IsTerminal};
use std::net::SocketAddr;
use std::thread;
use std::time::Duration;

use session::{DEFAULT_DEVICE_ID, DEFAULT_LISTEN, DEFAULT_SERVER_PORT};

const VERSION: &str = "0.1.0";
const CORE_VERSION: &str = "0.4.0";

fn usage() {
    eprintln!(
        "Cairn v{VERSION} (ядро v{CORE_VERSION}, GuYyus @r_FFR_r)\n\
         \n\
         ИСПОЛЬЗОВАНИЕ:\n\
         \x20   cairn <password>@<server[:port]> [FLAGS]\n\
         \n\
         ФЛАГИ:\n\
         \x20   -p, --port <PORT>        Порт RAW-сервера, если в цели его нет (по умолчанию {DEFAULT_SERVER_PORT})\n\
         \x20   -l, --listen <ADDR:PORT> Адрес SOCKS5 (по умолчанию {DEFAULT_LISTEN}, без входа)\n\
         \x20   -d, --device-id <ID>     Идентификатор устройства (по умолчанию {DEFAULT_DEVICE_ID})\n\
         \x20       --mode <MODE>        auto (raw → WireGuard, по умолчанию), raw (бета), wireguard, socks5\n\
         \x20       --links <N>          Параллельных TURN-каналов, 1-128 (по умолчанию 8)\n\
         \x20       --import <FILE>      Показать все профили из FILE\n\
         \x20       --clipboard          Показать все профили из буфера обмена (Termux:API)\n\
         \x20       --test0 <TARGET>     Проверить 1-128 каналов на одном сервере, измерить задержку, назвать лучший вариант\n\
         \x20       --test [FILE]        Проверить все серверы из FILE (по умолчанию in.txt), записать out.html\n\
         \x20       --auth <USER:PASS>   Требовать логин и пароль на :9334 (SOCKS4/4A, SOCKS5, HTTP CONNECT)\n\
         \x20       --ci                 Без индикатора. Каждая строка лога — JSON-объект в stdout\n\
         \x20       --debug              Писать каждый пакет (серые строки, только размеры)\n\
         \x20       --teams-test         Получить учётные данные VK Teams TURN и выйти\n\
         \x20       --turn-test          Получить учётные данные, выделить TURN, освободить, выйти\n\
         \x20       --socks              SOCKS5 без туннеля (только для проверки)\n\
         \x20   -v, --version            Показать версию\n\
         \x20   -h, --help               Показать эту справку"
    );
}

fn fail(msg: &str) -> ! {
    let mut msg = msg.to_string();
    let prefix = "критическая ошибка сервера при рукопожатии: ";
    while msg.contains(&format!("{prefix}{prefix}")) {
        msg = msg.replace(&format!("{prefix}{prefix}"), prefix);
    }
    core::spinner_stop();
    const REJECT: &str = "Пароль отклонён сервером: ";
    if let Some(pos) = msg.find(REJECT) {
        let reason = msg[pos + REJECT.len()..].trim().to_string();
        let detail = if reason.contains("устройство") {
            "Device mismatch (Устройство не совпадает)".to_string()
        } else if reason.contains("неверный") {
            "WrongPassword (Неверный пароль)".to_string()
        } else if reason.contains("срок") {
            "PasswordExpired (Срок пароля истёк)".to_string()
        } else {
            format!("PasswordDeclined ({reason})")
        };
        core::log_err("ServerRejectException");
        core::log_err(detail);
        std::process::exit(1);
    }
    for line in msg.lines() {
        core::log_err(line);
    }
    std::process::exit(1);
}

fn start_spinner() {
    core::spinner_start();
    thread::spawn(|| {
        while core::spinner_active() {
            core::spinner_tick();
            thread::sleep(Duration::from_millis(120));
        }
    });
}

fn main() {
    core::open_log("cairn.log");
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() {
        usage();
        std::process::exit(2);
    }

    let mut target: Option<String> = None;
    let mut port: Option<u16> = None;
    let mut listen = DEFAULT_LISTEN.to_string();
    let mut device_id = DEFAULT_DEVICE_ID.to_string();
    let mut mode = "tunnel";
    let mut debug = false;
    let mut ci = false;
    let mut test_input = String::from("in.txt");
    let mut tunnel_mode = String::from("auto");
    let mut import_file = String::new();
    let mut import_clipboard = false;

    let mut i = 0;
    while i < args.len() {
        let raw = args[i].as_str();
        let (flag, inline) = match raw.split_once('=') {
            Some((f, v)) if f.starts_with('-') => (f, Some(v.to_string())),
            _ => (raw, None),
        };
        let mut value = |name: &str| -> String {
            if let Some(v) = inline.clone() {
                return v;
            }
            i += 1;
            args.get(i).cloned().unwrap_or_else(|| fail(&format!("{name}: нужно значение")))
        };
        match flag {
            "-h" | "--help" => {
                usage();
                return;
            }
            "-v" | "--version" => {
                println!("Cairn v{VERSION} (ядро v{CORE_VERSION}, GuYyus @r_FFR_r)");
                return;
            }
            "--debug" => debug = true,
            "--auth" => {
                let a = value("--auth");
                match a.split_once(':') {
                    Some((u, p)) if !u.is_empty() => core::set_proxy_auth(u, p),
                    _ => fail("--auth нужен в формате user:pass"),
                }
            }
            "--ci" => ci = true,
            "--test" => {
                mode = "test";
                if let Some(next) = args.get(i + 1) {
                    if !next.starts_with('-') {
                        test_input = next.clone();
                        i += 1;
                    }
                }
            }
            "--mode" => tunnel_mode = value("--mode"),
            "--test0" => mode = "test0",
            "--links" => {
                let v = value("--links");
                let n: usize = v.parse().unwrap_or_else(|_| fail(&format!("неверное --links {v:?}")));
                core::set_links(n);
            }
            "--import" => {
                mode = "import";
                import_file = value("--import");
            }
            "--clipboard" => {
                mode = "import";
                import_clipboard = true;
            }
            "--teams-test" => mode = "teams-test",
            "--turn-test" => mode = "turn-test",
            "--socks" => mode = "socks",
            "-p" | "--port" => {
                let v = value("--port");
                port = Some(v.parse().unwrap_or_else(|_| fail(&format!("неверный порт {v:?}"))));
            }
            "-l" | "--listen" => listen = value("--listen"),
            "-d" | "--device-id" => device_id = value("--device-id"),
            "-w" | "--workers" | "-t" | "--transport" | "--turn" | "--turn-port" | "--dns"
            | "--dns-fallback" | "--teams-cache" | "--tun-fd-sock" | "--no-dtls" | "--ping"
            | "--diag" | "-j" | "--json" => {
                fail(&format!("{flag} пока не реализован в этой версии"));
            }
            _ if flag.starts_with('-') => fail(&format!("неизвестный флаг: {flag}")),
            _ => {
                if target.is_some() {
                    fail(&format!("лишний аргумент: {raw}"));
                }
                target = Some(raw.to_string());
            }
        }
        i += 1;
    }

    core::set_color(io::stderr().is_terminal());
    core::set_debug(debug);
    core::set_ci(ci);
    if ci {
        core::set_color(false);
    }
    eprintln!("Cairn v{VERSION} (ядро v{CORE_VERSION}) by GuYyus (@r_FFR_r)");
    if debug {
        core::log_info("режим отладки включён");
    }

    match mode {
        "teams-test" => match core::mint_with_retry() {
            Ok(c) => {
                let left = c.expires_at_unix - core::now_unix();
                core::log_info(format!("серверы: {}", c.server_addrs.join(", ")));
                core::log_info(format!("учётные данные истекут через {} мин", left / 60));
            }
            Err(e) => fail(&e),
        },
        "turn-test" => {
            let creds = core::mint_with_retry().unwrap_or_else(|e| fail(&e));
            let server: SocketAddr = creds
                .server_addrs
                .first()
                .and_then(|a| a.parse().ok())
                .unwrap_or_else(|| fail("нет пригодного адреса TURN"));
            let mut client = core::TurnClient::new(server, &creds.username, &creds.password)
                .unwrap_or_else(|e| fail(&e.to_string()));
            let relay = client.allocate().unwrap_or_else(|e| fail(&e));
            core::log_info(format!("выделен ретранслятор {relay} на {server}"));
            match client.refresh(0) {
                Ok(()) => core::log_info("выделение освобождено"),
                Err(e) => core::log_warn(format!("освободить не удалось: {e}")),
            }
        }
        "import" => {
            let text = if import_clipboard {
                tester::clipboard_text().unwrap_or_else(|e| fail(&e))
            } else {
                std::fs::read_to_string(&import_file)
                    .unwrap_or_else(|e| fail(&format!("не удалось прочитать {import_file}: {e}")))
            };
            let found = tester::profiles_from_text(&text);
            if found.is_empty() {
                fail("профили wdtt://, qwdtt:// или пароль@ip не найдены");
            }
            core::log_info(format!("найдено профилей: {}", found.len()));
            for (n, p) in found.iter().enumerate() {
                println!("{}  {}", n + 1, p);
            }
        }
        "test0" => {
            let spec = target.clone().unwrap_or_else(|| {
                usage();
                std::process::exit(2);
            });
            tester::latency_ladder(&spec, port.unwrap_or(DEFAULT_SERVER_PORT)).unwrap_or_else(|e| fail(&e));
        }
        "test" => match tester::run(&test_input, "out.html") {
            Ok(_) => {}
            Err(e) => fail(&e),
        },
        "socks" => {
            core::log_info(format!("{listen} | SOCKS5,4+A, HTTP"));
            if let Err(e) = core::serve(&listen) {
                fail(&e.to_string());
            }
        }
        _ => {
            let spec = target.unwrap_or_else(|| {
                usage();
                std::process::exit(2);
            });
            match tunnel_mode.as_str() {
                "auto" => {
                    core::set_wg(false);
                    core::set_wg_auto_fallback(true);
                }
                "raw" => {
                    core::set_wg(false);
                    core::set_wg_auto_fallback(false);
                }
                "wireguard" => {
                    core::set_wg(true);
                    core::set_wg_auto_fallback(false);
                }
                "socks5" => {
                    core::set_wg(false);
                    core::set_wg_auto_fallback(false);
                    core::log_info(format!(
                        "Режим socks5: в вашем клиенте добавьте SOCKS5-сервер {listen} и укажите прямое подключение, а не туннель самого клиента. Туннелем служит Cairn."
                    ));
                }
                other => fail(&format!("неизвестный режим {other:?}: используйте auto, raw, wireguard или socks5")),
            }
            if io::stderr().is_terminal() && !ci {
                start_spinner();
            }
            let result = session::run_session(&spec, port.unwrap_or(DEFAULT_SERVER_PORT), &listen, &device_id);
            core::spinner_stop();
            if let Err(e) = result {
                fail(&e);
            }
        }
    }
}

#[cfg(all(target_os = "android", target_arch = "arm"))]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dl_iterate_phdr(
    _callback: *const std::ffi::c_void,
    _data: *mut std::ffi::c_void,
) -> i32 {
    -1
}
