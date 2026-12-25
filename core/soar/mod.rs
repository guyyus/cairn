//! Soar: a DNS tunnel for networks that censor everything but DNS.
//!
//! A wire-compatible Rust implementation of [Soar](https://github.com/getlantern/soar). The wire
//! format is specified in that repository's `SPEC.md`; `testdata/vectors.json` is its test vectors,
//! which this crate's tests check against.

mod base32 {
//! Unpadded lower-case base32 (RFC 4648 alphabet), as carried in query names (SPEC §3.1).

const ALPHABET: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";

const REV: [u8; 256] = {
    let mut t = [0xFF; 256];
    let mut i = 0;
    while i < 32 {
        let c = ALPHABET[i];
        t[c as usize] = i as u8;
        if c.is_ascii_lowercase() {
            t[c.to_ascii_uppercase() as usize] = i as u8;
        }
        i += 1;
    }
    t
};

pub fn encoded_len(n: usize) -> usize {
    (n * 8).div_ceil(5)
}

pub fn encode(dst: &mut Vec<u8>, src: &[u8]) {
    let (mut acc, mut bits) = (0u64, 0u32);
    for &c in src {
        acc = acc << 8 | u64::from(c);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            dst.push(ALPHABET[(acc >> bits) as usize & 0x1F]);
        }
    }
    if bits > 0 {
        dst.push(ALPHABET[(acc << (5 - bits)) as usize & 0x1F]);
    }
}

/// Decodes either letter case (resolvers may randomize it), dropping leftover bits. None if a
/// character is outside the alphabet.
pub fn decode(src: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(src.len() * 5 / 8);
    let (mut acc, mut bits) = (0u64, 0u32);
    for &c in src {
        let v = REV[c as usize];
        if v == 0xFF {
            return None;
        }
        acc = acc << 5 | u64::from(v);
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    Some(out)
}

}
pub mod client {
//! The tunnel client: carries TCP streams through recursive resolvers to a Soar server.
//! [`ClientCore`] is the protocol; [`Client`] runs it on the crate's own runtime ([`crate::soar::rt`]),
//! with each stream a [`Conn`] that has async `read`, `write` and `shutdown`.

mod core {
//! The client as a state machine: resolver paths, query scheduling, loss and size control,
//! discovery. No I/O and no clock: [`ClientCore::tick`] after every input, send what
//! [`ClientCore::take_transmits`] returns, and act on [`ClientEvent`]s. See [`super`] for the
//! runtime.

use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use ed25519_dalek::VerifyingKey;
use rand_core::{OsRng, RngCore};
use x25519_dalek::{PublicKey, StaticSecret};

use super::discovery::{Discovery, parse_resolver};
use crate::soar::crypto::{self, MIN_PLAIN, PUB_LEN, SIG_LEN, TAG_LEN};
use crate::soar::dns::{self, Zone};
use crate::soar::frames;
use crate::soar::session::{Event, MAX_STREAMS_CAP, Read, Session, StreamConfig};
use crate::soar::stream::StreamError;

/// When to use TCP/53 paths.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TcpMode {
    /// Add one for a resolver whose UDP path never answers.
    Auto,
    /// Add one for every resolver up front.
    On,
    /// Use TCP alone.
    Only,
    /// Never (except for resolvers `stream_only` reports).
    Off,
}

/// Reports whether a resolver speaks only a stream transport.
pub type StreamOnly = Arc<dyn Fn(&str) -> bool + Send + Sync>;

/// Configures a tunnel client.
#[derive(Clone)]
pub struct ClientConfig {
    pub zone: String,
    pub server_key: VerifyingKey,
    /// Recursive resolvers (ip:port, or ip for port 53) to tunnel through, all at once. May be
    /// empty when discovery is enabled.
    pub resolvers: Vec<String>,
    pub discovery: Discovery,
    /// The name length every path starts at; some networks drop longer names (Iran ~101).
    pub safe_qname: usize,
    /// The name length paths probe up to.
    pub max_qname: usize,
    /// How long the server may hold an idle poll.
    pub hold: Duration,
    /// Queries outstanding across all paths. At most 1,024, which keeps pending queries well
    /// inside the DNS ID space.
    pub max_inflight: usize,
    /// Queries outstanding on one path.
    pub max_path_window: usize,
    /// The DNS answer size (bytes) paths may probe up to. Every path starts at 512, which every
    /// network delivers, and grows only while larger answers keep arriving.
    pub max_answer: usize,
    pub stream_window: u64,
    pub send_buffer: usize,
    /// Streams open at once. At most 256, so stream control frames fit the session's queue.
    pub max_streams: usize,
    pub tcp: TcpMode,
    /// Reports resolvers that only speak a stream transport: they get a TCP path from the start
    /// and never a UDP one, whatever `tcp` says.
    pub stream_only: Option<StreamOnly>,
    /// Retires a session with no streams and no authenticated answer for this long: the next
    /// connect handshakes again rather than reuse a session the server may have ended (an idle
    /// client sends nothing, and the reference server forgets a session after 2 minutes of
    /// silence). Keep it below the server's idle timeout.
    pub session_idle: Duration,
}

impl ClientConfig {
    pub fn new(zone: &str, server_key: VerifyingKey, resolvers: &[&str]) -> ClientConfig {
        ClientConfig {
            zone: zone.to_owned(),
            server_key,
            resolvers: resolvers.iter().map(|s| s.to_string()).collect(),
            discovery: Discovery::default(),
            safe_qname: 101,
            max_qname: dns::MAX_NAME,
            hold: Duration::from_millis(500),
            max_inflight: 128,
            max_path_window: 32,
            max_answer: 1232,
            stream_window: 256 << 10,
            send_buffer: 64 << 10,
            max_streams: 64,
            tcp: TcpMode::Auto,
            stream_only: None,
            session_idle: Duration::from_secs(90),
        }
    }

    /// The answer-size class for max_answer (512 + 48*class bytes).
    fn max_limit_class(&self) -> usize {
        (self.max_answer.saturating_sub(512) / 48).min(LIMIT_CLASSES - 1)
    }
}

/// The most queries a client may have in flight, whatever it's configured with. With expired
/// queries kept for LATE_GRACE as well, pending queries stay far below the 65,536 DNS IDs.
const MAX_INFLIGHT_CAP: usize = 1024;
/// A hard ceiling on pending queries (live and expired), so a free DNS ID always exists and
/// picking one at random always terminates.
const MAX_PENDING: usize = 60_000;
/// Answer limit = 512 + 48*class.
const LIMIT_CLASSES: usize = 16;
const OUTCOME_WINDOW: usize = 20;
const LATE_GRACE: Duration = Duration::from_secs(3);
/// Caps rto. Recursive resolvers retry upstream on their own timers, so a path can take seconds
/// per query and still deliver; the cap must sit above that, or every query on such a path
/// expires before its answer and the path never gets going. A path learns its RTT from answers
/// up to LATE_GRACE past the first 1 s timeout, so up to about 4 s; the cap leaves room for its
/// variance, and stays well under DEAD_SESSION_AFTER, so a lost query and its retry fit.
const MAX_RTO: Duration = Duration::from_secs(6);
const HELLO_RETRY: Duration = Duration::from_secs(1);
const MAX_HELLO_PATHS: usize = 16;
/// A session that gets no authenticated answer for this long while queries are outstanding is
/// presumed lost. The server's signed unknown-session answer is the fast path; this is the
/// backstop, since its signing is rate-limited.
const DEAD_SESSION_AFTER: Duration = Duration::from_secs(15);
/// Retires a session that has never carried a stream. The server ends such a session 15 s after
/// its hello (SPEC 7.4), much sooner than an idle one. It is left behind when a connect is
/// abandoned mid-handshake, as when another transport wins a race, and the handshake completes
/// anyway.
const UNUSED_SESSION_IDLE: Duration = Duration::from_secs(10);
/// Spares a session that has only just come up from UNUSED_SESSION_IDLE: a connect waiting on
/// its handshake is about to open a stream on it.
const FRESH_SESSION_GRACE: Duration = Duration::from_secs(1);
/// Outcomes per side before an answer-size trial can pass.
const TRIAL_SAMPLES: usize = 16;
/// Successes at the proven size before a trial.
const EARN_TRIAL: usize = 8;

/// A DNS message to send to a resolver, over UDP or its TCP link.
#[derive(Debug)]
pub struct Transmit {
    pub to: SocketAddr,
    pub tcp: bool,
    pub msg: Vec<u8>,
}

/// Names a stream across sessions: a new session starts a new generation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct StreamRef {
    pub session: u64,
    pub id: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClientEvent {
    /// A session is up: streams can open.
    Established(u64),
    /// A session ended; its streams are gone.
    SessionClosed(u64),
    Readable(StreamRef),
    Writable(StreamRef),
    /// The server reached the stream's destination.
    Opened(StreamRef),
    Aborted(StreamRef),
    /// Open a TCP/53 link to this resolver (and report it with `tcp_link`).
    TcpStart(SocketAddr),
    TcpStop(SocketAddr),
    /// The verified resolvers changed: store them in the cache.
    CacheStore(Vec<String>),
}

/// A small sliding window of query fates.
#[derive(Debug, Clone, Copy, Default)]
struct Outcomes {
    lost: [bool; 32],
    i: usize,
    n: usize,
}

impl Outcomes {
    fn lost_count(&self) -> usize {
        self.lost[..self.n].iter().filter(|&&l| l).count()
    }

    fn record(&mut self, lost: bool) {
        self.lost[self.i] = lost;
        self.i = (self.i + 1) % self.lost.len();
        self.n = (self.n + 1).min(self.lost.len());
    }
}

/// Whether a loses significantly more than b: by over a quarter of queries and by more than 3
/// standard errors of the difference, so loss that hits both alike never counts.
fn worse(a: &Outcomes, b: &Outcomes) -> bool {
    let (ka, kb) = (a.lost_count() as f64, b.lost_count() as f64);
    let (na, nb) = (a.n as f64, b.n as f64);
    let gap = ka / na - kb / nb;
    let pool = (ka + kb) / (na + nb);
    let se = (pool * (1.0 - pool) * (1.0 / na + 1.0 / nb)).sqrt();
    gap > 0.25f64.max(3.0 * se)
}

/// Heavy size-specific loss, caught early at fixed checkpoints so chance gets few tries.
fn blatant(a: &Outcomes, b: &Outcomes) -> bool {
    matches!(a.n, 8 | 16 | 24) && b.n >= 4 && a.lost_count() * 8 >= a.n * 7 && b.lost_count() == 0
}

fn after(t: Option<Instant>, now: Instant) -> bool {
    t.is_some_and(|t| t > now)
}

/// How long since t, treating "never" as forever ago.
fn since(now: Instant, t: Option<Instant>) -> Duration {
    t.map_or(Duration::MAX, |t| now.saturating_duration_since(t))
}

#[derive(Debug)]
struct Path {
    id: u64,
    addr: SocketAddr,
    tcp: bool,
    tcp_up: bool,
    /// A TCP path was added for this UDP path.
    sibling: bool,
    /// Added by discovery; pruned if it never answers.
    candidate: bool,
    /// When discovery found this candidate failed without an RTT estimate. It's pruned a
    /// LATE_GRACE later, unless a late answer meanwhile shows it's only slow.
    doomed: Option<Instant>,
    created: Instant,
    /// The record type carrying answers: TXT, or AAAA where TXT is refused.
    qtype: u16,
    srtt: Duration,
    rttvar: Duration,
    has_rtt: bool,
    cwnd: f64,
    ssthresh: f64,
    inflight: usize,
    outcomes: [bool; OUTCOME_WINDOW],
    out_idx: usize,
    out_n: usize,
    last_cut: Option<Instant>,
    consec: u32,
    suspended: Option<Instant>,
    dead: bool,

    name_len: usize,
    probe_fails: u32,
    probing: bool,
    successes: u64,

    // Answer size, by class. size_ok is the largest class shown to arrive and size_ceil the
    // smallest shown not to (or one past max_class). While a trial runs, queries alternate
    // between `test` and size_ok so the two are judged side by side.
    size_ok: usize,
    size_ceil: usize,
    max_class: usize,
    test: usize,
    size_blocked: Option<Instant>,
    size_since: usize,
    size_fails: u32,
    test_win: Outcomes,
    base_win: Outcomes,
    alt: u64,
    last_hello: Option<Instant>,

    /// Has answered at least once.
    verified: bool,
    last_success: Option<Instant>,
    next_seq: u64,
    /// Highest per-path sequence number answered, plus one.
    max_answered: u64,
    /// Highest sequence number of a poll answered, plus one. The server releases held polls in
    /// the order they arrived, so a poll overtaken by later polls is lost, while one overtaken by
    /// data queries, which the server answers at once, may just be held.
    max_poll_answered: u64,
}

impl Path {
    fn usable(&self, now: Instant) -> bool {
        !self.dead && !after(self.suspended, now) && (!self.tcp || self.tcp_up)
    }

    /// How long a query may take before it's presumed lost, excluding any hold.
    fn rto(&self) -> Duration {
        if !self.has_rtt {
            return Duration::from_secs(1);
        }
        (self.srtt + (4 * self.rttvar).max(Duration::from_millis(50)))
            .clamp(Duration::from_millis(200), MAX_RTO)
    }

    fn loss_rate(&self) -> f64 {
        if self.out_n == 0 {
            return 0.0;
        }
        self.outcomes[..self.out_n].iter().filter(|&&l| l).count() as f64 / self.out_n as f64
    }

    fn record(&mut self, lost: bool) {
        self.outcomes[self.out_idx] = lost;
        self.out_idx = (self.out_idx + 1) % OUTCOME_WINDOW;
        self.out_n = (self.out_n + 1).min(OUTCOME_WINDOW);
    }

    fn on_success(&mut self, now: Instant, rtt: Duration, max_win: usize) {
        self.record(false);
        self.consec = 0;
        self.verified = true;
        self.doomed = None;
        self.last_success = Some(now);
        self.successes += 1;
        self.sample_rtt(rtt);
        if self.cwnd < self.ssthresh {
            self.cwnd += 1.0;
        } else {
            self.cwnd += 1.0 / self.cwnd;
        }
        self.cwnd = self.cwnd.min(max_win as f64);
    }

    fn sample_rtt(&mut self, rtt: Duration) {
        if rtt.is_zero() {
            return;
        }
        if !self.has_rtt {
            (self.srtt, self.rttvar, self.has_rtt) = (rtt, rtt / 2, true);
        } else {
            let d = self.srtt.abs_diff(rtt);
            self.rttvar = (3 * self.rttvar + d) / 4;
            self.srtt = (7 * self.srtt + rtt) / 8;
        }
    }

    /// Takes the round trip of a query sent at `sent` and answered after it expired as a sample
    /// only when the path's rto looks too short: the path has no estimate yet, or its last two
    /// queries or more expired, and nothing on it was answered in time since this one was sent.
    /// A single late answer on a path that's otherwise on time is left alone.
    ///
    /// The first estimate an unverified path gets this way clears its losses, which were timeouts
    /// too short for it, not signs that it's dead: they would rank it behind dead resolvers, and
    /// get a candidate dropped before a query could use what it learned. That happens once: a
    /// candidate that keeps failing with the learned timeout is dropped as before.
    fn on_late(&mut self, sent: Instant, rtt: Duration) {
        if (!self.has_rtt || self.consec >= 2) && self.last_success.is_none_or(|t| t < sent) {
            let first = !self.has_rtt;
            self.sample_rtt(rtt);
            if first && self.has_rtt && !self.verified {
                (self.out_n, self.out_idx, self.consec) = (0, 0, 0);
            }
        }
    }

    /// Whether a candidate failed without ever answering in time. One with no RTT estimate yet
    /// gets a LATE_GRACE first: its queries may only have expired too soon for it, and a late
    /// answer in that time teaches it its round trip (on_late). A dead one is pruned that much
    /// later, however many probes it sends meanwhile.
    fn failed(&mut self, now: Instant) -> bool {
        if self.out_n < 3 {
            self.doomed = None; // its losses were reset: judge it afresh
            return false;
        }
        // Once the grace has run out, a probe still in flight doesn't extend it.
        if !self.has_rtt
            && self
                .doomed
                .is_some_and(|d| now.saturating_duration_since(d) >= LATE_GRACE)
        {
            return true;
        }
        if self.inflight > 0 {
            return false;
        }
        if self.has_rtt {
            return true;
        }
        self.doomed.get_or_insert(now);
        false
    }

    /// Backs off on runs of losses. Random loss is scattered among successes; a resolver's rate
    /// limit drops every query past its budget, so overload shows up as consecutive losses.
    fn on_loss(&mut self, now: Instant) {
        self.record(true);
        self.consec += 1;
        if self.consec >= 3 && since(now, self.last_cut) > self.rto() {
            self.cwnd = (self.cwnd * 0.7).max(1.0);
            self.ssthresh = self.cwnd.max(2.0);
            self.last_cut = Some(now);
        }
        if self.consec >= 5 && since(now, self.last_success) > Duration::from_secs(2) {
            let backoff =
                Duration::from_secs(1 << (self.consec - 5).min(4)).min(Duration::from_secs(15));
            self.suspended = Some(now + backoff);
            self.cwnd = 1.0;
        }
    }

    // Answer-size control works like path-MTU discovery, but every verdict is a side-by-side
    // comparison, because the losses that matter are size-specific: some networks silently drop
    // large DNS answers. Rate limits, random loss and outages hit small and large alike and must
    // not move the size.

    fn next_class(&mut self) -> usize {
        self.alt += 1;
        if self.test > 0 {
            return if self.alt.is_multiple_of(2) {
                self.test
            } else {
                self.size_ok
            };
        }
        if self.size_ok > 0 && self.alt.is_multiple_of(4) {
            return 0; // a 512-byte canary guarding the proven size
        }
        self.size_ok
    }

    fn size_outcome(&mut self, class: usize, lost: bool, now: Instant) {
        if self.test > 0 {
            if class == self.test {
                self.test_win.record(lost);
            } else if class == self.size_ok {
                self.base_win.record(lost);
            } else {
                return;
            }
            let full = self.test_win.n >= 2 * TRIAL_SAMPLES && self.base_win.n >= 2 * TRIAL_SAMPLES;
            if blatant(&self.test_win, &self.base_win)
                || full && worse(&self.test_win, &self.base_win)
            {
                self.size_failed(self.test, self.size_ok, now);
            } else if full {
                // Not measurably worse: keep the larger size.
                (self.size_ok, self.test, self.size_since, self.size_fails) = (self.test, 0, 0, 0);
                (self.test_win, self.base_win) = (Outcomes::default(), Outcomes::default());
            }
            return;
        }
        if self.size_ok > 0 && (class == self.size_ok || class == 0) {
            if class == 0 {
                self.base_win.record(lost);
            } else {
                self.test_win.record(lost);
            }
            let full = self.test_win.n >= self.test_win.lost.len() && self.base_win.n >= 8;
            if blatant(&self.test_win, &self.base_win)
                || full && worse(&self.test_win, &self.base_win)
            {
                self.size_failed(self.size_ok, 0, now);
                return;
            }
            if full {
                (self.test_win, self.base_win) = (Outcomes::default(), Outcomes::default());
            }
        }
        if class == self.size_ok && !lost {
            self.size_since += 1;
        }
        if self.test == 0
            && self.size_since >= EARN_TRIAL
            && !after(self.size_blocked, now)
            && self.size_ok + 1 < self.size_ceil
        {
            // Nothing has failed yet: try the largest; else binary search below the failure.
            self.test = if self.size_ceil > self.max_class {
                self.max_class
            } else {
                (self.size_ok + self.size_ceil) / 2
            };
            if self.test <= self.size_ok {
                self.test = 0;
                return;
            }
            (self.test_win, self.base_win) = (Outcomes::default(), Outcomes::default());
        }
    }

    /// Answers of class don't arrive: it becomes the ceiling and the path falls back to `back`.
    /// Trials back off exponentially, since whatever polices large answers may penalise repeat
    /// offenders.
    fn size_failed(&mut self, class: usize, back: usize, now: Instant) {
        self.size_ceil = self.size_ceil.min(class.max(1));
        self.size_ok = back.min(self.size_ceil - 1);
        (self.test, self.size_since) = (0, 0);
        (self.test_win, self.base_win) = (Outcomes::default(), Outcomes::default());
        let backoff = (Duration::from_secs(10) * (1 << (2 * self.size_fails.min(4))))
            .min(Duration::from_secs(1800));
        self.size_blocked = Some(now + backoff);
        self.size_fails += 1;
    }

    /// An answer of this class came back truncated: it's too big here.
    fn size_truncated(&mut self, class: usize, now: Instant) {
        if class > 0 {
            self.size_failed(class, self.size_ok.min(class - 1), now);
        }
    }
}

#[derive(Debug)]
struct PendingQuery {
    path: u64,
    /// The session generation it belongs to (0: none).
    session: u64,
    question: Vec<u8>,
    sent: Instant,
    deadline: Instant,
    pn: u64,
    hello: bool,
    probe: bool,
    expired: bool,
    /// Per-path send order.
    seq: u64,
    /// Carries no data: a hello or a probe of an unverified path.
    scout: bool,
    /// Carries no stream or control frames, so the server may hold it (SPEC §7.2): later queries
    /// being answered first says nothing about whether it was lost.
    poll: bool,
    /// An error answer arrived; it may be forged, so we keep waiting for the real one.
    err_rcode: Option<u8>,
    err_tc: bool,
    /// The answer-size class it asked for.
    class: usize,
}

struct ClientSession {
    generation: u64,
    eph: StaticSecret,
    s: Option<Session>,
    sid: u16,
    backlog: usize,
    last_auth: Option<Instant>,
    /// A stream has been opened on it.
    used: bool,
    /// When its first hello went out.
    first_hello: Option<Instant>,
    /// When the first query since the last authenticated answer went out.
    unanswered: Option<Instant>,
}

impl ClientSession {
    fn live(&self) -> Option<&Session> {
        self.s.as_ref().filter(|s| !s.is_closed())
    }
}

/// A snapshot of one resolver path, for diagnostics.
#[derive(Debug, Clone)]
pub struct PathStat {
    pub resolver: SocketAddr,
    pub tcp: bool,
    pub verified: bool,
    pub suspended: bool,
    pub candidate: bool,
    pub rtt: Duration,
    pub loss: f64,
    pub inflight: usize,
    pub window: f64,
    pub name_len: usize,
    /// The answer size accepted for this path; 0 until verified.
    pub answer_limit: usize,
    pub record_type: &'static str,
    pub successes: u64,
}

pub struct ClientCore {
    cfg: ClientConfig,
    zone: Zone,
    paths: Vec<Path>,
    next_path_id: u64,
    pending: HashMap<u16, PendingQuery>,
    sess: Option<ClientSession>,
    next_generation: u64,
    cands: Vec<String>,
    cand_idx: usize,
    last_cand: Option<Instant>,
    cached_verified: usize,
    /// The runtime has no IPv6 UDP socket: IPv6 resolvers can only be reached over TCP.
    no_udp6: bool,
    out: Vec<Transmit>,
    events: VecDeque<ClientEvent>,
}

impl ClientCore {
    pub fn new(cfg: ClientConfig, now: Instant) -> Result<ClientCore, String> {
        let zone = Zone::parse(&cfg.zone).map_err(|e| e.to_string())?;
        let mut cfg = cfg;
        // Zero means "the default", as in the Go client: a zero window or in-flight limit would
        // otherwise schedule nothing and hang.
        let d = ClientConfig::new("", cfg.server_key, &[]);
        let or = |v: usize, d: usize| if v == 0 { d } else { v };
        cfg.safe_qname = or(cfg.safe_qname, d.safe_qname);
        cfg.max_qname = or(cfg.max_qname, d.max_qname);
        cfg.max_inflight = or(cfg.max_inflight, d.max_inflight).min(MAX_INFLIGHT_CAP);
        cfg.max_path_window = or(cfg.max_path_window, d.max_path_window);
        cfg.max_answer = or(cfg.max_answer, d.max_answer);
        cfg.send_buffer = or(cfg.send_buffer, d.send_buffer);
        cfg.max_streams = or(cfg.max_streams, d.max_streams).min(MAX_STREAMS_CAP);
        if cfg.stream_window == 0 {
            cfg.stream_window = d.stream_window;
        }
        if cfg.hold.is_zero() {
            cfg.hold = d.hold;
        }
        if cfg.session_idle.is_zero() {
            cfg.session_idle = d.session_idle;
        }
        cfg.max_qname = cfg.max_qname.min(dns::MAX_NAME);
        cfg.safe_qname = cfg.safe_qname.min(cfg.max_qname);
        if zone.max_payload(cfg.safe_qname) < 2 + PUB_LEN {
            return Err("soar: safe_qname too short to carry a handshake under this zone".into());
        }
        if cfg.resolvers.is_empty() && !cfg.discovery.enabled {
            return Err("soar: no resolvers and discovery is off".into());
        }
        let mut c = ClientCore {
            zone,
            paths: Vec::new(),
            next_path_id: 1,
            pending: HashMap::new(),
            sess: None,
            next_generation: 1,
            cands: Vec::new(),
            cand_idx: 0,
            last_cand: None,
            cached_verified: 0,
            no_udp6: false,
            out: Vec::new(),
            events: VecDeque::new(),
            cfg,
        };
        for r in c.cfg.resolvers.clone() {
            let _ = c.add_path(&r, now);
        }
        if c.paths.is_empty() && !c.cfg.discovery.enabled {
            return Err("soar: no usable resolvers".into());
        }
        Ok(c)
    }

    /// The runtime has no IPv6 UDP socket. IPv6 resolvers' UDP paths, whose sends would all fail
    /// silently, are replaced by TCP paths (TCP needs no UDP socket), or dropped if TCP is off.
    pub fn disable_udp6(&mut self, now: Instant) {
        self.no_udp6 = true;
        let v6: Vec<SocketAddr> = (self.paths.iter())
            .filter(|p| !p.tcp && p.addr.is_ipv6())
            .map(|p| p.addr)
            .collect();
        self.paths.retain(|p| p.tcp || !p.addr.is_ipv6());
        for addr in v6 {
            let has_tcp = self.paths.iter().any(|p| p.tcp && p.addr == addr);
            if !has_tcp && self.cfg.tcp != TcpMode::Off {
                self.new_path(addr, true, now);
            }
        }
    }

    /// Whether discovery has candidates it hasn't tried yet.
    pub fn has_candidates(&self) -> bool {
        self.cand_idx < self.cands.len()
    }

    /// How many resolver paths the client has.
    pub fn path_count(&self) -> usize {
        self.paths.len()
    }

    /// Adds discovery candidates, tried in order. Building them reads the cache and the system's
    /// resolver list, which is I/O, so the runtime does that (see Discovery::candidates) and
    /// hands the result in.
    pub fn add_candidates(&mut self, cands: Vec<String>) {
        self.cands.extend(cands);
    }

    pub fn take_transmits(&mut self) -> Vec<Transmit> {
        std::mem::take(&mut self.out)
    }

    pub fn poll_event(&mut self) -> Option<ClientEvent> {
        self.events.pop_front()
    }

    fn add_path(&mut self, spec: &str, now: Instant) -> Result<(), String> {
        let addr = parse_resolver(spec).ok_or_else(|| format!("soar: bad resolver {spec:?}"))?;
        if self.paths.iter().any(|p| p.addr == addr) {
            return Ok(());
        }
        let stream_only = self.cfg.stream_only.as_ref().is_some_and(|f| f(spec));
        if self.cfg.tcp == TcpMode::Only || stream_only {
            self.new_path(addr, true, now);
            return Ok(());
        }
        if self.no_udp6 && addr.is_ipv6() {
            // No socket to send it UDP: TCP alone, unless TCP is off.
            if self.cfg.tcp != TcpMode::Off {
                self.new_path(addr, true, now);
            }
            return Ok(());
        }
        self.new_path(addr, false, now);
        if self.cfg.tcp == TcpMode::On {
            self.paths.last_mut().expect("just added").sibling = true;
            self.new_path(addr, true, now);
        }
        Ok(())
    }

    fn new_path(&mut self, addr: SocketAddr, tcp: bool, now: Instant) -> &mut Path {
        let max_class = self.cfg.max_limit_class();
        let id = self.next_path_id;
        self.next_path_id += 1;
        if tcp {
            self.events.push_back(ClientEvent::TcpStart(addr));
        }
        self.paths.push(Path {
            id,
            addr,
            tcp,
            tcp_up: false,
            sibling: false,
            candidate: false,
            doomed: None,
            created: now,
            qtype: dns::TYPE_TXT,
            srtt: Duration::ZERO,
            rttvar: Duration::ZERO,
            has_rtt: false,
            cwnd: 4.0,
            ssthresh: self.cfg.max_path_window as f64,
            inflight: 0,
            outcomes: [false; OUTCOME_WINDOW],
            out_idx: 0,
            out_n: 0,
            last_cut: None,
            consec: 0,
            suspended: None,
            dead: false,
            name_len: self.cfg.safe_qname,
            probe_fails: 0,
            probing: false,
            successes: 0,
            size_ok: 0,
            size_ceil: max_class + 1,
            max_class,
            test: 0,
            size_blocked: None,
            size_since: 0,
            size_fails: 0,
            test_win: Outcomes::default(),
            base_win: Outcomes::default(),
            alt: 0,
            last_hello: None,
            verified: false,
            last_success: None,
            next_seq: 0,
            max_answered: 0,
            max_poll_answered: 0,
        });
        self.paths.last_mut().expect("just added")
    }

    fn path_mut(&mut self, id: u64) -> Option<&mut Path> {
        self.paths.iter_mut().find(|p| p.id == id)
    }

    /// A TCP/53 link to addr came up or went down. When it goes down, the answers to anything in
    /// flight on it are gone: those queries fail now, so their data goes out on other paths.
    pub fn tcp_link(&mut self, addr: SocketAddr, up: bool, now: Instant) {
        let ids: Vec<u64> = self
            .paths
            .iter()
            .filter(|p| p.tcp && p.addr == addr)
            .map(|p| p.id)
            .collect();
        for p in self.paths.iter_mut().filter(|p| ids.contains(&p.id)) {
            p.tcp_up = up;
        }
        if !up {
            for q in self.pending.values_mut() {
                if ids.contains(&q.path) && !q.expired && q.deadline > now {
                    q.deadline = now;
                }
            }
        }
    }

    /// Ends the live session if it has had no streams and no authenticated answer for
    /// `session_idle` (or 10 s, if it never carried a stream), so the next connect handshakes
    /// afresh rather than open a stream on a session the server may have forgotten. Call it once per connect attempt, before waiting
    /// on a handshake, never in the loop that waits: a fresh session must get its stream.
    pub fn retire_idle(&mut self, now: Instant) {
        let Some(ClientSession {
            s: Some(s),
            last_auth: Some(auth),
            used,
            first_hello,
            ..
        }) = &mut self.sess
        else {
            return;
        };
        let (since, limit) = if *used {
            (*auth, self.cfg.session_idle)
        } else {
            // The server times an unused session from its hello, and a retried hello gets the
            // same session back, so a slow handshake has already used up part of the limit.
            let since = match first_hello {
                Some(h) if now.saturating_duration_since(*auth) >= FRESH_SESSION_GRACE => *h,
                _ => *auth,
            };
            (since, self.cfg.session_idle.min(UNUSED_SESSION_IDLE))
        };
        if !s.is_closed()
            && now.saturating_duration_since(since) >= limit
            && !(s.stream_count() > 0 || s.ctrl_pending() || s.data_in_flight())
        {
            s.close("soar: session idle");
            self.pump();
        }
    }

    /// Starts a handshake if there's no live session. Established arrives as an event.
    pub fn connect(&mut self) {
        let live = self
            .sess
            .as_ref()
            .is_some_and(|cs| cs.s.as_ref().is_none_or(|s| !s.is_closed()));
        if live {
            return;
        }
        let generation = self.next_generation;
        self.next_generation += 1;
        self.sess = Some(ClientSession {
            generation,
            eph: StaticSecret::random_from_rng(OsRng),
            s: None,
            sid: 0,
            backlog: 0,
            last_auth: None,
            used: false,
            first_hello: None,
            unanswered: None,
        });
        for p in &mut self.paths {
            p.last_hello = None;
        }
    }

    /// The live session's generation, if one is established.
    pub fn established(&self) -> Option<u64> {
        self.sess
            .as_ref()
            .filter(|cs| cs.live().is_some())
            .map(|cs| cs.generation)
    }

    /// Closes the session, aborting its streams.
    pub fn close(&mut self) {
        match &mut self.sess {
            Some(ClientSession { s: Some(s), .. }) => s.close("soar: closed"),
            // A handshake in progress: forget it and its hellos, so it stops retrying and the
            // next connect starts afresh.
            Some(cs) => {
                let generation = cs.generation;
                self.sess = None;
                let hellos: Vec<u16> = (self.pending.iter())
                    .filter(|(_, q)| q.session == generation && !q.expired)
                    .map(|(&t, _)| t)
                    .collect();
                for txn in hellos {
                    let q = self.pending.remove(&txn).expect("listed");
                    if let Some(p) = self.path_mut(q.path) {
                        p.inflight = p.inflight.saturating_sub(1);
                    }
                }
                self.events
                    .push_back(ClientEvent::SessionClosed(generation));
            }
            None => {}
        }
        self.pump();
    }

    /// Moves the session's events to the client's queue.
    fn pump(&mut self) {
        let Some(cs) = &mut self.sess else { return };
        let Some(s) = &mut cs.s else { return };
        let generation = cs.generation;
        while let Some(e) = s.poll_event() {
            let r = |id| StreamRef {
                session: generation,
                id,
            };
            self.events.push_back(match e {
                Event::Readable(id) => ClientEvent::Readable(r(id)),
                Event::Writable(id) => ClientEvent::Writable(r(id)),
                Event::Opened(id) => ClientEvent::Opened(r(id)),
                Event::Aborted(id) => ClientEvent::Aborted(r(id)),
                Event::Closed => ClientEvent::SessionClosed(generation),
                Event::Accepted(_) => continue,
            });
        }
    }

    /// When tick next needs to run.
    pub fn poll_timeout(&self, now: Instant) -> Instant {
        let mut next = now + Duration::from_secs(1);
        for q in self.pending.values() {
            next = next.min(if q.expired {
                q.deadline + LATE_GRACE
            } else {
                q.deadline
            });
        }
        for p in &self.paths {
            if let Some(s) = p.suspended
                && s > now
            {
                next = next.min(s);
            }
            // A candidate waiting out its late grace is pruned when it ends.
            if let Some(d) = p.doomed
                && !p.verified
                && !p.has_rtt
                && p.out_n >= 3
            {
                next = next.min(d + LATE_GRACE);
            }
        }
        // Discovery adds one candidate per tick: wake when the pace allows the next one, or on a
        // network where nothing answers the pace would decay to the query timeout.
        if self.discovery_wants_candidate(now) {
            let d = &self.cfg.discovery;
            next = next.min(self.last_cand.map_or(now, |t| t + d.pace));
        }
        next.max(now + Duration::from_millis(1))
    }

    /// Runs everything time- or state-driven: expiring queries, liveness, discovery, and filling
    /// paths with queries.
    pub fn tick(&mut self, now: Instant) {
        self.expire(now);
        self.check_liveness(now);
        self.discover(now);
        self.add_tcp_siblings(now);
        self.fill(now);
        self.pump();
    }

    fn expire(&mut self, now: Instant) {
        let txns: Vec<u16> = self.pending.keys().copied().collect();
        for txn in txns {
            let q = &self.pending[&txn];
            if q.expired {
                if now > q.deadline + LATE_GRACE {
                    self.pending.remove(&txn);
                }
                continue;
            }
            // Packet threshold: three later queries on this path were answered. A poll counts only
            // later polls: the server holds polls while it answers data queries at once, so being
            // overtaken by those is no sign of loss.
            let early = self.paths.iter().find(|p| p.id == q.path).is_some_and(|p| {
                let answered = if q.poll {
                    p.max_poll_answered
                } else {
                    p.max_answered
                };
                p.has_rtt
                    && answered >= q.seq + 4
                    && now.saturating_duration_since(q.sent) > p.srtt + 2 * p.rttvar
            });
            if now < q.deadline && !early {
                continue;
            }
            let q = self.pending.get_mut(&txn).expect("listed");
            q.expired = true;
            // A held error answer may be forged, so it only counts once no real answer came in the
            // whole deadline; expired early, the real one may yet arrive.
            let trusted = now >= q.deadline;
            let (path, class, err_tc, refused) = (
                q.path,
                q.class,
                q.err_tc,
                q.err_rcode == Some(dns::RCODE_REFUSED) && trusted,
            );
            if err_tc
                && trusted
                && let Some(p) = self.path_mut(path)
            {
                p.size_truncated(class, now); // answers this size get truncated here
            }
            self.fail(txn, now, refused);
        }
    }

    fn check_liveness(&mut self, now: Instant) {
        let Some(cs) = &mut self.sess else { return };
        let (Some(s), Some(t)) = (&mut cs.s, cs.unanswered) else {
            return;
        };
        if !s.is_closed() && now.saturating_duration_since(t) >= DEAD_SESSION_AFTER {
            s.close("soar: no authenticated answers; session presumed lost");
        }
    }

    fn any_usable(&self, now: Instant) -> bool {
        self.paths.iter().any(|p| p.verified && p.usable(now))
    }

    /// A query got no usable answer.
    fn fail(&mut self, txn: u16, now: Instant, refused: bool) {
        let q = &self.pending[&txn];
        let (path, probe, class, hello, generation, pn) =
            (q.path, q.probe, q.class, q.hello, q.session, q.pn);
        let safe = self.cfg.safe_qname;
        if let Some(p) = self.path_mut(path) {
            p.inflight = p.inflight.saturating_sub(1);
            if probe {
                p.probing = false;
                p.probe_fails += 1;
            }
            // A promoted name length that then fails repeatedly goes back to safe for good.
            if p.name_len > safe && p.consec >= 2 {
                (p.name_len, p.probe_fails) = (safe, 2);
            }
            if refused && p.qtype == dns::TYPE_TXT {
                // Some resolvers refuse TXT (seen in Iran): carry answers in AAAA instead.
                p.qtype = dns::TYPE_AAAA;
                (p.out_n, p.consec, p.suspended) = (0, 0, None);
            } else {
                if refused {
                    p.consec += 2;
                }
                p.on_loss(now);
                p.size_outcome(class, true, now);
            }
        }
        // Never suspend every path: with nothing in flight nothing can recover, and the session
        // would be presumed lost. The last usable one keeps probing at a window of 1.
        if self
            .paths
            .iter()
            .any(|p| p.id == path && after(p.suspended, now))
            && !self.any_usable(now)
        {
            self.path_mut(path).expect("found").suspended = None;
        }
        if hello {
            return;
        }
        if let Some(cs) = &mut self.sess
            && cs.generation == generation
            && let Some(s) = &mut cs.s
        {
            s.declare_lost(pn);
            s.lost_q.push(pn);
        }
    }

    /// How many queries the session wants outstanding with nothing else to send.
    fn want_queries(s: &Session, backlog: usize) -> usize {
        if s.stream_count() == 0 {
            return usize::from(!s.to_ack.is_empty() || s.data_in_flight());
        }
        2 + backlog
    }

    fn live_queries(&self) -> usize {
        self.pending.values().filter(|q| !q.expired).count()
    }

    fn fill(&mut self, now: Instant) {
        if self.pending.len() >= MAX_PENDING {
            return; // no DNS ID to spare until expired queries age out
        }
        let Some(cs) = &self.sess else { return };
        let Some(s) = &cs.s else {
            return self.send_hellos(now);
        };
        if s.is_closed() {
            return;
        }
        // Keep one probe on each unverified path, so new and recovering resolvers get vetted,
        // but only while there's real traffic: else an idle session would never go quiet.
        let busy = s.stream_count() > 0 || s.ctrl_pending() || s.data_in_flight();
        if busy {
            let ids: Vec<u64> = self.paths.iter().map(|p| p.id).collect();
            for id in ids {
                if self.live_queries() >= self.cfg.max_inflight || self.pending.len() >= MAX_PENDING
                {
                    break;
                }
                let p = self.paths.iter().find(|p| p.id == id).expect("listed");
                if !p.verified && p.inflight == 0 && p.usable(now) {
                    self.send_data(id, now, false);
                }
            }
        }
        loop {
            let (mut inflight, mut polls) = (0, 0);
            for q in self.pending.values().filter(|q| !q.expired) {
                inflight += 1;
                polls += usize::from(!q.scout);
            }
            if inflight >= self.cfg.max_inflight || self.pending.len() >= MAX_PENDING {
                return;
            }
            let cs = self.sess.as_ref().expect("checked");
            let s = cs.s.as_ref().expect("checked");
            if !s.has_data() && polls >= Self::want_queries(s, cs.backlog) {
                return;
            }
            let Some(id) = self.pick_path(now, None) else {
                return;
            };
            self.send_data(id, now, true);
        }
    }

    /// The path with a free slot and the earliest expected answer.
    fn pick_path(&self, now: Instant, exclude: Option<u64>) -> Option<u64> {
        let mut best: Option<(f64, u64)> = None;
        for p in &self.paths {
            if Some(p.id) == exclude
                || !p.usable(now)
                || p.inflight as f64 >= p.cwnd
                || (!p.verified && p.inflight > 0)
            {
                continue;
            }
            let rtt = if p.has_rtt { p.srtt } else { p.rto() };
            let score = rtt.as_secs_f64() * (1.0 + p.inflight as f64 / p.cwnd)
                / (1.0 - p.loss_rate().min(0.9));
            if best.is_none_or(|(b, _)| score < b) {
                best = Some((score, p.id));
            }
        }
        best.map(|(_, id)| id)
    }

    fn send_hellos(&mut self, now: Instant) {
        let cs = self.sess.as_ref().expect("checked");
        let mut payload = vec![0, 0];
        payload.extend_from_slice(PublicKey::from(&cs.eph).as_bytes());
        let generation = cs.generation;
        let mut sent = 0;
        // Least recently tried first (never-tried paths before all), so with more resolvers
        // than MAX_HELLO_PATHS the retries rotate through all of them.
        let mut order: Vec<(Option<Instant>, u64)> =
            self.paths.iter().map(|p| (p.last_hello, p.id)).collect();
        order.sort();
        for (_, id) in order {
            if sent >= MAX_HELLO_PATHS
                || self.live_queries() >= self.cfg.max_inflight
                || self.pending.len() >= MAX_PENDING
            {
                break;
            }
            let p = self.path_mut(id).expect("listed");
            if !p.usable(now) || p.inflight > 0 || since(now, p.last_hello) < HELLO_RETRY {
                continue;
            }
            p.last_hello = Some(now);
            let cs = self.sess.as_mut().expect("checked");
            cs.first_hello.get_or_insert(now);
            let q = self.query(id, generation, now);
            self.send(
                id,
                PendingQuery {
                    hello: true,
                    scout: true,
                    ..q
                },
                &payload,
                now,
                HELLO_RETRY,
            );
            sent += 1;
        }
    }

    fn query(&self, path: u64, session: u64, now: Instant) -> PendingQuery {
        PendingQuery {
            path,
            session,
            question: Vec::new(),
            sent: now,
            deadline: now,
            pn: 0,
            hello: false,
            probe: false,
            expired: false,
            seq: 0,
            scout: false,
            poll: false,
            err_rcode: None,
            err_tc: false,
            class: 0,
        }
    }

    fn send_data(&mut self, id: u64, now: Instant, allow_dup: bool) {
        // Checked here so every data send (fill, probes of unverified paths, the tail copy)
        // respects the ceiling.
        if self.pending.len() >= MAX_PENDING {
            return;
        }
        let (max_qname, hold) = (self.cfg.max_qname, self.cfg.hold);
        let p = self.paths.iter_mut().find(|p| p.id == id).expect("listed");
        let mut name_len = p.name_len;
        let mut probe = false;
        if !p.probing && p.successes >= 3 && p.name_len < max_qname && p.probe_fails < 2 {
            (name_len, probe, p.probing) = (max_qname, true, true);
        }
        let verified = p.verified;
        let class = p.next_class();
        let timeout_base = p.rto();
        let mut budget = self
            .zone
            .max_payload(name_len)
            .saturating_sub(4 + TAG_LEN + 1);
        if !verified {
            budget = MIN_PLAIN; // a probe: don't strand data on a path that may be dead
        }
        let hold_class = (hold.as_millis() / 100).min(15) as u8;
        let hdr = hold_class << 4 | class as u8;

        let cs = self.sess.as_mut().expect("established");
        let s = cs.s.as_mut().expect("established");
        let mut plain = vec![hdr];
        let (pn, data, tracked) = s.build(&mut plain, budget, now, 0);
        if probe {
            // Pad to the length under test (inside the seal), or a short probe would "prove" it.
            plain.resize(1 + budget, frames::PADDING);
        }
        let dup = allow_dup && tracked && s.carries_streams(pn) && verified && !s.has_data();
        let payload = s.seal.seal_up(cs.sid, pn, &plain);
        let mut timeout = timeout_base;
        if !data {
            // The hold the query asks for, which the header caps at 1.5 s, not the configured
            // one: waiting out a longer hold would only delay a lost poll's retry.
            timeout += Duration::from_millis(100 * u64::from(hold_class));
        }
        cs.unanswered.get_or_insert(now);
        let generation = cs.generation;
        let q = self.query(id, generation, now);
        self.send(
            id,
            PendingQuery {
                pn,
                probe,
                scout: !verified,
                poll: !data,
                class,
                ..q
            },
            &payload,
            now,
            timeout,
        );
        // The tail of an upload (often a whole request) goes out twice, on another path if there
        // is one, so the copies don't share a failure.
        if dup {
            let p2 = self
                .pick_path(now, Some(id))
                .filter(|&p2| self.paths.iter().any(|p| p.id == p2 && p.verified))
                .or_else(|| self.pick_path(now, None));
            if let Some(p2) = p2
                && self.paths.iter().any(|p| p.id == p2 && p.verified)
                && self.live_queries() < self.cfg.max_inflight
            {
                let s = self
                    .sess
                    .as_mut()
                    .and_then(|cs| cs.s.as_mut())
                    .expect("established");
                if s.requeue(pn) {
                    self.send_data(p2, now, false);
                }
            }
        }
    }

    fn send(
        &mut self,
        id: u64,
        mut q: PendingQuery,
        payload: &[u8],
        now: Instant,
        timeout: Duration,
    ) {
        let mut txn = (OsRng.next_u32() & 0xFFFF) as u16;
        while self.pending.contains_key(&txn) {
            txn = (OsRng.next_u32() & 0xFFFF) as u16;
        }
        let Some(p) = self.paths.iter_mut().find(|p| p.id == id) else {
            return;
        };
        let mut msg = Vec::with_capacity(300);
        dns::put_query(&mut msg, txn, payload, &self.zone, p.qtype, dns::EDNS_SIZE);
        let Ok(end) = dns::skip_name(&msg, dns::HDR_LEN) else {
            return;
        };
        q.question = msg[dns::HDR_LEN..end + 4].to_vec();
        q.sent = now;
        q.deadline = now + timeout;
        q.seq = p.next_seq;
        p.next_seq += 1;
        p.inflight += 1;
        self.out.push(Transmit {
            to: p.addr,
            tcp: p.tcp,
            msg,
        });
        self.pending.insert(txn, q);
    }

    /// Handles a DNS answer from a resolver, over UDP or TCP.
    pub fn handle_answer(&mut self, msg: &[u8], now: Instant) {
        self.on_answer(msg, now);
        self.pump();
    }

    fn on_answer(&mut self, msg: &[u8], now: Instant) {
        let Ok(a) = dns::parse_answer(msg) else {
            return;
        };
        // Off-path injectors can't match the question; on-path ones fail authentication below.
        let Some(q) = self.pending.get(&a.txn) else {
            return;
        };
        if !a.question.eq_ignore_ascii_case(&q.question) {
            return;
        }
        let (late, generation, hello, up_pn, path, seq, sent, probe, class, poll) = (
            q.expired, q.session, q.hello, q.pn, q.path, q.seq, q.sent, q.probe, q.class, q.poll,
        );
        if a.tc || a.rcode != dns::RCODE_OK || !a.carried {
            if a.rcode == dns::RCODE_NXDOMAIN {
                // Only an answer the server signed over this question ends the session; an
                // unsigned NXDOMAIN may be injected, so it's ignored like a forged NOERROR.
                let signed = a.payload.len() == SIG_LEN
                    && crypto::verify_unknown_session(
                        &self.cfg.server_key,
                        &q.question,
                        &a.payload,
                    );
                let mut ended = false;
                if let Some(cs) = &mut self.sess
                    && signed
                    && !hello
                    && cs.generation == generation
                    && let Some(s) = &mut cs.s
                {
                    s.close("soar: server lost the session");
                    ended = true;
                }
                if ended && !late {
                    self.fail(a.txn, now, false);
                    self.pending.remove(&a.txn);
                }
                return;
            }
            let q = self.pending.get_mut(&a.txn).expect("found");
            if late || q.err_rcode.is_some() {
                return;
            }
            // An unauthenticated answer may be injected (China's GFW forges them on UDP/53), so it
            // never cuts the wait for the real one short. It's only recorded: if no authenticated
            // answer comes by the deadline, it says why the query failed.
            q.err_rcode = Some(if a.tc { dns::RCODE_SERVFAIL } else { a.rcode });
            q.err_tc = a.tc;
            return;
        }
        if hello {
            return self.on_hello(a.txn, &a.payload, now);
        }
        let Some(cs) = &mut self.sess else { return };
        let Some(s) = &mut cs.s else { return };
        if cs.generation != generation {
            return;
        }
        let (largest, have) = (s.largest_recv, s.have_recv);
        let Ok((pn, plain)) = s
            .open
            .open_down(&a.payload, up_pn, |t| crypto::decode_pn(largest, have, t))
        else {
            return; // forged or corrupt: keep waiting for the real answer
        };
        if plain.len() < 2 {
            return;
        }
        self.pending.remove(&a.txn);
        cs.last_auth = Some(now);
        // The liveness clock runs from the first query since the last authenticated answer.
        // With other queries still out, it restarts now rather than stopping: if every path
        // then goes dead, nothing new is sent to restart it, and the session must still be
        // presumed lost in time.
        let others = self
            .pending
            .values()
            .any(|q| !q.expired && !q.hello && q.session == generation);
        cs.unanswered = others.then_some(now);
        let held = Duration::from_millis(10 * u64::from(plain[0]));
        cs.backlog = usize::from(plain[1]);
        s.receive(pn, &plain[2..], now);
        s.acked(up_pn);
        let (max_qname, max_win) = (self.cfg.max_qname, self.cfg.max_path_window);
        let Some(p) = self.path_mut(path) else { return };
        p.max_answered = p.max_answered.max(seq + 1);
        if poll {
            p.max_poll_answered = p.max_poll_answered.max(seq + 1);
        }
        let rtt = now.saturating_duration_since(sent).saturating_sub(held);
        if late {
            // The query already counted as lost. Its round trip is a sample only if no answer on
            // this path came in time since it was sent: then rto is too short for the path, which
            // would otherwise never learn how slow it is, and every query on it would keep
            // expiring before its answer. A path answering on time is left alone, since a late
            // answer there may be a resolver's own retry, whose round trip can't be measured.
            p.on_late(sent, rtt);
            return;
        }
        p.inflight = p.inflight.saturating_sub(1);
        if probe {
            p.probing = false;
            p.name_len = max_qname;
        }
        p.on_success(now, rtt, max_win);
        p.size_outcome(class, false, now);
    }

    fn on_hello(&mut self, txn: u16, reply: &[u8], now: Instant) {
        let q = &self.pending[&txn];
        let (path, generation, expired, sent) = (q.path, q.session, q.expired, q.sent);
        let Some(cs) = &self.sess else { return };
        if cs.generation != generation {
            return;
        }
        let Ok(hs) = crypto::client_finish(&self.cfg.server_key, &cs.eph, reply) else {
            return; // forged
        };
        self.pending.remove(&txn);
        let max_win = self.cfg.max_path_window;
        if let Some(p) = self.path_mut(path) {
            let rtt = now.saturating_duration_since(sent);
            if !expired {
                p.inflight = p.inflight.saturating_sub(1);
                p.on_success(now, rtt, max_win);
            } else {
                // As with a late data answer: without the sample, a resolver slower than the
                // first 1 s timeout probes with that timeout again, and discovery drops it before
                // it can learn.
                p.on_late(sent, rtt);
            }
        }
        let cfg = StreamConfig {
            stream_window: self.cfg.stream_window,
            send_buffer: self.cfg.send_buffer,
            max_streams: self.cfg.max_streams,
        };
        let cs = self.sess.as_mut().expect("checked");
        if cs.s.is_some() {
            return;
        }
        cs.s = Some(Session::new(true, cfg, hs.up, hs.down));
        cs.sid = hs.sid;
        cs.last_auth = Some(now);
        self.events.push_back(ClientEvent::Established(generation));
    }

    /// Gives a TCP path to each resolver whose UDP path has failed repeatedly without ever
    /// answering.
    fn add_tcp_siblings(&mut self, now: Instant) {
        if self.cfg.tcp != TcpMode::Auto {
            return;
        }
        let want: Vec<(SocketAddr, bool)> = self
            .paths
            .iter_mut()
            .filter(|p| !p.tcp && !p.sibling && !p.verified && p.out_n >= 2)
            .map(|p| {
                p.sibling = true;
                (p.addr, p.candidate)
            })
            .collect();
        for (addr, candidate) in want {
            self.new_path(addr, true, now).candidate = candidate;
        }
    }

    /// Whether discovery has candidates left and room to probe another: too few healthy paths,
    /// and fewer unverified candidates in flight than its concurrency allows.
    fn discovery_wants_candidate(&self, now: Instant) -> bool {
        let d = &self.cfg.discovery;
        if !d.enabled || self.cand_idx >= self.cands.len() {
            return false;
        }
        let healthy = self.paths.iter().filter(|p| Self::healthy(p, now)).count();
        let probing = self
            .paths
            .iter()
            .filter(|p| !p.verified && p.candidate)
            .count();
        healthy < d.want && probing < d.concurrency
    }

    /// A verified path that works now. A path on a run of losses isn't healthy even when it's
    /// usable: the client never suspends its last usable path, so that one stays usable while
    /// failing.
    fn healthy(p: &Path, now: Instant) -> bool {
        p.verified && p.usable(now) && p.consec < 5
    }

    /// Adds candidate paths at the configured pace while too few paths are verified, and prunes
    /// candidates that failed without ever answering.
    fn discover(&mut self, now: Instant) {
        if !self.cfg.discovery.enabled {
            return;
        }
        // Only paths that work now count toward `want`: a path verified once and since blocked
        // must not keep discovery stopped while untried candidates remain.
        let (mut verified, mut healthy, mut probing) = (0, 0, 0);
        let mut stopped = Vec::new();
        self.paths.retain_mut(|p| {
            if p.verified {
                verified += 1;
                healthy += usize::from(Self::healthy(p, now));
                return true;
            }
            if p.candidate
                && (p.failed(now)
                    || p.tcp && now.saturating_duration_since(p.created) > Duration::from_secs(10))
            {
                if p.tcp {
                    stopped.push(p.addr);
                }
                return false; // never answered: drop it
            }
            if p.candidate {
                probing += 1;
            }
            true
        });
        self.events
            .extend(stopped.into_iter().map(ClientEvent::TcpStop));
        if verified != self.cached_verified && self.cfg.discovery.cache.is_some() {
            self.cached_verified = verified;
            // Cache every verified resolver, whatever transport verified it: a TCP-only resolver
            // is the usual case where UDP/53 is intercepted, and it gets its TCP path again on load.
            let mut good: Vec<String> = Vec::new();
            for p in self.paths.iter().filter(|p| p.verified) {
                let a = p.addr.to_string();
                if !good.contains(&a) {
                    good.push(a);
                }
            }
            self.events.push_back(ClientEvent::CacheStore(good));
        }
        let d = &self.cfg.discovery;
        if healthy >= d.want || probing >= d.concurrency || since(now, self.last_cand) < d.pace {
            return;
        }
        while self.cand_idx < self.cands.len() {
            let r = self.cands[self.cand_idx].clone();
            self.cand_idx += 1;
            let before = self.paths.len();
            if self.add_path(&r, now).is_ok() && self.paths.len() > before {
                for p in &mut self.paths[before..] {
                    p.candidate = true;
                }
                self.last_cand = Some(now);
                return;
            }
        }
    }

    pub fn path_stats(&self, now: Instant) -> Vec<PathStat> {
        self.paths
            .iter()
            .map(|p| PathStat {
                resolver: p.addr,
                tcp: p.tcp,
                verified: p.verified,
                suspended: after(p.suspended, now),
                candidate: p.candidate,
                rtt: if p.has_rtt { p.srtt } else { Duration::ZERO },
                loss: p.loss_rate(),
                inflight: p.inflight,
                window: p.cwnd,
                name_len: p.name_len,
                answer_limit: if p.verified { 512 + 48 * p.size_ok } else { 0 },
                record_type: if p.qtype == dns::TYPE_AAAA {
                    "AAAA"
                } else {
                    "TXT"
                },
                successes: p.successes,
            })
            .collect()
    }

    // The stream API. Streams belong to a session generation; one from an earlier session is gone.

    fn session_for(&mut self, r: StreamRef) -> Option<&mut Session> {
        self.sess
            .as_mut()
            .filter(|cs| cs.generation == r.session)
            .and_then(|cs| cs.s.as_mut())
    }

    /// Opens a stream to addr (host:port) on the established session.
    pub fn open_stream(&mut self, addr: &str) -> Result<StreamRef, StreamError> {
        let cs = self.sess.as_mut().ok_or(StreamError::SessionClosed)?;
        let s = cs.s.as_mut().ok_or(StreamError::SessionClosed)?;
        let id = s.open_stream(addr)?;
        cs.used = true;
        Ok(StreamRef {
            session: cs.generation,
            id,
        })
    }

    pub fn read(&mut self, r: StreamRef, buf: &mut [u8]) -> Read {
        let res = self
            .session_for(r)
            .map_or(Read::Err(StreamError::SessionClosed), |s| s.read(r.id, buf));
        self.pump();
        res
    }

    pub fn write(&mut self, r: StreamRef, data: &[u8]) -> Result<usize, StreamError> {
        let res = self
            .session_for(r)
            .map_or(Err(StreamError::SessionClosed), |s| s.write(r.id, data));
        self.pump();
        res
    }

    pub fn finish(&mut self, r: StreamRef) {
        if let Some(s) = self.session_for(r) {
            s.finish(r.id);
        }
        self.pump();
    }

    /// Closes both directions and releases the stream.
    pub fn close_stream(&mut self, r: StreamRef) {
        if let Some(s) = self.session_for(r) {
            s.close_stream(r.id);
            s.release_stream(r.id);
        }
        self.pump();
    }

    pub fn stream_opened(&mut self, r: StreamRef) -> bool {
        self.session_for(r)
            .is_some_and(|s| s.stream_is_opened(r.id))
    }

    pub fn stream_aborted(&mut self, r: StreamRef) -> bool {
        self.session_for(r).is_none_or(|s| s.stream_aborted(r.id))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn discovery_resumes_when_verified_paths_fail() {
        let now = Instant::now();
        let key = ed25519_dalek::SigningKey::from_bytes(&[1; 32]).verifying_key();
        let mut cfg = ClientConfig::new("t.example.com", key, &["192.0.2.1:53"]);
        cfg.discovery.enabled = true;
        cfg.discovery.no_bundled = true;
        cfg.discovery.want = 1;
        cfg.discovery.candidates = vec!["192.0.2.2:53".into()];
        let cands = cfg.discovery.candidates();
        let mut c = ClientCore::new(cfg, now).unwrap();
        c.add_candidates(cands);
        let id = c.paths[0].id;
        c.paths[0].verified = true;
        c.discover(now);
        assert_eq!(c.paths.len(), 1, "one healthy path is enough");
        // The verified resolver stops answering: its queries fail one after another. As the
        // only path it is never suspended, so it stays usable, but it isn't healthy.
        for i in 0..6 {
            let at = now + Duration::from_millis(100 * i);
            let q = c.query(id, 0, at);
            c.send(id, q, &[0; 20], at, Duration::from_secs(1));
            let txn = *c.pending.keys().next().expect("sent");
            c.fail(txn, at, false);
            c.pending.remove(&txn);
        }
        assert!(
            c.paths[0].usable(now + Duration::from_secs(1)),
            "the last path is kept usable"
        );
        c.discover(now + Duration::from_secs(1));
        assert_eq!(
            c.paths.len(),
            2,
            "discovery resumes with the next candidate"
        );
    }

    #[test]
    fn zero_limits_mean_the_defaults() {
        let now = Instant::now();
        let key = ed25519_dalek::SigningKey::from_bytes(&[1; 32]).verifying_key();
        let mut cfg = ClientConfig::new("t.example.com", key, &["192.0.2.1:53"]);
        (cfg.max_inflight, cfg.max_path_window, cfg.max_streams) = (0, 0, 0);
        cfg.session_idle = Duration::ZERO;
        let mut c = ClientCore::new(cfg, now).unwrap();
        c.connect();
        c.tick(now);
        assert_eq!(c.take_transmits().len(), 1, "the hello goes out");
        assert_eq!(c.cfg.max_path_window, 32);
        assert_eq!(c.cfg.session_idle, Duration::from_secs(90));
    }

    #[test]
    fn hello_retries_rotate_through_every_resolver() {
        let t0 = Instant::now();
        let key = ed25519_dalek::SigningKey::from_bytes(&[1; 32]).verifying_key();
        let resolvers: Vec<String> = (1..=20).map(|i| format!("192.0.2.{i}:53")).collect();
        let refs: Vec<&str> = resolvers.iter().map(String::as_str).collect();
        let mut c = ClientCore::new(ClientConfig::new("t.example.com", key, &refs), t0).unwrap();
        c.connect();
        c.tick(t0);
        assert_eq!(c.take_transmits().len(), MAX_HELLO_PATHS);
        // Nothing answers; the hellos expire and retry. The four never tried go first.
        let t1 = t0 + HELLO_RETRY + Duration::from_millis(1);
        c.tick(t1);
        let tried: Vec<SocketAddr> = c.take_transmits().iter().map(|t| t.to).collect();
        for i in 17..=20 {
            assert!(
                tried.contains(&format!("192.0.2.{i}:53").parse().unwrap()),
                "resolver {i} never tried"
            );
        }
    }

    #[test]
    fn close_cancels_a_handshake_in_progress() {
        let t0 = Instant::now();
        let key = ed25519_dalek::SigningKey::from_bytes(&[1; 32]).verifying_key();
        let mut c = ClientCore::new(
            ClientConfig::new("t.example.com", key, &["192.0.2.1:53"]),
            t0,
        )
        .unwrap();
        c.connect();
        c.tick(t0);
        assert_eq!(c.take_transmits().len(), 1);
        c.close();
        assert!(c.pending.is_empty() && c.paths[0].inflight == 0);
        c.tick(t0 + Duration::from_secs(5));
        assert!(
            c.take_transmits().is_empty(),
            "the cancelled handshake kept retrying"
        );
    }

    #[test]
    fn ipv6_resolvers_without_a_udp6_socket_use_tcp() {
        let now = Instant::now();
        let key = ed25519_dalek::SigningKey::from_bytes(&[1; 32]).verifying_key();
        let resolvers = ["[2001:db8::1]:53", "192.0.2.1:53"];
        let mut c =
            ClientCore::new(ClientConfig::new("t.example.com", key, &resolvers), now).unwrap();
        c.disable_udp6(now);
        let v6: Vec<bool> = c
            .paths
            .iter()
            .filter(|p| p.addr.is_ipv6())
            .map(|p| p.tcp)
            .collect();
        assert_eq!(v6, [true], "the IPv6 resolver is reached over TCP only");
        let mut cfg = ClientConfig::new("t.example.com", key, &resolvers);
        cfg.tcp = TcpMode::Off;
        let mut c = ClientCore::new(cfg, now).unwrap();
        c.disable_udp6(now);
        assert!(
            c.paths.iter().all(|p| p.addr.is_ipv4()),
            "with TCP off it's dropped"
        );
    }

    /// A client with an established session and a short request to send, whose tail would go
    /// out twice.
    fn client_with_short_request(now: Instant, max_inflight: usize) -> ClientCore {
        let key = ed25519_dalek::SigningKey::from_bytes(&[1; 32]).verifying_key();
        let mut cfg = ClientConfig::new("t.example.com", key, &["192.0.2.1:53", "192.0.2.2:53"]);
        cfg.max_inflight = max_inflight;
        let mut c = ClientCore::new(cfg, now).unwrap();
        for p in &mut c.paths {
            p.verified = true;
        }
        let pc = || crate::soar::crypto::PacketCipher {
            key: [1; 32],
            iv: [2; 12],
            hp: [3; 32],
        };
        let scfg = StreamConfig {
            stream_window: 1 << 16,
            send_buffer: 1 << 16,
            max_streams: 4,
        };
        c.sess = Some(ClientSession {
            generation: 1,
            eph: StaticSecret::from([4; 32]),
            s: Some(Session::new(true, scfg, pc(), pc())),
            sid: 1,
            backlog: 0,
            last_auth: Some(now),
            used: false,
            first_hello: None,
            unanswered: None,
        });
        let r = c.open_stream("a:1").unwrap();
        c.write(r, b"GET").unwrap();
        c
    }

    #[test]
    fn tail_copy_respects_max_inflight() {
        let now = Instant::now();
        let mut c = client_with_short_request(now, 1);
        c.tick(now);
        assert_eq!(
            c.take_transmits().len(),
            1,
            "the tail copy exceeded max_inflight"
        );
    }

    /// One below MAX_PENDING, the request's first copy takes the last slot and the tail copy
    /// must not go past it.
    #[test]
    fn tail_copy_respects_max_pending() {
        let now = Instant::now();
        let mut c = client_with_short_request(now, 128);
        for txn in 0..(MAX_PENDING - 1) as u16 {
            let mut q = c.query(c.paths[0].id, 0, now);
            q.expired = true;
            q.deadline = now + Duration::from_secs(60);
            c.pending.insert(txn, q);
        }
        c.tick(now);
        assert_eq!(c.pending.len(), MAX_PENDING);
        assert_eq!(c.take_transmits().len(), 1);
    }

    #[test]
    fn max_inflight_is_capped_and_a_full_id_space_stops_sending() {
        let now = Instant::now();
        let key = ed25519_dalek::SigningKey::from_bytes(&[1; 32]).verifying_key();
        let mut cfg = ClientConfig::new("t.example.com", key, &["192.0.2.1:53"]);
        cfg.max_inflight = 1_000_000;
        let mut c = ClientCore::new(cfg, now).unwrap();
        assert_eq!(c.cfg.max_inflight, MAX_INFLIGHT_CAP);
        // Pending queries at the ceiling: tick returns without trying to pick a DNS ID.
        for txn in 0..MAX_PENDING as u16 {
            let mut q = c.query(c.paths[0].id, 0, now);
            q.expired = true;
            q.deadline = now + Duration::from_secs(60);
            c.pending.insert(txn, q);
        }
        c.connect();
        c.tick(now);
        assert!(c.take_transmits().is_empty());
    }

    /// Hellos to many resolvers, starting one below the ceiling, stop at it.
    #[test]
    fn max_pending_holds_for_hellos() {
        let now = Instant::now();
        let key = ed25519_dalek::SigningKey::from_bytes(&[1; 32]).verifying_key();
        let resolvers: Vec<String> = (1..=20).map(|i| format!("192.0.2.{i}:53")).collect();
        let resolvers: Vec<&str> = resolvers.iter().map(String::as_str).collect();
        let mut c =
            ClientCore::new(ClientConfig::new("t.example.com", key, &resolvers), now).unwrap();
        for txn in 0..(MAX_PENDING - 1) as u16 {
            let mut q = c.query(c.paths[0].id, 0, now);
            q.expired = true;
            q.deadline = now + Duration::from_secs(60);
            c.pending.insert(txn, q);
        }
        c.connect();
        c.tick(now);
        assert!(
            c.pending.len() <= MAX_PENDING,
            "{} pending",
            c.pending.len()
        );
    }

    #[test]
    fn max_streams_is_capped() {
        let now = Instant::now();
        let key = ed25519_dalek::SigningKey::from_bytes(&[1; 32]).verifying_key();
        let mut cfg = ClientConfig::new("t.example.com", key, &["192.0.2.1:53"]);
        cfg.max_streams = 100_000;
        let c = ClientCore::new(cfg, now).unwrap();
        assert_eq!(c.cfg.max_streams, MAX_STREAMS_CAP);
    }

    fn one_path(now: Instant) -> ClientCore {
        let key = ed25519_dalek::SigningKey::from_bytes(&[1; 32]).verifying_key();
        ClientCore::new(
            ClientConfig::new("t.example.com", key, &["192.0.2.1:53"]),
            now,
        )
        .unwrap()
    }

    /// A late answer is an RTT sample only when the path's rto looks too short: no estimate yet,
    /// or a run of two or more expiries, and nothing on the path answered in time since the
    /// query was sent.
    #[test]
    fn late_answer_sampled_only_when_nothing_came_in_time() {
        let t0 = Instant::now();
        let late = Duration::from_millis(2500);
        let mut c = one_path(t0);
        let p = &mut c.paths[0];
        p.on_late(t0, late);
        assert!(
            p.has_rtt && p.srtt == late,
            "a cold path didn't learn its RTT"
        );

        let warm = |p: &mut Path| {
            (p.srtt, p.rttvar, p.has_rtt) = (Duration::from_millis(300), Duration::ZERO, true);
        };
        warm(p);
        p.consec = 3;
        p.last_success = Some(t0 + Duration::from_millis(100));
        p.on_late(t0, late);
        assert_eq!(
            p.srtt,
            Duration::from_millis(300),
            "sampled although an answer came in time after sending"
        );

        warm(p);
        p.consec = 1;
        p.last_success = Some(t0 - Duration::from_millis(100));
        p.on_late(t0, late);
        assert_eq!(
            p.srtt,
            Duration::from_millis(300),
            "sampled after a single loss on a quiet path"
        );

        warm(p);
        p.consec = 2;
        p.on_late(t0, late);
        assert!(
            p.srtt > Duration::from_millis(300),
            "a run of losses with nothing in time wasn't sampled"
        );
    }

    /// An authenticated hello answered after it expired teaches its path the round trip, as a
    /// late data answer does.
    #[test]
    fn late_hello_answer_is_an_rtt_sample() {
        let now = Instant::now();
        let key = ed25519_dalek::SigningKey::from_bytes(&[1; 32]);
        let cfg = ClientConfig::new("t.example.com", key.verifying_key(), &["192.0.2.1:53"]);
        let mut c = ClientCore::new(cfg, now).unwrap();
        c.connect();
        c.tick(now);
        let out = c.take_transmits();
        let q = dns::parse_query(&out[0].msg, &c.zone).unwrap();
        let rtt = Duration::from_millis(2500);
        c.tick(c.pending[&q.txn].deadline + Duration::from_millis(1));
        assert!(c.pending[&q.txn].expired, "the hello didn't expire");
        let eph = c.sess.as_ref().unwrap().eph.clone();
        let reply = crypto::server_hello(&key, PublicKey::from(&eph).as_bytes(), 7)
            .unwrap()
            .0;
        let mut msg = Vec::new();
        dns::put_answer(&mut msg, &q, dns::RCODE_OK, Some(&reply));
        c.handle_answer(&msg, now + rtt);
        let p = &c.paths[0];
        assert!(
            p.has_rtt && p.srtt == rtt,
            "has_rtt={} srtt={:?}; want the late hello's {rtt:?}",
            p.has_rtt,
            p.srtt
        );
    }

    /// A discovered resolver whose first queries all expired, but which then answered one late,
    /// isn't dropped before a query can use the timeout it learned; if it keeps failing, it still
    /// is.
    #[test]
    fn late_answer_keeps_a_slow_candidate() {
        let now = Instant::now();
        let key = ed25519_dalek::SigningKey::from_bytes(&[1; 32]).verifying_key();
        let mut cfg = ClientConfig::new("t.example.com", key, &["192.0.2.1:53"]);
        cfg.discovery.enabled = true;
        cfg.discovery.no_bundled = true;
        cfg.discovery.want = 2;
        cfg.discovery.candidates = vec!["192.0.2.2:53".into()];
        let cands = cfg.discovery.candidates();
        let mut c = ClientCore::new(cfg, now).unwrap();
        c.add_candidates(cands);
        c.paths[0].verified = true;
        c.discover(now);
        assert!(
            c.paths.len() == 2 && c.paths[1].candidate,
            "no candidate added"
        );
        let id = c.paths[1].id;
        fn cand(c: &mut ClientCore, id: u64) -> Option<&mut Path> {
            c.paths.iter_mut().find(|p| p.id == id)
        }
        for _ in 0..3 {
            cand(&mut c, id).unwrap().on_loss(now);
        }
        let rtt = Duration::from_millis(2500);
        cand(&mut c, id).unwrap().on_late(now - rtt, rtt);
        c.discover(now);
        assert!(
            cand(&mut c, id).is_some(),
            "the candidate was dropped although it had just answered"
        );
        for _ in 0..3 {
            cand(&mut c, id).unwrap().on_loss(now);
        }
        c.discover(now);
        assert!(
            cand(&mut c, id).is_none(),
            "a candidate failing with its learned timeout was kept"
        );
    }

    /// A candidate that failed without an RTT estimate is kept for LATE_GRACE, long enough for a
    /// probe on a 3 to 4 s path to be answered late; a dead one is still pruned once that has
    /// passed, even while it keeps probing, and one that already learned its RTT is pruned at
    /// once. A configured resolver's late answer clears its run of losses but not its count.
    #[test]
    fn failed_candidate_waits_out_the_late_grace() {
        let now = Instant::now();
        let key = ed25519_dalek::SigningKey::from_bytes(&[1; 32]).verifying_key();
        let mut cfg = ClientConfig::new("t.example.com", key, &["192.0.2.1:53"]);
        cfg.discovery.enabled = true;
        cfg.discovery.no_bundled = true;
        cfg.discovery.want = 2;
        cfg.discovery.candidates = vec!["192.0.2.2:53".into(), "192.0.2.3:53".into()];
        let cands = cfg.discovery.candidates();
        let mut c = ClientCore::new(cfg, now).unwrap();
        c.add_candidates(cands);
        c.paths[0].verified = true;
        c.discover(now);
        assert!(
            c.paths.len() == 2 && c.paths[1].candidate,
            "no candidate added"
        );
        let has = |c: &ClientCore, id: u64| c.paths.iter().any(|p| p.id == id);
        let dead = c.paths[1].id;
        for _ in 0..3 {
            c.paths[1].on_loss(now);
        }
        c.discover(now);
        c.discover(now + LATE_GRACE - Duration::from_millis(1));
        assert!(has(&c, dead), "dropped before a late answer could come");
        c.paths[1].inflight = 1; // it keeps probing
        c.discover(now + Duration::from_secs(1));
        c.paths[1].inflight = 0;
        c.paths[1].on_loss(now + Duration::from_secs(2));
        c.discover(now + LATE_GRACE + Duration::from_millis(1));
        assert!(!has(&c, dead), "a dead candidate outlived the late grace");

        let now = now + Duration::from_secs(60);
        c.discover(now);
        let slow = c
            .paths
            .iter()
            .find(|p| p.candidate)
            .expect("a second candidate")
            .id;
        let at = |c: &mut ClientCore| c.paths.iter().position(|p| p.id == slow).unwrap();
        // Losses reset another way (AAAA after a refusal) give a fresh grace too.
        for _ in 0..3 {
            let i = at(&mut c);
            c.paths[i].on_loss(now);
        }
        c.discover(now);
        let i = at(&mut c);
        (c.paths[i].out_n, c.paths[i].out_idx, c.paths[i].consec) = (0, 0, 0);
        c.discover(now + Duration::from_secs(5));
        let now = now + Duration::from_secs(5);
        for _ in 0..3 {
            let i = at(&mut c);
            c.paths[i].on_loss(now);
        }
        c.discover(now);
        let rtt = Duration::from_millis(3500);
        let i = at(&mut c);
        c.paths[i].on_late(now - rtt, rtt);
        c.discover(now + LATE_GRACE + Duration::from_millis(1));
        assert!(
            has(&c, slow),
            "a slow candidate that answered late was dropped"
        );
        for _ in 0..3 {
            let i = at(&mut c);
            c.paths[i].on_loss(now);
        }
        c.discover(now + LATE_GRACE + Duration::from_millis(2));
        assert!(
            !has(&c, slow),
            "a candidate with an RTT estimate wasn't pruned at once"
        );

        // A configured path's losses are cleared too.
        let p = &mut c.paths[0];
        (p.verified, p.has_rtt) = (false, false);
        (p.out_n, p.out_idx, p.consec) = (0, 0, 0);
        for _ in 0..3 {
            p.on_loss(now);
        }
        p.on_late(now - rtt, rtt);
        assert!(
            p.has_rtt && p.out_n == 0 && p.consec == 0,
            "configured path: out_n={} consec={}",
            p.out_n,
            p.consec
        );
    }

    /// A candidate waiting out its late grace still counts toward concurrency, wakes the client
    /// when the grace ends, and is pruned then even with a probe in flight.
    #[test]
    fn doomed_candidate_holds_its_slot_until_the_grace_ends() {
        let now = Instant::now();
        let key = ed25519_dalek::SigningKey::from_bytes(&[1; 32]).verifying_key();
        let mut cfg = ClientConfig::new("t.example.com", key, &["192.0.2.1:53"]);
        cfg.discovery.enabled = true;
        cfg.discovery.no_bundled = true;
        cfg.discovery.want = 3;
        cfg.discovery.concurrency = 1;
        cfg.discovery.candidates = vec!["192.0.2.2:53".into(), "192.0.2.3:53".into()];
        let cands = cfg.discovery.candidates();
        let mut c = ClientCore::new(cfg, now).unwrap();
        c.add_candidates(cands);
        c.paths[0].verified = true;
        c.discover(now);
        assert_eq!(c.paths.len(), 2, "no candidate added");
        let id = c.paths[1].id;
        for _ in 0..3 {
            c.paths[1].on_loss(now);
        }
        c.discover(now);
        c.paths[1].inflight = 1;
        let t = now + Duration::from_secs(1);
        c.discover(t);
        assert!(
            c.paths.len() == 2 && !c.discovery_wants_candidate(t),
            "a doomed candidate must still hold its slot"
        );
        let t = now + Duration::from_millis(2500);
        assert!(
            c.poll_timeout(t) <= now + LATE_GRACE,
            "the client doesn't wake when the grace ends"
        );
        c.discover(now + LATE_GRACE);
        assert!(
            c.paths.iter().all(|p| p.id != id),
            "not pruned when the grace ended, with a probe in flight"
        );
    }

    /// A doomed candidate that then answers in time stops scheduling the grace's wake, or the
    /// client would wake every millisecond.
    #[test]
    fn verified_candidate_no_longer_wakes_for_its_grace() {
        let now = Instant::now();
        let key = ed25519_dalek::SigningKey::from_bytes(&[1; 32]).verifying_key();
        let mut cfg = ClientConfig::new("t.example.com", key, &["192.0.2.1:53"]);
        cfg.discovery.enabled = true;
        cfg.discovery.no_bundled = true;
        cfg.discovery.want = 2;
        cfg.discovery.candidates = vec!["192.0.2.2:53".into()];
        let cands = cfg.discovery.candidates();
        let mut c = ClientCore::new(cfg, now).unwrap();
        c.add_candidates(cands);
        c.paths[0].verified = true;
        c.discover(now);
        for _ in 0..3 {
            c.paths[1].on_loss(now);
        }
        c.discover(now);
        let max_win = c.cfg.max_path_window;
        c.paths[1].on_success(now, Duration::from_millis(300), max_win);
        let t = now + LATE_GRACE + Duration::from_secs(1);
        assert!(
            c.poll_timeout(t) >= t + Duration::from_millis(500),
            "the client would wake every millisecond"
        );
    }

    /// A path whose round trip is around 4 s gets an rto above it, up to MAX_RTO.
    #[test]
    fn rto_cap_leaves_room_for_a_slow_path() {
        let mut c = one_path(Instant::now());
        let p = &mut c.paths[0];
        (p.srtt, p.rttvar, p.has_rtt) = (Duration::from_secs(4), Duration::from_millis(300), true);
        assert_eq!(p.rto(), Duration::from_millis(5200));
        p.rttvar = Duration::from_secs(1);
        assert_eq!(p.rto(), Duration::from_secs(6));
    }

    /// On a resolver slower than the first 1 s timeout, the answer to an expired query teaches
    /// the path its round trip, and a poll waits only for the hold its header asks for, not a
    /// longer configured one.
    #[test]
    fn slow_path_learns_its_round_trip() {
        let now = Instant::now();
        let key = ed25519_dalek::SigningKey::from_bytes(&[1; 32]).verifying_key();
        let mut cfg = ClientConfig::new("t.example.com", key, &["192.0.2.1:53"]);
        cfg.hold = Duration::from_secs(5);
        let mut c = ClientCore::new(cfg, now).unwrap();
        c.paths[0].verified = true;
        let pc = || crate::soar::crypto::PacketCipher {
            key: [1; 32],
            iv: [2; 12],
            hp: [3; 32],
        };
        let scfg = StreamConfig {
            stream_window: 1 << 16,
            send_buffer: 1 << 16,
            max_streams: 4,
        };
        c.sess = Some(ClientSession {
            generation: 1,
            eph: StaticSecret::from([4; 32]),
            s: Some(Session::new(true, scfg, pc(), pc())),
            sid: 1,
            backlog: 0,
            last_auth: Some(now),
            used: true,
            first_hello: None,
            unanswered: None,
        });
        // A poll: the session has nothing to send.
        let id = c.paths[0].id;
        c.send_data(id, now, false);
        let poll = c
            .pending
            .values()
            .find(|q| q.poll)
            .expect("a poll went out");
        assert!(
            poll.deadline - poll.sent <= Duration::from_millis(2500),
            "a poll waits {:?}, past rto plus the 1.5 s encoded hold",
            poll.deadline - poll.sent
        );
        c.pending.clear();
        c.paths[0].inflight = 0;
        c.take_transmits();

        let r = c.open_stream("a:1").unwrap();
        c.write(r, b"GET").unwrap();
        c.tick(now);
        let out = c.take_transmits();
        assert!(!out.is_empty(), "nothing was sent");
        let q = dns::parse_query(&out[0].msg, &c.zone).unwrap();
        let up_pn = c.pending[&q.txn].pn;
        let deadline = c.pending[&q.txn].deadline;
        c.tick(deadline + Duration::from_millis(1));
        assert!(c.pending[&q.txn].expired, "the query didn't expire");
        let payload = pc().seal_down(0, up_pn, &[0, 0, frames::PING, 0, 0, 0]);
        let mut msg = Vec::new();
        dns::put_answer(&mut msg, &q, dns::RCODE_OK, Some(&payload));
        let rtt = Duration::from_millis(2500);
        c.handle_answer(&msg, now + rtt);
        let p = &c.paths[0];
        assert!(
            p.has_rtt && p.srtt == rtt,
            "the late answer wasn't a sample: has_rtt={} srtt={:?}",
            p.has_rtt,
            p.srtt
        );
        assert!(
            p.rto() > rtt,
            "rto {:?} still below the round trip",
            p.rto()
        );
    }

    /// An authenticated answer restarts the liveness clock while other queries are still out,
    /// so if every path then dies the session is still presumed lost.
    #[test]
    fn liveness_clock_restarts_with_queries_out() {
        let now = Instant::now();
        let key = ed25519_dalek::SigningKey::from_bytes(&[1; 32]).verifying_key();
        let cfg = ClientConfig::new("t.example.com", key, &["192.0.2.1:53", "192.0.2.2:53"]);
        let mut c = ClientCore::new(cfg, now).unwrap();
        for p in &mut c.paths {
            p.verified = true;
        }
        let pc = || crate::soar::crypto::PacketCipher {
            key: [1; 32],
            iv: [2; 12],
            hp: [3; 32],
        };
        let scfg = StreamConfig {
            stream_window: 1 << 16,
            send_buffer: 1 << 16,
            max_streams: 4,
        };
        c.sess = Some(ClientSession {
            generation: 1,
            eph: StaticSecret::from([4; 32]),
            s: Some(Session::new(true, scfg, pc(), pc())),
            sid: 1,
            backlog: 0,
            last_auth: Some(now),
            used: false,
            first_hello: None,
            unanswered: None,
        });
        let r = c.open_stream("a:1").unwrap();
        c.write(r, b"GET").unwrap();
        c.tick(now);
        let out = c.take_transmits();
        assert!(out.len() >= 2, "want two queries out, have {}", out.len());
        // The server's answer to the first, sealed with the session's keys.
        let q = dns::parse_query(&out[0].msg, &c.zone).unwrap();
        let up_pn = c.pending[&q.txn].pn;
        let payload = pc().seal_down(0, up_pn, &[0, 0, frames::PING, 0, 0, 0]);
        let mut msg = Vec::new();
        dns::put_answer(&mut msg, &q, dns::RCODE_OK, Some(&payload));
        // The answer comes later than the queries went out (within their deadlines), so a
        // clock left running from the first query can be told apart from one the answer
        // restarted.
        let answered = now + Duration::from_millis(500);
        c.handle_answer(&msg, answered);
        let cs = c.sess.as_ref().unwrap();
        assert_eq!(
            cs.unanswered,
            Some(answered),
            "the liveness clock didn't restart at the answer"
        );
        c.check_liveness(now + DEAD_SESSION_AFTER + Duration::from_millis(100));
        assert!(
            c.established().is_some(),
            "the session was presumed lost counting from before the answer"
        );
        c.check_liveness(answered + DEAD_SESSION_AFTER + Duration::from_secs(1));
        assert!(
            c.established().is_none(),
            "the session wasn't presumed lost"
        );
    }

    /// retire_idle ends an established session left idle past session_idle, announcing its end,
    /// but not one younger than that or one with a stream still open.
    #[test]
    fn retire_idle_ends_only_an_idle_session() {
        let now = Instant::now();
        let key = ed25519_dalek::SigningKey::from_bytes(&[1; 32]).verifying_key();
        let cfg = ClientConfig::new("t.example.com", key, &["192.0.2.1:53"]);
        let idle = cfg.session_idle;
        let mut c = ClientCore::new(cfg, now).unwrap();
        let pc = || crate::soar::crypto::PacketCipher {
            key: [1; 32],
            iv: [2; 12],
            hp: [3; 32],
        };
        let scfg = StreamConfig {
            stream_window: 1 << 16,
            send_buffer: 1 << 16,
            max_streams: 4,
        };
        let session = || ClientSession {
            generation: 1,
            eph: StaticSecret::from([4; 32]),
            s: Some(Session::new(true, scfg, pc(), pc())),
            sid: 1,
            backlog: 0,
            last_auth: Some(now),
            used: true,
            first_hello: None,
            unanswered: None,
        };
        c.sess = Some(session());
        c.next_generation = 2; // as if connect had made generation 1
        c.retire_idle(now + idle - Duration::from_secs(1));
        assert_eq!(
            c.established(),
            Some(1),
            "a session not yet idle was retired"
        );

        let r = c.open_stream("a:1").unwrap();
        c.retire_idle(now + idle * 2);
        assert_eq!(
            c.established(),
            Some(1),
            "a session with a stream open was retired"
        );
        c.close_stream(r);

        c.sess = Some(session());
        c.events.clear();
        c.retire_idle(now + idle);
        c.connect();
        assert!(c.established().is_none(), "the idle session was reused");
        assert_ne!(
            c.sess.as_ref().unwrap().generation,
            1,
            "no new handshake began"
        );
        assert!(
            c.events
                .iter()
                .any(|e| matches!(e, ClientEvent::SessionClosed(1))),
            "the idle session's end wasn't announced"
        );
    }

    /// A session that never carried a stream is retired after UNUSED_SESSION_IDLE, well before
    /// session_idle, since the server ends it 15 s after its hello.
    #[test]
    fn retire_idle_ends_an_unused_session_sooner() {
        let now = Instant::now();
        let key = ed25519_dalek::SigningKey::from_bytes(&[1; 32]).verifying_key();
        let cfg = ClientConfig::new("t.example.com", key, &["192.0.2.1:53"]);
        let mut c = ClientCore::new(cfg, now).unwrap();
        let pc = || crate::soar::crypto::PacketCipher {
            key: [1; 32],
            iv: [2; 12],
            hp: [3; 32],
        };
        let scfg = StreamConfig {
            stream_window: 1 << 16,
            send_buffer: 1 << 16,
            max_streams: 4,
        };
        c.sess = Some(ClientSession {
            generation: 1,
            eph: StaticSecret::from([4; 32]),
            s: Some(Session::new(true, scfg, pc(), pc())),
            sid: 1,
            backlog: 0,
            last_auth: Some(now),
            used: false,
            first_hello: None,
            unanswered: None,
        });
        c.next_generation = 2;
        c.retire_idle(now + UNUSED_SESSION_IDLE - Duration::from_secs(1));
        assert_eq!(
            c.established(),
            Some(1),
            "an unused session not yet idle was retired"
        );
        c.retire_idle(now + UNUSED_SESSION_IDLE);
        assert!(
            c.established().is_none(),
            "an unused session past the limit was kept"
        );

        // Opening a stream marks a session used, so it then gets the full session_idle.
        c.sess = Some(ClientSession {
            generation: 3,
            eph: StaticSecret::from([4; 32]),
            s: Some(Session::new(true, scfg, pc(), pc())),
            sid: 1,
            backlog: 0,
            last_auth: Some(now),
            used: false,
            first_hello: None,
            unanswered: None,
        });
        let r = c.open_stream("a:1").unwrap();
        c.close_stream(r);
        assert!(
            c.sess.as_ref().unwrap().used,
            "opening a stream didn't mark the session used"
        );
    }

    /// The server times an unused session from its hello, and a retried hello gets the same
    /// session back, so a handshake whose reply came late is judged from the first hello. A
    /// session that has only just come up is spared: a connect waiting on it is about to use it.
    #[test]
    fn unused_session_age_counts_from_first_hello() {
        let now = Instant::now();
        let key = ed25519_dalek::SigningKey::from_bytes(&[1; 32]).verifying_key();
        let cfg = ClientConfig::new("t.example.com", key, &["192.0.2.1:53"]);
        let mut c = ClientCore::new(cfg, now).unwrap();
        let pc = || crate::soar::crypto::PacketCipher {
            key: [1; 32],
            iv: [2; 12],
            hp: [3; 32],
        };
        let scfg = StreamConfig {
            stream_window: 1 << 16,
            send_buffer: 1 << 16,
            max_streams: 4,
        };
        c.sess = Some(ClientSession {
            generation: 1,
            eph: StaticSecret::from([4; 32]),
            s: Some(Session::new(true, scfg, pc(), pc())),
            sid: 1,
            backlog: 0,
            last_auth: Some(now),
            used: false,
            first_hello: Some(now - UNUSED_SESSION_IDLE),
            unanswered: None,
        });
        c.next_generation = 2;
        c.retire_idle(now + FRESH_SESSION_GRACE / 2);
        assert_eq!(
            c.established(),
            Some(1),
            "a session that just came up was retired"
        );
        c.retire_idle(now + Duration::from_secs(3));
        assert!(
            c.established().is_none(),
            "an unused session whose hello is past the limit was kept"
        );
    }

    #[test]
    fn even_loss_never_moves_answer_size() {
        let now = Instant::now();
        let key = ed25519_dalek::SigningKey::from_bytes(&[1; 32]).verifying_key();
        let mut c = ClientCore::new(
            ClientConfig::new("t.example.com", key, &["192.0.2.1:53"]),
            now,
        )
        .unwrap();
        let p = &mut c.paths[0];
        for i in 0..2000u64 {
            let class = p.next_class();
            p.size_outcome(class, i % 5 == 0, now);
        }
        assert!(
            p.size_ok > 0,
            "loss that hits every size alike must not block growth"
        );
        assert_eq!(p.size_ceil, p.max_class + 1, "and must not set a ceiling");
    }

    #[test]
    fn size_specific_loss_is_found() {
        let now = Instant::now();
        let key = ed25519_dalek::SigningKey::from_bytes(&[1; 32]).verifying_key();
        let mut c = ClientCore::new(
            ClientConfig::new("t.example.com", key, &["192.0.2.1:53"]),
            now,
        )
        .unwrap();
        let p = &mut c.paths[0];
        // Answers above class 6 never arrive.
        for _ in 0..4000 {
            let class = p.next_class();
            p.size_outcome(class, class > 6, now + Duration::from_secs(3600));
            p.size_blocked = None;
        }
        assert!(p.size_ok <= 6 && p.size_ok >= 5, "settled at {}", p.size_ok);
    }
}

}
mod discovery {
//! Finding resolvers that carry the tunnel when the configured ones don't, or none are configured.
//! Candidates join as unverified paths; only an answer authenticated by the server verifies one, so
//! hijacking resolvers and DPI that drops tunnel-shaped queries are filtered out by the same test
//! that proves the path works.

use std::collections::HashSet;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use rand_core::{OsRng, RngCore};

/// Bundled per-country candidates: resolvers known to forward in that country, and its address
/// ranges for optional sampling. The same lists as the Go client's (see data/THIRD_PARTY.md).
fn bundled_resolvers(country: &str) -> &'static str {
    match country {
        "cn" => include_str!("data/resolvers/cn.txt"),
        "ir" => include_str!("data/resolvers/ir.txt"),
        "ru" => include_str!("data/resolvers/ru.txt"),
        "global" => include_str!("data/resolvers/global.txt"),
        _ => "",
    }
}

fn bundled_ranges(country: &str) -> &'static str {
    match country {
        "cn" => include_str!("data/ranges/cn.txt"),
        "ir" => include_str!("data/ranges/ir.txt"),
        "ru" => include_str!("data/ranges/ru.txt"),
        _ => "",
    }
}

/// Stores resolvers that carried the tunnel on the current network. The caller keys it by
/// network, since what works is network-specific.
pub trait ResolverCache: Send + Sync {
    fn load(&self) -> Vec<String>;
    fn store(&self, resolvers: &[String]);
}

#[derive(Clone)]
pub struct Discovery {
    pub enabled: bool,
    /// The ISO 3166-1 alpha-2 code of the network the device is on (e.g. "IR"), if known.
    pub country: String,
    /// Extra resolvers to vet, tried before the bundled lists.
    pub candidates: Vec<String>,
    /// How many addresses to sample from the country's bundled ranges once the lists run out. Off
    /// by default: probing many in-country addresses is a visible pattern.
    pub sample_ranges: usize,
    /// Stop adding candidates once this many paths are healthy: verified and working now. A
    /// verified path that's unusable or on a run of losses doesn't count, so discovery resumes
    /// when resolvers that worked get blocked.
    pub want: usize,
    /// Unverified candidates probed at once.
    pub concurrency: usize,
    /// The minimum gap between adding candidates.
    pub pace: Duration,
    /// Persists verified resolvers across runs; they're tried first.
    pub cache: Option<Arc<dyn ResolverCache>>,
    /// Skip the device's and the bundled lists (tests).
    pub no_bundled: bool,
}

impl Default for Discovery {
    fn default() -> Self {
        Discovery {
            enabled: false,
            country: String::new(),
            candidates: Vec::new(),
            sample_ranges: 0,
            want: 16,
            concurrency: 16,
            pace: Duration::from_millis(20),
            cache: None,
            no_bundled: false,
        }
    }
}

impl fmt::Debug for Discovery {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Discovery")
            .field("enabled", &self.enabled)
            .field("country", &self.country)
            .finish()
    }
}

/// Accepts "ip" or "ip:port" (port 53 by default).
pub fn parse_resolver(s: &str) -> Option<SocketAddr> {
    let s = s.trim();
    s.parse::<SocketAddr>()
        .ok()
        .or_else(|| s.parse::<IpAddr>().ok().map(|a| SocketAddr::new(a, 53)))
}

/// Non-comment, non-blank lines.
fn lines(text: &str) -> impl Iterator<Item = &str> {
    text.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
}

/// The device's own resolvers.
fn system_resolvers() -> Vec<String> {
    let Ok(conf) = std::fs::read_to_string("/etc/resolv.conf") else {
        return Vec::new();
    };
    conf.lines()
        .filter_map(|l| {
            let mut f = l.split_whitespace();
            (f.next() == Some("nameserver")).then(|| f.next()).flatten()
        })
        .filter_map(|a| a.parse::<IpAddr>().ok())
        .map(|a| SocketAddr::new(a, 53).to_string())
        .collect()
}

impl Discovery {
    /// Resolvers to vet, in order: cached, extra, the device's own, the country's bundled list,
    /// global public resolvers, then sampled in-country addresses.
    pub fn candidates(&self) -> Vec<String> {
        let mut seen = HashSet::new();
        let mut out = Vec::new();
        let mut add = |specs: &mut dyn Iterator<Item = String>| {
            for s in specs {
                if let Some(a) = parse_resolver(&s)
                    && seen.insert(a)
                {
                    out.push(a.to_string());
                }
            }
        };
        if let Some(c) = &self.cache {
            add(&mut c.load().into_iter());
        }
        add(&mut self.candidates.iter().cloned());
        if self.no_bundled {
            return out;
        }
        let country = self.country.trim().to_ascii_lowercase();
        add(&mut system_resolvers().into_iter());
        if !country.is_empty() {
            add(&mut lines(bundled_resolvers(&country)).map(String::from));
        }
        add(&mut lines(bundled_resolvers("global")).map(String::from));
        if !country.is_empty() && self.sample_ranges > 0 {
            let ranges: Vec<&str> = lines(bundled_ranges(&country)).collect();
            add(&mut sample_ranges(&ranges, self.sample_ranges).into_iter());
        }
        out
    }
}

/// Draws n addresses from IPv4 prefixes as short contiguous runs at random offsets, in an order
/// unique to this client so devices don't all probe the same hosts.
fn sample_ranges(specs: &[&str], n: usize) -> Vec<String> {
    let prefixes: Vec<(u32, u32)> = specs
        .iter()
        .filter_map(|s| {
            let (a, bits) = s.split_once('/')?;
            let (a, bits) = (a.parse::<Ipv4Addr>().ok()?, bits.parse::<u32>().ok()?);
            (bits <= 32).then(|| {
                (
                    u32::from(a) & u32::MAX.checked_shl(32 - bits).unwrap_or(0),
                    bits,
                )
            })
        })
        .collect();
    if prefixes.is_empty() {
        return Vec::new();
    }
    const RUN: u64 = 4;
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for _ in 0..n * 4 {
        if out.len() >= n {
            break;
        }
        let (base, bits) = prefixes[OsRng.next_u32() as usize % prefixes.len()];
        let size = 1u64 << (32 - bits);
        if size < RUN + 2 {
            continue;
        }
        let off = 1 + u64::from(OsRng.next_u32()) % (size - RUN - 1); // skip the network address
        for k in 0..RUN {
            if out.len() >= n {
                break;
            }
            let a = Ipv4Addr::from(base.wrapping_add((off + k) as u32));
            if seen.insert(a) {
                out.push(SocketAddr::new(a.into(), 53).to_string());
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn candidates_in_order_without_duplicates() {
        let d = Discovery {
            candidates: vec![
                "192.0.2.1".into(),
                "192.0.2.1:53".into(),
                "192.0.2.2:5353".into(),
                "bogus".into(),
            ],
            no_bundled: true,
            ..Discovery::default()
        };
        assert_eq!(d.candidates(), ["192.0.2.1:53", "192.0.2.2:5353"]);
    }

    #[test]
    fn bundled_lists_load() {
        assert!(lines(bundled_resolvers("ir")).count() > 10);
        assert!(lines(bundled_resolvers("global")).count() > 3);
        let ranges: Vec<&str> = lines(bundled_ranges("ir")).collect();
        let sample = sample_ranges(&ranges, 20);
        assert_eq!(sample.len(), 20);
        assert!(sample.iter().all(|s| parse_resolver(s).is_some()));
    }
}

}

use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, MutexGuard};
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant};

use crate::soar::net::{TcpStream, UdpSocket};
use crate::soar::rt::{self, JoinHandle, Notify, mpsc, watch};

pub use self::core::{
    ClientConfig, ClientCore, ClientEvent, PathStat, StreamRef, TcpMode, Transmit,
};
pub use self::discovery::{Discovery, ResolverCache};
use crate::soar::session::Read;
use crate::soar::stream::StreamError;

#[derive(Default)]
struct Wakers {
    read: Option<Waker>,
    write: Option<Waker>,
    /// Wakes every opened() waiting. A Notified dropped before it's awaited leaves nothing behind.
    opened: Arc<Notify>,
}

impl Wakers {
    fn wake_all(&mut self) {
        self.opened.notify_waiters();
        for w in [self.read.take(), self.write.take()].into_iter().flatten() {
            w.wake();
        }
    }
}

struct Link {
    tx: mpsc::Sender<Vec<u8>>,
    task: JoinHandle<()>,
}

/// The TCP links, and whether the client is shutting down: once it is, no link may start.
#[derive(Default)]
struct Links {
    by_addr: HashMap<SocketAddr, Link>,
    closed: bool,
}

struct Shared {
    core: Mutex<ClientCore>,
    udp4: UdpSocket,
    udp6: Option<UdpSocket>,
    links: Mutex<Links>,
    wakers: Mutex<HashMap<StreamRef, Wakers>>,
    /// Wakes the driver: something changed that may need sending.
    kick: Notify,
    /// The newest established session's generation.
    established: watch::Sender,
    /// Feeds the cache writer. Taken on Drop, which closes the channel: the writer stores what's
    /// queued, then exits.
    cache: Mutex<Option<mpsc::Sender<Vec<String>>>>,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

impl Shared {
    fn core(&self) -> MutexGuard<'_, ClientCore> {
        lock(&self.core)
    }

    async fn transmit(self: &Arc<Self>, t: Transmit) {
        if t.tcp {
            // A full queue drops the message, which the query's deadline treats as loss.
            if let Some(l) = lock(&self.links).by_addr.get(&t.to) {
                let _ = l.tx.try_send(t.msg);
            }
            return;
        }
        let sock = match (t.to, &self.udp6) {
            (SocketAddr::V6(_), Some(s)) => s,
            _ => &self.udp4,
        };
        let _ = sock.send_to(&t.msg, t.to).await;
    }

    fn dispatch(self: &Arc<Self>, e: ClientEvent) {
        let wake = |r: StreamRef, f: fn(&mut Wakers) -> Option<Waker>| {
            if let Some(w) = lock(&self.wakers).get_mut(&r).and_then(f) {
                w.wake();
            }
        };
        match e {
            ClientEvent::Established(generation) => {
                self.established.send_replace(generation);
            }
            ClientEvent::SessionClosed(generation) => {
                lock(&self.wakers)
                    .iter_mut()
                    .filter(|(r, _)| r.session == generation)
                    .for_each(|(_, w)| w.wake_all());
            }
            ClientEvent::Readable(r) => wake(r, |w| w.read.take()),
            ClientEvent::Writable(r) => wake(r, |w| w.write.take()),
            ClientEvent::Opened(r) => {
                if let Some(w) = lock(&self.wakers).get(&r) {
                    w.opened.notify_waiters();
                }
            }
            ClientEvent::Aborted(r) => {
                if let Some(w) = lock(&self.wakers).get_mut(&r) {
                    w.wake_all();
                }
            }
            ClientEvent::TcpStart(addr) => {
                // Checked and inserted under one lock with Drop's shutdown, so a driver that
                // was mid-dispatch when the client dropped can't start a link that outlives it.
                let mut links = lock(&self.links);
                if links.closed {
                    return;
                }
                let (tx, rx) = mpsc::channel(256);
                let task = rt::spawn(tcp_link(self.clone(), addr, rx));
                if let Some(old) = links.by_addr.insert(addr, Link { tx, task }) {
                    old.task.abort();
                }
            }
            ClientEvent::TcpStop(addr) => {
                if let Some(l) = lock(&self.links).by_addr.remove(&addr) {
                    l.task.abort();
                }
            }
            ClientEvent::CacheStore(good) => {
                if let Some(tx) = lock(&self.cache).as_ref() {
                    let _ = tx.send(good);
                }
            }
        }
    }

    /// Registers a waker for a stream, under the core lock so no event can slip between the
    /// check that found nothing and the registration.
    fn register(&self, r: StreamRef, cx: &Context<'_>, f: fn(&mut Wakers) -> &mut Option<Waker>) {
        *f(lock(&self.wakers).entry(r).or_default()) = Some(cx.waker().clone());
    }
}

/// Sends what the core produces and acts on its events, ticking it when its timers come due or
/// something kicks it.
async fn driver(sh: Arc<Shared>) {
    loop {
        let now = Instant::now();
        let (out, events, deadline) = {
            let mut c = sh.core();
            c.tick(now);
            let events: Vec<ClientEvent> = std::iter::from_fn(|| c.poll_event()).collect();
            (c.take_transmits(), events, c.poll_timeout(now))
        };
        for t in out {
            sh.transmit(t).await;
        }
        for e in events {
            sh.dispatch(e);
        }
        rt::race(rt::sleep_until(deadline.into()), sh.kick.notified()).await;
    }
}

async fn recv(sh: Arc<Shared>, v6: bool) {
    let mut buf = vec![0u8; 4096];
    loop {
        let sock = if v6 {
            sh.udp6.as_ref().expect("bound")
        } else {
            &sh.udp4
        };
        match sock.recv_from(&mut buf).await {
            Ok((n, _)) => {
                sh.core().handle_answer(&buf[..n], Instant::now());
                sh.kick.notify_one();
            }
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::ConnectionReset | io::ErrorKind::ConnectionRefused
                ) => {}
            Err(_) => return,
        }
    }
}

/// Carries one resolver's queries over TCP, pipelined on one connection (RFC 7766). Some
/// networks intercept or block UDP/53 but leave TCP/53 alone. It redials with backoff for as long
/// as the client runs.
async fn tcp_link(sh: Arc<Shared>, addr: SocketAddr, mut rx: mpsc::Receiver<Vec<u8>>) {
    let mut backoff = Duration::from_secs(1);
    loop {
        let conn = rt::timeout(Duration::from_secs(10), TcpStream::connect(addr)).await;
        let Ok(Ok(conn)) = conn else {
            rt::sleep(backoff).await;
            backoff = (2 * backoff).min(Duration::from_secs(30));
            continue;
        };
        backoff = Duration::from_secs(1);
        sh.core().tcp_link(addr, true, Instant::now());
        sh.kick.notify_one();
        serve_link(&sh, conn, &mut rx).await;
        // Answers to anything in flight on that connection are gone: fail those queries now so
        // their data goes out on other paths, rather than waiting out their deadlines.
        sh.core().tcp_link(addr, false, Instant::now());
        sh.kick.notify_one();
    }
}

async fn serve_link(sh: &Arc<Shared>, conn: TcpStream, rx: &mut mpsc::Receiver<Vec<u8>>) {
    let reader = async {
        let mut buf = vec![0u8; 65535];
        loop {
            // A black-holed connection accepts writes for a long time; a read deadline over
            // each whole message closes it so the link redials (resolvers drop idle TCP/53
            // anyway), including one that stalls partway through a message.
            let msg = async {
                let mut hdr = [0u8; 2];
                conn.read_exact(&mut hdr).await?;
                let n = usize::from(u16::from_be_bytes(hdr));
                conn.read_exact(&mut buf[..n]).await?;
                Ok::<_, io::Error>(n)
            };
            let Ok(Ok(n)) = rt::timeout(Duration::from_secs(30), msg).await else {
                return;
            };
            sh.core().handle_answer(&buf[..n], Instant::now());
            sh.kick.notify_one();
        }
    };
    let writer = async {
        while let Some(msg) = rx.recv().await {
            let mut framed = (msg.len() as u16).to_be_bytes().to_vec();
            framed.extend_from_slice(&msg);
            if !matches!(
                rt::timeout(Duration::from_secs(5), conn.write_all(&framed)).await,
                Ok(Ok(()))
            ) {
                return;
            }
        }
    };
    rt::race(reader, writer).await;
}

/// A tunnel client. Dropping it ends the session at once and stops its tasks: data written to a
/// [`Conn`] but not yet delivered is discarded, even if the Conn was flushed or shut down, since
/// flushing hands bytes to the session, not to the server. Keep the Client until the streams
/// that matter have finished, as you'd wait for an EOF before tearing down any connection.
pub struct Client {
    sh: Arc<Shared>,
    tasks: Vec<JoinHandle<()>>,
    /// The resolver-cache writer: Drop leaves it to drain on its own; close() waits for it.
    cache_task: Option<JoinHandle<()>>,
}

impl Client {
    pub async fn new(cfg: ClientConfig) -> io::Result<Client> {
        let cache = cfg.discovery.cache.clone();
        let discovery = cfg.discovery.clone();
        let discovery_enabled = discovery.enabled;
        let mut core = ClientCore::new(cfg, Instant::now()).map_err(io::Error::other)?;
        if discovery.enabled {
            // Reads the cache and /etc/resolv.conf: off the runtime's tasks, and out of the core.
            let cands = rt::spawn_blocking(move || discovery.candidates())
                .await
                .map_err(io::Error::other)?;
            core.add_candidates(cands);
        }
        let udp4 = UdpSocket::bind("0.0.0.0:0").await?;
        let udp6 = UdpSocket::bind("[::]:0").await.ok();
        if udp6.is_none() {
            core.disable_udp6(Instant::now());
        }
        // With no path and nothing for discovery to try, the client could never connect.
        if core.path_count() == 0 && !core.has_candidates() {
            return Err(io::Error::other(if discovery_enabled {
                "soar: no usable resolvers, and discovery found no candidates"
            } else {
                "soar: no usable resolvers (IPv6 resolvers, no IPv6 socket, TCP off)"
            }));
        }
        let mut tasks = Vec::new();
        let mut cache_task = None;
        let cache_tx = cache.map(|cache| {
            // One task stores snapshots in order, so a cache needn't be safe for concurrent use
            // and an older snapshot never lands last.
            // It isn't aborted on Drop, so a snapshot queued just before shutdown is still stored:
            // Drop closes the channel instead, and the writer exits once it has drained it.
            let (tx, mut rx) = mpsc::unbounded_channel::<Vec<String>>();
            cache_task = Some(rt::spawn(async move {
                while let Some(good) = rx.recv().await {
                    let cache = cache.clone();
                    let _ = rt::spawn_blocking(move || cache.store(&good)).await;
                }
            }));
            tx
        });
        let has6 = udp6.is_some();
        let sh = Arc::new(Shared {
            core: Mutex::new(core),
            udp4,
            udp6,
            links: Mutex::new(Links::default()),
            wakers: Mutex::new(HashMap::new()),
            kick: Notify::new(),
            established: watch::Sender::new(0),
            cache: Mutex::new(cache_tx),
        });
        tasks.push(rt::spawn(driver(sh.clone())));
        tasks.push(rt::spawn(recv(sh.clone(), false)));
        if has6 {
            tasks.push(rt::spawn(recv(sh.clone(), true)));
        }
        Ok(Client {
            sh,
            tasks,
            cache_task,
        })
    }

    /// Opens a stream to addr (host:port) through the tunnel, handshaking first if needed. Bytes
    /// may be written at once; [`Conn::opened`] waits for the server to reach addr.
    pub async fn connect(&self, addr: &str) -> io::Result<Conn> {
        let mut est = self.sh.established.subscribe();
        // Once, not in the loop: a session that comes up while we wait is fresh by definition.
        self.sh.core().retire_idle(Instant::now());
        loop {
            {
                let mut c = self.sh.core();
                c.connect();
                if c.established().is_some() {
                    let r = c.open_stream(addr).map_err(io::Error::other)?;
                    drop(c);
                    self.sh.kick.notify_one();
                    return Ok(Conn {
                        sh: self.sh.clone(),
                        r,
                    });
                }
            }
            self.sh.kick.notify_one();
            est.changed()
                .await
                .map_err(|_| io::Error::other(StreamError::SessionClosed))?;
        }
    }

    /// connect, then wait for the server to report the destination reachable.
    pub async fn connect_opened(&self, addr: &str) -> io::Result<Conn> {
        let conn = self.connect(addr).await?;
        conn.opened().await?;
        Ok(conn)
    }

    /// Whether a session with the server is up.
    pub fn established(&self) -> bool {
        self.sh.core().established().is_some()
    }

    pub fn path_stats(&self) -> Vec<PathStat> {
        self.sh.core().path_stats(Instant::now())
    }
}

impl Drop for Client {
    fn drop(&mut self) {
        self.shutdown();
    }
}

impl Client {
    /// Closes the client: ends the session and stops its tasks, then waits until any resolvers
    /// queued for the cache are stored. Dropping the Client does the same without waiting, so
    /// a snapshot queued just before the runtime shuts down could still be lost; call this when
    /// the cache matters.
    pub async fn close(mut self) {
        self.shutdown();
        if let Some(t) = self.cache_task.take() {
            let _ = t.await;
        }
    }

    /// Ends the session and stops the client's tasks. Idempotent.
    fn shutdown(&mut self) {
        self.sh.core().close();
        lock(&self.sh.cache).take();
        // The driver won't dispatch the close any more: wake every stream's waiters now, so
        // Conns that outlive the Client see it closed rather than hanging.
        for w in lock(&self.sh.wakers).values_mut() {
            w.wake_all();
        }
        for t in &self.tasks {
            t.abort();
        }
        let mut links = lock(&self.sh.links);
        links.closed = true;
        for (_, l) in links.by_addr.drain() {
            l.task.abort();
        }
    }
}

/// One tunneled stream. Dropping it closes it; written data is still delivered.
pub struct Conn {
    sh: Arc<Shared>,
    r: StreamRef,
}

fn stream_err(e: StreamError) -> io::Error {
    let kind = match e {
        StreamError::Reset | StreamError::Unreachable => io::ErrorKind::ConnectionReset,
        StreamError::Closed | StreamError::SessionClosed => io::ErrorKind::NotConnected,
    };
    io::Error::new(kind, e)
}

impl Conn {
    /// Waits for the server to report the stream's destination reachable.
    pub async fn opened(&self) -> io::Result<()> {
        let notify = lock(&self.sh.wakers)
            .entry(self.r)
            .or_default()
            .opened
            .clone();
        loop {
            // Created before the check, so an Opened dispatched in between still wakes us.
            let wait = notify.notified();
            {
                let mut c = self.sh.core();
                let opened = c.stream_opened(self.r);
                let aborted = c.stream_aborted(self.r);
                if let Some(r) = opened_result(opened, aborted, c.established(), self.r.session) {
                    return r.map_err(stream_err);
                }
            }
            wait.await;
        }
    }

    /// Reads into buf, waiting for data. Returns 0 at end of stream.
    pub async fn read(&self, buf: &mut [u8]) -> io::Result<usize> {
        std::future::poll_fn(|cx| self.poll_read(cx, &mut *buf)).await
    }

    /// Writes some of data; returns how many bytes the session took.
    pub async fn write(&self, data: &[u8]) -> io::Result<usize> {
        std::future::poll_fn(|cx| self.poll_write(cx, data)).await
    }

    /// Writes all of data.
    pub async fn write_all(&self, data: &[u8]) -> io::Result<()> {
        let mut rest = data;
        while !rest.is_empty() {
            let n = self.write(rest).await?;
            if n == 0 {
                return Err(io::ErrorKind::WriteZero.into());
            }
            rest = &rest[n..];
        }
        Ok(())
    }

    /// Sends a FIN: the peer reads EOF after the data written so far.
    pub async fn shutdown(&self) -> io::Result<()> {
        self.sh.core().finish(self.r);
        self.sh.kick.notify_one();
        Ok(())
    }

    fn poll_read(&self, cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let mut c = self.sh.core();
        match c.read(self.r, buf) {
            Read::Data(n) => {
                drop(c);
                self.sh.kick.notify_one(); // a window grant may be due
                Poll::Ready(Ok(n))
            }
            Read::Eof => Poll::Ready(Ok(0)),
            Read::Err(e) => Poll::Ready(Err(stream_err(e))),
            Read::WouldBlock => {
                self.sh.register(self.r, cx, |w| &mut w.read);
                Poll::Pending
            }
        }
    }

    fn poll_write(&self, cx: &mut Context<'_>, data: &[u8]) -> Poll<io::Result<usize>> {
        let mut c = self.sh.core();
        match c.write(self.r, data) {
            Ok(0) if !data.is_empty() => {
                self.sh.register(self.r, cx, |w| &mut w.write);
                Poll::Pending
            }
            Ok(n) => {
                drop(c);
                self.sh.kick.notify_one();
                Poll::Ready(Ok(n))
            }
            Err(e) => Poll::Ready(Err(stream_err(e))),
        }
    }
}

/// What a waiting opened() reports, if anything yet. The session is checked before the stream:
/// when a session ends its streams are gone too, and that's SessionClosed, not a destination
/// that refused. Unreachable is a stream reset while its session is still up.
fn opened_result(
    opened: bool,
    aborted: bool,
    live_session: Option<u64>,
    session: u64,
) -> Option<Result<(), StreamError>> {
    if opened {
        return Some(Ok(()));
    }
    if live_session != Some(session) {
        return Some(Err(StreamError::SessionClosed));
    }
    aborted.then_some(Err(StreamError::Unreachable))
}

impl Drop for Conn {
    fn drop(&mut self) {
        self.sh.core().close_stream(self.r);
        lock(&self.sh.wakers).remove(&self.r);
        self.sh.kick.notify_one();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn opened_reports_a_closed_session_as_such() {
        assert_eq!(opened_result(true, false, Some(1), 1), Some(Ok(())));
        assert_eq!(
            opened_result(false, false, Some(1), 1),
            None,
            "still waiting"
        );
        assert_eq!(
            opened_result(false, true, Some(1), 1),
            Some(Err(StreamError::Unreachable))
        );
        // The session ended (its streams with it): not a refusal by the destination.
        assert_eq!(
            opened_result(false, true, None, 1),
            Some(Err(StreamError::SessionClosed))
        );
        assert_eq!(
            opened_result(false, true, Some(2), 1),
            Some(Err(StreamError::SessionClosed))
        );
    }
}

}

mod crypto {
//! The handshake, key schedule and packet protection (SPEC §4, §5).

use chacha20::ChaCha20;
use chacha20::cipher::{KeyIvInit, StreamCipher};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use hkdf::Hkdf;
use poly1305::Poly1305;
use poly1305::universal_hash::{KeyInit, UniversalHash};
use rand_core::OsRng;
use sha2::Sha256;
use subtle::ConstantTimeEq;
use x25519_dalek::{PublicKey, StaticSecret};

use crate::soar::Error;

/// The truncated Poly1305 tag: a forgery succeeds with p=2^-64 per attempt.
pub const TAG_LEN: usize = 8;
pub const SAMPLE_LEN: usize = 12;
/// The plaintext floor that gives packet-number protection a full sample.
pub const MIN_PLAIN: usize = SAMPLE_LEN - TAG_LEN;
pub const PUB_LEN: usize = 32;
pub const SIG_LEN: usize = 64;
/// A hello reply: server ephemeral || sid || signature.
pub const HELLO_REPLY_LEN: usize = PUB_LEN + 2 + SIG_LEN;

const SIG_CONTEXT: &[u8] = b"soar v1 hello";
/// Domain-separates the server's signed "no such session" reply.
const UNKNOWN_CONTEXT: &[u8] = b"soar v1 unknown session";
const KDF_LABEL: &str = "soar v1 ";

/// Seals one direction's packets: ChaCha20-Poly1305 (RFC 8439) with the tag truncated to 8 bytes,
/// a per-packet nonce derived from the packet number, and protection of the truncated packet
/// number so it doesn't appear as a counter on the wire.
#[derive(Clone, PartialEq, Eq)]
pub struct PacketCipher {
    pub key: [u8; 32],
    pub iv: [u8; 12],
    pub hp: [u8; 32],
}

impl std::fmt::Debug for PacketCipher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PacketCipher")
    }
}

impl PacketCipher {
    pub fn nonce(&self, pn: u64) -> [u8; 12] {
        let mut n = self.iv;
        for (b, p) in n[4..].iter_mut().zip(pn.to_be_bytes()) {
            *b ^= p;
        }
        n
    }

    /// A ChaCha20 stream for pn positioned at block 1, and the Poly1305 key from block 0.
    fn stream(&self, pn: u64) -> (ChaCha20, [u8; 32]) {
        let mut s = ChaCha20::new(&self.key.into(), &self.nonce(pn).into());
        let mut block0 = [0u8; 64];
        s.apply_keystream(&mut block0);
        let mut poly_key = [0u8; 32];
        poly_key.copy_from_slice(&block0[..32]);
        (s, poly_key)
    }

    fn tag(poly_key: &[u8; 32], ad: &[u8], ct: &[u8]) -> [u8; TAG_LEN] {
        let mut m = Poly1305::new(poly_key.into());
        m.update_padded(ad);
        m.update_padded(ct);
        let mut lens = [0u8; 16];
        lens[..8].copy_from_slice(&(ad.len() as u64).to_le_bytes());
        lens[8..].copy_from_slice(&(ct.len() as u64).to_le_bytes());
        m.update_padded(&lens);
        let full = m.finalize();
        let mut t = [0u8; TAG_LEN];
        t.copy_from_slice(&full[..TAG_LEN]);
        t
    }

    /// Appends the encryption of plain and its tag to dst.
    pub fn seal(&self, dst: &mut Vec<u8>, ad: &[u8], plain: &[u8], pn: u64) {
        let (mut s, poly_key) = self.stream(pn);
        let start = dst.len();
        dst.extend_from_slice(plain);
        s.apply_keystream(&mut dst[start..]);
        let tag = Self::tag(&poly_key, ad, &dst[start..]);
        dst.extend_from_slice(&tag);
    }

    /// Authenticates and decrypts ciphertext || tag.
    pub fn open(&self, ad: &[u8], sealed: &[u8], pn: u64) -> Result<Vec<u8>, Error> {
        let split = sealed.len().checked_sub(TAG_LEN).ok_or(Error::Auth)?;
        let (ct, tag) = sealed.split_at(split);
        let (mut s, poly_key) = self.stream(pn);
        if !bool::from(Self::tag(&poly_key, ad, ct).ct_eq(tag)) {
            return Err(Error::Auth);
        }
        let mut plain = ct.to_vec();
        s.apply_keystream(&mut plain);
        Ok(plain)
    }

    /// The 2-byte packet-number mask for a ciphertext sample. Unlike QUIC, the whole 12-byte
    /// sample is the nonce and the counter is 0.
    pub fn mask(&self, sealed: &[u8]) -> [u8; 2] {
        let mut sample = [0u8; SAMPLE_LEN];
        sample.copy_from_slice(&sealed[..SAMPLE_LEN]);
        let mut m = [0u8; 2];
        ChaCha20::new(&self.hp.into(), &sample.into()).apply_keystream(&mut m);
        m
    }

    /// Builds an upstream packet: the session id, the protected truncated packet number, and the
    /// sealed plaintext. The associated data is the session id and the truncated packet number
    /// unmasked; on the wire the packet number is masked.
    pub fn seal_up(&self, sid: u16, pn: u64, plain: &[u8]) -> Vec<u8> {
        let mut hdr = [0u8; 4];
        hdr[..2].copy_from_slice(&sid.to_be_bytes());
        hdr[2..].copy_from_slice(&(pn as u16).to_be_bytes());
        let mut p = Vec::with_capacity(hdr.len() + plain.len() + TAG_LEN);
        p.extend_from_slice(&hdr);
        self.seal(&mut p, &hdr, plain, pn);
        let m = self.mask(&p[4..]);
        p[2] ^= m[0];
        p[3] ^= m[1];
        p
    }

    /// Authenticates the upstream packet p, expanding its truncated packet number with decode.
    pub fn open_up(
        &self,
        p: &[u8],
        decode: impl FnOnce(u16) -> u64,
    ) -> Result<(u64, Vec<u8>), Error> {
        if p.len() < 4 + SAMPLE_LEN {
            return Err(Error::Auth);
        }
        let sealed = &p[4..];
        let m = self.mask(sealed);
        let hdr = [p[0], p[1], p[2] ^ m[0], p[3] ^ m[1]];
        let pn = decode(u16::from_be_bytes([hdr[2], hdr[3]]));
        Ok((pn, self.open(&hdr, sealed, pn)?))
    }

    /// Builds a downstream packet answering the query that carried upstream packet up_pn: the
    /// protected truncated packet number, then the sealed plaintext.
    pub fn seal_down(&self, pn: u64, up_pn: u64, plain: &[u8]) -> Vec<u8> {
        let hdr = (pn as u16).to_be_bytes();
        let mut p = Vec::with_capacity(hdr.len() + plain.len() + TAG_LEN);
        p.extend_from_slice(&hdr);
        self.seal(&mut p, &down_ad(hdr, up_pn), plain, pn);
        let m = self.mask(&p[2..]);
        p[0] ^= m[0];
        p[1] ^= m[1];
        p
    }

    /// Authenticates the downstream packet p as the answer to upstream packet up_pn.
    pub fn open_down(
        &self,
        p: &[u8],
        up_pn: u64,
        decode: impl FnOnce(u16) -> u64,
    ) -> Result<(u64, Vec<u8>), Error> {
        if p.len() < 2 + SAMPLE_LEN {
            return Err(Error::Auth);
        }
        let sealed = &p[2..];
        let m = self.mask(sealed);
        let hdr = [p[0] ^ m[0], p[1] ^ m[1]];
        let pn = decode(u16::from_be_bytes(hdr));
        Ok((pn, self.open(&down_ad(hdr, up_pn), sealed, pn)?))
    }
}

/// A downstream packet's associated data: its truncated packet number on the wire, and,
/// implicitly, the upstream packet number of the query it answers, so a valid answer can't be
/// replayed onto another query (which would falsely acknowledge that query's data).
fn down_ad(trunc: [u8; 2], up_pn: u64) -> [u8; 10] {
    let mut ad = [0u8; 10];
    ad[..2].copy_from_slice(&trunc);
    ad[2..].copy_from_slice(&up_pn.to_be_bytes());
    ad
}

/// Expands a truncated 16-bit packet number (RFC 9000 §A.3; SPEC §5.3).
pub fn decode_pn(largest: u64, have: bool, trunc: u16) -> u64 {
    const WIN: u64 = 1 << 16;
    const HWIN: u64 = 1 << 15;
    const MASK: u64 = WIN - 1;
    let expected = if have { largest + 1 } else { 0 };
    let cand = expected & !MASK | u64::from(trunc);
    if cand + HWIN <= expected && cand < (1 << 62) - WIN {
        cand + WIN
    } else if cand > expected + HWIN && cand >= WIN {
        cand - WIN
    } else {
        cand
    }
}

fn new_cipher(prk: &Hkdf<Sha256>, dir: &str) -> PacketCipher {
    let mut c = PacketCipher {
        key: [0; 32],
        iv: [0; 12],
        hp: [0; 32],
    };
    for (dst, label) in [
        (&mut c.key[..], "key"),
        (&mut c.iv[..], "iv"),
        (&mut c.hp[..], "hp"),
    ] {
        let info = format!("{KDF_LABEL}{dir} {label}");
        prk.expand(info.as_bytes(), dst).expect("HKDF output fits");
    }
    c
}

/// Both directions' ciphers from the ephemeral-ephemeral secret, salted with the transcript.
pub fn session_ciphers(ee: &[u8], transcript: &[u8]) -> (PacketCipher, PacketCipher) {
    let prk = Hkdf::<Sha256>::new(Some(transcript), ee);
    (new_cipher(&prk, "up"), new_cipher(&prk, "down"))
}

pub fn transcript(client_eph: &[u8; PUB_LEN], server_eph: &[u8; PUB_LEN], sid: u16) -> Vec<u8> {
    let mut t = Vec::with_capacity(SIG_CONTEXT.len() + 2 * PUB_LEN + 2);
    t.extend_from_slice(SIG_CONTEXT);
    t.extend_from_slice(client_eph);
    t.extend_from_slice(server_eph);
    t.extend_from_slice(&sid.to_be_bytes());
    t
}

/// The key exchange, refusing a low-order peer key.
fn exchange(ours: &StaticSecret, theirs: &[u8; PUB_LEN]) -> Result<[u8; 32], Error> {
    let ee = ours.diffie_hellman(&PublicKey::from(*theirs));
    if !ee.was_contributory() {
        return Err(Error::WeakKey);
    }
    Ok(ee.to_bytes())
}

/// The result of a handshake: the session id and the up and down ciphers.
#[derive(Debug)]
pub struct Session {
    pub sid: u16,
    pub up: PacketCipher,
    pub down: PacketCipher,
}

/// Answers a client's ephemeral key: the reply payload and the session (SPEC §4.2).
pub fn server_hello(
    key: &SigningKey,
    client_eph: &[u8; PUB_LEN],
    sid: u16,
) -> Result<(Vec<u8>, Session), Error> {
    server_hello_with(key, &StaticSecret::random_from_rng(OsRng), client_eph, sid)
}

/// server_hello with the server's ephemeral key given.
pub fn server_hello_with(
    key: &SigningKey,
    eph: &StaticSecret,
    client_eph: &[u8; PUB_LEN],
    sid: u16,
) -> Result<(Vec<u8>, Session), Error> {
    let ee = exchange(eph, client_eph)?;
    let server_eph = PublicKey::from(eph).to_bytes();
    let tr = transcript(client_eph, &server_eph, sid);
    let (up, down) = session_ciphers(&ee, &tr);
    let mut reply = Vec::with_capacity(HELLO_REPLY_LEN);
    reply.extend_from_slice(&server_eph);
    reply.extend_from_slice(&sid.to_be_bytes());
    reply.extend_from_slice(&key.sign(&tr).to_bytes());
    Ok((reply, Session { sid, up, down }))
}

/// Verifies the server's hello reply and derives the session.
pub fn client_finish(
    server: &VerifyingKey,
    eph: &StaticSecret,
    reply: &[u8],
) -> Result<Session, Error> {
    if reply.len() < HELLO_REPLY_LEN {
        return Err(Error::BadSignature);
    }
    let server_eph: [u8; PUB_LEN] = reply[..PUB_LEN].try_into().expect("length checked");
    let sid = u16::from_be_bytes([reply[PUB_LEN], reply[PUB_LEN + 1]]);
    let tr = transcript(&PublicKey::from(eph).to_bytes(), &server_eph, sid);
    let sig = Signature::from_slice(&reply[PUB_LEN + 2..HELLO_REPLY_LEN])
        .map_err(|_| Error::BadSignature)?;
    server
        .verify_strict(&tr, &sig)
        .map_err(|_| Error::BadSignature)?;
    let ee = exchange(eph, &server_eph)?;
    let (up, down) = session_ciphers(&ee, &tr);
    Ok(Session { sid, up, down })
}

/// What the server signs to say a query's session doesn't exist: the question, lower-cased since
/// resolvers may randomize case on the way to it. Only ASCII letters are folded (SPEC §4.5).
pub fn unknown_session_msg(question: &[u8]) -> Vec<u8> {
    let mut m = Vec::with_capacity(UNKNOWN_CONTEXT.len() + question.len());
    m.extend_from_slice(UNKNOWN_CONTEXT);
    m.extend(question.iter().map(u8::to_ascii_lowercase));
    m
}

/// Signs the unknown-session reply to question.
pub fn sign_unknown_session(key: &SigningKey, question: &[u8]) -> [u8; SIG_LEN] {
    key.sign(&unknown_session_msg(question)).to_bytes()
}

/// Verifies a signed unknown-session reply to question.
pub fn verify_unknown_session(server: &VerifyingKey, question: &[u8], sig: &[u8]) -> bool {
    Signature::from_slice(sig).is_ok_and(|s| {
        server
            .verify_strict(&unknown_session_msg(question), &s)
            .is_ok()
    })
}

}
mod dns {
//! The DNS carrier (SPEC §3): payloads in query names, and in TXT or numbered AAAA answers.

use crate::soar::Error;
use crate::soar::base32;

pub const TYPE_SOA: u16 = 6;
pub const TYPE_TXT: u16 = 16;
pub const TYPE_AAAA: u16 = 28;
const TYPE_OPT: u16 = 41;
const CLASS_IN: u16 = 1;
pub const HDR_LEN: usize = 12;
const MAX_LABEL: usize = 63;
/// The longest presentation-format name (RFC 1035: 255 wire bytes).
pub const MAX_NAME: usize = 253;

/// An AAAA record carries an index byte and 15 payload bytes: resolvers may shuffle an RRset and
/// drop duplicate records, so each is numbered (and so unique).
const AAAA_CHUNK: usize = 15;
const AAAA_RR_LEN: usize = 2 + 10 + 16;
const AAAA_MAX_RECS: usize = 255;

/// The UDP payload size advertised in every OPT record we send.
pub const EDNS_SIZE: u16 = 1232;

pub const RCODE_OK: u8 = 0;
pub const RCODE_SERVFAIL: u8 = 2;
pub const RCODE_NXDOMAIN: u8 = 3;
pub const RCODE_REFUSED: u8 = 5;

/// A tunnel domain, lower-cased, without the root label.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Zone {
    /// Length-prefixed labels, without the terminating root label.
    pub wire: Vec<u8>,
    pub text: String,
    labels: usize,
}

impl Zone {
    pub fn parse(s: &str) -> Result<Zone, Error> {
        let s = s.trim();
        let s = s.strip_suffix('.').unwrap_or(s).to_ascii_lowercase();
        if s.is_empty() {
            return Err(Error::Zone("empty zone"));
        }
        // Labels are 1-63 printable ASCII characters (SPEC §3.1), so every implementation
        // accepts the same zones and folds their case the same way.
        if !s.bytes().all(|b| (0x21..=0x7E).contains(&b)) {
            return Err(Error::Zone("zone must be printable ASCII"));
        }
        let mut wire = Vec::with_capacity(s.len() + 1);
        let mut labels = 0;
        for l in s.split('.') {
            if l.is_empty() || l.len() > MAX_LABEL {
                return Err(Error::Zone("bad zone"));
            }
            wire.push(l.len() as u8);
            wire.extend_from_slice(l.as_bytes());
            labels += 1;
        }
        let z = Zone {
            wire,
            text: s,
            labels,
        };
        if z.max_payload(MAX_NAME) < 2 + 32 {
            return Err(Error::Zone("zone too long to carry a handshake"));
        }
        Ok(z)
    }

    /// How many bytes fit base32-encoded under the zone in a name of at most name_len
    /// presentation characters.
    pub fn max_payload(&self, name_len: usize) -> usize {
        // The dot before the zone.
        let Some(avail) = name_len.min(MAX_NAME).checked_sub(self.text.len() + 1) else {
            return 0;
        };
        // c chars need ceil(c/63)-1 separating dots.
        let mut c = avail;
        while c > 0 && c + (c - 1) / MAX_LABEL > avail {
            c -= 1;
        }
        c * 5 / 8
    }
}

/// Appends a query of qtype (TXT or AAAA) carrying payload under z.
pub fn put_query(b: &mut Vec<u8>, txn: u16, payload: &[u8], z: &Zone, qtype: u16, edns_size: u16) {
    b.extend_from_slice(&txn.to_be_bytes());
    b.extend_from_slice(&[0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 1]); // RD; QD=1, AR=1
    let mut enc = Vec::with_capacity(base32::encoded_len(payload.len()));
    base32::encode(&mut enc, payload);
    for label in enc.chunks(MAX_LABEL) {
        b.push(label.len() as u8);
        b.extend_from_slice(label);
    }
    b.extend_from_slice(&z.wire);
    b.push(0);
    b.extend_from_slice(&qtype.to_be_bytes());
    b.extend_from_slice(&CLASS_IN.to_be_bytes());
    put_opt(b, edns_size);
}

fn put_opt(b: &mut Vec<u8>, size: u16) {
    b.push(0);
    b.extend_from_slice(&TYPE_OPT.to_be_bytes());
    b.extend_from_slice(&size.to_be_bytes());
    b.extend_from_slice(&[0; 6]);
}

/// A parsed incoming query.
#[derive(Debug, Clone)]
pub struct Query {
    pub txn: u16,
    pub rd: bool,
    /// QNAME through QCLASS, as received.
    pub question: Vec<u8>,
    pub qtype: u16,
    /// The decoded tunnel payload, or None if the name carries none.
    pub payload: Option<Vec<u8>>,
    /// The sender's UDP payload size; 512 without OPT.
    pub edns: usize,
    pub has_opt: bool,
    /// Bytes in the query message, for amplification accounting.
    pub size: usize,
    /// The name is the zone or under it.
    pub in_zone: bool,
    /// The name is the zone itself.
    pub apex: bool,
}

fn u16_at(msg: &[u8], i: usize) -> u16 {
    u16::from_be_bytes([msg[i], msg[i + 1]])
}

/// Parses a query and decodes the tunnel payload under z (SPEC §3.3).
pub fn parse_query(msg: &[u8], z: &Zone) -> Result<Query, Error> {
    if msg.len() < HDR_LEN || msg[2] & 0x80 != 0 || u16_at(msg, 4) != 1 {
        return Err(Error::Dns);
    }
    let mut labels: Vec<&[u8]> = Vec::new();
    let mut i = HDR_LEN;
    loop {
        let n = *msg.get(i).ok_or(Error::Dns)? as usize;
        if n == 0 {
            i += 1;
            break;
        }
        if n > MAX_LABEL || i + 1 + n > msg.len() {
            return Err(Error::Dns);
        }
        labels.push(&msg[i + 1..i + 1 + n]);
        i += 1 + n;
    }
    if i + 4 > msg.len() {
        return Err(Error::Dns);
    }
    let mut q = Query {
        txn: u16_at(msg, 0),
        rd: msg[2] & 0x01 != 0,
        question: msg[HDR_LEN..i + 4].to_vec(),
        qtype: u16_at(msg, i),
        payload: None,
        edns: 512,
        has_opt: false,
        size: msg.len(),
        in_zone: false,
        apex: false,
    };
    i += 4;
    if u16_at(msg, 10) > 0 && i + 11 <= msg.len() && msg[i] == 0 && u16_at(msg, i + 1) == TYPE_OPT {
        q.has_opt = true;
        q.edns = usize::from(u16_at(msg, i + 3)).max(512);
    }
    if labels.len() < z.labels {
        return Ok(q);
    }
    let (sub, tail) = labels.split_at(labels.len() - z.labels);
    let mut w = &z.wire[..];
    for l in tail {
        let n = w[0] as usize;
        if n != l.len() || !w[1..1 + n].eq_ignore_ascii_case(l) {
            return Ok(q);
        }
        w = &w[1 + n..];
    }
    q.in_zone = true;
    q.apex = sub.is_empty();
    if !q.apex {
        q.payload = base32::decode(&sub.concat());
    }
    Ok(q)
}

/// The size of a TXT answer to q, excluding the RDATA.
fn answer_overhead(q: &Query) -> usize {
    HDR_LEN + q.question.len() + 2 + 2 + 2 + 4 + 2 + if q.has_opt { 11 } else { 0 }
}

/// How many payload bytes fit in an answer of at most limit bytes to q (SPEC §3.5).
pub fn capacity(q: &Query, limit: usize) -> usize {
    let room = limit as isize - answer_overhead(q) as isize;
    if q.qtype == TYPE_AAAA {
        let recs = ((room + 12) / AAAA_RR_LEN as isize).min(AAAA_MAX_RECS as isize);
        return (recs * AAAA_CHUNK as isize - 2).max(0) as usize;
    }
    if room <= 1 {
        return 0;
    }
    // Each 255-byte character-string costs one length byte.
    (room - (room + 255) / 256) as usize
}

fn put_header(b: &mut Vec<u8>, q: &Query, rcode: u8, an: u16, ns: u16) {
    b.extend_from_slice(&q.txn.to_be_bytes());
    b.push(0x84 | u8::from(q.rd)); // QR, AA
    b.push(rcode);
    b.extend_from_slice(&[0, 1]);
    b.extend_from_slice(&an.to_be_bytes());
    b.extend_from_slice(&ns.to_be_bytes());
    b.extend_from_slice(&u16::from(q.has_opt).to_be_bytes());
    b.extend_from_slice(&q.question);
}

/// Appends a response to q carrying payload in records of the query's type, or no records if
/// payload is None (SPEC §3.4).
pub fn put_answer(b: &mut Vec<u8>, q: &Query, rcode: u8, payload: Option<&[u8]>) {
    match payload {
        None => put_header(b, q, rcode, 0, 0),
        Some(p) if q.qtype == TYPE_AAAA => {
            let mut data = Vec::with_capacity(2 + p.len());
            data.extend_from_slice(&(p.len() as u16).to_be_bytes());
            data.extend_from_slice(p);
            let recs = data.len().div_ceil(AAAA_CHUNK);
            put_header(b, q, rcode, recs as u16, 0);
            for (i, chunk) in data.chunks(AAAA_CHUNK).enumerate() {
                b.extend_from_slice(&[0xC0, HDR_LEN as u8]);
                b.extend_from_slice(&TYPE_AAAA.to_be_bytes());
                b.extend_from_slice(&CLASS_IN.to_be_bytes());
                b.extend_from_slice(&[0, 0, 0, 0, 0, 16, i as u8]);
                b.extend_from_slice(chunk);
                b.resize(b.len() + AAAA_CHUNK - chunk.len(), 0);
            }
        }
        Some(p) => {
            put_header(b, q, rcode, 1, 0);
            b.extend_from_slice(&[0xC0, HDR_LEN as u8]);
            b.extend_from_slice(&TYPE_TXT.to_be_bytes());
            b.extend_from_slice(&CLASS_IN.to_be_bytes());
            b.extend_from_slice(&[0, 0, 0, 0]); // TTL 0: never cache
            let rdlen = if p.is_empty() {
                1
            } else {
                p.len() + p.len().div_ceil(255)
            };
            b.extend_from_slice(&(rdlen as u16).to_be_bytes());
            if p.is_empty() {
                b.push(0);
            }
            for s in p.chunks(255) {
                b.push(s.len() as u8);
                b.extend_from_slice(s);
            }
        }
    }
    if q.has_opt {
        put_opt(b, EDNS_SIZE);
    }
}

/// Answers an in-zone query that isn't tunnel traffic: NOERROR with no records and the zone's SOA
/// in the authority section, or the SOA itself for an SOA query at the apex (SPEC §3.6).
pub fn put_no_data(b: &mut Vec<u8>, q: &Query, z: &Zone) {
    let soa = q.apex && q.qtype == TYPE_SOA;
    put_header(b, q, RCODE_OK, u16::from(soa), u16::from(!soa));
    b.extend_from_slice(&z.wire);
    b.push(0);
    b.extend_from_slice(&TYPE_SOA.to_be_bytes());
    b.extend_from_slice(&CLASS_IN.to_be_bytes());
    b.extend_from_slice(&60u32.to_be_bytes()); // TTL
    let mut rd = Vec::with_capacity(2 * z.wire.len() + 22);
    for _ in 0..2 {
        rd.extend_from_slice(&z.wire);
        rd.push(0);
    }
    // Serial, refresh, retry, expire, negative TTL.
    for v in [1u32, 3600, 600, 86400, 60] {
        rd.extend_from_slice(&v.to_be_bytes());
    }
    b.extend_from_slice(&(rd.len() as u16).to_be_bytes());
    b.extend_from_slice(&rd);
    if q.has_opt {
        put_opt(b, EDNS_SIZE);
    }
}

/// A parsed response.
#[derive(Debug, Clone)]
pub struct Answer {
    pub txn: u16,
    pub tc: bool,
    pub rcode: u8,
    pub question: Vec<u8>,
    /// The carried payload (TXT strings, or reassembled AAAA chunks).
    pub payload: Vec<u8>,
    /// A carrier record was present.
    pub carried: bool,
}

pub fn parse_answer(msg: &[u8]) -> Result<Answer, Error> {
    if msg.len() < HDR_LEN || msg[2] & 0x80 == 0 || u16_at(msg, 4) != 1 {
        return Err(Error::Dns);
    }
    let an = u16_at(msg, 6);
    let mut i = skip_name(msg, HDR_LEN)?;
    if i + 4 > msg.len() {
        return Err(Error::Dns);
    }
    let mut a = Answer {
        txn: u16_at(msg, 0),
        tc: msg[2] & 0x02 != 0,
        rcode: msg[3] & 0x0F,
        question: msg[HDR_LEN..i + 4].to_vec(),
        payload: Vec::new(),
        carried: false,
    };
    i += 4;
    let mut aaaa: Vec<&[u8]> = Vec::new();
    for _ in 0..an {
        i = skip_name(msg, i)?;
        if i + 10 > msg.len() {
            return Err(Error::Dns);
        }
        let typ = u16_at(msg, i);
        let rdlen = usize::from(u16_at(msg, i + 8));
        i += 10;
        let rd = msg.get(i..i + rdlen).ok_or(Error::Dns)?;
        if typ == TYPE_AAAA && rdlen == 16 {
            aaaa.push(rd);
        }
        if typ == TYPE_TXT {
            a.carried = true;
            let mut s = rd;
            while let Some((&n, rest)) = s.split_first() {
                let n = n as usize;
                if n > rest.len() {
                    return Err(Error::Dns);
                }
                a.payload.extend_from_slice(&rest[..n]);
                s = &rest[n..];
            }
        }
        i += rdlen;
    }
    if !aaaa.is_empty() && !a.carried {
        let mut data = vec![0u8; aaaa.len() * AAAA_CHUNK];
        let mut seen = vec![false; aaaa.len()];
        for rr in &aaaa {
            let k = rr[0] as usize;
            if k >= aaaa.len() || seen[k] {
                return Err(Error::Dns);
            }
            seen[k] = true;
            data[k * AAAA_CHUNK..(k + 1) * AAAA_CHUNK].copy_from_slice(&rr[1..]);
        }
        let n = usize::from(u16_at(&data, 0));
        if 2 + n > data.len() {
            return Err(Error::Dns);
        }
        a.payload = data[2..2 + n].to_vec();
        a.carried = true;
    }
    Ok(a)
}

/// Returns the offset just past the name at i.
pub fn skip_name(msg: &[u8], mut i: usize) -> Result<usize, Error> {
    loop {
        let n = *msg.get(i).ok_or(Error::Dns)? as usize;
        match n {
            0 => return Ok(i + 1),
            _ if n & 0xC0 == 0xC0 => return Ok(i + 2),
            _ if n > MAX_LABEL => return Err(Error::Dns),
            _ => i += 1 + n,
        }
    }
}

}
mod error {
use std::fmt;

/// Errors from parsing and authenticating Soar's wire format.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// A buffer ended before the value it should hold.
    Short,
    /// A malformed frame.
    Frame,
    /// A malformed DNS message.
    Dns,
    /// A zone that can't carry the tunnel.
    Zone(&'static str),
    /// A packet failed authentication.
    Auth,
    /// The server's handshake signature didn't verify.
    BadSignature,
    /// A key exchange produced an all-zero secret (a low-order public key).
    WeakKey,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Short => f.write_str("soar: short buffer"),
            Error::Frame => f.write_str("soar: malformed frame"),
            Error::Dns => f.write_str("soar: malformed DNS message"),
            Error::Zone(why) => write!(f, "soar: {why}"),
            Error::Auth => f.write_str("soar: packet authentication failed"),
            Error::BadSignature => f.write_str("soar: server signature verification failed"),
            Error::WeakKey => f.write_str("soar: low-order key exchange"),
        }
    }
}

impl std::error::Error for Error {}

}
mod frames {
//! Frames (SPEC §6).

use crate::soar::Error;
use crate::soar::ranges::{RangeSet, Span};
use crate::soar::varint::{self, Reader};

pub const PADDING: u8 = 0x00;
pub const PING: u8 = 0x01;
pub const ACK: u8 = 0x02;
pub const RESET_STREAM: u8 = 0x03;
pub const MAX_STREAM_DATA: u8 = 0x04;
pub const CLOSE: u8 = 0x05;
pub const LOST: u8 = 0x06;
pub const OPENED: u8 = 0x07;
pub const STREAM: u8 = 0x08;

const STREAM_FIN: u8 = 0x01;
const STREAM_LEN: u8 = 0x02;
const STREAM_OFF: u8 = 0x04;

/// The most ack ranges an encoder sends; decoders accept up to four times as many.
pub const MAX_ACK_RANGES: usize = 16;
/// The most lost packet numbers an encoder sends; decoders accept up to four times as many.
pub const MAX_LOST_PER_PKT: usize = 32;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Frame<'a> {
    Ping,
    /// Ranges of received packet numbers, ascending.
    Ack(RangeSet),
    ResetStream {
        id: u64,
        code: u64,
    },
    MaxStreamData {
        id: u64,
        max: u64,
    },
    Close {
        code: u64,
    },
    /// Upstream packet numbers that got no usable answer, descending.
    Lost(Vec<u64>),
    Opened {
        id: u64,
    },
    Stream {
        id: u64,
        offset: u64,
        data: &'a [u8],
        fin: bool,
        explicit_len: bool,
    },
}

/// Parses the frames in a packet's plaintext. Stream data borrows from b.
pub fn parse(b: &[u8]) -> Result<Vec<Frame<'_>>, Error> {
    let mut r = Reader::new(b);
    let mut out = Vec::new();
    while !r.b.is_empty() {
        let typ = r.byte()?;
        let f = match typ {
            // Padding runs to the end of the packet.
            PADDING => break,
            PING => Frame::Ping,
            ACK => Frame::Ack(parse_ack(&mut r)?),
            RESET_STREAM => Frame::ResetStream {
                id: r.varint()?,
                code: r.varint()?,
            },
            MAX_STREAM_DATA => Frame::MaxStreamData {
                id: r.varint()?,
                max: r.varint()?,
            },
            CLOSE => Frame::Close { code: r.varint()? },
            LOST => Frame::Lost(parse_lost(&mut r)?),
            OPENED => {
                let id = r.varint()?;
                r.varint()?; // reserved
                Frame::Opened { id }
            }
            t if t & 0xF8 == STREAM => {
                let id = r.varint()?;
                let offset = if t & STREAM_OFF != 0 { r.varint()? } else { 0 };
                let n = if t & STREAM_LEN != 0 {
                    r.varint()?
                } else {
                    r.b.len() as u64
                };
                let data = r.bytes(usize::try_from(n).map_err(|_| Error::Short)?)?;
                Frame::Stream {
                    id,
                    offset,
                    data,
                    fin: t & STREAM_FIN != 0,
                    explicit_len: t & STREAM_LEN != 0,
                }
            }
            _ => return Err(Error::Frame),
        };
        out.push(f);
    }
    Ok(out)
}

fn parse_ack(r: &mut Reader<'_>) -> Result<RangeSet, Error> {
    let n = r.varint()?;
    if n == 0 || n > (MAX_ACK_RANGES * 4) as u64 {
        return Err(Error::Frame);
    }
    let mut spans = Vec::with_capacity(n as usize);
    let mut lo = 0u64;
    for i in 0..n {
        let hi = if i == 0 {
            r.varint()? + 1
        } else {
            let gap = r.varint()?;
            if gap + 1 >= lo {
                return Err(Error::Frame);
            }
            lo - gap - 1
        };
        let len = r.varint()? + 1;
        if len > hi {
            return Err(Error::Frame);
        }
        lo = hi - len;
        spans.push(Span { lo, hi });
    }
    spans.reverse();
    Ok(RangeSet(spans))
}

fn parse_lost(r: &mut Reader<'_>) -> Result<Vec<u64>, Error> {
    let n = r.varint()?;
    if n > (MAX_LOST_PER_PKT * 4) as u64 {
        return Err(Error::Frame);
    }
    let mut pns: Vec<u64> = Vec::with_capacity(n as usize);
    for i in 0..n {
        let mut v = r.varint()?;
        if i > 0 {
            let prev = pns[pns.len() - 1];
            if v + 1 > prev {
                return Err(Error::Frame);
            }
            v = prev - v - 1;
        }
        pns.push(v);
    }
    Ok(pns)
}

/// Encodes up to MAX_ACK_RANGES of the highest spans in rs.
pub fn put_ack(b: &mut Vec<u8>, rs: &RangeSet) {
    let n = rs.len().min(MAX_ACK_RANGES);
    b.push(ACK);
    varint::put(b, n as u64);
    let mut prev_lo = 0;
    for (i, s) in rs.0.iter().rev().take(n).enumerate() {
        varint::put(b, if i == 0 { s.hi - 1 } else { prev_lo - s.hi - 1 });
        varint::put(b, s.hi - s.lo - 1);
        prev_lo = s.lo;
    }
}

pub fn ack_len(rs: &RangeSet) -> usize {
    let mut b = Vec::with_capacity(64);
    put_ack(&mut b, rs);
    b.len()
}

/// Encodes pns, which must be distinct and descending.
pub fn put_lost(b: &mut Vec<u8>, pns: &[u64]) {
    b.push(LOST);
    varint::put(b, pns.len() as u64);
    for (i, &pn) in pns.iter().enumerate() {
        varint::put(b, if i == 0 { pn } else { pns[i - 1] - pn - 1 });
    }
}

pub fn put_reset(b: &mut Vec<u8>, id: u64, code: u64) {
    b.push(RESET_STREAM);
    varint::put(b, id);
    varint::put(b, code);
}

pub fn put_max_stream_data(b: &mut Vec<u8>, id: u64, max: u64) {
    b.push(MAX_STREAM_DATA);
    varint::put(b, id);
    varint::put(b, max);
}

pub fn put_close(b: &mut Vec<u8>, code: u64) {
    b.push(CLOSE);
    varint::put(b, code);
}

pub fn put_opened(b: &mut Vec<u8>, id: u64) {
    b.push(OPENED);
    varint::put(b, id);
    varint::put(b, 0);
}

/// The size of a STREAM frame header that carries an explicit length.
pub fn stream_header_len(id: u64, offset: u64, n: usize) -> usize {
    let off = if offset > 0 { varint::len(offset) } else { 0 };
    1 + varint::len(id) + varint::len(n as u64) + off
}

/// Encodes a STREAM frame; `explicit_len` false lets its data run to the end of the packet.
pub fn put_stream(
    b: &mut Vec<u8>,
    id: u64,
    offset: u64,
    data: &[u8],
    fin: bool,
    explicit_len: bool,
) {
    let mut t = STREAM;
    if offset > 0 {
        t |= STREAM_OFF;
    }
    if explicit_len {
        t |= STREAM_LEN;
    }
    if fin {
        t |= STREAM_FIN;
    }
    b.push(t);
    varint::put(b, id);
    if offset > 0 {
        varint::put(b, offset);
    }
    if explicit_len {
        varint::put(b, data.len() as u64);
    }
    b.extend_from_slice(data);
}

impl Frame<'_> {
    #[cfg(test)]
    pub fn put(&self, b: &mut Vec<u8>) {
        match self {
            Frame::Ping => b.push(PING),
            Frame::Ack(rs) => put_ack(b, rs),
            Frame::ResetStream { id, code } => put_reset(b, *id, *code),
            Frame::MaxStreamData { id, max } => put_max_stream_data(b, *id, *max),
            Frame::Close { code } => put_close(b, *code),
            Frame::Lost(pns) => put_lost(b, pns),
            Frame::Opened { id } => put_opened(b, *id),
            Frame::Stream {
                id,
                offset,
                data,
                fin,
                explicit_len,
            } => put_stream(b, *id, *offset, data, *fin, *explicit_len),
        }
    }

    /// Whether the frame asks for an acknowledgement.
    pub fn ack_eliciting(&self) -> bool {
        !matches!(self, Frame::Ack(_) | Frame::Lost(_))
    }
}

}
mod ranges {
/// The half-open interval `[lo, hi)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Span {
    pub lo: u64,
    pub hi: u64,
}

/// A sorted set of disjoint, non-adjacent spans.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RangeSet(pub Vec<Span>);

impl RangeSet {
    pub fn add(&mut self, mut lo: u64, mut hi: u64) {
        if lo >= hi {
            return;
        }
        let rs = &mut self.0;
        // The first span that could touch [lo, hi).
        let i = rs.iter().position(|r| r.hi >= lo).unwrap_or(rs.len());
        let mut j = i;
        while j < rs.len() && rs[j].lo <= hi {
            lo = lo.min(rs[j].lo);
            hi = hi.max(rs[j].hi);
            j += 1;
        }
        rs.splice(i..j, [Span { lo, hi }]);
    }

    pub fn remove(&mut self, lo: u64, hi: u64) {
        if lo >= hi {
            return;
        }
        let mut out = Vec::with_capacity(self.0.len() + 1);
        for &r in &self.0 {
            if r.hi <= lo || r.lo >= hi {
                out.push(r);
                continue;
            }
            if r.lo < lo {
                out.push(Span { lo: r.lo, hi: lo });
            }
            if r.hi > hi {
                out.push(Span { lo: hi, hi: r.hi });
            }
        }
        self.0 = out;
    }

    pub fn contains(&self, v: u64) -> bool {
        self.0.iter().take_while(|r| v >= r.lo).any(|r| v < r.hi)
    }

    /// The end of the span containing v, or v if none does.
    pub fn covered_from(&self, v: u64) -> u64 {
        self.0
            .iter()
            .find(|r| r.lo <= v && v < r.hi)
            .map_or(v, |r| r.hi)
    }

    /// Drops everything below v.
    pub fn trim_below(&mut self, v: u64) {
        if v > 0 {
            self.remove(0, v);
        }
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn add_remove_contains() {
        let mut s = RangeSet::default();
        s.add(5, 10);
        s.add(0, 3);
        s.add(3, 5);
        assert_eq!(s.0, [Span { lo: 0, hi: 10 }]);
        s.add(20, 30);
        s.remove(2, 25);
        assert_eq!(s.0, [Span { lo: 0, hi: 2 }, Span { lo: 25, hi: 30 }]);
        assert!(s.contains(1) && !s.contains(2) && s.contains(29));
        assert_eq!(s.covered_from(0), 2);
    }
}

}
mod session {
//! The transport-independent half of a tunnel endpoint: streams, packet numbers, acknowledgement
//! and retransmission (SPEC §7, §8). It does no I/O and reads no clock: callers pass the time in,
//! and drain [`Event`]s to learn what changed.

use std::collections::{HashMap, VecDeque};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use crate::soar::crypto::{MIN_PLAIN, PacketCipher};
use crate::soar::frames::{self, Frame, MAX_ACK_RANGES, MAX_LOST_PER_PKT};
use crate::soar::ranges::RangeSet;
use crate::soar::stream::{Stream, StreamError};

/// Bounds per-stream memory.
#[derive(Debug, Clone, Copy)]
pub struct StreamConfig {
    /// Receive window per stream.
    pub stream_window: u64,
    /// Bytes the app may buffer per stream.
    pub send_buffer: usize,
    pub max_streams: usize,
}

/// A peer can't make us queue control frames without bound: past this many queued, the session
/// ends (see queue_ctrl), since dropping one could stall a stream for good.
const MAX_CTRL_QUEUE: usize = 1024;
/// Caps max_streams, client and server alike. A stream queues at most three control frames (a
/// window grant, OPENED, RESET), so this many fit the control queue with room to spare, and only
/// a misbehaving peer can overflow it.
pub(crate) const MAX_STREAMS_CAP: usize = MAX_CTRL_QUEUE / 4;
/// Caps the server's loss timeout, so a path that stops answering is still noticed.
const MAX_LOSS_TIMEOUT: Duration = Duration::from_secs(10);
/// How long a lost packet's send time is kept for a late ack. An ack later than this would only
/// push the loss timeout to its cap, which a slightly earlier one does already.
const LATE_ACK_WINDOW: Duration = Duration::from_secs(20);
/// Caps an RTT sample from a lost packet's late ack.
const MAX_LATE_SAMPLE: Duration = Duration::from_secs(5);
const _: () = assert!(
    3 * MAX_STREAMS_CAP < MAX_CTRL_QUEUE,
    "capped streams could fill the queue"
);
/// How far below the largest received packet number duplicates are still recognized.
const REPLAY_WINDOW: u64 = 1 << 14;

/// A retransmittable control frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Ctrl {
    pub typ: u8,
    pub id: u64,
    pub val: u64,
}

impl Ctrl {
    fn put(&self, b: &mut Vec<u8>) {
        match self.typ {
            frames::CLOSE => frames::put_close(b, self.val),
            frames::OPENED => frames::put_opened(b, self.id),
            frames::RESET_STREAM => frames::put_reset(b, self.id, self.val),
            _ => frames::put_max_stream_data(b, self.id, self.val),
        }
    }

    fn encoded_len(&self) -> usize {
        let mut b = Vec::with_capacity(20);
        self.put(&mut b);
        b.len()
    }
}

#[derive(Debug, Clone, Copy)]
struct SentRange {
    id: u64,
    lo: u64,
    hi: u64,
    fin: bool,
}

#[derive(Debug)]
struct SentPkt {
    at: Instant,
    streams: Vec<SentRange>,
    ctrls: Vec<Ctrl>,
    /// Ack ranges this packet conveyed.
    ack: RangeSet,
    /// Lost packet numbers this packet reported.
    lost: Vec<u64>,
    /// Server: the upstream packet number this packet answered.
    reply_to: u64,
}

/// What changed in a session, for whoever drives it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Event {
    /// Server: the peer opened a stream.
    Accepted(u64),
    /// A stream has data, EOF or an error to read.
    Readable(u64),
    /// A stream has send-buffer room again.
    Writable(u64),
    /// Client: the server reached the stream's destination.
    Opened(u64),
    /// A stream ended abnormally.
    Aborted(u64),
    /// The session ended.
    Closed,
}

/// The result of a read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Read {
    Data(usize),
    Eof,
    WouldBlock,
    Err(StreamError),
}

/// A shared cap on streams across sessions.
#[derive(Debug, Default)]
pub struct StreamSlots {
    used: AtomicUsize,
    max: usize,
}

impl StreamSlots {
    pub fn new(max: usize) -> Arc<StreamSlots> {
        Arc::new(StreamSlots {
            used: AtomicUsize::new(0),
            max,
        })
    }

    fn take(&self) -> bool {
        let mut n = self.used.load(Ordering::Acquire);
        while n < self.max {
            match self
                .used
                .compare_exchange_weak(n, n + 1, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return true,
                Err(now) => n = now,
            }
        }
        false
    }

    /// Gives a slot back. Saturates at zero: an accounting slip must never wrap the count,
    /// which would refuse every stream in every session from then on.
    fn release(&self) {
        let mut n = self.used.load(Ordering::Acquire);
        while n > 0 {
            match self
                .used
                .compare_exchange_weak(n, n - 1, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return,
                Err(now) => n = now,
            }
        }
    }

    pub fn used(&self) -> usize {
        self.used.load(Ordering::Acquire)
    }
}

#[derive(Debug)]
pub struct Session {
    cfg: StreamConfig,
    client: bool,
    pub(crate) seal: PacketCipher,
    pub(crate) open: PacketCipher,

    pub(crate) next_pn: u64,
    sent: HashMap<u64, SentPkt>,
    /// Server: smoothed time from sending a packet to its ack.
    ack_rtt: Option<Duration>,
    /// Server: when each packet declared lost was sent, so a late ack of one still yields an RTT
    /// sample. Kept for LATE_ACK_WINDOW.
    lost_sent: HashMap<u64, Instant>,

    /// Peer packet numbers received, for dedup (trimmed below a window).
    recvd: RangeSet,
    pub(crate) largest_recv: u64,
    pub(crate) have_recv: bool,
    /// Client: downstream packet numbers the server hasn't been told about.
    pub(crate) to_ack: RangeSet,
    /// Client: upstream packet numbers to report lost.
    pub(crate) lost_q: Vec<u64>,
    /// Server: upstream packet number → the downstream packet that answered it.
    reply_of: HashMap<u64, u64>,
    /// The last received packet carried stream or control frames.
    pub(crate) rx_data: bool,

    streams: HashMap<u64, Stream>,
    /// Server: one past the highest stream id the client has used.
    peer_next: u64,
    /// Server: ids below peer_next not yet opened (reordered opens).
    peer_gaps: RangeSet,
    next_stream_id: u64,
    /// Stream ids in round-robin order.
    rr: VecDeque<u64>,
    ctrl_q: VecDeque<Ctrl>,

    closed: bool,
    events: VecDeque<Event>,
    slots: Option<Arc<StreamSlots>>,
    /// Server: upstream packet numbers the client reported lost that had no recorded reply.
    pub(crate) lost_unknown: Vec<u64>,
}

impl Session {
    pub fn new(client: bool, cfg: StreamConfig, seal: PacketCipher, open: PacketCipher) -> Session {
        Session {
            cfg,
            client,
            seal,
            open,
            next_pn: 0,
            sent: HashMap::new(),
            ack_rtt: None,
            lost_sent: HashMap::new(),
            recvd: RangeSet::default(),
            largest_recv: 0,
            have_recv: false,
            to_ack: RangeSet::default(),
            lost_q: Vec::new(),
            reply_of: HashMap::new(),
            rx_data: false,
            streams: HashMap::new(),
            peer_next: 0,
            peer_gaps: RangeSet::default(),
            next_stream_id: 0,
            rr: VecDeque::new(),
            ctrl_q: VecDeque::new(),
            closed: false,
            events: VecDeque::new(),
            slots: None,
            lost_unknown: Vec::new(),
        }
    }

    /// Counts the peer's streams against a cap shared with other sessions.
    pub fn set_slots(&mut self, slots: Arc<StreamSlots>) {
        self.slots = Some(slots);
    }

    pub fn poll_event(&mut self) -> Option<Event> {
        self.events.pop_front()
    }

    pub fn is_closed(&self) -> bool {
        self.closed
    }

    pub fn stream_count(&self) -> usize {
        self.streams.len()
    }

    pub(crate) fn queue_ctrl(&mut self, c: Ctrl) {
        if c.typ == frames::MAX_STREAM_DATA
            && let Some(q) = self
                .ctrl_q
                .iter_mut()
                .find(|q| q.typ == frames::MAX_STREAM_DATA && q.id == c.id)
        {
            q.val = q.val.max(c.val);
            return;
        }
        // The same frame already waiting (a second RESET or OPENED for a stream) adds nothing.
        if self.ctrl_q.contains(&c) {
            return;
        }
        // Callers update their state as if the frame will go out (a read raises rmax before
        // its MAX_STREAM_DATA), so dropping one would stall a stream for good. Legitimate
        // traffic stays far below the cap: grants coalesce per stream, and each stream has
        // one OPENED and one RESET at most. Only a misbehaving peer fills it (say, opening
        // stream after stream past the limit, each refused with a RESET), so end the session.
        if self.ctrl_q.len() >= MAX_CTRL_QUEUE {
            self.close("soar: control frame queue overflow");
            return;
        }
        self.ctrl_q.push_back(c);
    }

    /// Sends the receive window if it's larger than the initial one.
    fn advertise(&mut self, id: u64) {
        let st = self.streams.get_mut(&id).expect("advertise a live stream");
        if st.rwin > st.rmax {
            st.rmax = st.rwin;
            let c = Ctrl {
                typ: frames::MAX_STREAM_DATA,
                id,
                val: st.rmax,
            };
            self.queue_ctrl(c);
        }
    }

    /// Client: opens a stream whose first bytes name its destination (SPEC §8.2).
    pub fn open_stream(&mut self, addr: &str) -> Result<u64, StreamError> {
        if self.closed {
            return Err(StreamError::SessionClosed);
        }
        if addr.is_empty() || addr.len() > 255 || self.streams.len() >= self.cfg.max_streams {
            return Err(StreamError::Closed);
        }
        let id = self.next_stream_id;
        self.next_stream_id += 1;
        let mut st = Stream::new(self.cfg.stream_window, self.cfg.send_buffer);
        st.sbuf.push_back(addr.len() as u8);
        st.sbuf.extend(addr.as_bytes());
        st.spending.add(0, st.sbuf.len() as u64);
        self.streams.insert(id, st);
        self.advertise(id);
        // Advertising can overflow the control queue and end the session.
        if self.closed {
            return Err(StreamError::SessionClosed);
        }
        self.rr.push_back(id);
        Ok(id)
    }

    /// Forgets a stream once both directions are finished.
    fn maybe_remove(&mut self, id: u64) {
        let Some(st) = self.streams.get(&id) else {
            return;
        };
        if st.held || !st.done_sending() || !st.done_receiving() {
            return;
        }
        if st.rclosed && !st.rfin && !st.reset {
            // We stopped reading before the peer finished: tell it to stop sending.
            self.queue_ctrl(Ctrl {
                typ: frames::RESET_STREAM,
                id,
                val: 0,
            });
        }
        // The RESET above can overflow the control queue and end the session, which already
        // released every stream's slot: release this one only if it's still here to remove.
        if self.streams.remove(&id).is_some()
            && !self.client
            && let Some(s) = &self.slots
        {
            s.release();
        }
        self.rr.retain(|&x| x != id);
    }

    /// Ends the session, aborting its streams. The reason documents the call site.
    pub fn close(&mut self, _reason: &str) {
        if self.closed {
            return;
        }
        self.closed = true;
        for (id, mut st) in self.streams.drain() {
            st.abort(StreamError::SessionClosed);
            if !self.client
                && let Some(s) = &self.slots
            {
                s.release();
            }
            self.events.push_back(Event::Aborted(id));
        }
        self.rr.clear();
        self.events.push_back(Event::Closed);
    }

    fn abort_stream(&mut self, id: u64, err: StreamError) {
        if let Some(st) = self.streams.get_mut(&id) {
            st.abort(err);
            self.events.push_back(Event::Aborted(id));
        }
    }

    /// Processes an authenticated packet's frames. Returns whether the packet was new.
    pub fn receive(&mut self, pn: u64, payload: &[u8], now: Instant) -> bool {
        // recvd only remembers the last REPLAY_WINDOW pns, so anything older is refused outright.
        if self.recvd.contains(pn) || (self.have_recv && pn + REPLAY_WINDOW < self.largest_recv) {
            // A duplicate (a resolver's retry) isn't reapplied, but its frames still say whether
            // it carried data, which decides whether the server may hold it (SPEC §7.2).
            if let Ok(fs) = frames::parse(payload)
                && fs
                    .iter()
                    .any(|f| !matches!(f, Frame::Ack(_) | Frame::Lost(_) | Frame::Ping))
            {
                self.rx_data = true;
            }
            return false;
        }
        self.recvd.add(pn, pn + 1);
        if !self.have_recv || pn > self.largest_recv {
            self.largest_recv = pn;
            self.have_recv = true;
        }
        if self.largest_recv > REPLAY_WINDOW {
            self.recvd.trim_below(self.largest_recv - REPLAY_WINDOW);
        }
        let mut eliciting = false;
        let result = frames::parse(payload)
            .map_err(|e| e.to_string())
            .and_then(|fs| {
                for f in &fs {
                    if f.ack_eliciting() {
                        eliciting = true;
                    }
                    if !matches!(f, Frame::Ack(_) | Frame::Lost(_) | Frame::Ping) {
                        self.rx_data = true;
                    }
                    self.on_frame(f, now)?;
                }
                Ok(())
            });
        // Ack only packets that carry something (SPEC §7.3): acking an empty answer to an idle
        // poll would need a query, whose empty answer would need an ack, and so on forever.
        if self.client && eliciting {
            self.to_ack.add(pn, pn + 1);
            let n = self.to_ack.len();
            if n > MAX_ACK_RANGES {
                self.to_ack.0.drain(..n - MAX_ACK_RANGES);
            }
        }
        if let Err(e) = result {
            self.close(&e);
        }
        true
    }

    fn on_frame(&mut self, f: &Frame<'_>, now: Instant) -> Result<(), String> {
        match f {
            Frame::Ping => {}
            Frame::Ack(rs) => self.on_ack(rs, now),
            Frame::Lost(pns) => {
                for &up in pns {
                    if let Some(down) = self.reply_of.remove(&up) {
                        self.declare_lost(down);
                    } else if !self.client {
                        self.lost_unknown.push(up);
                    }
                }
            }
            &Frame::ResetStream { id, .. } => {
                if let Some(st) = self.streams.get_mut(&id) {
                    // The peer stopped: abort our sending; keep data it already delivered.
                    if st.rfin && st.rcontig() == st.rfin_off {
                        st.sbuf.clear();
                        st.spending = RangeSet::default();
                        st.sacked = RangeSet::default();
                        st.sfin = true;
                        st.saborted = true;
                        st.dead = true;
                        self.events.push_back(Event::Readable(id));
                        self.events.push_back(Event::Writable(id));
                    } else {
                        self.abort_stream(id, StreamError::Reset);
                    }
                    self.maybe_remove(id);
                }
            }
            &Frame::MaxStreamData { id, max } => {
                if let Some(st) = self.peer_stream(id)
                    && max > st.smax
                {
                    st.smax = max;
                }
            }
            &Frame::Opened { id } => {
                if self.client
                    && let Some(st) = self.streams.get_mut(&id)
                    && !st.opened
                {
                    st.opened = true;
                    self.events.push_back(Event::Opened(id));
                }
            }
            &Frame::Close { code } => {
                self.close(&format!("soar: session closed by peer (code {code})"))
            }
            &Frame::Stream {
                id,
                offset,
                data,
                fin,
                ..
            } => {
                let Some(st) = self.peer_stream(id) else {
                    return Ok(());
                };
                if st.on_data(offset, data, fin)? {
                    self.events.push_back(Event::Readable(id));
                }
                self.maybe_remove(id);
            }
        }
        Ok(())
    }

    /// Returns stream id, accepting it if the peer is opening it.
    fn peer_stream(&mut self, id: u64) -> Option<&mut Stream> {
        if self.streams.contains_key(&id) {
            return self.streams.get_mut(&id);
        }
        // A closed session already released its streams; accepting more would leak them.
        if self.closed || self.client {
            return None;
        }
        // Clients open ids in order, so a window around the highest seen bounds what we track: an id
        // below it opens only if it was skipped (its first packet arrived late), else it's closed.
        let max = self.cfg.max_streams as u64;
        if id >= self.peer_next + max {
            return None;
        }
        if id < self.peer_next {
            if !self.peer_gaps.contains(id) {
                return None;
            }
            self.peer_gaps.remove(id, id + 1);
        } else {
            self.peer_gaps.add(self.peer_next, id);
            self.peer_next = id + 1;
            let floor = self.peer_next - self.peer_next.min(2 * max);
            if floor > 0 {
                self.peer_gaps.trim_below(floor);
            }
        }
        let refuse = self.streams.len() >= self.cfg.max_streams
            || self.slots.as_ref().is_some_and(|s| !s.take());
        if refuse {
            self.queue_ctrl(Ctrl {
                typ: frames::RESET_STREAM,
                id,
                val: 0,
            });
            return None;
        }
        self.streams.insert(
            id,
            Stream::new(self.cfg.stream_window, self.cfg.send_buffer),
        );
        self.advertise(id);
        // Advertising can overflow the control queue and end the session, taking this stream
        // with it: there's nothing to accept.
        if self.closed {
            return None;
        }
        self.rr.push_back(id);
        self.events.push_back(Event::Accepted(id));
        self.streams.get_mut(&id)
    }

    /// Handles the client's acknowledgement of downstream packets, then declares lost any packet a
    /// later-sent acked one overtook by more than 9/8 of the ack RTT (RFC 9002 §6.1).
    fn on_ack(&mut self, rs: &RangeSet, now: Instant) {
        // A packet declared lost may still be acked. Its data went out again under a new pn, so
        // the ack can only be for this send, and without the sample a path whose every ack takes
        // longer than the base timeout would never raise loss_timeout. Clamped at
        // MAX_LATE_SAMPLE, which already takes loss_timeout to its cap, so one very late ack
        // can't hold up the 9/8 rule.
        let late: Vec<u64> = self
            .lost_sent
            .keys()
            .copied()
            .filter(|&pn| rs.contains(pn))
            .collect();
        for pn in late {
            let at = self.lost_sent.remove(&pn).expect("listed");
            self.sample_ack_rtt(now.saturating_duration_since(at).min(MAX_LATE_SAMPLE));
        }
        let acked: Vec<u64> = self
            .sent
            .keys()
            .copied()
            .filter(|&pn| rs.contains(pn))
            .collect();
        let Some(&largest) = acked.iter().max() else {
            return;
        };
        for pn in acked {
            let p = self.sent.remove(&pn).expect("listed");
            self.sample_ack_rtt(now.saturating_duration_since(p.at));
            self.apply_acked(pn, p);
        }
        // RFC 9002's time threshold. Its packet threshold is left out on purpose: answers arrive
        // over several resolvers, where three later acks is ordinary reordering, not loss.
        let rtt = self.ack_rtt.unwrap_or_default();
        let lost: Vec<u64> = self
            .sent
            .iter()
            .filter(|&(&pn, p)| pn < largest && now.saturating_duration_since(p.at) > rtt * 9 / 8)
            .map(|(&pn, _)| pn)
            .collect();
        for pn in lost {
            self.declare_lost(pn);
        }
    }

    fn sample_ack_rtt(&mut self, sample: Duration) {
        self.ack_rtt = Some(match self.ack_rtt {
            None => sample,
            Some(r) => (7 * r + sample) / 8,
        });
    }

    /// Client: the upstream packet pn was delivered (its query was answered).
    pub(crate) fn acked(&mut self, pn: u64) {
        if let Some(p) = self.sent.remove(&pn) {
            self.apply_acked(pn, p);
        }
    }

    fn apply_acked(&mut self, pn: u64, p: SentPkt) {
        if self.reply_of.get(&p.reply_to) == Some(&pn) {
            self.reply_of.remove(&p.reply_to);
        }
        for r in &p.streams {
            if let Some(st) = self.streams.get_mut(&r.id) {
                if st.on_acked(r.lo, r.hi, r.fin) {
                    self.events.push_back(Event::Writable(r.id));
                }
                self.maybe_remove(r.id);
            }
        }
        for a in &p.ack.0 {
            self.to_ack.remove(a.lo, a.hi);
        }
    }

    /// Whether a sent packet still carries stream or control frames. Ack- and lost-only packets
    /// are tracked for re-conveying but don't justify a query on their own.
    pub(crate) fn data_in_flight(&self) -> bool {
        self.sent
            .values()
            .any(|p| !p.streams.is_empty() || !p.ctrls.is_empty())
    }

    /// Requeues a lost packet's contents.
    pub(crate) fn declare_lost(&mut self, pn: u64) {
        let Some(p) = self.sent.remove(&pn) else {
            return;
        };
        if !self.client {
            self.lost_sent.insert(pn, p.at); // pruned by expire_unacked, which only the server runs
        }
        if self.reply_of.get(&p.reply_to) == Some(&pn) {
            self.reply_of.remove(&p.reply_to);
        }
        for r in &p.streams {
            if let Some(st) = self.streams.get_mut(&r.id) {
                st.on_lost(r.lo, r.hi, r.fin);
            }
        }
        for c in p.ctrls {
            if c.typ == frames::MAX_STREAM_DATA
                && self.streams.get(&c.id).is_none_or(|st| st.rmax != c.val)
            {
                continue; // superseded
            }
            self.queue_ctrl(c);
        }
        // Ack ranges this packet carried still need conveying, if they're recent.
        for a in &p.ack.0 {
            if self.recvd.contains(a.lo) {
                self.to_ack.add(a.lo, a.hi);
            }
        }
        self.lost_q.extend(p.lost);
    }

    /// How long a downstream packet may go unacknowledged before it's declared lost: base, or
    /// twice the smoothed ack RTT on a path slower than that. A fixed timeout below a slow path's
    /// round trip would declare every packet lost before its ack could arrive, and resend each one
    /// for nothing.
    fn loss_timeout(&self, base: Duration) -> Duration {
        base.max((2 * self.ack_rtt.unwrap_or_default()).min(MAX_LOSS_TIMEOUT))
    }

    /// Declares lost every packet unacknowledged for loss_timeout(base), and forgets lost
    /// packets too old for a late ack to matter.
    pub(crate) fn expire_unacked(&mut self, now: Instant, base: Duration) {
        let limit = self.loss_timeout(base);
        let old: Vec<u64> = self
            .sent
            .iter()
            .filter(|(_, p)| now.saturating_duration_since(p.at) > limit)
            .map(|(&pn, _)| pn)
            .collect();
        for pn in old {
            self.declare_lost(pn);
        }
        self.lost_sent
            .retain(|_, at| now.saturating_duration_since(*at) <= LATE_ACK_WINDOW);
    }

    /// Makes a just-built packet's stream data pending again so the next packet carries a copy:
    /// the tail of a transfer is duplicated rather than waiting out a loss.
    pub(crate) fn requeue(&mut self, pn: u64) -> bool {
        let Some(p) = self.sent.get(&pn) else {
            return false;
        };
        let mut any = false;
        for r in &p.streams {
            let Some(st) = self.streams.get_mut(&r.id) else {
                continue;
            };
            if st.reset {
                continue;
            }
            if r.lo < r.hi {
                st.spending.add(r.lo.max(st.sbase), r.hi);
                any = true;
            }
            if r.fin && !st.sfin_acked {
                st.sfin_sent = false;
                any = true;
            }
        }
        any
    }

    /// Whether a packet carries stream data, by number.
    pub(crate) fn carries_streams(&self, pn: u64) -> bool {
        self.sent.get(&pn).is_some_and(|p| !p.streams.is_empty())
    }

    /// Whether control frames are waiting to be sent.
    pub(crate) fn ctrl_pending(&self) -> bool {
        !self.ctrl_q.is_empty()
    }

    /// Whether anything other than acks is waiting to be sent.
    pub fn has_data(&self) -> bool {
        !self.ctrl_q.is_empty()
            || !self.lost_q.is_empty()
            || self
                .rr
                .iter()
                .any(|id| self.streams.get(id).is_some_and(Stream::wants_send))
    }

    /// An estimate of the stream bytes waiting to be sent.
    pub(crate) fn pending_bytes(&self) -> usize {
        self.streams
            .values()
            .flat_map(|st| {
                st.spending
                    .0
                    .iter()
                    .filter(|r| r.lo < st.smax)
                    .map(|r| (r.hi.min(st.smax) - r.lo) as usize)
            })
            .sum()
    }

    /// Appends a packet's frames to b, up to budget bytes, and records it as sent. It always
    /// produces at least MIN_PLAIN bytes. Returns the packet number, whether it carries stream or
    /// control frames, and whether it was recorded (it carries anything worth tracking).
    pub(crate) fn build(
        &mut self,
        b: &mut Vec<u8>,
        budget: usize,
        now: Instant,
        reply_to: u64,
    ) -> (u64, bool, bool) {
        let start = b.len();
        let room = |b: &Vec<u8>| budget.saturating_sub(b.len() - start);
        let pn = self.next_pn;
        self.next_pn += 1;
        let mut p = SentPkt {
            at: now,
            streams: Vec::new(),
            ctrls: Vec::new(),
            ack: RangeSet::default(),
            lost: Vec::new(),
            reply_to,
        };
        let mut data = false;

        // Control frames first: they unblock the peer.
        while let Some(&c) = self.ctrl_q.front() {
            if c.encoded_len() > room(b) {
                break;
            }
            c.put(b);
            p.ctrls.push(c);
            self.ctrl_q.pop_front();
            data = true;
        }
        if !self.lost_q.is_empty() && room(b) > 4 {
            self.lost_q.sort_unstable_by(|a, b| b.cmp(a));
            self.lost_q.dedup();
            let mut n = self.lost_q.len().min(MAX_LOST_PER_PKT);
            while n > 0 && {
                let mut t = Vec::new();
                frames::put_lost(&mut t, &self.lost_q[..n]);
                t.len() > room(b)
            } {
                n -= 1;
            }
            if n > 0 {
                frames::put_lost(b, &self.lost_q[..n]);
                p.lost = self.lost_q.drain(..n).collect();
            }
        }
        if self.client && !self.to_ack.is_empty() {
            let mut rs = self.to_ack.clone();
            while !rs.is_empty() && frames::ack_len(&rs) > room(b) {
                rs.0.remove(0);
            }
            if !rs.is_empty() {
                frames::put_ack(b, &rs);
                p.ack = rs;
            }
        }
        // Stream data, round-robin across streams so one bulk transfer can't starve the rest.
        let mut i = 0;
        while i < self.rr.len() && room(b) > 3 {
            i += 1;
            let id = self.rr.pop_front().expect("nonempty");
            self.rr.push_back(id);
            let Some(st) = self.streams.get_mut(&id) else {
                continue;
            };
            while st.wants_send() && room(b) > 3 {
                let Some(r) = st.spending.0.first().copied() else {
                    // A bare FIN.
                    let off = st.send_end();
                    if frames::stream_header_len(id, off, 0) > room(b) {
                        break;
                    }
                    frames::put_stream(b, id, off, &[], true, true);
                    st.sfin_sent = true;
                    p.streams.push(SentRange {
                        id,
                        lo: off,
                        hi: off,
                        fin: true,
                    });
                    data = true;
                    break;
                };
                let mut hi = r.hi.min(st.smax);
                let hdr = frames::stream_header_len(id, r.lo, (hi - r.lo) as usize);
                if hdr >= room(b) {
                    break;
                }
                hi = hi.min(r.lo + (room(b) - hdr) as u64);
                let fin = st.sfin && !st.sfin_acked && hi == st.send_end();
                let (from, to) = ((r.lo - st.sbase) as usize, (hi - st.sbase) as usize);
                let chunk: Vec<u8> = st.sbuf.range(from..to).copied().collect();
                frames::put_stream(b, id, r.lo, &chunk, fin, true);
                st.spending.remove(r.lo, hi);
                if fin {
                    st.sfin_sent = true;
                }
                p.streams.push(SentRange {
                    id,
                    lo: r.lo,
                    hi,
                    fin,
                });
                data = true;
            }
        }
        while b.len() - start < MIN_PLAIN {
            b.push(frames::PADDING);
        }
        let tracked = data || !p.ack.is_empty() || !p.lost.is_empty();
        if tracked {
            if !self.client {
                self.reply_of.insert(reply_to, pn);
            }
            self.sent.insert(pn, p);
        }
        (pn, data, tracked)
    }

    // The stream API, for whoever relays a stream's bytes.

    /// Reads from stream id into buf.
    pub fn read(&mut self, id: u64, buf: &mut [u8]) -> Read {
        let Some(st) = self.streams.get_mut(&id) else {
            return Read::Err(if self.closed {
                StreamError::SessionClosed
            } else {
                StreamError::Closed
            });
        };
        if !st.rbuf.is_empty() {
            let n = buf.len().min(st.rbuf.len());
            for (d, s) in buf.iter_mut().zip(st.rbuf.drain(..n)) {
                *d = s;
            }
            st.rread += n as u64;
            // Re-advertise once half the window has been consumed. Limits only ever grow: the
            // peer keeps whatever it was granted before.
            let limit = st.rread + st.rwin;
            if limit > st.rmax && limit - st.rmax >= st.rwin / 2 && !st.rfin {
                st.rmax = limit;
                self.queue_ctrl(Ctrl {
                    typ: frames::MAX_STREAM_DATA,
                    id,
                    val: limit,
                });
            }
            self.maybe_remove(id);
            return Read::Data(n);
        }
        if st.rfin && st.rread == st.rfin_off {
            self.maybe_remove(id);
            return Read::Eof;
        }
        if st.reset {
            return Read::Err(st.reset_err.unwrap_or(StreamError::Reset));
        }
        if st.rclosed || st.dead {
            return Read::Err(StreamError::Closed);
        }
        Read::WouldBlock
    }

    /// Buffers as much of data as there's room for. Ok(0) means the buffer is full.
    pub fn write(&mut self, id: u64, data: &[u8]) -> Result<usize, StreamError> {
        let Some(st) = self.streams.get_mut(&id) else {
            return Err(if self.closed {
                StreamError::SessionClosed
            } else {
                StreamError::Closed
            });
        };
        if st.reset {
            return Err(st.reset_err.unwrap_or(StreamError::Reset));
        }
        if st.sfin || st.dead {
            return Err(StreamError::Closed);
        }
        let n = st.scap.saturating_sub(st.sbuf.len()).min(data.len());
        let start = st.send_end();
        st.sbuf.extend(&data[..n]);
        st.spending.add(start, start + n as u64);
        Ok(n)
    }

    /// Sends a FIN: the peer reads EOF after the data written so far.
    pub fn finish(&mut self, id: u64) {
        if let Some(st) = self.streams.get_mut(&id) {
            st.sfin = true;
        }
    }

    /// Closes both directions. Data already written is still delivered.
    pub fn close_stream(&mut self, id: u64) {
        let Some(st) = self.streams.get_mut(&id) else {
            return;
        };
        st.sfin = true;
        let mut reset = false;
        if !st.done_receiving() {
            st.rclosed = true;
            st.rbuf.clear();
            st.rooo.clear();
            st.rgot = RangeSet::default();
            // Ask the peer to stop sending, but only once our FIN is acknowledged: a RESET
            // before the peer has the FIN aborts the stream, and data already written would be
            // lost. Until then the FIN goes out, and maybe_remove sends the RESET when the
            // stream is done.
            reset = st.done_sending();
        }
        st.dead = true;
        if reset {
            self.queue_ctrl(Ctrl {
                typ: frames::RESET_STREAM,
                id,
                val: 0,
            });
            self.abort_stream(id, StreamError::Closed);
        }
        self.maybe_remove(id);
    }

    /// Server: the stream's destination couldn't be reached. Resets it with code 1 (SPEC §6).
    pub fn refuse_stream(&mut self, id: u64) {
        if self.streams.contains_key(&id) {
            self.queue_ctrl(Ctrl {
                typ: frames::RESET_STREAM,
                id,
                val: 1,
            });
            self.abort_stream(id, StreamError::Unreachable);
            self.maybe_remove(id);
        }
    }

    /// Server: the stream's destination dial succeeded.
    pub fn stream_opened(&mut self, id: u64) {
        if self.streams.contains_key(&id) {
            self.queue_ctrl(Ctrl {
                typ: frames::OPENED,
                id,
                val: 0,
            });
        }
    }

    /// The driver is done with the stream; it leaves the session once both directions finish.
    pub fn release_stream(&mut self, id: u64) {
        if let Some(st) = self.streams.get_mut(&id) {
            st.held = false;
            self.maybe_remove(id);
        }
    }

    /// Whether the stream was reset or the session ended, as opposed to closed cleanly.
    pub fn stream_aborted(&self, id: u64) -> bool {
        self.streams.get(&id).is_none_or(|st| st.reset)
    }

    /// Whether the client has stopped reading the stream (it reset or closed it).
    pub fn stream_gone(&self, id: u64) -> bool {
        self.streams
            .get(&id)
            .is_none_or(|st| st.reset || st.rclosed || st.dead)
    }

    /// Client: whether the server reported the stream's destination reachable.
    pub fn stream_is_opened(&self, id: u64) -> bool {
        self.streams.get(&id).is_some_and(|st| st.opened)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cipher() -> PacketCipher {
        PacketCipher {
            key: [1; 32],
            iv: [2; 12],
            hp: [3; 32],
        }
    }

    fn pair() -> (Session, Session) {
        let cfg = StreamConfig {
            stream_window: 1 << 16,
            send_buffer: 1 << 16,
            max_streams: 4,
        };
        (
            Session::new(true, cfg, cipher(), cipher()),
            Session::new(false, cfg, cipher(), cipher()),
        )
    }

    fn pkt(at: Instant) -> SentPkt {
        SentPkt {
            at,
            streams: Vec::new(),
            ctrls: Vec::new(),
            ack: RangeSet::default(),
            lost: Vec::new(),
            reply_to: 0,
        }
    }

    fn ack_of(pn: u64) -> RangeSet {
        let mut rs = RangeSet::default();
        rs.add(pn, pn + 1);
        rs
    }

    /// A downstream packet on a path slower than the base loss timeout isn't declared lost
    /// before its ack could arrive, and one on a path that stopped answering still is.
    #[test]
    fn loss_timeout_follows_the_ack_rtt() {
        let base = Duration::from_secs(3);
        let ms = Duration::from_millis;
        for (name, rtt, after, lost) in [
            ("fast path, past base", ms(200), base + ms(1), true),
            ("fast path, within base", ms(200), base - ms(1), false),
            ("slow path, within twice its RTT", ms(4000), ms(5000), false),
            ("slow path, past twice its RTT", ms(4000), ms(8001), true),
            (
                "stalled path, past the cap",
                ms(60_000),
                MAX_LOSS_TIMEOUT + ms(1),
                true,
            ),
        ] {
            let (_, mut s) = pair();
            let t0 = Instant::now();
            s.ack_rtt = Some(rtt);
            s.sent.insert(7, pkt(t0));
            s.expire_unacked(t0 + after, base);
            assert_eq!(!s.sent.contains_key(&7), lost, "{name}");
        }
    }

    /// On a path whose every ack takes longer than the base timeout, the server still learns the
    /// path's RTT, from acks of packets it already declared lost, and stops declaring them lost.
    #[test]
    fn slow_acks_raise_the_loss_timeout() {
        let (base, delay, every) = (
            Duration::from_secs(3),
            Duration::from_secs(4),
            Duration::from_millis(200),
        );
        let (_, mut s) = pair();
        let t0 = Instant::now();
        let mut lost = std::collections::HashSet::new();
        let steps = 300u64; // 60 s
        for i in 0..steps {
            let now = t0 + every * i as u32;
            s.sent.insert(i, pkt(now));
            if let Some(d) = (every * i as u32).checked_sub(delay) {
                s.on_ack(
                    &ack_of(d.as_millis() as u64 / every.as_millis() as u64),
                    now,
                );
            }
            let limit = s.loss_timeout(base);
            lost.extend(
                s.sent
                    .iter()
                    .filter(|(_, p)| now.saturating_duration_since(p.at) > limit)
                    .map(|(&pn, _)| pn),
            );
            s.expire_unacked(now, base);
        }
        let rtt = s.ack_rtt.unwrap_or_default();
        assert!(
            rtt.abs_diff(delay) <= every,
            "ack RTT {rtt:?}, want about {delay:?}"
        );
        let settle = 20_000 / every.as_millis() as u64;
        assert!(
            (settle..steps).all(|pn| !lost.contains(&pn)),
            "a packet sent after the RTT was learned was declared lost"
        );
        // The path stops answering: what's left is lost, and forgotten once no ack can matter.
        s.expire_unacked(
            t0 + every * steps as u32 + LATE_ACK_WINDOW + MAX_LOSS_TIMEOUT,
            base,
        );
        assert!(s.sent.is_empty() && s.lost_sent.is_empty());
    }

    /// A packet declared lost any way, here as the client's LOST report does, still gives an RTT
    /// sample when its ack comes late, counting at most MAX_LATE_SAMPLE.
    #[test]
    fn late_ack_of_a_lost_packet_is_clamped() {
        let (_, mut s) = pair();
        let t0 = Instant::now();
        s.ack_rtt = Some(Duration::from_millis(200));
        s.sent.insert(5, pkt(t0));
        s.declare_lost(5);
        s.on_ack(&ack_of(5), t0 + Duration::from_secs(9));
        assert_eq!(
            s.ack_rtt,
            Some((7 * Duration::from_millis(200) + MAX_LATE_SAMPLE) / 8)
        );
        assert!(s.lost_sent.is_empty());
    }

    /// Moves one packet from a to b; returns its number.
    fn deliver(a: &mut Session, b: &mut Session, now: Instant) -> u64 {
        let mut p = Vec::new();
        let (pn, _, _) = a.build(&mut p, 1000, now, 0);
        b.receive(pn, &p, now);
        pn
    }

    #[test]
    fn stream_round_trip() {
        let now = Instant::now();
        let (mut c, mut s) = pair();
        let id = c.open_stream("example.com:443").unwrap();
        assert_eq!(c.write(id, b"hello").unwrap(), 5);
        c.finish(id);
        let up = deliver(&mut c, &mut s, now);
        c.acked(up);
        assert_eq!(s.poll_event(), Some(Event::Accepted(0)));
        let mut buf = [0u8; 64];
        let Read::Data(n) = s.read(0, &mut buf) else {
            panic!()
        };
        assert_eq!(&buf[..n], b"\x0fexample.com:443hello");
        assert_eq!(s.read(0, &mut buf), Read::Eof);

        s.stream_opened(0);
        s.write(0, b"world").unwrap();
        s.finish(0);
        deliver(&mut s, &mut c, now);
        assert!(c.stream_is_opened(id));
        let Read::Data(n) = c.read(id, &mut buf) else {
            panic!()
        };
        assert_eq!(&buf[..n], b"world");
        assert_eq!(c.read(id, &mut buf), Read::Eof);
        // The client acks what it received; once acked and released, both forget it.
        deliver(&mut c, &mut s, now);
        s.release_stream(0);
        c.release_stream(id);
        assert_eq!((s.stream_count(), c.stream_count()), (0, 0));
    }

    #[test]
    fn loss_requeues() {
        let now = Instant::now();
        let (mut c, mut s) = pair();
        let id = c.open_stream("a:1").unwrap();
        c.write(id, b"data").unwrap();
        let mut p = Vec::new();
        let (pn, data, _) = c.build(&mut p, 1000, now, 0);
        assert!(data && !c.has_data());
        c.declare_lost(pn);
        assert!(c.has_data());
        deliver(&mut c, &mut s, now);
        let mut buf = [0u8; 64];
        let Read::Data(n) = s.read(0, &mut buf) else {
            panic!()
        };
        assert_eq!(&buf[..n], b"\x03a:1data");
    }

    #[test]
    fn flow_control_violation_closes() {
        let now = Instant::now();
        let (mut c, mut s) = pair();
        let mut p = Vec::new();
        // The server grants its 64 KiB window on accept; one byte past it is a violation.
        frames::put_stream(&mut p, 0, 1 << 16, b"x", false, true);
        s.receive(0, &p, now);
        assert!(s.is_closed());
        let _ = c.open_stream("a:1");
    }

    #[test]
    fn close_after_data_acked_still_delivers_the_fin() {
        let now = Instant::now();
        let (mut c, mut s) = pair();
        let id = c.open_stream("a:1").unwrap();
        c.write(id, b"request").unwrap();
        let up = deliver(&mut c, &mut s, now);
        c.acked(up); // the data is acknowledged: the send buffer is empty, the FIN unsent
        c.close_stream(id);
        c.release_stream(id);
        deliver(&mut c, &mut s, now);
        let mut buf = [0u8; 64];
        assert_eq!(s.read(0, &mut buf), Read::Data(11));
        assert_eq!(
            s.read(0, &mut buf),
            Read::Eof,
            "the FIN arrives, not a RESET"
        );
        assert!(!s.stream_aborted(0));
    }

    #[test]
    fn control_queue_overflow_ends_the_session_instead_of_dropping_frames() {
        let now = Instant::now();
        let (_, mut s) = pair();
        // The server is at its stream limit (4); the peer keeps opening streams anyway, and
        // each refusal queues a RESET.
        for id in 0..2000u64 {
            let mut p = Vec::new();
            frames::put_stream(&mut p, id, 0, b"x", false, true);
            s.receive(id, &p, now);
            if s.is_closed() {
                break;
            }
        }
        assert!(s.is_closed(), "the queue silently dropped frames instead");
    }

    /// A RESET that overflows the control queue ends the session, which releases every stream's
    /// slot in the cross-session cap. The stream being removed must not be released again.
    #[test]
    fn overflow_while_removing_a_stream_releases_its_slot_once() {
        let now = Instant::now();
        let (_, mut s) = pair();
        let slots = StreamSlots::new(10);
        assert!(slots.take()); // another session's stream holds a slot throughout
        s.set_slots(slots.clone());
        let mut p = Vec::new();
        frames::put_stream(&mut p, 0, 0, b"\x03a:1", false, true);
        s.receive(0, &p, now);
        assert_eq!(slots.used(), 2);
        // The control queue is full, and the stream is about to be removed with a RESET (we
        // stopped reading before the peer finished, and our sending was aborted).
        while s.ctrl_q.len() < MAX_CTRL_QUEUE {
            let id = s.ctrl_q.len() as u64 + 100;
            s.ctrl_q.push_back(Ctrl {
                typ: frames::OPENED,
                id,
                val: 0,
            });
        }
        let st = s.streams.get_mut(&0).unwrap();
        (st.rclosed, st.saborted) = (true, true);
        s.release_stream(0);
        assert!(s.is_closed(), "the RESET overflowed the queue");
        assert_eq!(slots.used(), 1, "the stream's slot was released twice");
    }

    /// When advertising a new peer stream overflows the control queue and ends the session, the
    /// slot taken for it in the cross-session cap is given back exactly once.
    #[test]
    fn peer_stream_returns_its_slot_when_advertising_overflows() {
        let now = Instant::now();
        let (_, mut s) = pair();
        let slots = StreamSlots::new(10);
        assert!(slots.take()); // another session's stream
        s.set_slots(slots.clone());
        while s.ctrl_q.len() < MAX_CTRL_QUEUE {
            let id = s.ctrl_q.len() as u64 + 100;
            s.ctrl_q.push_back(Ctrl {
                typ: frames::OPENED,
                id,
                val: 0,
            });
        }
        let mut p = Vec::new();
        frames::put_stream(&mut p, 0, 0, b"x", false, true);
        s.receive(0, &p, now);
        assert!(s.is_closed(), "the window grant overflowed the queue");
        assert_eq!(
            slots.used(),
            1,
            "the new stream's slot wasn't given back exactly once"
        );
    }

    #[test]
    fn duplicates_are_not_reprocessed() {
        let now = Instant::now();
        let (_, mut s) = pair();
        let mut p = Vec::new();
        frames::put_stream(&mut p, 0, 0, b"\x03a:1", false, true);
        assert!(s.receive(5, &p, now));
        assert!(!s.receive(5, &p, now));
        let mut buf = [0u8; 8];
        assert_eq!(s.read(0, &mut buf), Read::Data(4));
        assert_eq!(s.read(0, &mut buf), Read::WouldBlock);
    }
}

}
mod stream {
//! One tunneled connection's state. The session owns streams and drives them.

use std::collections::{BTreeMap, VecDeque};

use crate::soar::ranges::RangeSet;

/// Every stream's flow-control limit until the receiver advertises its own (SPEC §8.3).
pub const INITIAL_WINDOW: u64 = 32 << 10;

/// Bounds on reassembly bookkeeping: payload is bounded by the window, these bound how finely a
/// peer can slice it. Real reordering leaves at most one gap and a few pieces per packet in flight.
const MAX_GAPS: usize = 1024;
const MAX_PIECES: usize = 4096;

/// Why a stream ended abnormally.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamError {
    /// The peer reset the stream.
    Reset,
    /// The stream was closed locally.
    Closed,
    /// The session ended.
    SessionClosed,
    /// The destination couldn't be reached.
    Unreachable,
}

impl std::fmt::Display for StreamError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            StreamError::Reset => "soar: stream reset by peer",
            StreamError::Closed => "soar: stream closed",
            StreamError::SessionClosed => "soar: session closed",
            StreamError::Unreachable => "soar: destination unreachable",
        })
    }
}

impl std::error::Error for StreamError {}

#[derive(Debug)]
pub(crate) struct Stream {
    // Send side. sbuf holds bytes [sbase, sbase+len); everything below sbase is acked.
    pub sbuf: VecDeque<u8>,
    pub sbase: u64,
    /// Ranges to send or retransmit.
    pub spending: RangeSet,
    /// Acked ranges above sbase.
    pub sacked: RangeSet,
    /// The peer's flow-control limit.
    pub smax: u64,
    /// The app closed its write side.
    pub sfin: bool,
    /// A FIN is in flight (pending acks or loss).
    pub sfin_sent: bool,
    pub sfin_acked: bool,
    /// The peer reset our sending; acks and losses for old ranges are moot.
    pub saborted: bool,
    /// Bytes the app may buffer.
    pub scap: usize,

    // Receive side. rbuf holds contiguous bytes from rread; rooo out-of-order pieces by offset.
    pub rbuf: VecDeque<u8>,
    pub rread: u64,
    pub rooo: BTreeMap<u64, Vec<u8>>,
    /// The ranges rooo holds.
    pub rgot: RangeSet,
    pub rfin: bool,
    pub rfin_off: u64,
    /// Highest offset received.
    pub rhigh: u64,
    /// Window size.
    pub rwin: u64,
    /// The limit last advertised.
    pub rmax: u64,
    /// The app closed its read side; arriving data is discarded.
    pub rclosed: bool,

    /// Aborted by either side.
    pub reset: bool,
    pub reset_err: Option<StreamError>,
    /// Closed locally or aborted: blocked reads and writes give up.
    pub dead: bool,
    /// Client: the server reported its dial succeeded.
    pub opened: bool,
    /// Its driver (a relay, a connection handle) still uses it: it stays in the session, and
    /// counted, until released, so reads keep reporting EOF or the error after it's finished.
    pub held: bool,
}

impl Stream {
    pub fn new(stream_window: u64, send_buffer: usize) -> Stream {
        Stream {
            sbuf: VecDeque::new(),
            sbase: 0,
            spending: RangeSet::default(),
            sacked: RangeSet::default(),
            smax: INITIAL_WINDOW,
            sfin: false,
            sfin_sent: false,
            sfin_acked: false,
            saborted: false,
            scap: send_buffer,
            rbuf: VecDeque::new(),
            rread: 0,
            rooo: BTreeMap::new(),
            rgot: RangeSet::default(),
            rfin: false,
            rfin_off: 0,
            rhigh: 0,
            rwin: stream_window,
            rmax: INITIAL_WINDOW,
            rclosed: false,
            reset: false,
            reset_err: None,
            dead: false,
            opened: false,
            held: true,
        }
    }

    pub fn rcontig(&self) -> u64 {
        self.rread + self.rbuf.len() as u64
    }

    /// One past the last byte written.
    pub fn send_end(&self) -> u64 {
        self.sbase + self.sbuf.len() as u64
    }

    /// Handles a STREAM frame. Returns whether anything became readable.
    pub fn on_data(&mut self, off: u64, data: &[u8], fin: bool) -> Result<bool, &'static str> {
        let end = off + data.len() as u64;
        if end > self.rmax {
            return Err("soar: peer exceeded stream flow control");
        }
        // A FIN fixes the final size: nothing may arrive beyond it, and it can't fall below data
        // already received (either way a read would never reach EOF).
        if self.rfin && end > self.rfin_off {
            return Err("soar: stream data beyond its final size");
        }
        if fin {
            if self.rfin && self.rfin_off != end || end < self.rhigh {
                return Err("soar: inconsistent stream FIN");
            }
            self.rfin = true;
            self.rfin_off = end;
        }
        self.rhigh = self.rhigh.max(end);
        if self.rclosed || self.reset {
            return Ok(true);
        }
        let mut c = self.rcontig();
        if end <= c {
            return Ok(fin);
        }
        if off > c {
            // Keep only what's new, so storage never exceeds the window however it's sliced.
            let mut novel = RangeSet::default();
            novel.add(off, end);
            for g in &self.rgot.0 {
                novel.remove(g.lo, g.hi);
            }
            for n in novel.0 {
                self.rooo.insert(
                    n.lo,
                    data[(n.lo - off) as usize..(n.hi - off) as usize].to_vec(),
                );
                self.rgot.add(n.lo, n.hi);
            }
            if self.rgot.len() > MAX_GAPS || self.rooo.len() > MAX_PIECES {
                return Err("soar: stream reassembly too fragmented");
            }
            return Ok(false);
        }
        self.rbuf.extend(&data[(c - off) as usize..]);
        // Pull in out-of-order pieces now contiguous.
        while let Some(g) = self.rgot.0.first().copied() {
            if g.lo > self.rcontig() {
                break;
            }
            c = self.rcontig();
            let mut o = g.lo;
            while o < g.hi {
                let Some(d) = self.rooo.remove(&o) else {
                    break; // pieces tile rgot; never spin if that breaks
                };
                let e = o + d.len() as u64;
                if e > c {
                    self.rbuf.extend(&d[(c.max(o) - o) as usize..]);
                    c = e;
                }
                o = e;
            }
            self.rgot.0.remove(0);
        }
        if !self.rgot.is_empty() {
            let c = self.rcontig();
            self.rgot.trim_below(c);
        }
        Ok(true)
    }

    /// Records that the peer received [lo, hi) and maybe the FIN. Returns whether send-buffer
    /// room opened up.
    pub fn on_acked(&mut self, lo: u64, hi: u64, fin: bool) -> bool {
        if self.reset || self.saborted {
            return false;
        }
        self.sacked.add(lo, hi);
        self.spending.remove(lo, hi);
        let mut freed = false;
        let base = self.sacked.covered_from(self.sbase);
        if base > self.sbase {
            self.sbuf.drain(..(base - self.sbase) as usize);
            self.sbase = base;
            self.sacked.trim_below(base);
            freed = true;
        }
        if fin {
            self.sfin_acked = true;
        }
        freed
    }

    /// Requeues [lo, hi) minus whatever has been acked since.
    pub fn on_lost(&mut self, lo: u64, hi: u64, fin: bool) {
        if self.reset || self.saborted {
            return;
        }
        let lo = lo.max(self.sbase);
        if lo < hi {
            self.spending.add(lo, hi);
            for a in &self.sacked.0 {
                self.spending.remove(a.lo, a.hi);
            }
        }
        if fin && !self.sfin_acked {
            self.sfin_sent = false;
        }
    }

    /// Whether the stream has something sendable now.
    pub fn wants_send(&self) -> bool {
        if self.reset || self.saborted {
            return false;
        }
        if self.spending.0.first().is_some_and(|r| r.lo < self.smax) {
            return true;
        }
        self.sfin && !self.sfin_sent && !self.sfin_acked && self.spending.is_empty()
    }

    /// Every byte and the FIN are acked (a FIN can be acked before earlier lost data), or sending
    /// was aborted.
    pub fn done_sending(&self) -> bool {
        self.reset
            || self.saborted
            || (self.sfin && self.sfin_acked && self.sbuf.is_empty() && self.spending.is_empty())
    }

    pub fn done_receiving(&self) -> bool {
        self.reset || self.rclosed || (self.rfin && self.rread == self.rfin_off)
    }

    pub fn abort(&mut self, err: StreamError) {
        self.reset = true;
        self.reset_err = Some(err);
        self.sbuf.clear();
        self.spending = RangeSet::default();
        self.sacked = RangeSet::default();
        self.rooo.clear();
        self.rgot = RangeSet::default();
        self.dead = true;
    }
}

}
mod varint {
//! QUIC variable-length integers (RFC 9000 §16): 1, 2, 4 or 8 bytes, length in the top two bits.

use crate::soar::Error;

pub fn len(v: u64) -> usize {
    match v {
        0..0x40 => 1,
        0x40..0x4000 => 2,
        0x4000..0x4000_0000 => 4,
        _ => 8,
    }
}

pub fn put(b: &mut Vec<u8>, v: u64) {
    match len(v) {
        1 => b.push(v as u8),
        2 => b.extend_from_slice(&(v as u16 | 0x4000).to_be_bytes()),
        4 => b.extend_from_slice(&(v as u32 | 0x8000_0000).to_be_bytes()),
        _ => b.extend_from_slice(&(v | 0xC000_0000_0000_0000).to_be_bytes()),
    }
}

/// Reader consumes a byte slice.
pub struct Reader<'a> {
    pub b: &'a [u8],
}

impl<'a> Reader<'a> {
    pub fn new(b: &'a [u8]) -> Self {
        Reader { b }
    }

    pub fn varint(&mut self) -> Result<u64, Error> {
        let first = *self.b.first().ok_or(Error::Short)?;
        let n = 1 << (first >> 6);
        let bytes = self.bytes(n)?;
        Ok(bytes[1..]
            .iter()
            .fold(u64::from(first & 0x3F), |v, &c| v << 8 | u64::from(c)))
    }

    pub fn byte(&mut self) -> Result<u8, Error> {
        Ok(self.bytes(1)?[0])
    }

    pub fn bytes(&mut self, n: usize) -> Result<&'a [u8], Error> {
        if self.b.len() < n {
            return Err(Error::Short);
        }
        let (head, rest) = self.b.split_at(n);
        self.b = rest;
        Ok(head)
    }
}

}


pub use error::Error;
pub use session::Read;
pub use stream::StreamError;

pub mod rt {
//! A tokio-free async runtime for Android 4.1+ (API 16): a fixed thread pool runs tasks, one
//! timer thread wakes sleeping tasks, and blocking calls get their own threads. Same shape as the
//! csqtt runtime. Aborting a task stops it at its next poll; a task that is blocked forever in
//! its own future can't be interrupted, as in tokio.

use std::cmp::Ordering as CmpOrdering;
use std::collections::{BinaryHeap, VecDeque};
use std::fmt;
use std::future::Future;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, OnceLock};
use std::task::{Context, Poll, Wake, Waker};
use std::time::{Duration, Instant};

const WORKERS: usize = 4;

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

// ---------- executor ----------

type BoxFut = Pin<Box<dyn Future<Output = ()> + Send>>;

struct Task {
    fut: Mutex<Option<BoxFut>>,
    queued: AtomicBool,
}

struct Pool {
    queue: Mutex<VecDeque<Arc<Task>>>,
    cv: Condvar,
}

static POOL: OnceLock<Arc<Pool>> = OnceLock::new();

fn pool() -> &'static Arc<Pool> {
    POOL.get_or_init(|| {
        let p = Arc::new(Pool {
            queue: Mutex::new(VecDeque::new()),
            cv: Condvar::new(),
        });
        for n in 0..WORKERS {
            let p2 = p.clone();
            std::thread::Builder::new()
                .name(format!("soar-rt-{n}"))
                .spawn(move || worker(p2))
                .expect("soar: cannot start worker thread");
        }
        p
    })
}

fn enqueue(t: Arc<Task>) {
    let p = pool();
    lock(&p.queue).push_back(t);
    p.cv.notify_one();
}

fn worker(p: Arc<Pool>) {
    loop {
        let task = {
            let mut q = lock(&p.queue);
            loop {
                if let Some(t) = q.pop_front() {
                    break t;
                }
                q = p.cv.wait(q).unwrap_or_else(|e| e.into_inner());
            }
        };
        task.queued.store(false, Ordering::SeqCst);
        let mut slot = lock(&task.fut);
        if let Some(mut fut) = slot.take() {
            let waker = Waker::from(task.clone());
            let mut cx = Context::from_waker(&waker);
            // A panic ends only that task (its JoinHandle reports it); the worker lives on.
            if let Ok(Poll::Pending) = catch_unwind(AssertUnwindSafe(|| fut.as_mut().poll(&mut cx)))
            {
                *slot = Some(fut);
            }
        }
    }
}

impl Wake for Task {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        if !self.queued.swap(true, Ordering::SeqCst) {
            enqueue(self.clone());
        }
    }
}

// ---------- JoinHandle ----------

struct JoinState<T> {
    out: Option<Result<T, JoinError>>,
    done: bool,
    /// Whoever awaits the handle.
    waker: Option<Waker>,
    /// The task itself, so abort() can wake it to stop.
    task_waker: Option<Waker>,
    aborted: bool,
}

struct JoinShared<T> {
    state: Mutex<JoinState<T>>,
}

impl<T> JoinShared<T> {
    fn new() -> Self {
        JoinShared {
            state: Mutex::new(JoinState {
                out: None,
                done: false,
                waker: None,
                task_waker: None,
                aborted: false,
            }),
        }
    }

    fn finish(&self, r: Result<T, JoinError>) {
        let w = {
            let mut st = lock(&self.state);
            st.out = Some(r);
            st.done = true;
            st.waker.take()
        };
        if let Some(w) = w {
            w.wake();
        }
    }
}

/// Error returned when a spawned task panicked or was aborted before it finished.
#[derive(Debug)]
pub struct JoinError {
    panicked: bool,
}

impl JoinError {
    pub fn is_panic(&self) -> bool {
        self.panicked
    }
}

impl fmt::Display for JoinError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.panicked {
            f.write_str("task panicked")
        } else {
            f.write_str("task was aborted")
        }
    }
}

impl std::error::Error for JoinError {}

pub struct JoinHandle<T> {
    shared: Arc<JoinShared<T>>,
}

impl<T> JoinHandle<T> {
    /// Stops the task at its next poll. Idempotent; a no-op once the task has finished, and on
    /// blocking tasks, which can't be interrupted.
    pub fn abort(&self) {
        let w = {
            let mut st = lock(&self.shared.state);
            if st.done {
                return;
            }
            st.aborted = true;
            st.task_waker.clone()
        };
        if let Some(w) = w {
            w.wake();
        }
    }

    pub fn is_finished(&self) -> bool {
        lock(&self.shared.state).done
    }
}

impl<T> Future for JoinHandle<T> {
    type Output = Result<T, JoinError>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let mut st = lock(&self.shared.state);
        if let Some(r) = st.out.take() {
            return Poll::Ready(r);
        }
        st.waker = Some(cx.waker().clone());
        Poll::Pending
    }
}

/// Wraps a task so its output reaches the JoinHandle, and so abort() takes effect.
struct Guarded<F: Future> {
    fut: Pin<Box<F>>,
    shared: Arc<JoinShared<F::Output>>,
}

impl<F> Future for Guarded<F>
where
    F: Future,
    F::Output: Send,
{
    type Output = ();

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        let this = self.get_mut();
        let aborted = {
            let mut st = lock(&this.shared.state);
            st.task_waker = Some(cx.waker().clone());
            st.aborted
        };
        if aborted {
            this.shared.finish(Err(JoinError { panicked: false }));
            return Poll::Ready(());
        }
        match catch_unwind(AssertUnwindSafe(|| this.fut.as_mut().poll(cx))) {
            Ok(Poll::Pending) => Poll::Pending,
            Ok(Poll::Ready(v)) => {
                this.shared.finish(Ok(v));
                Poll::Ready(())
            }
            Err(_) => {
                this.shared.finish(Err(JoinError { panicked: true }));
                Poll::Ready(())
            }
        }
    }
}

/// Runs a future on the pool.
pub fn spawn<F>(fut: F) -> JoinHandle<F::Output>
where
    F: Future + Send + 'static,
    F::Output: Send + 'static,
{
    let shared = Arc::new(JoinShared::new());
    let guarded: BoxFut = Box::pin(Guarded {
        fut: Box::pin(fut),
        shared: shared.clone(),
    });
    enqueue(Arc::new(Task {
        fut: Mutex::new(Some(guarded)),
        queued: AtomicBool::new(true),
    }));
    JoinHandle { shared }
}

/// Runs a blocking call on its own thread, so it never holds a pool worker.
pub fn spawn_blocking<F, R>(f: F) -> JoinHandle<R>
where
    F: FnOnce() -> R + Send + 'static,
    R: Send + 'static,
{
    let shared = Arc::new(JoinShared::new());
    let s2 = shared.clone();
    std::thread::Builder::new()
        .name("soar-blocking".into())
        .spawn(move || {
            let r = catch_unwind(AssertUnwindSafe(f));
            s2.finish(r.map_err(|_| JoinError { panicked: true }));
        })
        .expect("soar: cannot start a thread");
    JoinHandle { shared }
}

/// Drives a future to completion on the calling thread.
pub fn block_on<F: Future>(fut: F) -> F::Output {
    struct ThreadWake(std::thread::Thread);
    impl Wake for ThreadWake {
        fn wake(self: Arc<Self>) {
            self.0.unpark();
        }
    }
    let waker = Waker::from(Arc::new(ThreadWake(std::thread::current())));
    let mut cx = Context::from_waker(&waker);
    let mut fut = std::pin::pin!(fut);
    loop {
        match fut.as_mut().poll(&mut cx) {
            Poll::Ready(v) => return v,
            Poll::Pending => std::thread::park(),
        }
    }
}

/// Completes when either future does; the other is dropped.
pub async fn race<A, B>(a: A, b: B)
where
    A: Future<Output = ()>,
    B: Future<Output = ()>,
{
    let mut a = Box::pin(a);
    let mut b = Box::pin(b);
    std::future::poll_fn(|cx| {
        if a.as_mut().poll(cx).is_ready() {
            return Poll::Ready(());
        }
        if b.as_mut().poll(cx).is_ready() {
            return Poll::Ready(());
        }
        Poll::Pending
    })
    .await
}

// ---------- timers ----------

struct Timer {
    when: Instant,
    waker: Waker,
}

impl PartialEq for Timer {
    fn eq(&self, o: &Self) -> bool {
        self.when == o.when
    }
}

impl Eq for Timer {}

impl PartialOrd for Timer {
    fn partial_cmp(&self, o: &Self) -> Option<CmpOrdering> {
        Some(self.cmp(o))
    }
}

impl Ord for Timer {
    /// Reversed, so the BinaryHeap pops the earliest deadline.
    fn cmp(&self, o: &Self) -> CmpOrdering {
        o.when.cmp(&self.when)
    }
}

struct Wheel {
    heap: Mutex<BinaryHeap<Timer>>,
    cv: Condvar,
}

static WHEEL: OnceLock<Arc<Wheel>> = OnceLock::new();

fn wheel() -> &'static Arc<Wheel> {
    WHEEL.get_or_init(|| {
        let w = Arc::new(Wheel {
            heap: Mutex::new(BinaryHeap::new()),
            cv: Condvar::new(),
        });
        let w2 = w.clone();
        std::thread::Builder::new()
            .name("soar-timer".into())
            .spawn(move || timer_loop(w2))
            .expect("soar: cannot start timer thread");
        w
    })
}

fn timer_loop(w: Arc<Wheel>) {
    let mut heap = lock(&w.heap);
    loop {
        let now = Instant::now();
        let mut due = Vec::new();
        loop {
            match heap.peek() {
                Some(t) if t.when <= now => {}
                _ => break,
            }
            if let Some(t) = heap.pop() {
                due.push(t.waker);
            }
        }
        if !due.is_empty() {
            drop(heap);
            for waker in due {
                waker.wake();
            }
            heap = lock(&w.heap);
            continue;
        }
        let next = heap.peek().map(|t| t.when);
        heap = match next {
            Some(when) => {
                let d = when.saturating_duration_since(now);
                w.cv.wait_timeout(heap, d).unwrap_or_else(|e| e.into_inner()).0
            }
            None => w.cv.wait(heap).unwrap_or_else(|e| e.into_inner()),
        };
    }
}

fn register_timer(when: Instant, waker: Waker) {
    let w = wheel();
    lock(&w.heap).push(Timer { when, waker });
    w.cv.notify_one();
}

pub struct Sleep {
    deadline: Instant,
}

pub fn sleep(d: Duration) -> Sleep {
    sleep_until(Instant::now() + d)
}

pub fn sleep_until(deadline: Instant) -> Sleep {
    Sleep { deadline }
}

impl Future for Sleep {
    type Output = ();

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        if Instant::now() >= self.deadline {
            Poll::Ready(())
        } else {
            register_timer(self.deadline, cx.waker().clone());
            Poll::Pending
        }
    }
}

#[derive(Debug)]
pub struct Elapsed;

impl fmt::Display for Elapsed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("deadline has elapsed")
    }
}

impl std::error::Error for Elapsed {}

pub struct Timeout<F: Future> {
    fut: Pin<Box<F>>,
    sleep: Sleep,
}

pub fn timeout<F: Future>(d: Duration, fut: F) -> Timeout<F> {
    Timeout {
        fut: Box::pin(fut),
        sleep: sleep(d),
    }
}

impl<F: Future> Future for Timeout<F> {
    type Output = Result<F::Output, Elapsed>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        if let Poll::Ready(v) = this.fut.as_mut().poll(cx) {
            return Poll::Ready(Ok(v));
        }
        if Pin::new(&mut this.sleep).poll(cx).is_ready() {
            return Poll::Ready(Err(Elapsed));
        }
        Poll::Pending
    }
}

// ---------- Notify ----------

struct Slot {
    done: std::sync::atomic::AtomicBool,
    waker: Mutex<Option<Waker>>,
}

struct NotifyState {
    permit: bool,
    generation: u64,
    waiters: VecDeque<Arc<Slot>>,
}

/// Wakes waiters. notify_one with nobody waiting leaves a permit, so the next wait returns at
/// once; notify_waiters wakes everyone waiting now and everyone who created a Notified before it.
pub struct Notify {
    state: Mutex<NotifyState>,
}

impl Default for Notify {
    fn default() -> Self {
        Self::new()
    }
}

impl Notify {
    pub fn new() -> Notify {
        Notify {
            state: Mutex::new(NotifyState {
                permit: false,
                generation: 0,
                waiters: VecDeque::new(),
            }),
        }
    }

    pub fn notified(&self) -> Notified<'_> {
        let generation = lock(&self.state).generation;
        Notified {
            notify: self,
            generation,
            slot: None,
        }
    }

    pub fn notify_one(&self) {
        let waker = {
            let mut st = lock(&self.state);
            match st.waiters.pop_front() {
                Some(s) => {
                    s.done.store(true, Ordering::SeqCst);
                    lock(&s.waker).take()
                }
                None => {
                    st.permit = true;
                    None
                }
            }
        };
        if let Some(w) = waker {
            w.wake();
        }
    }

    pub fn notify_waiters(&self) {
        let wakers: Vec<Waker> = {
            let mut st = lock(&self.state);
            st.generation = st.generation.wrapping_add(1);
            let drained: Vec<Arc<Slot>> = st.waiters.drain(..).collect();
            drained
                .into_iter()
                .filter_map(|s| {
                    s.done.store(true, Ordering::SeqCst);
                    lock(&s.waker).take()
                })
                .collect()
        };
        for w in wakers {
            w.wake();
        }
    }
}

pub struct Notified<'a> {
    notify: &'a Notify,
    generation: u64,
    slot: Option<Arc<Slot>>,
}

impl Future for Notified<'_> {
    type Output = ();

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        let this = self.get_mut();
        let notify = this.notify;
        let existing = this.slot.clone();
        let slot = match existing {
            Some(s) => s,
            None => {
                let mut st = lock(&notify.state);
                if st.generation != this.generation {
                    return Poll::Ready(());
                }
                if st.permit {
                    st.permit = false;
                    return Poll::Ready(());
                }
                let s = Arc::new(Slot {
                    done: std::sync::atomic::AtomicBool::new(false),
                    waker: Mutex::new(None),
                });
                st.waiters.push_back(s.clone());
                this.slot = Some(s.clone());
                s
            }
        };
        if slot.done.load(Ordering::SeqCst) {
            this.slot = None;
            return Poll::Ready(());
        }
        *lock(&slot.waker) = Some(cx.waker().clone());
        // Checked again after the waker is in place, so a notify in between isn't lost.
        if slot.done.load(Ordering::SeqCst) {
            this.slot = None;
            return Poll::Ready(());
        }
        Poll::Pending
    }
}

impl Drop for Notified<'_> {
    fn drop(&mut self) {
        let Some(slot) = self.slot.take() else {
            return;
        };
        if slot.done.load(Ordering::SeqCst) {
            // A notify_one reached this waiter but was never observed: pass it on.
            self.notify.notify_one();
        } else {
            lock(&self.notify.state)
                .waiters
                .retain(|w| !Arc::ptr_eq(w, &slot));
        }
    }
}

// ---------- watch (a version counter a receiver waits on) ----------

pub mod watch {
    use super::Notify;
    use std::fmt;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

    struct Inner {
        value: AtomicU64,
        version: AtomicU64,
        closed: AtomicBool,
        notify: Notify,
    }

    pub struct Sender {
        inner: Arc<Inner>,
    }

    pub struct Receiver {
        inner: Arc<Inner>,
        seen: u64,
    }

    #[derive(Debug)]
    pub struct RecvError;

    impl fmt::Display for RecvError {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("watch sender dropped")
        }
    }

    impl std::error::Error for RecvError {}

    impl Sender {
        pub fn new(value: u64) -> Sender {
            Sender {
                inner: Arc::new(Inner {
                    value: AtomicU64::new(value),
                    version: AtomicU64::new(0),
                    closed: AtomicBool::new(false),
                    notify: Notify::new(),
                }),
            }
        }

        pub fn send_replace(&self, value: u64) {
            self.inner.value.store(value, Ordering::SeqCst);
            self.inner.version.fetch_add(1, Ordering::SeqCst);
            self.inner.notify.notify_waiters();
        }

        /// A receiver that sees only changes made after this call.
        pub fn subscribe(&self) -> Receiver {
            Receiver {
                inner: self.inner.clone(),
                seen: self.inner.version.load(Ordering::SeqCst),
            }
        }
    }

    impl Drop for Sender {
        fn drop(&mut self) {
            self.inner.closed.store(true, Ordering::SeqCst);
            self.inner.notify.notify_waiters();
        }
    }

    impl Receiver {
        pub async fn changed(&mut self) -> Result<(), RecvError> {
            loop {
                let notified = self.inner.notify.notified();
                let v = self.inner.version.load(Ordering::SeqCst);
                if v != self.seen {
                    self.seen = v;
                    return Ok(());
                }
                if self.inner.closed.load(Ordering::SeqCst) {
                    return Err(RecvError);
                }
                notified.await;
            }
        }
    }
}

// ---------- mpsc ----------

pub mod mpsc {
    use super::lock;
    use std::collections::VecDeque;
    use std::fmt;
    use std::future::poll_fn;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use std::task::{Poll, Waker};

    struct Chan<T> {
        queue: Mutex<VecDeque<T>>,
        /// 0 means unbounded.
        cap: usize,
        senders: AtomicUsize,
        rx_waker: Mutex<Option<Waker>>,
        rx_closed: AtomicBool,
    }

    pub struct Sender<T> {
        chan: Arc<Chan<T>>,
    }

    pub struct Receiver<T> {
        chan: Arc<Chan<T>>,
    }

    #[derive(Debug)]
    pub struct SendError<T>(pub T);

    #[derive(Debug)]
    pub enum TrySendError<T> {
        Full(T),
        Closed(T),
    }

    /// A channel holding at most cap queued values.
    pub fn channel<T>(cap: usize) -> (Sender<T>, Receiver<T>) {
        let chan = Arc::new(Chan {
            queue: Mutex::new(VecDeque::new()),
            cap,
            senders: AtomicUsize::new(1),
            rx_waker: Mutex::new(None),
            rx_closed: AtomicBool::new(false),
        });
        (
            Sender {
                chan: chan.clone(),
            },
            Receiver { chan },
        )
    }

    pub fn unbounded_channel<T>() -> (Sender<T>, Receiver<T>) {
        channel(0)
    }

    impl<T> Sender<T> {
        /// Queues a value; ignores the capacity. Fails once the receiver is gone.
        pub fn send(&self, value: T) -> Result<(), SendError<T>> {
            self.push(value, false).map_err(|e| match e {
                TrySendError::Full(v) | TrySendError::Closed(v) => SendError(v),
            })
        }

        /// Queues a value unless the channel is full or closed.
        pub fn try_send(&self, value: T) -> Result<(), TrySendError<T>> {
            self.push(value, true)
        }

        fn push(&self, value: T, bounded: bool) -> Result<(), TrySendError<T>> {
            if self.chan.rx_closed.load(Ordering::SeqCst) {
                return Err(TrySendError::Closed(value));
            }
            let waker = {
                let mut q = lock(&self.chan.queue);
                if bounded && self.chan.cap > 0 && q.len() >= self.chan.cap {
                    return Err(TrySendError::Full(value));
                }
                q.push_back(value);
                lock(&self.chan.rx_waker).take()
            };
            if let Some(w) = waker {
                w.wake();
            }
            Ok(())
        }
    }

    impl<T> Clone for Sender<T> {
        fn clone(&self) -> Self {
            self.chan.senders.fetch_add(1, Ordering::SeqCst);
            Sender {
                chan: self.chan.clone(),
            }
        }
    }

    impl<T> Drop for Sender<T> {
        fn drop(&mut self) {
            // Under the queue lock, so a receiver checking for senders can't miss this.
            let waker = {
                let _q = lock(&self.chan.queue);
                if self.chan.senders.fetch_sub(1, Ordering::SeqCst) == 1 {
                    lock(&self.chan.rx_waker).take()
                } else {
                    None
                }
            };
            if let Some(w) = waker {
                w.wake();
            }
        }
    }

    impl<T> Receiver<T> {
        /// The next value, or None once every sender is gone and the queue is empty.
        pub async fn recv(&mut self) -> Option<T> {
            poll_fn(|cx| {
                let mut q = lock(&self.chan.queue);
                if let Some(v) = q.pop_front() {
                    return Poll::Ready(Some(v));
                }
                if self.chan.senders.load(Ordering::SeqCst) == 0 {
                    return Poll::Ready(None);
                }
                *lock(&self.chan.rx_waker) = Some(cx.waker().clone());
                Poll::Pending
            })
            .await
        }
    }

    impl<T> Drop for Receiver<T> {
        fn drop(&mut self) {
            self.chan.rx_closed.store(true, Ordering::SeqCst);
        }
    }

    impl<T: fmt::Debug> fmt::Display for SendError<T> {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("channel closed")
        }
    }
}

}

pub mod net {
//! Poll-based sockets for the runtime above: a non-blocking std socket, retried after a short
//! sleep whenever it would block. Cancel-safe, so they work inside race() and timeout().

use std::io::{self, Read, Write};
use std::net::{Shutdown, SocketAddr};
use std::time::Duration;

use crate::soar::rt;

/// How long a blocked socket call sleeps before trying again.
const POLL: Duration = Duration::from_millis(2);

async fn retry<T>(mut op: impl FnMut() -> io::Result<T>) -> io::Result<T> {
    loop {
        match op() {
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => rt::sleep(POLL).await,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            r => return r,
        }
    }
}

pub struct UdpSocket {
    s: std::net::UdpSocket,
}

impl UdpSocket {
    pub async fn bind(addr: &str) -> io::Result<UdpSocket> {
        let s = std::net::UdpSocket::bind(addr)?;
        s.set_nonblocking(true)?;
        Ok(UdpSocket { s })
    }

    pub async fn send_to(&self, buf: &[u8], to: SocketAddr) -> io::Result<usize> {
        retry(|| self.s.send_to(buf, to)).await
    }

    pub async fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        retry(|| self.s.recv_from(&mut *buf)).await
    }
}

pub struct TcpStream {
    s: std::net::TcpStream,
}

impl TcpStream {
    /// Connects on a blocking thread (the OS connect can take minutes); the caller bounds it.
    pub async fn connect(addr: SocketAddr) -> io::Result<TcpStream> {
        let s = rt::spawn_blocking(move || std::net::TcpStream::connect(addr))
            .await
            .map_err(io::Error::other)??;
        s.set_nonblocking(true)?;
        let _ = s.set_nodelay(true);
        Ok(TcpStream { s })
    }

    fn from_std(s: std::net::TcpStream) -> io::Result<TcpStream> {
        s.set_nonblocking(true)?;
        let _ = s.set_nodelay(true);
        Ok(TcpStream { s })
    }

    pub async fn read(&self, buf: &mut [u8]) -> io::Result<usize> {
        retry(|| {
            let mut s = &self.s;
            s.read(&mut *buf)
        })
        .await
    }

    pub async fn write(&self, buf: &[u8]) -> io::Result<usize> {
        retry(|| {
            let mut s = &self.s;
            s.write(buf)
        })
        .await
    }

    pub async fn write_all(&self, buf: &[u8]) -> io::Result<()> {
        let mut off = 0;
        while off < buf.len() {
            let n = self.write(&buf[off..]).await?;
            if n == 0 {
                return Err(io::ErrorKind::WriteZero.into());
            }
            off += n;
        }
        Ok(())
    }

    pub async fn read_exact(&self, buf: &mut [u8]) -> io::Result<()> {
        let mut off = 0;
        while off < buf.len() {
            let n = self.read(&mut buf[off..]).await?;
            if n == 0 {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            off += n;
        }
        Ok(())
    }

    /// Sends a FIN on the write side; reads continue.
    pub fn shutdown_write(&self) -> io::Result<()> {
        self.s.shutdown(Shutdown::Write)
    }
}

pub struct TcpListener {
    l: std::net::TcpListener,
}

impl TcpListener {
    pub async fn bind(addr: &str) -> io::Result<TcpListener> {
        let l = std::net::TcpListener::bind(addr)?;
        l.set_nonblocking(true)?;
        Ok(TcpListener { l })
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.l.local_addr()
    }

    pub async fn accept(&self) -> io::Result<(TcpStream, SocketAddr)> {
        let (s, a) = retry(|| self.l.accept()).await?;
        Ok((TcpStream::from_std(s)?, a))
    }
}

}
