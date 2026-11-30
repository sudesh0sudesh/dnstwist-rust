//! The SSRF guard proxy for headless Chrome (deviation 21).
//!
//! Chrome renders candidate pages through this in-process HTTP proxy on
//! `127.0.0.1`, so every connection it makes for a page, subresources and
//! redirects included, passes the same private-target check as the page
//! fetches. It understands:
//! - `CONNECT host:port` (a tunnel, used for `https` and WebSockets);
//! - absolute-form requests (`GET http://host/path HTTP/1.1`), forwarded
//!   in origin form with the `Proxy-*` and hop-by-hop headers dropped,
//!   `Host` taken from the URL and `Connection: close` towards the target.
//!
//! Every request on a kept-alive client connection is parsed, routed and
//! checked on its own. Request heads are parsed strictly (a malformed
//! header line or an ambiguous body framing is refused; a bare `\n` line
//! end is accepted, harmless since heads are re-serialised with `\r\n`);
//! response heads leniently, as Chrome reads them, and their framing
//! (length, chunked, to the close) decides whether the client connection
//! stays open. A reply with no status line at all (no `http`, in any case,
//! starting in its first 5 bytes: `reply_kind`) is relayed verbatim up to
//! the target's close, then the client connection is closed: Chrome sees
//! the bytes it would see without the guard (an HTTP/0.9 body on the
//! scheme's default port, else `net::ERR_INVALID_HTTP_RESPONSE`; deviation
//! 23). A reply that has `http` there but whose status line the guard
//! cannot parse (`HTTP/1.x DDD` exactly, at the start) is still closed
//! without a response, where Chrome would read some of them leniently
//! (leading junk, `http/1.1` in lower case, a missing code).
//!
//! **Routing.** When [`Proxies::for_scheme_no_bypass`] names an upstream
//! proxy (`https` for `CONNECT`, `http` for absolute-form), the request is
//! chained to it: `CONNECT` through it, or forwarded to it in absolute
//! form. Upstream's Chrome applies no bypass list, so neither does the
//! guard, and the upstream proxy resolves the target (deviation 21: not
//! covered). The proxy URL's credentials are never sent (Plan 3 ruling R11):
//! the guard is an unauthenticated local listener and must not lend the
//! user's proxy identity to other local users; upstream's Chrome does not
//! use them either. A `407` from the upstream proxy is relayed for
//! absolute-form and becomes `502` for `CONNECT`. Only `http` proxies chain (a URL with no scheme is one); any
//! other upstream scheme is refused. Otherwise the host is resolved
//! (`net::connect_host`: the system resolver, or the test hooks), the
//! non-public addresses are dropped and the rest are tried in order.
//!
//! **Refusals** never render a page: `CONNECT` gets `502` (Chrome:
//! `net::ERR_TUNNEL_CONNECTION_FAILED`); an absolute-form request gets
//! its client connection closed without a response (Chrome: a navigation
//! error such as `net::ERR_EMPTY_RESPONSE`). A connect failure is refused
//! the same way. A refusal thus never sends a byte that is not a
//! well-formed response, so it never reaches Chrome as
//! `net::ERR_INVALID_HTTP_RESPONSE`, which `Browser::get` renders. A
//! refused `CONNECT` of Chrome's HTTPS upgrade (`http://name/` on port
//! 80) ends the navigation as `net::ERR_BLOCKED_BY_CLIENT`, which
//! `Browser::get` renders for a target's own failure; so every request is
//! recorded in the guard's [`RefusalLog`] (in flight on arrival, then
//! cleared or refused, before the client is answered), and `get` renders
//! that error only when the log shows no refusal for the hosts concerned.
//!
//! **Bounds.** At most `min(256, max(16, soft RLIMIT_NOFILE / 8))` client
//! connections are served at once (more wait in the listen backlog); each
//! holds two descriptors (client and target socket, never duplicated), so
//! with a soft limit of 128 or more the guard stays within a quarter of
//! it and leaves the rest to DNS, WHOIS, banners and Chrome (below 128 the
//! floor of 16 connections, 32 descriptors, is more). The cap is per
//! guard: each scan call that renders starts its own, so concurrent scans
//! in one process add up. The limit is read when the
//! guard starts and never changed (it is process-wide); a request head may have 64 KiB, a
//! response head 256 KiB (Chrome's own limit); connecting gives up after
//! the `timeout` given to [`GuardProxy::start`] (the scanner's
//! `pageload_timeout`, as long as Chrome would wait); a connection with no
//! traffic either way for 60 s is closed, and while the connection cap is
//! reached one with none for 1 s (final review M2: Chrome keeps idle
//! kept-alive and tunnel connections pooled, and with every worker's
//! Chrome sharing the guard a new connection would otherwise wait for
//! the 60 s, past the page-load timeout). A connection waiting on a slow
//! target is idle too, so at the cap a target silent for over 1 s loses
//! its connection.
//!
//! **Shutdown.** Every wait is sliced (at most 100 ms) and checks a stop
//! token. Dropping the [`GuardProxy`] cancels it, shuts every open socket
//! down and joins its threads. A connect in progress is abandoned to its
//! helper thread, as in `net::run_sliced`: the TCP connect is bounded by
//! `timeout`, but a resolution in progress (`getaddrinfo`) only by the
//! system resolver's own timeout.

use super::CancelToken;
use super::http::{ProxyEndpoint, get_hostport, proxy_endpoint};
use super::net::{SLICE, connect_host_cleared, deadline_after};
use super::options::TestHooks;
use super::proxy::Proxies;
use super::refusals::{ANY_HOST, RefusalLog, Ticket};
use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, Ipv6Addr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

/// The largest response head relayed (Chrome's `kMaxHeadersSize`).
const MAX_RESPONSE_HEAD: usize = 256 * 1024;
/// How often the accept loop polls its non-blocking listener.
const POLL: Duration = Duration::from_millis(5);
/// The idle limit while the connection cap is reached: idle kept-alive
/// and tunnel connections (Chrome pools up to 32 per browser, and every
/// worker's Chrome shares the guard) give their slots up to new ones.
const FULL_IDLE: Duration = Duration::from_secs(1);
/// The relay buffer.
const COPY: usize = 16 * 1024;
const CONNECT_OK: &[u8] = b"HTTP/1.1 200 Connection established\r\n\r\n";
const BAD_GATEWAY: &[u8] =
    b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";

/// The guard's bounds.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Limits {
    /// Client connections served at once.
    pub(crate) connections: usize,
    /// The largest request head, and the longest chunk-size or trailer
    /// line.
    pub(crate) head: usize,
    /// A connection with no traffic either way for this long is closed.
    pub(crate) idle: Duration,
}

impl Limits {
    pub(crate) const DEFAULT: Limits = Limits {
        connections: 256,
        head: 64 * 1024,
        idle: Duration::from_secs(60),
    };
}

/// The concurrent-connection cap for a soft `RLIMIT_NOFILE` of `soft`
/// (`None`: unlimited): `min(256, max(16, soft / 8))`. Each connection
/// holds two descriptors, so from a soft limit of 128 up the guard uses
/// at most a quarter of them; below it the floor of 16 is more.
pub(crate) fn connection_cap(soft: Option<u64>) -> usize {
    let Some(soft) = soft else {
        return Limits::DEFAULT.connections;
    };
    let cap = (soft / 8).clamp(16, 256);
    usize::try_from(cap).unwrap_or(Limits::DEFAULT.connections)
}

/// The soft `RLIMIT_NOFILE`; `None` when unlimited or unreadable.
fn soft_nofile() -> Option<u64> {
    // SAFETY: an all-zero rlimit is a valid out value.
    let mut limit: libc::rlimit = unsafe { std::mem::zeroed() };
    // SAFETY: a valid resource and out pointer.
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) } != 0 {
        return None;
    }
    if limit.rlim_cur == libc::RLIM_INFINITY {
        return None;
    }
    #[allow(clippy::useless_conversion)] // rlim_t is u64 on the targets built
    u64::try_from(limit.rlim_cur).ok()
}

/// The in-process SSRF guard proxy (see the module docs). It belongs to
/// one scan call; dropping it stops it.
pub struct GuardProxy {
    addr: SocketAddr,
    shared: Arc<Shared>,
    accept: Option<JoinHandle<()>>,
}

impl std::fmt::Debug for GuardProxy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GuardProxy")
            .field("addr", &self.addr)
            .finish_non_exhaustive()
    }
}

/// What the accept loop and the connection threads share.
struct Shared {
    proxies: Arc<Proxies>,
    hooks: TestHooks,
    timeout: Duration,
    limits: Limits,
    stop: CancelToken,
    /// Set by the accept loop while `limits.connections` are open: the
    /// idle limit is then at most [`FULL_IDLE`].
    full: AtomicBool,
    /// Every open socket (shared, not duplicated), shut down on drop.
    sockets: Mutex<HashMap<u64, Arc<TcpStream>>>,
    next_socket: AtomicU64,
    /// Why each request was answered as it was (`Browser::get`).
    refusals: Arc<RefusalLog>,
}

impl GuardProxy {
    /// Binds `127.0.0.1:0` and serves on its own threads. `proxies` are
    /// the run's proxy settings (the upstream to chain to), `timeout` the
    /// connect timeout.
    pub fn start(
        proxies: Arc<Proxies>,
        hooks: TestHooks,
        timeout: Duration,
    ) -> io::Result<GuardProxy> {
        let limits = Limits {
            connections: connection_cap(soft_nofile()),
            ..Limits::DEFAULT
        };
        GuardProxy::start_with(proxies, hooks, timeout, limits)
    }

    pub(crate) fn start_with(
        proxies: Arc<Proxies>,
        hooks: TestHooks,
        timeout: Duration,
        limits: Limits,
    ) -> io::Result<GuardProxy> {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        listener.set_nonblocking(true)?;
        let addr = listener.local_addr()?;
        let shared = Arc::new(Shared {
            proxies,
            hooks,
            timeout,
            limits,
            stop: CancelToken::new(),
            full: AtomicBool::new(false),
            sockets: Mutex::new(HashMap::new()),
            next_socket: AtomicU64::new(0),
            refusals: Arc::new(RefusalLog::new(timeout)),
        });
        let s = shared.clone();
        let accept = thread::Builder::new()
            .name("dnstwist-guard".into())
            .spawn(move || accept_loop(&listener, &s))?;
        Ok(GuardProxy {
            addr,
            shared,
            accept: Some(accept),
        })
    }

    /// The address Chrome's `--proxy-server` points at.
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// The guard's refusal log, for the browsers rendering through it
    /// (`BrowserConfig::refusals`).
    pub fn refusals(&self) -> Arc<RefusalLog> {
        self.shared.refusals.clone()
    }
}

impl Drop for GuardProxy {
    fn drop(&mut self) {
        self.shared.stop.cancel();
        for stream in self.shared.sockets().values() {
            let _ = stream.shutdown(Shutdown::Both);
        }
        if let Some(accept) = self.accept.take() {
            let _ = accept.join();
        }
    }
}

impl Shared {
    fn sockets(&self) -> MutexGuard<'_, HashMap<u64, Arc<TcpStream>>> {
        self.sockets.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Records `stream` (another reference, no new descriptor) so that
    /// dropping the guard shuts it down; the record goes when the returned
    /// value is dropped. A socket registered after the stop is shut down
    /// at once.
    fn register(&self, stream: &Arc<TcpStream>) -> Registered<'_> {
        let key = self.next_socket.fetch_add(1, Ordering::Relaxed);
        self.sockets().insert(key, stream.clone());
        if self.stop.is_cancelled() {
            let _ = stream.shutdown(Shutdown::Both);
        }
        Registered { shared: self, key }
    }
}

struct Registered<'a> {
    shared: &'a Shared,
    key: u64,
}

impl Drop for Registered<'_> {
    fn drop(&mut self) {
        self.shared.sockets().remove(&self.key);
    }
}

/// Accepts until stopped, one thread per client connection, at most
/// `limits.connections` at once (while that many are open, `Shared::full`
/// is set and idle connections close after [`FULL_IDLE`]); then joins
/// them all.
fn accept_loop(listener: &TcpListener, shared: &Arc<Shared>) {
    let mut conns: Vec<JoinHandle<()>> = Vec::new();
    while !shared.stop.is_cancelled() {
        conns.retain(|h| !h.is_finished());
        let full = conns.len() >= shared.limits.connections;
        shared.full.store(full, Ordering::Relaxed);
        if full {
            thread::sleep(POLL);
            continue;
        }
        match listener.accept() {
            Ok((stream, _)) => {
                let s = shared.clone();
                // A failed spawn drops (closes) the connection.
                if let Ok(handle) = thread::Builder::new()
                    .name("dnstwist-guard-conn".into())
                    .spawn(move || serve(&s, stream))
                {
                    conns.push(handle);
                }
            }
            Err(_) => thread::sleep(POLL),
        }
    }
    for handle in conns {
        let _ = handle.join();
    }
}

// ------------------------------------------------------------ plumbing

/// The connection is over (EOF where more was needed, an error, a
/// malformed message, the idle limit or the stop).
#[derive(Debug)]
struct Closed;

/// One client connection's context.
struct Ctx<'a> {
    shared: &'a Shared,
    start: Instant,
    /// Milliseconds from `start` to the last byte moved either way.
    last: AtomicU64,
}

impl Ctx<'_> {
    fn now_ms(&self) -> u64 {
        u64::try_from(self.start.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    fn touch(&self) {
        self.last.store(self.now_ms(), Ordering::Relaxed);
    }

    fn alive(&self) -> bool {
        let idle = self
            .now_ms()
            .saturating_sub(self.last.load(Ordering::Relaxed));
        let mut limit = self.shared.limits.idle;
        if self.shared.full.load(Ordering::Relaxed) {
            limit = limit.min(FULL_IDLE);
        }
        !self.shared.stop.is_cancelled() && u128::from(idle) < limit.as_millis()
    }

    /// One read, in slices; `Ok(0)` at EOF.
    fn read(&self, mut stream: &TcpStream, buf: &mut [u8]) -> Result<usize, Closed> {
        loop {
            if !self.alive() {
                return Err(Closed);
            }
            match stream.read(buf) {
                Ok(n) => {
                    if n > 0 {
                        self.touch();
                    }
                    return Ok(n);
                }
                Err(e) if is_slice_end(&e) => {}
                Err(_) => return Err(Closed),
            }
        }
    }

    fn write(&self, mut stream: &TcpStream, mut data: &[u8]) -> Result<(), Closed> {
        while !data.is_empty() {
            if !self.alive() {
                return Err(Closed);
            }
            match stream.write(data) {
                Ok(0) => return Err(Closed),
                Ok(n) => {
                    data = &data[n..];
                    self.touch();
                }
                Err(e) if is_slice_end(&e) => {}
                Err(_) => return Err(Closed),
            }
        }
        Ok(())
    }

    /// `net::connect_host` with the guard's timeout and stop token;
    /// `ticket` is cleared once the guard's policy let the host through
    /// (before the connect itself).
    fn connect(
        &self,
        host: &str,
        port: i64,
        guarded: bool,
        ticket: &mut Ticket<'_>,
    ) -> Result<Arc<TcpStream>, Closed> {
        let timeout = self.shared.timeout;
        let ceiling = deadline_after(Instant::now(), timeout);
        let stream = connect_host_cleared(
            host,
            port,
            guarded,
            timeout,
            ceiling,
            &self.shared.hooks,
            &self.shared.stop,
            || ticket.clear(),
        )
        .map_err(|_| Closed)?;
        prepare(&stream)?;
        self.touch();
        Ok(Arc::new(stream))
    }
}

fn is_slice_end(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut | io::ErrorKind::Interrupted
    )
}

/// Blocking with slice timeouts, so that every wait checks the stop.
fn prepare(stream: &TcpStream) -> Result<(), Closed> {
    stream.set_nonblocking(false).map_err(|_| Closed)?;
    stream.set_read_timeout(Some(SLICE)).map_err(|_| Closed)?;
    stream.set_write_timeout(Some(SLICE)).map_err(|_| Closed)?;
    let _ = stream.set_nodelay(true);
    Ok(())
}

/// A socket and the bytes read from it but not used yet.
struct Peer {
    stream: Arc<TcpStream>,
    buf: Vec<u8>,
}

impl Peer {
    fn new(stream: Arc<TcpStream>) -> Peer {
        Peer {
            stream,
            buf: Vec::new(),
        }
    }

    /// Reads more into `buf`; false at EOF.
    fn fill(&mut self, cx: &Ctx<'_>) -> Result<bool, Closed> {
        let mut chunk = [0u8; COPY];
        let n = cx.read(&self.stream, &mut chunk)?;
        self.buf.extend_from_slice(&chunk[..n]);
        Ok(n > 0)
    }

    /// A message head, through its blank line, of at most `max` bytes.
    /// `None` at EOF before any byte of it.
    fn head(&mut self, cx: &Ctx<'_>, max: usize) -> Result<Option<Vec<u8>>, Closed> {
        let mut from = 0;
        loop {
            if let Some(end) = head_end(&self.buf, from) {
                if end > max {
                    return Err(Closed);
                }
                return Ok(Some(self.buf.drain(..end).collect()));
            }
            if self.buf.len() >= max {
                return Err(Closed);
            }
            from = self.buf.len().saturating_sub(2);
            if !self.fill(cx)? {
                return if self.buf.is_empty() {
                    Ok(None)
                } else {
                    Err(Closed)
                };
            }
        }
    }

    /// What the reply starting in `buf` is (`reply_kind`), reading as
    /// much as that takes (at most 8 bytes).
    fn classify_reply(&mut self, cx: &Ctx<'_>) -> Result<ReplyKind, Closed> {
        loop {
            if let Some(kind) = reply_kind(&self.buf, false) {
                return Ok(kind);
            }
            if !self.fill(cx)? {
                return Ok(reply_kind(&self.buf, true).unwrap_or(ReplyKind::NotHttp));
            }
        }
    }

    /// One line, through its `\n`, of at most `max` bytes.
    fn line(&mut self, cx: &Ctx<'_>, max: usize) -> Result<Vec<u8>, Closed> {
        let mut from = 0;
        loop {
            if let Some(i) = self.buf[from..].iter().position(|&b| b == b'\n') {
                let end = from + i + 1;
                if end > max {
                    return Err(Closed);
                }
                return Ok(self.buf.drain(..end).collect());
            }
            if self.buf.len() >= max {
                return Err(Closed);
            }
            from = self.buf.len();
            if !self.fill(cx)? {
                return Err(Closed);
            }
        }
    }

    /// Relays exactly `n` bytes to `dst`.
    fn copy_exact(&mut self, cx: &Ctx<'_>, mut n: u64, dst: &TcpStream) -> Result<(), Closed> {
        while n > 0 {
            if self.buf.is_empty() && !self.fill(cx)? {
                return Err(Closed);
            }
            let k = self.buf.len().min(usize::try_from(n).unwrap_or(usize::MAX));
            cx.write(dst, &self.buf[..k])?;
            self.buf.drain(..k);
            n -= k as u64;
        }
        Ok(())
    }

    /// Relays everything up to EOF to `dst`.
    fn copy_to_end(&mut self, cx: &Ctx<'_>, dst: &TcpStream) -> Result<(), Closed> {
        loop {
            if !self.buf.is_empty() {
                cx.write(dst, &self.buf)?;
                self.buf.clear();
            }
            if !self.fill(cx)? {
                return Ok(());
            }
        }
    }

    /// Relays a chunked body, verbatim, through its trailer section.
    fn copy_chunked(&mut self, cx: &Ctx<'_>, dst: &TcpStream) -> Result<(), Closed> {
        let max = cx.shared.limits.head;
        loop {
            let line = self.line(cx, max)?;
            let size = chunk_size(&line).ok_or(Closed)?;
            cx.write(dst, &line)?;
            if size == 0 {
                loop {
                    let line = self.line(cx, max)?;
                    cx.write(dst, &line)?;
                    if is_blank(&line) {
                        return Ok(());
                    }
                }
            }
            self.copy_exact(cx, size, dst)?;
            let end = self.line(cx, 2)?;
            if !is_blank(&end) {
                return Err(Closed);
            }
            cx.write(dst, &end)?;
        }
    }

    fn copy_body(&mut self, cx: &Ctx<'_>, body: Body, dst: &TcpStream) -> Result<(), Closed> {
        match body {
            Body::Length(n) => self.copy_exact(cx, n, dst),
            Body::Chunked => self.copy_chunked(cx, dst),
            Body::ToClose => self.copy_to_end(cx, dst),
        }
    }
}

// ------------------------------------------------------------- parsing

/// What a target's reply is to Chrome.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ReplyKind {
    /// It starts like a status line.
    Http,
    /// HTTP/0.9 to Chrome: no status line.
    NotHttp,
    /// The target closed without a byte (`net::ERR_EMPTY_RESPONSE`).
    Empty,
}

/// How Chrome classifies a reply beginning with `buf`
/// (`HttpUtil::LocateStartOfStatusLine` and
/// `HttpStreamParser::FindAndParseResponseHeaders`): HTTP when `http`, in
/// any case, starts at one of its first 5 bytes; not HTTP once 8 bytes
/// hold none, or when the target closed (`eof`) after fewer; `None` while
/// that is undecided.
fn reply_kind(buf: &[u8], eof: bool) -> Option<ReplyKind> {
    let http = (0..=4).any(|i| {
        buf.get(i..i + 4)
            .is_some_and(|w| w.eq_ignore_ascii_case(b"http"))
    });
    if http {
        Some(ReplyKind::Http)
    } else if buf.len() >= 8 || (eof && !buf.is_empty()) {
        Some(ReplyKind::NotHttp)
    } else if eof {
        Some(ReplyKind::Empty)
    } else {
        None
    }
}

/// The index just past the blank line ending a head (`\r\n\r\n` or a
/// bare `\n\n`), looking from `from`.
fn head_end(buf: &[u8], from: usize) -> Option<usize> {
    (from..buf.len()).find_map(|i| {
        if buf[i] != b'\n' {
            return None;
        }
        match buf.get(i + 1..) {
            Some([b'\n', ..]) => Some(i + 2),
            Some([b'\r', b'\n', ..]) => Some(i + 3),
            _ => None,
        }
    })
}

fn is_blank(line: &[u8]) -> bool {
    line == b"\r\n" || line == b"\n"
}

fn strip_eol(line: &[u8]) -> &[u8] {
    let line = line.strip_suffix(b"\n").unwrap_or(line);
    line.strip_suffix(b"\r").unwrap_or(line)
}

/// A chunk-size line: 1 to 16 hex digits, then optional whitespace and
/// `;` extensions.
fn chunk_size(line: &[u8]) -> Option<u64> {
    let line = strip_eol(line);
    let digits = line.iter().take_while(|b| b.is_ascii_hexdigit()).count();
    if digits == 0 || digits > 16 {
        return None;
    }
    let rest = &line[digits..];
    let rest = &rest[rest
        .iter()
        .take_while(|&&b| b == b' ' || b == b'\t')
        .count()..];
    if !(rest.is_empty() || rest[0] == b';') {
        return None;
    }
    u64::from_str_radix(std::str::from_utf8(&line[..digits]).ok()?, 16).ok()
}

/// RFC 9110 `tchar`.
fn is_tchar(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b)
}

/// A parsed message head.
#[derive(Debug)]
struct Head {
    /// The request or status line, without its line end.
    line: Vec<u8>,
    /// Names as sent, values without surrounding whitespace.
    headers: Vec<(String, Vec<u8>)>,
}

/// One `name: value` header line: a token name and a value without
/// surrounding whitespace, bare CR or NUL.
fn header_line(line: &[u8]) -> Option<(String, Vec<u8>)> {
    let colon = line.iter().position(|&b| b == b':')?;
    let (name, value) = (&line[..colon], &line[colon + 1..]);
    if name.is_empty() || !name.iter().all(|&b| is_tchar(b)) {
        return None;
    }
    if value.iter().any(|&b| b == b'\r' || b == 0) {
        return None;
    }
    let is_ows = |b: &&u8| **b == b' ' || **b == b'\t';
    let start = value.iter().take_while(is_ows).count();
    let end = value.len() - value[start..].iter().rev().take_while(is_ows).count();
    Some((
        String::from_utf8(name.to_vec()).ok()?,
        value[start..end].to_vec(),
    ))
}

impl Head {
    /// A request head, strictly: an ASCII first line and only valid
    /// header lines (no obsolete line folding); anything else is refused.
    fn request(raw: &[u8]) -> Option<Head> {
        let mut lines = raw.split(|&b| b == b'\n').map(strip_eol);
        let first = lines.next()?;
        if first.is_empty() || first.iter().any(|&b| !(0x20..0x7f).contains(&b)) {
            return None;
        }
        let mut headers = Vec::new();
        for line in lines.take_while(|l| !l.is_empty()) {
            headers.push(header_line(line)?);
        }
        Some(Head {
            line: first.to_vec(),
            headers,
        })
    }

    /// A response head, leniently, as Chrome reads one: a status line
    /// `HTTP/1.x DDD` with any reason phrase; folded or malformed header
    /// lines are dropped rather than failing the page.
    fn response(raw: &[u8]) -> Option<(Head, bool, u16)> {
        let mut lines = raw.split(|&b| b == b'\n').map(strip_eol);
        let first = lines.next()?;
        let (old, code) = status(first)?;
        let headers = lines
            .take_while(|l| !l.is_empty())
            .filter_map(header_line)
            .collect();
        let head = Head {
            line: first.to_vec(),
            headers,
        };
        Some((head, old, code))
    }

    fn values<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a [u8]> + 'a {
        self.headers
            .iter()
            .filter(move |(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_slice())
    }

    /// The comma-separated tokens of every `name` header, lowercased.
    fn tokens(&self, name: &str) -> Vec<String> {
        self.values(name)
            .flat_map(|v| v.split(|&b| b == b','))
            .map(|t| String::from_utf8_lossy(t).trim().to_ascii_lowercase())
            .filter(|t| !t.is_empty())
            .collect()
    }

    /// The headers without the hop-by-hop ones (`Connection`, the names
    /// it lists, `Keep-Alive`, `TE`, `Upgrade`, `Proxy-*`) and `Host`.
    fn end_to_end(&self) -> impl Iterator<Item = &(String, Vec<u8>)> {
        let listed = self.tokens("connection");
        self.headers.iter().filter(move |(k, _)| {
            let k = k.to_ascii_lowercase();
            !(matches!(
                k.as_str(),
                "connection" | "keep-alive" | "te" | "upgrade" | "host"
            ) || k.starts_with("proxy-")
                || listed.contains(&k))
        })
    }
}

/// How a message body is delimited.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Body {
    Length(u64),
    Chunked,
    ToClose,
}

/// A `Content-Length` value: 1 to 19 digits.
fn content_length(v: &[u8]) -> Option<u64> {
    if v.is_empty() || v.len() > 19 || !v.iter().all(u8::is_ascii_digit) {
        return None;
    }
    std::str::from_utf8(v).ok()?.parse().ok()
}

/// A request's body framing; `None` for an ambiguous one (both headers,
/// a coding other than `chunked`, differing lengths), which is refused.
fn request_body(head: &Head) -> Option<Body> {
    let te = head.tokens("transfer-encoding");
    let lengths: Vec<&[u8]> = head.values("content-length").collect();
    if head.values("transfer-encoding").next().is_some() {
        return (lengths.is_empty() && te == ["chunked"]).then_some(Body::Chunked);
    }
    match lengths.split_first() {
        None => Some(Body::Length(0)),
        Some((first, rest)) => {
            let n = content_length(first)?;
            rest.iter().all(|v| v == first).then_some(Body::Length(n))
        }
    }
}

/// A response's body framing (RFC 9112 section 6.3), for a final status.
fn response_body(head: &Head, code: u16, head_request: bool) -> Body {
    if code == 101 {
        return Body::ToClose;
    }
    if head_request || code == 204 || code == 304 {
        return Body::Length(0);
    }
    if head.values("transfer-encoding").next().is_some() {
        return match head.tokens("transfer-encoding").last() {
            Some(last) if last == "chunked" => Body::Chunked,
            _ => Body::ToClose,
        };
    }
    let lengths: Vec<&[u8]> = head.values("content-length").collect();
    match lengths.split_first() {
        Some((first, rest)) if rest.iter().all(|v| v == first) => {
            content_length(first).map_or(Body::ToClose, Body::Length)
        }
        _ => Body::ToClose,
    }
}

/// A status line `HTTP/1.x DDD[ reason]`: (whether HTTP/1.0, the code).
/// The reason phrase may hold any byte but NUL.
fn status(line: &[u8]) -> Option<(bool, u16)> {
    let rest = line.strip_prefix(b"HTTP/1.")?;
    let [minor, b' ', c1, c2, c3, reason @ ..] = rest else {
        return None;
    };
    let code = [*c1, *c2, *c3];
    if !minor.is_ascii_digit()
        || !code.iter().all(u8::is_ascii_digit)
        || !(reason.is_empty() || reason[0] == b' ')
        || reason.contains(&0)
    {
        return None;
    }
    let code = code.iter().fold(0u16, |n, d| n * 10 + u16::from(d - b'0'));
    Some((*minor == b'0', code))
}

/// A request line `METHOD target HTTP/1.x`: (method, target, HTTP/1.0).
fn request_line(line: &str) -> Option<(&str, &str, bool)> {
    let mut parts = line.split(' ');
    let (method, target, version) = (parts.next()?, parts.next()?, parts.next()?);
    if parts.next().is_some() || method.is_empty() || !method.bytes().all(is_tchar) {
        return None;
    }
    if target.is_empty() {
        return None;
    }
    let old = match version {
        "HTTP/1.1" => false,
        "HTTP/1.0" => true,
        _ => None?,
    };
    Some((method, target, old))
}

/// An authority `host[:port]` (`[v6]` for IPv6): the host to resolve
/// (without brackets) and the port; `default` when there is no port.
fn authority(text: &str, default: Option<u16>) -> Option<(String, u16)> {
    let (host, port) = if let Some(rest) = text.strip_prefix('[') {
        let (v6, after) = rest.split_once(']')?;
        v6.parse::<Ipv6Addr>().ok()?;
        let port = match after {
            "" => None,
            p => Some(p.strip_prefix(':')?),
        };
        (v6, port)
    } else {
        match text.rsplit_once(':') {
            Some((h, p)) => (h, Some(p)),
            None => (text, None),
        }
    };
    let port = match port {
        None | Some("") => default?,
        Some(p) if p.len() <= 5 && p.bytes().all(|b| b.is_ascii_digit()) => p.parse().ok()?,
        Some(_) => return None,
    };
    let bad = |b: u8| !b.is_ascii_graphic() || b"/\\?#@[]:".contains(&b);
    if port == 0 || host.is_empty() || (!text.starts_with('[') && host.bytes().any(bad)) {
        return None;
    }
    Some((host.to_string(), port))
}

/// An absolute-form `http://` target.
#[derive(Debug, PartialEq, Eq)]
struct HttpUrl<'a> {
    /// As sent, for `Host`.
    authority: &'a str,
    host: String,
    port: u16,
    /// Origin form: the path and query, `/` when empty; no fragment.
    path: String,
}

fn http_url(target: &str) -> Option<HttpUrl<'_>> {
    let scheme = target.get(..7)?;
    if !scheme.eq_ignore_ascii_case("http://") {
        return None;
    }
    let rest = &target[7..];
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let (auth, path) = rest.split_at(end);
    let (host, port) = authority(auth, Some(80))?;
    let path = path.split('#').next().unwrap_or("");
    let path = match path.as_bytes().first() {
        None => "/".to_string(),
        Some(b'?') => format!("/{path}"),
        Some(_) => path.to_string(),
    };
    Some(HttpUrl {
        authority: auth,
        host,
        port,
        path,
    })
}

/// Where a request goes.
#[derive(Debug, PartialEq, Eq)]
enum Route {
    Direct,
    /// An upstream `http` proxy's host and port; its URL's credentials are
    /// deliberately not kept (Plan 3 ruling R11).
    Upstream {
        host: String,
        port: i64,
    },
}

/// The upstream proxy for `scheme`, without bypass; `None` when the
/// entry cannot be chained (not an `http` proxy, or unparsable).
fn route(proxies: &Proxies, scheme: &str) -> Option<Route> {
    let Some(proxy) = proxies.for_scheme_no_bypass(scheme) else {
        return Some(Route::Direct);
    };
    let ProxyEndpoint {
        scheme, hostport, ..
    } = proxy_endpoint(proxy).ok()?;
    if !scheme.is_none_or(|s| s.eq_ignore_ascii_case("http")) {
        return None;
    }
    let (host, port) = get_hostport(&hostport, 80).ok()?;
    Some(Route::Upstream { host, port })
}

/// Whether the client asked to close after this exchange.
fn client_closes(head: &Head, old: bool) -> bool {
    let mut tokens = head.tokens("connection");
    tokens.extend(head.tokens("proxy-connection"));
    tokens.iter().any(|t| t == "close") || (old && !tokens.iter().any(|t| t == "keep-alive"))
}

// ------------------------------------------------------------- serving

fn serve(shared: &Shared, stream: TcpStream) {
    let cx = Ctx {
        shared,
        start: Instant::now(),
        last: AtomicU64::new(0),
    };
    if prepare(&stream).is_err() {
        return;
    }
    let stream = Arc::new(stream);
    let _registered = shared.register(&stream);
    let mut client = Peer::new(stream);
    loop {
        let Ok(Some(raw)) = client.head(&cx, shared.limits.head) else {
            return;
        };
        let Some(head) = Head::request(&raw) else {
            return;
        };
        let line = String::from_utf8_lossy(&head.line).into_owned();
        let Some((method, target, old)) = request_line(&line) else {
            return;
        };
        if method == "CONNECT" {
            return tunnel_request(&cx, client, target);
        }
        match forward(&cx, &mut client, &head, method, target, old) {
            Ok(true) => {}
            Ok(false) | Err(Closed) => return,
        }
    }
}

/// `CONNECT target`: `200` and a tunnel, or `502`. The request is in the
/// refusal log until it is answered: cleared once the guard's policy let
/// it through, else refused (an authority that does not parse, or a route
/// the guard cannot chain, for every host).
fn tunnel_request(cx: &Ctx<'_>, client: Peer, target: &str) {
    let shared = cx.shared;
    let Some((host, port)) = authority(target, None) else {
        shared.refusals.refuse(ANY_HOST);
        let _ = cx.write(&client.stream, BAD_GATEWAY);
        return;
    };
    let mut ticket = shared.refusals.begin(&host);
    let opened = (|| {
        let Some(route) = route(&shared.proxies, "https") else {
            shared.refusals.refuse(ANY_HOST);
            return Err(Closed);
        };
        let (stream, chained) = match route {
            Route::Direct => (
                cx.connect(&host, i64::from(port), true, &mut ticket)?,
                false,
            ),
            Route::Upstream { host, port } => (cx.connect(&host, port, false, &mut ticket)?, true),
        };
        let registered = shared.register(&stream);
        let mut server = Peer::new(stream);
        if chained {
            // No `Proxy-Authorization` (Plan 3 ruling R11): a 407 becomes 502.
            let msg = format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n");
            cx.write(&server.stream, msg.as_bytes())?;
            let raw = server.head(cx, MAX_RESPONSE_HEAD)?.ok_or(Closed)?;
            let (_, _, code) = Head::response(&raw).ok_or(Closed)?;
            if !(200..300).contains(&code) {
                return Err(Closed);
            }
        }
        Ok((server, registered))
    })();
    match opened {
        Ok((server, _registered)) => {
            drop(ticket);
            tunnel(cx, client, server);
        }
        Err(Closed) => {
            // Ended (refused unless cleared) before Chrome hears of it.
            drop(ticket);
            let _ = cx.write(&client.stream, BAD_GATEWAY);
        }
    }
}

/// Answers `200`, then relays both ways until both sides are done; an
/// EOF on one side half-closes the other, an error closes both. Both
/// directions share the two sockets (`&TcpStream` reads and writes), so a
/// tunnel holds two descriptors.
fn tunnel(cx: &Ctx<'_>, client: Peer, server: Peer) {
    let opened = (|| {
        cx.write(&client.stream, CONNECT_OK)?;
        cx.write(&server.stream, &client.buf)?;
        cx.write(&client.stream, &server.buf)
    })();
    if opened.is_err() {
        return;
    }
    let (client, server) = (&*client.stream, &*server.stream);
    thread::scope(|scope| {
        let down = thread::Builder::new()
            .name("dnstwist-guard-tunnel".into())
            .spawn_scoped(scope, || pump(cx, server, client));
        if down.is_err() {
            return;
        }
        pump(cx, client, server);
    });
}

/// Relays `src` to `dst` until EOF (then half-closes `dst`), or closes
/// both on an error.
fn pump(cx: &Ctx<'_>, src: &TcpStream, dst: &TcpStream) {
    let mut buf = [0u8; COPY];
    let result = loop {
        match cx.read(src, &mut buf) {
            Ok(0) => break Ok(()),
            Ok(n) => {
                if let Err(e) = cx.write(dst, &buf[..n]) {
                    break Err(e);
                }
            }
            Err(e) => break Err(e),
        }
    };
    match result {
        Ok(()) => {
            let _ = dst.shutdown(Shutdown::Write);
        }
        Err(Closed) => {
            let _ = src.shutdown(Shutdown::Both);
            let _ = dst.shutdown(Shutdown::Both);
        }
    }
}

/// An absolute-form request: forwarded, and its response relayed.
/// `Ok(true)`: the client connection stays open for the next request.
fn forward(
    cx: &Ctx<'_>,
    client: &mut Peer,
    head: &Head,
    method: &str,
    target: &str,
    old: bool,
) -> Result<bool, Closed> {
    let refusals = &cx.shared.refusals;
    let Some(url) = http_url(target) else {
        refusals.refuse(ANY_HOST);
        return Err(Closed);
    };
    // In the refusal log until connected (see `tunnel_request`); the
    // ticket ends, refused unless cleared, before the client is closed.
    let mut ticket = refusals.begin(&url.host);
    let body = request_body(head).ok_or(Closed)?;
    let Some(route) = route(&cx.shared.proxies, "http") else {
        refusals.refuse(ANY_HOST);
        return Err(Closed);
    };
    // Chained: absolute form, without `Proxy-Authorization` (Plan 3 ruling R11);
    // the upstream's 407, if any, is relayed like any response.
    let (stream, request_target) = match route {
        Route::Direct => (
            cx.connect(&url.host, i64::from(url.port), true, &mut ticket)?,
            url.path.as_str(),
        ),
        Route::Upstream { host, port } => (cx.connect(&host, port, false, &mut ticket)?, target),
    };
    drop(ticket);
    let _registered = cx.shared.register(&stream);
    let mut server = Peer::new(stream);

    let mut msg = format!("{method} {request_target} HTTP/1.1\r\n").into_bytes();
    msg.extend_from_slice(format!("Host: {}\r\n", url.authority).as_bytes());
    for (k, v) in head.end_to_end() {
        msg.extend_from_slice(k.as_bytes());
        msg.extend_from_slice(b": ");
        msg.extend_from_slice(v);
        msg.extend_from_slice(b"\r\n");
    }
    msg.extend_from_slice(b"Connection: close\r\n\r\n");
    cx.write(&server.stream, &msg)?;
    if body != Body::Length(0) {
        client.copy_body(cx, body, &server.stream)?;
    }

    match server.classify_reply(cx)? {
        // Closed before a byte: refused like a failed connect.
        ReplyKind::Empty => return Err(Closed),
        // Not HTTP: what Chrome would read without the guard.
        ReplyKind::NotHttp => {
            server.copy_to_end(cx, &client.stream)?;
            return Ok(false);
        }
        ReplyKind::Http => {}
    }
    loop {
        let raw = server.head(cx, MAX_RESPONSE_HEAD)?.ok_or(Closed)?;
        let (reply, reply_old, code) = Head::response(&raw).ok_or(Closed)?;
        if (100..200).contains(&code) && code != 101 {
            cx.write(&client.stream, &raw)?;
            continue;
        }
        let body = response_body(&reply, code, method.eq_ignore_ascii_case("HEAD"));
        let close = body == Body::ToClose || reply_old || client_closes(head, old);
        let mut out = reply.line.clone();
        out.extend_from_slice(b"\r\n");
        let listed = reply.tokens("connection");
        for (k, v) in &reply.headers {
            let lower = k.to_ascii_lowercase();
            if matches!(
                lower.as_str(),
                "connection" | "keep-alive" | "proxy-connection"
            ) || listed.contains(&lower)
            {
                continue;
            }
            out.extend_from_slice(k.as_bytes());
            out.extend_from_slice(b": ");
            out.extend_from_slice(v);
            out.extend_from_slice(b"\r\n");
        }
        if close {
            out.extend_from_slice(b"Connection: close\r\n");
        }
        out.extend_from_slice(b"\r\n");
        cx.write(&client.stream, &out)?;
        server.copy_body(cx, body, &client.stream)?;
        return Ok(!close);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn head(raw: &str) -> Head {
        Head::request(raw.as_bytes()).expect("parses")
    }

    #[test]
    fn reply_kinds() {
        use ReplyKind::*;
        for (buf, eof, want) in [
            (&b"HTTP/1.1 200 OK"[..], false, Some(Http)),
            (b"http", false, Some(Http)),
            (b"\r\nHtTp/1.0", false, Some(Http)),
            (b"xxxxhttp", false, Some(Http)),
            (b"xxxxxhttp", false, Some(NotHttp)),
            (b"SSH-2.0-", false, Some(NotHttp)),
            (b"SSH-2.0", false, None),
            (b"htt", false, None),
            (b"", false, None),
            (b"htt", true, Some(NotHttp)),
            (b"x", true, Some(NotHttp)),
            (b"", true, Some(Empty)),
        ] {
            assert_eq!(reply_kind(buf, eof), want, "{buf:?} {eof}");
        }
    }

    #[test]
    fn authorities() {
        let a = |t| authority(t, None);
        assert_eq!(a("example.test:443"), Some(("example.test".into(), 443)));
        assert_eq!(a("[::1]:8443"), Some(("::1".into(), 8443)));
        assert_eq!(
            a("[::ffff:127.0.0.1]:1"),
            Some(("::ffff:127.0.0.1".into(), 1))
        );
        assert_eq!(
            authority("example.test", Some(80)),
            Some(("example.test".into(), 80))
        );
        assert_eq!(
            authority("example.test:", Some(80)),
            Some(("example.test".into(), 80))
        );
        for bad in [
            "example.test",
            "example.test:0",
            "example.test:65536",
            "example.test:+1",
            "example.test:443x",
            "::1:443",
            "[::1]443",
            "[not-v6]:443",
            ":443",
            "a@b:443",
            "a/b:443",
            "a\\b:443",
            "a\u{e9}:443",
        ] {
            assert_eq!(a(bad), None, "{bad}");
        }
    }

    #[test]
    fn absolute_urls() {
        let u = http_url("http://example.test/a?b").unwrap();
        assert_eq!(
            (u.authority, u.host.as_str(), u.port),
            ("example.test", "example.test", 80)
        );
        assert_eq!(u.path, "/a?b");
        let u = http_url("HTTP://[::1]:81?q#f").unwrap();
        assert_eq!(
            (u.authority, u.host.as_str(), u.port),
            ("[::1]:81", "::1", 81)
        );
        assert_eq!(u.path, "/?q");
        assert_eq!(http_url("http://example.test").unwrap().path, "/");
        assert_eq!(http_url("http://e.test/p#frag").unwrap().path, "/p");
        for bad in [
            "/",
            "https://e.test/",
            "http://",
            "http://u@e.test/",
            "http:/e.test",
        ] {
            assert_eq!(http_url(bad), None, "{bad}");
        }
    }

    #[test]
    fn heads() {
        assert_eq!(head_end(b"GET / HTTP/1.1\r\n\r\nrest", 0), Some(18));
        assert_eq!(head_end(b"GET / HTTP/1.1\n\nrest", 0), Some(16));
        assert_eq!(head_end(b"GET / HTTP/1.1\r\nA: b\r\n", 0), None);
        let h = head("GET / HTTP/1.1\r\nA:  x y \t\r\nb: \r\n\r\n");
        assert_eq!(h.line, b"GET / HTTP/1.1");
        assert_eq!(
            h.headers,
            [("A".into(), b"x y".to_vec()), ("b".into(), Vec::new())]
        );
        for bad in [
            "\r\n\r\n",
            "GET / HTTP/1.1\r\n folded\r\n\r\n",
            "GET / HTTP/1.1\r\nno colon\r\n\r\n",
            "GET / HTTP/1.1\r\nbad name: x\r\n\r\n",
            "GET / HTTP/1.1\r\nA: x\ry\r\n\r\n",
            "GET /\u{e9} HTTP/1.1\r\n\r\n",
        ] {
            assert!(Head::request(bad.as_bytes()).is_none(), "{bad:?}");
        }
        assert_eq!(
            request_line("GET http://a/ HTTP/1.1"),
            Some(("GET", "http://a/", false))
        );
        assert_eq!(
            request_line("GET http://a/ HTTP/1.0"),
            Some(("GET", "http://a/", true))
        );
        for bad in [
            "GET  HTTP/1.1",
            "GET / HTTP/2",
            "GET / HTTP/1.1 x",
            "G(T / HTTP/1.1",
        ] {
            assert_eq!(request_line(bad), None, "{bad}");
        }
        assert_eq!(status(b"HTTP/1.1 200 OK"), Some((false, 200)));
        assert_eq!(status(b"HTTP/1.0 404"), Some((true, 404)));
        assert_eq!(
            status("HTTP/1.1 200 D\u{e9}j\u{e0}".as_bytes()),
            Some((false, 200))
        );
        assert_eq!(status(b"HTTP/1.1 599 \xff"), Some((false, 599)));
        for bad in [
            &b"HTTP/2 200"[..],
            b"HTTP/1.1 20",
            b"HTTP/1.1 2000",
            b"HTTP/1.1  200",
            b"HTTP/1.1 200 a\0",
            b"ICY 200 OK",
        ] {
            assert_eq!(status(bad), None, "{bad:?}");
        }
        // Responses: malformed and folded header lines are dropped.
        let raw = b"HTTP/1.1 200 \xe9\r\nA: 1\r\n folded\r\nno colon\r\nbad name: x\r\nB:2\n\r\n";
        let (h, old, code) = Head::response(raw).unwrap();
        assert_eq!(
            (h.line.as_slice(), old, code),
            (&b"HTTP/1.1 200 \xe9"[..], false, 200)
        );
        assert_eq!(
            h.headers,
            [("A".into(), b"1".to_vec()), ("B".into(), b"2".to_vec())]
        );
        for bad in [&b"HTTP/1.1 OK\r\n\r\n"[..], b"\r\n\r\n", b"<html>\r\n\r\n"] {
            assert!(Head::response(bad).is_none(), "{bad:?}");
        }
    }

    #[test]
    fn framing() {
        let req = |h: &str| request_body(&head(&format!("POST http://a/ HTTP/1.1\r\n{h}\r\n")));
        assert_eq!(req(""), Some(Body::Length(0)));
        assert_eq!(req("Content-Length: 5\r\n"), Some(Body::Length(5)));
        assert_eq!(
            req("Content-Length: 5\r\ncontent-length: 5\r\n"),
            Some(Body::Length(5))
        );
        assert_eq!(req("Transfer-Encoding: Chunked\r\n"), Some(Body::Chunked));
        for bad in [
            "Content-Length: 5\r\nContent-Length: 6\r\n",
            "Content-Length: 5, 5\r\n",
            "Content-Length: -1\r\n",
            "Content-Length: \r\n",
            "Transfer-Encoding: chunked\r\nContent-Length: 5\r\n",
            "Transfer-Encoding: gzip, chunked\r\n",
            "Transfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n",
            "Transfer-Encoding: \r\n",
        ] {
            assert_eq!(req(bad), None, "{bad:?}");
        }
        let resp = |h: &str, code, is_head| {
            response_body(
                &head(&format!("HTTP/1.1 {code} X\r\n{h}\r\n")),
                code,
                is_head,
            )
        };
        assert_eq!(resp("Content-Length: 3\r\n", 200, false), Body::Length(3));
        assert_eq!(resp("Content-Length: 3\r\n", 200, true), Body::Length(0));
        assert_eq!(resp("", 204, false), Body::Length(0));
        assert_eq!(resp("", 304, false), Body::Length(0));
        assert_eq!(resp("", 101, false), Body::ToClose);
        assert_eq!(resp("", 200, false), Body::ToClose);
        assert_eq!(resp("Content-Length: x\r\n", 200, false), Body::ToClose);
        assert_eq!(
            resp(
                "Transfer-Encoding: gzip, chunked\r\nContent-Length: 3\r\n",
                200,
                false
            ),
            Body::Chunked
        );
        assert_eq!(
            resp("Transfer-Encoding: gzip\r\n", 200, false),
            Body::ToClose
        );
        assert_eq!(chunk_size(b"1a\r\n"), Some(26));
        assert_eq!(chunk_size(b"0;ext=1\r\n"), Some(0));
        assert_eq!(chunk_size(b"5 \r\n"), Some(5));
        for bad in [
            &b"\r\n"[..],
            b"x\r\n",
            b"+5\r\n",
            b"0x5\r\n",
            b"11111111111111111\r\n",
        ] {
            assert_eq!(chunk_size(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn forwarded_headers_drop_hop_by_hop() {
        let h = head(
            "GET http://a/ HTTP/1.1\r\nHost: b\r\nConnection: X-Gone, keep-alive\r\nX-Gone: 1\r\n\
             Keep-Alive: 5\r\nTE: trailers\r\nUpgrade: ws\r\nProxy-Connection: keep-alive\r\n\
             Proxy-Authorization: Basic eA==\r\nAccept: */*\r\n\r\n",
        );
        let kept: Vec<&str> = h.end_to_end().map(|(k, _)| k.as_str()).collect();
        assert_eq!(kept, ["Accept"]);
        assert!(client_closes(
            &head("GET / HTTP/1.1\r\nProxy-Connection: close\r\n\r\n"),
            false
        ));
        assert!(client_closes(&head("GET / HTTP/1.0\r\n\r\n"), true));
        assert!(!client_closes(
            &head("GET / HTTP/1.0\r\nConnection: keep-alive\r\n\r\n"),
            true
        ));
        assert!(!client_closes(&head("GET / HTTP/1.1\r\n\r\n"), false));
    }

    #[test]
    fn routes_without_bypass() {
        let proxies = |entries: &[(&str, &str)]| {
            Proxies::system(&TestHooks {
                proxies: Some(
                    entries
                        .iter()
                        .map(|(k, v)| (k.to_string(), v.to_string()))
                        .collect(),
                ),
                ..TestHooks::default()
            })
        };
        let p = proxies(&[("http", "http://u:p@h:1"), ("https", "h2"), ("no", "*")]);
        // The credentials are dropped (Plan 3 ruling R11); no bypass applies.
        let upstream = |host: &str, port| {
            Some(Route::Upstream {
                host: host.to_string(),
                port,
            })
        };
        assert_eq!(route(&p, "http"), upstream("h", 1));
        assert_eq!(route(&p, "https"), upstream("h2", 80));
        assert!(matches!(route(&proxies(&[]), "http"), Some(Route::Direct)));
        assert!(route(&proxies(&[("https", "socks5://h:1")]), "https").is_none());
        assert!(route(&proxies(&[("https", "https://h:1")]), "https").is_none());
    }

    #[test]
    fn connection_cap_follows_the_descriptor_limit() {
        assert_eq!(connection_cap(None), 256);
        assert_eq!(connection_cap(Some(u64::MAX)), 256);
        assert_eq!(connection_cap(Some(1_048_576)), 256);
        assert_eq!(connection_cap(Some(4096)), 256);
        assert_eq!(connection_cap(Some(2048)), 256);
        assert_eq!(connection_cap(Some(1024)), 128); // Linux default
        assert_eq!(connection_cap(Some(256)), 32); // macOS default
        assert_eq!(connection_cap(Some(128)), 16);
        assert_eq!(connection_cap(Some(64)), 16);
        assert_eq!(connection_cap(Some(0)), 16);
        // `start` uses it with the process's own limit.
        let cap = connection_cap(soft_nofile());
        assert!((16..=256).contains(&cap), "{cap}");
    }

    /// A one-shot HTTP target: answers every request with `hi`.
    fn target() -> (SocketAddr, JoinHandle<()>, Arc<CancelToken>) {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap();
        let stop = Arc::new(CancelToken::new());
        let s = stop.clone();
        let handle = thread::spawn(move || {
            while !s.is_cancelled() {
                let Ok((mut conn, _)) = listener.accept() else {
                    thread::sleep(POLL);
                    continue;
                };
                conn.set_nonblocking(false).unwrap();
                conn.set_read_timeout(Some(SLICE)).unwrap();
                let mut buf = Vec::new();
                let mut chunk = [0u8; 1024];
                while head_end(&buf, 0).is_none() && !s.is_cancelled() {
                    match conn.read(&mut chunk) {
                        Ok(0) => break,
                        Ok(n) => buf.extend_from_slice(&chunk[..n]),
                        Err(_) => {}
                    }
                }
                let _ = conn.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi");
            }
        });
        (addr, handle, stop)
    }

    fn get(guard: &GuardProxy) -> TcpStream {
        let mut s = TcpStream::connect(guard.addr()).unwrap();
        s.write_all(b"GET http://t.test/ HTTP/1.1\r\n\r\n").unwrap();
        s
    }

    fn got_reply(s: &mut TcpStream, within: Duration) -> bool {
        s.set_read_timeout(Some(within)).unwrap();
        let mut buf = [0u8; 256];
        matches!(s.read(&mut buf), Ok(n) if n > 0)
    }

    #[test]
    fn connection_cap_makes_others_wait() {
        let (addr, handle, stop) = target();
        let hooks = TestHooks {
            connect_map: Some(vec![(("t.test".into(), 80), addr)]),
            ..TestHooks::default()
        };
        let limits = Limits {
            connections: 2,
            ..Limits::DEFAULT
        };
        let g = GuardProxy::start_with(
            Arc::new(Proxies::default()),
            hooks,
            Duration::from_secs(2),
            limits,
        )
        .unwrap();
        let a = TcpStream::connect(g.addr()).unwrap();
        let _b = TcpStream::connect(g.addr()).unwrap();
        thread::sleep(Duration::from_millis(100));
        let mut c = get(&g);
        assert!(
            !got_reply(&mut c, Duration::from_millis(300)),
            "third waits"
        );
        drop(a);
        assert!(
            got_reply(&mut c, Duration::from_secs(2)),
            "served once a slot frees"
        );
        drop(g);
        stop.cancel();
        handle.join().unwrap();
    }

    /// Final review M2: at the cap, idle kept-alive connections give their
    /// slots up within about 1 s, not the 60 s idle limit.
    #[test]
    fn full_cap_reaps_idle_kept_alive_connections() {
        let (addr, handle, stop) = target();
        let hooks = TestHooks {
            connect_map: Some(vec![(("t.test".into(), 80), addr)]),
            ..TestHooks::default()
        };
        let limits = Limits {
            connections: 2,
            ..Limits::DEFAULT
        };
        let g = GuardProxy::start_with(
            Arc::new(Proxies::default()),
            hooks,
            Duration::from_secs(2),
            limits,
        )
        .unwrap();
        // Two clients served once and kept alive (`Content-Length`
        // framing), then idle.
        let mut kept: Vec<TcpStream> = (0..2).map(|_| get(&g)).collect();
        for s in &mut kept {
            assert!(got_reply(s, Duration::from_secs(2)), "first requests");
        }
        let started = Instant::now();
        let mut c = get(&g);
        assert!(
            got_reply(&mut c, Duration::from_secs(3)),
            "the third client is served"
        );
        let took = started.elapsed();
        assert!(took < Duration::from_secs(2), "{took:?}");
        // The kept-alive connections were the ones closed. The first read
        // may have left the body (`hi`) unread: read past it to the EOF.
        let closed = kept
            .iter_mut()
            .filter(|s| {
                let mut s: &TcpStream = s;
                s.set_read_timeout(Some(Duration::from_millis(200)))
                    .unwrap();
                loop {
                    match s.read(&mut [0u8; 16]) {
                        Ok(0) => break true,
                        Ok(_) => {}
                        Err(_) => break false,
                    }
                }
            })
            .count();
        assert!(closed >= 1, "an idle connection gave its slot up");
        drop(g);
        stop.cancel();
        handle.join().unwrap();
    }

    #[test]
    fn idle_connections_close() {
        let limits = Limits {
            idle: Duration::from_millis(300),
            ..Limits::DEFAULT
        };
        let g = GuardProxy::start_with(
            Arc::new(Proxies::default()),
            TestHooks::default(),
            Duration::from_secs(2),
            limits,
        )
        .unwrap();
        let mut idle = TcpStream::connect(g.addr()).unwrap();
        idle.write_all(b"GET http://t.te").unwrap();
        let started = Instant::now();
        idle.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let mut buf = [0u8; 16];
        let n = idle.read(&mut buf).unwrap_or(0);
        assert_eq!(n, 0);
        let took = started.elapsed();
        assert!(
            took >= Duration::from_millis(250) && took < Duration::from_millis(800),
            "{took:?}"
        );
    }
}
