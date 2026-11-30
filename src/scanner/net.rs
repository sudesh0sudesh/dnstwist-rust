//! Connect helpers honouring the test hooks (`TestHooks::connect_map`,
//! and for page fetches `TestHooks::resolve_map`) and the private-target
//! guard (deviation 21), and sliced waits honouring a [`CancelToken`].
//!
//! - [`connect`]: banners, SMTP and WHOIS (one IPv4 attempt, as an
//!   `AF_INET` socket's `connect`).
//! - [`connect_host`]: page fetches and the guard proxy (`create_connection`:
//!   every address getaddrinfo returns, in order).
//!
//! Every blocking wait in the scanner goes through [`wait_slices`]: it is
//! cut into slices of at most [`SLICE`] that check the token between them,
//! so cancellation is noticed within about 100 ms.

use super::CancelToken;
use super::options::TestHooks;
use crate::py;
use std::ffi::CString;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6, TcpStream, ToSocketAddrs};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::thread;
use std::time::{Duration, Instant};

/// The longest single blocking wait.
pub(crate) const SLICE: Duration = Duration::from_millis(100);

/// How a sliced wait ended without a result.
#[derive(Debug)]
pub(crate) enum WaitError {
    /// The deadline passed.
    Timeout,
    /// The token was cancelled.
    Cancelled,
    /// The step failed.
    Io(io::Error),
}

/// Runs `step` with slices of at most [`SLICE`] (and never past
/// `deadline`) until it yields a value. Before each slice the token and
/// the deadline are checked. `step` returns `Ok(None)` when its slice ran
/// out; `WouldBlock`, `TimedOut` and `Interrupted` errors count the same.
pub(crate) fn wait_slices<T>(
    deadline: Instant,
    cancel: &CancelToken,
    mut step: impl FnMut(Duration) -> io::Result<Option<T>>,
) -> Result<T, WaitError> {
    loop {
        if cancel.is_cancelled() {
            return Err(WaitError::Cancelled);
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(WaitError::Timeout);
        }
        // Socket timeouts reject zero, so never ask for less than 1 ms.
        let slice = remaining.min(SLICE).max(Duration::from_millis(1));
        match step(slice) {
            Ok(Some(value)) => return Ok(value),
            Ok(None) => {}
            Err(e) if is_slice_end(&e) => {}
            Err(e) => return Err(WaitError::Io(e)),
        }
    }
}

fn is_slice_end(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut | io::ErrorKind::Interrupted
    )
}

/// `start + d`, saturating far in the future instead of overflowing.
pub(crate) fn deadline_after(start: Instant, d: Duration) -> Instant {
    start
        .checked_add(d)
        .or_else(|| start.checked_add(Duration::from_secs(86_400 * 365)))
        .unwrap_or(start)
}

/// Runs a blocking `job` (one that cannot be sliced itself, such as a
/// connect or an HTTP request) on a helper thread and waits for it in
/// slices. On cancel or deadline the job is abandoned: it finishes on its
/// own, bounded by its own timeouts, and its result is dropped.
pub(crate) fn run_sliced<T: Send + 'static>(
    deadline: Instant,
    cancel: &CancelToken,
    job: impl FnOnce() -> T + Send + 'static,
) -> Result<T, WaitError> {
    let (tx, rx) = mpsc::channel();
    thread::Builder::new()
        .name("dnstwist-net".into())
        .spawn(move || {
            let _ = tx.send(job());
        })
        .map_err(WaitError::Io)?;
    wait_slices(deadline, cancel, |slice| match rx.recv_timeout(slice) {
        Ok(value) => Ok(Some(value)),
        Err(RecvTimeoutError::Timeout) => Ok(None),
        Err(RecvTimeoutError::Disconnected) => Err(io::Error::other("network helper thread died")),
    })
}

/// A cancellable TCP connect to `addr` that gives up at `deadline`.
pub(crate) fn connect_addr(
    addr: SocketAddr,
    deadline: Instant,
    cancel: &CancelToken,
) -> Result<TcpStream, WaitError> {
    let timeout = deadline.saturating_duration_since(Instant::now());
    if timeout.is_zero() {
        return Err(WaitError::Timeout);
    }
    match run_sliced(deadline, cancel, move || {
        TcpStream::connect_timeout(&addr, timeout)
    })? {
        Ok(stream) => Ok(stream),
        Err(e) if e.kind() == io::ErrorKind::TimedOut => Err(WaitError::Timeout),
        Err(e) => Err(WaitError::Io(e)),
    }
}

/// Python `socket.connect((host, port))` with a timeout: resolves `host`
/// (IPv4, as an `AF_INET` socket does) and makes ONE attempt, at the first
/// address getaddrinfo returns, as CPython's `setipaddr` does.
///
/// Cancelling `cancel` fails with an error whose message is
/// `CANCELLED` (kind `Other`, so a sliced retry loop cannot mistake it
/// for an interrupted call); passing the 4x ceiling fails with `TimedOut`.
/// Unless `allow_private`, a non-public target is refused with
/// `PermissionDenied` before any connection is attempted (deviation 21).
///
/// With `hooks.connect_map` set, `(host, port)` is looked up literally in
/// the map instead (the guard is bypassed) and anything unmapped is
/// refused (default deny), so tests never reach a real host.
pub fn connect(
    host: &str,
    port: u16,
    timeout: Duration,
    hooks: &TestHooks,
    allow_private: bool,
    cancel: &CancelToken,
) -> io::Result<TcpStream> {
    connect_cancellable(host, port, timeout, hooks, allow_private, cancel).map_err(|e| match e {
        WaitError::Timeout => io::ErrorKind::TimedOut.into(),
        WaitError::Cancelled => io::Error::other(CANCELLED),
        WaitError::Io(e) => e,
    })
}

/// The message of the error [`connect`] returns for a cancel.
pub const CANCELLED: &str = "cancelled";

/// Whether `ip` is a global unicast address worth connecting to for a
/// candidate domain (deviation 21). Refuses unspecified, loopback,
/// private, CGNAT, link-local, unique-local, site-local, multicast,
/// broadcast, "this network", IETF protocol assignments, 6to4 relay
/// anycast, documentation, benchmarking, discard-only, Teredo and
/// reserved ranges, and the IPv4-mapped, IPv4-compatible, NAT64 and 6to4
/// IPv6 forms of the IPv4 ones.
pub(crate) fn is_public_target(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_public_v4(v4),
        IpAddr::V6(v6) => {
            let seg = v6.segments();
            // ::a.b.c.d (compatible) and ::ffff:a.b.c.d (mapped).
            let embedded = |s: &[u16; 8]| {
                Ipv4Addr::new((s[6] >> 8) as u8, s[6] as u8, (s[7] >> 8) as u8, s[7] as u8)
            };
            if seg[..5] == [0; 5] && (seg[5] == 0xffff || seg[5] == 0) {
                // `::` and `::1` fall out here too: 0.0.0.0 and 0.0.0.1.
                return is_public_v4(embedded(&seg));
            }
            // 64:ff9b::/96 (NAT64) carries an IPv4 address the same way.
            if seg[..6] == [0x64, 0xff9b, 0, 0, 0, 0] {
                return is_public_v4(embedded(&seg));
            }
            // 2002::/16 (6to4) carries one in its second and third groups.
            if seg[0] == 0x2002 {
                let [a, b] = seg[1].to_be_bytes();
                let [c, d] = seg[2].to_be_bytes();
                return is_public_v4(Ipv4Addr::new(a, b, c, d));
            }
            !(seg[0] & 0xffc0 == 0xfe80 // link-local fe80::/10
                || seg[0] & 0xffc0 == 0xfec0 // site-local fec0::/10 (deprecated)
                || seg[0] & 0xfe00 == 0xfc00 // unique local fc00::/7
                || seg[0] & 0xff00 == 0xff00 // multicast ff00::/8
                || seg[..4] == [0x100, 0, 0, 0] // discard-only 100::/64
                || seg[0] == 0x2001 && seg[1] == 0 // Teredo 2001::/32
                || seg[0] == 0x2001 && seg[1] == 0x0db8) // documentation
        }
    }
}

fn is_public_v4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    !(a == 0 // "this network" incl. unspecified
        || a == 10
        || a == 127
        || (a == 100 && (64..=127).contains(&b)) // CGNAT
        || (a == 169 && b == 254)
        || (a == 172 && (16..=31).contains(&b))
        || (a == 192 && b == 168)
        || (a == 192 && b == 0 && c == 0) // IETF protocol assignments
        || (a == 192 && b == 0 && c == 2)
        || (a == 192 && b == 88 && c == 99) // 6to4 relay anycast
        || (a == 198 && b == 51 && c == 100)
        || (a == 203 && b == 0 && c == 113)
        || (a == 198 && (18..=19).contains(&b)) // benchmarking
        || a >= 224) // multicast, reserved, broadcast
}

/// [`connect`] with the failure kept apart, the resolution and the attempt
/// together never outlasting `4 x timeout` (deviation 4), and the token
/// checked at least every 100 ms.
pub(crate) fn connect_cancellable(
    host: &str,
    port: u16,
    timeout: Duration,
    hooks: &TestHooks,
    allow_private: bool,
    cancel: &CancelToken,
) -> Result<TcpStream, WaitError> {
    let ceiling = deadline_after(Instant::now(), timeout.saturating_mul(4));
    let addr: SocketAddr = match &hooks.connect_map {
        Some(map) => match map.iter().find(|((h, p), _)| h == host && *p == port) {
            Some((_, addr)) => *addr,
            None => {
                return Err(WaitError::Io(io::Error::new(
                    io::ErrorKind::ConnectionRefused,
                    format!("{host}:{port} is not in the test connect map"),
                )));
            }
        },
        None => {
            let owned = host.to_string();
            let first = run_sliced(ceiling, cancel, move || {
                (owned.as_str(), port)
                    .to_socket_addrs()
                    .map(|mut it| it.find(SocketAddr::is_ipv4))
            })?
            .map_err(WaitError::Io)?;
            let addr = first.ok_or_else(|| {
                WaitError::Io(io::Error::other("getaddrinfo returns an empty list"))
            })?;
            if !allow_private && !is_public_target(addr.ip()) {
                return Err(WaitError::Io(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!("{host} resolves to {}, not a public address", addr.ip()),
                )));
            }
            addr
        }
    };
    if timeout.is_zero() {
        return Err(WaitError::Timeout);
    }
    let deadline = deadline_after(Instant::now(), timeout).min(ceiling);
    connect_addr(addr, deadline, cancel)
}

/// Why [`connect_host`] failed: what Python's `socket.create_connection`
/// would raise.
#[derive(Debug)]
pub(crate) enum ConnectError {
    /// `socket.gaierror` for this `EAI_*` code.
    Gai(i32),
    /// An `OSError` from the connect (errno text, [`py::os_error_text`]).
    Os(io::Error),
    /// Every address was refused by the private-target guard (deviation
    /// 21); reported as `ECONNREFUSED`.
    Refused,
    /// `TimeoutError('timed out')`: the connect timeout, or the request's
    /// ceiling.
    Timeout,
    /// `OSError('getaddrinfo returns an empty list')`.
    Empty,
    /// The `idna` codec's `UnicodeError` (`getaddrinfo` encodes the host
    /// first); not an `OSError`.
    Idna(&'static str),
    /// The token was cancelled.
    Cancelled,
}

impl ConnectError {
    /// Whether Python raises it as an `OSError` (which urllib wraps in
    /// `URLError`); only the IDNA error is not one.
    pub(crate) fn is_os_error(&self) -> bool {
        !matches!(self, ConnectError::Idna(_) | ConnectError::Cancelled)
    }

    /// `str(e)` of the exception.
    pub(crate) fn text(&self) -> String {
        match self {
            ConnectError::Gai(code) => py::gai_reason(*code),
            ConnectError::Os(e) => py::os_error_text(e),
            ConnectError::Refused => py::errno_text(libc::ECONNREFUSED),
            ConnectError::Timeout => "timed out".to_string(),
            ConnectError::Empty => "getaddrinfo returns an empty list".to_string(),
            ConnectError::Idna(msg) => (*msg).to_string(),
            ConnectError::Cancelled => CANCELLED.to_string(),
        }
    }
}

/// The `idna` codec's checks on an ASCII host, which Python's
/// `getaddrinfo` (and `http.client`'s `CONNECT` line) run before
/// anything else: every label but the last must have 1 to 63 bytes, the
/// last at most 63.
pub(crate) fn idna_check(host: &str) -> Result<(), &'static str> {
    if host.is_empty() || !host.is_ascii() {
        return Ok(());
    }
    let labels: Vec<&str> = host.split('.').collect();
    let (last, rest) = labels.split_last().expect("split yields one");
    if rest.iter().any(|l| l.is_empty() || l.len() >= 64) {
        return Err("label empty or too long");
    }
    if last.len() >= 64 {
        return Err("label too long");
    }
    Ok(())
}

/// `socket.getaddrinfo(host, port, 0, SOCK_STREAM)` through the C
/// library, so that the `EAI_*` code reaches [`py::gai_reason`]. The port
/// goes in as its decimal text, as Python passes an `int` port; `AF_INET`
/// and `AF_INET6` results are kept, in the order returned.
fn getaddrinfo(host: &str, port: i64) -> Result<Vec<SocketAddr>, ConnectError> {
    let c_host = CString::new(host).map_err(|_| ConnectError::Gai(libc::EAI_NONAME))?;
    let c_port = CString::new(port.to_string()).expect("digits");
    // SAFETY: an all-zero addrinfo is a valid hints value.
    let mut hints: libc::addrinfo = unsafe { std::mem::zeroed() };
    hints.ai_family = libc::AF_UNSPEC;
    hints.ai_socktype = libc::SOCK_STREAM;
    let mut res: *mut libc::addrinfo = std::ptr::null_mut();
    // SAFETY: valid NUL-terminated strings, hints and out pointer.
    let rc = unsafe { libc::getaddrinfo(c_host.as_ptr(), c_port.as_ptr(), &hints, &mut res) };
    if rc == libc::EAI_SYSTEM {
        return Err(ConnectError::Os(io::Error::last_os_error()));
    }
    if rc != 0 {
        return Err(ConnectError::Gai(rc));
    }
    let mut out = Vec::new();
    let mut cur = res;
    while !cur.is_null() {
        // SAFETY: `cur` walks the list getaddrinfo returned.
        let ai = unsafe { &*cur };
        // SAFETY: ai_addr points at a sockaddr of the family it names.
        unsafe {
            if ai.ai_family == libc::AF_INET && !ai.ai_addr.is_null() {
                let sin = &*(ai.ai_addr as *const libc::sockaddr_in);
                let ip = Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr));
                out.push(SocketAddr::new(IpAddr::V4(ip), u16::from_be(sin.sin_port)));
            } else if ai.ai_family == libc::AF_INET6 && !ai.ai_addr.is_null() {
                let sin6 = &*(ai.ai_addr as *const libc::sockaddr_in6);
                out.push(SocketAddr::V6(SocketAddrV6::new(
                    Ipv6Addr::from(sin6.sin6_addr.s6_addr),
                    u16::from_be(sin6.sin6_port),
                    sin6.sin6_flowinfo,
                    sin6.sin6_scope_id,
                )));
            }
        }
        cur = ai.ai_next;
    }
    // SAFETY: `res` came from a successful getaddrinfo.
    unsafe { libc::freeaddrinfo(res) };
    Ok(out)
}

/// The addresses to try for `(host, port)`, and whether the guard applies
/// to them:
/// - a `connect_map` entry: that address, unguarded (as in Plan 2);
/// - else, with `resolve_map` set: its addresses for `host`, after
///   `resolve_delay` (cancellable; past `ceiling` it times out);
/// - else, with any connect hook set: `EAI_NONAME`, so a test never
///   reaches the system resolver;
/// - else the system resolver ([`getaddrinfo`], on a helper thread, so
///   that `cancel` and `ceiling` still apply).
fn resolve(
    host: &str,
    port: i64,
    hooks: &TestHooks,
    ceiling: Instant,
    cancel: &CancelToken,
) -> Result<(Vec<SocketAddr>, bool), ConnectError> {
    let hooked_port = u16::try_from(port).ok();
    if let (Some(map), Some(p)) = (&hooks.connect_map, hooked_port)
        && let Some((_, addr)) = map.iter().find(|((h, mp), _)| h == host && *mp == p)
    {
        return Ok((vec![*addr], false));
    }
    if let Some(map) = &hooks.resolve_map {
        if let Some(delay) = hooks.resolve_delay {
            let until = deadline_after(Instant::now(), delay);
            let waited = wait_slices(until.min(ceiling), cancel, |slice| {
                thread::sleep(slice);
                Ok(None::<()>)
            });
            match waited {
                Err(WaitError::Cancelled) => return Err(ConnectError::Cancelled),
                Err(_) if until > ceiling => return Err(ConnectError::Timeout),
                _ => {}
            }
        }
        let (Some(p), Some((_, ips))) = (hooked_port, map.iter().find(|(h, _)| h == host)) else {
            return Err(ConnectError::Gai(libc::EAI_NONAME));
        };
        return Ok((ips.iter().map(|ip| SocketAddr::new(*ip, p)).collect(), true));
    }
    if hooks.connect_map.is_some() {
        return Err(ConnectError::Gai(libc::EAI_NONAME));
    }
    let owned = host.to_string();
    match run_sliced(ceiling, cancel, move || getaddrinfo(&owned, port)) {
        Ok(result) => result.map(|addrs| (addrs, true)),
        Err(WaitError::Cancelled) => Err(ConnectError::Cancelled),
        Err(WaitError::Timeout) => Err(ConnectError::Timeout),
        Err(WaitError::Io(e)) => Err(ConnectError::Os(e)),
    }
}

/// Python's `socket.create_connection((host, port), timeout)` for page
/// fetches, with the private-target guard (deviation 21):
/// - `host` is resolved ([`resolve`]: the system resolver, or the test
///   hooks);
/// - when `guarded`, non-public addresses ([`is_public_target`]) are
///   dropped, and when none remain the connect fails like a refused one
///   (`connect_map` entries are never filtered);
/// - each remaining address is tried in order with `timeout`, and the
///   last failure is the one reported, as `create_connection` does;
/// - nothing outlasts `ceiling`, and `cancel` is checked at least every
///   100 ms.
///
/// The connected socket has `TCP_NODELAY` set, as `http.client` sets it.
pub(crate) fn connect_host(
    host: &str,
    port: i64,
    guarded: bool,
    timeout: Duration,
    ceiling: Instant,
    hooks: &TestHooks,
    cancel: &CancelToken,
) -> Result<TcpStream, ConnectError> {
    connect_host_cleared(host, port, guarded, timeout, ceiling, hooks, cancel, || {})
}

/// [`connect_host`], calling `cleared` once the host has resolved and
/// the private-target guard has kept an address (or had none to check),
/// before any connect: a failure after that is the target's own, one
/// before it a refusal (the guard proxy's `RefusalLog`).
#[allow(clippy::too_many_arguments)]
pub(crate) fn connect_host_cleared(
    host: &str,
    port: i64,
    guarded: bool,
    timeout: Duration,
    ceiling: Instant,
    hooks: &TestHooks,
    cancel: &CancelToken,
    cleared: impl FnOnce(),
) -> Result<TcpStream, ConnectError> {
    idna_check(host).map_err(ConnectError::Idna)?;
    let (mut addrs, guard) = resolve(host, port, hooks, ceiling, cancel)?;
    if addrs.is_empty() {
        return Err(ConnectError::Empty);
    }
    if guarded && guard {
        addrs.retain(|a| is_public_target(a.ip()));
        if addrs.is_empty() {
            return Err(ConnectError::Refused);
        }
    }
    cleared();
    let mut last = ConnectError::Timeout;
    for addr in addrs {
        let deadline = deadline_after(Instant::now(), timeout).min(ceiling);
        match connect_addr(addr, deadline, cancel) {
            Ok(stream) => {
                let _ = stream.set_nodelay(true);
                return Ok(stream);
            }
            Err(WaitError::Cancelled) => return Err(ConnectError::Cancelled),
            Err(WaitError::Timeout) => last = ConnectError::Timeout,
            Err(WaitError::Io(e)) => last = ConnectError::Os(e),
        }
        if Instant::now() >= ceiling {
            return Err(ConnectError::Timeout);
        }
    }
    Err(last)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn public(s: &str) -> bool {
        is_public_target(s.parse().unwrap())
    }

    #[test]
    fn classifier_table() {
        for ip in [
            "8.8.8.8",
            "1.1.1.1",
            "93.184.216.34",
            "172.15.255.255",
            "172.32.0.0",
            "100.63.255.255",
            "100.128.0.0",
            "192.0.3.1",
            "198.17.255.255",
            "198.20.0.0",
            "223.255.255.255",
            "2606:4700:4700::1111",
            "2a00:1450:4001::1",
            "::ffff:8.8.8.8",
            "2001:db9::1",
            "2001:1::1",
            "192.0.1.1",
            "192.88.98.1",
            "192.88.100.1",
            "2002:808:808::1",
            "100::1:0:0:0:1",
            "101::1",
            "fe00::1",
            "64:ff9b::808:808",
        ] {
            assert!(public(ip), "{ip} should be public");
        }
        for ip in [
            "0.0.0.0",
            "0.1.2.3",
            "127.0.0.1",
            "127.255.255.254",
            "10.0.0.1",
            "10.255.255.255",
            "172.16.0.1",
            "172.31.255.255",
            "192.168.0.1",
            "100.64.0.1",
            "100.127.255.255",
            "169.254.0.1",
            "169.254.169.254",
            "224.0.0.1",
            "239.255.255.255",
            "255.255.255.255",
            "240.0.0.1",
            "192.0.2.1",
            "198.51.100.7",
            "203.0.113.9",
            "198.18.0.1",
            "198.19.255.255",
            "::",
            "::1",
            "fe80::1",
            "febf::1",
            "fc00::1",
            "fdff::1",
            "ff02::1",
            "2001:db8::1",
            "2001:db8:ffff::1",
            "::ffff:127.0.0.1",
            "::ffff:10.0.0.1",
            "::ffff:169.254.169.254",
            "::ffff:192.168.1.1",
            "::127.0.0.1",
            "::10.1.2.3",
            "64:ff9b::7f00:1",
            "64:ff9b::a00:1",
            "192.0.0.1",
            "192.0.0.255",
            "192.88.99.1",
            "::ffff:192.88.99.1",
            "2002:7f00:1::1",
            "2002:a00:1::",
            "2002:a9fe:a9fe::1",
            "2002:c0a8:101::1",
            "2001::1",
            "2001:0:ffff::1",
            "100::",
            "100::ffff:ffff:ffff:ffff",
            "fec0::1",
            "feff::1",
        ] {
            assert!(!public(ip), "{ip} should be refused");
        }
    }

    #[test]
    fn private_targets_are_refused_without_connecting() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let port = listener.local_addr().unwrap().port();
        let (hooks, cancel) = (TestHooks::default(), CancelToken::new());
        let t = Duration::from_secs(1);
        for host in ["127.0.0.1", "10.0.0.1", "169.254.169.254", "0.0.0.0"] {
            let err = connect(host, port, t, &hooks, false, &cancel).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::PermissionDenied, "{host}");
        }
        // No connection reached the listener.
        assert!(listener.accept().is_err());
        // The opt-out connects.
        listener.set_nonblocking(false).unwrap();
        let stream = connect("127.0.0.1", port, t, &hooks, true, &cancel).unwrap();
        assert_eq!(stream.peer_addr().unwrap().port(), port);
        assert!(listener.accept().is_ok());
    }

    #[test]
    fn idna_label_checks() {
        // CPython 3.12.16's `encodings.idna` ASCII path
        assert_eq!(idna_check(""), Ok(()));
        assert_eq!(idna_check("x."), Ok(()));
        assert_eq!(idna_check("a.b.test"), Ok(()));
        assert_eq!(idna_check("a..b"), Err("label empty or too long"));
        assert_eq!(idna_check(".a"), Err("label empty or too long"));
        assert_eq!(
            idna_check(&format!("{}.test", "a".repeat(64))),
            Err("label empty or too long")
        );
        assert_eq!(
            idna_check(&format!("test.{}", "a".repeat(64))),
            Err("label too long")
        );
        assert_eq!(idna_check(&"a".repeat(63)), Ok(()));
    }

    #[test]
    fn connect_host_resolution_and_guard() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let loopback: IpAddr = "127.0.0.1".parse().unwrap();
        let hooks = TestHooks {
            resolve_map: Some(vec![
                ("a.test".to_string(), vec![loopback]),
                ("empty.test".to_string(), Vec::new()),
            ]),
            connect_map: Some(vec![(
                ("mapped.test".to_string(), 80),
                listener.local_addr().unwrap(),
            )]),
            ..TestHooks::default()
        };
        let cancel = CancelToken::new();
        let t = Duration::from_secs(1);
        let ceiling = deadline_after(Instant::now(), t * 4);
        let go = |host: &str, port: i64, guarded: bool| {
            connect_host(host, port, guarded, t, ceiling, &hooks, &cancel).map_err(|e| e.text())
        };
        let refused = py::errno_text(libc::ECONNREFUSED);
        let noname = py::gai_reason(libc::EAI_NONAME);
        assert_eq!(go("a.test", i64::from(port), true).unwrap_err(), refused);
        assert!(go("a.test", i64::from(port), false).is_ok());
        // connect_map entries are never filtered
        assert!(go("mapped.test", 80, true).is_ok());
        assert_eq!(go("other.test", 80, false).unwrap_err(), noname);
        assert_eq!(go("a.test", 70000, false).unwrap_err(), noname);
        assert_eq!(
            go("empty.test", 80, false).unwrap_err(),
            "getaddrinfo returns an empty list"
        );
        let idna = go("a..test", 80, false).unwrap_err();
        assert_eq!(idna, "label empty or too long");
        // the system resolver, for a numeric host (no DNS query)
        let none = TestHooks::default();
        let real = |guarded| {
            connect_host(
                "127.0.0.1",
                i64::from(port),
                guarded,
                t,
                ceiling,
                &none,
                &cancel,
            )
            .map_err(|e| e.text())
        };
        assert_eq!(real(true).unwrap_err(), refused);
        assert!(real(false).is_ok());
    }

    #[test]
    fn connect_map_bypasses_the_guard() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let hooks = TestHooks {
            connect_map: Some(vec![(
                ("mx.test".to_string(), 25),
                listener.local_addr().unwrap(),
            )]),
            ..TestHooks::default()
        };
        let t = Duration::from_secs(1);
        assert!(connect("mx.test", 25, t, &hooks, false, &CancelToken::new()).is_ok());
    }
}
