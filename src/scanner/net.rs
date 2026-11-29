//! Connect helper honouring `TestHooks::connect_map`, and sliced waits
//! honouring a [`CancelToken`].
//!
//! Every blocking wait in the scanner goes through [`wait_slices`]: it is
//! cut into slices of at most [`SLICE`] that check the token between them,
//! so cancellation is noticed within about 100 ms.

use super::CancelToken;
use super::options::TestHooks;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream, ToSocketAddrs};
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
