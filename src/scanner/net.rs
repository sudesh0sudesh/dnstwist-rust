//! Connect helper honouring `TestHooks::connect_map`, and sliced waits
//! honouring a [`CancelToken`].
//!
//! Every blocking wait in the scanner goes through [`wait_slices`]: it is
//! cut into slices of at most [`SLICE`] that check the token between them,
//! so cancellation is noticed within about 100 ms.

use super::CancelToken;
use super::options::TestHooks;
use std::io;
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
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

/// Python `socket.connect((host, port))` with a timeout: tries each
/// resolved IPv4 address in order with `timeout` each, and returns the
/// first that connects or the last error. Cancelling `cancel` ends it with
/// `Interrupted`, the ceiling with `TimedOut`.
///
/// With `hooks.connect_map` set, `(host, port)` is looked up literally in
/// the map instead and anything unmapped is refused (default deny), so
/// tests never reach a real host.
pub fn connect(
    host: &str,
    port: u16,
    timeout: Duration,
    hooks: &TestHooks,
    cancel: &CancelToken,
) -> io::Result<TcpStream> {
    connect_cancellable(host, port, timeout, hooks, cancel).map_err(|e| match e {
        WaitError::Timeout => io::ErrorKind::TimedOut.into(),
        WaitError::Cancelled => io::Error::new(io::ErrorKind::Interrupted, "cancelled"),
        WaitError::Io(e) => e,
    })
}

/// [`connect`] with the failure kept apart: IPv4 only (upstream's
/// `AF_INET` sockets), every resolved address tried in order with at most
/// `timeout` each, the resolution and all attempts together never
/// outlasting `4 x timeout` (deviation 4), and the token checked at least
/// every 100 ms.
pub(crate) fn connect_cancellable(
    host: &str,
    port: u16,
    timeout: Duration,
    hooks: &TestHooks,
    cancel: &CancelToken,
) -> Result<TcpStream, WaitError> {
    let ceiling = deadline_after(Instant::now(), timeout.saturating_mul(4));
    let addrs: Vec<SocketAddr> = match &hooks.connect_map {
        Some(map) => match map.iter().find(|((h, p), _)| h == host && *p == port) {
            Some((_, addr)) => vec![*addr],
            None => {
                return Err(WaitError::Io(io::Error::new(
                    io::ErrorKind::ConnectionRefused,
                    format!("{host}:{port} is not in the test connect map"),
                )));
            }
        },
        None => {
            let owned = host.to_string();
            run_sliced(ceiling, cancel, move || {
                (owned.as_str(), port)
                    .to_socket_addrs()
                    .map(|it| it.filter(SocketAddr::is_ipv4).collect::<Vec<_>>())
            })?
            .map_err(WaitError::Io)?
        }
    };
    if timeout.is_zero() {
        return Err(WaitError::Timeout);
    }
    let mut last = WaitError::Io(io::Error::other("getaddrinfo returns an empty list"));
    for addr in addrs {
        let deadline = deadline_after(Instant::now(), timeout).min(ceiling);
        match connect_addr(addr, deadline, cancel) {
            Ok(stream) => return Ok(stream),
            Err(WaitError::Cancelled) => return Err(WaitError::Cancelled),
            Err(e) => last = e,
        }
        if Instant::now() >= ceiling {
            return Err(WaitError::Timeout);
        }
    }
    Err(last)
}
