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
//!
//! The guard is split into:
//! - [`accept`]: the accept loop and the guard's bounds ([`Limits`]);
//! - `conn`: per-connection plumbing (sliced reads and writes, the idle
//!   limit, buffered peers);
//! - `parse`: request and response heads, body framing, authorities and
//!   absolute-form URLs;
//! - `serve`: routing, `CONNECT` tunnels, forwarding and refusals.
//!
//! **Shutdown.** Every wait is sliced (at most 100 ms) and checks a stop
//! token. Dropping the [`GuardProxy`] cancels it, shuts every open socket
//! down and joins its threads. A connect in progress is abandoned to its
//! helper thread, as in `net::run_sliced`: the TCP connect is bounded by
//! `timeout`, but a resolution in progress (`getaddrinfo`) only by the
//! system resolver's own timeout.

mod accept;
mod conn;
mod parse;
mod serve;

use super::CancelToken;
use super::options::TestHooks;
use super::proxy::Proxies;
use super::refusals::RefusalLog;
pub(crate) use accept::{Limits, connection_cap};
use accept::{accept_loop, soft_nofile};
use std::collections::HashMap;
use std::io;
use std::net::{Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread::{self, JoinHandle};
use std::time::Duration;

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
    /// idle limit is then at most [`FULL_IDLE`](accept::FULL_IDLE).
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
