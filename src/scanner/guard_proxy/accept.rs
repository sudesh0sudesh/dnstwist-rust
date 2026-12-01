//! The guard proxy's accept loop and bounds.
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
//! the `timeout` given to [`GuardProxy::start`](super::GuardProxy::start) (the scanner's
//! `pageload_timeout`, as long as Chrome would wait); a connection with no
//! traffic either way for 60 s is closed, and while the connection cap is
//! reached one with none for 1 s (final review M2: Chrome keeps idle
//! kept-alive and tunnel connections pooled, and with every worker's
//! Chrome sharing the guard a new connection would otherwise wait for
//! the 60 s, past the page-load timeout). A connection waiting on a slow
//! target is idle too, so at the cap a target silent for over 1 s loses
//! its connection.

use super::Shared;
use super::serve::serve;
use std::net::TcpListener;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::thread::{self, JoinHandle};
use std::time::Duration;

/// How often the accept loop polls its non-blocking listener.
const POLL: Duration = Duration::from_millis(5);
/// The idle limit while the connection cap is reached: idle kept-alive
/// and tunnel connections (Chrome pools up to 32 per browser, and every
/// worker's Chrome shares the guard) give their slots up to new ones.
pub(super) const FULL_IDLE: Duration = Duration::from_secs(1);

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
pub(super) fn soft_nofile() -> Option<u64> {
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

/// Accepts until stopped, one thread per client connection, at most
/// `limits.connections` at once (while that many are open, `Shared::full`
/// is set and idle connections close after [`FULL_IDLE`]); then joins
/// them all.
pub(super) fn accept_loop(listener: &TcpListener, shared: &Arc<Shared>) {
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scanner::CancelToken;
    use crate::scanner::guard_proxy::GuardProxy;
    use crate::scanner::guard_proxy::parse::head_end;
    use crate::scanner::net::SLICE;
    use crate::scanner::options::TestHooks;
    use crate::scanner::proxy::Proxies;
    use std::io::{Read, Write};
    use std::net::{Ipv4Addr, SocketAddr, TcpStream};
    use std::time::Instant;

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
