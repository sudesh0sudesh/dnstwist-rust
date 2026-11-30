//! Why the guard proxy refused a host, for [`Browser::get`] (deviation 21,
//! deviation 23).
//!
//! Chrome 158 upgrades `http://name/` to `https://name/` (HTTPS-Upgrades).
//! When that attempt fails, the navigation ends with
//! `net::ERR_BLOCKED_BY_CLIENT` and Chrome commits a blank error document
//! without trying the `http` fallback; chromedriver renders it, so
//! upstream scores the blank page. Under the guard, a policy refusal of a
//! private name ends the same way: Chrome first sends `CONNECT name:443`,
//! and no reply of the guard changes the outcome (measured: close, RST,
//! 400, 403, 407, 502 and 503). So the guard records why it answered each
//! request, and `get` renders `net::ERR_BLOCKED_BY_CLIENT` only when no
//! request for the hosts concerned was refused, or is still undecided.
//!
//! - [`host_key`]: the one host normaliser both sides use.
//! - [`RefusalLog`]: the guard's record. Each `CONNECT` and absolute-form
//!   request is logged on arrival as in flight ([`RefusalLog::begin`]),
//!   and becomes **cleared** once the guard's policy let it through (the
//!   host resolved to public addresses, a `connect_map` entry, or the
//!   upstream proxy reached), or **refused** otherwise. A connect failure
//!   after the clearance (refused, reset, timed out) is the target's own,
//!   which upstream renders blank too; everything else, a resolution that
//!   fails or times out included, is a refusal. The state changes before
//!   the guard answers the client, so it is set by the time Chrome reports
//!   the navigation's outcome.
//! - The log is bounded by time: an entry that ended before every active
//!   navigation started (less the page-load timeout) is pruned. A hard cap
//!   ([`CAP`]) is never evicted silently: a request that finds the log full
//!   is not recorded, and until it has ended before a navigation started,
//!   that navigation's checks fail (the log is *saturated*).
//!
//! [`Browser::get`]: super::browser::Browser::get

use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};

/// The most entries kept (in flight and ended, within the time window).
pub(crate) const CAP: usize = 4096;
/// The host of an entry that blocks every host: an authority that does
/// not parse, or a request the guard cannot route (an upstream proxy it
/// cannot chain).
pub(crate) const ANY_HOST: &str = "*";

/// A host as both the guard and the browser compare it: an IP address in
/// its canonical text (IPv6 without brackets), or a domain mapped to IDNA
/// ASCII (UTS 46, as Chrome's URL parser does, which lower-cases it)
/// without one trailing dot. The input may be a host, `host:port`,
/// `[v6]:port`, a bare IPv6 address, or any of them after `userinfo@`.
/// `None` when it is no valid host.
pub(crate) fn host_key(input: &str) -> Option<String> {
    let input = input.rsplit_once('@').map_or(input, |(_, host)| host);
    let host = if input.parse::<std::net::Ipv6Addr>().is_ok() {
        format!("[{input}]")
    } else if input.starts_with('[') {
        let end = input.find(']')?;
        let after = &input[end + 1..];
        if !(after.is_empty() || is_port(after)) {
            return None;
        }
        input[..=end].to_string()
    } else {
        match input.rsplit_once(':') {
            Some((host, port)) if is_port(&format!(":{port}")) => host.to_string(),
            Some(_) => return None,
            None => input.to_string(),
        }
    };
    match ::url::Host::parse(&host).ok()? {
        ::url::Host::Domain(d) => {
            let d = d.strip_suffix('.').unwrap_or(&d);
            (!d.is_empty()).then(|| d.to_string())
        }
        ::url::Host::Ipv4(ip) => Some(ip.to_string()),
        ::url::Host::Ipv6(ip) => Some(ip.to_string()),
    }
}

/// `:` and up to 5 digits (an empty port is allowed, as in URLs).
fn is_port(text: &str) -> bool {
    text.strip_prefix(':')
        .is_some_and(|p| p.len() <= 5 && p.bytes().all(|b| b.is_ascii_digit()))
}

/// [`host_key`] of an `http` or `https` URL's host, parsed as Chrome
/// parses it (WHATWG); `None` for any other URL.
pub(crate) fn url_host_key(url: &str) -> Option<String> {
    let url = ::url::Url::parse(url).ok()?;
    if !matches!(url.scheme(), "http" | "https") {
        return None;
    }
    host_key(url.host_str()?)
}

/// What one logged request came to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Outcome {
    InFlight,
    /// The guard's policy let it through, at that time.
    Cleared(Instant),
    /// The guard refused it, at that time.
    Refused(Instant),
}

#[derive(Debug)]
struct Entry {
    id: u64,
    host: String,
    start: Instant,
    outcome: Outcome,
}

impl Entry {
    /// When it ended; `None` while in flight.
    fn end(&self) -> Option<Instant> {
        match self.outcome {
            Outcome::InFlight => None,
            Outcome::Cleared(t) | Outcome::Refused(t) => Some(t),
        }
    }
}

#[derive(Debug, Default)]
struct State {
    entries: Vec<Entry>,
    next: u64,
    /// The active navigations: id and start.
    navigations: Vec<(u64, Instant)>,
    /// Requests not recorded because the log was full, still in flight.
    overflow_live: usize,
    /// When the last of those ended.
    overflow_end: Option<Instant>,
}

/// The guard's record of the requests it refused (see the module docs).
/// One per guard, shared with the browsers that render through it.
#[derive(Debug)]
pub struct RefusalLog {
    state: Mutex<State>,
    /// The page-load timeout: ended entries are kept this much longer
    /// than the oldest active navigation needs them.
    window: Duration,
    cap: usize,
}

/// What a navigation's check of a host found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RefusalCheck {
    /// No request for the host was refused or is undecided.
    Clear,
    /// A request for the host is still in flight.
    Pending,
    /// A request for the host (or for any host, `*`) was refused, the host is
    /// no valid host, or the log is saturated.
    Blocked,
}

impl RefusalLog {
    /// A log keeping ended entries for `window` (the page-load timeout)
    /// past the oldest active navigation.
    pub fn new(window: Duration) -> RefusalLog {
        RefusalLog::with_cap(window, CAP)
    }

    pub(crate) fn with_cap(window: Duration, cap: usize) -> RefusalLog {
        RefusalLog {
            state: Mutex::new(State::default()),
            window,
            cap,
        }
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Drops the ended entries no active navigation can need.
    fn prune(&self, st: &mut State, now: Instant) {
        let oldest = st
            .navigations
            .iter()
            .map(|(_, t)| *t)
            .min()
            .unwrap_or(now)
            .min(now);
        let Some(cutoff) = oldest.checked_sub(self.window) else {
            return;
        };
        st.entries
            .retain(|e| e.end().is_none_or(|end| end >= cutoff));
    }

    /// Logs a request for `host` (any form [`host_key`] takes; one it
    /// rejects is logged as [`ANY_HOST`]) as in flight. The returned
    /// ticket ends it: refused unless [`Ticket::clear`] was called.
    pub(crate) fn begin(&self, host: &str) -> Ticket<'_> {
        let host = host_key(host).unwrap_or_else(|| ANY_HOST.to_string());
        let now = Instant::now();
        let mut st = self.lock();
        self.prune(&mut st, now);
        if st.entries.len() >= self.cap {
            st.overflow_live += 1;
            return Ticket {
                log: self,
                id: None,
                cleared: false,
            };
        }
        let id = st.next;
        st.next += 1;
        st.entries.push(Entry {
            id,
            host,
            start: now,
            outcome: Outcome::InFlight,
        });
        Ticket {
            log: self,
            id: Some(id),
            cleared: false,
        }
    }

    /// A refusal that has no request to wait for (an authority that does
    /// not parse): `host` refused at once.
    pub(crate) fn refuse(&self, host: &str) {
        drop(self.begin(host));
    }

    fn end(&self, id: Option<u64>, cleared: bool) {
        let now = Instant::now();
        let mut st = self.lock();
        let Some(id) = id else {
            st.overflow_live -= 1;
            st.overflow_end = Some(now);
            return;
        };
        if let Some(e) = st.entries.iter_mut().find(|e| e.id == id)
            && e.outcome == Outcome::InFlight
        {
            e.outcome = if cleared {
                Outcome::Cleared(now)
            } else {
                Outcome::Refused(now)
            };
        }
    }

    /// Starts a navigation: its checks see the requests in flight at, or
    /// ended or started after, this moment. Take it before the navigation
    /// is sent.
    pub fn navigation(&self) -> Navigation<'_> {
        let mut st = self.lock();
        let started = Instant::now();
        let id = st.next;
        st.next += 1;
        st.navigations.push((id, started));
        self.prune(&mut st, started);
        Navigation {
            log: self,
            id,
            started,
        }
    }
}

/// One logged request of the guard; dropping it ends the request as
/// refused unless it was cleared.
pub(crate) struct Ticket<'a> {
    log: &'a RefusalLog,
    /// `None`: not recorded (the log was full).
    id: Option<u64>,
    cleared: bool,
}

impl Ticket<'_> {
    /// The guard's policy let the request through: whatever follows is
    /// the target's own failure or success.
    pub(crate) fn clear(&mut self) {
        if !self.cleared {
            self.cleared = true;
            if self.id.is_some() {
                self.log.end(self.id, true);
            }
        }
    }
}

impl Drop for Ticket<'_> {
    fn drop(&mut self) {
        if self.id.is_none() || !self.cleared {
            self.log.end(self.id, self.cleared);
        }
    }
}

/// One navigation of a browser rendering through the guard.
pub struct Navigation<'a> {
    log: &'a RefusalLog,
    id: u64,
    started: Instant,
}

impl Navigation<'_> {
    /// What the log says about `host` (a [`host_key`], or `None` for a
    /// host that has none, which is [`RefusalCheck::Blocked`]) for this
    /// navigation: the requests in flight, or that started or ended since
    /// it started.
    pub fn check(&self, host: Option<&str>) -> RefusalCheck {
        let Some(host) = host else {
            return RefusalCheck::Blocked;
        };
        let st = self.log.lock();
        if st.overflow_live > 0 || st.overflow_end.is_some_and(|t| t >= self.started) {
            return RefusalCheck::Blocked;
        }
        let mut found = RefusalCheck::Clear;
        for e in &st.entries {
            if e.host != host && e.host != ANY_HOST {
                continue;
            }
            match e.outcome {
                Outcome::InFlight => found = RefusalCheck::Pending,
                Outcome::Refused(end) if e.start >= self.started || end >= self.started => {
                    return RefusalCheck::Blocked;
                }
                Outcome::Refused(_) | Outcome::Cleared(_) => {}
            }
        }
        found
    }
}

impl Drop for Navigation<'_> {
    fn drop(&mut self) {
        self.log.lock().navigations.retain(|(id, _)| *id != self.id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::thread;

    #[test]
    fn host_key_forms() {
        let cases = [
            ("example.org", "example.org"),
            ("EXAMPLE.Org", "example.org"),
            ("example.org.", "example.org"),
            ("PRIV.example.org.", "priv.example.org"),
            ("example.org:443", "example.org"),
            ("example.org.:80", "example.org"),
            ("user:pw@Example.org:8080", "example.org"),
            ("café.example.com", "xn--caf-dma.example.com"),
            ("CAFÉ.example.com.", "xn--caf-dma.example.com"),
            ("xn--caf-dma.example.com", "xn--caf-dma.example.com"),
            ("XN--CAF-DMA.example.com:443", "xn--caf-dma.example.com"),
            ("[::1]:443", "::1"),
            ("[::1]", "::1"),
            ("::1", "::1"),
            ("[0:0:0:0:0:0:0:1]", "::1"),
            ("[FE80::1]:80", "fe80::1"),
            ("127.0.0.1:80", "127.0.0.1"),
            ("10.0.0.1", "10.0.0.1"),
        ];
        for (input, want) in cases {
            assert_eq!(host_key(input).as_deref(), Some(want), "{input}");
        }
        for bad in ["", ".", "[::1", "[::1]x", "a:b", "exa mple.org", "a:123456"] {
            assert_eq!(host_key(bad), None, "{bad:?}");
        }
    }

    /// The guard (a `CONNECT` or absolute-form authority, as Chrome sends
    /// it and `guard_proxy::authority` splits it) and the browser (a URL,
    /// or its navigation history's) give equal keys.
    #[test]
    fn host_key_guard_and_browser_agree() {
        let pairs = [
            // (guard side: the host the guard resolves, browser side: a URL)
            ("priv.example.org", "http://PRIV.example.org./"),
            ("priv.example.org.", "http://priv.example.org/"),
            (
                "priv.example.org",
                "https://user:pw@priv.example.org:8443/x?y#z",
            ),
            ("xn--caf-dma.example.com", "http://café.example.com/"),
            ("xn--caf-dma.example.com", "http://CAFÉ.Example.COM./"),
            ("::1", "http://[::1]:443/"),
            ("127.0.0.1", "http://127.0.0.1/"),
            // A backslash ends the authority of a special URL.
            (
                "evil.example.org",
                "http://evil.example.org\\@priv.example.org/",
            ),
        ];
        for (guard, url) in pairs {
            assert_eq!(host_key(guard), url_host_key(url), "{guard} / {url}");
            assert!(host_key(guard).is_some(), "{guard}");
        }
        for not_http in [
            "chrome-error://chromewebdata/",
            "about:blank",
            "foo://bar/",
            "x",
        ] {
            assert_eq!(url_host_key(not_http), None, "{not_http}");
        }
    }

    fn log() -> RefusalLog {
        RefusalLog::new(Duration::from_secs(12))
    }

    #[test]
    fn refusal_in_flight_then_refused() {
        let log = log();
        let nav = log.navigation();
        let ticket = log.begin("priv.example.org:443");
        assert_eq!(nav.check(Some("priv.example.org")), RefusalCheck::Pending);
        assert_eq!(nav.check(Some("other.example.org")), RefusalCheck::Clear);
        drop(ticket);
        assert_eq!(nav.check(Some("priv.example.org")), RefusalCheck::Blocked);
        assert_eq!(nav.check(Some("other.example.org")), RefusalCheck::Clear);
    }

    #[test]
    fn refusal_in_flight_then_cleared() {
        let log = log();
        let nav = log.navigation();
        let mut ticket = log.begin("pub.example.org:443");
        assert_eq!(nav.check(Some("pub.example.org")), RefusalCheck::Pending);
        ticket.clear();
        assert_eq!(nav.check(Some("pub.example.org")), RefusalCheck::Clear);
        // A failure after the clearance (the target's own) stays clear.
        drop(ticket);
        assert_eq!(nav.check(Some("pub.example.org")), RefusalCheck::Clear);
    }

    #[test]
    fn refusal_window_is_per_navigation() {
        let log = log();
        log.refuse("priv.example.org");
        thread::sleep(Duration::from_millis(5));
        // A refusal that ended before the navigation started is not its.
        let nav = log.navigation();
        assert_eq!(nav.check(Some("priv.example.org")), RefusalCheck::Clear);
        // One that ends after it started is, even if it began earlier.
        let early = log.begin("late.example.org");
        thread::sleep(Duration::from_millis(5));
        let nav2 = log.navigation();
        assert_eq!(nav2.check(Some("late.example.org")), RefusalCheck::Pending);
        drop(early);
        assert_eq!(nav2.check(Some("late.example.org")), RefusalCheck::Blocked);
        assert_eq!(nav.check(Some("late.example.org")), RefusalCheck::Blocked);
    }

    #[test]
    fn refusal_any_host_blocks_every_host() {
        let log = log();
        let nav = log.navigation();
        log.refuse("not a host");
        assert_eq!(nav.check(Some("example.org")), RefusalCheck::Blocked);
        let nav2 = log.navigation();
        log.refuse(ANY_HOST);
        assert_eq!(nav2.check(Some("example.org")), RefusalCheck::Blocked);
        // No key (a host that does not parse): blocked.
        let nav3 = log.navigation();
        assert_eq!(nav3.check(None), RefusalCheck::Blocked);
    }

    #[test]
    fn refusal_pruning_keeps_what_active_navigations_need() {
        let log = RefusalLog::new(Duration::from_millis(20));
        let nav = log.navigation();
        log.refuse("a.example.org");
        thread::sleep(Duration::from_millis(50));
        // `nav` is still active: its refusal survives later pruning.
        drop(log.begin("b.example.org"));
        assert_eq!(nav.check(Some("a.example.org")), RefusalCheck::Blocked);
        assert_eq!(log.lock().entries.len(), 2);
        drop(nav);
        // No navigation needs it any more once the window has passed.
        thread::sleep(Duration::from_millis(50));
        let _nav = log.navigation();
        assert!(log.lock().entries.is_empty());
        // An entry in flight is never pruned.
        let ticket = log.begin("c.example.org");
        thread::sleep(Duration::from_millis(50));
        let nav = log.navigation();
        assert_eq!(nav.check(Some("c.example.org")), RefusalCheck::Pending);
        drop(ticket);
        assert_eq!(nav.check(Some("c.example.org")), RefusalCheck::Blocked);
    }

    #[test]
    fn refusal_log_saturates_past_the_cap() {
        let log = RefusalLog::with_cap(Duration::from_secs(12), 2);
        let nav = log.navigation();
        let mut a = log.begin("a.example.org");
        let mut b = log.begin("b.example.org");
        a.clear();
        b.clear();
        assert_eq!(nav.check(Some("c.example.org")), RefusalCheck::Clear);
        // Full: the next request is not recorded, so every check fails
        // while it is in flight, and after it ends for the navigations it
        // may concern.
        let mut c = log.begin("c.example.org");
        assert_eq!(nav.check(Some("c.example.org")), RefusalCheck::Blocked);
        assert_eq!(nav.check(Some("x.example.org")), RefusalCheck::Blocked);
        c.clear();
        drop(c);
        assert_eq!(nav.check(Some("x.example.org")), RefusalCheck::Blocked);
        drop((a, b));
        drop(nav);
        thread::sleep(Duration::from_millis(5));
        // A navigation started after it ended is no longer concerned.
        let later = log.navigation();
        assert_eq!(later.check(Some("x.example.org")), RefusalCheck::Clear);
    }
}
