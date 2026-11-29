//! Registration data for `-w/--whois`: RDAP first, then a port of
//! upstream's `Whois` class (deviation 6).
//!
//! # Scope (run() L1587-1603)
//!
//! [`fill_registration`] looks up only the registered rows, by their
//! registrable name `'.'.join(domain_tld(d)[1:])` under the run's suffix
//! list (so `--psl-file` applies), and sets `whois_registrar` and
//! `whois_created` (`%Y-%m-%d`) where an answer has them. Lookups run on
//! up to `threads` threads; the result does not depend on their order.
//! Upstream asks WHOIS one domain at a time; here at most
//! [`MAX_WHOIS_AT_ONCE`] (4) port-43 lookups run at once per
//! [`Registration`], whatever `threads` is, so registries that rate-limit
//! by client see few parallel queries. RDAP requests use every thread.
//!
//! # RDAP
//!
//! The IANA bootstrap file (`https://data.iana.org/rdap/dns.json`, test
//! hooks can point elsewhere) is fetched once per [`Registration`]. The
//! service for the name's longest matching suffix (RFC 9224) is asked for
//! `<base>domain/<name>` with `Accept: application/rdap+json`: `https`
//! only, no proxy, no redirects, `REQUEST_TIMEOUT_HTTP` per connect and
//! read, 4 times that in all (deviation 4), and at most 512 KiB of body.
//! A `200` reply must be a `domain` object whose `ldhName` is the name.
//!
//! - the registrar is the `fn` of the first top-level entity whose roles
//!   include `registrar` (entities nested inside other entities are not
//!   searched, and later registrar entities are ignored);
//! - the creation date is the `eventDate` of the first `registration`
//!   event, as written (its `YYYY-MM-DD` prefix, which must be a date).
//!
//! # WHOIS fallback
//!
//! When the bootstrap cannot be had or has no service for the name, or
//! the RDAP request fails (any non-200 status, a redirect, a timeout, a
//! body too large, bad JSON, the wrong object), or the answer has neither
//! field, the lookup goes to the [`whois`] port instead. One RDAP field is
//! enough: the other then stays empty.

mod strptime;
mod whois;

pub(crate) use strptime::digit_value;
pub use strptime::{PyDateTime, brute_datetime, py_strptime};
pub use whois::{whois_extract, whois_refer};

use super::net;
use super::options::{TestHooks, Tunables};
use super::{CancelToken, panic_message};
use crate::fuzzer::Permutation;
use crate::tld::{SuffixList, domain_tld_with};
use serde_json::Value;
use std::panic::{self, AssertUnwindSafe};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::thread;
use std::time::{Duration, Instant};
use whois::{WhoisClient, WhoisError};

/// Where RDAP's bootstrap file lives.
const RDAP_BOOTSTRAP: &str = "https://data.iana.org/rdap/dns.json";
/// The largest RDAP reply read.
const RDAP_LIMIT: u64 = 512 * 1024;
/// The largest bootstrap file read (IANA's is about 40 KiB).
const BOOTSTRAP_LIMIT: u64 = 4 * 1024 * 1024;
/// The most port-43 WHOIS lookups one [`Registration`] runs at once
/// (upstream runs one at a time).
pub const MAX_WHOIS_AT_ONCE: usize = 4;
/// How often a wait for the bootstrap or a WHOIS slot checks the token.
const WAIT_SLICE: Duration = Duration::from_millis(100);

/// A registrar and a creation date (`%Y-%m-%d`).
type Fields = (Option<String>, Option<String>);

/// The WHOIS error sink.
type DebugFn = dyn Fn(&str) + Send + Sync;

/// One bootstrap service: its suffixes (lower case) and base URLs.
type Services = Vec<(Vec<String>, Vec<String>)>;

/// The bootstrap file, once fetched.
enum Bootstrap {
    NotFetched,
    /// One lookup is fetching it (without holding the lock); the others
    /// wait on `Registration::bootstrap_ready`, checking their tokens.
    Fetching,
    /// `None`: no usable bootstrap; RDAP is off for this run.
    Fetched(Option<Arc<Services>>),
}

/// The run's suffix list: the embedded one by reference, any other one
/// shared, so the trie is never copied.
enum Suffixes {
    Embedded(&'static SuffixList),
    Shared(Arc<SuffixList>),
}

impl Suffixes {
    /// The embedded list by reference, any other one copied.
    fn of(list: &SuffixList) -> Suffixes {
        if std::ptr::eq(list, SuffixList::embedded()) {
            Suffixes::Embedded(SuffixList::embedded())
        } else {
            Suffixes::Shared(Arc::new(list.clone()))
        }
    }

    fn get(&self) -> &SuffixList {
        match self {
            Suffixes::Embedded(list) => list,
            Suffixes::Shared(list) => list,
        }
    }
}

/// Registration lookups for one run: the RDAP bootstrap and the WHOIS
/// server cache live here, not in global state.
pub struct Registration {
    suffixes: Suffixes,
    http_timeout: Duration,
    /// `None`: RDAP is off (test hooks without a bootstrap URL).
    bootstrap_url: Option<String>,
    allow_http: bool,
    bootstrap: Mutex<Bootstrap>,
    bootstrap_ready: Condvar,
    agent: ureq::Agent,
    whois: WhoisClient,
    /// Free WHOIS slots, out of [`MAX_WHOIS_AT_ONCE`].
    whois_slots: Mutex<usize>,
    whois_slot_freed: Condvar,
    /// Where WHOIS errors go (upstream's `_debug(e)` in run()).
    on_debug: Option<Box<DebugFn>>,
    /// Panics while looking up this name (the panic-isolation test).
    #[cfg(test)]
    panic_on: Option<String>,
}

impl Registration {
    /// A run's lookups. `suffixes` is the run's suffix list (`--psl-file`
    /// or the embedded one); `tunables.http_timeout` bounds RDAP.
    ///
    /// The embedded list is used by reference; any other list is copied
    /// once (use [`new_shared`](Self::new_shared) to share it instead).
    pub fn new(tunables: &Tunables, suffixes: &SuffixList) -> Registration {
        Registration::build(tunables, Suffixes::of(suffixes), &TestHooks::default())
    }

    /// [`new`](Self::new) with a shared suffix list (`--psl-file`).
    pub fn new_shared(tunables: &Tunables, suffixes: Arc<SuffixList>) -> Registration {
        Registration::build(tunables, Suffixes::Shared(suffixes), &TestHooks::default())
    }

    /// [`new`](Self::new) with test hooks. Not part of the public API.
    ///
    /// WHOIS connects go through `connect_map` and the bootstrap comes
    /// from `rdap_bootstrap_url` (plain `http` allowed); with a connect map
    /// but no bootstrap URL, RDAP is off, so a test never reaches IANA.
    #[doc(hidden)]
    pub fn with_hooks(
        tunables: &Tunables,
        suffixes: &SuffixList,
        hooks: &TestHooks,
    ) -> Registration {
        Registration::build(tunables, Suffixes::of(suffixes), hooks)
    }

    /// The lookups of a run: over `suffixes` (`--psl-file`'s list), else
    /// the embedded one; with the run's test hooks.
    pub(crate) fn for_run(
        tunables: &Tunables,
        suffixes: Option<Arc<SuffixList>>,
        hooks: &TestHooks,
    ) -> Registration {
        let suffixes = match suffixes {
            Some(list) => Suffixes::Shared(list),
            None => Suffixes::Embedded(SuffixList::embedded()),
        };
        Registration::build(tunables, suffixes, hooks)
    }

    fn build(tunables: &Tunables, suffixes: Suffixes, hooks: &TestHooks) -> Registration {
        let http_timeout = tunables.http_timeout();
        let (bootstrap_url, allow_http) = match (&hooks.rdap_bootstrap_url, &hooks.connect_map) {
            (Some(url), _) => (Some(url.clone()), true),
            (None, Some(_)) => (None, false),
            (None, None) => (Some(RDAP_BOOTSTRAP.to_string()), false),
        };
        let config = ureq::Agent::config_builder()
            .https_only(!allow_http)
            .proxy(None)
            .http_status_as_error(false)
            .max_redirects(0)
            .max_redirects_will_error(false)
            .timeout_global(Some(http_timeout.saturating_mul(4)))
            .timeout_resolve(Some(http_timeout))
            .timeout_connect(Some(http_timeout))
            .timeout_per_read(Some(http_timeout))
            .timeout_per_write(Some(http_timeout))
            .build();
        Registration {
            suffixes,
            http_timeout,
            bootstrap_url,
            allow_http,
            bootstrap: Mutex::new(Bootstrap::NotFetched),
            bootstrap_ready: Condvar::new(),
            agent: ureq::Agent::new_with_config(config),
            whois: WhoisClient::new(hooks.clone(), false),
            whois_slots: Mutex::new(MAX_WHOIS_AT_ONCE),
            whois_slot_freed: Condvar::new(),
            on_debug: None,
            #[cfg(test)]
            panic_on: None,
        }
    }

    /// Sends the error of each failed WHOIS lookup (what upstream's run()
    /// passes to `_debug`) to `f`, from the lookup threads.
    pub fn with_debug(mut self, f: impl Fn(&str) + Send + Sync + 'static) -> Registration {
        self.on_debug = Some(Box::new(f));
        self
    }

    /// Lets WHOIS connect to non-public addresses (deviation 21 opt-out,
    /// `ScanOptions::allow_private_targets`).
    pub fn allow_private_targets(mut self, allow: bool) -> Registration {
        self.whois.set_allow_private(allow);
        self
    }

    /// The registrar and the creation date (`%Y-%m-%d`) of `domain`, which
    /// is queried as given (callers pass the registrable name). `(None,
    /// None)` when nothing is known, or when `cancel` fired.
    pub fn lookup(&self, domain: &str, cancel: &CancelToken) -> (Option<String>, Option<String>) {
        self.lookup_inner(domain, cancel, None).unwrap_or_default()
    }

    /// [`lookup`](Self::lookup); `None` when cancelled. WHOIS errors go
    /// to `with_debug`'s sink and to `extra`.
    fn lookup_inner(
        &self,
        domain: &str,
        cancel: &CancelToken,
        extra: Option<&(dyn Fn(&str) + Sync)>,
    ) -> Option<Fields> {
        #[cfg(test)]
        if self.panic_on.as_deref() == Some(domain) {
            panic!("injected panic for {domain}");
        }
        if let Some(found) = self.rdap(domain, cancel)? {
            return Some(found);
        }
        // At most MAX_WHOIS_AT_ONCE port-43 lookups at a time.
        let _slot = self.whois_slot(cancel)?;
        match self.whois.whois(self.suffixes.get(), domain, cancel) {
            Ok((registrar, created)) => Some((registrar, created.map(|d| d.ymd()))),
            Err(WhoisError::Cancelled) => None,
            // run() passes the exception to _debug and moves on.
            Err(WhoisError::Failed(e)) => {
                if let Some(f) = &self.on_debug {
                    f(&e);
                }
                if let Some(f) = extra {
                    f(&e);
                }
                Some((None, None))
            }
        }
    }

    /// One of the [`MAX_WHOIS_AT_ONCE`] WHOIS slots, held until the
    /// returned guard drops; `None` when cancelled while waiting.
    fn whois_slot(&self, cancel: &CancelToken) -> Option<WhoisSlot<'_>> {
        let mut free = lock(&self.whois_slots);
        loop {
            if cancel.is_cancelled() {
                return None;
            }
            if *free > 0 {
                *free -= 1;
                return Some(WhoisSlot(self));
            }
            free = self
                .whois_slot_freed
                .wait_timeout(free, WAIT_SLICE)
                .unwrap_or_else(|e| e.into_inner())
                .0;
        }
    }

    /// The bootstrap services, fetched on first use. `None` when
    /// cancelled; `Some(None)` when RDAP is off.
    ///
    /// The lock is never held across the fetch: one caller fetches while
    /// the others wait on a condition variable in 100 ms slices, so each
    /// waiter still notices its own cancel token. A cancelled or panicking
    /// fetch leaves the bootstrap unfetched for the next caller.
    fn services(&self, cancel: &CancelToken) -> Option<Option<Arc<Services>>> {
        self.services_with(cancel, |url| self.fetch_bootstrap(url, cancel))
    }

    /// [`services`](Self::services) with the fetch given: `fetch(url)` is
    /// `None` when cancelled, else the services (`None`: RDAP off).
    fn services_with(
        &self,
        cancel: &CancelToken,
        fetch: impl FnOnce(&str) -> Option<Option<Arc<Services>>>,
    ) -> Option<Option<Arc<Services>>> {
        let mut state = lock(&self.bootstrap);
        loop {
            match &*state {
                Bootstrap::Fetched(services) => return Some(services.clone()),
                Bootstrap::Fetching => {
                    if cancel.is_cancelled() {
                        return None;
                    }
                    state = self
                        .bootstrap_ready
                        .wait_timeout(state, WAIT_SLICE)
                        .unwrap_or_else(|e| e.into_inner())
                        .0;
                }
                Bootstrap::NotFetched => break,
            }
        }
        let Some(url) = &self.bootstrap_url else {
            *state = Bootstrap::Fetched(None);
            return Some(None);
        };
        *state = Bootstrap::Fetching;
        drop(state);
        // Publishes the outcome and wakes the waiters however the fetch
        // ends: a panic leaves the bootstrap unfetched, as a cancel does.
        let mut guard = FetchGuard {
            reg: self,
            outcome: None,
        };
        let fetched = fetch(url);
        guard.outcome = Some(match &fetched {
            Some(services) => Bootstrap::Fetched(services.clone()),
            None => Bootstrap::NotFetched,
        });
        drop(guard);
        fetched
    }

    /// Fetches and parses the bootstrap file: `None` when cancelled,
    /// `Some(None)` when there is no usable file.
    fn fetch_bootstrap(&self, url: &str, cancel: &CancelToken) -> Option<Option<Arc<Services>>> {
        match self.get(url, BOOTSTRAP_LIMIT, "application/json", cancel) {
            Err(net::WaitError::Cancelled) => None,
            Err(_) => Some(None),
            Ok(Ok((200, body))) => Some(parse_bootstrap(&body).map(Arc::new)),
            Ok(_) => Some(None),
        }
    }

    /// RDAP for `name`: `Some(Some(fields))` when it gave at least one
    /// field, `Some(None)` to fall back to WHOIS, `None` when cancelled.
    fn rdap(&self, name: &str, cancel: &CancelToken) -> Option<Option<Fields>> {
        let Some(services) = self.services(cancel)? else {
            return Some(None);
        };
        let Some(url) = endpoint(&services, name, self.allow_http) else {
            return Some(None);
        };
        let body = match self.get(&url, RDAP_LIMIT, "application/rdap+json", cancel) {
            Err(net::WaitError::Cancelled) => return None,
            Ok(Ok((200, body))) => body,
            _ => return Some(None),
        };
        Some(rdap_fields(&body, name).filter(|(r, c)| r.is_some() || c.is_some()))
    }

    /// One GET on a helper thread, abandoned on cancel or after 4 x the
    /// HTTP timeout. The status and the body (read up to `limit`).
    fn get(
        &self,
        url: &str,
        limit: u64,
        accept: &'static str,
        cancel: &CancelToken,
    ) -> Result<Result<(u16, Vec<u8>), ureq::Error>, net::WaitError> {
        let agent = self.agent.clone();
        let url = url.to_string();
        let ceiling = net::deadline_after(Instant::now(), self.http_timeout.saturating_mul(4));
        net::run_sliced(ceiling, cancel, move || {
            let mut response = agent.get(&url).header("accept", accept).call()?;
            let status = response.status().as_u16();
            if status != 200 {
                return Ok((status, Vec::new()));
            }
            let body = response
                .body_mut()
                .with_config()
                .limit(limit)
                .read_to_vec()?;
            Ok((status, body))
        })
    }
}

/// The bootstrap fetch in progress. Dropping it stores `outcome` (or,
/// when the fetch panicked before setting it, `NotFetched`) and wakes the
/// lookups waiting on `Fetching`.
struct FetchGuard<'a> {
    reg: &'a Registration,
    outcome: Option<Bootstrap>,
}

impl Drop for FetchGuard<'_> {
    fn drop(&mut self) {
        *lock(&self.reg.bootstrap) = self.outcome.take().unwrap_or(Bootstrap::NotFetched);
        self.reg.bootstrap_ready.notify_all();
    }
}

/// A held WHOIS slot; dropping it frees the slot.
struct WhoisSlot<'a>(&'a Registration);

impl Drop for WhoisSlot<'_> {
    fn drop(&mut self) {
        *lock(&self.0.whois_slots) += 1;
        self.0.whois_slot_freed.notify_one();
    }
}

/// A lock that survives a poisoning panic elsewhere.
fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// `services` from an RFC 9224 bootstrap file; `None` if it has none.
fn parse_bootstrap(body: &[u8]) -> Option<Services> {
    let data: Value = serde_json::from_slice(body).ok()?;
    let services = data.get("services")?.as_array()?;
    let strings = |v: &Value| -> Vec<String> {
        v.as_array()
            .map(|a| {
                a.iter()
                    .filter_map(Value::as_str)
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default()
    };
    Some(
        services
            .iter()
            .filter_map(|entry| {
                let entry = entry.as_array()?;
                let suffixes = strings(entry.first()?)
                    .into_iter()
                    .map(|s| s.to_ascii_lowercase())
                    .collect();
                Some((suffixes, strings(entry.get(1)?)))
            })
            .collect(),
    )
}

/// The RDAP URL for `name`: the first usable base URL of the service for
/// the longest suffix of `name` the bootstrap lists, plus `domain/<name>`.
fn endpoint(services: &Services, name: &str, allow_http: bool) -> Option<String> {
    let name = name.trim_end_matches('.').to_ascii_lowercase();
    let labels: Vec<&str> = name.split('.').collect();
    let base = (0..labels.len()).find_map(|i| {
        let suffix = labels[i..].join(".");
        services
            .iter()
            .find(|(suffixes, _)| suffixes.contains(&suffix))
            .and_then(|(_, urls)| urls.iter().find(|u| usable_base(u, allow_http)))
    })?;
    let mut url = base.clone();
    if !url.ends_with('/') {
        url.push('/');
    }
    url.push_str("domain/");
    for c in name.chars() {
        if c.is_ascii_alphanumeric() || c == '-' || c == '.' {
            url.push(c);
        } else {
            for b in c.to_string().bytes() {
                url.push_str(&format!("%{b:02X}"));
            }
        }
    }
    Some(url)
}

/// An `https` base URL with a host, no credentials, query or fragment
/// (plain `http` too under test hooks).
fn usable_base(url: &str, allow_http: bool) -> bool {
    if url.contains(['#', '?']) || url.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return false;
    }
    let Ok(uri) = url.parse::<ureq::http::Uri>() else {
        return false;
    };
    let scheme_ok = match uri.scheme_str() {
        Some("https") => true,
        Some("http") => allow_http,
        _ => false,
    };
    scheme_ok
        && uri
            .authority()
            .is_some_and(|a| !a.host().is_empty() && !a.as_str().contains('@'))
}

/// The registrar and creation date of an RDAP `domain` object for `name`;
/// `None` when the body is not one.
fn rdap_fields(body: &[u8], name: &str) -> Option<Fields> {
    let data: Value = serde_json::from_slice(body).ok()?;
    let ldh = data["ldhName"].as_str()?.trim_end_matches('.');
    if data["objectClassName"].as_str() != Some("domain")
        || !ldh.eq_ignore_ascii_case(name.trim_end_matches('.'))
    {
        return None;
    }
    let clean = |v: &Value| {
        v.as_str()
            .filter(|s| !s.trim().is_empty() && s.len() <= 1024 && !s.contains(char::is_control))
            .map(str::to_string)
    };
    fn list(v: &Value) -> &[Value] {
        v.as_array().map_or(&[], Vec::as_slice)
    }
    // The first top-level entity with the registrar role, only.
    let registrar = list(&data["entities"])
        .iter()
        .find(|e| {
            list(&e["roles"])
                .iter()
                .any(|r| r.as_str() == Some("registrar"))
        })
        .and_then(|e| {
            list(&e["vcardArray"][1])
                .iter()
                .find(|f| f[0].as_str() == Some("fn"))
                .and_then(|f| clean(&f[3]))
        });
    let created = list(&data["events"])
        .iter()
        .find(|e| e["eventAction"].as_str() == Some("registration"))
        .and_then(|e| e["eventDate"].as_str().and_then(rfc3339_date));
    Some((registrar, created))
}

/// The `YYYY-MM-DD` that starts an RFC 3339 timestamp, if it is a date.
fn rfc3339_date(s: &str) -> Option<String> {
    let date = s.get(..10)?;
    let b = date.as_bytes();
    let digits = |r: std::ops::Range<usize>| b[r].iter().all(u8::is_ascii_digit);
    if !(digits(0..4) && b[4] == b'-' && digits(5..7) && b[7] == b'-' && digits(8..10)) {
        return None;
    }
    if s.len() > 10 && !matches!(s.as_bytes()[10], b'T' | b't' | b' ') {
        return None;
    }
    let candidate = format!("{date}T00:00:00Z");
    strptime::py_strptime(&candidate, "%Y-%m-%dT%H:%M:%SZ").map(|d| d.ymd())
}

/// Fills `whois_registrar` and `whois_created` for the registered rows
/// (run() L1587-1603), with up to `threads` lookups at a time, of which
/// at most [`MAX_WHOIS_AT_ONCE`] use WHOIS. Rows not looked up before
/// `cancel` fired keep their fields.
pub fn fill_registration(
    rows: &mut [Permutation],
    reg: &Registration,
    cancel: &CancelToken,
    threads: usize,
) {
    fill_registration_debug(rows, reg, cancel, threads, None, None);
}

/// [`fill_registration`], also sending each WHOIS error to `on_debug`
/// (which, unlike [`Registration::with_debug`]'s sink, may borrow), and
/// each row's domain to `on_lookup` as its lookup starts (the CLI's WHOIS
/// progress), in row order as far as the threads allow.
///
/// A panic while looking up one row is caught: that row keeps its fields,
/// the panic goes to both debug sinks (a panic there is caught too), and
/// the other lookups carry on (deviation 1), as in the scanner's workers.
pub(crate) fn fill_registration_debug(
    rows: &mut [Permutation],
    reg: &Registration,
    cancel: &CancelToken,
    threads: usize,
    on_debug: Option<&(dyn Fn(&str) + Sync)>,
    on_lookup: Option<&(dyn Fn(&str) + Sync)>,
) {
    let jobs: Vec<(usize, String, String)> = rows
        .iter()
        .enumerate()
        .filter(|(_, row)| row.is_registered())
        .map(|(i, row)| {
            let parts = domain_tld_with(reg.suffixes.get(), &row.domain);
            (
                i,
                format!("{}.{}", parts.domain, parts.tld),
                row.domain.clone(),
            )
        })
        .collect();
    if jobs.is_empty() {
        return;
    }
    // The bootstrap once, before the workers start.
    if reg.services(cancel).is_none() {
        return;
    }
    let results: Vec<Mutex<Option<Fields>>> = jobs.iter().map(|_| Mutex::new(None)).collect();
    let next = AtomicUsize::new(0);
    let work = || {
        loop {
            if cancel.is_cancelled() {
                break;
            }
            let n = next.fetch_add(1, Ordering::SeqCst);
            let Some((_, name, domain)) = jobs.get(n) else {
                break;
            };
            if let Some(f) = on_lookup {
                f(domain);
            }
            let looked = panic::catch_unwind(AssertUnwindSafe(|| {
                reg.lookup_inner(name, cancel, on_debug)
            }));
            match looked {
                Ok(Some(found)) => *lock(&results[n]) = Some(found),
                Ok(None) => break,
                Err(payload) => {
                    let msg = format!(
                        "{domain}: registration lookup panicked: {}",
                        panic_message(payload.as_ref())
                    );
                    let sinks = [
                        reg.on_debug.as_deref().map(|f| f as &(dyn Fn(&str) + Sync)),
                        on_debug,
                    ];
                    for f in sinks.into_iter().flatten() {
                        let _ = panic::catch_unwind(AssertUnwindSafe(|| f(&msg)));
                    }
                }
            }
        }
    };
    let threads = threads.clamp(1, jobs.len());
    thread::scope(|s| {
        // Without spare threads, the calling thread does all the work.
        for n in 1..threads {
            let _ = thread::Builder::new()
                .name(format!("dnstwist-whois-{n}"))
                .spawn_scoped(s, work);
        }
        work();
    });
    for ((index, _, _), result) in jobs.iter().zip(results) {
        let Some((registrar, created)) = result.into_inner().unwrap_or_else(|e| e.into_inner())
        else {
            continue;
        };
        let row = &mut rows[*index];
        if let Some(created) = created.filter(|c| !c.is_empty()) {
            row.whois_created = Some(created);
        }
        if let Some(registrar) = registrar.filter(|r| !r.is_empty()) {
            row.whois_registrar = Some(registrar);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn endpoint_takes_the_longest_suffix() {
        let services: Services = vec![
            (vec!["uk".into()], vec!["https://rdap.nic.uk/".into()]),
            (
                vec!["co.uk".into()],
                vec![
                    "ftp://bad/".into(),
                    "https://user@bad.example/".into(),
                    "https://rdap.co.uk/v1".into(),
                ],
            ),
        ];
        assert_eq!(
            endpoint(&services, "Example.CO.uk", false).as_deref(),
            Some("https://rdap.co.uk/v1/domain/example.co.uk")
        );
        assert_eq!(
            endpoint(&services, "x.uk", false).as_deref(),
            Some("https://rdap.nic.uk/domain/x.uk")
        );
        assert_eq!(endpoint(&services, "x.de", false), None);
        let http: Services = vec![(vec!["test".into()], vec!["http://127.0.0.1:1/r/".into()])];
        assert_eq!(endpoint(&http, "a.test", false), None);
        assert!(endpoint(&http, "a.test", true).is_some());
    }

    #[test]
    fn rdap_dates() {
        assert_eq!(
            rfc3339_date("1997-09-15T04:00:00Z").as_deref(),
            Some("1997-09-15")
        );
        assert_eq!(
            rfc3339_date("2019-07-01T00:30:00+02:00").as_deref(),
            Some("2019-07-01")
        );
        assert_eq!(rfc3339_date("2001-02-03").as_deref(), Some("2001-02-03"));
        assert_eq!(rfc3339_date("2001-02-30T00:00:00Z"), None);
        assert_eq!(rfc3339_date("01-02-2003"), None);
        assert_eq!(rfc3339_date("2001-02-03x"), None);
    }

    #[test]
    fn bootstrap_fetch_panic_resets_and_wakes_waiters() {
        use std::panic::{AssertUnwindSafe, catch_unwind};
        use std::sync::mpsc;
        let hooks = TestHooks {
            rdap_bootstrap_url: Some("http://127.0.0.1:9/dns.json".into()),
            ..TestHooks::default()
        };
        let reg = Registration::with_hooks(&Tunables::default(), SuffixList::embedded(), &hooks);
        let cancel = CancelToken::new();
        let waiter_cancel = CancelToken::new();
        let (started_tx, started_rx) = mpsc::channel();
        let (done_tx, done_rx) = mpsc::channel();
        let woke = thread::scope(|s| {
            let fetcher = s.spawn(|| {
                catch_unwind(AssertUnwindSafe(|| {
                    reg.services_with(&cancel, |_| {
                        started_tx.send(()).unwrap();
                        thread::sleep(Duration::from_millis(200));
                        panic!("bootstrap fetch panicked (expected by this test)");
                    })
                }))
            });
            started_rx.recv().unwrap();
            // A second lookup waits on the fetch in progress, then fetches
            // itself once the panicking fetch has reset the state.
            s.spawn(|| {
                let got = reg.services_with(&waiter_cancel, |_| Some(None));
                done_tx.send(got.is_some()).unwrap();
            });
            assert!(fetcher.join().unwrap().is_err());
            let woke = done_rx.recv_timeout(Duration::from_secs(5));
            // Without the reset the waiter would wait forever: free it.
            waiter_cancel.cancel();
            woke
        });
        assert_eq!(woke, Ok(true), "the waiter was not woken");
        assert!(matches!(*lock(&reg.bootstrap), Bootstrap::Fetched(None)));
    }

    #[test]
    fn one_lookup_panic_does_not_abort() {
        // RDAP off and WHOIS refused (empty connect map): every lookup
        // fails without touching the network, except boom.test's panic.
        let hooks = TestHooks {
            connect_map: Some(Vec::new()),
            ..TestHooks::default()
        };
        for threads in [1, 3] {
            let mut reg =
                Registration::with_hooks(&Tunables::default(), SuffixList::embedded(), &hooks);
            reg.panic_on = Some("boom.test".to_string());
            let mut rows: Vec<Permutation> = ["a.test", "boom.test", "c.test"]
                .iter()
                .map(|d| {
                    let mut row = Permutation::new("addition", d);
                    row.dns_a = Some(vec!["192.0.2.1".to_string()]);
                    row
                })
                .collect();
            let before = rows.clone();
            let looked = Mutex::new(Vec::new());
            let messages = Mutex::new(Vec::new());
            let on_lookup = |d: &str| looked.lock().unwrap().push(d.to_string());
            let on_debug = |m: &str| {
                messages.lock().unwrap().push(m.to_string());
                // A panicking sink is caught too.
                if m.contains("panicked") {
                    panic!("debug sink panicked");
                }
            };
            fill_registration_debug(
                &mut rows,
                &reg,
                &CancelToken::new(),
                threads,
                Some(&on_debug),
                Some(&on_lookup),
            );
            assert_eq!(rows, before, "threads {threads}");
            let mut looked = looked.into_inner().unwrap();
            looked.sort();
            assert_eq!(looked, ["a.test", "boom.test", "c.test"]);
            let messages = messages.into_inner().unwrap();
            let panics: Vec<_> = messages.iter().filter(|m| m.contains("panicked")).collect();
            assert_eq!(panics.len(), 1, "{messages:?}");
            assert!(
                panics[0].starts_with("boom.test: ") && panics[0].contains("injected panic"),
                "{messages:?}"
            );
            // The other two lookups ran on and reported their WHOIS errors.
            assert_eq!(messages.len(), 3, "{messages:?}");
        }
    }

    #[test]
    fn rdap_object_must_be_the_domain() {
        let body = br#"{"objectClassName":"domain","ldhName":"A.TEST.","events":[{"eventAction":"registration","eventDate":"2001-02-03T00:00:00Z"}]}"#;
        assert_eq!(
            rdap_fields(body, "a.test"),
            Some((None, Some("2001-02-03".into())))
        );
        assert_eq!(rdap_fields(body, "b.test"), None);
        assert_eq!(
            rdap_fields(br#"{"objectClassName":"entity"}"#, "a.test"),
            None
        );
    }
}
