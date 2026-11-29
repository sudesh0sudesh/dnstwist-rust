//! Live scanning, ported from upstream's `Scanner` (L899-1123).
//!
//! - `dns`: the DNS wire layer, transports and the dnspython resolver;
//! - `net`: the connect and sliced-wait helpers;
//! - `options`: [`ScanOptions`], [`Tunables`] and the test hooks;
//! - this module: [`Scanner`], its worker pool and the per-domain pipeline.
//!
//! # Pool and streaming
//!
//! [`Scanner::scan`] runs `threads` workers in a `std::thread::scope`. They
//! take rows by a shared atomic index (upstream's job queue, in row order)
//! and process a copy of each row. The finished copy goes back over a
//! channel to the calling thread, which writes it into the caller's slice
//! and fires `on_row` and `on_progress`; so the callbacks always run on the
//! caller's thread, one at a time. `on_debug` is called from the workers.
//!
//! # Per-domain pipeline (L1036-1123)
//!
//! NS first; then, unless NS said NXDOMAIN, A and AAAA, queried at the same
//! time (upstream asks one after the other; the answers do not depend on
//! the order); then MX, only if NS answered. `NoNameservers` gives
//! `['!ServFail']`; every other error leaves the field absent and goes to
//! `on_debug`. Then mxcheck, GeoIP and banners, in upstream's order.
//!
//! # Failures and cancellation
//!
//! A panic while processing one domain is caught: that row is left as it
//! was before (no half-filled rows), `on_row` still fires for it, the
//! panic goes to `on_debug`, and the other rows carry on (deviation 1).
//! Once the cancel token fires, workers take no new rows and the
//! resolution in progress returns within about 100 ms; a row interrupted
//! this way is left as it was and gets no `on_row`.

pub(crate) mod dns;
pub(crate) mod net;
pub(crate) mod options;

pub use options::{ScanOptions, Tunables};

use crate::fuzzer::Permutation;
use crate::url::Url;
use dns::resolver::{Answer, RType, ResolveError, Resolver, answer_to_list, enrich_nameserver};
use dns::transport::NsAddr;
use std::net::Ipv4Addr;
use std::panic::{self, AssertUnwindSafe};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc;
use std::thread;

/// Cooperative cancellation shared between a caller and scanner threads.
///
/// Every blocking network wait is cut into slices of at most 100 ms that
/// check this token, so a cancelled operation returns within about 100 ms.
#[derive(Clone, Debug, Default)]
pub struct CancelToken(Arc<AtomicBool>);

impl CancelToken {
    /// A token that is not cancelled.
    pub fn new() -> CancelToken {
        CancelToken::default()
    }

    /// Cancels every operation holding a clone of this token.
    pub fn cancel(&self) {
        self.0.store(true, Ordering::SeqCst);
    }

    /// Whether [`cancel`](Self::cancel) was called on any clone.
    pub fn is_cancelled(&self) -> bool {
        self.0.load(Ordering::SeqCst)
    }
}

/// Why a scan could not start.
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ScanError {
    /// No nameservers: none configured and none (or no readable
    /// configuration) in `/etc/resolv.conf` (deviation 18).
    NoResolvers,
    /// A nameserver that is neither an IP address nor an `https` URL.
    InvalidNameserver(String),
    /// The GeoIP database could not be opened.
    GeoipDatabase(String),
}

/// How far a scan has got, as upstream's progress line counts it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Progress {
    /// Rows to scan.
    pub total: usize,
    /// Rows finished so far.
    pub completed: usize,
    /// Rows that are registered (any scanner field present), finished or
    /// not, like upstream's `sum(is_registered() for x in domains)`.
    pub found: usize,
}

/// What a finished [`Scanner::scan`] has to say about the run.
#[non_exhaustive]
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ScanReport {
    /// Rows with at least one DNS field lost to a resolution timeout.
    pub timeouts: usize,
    /// Rows left unscanned by a DNS outage (deviation 20; not yet used).
    pub not_scanned: usize,
    /// The DNS outage budget ran out (deviation 20; not yet used).
    pub outage_exceeded: bool,
    /// SERVFAIL from every resolver persisted (deviation 20; not yet used).
    pub servfail_outage: bool,
}

/// Callbacks for [`Scanner::scan`]. `on_row` and `on_progress` run on the
/// thread that called `scan`; `on_debug` runs on the worker threads.
#[derive(Default)]
pub struct ScanCallbacks<'a> {
    /// Called with each row once it is finished.
    pub on_row: Option<&'a mut (dyn FnMut(&Permutation) + Send)>,
    /// Called after each finished row.
    pub on_progress: Option<&'a mut (dyn FnMut(Progress) + Send)>,
    /// Called with the text of each error upstream passes to `_debug`.
    pub on_debug: Option<&'a (dyn Fn(&str) + Sync)>,
}

type Debug<'a> = Option<&'a (dyn Fn(&str) + Sync)>;

fn debug(on_debug: Debug<'_>, msg: impl FnOnce() -> String) {
    if let Some(f) = on_debug {
        f(&msg());
    }
}

/// A GeoIP country lookup: the country name, or `None` when the address
/// is not found or the lookup fails.
pub(crate) type GeoLookup = dyn Fn(Ipv4Addr) -> Option<String> + Send + Sync;

/// Where the workers get their resolvers: the seam for the DNS health
/// layer (deviation 20, Task 5), which will choose among the healthy
/// resolvers per resolution and hear every attempt's outcome. For now it
/// hands each worker clones of one upstream-configured resolver.
pub(crate) struct ResolverPool {
    template: Resolver,
}

impl ResolverPool {
    fn new(template: Resolver) -> ResolverPool {
        ResolverPool { template }
    }

    /// A worker's own handle. Each one has its own resolver, so a seeded
    /// shuffle draws a reproducible sequence per lane instead of
    /// interleaving across threads.
    fn lane(&self) -> DnsLane<'_> {
        DnsLane {
            _pool: self,
            resolver: self.template.clone(),
        }
    }
}

/// One worker's way to resolve (see [`ResolverPool`]).
pub(crate) struct DnsLane<'p> {
    /// The pool's shared state, for the health layer.
    _pool: &'p ResolverPool,
    resolver: Resolver,
}

impl DnsLane<'_> {
    /// One upstream `resolve(domain, rdtype)`.
    fn resolve(
        &self,
        qname: &str,
        rdtype: RType,
        cancel: &CancelToken,
    ) -> Result<Answer, ResolveError> {
        self.resolver.resolve(qname, rdtype, cancel)
    }
}

/// A worker's lanes: the A/AAAA step runs on two at once.
struct Lanes<'p> {
    main: DnsLane<'p>,
    aaaa: DnsLane<'p>,
}

/// The scan was cancelled mid-row.
struct Cancelled;

/// How one `resolve` call ended, as the pipeline's `except` clauses sort it.
enum Lookup {
    Answer(Vec<String>),
    NxDomain,
    /// `NoNameservers`.
    ServFail,
    /// Any other `DNSException`.
    Failed(ResolveError),
}

fn lookup(
    lane: &DnsLane<'_>,
    domain: &str,
    rdtype: RType,
    cancel: &CancelToken,
) -> Result<Lookup, Cancelled> {
    Ok(match lane.resolve(domain, rdtype, cancel) {
        Ok(answer) => Lookup::Answer(answer_to_list(&answer)),
        Err(ResolveError::Cancelled) => return Err(Cancelled),
        Err(ResolveError::NxDomain) => Lookup::NxDomain,
        Err(ResolveError::NoNameservers) => Lookup::ServFail,
        Err(e) => Lookup::Failed(e),
    })
}

/// The finished state of one row, sent back to the calling thread.
struct Done {
    index: usize,
    /// `None`: processing panicked and the row stays as it was.
    row: Option<Permutation>,
    /// A field was lost to `LifetimeTimeout`.
    timeout: bool,
}

/// Upstream's `Scanner` threads, as a reusable scanner.
pub struct Scanner {
    options: ScanOptions,
    /// `self.url.domain`, for mxcheck.
    origin_domain: String,
    pool: ResolverPool,
    /// Ruling R1: the GeoIP step's lookup, `None` until GeoIP is wired.
    geoip: Option<Box<GeoLookup>>,
    /// Panics while processing this domain (the panic-isolation test).
    #[cfg(test)]
    panic_on: Option<String>,
}

impl Scanner {
    /// Builds the resolver upstream's workers build (L1001-1012):
    ///
    /// - non-empty test-hook `dns_servers`: exactly those (Do53);
    /// - else non-empty `nameservers`: those, each an IP address or an
    ///   `https` URL, else `InvalidNameserver`;
    /// - else the system's `/etc/resolv.conf`, else `NoResolvers`
    ///   (deviation 18).
    ///
    /// `options.geoip` is accepted but not opened yet.
    pub fn new(options: ScanOptions, origin: &Url) -> Result<Scanner, ScanError> {
        let hooks = &options.test_hooks;
        let mut resolver = if !hooks.dns_servers.is_empty() {
            Resolver::with_nameservers(hooks.dns_servers.iter().map(|a| NsAddr::Udp(*a)).collect())
        } else if !options.nameservers.is_empty() {
            let nameservers = options
                .nameservers
                .iter()
                .map(|ns| {
                    enrich_nameserver(ns).ok_or_else(|| ScanError::InvalidNameserver(ns.clone()))
                })
                .collect::<Result<Vec<_>, _>>()?;
            Resolver::with_nameservers(nameservers)
        } else {
            Resolver::from_system()?
        };
        resolver
            .set_upstream_timeouts(options.tunables.dns_timeout(), options.tunables.dns_retries);
        resolver.shuffle_seed = hooks.shuffle_seed;
        Ok(Scanner {
            origin_domain: origin.domain.clone(),
            options,
            pool: ResolverPool::new(resolver),
            geoip: None,
            #[cfg(test)]
            panic_on: None,
        })
    }

    /// Scans `rows` in place, filling their scanner fields, and returns
    /// once every row is done or `cancel` fired (see the module docs).
    pub fn scan(
        &self,
        rows: &mut [Permutation],
        cancel: &CancelToken,
        callbacks: ScanCallbacks<'_>,
    ) -> ScanReport {
        let ScanCallbacks {
            mut on_row,
            mut on_progress,
            on_debug,
        } = callbacks;
        let mut report = ScanReport::default();
        let total = rows.len();
        if total == 0 {
            return report;
        }
        let snapshot = rows.to_vec();
        let next = AtomicUsize::new(0);
        let mut found = rows.iter().filter(|r| r.is_registered()).count();
        let mut completed = 0;
        let threads = self.options.threads.clamp(1, total);

        thread::scope(|s| {
            let (tx, rx) = mpsc::channel::<Done>();
            let mut spawned = 0;
            for n in 0..threads {
                let (tx, snapshot, next) = (tx.clone(), &snapshot, &next);
                let worker = thread::Builder::new()
                    .name(format!("dnstwist-scan-{n}"))
                    .spawn_scoped(s, move || self.worker(snapshot, next, cancel, on_debug, tx));
                if worker.is_ok() {
                    spawned += 1;
                }
            }
            if spawned == 0 {
                // No thread to be had: scan on this one, then report.
                self.worker(&snapshot, &next, cancel, on_debug, tx);
            } else {
                drop(tx);
            }
            for done in rx {
                let row = &mut rows[done.index];
                if let Some(new) = done.row {
                    found =
                        found + usize::from(new.is_registered()) - usize::from(row.is_registered());
                    *row = new;
                    report.timeouts += usize::from(done.timeout);
                }
                completed += 1;
                if let Some(f) = on_row.as_mut() {
                    f(row);
                }
                if let Some(f) = on_progress.as_mut() {
                    f(Progress {
                        total,
                        completed,
                        found,
                    });
                }
            }
        });
        report
    }

    /// One worker: takes rows until there are none left or the scan is
    /// cancelled. Each row is processed on a copy; a panic is caught and
    /// reported as a row left as it was.
    fn worker(
        &self,
        snapshot: &[Permutation],
        next: &AtomicUsize,
        cancel: &CancelToken,
        on_debug: Debug<'_>,
        tx: mpsc::Sender<Done>,
    ) {
        let lanes = Lanes {
            main: self.pool.lane(),
            aaaa: self.pool.lane(),
        };
        while !cancel.is_cancelled() {
            let index = next.fetch_add(1, Ordering::SeqCst);
            let Some(original) = snapshot.get(index) else {
                return;
            };
            let mut row = original.clone();
            let result = panic::catch_unwind(AssertUnwindSafe(|| {
                self.process(&mut row, &lanes, cancel, on_debug)
            }));
            let done = match result {
                Ok(Ok(timeout)) => Done {
                    index,
                    row: Some(row),
                    timeout,
                },
                Ok(Err(Cancelled)) => return,
                Err(payload) => {
                    let msg = payload
                        .downcast_ref::<&str>()
                        .map(|s| (*s).to_string())
                        .or_else(|| payload.downcast_ref::<String>().cloned())
                        .unwrap_or_default();
                    debug(on_debug, || {
                        format!("{}: scanning panicked: {msg}", original.domain)
                    });
                    Done {
                        index,
                        row: None,
                        timeout: false,
                    }
                }
            };
            if tx.send(done).is_err() {
                return;
            }
        }
    }

    /// The per-domain pipeline (L1036-1123) on `row`. Returns whether a
    /// field was lost to `LifetimeTimeout`.
    fn process(
        &self,
        row: &mut Permutation,
        lanes: &Lanes<'_>,
        cancel: &CancelToken,
        on_debug: Debug<'_>,
    ) -> Result<bool, Cancelled> {
        let domain = row.domain.clone();
        let mut timeout = false;
        // `task[field] = ...` for one answer; true when it answered.
        let mut fill = |field: &mut Option<Vec<String>>, rdtype: RType, result: Lookup| match result
        {
            Lookup::Answer(list) => {
                *field = Some(list);
                true
            }
            Lookup::ServFail => {
                *field = Some(vec!["!ServFail".to_string()]);
                false
            }
            Lookup::NxDomain => {
                debug(on_debug, || {
                    format!("{domain} {rdtype}: {}", ResolveError::NxDomain)
                });
                false
            }
            Lookup::Failed(e) => {
                timeout |= e == ResolveError::LifetimeTimeout;
                debug(on_debug, || format!("{domain} {rdtype}: {e}"));
                false
            }
        };

        let mut nxdomain = false;
        let mut dns_ns = false;
        let mut dns_a = false;
        let mut dns_mx = false;

        match lookup(&lanes.main, &domain, RType::NS, cancel)? {
            Lookup::NxDomain => nxdomain = true,
            other => dns_ns = fill(&mut row.dns_ns, RType::NS, other),
        }

        #[cfg(test)]
        if self.panic_on.as_deref() == Some(domain.as_str()) {
            panic!("injected panic for {domain}");
        }

        if !nxdomain {
            let (a, aaaa) = self.lookup_a_aaaa(lanes, &domain, cancel);
            let (a, aaaa) = (a?, aaaa?);
            dns_a = fill(&mut row.dns_a, RType::A, a);
            fill(&mut row.dns_aaaa, RType::AAAA, aaaa);
        }

        if !nxdomain && dns_ns {
            let mx = lookup(&lanes.main, &domain, RType::MX, cancel)?;
            dns_mx = fill(&mut row.dns_mx, RType::MX, mx);
        }

        if self.options.mxcheck
            && dns_mx
            && domain != self.origin_domain
            && let Some(mx) = row.dns_mx.as_ref().and_then(|v| v.first())
            && self.mxcheck(mx, &self.origin_domain, &domain, cancel)
        {
            row.mx_spy = Some(true);
        }

        if let Some(geo) = &self.geoip
            && dns_a
            && let Some(ip) = row.dns_a.as_ref().and_then(|v| v.first())
        {
            // A lookup error (or an unparsable address) is skipped.
            match ip.parse::<Ipv4Addr>().ok().and_then(geo) {
                Some(country) if !country.is_empty() => {
                    row.geoip = country.split(',').next().map(str::to_string);
                }
                Some(_) => {}
                None => debug(on_debug, || format!("{domain}: no GeoIP country for {ip}")),
            }
        }

        if self.options.banners {
            if dns_a
                && let Some(ip) = row.dns_a.as_ref().and_then(|v| v.first())
                && let Some(banner) = self.banner_http(ip, &domain, cancel)
            {
                row.banner_http = Some(banner);
            }
            if dns_mx
                && let Some(mx) = row.dns_mx.as_ref().and_then(|v| v.first())
                && let Some(banner) = self.banner_smtp(mx, cancel)
            {
                row.banner_smtp = Some(banner);
            }
        }

        Ok(timeout)
    }

    /// The A and AAAA lookups, run at the same time on the worker's two
    /// lanes. Without a spare thread they run one after the other.
    fn lookup_a_aaaa(
        &self,
        lanes: &Lanes<'_>,
        domain: &str,
        cancel: &CancelToken,
    ) -> (Result<Lookup, Cancelled>, Result<Lookup, Cancelled>) {
        thread::scope(|s| {
            let helper = thread::Builder::new()
                .name("dnstwist-aaaa".into())
                .spawn_scoped(s, || lookup(&lanes.aaaa, domain, RType::AAAA, cancel));
            let a = lookup(&lanes.main, domain, RType::A, cancel);
            let aaaa = match helper {
                Ok(handle) => handle
                    .join()
                    .unwrap_or_else(|payload| panic::resume_unwind(payload)),
                Err(_) => lookup(&lanes.aaaa, domain, RType::AAAA, cancel),
            };
            (a, aaaa)
        })
    }

    /// Upstream `_mxcheck(mxhost, domain_from, domain_rcpt)` (Task 6).
    fn mxcheck(&self, _mx: &str, _from: &str, _rcpt: &str, _cancel: &CancelToken) -> bool {
        false
    }

    /// Upstream `_banner_http(ip, vhost)`; `None` for no banner (Task 6).
    fn banner_http(&self, _ip: &str, _vhost: &str, _cancel: &CancelToken) -> Option<String> {
        None
    }

    /// Upstream `_banner_smtp(mx)`; `None` for no banner (Task 6).
    fn banner_smtp(&self, _mx: &str, _cancel: &CancelToken) -> Option<String> {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scanner::options::TestHooks;
    use hickory_proto::op::{Message, OpCode};
    use hickory_proto::rr::rdata::{A, NS};
    use hickory_proto::rr::{Name, RData, Record, RecordType};
    use std::sync::Mutex;

    /// A scanner whose resolver answers NS and A for every name from a
    /// stub transport, and panics on `boom.test`.
    fn stub_scanner(threads: usize) -> Scanner {
        let options = ScanOptions {
            threads,
            test_hooks: TestHooks {
                dns_servers: vec!["127.0.0.1:9".parse().unwrap()],
                ..TestHooks::default()
            },
            ..ScanOptions::default()
        };
        let origin = Url::parse("origin.test").unwrap();
        let mut scanner = Scanner::new(options, &origin).unwrap();
        scanner
            .pool
            .template
            .set_exchange(Arc::new(|_, query: &Message, _, _, _| {
                let q = query.queries[0].clone();
                let mut reply = Message::response(query.metadata.id, OpCode::Query);
                reply.add_query(q.clone());
                let rdata = match q.query_type() {
                    RecordType::NS => {
                        Some(RData::NS(NS(Name::from_ascii("ns.stub.test.").unwrap())))
                    }
                    RecordType::A => Some(RData::A(A(Ipv4Addr::new(192, 0, 2, 1)))),
                    _ => None,
                };
                if let Some(rdata) = rdata {
                    reply.add_answer(Record::from_rdata(q.name().clone(), 300, rdata));
                }
                Ok(reply)
            }));
        scanner.panic_on = Some("boom.test".to_string());
        scanner
    }

    #[test]
    fn one_domain_failure_does_not_abort() {
        for threads in [1, 3] {
            let scanner = stub_scanner(threads);
            let names = [
                "a.test",
                "b.test",
                "boom.test",
                "c.test",
                "d.test",
                "e.test",
            ];
            let mut rows: Vec<Permutation> = names
                .iter()
                .map(|n| Permutation::new("addition", n))
                .collect();
            let mut streamed = Vec::new();
            let mut on_row = |p: &Permutation| streamed.push(p.domain.clone());
            let messages = Mutex::new(Vec::<String>::new());
            let on_debug = |m: &str| messages.lock().unwrap().push(m.to_string());
            scanner.scan(
                &mut rows,
                &CancelToken::new(),
                ScanCallbacks {
                    on_row: Some(&mut on_row),
                    on_progress: None,
                    on_debug: Some(&on_debug),
                },
            );
            for row in &rows {
                if row.domain == "boom.test" {
                    // Left exactly as it was, though NS had been filled in.
                    assert_eq!(*row, Permutation::new("addition", "boom.test"));
                } else {
                    assert_eq!(
                        row.dns_ns.as_deref(),
                        Some(&["ns.stub.test".to_string()][..])
                    );
                    assert_eq!(row.dns_a.as_deref(), Some(&["192.0.2.1".to_string()][..]));
                }
            }
            streamed.sort();
            assert_eq!(streamed, names, "threads {threads}");
            let messages = messages.into_inner().unwrap();
            assert!(
                messages
                    .iter()
                    .any(|m| m.contains("boom.test") && m.contains("injected panic")),
                "{messages:?}"
            );
        }
    }

    #[test]
    fn invalid_nameserver_is_an_error() {
        let options = ScanOptions {
            nameservers: vec!["192.0.2.53".into(), "not-an-ip".into()],
            ..ScanOptions::default()
        };
        let origin = Url::parse("origin.test").unwrap();
        assert_eq!(
            Scanner::new(options, &origin).err(),
            Some(ScanError::InvalidNameserver("not-an-ip".into()))
        );
    }

    #[test]
    fn empty_rows_scan_nothing() {
        let scanner = stub_scanner(4);
        let report = scanner.scan(&mut [], &CancelToken::new(), ScanCallbacks::default());
        assert_eq!(report, ScanReport::default());
    }
}
