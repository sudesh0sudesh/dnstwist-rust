//! Live scanning, ported from upstream's `Scanner` (L899-1123).
//!
//! - `dns`: the DNS wire layer, transports and the dnspython resolver;
//! - `banner`: HTTP/SMTP banners and mxcheck (deviations 11, 17);
//! - `browser`: headless Chrome over the DevTools pipe, for pHash
//!   (deviation 23);
//! - `geoip`: GeoIP country lookups;
//! - `registration`: RDAP and WHOIS for `-w` (deviations 6, 7);
//! - `health`: DNS health handling (deviation 20);
//! - `http`: the `UrlOpener` port (`fetch_page`: urllib's redirects, gzip,
//!   meta refresh, normalisation);
//! - `lsh`: the ssdeep and TLSH page digests for `--lsh`;
//! - `phash`: the screenshot pHash and its score for `--phash`;
//! - `proxy`: urllib's `getproxies()`/`proxy_bypass()` and the macOS
//!   system proxies;
//! - `net`: the connect and sliced-wait helpers;
//! - `py_word`: generated Python `re` tables for the meta-refresh pattern;
//! - `options`: [`ScanOptions`], [`Tunables`] and the test hooks;
//! - `trust`: the opt-in wildcard probe and resolver check (deviations 29
//!   and 30);
//! - `page`: the per-row pHash and LSH steps, their references and the
//!   scan call's browsers (L1124-1166, L1486-1530; deviation 23);
//! - this module: [`Scanner`], its worker pool and the per-domain pipeline.
//!
//! # Pool and streaming
//!
//! [`Scanner::scan`] runs `threads` workers in a `std::thread::scope`. They
//! take the rows whose fuzzer is not `homoglyph` first, each group in row
//! order, and process a copy of each row. Upstream queues from a set, in
//! hash order (L1461), so its dispatch order is arbitrary; homoglyph rows
//! are most of the candidates and few of them resolve, so taking them last
//! keeps the high-yield rows from forming a tail served by one worker.
//! Results go back to each row's own index, so the output is unchanged;
//! after a cancel or an outage-budget stop, the rows that were scanned are
//! mostly not homoglyph rows. Each final row goes back over a channel to the calling thread,
//! which writes it into the caller's slice and fires `on_row` and
//! `on_progress`; so those callbacks always run on the caller's thread,
//! one at a time. `on_debug` is called from the workers. If no worker
//! thread can be spawned, the calling thread does the work itself and
//! hands each row to the callbacks as soon as it is final.
//!
//! # Per-domain pipeline (L1036-1123)
//!
//! NS first; then, unless NS said NXDOMAIN, A and AAAA, and MX if NS
//! answered, all queried at the same time on the worker's lanes (upstream
//! asks A, AAAA, then MX, one after the other; the answers do not depend
//! on the order, and the fields and debug lines follow upstream's order).
//! `NoNameservers` gives `['!ServFail']`; every other error leaves the
//! field absent and goes to `on_debug`. With `wildcard_check`, a row whose
//! DNS answered gets its parent's wildcard verdict (see `trust`). Then
//! mxcheck, GeoIP and banners,
//! in upstream's order, and then, with [`PageReferences`], pHash and LSH
//! (see `page`).
//!
//! # DNS health (deviation 20)
//!
//! Unless `strict_parity` is set, every resolution goes through the
//! health layer (`health`): resolvers whose probe failed are skipped when
//! a resolution starts, workers pause while all of them are down, rows
//! that failed because of a failed resolver are scanned again once, and
//! each row gets its [`DnsStatus`](crate::DnsStatus). A row is reported
//! only once it is final. A resolution that ends in `LifetimeTimeout` is
//! tried once more (deviation 26, see `DnsLane::resolve`).
//!
//! # Failures and cancellation
//!
//! A panic while processing one domain is caught: that row is left as it
//! was before (no half-filled rows), `on_row` still fires for it, the
//! panic goes to `on_debug` (a panic there is caught too), and the other
//! rows carry on (deviation 1). A panic in `on_row` or `on_progress`
//! stops the scan as a cancel does and then propagates to the caller of
//! `scan`. Once the cancel token fires, workers take no new rows and the
//! resolution in progress returns within about 100 ms; a row interrupted
//! this way is left as it was and gets no `on_row`. A row that had
//! finished but still awaited a DNS health verdict is written back and
//! reported with what it found.

pub(crate) mod banner;
pub(crate) mod browser;
pub(crate) mod dns;
pub(crate) mod geoip;
pub(crate) mod guard_proxy;
pub(crate) mod health;
pub(crate) mod http;
pub(crate) mod lsh;
pub(crate) mod net;
pub(crate) mod options;
pub(crate) mod page;
pub(crate) mod phash;
pub(crate) mod proxy;
pub(crate) mod py_word;
pub(crate) mod refusals;
pub(crate) mod registration;
pub(crate) mod trust;

pub use browser::{BrowserError, BrowserRegistry};
pub use geoip::default_geoip_path;
pub use http::{FetchError, FetchErrorKind, FetchOptions, Page, fetch_page};
pub use lsh::{ssdeep_compare, ssdeep_hash, tlsh_diff, tlsh_hash, tlsh_score};
pub use options::{Resolvers, ScanOptions, Tunables};
pub use page::{
    LshAlgorithm, PageReferences, PhashReference, ReferencePage, lsh_reference, phash_reference,
    phash_reference_checked, phash_reference_debug, probe_browser,
};
pub use phash::{PHash, PhashAlgorithm, PhashError};
pub(crate) use registration::fill_registration_debug;
pub use registration::{MAX_WHOIS_AT_ONCE, Registration, fill_registration};
pub use trust::{ResolverProblem, ResolverWarning};

use crate::fuzzer::{DnsStatus, Permutation};
use crate::tld::SuffixList;
use crate::url::Url;
use banner::NetCx;
use dns::resolver::{Answer, RType, ResolveError, Resolver, answer_to_list, enrich_nameserver};
use dns::transport::NsAddr;
use health::{Health, HealthConfig, RowOutcome, Tag};
use page::{PageRun, WorkerBrowser};
use std::net::Ipv4Addr;
use std::panic::{self, AssertUnwindSafe};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

/// Cooperative cancellation shared between a caller and scanner threads.
///
/// Every blocking network wait is cut into slices of at most 100 ms that
/// check this token, so a cancelled operation returns within about 100 ms.
#[derive(Clone, Debug, Default)]
pub struct CancelToken {
    flag: Arc<AtomicBool>,
    /// The flags of the tokens this one was derived from: cancelling any
    /// of them cancels this one too.
    parents: Vec<Arc<AtomicBool>>,
}

impl CancelToken {
    /// A token that is not cancelled.
    pub fn new() -> CancelToken {
        CancelToken::default()
    }

    /// Cancels every operation holding a clone of this token.
    pub fn cancel(&self) {
        self.flag.store(true, Ordering::SeqCst);
    }

    /// Whether [`cancel`](Self::cancel) was called on any clone, or on a
    /// token this one derives from.
    pub fn is_cancelled(&self) -> bool {
        self.flag.load(Ordering::SeqCst) || self.parents.iter().any(|p| p.load(Ordering::SeqCst))
    }

    /// A token cancelled by this one, or on its own without affecting
    /// this one.
    pub(crate) fn child(&self) -> CancelToken {
        let mut parents = self.parents.clone();
        parents.push(self.flag.clone());
        CancelToken {
            flag: Arc::default(),
            parents,
        }
    }
}

/// Why a scan could not start.
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ScanError {
    /// No nameservers: [`Resolvers::System`] with none (or no readable
    /// configuration) in `/etc/resolv.conf`, or an empty
    /// [`Resolvers::Custom`] list (deviation 18).
    NoResolvers,
    /// A nameserver that is neither an IP address nor an `https` URL.
    InvalidNameserver(String),
    /// The GeoIP database could not be opened.
    GeoipDatabase(String),
}

impl std::fmt::Display for ScanError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ScanError::NoResolvers => f.write_str("no DNS resolvers configured"),
            ScanError::InvalidNameserver(ns) => write!(f, "invalid nameserver: {ns}"),
            ScanError::GeoipDatabase(why) => write!(f, "unable to open the GeoIP database: {why}"),
        }
    }
}

impl std::error::Error for ScanError {}

/// How far a scan has got, as upstream's progress line counts it.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Progress {
    /// Rows to scan.
    pub total: usize,
    /// Rows finished so far.
    pub completed: usize,
    /// Rows that are registered (any scanner field present), finished or
    /// not, like upstream's `sum(is_registered() for x in domains)`.
    pub found: usize,
    /// Every DNS resolver is down and the workers wait for one to come
    /// back (deviation 20). Reported when it starts and when it ends.
    pub paused: bool,
}

/// What a finished [`Scanner::scan`] has to say about the run.
#[non_exhaustive]
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ScanReport {
    /// Rows with at least one DNS field lost to a resolution timeout.
    pub timeouts: usize,
    /// Rows left `NotScanned` by a DNS outage or the outage budget
    /// (deviation 20).
    pub not_scanned: usize,
    /// The DNS outage budget ran out and the scan stopped early.
    pub outage_exceeded: bool,
    /// A resolver failed the recursion check after a run of `!ServFail`
    /// rows, or its recursion check got only refusals, and it had not
    /// recovered at the end.
    ///
    /// With `strict_parity`, only `timeouts` is counted: the other
    /// fields stay 0 and false.
    pub servfail_outage: bool,
    /// What the resolver check found before the scan
    /// ([`ScanOptions::resolver_check`]; deviation 30): empty when it is
    /// off or every resolver passed.
    pub resolver_warnings: Vec<trust::ResolverWarning>,
}

/// Callbacks for [`Scanner::scan`] and [`run`](crate::run). `on_row` and
/// `on_progress` run on the thread that called `scan`, so they need not
/// be `Send`; `on_debug` runs on the worker threads.
///
/// Start from [`new`](Self::new) (or `default()`), which sets none, and
/// add callbacks with the methods of the same names:
///
/// ```
/// # use dnstwist::{Permutation, Progress, ScanCallbacks};
/// let mut found = Vec::new();
/// let mut on_row = |row: &Permutation| found.push(row.domain.clone());
/// let mut on_progress = |p: Progress| eprintln!("{}/{}", p.completed, p.total);
/// let on_debug = |msg: &str| eprintln!("debug: {msg}");
/// let callbacks = ScanCallbacks::new()
///     .on_row(&mut on_row)
///     .on_progress(&mut on_progress)
///     .on_debug(&on_debug);
/// # drop(callbacks);
/// ```
///
/// A panic in `on_row` or `on_progress` stops the scan (workers take no
/// new rows) and then propagates to the caller of `scan`. A panic in
/// `on_debug` is caught and treated as a failure of the row being
/// processed (deviation 1).
#[non_exhaustive]
#[derive(Default)]
pub struct ScanCallbacks<'a> {
    /// Called with each row once it is final, in the order rows finish:
    /// mostly the rows whose fuzzer is not `homoglyph` first, as they are
    /// scanned first (also with `strict_parity`).
    pub on_row: Option<&'a mut dyn FnMut(&Permutation)>,
    /// Called after each final row, and when a DNS pause starts or ends.
    pub on_progress: Option<&'a mut dyn FnMut(Progress)>,
    /// Called with the text of each error upstream passes to `_debug`.
    pub on_debug: Option<&'a (dyn Fn(&str) + Sync)>,
}

impl<'a> ScanCallbacks<'a> {
    /// No callbacks.
    pub fn new() -> ScanCallbacks<'a> {
        ScanCallbacks::default()
    }

    /// Sets `on_row`: called with each row once it is final.
    pub fn on_row(mut self, f: &'a mut dyn FnMut(&Permutation)) -> ScanCallbacks<'a> {
        self.on_row = Some(f);
        self
    }

    /// Sets `on_progress`: called after each final row, and when a DNS
    /// pause starts or ends.
    pub fn on_progress(mut self, f: &'a mut dyn FnMut(Progress)) -> ScanCallbacks<'a> {
        self.on_progress = Some(f);
        self
    }

    /// Sets `on_debug`: called, from the worker threads, with the text of
    /// each error upstream passes to `_debug`.
    pub fn on_debug(mut self, f: &'a (dyn Fn(&str) + Sync)) -> ScanCallbacks<'a> {
        self.on_debug = Some(f);
        self
    }
}

type Debug<'a> = Option<&'a (dyn Fn(&str) + Sync)>;

/// The text of a caught panic (empty when it is neither `&str` nor
/// `String`).
pub(crate) fn panic_message(payload: &(dyn std::any::Any + Send)) -> String {
    payload
        .downcast_ref::<&str>()
        .map(|s| (*s).to_string())
        .or_else(|| payload.downcast_ref::<String>().cloned())
        .unwrap_or_default()
}

fn debug(on_debug: Debug<'_>, msg: impl FnOnce() -> String) {
    if let Some(f) = on_debug {
        f(&msg());
    }
}

/// A GeoIP country lookup: `Ok(Some(name))`, `Ok(None)` when the record
/// has no name (skipped silently, as upstream's falsy country), or
/// `Err(message)` where upstream's lookup raises (passed to `_debug`).
pub(crate) type GeoLookup = dyn Fn(Ipv4Addr) -> Result<Option<String>, String> + Send + Sync;

/// Where the workers get their resolvers: clones of one
/// upstream-configured resolver, each tied to the scan's health layer.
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
    fn lane(&self, health: Option<Arc<Health>>) -> DnsLane {
        DnsLane {
            resolver: self.template.clone(),
            health,
        }
    }
}

/// One worker's way to resolve (see [`ResolverPool`]).
pub(crate) struct DnsLane {
    resolver: Resolver,
    /// `None` with `strict_parity`.
    health: Option<Arc<Health>>,
}

impl DnsLane {
    /// One upstream `resolve(domain, rdtype)`, and the tags that tie a
    /// failure (`LifetimeTimeout`, `NoNameservers`) to resolver verdicts.
    ///
    /// With the health layer, the resolvers are chosen here, once, as the
    /// resolution starts: Down ones are left out (all of them, in order,
    /// when none is Down), and while all are Down this waits.
    ///
    /// Also with the health layer only (deviation 26), a resolution that
    /// ends in `LifetimeTimeout` is followed by one more, chosen the same
    /// way: a resolver still recursing for a lame delegation has usually
    /// cached the answer by then. When the retry gets any other result,
    /// that result stands without tags; when it fails too, the tags of
    /// both resolutions are kept.
    fn resolve(
        &self,
        qname: &str,
        rdtype: RType,
        cancel: &CancelToken,
    ) -> (Result<Answer, ResolveError>, Vec<Tag>) {
        self.resolve_as(qname, rdtype, cancel, true)
    }

    /// [`resolve`](Self::resolve) for a question that says nothing about
    /// the resolvers, such as a wildcard probe (deviation 29): the
    /// resolvers are chosen the same way, but the outcomes of its attempts
    /// do not reach the health layer, so neither its timeouts nor its
    /// answers change a resolver's state.
    fn resolve_unobserved(
        &self,
        qname: &str,
        rdtype: RType,
        cancel: &CancelToken,
    ) -> Result<Answer, ResolveError> {
        self.resolve_as(qname, rdtype, cancel, false).0
    }

    fn resolve_as(
        &self,
        qname: &str,
        rdtype: RType,
        cancel: &CancelToken,
        observe: bool,
    ) -> (Result<Answer, ResolveError>, Vec<Tag>) {
        let Some(health) = &self.health else {
            return (self.resolver.resolve(qname, rdtype, cancel), Vec::new());
        };
        let (result, mut tags) = self.resolve_once(health, qname, rdtype, cancel, observe);
        if !matches!(result, Err(ResolveError::LifetimeTimeout)) || cancel.is_cancelled() {
            return (result, tags);
        }
        let (retry, more) = self.resolve_once(health, qname, rdtype, cancel, observe);
        // `more` is empty unless the retry failed so too.
        tags.extend(more);
        if !matches!(
            retry,
            Err(ResolveError::LifetimeTimeout | ResolveError::NoNameservers)
        ) {
            tags.clear();
        }
        (retry, tags)
    }

    /// One resolution through the health layer (see [`DnsLane::resolve`]).
    /// Its attempts are reported to that layer, and tagged, only when
    /// `observe` is set.
    fn resolve_once(
        &self,
        health: &Arc<Health>,
        qname: &str,
        rdtype: RType,
        cancel: &CancelToken,
        observe: bool,
    ) -> (Result<Answer, ResolveError>, Vec<Tag>) {
        let Ok(allowed) = health.wait_allowed(cancel) else {
            return (Err(ResolveError::Cancelled), Vec::new());
        };
        let mut tags = Vec::new();
        let result =
            self.resolver
                .resolve_with(qname, rdtype, cancel, allowed, &mut |index, outcome| {
                    if observe {
                        tags.extend(health.observe(index, outcome));
                    }
                });
        if !matches!(
            result,
            Err(ResolveError::LifetimeTimeout | ResolveError::NoNameservers)
        ) {
            tags.clear();
        }
        (result, tags)
    }
}

/// A worker's lanes: the step after NS runs A, AAAA and MX on three at
/// once.
struct Lanes {
    main: DnsLane,
    aaaa: DnsLane,
    mx: DnsLane,
}

/// The scan was cancelled mid-row.
pub(crate) struct Cancelled;

/// What the pipeline needs for the page steps of one row.
struct PageStep<'a> {
    run: Option<&'a PageRun>,
    index: usize,
    browser: &'a mut WorkerBrowser,
}

/// How one `resolve` call ended, as the pipeline's `except` clauses sort it.
enum Lookup {
    Answer(Vec<String>),
    NxDomain,
    /// `NoNameservers`.
    ServFail,
    /// Any other `DNSException`.
    Failed(ResolveError),
}

/// One lookup, with what it means for the row's status and verdicts.
struct Looked {
    lookup: Lookup,
    status: DnsStatus,
    tags: Vec<Tag>,
}

/// One lookup's result: cut short by a cancel, or [`Looked`].
type Looking = Result<Looked, Cancelled>;

fn lookup(lane: &DnsLane, domain: &str, rdtype: RType, cancel: &CancelToken) -> Looking {
    let (result, tags) = lane.resolve(domain, rdtype, cancel);
    let (lookup, status) = match result {
        Ok(answer) => (Lookup::Answer(answer_to_list(&answer)), DnsStatus::Resolved),
        Err(ResolveError::Cancelled) => return Err(Cancelled),
        Err(ResolveError::NxDomain) => (Lookup::NxDomain, DnsStatus::NxDomain),
        Err(ResolveError::NoNameservers) => (Lookup::ServFail, DnsStatus::ServFail),
        Err(e @ ResolveError::LifetimeTimeout) => (Lookup::Failed(e), DnsStatus::Timeout),
        // NoAnswer, YXDOMAIN, and BadName (unreachable for scanner rows).
        Err(e) => (Lookup::Failed(e), DnsStatus::NoData),
    };
    Ok(Looked {
        lookup,
        status,
        tags,
    })
}

/// A final row, sent to the calling thread.
pub(crate) struct Done {
    pub(crate) index: usize,
    /// `None`: processing panicked and the row stays as it was.
    pub(crate) row: Option<Permutation>,
    /// A field was lost to `LifetimeTimeout`.
    pub(crate) timeout: bool,
    /// The row is `NotScanned`.
    pub(crate) not_scanned: bool,
}

/// What the workers and probes tell the calling thread.
pub(crate) enum Msg {
    Done(Box<Done>),
    /// Every resolver went down (`true`), or one came back (`false`).
    Paused(bool),
    /// The last worker has exited.
    Shutdown,
}

/// The row indices in dispatch order: the rows whose fuzzer is not
/// `homoglyph` (`*original` among them, so it stays first), then the
/// homoglyph rows, each group in row order (fix-plan Task 5).
fn dispatch_order(rows: &[Permutation]) -> Arc<[usize]> {
    let homoglyph = |i: &usize| rows[*i].fuzzer == "homoglyph";
    let (mut order, last): (Vec<usize>, Vec<usize>) = (0..rows.len()).partition(|i| !homoglyph(i));
    order.extend(last);
    order.into()
}

/// One scan call's state shared by its workers.
struct Ctx<'s> {
    snapshot: &'s [Permutation],
    /// Cancelled by the caller's token, by the outage budget, or by the
    /// last worker to exit.
    stop: CancelToken,
    tx: mpsc::Sender<Msg>,
    /// The next position in `order` to start (`strict_parity`; the
    /// health layer keeps its own queue).
    next: AtomicUsize,
    /// Row indices in dispatch order ([`dispatch_order`]).
    order: Arc<[usize]>,
    /// Workers not yet exited.
    alive: AtomicUsize,
    health: Option<Arc<Health>>,
    on_debug: Debug<'s>,
    /// The pHash and LSH steps, if any.
    page: Option<&'s PageRun>,
    /// The wildcard verdicts per parent (`wildcard_check`).
    wildcards: Option<trust::WildcardCache>,
}

impl Ctx<'_> {
    fn next_job(&self, pump: &mut dyn FnMut()) -> Option<(usize, u8)> {
        match &self.health {
            Some(h) => h.next_job(pump),
            None if self.stop.is_cancelled() => None,
            None => {
                let n = self.next.fetch_add(1, Ordering::SeqCst);
                self.order.get(n).map(|&index| (index, 0))
            }
        }
    }

    fn finish(&self, index: usize, attempt: u8, mut row: Permutation, outcome: RowOutcome) {
        match &self.health {
            Some(h) => {
                row.dns_status = outcome.status;
                h.finish(index, attempt, row, outcome);
            }
            None => self.send(Done {
                index,
                row: Some(row),
                timeout: outcome.timeout,
                not_scanned: false,
            }),
        }
    }

    fn finish_panicked(&self, index: usize) {
        match &self.health {
            Some(h) => h.finish_panicked(index),
            None => self.send(Done {
                index,
                row: None,
                timeout: false,
                not_scanned: false,
            }),
        }
    }

    fn abandon(&self) {
        if let Some(h) = &self.health {
            h.abandon();
        }
    }

    fn send(&self, done: Done) {
        let _ = self.tx.send(Msg::Done(Box::new(done)));
    }

    /// `n` workers are gone. After the last one, the scan stops and the
    /// calling thread hears `Shutdown`.
    fn release(&self, n: usize) {
        if n == 0 || self.alive.fetch_sub(n, Ordering::SeqCst) != n {
            return;
        }
        self.stop.cancel();
        if let Some(h) = &self.health {
            h.notify();
        }
        let _ = self.tx.send(Msg::Shutdown);
    }
}

/// Releases its worker however the worker ends, panics included.
struct ExitGuard<'c, 's>(&'c Ctx<'s>);

impl Drop for ExitGuard<'_, '_> {
    fn drop(&mut self) {
        self.0.release(1);
    }
}

/// Stops the scan when the calling thread unwinds (a panicking `on_row`
/// or `on_progress`), so the workers take no new rows while the scope
/// waits for them before the panic propagates.
struct StopOnUnwind<'c, 's>(&'c Ctx<'s>);

impl Drop for StopOnUnwind<'_, '_> {
    fn drop(&mut self) {
        if thread::panicking() {
            self.0.stop.cancel();
            if let Some(h) = &self.0.health {
                h.notify();
            }
        }
    }
}

/// The calling thread's side: writes final rows back and fires the
/// callbacks.
struct Sink<'r, 'c, 'p> {
    rows: &'r mut [Permutation],
    on_row: Option<&'c mut dyn FnMut(&Permutation)>,
    on_progress: Option<&'c mut dyn FnMut(Progress)>,
    finals: Vec<bool>,
    completed: usize,
    found: usize,
    paused: bool,
    report: ScanReport,
    page: Option<&'p PageRun>,
}

impl Sink<'_, '_, '_> {
    fn progress(&mut self) {
        if let Some(f) = self.on_progress.as_mut() {
            f(Progress {
                total: self.rows.len(),
                completed: self.completed,
                found: self.found,
                paused: self.paused,
            });
        }
    }

    /// Handles one message; false for `Shutdown`.
    fn handle(&mut self, msg: Msg) -> bool {
        match msg {
            Msg::Done(done) => self.done(*done),
            Msg::Paused(paused) => {
                self.paused = paused;
                self.progress();
            }
            Msg::Shutdown => return false,
        }
        true
    }

    fn done(&mut self, done: Done) {
        if self.finals[done.index] {
            return;
        }
        self.finals[done.index] = true;
        let row = &mut self.rows[done.index];
        if let Some(new) = done.row {
            self.found =
                self.found + usize::from(new.is_registered()) - usize::from(row.is_registered());
            *row = new;
            self.report.timeouts += usize::from(done.timeout);
            self.report.not_scanned += usize::from(done.not_scanned);
            if done.not_scanned
                && let Some(page) = self.page
            {
                page.discard_screenshot(done.index);
            }
        }
        self.completed += 1;
        if let Some(f) = self.on_row.as_mut() {
            f(&self.rows[done.index]);
        }
        self.progress();
    }

    /// Handles whatever is waiting in the channel.
    fn drain(&mut self, rx: &mpsc::Receiver<Msg>) {
        while let Ok(msg) = rx.try_recv() {
            self.handle(msg);
        }
    }
}

/// Upstream's `Scanner` threads, as a reusable scanner.
pub struct Scanner {
    options: ScanOptions,
    /// `self.url`, for the page steps' `full_uri(domain)`.
    origin: Url,
    /// `self.url.domain`, for mxcheck.
    origin_domain: String,
    /// The origin's public suffix, for the DNS health recursion check.
    origin_tld: String,
    pool: ResolverPool,
    /// The GeoIP step's lookup (`options.geoip`), behind a closure so
    /// unit tests can stand in for the database.
    geoip: Option<Box<GeoLookup>>,
    /// The pHash and LSH references (none by default).
    page_refs: PageReferences,
    /// Where the scan's browsers are registered; `None`: a fresh registry
    /// per scan call.
    registry: Option<browser::BrowserRegistry>,
    /// The run's proxy settings, read once; `None`: read per scan call.
    proxies: Option<Arc<proxy::Proxies>>,
    /// Panics while processing this domain (the panic-isolation test).
    #[cfg(test)]
    panic_on: Option<String>,
    /// Spawns no worker thread, as when none can be had.
    #[cfg(test)]
    force_inline: bool,
    /// Spawns no DNS helper thread, as when none can be had.
    #[cfg(test)]
    no_dns_helpers: bool,
}

/// The resolver upstream's workers build (L1001-1012), with upstream's
/// timeouts and rotate:
///
/// - non-empty test-hook `dns_servers`: exactly those (Do53);
/// - else [`Resolvers::Public`]: Cloudflare and Google, with their IPv6
///   addresses when the host has a usable IPv6 route (deviation 25);
/// - [`Resolvers::System`]: the nameservers in `/etc/resolv.conf`, else
///   `NoResolvers` (deviation 18);
/// - [`Resolvers::Custom`]: those, each an IP address or an `https` URL,
///   else `InvalidNameserver`; an empty list is `NoResolvers`.
#[doc(hidden)]
pub fn scan_resolver(options: &ScanOptions) -> Result<Resolver, ScanError> {
    let hooks = &options.test_hooks;
    let mut resolver = if !hooks.dns_servers.is_empty() {
        Resolver::with_nameservers(hooks.dns_servers.iter().map(|a| NsAddr::Udp(*a)).collect())
    } else {
        match &options.resolvers {
            Resolvers::Public => {
                let ipv6 = hooks
                    .public_ipv6
                    .unwrap_or_else(dns::public::host_has_ipv6_route);
                Resolver::with_nameservers(dns::public::public_nameservers(ipv6))
            }
            Resolvers::System => match &hooks.resolv_conf {
                Some(path) => Resolver::from_resolv_conf(path)?,
                None => Resolver::from_system()?,
            },
            Resolvers::Custom(list) if list.is_empty() => return Err(ScanError::NoResolvers),
            Resolvers::Custom(list) => {
                let nameservers = list
                    .iter()
                    .map(|ns| {
                        enrich_nameserver(ns)
                            .ok_or_else(|| ScanError::InvalidNameserver(ns.clone()))
                    })
                    .collect::<Result<Vec<_>, _>>()?;
                Resolver::with_nameservers(nameservers)
            }
        }
    };
    resolver.set_upstream_timeouts(options.tunables.dns_timeout(), options.tunables.dns_retries);
    resolver.shuffle_seed = hooks.shuffle_seed;
    Ok(resolver)
}

impl Scanner {
    /// Opens the `options.geoip` database, if set (`GeoipDatabase` when it
    /// cannot be opened; first, as upstream checks it while parsing its
    /// arguments), then builds the resolver upstream's workers build
    /// (L1001-1012) for `options.resolvers` (see [`scan_resolver`]).
    ///
    /// The DNS health recursion check asks under the origin's public
    /// suffix in the embedded list; [`with_suffix_list`](Self::with_suffix_list)
    /// takes another list (`psl_file`'s). After validation,
    /// [`Validated::scanner`](crate::Validated::scanner) does that and
    /// reuses the GeoIP database validation opened.
    pub fn new(options: ScanOptions, origin: &Url) -> Result<Scanner, ScanError> {
        Scanner::with_suffix_list(options, origin, SuffixList::embedded())
    }

    /// [`new`](Self::new) with the run's suffix list (such as
    /// [`Options::psl_file`](crate::Options::psl_file)'s), from which the
    /// DNS health recursion check takes the origin's public suffix.
    pub fn with_suffix_list(
        options: ScanOptions,
        origin: &Url,
        suffixes: &SuffixList,
    ) -> Result<Scanner, ScanError> {
        let db = options
            .geoip
            .as_deref()
            .map(geoip::GeoIp::open)
            .transpose()?
            .map(Arc::new);
        Scanner::with_geoip(options, origin, db, suffixes)
    }

    /// [`with_suffix_list`](Self::with_suffix_list) with the GeoIP
    /// database already open (validation opens it); `options.geoip` is not
    /// read again.
    pub(crate) fn with_geoip(
        options: ScanOptions,
        origin: &Url,
        db: Option<Arc<geoip::GeoIp>>,
        suffixes: &SuffixList,
    ) -> Result<Scanner, ScanError> {
        let geoip: Option<Box<GeoLookup>> = match db {
            Some(db) => Some(Box::new(move |ip| db.lookup(ip))),
            None => None,
        };
        let resolver = scan_resolver(&options)?;
        Ok(Scanner {
            origin: origin.clone(),
            origin_domain: origin.domain.clone(),
            origin_tld: crate::tld::domain_tld_with(suffixes, &origin.domain).tld,
            options,
            pool: ResolverPool::new(resolver),
            geoip,
            page_refs: PageReferences::default(),
            registry: None,
            proxies: None,
            #[cfg(test)]
            panic_on: None,
            #[cfg(test)]
            force_inline: false,
            #[cfg(test)]
            no_dns_helpers: false,
        })
    }

    /// Adds the pHash and LSH steps (see [`PageReferences`]): each scan
    /// call then compares every row whose A or AAAA lookup answered
    /// against `refs`. The references come from [`lsh_reference`] and
    /// [`phash_reference`], so the scanner can be built (and its options
    /// checked) before they are fetched.
    pub fn with_page_references(mut self, refs: PageReferences) -> Scanner {
        self.page_refs = refs;
        self
    }

    /// Registers the scan calls' browsers in `registry`, so that the CLI's
    /// signal handler can kill them (`BrowserRegistry::kill_all`).
    #[doc(hidden)]
    pub fn with_browser_registry(mut self, registry: BrowserRegistry) -> Scanner {
        self.registry = Some(registry);
        self
    }

    /// Uses the run's proxy settings, read once, instead of reading them
    /// per scan call.
    pub(crate) fn with_proxies(mut self, proxies: Arc<proxy::Proxies>) -> Scanner {
        self.proxies = Some(proxies);
        self
    }

    /// The filtered-resolver check (deviation 30): asks each configured
    /// resolver, on its own, for `<16 random hex>.<origin suffix> A`,
    /// which must be NXDOMAIN, and for the NS records of the suffix's last
    /// label (the TLD apex: `com` for `github.com`, `uk` for
    /// `example.co.uk`), which must answer. Each question has upstream's
    /// timeout and lifetime (5 s by default), and up to 16 run at once, so
    /// this takes at most one lifetime per eight resolvers. Returns a warning per failed
    /// question, in nameserver order; a resolver that rewrites NXDOMAIN
    /// (as filtering resolvers do) answers the random name with its block
    /// page. A cancel ends it early.
    ///
    /// Warnings only: nothing else changes. `--nameservers` (or
    /// [`ScanOptions::resolvers`]) with an unfiltered resolver is the fix.
    pub fn check_resolvers(&self, cancel: &CancelToken) -> Vec<ResolverWarning> {
        trust::check_resolvers(&self.pool.template, &self.origin_tld, cancel)
    }

    /// The health layer of one scan call (none with `strict_parity`).
    fn health(
        &self,
        snapshot: &Arc<[Permutation]>,
        order: &Arc<[usize]>,
        stop: &CancelToken,
        tx: &mpsc::Sender<Msg>,
    ) -> Option<Health> {
        if self.options.strict_parity {
            return None;
        }
        let hooks = &self.options.test_hooks;
        let cfg = HealthConfig {
            resolver: self.pool.template.clone(),
            tld: self.origin_tld.clone(),
            unit: hooks.health_backoff_unit.unwrap_or(Duration::from_secs(1)),
            budget: self.options.dns_outage_budget,
            log: hooks.health_log.clone(),
        };
        Some(Health::new(
            cfg,
            snapshot.clone(),
            order.clone(),
            stop.clone(),
            tx.clone(),
        ))
    }

    /// Scans `rows` in place, filling their scanner fields, and returns
    /// once every row is final, the outage budget ran out, or `cancel`
    /// fired (see the module docs).
    pub fn scan(
        &self,
        rows: &mut [Permutation],
        cancel: &CancelToken,
        callbacks: ScanCallbacks<'_>,
    ) -> ScanReport {
        let ScanCallbacks {
            on_row,
            on_progress,
            on_debug,
        } = callbacks;
        let resolver_warnings = if self.options.resolver_check {
            self.check_resolvers(cancel)
        } else {
            Vec::new()
        };
        let total = rows.len();
        if total == 0 {
            return ScanReport {
                resolver_warnings,
                ..ScanReport::default()
            };
        }
        let snapshot: Arc<[Permutation]> = rows.to_vec().into();
        let stop = cancel.child();
        let (tx, rx) = mpsc::channel::<Msg>();
        let order = dispatch_order(&snapshot);
        let health = self.health(&snapshot, &order, &stop, &tx).map(Arc::new);
        let threads = self.options.threads.clamp(1, total);
        // Dropped after the workers: its guard proxy outlives every browser.
        let page = PageRun::new(
            &self.options,
            &self.origin,
            &self.page_refs,
            self.registry.as_ref(),
            self.proxies.as_ref(),
        );
        let ctx = Ctx {
            snapshot: &snapshot,
            stop,
            tx,
            next: AtomicUsize::new(0),
            order,
            alive: AtomicUsize::new(threads),
            health,
            on_debug,
            page: page.as_ref(),
            wildcards: self
                .options
                .wildcard_check
                .then(trust::WildcardCache::default),
        };
        let mut sink = Sink {
            found: rows.iter().filter(|r| r.is_registered()).count(),
            rows,
            on_row,
            on_progress,
            finals: vec![false; total],
            completed: 0,
            paused: false,
            report: ScanReport::default(),
            page: page.as_ref(),
        };
        #[cfg(test)]
        let inline = self.force_inline;
        #[cfg(not(test))]
        let inline = false;

        thread::scope(|s| {
            let _stop_on_unwind = StopOnUnwind(&ctx);
            let mut spawned = 0;
            for n in 0..threads {
                if inline {
                    break;
                }
                let ctx = &ctx;
                let worker = thread::Builder::new()
                    .name(format!("dnstwist-scan-{n}"))
                    .spawn_scoped(s, move || self.worker(ctx, &mut || {}));
                if worker.is_ok() {
                    spawned += 1;
                }
            }
            if spawned == 0 {
                // No thread to be had: work on this one, handing each row
                // to the callbacks as soon as it is final.
                ctx.release(threads - 1);
                self.worker(&ctx, &mut || sink.drain(&rx));
            } else {
                ctx.release(threads - spawned);
                for msg in rx.iter() {
                    if !sink.handle(msg) {
                        break;
                    }
                }
            }
        });
        // With `strict_parity` only `timeouts` is counted.
        let (outage_exceeded, servfail_outage) = match &ctx.health {
            Some(h) => {
                h.join();
                h.outcome()
            }
            None => (false, false),
        };
        sink.drain(&rx);
        if !outage_exceeded && let Some(h) = &ctx.health {
            // Cancelled: rows that finished but still awaited a verdict
            // keep what they found (the verdict is abandoned).
            for done in h.take_pending() {
                sink.done(done);
            }
        }
        if outage_exceeded {
            for (index, original) in snapshot.iter().enumerate() {
                if !sink.finals[index] {
                    sink.done(Done {
                        index,
                        row: Some(health::not_scanned(original)),
                        timeout: false,
                        not_scanned: true,
                    });
                }
            }
        }
        sink.report.outage_exceeded = outage_exceeded;
        sink.report.servfail_outage = servfail_outage;
        sink.report.resolver_warnings = resolver_warnings;
        sink.report
    }

    /// One worker: takes rows until there are none left or the scan
    /// stopped. Each row is processed on a copy; a panic is caught and
    /// reported as a row left as it was. `pump` runs between rows.
    fn worker(&self, ctx: &Ctx<'_>, pump: &mut dyn FnMut()) {
        let _exit = ExitGuard(ctx);
        let lanes = Lanes {
            main: self.pool.lane(ctx.health.clone()),
            aaaa: self.pool.lane(ctx.health.clone()),
            mx: self.pool.lane(ctx.health.clone()),
        };
        // Dropped (its Chrome killed) however the worker ends.
        let mut browser = WorkerBrowser::default();
        loop {
            pump();
            let Some((index, attempt)) = ctx.next_job(pump) else {
                break;
            };
            let original = &ctx.snapshot[index];
            let mut row = original.clone();
            let page = PageStep {
                run: ctx.page,
                index,
                browser: &mut browser,
            };
            let result = panic::catch_unwind(AssertUnwindSafe(|| {
                self.process(
                    &mut row,
                    &lanes,
                    &ctx.stop,
                    ctx.on_debug,
                    ctx.wildcards.as_ref(),
                    page,
                )
            }));
            match result {
                Ok(Ok(outcome)) => ctx.finish(index, attempt, row, outcome),
                Ok(Err(Cancelled)) => {
                    // The row stays as it was: no screenshot either.
                    if let Some(page) = ctx.page {
                        page.discard_screenshot(index);
                    }
                    ctx.abandon();
                    break;
                }
                Err(payload) => {
                    // The browser may be mid-command: throw it away. The
                    // row stays as it was: no screenshot either.
                    browser.discard();
                    if let Some(page) = ctx.page {
                        page.discard_screenshot(index);
                    }
                    let msg = panic_message(payload.as_ref());
                    // The user's callback may panic too: that must not
                    // take the worker down with the row (deviation 1).
                    let _ = panic::catch_unwind(AssertUnwindSafe(|| {
                        debug(ctx.on_debug, || {
                            format!("{}: scanning panicked: {msg}", original.domain)
                        });
                    }));
                    ctx.finish_panicked(index);
                }
            }
        }
        browser.finish();
        pump();
    }

    /// The per-domain pipeline (L1036-1166) on `row`.
    fn process(
        &self,
        row: &mut Permutation,
        lanes: &Lanes,
        cancel: &CancelToken,
        on_debug: Debug<'_>,
        wildcards: Option<&trust::WildcardCache>,
        page: PageStep<'_>,
    ) -> Result<RowOutcome, Cancelled> {
        let domain = row.domain.clone();
        let mut outcome = RowOutcome::default();
        // `task[field] = ...` for one answer; true when it answered.
        let fill = |outcome: &mut RowOutcome,
                    field: &mut Option<Vec<String>>,
                    rdtype: RType,
                    looked: Looked| {
            outcome.note(looked.status, looked.tags);
            match looked.lookup {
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
                    outcome.timeout |= e == ResolveError::LifetimeTimeout;
                    debug(on_debug, || format!("{domain} {rdtype}: {e}"));
                    false
                }
            }
        };

        let mut nxdomain = false;
        let mut dns_ns = false;
        let mut dns_a = false;
        let mut dns_aaaa = false;
        let mut dns_mx = false;

        let ns = lookup(&lanes.main, &domain, RType::NS, cancel)?;
        if matches!(ns.lookup, Lookup::NxDomain) {
            // Not an error upstream reports: no debug message.
            nxdomain = true;
            outcome.note(ns.status, ns.tags);
        } else {
            dns_ns = fill(&mut outcome, &mut row.dns_ns, RType::NS, ns);
        }

        #[cfg(test)]
        if self.panic_on.as_deref() == Some(domain.as_str()) {
            panic!("injected panic for {domain}");
        }

        if !nxdomain {
            // Upstream asks for MX only when NS answered, after A and
            // AAAA; both conditions are known here, so it runs with them.
            // The fields (and debug lines) are filled in upstream's order.
            let (a, aaaa, mx) = self.lookup_after_ns(lanes, &domain, dns_ns, cancel);
            let (a, aaaa, mx) = (a?, aaaa?, mx.transpose()?);
            dns_a = fill(&mut outcome, &mut row.dns_a, RType::A, a);
            dns_aaaa = fill(&mut outcome, &mut row.dns_aaaa, RType::AAAA, aaaa);
            if let Some(mx) = mx {
                dns_mx = fill(&mut outcome, &mut row.dns_mx, RType::MX, mx);
            }
        }

        // Deviation 29: rows whose DNS answered (not `!ServFail`) get their
        // parent's wildcard verdict.
        if let Some(cache) = wildcards
            && (dns_ns || dns_a || dns_aaaa || dns_mx)
        {
            row.wildcard = cache.check(&lanes.main, &domain, cancel, on_debug)?;
        }

        if self.options.mxcheck
            && dns_mx
            && domain != self.origin_domain
            && let Some(mx) = row.dns_mx.as_ref().and_then(|v| v.first())
        {
            if self.mxcheck(mx, &self.origin_domain, &domain, cancel) {
                row.mx_spy = Some(true);
            } else if cancel.is_cancelled() {
                return Err(Cancelled); // cut short by the cancel
            }
        }

        if let Some(geo) = &self.geoip
            && dns_a
            && let Some(ip) = row.dns_a.as_ref().and_then(|v| v.first())
        {
            // Upstream passes a raised lookup error to _debug and skips a
            // falsy country silently.
            let found = match ip.parse::<Ipv4Addr>() {
                Ok(addr) => geo(addr),
                Err(_) => Err(format!(
                    "'{ip}' does not appear to be an IPv4 or IPv6 address"
                )),
            };
            match found {
                Ok(Some(country)) if !country.is_empty() => {
                    row.geoip = country.split(',').next().map(str::to_string);
                }
                Ok(_) => {}
                Err(e) => debug(on_debug, || format!("{domain} GeoIP: {e}")),
            }
        }

        if self.options.banners {
            if dns_a && let Some(ip) = row.dns_a.as_ref().and_then(|v| v.first()) {
                match self.banner_http(ip, &domain, cancel) {
                    Some(banner) => row.banner_http = Some(banner),
                    None if cancel.is_cancelled() => return Err(Cancelled),
                    None => {}
                }
            }
            if dns_mx && let Some(mx) = row.dns_mx.as_ref().and_then(|v| v.first()) {
                match self.banner_smtp(mx, cancel) {
                    Some(banner) => row.banner_smtp = Some(banner),
                    None if cancel.is_cancelled() => return Err(Cancelled),
                    None => {}
                }
            }
        }

        if let Some(run) = page.run {
            run.process(
                page.index,
                row,
                dns_a || dns_aaaa,
                page.browser,
                cancel,
                on_debug,
            )?;
        }

        Ok(outcome)
    }

    /// The lookups after NS: A and AAAA, and MX when `mx` (NS answered),
    /// run at the same time on the worker's lanes. A lookup without a
    /// spare thread runs on this one, after A, in upstream's order.
    fn lookup_after_ns(
        &self,
        lanes: &Lanes,
        domain: &str,
        mx: bool,
        cancel: &CancelToken,
    ) -> (Looking, Looking, Option<Looking>) {
        #[cfg(test)]
        let no_helpers = self.no_dns_helpers;
        #[cfg(not(test))]
        let no_helpers = false;
        let builder = |name: &str| {
            if no_helpers {
                return Err(std::io::Error::other("no helper thread"));
            }
            Ok(thread::Builder::new().name(name.into()))
        };
        thread::scope(|s| {
            let aaaa = builder("dnstwist-aaaa").and_then(|b| {
                b.spawn_scoped(s, || lookup(&lanes.aaaa, domain, RType::AAAA, cancel))
            });
            let mx = mx.then(|| {
                builder("dnstwist-mx").and_then(|b| {
                    b.spawn_scoped(s, || lookup(&lanes.mx, domain, RType::MX, cancel))
                })
            });
            let a = lookup(&lanes.main, domain, RType::A, cancel);
            let join = |helper: std::io::Result<thread::ScopedJoinHandle<'_, _>>,
                        lane: &DnsLane,
                        rdtype: RType| match helper {
                Ok(handle) => handle
                    .join()
                    .unwrap_or_else(|payload| panic::resume_unwind(payload)),
                Err(_) => lookup(lane, domain, rdtype, cancel),
            };
            let aaaa = join(aaaa, &lanes.aaaa, RType::AAAA);
            let mx = mx.map(|helper| join(helper, &lanes.mx, RType::MX));
            (a, aaaa, mx)
        })
    }

    fn net_cx<'a>(&'a self, cancel: &'a CancelToken) -> NetCx<'a> {
        NetCx {
            tunables: &self.options.tunables,
            hooks: &self.options.test_hooks,
            cancel,
            allow_private: self.options.allow_private_targets,
        }
    }

    /// Upstream `_mxcheck(mxhost, domain_from, domain_rcpt)`.
    fn mxcheck(&self, mx: &str, from: &str, rcpt: &str, cancel: &CancelToken) -> bool {
        banner::mxcheck(mx, from, rcpt, &self.net_cx(cancel))
    }

    /// Upstream `_banner_http(ip, vhost)`; `None` for no banner. An
    /// address that does not parse (upstream would fail to connect) gives
    /// none.
    fn banner_http(&self, ip: &str, vhost: &str, cancel: &CancelToken) -> Option<String> {
        let ip = ip.parse().ok()?;
        banner::banner_http(ip, vhost, &self.options.useragent, &self.net_cx(cancel))
    }

    /// Upstream `_banner_smtp(mx)`; `None` for no banner.
    fn banner_smtp(&self, mx: &str, cancel: &CancelToken) -> Option<String> {
        banner::banner_smtp(mx, &self.net_cx(cancel))
    }
}

#[cfg(test)]
mod tests;
