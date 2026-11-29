//! A branch-for-branch port of dnspython 2.9.2's stub resolver, as
//! upstream dnstwist configures it (L996-1012).
//!
//! Line references are to the pinned venv's `dns/resolver.py` and
//! `dns/message.py`:
//!
//! - `Resolver.resolve` (resolver.py L1248-1336) is [`Resolver::resolve`];
//!   `BaseResolver._compute_timeout` (L1065-1087) is
//!   [`Resolver::compute_timeout`].
//! - `_Resolution` (L637-904) is [`Resolution`]: `next_request`
//!   (L686-759), `next_nameserver` (L761-780) and `query_result`
//!   (L782-904).
//! - `Answer.__init__` (L263-283) and `QueryMessage.resolve_chaining`
//!   (message.py L1039-1110) are [`resolve_chaining`] and [`Answer`].
//! - `BaseResolver.read_resolv_conf` (L986-1052) is [`parse_resolv_conf`],
//!   and `_enrich_nameservers` (L1187-1220) is [`enrich_nameserver`].
//!
//! What upstream never exercises is left out, each noted where it would
//! sit: the cache (upstream sets none), TSIG, search lists (`search` is
//! cleared and `use_search_by_default` is false, so the only name tried is
//! the absolute query name), `retry_servfail` (false), `tcp=True` resolves,
//! and the error list behind exception messages.

use super::transport::{self, NsAddr, TransportError};
use super::wire::{RRset, merge_rrsets, rdata_to_text};
use crate::scanner::net::{self, WaitError};
use crate::scanner::{CancelToken, ScanError};
use hickory_proto::op::{Edns, Message, MessageType, OpCode, Query};
use hickory_proto::rr::{Name, RData, RecordType};
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

/// A query type.
pub type RType = RecordType;

/// `REQUEST_TIMEOUT_DNS` (L144).
pub const DEFAULT_TIMEOUT: Duration = Duration::from_millis(2500);
/// `REQUEST_RETRIES_DNS` (L145).
pub const DEFAULT_RETRIES: i64 = 2;
/// Upstream's `EDNS_PAYLOAD` (L1006).
const EDNS_PAYLOAD: u16 = 1232;
/// message.py L132.
const MAX_CHAIN: usize = 16;
/// `BaseResolver.retry_servfail`, never changed by upstream.
const RETRY_SERVFAIL: bool = false;
/// `_Resolution.next_request` starts each request's backoff here (L755),
/// and `next_nameserver` doubles it up to 2 s (L777).
const INITIAL_BACKOFF: Duration = Duration::from_millis(100);
const MAX_BACKOFF: Duration = Duration::from_secs(2);
const RESOLV_CONF: &str = "/etc/resolv.conf";

/// Why `resolve` produced no answer: the dnspython exception it would raise.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ResolveError {
    /// `NXDOMAIN`.
    NxDomain,
    /// `NoAnswer`: NOERROR without an rrset of the asked type.
    NoAnswer,
    /// `NoNameservers`: every nameserver was taken out of the mix.
    NoNameservers,
    /// `LifetimeTimeout`.
    LifetimeTimeout,
    /// `YXDOMAIN`.
    YxDomain,
    /// The cancel token fired.
    Cancelled,
    /// `dns.name.from_text` rejected the query name before any query:
    /// `EmptyLabel`, `LabelTooLong`, `NameTooLong` or `BadEscape` (see
    /// [`labels_from_text`]). Any other ASCII text is queried as is, even
    /// labels hickory's own parser refuses (`x.-ab`). Scanner rows never
    /// get here: `valid_fqdn` caps labels at 63 and names at 253. Non-ASCII
    /// text (IDNA in dnspython) is also `BadName`; rows are ASCII.
    BadName,
}

impl fmt::Display for ResolveError {
    /// The dnspython exception's base message (no query or error details).
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            ResolveError::NxDomain => "The DNS query name does not exist.",
            ResolveError::NoAnswer => {
                "The DNS response does not contain an answer to the question."
            }
            ResolveError::NoNameservers => "All nameservers failed to answer the query.",
            ResolveError::LifetimeTimeout => "The resolution lifetime expired.",
            ResolveError::YxDomain => "The DNS query name is too long after DNAME substitution.",
            ResolveError::Cancelled => "The resolution was cancelled.",
            ResolveError::BadName => "The DNS query name is not a valid name.",
        })
    }
}

impl std::error::Error for ResolveError {}

/// How one exchange with one nameserver ended, for the health layer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AttemptOutcome {
    /// A reply came back (any rcode, usable or not).
    Answered,
    /// The attempt timed out.
    Timeout,
    /// Any other transport error (truncation, OS, EOF, FormError, HTTP).
    Error,
}

/// One exchange: `transport::exchange`'s signature.
pub type ExchangeFn = dyn Fn(&NsAddr, &Message, bool, Duration, &CancelToken) -> Result<Message, TransportError>
    + Send
    + Sync;

/// Called after every attempt with the nameserver and its outcome
/// (cancelled attempts are not reported).
pub type AttemptObserver = dyn Fn(&NsAddr, AttemptOutcome) + Send + Sync;

/// dnspython's `Resolver`, configured the way upstream configures it.
pub struct Resolver {
    pub nameservers: Vec<NsAddr>,
    /// The per-attempt timeout (`Resolver.timeout`).
    pub timeout: Duration,
    /// The whole resolution's budget (`Resolver.lifetime`).
    pub lifetime: Duration,
    /// Shuffle the nameservers at the start of each resolution.
    pub rotate: bool,
    pub edns_payload: u16,
    /// `Some`: the shuffle draws from a SplitMix64 stream with this seed
    /// instead of the OS, so tests see a reproducible order.
    pub shuffle_seed: Option<u64>,
    /// Draws taken from the seeded stream so far.
    draws: AtomicU64,
    exchange: Arc<ExchangeFn>,
    observer: Option<Arc<AttemptObserver>>,
}

impl Clone for Resolver {
    fn clone(&self) -> Resolver {
        Resolver {
            nameservers: self.nameservers.clone(),
            timeout: self.timeout,
            lifetime: self.lifetime,
            rotate: self.rotate,
            edns_payload: self.edns_payload,
            shuffle_seed: self.shuffle_seed,
            draws: AtomicU64::new(self.draws.load(Ordering::Relaxed)),
            exchange: self.exchange.clone(),
            observer: self.observer.clone(),
        }
    }
}

impl fmt::Debug for Resolver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Resolver")
            .field("nameservers", &self.nameservers)
            .field("timeout", &self.timeout)
            .field("lifetime", &self.lifetime)
            .field("rotate", &self.rotate)
            .field("edns_payload", &self.edns_payload)
            .field("shuffle_seed", &self.shuffle_seed)
            .finish_non_exhaustive()
    }
}

impl Resolver {
    /// `Resolver(configure=False)` with `nameservers` assigned, then
    /// upstream's settings (L1004-1008): `timeout` 2.5 s, `lifetime`
    /// timeout x retries (5 s), EDNS0 with payload 1232 and flags 0, and
    /// `rotate`. An empty list is kept: every resolution then raises
    /// `NoNameservers`, as in dnspython.
    pub fn with_nameservers(nameservers: Vec<NsAddr>) -> Resolver {
        let mut r = Resolver {
            nameservers,
            timeout: DEFAULT_TIMEOUT,
            lifetime: Duration::ZERO,
            rotate: true,
            edns_payload: EDNS_PAYLOAD,
            shuffle_seed: None,
            draws: AtomicU64::new(0),
            exchange: Arc::new(transport::exchange),
            observer: None,
        };
        r.set_upstream_timeouts(DEFAULT_TIMEOUT, DEFAULT_RETRIES);
        r
    }

    /// `Resolver()` reading `/etc/resolv.conf`, then `search = []` and
    /// upstream's settings. No nameservers, or a file that cannot be read,
    /// is `NoResolvers` (deviation 18).
    pub fn from_system() -> Result<Resolver, ScanError> {
        Resolver::from_resolv_conf(Path::new(RESOLV_CONF))
    }

    /// [`from_system`](Self::from_system) with another resolv.conf path.
    #[doc(hidden)]
    pub fn from_resolv_conf(path: &Path) -> Result<Resolver, ScanError> {
        // maybe_open(f, encoding="utf-8"): OSError is NoResolverConfiguration;
        // a decode error escapes dnspython the same way, killing the worker.
        let bytes = std::fs::read(path).map_err(|_| ScanError::NoResolvers)?;
        let text = String::from_utf8(bytes).map_err(|_| ScanError::NoResolvers)?;
        let conf = parse_resolv_conf(&text)?;
        // `self.nameservers = nameservers` runs the setter, which enriches
        // every entry and raises ValueError for anything unusable.
        let nameservers = conf
            .nameservers
            .iter()
            .map(|ns| enrich_nameserver(ns).ok_or_else(|| ScanError::InvalidNameserver(ns.clone())))
            .collect::<Result<Vec<_>, _>>()?;
        // Upstream then clears `search` and overrides timeout, lifetime,
        // EDNS and rotate, so only the nameservers survive from the file.
        Ok(Resolver::with_nameservers(nameservers))
    }

    /// `resolv.lifetime = REQUEST_TIMEOUT_DNS * REQUEST_RETRIES_DNS` and
    /// `resolv.timeout = REQUEST_TIMEOUT_DNS`. A negative or zero retry
    /// count gives a lifetime of zero: every resolution then raises
    /// `LifetimeTimeout` before its first attempt, as in dnspython.
    pub fn set_upstream_timeouts(&mut self, timeout: Duration, retries: i64) {
        let retries = u32::try_from(retries.max(0)).unwrap_or(u32::MAX);
        self.timeout = timeout;
        self.lifetime = timeout.saturating_mul(retries);
    }

    /// Replaces the transport (tests only; ruling R7).
    #[doc(hidden)]
    pub fn set_exchange(&mut self, exchange: Arc<ExchangeFn>) {
        self.exchange = exchange;
    }

    /// Reports every attempt as `(nameserver, outcome)` (the seam for the
    /// DNS health layer, Task 5).
    #[doc(hidden)]
    pub fn set_attempt_observer(&mut self, observer: Arc<AttemptObserver>) {
        self.observer = Some(observer);
    }

    /// `Resolver.resolve(qname, rdtype)` with upstream's arguments
    /// (resolver.py L1248-1336): class IN, `tcp=False`,
    /// `raise_on_no_answer=True`, the resolver's lifetime, no search.
    /// `cancel` is checked before every attempt, every 100 ms within one,
    /// and during the backoff between rounds.
    pub fn resolve(
        &self,
        qname: &str,
        rdtype: RType,
        cancel: &CancelToken,
    ) -> Result<Answer, ResolveError> {
        let observer = self.observer.clone();
        self.resolve_with(qname, rdtype, cancel, None, &mut |index, outcome| {
            if let Some(observer) = &observer {
                observer(&self.nameservers[index], outcome);
            }
        })
    }

    /// [`resolve`](Self::resolve) for the DNS health layer (deviation 20).
    ///
    /// - `allowed`: `Some` restricts this resolution to those indices into
    ///   `nameservers`, in that order, before the rotate shuffle. The list
    ///   is fixed when the resolution starts: nothing is ever taken out
    ///   of a resolution in flight except by dnspython's own rules. With
    ///   every index in order it is exactly `None`, shuffle draws included.
    /// - `on_attempt` hears every attempt that ended (cancelled ones are
    ///   not reported) as the nameserver's index and the outcome. The
    ///   resolver's own observer is not called.
    pub(crate) fn resolve_with(
        &self,
        qname: &str,
        rdtype: RType,
        cancel: &CancelToken,
        allowed: Option<Vec<usize>>,
        on_attempt: &mut dyn FnMut(usize, AttemptOutcome),
    ) -> Result<Answer, ResolveError> {
        let mut resolution = Resolution::new(self, qname, rdtype)?;
        resolution.allowed = allowed;
        let start = Instant::now();
        loop {
            // No cache, so next_request never returns a cached answer.
            let request = resolution.next_request()?;
            loop {
                let (nameserver, tcp, backoff) = resolution.next_nameserver()?;
                if !backoff.is_zero() {
                    sleep(backoff, cancel)?;
                }
                // request.set_random_id() happens inside the transport.
                let timeout = self.compute_timeout(start)?;
                if cancel.is_cancelled() {
                    return Err(ResolveError::Cancelled);
                }
                let result = (self.exchange)(&nameserver, &request, tcp, timeout, cancel);
                let outcome = match &result {
                    Ok(_) => Some(AttemptOutcome::Answered),
                    Err(TransportError::Timeout) => Some(AttemptOutcome::Timeout),
                    Err(TransportError::Cancelled) => None,
                    Err(_) => Some(AttemptOutcome::Error),
                };
                if let (Some(outcome), Some(index)) = (outcome, resolution.nameserver) {
                    on_attempt(index, outcome);
                }
                let (answer, done) = resolution.query_result(result)?;
                if let Some(answer) = answer {
                    return Ok(answer);
                }
                if done {
                    break;
                }
            }
        }
    }

    /// The query a resolution sends for `name`: `make_query(name, rdtype,
    /// IN)` with RD, then `use_edns(0, ednsflags=0, payload)` as upstream
    /// configured it. The transport gives it a random ID.
    pub(crate) fn make_query(&self, name: Name, rdtype: RType) -> Message {
        let mut request = Message::new(0, MessageType::Query, OpCode::Query);
        request.metadata.recursion_desired = true;
        request.add_query(Query::query(name, rdtype));
        let mut edns = Edns::new();
        edns.set_max_payload(self.edns_payload);
        request.set_edns(edns);
        request
    }

    /// One exchange with `nameservers[index]` through this resolver's
    /// transport, outside any resolution (the health layer's probes).
    pub(crate) fn exchange_with(
        &self,
        index: usize,
        query: &Message,
        tcp: bool,
        timeout: Duration,
        cancel: &CancelToken,
    ) -> Result<Message, TransportError> {
        let ns = &self.nameservers[index];
        let tcp = tcp || matches!(ns, NsAddr::Doh(_));
        (self.exchange)(ns, query, tcp, timeout, cancel)
    }

    /// `_compute_timeout` (L1065-1087): `LifetimeTimeout` once the lifetime
    /// is spent, else `min(remaining lifetime, timeout)`. `Instant` is
    /// monotonic, so the "time went backwards" branches cannot happen.
    fn compute_timeout(&self, start: Instant) -> Result<Duration, ResolveError> {
        let duration = start.elapsed();
        if duration >= self.lifetime {
            return Err(ResolveError::LifetimeTimeout);
        }
        Ok((self.lifetime - duration).min(self.timeout))
    }

    /// A uniformly random index below `n` (Python's `_randbelow`).
    fn below(&self, n: usize) -> usize {
        let n = n as u64;
        // Rejection sampling: drop draws from the incomplete top bucket.
        let zone = u64::MAX - u64::MAX % n;
        loop {
            let x = self.draw();
            if x < zone {
                return usize::try_from(x % n).unwrap_or(0);
            }
        }
    }

    fn draw(&self) -> u64 {
        const GAMMA: u64 = 0x9e37_79b9_7f4a_7c15;
        match self.shuffle_seed {
            Some(seed) => {
                let n = self.draws.fetch_add(1, Ordering::Relaxed).wrapping_add(1);
                let mut z = seed.wrapping_add(n.wrapping_mul(GAMMA));
                z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
                z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
                z ^ (z >> 31)
            }
            None => {
                let mut bytes = [0u8; 8];
                if getrandom::fill(&mut bytes).is_err() {
                    // No OS randomness: fall back to the seeded stream.
                    return self.draws.fetch_add(GAMMA, Ordering::Relaxed);
                }
                u64::from_ne_bytes(bytes)
            }
        }
    }

    /// `random.shuffle(x)`: Fisher-Yates from the end, as CPython does.
    fn shuffle<T>(&self, x: &mut [T]) {
        for i in (1..x.len()).rev() {
            let j = self.below(i + 1);
            x.swap(i, j);
        }
    }
}

/// `time.sleep(backoff)`, cut into slices that check the cancel token.
fn sleep(d: Duration, cancel: &CancelToken) -> Result<(), ResolveError> {
    let deadline = net::deadline_after(Instant::now(), d);
    match net::wait_slices(deadline, cancel, |slice| {
        thread::sleep(slice);
        Ok(None::<()>)
    }) {
        Err(WaitError::Cancelled) => Err(ResolveError::Cancelled),
        _ => Ok(()),
    }
}

/// `dns.name.from_text(text)` for ASCII text (name.py L1073-1160), then
/// made absolute and checked like `Name.__init__` (`_validate_labels`,
/// L352-377). Returns the labels without the root label, or `None` where
/// dnspython raises:
///
/// - `BadEscape`: `\` at the end, a `\DDD` with a non-digit after the
///   first digit, or a value over 255;
/// - `EmptyLabel`: a `.` that ends an empty label, except the name `.`;
/// - `LabelTooLong`: a label over 63 bytes after escape processing;
/// - `NameTooLong`: over 255 bytes on the wire, root label included.
///
/// `@` is the empty name, so it becomes the root. Nothing else is
/// checked: any byte may sit in a label. Non-ASCII text goes through IDNA
/// in dnspython; it is `None` here.
pub(crate) fn labels_from_text(text: &str) -> Option<Vec<Vec<u8>>> {
    if !text.is_ascii() {
        return None;
    }
    let text = if text == "@" { "" } else { text };
    let mut labels: Vec<Vec<u8>> = Vec::new();
    if text == "." {
        return Some(labels);
    }
    let mut label = Vec::new();
    let (mut escaping, mut edigits, mut total) = (false, 0, 0u32);
    for &c in text.as_bytes() {
        if escaping {
            if edigits == 0 {
                if c.is_ascii_digit() {
                    total = u32::from(c - b'0');
                    edigits += 1;
                } else {
                    label.push(c);
                    escaping = false;
                }
            } else {
                if !c.is_ascii_digit() {
                    return None;
                }
                total = total * 10 + u32::from(c - b'0');
                edigits += 1;
                if edigits == 3 {
                    label.push(u8::try_from(total).ok()?);
                    escaping = false;
                }
            }
        } else if c == b'.' {
            if label.is_empty() {
                return None;
            }
            labels.push(std::mem::take(&mut label));
        } else if c == b'\\' {
            (escaping, edigits, total) = (true, 0, 0);
        } else {
            label.push(c);
        }
    }
    if escaping {
        return None;
    }
    if !label.is_empty() {
        labels.push(label);
    }
    // `_validate_labels` on the absolute name (the root label counts 1).
    let wire: usize = labels.iter().map(|l| l.len() + 1).sum::<usize>() + 1;
    if labels.iter().any(|l| l.len() > 63) || wire > 255 {
        return None;
    }
    Some(labels)
}

/// [`labels_from_text`] as a hickory name. The labels go in as raw bytes,
/// which skips hickory's own character rules (it refuses `x.-ab`).
pub(crate) fn name_from_text(text: &str) -> Option<Name> {
    Name::from_labels(labels_from_text(text)?).ok()
}

/// The state of one resolution: dnspython `_Resolution` (L637-904).
///
/// Nameservers are tracked by index into the resolver's list, which keeps
/// dnspython's identity semantics: `list.remove` takes out that very
/// `Nameserver` object, even when two entries have the same address.
pub struct Resolution<'r> {
    resolver: &'r Resolver,
    qnames: Vec<Name>,
    rdtype: RType,
    /// The `tcp` argument: always false for upstream.
    tcp: bool,
    qname: Name,
    nameservers: Vec<usize>,
    current_nameservers: Vec<usize>,
    nameserver: Option<usize>,
    tcp_attempt: bool,
    retry_with_tcp: bool,
    request: Option<Message>,
    backoff: Duration,
    /// `Some`: the nameserver indices this resolution may use (the health
    /// layer's filter); `None`: all of them.
    allowed: Option<Vec<usize>>,
}

impl<'r> Resolution<'r> {
    /// `_Resolution.__init__` (L649-684) with `_get_qnames_to_try(qname,
    /// search=None)` (L1089-1128), which for upstream is just the absolute
    /// name. The metatype checks (`NoMetaqueries`) are left out: callers
    /// only ask for data types.
    pub fn new(
        resolver: &'r Resolver,
        qname: &str,
        rdtype: RType,
    ) -> Result<Resolution<'r>, ResolveError> {
        let qname = name_from_text(qname).ok_or(ResolveError::BadName)?;
        Ok(Resolution {
            resolver,
            qnames: vec![qname],
            rdtype,
            tcp: false,
            qname: Name::root(),
            nameservers: Vec::new(),
            current_nameservers: Vec::new(),
            nameserver: None,
            tcp_attempt: false,
            retry_with_tcp: false,
            request: None,
            backoff: Duration::ZERO,
            allowed: None,
        })
    }

    /// `next_request` (L686-759): the request for the next name, or
    /// `NXDOMAIN` once every name got one. Without a cache it never
    /// returns an answer.
    pub fn next_request(&mut self) -> Result<Message, ResolveError> {
        if self.qnames.is_empty() {
            // Everything tried and only NXDOMAINs (L756-759).
            return Err(ResolveError::NxDomain);
        }
        self.qname = self.qnames.remove(0);

        let request = self.resolver.make_query(self.qname.clone(), self.rdtype);

        self.nameservers = match &self.allowed {
            Some(allowed) => allowed.clone(),
            None => (0..self.resolver.nameservers.len()).collect(),
        };
        if self.resolver.rotate {
            self.resolver.shuffle(&mut self.nameservers);
        }
        self.current_nameservers = self.nameservers.clone();
        self.nameserver = None;
        self.tcp_attempt = false;
        self.retry_with_tcp = false;
        self.request = Some(request.clone());
        self.backoff = INITIAL_BACKOFF;
        Ok(request)
    }

    /// `next_nameserver` (L761-780): the nameserver for the next attempt,
    /// whether to use TCP, and how long to back off first.
    pub fn next_nameserver(&mut self) -> Result<(NsAddr, bool, Duration), ResolveError> {
        if self.retry_with_tcp {
            let index = self.nameserver.expect("retry_with_tcp needs a nameserver");
            self.tcp_attempt = true;
            self.retry_with_tcp = false;
            return Ok((
                self.resolver.nameservers[index].clone(),
                true,
                Duration::ZERO,
            ));
        }

        let mut backoff = Duration::ZERO;
        if self.current_nameservers.is_empty() {
            if self.nameservers.is_empty() {
                // Out of things to try!
                return Err(ResolveError::NoNameservers);
            }
            self.current_nameservers = self.nameservers.clone();
            backoff = self.backoff;
            self.backoff = (self.backoff * 2).min(MAX_BACKOFF);
        }

        let index = self.current_nameservers.remove(0);
        self.nameserver = Some(index);
        let ns = &self.resolver.nameservers[index];
        // is_always_max_size(): true for DoH.
        self.tcp_attempt = self.tcp || matches!(ns, NsAddr::Doh(_));
        Ok((ns.clone(), self.tcp_attempt, backoff))
    }

    /// `self.nameservers.remove(self.nameserver)`.
    fn remove_nameserver(&mut self) {
        if let Some(index) = self.nameserver
            && let Some(pos) = self.nameservers.iter().position(|&i| i == index)
        {
            self.nameservers.remove(pos);
        }
    }

    /// `query_result` (L782-904): `(answer, end of this request)`.
    pub fn query_result(
        &mut self,
        result: Result<Message, TransportError>,
    ) -> Result<(Option<Answer>, bool), ResolveError> {
        let index = self.nameserver.expect("query_result needs a nameserver");
        let response = match result {
            Ok(response) => response,
            Err(ex) => {
                // An exception during I/O or from_wire() (L789-814).
                match ex {
                    // Not a dnspython case: abort the resolution.
                    TransportError::Cancelled => return Err(ResolveError::Cancelled),
                    // FormError, EOFError, OSError, NotImplementedError:
                    // "This nameserver is no good, take it out of the mix."
                    TransportError::FormError
                    | TransportError::Eof
                    | TransportError::Os(_)
                    | TransportError::NotImplemented => self.remove_nameserver(),
                    TransportError::Truncated => {
                        if self.tcp_attempt {
                            // Truncation with TCP is no good!
                            self.remove_nameserver();
                        } else {
                            self.retry_with_tcp = true;
                        }
                    }
                    // dns.exception.Timeout and the ValueError-like HTTP
                    // failures (deviation 16): the nameserver stays.
                    TransportError::Timeout | TransportError::Http(_) => {}
                }
                return Ok((None, false));
            }
        };

        match u16::from(response.metadata.response_code) {
            // NOERROR (L818-847).
            0 => match resolve_chaining(&response) {
                // Answer() raised: the nameserver is no good.
                Err(_) => {
                    self.remove_nameserver();
                    Ok((None, false))
                }
                Ok(chain) => match chain.answer {
                    // raise_on_no_answer=True.
                    None => Err(ResolveError::NoAnswer),
                    Some(rrset) => Ok((
                        Some(Answer {
                            qname: self.qname.clone(),
                            rdtype: self.rdtype,
                            canonical_name: chain.canonical_name,
                            rrset,
                            nameserver: self.resolver.nameservers[index].clone(),
                            response,
                        }),
                        true,
                    )),
                },
            },
            // NXDOMAIN (L848-873): validated by building an Answer.
            3 => match resolve_chaining(&response) {
                Err(_) => {
                    self.remove_nameserver();
                    Ok((None, false))
                }
                // Recorded in nxdomain_responses; the caller moves on to
                // next_request(), which raises NXDOMAIN.
                Ok(_) => Ok((None, true)),
            },
            // YXDOMAIN (L874-885).
            6 => Err(ResolveError::YxDomain),
            // Any other rcode (L886-904).
            rcode => {
                if rcode != 2 || !RETRY_SERVFAIL {
                    self.remove_nameserver();
                }
                Ok((None, false))
            }
        }
    }
}

/// A successful resolution: dnspython `Answer` (L263-283).
#[derive(Clone, Debug)]
pub struct Answer {
    pub qname: Name,
    pub rdtype: RType,
    /// The name at the end of the CNAME chain.
    pub canonical_name: Name,
    /// `chaining_result.answer`; always present, because `resolve` raises
    /// `NoAnswer` otherwise.
    pub rrset: RRset,
    pub nameserver: NsAddr,
    pub response: Message,
}

/// dnspython `ChainingResult`, without `minimum_ttl` (a cache input) and
/// `cnames` (unused by upstream).
#[derive(Debug)]
pub(crate) struct ChainingResult {
    pub canonical_name: Name,
    pub answer: Option<RRset>,
}

/// Why `resolve_chaining` raised.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum ChainError {
    /// The question count is not 1.
    FormError,
    /// `count >= MAX_CHAIN`: 16 or more CNAMEs, even with the answer there.
    ChainTooLong,
    /// NXDOMAIN, yet the answer rrset was found.
    AnswerForNxDomain,
}

/// `QueryMessage.resolve_chaining` (message.py L1039-1110).
///
/// `NotQueryResponse` cannot happen (the transport only returns replies
/// with QR set), and the negative-TTL search through the authority section
/// is left out: it only feeds `minimum_ttl` and never raises.
pub(crate) fn resolve_chaining(response: &Message) -> Result<ChainingResult, ChainError> {
    if response.queries.len() != 1 {
        return Err(ChainError::FormError);
    }
    let question = &response.queries[0];
    let rdclass = question.query_class();
    let rdtype = question.query_type();
    let answer_section = merge_rrsets(&response.answers);
    // find_rrset(self.answer, name, rdclass, rdtype): covers NONE, not
    // deleting, owner compared case-insensitively.
    let find = |name: &Name, rtype: RecordType| {
        answer_section
            .iter()
            .find(|s| {
                s.rtype == rtype
                    && s.class == rdclass
                    && s.covers.unwrap_or(0) == 0
                    && s.name == *name
            })
            .cloned()
    };

    let mut qname = question.name().clone();
    let mut answer = None;
    let mut count = 0;
    while count < MAX_CHAIN {
        if let Some(found) = find(&qname, rdtype) {
            answer = Some(found);
            break;
        }
        if rdtype == RecordType::CNAME {
            break;
        }
        let Some(crrset) = find(&qname, RecordType::CNAME) else {
            break;
        };
        // `for rd in crrset: qname = rd.target; break`
        if let Some(RData::CNAME(target)) = crrset.rdatas.first() {
            qname = target.0.clone();
        }
        count += 1;
    }
    if count >= MAX_CHAIN {
        return Err(ChainError::ChainTooLong);
    }
    if u16::from(response.metadata.response_code) == 3 && answer.is_some() {
        return Err(ChainError::AnswerForNxDomain);
    }
    Ok(ChainingResult {
        canonical_name: qname,
        answer,
    })
}

/// Upstream's `_answer_to_list` (L1021):
/// `sorted([str(x).split(' ')[-1].rstrip('.') for x in ans])`.
pub fn answer_to_list(a: &Answer) -> Vec<String> {
    let mut out: Vec<String> = a
        .rrset
        .rdatas
        .iter()
        .map(|rd| {
            let text = rdata_to_text(rd);
            let last = text.rsplit(' ').next().unwrap_or("");
            last.trim_end_matches('.').to_string()
        })
        .collect();
    out.sort();
    out
}

/// What `read_resolv_conf` (L986-1052) gathers from the file, before
/// upstream overrides everything but the nameservers.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ResolvConf {
    /// `nameserver` values, unvalidated, in order.
    pub nameservers: Vec<String>,
    /// `domain`, as written.
    pub domain: Option<String>,
    /// The last `search` line's names (cleared by a later `domain`).
    pub search: Vec<String>,
    pub rotate: bool,
    pub edns0: bool,
    pub timeout: Option<i64>,
    pub ndots: Option<i64>,
}

/// `read_resolv_conf` over the file's text. No nameservers is
/// `NoResolverConfiguration` (`NoResolvers`), and so is a `domain` or
/// `search` name that `dns.name.from_text` rejects. There is no
/// `attempts` option.
pub fn parse_resolv_conf(text: &str) -> Result<ResolvConf, ScanError> {
    let mut conf = ResolvConf::default();
    // Text mode with universal newlines: \r\n and \r end lines too.
    let text = text.replace("\r\n", "\n").replace('\r', "\n");
    for line in text.split_inclusive('\n') {
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        let tokens = py_split(line);
        // Any line containing less than 2 tokens is malformed.
        if tokens.len() < 2 {
            continue;
        }
        match tokens[0] {
            "nameserver" => conf.nameservers.push(tokens[1].to_string()),
            "domain" => {
                check_name(tokens[1])?;
                conf.domain = Some(tokens[1].to_string());
                // domain and search are exclusive
                conf.search.clear();
            }
            "search" => {
                // the last search wins
                conf.search.clear();
                for suffix in &tokens[1..] {
                    check_name(suffix)?;
                    conf.search.push((*suffix).to_string());
                }
            }
            "options" => {
                for opt in &tokens[1..] {
                    if *opt == "rotate" {
                        conf.rotate = true;
                    } else if *opt == "edns0" {
                        conf.edns0 = true;
                    } else if opt.contains("timeout") {
                        if let Some(n) = opt.split(':').nth(1).and_then(py_int) {
                            conf.timeout = Some(n);
                        }
                    } else if opt.contains("ndots")
                        && let Some(n) = opt.split(':').nth(1).and_then(py_int)
                    {
                        conf.ndots = Some(n);
                    }
                }
            }
            _ => {}
        }
    }
    if conf.nameservers.is_empty() {
        return Err(ScanError::NoResolvers);
    }
    Ok(conf)
}

/// `dns.name.from_text` failing is an exception out of `Resolver()`.
/// Non-ASCII names go through IDNA in dnspython and are not checked here.
fn check_name(text: &str) -> Result<(), ScanError> {
    if text.is_ascii() && labels_from_text(text).is_none() {
        return Err(ScanError::NoResolvers);
    }
    Ok(())
}

/// Python `str.split()`: Unicode whitespace plus the separators
/// U+001C-U+001F, which `char::is_whitespace` leaves out.
fn py_split(line: &str) -> Vec<&str> {
    line.split(|c: char| c.is_whitespace() || ('\u{1c}'..='\u{1f}').contains(&c))
        .filter(|t| !t.is_empty())
        .collect()
}

/// Python `int(text)` for ASCII decimal text: optional sign, digits with
/// single underscores between them.
fn py_int(text: &str) -> Option<i64> {
    let digits = text.strip_prefix(['+', '-']).unwrap_or(text);
    let ok = !digits.is_empty()
        && !digits.starts_with('_')
        && !digits.ends_with('_')
        && !digits.contains("__")
        && digits.chars().all(|c| c.is_ascii_digit() || c == '_');
    if !ok {
        return None;
    }
    let value: i64 = digits.replace('_', "").parse().ok()?;
    Some(if text.starts_with('-') { -value } else { value })
}

/// `_enrich_nameservers` for one text entry (L1187-1220): an IP address
/// (`dns.inet.is_address`) is Do53 on port 53, an `https` URL is DoH, and
/// anything else is the setter's ValueError (`None`).
pub(crate) fn enrich_nameserver(text: &str) -> Option<NsAddr> {
    if let Some(ip) = parse_address(text) {
        return Some(NsAddr::Udp(match ip {
            (IpAddr::V4(v4), _) => SocketAddr::from((v4, 53)),
            (IpAddr::V6(v6), scope) => SocketAddr::V6(SocketAddrV6::new(v6, 53, 0, scope)),
        }));
    }
    (url_scheme(text)? == "https").then(|| NsAddr::Doh(text.to_string()))
}

/// `dns.inet.is_address`: a dotted quad (no leading zeros), or IPv6 with an
/// optional `%scope` (ignored by the check; a second `%` is a SyntaxError
/// in `dns.ipv6.inet_aton`). The scope becomes the socket's
/// scope id as getaddrinfo would resolve it; an unknown interface gets 0,
/// so the send fails with an OSError and the server leaves the mix, as
/// dnspython's getaddrinfo failure does.
fn parse_address(text: &str) -> Option<(IpAddr, u32)> {
    if let Ok(v4) = text.parse::<Ipv4Addr>() {
        return Some((IpAddr::V4(v4), 0));
    }
    let (addr, scope) = match text.split_once('%') {
        Some((_, scope)) if scope.contains('%') => return None,
        Some((addr, scope)) => (addr, Some(scope)),
        None => (text, None),
    };
    let v6: Ipv6Addr = addr.parse().ok()?;
    let scope_id = scope.map_or(0, |s| s.parse().unwrap_or_else(|_| interface_index(s)));
    Some((IpAddr::V6(v6), scope_id))
}

fn interface_index(name: &str) -> u32 {
    let Ok(cname) = std::ffi::CString::new(name) else {
        return 0;
    };
    // SAFETY: `cname` is a valid NUL-terminated string for the call.
    unsafe { libc::if_nametoindex(cname.as_ptr()) }
}

/// `urllib.parse.urlparse(text).scheme` as Python 3.12.16's `urlsplit`
/// computes it: `None` where it raises ValueError (which
/// `_enrich_nameservers` turns into its own ValueError), else the scheme,
/// lower-cased (`""` when there is none).
///
/// The scheme is the text before the first `:` when it starts with an
/// ASCII letter and holds only letters, digits, `+`, `-` and `.`. A
/// `//netloc` (up to the first `/`, `?` or `#`) must not have one bracket
/// without the other, a bracketed host must pass `_check_bracketed_netloc`,
/// and a non-ASCII netloc must pass `_checknetloc`.
fn url_scheme(text: &str) -> Option<String> {
    // lstrip(C0 control or space), then drop tab, CR and LF anywhere.
    let url: String = text
        .trim_start_matches(|c: char| c <= ' ')
        .chars()
        .filter(|c| !matches!(c, '\t' | '\r' | '\n'))
        .collect();
    let mut scheme = String::new();
    let mut rest = url.as_str();
    if let Some(i) = url.find(':') {
        let candidate = &url[..i];
        let mut chars = candidate.chars();
        if chars.next().is_some_and(|c| c.is_ascii_alphabetic())
            && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
        {
            scheme = candidate.to_ascii_lowercase();
            rest = &url[i + 1..];
        }
    }
    if let Some(after) = rest.strip_prefix("//") {
        let end = after.find(['/', '?', '#']).unwrap_or(after.len());
        let netloc = &after[..end];
        let (open, close) = (netloc.contains('['), netloc.contains(']'));
        if open != close || (open && !bracketed_netloc_ok(netloc)) || !netloc_ok(netloc) {
            return None;
        }
    }
    Some(scheme)
}

/// `_check_bracketed_netloc` and `_check_bracketed_host`.
fn bracketed_netloc_ok(netloc: &str) -> bool {
    let host_port = netloc.rsplit_once('@').map_or(netloc, |(_, h)| h);
    let host = match host_port.split_once('[') {
        Some((before, bracketed)) => {
            // No data before the bracket, nor between it and the port.
            if !before.is_empty() {
                return false;
            }
            let (host, port) = bracketed.split_once(']').unwrap_or((bracketed, ""));
            if !port.is_empty() && !port.starts_with(':') {
                return false;
            }
            host
        }
        None => host_port.split_once(':').map_or(host_port, |(h, _)| h),
    };
    if let Some(future) = host.strip_prefix('v') {
        // r"\Av[a-fA-F0-9]+\..+\Z"
        let Some((hex, tail)) = future.split_once('.') else {
            return false;
        };
        return !hex.is_empty()
            && hex.chars().all(|c| c.is_ascii_hexdigit())
            && !tail.is_empty()
            && !tail.contains('\n');
    }
    // ipaddress.ip_address: IPv4 is refused in brackets; IPv6 may carry a
    // non-empty `%scope` without a second `%`.
    if host.parse::<Ipv4Addr>().is_ok() {
        return false;
    }
    let addr = match host.split_once('%') {
        Some((_, scope)) if scope.is_empty() || scope.contains('%') => return false,
        Some((addr, _)) => addr,
        None => host,
    };
    addr.parse::<Ipv6Addr>().is_ok()
}

/// `_checknetloc`: a non-ASCII netloc whose NFKC form gains one of
/// `/ ? # @ :` is refused.
fn netloc_ok(netloc: &str) -> bool {
    use unicode_normalization::UnicodeNormalization;
    if netloc.is_ascii() {
        return true;
    }
    let n: String = netloc
        .chars()
        .filter(|c| !matches!(c, '@' | ':' | '#' | '?'))
        .collect();
    let normalized: String = n.nfkc().collect();
    n == normalized || !normalized.contains(['/', '?', '#', '@', ':'])
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::op::ResponseCode;
    use std::sync::Mutex;

    /// Three nameservers, all answering REFUSED (so each leaves the
    /// resolution), recording the order they were asked in.
    fn refusing(seed: u64, asked: Arc<Mutex<Vec<NsAddr>>>) -> Resolver {
        let ns = (1..=3)
            .map(|i| NsAddr::Udp(SocketAddr::from(([127, 0, 0, i], 53))))
            .collect();
        let mut r = Resolver::with_nameservers(ns);
        r.shuffle_seed = Some(seed);
        r.set_exchange(Arc::new(move |ns, query: &Message, _, _, _| {
            asked.lock().unwrap().push(ns.clone());
            let mut reply = Message::response(query.metadata.id, OpCode::Query);
            reply.add_query(query.queries[0].clone());
            reply.metadata.response_code = ResponseCode::Refused;
            Ok(reply)
        }));
        r
    }

    #[test]
    fn allowed_list_keeps_the_shuffle_and_filters() {
        let cancel = CancelToken::new();
        let plain_log = Arc::new(Mutex::new(Vec::new()));
        let plain = refusing(42, plain_log.clone());
        let full_log = Arc::new(Mutex::new(Vec::new()));
        let full = refusing(42, full_log.clone());
        let mut indices = Vec::new();
        for _ in 0..6 {
            assert_eq!(
                plain.resolve("x.test", RecordType::A, &cancel).err(),
                Some(ResolveError::NoNameservers)
            );
            let all = Some(vec![0, 1, 2]);
            let r = full.resolve_with("x.test", RecordType::A, &cancel, all, &mut |i, o| {
                assert_eq!(o, AttemptOutcome::Answered);
                indices.push(i);
            });
            assert_eq!(r.err(), Some(ResolveError::NoNameservers));
        }
        // Every index, in order, draws exactly as no list at all.
        let plain_log = plain_log.lock().unwrap().clone();
        assert_eq!(plain_log, *full_log.lock().unwrap());
        let by_index: Vec<NsAddr> = indices
            .iter()
            .map(|&i| full.nameservers[i].clone())
            .collect();
        assert_eq!(by_index, plain_log);
        // The rotation really shuffles.
        assert!(plain_log.chunks(3).any(|c| c != &plain_log[..3]));

        let some_log = Arc::new(Mutex::new(Vec::new()));
        let some = refusing(42, some_log.clone());
        for _ in 0..6 {
            let two = Some(vec![2, 0]);
            let _ = some.resolve_with("x.test", RecordType::A, &cancel, two, &mut |_, _| {});
        }
        let some_log = some_log.lock().unwrap();
        assert_eq!(some_log.len(), 12);
        assert!(some_log.iter().all(|ns| *ns != some.nameservers[1]));
    }
}
