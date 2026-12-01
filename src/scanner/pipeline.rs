//! The per-domain pipeline and its DNS lookups.
//!
//! # Per-domain pipeline (L1036-1123)
//!
//! NS first; then, unless NS said NXDOMAIN, A and AAAA, and MX if NS
//! answered, all queried at the same time on the worker's lanes (upstream
//! asks A, AAAA, then MX, one after the other; the answers do not depend
//! on the order, and the fields and debug lines follow upstream's order).
//! `NoNameservers` gives `['!ServFail']`; every other error leaves the
//! field absent and goes to `on_debug`. With `wildcard_check`, a row whose
//! DNS answered gets its parent's wildcard verdict (see `trust`), and with
//! `extra_dns` its SPF, DMARC and CAA records (see `extra_dns`). Then
//! mxcheck, GeoIP and banners, in upstream's order, and then, with
//! [`PageReferences`](super::PageReferences), pHash and LSH (see `page`).

use super::banner::{self, NetCx};
use super::dns::resolver::{RType, ResolveError, answer_to_list};
use super::health::{RowOutcome, Tag};
use super::page::{PageRun, WorkerBrowser};
use super::{CancelToken, Cancelled, Debug, DnsLane, Lanes, Scanner, debug, extra_dns, trust};
use crate::fuzzer::{DnsStatus, Permutation};
use std::net::Ipv4Addr;
use std::panic;
use std::thread;

/// What the pipeline needs for the page steps of one row.
pub(super) struct PageStep<'a> {
    pub(super) run: Option<&'a PageRun>,
    pub(super) index: usize,
    pub(super) browser: &'a mut WorkerBrowser,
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

impl Scanner {
    /// The per-domain pipeline (L1036-1166) on `row`.
    pub(super) fn process(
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

        // Deviation 36: registered rows get their SPF, DMARC and CAA
        // records, unobserved by DNS health.
        if self.options.extra_dns && (dns_ns || dns_a || dns_aaaa || dns_mx) {
            extra_dns::lookup_extra(lanes, row, self.no_dns_helpers(), cancel, on_debug)?;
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
        let no_helpers = self.no_dns_helpers();
        let builder = |name: &str| helper_thread(no_helpers, name);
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

    /// Whether DNS helper threads are off, as when none can be had
    /// (tests only; always `false` otherwise).
    fn no_dns_helpers(&self) -> bool {
        #[cfg(test)]
        return self.no_dns_helpers;
        #[cfg(not(test))]
        false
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

/// A builder for the DNS helper thread `name`; with `no_helpers` (tests
/// only), the error a failed spawn gives, so the lookup runs on the
/// calling thread instead.
pub(super) fn helper_thread(no_helpers: bool, name: &str) -> std::io::Result<thread::Builder> {
    if no_helpers {
        return Err(std::io::Error::other("no helper thread"));
    }
    Ok(thread::Builder::new().name(name.into()))
}
