//! The opt-in scan-trust checks (Plan 4, Task A4; algorithm review items
//! 5 and 6). Upstream has neither; both are off by default.
//!
//! - **Wildcard probe** (deviation 29, [`ScanOptions::wildcard_check`]):
//!   for each distinct parent of a registered candidate (the candidate
//!   without its first label: `com` for `githubg.com`, `eople.com` for
//!   `pentestp.eople.com`), resolve `<16 random hex>.<parent> A` once per
//!   scan call. A NOERROR reply (an answer, or NODATA: the name exists)
//!   marks every registered row under that parent `wildcard: true`;
//!   NXDOMAIN marks them `false`. Rows are never dropped.
//! - **Resolver check** (deviation 30, [`ScanOptions::resolver_check`],
//!   [`Scanner::check_resolvers`](super::Scanner::check_resolvers)): ask
//!   each configured resolver for `<16 random hex>.<origin suffix> A`,
//!   which must be NXDOMAIN, and for the NS of the suffix's last label
//!   (the TLD apex), which must answer. Warnings only.
//!
//! [`ScanOptions::wildcard_check`]: super::ScanOptions::wildcard_check
//! [`ScanOptions::resolver_check`]: super::ScanOptions::resolver_check

use super::dns::resolver::{RType, ResolveError, Resolver, answer_to_list};
use super::dns::transport::NsAddr;
use super::health::random_label;
use super::{CancelToken, Cancelled, Debug, DnsLane, debug};
use std::collections::HashMap;
use std::fmt;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread;

/// Probes per parent before a parent without a verdict is left alone.
const WILDCARD_TRIES: u8 = 2;

/// The most threads the resolver check uses: enough to ask the default
/// resolvers (at most eight, two questions each) everything at once.
const MAX_CHECK_THREADS: usize = 16;

/// The parent of `domain`: everything after its first label, or `None`
/// for a single label.
pub(crate) fn parent(domain: &str) -> Option<&str> {
    let (_, rest) = domain.split_once('.')?;
    let rest = rest.trim_end_matches('.');
    (!rest.is_empty()).then_some(rest)
}

/// One parent's probe state.
#[derive(Default)]
struct Entry {
    verdict: Option<bool>,
    tries: u8,
}

/// The wildcard verdicts of one scan call, per parent. Rows under the
/// same parent wait for the first one's probe and share its verdict.
#[derive(Default)]
pub(crate) struct WildcardCache {
    parents: Mutex<HashMap<String, Arc<Mutex<Entry>>>>,
}

impl WildcardCache {
    /// The wildcard verdict for a registered `domain`: `Some(true)` when
    /// a random sibling resolves, `Some(false)` when it is NXDOMAIN,
    /// `None` when the probe got neither (it is tried again for the next
    /// row under that parent, up to [`WILDCARD_TRIES`] probes) or the
    /// domain has no parent.
    pub(crate) fn check(
        &self,
        lane: &DnsLane,
        domain: &str,
        cancel: &CancelToken,
        on_debug: Debug<'_>,
    ) -> Result<Option<bool>, Cancelled> {
        let Some(parent) = parent(domain) else {
            return Ok(None);
        };
        let entry = self
            .parents
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .entry(parent.to_ascii_lowercase())
            .or_default()
            .clone();
        // Held while probing: the other rows under this parent wait for
        // the verdict instead of probing too.
        let mut entry = entry.lock().unwrap_or_else(PoisonError::into_inner);
        if entry.verdict.is_some() || entry.tries >= WILDCARD_TRIES {
            return Ok(entry.verdict);
        }
        let name = format!("{}.{parent}", random_label());
        // A failed probe only leaves the field out. It may be the parent
        // zone that does not answer, so it says nothing about the row's
        // lookups or the resolvers' health.
        let result = lane.resolve_unobserved(&name, RType::A, cancel);
        let verdict = match result {
            Ok(_) | Err(ResolveError::NoAnswer) => Some(true),
            Err(ResolveError::NxDomain) => Some(false),
            Err(ResolveError::Cancelled) => return Err(Cancelled),
            Err(e) => {
                debug(on_debug, || {
                    format!("{name} A (wildcard check for {domain}): {e}")
                });
                None
            }
        };
        entry.tries += 1;
        entry.verdict = verdict;
        Ok(verdict)
    }
}

/// What the resolver check found wrong with one resolver.
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ResolverProblem {
    /// A random name that no zone lists got NOERROR: the resolver made up
    /// an answer, as filtering and NXDOMAIN-rewriting resolvers do.
    /// `records` holds the A records it gave (empty for NODATA).
    AnswersMissingName { name: String, records: Vec<String> },
    /// A random name got neither NXDOMAIN nor NOERROR: `error` is how the
    /// resolution ended (SERVFAIL, REFUSED, no reply ...).
    MissingNameFailed { name: String, error: String },
    /// The TLD apex `name` got no NS answer.
    NoNs { name: String, error: String },
}

/// One finding of [`Scanner::check_resolvers`](super::Scanner::check_resolvers).
/// Its `Display` is `<nameserver>: <what went wrong>`.
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResolverWarning {
    /// The resolver: an IP address (with `:port` when it is not 53), or
    /// a DoH URL.
    pub nameserver: String,
    pub problem: ResolverProblem,
}

impl fmt::Display for ResolverWarning {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: ", self.nameserver)?;
        match &self.problem {
            ResolverProblem::AnswersMissingName { name, records } if records.is_empty() => {
                write!(f, "{name} A got NOERROR, but the name does not exist")
            }
            ResolverProblem::AnswersMissingName { name, records } => write!(
                f,
                "{name} A answered {}, but the name does not exist",
                records.join(";")
            ),
            ResolverProblem::MissingNameFailed { name, error } => {
                write!(f, "{name} A did not get NXDOMAIN: {error}")
            }
            ResolverProblem::NoNs { name, error } => write!(f, "{name} NS got no answer: {error}"),
        }
    }
}

/// How a warning names a nameserver.
fn nameserver_text(ns: &NsAddr) -> String {
    match ns {
        NsAddr::Udp(addr) if addr.port() == 53 => addr.ip().to_string(),
        NsAddr::Udp(addr) => addr.to_string(),
        NsAddr::Doh(url) => url.clone(),
    }
}

/// The two questions of the check.
#[derive(Clone, Copy)]
enum Question {
    /// The random name must be NXDOMAIN.
    Missing,
    /// The apex must answer NS.
    Apex,
}

/// The resolver check (see the module docs) for every nameserver of
/// `template`, with `tld` the origin's public suffix. Up to
/// [`MAX_CHECK_THREADS`] questions run at once (in turn when no thread can
/// be spawned), each through a copy of `template` limited to its
/// nameserver, with upstream's timeout and lifetime. Warnings come in nameserver order, the random
/// name first. A cancel ends it early, with what was found by then.
pub(crate) fn check_resolvers(
    template: &Resolver,
    tld: &str,
    cancel: &CancelToken,
) -> Vec<ResolverWarning> {
    let missing = if tld.is_empty() {
        random_label()
    } else {
        format!("{}.{tld}", random_label())
    };
    let apex = tld.rsplit('.').next().filter(|l| !l.is_empty());
    let mut jobs = Vec::new();
    for index in 0..template.nameservers.len() {
        jobs.push((index, Question::Missing));
        if apex.is_some() {
            jobs.push((index, Question::Apex));
        }
    }
    let ask = |index: usize, question: Question| -> Option<ResolverWarning> {
        let ns = &template.nameservers[index];
        let mut resolver = template.clone();
        resolver.nameservers = vec![ns.clone()];
        let problem = match question {
            Question::Missing => match resolver.resolve(&missing, RType::A, cancel) {
                Err(ResolveError::NxDomain | ResolveError::Cancelled) => return None,
                Ok(answer) => ResolverProblem::AnswersMissingName {
                    name: missing.clone(),
                    records: answer_to_list(&answer),
                },
                Err(ResolveError::NoAnswer) => ResolverProblem::AnswersMissingName {
                    name: missing.clone(),
                    records: Vec::new(),
                },
                Err(e) => ResolverProblem::MissingNameFailed {
                    name: missing.clone(),
                    error: e.to_string(),
                },
            },
            Question::Apex => {
                let name = apex?;
                match resolver.resolve(name, RType::NS, cancel) {
                    Ok(_) | Err(ResolveError::Cancelled) => return None,
                    Err(e) => ResolverProblem::NoNs {
                        name: name.to_string(),
                        error: e.to_string(),
                    },
                }
            }
        };
        Some(ResolverWarning {
            nameserver: nameserver_text(ns),
            problem,
        })
    };
    let next = AtomicUsize::new(0);
    let found = Mutex::new(Vec::new());
    let work = || {
        loop {
            let job = next.fetch_add(1, Ordering::Relaxed);
            let Some(&(index, question)) = jobs.get(job) else {
                return;
            };
            if let Some(warning) = ask(index, question) {
                found
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .push((job, warning));
            }
        }
    };
    thread::scope(|s| {
        let handles: Vec<_> = (0..jobs.len().min(MAX_CHECK_THREADS))
            .filter_map(|_| {
                thread::Builder::new()
                    .name("dnstwist-resolver-check".to_string())
                    .spawn_scoped(s, work)
                    .ok()
            })
            .collect();
        if handles.is_empty() {
            work();
        }
        for handle in handles {
            let _ = handle.join();
        }
    });
    let mut found = found.into_inner().unwrap_or_else(PoisonError::into_inner);
    found.sort_by_key(|&(job, _)| job);
    found.into_iter().map(|(_, warning)| warning).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::op::{Message, OpCode};
    use std::time::Duration;

    #[test]
    fn parent_drops_the_first_label() {
        assert_eq!(parent("githubg.com"), Some("com"));
        assert_eq!(parent("pentestp.eople.com"), Some("eople.com"));
        assert_eq!(parent("x.y.example.com."), Some("y.example.com"));
        assert_eq!(parent("localhost"), None);
        assert_eq!(parent("a."), None);
    }

    /// 40 nameservers make 80 questions; they share a fixed number of
    /// threads, and the warnings still come in nameserver order, the
    /// random name first.
    #[test]
    fn resolver_check_bounds_its_threads() {
        let addr = |n: u16| NsAddr::Udp(std::net::SocketAddr::from(([127, 0, 0, 1], n)));
        let mut resolver = Resolver::with_nameservers((1..=40).map(addr).collect());
        // (questions being asked, the most at any moment)
        let load = Arc::new(Mutex::new((0usize, 0usize)));
        let seen = load.clone();
        resolver.set_exchange(Arc::new(move |_, query: &Message, _, _, _| {
            {
                let mut load = seen.lock().unwrap();
                load.0 += 1;
                load.1 = load.1.max(load.0);
            }
            thread::sleep(Duration::from_millis(20));
            seen.lock().unwrap().0 -= 1;
            // NODATA: the random name exists and the apex has no NS.
            let mut reply = Message::response(query.metadata.id, OpCode::Query);
            reply.add_query(query.queries[0].clone());
            Ok(reply)
        }));
        let warnings = check_resolvers(&resolver, "test", &CancelToken::new());
        let got: Vec<(String, bool)> = warnings
            .into_iter()
            .map(|w| {
                let missing = matches!(w.problem, ResolverProblem::AnswersMissingName { .. });
                (w.nameserver, missing)
            })
            .collect();
        let want: Vec<(String, bool)> = (1..=40)
            .flat_map(|n| [true, false].map(|missing| (format!("127.0.0.1:{n}"), missing)))
            .collect();
        assert_eq!(got, want);
        let most = load.lock().unwrap().1;
        // A fixed bound, not the constant: raising the cap must fail here.
        assert!((2..=16).contains(&most), "{most} at once");
    }

    #[test]
    fn nameservers_print_without_the_default_port() {
        let udp = |s: &str| NsAddr::Udp(s.parse().unwrap());
        assert_eq!(nameserver_text(&udp("1.1.1.1:53")), "1.1.1.1");
        assert_eq!(nameserver_text(&udp("127.0.0.1:5353")), "127.0.0.1:5353");
        assert_eq!(
            nameserver_text(&udp("[2606:4700:4700::1111]:53")),
            "2606:4700:4700::1111"
        );
        assert_eq!(
            nameserver_text(&NsAddr::Doh("https://dns.example/dns-query".into())),
            "https://dns.example/dns-query"
        );
    }

    #[test]
    fn warnings_read_as_one_line() {
        let w = |problem| ResolverWarning {
            nameserver: "192.0.2.53".to_string(),
            problem,
        };
        let name = "0123456789abcdef.com".to_string();
        assert_eq!(
            w(ResolverProblem::AnswersMissingName {
                name: name.clone(),
                records: vec!["0.0.0.0".into(), "192.0.2.1".into()],
            })
            .to_string(),
            "192.0.2.53: 0123456789abcdef.com A answered 0.0.0.0;192.0.2.1, but the name does not exist"
        );
        assert_eq!(
            w(ResolverProblem::AnswersMissingName {
                name: name.clone(),
                records: Vec::new(),
            })
            .to_string(),
            "192.0.2.53: 0123456789abcdef.com A got NOERROR, but the name does not exist"
        );
        assert_eq!(
            w(ResolverProblem::MissingNameFailed {
                name,
                error: "All nameservers failed to answer the query.".into(),
            })
            .to_string(),
            "192.0.2.53: 0123456789abcdef.com A did not get NXDOMAIN: All nameservers failed to answer the query."
        );
        assert_eq!(
            w(ResolverProblem::NoNs {
                name: "com".into(),
                error: "The resolution lifetime expired.".into(),
            })
            .to_string(),
            "192.0.2.53: com NS got no answer: The resolution lifetime expired."
        );
    }
}
