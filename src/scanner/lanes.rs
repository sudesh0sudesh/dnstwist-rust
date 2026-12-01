//! The workers' resolvers: a [`ResolverPool`] hands each worker its
//! [`DnsLane`]s, which resolve through the scan's health layer.

use super::CancelToken;
use super::dns::resolver::{Answer, RType, ResolveError, Resolver};
use super::health::{Health, Tag};
use std::sync::Arc;

/// Where the workers get their resolvers: clones of one
/// upstream-configured resolver, each tied to the scan's health layer.
pub(crate) struct ResolverPool {
    pub(super) template: Resolver,
}

impl ResolverPool {
    pub(super) fn new(template: Resolver) -> ResolverPool {
        ResolverPool { template }
    }

    /// A worker's own handle. Each one has its own resolver, so a seeded
    /// shuffle draws a reproducible sequence per lane instead of
    /// interleaving across threads.
    pub(super) fn lane(&self, health: Option<Arc<Health>>) -> DnsLane {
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
    pub(super) fn resolve(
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
    pub(super) fn resolve_unobserved(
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
pub(super) struct Lanes {
    pub(super) main: DnsLane,
    pub(super) aaaa: DnsLane,
    pub(super) mx: DnsLane,
}
