//! `Permutation` record and the `Fuzzer.permutations` filter/sort step.

use crate::idna;
use std::cmp::Ordering;

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Permutation {
    pub fuzzer: String,
    pub domain: String,
    pub dns_a: Option<Vec<String>>,
    pub dns_aaaa: Option<Vec<String>>,
    pub dns_ns: Option<Vec<String>>,
    pub dns_mx: Option<Vec<String>>,
    pub geoip: Option<String>,
    pub banner_http: Option<String>,
    pub banner_smtp: Option<String>,
    pub mx_spy: Option<bool>,
    pub ssdeep: Option<i64>,
    pub tlsh: Option<i64>,
    pub phash: Option<i64>,
    pub whois_registrar: Option<String>,
    pub whois_created: Option<String>,
}

impl Permutation {
    pub fn new(fuzzer: &str, domain: &str) -> Self {
        Self {
            fuzzer: fuzzer.to_string(),
            domain: domain.to_string(),
            ..Self::default()
        }
    }

    /// Mirrors Python's `len(self) > 2`: any scanner field present counts.
    pub fn is_registered(&self) -> bool {
        self.dns_a.is_some()
            || self.dns_aaaa.is_some()
            || self.dns_ns.is_some()
            || self.dns_mx.is_some()
            || self.geoip.is_some()
            || self.banner_http.is_some()
            || self.banner_smtp.is_some()
            || self.mx_spy.is_some()
            || self.ssdeep.is_some()
            || self.tlsh.is_some()
            || self.phash.is_some()
            || self.whois_registrar.is_some()
            || self.whois_created.is_some()
    }

    pub fn sort_key(&self) -> (&str, String) {
        let second = if self.is_registered() {
            let a = self
                .dns_a
                .as_ref()
                .and_then(|v| v.first())
                .map_or("", String::as_str);
            format!("{a}{}", self.domain)
        } else {
            self.domain.clone()
        };
        (self.fuzzer.as_str(), second)
    }
}

impl PartialOrd for Permutation {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Orders by `sort_key()` only. This is a display-order key, not equality:
/// two permutations that compare `Equal` may differ in other fields, so never
/// use `Permutation` in a `BTreeSet`/`BTreeMap` or dedup by `Ord`.
impl Ord for Permutation {
    fn cmp(&self, other: &Self) -> Ordering {
        self.sort_key().cmp(&other.sort_key())
    }
}

pub fn permutations(
    rows: &[Permutation],
    registered: bool,
    unregistered: bool,
    dns_all: bool,
    unicode: bool,
) -> Vec<Permutation> {
    let mut out: Vec<Permutation> = rows
        .iter()
        .filter(|x| {
            if registered && !unregistered {
                x.is_registered()
            } else if unregistered && !registered {
                !x.is_registered()
            } else {
                true
            }
        })
        .cloned()
        .collect();
    for x in &mut out {
        if !dns_all && x.is_registered() {
            for v in [&mut x.dns_ns, &mut x.dns_a, &mut x.dns_aaaa, &mut x.dns_mx]
                .into_iter()
                .flatten()
            {
                v.truncate(1);
            }
        }
        if unicode && let Ok(d) = idna::decode(&x.domain) {
            x.domain = d;
        }
    }
    out.sort_by_cached_key(|p| {
        let (fuzzer, second) = p.sort_key();
        (fuzzer.to_string(), second)
    });
    out
}
