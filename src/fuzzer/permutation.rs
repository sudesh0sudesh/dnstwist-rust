//! `Permutation` record and the `Fuzzer.permutations` filter/sort step.

use crate::idna;
use std::borrow::Cow;

/// How a scanned row's DNS lookups ended (deviation 20). Upstream has no
/// such field: it is set only by the DNS health handling, never with
/// `strict_parity`, and output formats print it only when asked
/// ([`Format::with_dns_status`](crate::Format::with_dns_status)).
///
/// When the record types disagree, the row gets the first of `Resolved`,
/// `NxDomain`, `NoData`, `Timeout`, `ServFail` that any of its lookups
/// ended with. Lookups the pipeline skips (A/AAAA after an NXDOMAIN on
/// NS, MX when NS gave nothing) do not count.
///
/// With the `serde` feature it serializes as its [`as_str`](Self::as_str)
/// name.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize),
    serde(rename_all = "snake_case")
)]
pub enum DnsStatus {
    /// Some `dns_*` field holds a real answer.
    Resolved,
    /// NXDOMAIN.
    NxDomain,
    /// Only NoAnswer or YXDOMAIN: the name exists but has none of the
    /// records asked for.
    NoData,
    /// The resolution lifetime ran out (the field is absent).
    Timeout,
    /// Every resolver failed (`!ServFail`).
    ServFail,
    /// The row never finished because of a DNS outage or the outage
    /// budget; its `dns_*` fields are cleared.
    NotScanned,
}

impl DnsStatus {
    /// The snake_case name: `resolved`, `nx_domain`, `no_data`, `timeout`,
    /// `serv_fail` or `not_scanned`.
    pub fn as_str(self) -> &'static str {
        match self {
            DnsStatus::Resolved => "resolved",
            DnsStatus::NxDomain => "nx_domain",
            DnsStatus::NoData => "no_data",
            DnsStatus::Timeout => "timeout",
            DnsStatus::ServFail => "serv_fail",
            DnsStatus::NotScanned => "not_scanned",
        }
    }

    /// The more telling of two lookup outcomes, by the precedence above.
    /// `NotScanned` is never a lookup outcome and loses to everything.
    pub(crate) fn max(self, other: DnsStatus) -> DnsStatus {
        let rank = |s: DnsStatus| match s {
            DnsStatus::Resolved => 5,
            DnsStatus::NxDomain => 4,
            DnsStatus::NoData => 3,
            DnsStatus::Timeout => 2,
            DnsStatus::ServFail => 1,
            DnsStatus::NotScanned => 0,
        };
        if rank(other) > rank(self) {
            other
        } else {
            self
        }
    }
}

/// One candidate domain, and the scanner results for it once scanned.
///
/// The optional fields mirror upstream's per-domain dict: `None` means the
/// key is absent, which is how upstream tells "not scanned" or "no answer"
/// apart from an empty result.
///
/// With the `serde` feature, `Permutation` is `Serialize` as upstream's
/// dict: the field names as here and absent (`None`) fields left out.
/// `dns_status`, `wildcard`, `dns_spf`, `dns_dmarc` and `dns_caa`, which
/// upstream does not have, are left out too unless set (`dns_status` never
/// with `strict_parity`, `wildcard` only with `ScanOptions::wildcard_check`,
/// the last three only with `ScanOptions::extra_dns`). Key order follows the struct, not upstream's sorted
/// `json.dumps`; [`Format::json`](crate::Format::json) remains the
/// byte-exact rendering.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
pub struct Permutation {
    /// Name of the fuzzer that produced the domain, e.g. `addition`.
    pub fuzzer: String,
    /// The candidate domain, in ASCII (punycode) form unless decoded for
    /// display.
    pub domain: String,
    /// IPv4 addresses (A records).
    #[cfg_attr(feature = "serde", serde(skip_serializing_if = "Option::is_none"))]
    pub dns_a: Option<Vec<String>>,
    /// IPv6 addresses (AAAA records).
    #[cfg_attr(feature = "serde", serde(skip_serializing_if = "Option::is_none"))]
    pub dns_aaaa: Option<Vec<String>>,
    /// Name servers (NS records).
    #[cfg_attr(feature = "serde", serde(skip_serializing_if = "Option::is_none"))]
    pub dns_ns: Option<Vec<String>>,
    /// Mail exchangers (MX records).
    #[cfg_attr(feature = "serde", serde(skip_serializing_if = "Option::is_none"))]
    pub dns_mx: Option<Vec<String>>,
    /// SPF records (TXT at the domain starting with `v=spf1`), as text,
    /// sorted (deviation 36): set only by
    /// [`ScanOptions::extra_dns`](crate::ScanOptions::extra_dns), on
    /// registered rows that have one. Not an upstream field: it does not
    /// count for [`is_registered`](Self::is_registered) and `--all`'s
    /// truncation leaves it whole.
    #[cfg_attr(feature = "serde", serde(skip_serializing_if = "Option::is_none"))]
    pub dns_spf: Option<Vec<String>>,
    /// DMARC records (TXT at `_dmarc.<domain>`), as text, sorted
    /// (deviation 36); set like [`dns_spf`](Self::dns_spf).
    #[cfg_attr(feature = "serde", serde(skip_serializing_if = "Option::is_none"))]
    pub dns_dmarc: Option<Vec<String>>,
    /// CAA records, as `<flags> <tag> "<value>"`, sorted (deviation 36);
    /// set like [`dns_spf`](Self::dns_spf).
    #[cfg_attr(feature = "serde", serde(skip_serializing_if = "Option::is_none"))]
    pub dns_caa: Option<Vec<String>>,
    /// GeoIP country of the first A record.
    #[cfg_attr(feature = "serde", serde(skip_serializing_if = "Option::is_none"))]
    pub geoip: Option<String>,
    /// HTTP `Server` banner.
    #[cfg_attr(feature = "serde", serde(skip_serializing_if = "Option::is_none"))]
    pub banner_http: Option<String>,
    /// SMTP greeting banner.
    #[cfg_attr(feature = "serde", serde(skip_serializing_if = "Option::is_none"))]
    pub banner_smtp: Option<String>,
    /// Whether the mail server accepts mail for any recipient.
    #[cfg_attr(feature = "serde", serde(skip_serializing_if = "Option::is_none"))]
    pub mx_spy: Option<bool>,
    /// ssdeep similarity to the original page, in percent.
    #[cfg_attr(feature = "serde", serde(skip_serializing_if = "Option::is_none"))]
    pub ssdeep: Option<i64>,
    /// TLSH similarity to the original page, in percent.
    #[cfg_attr(feature = "serde", serde(skip_serializing_if = "Option::is_none"))]
    pub tlsh: Option<i64>,
    /// Perceptual hash similarity of the screenshot, in percent.
    #[cfg_attr(feature = "serde", serde(skip_serializing_if = "Option::is_none"))]
    pub phash: Option<i64>,
    /// Registrar from RDAP/WHOIS.
    #[cfg_attr(feature = "serde", serde(skip_serializing_if = "Option::is_none"))]
    pub whois_registrar: Option<String>,
    /// Creation date from RDAP/WHOIS.
    #[cfg_attr(feature = "serde", serde(skip_serializing_if = "Option::is_none"))]
    pub whois_created: Option<String>,
    /// How the row's DNS lookups ended (deviation 20); `None` before a
    /// scan, with `strict_parity`, or when processing the row failed. Not
    /// an upstream field: it does not count for
    /// [`is_registered`](Self::is_registered).
    #[cfg_attr(feature = "serde", serde(skip_serializing_if = "Option::is_none"))]
    pub dns_status: Option<DnsStatus>,
    /// Whether a random sibling of the domain resolves, so its parent
    /// answers any name (deviation 29): set only by
    /// [`ScanOptions::wildcard_check`](crate::ScanOptions::wildcard_check),
    /// on registered rows whose probe got NOERROR (`true`) or NXDOMAIN
    /// (`false`). Not an upstream field: it does not count for
    /// [`is_registered`](Self::is_registered), and output formats print it
    /// only when asked ([`Format::with_wildcard`](crate::Format::with_wildcard)).
    #[cfg_attr(feature = "serde", serde(skip_serializing_if = "Option::is_none"))]
    pub wildcard: Option<bool>,
}

impl Permutation {
    /// A row with only `fuzzer` and `domain` set.
    pub fn new(fuzzer: &str, domain: &str) -> Self {
        Self {
            fuzzer: fuzzer.to_string(),
            domain: domain.to_string(),
            ..Self::default()
        }
    }

    /// Whether any scanner field is present. Mirrors Python's
    /// `len(self) > 2`.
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

    /// The display-order key: `(fuzzer, first A record + domain)` for a
    /// registered row, `(fuzzer, domain)` otherwise.
    #[doc(hidden)]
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

/// Sort rows into dnstwist's display order: by fuzzer name, then by domain
/// (prefixed with the first A record for registered rows). The sort is
/// stable, so rows with equal keys keep their relative order.
pub fn sort_permutations(rows: &mut [Permutation]) {
    let order = display_order(rows);
    // Apply the permutation in place, one cycle at a time: position `i`
    // takes the row at `order[i]`.
    let mut done = vec![false; rows.len()];
    for start in 0..rows.len() {
        let mut i = start;
        while !done[i] {
            done[i] = true;
            let j = order[i];
            if j == start {
                break;
            }
            rows.swap(i, j);
            i = j;
        }
    }
}

/// Indices of `rows` in [`sort_permutations`] order: the order of a stable
/// sort on [`Permutation::sort_key`], without an owned key per row. The
/// fuzzer name becomes its rank among the distinct names (ranks compare as
/// the names do), the second element is borrowed for unregistered rows,
/// and ties fall back to the index, which makes the unstable sort stable.
pub(crate) fn display_order(rows: &[Permutation]) -> Vec<usize> {
    let mut names: Vec<&str> = Vec::new();
    for r in rows {
        if names.last() != Some(&r.fuzzer.as_str()) {
            names.push(&r.fuzzer);
        }
    }
    names.sort_unstable();
    names.dedup();
    let mut keys: Vec<(usize, Cow<'_, str>, usize)> = Vec::with_capacity(rows.len());
    let mut prev: Option<(&str, usize)> = None;
    for (i, r) in rows.iter().enumerate() {
        let rank = match prev {
            Some((name, rank)) if name == r.fuzzer => rank,
            _ => {
                let rank = names.binary_search(&r.fuzzer.as_str()).unwrap_or(0);
                prev = Some((&r.fuzzer, rank));
                rank
            }
        };
        let second = if r.is_registered() {
            Cow::Owned(r.sort_key().1)
        } else {
            Cow::Borrowed(r.domain.as_str())
        };
        keys.push((rank, second, i));
    }
    keys.sort_unstable();
    keys.into_iter().map(|(_, _, i)| i).collect()
}

/// Upstream `Fuzzer.permutations`: filter `rows` by registration state,
/// keep only the first DNS record of each kind unless `dns_all`, decode
/// domains to Unicode if `unicode`, and return them sorted (see
/// [`sort_permutations`]). With both or neither of `registered` and
/// `unregistered`, every row is kept.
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
    sort_permutations(&mut out);
    out
}
