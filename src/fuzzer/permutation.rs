//! `Permutation` record and the `Fuzzer.permutations` filter/sort step.

use crate::idna;

/// One candidate domain, and the scanner results for it once scanned.
///
/// The optional fields mirror upstream's per-domain dict: `None` means the
/// key is absent, which is how upstream tells "not scanned" or "no answer"
/// apart from an empty result.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Permutation {
    /// Name of the fuzzer that produced the domain, e.g. `addition`.
    pub fuzzer: String,
    /// The candidate domain, in ASCII (punycode) form unless decoded for
    /// display.
    pub domain: String,
    /// IPv4 addresses (A records).
    pub dns_a: Option<Vec<String>>,
    /// IPv6 addresses (AAAA records).
    pub dns_aaaa: Option<Vec<String>>,
    /// Name servers (NS records).
    pub dns_ns: Option<Vec<String>>,
    /// Mail exchangers (MX records).
    pub dns_mx: Option<Vec<String>>,
    /// GeoIP country of the first A record.
    pub geoip: Option<String>,
    /// HTTP `Server` banner.
    pub banner_http: Option<String>,
    /// SMTP greeting banner.
    pub banner_smtp: Option<String>,
    /// Whether the mail server accepts mail for any recipient.
    pub mx_spy: Option<bool>,
    /// ssdeep similarity to the original page, in percent.
    pub ssdeep: Option<i64>,
    /// TLSH similarity to the original page, in percent.
    pub tlsh: Option<i64>,
    /// Perceptual hash similarity of the screenshot, in percent.
    pub phash: Option<i64>,
    /// Registrar from RDAP/WHOIS.
    pub whois_registrar: Option<String>,
    /// Creation date from RDAP/WHOIS.
    pub whois_created: Option<String>,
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

    /// [`Permutation::sort_key`] with an owned first element, for
    /// `sort_by_cached_key`.
    pub(crate) fn owned_sort_key(&self) -> (String, String) {
        let (fuzzer, second) = self.sort_key();
        (fuzzer.to_string(), second)
    }
}

/// Sort rows into dnstwist's display order: by fuzzer name, then by domain
/// (prefixed with the first A record for registered rows). The sort is
/// stable, so rows with equal keys keep their relative order.
pub fn sort_permutations(rows: &mut [Permutation]) {
    rows.sort_by_cached_key(Permutation::owned_sort_key);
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
