//! Permutation generation (upstream `Fuzzer`).

mod edits;
mod fxhash;
mod homoglyph;
mod input;
mod permutation;
mod tables;

use crate::idna;
use crate::tld::{SuffixList, domain_tld_with};
use crate::url::valid_fqdn;
use fxhash::{FxHashMap, FxHashSet};

pub use input::{
    InputError, NotUtf8, parse_dictionary, parse_tld_dictionary, read_dictionary,
    read_tld_dictionary,
};
pub(crate) use permutation::display_order;
pub use permutation::{DnsStatus, Permutation, permutations, sort_permutations};

/// Fuzzers run on a default (or empty) selection, in upstream order.
pub const DEFAULT_FUZZERS: [&str; 14] = [
    "addition",
    "bitsquatting",
    "cyrillic",
    "homoglyph",
    "hyphenation",
    "insertion",
    "omission",
    "plural",
    "repetition",
    "replacement",
    "subdomain",
    "transposition",
    "vowel-swap",
    "dictionary",
];

/// Every fuzzer name, sorted, as upstream prints in its `--fuzzers` error.
pub const ALL_FUZZERS: [&str; 17] = [
    "*original",
    "addition",
    "bitsquatting",
    "cyrillic",
    "dictionary",
    "homoglyph",
    "hyphenation",
    "insertion",
    "omission",
    "plural",
    "repetition",
    "replacement",
    "subdomain",
    "tld-swap",
    "transposition",
    "various",
    "vowel-swap",
];

/// Why a [`Fuzzer`] could not be built.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum FuzzerError {
    /// The registrable label of the domain is not valid IDNA.
    InvalidDomain,
}

impl std::fmt::Display for FuzzerError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            FuzzerError::InvalidDomain => f.write_str("invalid domain name"),
        }
    }
}

impl std::error::Error for FuzzerError {}

/// Upstream `Fuzzer`: generates permutations of one domain.
///
/// Build it with [`Fuzzer::new`], call [`Fuzzer::generate`], then read the
/// candidates with [`Fuzzer::domains`], [`Fuzzer::permutations`] or
/// [`Fuzzer::into_domains`].
pub struct Fuzzer {
    subdomain: String,
    /// The registrable label, decoded to Unicode.
    domain: String,
    tld: String,
    dictionary: Vec<String>,
    tld_dictionary: Vec<String>,
    domains: Vec<Permutation>,
}

/// Insertion-ordered candidate collector implementing the encode-once,
/// first-fuzzer-wins pipeline.
struct Collector<'a> {
    cache: FxHashMap<String, Option<String>>,
    seen: FxHashSet<String>,
    out: &'a mut Vec<Permutation>,
}

impl Collector<'_> {
    /// Append the encoding of `part` to `name`, through the cache unless
    /// `fresh`. `false` if it does not encode.
    fn encode_into(&mut self, part: &str, fresh: bool, name: &mut String) -> bool {
        if fresh {
            if too_long_for_alabel(part) {
                return false;
            }
            return idna::encode(part).is_ok_and(|e| {
                name.push_str(&e);
                true
            });
        }
        if let Some(hit) = self.cache.get(part) {
            return hit.as_deref().is_some_and(|e| {
                name.push_str(e);
                true
            });
        }
        let enc = idna::encode(part).ok();
        let ok = enc.as_deref().is_some_and(|e| {
            name.push_str(e);
            true
        });
        self.cache.insert(part.to_string(), enc);
        ok
    }

    /// Join `parts` with `.` (empty parts skipped, as `filter(None, ..)`),
    /// encode each, and keep the result if it is a valid FQDN and unseen.
    fn add(&mut self, fuzzer: &str, parts: &[&str]) {
        self.add_with(fuzzer, parts, usize::MAX);
    }

    /// `add`, encoding `parts[fresh]` without the cache: an edited label is
    /// rarely seen twice, while the subdomain and suffix repeat every time.
    fn add_with(&mut self, fuzzer: &str, parts: &[&str], fresh: usize) {
        let mut name = String::new();
        for (i, p) in parts.iter().enumerate().filter(|(_, p)| !p.is_empty()) {
            if !name.is_empty() {
                name.push('.');
            }
            if !self.encode_into(p, i == fresh, &mut name) {
                return;
            }
        }
        self.keep(fuzzer, name);
    }

    /// Encode an already joined name as a whole, without dropping empty
    /// labels, and keep it if it is a valid FQDN and unseen.
    fn add_raw(&mut self, fuzzer: &str, joined: &str) {
        if let Ok(name) = idna::encode(joined) {
            self.keep(fuzzer, name);
        }
    }

    /// Make room for `n` more candidates. Homoglyph batches run to tens of
    /// thousands, and `Permutation` is large, so regrowing is costly.
    fn reserve(&mut self, n: usize) {
        self.out.reserve(n);
        self.seen.reserve(n);
    }

    fn keep(&mut self, fuzzer: &str, name: String) {
        if !valid_fqdn(&name) || !self.seen.insert(name.clone()) {
            return;
        }
        self.out.push(Permutation {
            fuzzer: fuzzer.to_string(),
            domain: name,
            ..Permutation::default()
        });
    }
}

/// True when `idna::encode` must fail on `label` for length: it is a single
/// non-ASCII label whose A-label ("xn--", the basic code points, a "-" if
/// there are any, then at least one digit per other code point) exceeds 63
/// octets. Long labels make the homoglyph fuzzer emit hundreds of thousands
/// of these; skipping the full IDNA checks changes nothing but the time.
fn too_long_for_alabel(label: &str) -> bool {
    // The bound is at most 5 + the code point count, which the byte length
    // bounds in turn.
    if label.len() + 5 <= 63
        || label.is_ascii()
        || label.contains(['.', '\u{3002}', '\u{ff0e}', '\u{ff61}'])
    {
        return false;
    }
    let basic = label.chars().filter(char::is_ascii).count();
    let other = label.chars().count() - basic;
    4 + basic + usize::from(basic > 0) + other > 63
}

/// Upstream `Fuzzer._dictionary`.
fn dictionary(domain: &str, words: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for word in words {
        if !(domain.starts_with(word.as_str()) && domain.ends_with(word.as_str())) {
            out.push(format!("{domain}-{word}"));
            out.push(format!("{domain}{word}"));
            out.push(format!("{word}-{domain}"));
            out.push(format!("{word}{domain}"));
        }
    }
    if domain.contains('-') {
        let parts: Vec<&str> = domain.split('-').collect();
        let head = parts[..parts.len() - 1].join("-");
        let tail = parts[1..].join("-");
        for word in words {
            out.push(format!("{head}-{word}"));
            out.push(format!("{word}-{tail}"));
        }
    }
    out
}

impl Fuzzer {
    /// A fuzzer for `domain`, split with the embedded public suffix list.
    ///
    /// `domain` must be a bare host such as [`Url::domain`](crate::Url)
    /// produces (no scheme, credentials, port or path); parse user input
    /// with [`Url::parse`](crate::Url::parse) first. A URL or a path is not
    /// detected as such: it usually fails with
    /// [`FuzzerError::InvalidDomain`], and otherwise yields no candidates or
    /// meaningless ones. `dictionary` feeds the `dictionary` fuzzer and
    /// `tld_dictionary` the `tld-swap` fuzzer.
    ///
    /// Fails if the registrable label does not decode as IDNA.
    pub fn new(
        domain: &str,
        dictionary: &[String],
        tld_dictionary: &[String],
    ) -> Result<Fuzzer, FuzzerError> {
        Self::with_suffix_list(SuffixList::embedded(), domain, dictionary, tld_dictionary)
    }

    /// [`Fuzzer::new`] with a caller-supplied public suffix list. The same
    /// bare-host requirement applies to `domain`.
    pub fn with_suffix_list(
        list: &SuffixList,
        domain: &str,
        dictionary: &[String],
        tld_dictionary: &[String],
    ) -> Result<Fuzzer, FuzzerError> {
        let parts = domain_tld_with(list, domain);
        let label = idna::decode(&parts.domain).map_err(|_| FuzzerError::InvalidDomain)?;
        Ok(Fuzzer {
            subdomain: parts.subdomain,
            domain: label,
            tld: parts.tld,
            dictionary: dictionary.to_vec(),
            tld_dictionary: tld_dictionary.to_vec(),
            domains: Vec::new(),
        })
    }

    /// Edited labels for one fuzzer name.
    fn label_variants(&self, name: &str) -> Vec<String> {
        let d: Vec<char> = self.domain.chars().collect();
        match name {
            "addition" => edits::addition(&d),
            "bitsquatting" => edits::bitsquatting(&d),
            "cyrillic" => edits::cyrillic(&d),
            "homoglyph" => homoglyph::homoglyph(&self.domain, &self.tld),
            "hyphenation" => edits::hyphenation(&d),
            "insertion" => edits::insertion(&d),
            "omission" => edits::omission(&d),
            "plural" => edits::plural(&d),
            "repetition" => edits::repetition(&d),
            "replacement" => edits::replacement(&d),
            "subdomain" => edits::subdomain(&d),
            "transposition" => edits::transposition(&d),
            "vowel-swap" => edits::vowel_swap(&d),
            "dictionary" => dictionary(&self.domain, &self.dictionary),
            _ => Vec::new(),
        }
    }

    /// Run the named fuzzers (all of them when `fuzzers` is empty) and
    /// replace the stored candidates with the result, in generation order.
    /// A name produced by more than one fuzzer is kept for the first.
    ///
    /// Unknown names are ignored, as upstream's `getattr` lookup ignores
    /// missing methods. Callers taking names from users should validate
    /// them against [`ALL_FUZZERS`] first, as the CLI does.
    pub fn generate(&mut self, fuzzers: &[String]) {
        let all = fuzzers.is_empty();
        let wants = |n: &str| all || fuzzers.iter().any(|f| f == n);
        if wants("tld-swap") {
            // `_tld`: list.remove drops the first occurrence, permanently.
            if let Some(i) = self.tld_dictionary.iter().position(|t| *t == self.tld) {
                self.tld_dictionary.remove(i);
            }
        }
        let mut out = Vec::new();
        {
            let mut c = Collector {
                cache: FxHashMap::default(),
                seen: FxHashSet::default(),
                out: &mut out,
            };
            if wants("*original") {
                c.add("*original", &[&self.subdomain, &self.domain, &self.tld]);
            }
            for name in DEFAULT_FUZZERS.iter().filter(|n| wants(n)) {
                let labels = self.label_variants(name);
                c.reserve(labels.len());
                for label in labels {
                    c.add_with(name, &[&self.subdomain, &label, &self.tld], 1);
                }
            }
            let (sub, dom, tld) = (&self.subdomain, &self.domain, &self.tld);
            if wants("tld-swap") {
                for swap in &self.tld_dictionary {
                    c.add("tld-swap", &[sub, dom, swap]);
                }
            }
            if wants("various") {
                if tld.contains('.') {
                    let last = tld.rsplit('.').next().unwrap_or_default();
                    c.add("various", &[sub, dom, last]);
                    c.add("various", &[sub, &format!("{dom}{tld}")]);
                } else {
                    c.add("various", &[sub, &format!("{dom}{tld}"), tld]);
                    if tld != "com" {
                        c.add("various", &[sub, &format!("{dom}-{tld}"), "com"]);
                        c.add("various", &[sub, &format!("{dom}{tld}"), "com"]);
                    }
                }
                if !sub.is_empty() {
                    // Upstream joins these without filter(None), so an empty
                    // tld leaves a trailing dot that fails the FQDN check.
                    let flat = sub.replace('.', "");
                    let dashed = sub.replace('.', "-");
                    c.add_raw("various", &format!("{sub}{dom}.{tld}"));
                    c.add_raw("various", &format!("{flat}{dom}.{tld}"));
                    c.add_raw("various", &format!("{sub}-{dom}.{tld}"));
                    c.add_raw("various", &format!("{dashed}-{dom}.{tld}"));
                }
            }
        }
        self.domains = out;
    }

    /// The candidates from the last [`Fuzzer::generate`], unsorted.
    pub fn domains(&self) -> &[Permutation] {
        &self.domains
    }

    /// Take the candidates from the last [`Fuzzer::generate`], unsorted,
    /// for filling their scanner fields in place.
    pub fn into_domains(self) -> Vec<Permutation> {
        self.domains
    }

    /// Filtered, sorted copy of the candidates; see [`permutations`].
    pub fn permutations(
        &self,
        registered: bool,
        unregistered: bool,
        dns_all: bool,
        unicode: bool,
    ) -> Vec<Permutation> {
        permutations(&self.domains, registered, unregistered, dns_all, unicode)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn length_prefilter_only_rejects_what_idna_rejects() {
        // xorshift64*: labels of 1..=70 code points around the 63-octet
        // boundary, mixing ASCII with the low-delta glyphs homoglyph emits.
        let mut s: u64 = 0x2545_F491_4F6C_DD1D;
        let mut next = || {
            s ^= s >> 12;
            s ^= s << 25;
            s ^= s >> 27;
            s.wrapping_mul(0x2545_F491_4F6C_DD1D)
        };
        let pool: Vec<char> = "abcdefghijklmnopqrstuvwxyz0123456789-àáâãäåéıłøœɑạ"
            .chars()
            .collect();
        let (mut rejected, mut accepted) = (0, 0);
        for _ in 0..20_000 {
            let len = 1 + (next() % 70) as usize;
            let label: String = (0..len)
                .map(|_| pool[(next() as usize) % pool.len()])
                .collect();
            if too_long_for_alabel(&label) {
                rejected += 1;
                assert!(idna::encode(&label).is_err(), "{label}");
            } else if idna::encode(&label).is_ok() {
                accepted += 1;
            }
        }
        assert!(rejected > 1000 && accepted > 1000, "{rejected} {accepted}");
        assert!(!too_long_for_alabel(&format!("{}é", "a".repeat(57))));
        assert!(too_long_for_alabel(&format!("{}é", "a".repeat(58))));
        assert!(!too_long_for_alabel(&"a".repeat(80)));
        assert!(!too_long_for_alabel(&format!("{}.é", "a".repeat(80))));
    }
}
