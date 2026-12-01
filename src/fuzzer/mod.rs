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
use std::fmt;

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

/// Fuzzers upstream lacks (Plan 4, algorithm review items 1 and 4). They
/// run only when named: an empty selection, which runs every upstream
/// fuzzer, leaves them out, so the default output stays upstream's.
///
/// - `tld-typo`: typos of the last suffix label (omission, transposition,
///   keyboard replacement, bitsquatting, vowel swap, repetition, keyboard
///   insertion), kept only when the result is an ICANN TLD of the suffix
///   list (a single-label suffix: `github.com` gives `github.co`,
///   `github.cm`, `github.om`, `github.cam`, `github.bom`) or an ICANN
///   public suffix (a longer one: `com.au` gives `com.ai`). A suffix list
///   without the PSL's ICANN section markers gives none.
/// - `brand-tld`: the suffix folded into the label, `label-suffix` on
///   `.com`, `.net` and `.org` and `labelsuffix` on `.net` and `.org`,
///   with the suffix's dots turned into `-` or dropped (`github.com` gives
///   `github-com.net` and `githubcom.org`).
pub const OPT_IN_FUZZERS: [&str; 2] = ["tld-typo", "brand-tld"];

/// How much of upstream's homoglyph output [`Fuzzer::generate`] keeps
/// (Plan 4, user decision U-D4, deviation 28; CLI `--homoglyph-mode`).
///
/// Upstream substitutes glyphs in two passes: once over the label, then
/// again over every first-pass result.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[non_exhaustive]
pub enum HomoglyphMode {
    /// Upstream's output, unchanged (the default).
    #[default]
    Normal,
    /// Keep a second-pass result only when it has at most one non-ASCII
    /// character; first-pass results are all kept. About 4 to 5 times
    /// fewer homoglyph rows (github.com: 531 instead of 2,293).
    ///
    /// **This mode can miss registered domains.** On the algorithm
    /// review's data it lost 7 of 489 registered lookalikes, all with two
    /// or more diacritics. Use it for triage and large batches, not to
    /// monitor a high-value brand.
    Fast,
}

impl HomoglyphMode {
    /// The CLI name: `normal` or `fast`.
    pub fn as_str(self) -> &'static str {
        match self {
            HomoglyphMode::Normal => "normal",
            HomoglyphMode::Fast => "fast",
        }
    }
}

impl fmt::Display for HomoglyphMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A name other than `normal` or `fast` (case-sensitive, as argparse's
/// `choices` are).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnknownHomoglyphMode;

impl fmt::Display for UnknownHomoglyphMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("homoglyph mode must be normal or fast")
    }
}

impl std::error::Error for UnknownHomoglyphMode {}

impl std::str::FromStr for HomoglyphMode {
    type Err = UnknownHomoglyphMode;

    fn from_str(s: &str) -> Result<HomoglyphMode, UnknownHomoglyphMode> {
        match s {
            "normal" => Ok(HomoglyphMode::Normal),
            "fast" => Ok(HomoglyphMode::Fast),
            _ => Err(UnknownHomoglyphMode),
        }
    }
}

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
    /// `tld-typo`'s suffixes, worked out while the suffix list is at hand.
    tld_typos: Vec<String>,
    homoglyph_mode: HomoglyphMode,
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

    /// `add_with(fuzzer, &[sub, label, tld], 1)` for each of `labels`, in
    /// order. The subdomain and suffix are encoded once. Encoding a label
    /// and checking the name are pure, so a batch of [`PARALLEL_MIN`] or
    /// more labels runs them on up to `workers` threads, over contiguous
    /// chunks joined back in order. The first-wins dedup stays sequential,
    /// so the kept rows and their order are those of the one-by-one loop.
    fn add_labels(
        &mut self,
        fuzzer: &str,
        sub: &str,
        labels: &[String],
        tld: &str,
        workers: usize,
    ) {
        let mut sub_enc = String::new();
        if !sub.is_empty() && !self.encode_into(sub, false, &mut sub_enc) {
            return;
        }
        let mut tld_enc = String::new();
        if !tld.is_empty() && !self.encode_into(tld, false, &mut tld_enc) {
            return;
        }
        // The name `add_with` builds: empty parts skipped, as
        // `filter(None, ..)` does, then the FQDN check.
        let build = |label: &String| -> Option<String> {
            let mut name = String::with_capacity(sub_enc.len() + label.len() + tld_enc.len() + 16);
            name.push_str(&sub_enc);
            if !label.is_empty() {
                if too_long_for_alabel(label) {
                    return None;
                }
                let enc = idna::encode(label).ok()?;
                if !name.is_empty() {
                    name.push('.');
                }
                name.push_str(&enc);
            }
            if !tld.is_empty() {
                if !name.is_empty() {
                    name.push('.');
                }
                name.push_str(&tld_enc);
            }
            valid_fqdn(&name).then_some(name)
        };
        let names: Vec<Option<String>> = if labels.len() < PARALLEL_MIN || workers < 2 {
            labels.iter().map(build).collect()
        } else {
            let build = &build;
            std::thread::scope(|s| {
                let handles: Vec<_> = labels
                    .chunks(labels.len().div_ceil(workers))
                    .map(|chunk| s.spawn(move || chunk.iter().map(build).collect::<Vec<_>>()))
                    .collect();
                handles
                    .into_iter()
                    .flat_map(|h| h.join().unwrap_or_else(|e| std::panic::resume_unwind(e)))
                    .collect()
            })
        };
        self.reserve(labels.len());
        for name in names.into_iter().flatten() {
            if self.seen.insert(name.clone()) {
                self.out.push(Permutation {
                    fuzzer: fuzzer.to_string(),
                    domain: name,
                    ..Permutation::default()
                });
            }
        }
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

/// Label batches at least this long are encoded on worker threads.
const PARALLEL_MIN: usize = 4096;

/// Worker threads for a large label batch.
fn label_workers() -> usize {
    std::thread::available_parallelism().map_or(1, |n| n.get().min(8))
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

/// The `tld-typo` suffixes for `tld`: each edit of its last label that
/// is an ICANN TLD (single-label `tld`) or makes an ICANN public suffix
/// (longer `tld`), once each, in edit order. An edit under which `domain`
/// (the registrable label) would itself be a public suffix is left out:
/// `*.er` makes `example.er` one, so nobody can register it.
fn tld_typos(list: &SuffixList, domain: &str, tld: &str) -> Vec<String> {
    let (head, last) = match tld.rsplit_once('.') {
        Some((head, last)) => (Some(head), last),
        None => (None, tld),
    };
    let d: Vec<char> = last.chars().collect();
    let variants = [
        edits::omission(&d),
        edits::transposition(&d),
        edits::replacement(&d),
        edits::bitsquatting(&d),
        edits::vowel_swap(&d),
        edits::repetition(&d),
        edits::insertion(&d),
    ];
    let mut out: Vec<String> = Vec::new();
    for edit in variants.into_iter().flatten() {
        if edit == last || edit.is_empty() {
            continue;
        }
        let suffix = match head {
            Some(head) => format!("{head}.{edit}"),
            None => edit,
        };
        let real = match head {
            Some(_) => list.is_icann_suffix(&suffix),
            None => list.is_icann_tld(&suffix),
        };
        let registrable = !list.is_icann_suffix(&format!("{domain}.{suffix}"));
        if real && registrable && !out.contains(&suffix) {
            out.push(suffix);
        }
    }
    out
}

/// `brand-tld`'s `(label, suffix)` pairs for `domain` and `tld`.
fn brand_tld(domain: &str, tld: &str) -> Vec<(String, &'static str)> {
    let dashed = format!("{domain}-{}", tld.replace('.', "-"));
    let joined = format!("{domain}{}", tld.replace('.', ""));
    let mut out: Vec<(String, &'static str)> =
        ["com", "net", "org"].map(|t| (dashed.clone(), t)).into();
    out.extend(["net", "org"].map(|t| (joined.clone(), t)));
    out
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
        let tld_typos = tld_typos(list, &parts.domain, &parts.tld);
        Ok(Fuzzer {
            subdomain: parts.subdomain,
            domain: label,
            tld: parts.tld,
            dictionary: dictionary.to_vec(),
            tld_dictionary: tld_dictionary.to_vec(),
            tld_typos,
            homoglyph_mode: HomoglyphMode::Normal,
            domains: Vec::new(),
        })
    }

    /// Set the homoglyph fuzzer's mode for later [`Fuzzer::generate`]
    /// calls; [`HomoglyphMode::Normal`] (upstream's output) until set.
    /// [`HomoglyphMode::Fast`] can miss registered domains.
    pub fn set_homoglyph_mode(&mut self, mode: HomoglyphMode) {
        self.homoglyph_mode = mode;
    }

    /// The homoglyph fuzzer's mode.
    pub fn homoglyph_mode(&self) -> HomoglyphMode {
        self.homoglyph_mode
    }

    /// Edited labels for one fuzzer name.
    fn label_variants(&self, name: &str) -> Vec<String> {
        let d: Vec<char> = self.domain.chars().collect();
        match name {
            "addition" => edits::addition(&d),
            "bitsquatting" => edits::bitsquatting(&d),
            "cyrillic" => edits::cyrillic(&d),
            "homoglyph" => homoglyph::homoglyph(
                &self.domain,
                &self.tld,
                self.homoglyph_mode == HomoglyphMode::Fast,
            ),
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
    /// The [`OPT_IN_FUZZERS`] run only when named; an empty `fuzzers` does
    /// not include them. Their rows follow upstream's fuzzers', so a name
    /// they share with one keeps that fuzzer's label.
    ///
    /// Unknown names are ignored, as upstream's `getattr` lookup ignores
    /// missing methods. Callers taking names from users should validate
    /// them against [`ALL_FUZZERS`] and [`OPT_IN_FUZZERS`] first, as the
    /// CLI does.
    ///
    /// Large label batches (the homoglyph fuzzer's, mainly) are encoded on
    /// short-lived scoped threads, up to `min(8, available_parallelism)`,
    /// which have all finished when this returns. The result does not
    /// depend on the thread count.
    pub fn generate(&mut self, fuzzers: &[String]) {
        self.generate_with(fuzzers, label_workers());
    }

    /// [`Fuzzer::generate`] with label batches encoded on up to `workers`
    /// threads.
    fn generate_with(&mut self, fuzzers: &[String], workers: usize) {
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
                c.add_labels(name, &self.subdomain, &labels, &self.tld, workers);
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
            let named = |n: &str| fuzzers.iter().any(|f| f == n);
            if named("tld-typo") {
                for typo in &self.tld_typos {
                    c.add("tld-typo", &[sub, dom, typo]);
                }
            }
            if named("brand-tld") {
                for (label, suffix) in brand_tld(dom, tld) {
                    c.add("brand-tld", &[sub, &label, suffix]);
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

    fn collector(out: &mut Vec<Permutation>) -> Collector<'_> {
        Collector {
            cache: FxHashMap::default(),
            seen: FxHashSet::default(),
            out,
        }
    }

    /// The rows of the one-by-one loop `add_labels` replaces.
    fn serial(batches: &[(&str, &str, Vec<String>, &str)]) -> Vec<Permutation> {
        let mut out = Vec::new();
        let mut c = collector(&mut out);
        for (fuzzer, sub, labels, tld) in batches {
            for label in labels {
                c.add_with(fuzzer, &[sub, label, tld], 1);
            }
        }
        out
    }

    fn batched(batches: &[(&str, &str, Vec<String>, &str)], workers: usize) -> Vec<Permutation> {
        let mut out = Vec::new();
        let mut c = collector(&mut out);
        for (fuzzer, sub, labels, tld) in batches {
            c.add_labels(fuzzer, sub, labels, tld, workers);
        }
        out
    }

    fn assert_same(batches: &[(&str, &str, Vec<String>, &str)], workers: &[usize]) {
        let want = serial(batches);
        for &w in workers {
            assert_eq!(batched(batches, w), want, "{w} workers");
        }
    }

    /// Every fuzzer's label batch, through one collector as `generate`
    /// runs them, for 1, 2, 3 and many workers.
    #[test]
    fn add_labels_keeps_serial_rows_and_order() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        let english = read_dictionary(&root.join("dictionaries/english.dict")).unwrap();
        for (domain, dict) in [
            ("internationalbusinessmachines.com", &[][..]),
            ("internationalbusinessmachines.com", &english[..]),
            ("www.paypal.co.uk", &english[..]),
        ] {
            let f = Fuzzer::new(domain, dict, &[]).unwrap();
            let batches: Vec<_> = DEFAULT_FUZZERS
                .iter()
                .map(|n| {
                    (
                        *n,
                        f.subdomain.as_str(),
                        f.label_variants(n),
                        f.tld.as_str(),
                    )
                })
                .collect();
            let large = batches.iter().any(|b| b.2.len() >= PARALLEL_MIN);
            assert_eq!(large, domain.starts_with("intern"), "{domain}");
            assert_same(&batches, &[1, 2, 3, 8, 13]);
        }
    }

    /// `generate` is the same for any worker count.
    #[test]
    fn generate_is_independent_of_worker_count() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        let english = read_dictionary(&root.join("dictionaries/english.dict")).unwrap();
        let tlds = read_tld_dictionary(&root.join("dictionaries/common_tlds.dict")).unwrap();
        let run = |workers| {
            let mut f = Fuzzer::new("internationalbusinessmachines.com", &english, &tlds).unwrap();
            f.generate_with(&[], workers);
            f.into_domains()
        };
        let want = run(1);
        assert_eq!(want.len(), 65_779);
        for w in [2, 3, 8] {
            assert_eq!(run(w), want, "{w} workers");
        }
    }

    #[test]
    fn add_labels_edge_cases() {
        let s = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<_>>();
        let bad = "xn--a";
        assert!(idna::encode(bad).is_err());
        let long_uni = format!("{}\u{e9}", "a".repeat(60));
        assert!(too_long_for_alabel(&long_uni));
        let labels = s(&[
            "",
            "a",
            "",
            "b",
            "a",
            bad,
            &"a".repeat(64),
            &long_uni,
            "\u{e9}",
        ]);
        // An empty label with a subdomain joins as `sub.tld`; duplicates and
        // labels that fail to encode or exceed 63 octets drop out.
        assert_same(&[("x", "www", labels.clone(), "com")], &[1, 2, 3]);
        assert_same(&[("x", "", labels.clone(), "com")], &[1, 2]);
        assert_same(&[("x", "www", labels.clone(), "")], &[1, 2]);
        // A subdomain or suffix that does not encode keeps no rows.
        assert!(batched(&[("x", bad, labels.clone(), "com")], 2).is_empty());
        assert!(batched(&[("x", "www", labels.clone(), bad)], 2).is_empty());
        assert_same(&[("x", bad, labels.clone(), "com")], &[1]);
        assert_same(&[("x", "www", labels, bad)], &[1]);
        // Batches either side of the parallel threshold, with duplicates
        // and rejects spread through them.
        for n in [PARALLEL_MIN - 1, PARALLEL_MIN, PARALLEL_MIN + 1] {
            let labels: Vec<String> = (0..n)
                .map(|i| match i % 5 {
                    0 => format!("d{}", i % 97),
                    1 => format!("{}\u{e9}{i}", "a".repeat(i % 70)),
                    2 => String::new(),
                    _ => format!("l{i}\u{430}"),
                })
                .collect();
            assert_same(&[("y", "sub", labels, "co.uk")], &[1, 2, 3, 8]);
        }
    }
}
