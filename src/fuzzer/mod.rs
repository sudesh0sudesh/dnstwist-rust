//! Permutation generation (upstream `Fuzzer`).

mod edits;
pub mod permutation;
mod tables;

use crate::idna;
use crate::tld::{SuffixList, domain_tld_with};
use crate::url::valid_fqdn;
use std::collections::{HashMap, HashSet};

pub use permutation::{Permutation, permutations};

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

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FuzzerError {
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

pub struct Fuzzer {
    subdomain: String,
    /// The registrable label, decoded to Unicode.
    domain: String,
    tld: String,
    #[allow(dead_code)] // Task 7
    dictionary: Vec<String>,
    #[allow(dead_code)] // Task 7
    tld_dictionary: Vec<String>,
    domains: Vec<Permutation>,
}

/// Insertion-ordered candidate collector implementing the encode-once,
/// first-fuzzer-wins pipeline.
struct Collector<'a> {
    cache: HashMap<String, Option<String>>,
    seen: HashSet<String>,
    out: &'a mut Vec<Permutation>,
}

impl Collector<'_> {
    fn encode(&mut self, part: &str) -> Option<String> {
        if let Some(hit) = self.cache.get(part) {
            return hit.clone();
        }
        let enc = idna::encode(part).ok();
        self.cache.insert(part.to_string(), enc.clone());
        enc
    }

    /// Join `parts` with `.` (empty parts skipped, as `filter(None, ..)`),
    /// encode each, and keep the result if it is a valid FQDN and unseen.
    fn add(&mut self, fuzzer: &str, parts: &[&str]) {
        let mut encoded = Vec::with_capacity(parts.len());
        for p in parts.iter().filter(|p| !p.is_empty()) {
            match self.encode(p) {
                Some(e) => encoded.push(e),
                None => return,
            }
        }
        let name = encoded.join(".");
        if !valid_fqdn(&name) || !self.seen.insert(name.clone()) {
            return;
        }
        self.out.push(Permutation::new(fuzzer, &name));
    }
}

impl Fuzzer {
    pub fn new(
        domain: &str,
        dictionary: &[String],
        tld_dictionary: &[String],
    ) -> Result<Fuzzer, FuzzerError> {
        Self::with_suffix_list(SuffixList::embedded(), domain, dictionary, tld_dictionary)
    }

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
            "homoglyph" => Vec::new(), // Task 7
            "hyphenation" => edits::hyphenation(&d),
            "insertion" => edits::insertion(&d),
            "omission" => edits::omission(&d),
            "plural" => edits::plural(&d),
            "repetition" => edits::repetition(&d),
            "replacement" => edits::replacement(&d),
            "subdomain" => edits::subdomain(&d),
            "transposition" => edits::transposition(&d),
            "vowel-swap" => edits::vowel_swap(&d),
            "dictionary" => Vec::new(), // Task 7
            _ => Vec::new(),
        }
    }

    pub fn generate(&mut self, fuzzers: &[String]) {
        let all = fuzzers.is_empty();
        let wants = |n: &str| all || fuzzers.iter().any(|f| f == n);
        let mut out = Vec::new();
        {
            let mut c = Collector {
                cache: HashMap::new(),
                seen: HashSet::new(),
                out: &mut out,
            };
            if wants("*original") {
                c.add("*original", &[&self.subdomain, &self.domain, &self.tld]);
            }
            for name in DEFAULT_FUZZERS.iter().filter(|n| wants(n)) {
                for label in self.label_variants(name) {
                    c.add(name, &[&self.subdomain, &label, &self.tld]);
                }
            }
            if wants("tld-swap") {
                // Task 7
            }
            if wants("various") {
                // Task 7
            }
        }
        self.domains = out;
    }

    pub fn domains(&self) -> &[Permutation] {
        &self.domains
    }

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
