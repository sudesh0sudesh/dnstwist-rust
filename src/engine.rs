mod expanded;
mod tables;

use crate::{
    Result,
    input::bounded,
    name::{Name, public_suffix},
};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;

pub(crate) const EXPANDED_WORK_LIMIT: usize = 65_536;
const MAX_ATTEMPTS: usize = 16_384;
const MAX_DICT_BYTES: usize = 64 * 1024;
const MAX_DICT_ENTRIES: usize = 512;
const MAX_SUFFIX_BYTES: usize = 16 * 1024;
const MAX_SUFFIX_ENTRIES: usize = 128;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, clap::ValueEnum)]
pub enum Profile {
    #[default]
    #[value(name = "offline-edits-v1")]
    V1,
    #[value(name = "offline-edits-v2")]
    V2,
}

impl Profile {
    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::V1 => "offline-edits-v1",
            Self::V2 => "offline-edits-v2",
        }
    }

    pub(crate) fn modes(self) -> &'static [Mode] {
        match self {
            Self::V1 => &MODES[..9],
            Self::V2 => &MODES,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Mode {
    #[serde(rename = "*original")]
    Original,
    Omission,
    Repetition,
    Transposition,
    Hyphenation,
    Addition,
    Plural,
    VowelSwap,
    Subdomain,
    Dictionary,
    Bitsquatting,
    Cyrillic,
    Homoglyph,
    Insertion,
    Replacement,
    TldSwap,
    Various,
}

const MODES: [Mode; 16] = [
    Mode::Omission,
    Mode::Repetition,
    Mode::Transposition,
    Mode::Hyphenation,
    Mode::Addition,
    Mode::Plural,
    Mode::VowelSwap,
    Mode::Subdomain,
    Mode::Dictionary,
    Mode::Bitsquatting,
    Mode::Cyrillic,
    Mode::Homoglyph,
    Mode::Insertion,
    Mode::Replacement,
    Mode::TldSwap,
    Mode::Various,
];

const PYTHON_ORDER: [Mode; 17] = [
    Mode::Original,
    Mode::Addition,
    Mode::Bitsquatting,
    Mode::Cyrillic,
    Mode::Homoglyph,
    Mode::Hyphenation,
    Mode::Insertion,
    Mode::Omission,
    Mode::Plural,
    Mode::Repetition,
    Mode::Replacement,
    Mode::Subdomain,
    Mode::Transposition,
    Mode::VowelSwap,
    Mode::Dictionary,
    Mode::TldSwap,
    Mode::Various,
];

impl Mode {
    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::Original => "*original",
            Self::Omission => "omission",
            Self::Repetition => "repetition",
            Self::Transposition => "transposition",
            Self::Hyphenation => "hyphenation",
            Self::Addition => "addition",
            Self::Plural => "plural",
            Self::VowelSwap => "vowel-swap",
            Self::Subdomain => "subdomain",
            Self::Dictionary => "dictionary",
            Self::Bitsquatting => "bitsquatting",
            Self::Cyrillic => "cyrillic",
            Self::Homoglyph => "homoglyph",
            Self::Insertion => "insertion",
            Self::Replacement => "replacement",
            Self::TldSwap => "tld-swap",
            Self::Various => "various",
        }
    }

    pub(crate) fn alternate_suffix(self) -> bool {
        matches!(self, Self::TldSwap | Self::Various)
    }

    pub(crate) fn python_primary(reasons: &[Self]) -> Option<Self> {
        PYTHON_ORDER.into_iter().find(|mode| reasons.contains(mode))
    }
}

#[derive(Clone)]
pub struct ModeSelection(Vec<Mode>);

impl ModeSelection {
    pub fn as_slice(&self) -> &[Mode] {
        &self.0
    }
}

impl std::str::FromStr for ModeSelection {
    type Err = &'static str;

    fn from_str(value: &str) -> std::result::Result<Self, Self::Err> {
        let mut modes = Vec::new();
        for part in value.split(',') {
            let mode = MODES
                .iter()
                .copied()
                .chain([Mode::Original])
                .find(|mode| mode.label().eq_ignore_ascii_case(part.trim()))
                .ok_or("unknown or empty candidate mode")?;
            if modes.contains(&mode) {
                return Err("duplicate candidate mode");
            }
            modes.push(mode);
        }
        Ok(Self(modes))
    }
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct Candidate {
    pub name: String,
    pub reasons: Vec<Mode>,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct Batch {
    pub scope: String,
    pub target: Option<String>,
    pub profile: &'static str,
    pub candidates: Vec<Candidate>,
}

impl Batch {
    pub(crate) fn include_original(&mut self, target: &Name) {
        self.candidates.insert(
            0,
            Candidate {
                name: target.as_str().to_owned(),
                reasons: vec![Mode::Original],
            },
        );
    }
}

pub(crate) fn read_dictionary(reader: impl Read) -> Result<Vec<String>> {
    let bytes = bounded(reader, MAX_DICT_BYTES, "dictionary")?;
    let text = std::str::from_utf8(&bytes).map_err(|_| "dictionary must be UTF-8")?;
    let mut dictionary = BTreeSet::new();
    for (index, entry) in text
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with("//"))
        .enumerate()
    {
        if index >= MAX_DICT_ENTRIES {
            return Err("dictionary exceeds the entry limit".into());
        }
        let ascii = idna::domain_to_ascii_strict(entry).map_err(|_| "invalid dictionary label")?;
        if ascii.is_empty() || ascii.len() > 63 || ascii.contains('.') {
            return Err("invalid dictionary label".into());
        }
        let (label, result) = idna::domain_to_unicode(&ascii);
        result.map_err(|_| "invalid dictionary label")?;
        dictionary.insert(label);
    }
    Ok(dictionary.into_iter().collect())
}

pub(crate) fn read_python_dictionary(reader: impl Read) -> Result<Vec<String>> {
    let bytes = bounded(reader, MAX_DICT_BYTES, "dictionary")?;
    let text = std::str::from_utf8(&bytes).map_err(|_| "dictionary must be UTF-8")?;
    let entries: BTreeSet<_> = text
        .lines()
        .filter(|entry| {
            !entry.is_empty()
                && entry.len() <= 63
                && entry
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        })
        .map(str::to_ascii_lowercase)
        .collect();
    if entries.len() > MAX_DICT_ENTRIES {
        return Err("dictionary exceeds the entry limit".into());
    }
    Ok(entries.into_iter().collect())
}

pub(crate) fn read_suffixes(reader: impl Read) -> Result<BTreeSet<String>> {
    let bytes = bounded(reader, MAX_SUFFIX_BYTES, "suffix dictionary")?;
    let text = std::str::from_utf8(&bytes).map_err(|_| "suffix dictionary must be UTF-8")?;
    let mut suffixes = BTreeSet::new();
    for (index, entry) in text
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with("//"))
        .enumerate()
    {
        if index >= MAX_SUFFIX_ENTRIES {
            return Err("suffix dictionary exceeds the entry limit".into());
        }
        if let Some(suffix) = public_suffix(entry)? {
            suffixes.insert(suffix);
        }
    }
    Ok(suffixes)
}

pub(crate) fn read_python_suffixes(reader: impl Read) -> Result<BTreeSet<String>> {
    let bytes = bounded(reader, MAX_SUFFIX_BYTES, "suffix dictionary")?;
    let text = std::str::from_utf8(&bytes).map_err(|_| "suffix dictionary must be UTF-8")?;
    let suffixes: BTreeSet<_> = text
        .lines()
        .filter(|entry| {
            entry.split('.').count() <= 2
                && entry.split('.').all(|label| {
                    (2..=63).contains(&label.len())
                        && label
                            .bytes()
                            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
                })
        })
        .map(str::to_ascii_lowercase)
        .collect();
    if suffixes.len() > MAX_SUFFIX_ENTRIES {
        return Err("suffix dictionary exceeds the entry limit".into());
    }
    Ok(suffixes)
}

#[derive(Clone, Copy)]
pub(crate) enum SuffixPolicy {
    Python,
    PublicSuffixList,
}

pub(crate) struct GenerationLimits {
    pub(crate) attempts: usize,
    pub(crate) allow_source: bool,
    pub(crate) suffix_policy: SuffixPolicy,
}

pub(crate) fn generate_for_scope(
    scope: &Name,
    target: &Name,
    dictionary: &[String],
    profile: Profile,
    modes: &[Mode],
    alternates: &BTreeSet<String>,
    limits: GenerationLimits,
) -> Result<Batch> {
    collect(
        scope, target, dictionary, profile, modes, alternates, limits,
    )
}

fn collect(
    scope: &Name,
    target: &Name,
    dictionary: &[String],
    profile: Profile,
    modes: &[Mode],
    alternates: &BTreeSet<String>,
    limits: GenerationLimits,
) -> Result<Batch> {
    let subdomain = if target == scope {
        ""
    } else {
        target
            .as_str()
            .strip_suffix(scope.as_str())
            .and_then(|prefix| prefix.strip_suffix('.'))
            .ok_or("target is outside its registrable scope")?
    };
    let suffix = match limits.suffix_policy {
        SuffixPolicy::Python => scope.python_suffix(),
        SuffixPolicy::PublicSuffixList => scope.suffix().ok_or("scope suffix is unavailable")?,
    };
    let label = scope
        .as_str()
        .strip_suffix(suffix)
        .and_then(|prefix| prefix.strip_suffix('.'))
        .ok_or("invalid scope label")?;
    let (label, result) = idna::domain_to_unicode(label);
    result.map_err(|_| "invalid scope label")?;
    let mut collector = Collector {
        target,
        suffix,
        alternates,
        allow_source: limits.allow_source,
        suffix_policy: limits.suffix_policy,
        v1_work: (profile == Profile::V1).then_some(Work(MAX_ATTEMPTS)),
        names: BTreeMap::new(),
    };
    let work = (profile == Profile::V2).then_some(Work(limits.attempts));
    let mut rules = Rules::new(
        modes,
        suffix,
        work,
        |mode, proposed_suffix: &str, variant: String| {
            collector.propose(mode, proposed_suffix, &variant)
        },
    )
    .with_subdomain(subdomain);
    edits(&label, dictionary, &mut rules)?;
    if profile == Profile::V2 {
        expanded::edits(&label, alternates, &mut rules)?;
    }
    Ok(ranked_batch(scope, target, profile, collector.names))
}

fn ranked_batch(
    scope: &Name,
    target: &Name,
    profile: Profile,
    names: BTreeMap<Name, BTreeSet<Mode>>,
) -> Batch {
    let mut candidates: Vec<_> = names
        .into_iter()
        .map(|(name, reasons)| Candidate {
            name: name.as_str().to_owned(),
            reasons: reasons.into_iter().collect(),
        })
        .collect();
    candidates.sort_unstable_by(|a, b| {
        a.reasons[0]
            .cmp(&b.reasons[0])
            .then_with(|| a.name.cmp(&b.name))
    });
    Batch {
        scope: scope.as_str().to_string(),
        target: (target != scope).then(|| target.as_str().to_owned()),
        profile: profile.label(),
        candidates,
    }
}

struct Collector<'a> {
    target: &'a Name,
    suffix: &'a str,
    alternates: &'a BTreeSet<String>,
    allow_source: bool,
    suffix_policy: SuffixPolicy,
    v1_work: Option<Work>,
    names: BTreeMap<Name, BTreeSet<Mode>>,
}

impl Collector<'_> {
    fn propose(&mut self, mode: Mode, suffix: &str, variant: &str) -> Result<()> {
        if let Some(work) = &mut self.v1_work {
            work.charge()?;
        }
        let candidate = if variant.is_empty() {
            Name::parse(suffix)
        } else {
            Name::parse(&format!("{variant}.{suffix}"))
        };
        if let Ok(candidate) = candidate
            && (self.allow_source || &candidate != self.target)
            && (matches!(self.suffix_policy, SuffixPolicy::Python)
                || eligible_suffix(&candidate).is_some_and(|effective| {
                    // A `various` literal can retain extra labels from the source suffix.
                    (mode == Mode::Various || effective == suffix)
                        && (effective == self.suffix
                            || (mode.alternate_suffix() && self.alternates.contains(effective)))
                }))
        {
            self.names.entry(candidate).or_default().insert(mode);
        }
        Ok(())
    }
}

struct Work(usize);

impl Work {
    fn charge(&mut self) -> Result<()> {
        self.0 = self
            .0
            .checked_sub(1)
            .ok_or("candidate work limit exceeded")?;
        Ok(())
    }
}

struct Rules<'a, F> {
    modes: &'a [Mode],
    suffix: &'a str,
    subdomain: &'a str,
    work: Option<Work>,
    emit: F,
}

impl<'a, F: FnMut(Mode, &str, String) -> Result<()>> Rules<'a, F> {
    fn new(modes: &'a [Mode], suffix: &'a str, work: Option<Work>, emit: F) -> Self {
        Self {
            modes,
            suffix,
            subdomain: "",
            work,
            emit,
        }
    }

    fn with_subdomain(mut self, subdomain: &'a str) -> Self {
        self.subdomain = subdomain;
        self
    }

    fn enabled(&self, mode: Mode) -> bool {
        self.modes.contains(&mode)
    }

    fn charge(&mut self) -> Result<()> {
        if let Some(work) = &mut self.work {
            work.charge()?;
        }
        Ok(())
    }

    fn propose(&mut self, mode: Mode, variant: impl FnOnce() -> String) -> Result<()> {
        self.propose_at(mode, self.suffix, variant)
    }

    fn propose_at(
        &mut self,
        mode: Mode,
        suffix: &str,
        variant: impl FnOnce() -> String,
    ) -> Result<()> {
        if self.enabled(mode) {
            self.charge()?;
            self.emit_with_subdomain(mode, suffix, variant())?;
        }
        Ok(())
    }

    fn emit_with_subdomain(&mut self, mode: Mode, suffix: &str, variant: String) -> Result<()> {
        let variant = match (self.subdomain.is_empty(), variant.is_empty()) {
            (true, _) => variant,
            (_, true) => self.subdomain.to_owned(),
            _ => format!("{}.{variant}", self.subdomain),
        };
        (self.emit)(mode, suffix, variant)
    }

    fn propose_joined(&mut self, variant: impl FnOnce() -> String) -> Result<()> {
        self.charge()?;
        (self.emit)(Mode::Various, self.suffix, variant())
    }
}

fn eligible_suffix(name: &Name) -> Option<&str> {
    let suffix = name.suffix()?;
    psl::domain_str(name.as_str())?;
    Some(suffix)
}

fn edits(
    label: &str,
    dictionary: &[String],
    rules: &mut Rules<'_, impl FnMut(Mode, &str, String) -> Result<()>>,
) -> Result<()> {
    let letters: Vec<char> = label.chars().collect();
    for index in 0..letters.len() {
        let (left, right) = letters.split_at(index);
        rules.propose(Mode::Omission, || changed(left, [], &right[1..]))?;
        rules.propose(Mode::Repetition, || changed(left, [right[0]], right))?;
    }
    for index in 1..letters.len() {
        let (left, right) = letters.split_at(index - 1);
        rules.propose(Mode::Transposition, || {
            changed(left, [right[1], right[0]], &right[2..])
        })?;
        let (left, right) = letters.split_at(index);
        rules.propose(Mode::Hyphenation, || changed(left, ['-'], right))?;
        if right.len() > 1 && left.last() != Some(&'-') && right[0] != '-' {
            rules.propose(Mode::Subdomain, || changed(left, ['.'], right))?;
        }
    }

    for added in "0123456789abcdefghijklmnopqrstuvwxyz".chars() {
        rules.propose(Mode::Addition, || format!("{label}{added}"))?;
        for (index, &letter) in letters.iter().enumerate() {
            if letter == '-' {
                rules.propose(Mode::Addition, || {
                    changed(&letters[..index], [added], &letters[index..])
                })?;
            }
        }
    }
    for (index, letter) in letters.iter().copied().enumerate() {
        if (2..letters.len().saturating_sub(2)).contains(&index) {
            let plural = if matches!(letter, 's' | 'x' | 'z') {
                "es"
            } else {
                "s"
            };
            rules.propose(Mode::Plural, || {
                changed(&letters[..=index], plural.chars(), &letters[index + 1..])
            })?;
        }
        if "aeiou".contains(letter) {
            for vowel in "aeiou".chars() {
                rules.propose(Mode::VowelSwap, || {
                    changed(&letters[..index], [vowel], &letters[index + 1..])
                })?;
            }
        }
    }

    for word in dictionary {
        if !(label.starts_with(word) && label.ends_with(word)) {
            rules.propose(Mode::Dictionary, || format!("{label}-{word}"))?;
            rules.propose(Mode::Dictionary, || format!("{label}{word}"))?;
            rules.propose(Mode::Dictionary, || format!("{word}-{label}"))?;
            rules.propose(Mode::Dictionary, || format!("{word}{label}"))?;
        }
        if let (Some((prefix, _)), Some((_, suffix))) =
            (label.rsplit_once('-'), label.split_once('-'))
        {
            rules.propose(Mode::Dictionary, || format!("{prefix}-{word}"))?;
            rules.propose(Mode::Dictionary, || format!("{word}-{suffix}"))?;
        }
    }
    Ok(())
}

fn changed(left: &[char], middle: impl IntoIterator<Item = char>, right: &[char]) -> String {
    left.iter()
        .copied()
        .chain(middle)
        .chain(right.iter().copied())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};

    const STANDARD_LIMITS: GenerationLimits = GenerationLimits {
        attempts: EXPANDED_WORK_LIMIT,
        allow_source: false,
        suffix_policy: SuffixPolicy::PublicSuffixList,
    };

    const MODES: [Mode; 9] = [
        Mode::Omission,
        Mode::Repetition,
        Mode::Transposition,
        Mode::Hyphenation,
        Mode::Addition,
        Mode::Plural,
        Mode::VowelSwap,
        Mode::Subdomain,
        Mode::Dictionary,
    ];

    fn fixture_signatures() -> Vec<String> {
        let words = ["a".into(), "guide".into()];
        let mut rows = Vec::new();
        for domain in include_str!("../tests/fixtures/domains.txt").lines() {
            let (label, suffix) = domain.split_once('.').unwrap();
            let (label, status) = idna::domain_to_unicode(label);
            status.unwrap();
            let mut output: BTreeMap<Mode, BTreeSet<Name>> = BTreeMap::new();
            let mut rules = Rules::new(
                Profile::V1.modes(),
                suffix,
                None,
                |mode, suffix: &str, variant: String| {
                    if let Ok(name) = Name::parse(&format!("{variant}.{suffix}"))
                        && name.as_str() != domain
                    {
                        output.entry(mode).or_default().insert(name);
                    }
                    Ok(())
                },
            );
            edits(&label, &words, &mut rules).unwrap();
            for mode in MODES {
                let names = output.get(&mode);
                let mut digest = Sha256::new();
                for name in names.into_iter().flatten() {
                    digest.update(name.as_str());
                    digest.update(b"\n");
                }
                rows.push(format!(
                    "{domain}\t{}\t{}\t{:x}",
                    mode.label(),
                    names.map_or(0, BTreeSet::len),
                    digest.finalize()
                ));
            }
        }
        rows
    }

    fn assert_reference(rows: &[String]) {
        let expected: Vec<_> = include_str!("../tests/fixtures/parity.tsv")
            .lines()
            .collect();
        assert_eq!(rows.len(), expected.len());
        for (actual, expected) in rows.iter().zip(expected) {
            assert_eq!(actual, expected, "upstream parity for fixture and mode");
        }
    }

    #[test]
    fn supported_modes_match_pinned_upstream_before_cap() {
        assert_reference(&fixture_signatures());
    }

    #[test]
    fn expanded_rules_match_pinned_upstream_before_production_filters() {
        let mut expected = include_str!("../tests/fixtures/expanded-parity.tsv").lines();
        let words = ["a".into(), "guide".into()];
        let alternates = ["com", "net", "org", "co.uk"]
            .map(str::to_string)
            .into_iter()
            .collect();
        for (subdomain, label, suffix) in [
            ("", "example", "com"),
            ("", "example", "net"),
            ("", "aab-c", "test"),
            ("", "aa", "test"),
            ("", "xn--caf-dma", "test"),
            ("", "xn--strae-oqa", "test"),
            ("", "aab", "example.test"),
            ("x.y", "example", "com"),
            ("www", "a", "test"),
        ] {
            let input = [subdomain, label, suffix]
                .into_iter()
                .filter(|part| !part.is_empty())
                .collect::<Vec<_>>()
                .join(".");
            let (label, status) = idna::domain_to_unicode(label);
            status.unwrap();
            let mut raw: BTreeMap<Mode, BTreeSet<Name>> = BTreeMap::new();
            let mut rules = Rules::new(
                Profile::V2.modes(),
                suffix,
                Some(Work(EXPANDED_WORK_LIMIT)),
                |mode, suffix: &str, variant: String| {
                    if let Ok(name) = Name::parse(&format!("{variant}.{suffix}"))
                        && name.as_str() != input
                    {
                        raw.entry(mode).or_default().insert(name);
                    }
                    Ok(())
                },
            )
            .with_subdomain(subdomain);
            edits(&label, &words, &mut rules).unwrap();
            expanded::edits(&label, &alternates, &mut rules).unwrap();
            let empty = BTreeSet::new();
            let union: BTreeSet<_> = raw.values().flatten().cloned().collect();
            for (mode, names) in Profile::V2
                .modes()
                .iter()
                .map(|mode| (mode.label(), raw.get(mode).unwrap_or(&empty)))
                .chain([("*union", &union)])
            {
                let mut digest = Sha256::new();
                for name in names {
                    digest.update(name.as_str());
                    digest.update(b"\n");
                }
                let actual = format!("{input}\t{mode}\t{}\t{:x}", names.len(), digest.finalize());
                assert_eq!(Some(actual.as_str()), expected.next(), "{input}: {mode}");
            }
        }
        assert_eq!(expected.next(), None);
    }

    #[test]
    #[ignore = "requires the pinned Python reference installed in a local environment"]
    fn compare_installed_python_on_requested_domains() {
        let interpreter = std::env::var_os("DNSTWIST_REFERENCE_PYTHON").unwrap();
        let domains = match std::env::var("DNSTWIST_REFERENCE_DOMAINS") {
            Ok(domains) => domains,
            Err(std::env::VarError::NotPresent) => {
                include_str!("../tests/fixtures/reference-domains.txt").to_owned()
            }
            Err(error) => panic!("invalid DNSTWIST_REFERENCE_DOMAINS: {error}"),
        };
        assert!(
            domains.split_whitespace().next().is_some(),
            "no reference domains"
        );
        let oracle = r#"
import hashlib
import pathlib
import socket
import sys
import dnstwist

checksum = hashlib.sha256(pathlib.Path(dnstwist.__file__).read_bytes()).hexdigest()
if checksum != "18829fce703a79339ab858bb5c7d8042233c78466f724b4ab6eb6776784ee6ad":
    raise SystemExit("upstream source checksum does not match the pin")
if dnstwist.idna.__version__ != "3.7":
    raise SystemExit("reference requires idna==3.7")
def forbidden(*args, **kwargs):
    raise AssertionError("network access attempted by offline oracle")
socket.socket = socket.getaddrinfo = socket.create_connection = forbidden
fuzzer = dnstwist.Fuzzer(sys.argv[1], tld_dictionary=sys.argv[2:])
fuzzer.generate()
print(dnstwist.Format(fuzzer.permutations()).json())
"#;
        for domain in domains.split_whitespace() {
            let target = Name::from_target(domain).unwrap();
            let scope = target.python_scope().unwrap();
            let alternates = BTreeSet::<String>::new();
            let output = std::process::Command::new(&interpreter)
                .args(["-c", oracle, target.as_str()])
                .args(&alternates)
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
            let expected: Vec<serde_json::Value> = serde_json::from_slice(&output.stdout).unwrap();
            let mut batch = collect(
                &scope,
                &target,
                &[],
                Profile::V2,
                Profile::V2.modes(),
                &alternates,
                GenerationLimits {
                    suffix_policy: SuffixPolicy::Python,
                    ..STANDARD_LIMITS
                },
            )
            .unwrap();
            batch.include_original(&target);
            let report =
                crate::serialize_python_report(&batch, None, crate::Format::Json, false).unwrap();
            let actual: Vec<serde_json::Value> = serde_json::from_slice(&report).unwrap();
            let names = |rows: &[serde_json::Value]| -> BTreeSet<String> {
                rows.iter()
                    .map(|row| row["domain"].as_str().unwrap().to_owned())
                    .collect()
            };
            let python = names(&expected);
            let rust = names(&actual);
            let mismatches = rust.symmetric_difference(&python).count();
            let ordered_match = actual == expected;
            println!(
                "{domain}: Python {}, Rust {}, name differences {mismatches}, ordered rows match {ordered_match}",
                python.len(),
                rust.len()
            );
            assert_eq!(mismatches, 0, "{domain} candidate identity");
            assert!(
                ordered_match,
                "{domain} report ordering or fuzzer attribution"
            );
        }
    }

    fn collect_v1(scope: &Name, words: &[String]) -> Batch {
        collect(
            scope,
            scope,
            words,
            Profile::V1,
            Profile::V1.modes(),
            &BTreeSet::new(),
            STANDARD_LIMITS,
        )
        .unwrap()
    }

    #[test]
    #[ignore = "process-level performance fixture; run via tools/benchmark.py"]
    fn fixture_benchmark() {
        let expected: Vec<_> = include_str!("../tests/fixtures/parity.tsv")
            .lines()
            .collect();
        let mut count = 0;
        for _ in 0..100 {
            let actual = std::hint::black_box(fixture_signatures());
            assert_eq!(actual, expected);
            count += actual
                .iter()
                .map(|row| row.split('\t').nth(2).unwrap().parse::<usize>().unwrap())
                .sum::<usize>();
        }
        println!("rows={count}");
    }

    #[test]
    fn ranking_is_deterministic_for_a_large_result_set() {
        let scope = Name::registrable("example.com").unwrap();
        let dictionary: Vec<_> = (0..100).map(|i| format!("term{i:03}")).collect();
        let full = collect_v1(&scope, &dictionary);
        assert_eq!(full.candidates.len(), 481);
        assert_eq!(full, collect_v1(&scope, &dictionary));
        assert_eq!(full.candidates[0].reasons[0], Mode::Omission);
    }

    #[test]
    fn canonical_output_excludes_the_scope_and_keeps_multiple_reasons() {
        let scope = Name::registrable("example.com").unwrap();
        let report = collect_v1(&scope, &["a".into()]);
        assert!(
            !report
                .candidates
                .iter()
                .any(|row| row.name == "example.com")
        );
        let suffixed = report
            .candidates
            .iter()
            .find(|row| row.name == "examplea.com")
            .unwrap();
        assert_eq!(suffixed.reasons, [Mode::Addition, Mode::Dictionary]);
    }

    #[test]
    fn rejected_and_duplicate_proposals_spend_the_same_budget() {
        let scope = Name::registrable("example.com").unwrap();
        let mut collector = Collector {
            target: &scope,
            suffix: "com",
            alternates: &BTreeSet::new(),
            allow_source: false,
            suffix_policy: SuffixPolicy::PublicSuffixList,
            v1_work: Some(Work(3)),
            names: BTreeMap::new(),
        };
        collector
            .propose(Mode::Omission, "com", "-invalid")
            .unwrap();
        collector
            .propose(Mode::Repetition, "com", "eexample")
            .unwrap();
        collector
            .propose(Mode::Repetition, "com", "eexample")
            .unwrap();
        assert!(
            collector
                .propose(Mode::Repetition, "com", "another")
                .is_err()
        );
        assert_eq!(collector.names.len(), 1);
    }

    #[test]
    fn candidate_suffix_uses_dns_labels_and_the_private_psl_section() {
        let inside = Name::parse("one.two.github.io").unwrap();
        let near_match = Name::parse("two.github.io.example.com").unwrap();
        let other = Name::parse("two.example.io").unwrap();
        assert_eq!(eligible_suffix(&inside), Some("github.io"));
        assert_eq!(eligible_suffix(&near_match), Some("com"));
        assert_eq!(eligible_suffix(&other), Some("io"));
        assert_eq!(eligible_suffix(&Name::parse("github.io").unwrap()), None);
    }

    #[test]
    fn dictionary_checks_byte_and_entry_limits_before_generation() {
        let overflow = vec![b'a'; MAX_DICT_BYTES + 20];
        let mut input = std::io::Cursor::new(overflow);
        assert!(read_dictionary(&mut input).is_err());
        assert_eq!(input.position(), (MAX_DICT_BYTES + 1) as u64);
        assert!(read_dictionary("valid\n".repeat(MAX_DICT_ENTRIES + 1).as_bytes()).is_err());
        assert!(read_dictionary(b"one.two\n".as_slice()).is_err());
        assert_eq!(
            read_dictionary("CAFÉ\ncafé\n".as_bytes()).unwrap(),
            ["café"]
        );
    }

    #[test]
    fn reads_dnstwist_style_dictionary_comments() {
        let input = b"// language dictionary\r\n\r\n  // second header\r\nsample\r\nword\r\n";
        assert_eq!(
            read_dictionary(input.as_slice()).unwrap(),
            ["sample", "word"]
        );
        assert!(read_dictionary(b"sample//unexpected\n".as_slice()).is_err());
    }

    #[test]
    fn bundled_language_dictionaries_load_without_preprocessing() {
        for (input, expected_words) in [
            (include_str!("../dictionaries/english.dict"), 52),
            (include_str!("../dictionaries/french.dict"), 22),
            (include_str!("../dictionaries/polish.dict"), 4),
        ] {
            assert_eq!(
                read_dictionary(input.as_bytes()).unwrap().len(),
                expected_words
            );
        }
    }

    #[test]
    fn suffix_lists_load_atomically_with_exact_public_entries() {
        let common = include_str!("../dictionaries/common_tlds.dict");
        let abused = include_str!("../dictionaries/abused_tlds.dict");
        assert_eq!(read_suffixes(common.as_bytes()).unwrap().len(), 98);
        assert_eq!(read_suffixes(abused.as_bytes()).unwrap().len(), 22);
        assert!(
            !read_suffixes(common.as_bytes()).unwrap().contains("za"),
            "the live list uses only exact ICANN suffixes"
        );
        assert_eq!(read_python_suffixes(common.as_bytes()).unwrap().len(), 99);
        assert!(
            read_python_suffixes(common.as_bytes())
                .unwrap()
                .contains("za")
        );
        assert_eq!(
            read_suffixes(b"// header\r\n COM \r\ncom\r\nco.uk\r\n".as_slice()).unwrap(),
            ["co.uk".to_owned(), "com".to_owned()].into()
        );
        assert!(
            read_suffixes(b"// no selections\n".as_slice())
                .unwrap()
                .is_empty()
        );
        for entry in [
            "github.io",
            "example.com",
            "com.",
            ".com",
            "com..br",
            "example.test",
            "_com",
        ] {
            assert!(
                read_suffixes(format!("com\n{entry}\n").as_bytes()).is_err(),
                "{entry}"
            );
        }
        assert!(read_suffixes("com\n".repeat(129).as_bytes()).is_err());
        assert!(read_suffixes(vec![b'a'; MAX_SUFFIX_BYTES + 1].as_slice()).is_err());
    }

    #[test]
    fn expanded_collector_admits_only_selected_effective_suffixes() {
        let scope = Name::registrable("example.github.io").unwrap();
        let alternates = ["io".to_owned(), "jp".to_owned(), "net".to_owned()].into();
        let mut collector = Collector {
            target: &scope,
            suffix: "github.io",
            alternates: &alternates,
            allow_source: false,
            suffix_policy: SuffixPolicy::PublicSuffixList,
            v1_work: None,
            names: BTreeMap::new(),
        };
        collector
            .propose(Mode::Omission, "github.io", "xample")
            .unwrap();
        collector.propose(Mode::Various, "net", "xample").unwrap();
        collector.propose(Mode::TldSwap, "net", "xample").unwrap();
        collector.propose(Mode::Insertion, "net", "xample").unwrap();
        collector
            .propose(Mode::TldSwap, "io", "one.github")
            .unwrap();
        collector.propose(Mode::TldSwap, "io", "github").unwrap();
        collector
            .propose(Mode::TldSwap, "jp", "one.two.kawasaki")
            .unwrap();
        collector.propose(Mode::TldSwap, "com", "xample").unwrap();
        collector
            .propose(Mode::Repetition, "github.io", "example")
            .unwrap();
        let batch = ranked_batch(&scope, &scope, Profile::V2, collector.names);
        assert_eq!(batch.candidates.len(), 2);
        assert_eq!(batch.candidates[0].name, "xample.github.io");
        assert_eq!(batch.candidates[1].name, "xample.net");
        assert_eq!(batch.candidates[1].reasons, [Mode::TldSwap, Mode::Various]);
    }

    #[test]
    fn expanded_generation_applies_alternates_only_when_selected() {
        let scope = Name::registrable("example.net").unwrap();
        let modes = [Mode::TldSwap, Mode::Various];
        let generate = |suffixes| {
            collect(
                &scope,
                &scope,
                &[],
                Profile::V2,
                &modes,
                &suffixes,
                STANDARD_LIMITS,
            )
            .unwrap()
        };
        let same_suffix = generate(BTreeSet::new());
        assert_eq!(same_suffix.candidates.len(), 1);
        assert_eq!(same_suffix.candidates[0].name, "examplenet.net");
        assert_eq!(same_suffix.candidates[0].reasons, [Mode::Various]);

        let selected = generate(["com".into()].into());
        assert_eq!(
            selected
                .candidates
                .into_iter()
                .map(|row| (row.name, row.reasons))
                .collect::<Vec<_>>(),
            [
                ("example.com".into(), vec![Mode::TldSwap]),
                ("example-net.com".into(), vec![Mode::Various]),
                ("examplenet.com".into(), vec![Mode::Various]),
                ("examplenet.net".into(), vec![Mode::Various]),
            ]
        );
    }

    #[test]
    fn various_uses_the_effective_suffix_of_a_complete_literal() {
        // Exercise the composite-suffix rule on reserved names with a test-only
        // suffix split. The complete literals resolve to the PSL suffix "com".
        let scope = Name::parse("aab.branch.example.com").unwrap();
        let suffix = "branch.example.com";
        for (alternates, expected) in [
            (BTreeSet::new(), vec![]),
            (
                BTreeSet::from(["com".into()]),
                vec!["aab.com", "aabbranch.example.com"],
            ),
        ] {
            let mut collector = Collector {
                target: &scope,
                suffix,
                alternates: &alternates,
                allow_source: false,
                suffix_policy: SuffixPolicy::PublicSuffixList,
                v1_work: None,
                names: BTreeMap::new(),
            };
            let mut rules = Rules::new(
                &[Mode::Various],
                suffix,
                Some(Work(EXPANDED_WORK_LIMIT)),
                |mode, proposed_suffix: &str, variant: String| {
                    collector.propose(mode, proposed_suffix, &variant)
                },
            );
            expanded::edits("aab", &alternates, &mut rules).unwrap();
            let actual: Vec<_> = collector.names.keys().map(Name::as_str).collect();
            assert_eq!(actual, expected);
        }
    }

    #[test]
    fn expanded_counter_charges_before_duplicate_and_invalid_candidates_are_built() {
        let scope = Name::registrable("example.com").unwrap();
        let alternates = BTreeSet::new();
        let mut collector = Collector {
            target: &scope,
            suffix: "com",
            alternates: &alternates,
            allow_source: false,
            suffix_policy: SuffixPolicy::PublicSuffixList,
            v1_work: None,
            names: BTreeMap::new(),
        };
        let mut rules = Rules::new(
            &[Mode::Omission],
            "com",
            Some(Work(EXPANDED_WORK_LIMIT)),
            |mode, suffix: &str, variant: String| collector.propose(mode, suffix, &variant),
        );
        for _ in 0..(EXPANDED_WORK_LIMIT / 2) {
            rules.propose(Mode::Omission, || "-invalid".into()).unwrap();
            rules.propose(Mode::Omission, || "exmple".into()).unwrap();
        }
        let denied = rules.propose(Mode::Omission, || panic!("constructed beyond budget"));
        assert_eq!(
            denied.unwrap_err().to_string(),
            "candidate work limit exceeded"
        );
        assert_eq!(collector.names.len(), 1);
    }

    #[test]
    fn homoglyph_work_stops_in_both_passes_before_accumulating_an_unbounded_set() {
        let mut first_pass = Rules::new(
            &[Mode::Homoglyph],
            "test",
            Some(Work(1)),
            |_, _: &str, _: String| panic!("first pass exhausted before any final proposals"),
        );
        assert!(expanded::edits("aaaaaaaa", &BTreeSet::new(), &mut first_pass).is_err());

        let mut sent = 0;
        let mut second_pass = Rules::new(
            &[Mode::Homoglyph],
            "test",
            Some(Work(EXPANDED_WORK_LIMIT)),
            |_, _: &str, _: String| {
                sent += 1;
                Ok(())
            },
        );
        let failure =
            expanded::edits(&"a".repeat(63), &BTreeSet::new(), &mut second_pass).unwrap_err();
        assert_eq!(failure.to_string(), "candidate work limit exceeded");
        assert!((1..EXPANDED_WORK_LIMIT).contains(&sent));
    }
}
