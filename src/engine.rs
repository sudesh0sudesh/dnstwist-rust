use crate::{Result, input::bounded, name::Name, store::Receipt};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;

pub(crate) const PROFILE: &str = "offline-edits-v1";
pub(crate) const MAX_CANDIDATES: usize = 200;
const MAX_ATTEMPTS: usize = 16_384;
const MAX_DICT_BYTES: usize = 64 * 1024;
const MAX_DICT_ENTRIES: usize = 512;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum Mode {
    Omission,
    Repetition,
    Transposition,
    Hyphenation,
    Addition,
    Plural,
    VowelSwap,
    Subdomain,
    Dictionary,
}

impl Mode {
    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::Omission => "omission",
            Self::Repetition => "repetition",
            Self::Transposition => "transposition",
            Self::Hyphenation => "hyphenation",
            Self::Addition => "addition",
            Self::Plural => "plural",
            Self::VowelSwap => "vowel-swap",
            Self::Subdomain => "subdomain",
            Self::Dictionary => "dictionary",
        }
    }
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub(crate) struct Candidate {
    pub(crate) name: String,
    pub(crate) reasons: Vec<Mode>,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub(crate) struct Batch {
    pub(crate) scope: String,
    pub(crate) profile: &'static str,
    pub(crate) truncated: bool,
    pub(crate) candidates: Vec<Candidate>,
}

pub(crate) fn read_dictionary(reader: impl Read) -> Result<Vec<String>> {
    let bytes = bounded(reader, MAX_DICT_BYTES, "dictionary")?;
    let text = std::str::from_utf8(&bytes).map_err(|_| "dictionary must be UTF-8")?;
    let mut dictionary = BTreeSet::new();
    for (index, entry) in text
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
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

pub(crate) fn generate(receipt: &Receipt, dictionary: &[String]) -> Result<Batch> {
    collect(receipt.name(), dictionary)
}

fn collect(scope: &Name, dictionary: &[String]) -> Result<Batch> {
    let suffix = scope.suffix().ok_or("scope suffix is unavailable")?;
    let label = scope
        .as_str()
        .strip_suffix(suffix)
        .and_then(|prefix| prefix.strip_suffix('.'))
        .ok_or("invalid scope label")?;
    let (label, result) = idna::domain_to_unicode(label);
    result.map_err(|_| "invalid scope label")?;
    let mut collector = Collector {
        scope,
        suffix,
        attempts_left: MAX_ATTEMPTS,
        names: BTreeMap::new(),
    };
    edits(&label, dictionary, |mode, variant| {
        collector.propose(mode, &variant)
    })?;
    let mut candidates: Vec<_> = collector
        .names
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
    let truncated = candidates.len() > MAX_CANDIDATES;
    candidates.truncate(MAX_CANDIDATES);
    Ok(Batch {
        scope: scope.as_str().to_string(),
        profile: PROFILE,
        truncated,
        candidates,
    })
}

struct Collector<'a> {
    scope: &'a Name,
    suffix: &'a str,
    attempts_left: usize,
    names: BTreeMap<Name, BTreeSet<Mode>>,
}

impl Collector<'_> {
    fn propose(&mut self, mode: Mode, variant: &str) -> Result<()> {
        self.attempts_left = self
            .attempts_left
            .checked_sub(1)
            .ok_or("candidate work limit exceeded")?;
        if let Ok(candidate) = Name::parse(&format!("{variant}.{}", self.suffix))
            && &candidate != self.scope
            && allowed_suffix(&candidate, self.suffix)
        {
            self.names.entry(candidate).or_default().insert(mode);
        }
        Ok(())
    }
}

fn allowed_suffix(name: &Name, suffix: &str) -> bool {
    name.suffix() == Some(suffix) && psl::domain_str(name.as_str()).is_some()
}

fn edits(
    label: &str,
    dictionary: &[String],
    mut emit: impl FnMut(Mode, String) -> Result<()>,
) -> Result<()> {
    let letters: Vec<char> = label.chars().collect();
    for index in 0..letters.len() {
        let (left, right) = letters.split_at(index);
        emit(Mode::Omission, changed(left, [], &right[1..]))?;
        emit(Mode::Repetition, changed(left, [right[0]], right))?;
    }
    for index in 1..letters.len() {
        let (left, right) = letters.split_at(index - 1);
        emit(
            Mode::Transposition,
            changed(left, [right[1], right[0]], &right[2..]),
        )?;
        let (left, right) = letters.split_at(index);
        emit(Mode::Hyphenation, changed(left, ['-'], right))?;
        if right.len() > 1 && left.last() != Some(&'-') && right[0] != '-' {
            emit(Mode::Subdomain, changed(left, ['.'], right))?;
        }
    }

    for added in "0123456789abcdefghijklmnopqrstuvwxyz".chars() {
        emit(Mode::Addition, format!("{label}{added}"))?;
        for (index, &letter) in letters.iter().enumerate() {
            if letter == '-' {
                emit(
                    Mode::Addition,
                    changed(&letters[..index], [added], &letters[index..]),
                )?;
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
            emit(
                Mode::Plural,
                changed(&letters[..=index], plural.chars(), &letters[index + 1..]),
            )?;
        }
        if "aeiou".contains(letter) {
            for vowel in "aeiou".chars() {
                emit(
                    Mode::VowelSwap,
                    changed(&letters[..index], [vowel], &letters[index + 1..]),
                )?;
            }
        }
    }

    for word in dictionary {
        if !(label.starts_with(word) && label.ends_with(word)) {
            for variant in [
                format!("{label}-{word}"),
                format!("{label}{word}"),
                format!("{word}-{label}"),
                format!("{word}{label}"),
            ] {
                emit(Mode::Dictionary, variant)?;
            }
        }
        if let (Some((prefix, _)), Some((_, suffix))) =
            (label.rsplit_once('-'), label.split_once('-'))
        {
            emit(Mode::Dictionary, format!("{prefix}-{word}"))?;
            emit(Mode::Dictionary, format!("{word}-{suffix}"))?;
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
            edits(&label, &words, |mode, variant| {
                if let Ok(name) = Name::parse(&format!("{variant}.{suffix}"))
                    && name.as_str() != domain
                {
                    output.entry(mode).or_default().insert(name);
                }
                Ok(())
            })
            .unwrap();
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
    fn ranking_and_work_limits_are_deterministic() {
        let scope = Name::registrable("example.com").unwrap();
        let dictionary: Vec<_> = (0..100).map(|i| format!("term{i:03}")).collect();
        let full = collect(&scope, &dictionary).unwrap();
        assert_eq!(full.candidates.len(), MAX_CANDIDATES);
        assert!(full.truncated);
        assert_eq!(full, collect(&scope, &dictionary).unwrap());
        assert_eq!(full.candidates[0].reasons[0], Mode::Omission);
    }

    #[test]
    fn canonical_output_excludes_the_scope_and_keeps_multiple_reasons() {
        let scope = Name::registrable("example.com").unwrap();
        let report = collect(&scope, &["a".into()]).unwrap();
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
            scope: &scope,
            suffix: "com",
            attempts_left: 3,
            names: BTreeMap::new(),
        };
        collector.propose(Mode::Omission, "-invalid").unwrap();
        collector.propose(Mode::Repetition, "eexample").unwrap();
        collector.propose(Mode::Repetition, "eexample").unwrap();
        assert!(collector.propose(Mode::Repetition, "another").is_err());
        assert_eq!(collector.names.len(), 1);
    }

    #[test]
    fn candidate_suffix_uses_dns_labels_and_the_private_psl_section() {
        let inside = Name::parse("one.two.github.io").unwrap();
        let near_match = Name::parse("two.github.io.example.com").unwrap();
        let other = Name::parse("two.example.io").unwrap();
        assert!(allowed_suffix(&inside, "github.io"));
        assert!(!allowed_suffix(&near_match, "github.io"));
        assert!(!allowed_suffix(&other, "github.io"));
        assert!(!allowed_suffix(
            &Name::parse("github.io").unwrap(),
            "github.io"
        ));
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
}
