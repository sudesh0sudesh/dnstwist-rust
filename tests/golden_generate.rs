//! Golden tests for `Fuzzer::generate` against upstream dnstwist.

use dnstwist::fuzzer::{Fuzzer, read_dictionary, read_tld_dictionary};
use dnstwist::url::valid_fqdn;
use std::fs;
use std::path::Path;
use std::time::Instant;

fn strings(v: &serde_json::Value) -> Vec<String> {
    v.as_array()
        .unwrap()
        .iter()
        .map(|s| s.as_str().unwrap().to_string())
        .collect()
}

const EDIT_FUZZERS: [&str; 13] = [
    "*original",
    "addition",
    "bitsquatting",
    "cyrillic",
    "hyphenation",
    "insertion",
    "omission",
    "plural",
    "repetition",
    "replacement",
    "subdomain",
    "transposition",
    "vowel-swap",
];

#[test]
fn per_fuzzer_matches_python_for_edit_fuzzers() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/golden/generate");
    let mut checked = 0;
    let mut failures = Vec::new();
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        let v: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
        if v["fuzzers"].is_null() {
            continue;
        }
        let fuzzers = strings(&v["fuzzers"]);
        if fuzzers.len() != 1 || !EDIT_FUZZERS.contains(&fuzzers[0].as_str()) {
            continue;
        }
        let domain = v["domain"].as_str().unwrap();
        let mut f = Fuzzer::new(domain, &strings(&v["dictionary"]), &strings(&v["tld"])).unwrap();
        f.generate(&fuzzers);
        let got: Vec<(String, String)> = f
            .permutations(false, false, true, false)
            .into_iter()
            .map(|p| (p.fuzzer, p.domain))
            .collect();
        let want: Vec<(String, String)> = v["rows"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| {
                (
                    r["fuzzer"].as_str().unwrap().to_string(),
                    r["domain"].as_str().unwrap().to_string(),
                )
            })
            .collect();
        checked += 1;
        if got != want {
            failures.push(format!(
                "{}: got {} rows, want {}",
                path.file_name().unwrap().to_string_lossy(),
                got.len(),
                want.len()
            ));
        }
    }
    assert!(checked >= 39, "only {checked} cases checked");
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[test]
fn long_labels_never_panic_and_respect_limits() {
    let long_label = format!("{}.com", "a".repeat(63));
    let long_name = format!("{0}.{0}.{0}.{0}.com", "a".repeat(60));
    assert!(long_name.len() > 240);
    for d in [long_label, long_name] {
        let mut f = Fuzzer::new(&d, &[], &[]).unwrap();
        f.generate(&[]);
        for p in f.domains() {
            assert!(valid_fqdn(&p.domain), "{}", p.domain);
        }
    }
}

const LIST_FUZZERS: [&str; 4] = ["homoglyph", "dictionary", "tld-swap", "various"];

fn pairs(f: &Fuzzer) -> Vec<(String, String)> {
    f.permutations(false, false, true, false)
        .into_iter()
        .map(|p| (p.fuzzer, p.domain))
        .collect()
}

fn want_pairs(v: &serde_json::Value) -> Vec<(String, String)> {
    v["rows"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| {
            (
                r["fuzzer"].as_str().unwrap().to_string(),
                r["domain"].as_str().unwrap().to_string(),
            )
        })
        .collect()
}

#[test]
fn full_runs_match_python() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/golden/generate");
    let mut checked = Vec::new();
    let mut failures = Vec::new();
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        let v: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
        let fuzzers = if v["fuzzers"].is_null() {
            Vec::new()
        } else {
            let f = strings(&v["fuzzers"]);
            if f.len() != 1 || !LIST_FUZZERS.contains(&f[0].as_str()) {
                continue;
            }
            f
        };
        let name = path.file_name().unwrap().to_string_lossy().to_string();
        let domain = v["domain"].as_str().unwrap();
        let mut f = Fuzzer::new(domain, &strings(&v["dictionary"]), &strings(&v["tld"])).unwrap();
        f.generate(&fuzzers);
        let got = pairs(&f);
        let want = want_pairs(&v);
        if got != want {
            let extra: Vec<_> = got.iter().filter(|p| !want.contains(p)).take(3).collect();
            let missing: Vec<_> = want.iter().filter(|p| !got.contains(p)).take(3).collect();
            failures.push(format!(
                "{name}: got {} rows, want {}; extra {extra:?}; missing {missing:?}",
                got.len(),
                want.len()
            ));
        }
        checked.push(name);
    }
    for must in [
        "americanexpress.com.dict.json",
        "co.uk.dict.json",
        "fuzzer-homoglyph.example.com.json",
        "fuzzer-dictionary.aab-c.test.json",
        "fuzzer-tld-swap.example.com.json",
        "fuzzer-various.x.y.example.com.json",
    ] {
        assert!(checked.iter().any(|c| c == must), "{must} not checked");
    }
    assert!(checked.len() >= 58, "only {} cases checked", checked.len());
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[test]
fn americanexpress_and_co_uk_spot_checks() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/golden/generate");
    let v: serde_json::Value = serde_json::from_str(
        &fs::read_to_string(dir.join("americanexpress.com.dict.json")).unwrap(),
    )
    .unwrap();
    let mut f = Fuzzer::new(
        "americanexpress.com",
        &strings(&v["dictionary"]),
        &strings(&v["tld"]),
    )
    .unwrap();
    f.generate(&[]);
    assert_eq!(f.domains().len(), 15_079);

    let mut f = Fuzzer::new("co.uk", &[], &[]).unwrap();
    f.generate(&[]);
    let first = &f.permutations(false, false, true, false)[0];
    assert_eq!(
        (first.fuzzer.as_str(), first.domain.as_str()),
        ("*original", "co.uk.co.uk")
    );
}

/// Upstream's four `if self.subdomain:` various joins skip `filter(None)`,
/// so an empty TLD leaves a trailing dot that fails the FQDN regex.
#[test]
fn various_subdomain_joins_keep_empty_tld() {
    let mut f = Fuzzer::new("x.a.b.", &[], &[]).unwrap();
    f.generate(&["various".to_string()]);
    let got: Vec<String> = f.domains().iter().map(|p| p.domain.clone()).collect();
    assert_eq!(got, ["x.a.b.com"]);
}

#[test]
fn tld_swap_removes_only_the_first_own_suffix() {
    // Python `list.remove` drops one occurrence; `set(...)` keeps the rest.
    let tlds: Vec<String> = ["com", "com", "net"].map(String::from).to_vec();
    let mut f = Fuzzer::new("example.com", &[], &tlds).unwrap();
    f.generate(&["tld-swap".to_string()]);
    let mut got: Vec<String> = f.domains().iter().map(|p| p.domain.clone()).collect();
    got.sort();
    assert_eq!(got, ["example.com", "example.net"]);
}

#[test]
#[ignore = "timing; run with --release -- --ignored"]
fn generation_speed_target() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let english = read_dictionary(&root.join("dictionaries/english.dict")).unwrap();
    let common_tlds = read_tld_dictionary(&root.join("dictionaries/common_tlds.dict")).unwrap();
    let mut f = Fuzzer::new("internationalbusinessmachines.com", &english, &common_tlds).unwrap();
    let start = Instant::now();
    f.generate(&[]);
    let elapsed = start.elapsed();
    let count = f.domains().len();
    eprintln!("generate: {count} candidates in {elapsed:?}");
    assert_eq!(count, 65_779);
    assert!(elapsed.as_millis() < 100, "took {elapsed:?}");

    let mut plain = Fuzzer::new("internationalbusinessmachines.com", &[], &[]).unwrap();
    plain.generate(&[]);
    assert_eq!(plain.domains().len(), 65_473);
}
