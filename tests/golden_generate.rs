//! Golden tests for `Fuzzer::generate` against upstream dnstwist.

use dnstwist::fuzzer::Fuzzer;
use dnstwist::url::valid_fqdn;
use std::fs;
use std::path::Path;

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
