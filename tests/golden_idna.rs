//! Golden tests for IDNA encode/decode against Python `idna` 3.20 and for
//! `py_lower` against Python 3.12.16 `str.lower()`.

use dnstwist::idna::{decode, encode, py_lower};
use std::fs;
use std::path::Path;

fn rows(name: &str) -> Vec<serde_json::Value> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/golden")
        .join(name);
    let value: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(path).unwrap()).unwrap();
    let rows = value.as_array().unwrap().clone();
    assert!(!rows.is_empty());
    rows
}

fn check(field: &str, f: fn(&str) -> Result<String, dnstwist::idna::IdnaError>) {
    let mut failures = Vec::new();
    let all = rows("idna.json");
    for row in &all {
        let input = row["input"].as_str().unwrap();
        let want = row[field].as_str().map(str::to_string);
        let got = f(input).ok();
        if got != want {
            failures.push(format!("{input:?}: got {got:?}, want {want:?}"));
        }
    }
    assert!(
        failures.is_empty(),
        "{} of {} {field} cases differ:\n{}",
        failures.len(),
        all.len(),
        failures.join("\n")
    );
}

#[test]
fn encode_matches_python() {
    check("encode", encode);
}

#[test]
fn decode_matches_python() {
    check("decode", decode);
}

#[test]
fn py_lower_matches_python() {
    for row in rows("url.json") {
        let input = row["input"].as_str().unwrap();
        let want = row["lower"].as_str().unwrap();
        assert_eq!(py_lower(input), want, "input {input:?}");
    }
    // Multi-character mapping, a Unicode 16 letter Python 3.12 leaves
    // alone, and capital sharp s.
    assert_eq!(py_lower("İ"), "i\u{307}");
    assert_eq!(py_lower("\u{a7dc}"), "\u{a7dc}");
    assert_eq!(py_lower("ẞ"), "ß");
    // Final_Sigma context, as in CPython's handle_capital_sigma.
    assert_eq!(py_lower("Σ"), "σ");
    assert_eq!(py_lower("ΑΣ"), "ας");
    assert_eq!(py_lower("ΑΣΑ"), "ασα");
    assert_eq!(py_lower("ΑΣ.COM"), "ασ.com");
    assert_eq!(py_lower("Α'Σ"), "α'ς");
    assert_eq!(py_lower("ΑΣ\u{301}"), "ας\u{301}");
}
