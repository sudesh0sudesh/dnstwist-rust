//! Golden tests for the LSH digests and `UrlOpener`'s page handling against
//! ppdeep 20260221, py-tlsh 5.0.0 and upstream dnstwist's `UrlOpener`
//! (`_normalize` and the meta-refresh pattern). Written by
//! `tools/reference/golden.py --lsh-only`.

use dnstwist::testing::{meta_refresh_url, normalize};
use dnstwist::{ssdeep_compare, ssdeep_hash, tlsh_diff, tlsh_hash, tlsh_score};
use serde_json::Value;
use std::fs;
use std::path::Path;

fn load(name: &str) -> Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/golden/lsh")
        .join(name);
    serde_json::from_str(&fs::read_to_string(path).unwrap()).unwrap()
}

fn section<'a>(value: &'a Value, name: &str) -> &'a Vec<Value> {
    let rows = value[name].as_array().unwrap();
    assert!(!rows.is_empty(), "{name} is empty");
    rows
}

fn b64(s: &str) -> Vec<u8> {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = Vec::new();
    let mut acc = 0u32;
    let mut bits = 0;
    for &c in s.as_bytes().iter().filter(|&&c| c != b'=') {
        let v = ALPHABET.iter().position(|&a| a == c).unwrap() as u32;
        acc = (acc << 6) | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    out
}

/// The digest inputs, stored once in `inputs.json` and referred to by
/// index from `ssdeep.json` and `tlsh.json`.
fn inputs() -> Vec<Vec<u8>> {
    let value = load("inputs.json");
    let rows = value.as_array().unwrap();
    assert!(rows.len() >= 200, "only {} inputs", rows.len());
    rows.iter()
        .map(|row| b64(row["data_b64"].as_str().unwrap()))
        .collect()
}

fn report(what: &str, total: usize, failures: Vec<String>) {
    assert!(
        failures.is_empty(),
        "{what}: {} of {total} cases differ:\n{}",
        failures.len(),
        failures.join("\n")
    );
}

#[test]
fn ssdeep_matches_ppdeep() {
    let data = inputs();
    let golden = load("ssdeep.json");
    let rows = section(&golden, "inputs");
    assert!(rows.len() >= 200, "only {} inputs", rows.len());
    let mut failures = Vec::new();
    for (i, row) in rows.iter().enumerate() {
        let data = &data[row["input"].as_u64().unwrap() as usize];
        let want = row["hash"].as_str().unwrap();
        let got = ssdeep_hash(data);
        if got != want {
            failures.push(format!(
                "input {i} ({} bytes): got {got}, want {want}",
                data.len()
            ));
        }
    }
    report("ssdeep_hash", rows.len(), failures);
}

#[test]
fn ssdeep_compare_matches_ppdeep() {
    let golden = load("ssdeep.json");
    let rows = section(&golden, "pairs");
    assert!(rows.len() >= 150, "only {} pairs", rows.len());
    let mut failures = Vec::new();
    for (i, row) in rows.iter().enumerate() {
        let a = row["a"].as_str().unwrap();
        let b = row["b"].as_str().unwrap();
        let want = row["compare"].as_u64().unwrap();
        let got = ssdeep_compare(a, b);
        if u64::from(got) != want {
            failures.push(format!(
                "pair {i}: compare({a:?}, {b:?}) = {got}, want {want}"
            ));
        }
    }
    report("ssdeep_compare", rows.len(), failures);
}

#[test]
fn tlsh_matches_py_tlsh() {
    let data = inputs();
    let golden = load("tlsh.json");
    let rows = section(&golden, "inputs");
    assert!(rows.len() >= 200, "only {} inputs", rows.len());
    let mut failures = Vec::new();
    for (i, row) in rows.iter().enumerate() {
        let data = &data[row["input"].as_u64().unwrap() as usize];
        let want = row["hash"].as_str().unwrap();
        let got = tlsh_hash(data);
        if got != want {
            failures.push(format!(
                "input {i} ({} bytes): got {got}, want {want}",
                data.len()
            ));
        }
    }
    report("tlsh_hash", rows.len(), failures);
}

#[test]
fn tlsh_diff_and_score_match() {
    let golden = load("tlsh.json");
    let rows = section(&golden, "pairs");
    assert!(rows.len() >= 200, "only {} pairs", rows.len());
    let mut failures = Vec::new();
    for (i, row) in rows.iter().enumerate() {
        let want_score = row["score"].as_u64();
        if row["a"].is_null() {
            // the score expression alone, on a bare diff
            let diff = row["diff"].as_u64().unwrap() as u32;
            let got = tlsh_score(diff);
            if Some(u64::from(got)) != want_score {
                failures.push(format!(
                    "pair {i}: tlsh_score({diff}) = {got}, want {want_score:?}"
                ));
            }
            continue;
        }
        let a = row["a"].as_str().unwrap();
        let b = row["b"].as_str().unwrap();
        let want = row["diff"].as_u64().map(|d| d as u32);
        if want.is_none() {
            assert_eq!(row["diff"], "ValueError", "pair {i}");
        }
        let got = tlsh_diff(a, b);
        if got != want {
            failures.push(format!(
                "pair {i}: diff({a:?}, {b:?}) = {got:?}, want {want:?}"
            ));
            continue;
        }
        let got_score = got.map(|d| u64::from(tlsh_score(d)));
        if got_score != want_score {
            failures.push(format!(
                "pair {i}: score {got_score:?}, want {want_score:?}"
            ));
        }
    }
    report("tlsh_diff", rows.len(), failures);
}

#[test]
fn normalize_matches_urlopener() {
    let rows = load("normalize.json");
    let rows = rows.as_array().unwrap();
    assert!(rows.len() >= 50, "only {} cases", rows.len());
    let mut failures = Vec::new();
    for (i, row) in rows.iter().enumerate() {
        let content = b64(row["content_b64"].as_str().unwrap());
        let want = b64(row["normalized_b64"].as_str().unwrap());
        let got = normalize(&content);
        if got != want {
            failures.push(format!(
                "case {i} {:?}: got {:?}, want {:?}",
                String::from_utf8_lossy(&content),
                String::from_utf8_lossy(&got),
                String::from_utf8_lossy(&want)
            ));
        }
    }
    report("normalize", rows.len(), failures);
}

#[test]
fn meta_refresh_matches_urlopener() {
    let rows = load("meta.json");
    let rows = rows.as_array().unwrap();
    assert!(rows.len() >= 45, "only {} cases", rows.len());
    let mut failures = Vec::new();
    for (i, row) in rows.iter().enumerate() {
        let content = b64(row["content_b64"].as_str().unwrap());
        let want = row["url"].as_str().map(str::to_string);
        let got = meta_refresh_url(&content);
        if got != want {
            failures.push(format!(
                "case {i} {:?}: got {got:?}, want {want:?}",
                String::from_utf8_lossy(&content)
            ));
        }
    }
    report("meta_refresh_url", rows.len(), failures);
}
