//! Golden tests for the dictionary and TLD list readers.

use dnstwist::fuzzer::{
    InputError, NotUtf8, parse_dictionary, parse_tld_dictionary, read_dictionary,
    read_tld_dictionary,
};
use std::fs;
use std::path::Path;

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

#[test]
fn dictionary_reading_matches_python() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/golden/dict_read.json");
    let value: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(path).unwrap()).unwrap();
    let rows = value.as_array().unwrap();
    assert!(rows.len() >= 46, "only {} rows", rows.len());
    for row in rows {
        let name = row["name"].as_str().unwrap();
        let kind = row["kind"].as_str().unwrap();
        let bytes = b64(row["bytes_b64"].as_str().unwrap());
        let got = match kind {
            "dictionary" => parse_dictionary(&bytes),
            "tld" => parse_tld_dictionary(&bytes),
            other => panic!("unknown kind {other}"),
        };
        if row["error"].is_null() {
            let mut got = got.unwrap_or_else(|_| panic!("{name}/{kind}: unexpected error"));
            got.sort();
            let want: Vec<String> = row["entries"]
                .as_array()
                .unwrap()
                .iter()
                .map(|e| e.as_str().unwrap().to_string())
                .collect();
            assert_eq!(got, want, "{name}/{kind}");
        } else {
            assert_eq!(got, Err(NotUtf8), "{name}/{kind}");
        }
    }
}

#[test]
fn turkish_dotted_capital_i_lowercases_like_python() {
    // Python: 'İ'.lower() == 'i̇' (two code points), which fails the regex.
    assert_eq!(parse_dictionary("İ\nI\n".as_bytes()), Ok(vec!["i".into()]));
}

#[test]
fn readers_report_open_and_utf8_errors() {
    let missing = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/no-such-file.dict");
    let shown = missing.display().to_string();
    let want = InputError::Open {
        path: shown.clone(),
        reason: "no such file or directory".into(),
    };
    assert_eq!(read_dictionary(&missing), Err(want.clone()));
    assert_eq!(read_tld_dictionary(&missing), Err(want));

    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests");
    assert_eq!(
        read_dictionary(&dir),
        Err(InputError::Open {
            path: dir.display().to_string(),
            reason: "is a directory".into(),
        })
    );

    let bad = Path::new(env!("CARGO_MANIFEST_DIR")).join("target/golden-input-bad-utf8.dict");
    fs::create_dir_all(bad.parent().unwrap()).unwrap();
    fs::write(&bad, b"ab\xffcd\n").unwrap();
    assert_eq!(
        read_dictionary(&bad),
        Err(InputError::Utf8 {
            path: bad.display().to_string()
        })
    );
    fs::remove_file(&bad).unwrap();
}
