//! Golden tests for the dictionary and TLD list readers.

mod support;

use dnstwist::fuzzer::{
    Fuzzer, InputError, NotUtf8, parse_dictionary, parse_tld_dictionary, read_dictionary,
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

/// The input of a `generated` row (too large to store): its `line` with
/// `%d` replaced by 0 to `count`-1, joined, checked against the recorded
/// SHA-256 of the bytes upstream read (`tools/reference/golden.py`
/// `DICT_READ_GENERATED`).
fn generated_input(row: &serde_json::Value) -> Vec<u8> {
    use sha2::{Digest, Sha256};
    let spec = &row["generated"];
    let (prefix, suffix) = spec["line"].as_str().unwrap().split_once("%d").unwrap();
    let count = spec["count"].as_u64().unwrap();
    let mut bytes = Vec::new();
    for i in 0..count {
        bytes.extend_from_slice(format!("{prefix}{i}{suffix}").as_bytes());
    }
    let digest: String = Sha256::digest(&bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    assert_eq!(
        digest,
        row["bytes_sha256"].as_str().unwrap(),
        "{}",
        row["name"]
    );
    bytes
}

#[test]
fn dictionary_reading_matches_python() {
    let value = support::golden::json(&support::golden::dir("dict_read.json"));
    let rows = value.as_array().unwrap();
    assert!(rows.len() >= 46, "only {} rows", rows.len());
    let mut generated = 0;
    for row in rows {
        let name = row["name"].as_str().unwrap();
        let kind = row["kind"].as_str().unwrap();
        let bytes = if row.get("generated").is_some() {
            generated += 1;
            generated_input(row)
        } else {
            b64(row["bytes_b64"].as_str().unwrap())
        };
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
    // The one generated input, both kinds: `w0\n` to `w99999\n`, every
    // line an entry.
    assert_eq!(generated, 2);
    for row in rows.iter().filter(|r| r.get("generated").is_some()) {
        assert_eq!(row["name"], "100k-lines");
        assert_eq!(row["generated"]["line"], "w%d\n");
        assert_eq!(row["generated"]["count"], 100_000);
        let mut want: Vec<String> = (0..100_000).map(|i| format!("w{i}")).collect();
        want.sort();
        let entries: Vec<&str> = row["entries"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| e.as_str().unwrap())
            .collect();
        assert_eq!(entries, want, "{}", row["kind"]);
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

fn sha256_hex(path: &Path) -> String {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(fs::read(path).unwrap());
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

#[test]
fn bundled_extra_dicts_are_valid() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("dictionaries");
    let phishing = fs::read(root.join("phishing.dict")).unwrap();
    let tlds = fs::read(root.join("abused_tlds_2026.dict")).unwrap();
    for bytes in [&phishing, &tlds] {
        assert!(bytes.starts_with(b"# source:"));
    }
    let words = parse_dictionary(&phishing).unwrap();
    assert!((40..=80).contains(&words.len()), "{}", words.len());
    let data_lines = String::from_utf8(phishing)
        .unwrap()
        .lines()
        .filter(|l| !l.starts_with('#') && !l.is_empty())
        .count();
    assert_eq!(words.len(), data_lines, "a phishing line was filtered out");
    let tld_list = parse_tld_dictionary(&tlds).unwrap();
    assert!(tld_list.len() >= 20, "{}", tld_list.len());
    let tld_data_lines = String::from_utf8(tlds)
        .unwrap()
        .lines()
        .filter(|l| !l.starts_with('#') && !l.is_empty())
        .count();
    assert_eq!(
        tld_list.len(),
        tld_data_lines,
        "a TLD line was filtered out"
    );

    let pinned = [
        (
            "english",
            "1e9dcfc2bd4ba0b1d8761b7cb94f304eb7cf0c84ef93cce1351547296247ba0f",
        ),
        (
            "french",
            "85ae4c4a510f128194c0c5f022b1e938aa86aad7b9738cf823b29e6468b3d4b8",
        ),
        (
            "polish",
            "8ed86418f8d7cc3f9b10ed665763c2257dfd2d0e895b4d646c7860fc4b3b32e5",
        ),
        (
            "common_tlds",
            "84932f1146905a3d8b6d7a7e89a7b948c0be9579d060590bc3c0e86deebf3d8b",
        ),
        (
            "abused_tlds",
            "3f16ae9d59ab5591f1142de77d60eb9a853945fb33ce8dcc5ce5b91b061a5e4e",
        ),
    ];
    for (name, sha) in pinned {
        assert_eq!(
            sha256_hex(&root.join(format!("{name}.dict"))),
            sha,
            "{name}"
        );
    }
}

fn data_lines(bytes: &[u8]) -> Vec<String> {
    String::from_utf8(bytes.to_vec())
        .unwrap()
        .lines()
        .filter(|l| !l.starts_with('#') && !l.is_empty())
        .map(String::from)
        .collect()
}

/// Upstream keeps a `--tld` line only if it matches
/// `^[a-z0-9-]{2,63}(?:\.[a-z0-9-]{2,63})?$`; every data line of
/// `cc_slds.dict` must survive, no header line may, and the suffixes whose
/// parent answers any label (wildcards) stay out.
#[test]
fn cc_slds_dict_is_valid() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("dictionaries");
    let bytes = fs::read(root.join("cc_slds.dict")).unwrap();
    assert!(bytes.starts_with(b"# source:"));
    let text = String::from_utf8(bytes.clone()).unwrap();
    let header: Vec<&str> = text.lines().take_while(|l| l.starts_with('#')).collect();
    assert!(
        header.iter().any(|l| l.contains("2026-11-30")),
        "the header is dated"
    );
    let excluded = ["co.com", "de.com", "eu.com", "com.ph", "ph"];
    for suffix in excluded {
        assert!(
            header
                .iter()
                .any(|l| l.split([' ', ',', ':', ';', '(', ')']).any(|w| w == suffix)),
            "the header explains why {suffix} is left out"
        );
    }

    let list = parse_tld_dictionary(&bytes).unwrap();
    let lines = data_lines(&bytes);
    assert_eq!(list.len(), lines.len(), "a cc-SLD line was filtered out");
    let mut sorted = list.clone();
    sorted.sort();
    let mut want = lines.clone();
    want.sort();
    assert_eq!(sorted, want);
    for suffix in excluded {
        assert!(!list.iter().any(|s| s == suffix), "{suffix} is a wildcard");
    }
    for suffix in ["co.uk", "com.au", "us.com", "co.za", "com.br"] {
        assert!(list.iter().any(|s| s == suffix), "{suffix} missing");
    }
    assert!(list.iter().all(|s| s.split('.').count() == 2), "{list:?}");
    assert!((20..=40).contains(&list.len()), "{}", list.len());

    // The suffixes reach tld-swap unchanged.
    let mut f = Fuzzer::new("github.com", &[], &list).unwrap();
    f.generate(&["tld-swap".to_string()]);
    let got: Vec<&str> = f.domains().iter().map(|p| p.domain.as_str()).collect();
    assert!(got.contains(&"github.co.uk"), "{got:?}");
    assert!(got.contains(&"github.us.com"), "{got:?}");
    assert!(!got.contains(&"github.co.com"), "{got:?}");
}

/// The www-prefix squats (wwwbrand.com, wbrand.com) come from the
/// `dictionary` fuzzer: `w` is a single letter and must pass the
/// dictionary filter (`^(?:(?:xn--)[a-z0-9-]{3,59}|[a-z0-9-]{1,63})$`).
#[test]
fn phishing_dict_has_www_prefixes() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("dictionaries");
    let words = read_dictionary(&root.join("phishing.dict")).unwrap();
    for w in ["www", "ww", "w"] {
        assert!(words.iter().any(|x| x == w), "{w} missing");
    }
    assert_eq!(parse_dictionary(b"w\n").unwrap(), ["w"]);

    let mut f = Fuzzer::new("github.com", &words, &[]).unwrap();
    f.generate(&["dictionary".to_string()]);
    let got: Vec<&str> = f.domains().iter().map(|p| p.domain.as_str()).collect();
    for d in [
        "wwwgithub.com",
        "www-github.com",
        "githubwww.com",
        "wwgithub.com",
        "wgithub.com",
        "w-github.com",
    ] {
        assert!(got.contains(&d), "{d} missing");
    }
}

/// Every bundled dictionary is described in the README.
#[test]
fn readme_lists_every_bundled_dictionary() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let readme = fs::read_to_string(root.join("README.md")).unwrap();
    for entry in fs::read_dir(root.join("dictionaries")).unwrap() {
        let name = entry.unwrap().file_name().into_string().unwrap();
        assert!(readme.contains(&name), "README does not mention {name}");
    }
}
