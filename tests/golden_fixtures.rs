//! Sanity checks on the committed golden fixtures.

mod support;

use std::fs;
use std::path::PathBuf;
use support::golden::{self, GZ_THRESHOLD, json, json_files};

fn golden() -> PathBuf {
    golden::dir("")
}

#[test]
fn fixtures_parse() {
    for name in [
        "domain_tld",
        "idna",
        "url",
        "fqdn",
        "dict_read",
        "format/rows",
    ] {
        let path = golden().join(format!("{name}.json"));
        let value = json(&path);
        let rows = value
            .as_array()
            .unwrap_or_else(|| panic!("{name}: not an array"));
        assert!(!rows.is_empty(), "{name}: empty");
    }

    let mut generated_rows = 0;
    for dir in ["generate", "cli"] {
        let files = json_files(&golden().join(dir));
        assert!(!files.is_empty(), "{dir}: no fixtures");
        for path in files {
            let value = json(&path);
            assert!(value.is_object(), "{}: not an object", path.display());
            if dir == "generate" {
                // Some fuzzers legitimately yield nothing (cyrillic on a name
                // with a '-'), so only the shape is checked per case.
                let rows = value["rows"].as_array().expect("rows");
                generated_rows += rows.len();
            } else {
                assert_eq!(value["argv0"], "dnstwist", "{}", path.display());
            }
        }
    }

    assert!(generated_rows > 0, "generate: no rows at all");

    for name in [
        "out.json",
        "out.csv",
        "out.csv.expected_rust",
        "out.list",
        "out.cli.plain",
        "out.cli.tty",
    ] {
        let path = golden().join("format").join(name);
        let text = fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        assert!(!text.is_empty(), "{name}: empty");
    }
}

/// The storage rule (`tools/reference/golden.py` `write_bytes_fixture`): a
/// JSON fixture over 200 KiB is stored only as `.json.gz`, every other one
/// only plain; each `.gz` has the fixed header and decompresses to valid
/// UTF-8 JSON.
#[test]
fn large_fixtures_are_compressed() {
    let mut stack = vec![golden()];
    let mut compressed = 0;
    while let Some(dir) = stack.pop() {
        for entry in fs::read_dir(&dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                stack.push(path);
                continue;
            }
            let name = path.file_name().unwrap().to_str().unwrap();
            if let Some(plain) = name.strip_suffix(".gz") {
                assert!(plain.ends_with(".json"), "{}", path.display());
                // golden.py's fixed header: no mtime, no name, OS 255.
                let raw = fs::read(&path).unwrap();
                assert_eq!(raw[..4], [0x1f, 0x8b, 8, 0], "{}", path.display());
                assert_eq!(raw[4..8], [0, 0, 0, 0], "{}: mtime", path.display());
                assert_eq!(raw[9], 255, "{}: OS byte", path.display());
                let plain = path.with_file_name(plain);
                assert!(!plain.exists(), "{} stored twice", plain.display());
                let text = golden::read(&plain);
                assert!(text.len() > GZ_THRESHOLD, "{}: small", path.display());
                serde_json::from_str::<serde_json::Value>(&text)
                    .unwrap_or_else(|e| panic!("{}: {e}", path.display()));
                compressed += 1;
            } else if name.ends_with(".json") {
                let len = fs::metadata(&path).unwrap().len();
                assert!(
                    len <= GZ_THRESHOLD as u64,
                    "{}: {len} bytes, not compressed",
                    path.display()
                );
            }
        }
    }
    assert!(compressed >= 18, "only {compressed} compressed fixtures");
}
