//! Sanity checks on the committed golden fixtures.

use std::fs;
use std::path::{Path, PathBuf};

fn golden() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/golden")
}

fn json(path: &Path) -> serde_json::Value {
    let text = fs::read_to_string(path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    serde_json::from_str(&text).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

fn json_files(dir: &Path) -> Vec<PathBuf> {
    let mut files: Vec<_> = fs::read_dir(dir)
        .unwrap_or_else(|e| panic!("{}: {e}", dir.display()))
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|x| x == "json"))
        .collect();
    files.sort();
    files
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
