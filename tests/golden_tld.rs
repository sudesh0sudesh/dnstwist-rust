//! Golden tests for domain splitting against the Python `tld` package.

use dnstwist::tld::{DomainParts, domain_tld};
use std::fs;
use std::path::Path;

fn parts(s: &str, d: &str, t: &str) -> DomainParts {
    DomainParts {
        subdomain: s.into(),
        domain: d.into(),
        tld: t.into(),
    }
}

#[test]
fn domain_tld_matches_python() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/golden/domain_tld.json");
    let value: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(path).unwrap()).unwrap();
    let rows = value.as_array().unwrap();
    assert!(!rows.is_empty());
    for row in rows {
        let input = row["input"].as_str().unwrap();
        let out = row["output"].as_array().unwrap();
        let want = parts(
            out[0].as_str().unwrap(),
            out[1].as_str().unwrap(),
            out[2].as_str().unwrap(),
        );
        assert_eq!(domain_tld(input), want, "input {input:?}");
    }
}

#[test]
fn explicit_cases() {
    assert_eq!(domain_tld("co.uk"), parts("", "co.uk", "co.uk"));
    assert_eq!(
        domain_tld("example.xn--55qx5d.cn"),
        parts("example", "xn--55qx5d", "cn")
    );
    assert_eq!(
        domain_tld("foo.city.kawasaki.jp"),
        parts("foo", "city", "kawasaki.jp")
    );
    assert_eq!(
        domain_tld("example.xn--fiqs8s"),
        parts("", "example", "xn--fiqs8s")
    );
    assert_eq!(domain_tld("co.uk."), parts("", "co.uk.", "co.uk."));
}

#[test]
fn empty_label_before_suffix_uses_tld_as_domain() {
    assert_eq!(domain_tld("foo..co.uk"), parts("foo", "co.uk", "co.uk"));
    assert_eq!(domain_tld(".com"), parts("", "com", "com"));
}

#[test]
fn parse_splits_lines_like_python() {
    use dnstwist::tld::{SuffixList, domain_tld_with};
    // \r, \x0b, \x0c and U+2028 terminate lines in Python's splitlines.
    let list = SuffixList::parse("aa\rbb\x0bcc\x0cdd\u{2028}ee\r\nff\n");
    for tld in ["aa", "bb", "cc", "dd", "ee", "ff"] {
        assert_eq!(
            domain_tld_with(&list, &format!("x.{tld}")),
            parts("", "x", tld),
            "{tld}"
        );
    }
}
