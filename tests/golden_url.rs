//! Golden tests for `Url::parse`/`full_uri` and `valid_fqdn` against upstream
//! dnstwist's `UrlParser` and `VALID_FQDN_REGEX`.

use dnstwist::url::{Url, UrlError, valid_fqdn};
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

fn opt(v: &serde_json::Value) -> Option<String> {
    v.as_str().map(str::to_string)
}

#[test]
fn url_matches_python() {
    let mut failures = Vec::new();
    let all = rows("url.json");
    for row in &all {
        let input = row["input"].as_str().unwrap();
        let got = Url::parse(input);
        let ok = &row["ok"];
        if ok.is_null() {
            if got.is_ok() {
                failures.push(format!("{input:?}: expected Err, got {got:?}"));
            }
            continue;
        }
        let u = match got {
            Ok(u) => u,
            Err(e) => {
                failures.push(format!("{input:?}: expected Ok, got {e:?}"));
                continue;
            }
        };
        let want = Url {
            scheme: ok["scheme"].as_str().unwrap().to_string(),
            domain: ok["domain"].as_str().unwrap().to_string(),
            username: opt(&ok["username"]),
            password: opt(&ok["password"]),
            port: ok["port"].as_u64().map(|p| p as u16),
            path: ok["path"].as_str().unwrap().to_string(),
            query: ok["query"].as_str().unwrap().to_string(),
            fragment: ok["fragment"].as_str().unwrap().to_string(),
        };
        if u != want {
            failures.push(format!("{input:?}: got {u:?}, want {want:?}"));
        }
        if u.full_uri(None) != ok["full_uri"].as_str().unwrap() {
            failures.push(format!("{input:?}: full_uri {:?}", u.full_uri(None)));
        }
        if u.full_uri(Some("x.test")) != ok["full_uri_x"].as_str().unwrap() {
            failures.push(format!(
                "{input:?}: full_uri_x {:?}",
                u.full_uri(Some("x.test"))
            ));
        }
    }
    assert!(
        failures.is_empty(),
        "{} of {} url cases differ:\n{}",
        failures.len(),
        all.len(),
        failures.join("\n")
    );
}

#[test]
fn fqdn_matches_python_regex() {
    let mut failures = Vec::new();
    let all = rows("fqdn.json");
    for row in &all {
        let input = row["input"].as_str().unwrap();
        let want = row["valid"].as_bool().unwrap();
        if valid_fqdn(input) != want {
            failures.push(format!("{input:?}: want {want}"));
        }
    }
    assert!(
        failures.is_empty(),
        "{} of {} fqdn cases differ:\n{}",
        failures.len(),
        all.len(),
        failures.join("\n")
    );
}

#[test]
fn fqdn_trailing_newline_quirk() {
    assert!(valid_fqdn("a.com\n"));
    assert!(!valid_fqdn("a.com\n\n"));
    assert!(!valid_fqdn("a\n.com"));
    // Length counts exclude the one tolerated trailing newline.
    assert!(valid_fqdn("a.bc\n"));
    assert!(!valid_fqdn("a.b\n"));
}

#[test]
fn url_error_kinds_and_edges() {
    assert_eq!(Url::parse(""), Err(UrlError::Empty));
    assert_eq!(Url::parse("ftp://x.com"), Err(UrlError::InvalidScheme));
    assert_eq!(Url::parse("http://[::1]/"), Err(UrlError::InvalidDomain));
    // Port 0 parses but full_uri omits it; params are dropped.
    let u = Url::parse("http://x.com:0/a;b?c#d").unwrap();
    assert_eq!(u.port, Some(0));
    assert_eq!(u.full_uri(None), "http://x.com/a?c#d");
    // Leading zeros and empty port.
    assert_eq!(Url::parse("x.com:0080").unwrap().port, Some(80));
    assert_eq!(Url::parse("x.com:").unwrap().port, None);
    // Non-ASCII digits are rejected as ports.
    assert!(Url::parse("x.com:\u{b2}").is_err());
    // Last '@' wins; empty username is kept but not emitted.
    let u = Url::parse("a@b@x.com").unwrap();
    assert_eq!(u.username.as_deref(), Some("a@b"));
    let u = Url::parse("@x.com").unwrap();
    assert_eq!(u.username.as_deref(), Some(""));
    assert_eq!(u.full_uri(None), "http://x.com");
    // Params only split from the last path segment.
    let u = Url::parse("x.com/a;b/c").unwrap();
    assert_eq!(u.path, "/a;b/c");
    // First '?' and first '#'.
    let u = Url::parse("x.com/p#f?g").unwrap();
    assert_eq!((u.query.as_str(), u.fragment.as_str()), ("", "f?g"));
    // Control stripping and the "://" test on the raw input.
    assert_eq!(Url::parse("  http://x.com").unwrap().domain, "x.com");
    assert!(Url::parse(" x.com").is_err());
    // IPvFuture bracket host passes urlsplit and validates as a domain.
    assert_eq!(Url::parse("http://[v1.ab]/").unwrap().domain, "v1.ab");
    // Brackets in userinfo trigger the host check.
    assert!(Url::parse("u[x]@x.com").is_err());
    assert_eq!(Url::parse("u[x]@vab.cd").unwrap().domain, "vab.cd");
    assert!(Url::parse("http://[x.com").is_err());
}
