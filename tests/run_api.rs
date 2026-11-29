//! The library entry point `run(Options)` and its two-phase validation,
//! against the CLI fixtures (`tests/golden/cli`) and the scan fixtures
//! (`tests/golden/scan`).

mod support;

use dnstwist::cli::args::{self, Parsed};
use dnstwist::cli::options_from_args;
use dnstwist::{
    CancelToken, Error, Format, Fuzzer, Options, ScanCallbacks, ScanError, run, sort_permutations,
    validate_post_output, validate_pre_output,
};
use serde_json::Value;
use std::collections::{BTreeSet, HashMap};
use std::fs;
use std::net::UdpSocket;
use std::path::PathBuf;
use std::time::{Duration, Instant};
use support::cli::{Placeholders, fixtures};
use support::fakes::{DnsTable, FakeDns, Scenario};
use support::scan::{fixture, options, row_json};

const USAGE: &str = "usage: dnstwist [OPTION]... DOMAIN\ndnstwist: error: ";

/// A fixture's arguments with the placeholder paths filled in.
fn fixture_args(case: &Value, ph: &Placeholders) -> Vec<String> {
    case["args"]
        .as_array()
        .unwrap()
        .iter()
        .map(|a| ph.subst(a.as_str().unwrap()))
        .collect()
}

fn parse(args: &[String]) -> Result<args::Args, String> {
    match args::parse(args, 4, "ua")? {
        Parsed::Args(a) => Ok(*a),
        Parsed::Version => panic!("--version"),
    }
}

#[test]
fn validation_gives_the_cli_usage_errors() {
    let ph = Placeholders::new("run-api");
    let env = HashMap::new();
    let (mut validated, mut argparse) = (0, 0);
    for (name, case) in fixtures() {
        if case["exit"] != 2 {
            continue;
        }
        let args = fixture_args(&case, &ph);
        let stderr = ph.subst(case["stderr"].as_str().unwrap());
        let want = stderr
            .strip_prefix(USAGE)
            .and_then(|m| m.strip_suffix('\n'))
            .unwrap_or_else(|| panic!("{name}: {stderr:?}"));
        let parsed = match parse(&args) {
            Ok(a) => a,
            Err(msg) => {
                // argparse's own errors come before any validation.
                assert_eq!(msg, want, "{name}");
                argparse += 1;
                continue;
            }
        };
        fs::write(ph.subst("{EXISTING}"), b"").unwrap();
        let o = options_from_args(&parsed, &env);
        let got = match validate_pre_output(&o) {
            Err(e) => e.to_string(),
            Ok(prepared) => {
                if let Some(path) = &parsed.output {
                    // The CLI opens `-o` between the two steps.
                    assert!(
                        want.starts_with(&format!("unable to open {path} (")),
                        "{name}: {want}"
                    );
                    validated += 1;
                    continue;
                }
                match validate_post_output(&o, prepared) {
                    Err(e) => e.to_string(),
                    Ok(_) => panic!("{name}: both steps passed, want {want:?}"),
                }
            }
        };
        assert_eq!(got, want, "{name}");
        validated += 1;
    }
    assert_eq!((validated, argparse), (21, 3));
}

#[test]
fn run_list_matches_the_cli_list_fixtures() {
    let ph = Placeholders::new("run-list");
    let env = HashMap::new();
    let mut checked = 0;
    for (name, case) in fixtures() {
        let args = fixture_args(&case, &ph);
        if case["exit"] != 0 || !args.iter().any(|a| a == "list") {
            continue;
        }
        let parsed = parse(&args).unwrap();
        if parsed.output.is_some() {
            continue; // the list went to the `-o` file
        }
        let o = options_from_args(&parsed, &env);
        assert_eq!(o.format.as_deref(), Some("list"), "{name}");
        let rows = run(&o, &CancelToken::new(), ScanCallbacks::default()).unwrap();
        let mut sorted = rows.clone();
        sort_permutations(&mut sorted);
        assert_eq!(rows, sorted, "{name}: sorted");
        let stdout = ph.subst(case["stdout"].as_str().unwrap());
        assert_eq!(format!("{}\n", Format::new(&rows).list()), stdout, "{name}");
        checked += 1;
    }
    assert_eq!(checked, 33);
}

#[test]
fn run_scans_the_basic_scenario() {
    let scenario = Scenario::load("basic");
    let fx = fixture("basic");
    let fakes = scenario.start_dns();
    let mut o = Options::new("example.test");
    o.fuzzers = Some("*original,addition,homoglyph,omission,replacement".into());
    o.format = Some("json".into());
    o.scan = options(&fx, &fakes, 4);
    let want: Vec<Value> = fx["rows"].as_array().unwrap().clone();

    let rows = run(&o, &CancelToken::new(), ScanCallbacks::default()).unwrap();
    let mut sorted = rows.clone();
    sort_permutations(&mut sorted);
    assert_eq!(rows, sorted, "sorted");
    // The scenario labels its rows itself; the fuzzer generates
    // `exanple.test` by homoglyph before replacement. Compare the rest.
    let without_fuzzer = |mut v: Value| {
        v.as_object_mut().unwrap().remove("fuzzer");
        v
    };
    let by_domain: HashMap<&str, Value> = rows
        .iter()
        .map(|r| (r.domain.as_str(), without_fuzzer(row_json(r))))
        .collect();
    for w in &want {
        let domain = w["domain"].as_str().unwrap();
        assert_eq!(by_domain[domain], without_fuzzer(w.clone()), "{domain}");
    }
    // Every other candidate is unknown to the fake DNS (NXDOMAIN).
    let named: BTreeSet<&str> = want.iter().map(|w| w["domain"].as_str().unwrap()).collect();
    assert!(rows.len() > want.len());
    for r in rows.iter().filter(|r| !named.contains(r.domain.as_str())) {
        assert!(!r.is_registered(), "{}", r.domain);
    }

    // `registered` keeps exactly the fixture's registered rows, in order.
    o.registered = true;
    let rows = run(&o, &CancelToken::new(), ScanCallbacks::default()).unwrap();
    let registered: Vec<Value> = want
        .iter()
        .filter(|w| w.as_object().unwrap().len() > 2)
        .cloned()
        .collect();
    assert_eq!(registered.len(), 3);
    assert_eq!(rows.iter().map(row_json).collect::<Vec<_>>(), registered);
}

#[test]
fn run_streams_rows_and_debug() {
    let scenario = Scenario::load("basic");
    let fx = fixture("basic");
    let fakes = scenario.start_dns();
    let mut o = Options::new("example.test");
    o.fuzzers = Some("*original,omission".into());
    o.scan = options(&fx, &fakes, 2);
    let mut streamed = 0;
    let mut on_row = |_: &dnstwist::Permutation| streamed += 1;
    let callbacks = ScanCallbacks {
        on_row: Some(&mut on_row),
        ..ScanCallbacks::default()
    };
    let rows = run(&o, &CancelToken::new(), callbacks).unwrap();
    assert_eq!(streamed, rows.len());
}

/// A UDP port with nothing listening.
fn closed_port() -> std::net::SocketAddr {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    socket.local_addr().unwrap()
}

#[test]
fn list_format_never_touches_the_network() {
    let fake = FakeDns::start(DnsTable::default());
    for dns in [closed_port(), fake.addr] {
        let mut o = Options::new("example.test");
        o.format = Some("list".into());
        o.whois = true;
        o.scan.banners = true;
        o.scan.mxcheck = true;
        o.scan.tunables.dns_timeout = 5.0;
        o.scan.test_hooks.dns_servers = vec![dns];
        o.scan.test_hooks.connect_map = Some(Vec::new());
        let started = Instant::now();
        let rows = run(&o, &CancelToken::new(), ScanCallbacks::default()).unwrap();
        assert!(started.elapsed() < Duration::from_secs(2));
        let mut fuzz = Fuzzer::new("example.test", &[], &[]).unwrap();
        fuzz.generate(&[]);
        let mut want = fuzz.into_domains();
        sort_permutations(&mut want);
        assert_eq!(rows, want);
        assert!(
            rows.iter()
                .all(|r| !r.is_registered() && r.dns_status.is_none())
        );
    }
    assert!(fake.queries().is_empty(), "{:?}", fake.queries());
}

#[test]
fn format_is_validated() {
    let mut o = Options::new("example.test");
    o.format = Some("xml".into());
    let err = run(&o, &CancelToken::new(), ScanCallbacks::default()).unwrap_err();
    assert_eq!(
        err,
        Error::Usage("invalid output format (choose from cli, csv, json, list)".into())
    );
    assert_eq!(
        err.to_string(),
        "invalid output format (choose from cli, csv, json, list)"
    );
}

#[test]
fn errors_are_typed() {
    let mut o = Options::new("example.test");
    o.dictionary = Some(PathBuf::from("/nonexistent/dnstwist-dict"));
    let err = validate_pre_output(&o).unwrap_err();
    assert!(matches!(err, Error::Input(_)), "{err:?}");
    assert_eq!(
        err.to_string(),
        "unable to open /nonexistent/dnstwist-dict (no such file or directory)"
    );
    assert!(std::error::Error::source(&err).is_some());

    // The GeoIP database is opened in the second step.
    let mut o = Options::new("example.test");
    o.scan.geoip = Some(PathBuf::from("/nonexistent/dnstwist.mmdb"));
    let prepared = validate_pre_output(&o).unwrap();
    let err = validate_post_output(&o, prepared).unwrap_err();
    assert!(
        matches!(err, Error::Scan(ScanError::GeoipDatabase(_))),
        "{err:?}"
    );

    // Threads, nameservers and an empty fuzzer selection.
    let mut o = Options::new("example.test");
    o.scan.threads = 0;
    assert_eq!(
        validate_pre_output(&o).unwrap_err().to_string(),
        "number of threads must be greater than zero"
    );
    let mut o = Options::new("example.test");
    o.scan.nameservers = vec!["1.2.3.4".into(), "::1".into(), "bad".into()];
    assert_eq!(
        validate_pre_output(&o).unwrap_err().to_string(),
        "invalid nameserver: bad"
    );
    let mut o = Options::new("example.test");
    o.fuzzers = Some("dictionary".into());
    o.format = Some("list".into());
    assert_eq!(
        run(&o, &CancelToken::new(), ScanCallbacks::default())
            .unwrap_err()
            .to_string(),
        "selected fuzzing algorithms do not generate any permutations for provided input domain"
    );
}

#[test]
fn cancelled_run_is_an_error() {
    let mut o = Options::new("example.test");
    o.scan.test_hooks.dns_servers = vec![closed_port()];
    o.scan.test_hooks.connect_map = Some(Vec::new());
    let cancel = CancelToken::new();
    cancel.cancel();
    let err = run(&o, &cancel, ScanCallbacks::default()).unwrap_err();
    assert_eq!(err, Error::Cancelled);
}

#[cfg(feature = "serde")]
#[test]
fn serde_matches_upstream_json() {
    use dnstwist::{DnsStatus, Permutation};
    let rows = support::format::rows();
    let got = serde_json::to_value(&rows).unwrap();
    let want: Value = serde_json::from_str(&support::format::read("out.json")).unwrap();
    assert_eq!(got, want);
    // `dns_status` is not an upstream field.
    let mut row = Permutation::new("addition", "a.test");
    row.dns_status = Some(DnsStatus::Timeout);
    assert_eq!(
        serde_json::to_value(&row).unwrap(),
        serde_json::json!({"fuzzer": "addition", "domain": "a.test"})
    );
}
