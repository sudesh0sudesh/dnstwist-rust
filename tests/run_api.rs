//! The library entry point `run(Options)` and its two-phase validation,
//! against the CLI fixtures (`tests/golden/cli`) and the scan fixtures
//! (`tests/golden/scan`).

mod support;

use dnstwist::cli::args::{self, Parsed};
use dnstwist::cli::options_from_args;
use dnstwist::{
    CancelToken, Error, Format, Fuzzer, Options, Permutation, ScanCallbacks, ScanError, ScanReport,
    run, sort_permutations, validate_post_output, validate_pre_output,
};
use serde_json::{Value, json};
use std::collections::{BTreeSet, HashMap};
use std::fs;
use std::net::UdpSocket;
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::{Duration, Instant};
use support::cli::{Placeholders, fixtures};
use support::fakes::rdap_domain;
use support::fakes::{DnsTable, Endpoint, FakeDns, FakeEndpoint, FakeRdap, RdapReply, Scenario};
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

/// A fixture's environment with the placeholder paths filled in.
fn fixture_env(case: &Value, ph: &Placeholders) -> HashMap<String, String> {
    case["env"]
        .as_object()
        .unwrap()
        .iter()
        .map(|(k, v)| (k.clone(), ph.subst(v.as_str().unwrap())))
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
        let o = options_from_args(&parsed, &fixture_env(&case, &ph));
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
                    // The CLI words this library error as argparse's.
                    Err(Error::Scan(ScanError::GeoipDatabase(_))) => {
                        assert!(parsed.geoip, "{name}");
                        want.to_string()
                    }
                    Err(e) => e.to_string(),
                    Ok(_) => panic!("{name}: both steps passed, want {want:?}"),
                }
            }
        };
        assert_eq!(got, want, "{name}");
        validated += 1;
    }
    assert_eq!((validated, argparse), (23, 3));
}

#[test]
fn run_list_matches_the_cli_list_fixtures() {
    let ph = Placeholders::new("run-list");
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
        let o = options_from_args(&parsed, &fixture_env(&case, &ph));
        assert_eq!(o.format.as_deref(), Some("list"), "{name}");
        let out = run(&o, &CancelToken::new(), ScanCallbacks::default()).unwrap();
        assert_eq!(out.report, ScanReport::default(), "{name}: no scan");
        let rows = out.rows;
        let mut sorted = rows.clone();
        sort_permutations(&mut sorted);
        assert_eq!(rows, sorted, "{name}: sorted");
        let stdout = ph.subst(case["stdout"].as_str().unwrap());
        assert_eq!(format!("{}\n", Format::new(&rows).list()), stdout, "{name}");
        checked += 1;
    }
    assert_eq!(checked, 34);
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

    let out = run(&o, &CancelToken::new(), ScanCallbacks::default()).unwrap();
    assert_eq!(out.report.timeouts, 0);
    let rows = out.rows;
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
    let rows = run(&o, &CancelToken::new(), ScanCallbacks::default())
        .unwrap()
        .rows;
    let registered: Vec<Value> = want
        .iter()
        .filter(|w| w.as_object().unwrap().len() > 2)
        .cloned()
        .collect();
    assert_eq!(registered.len(), 3);
    assert_eq!(rows.iter().map(row_json).collect::<Vec<_>>(), registered);
}

#[test]
fn on_row_streams_every_scanned_row_before_filtering() {
    let scenario = Scenario::load("basic");
    let fx = fixture("basic");
    let fakes = scenario.start_dns();
    let mut o = Options::new("example.test");
    o.fuzzers = Some("*original,omission".into());
    o.registered = true;
    o.scan = options(&fx, &fakes, 2);
    let mut streamed: Vec<Permutation> = Vec::new();
    let mut on_row = |p: &Permutation| streamed.push(p.clone());
    let callbacks = ScanCallbacks {
        on_row: Some(&mut on_row),
        ..ScanCallbacks::default()
    };
    let rows = run(&o, &CancelToken::new(), callbacks).unwrap().rows;
    // Only `example.test` is registered; every omission row is streamed
    // too, before the `registered` filter.
    assert_eq!(
        rows.iter().map(|r| r.domain.as_str()).collect::<Vec<_>>(),
        ["example.test"]
    );
    let mut fuzz = Fuzzer::new("example.test", &[], &[]).unwrap();
    fuzz.generate(&["*original".into(), "omission".into()]);
    assert_eq!(streamed.len(), fuzz.domains().len());
    // Streamed rows carry every record; returned rows only the first
    // (`all` is off).
    let original = streamed
        .iter()
        .find(|r| r.domain == "example.test")
        .unwrap();
    assert_eq!(original.dns_ns.as_ref().unwrap().len(), 2);
    assert_eq!(rows[0].dns_ns.as_ref().unwrap().len(), 1);
}

/// A whois-kind endpoint on 127.0.0.1 answering `replies`
/// (`"<server> <domain>"` -> reply text) as `server`.
fn whois_server(server: &str, replies: Value) -> FakeEndpoint {
    let endpoint = Endpoint::from_json(&json!({"kind": "whois"}), server, &replies).unwrap();
    FakeEndpoint::start(endpoint)
}

#[test]
fn run_fills_registration_and_reports_whois_errors() {
    let ph = Placeholders::new("run-whois");
    let dir = ph.subst("{EXISTING}");
    let dir = std::path::Path::new(&dir).parent().unwrap().to_path_buf();
    let tlds = dir.join("whois-tlds");
    let psl = dir.join("whois-psl");
    fs::write(&tlds, "net\nzz\n").unwrap();
    fs::write(&psl, "com\nnet\nzz\n").unwrap();

    // Three registered candidates: `com` answers over RDAP, `net` over
    // WHOIS, and `zz` has no WHOIS server: its referral to whois.iana.org
    // is refused (not in the connect map).
    let mut table = serde_json::Map::new();
    for (n, domain) in ["example.com", "example.net", "example.zz"]
        .iter()
        .enumerate()
    {
        table.insert(
            format!("{domain} NS"),
            json!({"answer": [format!("{domain}. 300 IN NS ns.{domain}.")]}),
        );
        table.insert(
            format!("{domain} A"),
            json!({"answer": [format!("{domain}. 300 IN A 192.0.2.{}", n + 1)]}),
        );
    }
    let dns = FakeDns::start(DnsTable::from_json(&Value::Object(table)));
    let rdap = FakeRdap::start(
        &["com"],
        None,
        vec![(
            "example.com".into(),
            RdapReply::Json(
                200,
                rdap_domain(
                    "example.com",
                    Some("RDAP Registrar"),
                    Some("2001-02-03T04:05:06Z"),
                ),
            ),
        )],
    );
    let verisign = whois_server(
        "whois.verisign-grs.com",
        json!({"whois.verisign-grs.com example.net":
            "Domain Name: EXAMPLE.NET\r\nRegistrar: Net Registrar, Inc.\r\nCreation Date: 2010-05-06T00:00:00Z\r\n"}),
    );

    let mut o = Options::new("example.com");
    o.fuzzers = Some("*original,tld-swap".into());
    o.tld = Some(tlds);
    o.psl_file = Some(psl);
    o.registered = true;
    o.whois = true;
    o.format = Some("json".into());
    o.scan.threads = 2;
    o.scan.tunables.dns_timeout = 1.0;
    o.scan.test_hooks.dns_servers = vec![dns.addr];
    o.scan.test_hooks.rdap_bootstrap_url = Some(rdap.bootstrap_url.clone());
    o.scan.test_hooks.connect_map = Some(vec![(
        ("whois.verisign-grs.com".to_string(), 43),
        verisign.addr,
    )]);

    let messages = Mutex::new(Vec::<String>::new());
    let on_debug = |m: &str| messages.lock().unwrap().push(m.to_string());
    let mut streamed: Vec<Permutation> = Vec::new();
    let mut on_row = |p: &Permutation| streamed.push(p.clone());
    let callbacks = ScanCallbacks {
        on_row: Some(&mut on_row),
        on_debug: Some(&on_debug),
        ..ScanCallbacks::default()
    };
    let rows = run(&o, &CancelToken::new(), callbacks).unwrap().rows;
    let got: Vec<Value> = rows.iter().map(row_json).collect();
    assert_eq!(
        got,
        [
            json!({"fuzzer": "*original", "domain": "example.com",
                   "dns_ns": ["ns.example.com"], "dns_a": ["192.0.2.1"],
                   "whois_registrar": "RDAP Registrar", "whois_created": "2001-02-03"}),
            json!({"fuzzer": "tld-swap", "domain": "example.net",
                   "dns_ns": ["ns.example.net"], "dns_a": ["192.0.2.2"],
                   "whois_registrar": "Net Registrar, Inc.", "whois_created": "2010-05-06"}),
            json!({"fuzzer": "tld-swap", "domain": "example.zz",
                   "dns_ns": ["ns.example.zz"], "dns_a": ["192.0.2.3"]}),
        ]
    );
    // Streamed rows are the scan's: no registration fields yet.
    assert_eq!(streamed.len(), 3);
    assert!(
        streamed
            .iter()
            .all(|r| r.whois_registrar.is_none() && r.whois_created.is_none())
    );
    // The refused lookup (default-deny connect map) reached on_debug, once;
    // RDAP was asked once for `com`.
    let messages = messages.into_inner().unwrap();
    let whois: Vec<&String> = messages
        .iter()
        .filter(|m| m.starts_with("whois."))
        .collect();
    assert_eq!(
        whois,
        ["whois.iana.org: whois.iana.org:43 is not in the test connect map"],
        "{messages:?}"
    );
    assert_eq!(rdap.hits("/dns.json"), 1);
    assert_eq!(rdap.hits("/rdap/domain/example.com"), 1);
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
        let out = run(&o, &CancelToken::new(), ScanCallbacks::default()).unwrap();
        assert!(started.elapsed() < Duration::from_secs(2));
        assert_eq!(out.report, ScanReport::default());
        let rows = out.rows;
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
    assert!(
        matches!(&err, Error::Usage(m) if m == "invalid output format (choose from cli, csv, json, list)"),
        "{err:?}"
    );
    assert_eq!(
        err.to_string(),
        "invalid output format (choose from cli, csv, json, list)"
    );
}

#[test]
fn lsh_choices_are_validated_like_argparse() {
    // Upstream's library mode builds an argv, so argparse rejects a bad
    // choice first, before the --registered/--unregistered check
    // (messages checked against the pinned venv).
    for (value, want) in [
        (
            "bogus",
            "argument --lsh: invalid choice: 'bogus' (choose from ssdeep, tlsh)",
        ),
        (
            "",
            "argument --lsh: invalid choice: '' (choose from ssdeep, tlsh)",
        ),
        (
            "a'b",
            "argument --lsh: invalid choice: \"a'b\" (choose from ssdeep, tlsh)",
        ),
    ] {
        let mut o = Options::new("x.com");
        o.lsh = Some(value.into());
        o.registered = true;
        o.unregistered = true;
        let err = validate_pre_output(&o).unwrap_err();
        assert!(matches!(&err, Error::Usage(m) if m == want), "{err:?}");
    }
    for value in ["ssdeep", "tlsh"] {
        let mut o = Options::new("x.com");
        o.lsh = Some(value.into());
        o.format = Some("list".into());
        assert!(run(&o, &CancelToken::new(), ScanCallbacks::default()).is_ok());
        o.format = None;
        let err = run(&o, &CancelToken::new(), ScanCallbacks::default()).unwrap_err();
        assert!(matches!(err, Error::Unsupported(_)), "{err:?}");
    }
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
    assert!(matches!(err, Error::Cancelled), "{err:?}");
    // The list path does not scan, so it does not consult the token.
    o.format = Some("list".into());
    assert!(run(&o, &cancel, ScanCallbacks::default()).is_ok());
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
