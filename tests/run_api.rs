//! The library entry point `run(Options)` and its two-phase validation,
//! against the CLI fixtures (`tests/golden/cli`) and the scan fixtures
//! (`tests/golden/scan`).

mod support;

use dnstwist::cli::args::{self, Parsed};
use dnstwist::cli::options_from_args;
use dnstwist::{
    CancelToken, Error, FetchErrorKind, Format, Fuzzer, Options, Permutation, Resolvers,
    ScanCallbacks, ScanError, ScanReport, run, sort_permutations, validate_post_output,
    validate_pre_output,
};
use serde_json::{Value, json};
use std::cell::RefCell;
use std::collections::{BTreeSet, HashMap};
use std::fs;
use std::net::UdpSocket;
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use support::cli::{Placeholders, fixtures};
use support::fakes::rdap_domain;
use support::fakes::{
    DnsTable, Endpoint, FakeDns, FakeEndpoint, FakeRdap, RdapReply, Scenario, ScriptedTcp,
};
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
    // `on_row` runs on the calling thread: it need not be `Send`.
    let streamed: Rc<RefCell<Vec<Permutation>>> = Rc::default();
    let sink = Rc::clone(&streamed);
    let mut on_row = move |p: &Permutation| sink.borrow_mut().push(p.clone());
    let callbacks = ScanCallbacks::new().on_row(&mut on_row);
    let rows = run(&o, &CancelToken::new(), callbacks).unwrap().rows;
    let streamed = streamed.take();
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
    let callbacks = ScanCallbacks::new().on_row(&mut on_row).on_debug(&on_debug);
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
        // Deviation 31's options change nothing for `list` either.
        o.scan.phash_algorithm = dnstwist::PhashAlgorithm::Dct;
        o.scan.phash_reference_self_score = true;
        let started = Instant::now();
        let out = run(&o, &CancelToken::new(), ScanCallbacks::default()).unwrap();
        assert!(started.elapsed() < Duration::from_secs(2));
        assert_eq!(out.report, ScanReport::default());
        assert_eq!(out.reference_self_score, None);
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
        // Accepted: a scan fetches the reference (refused, offline).
        offline(&mut o);
        o.format = None;
        let err = run(&o, &CancelToken::new(), ScanCallbacks::default()).unwrap_err();
        assert!(matches!(err, Error::Fetch(_)), "{err:?}");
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
    o.scan.resolvers = Resolvers::Custom(vec!["1.2.3.4".into(), "::1".into(), "bad".into()]);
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

#[test]
fn stable_api_builds_a_scan_without_test_hooks() {
    // Registration and the scanner need nothing from `dnstwist::testing`.
    // Nothing here touches the network: lookups and scans are not run.
    use dnstwist::{Registration, ScanOptions, SuffixList, Tunables};
    let _ = Registration::new(&Tunables::default(), SuffixList::embedded());
    let psl = std::sync::Arc::new(SuffixList::parse("test\n"));
    let _ = Registration::new_shared(&Tunables::from_env(), psl).allow_private_targets(false);
    let mut o = Options::new("example.test");
    o.scan.resolvers = Resolvers::Custom(vec!["192.0.2.53".into()]);
    let validated = validate_post_output(&o, validate_pre_output(&o).unwrap()).unwrap();
    assert!(validated.scanner(o.scan.clone()).is_ok());
    let mut scan = ScanOptions::default();
    scan.resolvers = Resolvers::Custom(vec!["not-an-ip".into()]);
    assert_eq!(
        validated.scanner(scan).err(),
        Some(ScanError::InvalidNameserver("not-an-ip".into()))
    );
}

#[cfg(feature = "serde")]
#[test]
fn serde_matches_upstream_json() {
    use dnstwist::{DnsStatus, Permutation};
    let rows = support::format::rows();
    let got = serde_json::to_value(&rows).unwrap();
    let want: Value = serde_json::from_str(&support::format::read("out.json")).unwrap();
    assert_eq!(got, want);
    // `dns_status` is not an upstream field: absent while unset (as in
    // out.json above and with `strict_parity`), snake_case when set.
    let mut row = Permutation::new("addition", "a.test");
    assert_eq!(
        serde_json::to_value(&row).unwrap(),
        serde_json::json!({"fuzzer": "addition", "domain": "a.test"})
    );
    for (status, name) in [
        (DnsStatus::Timeout, "timeout"),
        (DnsStatus::NxDomain, "nx_domain"),
        (DnsStatus::NoData, "no_data"),
        (DnsStatus::ServFail, "serv_fail"),
        (DnsStatus::NotScanned, "not_scanned"),
        (DnsStatus::Resolved, "resolved"),
    ] {
        row.dns_status = Some(status);
        assert_eq!(status.as_str(), name);
        assert_eq!(
            serde_json::to_value(&row).unwrap(),
            serde_json::json!({"fuzzer": "addition", "domain": "a.test", "dns_status": name})
        );
    }
}

#[cfg(feature = "serde")]
#[test]
fn serde_extra_dns_fields_are_optional_arrays_after_mx() {
    // Deviation 36: absent while unset.
    let mut row = Permutation::new("addition", "a.test");
    row.dns_mx = Some(vec!["mx.a.test".into()]);
    row.geoip = Some("Nowhere".into());
    assert_eq!(
        serde_json::to_string(&row).unwrap(),
        r#"{"fuzzer":"addition","domain":"a.test","dns_mx":["mx.a.test"],"geoip":"Nowhere"}"#
    );
    // Arrays when set, in struct order: after dns_mx, before geoip.
    row.dns_spf = Some(vec!["v=spf1 -all".into()]);
    row.dns_dmarc = Some(vec!["v=DMARC1; p=none".into()]);
    row.dns_caa = Some(vec![
        r#"0 issue "ca.test""#.into(),
        r#"0 iodef "mailto:x@a.test""#.into(),
    ]);
    assert_eq!(
        serde_json::to_string(&row).unwrap(),
        concat!(
            r#"{"fuzzer":"addition","domain":"a.test","dns_mx":["mx.a.test"],"#,
            r#""dns_spf":["v=spf1 -all"],"dns_dmarc":["v=DMARC1; p=none"],"#,
            r#""dns_caa":["0 issue \"ca.test\"","0 iodef \"mailto:x@a.test\""],"#,
            r#""geoip":"Nowhere"}"#
        )
    );
}

/// No DNS answers and no connection allowed.
fn offline(o: &mut Options) {
    o.scan.test_hooks.dns_servers = vec![closed_port()];
    o.scan.test_hooks.connect_map = Some(Vec::new());
}

#[test]
fn lsh_reference_error_is_fetch_error() {
    // Refused (the connect map has no route): upstream's CLI prints
    // `str(e)` and exits 1; the library returns it, with its class.
    let mut o = Options::new("example.test");
    o.lsh = Some("ssdeep".into());
    offline(&mut o);
    let err = run(&o, &CancelToken::new(), ScanCallbacks::default()).unwrap_err();
    let Error::Fetch(e) = &err else {
        panic!("{err:?}")
    };
    assert_eq!(e.kind(), FetchErrorKind::Connect);
    assert!(err.to_string().starts_with("<urlopen error "), "{err}");
    assert!(std::error::Error::source(&err).is_some());
}

#[test]
fn phash_probe_failure_is_usage() {
    // An explicit chrome_path that is not an executable file (Plan 3 ruling R16):
    // the probe's error is a usage error, as upstream's parser.error(str(e)).
    let mut o = Options::new("example.test");
    o.phash = true;
    o.scan.chrome_path = Some(PathBuf::from("/nonexistent/dnstwist-chrome"));
    let prepared = validate_pre_output(&o).unwrap();
    let err = validate_post_output(&o, prepared).unwrap_err();
    assert!(
        matches!(&err, Error::Usage(m)
            if m == "Chrome not found at /nonexistent/dnstwist-chrome (not an executable file)"),
        "{err:?}"
    );
}

#[test]
fn screenshots_access_checked_after_probe() {
    let missing = std::env::temp_dir()
        .join(format!("dnstwist-run-api-{}", std::process::id()))
        .join("no-such-dir");
    let mut o = Options::new("example.test");
    o.phash = true;
    o.screenshots = Some(missing.clone());
    o.phash_url = Some("bad..url".into());
    // The probe first.
    o.scan.test_hooks.browser_probe = Some(Err("probe failed".into()));
    let err = validate_post_output(&o, validate_pre_output(&o).unwrap()).unwrap_err();
    assert!(
        matches!(&err, Error::Usage(m) if m == "probe failed"),
        "{err:?}"
    );
    // Then the directory.
    o.scan.test_hooks.browser_probe = Some(Ok(()));
    let err = validate_post_output(&o, validate_pre_output(&o).unwrap()).unwrap_err();
    let want = format!("insufficient access permissions: {}", missing.display());
    assert!(matches!(&err, Error::Usage(m) if *m == want), "{err:?}");
    // Then phash_url.
    o.screenshots = Some(std::env::temp_dir());
    let err = validate_post_output(&o, validate_pre_output(&o).unwrap()).unwrap_err();
    assert!(
        matches!(&err, Error::Usage(m) if m == "invalid domain name: bad..url"),
        "{err:?}"
    );
    o.phash_url = Some("http://ok.test/".into());
    assert!(validate_post_output(&o, validate_pre_output(&o).unwrap()).is_ok());
    // Without phash none of it is checked (screenshots needs phash first).
    o.phash = false;
    o.screenshots = None;
    o.phash_url = None;
    o.scan.test_hooks.browser_probe = Some(Err("probe failed".into()));
    assert!(validate_post_output(&o, validate_pre_output(&o).unwrap()).is_ok());
}

#[test]
fn list_format_still_probes_browser() {
    // Upstream's `_ = HeadlessBrowser()` runs before `-f list` returns.
    let mut o = Options::new("example.test");
    o.format = Some("list".into());
    o.phash = true;
    o.scan.test_hooks.browser_probe = Some(Err("the probe ran".into()));
    let err = run(&o, &CancelToken::new(), ScanCallbacks::default()).unwrap_err();
    assert!(
        matches!(&err, Error::Usage(m) if m == "the probe ran"),
        "{err:?}"
    );
    o.scan.test_hooks.browser_probe = Some(Ok(()));
    let out = run(&o, &CancelToken::new(), ScanCallbacks::default()).unwrap();
    assert!(out.rows.len() > 1);
}

#[test]
fn cancel_during_reference_fetch() {
    // The reference server accepts and never answers.
    let silent =
        ScriptedTcp::start(|_conn, stopper| while !stopper.sleep(Duration::from_secs(1)) {});
    let mut o = Options::new("example.test");
    o.lsh = Some("tlsh".into());
    o.scan.tunables.http_timeout = 30.0;
    o.scan.test_hooks.dns_servers = vec![closed_port()];
    o.scan.test_hooks.connect_map = Some(vec![(("example.test".to_string(), 80), silent.addr)]);
    let cancel = CancelToken::new();
    let canceller = cancel.clone();
    let cancelled_at = Arc::new(Mutex::new(None));
    let at = cancelled_at.clone();
    let t = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(300));
        *at.lock().unwrap() = Some(Instant::now());
        canceller.cancel();
    });
    let err = run(&o, &cancel, ScanCallbacks::default()).unwrap_err();
    let returned = Instant::now();
    t.join().unwrap();
    assert!(matches!(err, Error::Cancelled), "{err:?}");
    let took = returned - cancelled_at.lock().unwrap().unwrap();
    assert!(took < Duration::from_millis(500), "{took:?}");
}
