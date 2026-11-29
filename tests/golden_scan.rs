//! The scanner against upstream's scan fixtures (`tests/golden/scan`),
//! driven by the scenario files' fake servers, plus streaming,
//! cancellation and debug-callback behaviour.
//!
//! The per-domain panic test needs a `cfg(test)` hook, so it lives with
//! the scanner's unit tests (`src/scanner/mod.rs`).

mod support;

use dnstwist::testing::TestHooks;
use dnstwist::{
    CancelToken, Permutation, Progress, Registration, ScanCallbacks, ScanError, ScanOptions,
    Scanner, SuffixList, Url, fill_registration, permutations,
};
use serde_json::Value;
use std::collections::BTreeSet;
use std::sync::Mutex;
use std::thread;
use std::time::{Duration, Instant};
use support::fakes::{DnsEntry, DnsTable, FakeDns, FakeRdap, Scenario};
use support::scan::{
    dns_only_names, expected, fixture, geoip_db, geoip_names, net_only_names, options, render,
    row_json, scenario_rows, whois_names,
};

/// Scans a scenario's rows with `threads` workers and applies run()'s
/// `permutations()` step, then its WHOIS step when the scenario asks for
/// it (RDAP off: the bootstrap fake has no service for any scenario TLD);
/// returns the rows (as dicts), the output and the debug messages.
fn run_scenario_debug(
    scenario: &Scenario,
    fixture: &Value,
    threads: usize,
) -> (Vec<Value>, String, Vec<String>) {
    let fakes = scenario.start_dns();
    let connect = scenario.start_connect();
    let origin = Url::parse(scenario.json["origin"].as_str().unwrap()).unwrap();
    let o = &scenario.json["options"];
    let flag = |k: &str| o[k].as_bool().unwrap();
    let mut opts = options(fixture, &fakes, threads);
    opts.banners = flag("banners");
    opts.mxcheck = flag("mxcheck");
    opts.geoip = geoip_db(scenario);
    opts.test_hooks.connect_map = Some(connect.map.clone());
    let tunables = opts.tunables.clone();
    let scanner = Scanner::new(opts, &origin).unwrap();
    let mut rows = scenario_rows(scenario);
    let messages = Mutex::new(Vec::<String>::new());
    let on_debug = |m: &str| messages.lock().unwrap().push(m.to_string());
    let callbacks = ScanCallbacks {
        on_row: None,
        on_progress: None,
        on_debug: Some(&on_debug),
    };
    scanner.scan(&mut rows, &CancelToken::new(), callbacks);
    let mut rows = permutations(
        &rows,
        flag("registered"),
        flag("unregistered"),
        flag("all"),
        false,
    );
    if flag("whois") {
        let rdap = FakeRdap::start(&["invalid"], None, vec![]);
        let hooks = TestHooks {
            connect_map: Some(connect.map.clone()),
            rdap_bootstrap_url: Some(rdap.bootstrap_url.clone()),
            ..TestHooks::default()
        };
        let reg = Registration::new(&tunables, SuffixList::embedded(), &hooks);
        fill_registration(&mut rows, &reg, &CancelToken::new(), threads);
        assert_eq!(rdap.http.requests().len(), 1, "only the bootstrap");
    }
    let output = render(&rows, o["format"].as_str().unwrap());
    let rows = rows.iter().map(row_json).collect();
    (rows, output, messages.into_inner().unwrap())
}

fn run_scenario(scenario: &Scenario, fixture: &Value, threads: usize) -> (Vec<Value>, String) {
    let (rows, output, _) = run_scenario_debug(scenario, fixture, threads);
    (rows, output)
}

/// Every scenario in `names` against its fixture, at 1 and 8 threads.
fn check_scenarios(names: &[String]) {
    thread::scope(|s| {
        for name in names {
            s.spawn(move || {
                let scenario = Scenario::load(name);
                let fixture = fixture(name);
                let (expected_rows, expected_output) = expected(&fixture);
                for threads in [1, 8] {
                    let (rows, output) = run_scenario(&scenario, &fixture, threads);
                    assert_eq!(rows, expected_rows, "{name} (threads {threads}): rows");
                    assert_eq!(
                        output, expected_output,
                        "{name} (threads {threads}): output"
                    );
                }
            });
        }
    });
}

#[test]
fn whois_scenarios_match_upstream() {
    // format_cli and format_csv run WHOIS too, with banners and mxcheck:
    // every scan scenario is now exercised by some test here.
    let names = whois_names();
    assert_eq!(
        names,
        [
            "format_cli",
            "format_csv",
            "whois_basic",
            "whois_dates",
            "whois_referral"
        ]
    );
    check_scenarios(&names);
}

#[test]
fn geoip_scenarios_match_upstream() {
    let names = geoip_names();
    assert_eq!(names, ["geoip_city", "geoip_country"]);
    check_scenarios(&names);
}

#[test]
fn geoip_debug_only_for_lookup_errors() {
    // Upstream calls _debug only when country_by_addr raises (an address
    // missing from the database, a City database); a record without an
    // English country name is skipped silently. The fixtures list the
    // addresses whose lookup raised.
    for name in geoip_names() {
        let scenario = Scenario::load(&name);
        let fixture = fixture(&name);
        let want: BTreeSet<String> = fixture["geoip_errors"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| e[0].as_str().unwrap().to_string())
            .collect();
        let (rows, _, messages) = run_scenario_debug(&scenario, &fixture, 2);
        let got: BTreeSet<String> = messages
            .iter()
            .filter(|m| m.contains(" GeoIP: "))
            .map(|m| {
                let domain = m.split(' ').next().unwrap();
                let row = rows.iter().find(|r| r["domain"] == domain).unwrap();
                row["dns_a"][0].as_str().unwrap().to_string()
            })
            .collect();
        assert_eq!(got, want, "{name}: {messages:?}");
    }
}

#[test]
fn missing_geoip_database_is_an_error() {
    let origin = Url::parse("example.test").unwrap();
    for path in ["/nonexistent/GeoLite2-Country.mmdb", "Cargo.toml"] {
        let mut o = ScanOptions::default();
        o.geoip = Some(path.into());
        o.test_hooks.dns_servers = vec!["127.0.0.1:9".parse().unwrap()];
        match Scanner::new(o, &origin) {
            Err(ScanError::GeoipDatabase(msg)) => assert!(!msg.is_empty()),
            Err(e) => panic!("{path}: {e:?}"),
            Ok(_) => panic!("{path}: opened"),
        }
    }
}

#[test]
fn dns_scenarios_match_upstream() {
    let names = dns_only_names();
    assert!(names.len() >= 15, "{names:?}");
    thread::scope(|s| {
        for name in &names {
            s.spawn(move || {
                let scenario = Scenario::load(name);
                let fixture = fixture(name);
                let (expected_rows, expected_output) = expected(&fixture);
                for threads in [1, 8] {
                    let (rows, output) = run_scenario(&scenario, &fixture, threads);
                    assert_eq!(rows, expected_rows, "{name} (threads {threads}): rows");
                    assert_eq!(
                        output, expected_output,
                        "{name} (threads {threads}): output"
                    );
                }
            });
        }
    });
}

#[test]
fn banner_and_mxcheck_scenarios_match_upstream() {
    let names = net_only_names();
    for expected_name in [
        "banners",
        "banner_hostile",
        "mxcheck_accept",
        "mxcheck_reject_rcpt",
        "mxcheck_origin_skipped",
        "mxcheck_stall",
        "null_mx_banners",
    ] {
        assert!(names.iter().any(|n| n == expected_name), "{names:?}");
    }
    thread::scope(|s| {
        for name in &names {
            s.spawn(move || {
                let scenario = Scenario::load(name);
                let fixture = fixture(name);
                let (expected_rows, expected_output) = expected(&fixture);
                for threads in [1, 8] {
                    let (rows, output) = run_scenario(&scenario, &fixture, threads);
                    assert_eq!(rows, expected_rows, "{name} (threads {threads}): rows");
                    assert_eq!(
                        output, expected_output,
                        "{name} (threads {threads}): output"
                    );
                }
            });
        }
    });
}

/// The DNS fakes, connect fakes, rows and scanner of a scenario, with
/// mxcheck on and its connect map routed to the fakes.
fn mx_scenario(
    name: &str,
) -> (
    Vec<FakeDns>,
    support::fakes::ConnectFakes,
    Vec<Permutation>,
    Scanner,
) {
    let scenario = Scenario::load(name);
    let fakes = scenario.start_dns();
    let connect = scenario.start_connect();
    let origin = Url::parse(scenario.json["origin"].as_str().unwrap()).unwrap();
    let mut opts = options(&fixture(name), &fakes, 2);
    opts.mxcheck = true;
    opts.test_hooks.connect_map = Some(connect.map.clone());
    let scanner = Scanner::new(opts, &origin).unwrap();
    (fakes, connect, scenario_rows(&scenario), scanner)
}

#[test]
fn mxcheck_sends_upstreams_commands() {
    let (_dns, connect, mut rows, scanner) = mx_scenario("mxcheck_accept");
    scanner.scan(&mut rows, &CancelToken::new(), ScanCallbacks::default());
    let spy = connect
        .endpoints
        .iter()
        .find(|(k, _)| k == "mx.spy.test:25")
        .unwrap();
    assert_eq!(
        spy.1.received(),
        [
            "EHLO mx.spy.test\r\n",
            "MAIL FROM: randombob1986@example.test\r\n",
            "RCPT TO: randomalice1986@spy.test\r\n",
        ]
    );
    // A 421 greeting stops the dialogue before any command.
    let busy = connect
        .endpoints
        .iter()
        .find(|(k, _)| k == "mx.busy.test:25")
        .unwrap();
    assert!(busy.1.received().is_empty());
}

#[test]
fn null_mx_is_never_contacted() {
    // The map holds ":25" (what upstream's connect(('', 25)) would reach);
    // deviation 17 says nothing connects there.
    let scenario = Scenario::load("null_mx_banners");
    let fakes = scenario.start_dns();
    let connect = scenario.start_connect();
    let origin = Url::parse("example.test").unwrap();
    let mut opts = options(&fixture("null_mx_banners"), &fakes, 2);
    opts.mxcheck = true;
    opts.banners = true;
    opts.test_hooks.connect_map = Some(connect.map.clone());
    let scanner = Scanner::new(opts, &origin).unwrap();
    let mut rows = scenario_rows(&scenario);
    scanner.scan(&mut rows, &CancelToken::new(), ScanCallbacks::default());
    let null = connect.endpoints.iter().find(|(k, _)| k == ":25").unwrap();
    assert!(null.1.received().is_empty());
    assert!(rows[0].banner_smtp.is_none() && rows[0].mx_spy.is_none());
}

/// The `basic` scenario's scanner and rows.
fn basic() -> (Vec<FakeDns>, Scanner, Vec<Permutation>) {
    let scenario = Scenario::load("basic");
    let fakes = scenario.start_dns();
    let origin = Url::parse("example.test").unwrap();
    let scanner = Scanner::new(options(&fixture("basic"), &fakes, 3), &origin).unwrap();
    (fakes, scanner, scenario_rows(&scenario))
}

#[test]
fn streaming_fires_per_row() {
    let (_fakes, scanner, mut rows) = basic();
    let mut streamed: Vec<Permutation> = Vec::new();
    let mut progress: Vec<Progress> = Vec::new();
    let mut on_row = |p: &Permutation| streamed.push(p.clone());
    let mut on_progress = |p: Progress| progress.push(p);
    let callbacks = ScanCallbacks {
        on_row: Some(&mut on_row),
        on_progress: Some(&mut on_progress),
        on_debug: None,
    };
    let report = scanner.scan(&mut rows, &CancelToken::new(), callbacks);
    assert_eq!(report.timeouts, 0);

    // Each row exactly once, as it ends up in `rows`.
    assert_eq!(streamed.len(), rows.len());
    for row in &rows {
        let seen: Vec<_> = streamed.iter().filter(|p| p.domain == row.domain).collect();
        assert_eq!(seen, [row], "{}", row.domain);
    }
    assert!(rows[0].dns_a.is_some() && rows[3].dns_ns.is_none());

    // One progress report per completed row, counting up to the total.
    let completed: Vec<usize> = progress.iter().map(|p| p.completed).collect();
    assert_eq!(completed, [1, 2, 3, 4, 5]);
    assert!(progress.iter().all(|p| p.total == 5));
    assert_eq!(progress.last().unwrap().found, 3);
    let found: Vec<usize> = progress.iter().map(|p| p.found).collect();
    assert!(found.windows(2).all(|w| w[0] <= w[1]), "{found:?}");
}

#[test]
fn a_and_aaaa_are_queried_concurrently() {
    let entry = |line: &str, delay_ms: u64| DnsEntry {
        answer: vec![support::fakes::Rr::parse(line)],
        delay_ms,
        ..DnsEntry::default()
    };
    let fake = FakeDns::start(DnsTable::from_entries([
        (
            "both.test NS",
            entry("both.test. 300 IN NS ns.both.test.", 0),
        ),
        ("both.test A", entry("both.test. 300 IN A 192.0.2.1", 400)),
        (
            "both.test AAAA",
            entry("both.test. 300 IN AAAA 2001:db8::1", 400),
        ),
    ]));
    let mut o = options(&fixture("basic"), std::slice::from_ref(&fake), 1);
    o.tunables.dns_timeout = 2.0;
    let scanner = Scanner::new(o, &Url::parse("example.test").unwrap()).unwrap();
    let mut rows = vec![Permutation::new("addition", "both.test")];
    let start = Instant::now();
    scanner.scan(&mut rows, &CancelToken::new(), ScanCallbacks::default());
    let elapsed = start.elapsed();
    assert_eq!(
        rows[0].dns_a.as_deref(),
        Some(&["192.0.2.1".to_string()][..])
    );
    assert_eq!(
        rows[0].dns_aaaa.as_deref(),
        Some(&["2001:db8::1".to_string()][..])
    );
    // One after the other would take at least 800 ms.
    assert!(elapsed < Duration::from_millis(700), "{elapsed:?}");
}

#[test]
fn report_counts_rows_with_timeouts() {
    // slow.test's AAAA query is dropped: LifetimeTimeout, field absent.
    let scenario = Scenario::load("timeout_one_type");
    let fakes = scenario.start_dns();
    let origin = Url::parse(scenario.json["origin"].as_str().unwrap()).unwrap();
    let opts = options(&fixture("timeout_one_type"), &fakes, 2);
    let scanner = Scanner::new(opts, &origin).unwrap();
    let mut rows = scenario_rows(&scenario);
    let report = scanner.scan(&mut rows, &CancelToken::new(), ScanCallbacks::default());
    assert_eq!(report.timeouts, 1);
    assert_eq!(report.not_scanned, 0);
}

#[test]
fn debug_callback_receives_dns_errors() {
    let (_fakes, scanner, mut rows) = basic();
    let messages = Mutex::new(Vec::<String>::new());
    let on_debug = |m: &str| messages.lock().unwrap().push(m.to_string());
    let callbacks = ScanCallbacks {
        on_row: None,
        on_progress: None,
        on_debug: Some(&on_debug),
    };
    scanner.scan(&mut rows, &CancelToken::new(), callbacks);
    let messages = messages.into_inner().unwrap();
    // examplea.test has no AAAA and no MX: two NoAnswer errors.
    let examplea: Vec<_> = messages
        .iter()
        .filter(|m| m.contains("examplea.test"))
        .collect();
    assert_eq!(examplea.len(), 2, "{messages:?}");
    assert!(examplea.iter().any(|m| m.contains("AAAA")));
    assert!(examplea.iter().any(|m| m.contains("MX")));
    assert!(
        examplea
            .iter()
            .all(|m| m.contains("does not contain an answer"))
    );
    // NXDOMAIN on NS is not an error upstream reports.
    assert!(
        !messages.iter().any(|m| m.contains("exmple.test")),
        "{messages:?}"
    );
}

#[test]
fn cancel_stops_promptly() {
    // fast.test is unknown (NXDOMAIN at once); every slow name is dropped.
    let names: Vec<String> = (0..20).map(|i| format!("slow{i}.test")).collect();
    let keys: Vec<&'static str> = names
        .iter()
        .map(|n| &*Box::leak(format!("{n} NS").into_boxed_str()))
        .collect();
    let dropped = DnsEntry {
        drop: true,
        ..DnsEntry::default()
    };
    let fake = FakeDns::start(DnsTable::from_entries(
        keys.iter().map(|k| (*k, dropped.clone())),
    ));
    let mut o = options(&fixture("basic"), std::slice::from_ref(&fake), 4);
    o.tunables.dns_timeout = 5.0;
    let scanner = Scanner::new(o, &Url::parse("example.test").unwrap()).unwrap();
    let mut rows = vec![Permutation::new("addition", "fast.test")];
    rows.extend(names.iter().map(|n| Permutation::new("addition", n)));

    let cancel = CancelToken::new();
    let cancelled_at = Mutex::new(None);
    let mut seen = 0;
    let mut on_row = |_: &Permutation| {
        seen += 1;
        if seen == 1 {
            cancel.cancel();
            *cancelled_at.lock().unwrap() = Some(Instant::now());
        }
    };
    let start = Instant::now();
    scanner.scan(
        &mut rows,
        &cancel,
        ScanCallbacks {
            on_row: Some(&mut on_row),
            on_progress: None,
            on_debug: None,
        },
    );
    let returned = Instant::now();
    let cancelled_at = cancelled_at.into_inner().unwrap().expect("a row finished");
    assert!(
        returned - cancelled_at < Duration::from_secs(1),
        "scan took {:?} after cancel",
        returned - cancelled_at
    );
    assert!(start.elapsed() < Duration::from_secs(2));
    assert_eq!(seen, 1);
    // Rows interrupted by the cancel are left as they were.
    assert!(rows[1..].iter().all(|r| !r.is_registered()));
}
