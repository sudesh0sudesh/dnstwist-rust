//! The scanner against upstream's scan fixtures (`tests/golden/scan`),
//! driven by the scenario files' fake servers, plus streaming,
//! cancellation and debug-callback behaviour.
//!
//! The per-domain panic test needs a `cfg(test)` hook, so it lives with
//! the scanner's unit tests (`src/scanner/mod.rs`).

mod support;

use dnstwist::testing::TestHooks;
use dnstwist::{
    CancelToken, CliStyle, Format, Permutation, Progress, ScanCallbacks, ScanOptions, Scanner, Url,
    permutations,
};
use serde_json::{Map, Value, json};
use std::path::PathBuf;
use std::sync::Mutex;
use std::thread;
use std::time::{Duration, Instant};
use support::fakes::{DnsEntry, DnsTable, FakeDns, Scenario};

fn fixture(name: &str) -> Value {
    let path =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(format!("tests/golden/scan/{name}.json"));
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

/// Scenarios the DNS pipeline alone decides: no banners, mxcheck, WHOIS
/// or GeoIP (those arrive with later tasks).
fn dns_only(scenario: &Scenario) -> bool {
    let o = &scenario.json["options"];
    ["banners", "mxcheck", "whois", "geoip"]
        .iter()
        .all(|k| !o[k].as_bool().unwrap())
}

/// Options for a scenario: the fixture's tunables and the fakes' addresses.
fn options(fixture: &Value, fakes: &[FakeDns], threads: usize) -> ScanOptions {
    let t = &fixture["tunables"];
    let mut o = ScanOptions::default();
    o.threads = threads;
    o.tunables.dns_timeout = t["REQUEST_TIMEOUT_DNS"].as_f64().unwrap();
    o.tunables.dns_retries = t["REQUEST_RETRIES_DNS"].as_i64().unwrap();
    o.tunables.http_timeout = t["REQUEST_TIMEOUT_HTTP"].as_f64().unwrap();
    o.tunables.smtp_timeout = t["REQUEST_TIMEOUT_SMTP"].as_f64().unwrap();
    o.test_hooks = TestHooks {
        dns_servers: fakes.iter().map(|f| f.addr).collect(),
        connect_map: Some(Vec::new()),
        shuffle_seed: Some(7),
        ..TestHooks::default()
    };
    o
}

fn scenario_rows(scenario: &Scenario) -> Vec<Permutation> {
    scenario.json["rows"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| Permutation::new(r["fuzzer"].as_str().unwrap(), r["domain"].as_str().unwrap()))
        .collect()
}

/// A row as upstream's dict: only the present keys.
fn row_json(p: &Permutation) -> Value {
    let mut m = Map::new();
    m.insert("fuzzer".into(), json!(p.fuzzer));
    m.insert("domain".into(), json!(p.domain));
    let lists = [
        ("dns_ns", &p.dns_ns),
        ("dns_a", &p.dns_a),
        ("dns_aaaa", &p.dns_aaaa),
        ("dns_mx", &p.dns_mx),
    ];
    for (k, v) in lists {
        if let Some(v) = v {
            m.insert(k.into(), json!(v));
        }
    }
    let strs = [
        ("geoip", &p.geoip),
        ("banner_http", &p.banner_http),
        ("banner_smtp", &p.banner_smtp),
        ("whois_registrar", &p.whois_registrar),
        ("whois_created", &p.whois_created),
    ];
    for (k, v) in strs {
        if let Some(v) = v {
            m.insert(k.into(), json!(v));
        }
    }
    if let Some(v) = p.mx_spy {
        m.insert("mx_spy".into(), json!(v));
    }
    for (k, v) in [("ssdeep", p.ssdeep), ("tlsh", p.tlsh), ("phash", p.phash)] {
        if let Some(v) = v {
            m.insert(k.into(), json!(v));
        }
    }
    Value::Object(m)
}

/// `Format` as run() prints it; nothing for no rows.
fn render(rows: &[Permutation], format: &str) -> String {
    if rows.is_empty() {
        return String::new();
    }
    let f = Format::new(rows);
    match format {
        "json" => f.json(),
        "csv" => f.csv(),
        "cli" => f.cli(&CliStyle::PLAIN),
        other => panic!("unknown format {other}"),
    }
}

/// Scans a scenario's rows with `threads` workers and applies run()'s
/// `permutations()` step; returns the rows (as dicts) and the output.
fn run_scenario(scenario: &Scenario, fixture: &Value, threads: usize) -> (Vec<Value>, String) {
    let fakes = scenario.start_dns();
    let origin = Url::parse(scenario.json["origin"].as_str().unwrap()).unwrap();
    let scanner = Scanner::new(options(fixture, &fakes, threads), &origin).unwrap();
    let mut rows = scenario_rows(scenario);
    scanner.scan(&mut rows, &CancelToken::new(), ScanCallbacks::default());
    let o = &scenario.json["options"];
    let flag = |k: &str| o[k].as_bool().unwrap();
    let rows = permutations(
        &rows,
        flag("registered"),
        flag("unregistered"),
        flag("all"),
        false,
    );
    let output = render(&rows, o["format"].as_str().unwrap());
    (rows.iter().map(row_json).collect(), output)
}

#[test]
fn dns_scenarios_match_upstream() {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tools/reference/scenarios");
    let mut names: Vec<String> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .filter_map(|n| n.strip_suffix(".json").map(str::to_string))
        .filter(|n| dns_only(&Scenario::load(n)))
        .collect();
    names.sort();
    assert!(names.len() >= 15, "{names:?}");
    thread::scope(|s| {
        for name in &names {
            s.spawn(move || {
                let scenario = Scenario::load(name);
                let fixture = fixture(name);
                let rows_key = if fixture.get("rows_expected_rust").is_some() {
                    "rows_expected_rust"
                } else {
                    "rows"
                };
                let output_key = if fixture.get("output_expected_rust").is_some() {
                    "output_expected_rust"
                } else {
                    "output"
                };
                let expected_rows = fixture[rows_key].as_array().unwrap().clone();
                let expected_output = fixture[output_key].as_str().unwrap();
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
