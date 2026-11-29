//! The scanner against upstream's scan fixtures (`tests/golden/scan`),
//! driven by the scenario files' fake servers, plus streaming,
//! cancellation and debug-callback behaviour; then the CLI's scan path
//! (output, the TTY banner and progress, DEBUG, DNS health warnings)
//! through `cli::run_with_hooks`.
//!
//! The per-domain panic test needs a `cfg(test)` hook, so it lives with
//! the scanner's unit tests (`src/scanner/mod.rs`).

mod support;

use dnstwist::cli::run_with_hooks;
use dnstwist::testing::TestHooks;
use dnstwist::{
    CancelToken, LshAlgorithm, PageReferences, Permutation, Progress, Registration, ScanCallbacks,
    ScanError, ScanOptions, Scanner, SuffixList, Url, fill_registration, lsh_reference,
    permutations,
};
use serde_json::Value;
use std::collections::{BTreeSet, HashMap};
use std::sync::Mutex;
use std::thread;
use std::time::{Duration, Instant};
use support::fakes::{DnsControls, DnsEntry, DnsTable, FakeDns, FakeRdap, Scenario};
use support::scan::{
    dns_only_names, expected, fixture, geoip_db, geoip_names, lsh, lsh_names, net_only_names,
    options, render, row_json, scenario_rows, whois_names,
};

/// Scans a scenario's rows with `threads` workers and applies run()'s
/// `permutations()` step, then its WHOIS step when the scenario asks for
/// it (RDAP off: the bootstrap fake has no service for any scenario TLD);
/// returns the rows (as dicts), the output and the debug messages. An LSH
/// scenario first fetches its reference page (the origin) with
/// `lsh_reference`, which must give what upstream's run() computed.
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
    let mut refs = PageReferences::default();
    if let Some(algorithm) = lsh(scenario) {
        let algorithm = match algorithm {
            "ssdeep" => LshAlgorithm::Ssdeep,
            "tlsh" => LshAlgorithm::Tlsh,
            other => panic!("unknown lsh {other}"),
        };
        let reference = lsh_reference(
            &origin.full_uri(None),
            algorithm,
            &opts,
            &CancelToken::new(),
        )
        .unwrap();
        let want = &fixture["lsh"];
        assert_eq!(
            reference.url, want["url"],
            "{}: reference url",
            scenario.name
        );
        assert_eq!(
            reference.content_len as u64,
            want["content_len"].as_u64().unwrap(),
            "{}: reference length",
            scenario.name
        );
        assert_eq!(
            reference.digest.as_deref(),
            want["digest"].as_str(),
            "{}: reference digest",
            scenario.name
        );
        refs.lsh = Some((algorithm, reference));
    }
    let scanner = Scanner::new(opts, &origin)
        .unwrap()
        .with_page_references(refs);
    let mut rows = scenario_rows(scenario);
    let messages = Mutex::new(Vec::<String>::new());
    let on_debug = |m: &str| messages.lock().unwrap().push(m.to_string());
    let callbacks = ScanCallbacks::new().on_debug(&on_debug);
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
        let reg = Registration::with_hooks(&tunables, SuffixList::embedded(), &hooks);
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
fn lsh_scenarios_match_upstream() {
    let names = lsh_names();
    assert_eq!(
        names,
        [
            "lsh_fetch_errors",
            "lsh_ipv6_only",
            "lsh_redirect_query",
            "lsh_skip_same_url",
            "lsh_ssdeep",
            "lsh_tlsh",
            "lsh_tnull_candidate"
        ]
    );
    check_scenarios(&names);
}

#[test]
fn lsh_fetch_errors_go_to_debug() {
    // A refused connection, a 404 and a timeout: one debug line each, and
    // no field.
    let name = "lsh_fetch_errors";
    let (rows, _, messages) = run_scenario_debug(&Scenario::load(name), &fixture(name), 2);
    for (domain, text) in [
        ("refused.test", "Connection refused"),
        ("notfound.test", "HTTP Error 404: Not Found"),
        ("slow.test", "timed out"),
    ] {
        let lines: Vec<_> = messages
            .iter()
            .filter(|m| m.starts_with(&format!("{domain} LSH: ")))
            .collect();
        assert_eq!(lines.len(), 1, "{domain}: {messages:?}");
        assert!(lines[0].contains(text), "{domain}: {lines:?}");
        let row = rows.iter().find(|r| r["domain"] == domain).unwrap();
        assert!(row.get("ssdeep").is_none(), "{row}");
    }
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
    let callbacks = ScanCallbacks::new()
        .on_row(&mut on_row)
        .on_progress(&mut on_progress);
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
    let callbacks = ScanCallbacks::new().on_debug(&on_debug);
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
    scanner.scan(&mut rows, &cancel, ScanCallbacks::new().on_row(&mut on_row));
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

// ------------------------------------------------------------- the CLI

/// What one in-process CLI run printed.
struct Cli {
    code: i32,
    stdout: String,
    stderr: String,
}

fn cli(args: &[String], env: &[(&str, String)], tty: bool, hooks: TestHooks) -> Cli {
    let env: HashMap<String, String> = env
        .iter()
        .map(|(k, v)| ((*k).to_string(), v.clone()))
        .collect();
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code = run_with_hooks("dnstwist", args, &env, &mut out, &mut err, tty, hooks);
    Cli {
        code,
        stdout: String::from_utf8(out).unwrap(),
        stderr: String::from_utf8(err).unwrap(),
    }
}

fn strings(args: &[&str]) -> Vec<String> {
    args.iter().map(|s| (*s).to_string()).collect()
}

/// The fixture's tunables as upstream's environment variables.
fn tunables_env(fixture: &Value) -> Vec<(&'static str, String)> {
    [
        "REQUEST_TIMEOUT_DNS",
        "REQUEST_RETRIES_DNS",
        "REQUEST_TIMEOUT_HTTP",
        "REQUEST_TIMEOUT_SMTP",
    ]
    .into_iter()
    .map(|k| (k, fixture["tunables"][k].to_string()))
    .collect()
}

/// A scenario's command line: its options as flags, then `extra`, then
/// the origin.
fn scenario_args(scenario: &Scenario, extra: &[&str]) -> Vec<String> {
    let o = &scenario.json["options"];
    let mut args = vec!["-f".to_string(), o["format"].as_str().unwrap().to_string()];
    for (key, flag) in [
        ("all", "-a"),
        ("banners", "-b"),
        ("geoip", "-g"),
        ("mxcheck", "-m"),
        ("registered", "-r"),
        ("unregistered", "-u"),
        ("whois", "-w"),
    ] {
        if o[key].as_bool().unwrap() {
            args.push(flag.to_string());
        }
    }
    if let Some(algorithm) = lsh(scenario) {
        args.extend(strings(&["--lsh", algorithm]));
    }
    args.extend(strings(extra));
    args.push(scenario.json["origin"].as_str().unwrap().to_string());
    args
}

/// The scenario's rows as the `candidates` hook takes them.
fn candidates(scenario: &Scenario) -> Vec<(String, String)> {
    scenario.json["rows"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| {
            (
                r["fuzzer"].as_str().unwrap().to_string(),
                r["domain"].as_str().unwrap().to_string(),
            )
        })
        .collect()
}

/// Runs a scenario through the CLI against its fakes; `edit` adjusts the
/// hooks.
fn cli_scenario_with(
    name: &str,
    extra: &[&str],
    env_extra: &[(&str, &str)],
    tty: bool,
    edit: impl FnOnce(&mut TestHooks),
) -> Cli {
    let scenario = Scenario::load(name);
    let fixture = fixture(name);
    let fakes = scenario.start_dns();
    let connect = scenario.start_connect();
    let mut hooks = TestHooks {
        dns_servers: fakes.iter().map(|f| f.addr).collect(),
        connect_map: Some(connect.map.clone()),
        shuffle_seed: Some(7),
        candidates: Some(candidates(&scenario)),
        ..TestHooks::default()
    };
    edit(&mut hooks);
    let mut env = tunables_env(&fixture);
    if let Some(db) = geoip_db(&scenario) {
        env.push(("GEOLITE2_MMDB", db.to_str().unwrap().to_string()));
    }
    env.extend(env_extra.iter().map(|(k, v)| (*k, (*v).to_string())));
    cli(&scenario_args(&scenario, extra), &env, tty, hooks)
}

fn cli_scenario(name: &str, extra: &[&str], env_extra: &[(&str, &str)], tty: bool) -> Cli {
    cli_scenario_with(name, extra, env_extra, tty, |_| {})
}

/// The fixture's expected output as the CLI prints it: with a newline,
/// nothing at all for no rows.
fn printed(name: &str) -> String {
    let (_, output) = expected(&fixture(name));
    if output.is_empty() {
        output
    } else {
        format!("{output}\n")
    }
}

/// Every scan scenario name (not the `page_*` ones), sorted; the LSH ones
/// run with `--lsh <algorithm>`.
fn all_scenarios() -> Vec<String> {
    support::fakes::scenario_names(false)
}

#[test]
fn cli_scan_matches_upstream() {
    let names = all_scenarios();
    for name in [
        "basic",
        "format_csv",
        "format_cli",
        "filters_registered",
        "filters_unregistered",
    ] {
        assert!(names.iter().any(|n| n == name), "{names:?}");
    }
    thread::scope(|s| {
        for name in &names {
            s.spawn(move || {
                let got = cli_scenario(name, &["-t", "2"], &[], false);
                assert_eq!(got.stdout, printed(name), "{name}: stdout");
                // Only the dropped AAAA query draws a DNS health warning.
                let warning = match name.as_str() {
                    "timeout_one_type" => {
                        "warning: 1 of 2 domains had DNS timeouts; results may be incomplete\n"
                    }
                    _ => "",
                };
                assert_eq!((got.code, got.stderr.as_str()), (0, warning), "{name}");
            });
        }
    });
}

#[test]
fn cli_zero_rows_print_nothing() {
    for format in ["json", "csv", "cli"] {
        let got = cli_scenario_with("filters_registered", &["-f", format], &[], false, |h| {
            h.candidates = Some(vec![
                ("addition".to_string(), "u1.test".to_string()),
                ("omission".to_string(), "u2.test".to_string()),
            ]);
        });
        assert_eq!(
            (got.code, got.stdout.as_str(), got.stderr.as_str()),
            (0, "", ""),
            "{format}"
        );
    }
}

#[test]
fn cli_output_file_gets_plain_output_only() {
    let dir = std::env::temp_dir().join(format!("dnstwist-cli-o-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    for name in ["basic", "format_csv", "format_cli"] {
        let path = dir.join(name);
        let file = path.to_str().unwrap();
        // A terminal on stdout changes nothing: upstream's p_cli asks the
        // output stream, which -o replaced.
        let got = cli_scenario(name, &["-t", "2", "-o", file], &[], true);
        assert_eq!(
            (got.code, got.stdout.as_str(), got.stderr.as_str()),
            (0, "", ""),
            "{name}"
        );
        let written = std::fs::read_to_string(&path).unwrap();
        assert_eq!(written, printed(name), "{name}");
        assert!(!written.contains('\x1b'), "{name}");
    }
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn cli_debug_lines_go_to_stderr() {
    let got = cli_scenario("basic", &["-t", "2"], &[("DEBUG", "1")], false);
    assert_eq!(
        (got.code, got.stdout.as_str()),
        (0, printed("basic").as_str())
    );
    let lines: Vec<&str> = got.stderr.lines().collect();
    assert!(!lines.is_empty());
    assert!(
        lines.iter().all(|l| l.starts_with("dnstwist-rust: ")),
        "{lines:?}"
    );
    // examplea.test has no AAAA and no MX.
    assert!(
        lines
            .iter()
            .any(|l| l.contains("examplea.test") && l.contains("AAAA")),
        "{lines:?}"
    );
    // Upstream asks only whether DEBUG is set.
    let empty = cli_scenario("basic", &["-t", "2"], &[("DEBUG", "")], false);
    assert_eq!(empty.stderr.lines().count(), lines.len());
    let quiet = cli_scenario("basic", &["-t", "2"], &[], false);
    assert_eq!(quiet.stderr, "");
}

/// Hooks for a run that must not reach the network.
fn offline_hooks() -> TestHooks {
    TestHooks {
        dns_servers: vec!["127.0.0.1:9".parse().unwrap()],
        connect_map: Some(Vec::new()),
        ..TestHooks::default()
    }
}

/// `tests/golden/run_cli`: upstream's real run() from its command line,
/// for the LSH reference (`--lsh`, `--lsh-url`, a 404, a blank page) and
/// the `--phash` checks after the browser probe, which the
/// `browser_probe` hook passes here (upstream's HeadlessBrowser was a
/// no-op class).
#[test]
fn cli_reference_paths_match_upstream() {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/golden/run_cli");
    let mut files: Vec<_> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    files.sort();
    assert_eq!(files.len(), 10);
    let nosuchdir = std::env::temp_dir()
        .join(format!("dnstwist-run-cli-{}", std::process::id()))
        .join("no-such-dir");
    let nosuchdir = nosuchdir.to_str().unwrap();
    thread::scope(|s| {
        for path in &files {
            s.spawn(move || {
                let case: Value =
                    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
                let name = case["name"].as_str().unwrap();
                let mut scenario = Scenario::load(case["scenario"].as_str().unwrap());
                for (key, ep) in case["connect"].as_object().unwrap() {
                    scenario.json["connect"][key] = ep.clone();
                }
                let fakes = scenario.start_dns();
                let connect = scenario.start_connect();
                let hooks = TestHooks {
                    dns_servers: fakes.iter().map(|f| f.addr).collect(),
                    connect_map: Some(connect.map.clone()),
                    shuffle_seed: Some(7),
                    candidates: Some(candidates(&scenario)),
                    browser_probe: Some(Ok(())),
                    ..TestHooks::default()
                };
                let subst = |v: &Value| v.as_str().unwrap().replace("{NOSUCHDIR}", nosuchdir);
                let args: Vec<String> =
                    case["args"].as_array().unwrap().iter().map(subst).collect();
                let got = cli(&args, &tunables_env(&case), false, hooks);
                assert_eq!(got.stdout, subst(&case["stdout"]), "{name}: stdout");
                assert_eq!(got.stderr, subst(&case["stderr"]), "{name}: stderr");
                assert_eq!(
                    i64::from(got.code),
                    case["exit"].as_i64().unwrap(),
                    "{name}"
                );
            });
        }
    });
}

#[test]
fn cli_phash_probe_comes_first_even_for_list() {
    // Upstream's `_ = HeadlessBrowser()` runs during validation, before
    // `-f list` returns: its error is a usage error.
    for format in ["list", "json"] {
        let mut hooks = offline_hooks();
        hooks.browser_probe = Some(Err("no browser here".to_string()));
        let got = cli(
            &strings(&["-f", format, "-p", "example.test"]),
            &[],
            false,
            hooks,
        );
        assert_eq!(
            (got.code, got.stdout.as_str()),
            (2, ""),
            "{format}: {}",
            got.stderr
        );
        assert!(
            got.stderr.ends_with("dnstwist: error: no browser here\n"),
            "{}",
            got.stderr
        );
    }
    // A --chrome that is not an executable file (Plan 3 ruling R16).
    let got = cli(
        &strings(&["-p", "--chrome", "/nonexistent/chrome", "example.test"]),
        &[],
        false,
        offline_hooks(),
    );
    assert_eq!(got.code, 2, "{}", got.stderr);
    assert!(
        got.stderr
            .ends_with("error: Chrome not found at /nonexistent/chrome (not an executable file)\n"),
        "{}",
        got.stderr
    );
}

#[test]
fn cli_tty_prints_the_reference_lines() {
    // p_cli's lines (L1484-1530) on a terminal; nothing of them otherwise.
    let tty = cli_scenario("lsh_ssdeep", &["-f", "cli", "-t", "2"], &[], true);
    assert_eq!(tty.code, 0, "{}", tty.stderr);
    let text = strip_ansi(&tty.stdout);
    assert!(
        text.contains("fetching content from: http://ref.test/ > http://ref.test/ [3.0 KB]\n"),
        "{text}"
    );
    assert!(!text.contains("using proxy"), "{text}");
    let plain = cli_scenario("lsh_ssdeep", &["-f", "json", "-t", "2"], &[], true);
    assert!(!plain.stdout.contains("fetching"), "{}", plain.stdout);
    // With proxies (deviation 24: the distinct values, first-seen order).
    // None of them is for http, so the fetch is direct.
    let proxied = cli_scenario_with("lsh_ssdeep", &["-f", "cli", "-t", "2"], &[], true, |h| {
        h.proxies = Some(
            [
                ("ftp", "http://p.test:3128"),
                ("gopher", "http://p.test:3128"),
                ("no", "localhost"),
            ]
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .to_vec(),
        );
    });
    assert_eq!(proxied.code, 0, "{}", proxied.stderr);
    let text = strip_ansi(&proxied.stdout);
    assert!(
        text.contains("using proxy: http://p.test:3128 localhost\nfetching content from: "),
        "{text}"
    );
    // Without --lsh or -p, no proxy line.
    let basic = cli_scenario_with("basic", &["-f", "cli", "-t", "2"], &[], true, |h| {
        h.proxies = Some(vec![("http".to_string(), "http://p.test:3128".to_string())]);
    });
    assert!(!strip_ansi(&basic.stdout).contains("using proxy"));
}

#[test]
fn cli_warns_about_dns_timeouts() {
    let got = cli_scenario("timeout_one_type", &["-t", "2"], &[], false);
    assert_eq!(got.stdout, printed("timeout_one_type"));
    assert_eq!(
        (got.code, got.stderr.as_str()),
        (
            0,
            "warning: 1 of 2 domains had DNS timeouts; results may be incomplete\n"
        )
    );
    let strict = cli_scenario(
        "timeout_one_type",
        &["-t", "2", "--strict-parity"],
        &[],
        false,
    );
    assert_eq!(
        (strict.code, strict.stdout.as_str(), strict.stderr.as_str()),
        (0, printed("timeout_one_type").as_str(), "")
    );
}

#[test]
fn cli_dns_status_only_changes_json_and_csv() {
    let plain = cli_scenario("basic", &["-t", "2", "-f", "cli"], &[], false);
    let status = cli_scenario(
        "basic",
        &["-t", "2", "-f", "cli", "--dns-status"],
        &[],
        false,
    );
    assert_eq!((status.code, &status.stdout), (0, &plain.stdout));
    let json = cli_scenario("basic", &["-t", "2", "--dns-status"], &[], false);
    assert_eq!(json.code, 0);
    let rows: Value = serde_json::from_str(&json.stdout).unwrap();
    let statuses: Vec<&str> = rows
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["dns_status"].as_str().unwrap())
        .collect();
    assert!(statuses.contains(&"resolved"), "{statuses:?}");
    assert!(statuses.contains(&"nx_domain"), "{statuses:?}");
    let csv = cli_scenario(
        "basic",
        &["-t", "2", "-f", "csv", "--dns-status"],
        &[],
        false,
    );
    assert!(csv.stdout.lines().next().unwrap().contains("dns_status"));
    // Upstream's output without the flag.
    assert!(!plain.stdout.contains("dns_status"));
}

/// A run against one resolver that answers nothing, with a 0.5 s outage
/// budget.
fn outage_run(extra: &[&str]) -> Cli {
    let fake = FakeDns::start_with(
        DnsTable::default(),
        DnsControls {
            drop_unknown: true,
            ..DnsControls::default()
        },
    );
    let hooks = TestHooks {
        dns_servers: vec![fake.addr],
        connect_map: Some(Vec::new()),
        shuffle_seed: Some(7),
        health_backoff_unit: Some(Duration::from_millis(50)),
        candidates: Some(
            (0..6)
                .map(|i| ("addition".to_string(), format!("dead{i}.test")))
                .collect(),
        ),
        ..TestHooks::default()
    };
    let mut args = strings(&["-t", "3", "-f", "json", "--dns-outage-budget", "0.5"]);
    args.extend(strings(extra));
    args.push("origin.test".to_string());
    let env = [
        ("REQUEST_TIMEOUT_DNS", "0.3".to_string()),
        ("REQUEST_RETRIES_DNS", "2".to_string()),
    ];
    cli(&args, &env, false, hooks)
}

fn json_rows(stdout: &str) -> Vec<Value> {
    if stdout.is_empty() {
        return Vec::new();
    }
    serde_json::from_str::<Value>(stdout)
        .unwrap()
        .as_array()
        .unwrap()
        .clone()
}

#[test]
fn cli_outage_past_the_budget_fails() {
    let got = outage_run(&["--dns-status"]);
    assert_eq!(got.code, 1, "{}", got.stderr);
    let rows = json_rows(&got.stdout);
    assert_eq!(rows.len(), 6);
    let not_scanned = rows
        .iter()
        .filter(|r| r["dns_status"] == "not_scanned")
        .count();
    assert!(not_scanned > 0, "{rows:?}");
    let lines: Vec<&str> = got.stderr.lines().collect();
    assert!(
        lines.contains(
            &format!("warning: DNS resolvers unreachable; {not_scanned} of 6 domains not scanned")
                .as_str()
        ),
        "{lines:?}"
    );
    assert!(
        lines.iter().all(|l| l.starts_with("warning: ")),
        "{lines:?}"
    );

    // Without --dns-status the JSON is upstream's.
    let plain = outage_run(&[]);
    assert_eq!(plain.code, 1);
    assert_eq!(json_rows(&plain.stdout).len(), 6);
    assert!(!plain.stdout.contains("dns_status"));

    // -u leaves out the rows that were not scanned.
    let unregistered = outage_run(&["-u", "--dns-status"]);
    assert_eq!(unregistered.code, 1);
    let kept = json_rows(&unregistered.stdout);
    assert!(
        kept.iter().all(|r| r["dns_status"] != "not_scanned"),
        "{kept:?}"
    );

    // --strict-parity is upstream: every row printed, no warning, exit 0.
    let strict = outage_run(&["--strict-parity"]);
    assert_eq!(
        (strict.code, strict.stderr.as_str()),
        (0, ""),
        "{}",
        strict.stderr
    );
    assert_eq!(json_rows(&strict.stdout).len(), 6);
}

#[test]
fn cli_unregistered_keeps_timeout_rows() {
    let dropped = DnsEntry {
        drop: true,
        ..DnsEntry::default()
    };
    let fake = FakeDns::start(DnsTable::from_entries(
        ["dead.test NS", "dead.test A", "dead.test AAAA"]
            .into_iter()
            .map(|k| (k, dropped.clone())),
    ));
    let hooks = TestHooks {
        dns_servers: vec![fake.addr],
        connect_map: Some(Vec::new()),
        shuffle_seed: Some(7),
        health_backoff_unit: Some(Duration::from_millis(50)),
        candidates: Some(vec![
            ("addition".to_string(), "dead.test".to_string()),
            ("addition".to_string(), "gone.test".to_string()),
        ]),
        ..TestHooks::default()
    };
    let env = [
        ("REQUEST_TIMEOUT_DNS", "0.3".to_string()),
        ("REQUEST_RETRIES_DNS", "2".to_string()),
    ];
    let args = strings(&["-u", "--dns-status", "-f", "json", "-t", "2", "origin.test"]);
    let got = cli(&args, &env, false, hooks);
    assert_eq!(got.code, 0, "{}", got.stderr);
    let rows = json_rows(&got.stdout);
    let status: Vec<(&str, &str)> = rows
        .iter()
        .map(|r| {
            (
                r["domain"].as_str().unwrap(),
                r["dns_status"].as_str().unwrap(),
            )
        })
        .collect();
    assert_eq!(
        status,
        [("dead.test", "timeout"), ("gone.test", "nx_domain")]
    );
    assert_eq!(
        got.stderr,
        "warning: 1 of 2 domains had DNS timeouts; results may be incomplete\n"
    );
}

/// Upstream's banner (L1476-1482) for this version.
const BANNER: &str = concat!(
    "     _           _            _     _\n",
    "  __| |_ __  ___| |___      _(_)___| |_\n",
    " / _` | '_ \\/ __| __\\ \\ /\\ / / / __| __|\n",
    "| (_| | | | \\__ \\ |_ \\ V  V /| \\__ \\ |_\n",
    " \\__,_|_| |_|___/\\__| \\_/\\_/ |_|___/\\__| {20250130}\n",
    "\n",
);

/// Checks the coloured banner (upstream's `FG_RND`: `ESC[3Nm`, N from 1
/// to 8) and the "started" line; returns what follows them.
fn after_banner(stdout: &str, threads: usize) -> &str {
    let rest = stdout
        .strip_prefix("\x1b[3")
        .unwrap_or_else(|| panic!("{stdout:?}"));
    let colour = rest.as_bytes()[0];
    assert!((b'1'..=b'8').contains(&colour), "{stdout:?}");
    let head = format!("m\x1b[1m{BANNER}\x1b[39m\x1b[0mstarted {threads} scanner threads\n");
    rest[1..]
        .strip_prefix(head.as_str())
        .unwrap_or_else(|| panic!("{stdout:?}"))
}

/// ANSI SGR sequences removed.
fn strip_ansi(s: &str) -> String {
    let mut out = String::new();
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        if c == '\x1b' {
            for c in chars.by_ref() {
                if c == 'm' {
                    break;
                }
            }
        } else {
            out.push(c);
        }
    }
    out
}

#[test]
fn cli_tty_banner_progress_and_colours() {
    let got = cli_scenario("basic", &["-f", "cli", "-t", "2"], &[], true);
    assert_eq!((got.code, got.stderr.as_str()), (0, ""));
    let rest = after_banner(&got.stdout, 2);
    // The progress loop, then upstream's p_cli('\n') after it.
    let (progress, rest) = rest.split_once('\n').unwrap();
    let lines: Vec<&str> = progress.split("\x1b[1K\r").collect();
    assert_eq!(lines[0], "", "{progress:?}");
    assert!(lines.len() >= 2, "{progress:?}");
    for line in &lines[1..] {
        assert!(line.starts_with("permutations: "), "{line:?}");
        assert!(line.contains(" of 5 | found: "), "{line:?}");
        assert!(line.ends_with(" qps"), "{line:?}");
    }
    let last = lines.last().unwrap();
    assert!(
        last.starts_with("permutations: 100.00% of 5 | found: 3 | eta: 0m 00s | speed: "),
        "{last:?}"
    );
    // The blank line before the results, then the table in colour.
    let table = rest.strip_prefix('\n').unwrap();
    assert!(table.contains("\x1b[34m"), "{table:?}");
    let plain = cli_scenario("basic", &["-f", "cli", "-t", "2"], &[], false);
    assert_eq!(strip_ansi(table), plain.stdout);
}

#[test]
fn cli_tty_whois_progress() {
    let got = cli_scenario("format_cli", &["-t", "1"], &[], true);
    assert_eq!((got.code, got.stderr.as_str()), (0, ""));
    let rest = after_banner(&got.stdout, 1);
    let (_, rest) = rest.split_once('\n').unwrap();
    let (whois, rest) = rest.split_once('\n').unwrap();
    assert_eq!(
        whois,
        concat!(
            "\x1b[1K\rWHOIS: example.com (25.00%)",
            "\x1b[1K\rWHOIS: xn--caf-dma.com (50.00%)",
            "\x1b[1K\rWHOIS: examlpe.com (75.00%)",
            "\x1b[1K\rWHOIS: exampel.com (100.00%)",
        )
    );
    let table = rest.strip_prefix('\n').unwrap();
    assert_eq!(strip_ansi(table), printed("format_cli"));
}

#[test]
fn cli_tty_banner_needs_cli_format() {
    // Upstream's p_cli prints only for `-f cli`.
    let got = cli_scenario("basic", &["-t", "2"], &[], true);
    assert_eq!(got.stdout, printed("basic"));
}

#[test]
fn cli_scanner_errors_come_before_the_banner() {
    // `1.2.3.4\n` passes upstream's nameserver regex (`$` matches before a
    // final newline) but is no address: the scanner cannot be built. That
    // error comes before any terminal output. No hook DNS servers, so the
    // nameserver is used; it fails before anything is sent.
    let hooks = TestHooks {
        connect_map: Some(Vec::new()),
        ..TestHooks::default()
    };
    let got = cli(
        &strings(&["-f", "cli", "--nameservers", "1.2.3.4\n", "example.test"]),
        &[],
        true,
        hooks,
    );
    assert_eq!(got.code, 1);
    assert_eq!(got.stdout, "");
    assert_eq!(got.stderr, "error: invalid nameserver: 1.2.3.4\n\n");
}
