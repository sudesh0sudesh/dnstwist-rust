//! The opt-in scan-trust checks (Plan 4, Task A4; algorithm review items 5
//! and 6): the wildcard probe (`--wildcard-check`, deviation 29) and the
//! filtered-resolver check (`--resolver-check`, deviation 30).
//!
//! Every test uses loopback fakes. A table key `*.<parent> TYPE` is a
//! wildcard: it answers any name under `<parent>` the table does not list.

mod support;

use dnstwist::cli::{run, run_with_hooks};
use dnstwist::testing::TestHooks;
use dnstwist::{
    CancelToken, DnsStatus, Format, Permutation, ResolverProblem, ScanCallbacks, ScanOptions,
    Scanner, Url,
};
use serde_json::Value;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use support::fakes::{DnsControls, DnsEntry, DnsTable, FakeDns, Rr};

/// The origin: its public suffix is `example`, so the DNS health probes
/// (never expected here) and the resolver check ask under `.example`,
/// apart from the `.test` candidates.
const ORIGIN: &str = "brand.example";

fn answer(lines: &[String]) -> DnsEntry {
    DnsEntry {
        answer: lines.iter().map(|l| Rr::parse(l)).collect(),
        ..DnsEntry::default()
    }
}

/// NS and A answers for `name` (`name.` owner).
fn live(t: &mut BTreeMap<String, DnsEntry>, name: &str, ip: &str) {
    t.insert(
        format!("{name} NS"),
        answer(&[format!("{name}. 300 IN NS ns.{name}.")]),
    );
    t.insert(
        format!("{name} A"),
        answer(&[format!("{name}. 300 IN A {ip}")]),
    );
}

/// `wild.test` answers A for every name under it; `real.test` and
/// `other.test` are ordinary registered names under the non-wildcard
/// `test`; `gone.test` does not exist.
fn wildcard_table() -> DnsTable {
    let mut t = BTreeMap::new();
    live(&mut t, "a.wild.test", "192.0.2.10");
    live(&mut t, "b.wild.test", "192.0.2.10");
    live(&mut t, "real.test", "192.0.2.20");
    live(&mut t, "other.test", "192.0.2.21");
    live(&mut t, ORIGIN, "192.0.2.1");
    t.insert(
        "*.wild.test A".to_string(),
        answer(&["*.wild.test. 60 IN A 192.0.2.10".to_string()]),
    );
    DnsTable(t)
}

fn options(fakes: &[&FakeDns], threads: usize) -> ScanOptions {
    let mut o = ScanOptions::default();
    o.threads = threads;
    o.tunables.dns_timeout = 0.3;
    o.tunables.dns_retries = 2;
    o.test_hooks.dns_servers = fakes.iter().map(|f| f.addr).collect();
    o.test_hooks.connect_map = Some(Vec::new());
    o.test_hooks.shuffle_seed = Some(7);
    o
}

fn rows(domains: &[&str]) -> Vec<Permutation> {
    let mut rows = vec![Permutation::new("*original", ORIGIN)];
    rows.extend(domains.iter().map(|d| Permutation::new("addition", d)));
    rows
}

fn scan(o: ScanOptions, rows: &mut [Permutation]) -> dnstwist::ScanReport {
    let scanner = Scanner::new(o, &Url::parse(ORIGIN).unwrap()).unwrap();
    scanner.scan(rows, &CancelToken::new(), ScanCallbacks::new())
}

fn row<'a>(rows: &'a [Permutation], domain: &str) -> &'a Permutation {
    rows.iter().find(|r| r.domain == domain).unwrap()
}

/// The random 16-hex siblings asked for under `parent`, once per query
/// (each probe makes its own name; its retries repeat it).
fn sibling_names(fake: &FakeDns, parent: &str) -> Vec<String> {
    fake.queries()
        .into_iter()
        .filter_map(|(_, key)| Some(key.strip_suffix(" A")?.to_string()))
        .filter(|name| {
            name.split_once('.').is_some_and(|(label, rest)| {
                rest == parent && label.len() == 16 && label.bytes().all(|b| b.is_ascii_hexdigit())
            })
        })
        .collect()
}

/// Queries for a random 16-hex sibling under `parent`.
fn sibling_queries(fake: &FakeDns, parent: &str) -> usize {
    sibling_names(fake, parent).len()
}

const DOMAINS: [&str; 4] = ["a.wild.test", "b.wild.test", "real.test", "gone.test"];

// ------------------------------------------------------------ wildcard

#[test]
fn wildcard_field_absent_without_the_option() {
    let fake = FakeDns::start(wildcard_table());
    let mut rows = rows(&DOMAINS);
    scan(options(&[&fake], 4), &mut rows);
    assert!(rows.iter().all(|r| r.wildcard.is_none()));
    assert_eq!(sibling_queries(&fake, "wild.test"), 0);
    assert_eq!(sibling_queries(&fake, "test"), 0);
    // Upstream's output: no wildcard key, even when asked for.
    for on in [false, true] {
        let f = Format::new(&rows).with_wildcard(on);
        assert!(!f.json().contains("wildcard"), "json, on={on}");
        assert_eq!(f.csv().contains("wildcard"), on, "csv, on={on}");
    }
}

#[test]
fn wildcard_marks_registered_rows_and_drops_none() {
    let fake = FakeDns::start(wildcard_table());
    let mut rows = rows(&DOMAINS);
    let mut o = options(&[&fake], 4);
    o.wildcard_check = true;
    scan(o, &mut rows);
    assert_eq!(rows.len(), DOMAINS.len() + 1, "no row is dropped");
    assert_eq!(row(&rows, "a.wild.test").wildcard, Some(true));
    assert_eq!(row(&rows, "b.wild.test").wildcard, Some(true));
    assert_eq!(row(&rows, "real.test").wildcard, Some(false));
    // Unregistered rows are not probed and get no field.
    assert_eq!(row(&rows, "gone.test").wildcard, None);
    assert!(!row(&rows, "gone.test").is_registered());
    // The rows keep their DNS fields: marked, never filtered.
    assert_eq!(
        row(&rows, "a.wild.test").dns_a,
        Some(vec!["192.0.2.10".to_string()])
    );
    // `*original` is a registered row under `example`.
    assert_eq!(row(&rows, ORIGIN).wildcard, Some(false));
    // One probe per distinct parent, shared by the rows under it.
    assert_eq!(sibling_queries(&fake, "wild.test"), 1);
    assert_eq!(sibling_queries(&fake, "test"), 1);
    assert_eq!(sibling_queries(&fake, "example"), 1);

    let f = Format::new(&rows).with_wildcard(true);
    let json: Value = serde_json::from_str(&f.json()).unwrap();
    let by_domain: HashMap<&str, &Value> = json
        .as_array()
        .unwrap()
        .iter()
        .map(|r| (r["domain"].as_str().unwrap(), r))
        .collect();
    assert_eq!(by_domain["a.wild.test"]["wildcard"], Value::Bool(true));
    assert_eq!(by_domain["real.test"]["wildcard"], Value::Bool(false));
    assert!(by_domain["gone.test"].get("wildcard").is_none());
    let csv = f.csv();
    let header: Vec<&str> = csv.lines().next().unwrap().split(',').collect();
    let col = header.iter().position(|c| *c == "wildcard").unwrap();
    assert_eq!(col, header.len() - 1, "sorted key order: {header:?}");
    let cell = |domain: &str| -> String {
        csv.lines()
            .find(|l| l.split(',').nth(1) == Some(domain))
            .unwrap()
            .split(',')
            .nth(col)
            .unwrap()
            .to_string()
    };
    assert_eq!(cell("a.wild.test"), "True");
    assert_eq!(cell("real.test"), "False");
    assert_eq!(cell("gone.test"), "");
    // Off, the formats are upstream's even for rows that carry the field.
    let plain = Format::new(&rows);
    assert!(!plain.json().contains("wildcard"));
    assert!(!plain.csv().contains("wildcard"));
    // Not a registration field.
    let mut marked = Permutation::new("addition", "x.test");
    marked.wildcard = Some(true);
    assert!(!marked.is_registered());
}

/// Rows under one parent, for the tests where its probe gets no reply.
const SLOW: [&str; 4] = ["a.slow.test", "b.slow.test", "c.slow.test", "d.slow.test"];

/// A cache-only resolver: it answers everything the scan asks about
/// [`SLOW`] and the origin, and nothing else, so every sibling probe
/// times out.
fn slow_parent_fake() -> FakeDns {
    let mut t = BTreeMap::new();
    for name in SLOW.iter().chain([&ORIGIN]) {
        live(&mut t, name, "192.0.2.30");
        t.insert(format!("{name} AAAA"), DnsEntry::default());
        t.insert(format!("{name} MX"), DnsEntry::default());
    }
    FakeDns::start_with(
        DnsTable(t),
        DnsControls {
            drop_unknown: true,
            ..DnsControls::default()
        },
    )
}

#[test]
fn wildcard_probe_without_an_answer_leaves_the_field_out() {
    let fake = slow_parent_fake();
    let mut rows = rows(&SLOW);
    let mut o = options(&[&fake], 1);
    o.wildcard_check = true;
    o.strict_parity = true;
    let report = scan(o, &mut rows);
    assert_eq!(rows.len(), SLOW.len() + 1);
    for d in SLOW {
        let r = row(&rows, d);
        assert!(r.is_registered(), "{d} kept");
        assert_eq!(r.wildcard, None, "{d}: no verdict, no field");
    }
    // The probe's timeouts are not the row's.
    assert_eq!(report.timeouts, 0);
    // A parent whose probe got no answer is probed for two of its rows
    // (`WILDCARD_TRIES`), each time with a new name.
    let names: HashSet<String> = sibling_names(&fake, "slow.test").into_iter().collect();
    assert_eq!(names.len(), 2, "{names:?}");
}

/// A parent zone that does not answer says nothing about the resolver: a
/// probe's timeouts must not make it Suspect, so no health probe, pause or
/// re-queue may follow. (This resolver would fail its health probe.)
#[test]
fn wildcard_probe_timeouts_do_not_feed_resolver_health() {
    let fake = slow_parent_fake();
    let mut rows = rows(&SLOW);
    let mut o = options(&[&fake], 1);
    let log = Arc::new(Mutex::new(Vec::new()));
    o.wildcard_check = true;
    o.dns_outage_budget = Duration::from_millis(500);
    o.test_hooks.health_backoff_unit = Some(Duration::from_millis(50));
    o.test_hooks.health_log = Some(log.clone());
    let report = scan(o, &mut rows);
    assert_eq!(*log.lock().unwrap(), Vec::<String>::new());
    assert!(!report.outage_exceeded);
    assert_eq!((report.not_scanned, report.timeouts), (0, 0));
    for r in &rows {
        assert_eq!(r.dns_status, Some(DnsStatus::Resolved), "{}", r.domain);
        assert_eq!(r.wildcard, None, "{}", r.domain);
    }
    // The probes did run and time out.
    assert!(sibling_queries(&fake, "slow.test") >= 3);
    assert!(!fake.queries().iter().any(|(_, key)| key == ". NS"));
}

#[test]
fn wildcard_check_works_with_strict_parity() {
    let fake = FakeDns::start(wildcard_table());
    let mut rows = rows(&DOMAINS);
    let mut o = options(&[&fake], 2);
    o.wildcard_check = true;
    o.strict_parity = true;
    scan(o, &mut rows);
    assert_eq!(row(&rows, "a.wild.test").wildcard, Some(true));
    assert_eq!(row(&rows, "real.test").wildcard, Some(false));
    assert!(rows.iter().all(|r| r.dns_status.is_none()));
}

// ------------------------------------------------------- resolver check

/// A resolver that answers like an unfiltered one: random names under
/// `.example` are NXDOMAIN and `example NS` answers.
fn clean_table() -> DnsTable {
    let mut t = BTreeMap::new();
    live(&mut t, ORIGIN, "192.0.2.1");
    t.insert(
        "example NS".to_string(),
        answer(&["example. 300 IN NS a.nic.example.".to_string()]),
    );
    DnsTable(t)
}

/// A filtering resolver: every missing name under `.example` gets a block
/// page address, and NS questions get NODATA.
fn filtered_table() -> DnsTable {
    let mut t = clean_table().0;
    t.insert(
        "*.example A".to_string(),
        answer(&["*.example. 0 IN A 0.0.0.0".to_string()]),
    );
    t.insert("example NS".to_string(), DnsEntry::default());
    DnsTable(t)
}

fn check(fakes: &[&FakeDns]) -> Vec<dnstwist::ResolverWarning> {
    let scanner = Scanner::new(options(fakes, 1), &Url::parse(ORIGIN).unwrap()).unwrap();
    scanner.check_resolvers(&CancelToken::new())
}

#[test]
fn resolver_check_passes_an_unfiltered_resolver() {
    let fake = FakeDns::start(clean_table());
    assert_eq!(check(&[&fake]), Vec::new());
    let keys: Vec<String> = fake.queries().into_iter().map(|(_, k)| k).collect();
    assert!(keys.contains(&"example NS".to_string()), "{keys:?}");
    assert_eq!(sibling_queries(&fake, "example"), 1, "{keys:?}");
}

#[test]
fn resolver_check_names_the_filtering_resolver() {
    let clean = FakeDns::start(clean_table());
    let filtered = FakeDns::start(filtered_table());
    let warnings = check(&[&clean, &filtered]);
    assert_eq!(warnings.len(), 2, "{warnings:?}");
    let ns = filtered.addr.to_string();
    assert!(warnings.iter().all(|w| w.nameserver == ns), "{warnings:?}");
    match &warnings[0].problem {
        ResolverProblem::AnswersMissingName { name, records } => {
            assert!(name.ends_with(".example"), "{name}");
            assert_eq!(records, &["0.0.0.0".to_string()]);
        }
        other => panic!("{other:?}"),
    }
    match &warnings[1].problem {
        ResolverProblem::NoNs { name, .. } => assert_eq!(name, "example"),
        other => panic!("{other:?}"),
    }
    let text = warnings[0].to_string();
    assert!(text.starts_with(&format!("{ns}: ")), "{text}");
    assert!(text.contains("0.0.0.0"), "{text}");
}

#[test]
fn resolver_check_reports_a_resolver_that_fails() {
    let mut t = clean_table().0;
    t.insert(
        "*.example A".to_string(),
        DnsEntry {
            rcode: 5, // REFUSED
            ..DnsEntry::default()
        },
    );
    let fake = FakeDns::start(DnsTable(t));
    let warnings = check(&[&fake]);
    assert_eq!(warnings.len(), 1, "{warnings:?}");
    assert!(
        matches!(
            warnings[0].problem,
            ResolverProblem::MissingNameFailed { .. }
        ),
        "{warnings:?}"
    );
}

#[test]
fn scan_report_carries_the_resolver_check_only_when_asked() {
    let fake = FakeDns::start(filtered_table());
    let mut plain = rows(&[]);
    let report = scan(options(&[&fake], 1), &mut plain);
    assert!(report.resolver_warnings.is_empty());
    assert!(
        !fake.queries().iter().any(|(_, k)| k == "example NS"),
        "no check without the option"
    );
    let mut checked = rows(&[]);
    let mut o = options(&[&fake], 1);
    o.resolver_check = true;
    let report = scan(o, &mut checked);
    assert_eq!(report.resolver_warnings.len(), 2);
    // Warning only: the rows are the same.
    assert_eq!(plain, checked);
}

// ----------------------------------------------------------------- CLI

struct Cli {
    code: i32,
    stdout: String,
    stderr: String,
}

fn cli(args: &[&str], fake: &FakeDns, candidates: &[&str]) -> Cli {
    let env: HashMap<String, String> =
        [("REQUEST_TIMEOUT_DNS", "0.3"), ("REQUEST_RETRIES_DNS", "2")]
            .into_iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
    let hooks = TestHooks {
        dns_servers: vec![fake.addr],
        connect_map: Some(Vec::new()),
        shuffle_seed: Some(7),
        candidates: Some(
            candidates
                .iter()
                .map(|d| ("addition".to_string(), (*d).to_string()))
                .collect(),
        ),
        ..TestHooks::default()
    };
    let mut argv: Vec<String> = args.iter().map(|s| (*s).to_string()).collect();
    argv.push(ORIGIN.to_string());
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code = run_with_hooks("dnstwist", &argv, &env, &mut out, &mut err, false, hooks);
    Cli {
        code,
        stdout: String::from_utf8(out).unwrap(),
        stderr: String::from_utf8(err).unwrap(),
    }
}

#[test]
fn cli_wildcard_check_adds_the_field_to_json_and_csv_only() {
    let fake = FakeDns::start(wildcard_table());
    let json = cli(
        &["-t", "2", "-f", "json", "--wildcard-check"],
        &fake,
        &DOMAINS,
    );
    assert_eq!((json.code, json.stderr.as_str()), (0, ""));
    let rows: Value = serde_json::from_str(&json.stdout).unwrap();
    let marked: Vec<(&str, bool)> = rows
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|r| Some((r["domain"].as_str()?, r.get("wildcard")?.as_bool()?)))
        .collect();
    assert_eq!(
        marked,
        [
            ("a.wild.test", true),
            ("b.wild.test", true),
            ("real.test", false)
        ]
    );
    let plain = cli(&["-t", "2", "-f", "json"], &fake, &DOMAINS);
    assert!(!plain.stdout.contains("wildcard"));
    let csv = cli(
        &["-t", "2", "-f", "csv", "--wildcard-check"],
        &fake,
        &DOMAINS,
    );
    assert!(csv.stdout.lines().next().unwrap().ends_with(",wildcard"));
    let plain_csv = cli(&["-t", "2", "-f", "csv"], &fake, &DOMAINS);
    assert!(!plain_csv.stdout.contains("wildcard"));
    // The cli format is unchanged.
    let table = cli(
        &["-t", "2", "-f", "cli", "--wildcard-check"],
        &fake,
        &DOMAINS,
    );
    let plain_table = cli(&["-t", "2", "-f", "cli"], &fake, &DOMAINS);
    assert_eq!(table.stdout, plain_table.stdout);
}

#[test]
fn cli_resolver_check_warns_on_stderr_only() {
    let filtered = FakeDns::start(filtered_table());
    let checked = cli(
        &["-f", "json", "--resolver-check"],
        &filtered,
        &["real.test"],
    );
    let plain = cli(&["-f", "json"], &filtered, &["real.test"]);
    assert_eq!(checked.code, 0);
    assert_eq!(checked.stdout, plain.stdout);
    assert_eq!(plain.stderr, "");
    let lines: Vec<&str> = checked.stderr.lines().collect();
    let ns = filtered.addr.to_string();
    assert_eq!(lines.len(), 3, "{lines:?}");
    assert!(
        lines[0].starts_with(&format!("warning: DNS resolver {ns}: ")),
        "{lines:?}"
    );
    assert!(lines[0].contains("0.0.0.0"), "{lines:?}");
    assert!(lines[1].starts_with(&format!("warning: DNS resolver {ns}: ")));
    assert!(lines[2].contains("--nameservers"), "{lines:?}");

    let clean = FakeDns::start(clean_table());
    let quiet = cli(&["-f", "json", "--resolver-check"], &clean, &["real.test"]);
    assert_eq!((quiet.code, quiet.stderr.as_str()), (0, ""));
}

#[test]
fn cli_flags_are_hidden_exact_and_idle_for_list() {
    let env = HashMap::from([("COLUMNS".to_string(), "80".to_string())]);
    let invoke = |args: &[&str]| {
        let argv: Vec<String> = args.iter().map(|s| (*s).to_string()).collect();
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let code = run("dnstwist", &argv, &env, &mut out, &mut err, false);
        (
            code,
            String::from_utf8(out).unwrap(),
            String::from_utf8(err).unwrap(),
        )
    };
    let help = invoke(&["--help"]).1;
    assert!(!help.contains("wildcard"));
    assert!(!help.contains("resolver-check"));
    let list = invoke(&["-f", "list", "x.com"]);
    assert_eq!(list.0, 0);
    for flag in ["--wildcard-check", "--resolver-check"] {
        assert_eq!(invoke(&[flag, "-f", "list", "x.com"]), list, "{flag}");
    }
    let usage = "usage: dnstwist [OPTION]... DOMAIN\ndnstwist: error: ";
    for abbrev in ["--wildcard", "--resolver"] {
        let got = invoke(&[abbrev, "-f", "list", "x.com"]);
        assert_eq!(
            (got.0, got.2),
            (2, format!("{usage}unrecognized arguments: {abbrev}\n")),
            "{abbrev}"
        );
    }
}
