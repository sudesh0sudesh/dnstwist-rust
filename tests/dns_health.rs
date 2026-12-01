//! DNS health handling (deviation 20): suspect, probe and down per
//! resolver, the recursion check, pause and re-queue, the outage budget
//! and the per-row `DnsStatus`.
//!
//! Every test uses loopback fakes with `dns_timeout` 0.3 s (two tries per
//! resolution) and scales the re-probe backoff so 1 s becomes 50 ms. The
//! scanner's health events go to `TestHooks::health_log`.

mod support;

use dnstwist::{
    CancelToken, DnsStatus, Format, Permutation, Progress, ScanCallbacks, ScanOptions, ScanReport,
    Scanner, Url, permutations,
};
use serde_json::Value;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};
use support::fakes::{DnsControls, DnsEntry, DnsTable, FakeDns, Rr, Scenario};
use support::scan::{dns_only_names, expected, fixture, options, render, row_json, scenario_rows};

const ORIGIN: &str = "origin.test";

type Log = Arc<Mutex<Vec<String>>>;

/// Health-test options over `fakes`: `dns_timeout` 0.3 s x 2, a seeded
/// shuffle, default-deny connects, backoff unit 50 ms and a health log.
fn health_options(fakes: &[&FakeDns], threads: usize) -> (ScanOptions, Log) {
    let mut o = ScanOptions::default();
    o.threads = threads;
    o.tunables.dns_timeout = 0.3;
    o.tunables.dns_retries = 2;
    o.test_hooks.dns_servers = fakes.iter().map(|f| f.addr).collect();
    o.test_hooks.connect_map = Some(Vec::new());
    o.test_hooks.shuffle_seed = Some(7);
    with_log(o)
}

/// Adds the backoff scale and a fresh health log to `o`.
fn with_log(mut o: ScanOptions) -> (ScanOptions, Log) {
    let log = Log::default();
    o.test_hooks.health_backoff_unit = Some(Duration::from_millis(50));
    o.test_hooks.health_log = Some(log.clone());
    (o, log)
}

struct Run {
    rows: Vec<Permutation>,
    report: ScanReport,
    progress: Vec<(Instant, Progress)>,
    streamed: Vec<Permutation>,
    log: Vec<String>,
    elapsed: Duration,
    returned: Instant,
}

impl Run {
    fn logged(&self, prefix: &str) -> usize {
        self.log.iter().filter(|e| e.starts_with(prefix)).count()
    }

    fn ever_paused(&self) -> bool {
        self.progress.iter().any(|(_, p)| p.paused)
    }

    /// `(start, end)` of each pause; one still open ends at `returned`.
    fn pauses(&self) -> Vec<(Instant, Instant)> {
        let mut out = Vec::new();
        let mut start = None;
        for (at, p) in &self.progress {
            match (p.paused, start) {
                (true, None) => start = Some(*at),
                (false, Some(s)) => {
                    out.push((s, *at));
                    start = None;
                }
                _ => {}
            }
        }
        if let Some(s) = start {
            out.push((s, self.returned));
        }
        out
    }

    fn json(&self) -> Vec<Value> {
        self.rows.iter().map(row_json).collect()
    }

    fn statuses(&self) -> Vec<Option<DnsStatus>> {
        self.rows.iter().map(|r| r.dns_status).collect()
    }
}

/// Scans `rows`; `after_row` hears how many rows have been reported.
fn scan_hooked(
    options: ScanOptions,
    log: &Log,
    rows: Vec<Permutation>,
    after_row: &mut (dyn FnMut(usize) + Send),
) -> Run {
    let scanner = Scanner::new(options, &Url::parse(ORIGIN).unwrap()).unwrap();
    let mut rows = rows;
    let mut progress = Vec::new();
    let mut streamed = Vec::new();
    let mut on_progress = |p: Progress| progress.push((Instant::now(), p));
    let mut on_row = |p: &Permutation| {
        streamed.push(p.clone());
        after_row(streamed.len());
    };
    let start = Instant::now();
    let report = scanner.scan(
        &mut rows,
        &CancelToken::new(),
        ScanCallbacks::new()
            .on_row(&mut on_row)
            .on_progress(&mut on_progress),
    );
    let returned = Instant::now();
    let log = log.lock().unwrap().clone();
    Run {
        rows,
        report,
        progress,
        streamed,
        log,
        elapsed: returned - start,
        returned,
    }
}

fn scan(options: ScanOptions, log: &Log, rows: Vec<Permutation>) -> Run {
    scan_hooked(options, log, rows, &mut |_| {})
}

fn rr(line: String) -> Rr {
    Rr::parse(&line)
}

fn answer(lines: Vec<String>, delay_ms: u64) -> DnsEntry {
    DnsEntry {
        answer: lines.into_iter().map(rr).collect(),
        delay_ms,
        ..DnsEntry::default()
    }
}

/// `site<i>.test` for `i` in `range`.
fn sites(range: std::ops::Range<usize>) -> Vec<String> {
    range.map(|i| format!("site{i}.test")).collect()
}

/// NS, A, AAAA and MX answers for each name, each delayed `delay_ms`.
fn live(table: &mut BTreeMap<String, DnsEntry>, names: &[String], delay_ms: u64) {
    for (i, n) in names.iter().enumerate() {
        let i = i % 250 + 1;
        table.insert(
            format!("{n} NS"),
            answer(vec![format!("{n}. 300 IN NS ns.{n}.")], delay_ms),
        );
        table.insert(
            format!("{n} A"),
            answer(vec![format!("{n}. 300 IN A 192.0.2.{i}")], delay_ms),
        );
        table.insert(
            format!("{n} AAAA"),
            answer(vec![format!("{n}. 300 IN AAAA 2001:db8::{i:x}")], delay_ms),
        );
        table.insert(
            format!("{n} MX"),
            answer(vec![format!("{n}. 300 IN MX 10 mx.{n}.")], delay_ms),
        );
    }
}

/// NS, A and AAAA queries for each name are dropped (a dead domain whose
/// registry servers never answer).
fn dead(table: &mut BTreeMap<String, DnsEntry>, names: &[String]) {
    for n in names {
        for t in ["NS", "A", "AAAA"] {
            table.insert(
                format!("{n} {t}"),
                DnsEntry {
                    drop: true,
                    ..DnsEntry::default()
                },
            );
        }
    }
}

fn site_table(names: &[String], delay_ms: u64) -> DnsTable {
    let mut t = BTreeMap::new();
    live(&mut t, names, delay_ms);
    DnsTable(t)
}

fn rows_for(names: &[String]) -> Vec<Permutation> {
    names
        .iter()
        .map(|n| Permutation::new("addition", n))
        .collect()
}

fn has_servfail(p: &Permutation) -> bool {
    [&p.dns_ns, &p.dns_a, &p.dns_aaaa, &p.dns_mx]
        .iter()
        .any(|f| {
            f.as_ref()
                .is_some_and(|v| v.iter().any(|s| s == "!ServFail"))
        })
}

fn assert_not_scanned(p: &Permutation) {
    assert_eq!(p.dns_status, Some(DnsStatus::NotScanned), "{}", p.domain);
    assert!(!p.is_registered(), "{p:?}");
}

// ------------------------------------------------------------- parity

#[test]
fn healthy_dns_is_byte_identical() {
    let names = dns_only_names();
    assert!(names.len() >= 15, "{names:?}");
    thread::scope(|s| {
        for name in &names {
            s.spawn(move || {
                let scenario = Scenario::load(name);
                let fixture = fixture(name);
                let (expected_rows, expected_output) = expected(&fixture);
                let origin = scenario.json["origin"].as_str().unwrap();
                let o = &scenario.json["options"];
                let flag = |k: &str| o[k].as_bool().unwrap();
                for threads in [1, 8] {
                    let fakes = scenario.start_dns();
                    let (opts, log) = with_log(options(&fixture, &fakes, threads));
                    let scanner = Scanner::new(opts, &Url::parse(origin).unwrap()).unwrap();
                    let mut rows = scenario_rows(&scenario);
                    let mut paused = false;
                    let mut on_progress = |p: Progress| paused |= p.paused;
                    let report = scanner.scan(
                        &mut rows,
                        &CancelToken::new(),
                        ScanCallbacks::new().on_progress(&mut on_progress),
                    );
                    assert!(
                        rows.iter().all(|r| r.dns_status.is_some()),
                        "{name}: {rows:?}"
                    );
                    let shown = permutations(
                        &rows,
                        flag("registered"),
                        flag("unregistered"),
                        flag("all"),
                        false,
                    );
                    let json: Vec<Value> = shown.iter().map(row_json).collect();
                    let ctx = format!("{name} (threads {threads})");
                    assert_eq!(json, expected_rows, "{ctx}: rows");
                    let format = o["format"].as_str().unwrap();
                    assert_eq!(render(&shown, format), expected_output, "{ctx}: output");
                    assert!(!paused, "{ctx}: paused");
                    let log = log.lock().unwrap();
                    assert!(
                        !log.iter()
                            .any(|e| e.starts_with("requeue") || e.starts_with("down")),
                        "{ctx}: {log:?}"
                    );
                    assert_eq!(report.not_scanned, 0, "{ctx}");
                    assert!(!report.outage_exceeded && !report.servfail_outage, "{ctx}");
                }
            });
        }
    });
}

#[test]
fn status_follows_precedence() {
    let mut t = BTreeMap::new();
    live(&mut t, &["ok.test".to_string()], 0);
    let entry = |rcode: u8, lines: Vec<String>| DnsEntry {
        rcode,
        answer: lines.into_iter().map(rr).collect(),
        ..DnsEntry::default()
    };
    let drop = DnsEntry {
        drop: true,
        ..DnsEntry::default()
    };
    for ty in ["NS", "A", "AAAA"] {
        t.insert(format!("empty.test {ty}"), entry(0, vec![]));
        t.insert(format!("sf.test {ty}"), entry(2, vec![]));
        t.insert(format!("slow.test {ty}"), drop.clone());
    }
    t.insert("mixed.test NS".into(), entry(2, vec![]));
    t.insert(
        "mixed.test A".into(),
        entry(0, vec!["mixed.test. 300 IN A 192.0.2.9".into()]),
    );
    t.insert("mixed.test AAAA".into(), entry(2, vec![]));
    t.insert("tnodata.test NS".into(), drop.clone());
    t.insert("tnodata.test A".into(), entry(0, vec![]));
    t.insert("tnodata.test AAAA".into(), drop);
    let fake = FakeDns::start(DnsTable(t));
    let (o, log) = health_options(&[&fake], 8);
    let names = [
        "ok.test",
        "nx.test",
        "empty.test",
        "sf.test",
        "mixed.test",
        "slow.test",
        "tnodata.test",
    ];
    let run = scan(o, &log, rows_for(&names.map(String::from)));
    use DnsStatus::*;
    assert_eq!(
        run.statuses(),
        [
            Resolved, NxDomain, NoData, ServFail, Resolved, Timeout, NoData
        ]
        .map(Some)
    );
    // `!ServFail` stays where upstream puts it.
    assert!(has_servfail(&run.rows[3]) && has_servfail(&run.rows[4]));
    assert_eq!(run.report.timeouts, 2);
    assert_eq!(run.logged("requeue"), 0, "{:?}", run.log);
}

#[test]
fn burst_of_dead_domains_on_healthy_resolver() {
    let live_names = sites(0..4);
    let dead_names: Vec<String> = (0..10).map(|i| format!("dead{i}.test")).collect();
    let mut t = BTreeMap::new();
    live(&mut t, &live_names, 0);
    dead(&mut t, &dead_names);
    let table = DnsTable(t);
    let mut names = live_names[..2].to_vec();
    names.extend(dead_names.iter().cloned());
    names.extend(live_names[2..].iter().cloned());

    let (health, strict) = thread::scope(|s| {
        let health = s.spawn(|| {
            let fake = FakeDns::start(table.clone());
            let (o, log) = health_options(&[&fake], 12);
            scan(o, &log, rows_for(&names))
        });
        let strict = s.spawn(|| {
            let fake = FakeDns::start(table.clone());
            let (mut o, log) = health_options(&[&fake], 12);
            o.strict_parity = true;
            scan(o, &log, rows_for(&names))
        });
        (health.join().unwrap(), strict.join().unwrap())
    });

    assert!(health.logged("suspect 0") >= 1, "{:?}", health.log);
    assert!(health.logged("probe 0 pass") >= 1, "{:?}", health.log);
    assert_eq!(health.logged("down"), 0, "{:?}", health.log);
    assert_eq!(health.logged("requeue"), 0, "{:?}", health.log);
    assert!(!health.ever_paused());
    // Upstream's rows: the dead domains stay unregistered.
    assert_eq!(health.json(), strict.json());
    assert_eq!(
        Format::new(&health.rows).json(),
        Format::new(&strict.rows).json()
    );
    assert_eq!(
        Format::new(&health.rows).csv(),
        Format::new(&strict.rows).csv()
    );
    for row in &health.rows {
        let want = if row.domain.starts_with("dead") {
            DnsStatus::Timeout
        } else {
            DnsStatus::Resolved
        };
        assert_eq!(row.dns_status, Some(want), "{}", row.domain);
    }
    assert_eq!(health.report.timeouts, 10);
    assert_eq!(health.report.not_scanned, 0);
}

#[test]
fn last_timeout_is_verified_not_left_waiting() {
    // The row's last lookup (MX) times out twice, below the suspect
    // threshold, and nothing follows: only the end-of-scan check of the
    // resolver can settle the row.
    let names = vec!["late.test".to_string()];
    let mut t = BTreeMap::new();
    live(&mut t, &names, 0);
    t.get_mut("late.test MX").unwrap().drop = true;
    let fake = FakeDns::start(DnsTable(t));
    let (o, log) = health_options(&[&fake], 1);
    // A detached thread, so a scan stuck waiting fails the test instead
    // of hanging it.
    let (tx, rx) = std::sync::mpsc::channel();
    thread::spawn(move || {
        let _ = tx.send(scan(o, &log, rows_for(&names)));
        drop(fake);
    });
    let run = rx
        .recv_timeout(Duration::from_secs(5))
        .expect("the scan finished");
    assert!(run.logged("verify 0") >= 1, "{:?}", run.log);
    assert!(run.logged("probe 0 pass") >= 1, "{:?}", run.log);
    assert_eq!(run.logged("requeue"), 0, "{:?}", run.log);
    let row = &run.rows[0];
    assert!(row.dns_ns.is_some() && row.dns_mx.is_none(), "{row:?}");
    assert_eq!(row.dns_status, Some(DnsStatus::Resolved));
    assert_eq!(run.report.timeouts, 1);
    assert_eq!(run.streamed.len(), 1);
}

#[test]
fn lost_probe_datagram_is_retried() {
    // Dead domains make the resolver Suspect; the first probe query is
    // lost. The retry answers, so the resolver stays up.
    let live_names = sites(0..2);
    let dead_names: Vec<String> = (0..4).map(|i| format!("dead{i}.test")).collect();
    let mut t = BTreeMap::new();
    live(&mut t, &live_names, 0);
    dead(&mut t, &dead_names);
    let fake = FakeDns::start_with(
        DnsTable(t),
        DnsControls {
            drop_first_probe: true,
            ..DnsControls::default()
        },
    );
    let (o, log) = health_options(&[&fake], 6);
    let mut names = dead_names.clone();
    names.extend(live_names.iter().cloned());
    let run = scan(o, &log, rows_for(&names));
    assert!(run.logged("suspect 0") >= 1, "{:?}", run.log);
    assert!(run.logged("probe 0 pass") >= 1, "{:?}", run.log);
    assert_eq!(run.logged("down"), 0, "{:?}", run.log);
    assert_eq!(run.logged("requeue"), 0, "{:?}", run.log);
    // The lost query, its retry and the recursion check, at least.
    assert!(fake.probe_queries() >= 3, "{:?}", fake.queries());
    for row in &run.rows {
        let want = if row.domain.starts_with("dead") {
            DnsStatus::Timeout
        } else {
            DnsStatus::Resolved
        };
        assert_eq!(row.dns_status, Some(want), "{}", row.domain);
    }
}

#[test]
fn cancel_reports_rows_awaiting_a_verdict() {
    // sf.test ends in `!ServFail` at once and waits for its SERVFAIL run;
    // long.test (answers after 250 ms each) is still being scanned when
    // the scan is cancelled.
    let mut t = BTreeMap::new();
    live(&mut t, &["long.test".to_string()], 250);
    for ty in ["NS", "A", "AAAA"] {
        t.insert(
            format!("sf.test {ty}"),
            DnsEntry {
                rcode: 2,
                ..DnsEntry::default()
            },
        );
    }
    let fake = FakeDns::start(DnsTable(t));
    let (o, log) = health_options(&[&fake], 2);
    let scanner = Scanner::new(o, &Url::parse(ORIGIN).unwrap()).unwrap();
    let cancel = CancelToken::new();
    let mut rows = rows_for(&["sf.test".to_string(), "long.test".to_string()]);
    let mut streamed = Vec::new();
    let mut on_row = |p: &Permutation| streamed.push(p.clone());
    thread::scope(|s| {
        s.spawn(|| {
            thread::sleep(Duration::from_millis(400));
            cancel.cancel();
        });
        scanner.scan(&mut rows, &cancel, ScanCallbacks::new().on_row(&mut on_row));
    });
    let servfail = Some(vec!["!ServFail".to_string()]);
    // The finished row is kept and reported, its verdict abandoned.
    assert_eq!(rows[0].dns_ns, servfail, "{:?}", log.lock().unwrap());
    assert_eq!(rows[0].dns_a, servfail);
    assert_eq!(rows[0].dns_status, Some(DnsStatus::ServFail));
    assert_eq!(streamed, [rows[0].clone()]);
    // The interrupted one is left as it was.
    assert_eq!(rows[1], Permutation::new("addition", "long.test"));
}

// ------------------------------------------------------------- outages

#[test]
fn cache_only_resolver_detected() {
    let cached = sites(0..3);
    let fresh: Vec<String> = (0..10).map(|i| format!("new{i}.test")).collect();
    let mut t = BTreeMap::new();
    live(&mut t, &cached, 0);
    t.insert(
        ". NS".into(),
        answer(vec![". 518400 IN NS a.root-servers.test.".into()], 0),
    );
    let fake = FakeDns::start_with(
        DnsTable(t),
        DnsControls {
            drop_unknown: true,
            ..DnsControls::default()
        },
    );
    let (mut o, log) = health_options(&[&fake], 4);
    o.dns_outage_budget = Duration::from_millis(500);
    let mut names = vec![cached[0].clone()];
    names.extend(fresh.iter().cloned());
    names.extend(cached[1..].iter().cloned());
    let run = scan(o, &log, rows_for(&names));

    assert!(run.logged("down 0") >= 1, "{:?}", run.log);
    assert!(run.ever_paused());
    assert!(run.report.outage_exceeded);
    for row in &run.rows {
        match row.dns_status {
            Some(DnsStatus::Resolved) => assert!(row.domain.starts_with("site")),
            Some(DnsStatus::NotScanned) => assert_not_scanned(row),
            other => panic!("{}: {other:?}", row.domain),
        }
    }
    assert!(
        run.rows[1..11]
            .iter()
            .all(|r| r.dns_status == Some(DnsStatus::NotScanned))
    );
    let not_scanned = run
        .rows
        .iter()
        .filter(|r| r.dns_status == Some(DnsStatus::NotScanned))
        .count();
    assert_eq!(run.report.not_scanned, not_scanned);
    // Every row is reported once, NotScanned ones included.
    assert_eq!(run.streamed.len(), run.rows.len());
}

#[test]
fn one_of_two_resolvers_down() {
    let scenario = Scenario::load("basic");
    let fixture = fixture("basic");
    let (expected_rows, expected_output) = expected(&fixture);
    // Every answer takes 100 ms, so the healthy run has a measurable length.
    let mut table = scenario.dns_servers[0].clone();
    for e in table.0.values_mut() {
        e.delay_ms = 100;
    }
    let run_basic = |down: bool| {
        let dead = FakeDns::start_with(
            table.clone(),
            DnsControls {
                down_after: down.then_some(0),
                ..DnsControls::default()
            },
        );
        let alive = FakeDns::start(table.clone());
        let (mut o, log) = health_options(&[&dead, &alive], 1);
        o.tunables = options(&fixture, &[], 1).tunables;
        // The basic rows twice over: enough resolutions to see the dead
        // resolver left out once it is Down.
        let mut rows = scenario_rows(&scenario);
        rows.extend(scenario_rows(&scenario));
        let mut run = scan(o, &log, rows);
        let lookups = dead.queries().len() - dead.probe_queries();
        run.rows.truncate(5);
        (run, lookups)
    };
    let ((healthy, _), (down, dead_lookups)) = thread::scope(|s| {
        let healthy = s.spawn(|| run_basic(false));
        let down = s.spawn(|| run_basic(true));
        (healthy.join().unwrap(), down.join().unwrap())
    });

    for run in [&healthy, &down] {
        let shown = permutations(&run.rows, false, false, false, false);
        assert_eq!(
            shown.iter().map(row_json).collect::<Vec<_>>(),
            expected_rows
        );
        assert_eq!(render(&shown, "json"), expected_output);
        assert!(!run.ever_paused());
        assert_eq!(run.logged("requeue"), 0, "{:?}", run.log);
    }
    assert!(down.logged("down 0") >= 1, "{:?}", down.log);
    // Once Down, the dead resolver is left out of new resolutions: it saw
    // about three lookups, against fourteen without the filter.
    assert!(dead_lookups <= 6, "{dead_lookups} lookups reached it");
    assert!(
        down.elapsed < healthy.elapsed * 3,
        "down {:?} vs healthy {:?}",
        down.elapsed,
        healthy.elapsed
    );
}

#[test]
fn outage_then_recovery() {
    let names = sites(0..32);
    let table = site_table(&names, 30);
    let run_sites = |outage: bool| {
        // Once eight rows are in, both servers go down for 2 s. With eight
        // workers, both see three timeouts well within the first second.
        // The outage outlasts the lookups in flight, whose warm retries
        // (deviation 26) take two 0.6 s lifetimes, so the scan pauses.
        let controls = DnsControls {
            up_after: Some(Duration::from_secs(2)),
            ..DnsControls::default()
        };
        let a = FakeDns::start_with(table.clone(), controls.clone());
        let b = FakeDns::start_with(table.clone(), controls);
        let (o, log) = health_options(&[&a, &b], 8);
        scan_hooked(o, &log, rows_for(&names), &mut |n| {
            if outage && n == 8 {
                a.set_down(true);
                b.set_down(true);
            }
        })
    };
    let (calm, outage) = thread::scope(|s| {
        let calm = s.spawn(|| run_sites(false));
        let outage = s.spawn(|| run_sites(true));
        (calm.join().unwrap(), outage.join().unwrap())
    });
    assert!(!calm.ever_paused());
    assert!(outage.ever_paused(), "{:?}", outage.log);
    // Rows caught by the outage are re-queued, or (deviation 26) their
    // warm retry waits out the pause and answers: either way they end up
    // as in the calm run.
    assert!(outage.logged("resume") >= 1, "{:?}", outage.log);
    assert_eq!(outage.json(), calm.json());
    assert_eq!(outage.statuses(), calm.statuses());
    assert!(
        outage
            .rows
            .iter()
            .all(|r| r.dns_status == Some(DnsStatus::Resolved))
    );
    assert_eq!(outage.report.not_scanned, 0);
    assert!(!outage.report.outage_exceeded);
    // Each row is reported once, in its final state.
    assert_eq!(outage.streamed.len(), names.len());
    let completed: Vec<usize> = outage
        .progress
        .iter()
        .filter(|(_, p)| !p.paused)
        .map(|(_, p)| p.completed)
        .collect();
    assert_eq!(completed.last(), Some(&names.len()));
}

#[test]
fn outage_exceeds_budget() {
    let names = sites(0..12);
    let table = site_table(&names, 30);
    let calm = {
        let a = FakeDns::start(table.clone());
        let (o, log) = health_options(&[&a], 2);
        scan(o, &log, rows_for(&names))
    };
    let controls = DnsControls {
        down_after: Some(12),
        ..DnsControls::default()
    };
    let a = FakeDns::start_with(table.clone(), controls.clone());
    let b = FakeDns::start_with(table, controls);
    let (mut o, log) = health_options(&[&a, &b], 2);
    o.dns_outage_budget = Duration::from_millis(500);
    let run = scan(o, &log, rows_for(&names));

    assert!(run.report.outage_exceeded);
    assert!(run.ever_paused());
    let mut not_scanned = 0;
    for (row, calm) in run.rows.iter().zip(&calm.rows) {
        if row.dns_status == Some(DnsStatus::NotScanned) {
            assert_not_scanned(row);
            not_scanned += 1;
        } else {
            assert_eq!(row_json(row), row_json(calm));
            assert_eq!(row.dns_status, Some(DnsStatus::Resolved));
        }
    }
    assert!(not_scanned > 0);
    assert!(run.rows.last().unwrap().dns_status == Some(DnsStatus::NotScanned));
    assert_eq!(run.report.not_scanned, not_scanned);
    assert_eq!(run.streamed.len(), names.len());
    // The budget stops the scan soon after it runs out.
    assert!(run.elapsed < Duration::from_secs(5), "{:?}", run.elapsed);
}

#[test]
fn flapping_resolver_budget_is_cumulative() {
    let names = sites(0..300);
    let fake = FakeDns::start(site_table(&names, 20));
    let budget = Duration::from_millis(1000);
    let stop = AtomicBool::new(false);
    let run = thread::scope(|s| {
        s.spawn(|| {
            let nap = |d: Duration| {
                let end = Instant::now() + d;
                while Instant::now() < end && !stop.load(Ordering::SeqCst) {
                    thread::sleep(Duration::from_millis(10));
                }
            };
            nap(Duration::from_millis(200));
            while !stop.load(Ordering::SeqCst) {
                fake.set_down(true);
                nap(Duration::from_millis(1500));
                fake.set_down(false);
                nap(Duration::from_millis(300));
            }
        });
        let (mut o, log) = health_options(&[&fake], 8);
        o.dns_outage_budget = budget;
        let run = scan(o, &log, rows_for(&names));
        stop.store(true, Ordering::SeqCst);
        run
    });
    assert!(run.report.outage_exceeded, "{:?}", run.log);
    let pauses = run.pauses();
    assert!(pauses.len() >= 2, "{pauses:?}");
    // No single outage reached the budget: their sum did.
    for (start, end) in &pauses {
        assert!(*end - *start < budget, "{pauses:?}");
    }
    let total: Duration = pauses.iter().map(|(s, e)| *e - *s).sum();
    assert!(total >= budget - Duration::from_millis(100), "{total:?}");
    assert!(run.report.not_scanned > 0);
}

#[test]
fn servfail_outage() {
    let names = sites(0..15);
    let table = site_table(&names, 0);
    let calm = {
        let a = FakeDns::start(table.clone());
        let (o, log) = health_options(&[&a], 2);
        scan(o, &log, rows_for(&names))
    };
    let fake = FakeDns::start_with(
        table,
        DnsControls {
            servfail_after: Some(12),
            ..DnsControls::default()
        },
    );
    let (mut o, log) = health_options(&[&fake], 2);
    o.dns_outage_budget = Duration::from_millis(500);
    let run = scan(o, &log, rows_for(&names));

    assert!(run.logged("servfail_check") >= 1, "{:?}", run.log);
    assert!(run.logged("requeue") >= 1, "{:?}", run.log);
    assert!(run.report.servfail_outage);
    for (row, calm) in run.rows.iter().zip(&calm.rows) {
        assert!(!has_servfail(row), "{row:?}");
        if row.dns_status == Some(DnsStatus::NotScanned) {
            assert_not_scanned(row);
        } else {
            assert_eq!(row_json(row), row_json(calm));
        }
    }
    assert!(run.report.not_scanned > 0);
}

#[test]
fn no_false_servfail_from_breaker() {
    let names = sites(0..12);
    let table = site_table(&names, 0);
    let mut slow = table.clone();
    for e in slow.0.values_mut() {
        e.delay_ms = 50;
    }
    // Two resolvers, one dying mid-scan while resolutions are in flight.
    let dying = FakeDns::start_with(
        table.clone(),
        DnsControls {
            down_after: Some(8),
            ..DnsControls::default()
        },
    );
    let alive = FakeDns::start(slow);
    let (o, log) = health_options(&[&dying, &alive], 4);
    let pair = scan(o, &log, rows_for(&names));
    assert!(pair.logged("down 0") >= 1, "{:?}", pair.log);
    // One resolver, down for a while mid-scan.
    let lone = FakeDns::start_with(
        table,
        DnsControls {
            down_after: Some(8),
            up_after: Some(Duration::from_millis(800)),
            ..DnsControls::default()
        },
    );
    let (o, log) = health_options(&[&lone], 4);
    let single = scan(o, &log, rows_for(&names));
    for run in [&pair, &single] {
        for row in &run.rows {
            assert!(!has_servfail(row), "{row:?} {:?}", run.log);
            assert_ne!(row.dns_status, Some(DnsStatus::ServFail), "{row:?}");
        }
    }
    assert!(
        pair.rows
            .iter()
            .all(|r| r.dns_status == Some(DnsStatus::Resolved)),
        "{:?}",
        pair.rows
    );
}

// ------------------------------------------------------------- switches

#[test]
fn strict_parity_disables_everything() {
    // A cache-only resolver: health handling would take it down.
    let cached = sites(0..3);
    let fresh: Vec<String> = (0..3).map(|i| format!("new{i}.test")).collect();
    let mut t = BTreeMap::new();
    live(&mut t, &cached, 0);
    let fake = FakeDns::start_with(
        DnsTable(t),
        DnsControls {
            drop_unknown: true,
            ..DnsControls::default()
        },
    );
    let (mut o, log) = health_options(&[&fake], 8);
    o.strict_parity = true;
    o.dns_outage_budget = Duration::from_millis(100);
    let mut names = cached.clone();
    names.extend(fresh.iter().cloned());
    let run = scan(o, &log, rows_for(&names));
    assert_eq!(fake.probe_queries(), 0, "{:?}", fake.queries());
    assert!(run.log.is_empty(), "{:?}", run.log);
    assert!(!run.ever_paused());
    assert!(run.rows.iter().all(|r| r.dns_status.is_none()));
    for row in &run.rows {
        assert_eq!(
            row.is_registered(),
            row.domain.starts_with("site"),
            "{row:?}"
        );
    }
    assert_eq!(run.report.timeouts, 3);
    assert_eq!(run.report.not_scanned, 0);
    assert!(!run.report.outage_exceeded);

    // An upstream fixture with a timeout, unchanged.
    let scenario = Scenario::load("timeout_one_type");
    let fixture = fixture("timeout_one_type");
    let fakes = scenario.start_dns();
    let (mut o, log) = with_log(options(&fixture, &fakes, 2));
    o.strict_parity = true;
    let run = scan(o, &log, scenario_rows(&scenario));
    assert_eq!(fakes[0].probe_queries(), 0);
    let shown = permutations(&run.rows, false, false, false, false);
    assert_eq!(
        shown.iter().map(row_json).collect::<Vec<_>>(),
        expected(&fixture).0
    );
    assert!(run.rows.iter().all(|r| r.dns_status.is_none()));

    // A SERVFAIL outage: upstream's `!ServFail` rows, and a report that
    // counts only timeouts (none here), at any thread count.
    let names = sites(0..8);
    for threads in [1, 4] {
        let fake = FakeDns::start_with(
            site_table(&names, 0),
            DnsControls {
                servfail_after: Some(0),
                ..DnsControls::default()
            },
        );
        let (mut o, log) = health_options(&[&fake], threads);
        o.strict_parity = true;
        let run = scan(o, &log, rows_for(&names));
        assert!(run.rows.iter().all(has_servfail));
        assert_eq!(fake.probe_queries(), 0);
        assert_eq!(run.report, ScanReport::default(), "threads {threads}");
    }
}

#[test]
fn cancel_while_paused() {
    let names = sites(0..6);
    let fake = FakeDns::start_with(
        site_table(&names, 0),
        DnsControls {
            down_after: Some(0),
            ..DnsControls::default()
        },
    );
    let (o, log) = health_options(&[&fake], 2);
    let scanner = Scanner::new(o, &Url::parse(ORIGIN).unwrap()).unwrap();
    let cancel = CancelToken::new();
    let mut cancelled_at = None;
    let mut on_progress = |p: Progress| {
        if p.paused && cancelled_at.is_none() {
            cancel.cancel();
            cancelled_at = Some(Instant::now());
        }
    };
    let mut rows = rows_for(&names);
    scanner.scan(
        &mut rows,
        &cancel,
        ScanCallbacks::new().on_progress(&mut on_progress),
    );
    let returned = Instant::now();
    let cancelled_at = cancelled_at.expect("the scan paused");
    assert!(
        returned - cancelled_at < Duration::from_millis(200),
        "returned {:?} after cancel; {:?}",
        returned - cancelled_at,
        log.lock().unwrap()
    );
    // A cancelled scan leaves unfinished rows as they were.
    assert!(
        rows.iter()
            .all(|r| *r == Permutation::new("addition", &r.domain))
    );
}

#[test]
fn dns_status_opt_in_format() {
    let mut a = Permutation::new("addition", "a.test");
    a.dns_ns = Some(vec!["ns.a.test".into()]);
    a.dns_status = Some(DnsStatus::Resolved);
    let mut b = Permutation::new("omission", "b.test");
    b.dns_status = Some(DnsStatus::NxDomain);
    let c = Permutation::new("omission", "c.test");
    let mut d = Permutation::new("omission", "d,test");
    d.dns_status = Some(DnsStatus::NotScanned);
    let rows = [a, b, c, d];
    let plain: Vec<Permutation> = rows
        .iter()
        .map(|r| Permutation {
            dns_status: None,
            ..r.clone()
        })
        .collect();

    // Off by default: byte-identical to rows without a status.
    let off = Format::new(&rows);
    assert_eq!(off.json(), Format::new(&plain).json());
    assert_eq!(off.csv(), Format::new(&plain).csv());
    assert!(!off.json().contains("dns_status"));

    let on = Format::new(&rows).with_dns_status(true);
    let json = on.json();
    assert!(json.contains("\"dns_status\": \"resolved\""), "{json}");
    assert!(json.contains("\"dns_status\": \"nx_domain\""), "{json}");
    assert!(json.contains("\"dns_status\": \"not_scanned\""), "{json}");
    assert_eq!(json.matches("dns_status").count(), 3, "{json}");
    // Sorted keys: after dns_ns, before fuzzer.
    let v: Value = serde_json::from_str(&json).unwrap();
    assert_eq!(v[2].get("dns_status"), None);
    assert!(json.find("\"dns_ns\"").unwrap() < json.find("\"dns_status\"").unwrap());
    assert_eq!(
        on.csv(),
        "fuzzer,domain,dns_ns,dns_status\n\
         addition,a.test,ns.a.test,resolved\n\
         omission,b.test,,nx_domain\n\
         omission,c.test,,\n\
         omission,\"d,test\",,not_scanned"
    );
    assert_eq!(Format::new(&rows).with_dns_status(false).json(), off.json());
    for (status, text) in [
        (DnsStatus::Resolved, "resolved"),
        (DnsStatus::NxDomain, "nx_domain"),
        (DnsStatus::NoData, "no_data"),
        (DnsStatus::Timeout, "timeout"),
        (DnsStatus::ServFail, "serv_fail"),
        (DnsStatus::NotScanned, "not_scanned"),
    ] {
        assert_eq!(status.as_str(), text);
    }
}

// ------------------------------------------------- warm retry (deviation 26)

/// [`health_options`] with `dns_timeout` 0.2 s x 2: a 0.4 s lifetime.
fn retry_options(fakes: &[&FakeDns], threads: usize) -> (ScanOptions, Log) {
    let (mut o, log) = health_options(fakes, threads);
    o.tunables.dns_timeout = 0.2;
    (o, log)
}

/// Controls for a caching resolver that recurses for `names` and loses
/// the reply to the query that started it. With a 0.4 s lifetime of two
/// 0.2 s attempts, a resolution asks each of two servers once, so the
/// first one finds only cold caches. The 100 ms recursion has finished
/// before the retry's first attempt (at 0.4 s) in every shuffle order.
fn slow_recursion(names: &[&str]) -> DnsControls {
    DnsControls {
        slow_recursion: Some((
            Duration::from_millis(100),
            names.iter().map(|n| (*n).to_string()).collect(),
        )),
        ..DnsControls::default()
    }
}

fn row<'a>(run: &'a Run, domain: &str) -> &'a Permutation {
    run.rows.iter().find(|r| r.domain == domain).unwrap()
}

#[test]
fn warm_retry_recovers_slow_recursion() {
    // Two resolvers, each recursing on its own for lame.test: the first
    // resolution gives up on both before either has the answer cached.
    // Only the retry finds it, so the row is lost under strict parity.
    let mut names = sites(0..3);
    names.insert(1, "lame.test".to_string());
    let table = site_table(&names, 0);
    let run_with = |strict: bool| {
        let a = FakeDns::start_with(table.clone(), slow_recursion(&["lame.test"]));
        let b = FakeDns::start_with(table.clone(), slow_recursion(&["lame.test"]));
        let (mut o, log) = retry_options(&[&a, &b], 2);
        o.strict_parity = strict;
        scan(o, &log, rows_for(&names))
    };
    let (default, strict) = thread::scope(|s| {
        let default = s.spawn(|| run_with(false));
        let strict = s.spawn(|| run_with(true));
        (default.join().unwrap(), strict.join().unwrap())
    });

    let lame = row(&default, "lame.test");
    for field in [&lame.dns_ns, &lame.dns_a, &lame.dns_aaaa, &lame.dns_mx] {
        assert!(field.is_some(), "{lame:?}");
    }
    assert_eq!(lame.dns_status, Some(DnsStatus::Resolved));
    assert_eq!(default.report.timeouts, 0);
    assert_eq!(default.logged("requeue"), 0, "{:?}", default.log);

    let lost = row(&strict, "lame.test");
    assert!(!lost.is_registered(), "{lost:?}");
    assert_eq!(strict.report.timeouts, 1);
    // The other rows are the same either way.
    for name in names.iter().filter(|n| n.starts_with("site")) {
        let (mut d, s) = (row(&default, name).clone(), row(&strict, name));
        d.dns_status = None;
        assert_eq!(&d, s);
    }
}

#[test]
fn warm_retry_gives_up_after_two_resolutions() {
    // A server that never answers dead.test NS: the lookup fails after
    // two resolutions (strict parity: one), and counts as one timeout.
    let names = vec!["dead.test".to_string()];
    let mut t = BTreeMap::new();
    live(&mut t, &names, 0);
    t.get_mut("dead.test NS").unwrap().drop = true;
    let table = DnsTable(t);
    let run_with = |strict: bool| {
        let fake = FakeDns::start(table.clone());
        let (mut o, log) = retry_options(&[&fake], 1);
        o.strict_parity = strict;
        let run = scan(o, &log, rows_for(&names));
        let ns = fake
            .queries()
            .iter()
            .filter(|(_, k)| k == "dead.test NS")
            .count();
        (run, ns)
    };
    let ((default, default_ns), (strict, strict_ns)) = thread::scope(|s| {
        let default = s.spawn(|| run_with(false));
        let strict = s.spawn(|| run_with(true));
        (default.join().unwrap(), strict.join().unwrap())
    });

    assert!(strict_ns >= 1);
    assert_eq!(default_ns, 2 * strict_ns, "{:?}", default.log);
    for run in [&default, &strict] {
        let dead = &run.rows[0];
        assert!(dead.dns_ns.is_none() && dead.dns_a.is_some(), "{dead:?}");
        assert!(dead.dns_mx.is_none(), "{dead:?}");
        assert_eq!(run.report.timeouts, 1);
    }
    // The A lookup answered, and that takes precedence.
    assert_eq!(
        row(&default, "dead.test").dns_status,
        Some(DnsStatus::Resolved)
    );
    // Two lifetimes (0.8 s), plus the A/AAAA step and a small allowance.
    assert!(
        default.elapsed >= Duration::from_millis(800)
            && default.elapsed < Duration::from_millis(1400),
        "{:?}",
        default.elapsed
    );
    assert!(
        strict.elapsed < Duration::from_millis(800),
        "{:?}",
        strict.elapsed
    );
}

#[test]
fn cancel_during_warm_retry() {
    let names = vec!["dead.test".to_string()];
    let mut t = BTreeMap::new();
    live(&mut t, &names, 0);
    t.get_mut("dead.test NS").unwrap().drop = true;
    let fake = FakeDns::start(DnsTable(t));
    let (o, _log) = retry_options(&[&fake], 1);
    let scanner = Scanner::new(o, &Url::parse(ORIGIN).unwrap()).unwrap();
    let cancel = CancelToken::new();
    let mut rows = rows_for(&names);
    // The first resolution makes two attempts (0.2 s each, 0.4 s in all),
    // so the third NS query is the retry's first attempt: cancel then.
    let finished = AtomicBool::new(false);
    let (cancelled_at, returned) = thread::scope(|s| {
        let canceller = s.spawn(|| {
            let give_up = Instant::now() + Duration::from_secs(5);
            let retrying = || {
                let asked = fake.queries();
                asked.iter().filter(|(_, k)| k == "dead.test NS").count() >= 3
            };
            while !retrying() && Instant::now() < give_up {
                thread::sleep(Duration::from_millis(5));
            }
            let running = retrying() && !finished.load(Ordering::SeqCst);
            cancel.cancel();
            (running, Instant::now())
        });
        scanner.scan(&mut rows, &cancel, ScanCallbacks::default());
        let returned = Instant::now();
        finished.store(true, Ordering::SeqCst);
        let (running, cancelled_at) = canceller.join().unwrap();
        assert!(running, "the cancel came during the retry");
        (cancelled_at, returned)
    });
    assert!(
        returned.saturating_duration_since(cancelled_at) < Duration::from_millis(150),
        "returned {:?} after cancel",
        returned.saturating_duration_since(cancelled_at)
    );
    assert_eq!(rows, rows_for(&names));
}

#[test]
fn warm_retry_answer_overrides_a_resolver_gone_down() {
    // `bad` never answers and goes Down while lame.test's first
    // resolutions, tagged against it, wait for their retries. The retries
    // answer from `good`'s cache, so the row is final: never re-queued.
    let mut names = sites(0..12);
    names.insert(0, "lame.test".to_string());
    let table = site_table(&names, 0);
    let bad = FakeDns::start_with(
        table.clone(),
        DnsControls {
            down_after: Some(0),
            ..DnsControls::default()
        },
    );
    let good = FakeDns::start_with(table, slow_recursion(&["lame.test"]));
    let (o, log) = retry_options(&[&bad, &good], 4);
    let run = scan(o, &log, rows_for(&names));

    assert!(run.logged("down 0") >= 1, "{:?}", run.log);
    assert_eq!(run.logged("requeue"), 0, "{:?}", run.log);
    let lame = row(&run, "lame.test");
    assert_eq!(lame.dns_status, Some(DnsStatus::Resolved), "{lame:?}");
    assert!(lame.dns_ns.is_some() && lame.dns_mx.is_some(), "{lame:?}");
    // Scanned once: one cold query and one warm one for its NS.
    let ns = good
        .queries()
        .iter()
        .filter(|(_, k)| k == "lame.test NS")
        .count();
    assert_eq!(ns, 2, "{:?}", good.queries());
    assert_eq!(run.report.timeouts, 0);
    assert_eq!(run.report.not_scanned, 0);
}

#[test]
fn failed_warm_retry_against_a_down_resolver_requeues_once() {
    // dead.test never answers anywhere. Its first pass is tagged against
    // `bad`, which goes Down: the row is re-queued once, as without the
    // retry, and its second pass (on `good` only) ends in a timeout.
    let mut names = sites(0..12);
    names.insert(0, "dead.test".to_string());
    let mut t = BTreeMap::new();
    live(&mut t, &names, 0);
    dead(&mut t, &["dead.test".to_string()]);
    let table = DnsTable(t);
    let bad = FakeDns::start_with(
        table.clone(),
        DnsControls {
            down_after: Some(0),
            ..DnsControls::default()
        },
    );
    let good = FakeDns::start(table);
    let (o, log) = retry_options(&[&bad, &good], 4);
    let run = scan(o, &log, rows_for(&names));

    assert!(run.logged("down 0") >= 1, "{:?}", run.log);
    assert_eq!(run.logged("requeue dead.test"), 1, "{:?}", run.log);
    assert_eq!(run.logged("requeue"), 1, "{:?}", run.log);
    assert_eq!(run.logged("not_scanned"), 0, "{:?}", run.log);
    let dead = row(&run, "dead.test");
    assert_eq!(dead.dns_status, Some(DnsStatus::Timeout), "{dead:?}");
    assert!(!dead.is_registered());
    assert_eq!(run.report.timeouts, 1);
    assert_eq!(run.report.not_scanned, 0);
    for name in names.iter().filter(|n| n.starts_with("site")) {
        assert_eq!(row(&run, name).dns_status, Some(DnsStatus::Resolved));
    }
}

#[test]
fn requeued_row_keeps_its_place_behind_homoglyph_rows() {
    // fix-plan Task 5: dead.test sits behind six homoglyph rows, so it is
    // dispatched first. Re-queued once (as above), its final row still
    // lands at its own index, and every other row at its own.
    let mut names = sites(0..12);
    names.insert(6, "dead.test".to_string());
    let mut t = BTreeMap::new();
    live(&mut t, &names, 0);
    dead(&mut t, &["dead.test".to_string()]);
    let table = DnsTable(t);
    let bad = FakeDns::start_with(
        table.clone(),
        DnsControls {
            down_after: Some(0),
            ..DnsControls::default()
        },
    );
    let good = FakeDns::start(table);
    let (o, log) = retry_options(&[&bad, &good], 4);
    let given: Vec<Permutation> = names
        .iter()
        .enumerate()
        .map(|(i, n)| Permutation::new(if i < 6 { "homoglyph" } else { "addition" }, n))
        .collect();
    let run = scan(o, &log, given.clone());

    assert_eq!(run.logged("requeue dead.test"), 1, "{:?}", run.log);
    assert_eq!(run.logged("requeue"), 1, "{:?}", run.log);
    let domains: Vec<&str> = run.rows.iter().map(|r| r.domain.as_str()).collect();
    let want: Vec<&str> = names.iter().map(String::as_str).collect();
    assert_eq!(domains, want);
    for (row, given) in run.rows.iter().zip(&given) {
        assert_eq!(row.fuzzer, given.fuzzer, "{}", row.domain);
    }
    assert_eq!(run.rows[6].dns_status, Some(DnsStatus::Timeout));
    assert!(!run.rows[6].is_registered());
    for (i, r) in run.rows.iter().enumerate().filter(|(i, _)| *i != 6) {
        assert_eq!(r.dns_status, Some(DnsStatus::Resolved), "{i}: {r:?}");
    }
    assert_eq!(run.report.timeouts, 1);
    // The first name the good resolver heard about was not a homoglyph's.
    let first = good
        .queries()
        .into_iter()
        .map(|(_, k)| k)
        .find(|k| k.starts_with("site"))
        .unwrap();
    assert!(
        !(0..6).any(|i| first.starts_with(&format!("site{i}.test "))),
        "{first}"
    );
}
