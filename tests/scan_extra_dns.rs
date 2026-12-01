//! The opt-in extra DNS records (deviation 36; `ScanOptions::extra_dns`):
//! SPF and DMARC (TXT) and CAA on registered rows.
//!
//! Every test uses loopback fakes.

mod support;

use dnstwist::cli::{help_text, run, run_with_hooks, upstream_help_text};
use dnstwist::testing::TestHooks;
use dnstwist::{
    CancelToken, DnsStatus, Permutation, ScanCallbacks, ScanOptions, Scanner, Url, permutations,
};
use serde_json::Value;
use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};
use support::fakes::{DnsControls, DnsEntry, DnsTable, FakeDns, Rr};

/// The origin: its public suffix is `example`, apart from the `.test`
/// candidates.
const ORIGIN: &str = "brand.example";

fn answer(lines: &[String]) -> DnsEntry {
    DnsEntry {
        answer: lines.iter().map(|l| Rr::parse(l)).collect(),
        ..DnsEntry::default()
    }
}

/// NS and A answers for `name`, and NODATA for AAAA and MX.
fn live(t: &mut BTreeMap<String, DnsEntry>, name: &str, ip: &str) {
    t.insert(
        format!("{name} NS"),
        answer(&[format!("{name}. 300 IN NS ns.{name}.")]),
    );
    t.insert(
        format!("{name} A"),
        answer(&[format!("{name}. 300 IN A {ip}")]),
    );
    t.insert(format!("{name} AAAA"), DnsEntry::default());
    t.insert(format!("{name} MX"), DnsEntry::default());
}

/// `reg.test` has SPF, DMARC and CAA records; `bare.test` is registered
/// with none of them (its CAA question gets SERVFAIL); `nodata.test`
/// answers NODATA to everything; `gone.test` does not exist.
fn table() -> DnsTable {
    let mut t = BTreeMap::new();
    live(&mut t, ORIGIN, "192.0.2.1");
    live(&mut t, "reg.test", "192.0.2.10");
    t.insert(
        "reg.test TXT".to_string(),
        answer(&[
            r#"reg.test. 300 IN TXT "v=spf1 -all""#.to_string(),
            r#"reg.test. 300 IN TXT "google-site-verification=abc""#.to_string(),
        ]),
    );
    t.insert(
        "reg.test CAA".to_string(),
        answer(&[r#"reg.test. 300 IN CAA 0 issue "letsencrypt.org""#.to_string()]),
    );
    t.insert(
        "_dmarc.reg.test TXT".to_string(),
        answer(&[r#"_dmarc.reg.test. 300 IN TXT "v=DMARC1; p=reject""#.to_string()]),
    );
    live(&mut t, "bare.test", "192.0.2.11");
    t.insert(
        "bare.test TXT".to_string(),
        answer(&[r#"bare.test. 300 IN TXT "hello""#.to_string()]),
    );
    t.insert(
        "bare.test CAA".to_string(),
        DnsEntry {
            rcode: 2, // SERVFAIL
            ..DnsEntry::default()
        },
    );
    for ty in ["NS", "A", "AAAA", "MX"] {
        t.insert(format!("nodata.test {ty}"), DnsEntry::default());
    }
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

/// The query keys (`"<name> <TYPE>"`) the fake saw.
fn keys(fake: &FakeDns) -> Vec<String> {
    fake.queries().into_iter().map(|(_, k)| k).collect()
}

/// Whether `key` is one of the extra lookups (any name).
fn is_extra(key: &str) -> bool {
    key.ends_with(" TXT") || key.ends_with(" CAA") || key.starts_with("_dmarc.")
}

fn strings(v: &[&str]) -> Option<Vec<String>> {
    Some(v.iter().map(|s| (*s).to_string()).collect())
}

fn no_extras(r: &Permutation) -> bool {
    r.dns_spf.is_none() && r.dns_dmarc.is_none() && r.dns_caa.is_none()
}

#[test]
fn extra_dns_fills_the_three_fields_on_registered_rows() {
    let fake = FakeDns::start(table());
    let mut rows = rows(&["reg.test"]);
    let mut o = options(&[&fake], 2);
    o.extra_dns = true;
    scan(o, &mut rows);
    let r = row(&rows, "reg.test");
    assert_eq!(r.dns_spf, strings(&["v=spf1 -all"]));
    assert_eq!(r.dns_dmarc, strings(&["v=DMARC1; p=reject"]));
    assert_eq!(r.dns_caa, strings(&[r#"0 issue "letsencrypt.org""#]));
    assert_eq!(r.dns_status, Some(DnsStatus::Resolved));
    assert_eq!(r.dns_a, strings(&["192.0.2.10"]));
}

#[test]
fn extra_dns_off_sends_no_extra_queries() {
    let fake = FakeDns::start(table());
    let mut rows = rows(&["reg.test", "bare.test"]);
    scan(options(&[&fake], 2), &mut rows);
    let keys = keys(&fake);
    assert!(!keys.iter().any(|k| is_extra(k)), "{keys:?}");
    assert!(rows.iter().all(no_extras));
    assert_eq!(row(&rows, "reg.test").dns_status, Some(DnsStatus::Resolved));
}

#[test]
fn unregistered_rows_get_no_extra_queries() {
    let fake = FakeDns::start(table());
    let mut rows = rows(&["gone.test", "nodata.test"]);
    let mut o = options(&[&fake], 2);
    o.extra_dns = true;
    scan(o, &mut rows);
    assert_eq!(
        row(&rows, "gone.test").dns_status,
        Some(DnsStatus::NxDomain)
    );
    assert_eq!(
        row(&rows, "nodata.test").dns_status,
        Some(DnsStatus::NoData)
    );
    let keys = keys(&fake);
    for d in ["gone.test", "nodata.test"] {
        assert!(
            !keys.iter().any(|k| is_extra(k) && k.contains(d)),
            "{d}: {keys:?}"
        );
        assert!(no_extras(row(&rows, d)), "{d}");
        assert!(!row(&rows, d).is_registered(), "{d}");
    }
    // The registered origin was asked.
    assert!(keys.contains(&format!("{ORIGIN} TXT")), "{keys:?}");
    assert!(keys.contains(&format!("_dmarc.{ORIGIN} TXT")), "{keys:?}");
    assert!(keys.contains(&format!("{ORIGIN} CAA")), "{keys:?}");
}

#[test]
fn missing_or_failing_records_leave_fields_out() {
    let fake = FakeDns::start(table());
    let mut rows = rows(&["bare.test"]);
    let mut o = options(&[&fake], 2);
    o.extra_dns = true;
    let report = scan(o, &mut rows);
    let r = row(&rows, "bare.test");
    // TXT without SPF, `_dmarc.` NXDOMAIN, CAA SERVFAIL: no field, no
    // `!ServFail` marker, the status unchanged.
    assert!(no_extras(r), "{r:?}");
    assert_eq!(r.dns_status, Some(DnsStatus::Resolved));
    assert_eq!(report.not_scanned, 0);
    let keys = keys(&fake);
    for k in ["bare.test TXT", "_dmarc.bare.test TXT", "bare.test CAA"] {
        assert!(keys.contains(&k.to_string()), "{k}: {keys:?}");
    }
}

/// Rows under `.slow`: a cache-only resolver answers their NS, A, AAAA
/// and MX questions (and the origin's) and nothing else, so every extra
/// lookup times out.
const SLOW: [&str; 2] = ["a.slow.test", "b.slow.test"];

fn slow_fake() -> FakeDns {
    let mut t = BTreeMap::new();
    for name in SLOW.iter().chain([&ORIGIN]) {
        live(&mut t, name, "192.0.2.30");
    }
    FakeDns::start_with(
        DnsTable(t),
        DnsControls {
            drop_unknown: true,
            ..DnsControls::default()
        },
    )
}

/// TXT and `_dmarc.` timeouts say nothing about the resolver: no health
/// probe, pause, re-queue or NotScanned row may follow. (This resolver
/// would fail its health probe.)
#[test]
fn extra_lookups_do_not_feed_resolver_health() {
    let fake = slow_fake();
    let mut rows = rows(&SLOW);
    let mut o = options(&[&fake], 1);
    let log = Arc::new(Mutex::new(Vec::new()));
    o.extra_dns = true;
    o.dns_outage_budget = Duration::from_millis(500);
    o.test_hooks.health_backoff_unit = Some(Duration::from_millis(50));
    o.test_hooks.health_log = Some(log.clone());
    let report = scan(o, &mut rows);
    assert_eq!(*log.lock().unwrap(), Vec::<String>::new());
    assert!(!report.outage_exceeded);
    assert_eq!((report.not_scanned, report.timeouts), (0, 0));
    assert_eq!(fake.probe_queries(), 0);
    for r in &rows {
        assert_eq!(r.dns_status, Some(DnsStatus::Resolved), "{}", r.domain);
        assert!(no_extras(r), "{}", r.domain);
    }
    // The extra lookups did run and time out.
    let keys = keys(&fake);
    for d in SLOW {
        assert!(keys.contains(&format!("_dmarc.{d} TXT")), "{keys:?}");
        assert!(keys.contains(&format!("{d} TXT")), "{keys:?}");
    }
}

#[test]
fn extras_do_not_make_rows_registered_and_are_never_truncated() {
    let mut t = table().0;
    t.insert(
        "reg.test TXT".to_string(),
        answer(&[
            r#"reg.test. 300 IN TXT "v=spf1 mx -all""#.to_string(),
            r#"reg.test. 300 IN TXT "v=spf1 a -all""#.to_string(),
        ]),
    );
    let fake = FakeDns::start(DnsTable(t));
    let mut rows = rows(&["reg.test"]);
    let mut o = options(&[&fake], 2);
    o.extra_dns = true;
    scan(o, &mut rows);
    let want = strings(&["v=spf1 a -all", "v=spf1 mx -all"]);
    assert_eq!(row(&rows, "reg.test").dns_spf, want);
    // Without `--all` (`dns_all` false) the upstream fields are cut to one
    // record; the extras keep every record. `-r` keeps the row and `-u`
    // drops it.
    let shown = permutations(&rows, true, false, false, false);
    assert_eq!(row(&shown, "reg.test").dns_spf, want);
    let unregistered = permutations(&rows, false, true, false, false);
    assert!(unregistered.iter().all(|r| r.domain != "reg.test"));
    // A row with only extras set is not registered.
    let mut extras_only = Permutation::new("addition", "x.test");
    extras_only.dns_spf = strings(&["v=spf1 -all"]);
    extras_only.dns_dmarc = strings(&["v=DMARC1; p=none"]);
    extras_only.dns_caa = strings(&[r#"0 issue "ca.test""#]);
    assert!(!extras_only.is_registered());
    assert_eq!(
        permutations(&[extras_only.clone()], false, true, false, false),
        vec![extras_only]
    );
}

/// TXT and CAA never answered: a cancel during the extra lookups ends the
/// scan promptly, not after the DNS timeout.
#[test]
fn cancel_during_extra_lookups_returns_promptly() {
    let fake = slow_fake();
    let mut rows = rows(&["a.slow.test"]);
    let mut o = options(&[&fake], 1);
    o.extra_dns = true;
    o.tunables.dns_timeout = 20.0;
    let scanner = Scanner::new(o, &Url::parse(ORIGIN).unwrap()).unwrap();
    let cancel = CancelToken::new();
    let canceller = {
        let cancel = cancel.clone();
        thread::spawn(move || {
            thread::sleep(Duration::from_millis(200));
            cancel.cancel();
        })
    };
    let started = Instant::now();
    scanner.scan(&mut rows, &cancel, ScanCallbacks::new());
    let took = started.elapsed();
    canceller.join().unwrap();
    assert!(took < Duration::from_secs(2), "took {took:?}");
    assert!(
        keys(&fake).iter().any(|k| k.ends_with(" TXT")),
        "the extra lookups had started"
    );
    assert!(rows.iter().all(no_extras));
}

#[test]
fn extra_dns_works_with_strict_parity() {
    let fake = FakeDns::start(table());
    let mut rows = rows(&["reg.test", "gone.test"]);
    let mut o = options(&[&fake], 2);
    o.extra_dns = true;
    o.strict_parity = true;
    scan(o, &mut rows);
    let r = row(&rows, "reg.test");
    assert_eq!(r.dns_spf, strings(&["v=spf1 -all"]));
    assert_eq!(r.dns_dmarc, strings(&["v=DMARC1; p=reject"]));
    assert_eq!(r.dns_caa, strings(&[r#"0 issue "letsencrypt.org""#]));
    assert!(rows.iter().all(|r| r.dns_status.is_none()));
    assert!(no_extras(row(&rows, "gone.test")));
}

struct Cli {
    code: i32,
    stdout: String,
    stderr: String,
}

/// Runs the CLI against `fake` with `candidates` as the permutations.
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

/// `--extra-dns` fills the fields in JSON (arrays), CSV and the terminal
/// format; without it the output has none of them and no extra query is
/// sent. It works with `--strict-parity`.
#[test]
fn cli_extra_dns_flag_fills_fields_in_json() {
    let fake = FakeDns::start(table());
    let json = cli(
        &["-t", "2", "-f", "json", "--extra-dns"],
        &fake,
        &["reg.test", "gone.test"],
    );
    assert_eq!((json.code, json.stderr.as_str()), (0, ""));
    let rows: Value = serde_json::from_str(&json.stdout).unwrap();
    let reg = rows
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["domain"] == "reg.test")
        .unwrap();
    assert_eq!(reg["dns_spf"], serde_json::json!(["v=spf1 -all"]));
    assert_eq!(reg["dns_dmarc"], serde_json::json!(["v=DMARC1; p=reject"]));
    assert_eq!(
        reg["dns_caa"],
        serde_json::json!([r#"0 issue "letsencrypt.org""#])
    );
    let gone = rows
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["domain"] == "gone.test");
    assert!(gone.is_none_or(|r| r.get("dns_spf").is_none()));

    let csv = cli(
        &["-t", "2", "-f", "csv", "--extra-dns"],
        &fake,
        &["reg.test"],
    );
    let header = csv.stdout.lines().next().unwrap();
    for col in ["dns_caa", "dns_dmarc", "dns_spf"] {
        assert!(header.split(',').any(|c| c == col), "{header}");
    }
    let terminal = cli(
        &["-t", "2", "-f", "cli", "--extra-dns"],
        &fake,
        &["reg.test"],
    );
    assert!(
        terminal
            .stdout
            .contains(r#"SPF:v=spf1 -all DMARC:v=DMARC1; p=reject CAA:0 issue "letsencrypt.org""#),
        "{}",
        terminal.stdout
    );

    let strict = cli(
        &["-t", "2", "-f", "json", "--strict-parity", "--extra-dns"],
        &fake,
        &["reg.test"],
    );
    assert_eq!(strict.code, 0);
    assert!(strict.stdout.contains("\"dns_spf\""), "{}", strict.stdout);

    let off = FakeDns::start(table());
    for format in ["json", "csv", "cli"] {
        let plain = cli(&["-t", "2", "-f", format], &off, &["reg.test"]);
        assert_eq!(plain.code, 0);
        for word in ["dns_spf", "dns_dmarc", "dns_caa", "SPF:", "DMARC:", "CAA:"] {
            assert!(!plain.stdout.contains(word), "{format}: {}", plain.stdout);
        }
    }
    assert!(!keys(&off).iter().any(|k| is_extra(k)), "{:?}", keys(&off));
}

/// `--extra-dns` is listed in the port's `--help` (after `--phash-algo`),
/// not in upstream's (`--strict-parity --help`), and refuses abbreviations.
#[test]
fn help_lists_extra_dns_but_upstream_help_does_not() {
    for cols in [60usize, 80, 120] {
        let port = help_text("dnstwist", cols, "darwin", 16);
        let upstream = upstream_help_text("dnstwist", cols, "darwin", 16);
        assert!(!upstream.contains("extra-dns"));
        let lines: Vec<&str> = port.lines().collect();
        let start = lines
            .iter()
            .position(|l| l.trim_start().starts_with("--extra-dns"))
            .unwrap();
        let algo = lines
            .iter()
            .position(|l| l.trim_start().starts_with("--phash-algo"))
            .unwrap();
        assert!(algo < start, "cols {cols}");
        let end = lines[start + 1..]
            .iter()
            .position(|l| !l.starts_with("    "))
            .map_or(lines.len(), |n| start + 1 + n);
        let entry = lines[start..end].join(" ");
        assert_eq!(
            entry.split_whitespace().collect::<Vec<_>>().join(" "),
            "--extra-dns Look up SPF, DMARC and CAA records of registered domains",
            "cols {cols}"
        );
    }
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
    assert!(invoke(&["--help"]).1.contains("--extra-dns"));
    assert!(
        !invoke(&["--strict-parity", "--help"])
            .1
            .contains("extra-dns")
    );
    // No DNS for `-f list`: the flag changes nothing there.
    let list = invoke(&["-f", "list", "x.com"]);
    assert_eq!(list.0, 0);
    assert_eq!(invoke(&["--extra-dns", "-f", "list", "x.com"]), list);
    let abbrev = invoke(&["--extra", "-f", "list", "x.com"]);
    assert_eq!(
        (abbrev.0, abbrev.2.as_str()),
        (
            2,
            "usage: dnstwist [OPTION]... DOMAIN\ndnstwist: error: unrecognized arguments: --extra\n"
        )
    );
}
