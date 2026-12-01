use super::pool::dispatch_order;
use super::*;
use crate::fuzzer::{DnsStatus, Permutation};
use crate::scanner::options::TestHooks;
use hickory_proto::op::{Message, OpCode, ResponseCode};
use hickory_proto::rr::rdata::{A, NS};
use hickory_proto::rr::{Name, RData, Record, RecordType};
use std::panic::{self, AssertUnwindSafe};
use std::sync::Mutex;
use std::thread;
use std::time::Duration;
use std::time::Instant;

/// A scanner whose resolver answers NS and A for every name from a
/// stub transport (recording each query name in `queries`), and
/// panics on `boom.test`.
fn stub_scanner(threads: usize, queries: Option<Arc<Mutex<Vec<String>>>>) -> Scanner {
    stub_scanner_slow(threads, queries, Duration::ZERO)
}

/// [`stub_scanner`] whose every answer takes `delay`. It also logs
/// `"<TYPE> <name>"` per query. Names under `nx.test` get NXDOMAIN,
/// NS for names under `sf.test` gets SERVFAIL, names with a `noa`
/// label have no A, and AAAA for names under `slow6.test` takes 150 ms
/// more.
fn stub_scanner_slow(
    threads: usize,
    queries: Option<Arc<Mutex<Vec<String>>>>,
    delay: Duration,
) -> Scanner {
    let options = ScanOptions {
        threads,
        test_hooks: TestHooks {
            dns_servers: vec!["127.0.0.1:9".parse().unwrap()],
            ..TestHooks::default()
        },
        ..ScanOptions::default()
    };
    let origin = Url::parse("origin.test").unwrap();
    let mut scanner = Scanner::new(options, &origin).unwrap();
    scanner
        .pool
        .template
        .set_exchange(Arc::new(move |_, query: &Message, _, _, _| {
            let q = query.queries[0].clone();
            let name = q.name().to_string();
            let rtype = q.query_type();
            if let Some(log) = &queries {
                log.lock().unwrap().push(format!("start {rtype} {name}"));
            }
            let mut wait = delay;
            if name.ends_with(".slow6.test.") && rtype == RecordType::AAAA {
                wait += Duration::from_millis(150);
            }
            if !wait.is_zero() {
                thread::sleep(wait);
            }
            if let Some(log) = &queries {
                let mut log = log.lock().unwrap();
                log.push(format!("query {name}"));
                log.push(format!("{rtype} {name}"));
            }
            let mut reply = Message::response(query.metadata.id, OpCode::Query);
            reply.add_query(q.clone());
            if name.ends_with(".nx.test.") {
                reply.metadata.response_code = ResponseCode::NXDomain;
                return Ok(reply);
            }
            if name.ends_with(".sf.test.") && rtype == RecordType::NS {
                reply.metadata.response_code = ResponseCode::ServFail;
                return Ok(reply);
            }
            let rdata = match rtype {
                RecordType::NS => Some(RData::NS(NS(Name::from_ascii("ns.stub.test.").unwrap()))),
                RecordType::A if !name.contains(".noa.") => {
                    Some(RData::A(A(Ipv4Addr::new(192, 0, 2, 1))))
                }
                _ => None,
            };
            if let Some(rdata) = rdata {
                reply.add_answer(Record::from_rdata(q.name().clone(), 300, rdata));
            }
            Ok(reply)
        }));
    scanner.panic_on = Some("boom.test".to_string());
    scanner
}

const NAMES: [&str; 6] = [
    "a.test",
    "b.test",
    "boom.test",
    "c.test",
    "d.test",
    "e.test",
];

fn plain_rows() -> Vec<Permutation> {
    NAMES
        .iter()
        .map(|n| Permutation::new("addition", n))
        .collect()
}

/// The `"<TYPE> <name>"` entries of a stub log, in order.
fn typed(log: &Mutex<Vec<String>>) -> Vec<String> {
    log.lock()
        .unwrap()
        .iter()
        .filter(|e| !e.starts_with("query ") && !e.starts_with("start "))
        .cloned()
        .collect()
}

/// Scans `domain` alone on a [`stub_scanner_slow`] (strict parity, so
/// the timing has no health layer in it): the row, its debug lines,
/// the stub's log and how long it took.
fn scan_one(
    domain: &str,
    delay: Duration,
    no_dns_helpers: bool,
) -> (Permutation, Vec<String>, Arc<Mutex<Vec<String>>>, Duration) {
    let log = Arc::new(Mutex::new(Vec::new()));
    let mut scanner = stub_scanner_slow(1, Some(log.clone()), delay);
    scanner.panic_on = None;
    scanner.options.strict_parity = true;
    scanner.no_dns_helpers = no_dns_helpers;
    let mut rows = vec![Permutation::new("addition", domain)];
    let messages = Mutex::new(Vec::<String>::new());
    let on_debug = |m: &str| messages.lock().unwrap().push(m.to_string());
    let start = Instant::now();
    scanner.scan(
        &mut rows,
        &CancelToken::new(),
        ScanCallbacks::new().on_debug(&on_debug),
    );
    let elapsed = start.elapsed();
    let row = rows.pop().unwrap();
    (row, messages.into_inner().unwrap(), log, elapsed)
}

#[test]
fn mx_runs_alongside_a_and_aaaa_once_ns_answered() {
    // Each query takes 150 ms: NS, then A, AAAA and MX together.
    let delay = Duration::from_millis(150);
    let (row, _, log, elapsed) = scan_one("x.ok.test", delay, false);
    assert!(row.dns_ns.is_some() && row.dns_a.is_some(), "{row:?}");
    assert!(
        elapsed >= delay * 2 && elapsed < delay * 2 + Duration::from_millis(120),
        "{elapsed:?}"
    );
    let log = log.lock().unwrap().clone();
    let at = |entry: &str| log.iter().position(|e| e == entry).expect(entry);
    // MX starts before A has answered.
    assert!(at("start MX x.ok.test.") < at("A x.ok.test."), "{log:?}");
    assert!(at("NS x.ok.test.") < at("start MX x.ok.test."), "{log:?}");
}

#[test]
fn no_mx_query_unless_ns_answered() {
    for (domain, ns, a_asked) in [
        ("x.nx.test", None, false),
        ("x.sf.test", Some(vec!["!ServFail".to_string()]), true),
    ] {
        for no_dns_helpers in [false, true] {
            let (row, _, log, _) = scan_one(domain, Duration::ZERO, no_dns_helpers);
            assert_eq!(row.dns_ns, ns, "{domain}");
            assert_eq!(row.dns_mx, None, "{domain}");
            let types: Vec<String> = typed(&log)
                .iter()
                .map(|e| e.split(' ').next().unwrap().to_string())
                .collect();
            assert!(!types.contains(&"MX".to_string()), "{domain}: {types:?}");
            assert_eq!(types.contains(&"A".to_string()), a_asked, "{domain}");
        }
    }
}

#[test]
fn debug_lines_keep_upstream_order() {
    // AAAA is the slowest lookup, yet its line comes before MX's.
    for no_dns_helpers in [false, true] {
        let (row, messages, _, _) = scan_one(
            "x.noa.slow6.test",
            Duration::from_millis(20),
            no_dns_helpers,
        );
        assert!(row.dns_ns.is_some() && row.dns_a.is_none(), "{row:?}");
        let kinds: Vec<&str> = messages
            .iter()
            .map(|m| m.split(' ').nth(1).unwrap_or(""))
            .collect();
        assert_eq!(kinds, ["A:", "AAAA:", "MX:"], "{messages:?}");
    }
}

#[test]
fn spawn_failure_falls_back_to_sequential_lookups() {
    let delay = Duration::from_millis(60);
    let (parallel, p_debug, _, p_elapsed) = scan_one("x.ok.test", delay, false);
    let (sequential, s_debug, log, s_elapsed) = scan_one("x.ok.test", delay, true);
    assert_eq!(parallel, sequential);
    assert_eq!(p_debug, s_debug);
    assert_eq!(
        typed(&log),
        [
            "NS x.ok.test.",
            "A x.ok.test.",
            "AAAA x.ok.test.",
            "MX x.ok.test."
        ]
    );
    assert!(s_elapsed >= delay * 4, "{s_elapsed:?}");
    assert!(p_elapsed < delay * 3, "{p_elapsed:?}");
}

#[test]
fn one_domain_failure_does_not_abort() {
    for threads in [1, 3] {
        let scanner = stub_scanner(threads, None);
        let mut rows = plain_rows();
        let mut streamed = Vec::new();
        let mut on_row = |p: &Permutation| streamed.push(p.domain.clone());
        let messages = Mutex::new(Vec::<String>::new());
        let on_debug = |m: &str| messages.lock().unwrap().push(m.to_string());
        scanner.scan(
            &mut rows,
            &CancelToken::new(),
            ScanCallbacks::new().on_row(&mut on_row).on_debug(&on_debug),
        );
        for row in &rows {
            if row.domain == "boom.test" {
                // Left exactly as it was, though NS had been filled in.
                assert_eq!(*row, Permutation::new("addition", "boom.test"));
            } else {
                assert_eq!(
                    row.dns_ns.as_deref(),
                    Some(&["ns.stub.test".to_string()][..])
                );
                assert_eq!(row.dns_a.as_deref(), Some(&["192.0.2.1".to_string()][..]));
                assert_eq!(row.dns_status, Some(DnsStatus::Resolved));
            }
        }
        streamed.sort();
        assert_eq!(streamed, NAMES, "threads {threads}");
        let messages = messages.into_inner().unwrap();
        assert!(
            messages
                .iter()
                .any(|m| m.contains("boom.test") && m.contains("injected panic")),
            "{messages:?}"
        );
    }
}

#[test]
fn panicking_debug_callback_does_not_abort() {
    // Every row's AAAA has no answer, so on_debug runs (and panics)
    // inside the pipeline; boom.test's panic report panics again.
    for threads in [1, 3] {
        let scanner = stub_scanner(threads, None);
        let mut rows = plain_rows();
        let mut streamed = Vec::new();
        let mut on_row = |p: &Permutation| streamed.push(p.domain.clone());
        let on_debug = |m: &str| panic!("debug callback panicked on {m}");
        scanner.scan(
            &mut rows,
            &CancelToken::new(),
            ScanCallbacks::new().on_row(&mut on_row).on_debug(&on_debug),
        );
        streamed.sort();
        assert_eq!(streamed, NAMES, "threads {threads}");
        // Each row's processing panicked: all left as they were.
        assert_eq!(rows, plain_rows());
    }
}

#[test]
fn inline_fallback_streams_and_cancels() {
    // Without worker threads, each row is reported before the next
    // one is scanned.
    let log = Arc::new(Mutex::new(Vec::new()));
    let mut scanner = stub_scanner(4, Some(log.clone()));
    scanner.force_inline = true;
    scanner.panic_on = None;
    let mut rows = plain_rows();
    let mut on_row = |p: &Permutation| log.lock().unwrap().push(format!("row {}", p.domain));
    scanner.scan(
        &mut rows,
        &CancelToken::new(),
        ScanCallbacks::new().on_row(&mut on_row),
    );
    let log = log.lock().unwrap().clone();
    let at = |entry: &str| log.iter().position(|e| e == entry).expect(entry);
    assert!(at("row a.test") < at("query b.test."), "{log:?}");
    assert!(at("row d.test") < at("query e.test."), "{log:?}");

    // Cancelling from on_row stops the scan after that row.
    let mut scanner = stub_scanner(4, None);
    scanner.force_inline = true;
    let mut rows = plain_rows();
    let cancel = CancelToken::new();
    let mut seen = 0;
    let mut on_row = |_: &Permutation| {
        seen += 1;
        cancel.cancel();
    };
    scanner.scan(&mut rows, &cancel, ScanCallbacks::new().on_row(&mut on_row));
    assert_eq!(seen, 1);
    assert!(rows[1..].iter().all(|r| !r.is_registered()));
}

#[test]
fn panicking_row_callback_stops_the_scan() {
    // 40 rows at about 60 ms each on 2 workers would take over a
    // second; the first row's panic must stop the workers at once.
    for strict_parity in [false, true] {
        for progress in [false, true] {
            let log = Arc::new(Mutex::new(Vec::new()));
            let mut scanner = stub_scanner_slow(2, Some(log.clone()), Duration::from_millis(20));
            scanner.panic_on = None;
            scanner.options.strict_parity = strict_parity;
            let mut rows: Vec<Permutation> = (0..40)
                .map(|i| Permutation::new("addition", &format!("r{i}.test")))
                .collect();
            let mut on_row = |_: &Permutation| panic!("row callback panicked");
            let mut on_progress = |_: Progress| panic!("progress callback panicked");
            let callbacks = if progress {
                ScanCallbacks::new().on_progress(&mut on_progress)
            } else {
                ScanCallbacks::new().on_row(&mut on_row)
            };
            let result = panic::catch_unwind(AssertUnwindSafe(|| {
                scanner.scan(&mut rows, &CancelToken::new(), callbacks)
            }));
            assert!(result.is_err());
            let names: std::collections::BTreeSet<String> = log
                .lock()
                .unwrap()
                .iter()
                .filter_map(|e| e.strip_prefix("query r").map(str::to_string))
                .collect();
            assert!(
                names.len() <= 6,
                "strict {strict_parity}, progress {progress}: {} rows scanned",
                names.len()
            );
        }
    }
}

#[test]
fn non_homoglyph_rows_are_dispatched_first() {
    // fix-plan Task 5: with one worker, the NS queries show the
    // dispatch order; the rows stay where the caller put them.
    for strict_parity in [true, false] {
        let log = Arc::new(Mutex::new(Vec::new()));
        let mut scanner = stub_scanner(1, Some(log.clone()));
        scanner.panic_on = None;
        scanner.options.strict_parity = strict_parity;
        let given = vec![
            Permutation::new("homoglyph", "a.test"),
            Permutation::new("addition", "b.test"),
            Permutation::new("homoglyph", "c.test"),
            Permutation::new("various", "d.test"),
        ];
        let mut rows = given.clone();
        scanner.scan(&mut rows, &CancelToken::new(), ScanCallbacks::default());
        let ns: Vec<String> = typed(&log)
            .into_iter()
            .filter_map(|e| e.strip_prefix("NS ").map(str::to_string))
            .collect();
        assert_eq!(
            ns,
            ["b.test.", "d.test.", "a.test.", "c.test."],
            "strict {strict_parity}"
        );
        for (row, want) in rows.iter().zip(&given) {
            assert_eq!(
                (&row.fuzzer, &row.domain),
                (&want.fuzzer, &want.domain),
                "strict {strict_parity}"
            );
            assert!(row.dns_ns.is_some() && row.dns_a.is_some(), "{row:?}");
        }
    }
}

#[test]
fn dispatch_order_keeps_the_original_first() {
    let rows = vec![
        Permutation::new("*original", "o.test"),
        Permutation::new("homoglyph", "h1.test"),
        Permutation::new("addition", "a.test"),
        Permutation::new("homoglyph", "h2.test"),
    ];
    assert_eq!(&*dispatch_order(&rows), [0, 2, 1, 3]);
    assert!(dispatch_order(&[]).is_empty());
}

#[test]
fn callbacks_need_not_be_send() {
    use std::cell::{Cell, RefCell};
    use std::rc::Rc;
    let mut scanner = stub_scanner(3, None);
    scanner.panic_on = None;
    let mut rows = plain_rows();
    let seen = Rc::new(RefCell::new(Vec::new()));
    let completed = Rc::new(Cell::new(0));
    let seen_in = Rc::clone(&seen);
    let mut on_row = move |p: &Permutation| seen_in.borrow_mut().push(p.domain.clone());
    let completed_in = Rc::clone(&completed);
    let mut on_progress = move |p: Progress| completed_in.set(p.completed);
    scanner.scan(
        &mut rows,
        &CancelToken::new(),
        ScanCallbacks::new()
            .on_row(&mut on_row)
            .on_progress(&mut on_progress),
    );
    assert_eq!(seen.borrow().len(), NAMES.len());
    assert_eq!(completed.get(), NAMES.len());
}

#[test]
fn strict_parity_sets_no_status() {
    let mut scanner = stub_scanner(2, None);
    scanner.options.strict_parity = true;
    scanner.panic_on = None;
    let mut rows = plain_rows();
    scanner.scan(&mut rows, &CancelToken::new(), ScanCallbacks::default());
    assert!(
        rows.iter()
            .all(|r| r.dns_ns.is_some() && r.dns_status.is_none())
    );
}

#[test]
fn child_token_follows_its_parent() {
    let parent = CancelToken::new();
    let child = parent.child();
    let grandchild = child.child();
    child.cancel();
    assert!(child.is_cancelled() && grandchild.is_cancelled());
    assert!(!parent.is_cancelled());
    let child = parent.child();
    parent.cancel();
    assert!(child.is_cancelled());
}

#[test]
fn status_precedence() {
    use DnsStatus::*;
    let order = [Resolved, NxDomain, NoData, Timeout, ServFail];
    for (i, a) in order.iter().enumerate() {
        for b in &order[i..] {
            assert_eq!(a.max(*b), *a);
            assert_eq!(b.max(*a), *a);
        }
    }
}

#[test]
fn geoip_error_comes_before_resolver_errors() {
    let options = ScanOptions {
        resolvers: Resolvers::Custom(vec!["not-an-ip".into()]),
        geoip: Some("/nonexistent/GeoLite2-Country.mmdb".into()),
        ..ScanOptions::default()
    };
    let origin = Url::parse("origin.test").unwrap();
    assert!(matches!(
        Scanner::new(options, &origin).err(),
        Some(ScanError::GeoipDatabase(_))
    ));
}

#[test]
fn invalid_nameserver_is_an_error() {
    let options = ScanOptions {
        resolvers: Resolvers::Custom(vec!["192.0.2.53".into(), "not-an-ip".into()]),
        ..ScanOptions::default()
    };
    let origin = Url::parse("origin.test").unwrap();
    assert_eq!(
        Scanner::new(options, &origin).err(),
        Some(ScanError::InvalidNameserver("not-an-ip".into()))
    );
}

#[test]
fn empty_rows_scan_nothing() {
    let scanner = stub_scanner(4, None);
    let report = scanner.scan(&mut [], &CancelToken::new(), ScanCallbacks::default());
    assert_eq!(report, ScanReport::default());
}

/// A CAA rdata decoded from its wire form, as the resolver gets it.
fn caa_rdata(flags: u8, tag: &str, value: &[u8]) -> RData {
    use hickory_proto::serialize::binary::{BinDecoder, Restrict};
    let mut wire = vec![flags, u8::try_from(tag.len()).unwrap()];
    wire.extend_from_slice(tag.as_bytes());
    wire.extend_from_slice(value);
    let len = u16::try_from(wire.len()).unwrap();
    RData::read(
        &mut BinDecoder::new(&wire),
        RecordType::CAA,
        Restrict::new(len),
    )
    .unwrap()
}

/// Scans `x.ok.test` alone with `extra_dns` on (strict parity), on a
/// stub that answers NS, A, TXT (SPF at the domain, DMARC at `_dmarc.`)
/// and CAA: the row and, per TXT or CAA query, `"<TYPE> <name> on
/// <thread>"`.
fn scan_extra(no_dns_helpers: bool) -> (Permutation, Vec<String>) {
    use hickory_proto::rr::rdata::TXT;
    let log = Arc::new(Mutex::new(Vec::<String>::new()));
    let mut scanner = stub_scanner(1, None);
    scanner.panic_on = None;
    scanner.options.strict_parity = true;
    scanner.options.extra_dns = true;
    scanner.no_dns_helpers = no_dns_helpers;
    let seen = log.clone();
    scanner
        .pool
        .template
        .set_exchange(Arc::new(move |_, query: &Message, _, _, _| {
            let q = query.queries[0].clone();
            let name = q.name().to_string();
            let rtype = q.query_type();
            let mut reply = Message::response(query.metadata.id, OpCode::Query);
            reply.add_query(q.clone());
            let txt = |s: &str| {
                Some(RData::TXT(
                    TXT::try_new([s.as_bytes()].into_iter()).unwrap(),
                ))
            };
            let rdata = match rtype {
                RecordType::NS => Some(RData::NS(NS(Name::from_ascii("ns.stub.test.").unwrap()))),
                RecordType::A => Some(RData::A(A(Ipv4Addr::new(192, 0, 2, 1)))),
                RecordType::TXT if name == "_dmarc.x.ok.test." => txt("v=DMARC1; p=none"),
                RecordType::TXT => txt("v=spf1 -all"),
                RecordType::CAA => Some(caa_rdata(0, "issue", b"ca.test")),
                _ => None,
            };
            if matches!(rtype, RecordType::TXT | RecordType::CAA) {
                let on = thread::current().name().unwrap_or("?").to_string();
                seen.lock().unwrap().push(format!("{rtype} {name} on {on}"));
            }
            if let Some(rdata) = rdata {
                reply.add_answer(Record::from_rdata(q.name().clone(), 300, rdata));
            }
            Ok(reply)
        }));
    let mut rows = vec![Permutation::new("addition", "x.ok.test")];
    scanner.scan(&mut rows, &CancelToken::new(), ScanCallbacks::default());
    let log = log.lock().unwrap().clone();
    (rows.pop().unwrap(), log)
}

#[test]
fn extra_dns_spawn_failure_falls_back_to_this_thread() {
    let (parallel, p_log) = scan_extra(false);
    let (sequential, s_log) = scan_extra(true);
    assert_eq!(parallel.dns_spf, Some(vec!["v=spf1 -all".to_string()]));
    assert_eq!(
        parallel.dns_dmarc,
        Some(vec!["v=DMARC1; p=none".to_string()])
    );
    assert_eq!(
        parallel.dns_caa,
        Some(vec![r#"0 issue "ca.test""#.to_string()])
    );
    assert_eq!(parallel, sequential);
    // With helpers, DMARC and CAA run on their own threads; without,
    // all three run on the worker, SPF first, then DMARC, then CAA.
    assert!(
        p_log.iter().any(|e| e.ends_with(" on dnstwist-dmarc"))
            && p_log.iter().any(|e| e.ends_with(" on dnstwist-caa")),
        "{p_log:?}"
    );
    let worker = s_log[0].rsplit(" on ").next().unwrap().to_string();
    assert!(!worker.starts_with("dnstwist-dmarc") && !worker.starts_with("dnstwist-caa"));
    assert_eq!(
        s_log,
        [
            format!("TXT x.ok.test. on {worker}"),
            format!("TXT _dmarc.x.ok.test. on {worker}"),
            format!("CAA x.ok.test. on {worker}"),
        ]
    );
}
