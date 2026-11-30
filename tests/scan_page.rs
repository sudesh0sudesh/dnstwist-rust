//! The scanner's per-row pHash and LSH steps (L1124-1166) and the browsers
//! of a scan call (deviation 23): references, screenshots, launch
//! failures, panics, cancels and `NotScanned` rows.
//!
//! The tests that start Chrome run only when `DNSTWIST_RUST_CHROME_TESTS=1`
//! (otherwise they print `skipped: DNSTWIST_RUST_CHROME_TESTS not set` and
//! pass), one at a time. Candidates are rendered through the scan's guard
//! proxy, whose `connect_map` routes the test hosts to local fakes; the
//! pHash reference is rendered unguarded, straight from 127.0.0.1.

mod support;

use dnstwist::testing::{BrowserRegistry, TestHooks, phash_from_bits};
use dnstwist::{
    CancelToken, DnsStatus, LshAlgorithm, PHash, PageReferences, Permutation, PhashAlgorithm,
    PhashReference, ScanCallbacks, ScanOptions, Scanner, Url, lsh_reference, phash_reference,
    phash_reference_checked, phash_reference_debug, probe_browser,
};
use std::collections::BTreeSet;
use std::fs;
use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread;
use std::time::{Duration, Instant};
use support::fakes::{
    DnsControls, DnsEntry, DnsTable, FakeDns, FakeHttp, HttpReply, Rr, http_response,
};

// ------------------------------------------------------------- helpers

/// Tests that launch browsers (Chrome, or a fake that exits at once) run
/// one at a time: the Chrome tests compare profile directories.
static BROWSERS: Mutex<()> = Mutex::new(());

fn serial() -> MutexGuard<'static, ()> {
    BROWSERS.lock().unwrap_or_else(|e| e.into_inner())
}

/// The browser lock, or `None` (and the skip line) without the gate.
fn chrome() -> Option<MutexGuard<'static, ()>> {
    if std::env::var_os("DNSTWIST_RUST_CHROME_TESTS").is_none_or(|v| v != "1") {
        println!("skipped: DNSTWIST_RUST_CHROME_TESTS not set");
        return None;
    }
    Some(serial())
}

/// The browser profile directories in the temporary directory.
fn profiles() -> BTreeSet<PathBuf> {
    fs::read_dir(std::env::temp_dir())
        .unwrap()
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with("dnstwist-chrome-"))
        })
        .collect()
}

/// A scratch directory under the temporary directory, removed on drop.
struct Scratch(PathBuf);

impl Scratch {
    fn new(name: &str) -> Scratch {
        let dir = std::env::temp_dir().join(format!(
            "dnstwist-test-scan-page-{name}-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Scratch(dir)
    }

    fn files(&self) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(&self.0)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        names
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// A "Chrome" that exits at once.
fn dead_chrome(dir: &Path) -> PathBuf {
    let path = dir.join("chrome");
    fs::write(&path, "#!/bin/sh\nexit 1\n").unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
    path
}

fn entry(lines: &[String]) -> DnsEntry {
    DnsEntry {
        answer: lines.iter().map(|l| Rr::parse(l)).collect(),
        ..DnsEntry::default()
    }
}

/// NS, A (unless `!a`), AAAA (when `aaaa`) and an empty MX for `name`.
fn zone(table: &mut DnsTable, name: &str, a: bool, aaaa: bool) {
    let t = &mut table.0;
    t.insert(
        format!("{name} NS"),
        entry(&[format!("{name}. 300 IN NS ns.{name}.")]),
    );
    let a_lines = if a {
        vec![format!("{name}. 300 IN A 192.0.2.10")]
    } else {
        vec![]
    };
    t.insert(format!("{name} A"), entry(&a_lines));
    let aaaa_lines = if aaaa {
        vec![format!("{name}. 300 IN AAAA 2001:db8::10")]
    } else {
        vec![]
    };
    t.insert(format!("{name} AAAA"), entry(&aaaa_lines));
    t.insert(format!("{name} MX"), entry(&[]));
}

/// Options for a scan over `dns`: short DNS timeouts, no health layer
/// (`strict_parity`) unless asked, `connect_map` routing each
/// `(host, 80)` to its fake.
fn options(dns: &FakeDns, threads: usize, routes: &[(&str, SocketAddr)]) -> ScanOptions {
    let mut o = ScanOptions::default();
    o.threads = threads;
    o.strict_parity = true;
    o.tunables.dns_timeout = 0.3;
    o.tunables.dns_retries = 2;
    o.tunables.http_timeout = 1.0;
    o.tunables.pageload_timeout = 10.0;
    o.test_hooks = TestHooks {
        dns_servers: vec![dns.addr],
        connect_map: Some(
            routes
                .iter()
                .map(|(h, a)| ((h.to_string(), 80), *a))
                .collect(),
        ),
        shuffle_seed: Some(7),
        ..TestHooks::default()
    };
    o
}

fn perms(names: &[&str]) -> Vec<Permutation> {
    names
        .iter()
        .map(|n| Permutation::new("addition", n))
        .collect()
}

fn origin() -> Url {
    Url::parse("http://ref.test/").unwrap()
}

/// Scans `rows` with `refs`, collecting the debug lines.
fn scan(
    options: ScanOptions,
    refs: PageReferences,
    registry: Option<&BrowserRegistry>,
    rows: &mut [Permutation],
) -> Vec<String> {
    scan_at(&origin(), options, refs, registry, rows)
}

/// [`scan`] with another origin URL (the candidates' scheme, port, path).
fn scan_at(
    origin: &Url,
    options: ScanOptions,
    refs: PageReferences,
    registry: Option<&BrowserRegistry>,
    rows: &mut [Permutation],
) -> Vec<String> {
    let mut scanner = Scanner::new(options, origin)
        .unwrap()
        .with_page_references(refs);
    if let Some(r) = registry {
        scanner = scanner.with_browser_registry(r.clone());
    }
    let messages = Mutex::new(Vec::<String>::new());
    let on_debug = |m: &str| messages.lock().unwrap().push(m.to_string());
    scanner.scan(
        rows,
        &CancelToken::new(),
        ScanCallbacks::new().on_debug(&on_debug),
    );
    messages.into_inner().unwrap()
}

fn html(body: &str) -> HttpReply {
    HttpReply::Bytes(http_response(200, "OK", "text/html", body.as_bytes()))
}

/// A page with a black block in the left half.
const LEFT: &str = "<html><body style=\"margin:0;background:#fff\">\
    <div style=\"position:absolute;left:0;top:0;width:683px;height:681px;background:#000\">\
    </div></body></html>";
/// A page with a black block in the bottom half.
const BOTTOM: &str = "<html><body style=\"margin:0;background:#fff\">\
    <div style=\"position:absolute;left:0;top:340px;width:1366px;height:341px;background:#000\">\
    </div></body></html>";

/// Serves `LEFT` at `/`, and `BOTTOM` to the host `bottom.test`.
fn web() -> FakeHttp {
    FakeHttp::start(|r| {
        if r.header("host") == Some("bottom.test") {
            html(BOTTOM)
        } else {
            html(LEFT)
        }
    })
}

fn phash_refs(phash: PHash, dir: Option<&Path>) -> PageReferences {
    let mut refs = PageReferences::default();
    refs.phash = Some(phash);
    refs.screenshot_dir = dir.map(Path::to_path_buf);
    refs
}

/// Options for the references: no proxies, whatever the machine's.
fn reference_options() -> ScanOptions {
    let mut o = ScanOptions::default();
    o.test_hooks.proxies = Some(Vec::new());
    o
}

/// The reference pHash of `LEFT`, rendered from 127.0.0.1.
fn left_reference(web: &FakeHttp, registry: &BrowserRegistry) -> PHash {
    let o = reference_options();
    phash_reference(
        &format!("http://{}/", web.addr),
        &o,
        registry,
        &CancelToken::new(),
    )
    .expect("the reference renders")
}

// ------------------------------------------------------------- pHash (Chrome)

#[test]
fn phash_identical_page_scores_100() {
    let Some(_lock) = chrome() else { return };
    let before = profiles();
    let web = web();
    let registry = BrowserRegistry::default();
    let reference = left_reference(&web, &registry);
    assert_eq!(registry.live(), 0, "the reference browser is killed");

    let mut table = DnsTable::default();
    zone(&mut table, "same.test", true, false);
    let dns = FakeDns::start(table);
    let mut rows = perms(&["same.test"]);
    let messages = scan(
        options(&dns, 1, &[("same.test", web.addr)]),
        phash_refs(reference, None),
        Some(&registry),
        &mut rows,
    );
    assert_eq!(rows[0].phash, Some(100), "{messages:?}");
    assert_eq!(registry.live(), 0);
    assert_eq!(profiles(), before);
}

/// Final review M1: an original whose page is an error status with an
/// empty body renders (Chrome's error document), as under chromedriver,
/// so `--phash` gets a reference instead of failing.
#[test]
fn reference_of_an_empty_error_page_renders() {
    let Some(_lock) = chrome() else { return };
    let web =
        FakeHttp::start(|_| HttpReply::Bytes(http_response(404, "Not Found", "text/html", b"")));
    let registry = BrowserRegistry::default();
    let hash = phash_reference(
        &format!("http://{}/", web.addr),
        &reference_options(),
        &registry,
        &CancelToken::new(),
    )
    .expect("the reference renders");
    println!("reference of an empty 404: {hash}");
    assert_eq!(registry.live(), 0);
}

/// fix-plan Task 2: a reference that ends on Chrome's error document (here
/// a redirect loop) renders, as under chromedriver (L1516-1530 raise only
/// when `get()` or `screenshot()` do), and the run continues; the debug
/// callback names the error.
#[test]
fn reference_on_a_rendered_error_page_continues() {
    let Some(_lock) = chrome() else { return };
    let before = profiles();
    let web = FakeHttp::start(|_| {
        HttpReply::Bytes(
            b"HTTP/1.1 302 Found\r\nLocation: /loop\r\nContent-Length: 0\r\n\r\n".to_vec(),
        )
    });
    let registry = BrowserRegistry::default();
    let lines = Mutex::new(Vec::<String>::new());
    let on_debug = |m: &str| lines.lock().unwrap().push(m.to_string());
    let hash = phash_reference_debug(
        &format!("http://{}/loop", web.addr),
        &reference_options(),
        &registry,
        &CancelToken::new(),
        &on_debug,
    )
    .expect("the reference renders");
    println!("reference of a redirect loop: {hash}");
    assert_eq!(
        *lines.lock().unwrap(),
        [
            "reference rendered Chrome's error page: net::ERR_TOO_MANY_REDIRECTS; \
          scores compare against it"
        ]
    );
    assert_eq!(registry.live(), 0);
    assert_eq!(profiles(), before);
}

/// A reference that renders its own page gives no such line.
#[test]
fn reference_of_a_page_has_no_error_line() {
    let Some(_lock) = chrome() else { return };
    let web = web();
    let registry = BrowserRegistry::default();
    let lines = Mutex::new(Vec::<String>::new());
    let on_debug = |m: &str| lines.lock().unwrap().push(m.to_string());
    phash_reference_debug(
        &format!("http://{}/", web.addr),
        &reference_options(),
        &registry,
        &CancelToken::new(),
        &on_debug,
    )
    .expect("the reference renders");
    assert!(
        lines.lock().unwrap().is_empty(),
        "{:?}",
        lines.lock().unwrap()
    );
    assert_eq!(registry.live(), 0);
}

#[test]
fn phash_different_page_scores_lower() {
    let Some(_lock) = chrome() else { return };
    let web = web();
    let registry = BrowserRegistry::default();
    let reference = left_reference(&web, &registry);
    let mut table = DnsTable::default();
    zone(&mut table, "bottom.test", true, false);
    zone(&mut table, "same.test", true, false);
    let dns = FakeDns::start(table);
    let mut rows = perms(&["bottom.test", "same.test"]);
    let messages = scan(
        options(
            &dns,
            2,
            &[("bottom.test", web.addr), ("same.test", web.addr)],
        ),
        phash_refs(reference, None),
        None,
        &mut rows,
    );
    let bottom = rows[0].phash.expect("bottom.test scored");
    assert!(bottom < 100, "{bottom} {messages:?}");
    assert_eq!(rows[1].phash, Some(100), "{messages:?}");
}

// ------------------------------- Plan 4 Task A5 (U-D3): settle wait (Chrome)

/// `LEFT` fading out while `BOTTOM` fades in, over 1 s: it ends as
/// `BOTTOM`. A capture right after the load shows mostly `LEFT`.
const CROSSFADE: &str = "<html><head><style>\
    body{margin:0;background:#fff}\
    @keyframes out{from{opacity:1}to{opacity:0}}\
    @keyframes in{from{opacity:0}to{opacity:1}}\
    #l{position:absolute;left:0;top:0;width:683px;height:681px;background:#000;\
    animation:out 1s linear forwards}\
    #b{position:absolute;left:0;top:340px;width:1366px;height:341px;background:#000;\
    opacity:0;animation:in 1s linear forwards}\
    </style></head><body><div id=\"l\"></div><div id=\"b\"></div></body></html>";

/// Serves `BOTTOM` at `/bottom` and `CROSSFADE` everywhere else.
fn fade_web() -> FakeHttp {
    FakeHttp::start(|r| {
        if r.target == "/bottom" {
            html(BOTTOM)
        } else {
            html(CROSSFADE)
        }
    })
}

/// The reference pHash of `path` on `web`, with or without the wait.
fn reference_at(web: &FakeHttp, path: &str, settle: bool, registry: &BrowserRegistry) -> PHash {
    let mut o = reference_options();
    o.phash_settle_animations = settle;
    phash_reference(
        &format!("http://{}{path}", web.addr),
        &o,
        registry,
        &CancelToken::new(),
    )
    .expect("the reference renders")
}

#[test]
fn phash_settle_reference_is_the_end_state() {
    let Some(_lock) = chrome() else { return };
    let before = profiles();
    let web = fade_web();
    let registry = BrowserRegistry::default();
    let end = reference_at(&web, "/bottom", false, &registry);
    let first = reference_at(&web, "/", true, &registry);
    let second = reference_at(&web, "/", true, &registry);
    assert_eq!(first, end, "settled: the fade's end state");
    assert_eq!(second, end, "settled twice: the same pHash");
    // Without the option the capture is right after the load, as before.
    let unsettled = reference_at(&web, "/", false, &registry);
    assert_ne!(unsettled, end, "unsettled: mid-fade");
    assert_eq!(registry.live(), 0);
    assert_eq!(profiles(), before);
}

#[test]
fn phash_settle_rows_score_the_end_state() {
    let Some(_lock) = chrome() else { return };
    let before = profiles();
    let web = fade_web();
    let registry = BrowserRegistry::default();
    let end = reference_at(&web, "/bottom", false, &registry);
    let mut table = DnsTable::default();
    zone(&mut table, "fade.test", true, false);
    let dns = FakeDns::start(table);
    let run = |settle: bool| {
        let mut o = options(&dns, 1, &[("fade.test", web.addr)]);
        o.phash_settle_animations = settle;
        let mut rows = perms(&["fade.test"]);
        let messages = scan(o, phash_refs(end, None), Some(&registry), &mut rows);
        (rows[0].phash, messages)
    };
    let (first, messages) = run(true);
    assert_eq!(first, Some(100), "{messages:?}");
    let (second, messages) = run(true);
    assert_eq!(second, Some(100), "{messages:?}");
    let (unsettled, messages) = run(false);
    let unsettled = unsettled.expect("scored without the wait");
    assert!(unsettled < 100, "{unsettled} {messages:?}");
    assert_eq!(registry.live(), 0);
    assert_eq!(profiles(), before);
}

// --------------------- Plan 4 Task S2 (deviation 31): DCT hash (Chrome)

/// A white page.
const BLANK: &str = "<html><body style=\"margin:0;background:#fff\"></body></html>";

/// `LEFT` at `/`, `BOTTOM` to `bottom.test`, `BLANK` to `blank.test` and
/// at `/blank`.
fn dct_web() -> FakeHttp {
    FakeHttp::start(|r| {
        if r.header("host") == Some("bottom.test") {
            html(BOTTOM)
        } else if r.header("host") == Some("blank.test") || r.target == "/blank" {
            html(BLANK)
        } else {
            html(LEFT)
        }
    })
}

/// [`phash_reference_checked`] of `path` on `web` with `options`, and its
/// debug lines.
fn checked_reference(
    web: &FakeHttp,
    path: &str,
    o: &ScanOptions,
    registry: &BrowserRegistry,
) -> (PhashReference, Vec<String>) {
    let lines = Mutex::new(Vec::<String>::new());
    let on_debug = |m: &str| lines.lock().unwrap().push(m.to_string());
    let reference = phash_reference_checked(
        &format!("http://{}{path}", web.addr),
        o,
        registry,
        &CancelToken::new(),
        Some(&on_debug),
    )
    .expect("the reference renders");
    (reference, lines.into_inner().unwrap())
}

#[test]
fn phash_dct_scores_rows_and_skips_blank_pages() {
    let Some(_lock) = chrome() else { return };
    let before = profiles();
    let web = dct_web();
    let registry = BrowserRegistry::default();
    let mut o = reference_options();
    o.phash_algorithm = PhashAlgorithm::Dct;
    let (reference, lines) = checked_reference(&web, "/", &o, &registry);
    assert_eq!(reference.hash.algorithm(), PhashAlgorithm::Dct);
    assert_eq!(reference.hash.is_blank(), Some(false));
    assert_eq!(reference.self_score, None, "not asked for");
    assert!(lines.is_empty(), "{lines:?}");

    let mut table = DnsTable::default();
    for name in ["same.test", "bottom.test", "blank.test"] {
        zone(&mut table, name, true, false);
    }
    let dns = FakeDns::start(table);
    let mut rows = perms(&["same.test", "bottom.test", "blank.test"]);
    let mut so = options(
        &dns,
        1,
        &[
            ("same.test", web.addr),
            ("bottom.test", web.addr),
            ("blank.test", web.addr),
        ],
    );
    // The scan hashes rows with the reference's algorithm, whatever its
    // own option says.
    so.phash_algorithm = PhashAlgorithm::Ahash;
    let messages = scan(
        so,
        phash_refs(reference.hash, None),
        Some(&registry),
        &mut rows,
    );
    assert_eq!(rows[0].phash, Some(100), "{messages:?}");
    let bottom = rows[1].phash.expect("bottom.test scored");
    assert!(bottom < 100, "{bottom} {messages:?}");
    assert_eq!(rows[2].phash, None, "blank page: no DCT score");
    assert!(
        messages.contains(&"blank.test pHash: blank page, no DCT score".to_string()),
        "{messages:?}"
    );
    assert_eq!(registry.live(), 0);
    assert_eq!(profiles(), before);
}

#[test]
fn phash_dct_blank_reference_scores_nothing() {
    let Some(_lock) = chrome() else { return };
    let web = dct_web();
    let registry = BrowserRegistry::default();
    let mut o = reference_options();
    o.phash_algorithm = PhashAlgorithm::Dct;
    let (reference, lines) = checked_reference(&web, "/blank", &o, &registry);
    assert_eq!(reference.hash.is_blank(), Some(true));
    assert_eq!(lines, ["reference is blank; DCT scores are off"]);

    let mut table = DnsTable::default();
    zone(&mut table, "same.test", true, false);
    let dns = FakeDns::start(table);
    let mut rows = perms(&["same.test"]);
    let messages = scan(
        options(&dns, 1, &[("same.test", web.addr)]),
        phash_refs(reference.hash, None),
        Some(&registry),
        &mut rows,
    );
    assert_eq!(rows[0].phash, None, "{messages:?}");
    assert!(
        !messages.iter().any(|m| m.contains("pHash")),
        "a blank reference is reported once, before the scan: {messages:?}"
    );

    // Upstream's hash scores a blank reference as always.
    let (reference, lines) = checked_reference(&web, "/blank", &reference_options(), &registry);
    assert_eq!(reference.hash.is_blank(), None, "not measured");
    assert!(lines.is_empty(), "{lines:?}");
    let mut rows = perms(&["same.test"]);
    scan(
        options(&dns, 1, &[("same.test", web.addr)]),
        phash_refs(reference.hash, None),
        Some(&registry),
        &mut rows,
    );
    assert!(rows[0].phash.is_some());
    assert_eq!(registry.live(), 0);
}

/// The reference self-score: 100 for a static page, lower for a page that
/// changes between loads, `None` unless asked for; either way the
/// reference hash is the first render's.
#[test]
fn reference_self_score() {
    let Some(_lock) = chrome() else { return };
    let before = profiles();
    // `/flip` alternates between LEFT and BOTTOM on every load.
    let loads = Arc::new(Mutex::new(0u32));
    let counter = loads.clone();
    let web = FakeHttp::start(move |r| {
        if r.target == "/flip" {
            let mut n = counter.lock().unwrap();
            *n += 1;
            html(if *n % 2 == 1 { LEFT } else { BOTTOM })
        } else {
            html(LEFT)
        }
    });
    let registry = BrowserRegistry::default();
    let left = left_reference(&web, &registry);

    for algorithm in [PhashAlgorithm::Ahash, PhashAlgorithm::Dct] {
        let mut o = reference_options();
        o.phash_algorithm = algorithm;
        o.phash_reference_self_score = true;
        let (stable, lines) = checked_reference(&web, "/", &o, &registry);
        assert_eq!(stable.self_score, Some(100), "{algorithm}");
        assert_eq!(lines, ["reference self-score: 100"], "{algorithm}");

        *loads.lock().unwrap() = 0;
        let (flipping, lines) = checked_reference(&web, "/flip", &o, &registry);
        let score = flipping.self_score.expect("scored");
        assert!(score < 80, "{algorithm}: {score}");
        assert_eq!(lines, [format!("reference self-score: {score}")]);
        assert_eq!(*loads.lock().unwrap(), 2, "two loads");
        assert_eq!(flipping.hash.algorithm(), algorithm);
        if algorithm == PhashAlgorithm::Ahash {
            assert_eq!(flipping.hash, left, "the first render's hash");
        }
    }
    // Off by default: one load, no score.
    *loads.lock().unwrap() = 0;
    let (once, lines) = checked_reference(&web, "/flip", &reference_options(), &registry);
    assert_eq!(once.self_score, None);
    assert!(lines.is_empty(), "{lines:?}");
    assert_eq!(*loads.lock().unwrap(), 1);
    assert_eq!(registry.live(), 0);
    assert_eq!(profiles(), before);
}

#[test]
fn screenshots_named_with_run_id() {
    let Some(_lock) = chrome() else { return };
    let web = web();
    let dir = Scratch::new("shots");
    let mut table = DnsTable::default();
    zone(&mut table, "one.test", true, false);
    zone(&mut table, "two.test", false, true);
    zone(&mut table, "noaddr.test", false, false);
    zone(&mut table, "down.test", true, false);
    let dns = FakeDns::start(table);
    let names = ["down.test", "noaddr.test", "one.test", "two.test"];
    let o = options(&dns, 2, &[("one.test", web.addr), ("two.test", web.addr)]);
    let ids = (0..2)
        .map(|_| {
            for f in dir.files() {
                fs::remove_file(dir.0.join(f)).unwrap();
            }
            let mut rows = perms(&names);
            // down.test is not routed: the guard refuses it, so Chrome
            // shows an error and nothing is written.
            let messages = scan(
                o.clone(),
                phash_refs(phash_from_bits(0), Some(&dir.0)),
                None,
                &mut rows,
            );
            assert!(
                messages
                    .iter()
                    .any(|m| m.starts_with("down.test pHash: net::ERR_")),
                "{messages:?}"
            );
            let files = dir.files();
            assert_eq!(files.len(), 2, "{files:?} {messages:?} {rows:?}");
            let id = &files[0][..8];
            assert!(
                id.bytes()
                    .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
            );
            assert_eq!(
                files,
                [format!("{id}_one.test.png"), format!("{id}_two.test.png")]
            );
            for f in &files {
                let png = fs::read(dir.0.join(f)).unwrap();
                assert_eq!(&png[..8], b"\x89PNG\r\n\x1a\n");
            }
            id.to_string()
        })
        .collect::<Vec<_>>();
    assert_ne!(ids[0], ids[1], "a fresh id per scan call");
}

#[test]
fn not_scanned_rows_lose_screenshots() {
    let Some(_lock) = chrome() else { return };
    let web = web();
    let dir = Scratch::new("not-scanned");
    let mut table = DnsTable::default();
    zone(&mut table, "lost.test", true, false);
    // The only server answers NS, A and AAAA and nothing else: MX (which
    // runs alongside A/AAAA) and the health probes time out, so the order
    // the queries arrive in does not matter. The page steps still run (A
    // answered) and write the screenshot, the row is re-queued for the
    // failed resolver, and the outage budget leaves it NotScanned.
    let dns = FakeDns::start_with(
        table,
        DnsControls {
            answer_only: Some(
                ["NS", "A", "AAAA"]
                    .map(|t| format!("lost.test {t}"))
                    .to_vec(),
            ),
            ..DnsControls::default()
        },
    );
    let mut o = options(&dns, 1, &[("lost.test", web.addr)]);
    o.strict_parity = false;
    // The budget runs on the wall clock from when the resolver goes Down
    // (the MX streak's failed probe, before the page steps), and its
    // expiry cancels the scan: it must outlast a Chrome launch and render
    // on a loaded host, or the page is never requested.
    o.dns_outage_budget = Duration::from_secs(5);
    o.test_hooks.health_backoff_unit = Some(Duration::from_millis(50));
    let mut rows = perms(&["lost.test"]);
    let messages = scan(
        o,
        phash_refs(phash_from_bits(0), Some(&dir.0)),
        None,
        &mut rows,
    );
    assert_eq!(
        rows[0].dns_status,
        Some(DnsStatus::NotScanned),
        "{messages:?}"
    );
    assert!(
        web.requests().iter().any(|r| r.target == "/"),
        "the page was rendered: {messages:?}"
    );
    assert_eq!(dir.files(), Vec::<String>::new(), "{messages:?}");
}

#[test]
fn no_chrome_left_after_cancel_and_panic() {
    let Some(_lock) = chrome() else { return };
    let before = profiles();
    let web = web();
    let mut table = DnsTable::default();
    zone(&mut table, "a.test", true, false);
    // b.test's AAAA has no answer: its debug line panics in on_debug.
    zone(&mut table, "b.test", true, false);
    zone(&mut table, "c.test", true, false);
    for n in ["a.test", "c.test"] {
        table.0.insert(
            format!("{n} AAAA"),
            entry(&[format!("{n}. 300 IN AAAA 2001:db8::1")]),
        );
    }
    let dns = FakeDns::start(table);
    let registry = BrowserRegistry::default();
    let o = options(
        &dns,
        1,
        &[
            ("a.test", web.addr),
            ("b.test", web.addr),
            ("c.test", web.addr),
        ],
    );
    let scanner = Scanner::new(o.clone(), &origin())
        .unwrap()
        .with_page_references(phash_refs(phash_from_bits(0), None))
        .with_browser_registry(registry.clone());

    // The panic: the worker throws its browser away, the next row starts
    // another one.
    let mut rows = perms(&["a.test", "b.test", "c.test"]);
    let live_after = Mutex::new(Vec::new());
    let mut on_row = |p: &Permutation| {
        live_after
            .lock()
            .unwrap()
            .push((p.domain.clone(), registry.live()))
    };
    let on_debug = |m: &str| {
        if m.starts_with("b.test AAAA") {
            panic!("on_debug panics for b.test");
        }
    };
    scanner.scan(
        &mut rows,
        &CancelToken::new(),
        ScanCallbacks::new().on_row(&mut on_row).on_debug(&on_debug),
    );
    assert!(
        rows[0].phash.is_some() && rows[2].phash.is_some(),
        "{rows:?}"
    );
    assert!(rows[1].phash.is_none());
    // c.test's score shows a new browser rendered it. Its live count is
    // not checked: the worker kills that browser as soon as it is done
    // (fix-plan Task 6), which races `on_row` on the caller's thread.
    let live_after = live_after.into_inner().unwrap();
    assert_eq!(
        live_after[..2],
        [("a.test".to_string(), 1), ("b.test".to_string(), 0)]
    );
    assert_eq!(live_after[2].0, "c.test");
    assert_eq!(registry.live(), 0);
    assert_eq!(profiles(), before);

    // The cancel: every browser is killed before scan returns.
    let silent = FakeHttp::start(|_| HttpReply::Silent);
    let names: Vec<String> = (0..4).map(|i| format!("s{i}.test")).collect();
    let mut table = DnsTable::default();
    for n in &names {
        zone(&mut table, n, true, false);
    }
    let dns = FakeDns::start(table);
    let routes: Vec<(&str, SocketAddr)> = names.iter().map(|n| (n.as_str(), silent.addr)).collect();
    let scanner = Scanner::new(options(&dns, 2, &routes), &origin())
        .unwrap()
        .with_page_references(phash_refs(phash_from_bits(0), None))
        .with_browser_registry(registry.clone());
    let mut rows = perms(&names.iter().map(String::as_str).collect::<Vec<_>>());
    let cancel = CancelToken::new();
    thread::scope(|s| {
        s.spawn(|| {
            let deadline = Instant::now() + Duration::from_secs(20);
            while silent.connections() < 2 && Instant::now() < deadline {
                thread::sleep(Duration::from_millis(20));
            }
            cancel.cancel();
        });
        scanner.scan(&mut rows, &cancel, ScanCallbacks::new());
    });
    assert_eq!(registry.live(), 0);
    assert_eq!(profiles(), before);
}

#[test]
fn cancel_returns_promptly_with_browsers_open() {
    let Some(_lock) = chrome() else { return };
    let before = profiles();
    let silent = FakeHttp::start(|_| HttpReply::Silent);
    let names: Vec<String> = (0..6).map(|i| format!("s{i}.test")).collect();
    let mut table = DnsTable::default();
    for n in &names {
        zone(&mut table, n, true, false);
    }
    let dns = FakeDns::start(table);
    let routes: Vec<(&str, SocketAddr)> = names.iter().map(|n| (n.as_str(), silent.addr)).collect();
    let registry = BrowserRegistry::default();
    let scanner = Scanner::new(options(&dns, 3, &routes), &origin())
        .unwrap()
        .with_page_references(phash_refs(phash_from_bits(0), None))
        .with_browser_registry(registry.clone());
    let mut rows = perms(&names.iter().map(String::as_str).collect::<Vec<_>>());
    let cancel = CancelToken::new();
    let cancelled_at = Mutex::new(None);
    let live_at_cancel = Mutex::new(0);
    thread::scope(|s| {
        s.spawn(|| {
            let deadline = Instant::now() + Duration::from_secs(20);
            while silent.connections() < 3 && Instant::now() < deadline {
                thread::sleep(Duration::from_millis(10));
            }
            *live_at_cancel.lock().unwrap() = registry.live();
            *cancelled_at.lock().unwrap() = Some(Instant::now());
            cancel.cancel();
        });
        scanner.scan(&mut rows, &cancel, ScanCallbacks::new());
    });
    let returned = Instant::now();
    let cancelled_at = cancelled_at.into_inner().unwrap().unwrap();
    assert_eq!(
        live_at_cancel.into_inner().unwrap(),
        3,
        "three browsers open"
    );
    // The silent pages would hold the scan for the page-load timeout;
    // closing three Chromes promptly takes well under 200 ms on an idle
    // host, and 1 s leaves room for a loaded one.
    let took = returned - cancelled_at;
    assert!(
        took < Duration::from_secs(1),
        "scan took {took:?} after cancel"
    );
    assert_eq!(registry.live(), 0);
    assert_eq!(profiles(), before);
    assert!(rows.iter().all(|r| r.phash.is_none()));
}

#[test]
fn private_target_is_not_rendered() {
    // A candidate resolving to 127.0.0.1 (where a page listens): the guard
    // refuses it, so Chrome shows an error and the row gets no phash.
    let Some(_lock) = chrome() else { return };
    let private = FakeHttp::start(|_| html(LEFT));
    let mut table = DnsTable::default();
    zone(&mut table, "evil.test", true, false);
    let dns = FakeDns::start(table);
    let mut o = options(&dns, 1, &[]);
    o.test_hooks.resolve_map = Some(vec![("evil.test".to_string(), vec![private.addr.ip()])]);
    let origin = Url::parse(&format!("http://ref.test:{}/", private.addr.port())).unwrap();
    let mut rows = perms(&["evil.test"]);
    let messages = scan_at(
        &origin,
        o,
        phash_refs(phash_from_bits(0), None),
        None,
        &mut rows,
    );
    assert!(rows[0].phash.is_none(), "{rows:?}");
    assert_eq!(private.connections(), 0, "{messages:?}");
    assert!(
        messages
            .iter()
            .any(|m| m.starts_with("evil.test pHash: net::ERR_")),
        "{messages:?}"
    );
}

#[test]
fn interrupted_rows_lose_screenshots() {
    // a.test is rendered and its screenshot written; then its LSH fetch
    // fails (404 to urllib's Accept-Encoding) and on_debug panics on that
    // line: the row stays as it was, and so does the directory.
    let Some(_lock) = chrome() else { return };
    let web = FakeHttp::start(|r| {
        if r.header("accept-encoding") == Some("gzip,identity") {
            HttpReply::Bytes(http_response(404, "Not Found", "text/html", b"no"))
        } else {
            html(LEFT)
        }
    });
    let dir = Scratch::new("interrupted");
    let mut table = DnsTable::default();
    zone(&mut table, "a.test", true, false);
    let dns = FakeDns::start(table);
    let mut refs = phash_refs(phash_from_bits(0), Some(&dir.0));
    refs.lsh = Some((LshAlgorithm::Ssdeep, text_reference()));
    let scanner = Scanner::new(options(&dns, 1, &[("a.test", web.addr)]), &origin())
        .unwrap()
        .with_page_references(refs);
    let mut rows = perms(&["a.test"]);
    let on_debug = |m: &str| {
        if m.starts_with("a.test LSH: ") {
            panic!("on_debug panics for the LSH line");
        }
    };
    scanner.scan(
        &mut rows,
        &CancelToken::new(),
        ScanCallbacks::new().on_debug(&on_debug),
    );
    assert!(
        rows[0].phash.is_none() && rows[0].dns_a.is_none(),
        "{rows:?}"
    );
    assert!(
        web.requests()
            .iter()
            .any(|r| r.header("accept-encoding") != Some("gzip,identity")),
        "Chrome rendered the page"
    );
    assert_eq!(dir.files(), Vec::<String>::new());
}

#[test]
fn screenshot_after_a_navigation_error() {
    // After Chrome's error page the next page loads in another renderer
    // process, and Page.captureScreenshot answers "Not attached to an
    // active page" for a moment after its load: the screenshot waits.
    let Some(_lock) = chrome() else { return };
    use dnstwist::testing::{Browser, BrowserConfig, GuardProxy, Proxies, find_chrome};
    let chrome = find_chrome(None).unwrap();
    for (useragent, body) in [
        (None, LEFT),
        (Some("dnstwist-test"), LEFT),
        (None, "<html><body>fast page</body></html>"),
    ] {
        let web = FakeHttp::start(move |_| html(body));
        let guard = GuardProxy::start(
            Arc::new(Proxies::default()),
            TestHooks {
                connect_map: Some(vec![(("one.test".to_string(), 80), web.addr)]),
                ..TestHooks::default()
            },
            Duration::from_secs(5),
        )
        .unwrap();
        let cfg = BrowserConfig {
            chrome: chrome.clone(),
            useragent: useragent.map(str::to_string),
            pageload_timeout: Duration::from_secs(10),
            proxy_server: None,
            guard: Some(guard.addr()),
            refusals: Some(guard.refusals()),
        };
        let registry = BrowserRegistry::default();
        let mut b = Browser::launch(&cfg, &registry, &CancelToken::new()).unwrap();
        let c = CancelToken::new();
        let err = b
            .get("http://down.test/", &c)
            .expect_err("the guard refuses it");
        assert!(err.to_string().starts_with("net::ERR_"), "{err}");
        b.get("http://one.test/", &c).expect("get");
        let png = b.screenshot(&c).expect("screenshot");
        assert_eq!(&png[..8], b"\x89PNG\r\n\x1a\n");
    }
}

// ------------------------------------------------------------- without Chrome

#[test]
fn browser_launch_failure_is_per_row() {
    let _lock = serial();
    let dir = Scratch::new("launch-failure");
    let chrome = dead_chrome(&dir.0);
    let names: Vec<String> = (0..6).map(|i| format!("r{i}.test")).collect();
    let mut table = DnsTable::default();
    for n in &names {
        zone(&mut table, n, true, false);
    }
    let dns = FakeDns::start(table);
    for threads in [1, 2] {
        let mut o = options(&dns, threads, &[]);
        o.chrome_path = Some(chrome.clone());
        let mut rows = perms(&names.iter().map(String::as_str).collect::<Vec<_>>());
        let start = Instant::now();
        let messages = scan(o, phash_refs(phash_from_bits(0), None), None, &mut rows);
        assert!(start.elapsed() < Duration::from_secs(30));
        let launches: Vec<_> = messages
            .iter()
            .filter(|m| m.contains(" pHash: unable to start Chrome: "))
            .collect();
        match threads {
            1 => assert_eq!(launches.len(), 3, "{messages:?}"),
            _ => assert!((3..=6).contains(&launches.len()), "{messages:?}"),
        }
        assert!(rows.iter().all(|r| r.phash.is_none() && r.dns_a.is_some()));
    }
}

#[test]
fn servfail_rows_get_no_page_steps() {
    let _lock = serial();
    let dir = Scratch::new("servfail");
    let web = FakeHttp::start(|_| html(LEFT));
    let mut table = DnsTable::default();
    zone(&mut table, "sf.test", true, false);
    let servfail = DnsEntry {
        rcode: support::fakes::rcode_value("SERVFAIL"),
        ..DnsEntry::default()
    };
    table.0.insert("sf.test A".into(), servfail.clone());
    table.0.insert("sf.test AAAA".into(), servfail);
    let dns = FakeDns::start(table);
    let mut o = options(&dns, 1, &[("sf.test", web.addr)]);
    o.chrome_path = Some(dead_chrome(&dir.0));
    // A reference digest of a real page, so that LSH is on.
    let mut refs = phash_refs(phash_from_bits(0), Some(&dir.0));
    let reference_page =
        FakeHttp::start(|_| html(&"<p>reference page with enough words to hash</p>".repeat(40)));
    let reference = lsh_reference(
        &format!("http://{}/", reference_page.addr),
        LshAlgorithm::Ssdeep,
        &reference_options(),
        &CancelToken::new(),
    )
    .unwrap();
    assert!(reference.digest.is_some());
    refs.lsh = Some((LshAlgorithm::Ssdeep, reference));
    let mut rows = perms(&["sf.test"]);
    let messages = scan(o, refs, None, &mut rows);
    assert_eq!(
        rows[0].dns_a.as_deref(),
        Some(&["!ServFail".to_string()][..])
    );
    assert_eq!(
        rows[0].dns_aaaa.as_deref(),
        Some(&["!ServFail".to_string()][..])
    );
    assert!(rows[0].phash.is_none() && rows[0].ssdeep.is_none());
    assert_eq!(web.connections(), 0, "{messages:?}");
    assert!(
        !messages
            .iter()
            .any(|m| m.contains("pHash") || m.contains("LSH")),
        "{messages:?}"
    );
    assert_eq!(dir.files(), ["chrome"]);
}

/// An LSH reference (ssdeep) with a digest, from a local page.
fn text_reference() -> dnstwist::ReferencePage {
    let page =
        FakeHttp::start(|_| html(&"<p>reference page with enough words to hash</p>".repeat(40)));
    let r = lsh_reference(
        &format!("http://{}/", page.addr),
        LshAlgorithm::Ssdeep,
        &reference_options(),
        &CancelToken::new(),
    )
    .unwrap();
    assert!(r.digest.is_some());
    r
}

#[test]
fn private_target_gets_no_lsh_fetch() {
    // A candidate resolving to 127.0.0.1, where a page listens: the
    // guarded fetch refuses the address (deviation 21), so no connection,
    // no field and one debug line. With allow_private_targets the page is
    // fetched and scored.
    let private =
        FakeHttp::start(|_| html(&"<p>reference page with enough words to hash</p>".repeat(40)));
    let mut table = DnsTable::default();
    zone(&mut table, "evil.test", true, false);
    let dns = FakeDns::start(table);
    let origin = Url::parse(&format!("http://ref.test:{}/", private.addr.port())).unwrap();
    for allow in [false, true] {
        let mut o = options(&dns, 1, &[]);
        o.allow_private_targets = allow;
        o.test_hooks.resolve_map = Some(vec![("evil.test".to_string(), vec![private.addr.ip()])]);
        let mut refs = PageReferences::default();
        refs.lsh = Some((LshAlgorithm::Ssdeep, text_reference()));
        let mut rows = perms(&["evil.test"]);
        let before = private.connections();
        let messages = scan_at(&origin, o, refs, None, &mut rows);
        let lsh_lines = messages.iter().filter(|m| m.starts_with("evil.test LSH: "));
        if allow {
            assert_eq!(rows[0].ssdeep, Some(100), "{messages:?}");
            assert!(private.connections() > before);
            assert_eq!(lsh_lines.count(), 0, "{messages:?}");
        } else {
            assert_eq!(rows[0].ssdeep, None, "{messages:?}");
            assert_eq!(private.connections(), before, "{messages:?}");
            assert_eq!(lsh_lines.count(), 1, "{messages:?}");
        }
    }
}

#[test]
fn lsh_reference_reports_the_page() {
    const BODY: &str = "<p>reference page with enough words to hash</p>";
    let page = FakeHttp::start(|r| match r.target.as_str() {
        "/start?x=1" => HttpReply::Bytes(
            b"HTTP/1.1 302 Found\r\nLocation: /final?y=2\r\nContent-Length: 0\r\n\r\n".to_vec(),
        ),
        "/final?y=2" => html(&BODY.repeat(40)),
        _ => html(""),
    });
    let o = reference_options();
    let start = format!("http://{}/start?x=1", page.addr);
    let r = lsh_reference(&start, LshAlgorithm::Tlsh, &o, &CancelToken::new()).unwrap();
    // The effective URL, cut at its query.
    assert_eq!(r.url, format!("http://{}/final", page.addr));
    assert_eq!(r.content_len, BODY.len() * 40);
    assert!(
        r.digest.as_deref().is_some_and(|d| d.starts_with("T1")),
        "{r:?}"
    );
    // A blank page turns LSH off: no digest.
    let blank = format!("http://{}/blank", page.addr);
    for algorithm in [LshAlgorithm::Ssdeep, LshAlgorithm::Tlsh] {
        let r = lsh_reference(&blank, algorithm, &o, &CancelToken::new()).unwrap();
        assert_eq!((r.content_len, r.digest), (0, None));
    }
}

#[test]
fn probe_browser_uses_the_hook() {
    let _lock = serial();
    let registry = BrowserRegistry::default();
    let mut o = reference_options();
    o.test_hooks.browser_probe = Some(Ok(()));
    assert!(probe_browser(&o, &registry).is_ok());
    o.test_hooks.browser_probe = Some(Err("no Chrome here".into()));
    assert_eq!(
        probe_browser(&o, &registry).unwrap_err().to_string(),
        "no Chrome here"
    );
    // Without the hook, a Chrome that exits at once fails the probe.
    let dir = Scratch::new("probe");
    o.test_hooks.browser_probe = None;
    o.chrome_path = Some(dead_chrome(&dir.0));
    assert!(probe_browser(&o, &registry).is_err());
    assert_eq!(registry.live(), 0);
}

#[test]
fn page_references_default_changes_nothing() {
    let mut table = DnsTable::default();
    zone(&mut table, "one.test", true, false);
    let dns = FakeDns::start(table);
    let web = Arc::new(FakeHttp::start(|_| html(LEFT)));
    let mut rows = perms(&["one.test"]);
    let messages = scan(
        options(&dns, 1, &[("one.test", web.addr)]),
        PageReferences::default(),
        None,
        &mut rows,
    );
    assert_eq!(web.connections(), 0, "{messages:?}");
    assert!(rows[0].phash.is_none() && rows[0].ssdeep.is_none() && rows[0].tlsh.is_none());
}
