//! Registration data (`-w`): RDAP first, then upstream's `Whois` port
//! (deviations 6 and 7), against local fakes only; and the Python
//! `strptime` and regex subsets the WHOIS port relies on, against tables
//! recorded from the pinned Python (`tools/reference/registration_tables.py`).

mod support;

use dnstwist::testing::{
    PyDateTime, TestHooks, brute_datetime, py_strptime, whois_extract, whois_refer,
};
use dnstwist::{CancelToken, Permutation, Registration, SuffixList, Tunables, fill_registration};
use serde_json::Value;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::{Duration, Instant};
use support::fakes::{
    Endpoint, FakeEndpoint, FakeRdap, RdapReply, http_response, latin1, rdap_domain,
};

fn tables() -> Value {
    let path =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/data/registration_tables.json");
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn opt_str(v: &Value) -> Option<String> {
    v.as_str().map(str::to_string)
}

// ------------------------------------------------------------ Python text

#[test]
fn strptime_subset() {
    let t = tables();
    let formats: Vec<String> = t["formats"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f.as_str().unwrap().to_string())
        .collect();
    assert_eq!(formats.len(), 9);
    let mut checked = 0;
    for case in t["strptime"].as_array().unwrap() {
        let input = case["input"].as_str().unwrap();
        for (f, want) in formats.iter().zip(case["formats"].as_array().unwrap()) {
            let got = py_strptime(input, f).map(|d: PyDateTime| {
                serde_json::json!([
                    d.year,
                    d.month,
                    d.day,
                    d.hour,
                    d.minute,
                    d.second,
                    d.utcoffset_us
                ])
            });
            assert_eq!(
                got.as_ref().unwrap_or(&Value::Null),
                want,
                "{input:?} {f:?}"
            );
            checked += 1;
        }
        assert_eq!(
            brute_datetime(input).map(|d| d.ymd()),
            opt_str(&case["brute"]),
            "{input:?}"
        );
    }
    assert!(checked >= 9 * 80, "{checked}");
}

#[test]
fn strptime_rejects_unknown_formats() {
    assert_eq!(py_strptime("2001", "%Y"), None);
}

#[test]
fn whois_extract_matches_python() {
    for case in tables()["extract"].as_array().unwrap() {
        let input = case["input"].as_str().unwrap();
        let (registrar, created) = whois_extract(input);
        assert_eq!(registrar, opt_str(&case["registrar"]), "{input:?}");
        assert_eq!(
            created.map(|d| d.ymd()),
            opt_str(&case["created"]),
            "{input:?}"
        );
    }
}

#[test]
fn whois_refer_matches_python() {
    for case in tables()["refer"].as_array().unwrap() {
        let input = case["input"].as_str().unwrap();
        assert_eq!(whois_refer(input), opt_str(&case["server"]), "{input:?}");
    }
}

// ------------------------------------------------------------ fakes

/// WHOIS fakes: `servers` are the server names, `replies` the
/// `"<server> <query>"` table (latin-1 text).
struct Whois {
    endpoints: Vec<(String, FakeEndpoint)>,
}

impl Whois {
    fn start(servers: &[&str], replies: &[(&str, &str)]) -> Whois {
        let replies: std::collections::BTreeMap<String, Vec<u8>> = replies
            .iter()
            .map(|(k, v)| ((*k).to_string(), latin1(v)))
            .collect();
        let endpoints = servers
            .iter()
            .map(|s| {
                let ep = Endpoint::Whois {
                    server: (*s).to_string(),
                    replies: replies.clone(),
                };
                ((*s).to_string(), FakeEndpoint::start(ep))
            })
            .collect();
        Whois { endpoints }
    }

    fn map(&self) -> Vec<((String, u16), SocketAddr)> {
        self.endpoints
            .iter()
            .map(|(s, ep)| ((s.clone(), 43), ep.addr))
            .collect()
    }

    /// The queries `server` received, one per connection.
    fn queries(&self, server: &str) -> Vec<String> {
        self.endpoints
            .iter()
            .find(|(s, _)| s == server)
            .map(|(_, ep)| ep.received())
            .unwrap_or_default()
    }

    fn total(&self) -> usize {
        self.endpoints
            .iter()
            .map(|(_, ep)| ep.received().len())
            .sum()
    }
}

fn hooks(whois: &Whois, rdap: Option<&FakeRdap>) -> TestHooks {
    TestHooks {
        connect_map: Some(whois.map()),
        rdap_bootstrap_url: rdap.map(|r| r.bootstrap_url.clone()),
        ..TestHooks::default()
    }
}

fn tunables(http: f64) -> Tunables {
    let mut t = Tunables::default();
    t.http_timeout = http;
    t
}

fn lookup(reg: &Registration, domain: &str) -> (Option<String>, Option<String>) {
    reg.lookup(domain, &CancelToken::new())
}

fn some(registrar: &str, created: &str) -> (Option<String>, Option<String>) {
    (Some(registrar.to_string()), Some(created.to_string()))
}

// ------------------------------------------------------------ RDAP

#[test]
fn rdap_first() {
    let whois = Whois::start(
        &["whois.iana.org", "whois.nic.test"],
        &[
            ("whois.iana.org alpha.test", "refer: whois.nic.test\n"),
            (
                "whois.nic.test alpha.test",
                "x\nRegistrar: From Whois\nCreated: 1999-01-01\n",
            ),
        ],
    );
    let rdap = FakeRdap::start(
        &["test"],
        None,
        vec![
            (
                "alpha.test".into(),
                RdapReply::Json(
                    200,
                    rdap_domain(
                        "alpha.test",
                        Some("RDAP Registrar, Inc."),
                        Some("2003-04-05T06:07:08Z"),
                    ),
                ),
            ),
            (
                "only-date.test".into(),
                RdapReply::Json(200, rdap_domain("only-date.test", None, Some("2010-11-12"))),
            ),
        ],
    );
    let reg = Registration::with_hooks(
        &tunables(2.0),
        SuffixList::embedded(),
        &hooks(&whois, Some(&rdap)),
    );
    assert_eq!(
        lookup(&reg, "alpha.test"),
        some("RDAP Registrar, Inc.", "2003-04-05")
    );
    // One field from RDAP is enough: no WHOIS for the other.
    assert_eq!(
        lookup(&reg, "only-date.test"),
        (None, Some("2010-11-12".to_string()))
    );
    assert_eq!(
        whois.total(),
        0,
        "WHOIS must not be asked when RDAP answers"
    );
    let alpha = rdap
        .http
        .requests()
        .into_iter()
        .find(|r| r.target == "/rdap/domain/alpha.test")
        .unwrap();
    assert_eq!(alpha.method, "GET");
    assert_eq!(alpha.header("accept"), Some("application/rdap+json"));
    // The bootstrap is fetched once per Registration.
    assert_eq!(rdap.hits("/dns.json"), 1);
}

#[test]
fn rdap_bootstrap_is_fetched_once_per_run() {
    let whois = Whois::start(&["whois.iana.org"], &[]);
    let names = ["a1.test", "a2.test", "a3.test", "a4.test", "a5.test"];
    let rdap = FakeRdap::start(
        &["test"],
        None,
        names
            .iter()
            .map(|n| {
                let body = rdap_domain(n, Some(&format!("R {n}")), Some("2001-02-03T00:00:00Z"));
                ((*n).to_string(), RdapReply::Json(200, body))
            })
            .collect(),
    );
    let reg = Registration::with_hooks(
        &tunables(2.0),
        SuffixList::embedded(),
        &hooks(&whois, Some(&rdap)),
    );
    let mut rows: Vec<Permutation> = names.iter().map(|n| registered(n)).collect();
    rows.push(Permutation::new("addition", "unregistered.test"));
    fill_registration(&mut rows, &reg, &CancelToken::new(), 4);
    for row in &rows[..5] {
        assert_eq!(row.whois_registrar, Some(format!("R {}", row.domain)));
        assert_eq!(row.whois_created.as_deref(), Some("2001-02-03"));
    }
    // Unregistered rows are not looked up.
    assert!(rows[5].whois_registrar.is_none() && rows[5].whois_created.is_none());
    assert_eq!(rdap.hits("/rdap/domain/unregistered.test"), 0);
    assert_eq!(rdap.hits("/dns.json"), 1);
    assert_eq!(whois.total(), 0);
}

#[test]
fn rdap_failure_falls_back_to_whois() {
    let cases: Vec<(&str, RdapReply)> = vec![
        ("e500.test", RdapReply::Json(500, rdap_domain("e500.test", Some("No"), None))),
        ("badjson.test", RdapReply::Json(200, "{not json".to_string())),
        ("empty.test", RdapReply::Json(200, rdap_domain("empty.test", None, None))),
        ("wrongname.test", RdapReply::Json(200, rdap_domain("other.test", Some("No"), None))),
        (
            "redirect.test",
            RdapReply::Raw(
                b"HTTP/1.1 302 Found\r\nlocation: /rdap/domain/alpha.test\r\ncontent-length: 0\r\nconnection: close\r\n\r\n"
                    .to_vec(),
            ),
        ),
        (
            "huge.test",
            RdapReply::Json(200, format!("{{\"pad\":\"{}\"}}", "x".repeat(600 * 1024))),
        ),
        ("silent.test", RdapReply::Silent),
        ("notfound.test", RdapReply::Json(404, r#"{"errorCode":404}"#.to_string())),
    ];
    let mut replies = Vec::new();
    for (name, _) in &cases {
        replies.push((
            format!("whois.iana.org {name}"),
            "refer: whois.nic.test\n".to_string(),
        ));
        replies.push((
            format!("whois.nic.test {name}"),
            format!("x\nRegistrar: Whois {name}\nCreation Date: 2002-03-04\n"),
        ));
    }
    let replies_ref: Vec<(&str, &str)> = replies
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();
    let whois = Whois::start(&["whois.iana.org", "whois.nic.test"], &replies_ref);
    let mut domains: Vec<(String, RdapReply)> = cases
        .iter()
        .map(|(n, r)| ((*n).to_string(), r.clone()))
        .collect();
    domains.push((
        "alpha.test".into(),
        RdapReply::Json(
            200,
            rdap_domain("alpha.test", Some("Redirected"), Some("2001-01-01")),
        ),
    ));
    let rdap = FakeRdap::start(&["test"], None, domains);
    let reg = Registration::with_hooks(
        &tunables(0.5),
        SuffixList::embedded(),
        &hooks(&whois, Some(&rdap)),
    );
    for (name, _) in &cases {
        let start = Instant::now();
        assert_eq!(
            lookup(&reg, name),
            some(&format!("Whois {name}"), "2002-03-04"),
            "{name}"
        );
        // The silent server is given up on (4 x http_timeout at most).
        assert!(start.elapsed() < Duration::from_secs(3), "{name}");
    }
    // Redirects are not followed.
    assert_eq!(rdap.hits("/rdap/domain/alpha.test"), 0);
}

#[test]
fn rdap_without_service_or_bootstrap_uses_whois() {
    let whois = Whois::start(
        &["whois.iana.org", "whois.nic.example"],
        &[
            ("whois.iana.org a.example", "refer: whois.nic.example\n"),
            (
                "whois.nic.example a.example",
                "x\nRegistrar: Example NIC\nCreated: 2005-06-07\n",
            ),
        ],
    );
    // The bootstrap knows only `test`.
    let rdap = FakeRdap::start(&["test"], None, vec![]);
    let reg = Registration::with_hooks(
        &tunables(1.0),
        SuffixList::embedded(),
        &hooks(&whois, Some(&rdap)),
    );
    assert_eq!(lookup(&reg, "a.example"), some("Example NIC", "2005-06-07"));
    assert_eq!(rdap.http.requests().len(), 1, "only the bootstrap");

    // A bootstrap that fails to load disables RDAP for the run.
    for broken in [
        RdapReply::Json(500, "{}".to_string()),
        RdapReply::Json(200, "[]".to_string()),
        RdapReply::Raw(http_response(
            200,
            "OK",
            "application/json",
            b"{\"services\": 5}",
        )),
    ] {
        let rdap = FakeRdap::start(&["example"], Some(broken), vec![]);
        let reg = Registration::with_hooks(
            &tunables(1.0),
            SuffixList::embedded(),
            &hooks(&whois, Some(&rdap)),
        );
        assert_eq!(lookup(&reg, "a.example"), some("Example NIC", "2005-06-07"));
        assert_eq!(lookup(&reg, "a.example"), some("Example NIC", "2005-06-07"));
        assert_eq!(rdap.hits("/dns.json"), 1);
    }

    // Under test hooks without a bootstrap URL, RDAP is off (never IANA).
    let reg =
        Registration::with_hooks(&tunables(1.0), SuffixList::embedded(), &hooks(&whois, None));
    assert_eq!(lookup(&reg, "a.example"), some("Example NIC", "2005-06-07"));
}

// ------------------------------------------------------------ WHOIS

fn registered(domain: &str) -> Permutation {
    let mut p = Permutation::new("addition", domain);
    p.dns_ns = Some(vec![format!("ns.{domain}")]);
    p
}

/// RDAP off: a bootstrap without the TLD.
fn no_rdap() -> FakeRdap {
    FakeRdap::start(&["invalid"], None, vec![])
}

#[test]
fn whois_referral_cap_8() {
    // whois.iana.org -> r1 -> ... -> rN; rN answers with data.
    let chain = |n: usize, domain: &str| -> Vec<(String, String)> {
        let mut replies = Vec::new();
        let mut from = "whois.iana.org".to_string();
        for i in 1..=n {
            let to = format!("r{i}.whois.test");
            replies.push((format!("{from} {domain}"), format!("refer: {to}\n")));
            from = to;
        }
        replies.push((
            format!("{from} {domain}"),
            "x\nRegistrar: End Of Chain\nCreated: 2001-02-03\n".to_string(),
        ));
        replies
    };
    let mut replies = chain(8, "eight.test");
    replies.extend(chain(9, "nine.test"));
    let replies_ref: Vec<(&str, &str)> = replies
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();
    let mut servers = vec!["whois.iana.org".to_string()];
    servers.extend((1..=9).map(|i| format!("r{i}.whois.test")));
    let servers_ref: Vec<&str> = servers.iter().map(String::as_str).collect();
    let whois = Whois::start(&servers_ref, &replies_ref);
    let rdap = no_rdap();
    let reg = Registration::with_hooks(
        &tunables(1.0),
        SuffixList::embedded(),
        &hooks(&whois, Some(&rdap)),
    );

    // Eight referrals are followed.
    assert_eq!(
        lookup(&reg, "eight.test"),
        some("End Of Chain", "2001-02-03")
    );
    // A ninth is not: the lookup fails, as upstream's endless recursion
    // ends in an error, after 1 + 8 connections.
    let reg = Registration::with_hooks(
        &tunables(1.0),
        SuffixList::embedded(),
        &hooks(&whois, Some(&rdap)),
    );
    assert_eq!(lookup(&reg, "nine.test"), (None, None));
    let nine: usize = servers
        .iter()
        .map(|s| {
            whois
                .queries(s)
                .iter()
                .filter(|q| *q == "nine.test")
                .count()
        })
        .sum();
    assert_eq!(nine, 9);
    assert!(whois.queries("r9.whois.test").is_empty());

    // A server that refers to itself stops the same way.
    let whois = Whois::start(
        &["whois.iana.org", "loop.whois.test"],
        &[
            ("whois.iana.org l.test", "refer: loop.whois.test\n"),
            (
                "loop.whois.test l.test",
                "Registrar: x\nrefer: loop.whois.test\n",
            ),
        ],
    );
    let reg = Registration::with_hooks(
        &tunables(1.0),
        SuffixList::embedded(),
        &hooks(&whois, Some(&rdap)),
    );
    assert_eq!(lookup(&reg, "l.test"), (None, None));
    assert_eq!(whois.queries("loop.whois.test").len(), 8);
}

#[test]
fn whois_server_cache_is_per_registration() {
    // The first lookup for `.test` asks IANA; the referral server is then
    // remembered for the TLD, as upstream's whois_tld does.
    let whois = Whois::start(
        &["whois.iana.org", "whois.nic.test"],
        &[
            ("whois.iana.org a.test", "refer: whois.nic.test\n"),
            ("whois.iana.org b.test", "refer: whois.nic.test\n"),
            ("whois.nic.test a.test", "x\nRegistrar: A\n"),
            ("whois.nic.test b.test", "x\nRegistrar: B\n"),
        ],
    );
    let rdap = no_rdap();
    let reg = Registration::with_hooks(
        &tunables(1.0),
        SuffixList::embedded(),
        &hooks(&whois, Some(&rdap)),
    );
    assert_eq!(lookup(&reg, "a.test").0.as_deref(), Some("A"));
    assert_eq!(lookup(&reg, "b.test").0.as_deref(), Some("B"));
    assert_eq!(whois.queries("whois.iana.org"), ["a.test"]);
    // A new Registration starts from upstream's table again.
    let reg = Registration::with_hooks(
        &tunables(1.0),
        SuffixList::embedded(),
        &hooks(&whois, Some(&rdap)),
    );
    assert_eq!(lookup(&reg, "b.test").0.as_deref(), Some("B"));
    assert_eq!(whois.queries("whois.iana.org"), ["a.test", "b.test"]);
}

#[test]
fn whois_builtin_table_and_hostile_replies() {
    let mut big = "Registrar: Big\n".to_string();
    big.push_str(&"y".repeat(1_000_000));
    let whois = Whois::start(
        &["whois.verisign-grs.com"],
        &[
            // straight to the built-in server for .com, no IANA
            (
                "whois.verisign-grs.com caf.com",
                "x\nRegistrar: Caf\u{e9} \u{ff}Ltd\nCreated: 2001-02-03\n",
            ),
            ("whois.verisign-grs.com big.com", &big),
        ],
    );
    let rdap = no_rdap();
    let reg = Registration::with_hooks(
        &tunables(1.0),
        SuffixList::embedded(),
        &hooks(&whois, Some(&rdap)),
    );
    // Undecodable bytes are dropped (utf-8, errors='ignore').
    assert_eq!(lookup(&reg, "caf.com"), some("Caf Ltd", "2001-02-03"));
    // 1 MB without a newline: read, nothing matched after the first line.
    assert_eq!(lookup(&reg, "big.com"), (None, None));
    // An unmapped server (connection refused): no data.
    assert_eq!(lookup(&reg, "x.net"), (None, None));
}

#[test]
fn whois_silent_server_times_out_and_cancel_is_prompt() {
    let silent =
        support::fakes::ScriptedTcp::start(
            |_conn, stopper| {
                while !stopper.sleep(Duration::from_millis(50)) {}
            },
        );
    let rdap = no_rdap();
    let hooks = TestHooks {
        connect_map: Some(vec![(
            ("whois.verisign-grs.com".to_string(), 43),
            silent.addr,
        )]),
        rdap_bootstrap_url: Some(rdap.bootstrap_url.clone()),
        ..TestHooks::default()
    };
    let reg = Registration::with_hooks(&tunables(1.0), SuffixList::embedded(), &hooks);
    // Whois.TIMEOUT is 2.0 s: a silent server gives an empty reply.
    let start = Instant::now();
    assert_eq!(lookup(&reg, "quiet.com"), (None, None));
    let took = start.elapsed();
    assert!(
        took >= Duration::from_millis(1900) && took < Duration::from_secs(4),
        "{took:?}"
    );

    let cancel = CancelToken::new();
    let c = cancel.clone();
    let t = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(300));
        c.cancel();
        Instant::now()
    });
    let mut rows = vec![registered("quiet.com"), registered("quiet2.com")];
    fill_registration(&mut rows, &reg, &cancel, 2);
    let cancelled_at = t.join().unwrap();
    assert!(cancelled_at.elapsed() < Duration::from_millis(500));
    assert!(rows.iter().all(|r| r.whois_registrar.is_none()));
}

#[test]
fn psl_file_changes_whois_query() {
    let whois = Whois::start(
        &["whois.iana.org", "whois.nic.b.test"],
        &[
            ("whois.iana.org a.b.test", "refer: whois.nic.b.test\n"),
            ("whois.nic.b.test a.b.test", "x\nRegistrar: Under b.test\n"),
            ("whois.iana.org b.test", "x\nRegistrar: Plain b.test\n"),
        ],
    );
    let rdap = no_rdap();
    let row = || vec![registered("www.a.b.test")];

    // Embedded list: `test` is not a public suffix here, so the
    // registrable name is `b.test`.
    let reg = Registration::with_hooks(
        &tunables(1.0),
        SuffixList::embedded(),
        &hooks(&whois, Some(&rdap)),
    );
    let mut rows = row();
    fill_registration(&mut rows, &reg, &CancelToken::new(), 1);
    assert_eq!(rows[0].whois_registrar.as_deref(), Some("Plain b.test"));

    // --psl-file with `b.test` as a suffix: the query is `a.b.test`.
    let psl = SuffixList::parse("b.test\n");
    let reg = Registration::with_hooks(&tunables(1.0), &psl, &hooks(&whois, Some(&rdap)));
    let mut rows = row();
    fill_registration(&mut rows, &reg, &CancelToken::new(), 1);
    assert_eq!(rows[0].whois_registrar.as_deref(), Some("Under b.test"));
    assert_eq!(whois.queries("whois.iana.org"), ["b.test", "a.b.test"]);
}

// ------------------------------------------------------------ fix round 1

/// Counts how many requests a handler is serving at once.
#[derive(Clone, Default)]
struct Concurrency {
    now: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    max: std::sync::Arc<std::sync::atomic::AtomicUsize>,
}

impl Concurrency {
    fn enter(&self) {
        use std::sync::atomic::Ordering::SeqCst;
        let n = self.now.fetch_add(1, SeqCst) + 1;
        self.max.fetch_max(n, SeqCst);
    }

    fn leave(&self) {
        self.now.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
    }

    fn max(&self) -> usize {
        self.max.load(std::sync::atomic::Ordering::SeqCst)
    }
}

#[test]
fn whois_runs_at_most_four_at_once() {
    use std::io::{Read, Write};
    let seen = Concurrency::default();
    let s = seen.clone();
    let server = support::fakes::ScriptedTcp::start(move |mut conn, _stopper| {
        s.enter();
        let mut buf = [0u8; 256];
        let _ = conn.read(&mut buf);
        std::thread::sleep(Duration::from_millis(150));
        let _ = conn.write_all(b"x\nRegistrar: Slow Registry\n");
        s.leave();
    });
    let rdap = no_rdap();
    let hooks = TestHooks {
        connect_map: Some(vec![(
            ("whois.verisign-grs.com".to_string(), 43),
            server.addr,
        )]),
        rdap_bootstrap_url: Some(rdap.bootstrap_url.clone()),
        ..TestHooks::default()
    };
    let reg = Registration::with_hooks(&tunables(1.0), SuffixList::embedded(), &hooks);
    let mut rows: Vec<Permutation> = (0..12).map(|i| registered(&format!("d{i}.com"))).collect();
    fill_registration(&mut rows, &reg, &CancelToken::new(), 8);
    assert!(
        rows.iter()
            .all(|r| r.whois_registrar.as_deref() == Some("Slow Registry"))
    );
    assert_eq!(dnstwist::MAX_WHOIS_AT_ONCE, 4);
    let max = seen.max();
    assert!((2..=4).contains(&max), "{max} WHOIS connections at once");
}

#[test]
fn rdap_uses_every_thread() {
    use support::fakes::{FakeHttp, HttpReply};
    let seen = Concurrency::default();
    let s = seen.clone();
    let base = std::sync::Arc::new(std::sync::Mutex::new(String::new()));
    let b = base.clone();
    let http = FakeHttp::start(move |req| {
        if req.target == "/dns.json" {
            let body = serde_json::json!({
                "services": [[["com"], [format!("{}/rdap/", b.lock().unwrap())]]]
            })
            .to_string();
            return HttpReply::Bytes(http_response(
                200,
                "OK",
                "application/json",
                body.as_bytes(),
            ));
        }
        s.enter();
        std::thread::sleep(Duration::from_millis(150));
        s.leave();
        let name = req.target.trim_start_matches("/rdap/domain/");
        let body = rdap_domain(name, Some("Fast"), None);
        HttpReply::Bytes(http_response(
            200,
            "OK",
            "application/rdap+json",
            body.as_bytes(),
        ))
    });
    *base.lock().unwrap() = format!("http://{}", http.addr);
    let whois = Whois::start(&["whois.verisign-grs.com"], &[]);
    let hooks = TestHooks {
        connect_map: Some(whois.map()),
        rdap_bootstrap_url: Some(format!("http://{}/dns.json", http.addr)),
        ..TestHooks::default()
    };
    let reg = Registration::with_hooks(&tunables(2.0), SuffixList::embedded(), &hooks);
    let mut rows: Vec<Permutation> = (0..12).map(|i| registered(&format!("d{i}.com"))).collect();
    fill_registration(&mut rows, &reg, &CancelToken::new(), 8);
    assert!(
        rows.iter()
            .all(|r| r.whois_registrar.as_deref() == Some("Fast"))
    );
    assert!(seen.max() > 4, "{} RDAP requests at once", seen.max());
    assert_eq!(whois.total(), 0);
}

#[test]
fn whois_reads_the_first_mib_of_a_huge_reply() {
    const MIB: usize = 1024 * 1024;
    let mut early = String::from("x\nRegistrar: Early\nCreated: 2001-02-03\n");
    early.push_str(&"y".repeat(2 * MIB));
    let mut late = String::from("x\n");
    late.push_str(&"y".repeat(MIB));
    late.push_str("\nRegistrar: Late\n");
    let whois = Whois::start(
        &["whois.verisign-grs.com"],
        &[
            ("whois.verisign-grs.com early.com", &early),
            ("whois.verisign-grs.com late.com", &late),
        ],
    );
    let rdap = no_rdap();
    let reg = Registration::with_hooks(
        &tunables(1.0),
        SuffixList::embedded(),
        &hooks(&whois, Some(&rdap)),
    );
    // Parsed, not dropped: the data in the first MiB is used ...
    assert_eq!(lookup(&reg, "early.com"), some("Early", "2001-02-03"));
    // ... and nothing past it is read.
    assert_eq!(lookup(&reg, "late.com"), (None, None));
}

#[test]
fn a_slow_bootstrap_does_not_block_a_cancelled_lookup() {
    // One lookup fetches a bootstrap that never answers; another, whose
    // token is cancelled meanwhile, returns at once instead of waiting
    // for that fetch, and does not fetch the bootstrap a second time.
    let rdap = FakeRdap::start(&["com"], Some(RdapReply::Silent), vec![]);
    let whois = Whois::start(&["whois.verisign-grs.com"], &[]);
    let reg = std::sync::Arc::new(Registration::with_hooks(
        &tunables(1.0),
        SuffixList::embedded(),
        &hooks(&whois, Some(&rdap)),
    ));
    let r = reg.clone();
    let fetcher = std::thread::spawn(move || r.lookup("a.com", &CancelToken::new()));
    std::thread::sleep(Duration::from_millis(200));
    let cancel = CancelToken::new();
    let c = cancel.clone();
    let start = Instant::now();
    let canceller = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(200));
        c.cancel();
    });
    assert_eq!(reg.lookup("b.com", &cancel), (None, None));
    let waited = start.elapsed();
    assert!(waited < Duration::from_millis(600), "{waited:?}");
    assert!(!fetcher.is_finished(), "the fetch is still running");
    canceller.join().unwrap();
    let _ = fetcher.join().unwrap();
    assert_eq!(rdap.hits("/dns.json"), 1);
}
