//! The dnspython 2.9.2 stub resolver port (Plan 2 Task 3): `Resolver.resolve`,
//! `_Resolution`, `Answer`, `resolve_chaining` and `read_resolv_conf`.
//! Network tests use 127.0.0.1 fakes only; timeouts are kept small.

mod support;

use dnstwist::testing::{
    Answer, AttemptOutcome, CancelToken, NsAddr, Resolution, ResolveError, Resolver, ScanError,
    TransportError, answer_to_list, exchange, exchange_allow_http, parse_resolv_conf,
};
use hickory_proto::op::Message;
use hickory_proto::rr::RecordType;
use serde_json::Value;
use std::collections::BTreeMap;
use std::net::{Ipv6Addr, SocketAddr, SocketAddrV6};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};
use support::fakes::{
    DnsEntry, DnsTable, FakeDns, FakeHttp, HttpReply, Rr, Scenario, ScriptedUdp, dns_reply,
    http_response,
};

// ------------------------------------------------------------- helpers

const T: Duration = Duration::from_millis(200);

fn entry(answer: &[&str]) -> DnsEntry {
    DnsEntry {
        answer: answer.iter().map(|l| Rr::parse(l)).collect(),
        ..DnsEntry::default()
    }
}

fn rcode(code: u8) -> DnsEntry {
    DnsEntry {
        rcode: code,
        ..DnsEntry::default()
    }
}

fn good_server() -> FakeDns {
    FakeDns::start(DnsTable::from_entries([(
        "x.test A",
        entry(&["x.test. 300 IN A 192.0.2.1"]),
    )]))
}

/// A server that never answers anything.
fn silent_server() -> ScriptedUdp {
    ScriptedUdp::start(|_, _, _| {})
}

fn udp(addr: SocketAddr) -> NsAddr {
    NsAddr::Udp(addr)
}

/// A resolver with upstream's settings but test timeouts and no rotation.
fn resolver(servers: Vec<NsAddr>) -> Resolver {
    let mut r = Resolver::with_nameservers(servers);
    r.set_upstream_timeouts(T, 2);
    r.rotate = false;
    r
}

fn a_list(r: &Resolver, name: &str) -> Result<Vec<String>, ResolveError> {
    r.resolve(name, RecordType::A, &CancelToken::new())
        .map(|a| answer_to_list(&a))
}

type Calls = Arc<Mutex<Vec<(NsAddr, bool)>>>;

/// Installs a stub transport: `f(call index, ns, tcp)` decides each
/// attempt's result. Returns the recorded `(ns, tcp)` calls.
fn stub(
    r: &mut Resolver,
    f: impl Fn(usize, &NsAddr, &Message, bool) -> Result<Message, TransportError>
    + Send
    + Sync
    + 'static,
) -> Calls {
    let calls: Calls = Arc::default();
    let seen = calls.clone();
    r.set_exchange(Arc::new(move |ns, query, tcp, _timeout, _cancel| {
        let n = {
            let mut c = seen.lock().unwrap();
            c.push((ns.clone(), tcp));
            c.len() - 1
        };
        f(n, ns, query, tcp)
    }));
    calls
}

type Attempts = Arc<Mutex<Vec<(NsAddr, AttemptOutcome, Instant)>>>;

fn observe(r: &mut Resolver) -> Attempts {
    let attempts: Attempts = Arc::default();
    let seen = attempts.clone();
    r.set_attempt_observer(Arc::new(move |ns, outcome| {
        seen.lock()
            .unwrap()
            .push((ns.clone(), outcome, Instant::now()));
    }));
    attempts
}

fn outcomes(a: &Attempts) -> Vec<(NsAddr, AttemptOutcome)> {
    a.lock()
        .unwrap()
        .iter()
        .map(|(ns, o, _)| (ns.clone(), *o))
        .collect()
}

/// A unique temp file path, removed on drop.
struct TempFile(PathBuf);

impl TempFile {
    fn new(contents: &[u8]) -> TempFile {
        static N: AtomicUsize = AtomicUsize::new(0);
        let path = std::env::temp_dir().join(format!(
            "dnstwist-resolv-{}-{}.conf",
            std::process::id(),
            N.fetch_add(1, Ordering::SeqCst)
        ));
        std::fs::write(&path, contents).unwrap();
        TempFile(path)
    }
}

impl Drop for TempFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

// ------------------------------------------------------------- rcodes

#[test]
fn servfail_and_refused_remove_the_server() {
    for code in [2u8, 5] {
        let bad = FakeDns::start(DnsTable::from_entries([("x.test A", rcode(code))]));
        let good = good_server();
        let r = resolver(vec![udp(bad.addr), udp(good.addr)]);
        assert_eq!(a_list(&r, "x.test").unwrap(), ["192.0.2.1"]);

        // retry_servfail=False: one query, then the server is out of the mix.
        let bad2 = FakeDns::start(DnsTable::from_entries([("x.test A", rcode(code))]));
        let bad3 = FakeDns::start(DnsTable::from_entries([("x.test A", rcode(code))]));
        let r = resolver(vec![udp(bad2.addr), udp(bad3.addr)]);
        // NoNameservers comes from next_nameserver once the list is empty,
        // before any backoff round: one query per server.
        assert_eq!(a_list(&r, "x.test"), Err(ResolveError::NoNameservers));
        assert_eq!(bad2.queries().len(), 1, "rcode {code}");
        assert_eq!(bad3.queries().len(), 1, "rcode {code}");
    }
}

#[test]
fn yxdomain_raises() {
    let yx = FakeDns::start(DnsTable::from_entries([("x.test A", rcode(6))]));
    let good = good_server();
    let r = resolver(vec![udp(yx.addr), udp(good.addr)]);
    assert_eq!(a_list(&r, "x.test"), Err(ResolveError::YxDomain));
    assert!(good.queries().is_empty());
}

#[test]
fn nxdomain_and_noanswer() {
    let server = FakeDns::start(DnsTable::from_entries([
        ("x.test A", entry(&["x.test. 300 IN A 192.0.2.1"])),
        ("x.test AAAA", entry(&[])),
    ]));
    let r = resolver(vec![udp(server.addr)]);
    let cancel = CancelToken::new();
    assert_eq!(
        r.resolve("nope.test", RecordType::A, &cancel).err(),
        Some(ResolveError::NxDomain)
    );
    assert_eq!(
        r.resolve("x.test", RecordType::AAAA, &cancel).err(),
        Some(ResolveError::NoAnswer)
    );
    // A trailing dot and the root name are accepted like dns.name.from_text.
    assert_eq!(a_list(&r, "x.test.").unwrap(), ["192.0.2.1"]);
    // dns.name.from_text raises (LabelTooLong, NameTooLong, EmptyLabel,
    // BadEscape): a DNSException of its own, before any query.
    let long = format!("{}.test", "a".repeat(64));
    let near = ["b".repeat(63), "c".repeat(63), "d".repeat(63)].join(".");
    for bad in [
        long,
        format!("{near}.{}", "e".repeat(62)),
        "a..test".to_string(),
        ".a".to_string(),
        "a\\".to_string(),
        "a\\256".to_string(),
        "a\\25x".to_string(),
    ] {
        assert_eq!(a_list(&r, &bad), Err(ResolveError::BadName), "{bad}");
    }
    // A 255-byte name is still a name: it is queried (and is NXDOMAIN).
    let max = format!("{near}.{}", "e".repeat(61));
    assert_eq!(a_list(&r, &max), Err(ResolveError::NxDomain));
    assert_eq!(
        server
            .queries()
            .iter()
            .filter(|q| q.1.starts_with("bbb"))
            .count(),
        1
    );
}

// ------------------------------------------------------------- timeouts

#[test]
fn silent_server_then_good_one_succeeds() {
    let silent = silent_server();
    let good = good_server();
    let mut r = resolver(vec![udp(silent.addr), udp(good.addr)]);
    let attempts = observe(&mut r);
    let start = Instant::now();
    assert_eq!(a_list(&r, "x.test").unwrap(), ["192.0.2.1"]);
    assert!(start.elapsed() >= T);
    assert_eq!(
        outcomes(&attempts),
        [
            (udp(silent.addr), AttemptOutcome::Timeout),
            (udp(good.addr), AttemptOutcome::Answered),
        ]
    );
}

#[test]
fn all_silent_gives_lifetime_timeout() {
    let (s1, s2) = (silent_server(), silent_server());
    let mut r = resolver(vec![udp(s1.addr), udp(s2.addr)]);
    let attempts = observe(&mut r);
    let lifetime = T * 2;
    assert_eq!(r.lifetime, lifetime);
    let start = Instant::now();
    assert_eq!(a_list(&r, "x.test"), Err(ResolveError::LifetimeTimeout));
    let took = start.elapsed();
    assert!(took >= lifetime, "{took:?}");
    assert!(took <= lifetime + T * 4, "{took:?}");
    // Both servers stay in the mix: every attempt is a timeout.
    let seen = outcomes(&attempts);
    assert_eq!(seen[0], (udp(s1.addr), AttemptOutcome::Timeout));
    assert_eq!(seen[1], (udp(s2.addr), AttemptOutcome::Timeout));
}

#[test]
fn backoff_starts_at_100ms_and_doubles_to_2s() {
    // The state machine alone: one server that always times out.
    let r = resolver(vec![udp("127.0.0.1:9".parse().unwrap())]);
    let mut res = Resolution::new(&r, "x.test", RecordType::A).unwrap();
    res.next_request().unwrap();
    let mut backoffs = Vec::new();
    for _ in 0..8 {
        let (_, tcp, backoff) = res.next_nameserver().unwrap();
        assert!(!tcp);
        backoffs.push(backoff.as_millis());
        let (answer, done) = res.query_result(Err(TransportError::Timeout)).unwrap();
        assert!(answer.is_none() && !done);
    }
    assert_eq!(backoffs, [0, 100, 200, 400, 800, 1600, 2000, 2000]);

    // And resolve() really sleeps it: attempts at ~0, ~0.1 s, ~0.3 s; the
    // next round would start at ~0.7 s, past the 0.6 s lifetime. Maxima are
    // generous (3x) so a loaded machine does not flake.
    let mut r = resolver(vec![udp("127.0.0.1:9".parse().unwrap())]);
    r.lifetime = Duration::from_millis(600);
    stub(&mut r, |_, _, _, _| Err(TransportError::Timeout));
    let attempts = observe(&mut r);
    assert_eq!(a_list(&r, "x.test"), Err(ResolveError::LifetimeTimeout));
    let at: Vec<Instant> = attempts.lock().unwrap().iter().map(|a| a.2).collect();
    assert_eq!(at.len(), 3, "{at:?}");
    let gap1 = at[1] - at[0];
    let gap2 = at[2] - at[1];
    assert!(gap1 >= Duration::from_millis(100) && gap1 < Duration::from_millis(300));
    assert!(gap2 >= Duration::from_millis(200) && gap2 < Duration::from_millis(600));
    assert!(gap2 > gap1, "{gap1:?} {gap2:?}");
}

#[test]
fn timeout_keeps_the_server() {
    let good = good_server();
    let mut r = resolver(vec![udp(good.addr)]);
    let calls = stub(&mut r, |n, ns, q, tcp| {
        if n == 0 {
            Err(TransportError::Timeout)
        } else {
            exchange(ns, q, tcp, T, &CancelToken::new())
        }
    });
    assert_eq!(a_list(&r, "x.test").unwrap(), ["192.0.2.1"]);
    assert_eq!(calls.lock().unwrap().len(), 2);
}

// ------------------------------------------------------------- truncation

#[test]
fn truncation_retries_over_tcp() {
    let server = FakeDns::start(DnsTable::from_entries([(
        "x.test A",
        DnsEntry {
            truncate: true,
            ..entry(&["x.test. 300 IN A 192.0.2.7", "x.test. 300 IN A 192.0.2.8"])
        },
    )]));
    let mut r = resolver(vec![udp(server.addr)]);
    let attempts = observe(&mut r);
    assert_eq!(a_list(&r, "x.test").unwrap(), ["192.0.2.7", "192.0.2.8"]);
    let protos: Vec<String> = server.queries().into_iter().map(|q| q.0).collect();
    assert_eq!(protos, ["udp", "tcp"]);
    assert_eq!(
        outcomes(&attempts),
        [
            (udp(server.addr), AttemptOutcome::Error),
            (udp(server.addr), AttemptOutcome::Answered),
        ]
    );
}

#[test]
fn tcp_truncation_removes_the_server() {
    // dnspython's tcp() never raises Truncated, so the branch is driven
    // through a stub transport (ruling R7).
    let ns = udp("127.0.0.1:9".parse().unwrap());
    let mut r = resolver(vec![ns.clone()]);
    let calls = stub(&mut r, |_, _, _, _| Err(TransportError::Truncated));
    assert_eq!(a_list(&r, "x.test"), Err(ResolveError::NoNameservers));
    assert_eq!(*calls.lock().unwrap(), [(ns.clone(), false), (ns, true)]);
}

// ------------------------------------------------------------- transport errors

#[test]
fn hard_transport_errors_remove_the_server() {
    let errors: [fn() -> TransportError; 4] = [
        || TransportError::Os(std::io::ErrorKind::ConnectionRefused),
        || TransportError::Eof,
        || TransportError::FormError,
        || TransportError::NotImplemented,
    ];
    for make in errors {
        let good = good_server();
        let bad = udp("127.0.0.1:9".parse().unwrap());
        let mut r = resolver(vec![bad.clone()]);
        let calls = stub(&mut r, move |_, _, _, _| Err(make()));
        assert_eq!(a_list(&r, "x.test"), Err(ResolveError::NoNameservers));
        assert_eq!(calls.lock().unwrap().len(), 1, "{:?}", make());

        // With a second server the resolution moves on and succeeds.
        let mut r = resolver(vec![bad.clone(), udp(good.addr)]);
        let bad2 = bad.clone();
        let calls = stub(&mut r, move |_, ns, q, tcp| {
            if *ns == bad2 {
                Err(make())
            } else {
                exchange(ns, q, tcp, T, &CancelToken::new())
            }
        });
        assert_eq!(a_list(&r, "x.test").unwrap(), ["192.0.2.1"]);
        assert_eq!(calls.lock().unwrap().len(), 2);
    }
}

#[test]
fn http_errors_keep_the_server() {
    // Deviation 16: a non-2xx status (ValueError) keeps the DoH server; the
    // second round, after the 100 ms backoff, gets the answer.
    let table = DnsTable::from_entries([("x.test A", entry(&["x.test. 300 IN A 192.0.2.9"]))]);
    let hits = Arc::new(AtomicUsize::new(0));
    let h = hits.clone();
    let http = FakeHttp::start(move |req| {
        if h.fetch_add(1, Ordering::SeqCst) == 0 {
            return HttpReply::Bytes(http_response(503, "Busy", "text/plain", b"busy"));
        }
        let wire = dns_reply(&table, &req.body, true).wire.unwrap();
        HttpReply::Bytes(http_response(200, "OK", "application/dns-message", &wire))
    });
    let url = format!("http://{}/dns-query", http.addr);
    let mut r = resolver(vec![NsAddr::Doh(url.clone())]);
    r.set_exchange(Arc::new(exchange_allow_http));
    let attempts = observe(&mut r);
    assert_eq!(a_list(&r, "x.test").unwrap(), ["192.0.2.9"]);
    assert_eq!(
        outcomes(&attempts),
        [
            (NsAddr::Doh(url.clone()), AttemptOutcome::Error),
            (NsAddr::Doh(url), AttemptOutcome::Answered),
        ]
    );

    // Http(0) (connect or TLS failure) is kept too.
    let good = good_server();
    let mut r = resolver(vec![udp(good.addr)]);
    let calls = stub(&mut r, |n, ns, q, tcp| {
        if n == 0 {
            Err(TransportError::Http(0))
        } else {
            exchange(ns, q, tcp, T, &CancelToken::new())
        }
    });
    assert_eq!(a_list(&r, "x.test").unwrap(), ["192.0.2.1"]);
    assert_eq!(calls.lock().unwrap().len(), 2);
}

// ------------------------------------------------------------- CNAME chains

fn scenario_resolver(scenario: &Scenario) -> (Vec<FakeDns>, Resolver) {
    let fakes = scenario.start_dns();
    let r = resolver(fakes.iter().map(|f| udp(f.addr)).collect());
    (fakes, r)
}

#[test]
fn cname_chains() {
    let (_f, r) = scenario_resolver(&Scenario::load("cname_chain"));
    let cancel = CancelToken::new();
    let answer: Answer = r.resolve("chain.test", RecordType::A, &cancel).unwrap();
    // Out of order, mixed case, two A records for the final owner.
    assert_eq!(answer_to_list(&answer), ["192.0.2.51", "192.0.2.52"]);
    assert_ne!(answer.canonical_name, answer.qname);

    let (_f, r) = scenario_resolver(&Scenario::load("cname_dangling"));
    assert_eq!(a_list(&r, "d1.test"), Err(ResolveError::NoAnswer));

    // ChainTooLong removes the only server: NoNameservers.
    let (f, r) = scenario_resolver(&Scenario::load("cname_loop"));
    assert_eq!(a_list(&r, "loop.test"), Err(ResolveError::NoNameservers));
    assert_eq!(a_list(&r, "self.test"), Err(ResolveError::NoNameservers));
    assert_eq!(f[0].queries().len(), 2, "one attempt each");

    let (_f, r) = scenario_resolver(&Scenario::load("cname_17_hops"));
    assert_eq!(a_list(&r, "h15.test").unwrap(), ["192.0.2.15"]);
    assert_eq!(a_list(&r, "h16.test"), Err(ResolveError::NoNameservers));
    assert_eq!(a_list(&r, "h17.test"), Err(ResolveError::NoNameservers));
}

// ------------------------------------------------------------- rotate

#[test]
fn rotate_shuffles_per_resolution_deterministically_with_seed() {
    let servers: Vec<FakeDns> = (1..=3)
        .map(|i| {
            let line = format!("x.test. 300 IN A 192.0.2.{i}");
            FakeDns::start(DnsTable::from_entries([("x.test A", entry(&[&line]))]))
        })
        .collect();
    let addrs: Vec<NsAddr> = servers.iter().map(|s| udp(s.addr)).collect();
    let run = |rotate: bool, seed: Option<u64>| -> Vec<String> {
        let mut r = resolver(addrs.clone());
        r.rotate = rotate;
        r.shuffle_seed = seed;
        (0..12)
            .map(|_| a_list(&r, "x.test").unwrap().remove(0))
            .collect()
    };
    let a = run(true, Some(7));
    assert_eq!(a, run(true, Some(7)), "same seed, same order");
    let distinct: std::collections::BTreeSet<&String> = a.iter().collect();
    assert!(distinct.len() > 1, "shuffled per resolution: {a:?}");
    assert_ne!(a, run(true, Some(8)));
    assert!(run(false, Some(7)).iter().all(|ip| ip == "192.0.2.1"));
}

// ------------------------------------------------------------- answer_to_list

#[test]
fn answer_to_list_mx() {
    let server = FakeDns::start(DnsTable::from_entries([(
        "x.test MX",
        entry(&[
            "x.test. 300 IN MX 20 b.",
            "x.test. 300 IN MX 10 a.",
            "x.test. 300 IN MX 0 .",
        ]),
    )]));
    let r = resolver(vec![udp(server.addr)]);
    let answer = r
        .resolve("x.test", RecordType::MX, &CancelToken::new())
        .unwrap();
    assert_eq!(answer_to_list(&answer), ["", "a", "b"]);
}

// ------------------------------------------------------------- cancel

#[test]
fn cancel_mid_resolution() {
    // During an attempt.
    let silent = silent_server();
    let mut r = Resolver::with_nameservers(vec![udp(silent.addr)]);
    r.set_upstream_timeouts(Duration::from_secs(2), 2);
    let cancel = CancelToken::new();
    let c = cancel.clone();
    let canceller = thread::spawn(move || {
        thread::sleep(Duration::from_millis(150));
        c.cancel();
        Instant::now()
    });
    let result = r.resolve("x.test", RecordType::A, &cancel);
    let returned = Instant::now();
    let cancelled_at = canceller.join().unwrap();
    assert_eq!(result.err(), Some(ResolveError::Cancelled));
    assert!(returned - cancelled_at < Duration::from_millis(200));

    // During a backoff sleep between rounds.
    let mut r = Resolver::with_nameservers(vec![udp("127.0.0.1:9".parse().unwrap())]);
    r.set_upstream_timeouts(Duration::from_secs(2), 30);
    let calls = Arc::new(AtomicUsize::new(0));
    let (n, cancel) = (calls.clone(), CancelToken::new());
    let c = cancel.clone();
    r.set_exchange(Arc::new(move |_, _, _, _, _| {
        // Three rounds (backoffs 0.1 s, 0.2 s), then cancel during the 0.4 s one.
        if n.fetch_add(1, Ordering::SeqCst) == 2 {
            c.cancel();
        }
        Err(TransportError::Timeout)
    }));
    let start = Instant::now();
    let result = r.resolve("x.test", RecordType::A, &cancel);
    assert_eq!(result.err(), Some(ResolveError::Cancelled));
    assert!(start.elapsed() < Duration::from_millis(300 + 200));
    assert_eq!(calls.load(Ordering::SeqCst), 3);
}

#[test]
fn names_hickory_would_reject_are_still_queried() {
    // valid_fqdn lets a last label start with '-'; dnspython sends it.
    let servfail = FakeDns::start(DnsTable::from_entries([("x.-ab A", rcode(2))]));
    let r = resolver(vec![udp(servfail.addr)]);
    assert_eq!(a_list(&r, "x.-ab"), Err(ResolveError::NoNameservers));
    assert_eq!(servfail.queries().len(), 1);

    let good = FakeDns::start(DnsTable::from_entries([
        ("x.-ab A", entry(&["x.-ab. 300 IN A 192.0.2.3"])),
        ("my!lan.-x A", entry(&["my!lan.-x. 300 IN A 192.0.2.4"])),
        ("a\\.b.test A", entry(&["a\\.b.test. 300 IN A 192.0.2.5"])),
    ]));
    let r = resolver(vec![udp(good.addr)]);
    assert_eq!(a_list(&r, "x.-ab").unwrap(), ["192.0.2.3"]);
    assert_eq!(a_list(&r, "my!lan.-x").unwrap(), ["192.0.2.4"]);
    // Escapes are processed like dns.name.from_text: one label "a.b".
    assert_eq!(a_list(&r, "a\\.b.test").unwrap(), ["192.0.2.5"]);
    assert_eq!(a_list(&r, "a\\046b.test").unwrap(), ["192.0.2.5"]);
}

// ------------------------------------------------------------- resolv.conf

#[test]
fn from_resolv_conf_without_nameservers_is_no_resolvers() {
    for text in [
        "",
        "# nothing\n; here\n",
        "domain example.com\nsearch a b\n",
    ] {
        let file = TempFile::new(text.as_bytes());
        assert_eq!(
            Resolver::from_resolv_conf(&file.0).err(),
            Some(ScanError::NoResolvers),
            "{text:?}"
        );
    }
    let missing = std::env::temp_dir().join("dnstwist-no-such-resolv.conf");
    assert_eq!(
        Resolver::from_resolv_conf(&missing).err(),
        Some(ScanError::NoResolvers)
    );
}

#[test]
fn from_resolv_conf_reads_nameservers_then_applies_upstream_settings() {
    let text = "\
# comment\n\
nameserver 127.0.0.1\n\
nameserver   ::1  # trailing\n\
nameserver fe80::1%1\n\
nameserver https://doh.test/dns-query\n\
nameserver\n\
domain corp.test\n\
search a.test b.test\r\n\
options rotate timeout:7 attempts:5 edns0 ndots:3\n";
    let file = TempFile::new(text.as_bytes());
    let r = Resolver::from_resolv_conf(&file.0).unwrap();
    assert_eq!(
        r.nameservers,
        [
            udp("127.0.0.1:53".parse().unwrap()),
            udp("[::1]:53".parse().unwrap()),
            udp(SocketAddr::V6(SocketAddrV6::new(
                "fe80::1".parse::<Ipv6Addr>().unwrap(),
                53,
                0,
                1
            ))),
            NsAddr::Doh("https://doh.test/dns-query".to_string()),
        ]
    );
    // timeout:7 and rotate are overridden by upstream's settings.
    assert_eq!(r.timeout, Duration::from_millis(2500));
    assert_eq!(r.lifetime, Duration::from_secs(5));
    assert!(r.rotate);
    assert_eq!(r.edns_payload, 1232);
    assert_eq!(r.shuffle_seed, None);

    // read_resolv_conf itself, before upstream's overrides.
    let conf = parse_resolv_conf(text).unwrap();
    assert!(conf.rotate && conf.edns0);
    assert_eq!(conf.timeout, Some(7));
    assert_eq!(conf.ndots, Some(3));
    assert_eq!(conf.search, ["a.test", "b.test"]);
    assert_eq!(conf.domain.as_deref(), Some("corp.test"));

    // The last search wins, and domain clears it again.
    let conf = parse_resolv_conf("search a.test\nsearch b.test\nnameserver 127.0.0.1\n").unwrap();
    assert_eq!(conf.search, ["b.test"]);
    let conf = parse_resolv_conf("search a.test\ndomain c.test\nnameserver 127.0.0.1\n").unwrap();
    assert!(conf.search.is_empty());
}

#[test]
fn from_resolv_conf_rejects_bad_nameservers_and_names() {
    let file = TempFile::new(b"nameserver dns.example\n");
    assert_eq!(
        Resolver::from_resolv_conf(&file.0).err(),
        Some(ScanError::InvalidNameserver("dns.example".to_string()))
    );
    let file = TempFile::new(b"nameserver http://doh.test/q\n");
    assert_eq!(
        Resolver::from_resolv_conf(&file.0).err(),
        Some(ScanError::InvalidNameserver(
            "http://doh.test/q".to_string()
        ))
    );
    // dns.name.from_text raises EmptyLabel (no usable configuration).
    let file = TempFile::new(b"nameserver 127.0.0.1\ndomain a..b\n");
    assert_eq!(
        Resolver::from_resolv_conf(&file.0).err(),
        Some(ScanError::NoResolvers)
    );
}

#[test]
fn resolv_conf_names_follow_dns_name_from_text() {
    let parse = |line: String| parse_resolv_conf(&format!("nameserver 127.0.0.1\n{line}\n"));
    // Accepted by dnspython: only empty labels, long labels or names, and
    // bad escapes raise.
    for ok in [
        "search -corp.example",
        "domain my!lan",
        "domain a\\.b",
        "domain .",
        "domain @",
        "search x.-ab a_b.test *.test",
    ] {
        assert!(parse(ok.to_string()).is_ok(), "{ok}");
    }
    let near = ["b".repeat(63), "c".repeat(63), "d".repeat(63)].join(".");
    assert!(parse(format!("domain {near}.{}", "e".repeat(61))).is_ok());
    for bad in [
        format!("domain {}.x", "a".repeat(64)),
        format!("search ok.test {}.x", "a".repeat(64)),
        format!("domain {near}.{}", "e".repeat(62)),
        "domain a..b".to_string(),
        "search ok.test a..b".to_string(),
        "domain ..".to_string(),
        "domain .a".to_string(),
        "domain a\\".to_string(),
        "domain a\\256".to_string(),
    ] {
        assert_eq!(
            parse(bad.clone()).err(),
            Some(ScanError::NoResolvers),
            "{bad}"
        );
    }
}

#[test]
fn nameserver_acceptance_matches_dnspython() {
    // (text, dnspython 2.9.2 _enrich_nameservers verdict), probed with the
    // pinned venv: "do53", "doh" or "invalid" (ValueError).
    let cases = [
        ("127.0.0.1", "do53"),
        ("::1", "do53"),
        ("fe80::1", "do53"),
        ("fe80::1%1", "do53"),
        ("fe80::1%", "do53"),
        ("::ffff:1.2.3.4", "do53"),
        ("fe80::1%a%b", "invalid"),
        ("1.2.3.4%x", "invalid"),
        ("01.2.3.4", "invalid"),
        ("dns.example", "invalid"),
        ("http://doh.test/q", "invalid"),
        ("https://doh.test/q", "doh"),
        ("HTTPS://doh.test/q", "doh"),
        ("https:foo", "doh"),
        ("https://doh.test:abc/q", "doh"),
        ("https://[::1]/q", "doh"),
        ("https://u@[::1]:8443/q", "doh"),
        ("https://[fe80::1%25en0]/q", "doh"),
        ("https://[fe80::1%en0]/q", "doh"),
        ("https://[v1.x]/q", "doh"),
        ("https://[::1]/q[", "doh"),
        ("https://doh.test/q?x=[", "doh"),
        ("https://[bad", "invalid"),
        ("https://a]b/", "invalid"),
        ("https://[::1]x/q", "invalid"),
        ("https://x[::1]/q", "invalid"),
        ("https://[1.2.3.4]/q", "invalid"),
        ("https://[vz.x]/q", "invalid"),
    ];
    for (text, verdict) in cases {
        let got = match parse_resolv_conf(&format!("nameserver {text}\n")).map(|_| {
            Resolver::from_resolv_conf(&TempFile::new(format!("nameserver {text}\n").as_bytes()).0)
        }) {
            Ok(Ok(r)) => match &r.nameservers[0] {
                NsAddr::Udp(_) => "do53",
                NsAddr::Doh(_) => "doh",
            },
            Ok(Err(ScanError::InvalidNameserver(t))) => {
                assert_eq!(t, text);
                "invalid"
            }
            other => panic!("{text}: {other:?}"),
        };
        assert_eq!(got, verdict, "{text}");
    }
}

// ------------------------------------------------------------- upstream parity

/// Upstream's per-domain DNS steps (dnstwist L1036-1074) over the resolver.
fn upstream_dns(r: &Resolver, domain: &str) -> BTreeMap<String, Vec<String>> {
    let cancel = CancelToken::new();
    let mut out = BTreeMap::new();
    let field = |key: &str, rtype: RecordType, out: &mut BTreeMap<String, Vec<String>>| match r
        .resolve(domain, rtype, &cancel)
    {
        Ok(a) => {
            out.insert(key.to_string(), answer_to_list(&a));
            Ok(true)
        }
        Err(ResolveError::NoNameservers) => {
            out.insert(key.to_string(), vec!["!ServFail".to_string()]);
            Ok(false)
        }
        Err(e) => Err(e),
    };
    let mut nxdomain = false;
    let mut dns_ns = false;
    match field("dns_ns", RecordType::NS, &mut out) {
        Ok(ok) => dns_ns = ok,
        Err(ResolveError::NxDomain) => nxdomain = true,
        Err(_) => {}
    }
    if !nxdomain {
        let _ = field("dns_a", RecordType::A, &mut out);
        let _ = field("dns_aaaa", RecordType::AAAA, &mut out);
    }
    if !nxdomain && dns_ns {
        let _ = field("dns_mx", RecordType::MX, &mut out);
    }
    out
}

#[test]
fn dns_fields_match_upstream_fixtures() {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/golden/scan");
    let mut names: Vec<String> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .filter_map(|n| n.strip_suffix(".json").map(str::to_string))
        .collect();
    names.sort();
    assert!(names.len() >= 20);
    let dir = &dir;
    thread::scope(|s| {
        for name in &names {
            s.spawn(move || {
                let text = std::fs::read_to_string(dir.join(format!("{name}.json"))).unwrap();
                let fixture: Value = serde_json::from_str(&text).unwrap();
                let tunables = &fixture["tunables"];
                let timeout = tunables["REQUEST_TIMEOUT_DNS"].as_f64().unwrap();
                let retries = tunables["REQUEST_RETRIES_DNS"].as_i64().unwrap();
                let scenario = Scenario::load(name);
                // permutations(dns_all=False) keeps only the first item.
                let all = scenario.json["options"]["all"].as_bool().unwrap();
                let fakes = scenario.start_dns();
                let mut r = Resolver::with_nameservers(fakes.iter().map(|f| udp(f.addr)).collect());
                r.set_upstream_timeouts(Duration::from_secs_f64(timeout), retries);
                for row in fixture["rows"].as_array().unwrap() {
                    let domain = row["domain"].as_str().unwrap();
                    let expected: BTreeMap<String, Vec<String>> = row
                        .as_object()
                        .unwrap()
                        .iter()
                        .filter(|(k, _)| k.starts_with("dns_"))
                        .map(|(k, v)| {
                            let list = v.as_array().unwrap();
                            let list = list.iter().map(|x| x.as_str().unwrap().to_string());
                            (k.clone(), list.collect())
                        })
                        .collect();
                    let mut got = upstream_dns(&r, domain);
                    if !all {
                        got.values_mut().for_each(|v| v.truncate(1));
                    }
                    assert_eq!(got, expected, "{name}: {domain}");
                }
            });
        }
    });
}
