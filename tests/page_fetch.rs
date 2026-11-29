//! The page fetch: `http_get`, the port of one `urllib.request.urlopen`
//! exchange (`http.client` underneath), against the page fakes and
//! upstream's `UrlOpener` goldens (`tests/golden/page`, written by
//! `tools/reference/golden.py --page-only`).

mod support;

use dnstwist::testing::{
    CancelToken, FetchError, Hop, Proxies, TestHooks, errno_text, gai_reason, http_get, http_open,
};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::io::{ErrorKind, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, TcpListener, TcpStream};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};
use support::fakes::{ConnectFakes, Scenario, page_scenarios};

/// The page goldens record macOS's getaddrinfo text for `EAI_NONAME`.
const MACOS_EAI_NONAME: &str = "[Errno 8] nodename nor servname provided, or not known";
const UA: &str = "Mozilla/5.0 (dnstwist-rust page test)";
const LOOPBACK: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);
const METADATA: IpAddr = IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254));

fn b64(s: &str) -> Vec<u8> {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = Vec::new();
    let mut acc = 0u32;
    let mut bits = 0;
    for &c in s.as_bytes().iter().filter(|&&c| c != b'=') {
        let v = ALPHABET.iter().position(|&a| a == c).unwrap() as u32;
        acc = (acc << 6) | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    out
}

fn golden(name: &str) -> Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/golden/page")
        .join(format!("{name}.json"));
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

/// `UrlOpener`'s request headers (L276-283) for the harness's
/// `headers={'user-agent': ua}`.
fn upstream_headers(ua: &str) -> Vec<(String, String)> {
    [
        (
            "accept",
            "text/html,application/xhtml+xml,application/xml;q=0.9",
        ),
        ("accept-encoding", "gzip,identity"),
        ("accept-language", "en-GB,en-US;q=0.9,en;q=0.8"),
        ("user-agent", ua),
    ]
    .iter()
    .map(|(k, v)| (k.to_string(), v.to_string()))
    .collect()
}

fn hop(url: &str, verify: bool, guarded: bool, proxy: Option<&str>) -> Hop {
    Hop {
        url: url.to_string(),
        headers: upstream_headers(UA),
        verify,
        guarded,
        proxy: proxy.map(str::to_string),
    }
}

fn connect_hooks(fakes: &ConnectFakes) -> TestHooks {
    TestHooks {
        connect_map: Some(fakes.map.clone()),
        ..TestHooks::default()
    }
}

/// The golden's error text with this platform's getaddrinfo text.
fn platform_text(text: &str) -> String {
    text.replace(MACOS_EAI_NONAME, &gai_reason(libc::EAI_NONAME))
}

/// The golden's `requests`, decoded.
fn golden_requests(g: &Value) -> BTreeMap<String, Vec<Vec<u8>>> {
    g["requests"]
        .as_object()
        .unwrap()
        .iter()
        .map(|(k, v)| {
            let conns = v.as_array().unwrap();
            (
                k.clone(),
                conns.iter().map(|c| b64(c.as_str().unwrap())).collect(),
            )
        })
        .collect()
}

/// Waits (up to 3 s) until the fakes have recorded `want`, then compares.
fn assert_requests(name: &str, fakes: &ConnectFakes, want: &BTreeMap<String, Vec<Vec<u8>>>) {
    let deadline = Instant::now() + Duration::from_secs(3);
    let mut got = fakes.requests();
    while &got != want && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(20));
        got = fakes.requests();
    }
    assert_eq!(&got, want, "{name}: raw requests");
}

/// The scenarios a single request answers: no redirect, meta refresh, gzip
/// or proxy (those are `fetch_page`'s).
fn single_response(name: &str) -> bool {
    !["page_redirect_", "page_meta_", "page_gzip_", "page_proxy_"]
        .iter()
        .any(|p| name.starts_with(p))
}

#[test]
fn single_responses_match_upstream() {
    let names: Vec<String> = page_scenarios()
        .into_iter()
        .filter(|n| single_response(n))
        .collect();
    assert_eq!(names.len(), 18, "{names:?}");
    for name in &names {
        let sc = Scenario::load(name);
        let g = golden(name);
        let fakes = sc.start_connect();
        let hooks = connect_hooks(&fakes);
        let url = sc.json["url"].as_str().unwrap();
        let verify = sc.json["verify"].as_bool().unwrap();
        assert_eq!(sc.json["useragent"], UA);
        let timeout = Duration::from_secs_f64(g["timeout"].as_f64().unwrap());
        let result = http_get(
            &hop(url, verify, true, None),
            timeout,
            &hooks,
            &CancelToken::new(),
        );
        let deviation = sc.json.get("deviation").and_then(Value::as_u64);
        match (g.get("error").and_then(Value::as_str), result) {
            // deviation 22: rustls's text inside urllib's wrapper
            (Some(_), Err(FetchError::Url(reason))) if deviation == Some(22) => {
                assert!(
                    reason.starts_with("invalid peer certificate: "),
                    "{name}: {reason}"
                );
            }
            (Some(want), Ok(r)) => {
                // `HTTPErrorProcessor` raises for these (fetch_page's job)
                assert!(!(200..300).contains(&r.code), "{name}: {}", r.code);
                assert_eq!(
                    format!("HTTP Error {}: {}", r.code, r.reason),
                    want,
                    "{name}"
                );
            }
            (Some(want), Err(e)) => {
                assert_eq!(deviation, None, "{name}");
                assert_eq!(e.to_string(), platform_text(want), "{name}");
            }
            (None, Ok(r)) => {
                assert_eq!(r.code, g["code"].as_u64().unwrap() as u16, "{name}");
                assert_eq!(r.reason, g["reason"].as_str().unwrap(), "{name}");
                assert_eq!(r.body, b64(g["content_b64"].as_str().unwrap()), "{name}");
            }
            (None, Err(e)) => panic!("{name}: {e}"),
        }
        assert_requests(name, &fakes, &golden_requests(&g));
    }
}

/// The proxy scenarios through `http_get` with the proxy `ProxyHandler`
/// picks: absolute-form for `http`, `CONNECT` and TLS for `https`, and no
/// proxy for a bypassed host.
#[test]
fn proxy_requests_match_upstream() {
    for name in ["page_proxy_http", "page_proxy_https", "page_proxy_no"] {
        let sc = Scenario::load(name);
        let g = golden(name);
        let fakes = sc.start_connect();
        let entries: Vec<(String, String)> = sc.json["proxies"]
            .as_object()
            .unwrap()
            .iter()
            .map(|(k, v)| (k.clone(), v.as_str().unwrap().to_string()))
            .collect();
        let proxies = Proxies::system(&TestHooks {
            proxies: Some(entries),
            ..TestHooks::default()
        });
        let url = sc.json["url"].as_str().unwrap();
        let (scheme, rest) = url.split_once("://").unwrap();
        let host = rest.split('/').next().unwrap();
        let proxy = proxies.for_url(scheme, host);
        assert_eq!(proxy.is_none(), name == "page_proxy_no", "{name}");
        let verify = sc.json["verify"].as_bool().unwrap();
        let r = http_get(
            &hop(url, verify, true, proxy),
            Duration::from_secs(1),
            &connect_hooks(&fakes),
            &CancelToken::new(),
        )
        .unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!((r.code, r.reason.as_str()), (200, "OK"), "{name}");
        assert_eq!(r.body, b64(g["content_b64"].as_str().unwrap()), "{name}");
        assert_requests(name, &fakes, &golden_requests(&g));
    }
}

/// Records each request head it receives (one per connection); answers
/// `CONNECT` with a 407 and anything else with a 200.
struct Capture {
    port: u16,
    heads: Arc<Mutex<Vec<Vec<u8>>>>,
    stop: Arc<AtomicBool>,
}

impl Capture {
    fn start() -> Capture {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        listener.set_nonblocking(true).unwrap();
        let port = listener.local_addr().unwrap().port();
        let heads = Arc::new(Mutex::new(Vec::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let (h, s) = (heads.clone(), stop.clone());
        thread::spawn(move || {
            while !s.load(Ordering::Relaxed) {
                let Ok((mut tcp, _)) = listener.accept() else {
                    thread::sleep(Duration::from_millis(10));
                    continue;
                };
                tcp.set_nonblocking(false).unwrap();
                let head = read_head(&mut tcp);
                let reply: &[u8] = if head.starts_with(b"CONNECT") {
                    b"HTTP/1.1 407 Auth Needed\r\n\r\n"
                } else {
                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
                };
                h.lock().unwrap().push(head);
                let _ = tcp.write_all(reply);
            }
        });
        Capture { port, heads, stop }
    }

    fn take(&self) -> Vec<Vec<u8>> {
        std::mem::take(&mut self.heads.lock().unwrap())
    }
}

impl Drop for Capture {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
    }
}

fn read_head(tcp: &mut TcpStream) -> Vec<u8> {
    tcp.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    let mut head = Vec::new();
    let mut buf = [0u8; 4096];
    while !head.windows(4).any(|w| w == b"\r\n\r\n") {
        match tcp.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => head.extend_from_slice(&buf[..n]),
        }
    }
    head
}

/// Request bytes recorded from CPython 3.12.16 `urllib.request` (an opener
/// with a `ProxyHandler` and an unverified `HTTPSHandler`) against the same
/// capturing server: header capitalisation and order, the default
/// `Accept-Encoding: identity` and `User-Agent`, `Host` with its port,
/// caller-given `Host` and `Connection`, the absolute-form target keeping
/// the fragment, `Proxy-Authorization` (unquoted user and password), and
/// `CONNECT` with it and without.
#[test]
fn request_shapes_match_cpython() {
    let cap = Capture::start();
    let p = cap.port;
    let hooks = TestHooks::default();
    let t = Duration::from_secs(2);
    let get = |url: &str, headers: &[(&str, &str)], proxy: Option<String>| {
        let hop = Hop {
            url: url.to_string(),
            headers: headers
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
            verify: false,
            guarded: false,
            proxy,
        };
        let result = http_get(&hop, t, &hooks, &CancelToken::new());
        (result.map(|r| (r.code, r.body)), cap.take())
    };
    let ok = Ok((200, b"ok".to_vec()));

    let got = get(
        &format!("http://127.0.0.1:{p}/p?q=1#frag"),
        &[("user-agent", "UA")],
        None,
    );
    let want = format!(
        "GET /p?q=1 HTTP/1.1\r\nAccept-Encoding: identity\r\nHost: 127.0.0.1:{p}\r\n\
         User-Agent: UA\r\nConnection: close\r\n\r\n"
    );
    assert_eq!(got, (ok.clone(), vec![want.into_bytes()]));

    let got = get(&format!("http://127.0.0.1:{p}/p"), &[("x-one", "1")], None);
    let want = format!(
        "GET /p HTTP/1.1\r\nAccept-Encoding: identity\r\nHost: 127.0.0.1:{p}\r\n\
         User-Agent: Python-urllib/3.12\r\nX-One: 1\r\nConnection: close\r\n\r\n"
    );
    assert_eq!(got, (ok.clone(), vec![want.into_bytes()]));

    let got = get(
        "http://www.example.test:8080/a#f",
        &[("user-agent", "UA"), ("accept-encoding", "gzip")],
        Some(format!("http://u%41:p%40ss@127.0.0.1:{p}")),
    );
    let want = "GET http://www.example.test:8080/a#f HTTP/1.1\r\nHost: www.example.test:8080\r\n\
                User-Agent: UA\r\nAccept-Encoding: gzip\r\n\
                Proxy-Authorization: Basic dUE6cEBzcw==\r\nConnection: close\r\n\r\n";
    assert_eq!(got, (ok.clone(), vec![want.as_bytes().to_vec()]));

    let got = get(
        "https://secure.test:8443/a",
        &[("user-agent", "UA")],
        Some(format!("http://u:p@127.0.0.1:{p}")),
    );
    let want = "CONNECT secure.test:8443 HTTP/1.1\r\nProxy-Authorization: Basic dTpw\r\n\
                Host: secure.test:8443\r\n\r\n";
    let refused = Err(FetchError::Url(
        "Tunnel connection failed: 407 Auth Needed".to_string(),
    ));
    assert_eq!(got, (refused.clone(), vec![want.as_bytes().to_vec()]));

    let got = get(
        "https://secure.test/a",
        &[("user-agent", "UA")],
        Some(format!("127.0.0.1:{p}")),
    );
    let want = "CONNECT secure.test:443 HTTP/1.1\r\nHost: secure.test:443\r\n\r\n";
    assert_eq!(got, (refused, vec![want.as_bytes().to_vec()]));

    let got = get(
        "http://secure.test/a",
        &[("user-agent", "UA")],
        Some(format!("socks5://127.0.0.1:{p}")),
    );
    let unknown = Err(FetchError::Url("unknown url type: socks5".to_string()));
    assert_eq!(got, (unknown, vec![]));

    let got = get(
        &format!("http://127.0.0.1:{p}"),
        &[
            ("user-agent", "UA"),
            ("Connection", "keep-alive"),
            ("host", "h"),
        ],
        None,
    );
    let want = "GET / HTTP/1.1\r\nAccept-Encoding: identity\r\nUser-Agent: UA\r\n\
                Connection: close\r\nHost: h\r\n\r\n";
    assert_eq!(got, (ok, vec![want.as_bytes().to_vec()]));
}

/// A non-listening fake: accepts are never made, so any connection attempt
/// shows up as a pending accept.
fn idle_listener() -> (TcpListener, u16) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    listener.set_nonblocking(true).unwrap();
    let port = listener.local_addr().unwrap().port();
    (listener, port)
}

fn refused_text() -> String {
    format!("<urlopen error {}>", errno_text(libc::ECONNREFUSED))
}

#[test]
fn private_targets_are_refused() {
    let (listener, port) = idle_listener();
    let hooks = TestHooks {
        resolve_map: Some(vec![
            ("www.example.test".to_string(), vec![LOOPBACK, METADATA]),
            ("metadata.test".to_string(), vec![METADATA]),
        ]),
        ..TestHooks::default()
    };
    let t = Duration::from_secs(1);
    for host in ["www.example.test", "metadata.test"] {
        let start = Instant::now();
        let err = http_get(
            &hop(&format!("http://{host}:{port}/"), false, true, None),
            t,
            &hooks,
            &CancelToken::new(),
        )
        .unwrap_err();
        assert_eq!(err.to_string(), refused_text(), "{host}");
        assert!(start.elapsed() < Duration::from_millis(500), "{host}");
    }
    // the system resolver's answer is filtered the same way
    let err = http_get(
        &hop(&format!("http://127.0.0.1:{port}/"), false, true, None),
        t,
        &TestHooks::default(),
        &CancelToken::new(),
    )
    .unwrap_err();
    assert_eq!(err.to_string(), refused_text());
    // the same through `http_open` (`OpenResponse` is `Debug`)
    let err = http_open(
        &hop(&format!("http://127.0.0.1:{port}/"), false, true, None),
        t,
        &TestHooks::default(),
        &CancelToken::new(),
    )
    .unwrap_err();
    assert_eq!(err.to_string(), refused_text());
    // an unlisted name fails as getaddrinfo's EAI_NONAME
    let err = http_get(
        &hop("http://other.test/", false, true, None),
        t,
        &hooks,
        &CancelToken::new(),
    )
    .unwrap_err();
    let want = format!("<urlopen error {}>", gai_reason(libc::EAI_NONAME));
    assert_eq!(err.to_string(), want);
    // the fake saw no connection
    assert_eq!(
        listener.accept().map(|_| ()).unwrap_err().kind(),
        ErrorKind::WouldBlock
    );
}

#[test]
fn unguarded_reaches_private() {
    let fakes = start_one(json!({
        "kind": "http",
        "response": "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
    }));
    let port = fakes.endpoint(KEY).addr.port();
    let hooks = TestHooks {
        resolve_map: Some(vec![(
            "www.example.test".to_string(),
            vec![IpAddr::V6(Ipv6Addr::LOCALHOST), LOOPBACK],
        )]),
        ..TestHooks::default()
    };
    let url = format!("http://www.example.test:{port}/");
    // addresses are tried in order: nothing listens on [::1]:port, so the
    // connection is refused there, and 127.0.0.1 answers
    let r = http_get(
        &hop(&url, false, false, None),
        Duration::from_secs(1),
        &hooks,
        &CancelToken::new(),
    )
    .unwrap();
    assert_eq!((r.code, r.body.as_slice()), (200, b"ok".as_slice()));
    // and the system resolver's loopback answer
    let r = http_get(
        &hop(&format!("http://127.0.0.1:{port}/"), false, false, None),
        Duration::from_secs(1),
        &TestHooks::default(),
        &CancelToken::new(),
    )
    .unwrap();
    assert_eq!(r.code, 200);
}

const KEY: &str = "www.example.test:80";

fn start_one(endpoint: Value) -> ConnectFakes {
    Scenario {
        name: "page_fetch".to_string(),
        json: json!({ "connect": { KEY: endpoint } }),
        dns_servers: Vec::new(),
    }
    .start_connect()
}

/// The process's peak resident set, in bytes.
fn max_rss() -> u64 {
    // SAFETY: getrusage fills the zeroed struct it is given.
    let mut usage: libc::rusage = unsafe { std::mem::zeroed() };
    assert_eq!(unsafe { libc::getrusage(libc::RUSAGE_SELF, &mut usage) }, 0);
    let rss = usage.ru_maxrss as u64;
    if cfg!(target_os = "macos") {
        rss
    } else {
        rss * 1024
    }
}

#[test]
fn body_cap() {
    let chunk = "a".repeat(65536);
    let framed = format!("10000\r\n{chunk}\r\n");
    // 1600 x 64 KiB: 100 MiB by Content-Length, to the close, and chunked
    let cases = [
        (
            "HTTP/1.1 200 OK\r\nContent-Length: 104857600\r\n\r\n",
            &chunk,
        ),
        ("HTTP/1.0 200 OK\r\n\r\n", &chunk),
        (
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n",
            &framed,
        ),
    ];
    for (head, repeat) in cases {
        let fakes = start_one(json!({
            "kind": "http",
            "response": "HTTP/1.1 500 unused\r\n\r\n",
            "routes": {"/": {"response": head, "body_repeat": {"chunk": repeat, "times": 1600}}},
        }));
        let before = max_rss();
        let err = http_get(
            &hop("http://www.example.test/", false, true, None),
            Duration::from_secs(5),
            &connect_hooks(&fakes),
            &CancelToken::new(),
        )
        .unwrap_err();
        assert_eq!(err, FetchError::TooLarge, "{head:?}");
        assert_eq!(err.to_string(), "response too large");
        let grown = max_rss().saturating_sub(before);
        assert!(grown < 64 << 20, "{head:?}: peak RSS grew by {grown} bytes");
    }
}

/// Serves a head, then one body byte every `every`, until the client
/// leaves.
fn dripping_server(every: Duration) -> (u16, Arc<AtomicBool>) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let port = listener.local_addr().unwrap().port();
    let stop = Arc::new(AtomicBool::new(false));
    let s = stop.clone();
    thread::spawn(move || {
        let Ok((mut tcp, _)) = listener.accept() else {
            return;
        };
        read_head(&mut tcp);
        if tcp
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 100000\r\n\r\n")
            .is_err()
        {
            return;
        }
        while !s.load(Ordering::Relaxed) {
            thread::sleep(every);
            if tcp.write_all(b"x").is_err() {
                return;
            }
        }
    });
    (port, stop)
}

#[test]
fn stall_is_bounded() {
    let timeout = Duration::from_millis(500);
    let (port, stop) = dripping_server(timeout - Duration::from_millis(100));
    let hooks = TestHooks {
        connect_map: Some(vec![(
            ("www.example.test".to_string(), 80),
            (Ipv4Addr::LOCALHOST, port).into(),
        )]),
        ..TestHooks::default()
    };
    let start = Instant::now();
    let err = http_get(
        &hop("http://www.example.test/", false, true, None),
        timeout,
        &hooks,
        &CancelToken::new(),
    )
    .unwrap_err();
    let elapsed = start.elapsed();
    stop.store(true, Ordering::Relaxed);
    // each byte comes within the per-read timeout; the 4x ceiling ends it
    assert_eq!(err, FetchError::Raw("timed out".to_string()));
    assert!(elapsed >= timeout * 3, "{elapsed:?}");
    assert!(
        elapsed <= timeout * 4 + Duration::from_millis(200),
        "{elapsed:?}"
    );
}

#[test]
fn cancel_within_200ms() {
    // a server that accepts and never answers
    let (listener, port) = idle_listener();
    listener.set_nonblocking(false).unwrap();
    let held = thread::spawn(move || listener.accept().map(|(tcp, _)| tcp));
    let hooks = TestHooks {
        connect_map: Some(vec![(
            ("www.example.test".to_string(), 80),
            (Ipv4Addr::LOCALHOST, port).into(),
        )]),
        ..TestHooks::default()
    };
    let cancel = CancelToken::new();
    let c = cancel.clone();
    let cancelled_at = thread::spawn(move || {
        thread::sleep(Duration::from_millis(300));
        c.cancel();
        Instant::now()
    });
    let err = http_get(
        &hop("http://www.example.test/", false, true, None),
        Duration::from_secs(10),
        &hooks,
        &cancel,
    )
    .unwrap_err();
    let returned = Instant::now();
    let cancelled_at = cancelled_at.join().unwrap();
    assert_eq!(err, FetchError::Cancelled);
    assert!(
        returned.duration_since(cancelled_at) < Duration::from_millis(200),
        "{:?}",
        returned.duration_since(cancelled_at)
    );
    drop(held.join());
}

/// `HTTPResponse.read()` checks `chunked` before the zero length of 204,
/// 304 and 1xx: such a response with `Transfer-Encoding: chunked` reads
/// its chunked body (values from CPython 3.12.16).
#[test]
fn chunked_wins_over_zero_length_statuses() {
    for status in ["204 No Content", "304 Not Modified", "101 Switching"] {
        for (body, want) in [
            ("3\r\nabc\r\n0\r\n\r\n", Ok(b"abc".to_vec())),
            ("", Err("IncompleteRead(0 bytes read)".to_string())),
        ] {
            let fakes = start_one(json!({
                "kind": "http",
                "response": format!("HTTP/1.1 {status}\r\nTransfer-Encoding: chunked\r\n\r\n{body}"),
            }));
            let got = http_get(
                &hop("http://www.example.test/", false, true, None),
                Duration::from_secs(1),
                &connect_hooks(&fakes),
                &CancelToken::new(),
            )
            .map(|r| r.body)
            .map_err(|e| e.to_string());
            assert_eq!(got, want, "{status} {body:?}");
        }
    }
}
