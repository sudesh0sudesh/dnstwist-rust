//! The page fetch against the page fakes and upstream's `UrlOpener` goldens
//! (`tests/golden/page`, written by `tools/reference/golden.py
//! --page-only`): `http_get`, the port of one `urllib.request.urlopen`
//! exchange (`http.client` underneath), and `fetch_page`, the port of
//! `UrlOpener` (redirects, gzip, meta refresh).

mod support;

use dnstwist::testing::{
    CancelToken, FetchError, Hop, Proxies, TestHooks, errno_text, fetch_options, gai_reason,
    gzip_decompress, http_get, http_open,
};
use dnstwist::{FetchOptions, Page, fetch_page};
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
            (Some(_), Err(FetchError::Tls(reason))) if deviation == Some(22) => {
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

/// A 127.0.0.1 listener whose first connection reads the ClientHello and
/// then closes (`reset`: with `SO_LINGER` 0, an RST; else a FIN).
fn handshake_breaker(reset: bool) -> (u16, thread::JoinHandle<()>) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let port = listener.local_addr().unwrap().port();
    let handle = thread::spawn(move || {
        let (mut conn, _) = listener.accept().unwrap();
        conn.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let mut hello = [0u8; 4096];
        let _ = conn.read(&mut hello);
        if reset {
            use std::os::fd::AsRawFd;
            let linger = libc::linger {
                l_onoff: 1,
                l_linger: 0,
            };
            // SAFETY: a valid socket and a `linger` of the size given.
            let rc = unsafe {
                libc::setsockopt(
                    conn.as_raw_fd(),
                    libc::SOL_SOCKET,
                    libc::SO_LINGER,
                    (&linger as *const libc::linger).cast(),
                    std::mem::size_of::<libc::linger>() as libc::socklen_t,
                )
            };
            assert_eq!(rc, 0);
        }
        drop(conn);
    });
    (port, handle)
}

/// Final review M6: a reset or close during the TLS handshake (a common
/// way to block) is a connection failure, not a TLS one; the text stays
/// as before.
#[test]
fn handshake_reset_or_close_is_not_tls() {
    use dnstwist::FetchErrorKind;
    // The text is the one `FetchError::Tls` gave before: the OS error of
    // the reset (or a broken pipe, if the reset beats the client's next
    // write), and std's text for the end of file.
    let os = |errno: i32| format!("<urlopen error {}>", errno_text(errno));
    for (reset, want) in [
        (true, vec![os(libc::ECONNRESET), os(libc::EPIPE)]),
        (
            false,
            vec!["<urlopen error unexpected end of file>".to_string()],
        ),
    ] {
        let (port, server) = handshake_breaker(reset);
        let err = http_get(
            &hop(&format!("https://127.0.0.1:{port}/"), false, false, None),
            Duration::from_secs(2),
            &TestHooks::default(),
            &CancelToken::new(),
        )
        .unwrap_err();
        server.join().unwrap();
        println!("reset {reset}: {err} ({:?})", err.kind());
        assert!(want.contains(&err.to_string()), "reset {reset}: {err}");
        assert_eq!(err.kind(), FetchErrorKind::Connect, "reset {reset}: {err}");
    }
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

// ---------------------------------------------------------- fetch_page

/// The scenario's `proxies` (none when absent), as the harness's
/// `getproxies` stub returns them.
fn scenario_proxies(sc: &Scenario) -> Proxies {
    let entries: Vec<(String, String)> = sc
        .json
        .get("proxies")
        .and_then(Value::as_object)
        .map(|m| {
            m.iter()
                .map(|(k, v)| (k.clone(), v.as_str().unwrap().to_string()))
                .collect()
        })
        .unwrap_or_default();
    Proxies::system(&TestHooks {
        proxies: Some(entries),
        ..TestHooks::default()
    })
}

/// What the port must return for a scenario: the golden, except for the
/// deviation-7 cap (`port_cap_8`, and the first 9 requests) and the
/// deviation-22 texts.
enum Expected {
    Page(Value),
    Error(String),
    /// rustls's text inside urllib's wrapper.
    ErrorPrefix(&'static str),
}

fn expected(name: &str, g: &Value, requests: &mut BTreeMap<String, Vec<Vec<u8>>>) -> Expected {
    let deviation = Scenario::load(name)
        .json
        .get("deviation")
        .and_then(Value::as_u64);
    match deviation {
        Some(7) => {
            for conns in requests.values_mut() {
                conns.truncate(9);
            }
            let sent: usize = requests.values().map(Vec::len).sum();
            assert_eq!(sent, 9, "{name}: a deviation-7 golden has one endpoint");
            return Expected::Page(g["port_cap_8"].clone());
        }
        Some(22) => {
            return match name {
                "page_https_verify" => {
                    Expected::ErrorPrefix("<urlopen error invalid peer certificate: ")
                }
                "page_redirect_ftp" => Expected::Error("<urlopen error ftp not supported>".into()),
                "page_meta_idn" => {
                    // refused before connecting
                    requests.insert("b\u{fc}cher.test:80".to_string(), Vec::new());
                    Expected::Error("<urlopen error non-ASCII host not supported>".into())
                }
                other => panic!("{other}: unknown deviation-22 scenario"),
            };
        }
        Some(other) => panic!("{name}: unknown deviation {other}"),
        None => {}
    }
    match g.get("error").and_then(Value::as_str) {
        Some(text) => Expected::Error(platform_text(text)),
        None => Expected::Page(g.clone()),
    }
}

#[test]
fn pages_match_upstream() {
    let names = page_scenarios();
    assert_eq!(names.len(), 47, "{names:?}");
    for name in &names {
        let sc = Scenario::load(name);
        let g = golden(name);
        let fakes = sc.start_connect();
        assert_eq!(sc.json["useragent"], UA);
        let opts = fetch_options(
            Duration::from_secs_f64(g["timeout"].as_f64().unwrap()),
            UA,
            sc.json["verify"].as_bool().unwrap(),
            true,
            scenario_proxies(&sc),
            connect_hooks(&fakes),
        );
        let result = fetch_page(sc.json["url"].as_str().unwrap(), &opts, &CancelToken::new());
        let mut requests = golden_requests(&g);
        match (expected(name, &g, &mut requests), result) {
            (Expected::Page(want), Ok(page)) => {
                assert_eq!(page.url, want["url"].as_str().unwrap(), "{name}");
                assert_eq!(
                    u64::from(page.code),
                    want["code"].as_u64().unwrap(),
                    "{name}"
                );
                assert_eq!(
                    page.content,
                    b64(want["content_b64"].as_str().unwrap()),
                    "{name}"
                );
                assert_eq!(
                    page.normalized_content,
                    b64(want["normalized_b64"].as_str().unwrap()),
                    "{name}"
                );
            }
            (Expected::Error(want), Err(e)) => assert_eq!(e.to_string(), want, "{name}"),
            (Expected::ErrorPrefix(prefix), Err(e)) => {
                assert!(e.to_string().starts_with(prefix), "{name}: {e}");
            }
            (_, result) => panic!("{name}: unexpected {result:?}"),
        }
        assert_requests(name, &fakes, &requests);
    }
}

fn plain_options(guarded: bool, hooks: TestHooks) -> FetchOptions {
    fetch_options(
        Duration::from_secs(2),
        UA,
        false,
        guarded,
        Proxies::default(),
        hooks,
    )
}

/// A guarded fetch whose redirect points at a name that resolves to a
/// loopback fake: refused at the connect, and the fake sees nothing. The
/// same fetch unguarded (a reference) reaches it.
#[test]
fn redirect_to_private_is_refused() {
    let internal = Scenario {
        name: "internal".to_string(),
        json: json!({"connect": {"internal.test:80": {
            "kind": "http",
            "response": "HTTP/1.1 200 OK\r\nContent-Length: 8\r\n\r\ninternal",
        }}}),
        dns_servers: Vec::new(),
    }
    .start_connect();
    let port = internal.endpoint("internal.test:80").addr.port();
    let fakes = start_one(json!({
        "kind": "http",
        "response": format!(
            "HTTP/1.1 302 Found\r\nLocation: http://internal.test:{port}/\r\nContent-Length: 0\r\n\r\n"
        ),
    }));
    let hooks = TestHooks {
        connect_map: Some(fakes.map.clone()),
        resolve_map: Some(vec![("internal.test".to_string(), vec![LOOPBACK])]),
        ..TestHooks::default()
    };
    let err = fetch_page(
        "http://www.example.test/",
        &plain_options(true, hooks.clone()),
        &CancelToken::new(),
    )
    .unwrap_err();
    assert_eq!(err.to_string(), refused_text());
    assert_eq!(fakes.requests()[KEY].len(), 1);
    thread::sleep(Duration::from_millis(100));
    assert_eq!(
        internal.requests()["internal.test:80"],
        Vec::<Vec<u8>>::new()
    );

    let page = fetch_page(
        "http://www.example.test/",
        &plain_options(false, hooks),
        &CancelToken::new(),
    )
    .unwrap();
    assert_eq!(page.url, format!("http://internal.test:{port}/"));
    assert_eq!(page.content, b"internal");
}

/// Latin-1 text standing for `bytes` (a scenario payload string).
fn payload(bytes: &[u8]) -> String {
    bytes.iter().map(|&b| char::from(b)).collect()
}

fn gzip(data: &[u8]) -> Vec<u8> {
    use std::io::Write as _;
    let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::best());
    e.write_all(data).unwrap();
    e.finish().unwrap()
}

/// Gzip output is capped at 16 MiB (deviation 22): one 17 MiB member, or
/// 17 members of 1 MiB, fail with `response too large`; exactly 16 MiB
/// passes.
#[test]
fn gzip_bomb_cap() {
    const MIB: usize = 1 << 20;
    let zeros = vec![0u8; 17 * MIB];
    let one = gzip(&zeros[..MIB]);
    let cases = [
        (gzip(&zeros), Err(FetchError::TooLarge)),
        (one.repeat(17), Err(FetchError::TooLarge)),
        (one.repeat(16), Ok(16 * MIB)),
        (gzip(&zeros[..16 * MIB]), Ok(16 * MIB)),
    ];
    for (body, want) in cases {
        assert!(body.len() < 64 * 1024, "{}", body.len());
        let fakes = start_one(json!({
            "kind": "http",
            "response": format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{}",
                body.len(),
                payload(&body)
            ),
        }));
        let got = fetch_page(
            "http://www.example.test/",
            &plain_options(true, connect_hooks(&fakes)),
            &CancelToken::new(),
        )
        .map(|page| page.content.len());
        assert_eq!(got, want);
    }
}

/// `gzip.decompress` on valid, truncated and corrupted data, against
/// CPython 3.12.16 (`tests/golden/gzip_cases.json`, written by
/// `tools/reference/gzip_cases.py`).
#[test]
fn gzip_matches_cpython() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/golden/gzip_cases.json");
    let table: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let cases = table["cases"].as_array().unwrap();
    assert!(cases.len() > 900, "{}", cases.len());
    for (i, case) in cases.iter().enumerate() {
        let input = b64(case["in"].as_str().unwrap());
        let got = gzip_decompress(&input);
        match (case.get("out").and_then(Value::as_str), got) {
            (Some(out), Ok(got)) => assert_eq!(got, b64(out), "case {i}"),
            (None, Err(e)) => {
                let want = case["error"].as_str().unwrap();
                // Apple's libz (which the reference Python links) reports
                // both codes of its fast path with one text; stock zlib,
                // which the port follows, names the one that failed.
                let got = e.to_string();
                if want == "Error -3 while decompressing data: invalid literal/length/distance code"
                {
                    assert!(
                        got == "Error -3 while decompressing data: invalid literal/length code"
                            || got == "Error -3 while decompressing data: invalid distance code",
                        "case {i}: {got}"
                    );
                } else {
                    assert_eq!(got, want, "case {i}");
                }
            }
            (_, got) => panic!(
                "case {i}: {:?}, want {}",
                got.map(|out| out.len()),
                case.get("error")
                    .map_or("output".to_string(), Value::to_string)
            ),
        }
    }
}

/// A chain of distinct meta refreshes /m0 -> /m1 -> ... is cut after 8
/// refreshes (deviation 7): 9 requests, and /m8's page.
#[test]
fn meta_refresh_cap_is_8() {
    let page = |i: usize| {
        let body = format!(
            "<html><head><meta http-equiv=\"refresh\" content=\"0; url=http://www.example.test/m{}\"></head><body>page {i}</body></html>",
            i + 1
        );
        json!({"response": format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        )})
    };
    let routes: serde_json::Map<String, Value> =
        (0..12).map(|i| (format!("/m{i}"), page(i))).collect();
    let fakes = start_one(json!({
        "kind": "http",
        "response": "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n",
        "routes": routes,
    }));
    let got: Page = fetch_page(
        "http://www.example.test/m0",
        &plain_options(true, connect_hooks(&fakes)),
        &CancelToken::new(),
    )
    .unwrap();
    assert_eq!(got.url, "http://www.example.test/m8");
    assert!(
        String::from_utf8_lossy(&got.content).contains("page 8<"),
        "{:?}",
        String::from_utf8_lossy(&got.content)
    );
    let targets: Vec<String> = fakes.requests()[KEY]
        .iter()
        .map(|r| {
            String::from_utf8_lossy(r)
                .split(' ')
                .nth(1)
                .unwrap()
                .to_string()
        })
        .collect();
    let want: Vec<String> = (0..9).map(|i| format!("/m{i}")).collect();
    assert_eq!(targets, want);
}

/// A cancel during a redirect chain returns `Cancelled` promptly.
#[test]
fn fetch_page_cancel_within_200ms() {
    let (listener, port) = idle_listener();
    listener.set_nonblocking(false).unwrap();
    let held = thread::spawn(move || listener.accept().map(|(tcp, _)| tcp));
    let fakes = start_one(json!({
        "kind": "http",
        "response": "HTTP/1.1 301 Moved\r\nLocation: http://stall.test/\r\nContent-Length: 0\r\n\r\n",
    }));
    let mut map = fakes.map.clone();
    map.push((
        ("stall.test".to_string(), 80),
        (Ipv4Addr::LOCALHOST, port).into(),
    ));
    let hooks = TestHooks {
        connect_map: Some(map),
        ..TestHooks::default()
    };
    let opts = fetch_options(
        Duration::from_secs(10),
        UA,
        false,
        true,
        Proxies::default(),
        hooks,
    );
    let cancel = CancelToken::new();
    let c = cancel.clone();
    let cancelled_at = thread::spawn(move || {
        thread::sleep(Duration::from_millis(300));
        c.cancel();
        Instant::now()
    });
    let err = fetch_page("http://www.example.test/", &opts, &cancel).unwrap_err();
    let returned = Instant::now();
    let cancelled_at = cancelled_at.join().unwrap();
    assert_eq!(err, FetchError::Cancelled);
    assert!(returned.duration_since(cancelled_at) < Duration::from_millis(200));
    drop(held.join());
}

#[test]
fn fetch_options_new_defaults() {
    let opts = FetchOptions::new(Duration::from_secs(5), "UA".to_string(), true, false);
    assert_eq!(opts.timeout, Duration::from_secs(5));
    assert_eq!(opts.useragent, "UA");
    assert!(opts.verify);
    assert!(!opts.guarded);
}

/// Serves one scripted reply per connection, in order (`{p}` in a reply is
/// this server's port), and records each request head.
fn scripted(replies: &[&str]) -> (u16, thread::JoinHandle<Vec<Vec<u8>>>) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let port = listener.local_addr().unwrap().port();
    let replies: Vec<String> = replies
        .iter()
        .map(|r| r.replace("{p}", &port.to_string()))
        .collect();
    let handle = thread::spawn(move || {
        let mut heads = Vec::new();
        for reply in replies {
            let Ok((mut tcp, _)) = listener.accept() else {
                break;
            };
            heads.push(read_head(&mut tcp));
            let _ = tcp.write_all(reply.as_bytes());
        }
        heads
    });
    (port, handle)
}

/// The request head `UrlOpener` sends for `UA`, with `extra` header lines
/// before `Connection`.
fn ua_head(target: &str, host: &str, extra: &str) -> String {
    format!(
        "GET {target} HTTP/1.1\r\nHost: {host}\r\nAccept: text/html,application/xhtml+xml,application/xml;q=0.9\r\n\
         Accept-Encoding: gzip,identity\r\nAccept-Language: en-GB,en-US;q=0.9,en;q=0.8\r\n\
         User-Agent: UA\r\n{extra}Connection: close\r\n\r\n"
    )
}

fn heads_text(server: thread::JoinHandle<Vec<Vec<u8>>>) -> Vec<String> {
    server
        .join()
        .unwrap()
        .iter()
        .map(|h| String::from_utf8_lossy(h).into_owned())
        .collect()
}

/// A default-deny `connect_map` that routes each `(host, port)` to a
/// local server port.
fn route(entries: &[(&str, u16, u16)]) -> TestHooks {
    TestHooks {
        connect_map: Some(
            entries
                .iter()
                .map(|&(host, port, to)| {
                    ((host.to_string(), port), (Ipv4Addr::LOCALHOST, to).into())
                })
                .collect(),
        ),
        ..TestHooks::default()
    }
}

/// Redirect handling recorded from upstream's `UrlOpener` on CPython
/// 3.12.16 against the same scripted replies: a followed redirect's body
/// is read (so a broken one fails), an error's is not; 300 is not
/// followed; `Location` wins over `URI`.
#[test]
fn redirect_handling_matches_cpython() {
    let run = |replies: &[&str]| {
        let (port, server) = scripted(replies);
        let opts = fetch_options(
            Duration::from_secs(2),
            "UA",
            false,
            true,
            Proxies::default(),
            route(&[("www.example.test", 80, port)]),
        );
        let got = fetch_page("http://www.example.test/", &opts, &CancelToken::new())
            .map(|page| (page.url, page.content))
            .map_err(|e| e.to_string());
        (got, heads_text(server))
    };
    let host = "www.example.test";

    let (got, heads) =
        run(&["HTTP/1.1 302 Found\r\nLocation: /next\r\nContent-Length: 100\r\n\r\n0123456789"]);
    assert_eq!(
        got,
        Err("IncompleteRead(10 bytes read, 90 more expected)".to_string())
    );
    assert_eq!(heads, [ua_head("/", host, "")]);

    let (got, heads) = run(&["HTTP/1.1 404 Not Found\r\nContent-Length: 100\r\n\r\n0123456789"]);
    assert_eq!(got, Err("HTTP Error 404: Not Found".to_string()));
    assert_eq!(heads, [ua_head("/", host, "")]);

    let (got, heads) =
        run(&["HTTP/1.1 300 Multiple\r\nLocation: /next\r\nContent-Length: 0\r\n\r\n"]);
    assert_eq!(got, Err("HTTP Error 300: Multiple".to_string()));
    assert_eq!(heads, [ua_head("/", host, "")]);

    let (got, heads) = run(&[
        "HTTP/1.1 307 Temp  Redirect \r\nURI: /uri\r\nLocation: /loc\r\nContent-Length: 0\r\n\r\n",
        "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
    ]);
    assert_eq!(
        got,
        Ok(("http://www.example.test/loc".to_string(), b"ok".to_vec()))
    );
    assert_eq!(heads, [ua_head("/", host, ""), ua_head("/loc", host, "")]);
}

/// Ruling R9 (deviation 22): a redirect does not carry the
/// `Proxy-Authorization` of a proxied request. CPython copies it, so a
/// redirect to a `no_proxy` host would hand the user's proxy credentials
/// to that server; here only requests that go through the proxy carry
/// them.
#[test]
fn proxy_credentials_stay_with_the_proxy() {
    let auth = "Proxy-Authorization: Basic dXNlcjpwQHNz\r\n";
    let entries = |direct: &str| {
        Proxies::system(&TestHooks {
            proxies: Some(vec![
                (
                    "http".to_string(),
                    "http://us%65r:p%40ss@proxy.test:3128".to_string(),
                ),
                ("no".to_string(), direct.to_string()),
            ]),
            ..TestHooks::default()
        })
    };

    // proxied, then a bypassed host: the origin gets no credentials
    let (proxy, proxy_heads) = scripted(&[
        "HTTP/1.1 302 Found\r\nLocation: http://direct.test/next\r\nContent-Length: 0\r\n\r\n",
    ]);
    let (origin, origin_heads) = scripted(&["HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"]);
    let opts = fetch_options(
        Duration::from_secs(2),
        "UA",
        false,
        true,
        entries("direct.test"),
        route(&[("proxy.test", 3128, proxy), ("direct.test", 80, origin)]),
    );
    let page = fetch_page("http://www.example.test/", &opts, &CancelToken::new()).unwrap();
    assert_eq!(
        (page.url.as_str(), page.content.as_slice()),
        ("http://direct.test/next", b"ok".as_slice())
    );
    assert_eq!(
        heads_text(proxy_heads),
        [ua_head(
            "http://www.example.test/",
            "www.example.test",
            auth
        )]
    );
    assert_eq!(
        heads_text(origin_heads),
        [ua_head("/next", "direct.test", "")]
    );

    // proxied, then proxied again: the proxy gets them both times
    let (proxy, proxy_heads) = scripted(&[
        "HTTP/1.1 302 Found\r\nLocation: http://other.test/next\r\nContent-Length: 0\r\n\r\n",
        "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
    ]);
    let opts = fetch_options(
        Duration::from_secs(2),
        "UA",
        false,
        true,
        entries("direct.test"),
        route(&[("proxy.test", 3128, proxy)]),
    );
    let page = fetch_page("http://www.example.test/", &opts, &CancelToken::new()).unwrap();
    assert_eq!(page.url, "http://other.test/next");
    assert_eq!(
        heads_text(proxy_heads),
        [
            ua_head("http://www.example.test/", "www.example.test", auth),
            ua_head("http://other.test/next", "other.test", auth),
        ]
    );
}

/// `ProxyHandler.proxy_open` parses the scheme's proxy URL before its
/// bypass check, so a malformed one fails a bypassed host too; a URL with
/// no host fails on `do_request_` first (texts from CPython 3.12.16).
#[test]
fn malformed_proxy_fails_bypassed_hosts() {
    let (listener, port) = idle_listener();
    let proxies = Proxies::system(&TestHooks {
        proxies: Some(vec![
            ("http".to_string(), "http:/x".to_string()),
            ("no".to_string(), "www.example.test".to_string()),
        ]),
        ..TestHooks::default()
    });
    let opts = fetch_options(
        Duration::from_secs(1),
        "UA",
        false,
        true,
        proxies,
        route(&[("www.example.test", 80, port)]),
    );
    let err = fetch_page("http://www.example.test/", &opts, &CancelToken::new()).unwrap_err();
    assert_eq!(err.to_string(), "proxy URL with no authority: 'http:/x'");
    let err = fetch_page("http:///path", &opts, &CancelToken::new()).unwrap_err();
    assert_eq!(err.to_string(), "<urlopen error no host given>");
    // with credentials in it, the URL is not shown (deviation 22)
    let secret = Proxies::system(&TestHooks {
        proxies: Some(vec![("http".to_string(), "http:/u:s3cret@x".to_string())]),
        ..TestHooks::default()
    });
    let opts = fetch_options(
        Duration::from_secs(1),
        "UA",
        false,
        true,
        secret,
        route(&[("www.example.test", 80, port)]),
    );
    let err = fetch_page("http://www.example.test/", &opts, &CancelToken::new()).unwrap_err();
    assert_eq!(err.to_string(), "proxy URL with no authority: '***'");
    assert!(!format!("{err:?}").contains("s3cret"));
    assert_eq!(
        listener.accept().map(|_| ()).unwrap_err().kind(),
        ErrorKind::WouldBlock
    );
}

/// Serves `302 Location: /r<n+1>` with a 4-byte body sent one byte per
/// `every`, on every connection, until dropped.
fn dripping_redirects(every: Duration) -> (u16, Arc<AtomicBool>) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    listener.set_nonblocking(true).unwrap();
    let port = listener.local_addr().unwrap().port();
    let stop = Arc::new(AtomicBool::new(false));
    let s = stop.clone();
    thread::spawn(move || {
        let mut n = 0;
        while !s.load(Ordering::Relaxed) {
            let Ok((mut tcp, _)) = listener.accept() else {
                thread::sleep(Duration::from_millis(10));
                continue;
            };
            tcp.set_nonblocking(false).unwrap();
            read_head(&mut tcp);
            n += 1;
            let head =
                format!("HTTP/1.1 302 Found\r\nLocation: /r{n}\r\nContent-Length: 4\r\n\r\n");
            if tcp.write_all(head.as_bytes()).is_err() {
                continue;
            }
            for _ in 0..4 {
                thread::sleep(every);
                if s.load(Ordering::Relaxed) || tcp.write_all(b"x").is_err() {
                    break;
                }
            }
        }
    });
    (port, stop)
}

/// Ruling R10 (deviation 4): one fetch ends at 12 x `timeout`, every
/// redirect included. Each hop here takes about 4 x 250 ms, under the
/// 300 ms socket timeout per read and the 1.2 s hop ceiling, so only the
/// 3.6 s fetch ceiling stops the chain, mid-body: `timed out`.
#[test]
fn whole_fetch_ceiling() {
    let timeout = Duration::from_millis(300);
    let (port, stop) = dripping_redirects(Duration::from_millis(250));
    let opts = fetch_options(
        timeout,
        "UA",
        false,
        true,
        Proxies::default(),
        route(&[("www.example.test", 80, port)]),
    );
    let start = Instant::now();
    let err = fetch_page("http://www.example.test/r0", &opts, &CancelToken::new()).unwrap_err();
    let elapsed = start.elapsed();
    stop.store(true, Ordering::Relaxed);
    let ceiling = timeout * 12;
    assert_eq!(err, FetchError::Raw("timed out".to_string()));
    assert!(
        elapsed >= ceiling - Duration::from_millis(50),
        "{elapsed:?}"
    );
    assert!(
        elapsed <= ceiling + Duration::from_millis(200),
        "{elapsed:?}"
    );
}

#[test]
fn fetch_options_debug_hides_proxy_credentials() {
    let proxies = Proxies::system(&TestHooks {
        proxies: Some(vec![(
            "https".to_string(),
            "http://user:s3cret@proxy.test:3128".to_string(),
        )]),
        ..TestHooks::default()
    });
    let opts = fetch_options(
        Duration::from_secs(1),
        "UA",
        false,
        true,
        proxies,
        TestHooks::default(),
    );
    let text = format!("{opts:?}");
    assert!(
        !text.contains("s3cret") && !text.contains("user:"),
        "{text}"
    );
    assert!(text.contains("http://***@proxy.test:3128"), "{text}");
    let hop = Hop {
        url: "http://www.example.test/".to_string(),
        headers: Vec::new(),
        verify: false,
        guarded: true,
        proxy: Some("http://user:s3cret@proxy.test:3128".to_string()),
    };
    assert!(!format!("{hop:?}").contains("s3cret"));
}
