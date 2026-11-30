//! The SSRF guard proxy that headless Chrome is pointed at (deviation 21),
//! driven by raw `TcpStream` clients: `CONNECT` tunnels, absolute-form
//! forwarding, refusals, chaining to an upstream proxy, the head limit and
//! shutdown on drop. No Chrome here (Task 8 checks the refusals in Chrome).

mod support;

use dnstwist::testing::{GuardProxy, Proxies, RefusalCheck, TestHooks};
use std::io::{ErrorKind, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};
use support::fakes::{
    CONNECT_OK, FakeHttp, HttpReply, ScriptedTcp, Stopper, http_response, read_http_request,
};

const TIMEOUT: Duration = Duration::from_secs(2);
const LOOPBACK: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);

fn guard(hooks: TestHooks) -> GuardProxy {
    guard_with(Proxies::default(), hooks)
}

fn guard_with(proxies: Proxies, hooks: TestHooks) -> GuardProxy {
    GuardProxy::start(Arc::new(proxies), hooks, TIMEOUT).expect("guard starts")
}

fn mapped(entries: &[(&str, u16, SocketAddr)]) -> Option<Vec<((String, u16), SocketAddr)>> {
    Some(
        entries
            .iter()
            .map(|(h, p, a)| ((h.to_string(), *p), *a))
            .collect(),
    )
}

fn resolved(entries: &[(&str, &[IpAddr])]) -> Option<Vec<(String, Vec<IpAddr>)>> {
    Some(
        entries
            .iter()
            .map(|(h, ips)| (h.to_string(), ips.to_vec()))
            .collect(),
    )
}

fn client(guard: &GuardProxy) -> TcpStream {
    let s = TcpStream::connect(guard.addr()).expect("connect to the guard");
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    s
}

/// Reads up to the end of a response head (`\r\n\r\n`), returning the
/// head and any bytes after it.
fn read_head(s: &mut TcpStream) -> (String, Vec<u8>) {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let rest = buf[i + 4..].to_vec();
            buf.truncate(i + 4);
            return (String::from_utf8(buf).unwrap(), rest);
        }
        let n = s.read(&mut chunk).expect("read a response head");
        assert!(
            n > 0,
            "closed before a head: {:?}",
            String::from_utf8_lossy(&buf)
        );
        buf.extend_from_slice(&chunk[..n]);
    }
}

/// Reads one response with a `Content-Length` body.
fn read_response(s: &mut TcpStream) -> (String, Vec<u8>) {
    let (head, mut body) = read_head(s);
    let length: usize = head
        .lines()
        .find_map(|l| {
            let (k, v) = l.split_once(':')?;
            k.eq_ignore_ascii_case("content-length")
                .then(|| v.trim().parse().unwrap())
        })
        .expect("content-length");
    let mut chunk = [0u8; 4096];
    while body.len() < length {
        let n = s.read(&mut chunk).expect("read a body");
        assert!(n > 0, "closed mid-body");
        body.extend_from_slice(&chunk[..n]);
    }
    assert_eq!(body.len(), length, "no bytes past the body");
    (head, body)
}

/// Reads until the guard closes the connection; returns what it sent.
/// Fails if the connection stays open for 3 s.
fn read_to_close(s: &mut TcpStream) -> Vec<u8> {
    s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    let mut out = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        match s.read(&mut chunk) {
            Ok(0) => return out,
            Ok(n) => out.extend_from_slice(&chunk[..n]),
            Err(e) if matches!(e.kind(), ErrorKind::ConnectionReset | ErrorKind::BrokenPipe) => {
                return out;
            }
            Err(e) => panic!("connection not closed: {e} (got {out:?})"),
        }
    }
}

fn exchange_tunnel(s: &mut TcpStream, msg: &[u8]) {
    s.write_all(msg).unwrap();
    let mut got = vec![0u8; msg.len()];
    s.read_exact(&mut got).expect("echo through the tunnel");
    assert_eq!(got, msg);
}

/// Echoes every byte back until the peer closes.
fn echo_server() -> ScriptedTcp {
    ScriptedTcp::start(|mut conn: TcpStream, s: &Stopper| {
        let mut chunk = [0u8; 4096];
        while !s.stopped() {
            match conn.read(&mut chunk) {
                Ok(0) => return,
                Ok(n) => {
                    if conn.write_all(&chunk[..n]).is_err() {
                        return;
                    }
                }
                Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {}
                Err(_) => return,
            }
        }
    })
}

fn hello_server() -> FakeHttp {
    FakeHttp::start(|r| {
        let body = format!("hello {} {}", r.method, r.target);
        HttpReply::Bytes(http_response(200, "OK", "text/html", body.as_bytes()))
    })
}

/// A listener that must never see a connection.
struct Untouched(TcpListener);

impl Untouched {
    fn bind(ip: IpAddr) -> Option<Untouched> {
        Untouched::bind_at(ip, 0)
    }

    fn bind_at(ip: IpAddr, port: u16) -> Option<Untouched> {
        let l = TcpListener::bind((ip, port)).ok()?;
        l.set_nonblocking(true).unwrap();
        Some(Untouched(l))
    }

    fn port(&self) -> u16 {
        self.0.local_addr().unwrap().port()
    }

    fn assert_untouched(&self) {
        match self.0.accept() {
            Err(e) if e.kind() == ErrorKind::WouldBlock => {}
            other => panic!("a refused target got a connection: {other:?}"),
        }
    }
}

/// `CONNECT` to `target`; returns the guard's status line.
fn connect_status(guard: &GuardProxy, target: &str) -> String {
    let mut s = client(guard);
    write!(s, "CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n").unwrap();
    let (head, _) = read_head(&mut s);
    let status = head.lines().next().unwrap().to_string();
    if status.starts_with("HTTP/1.1 502") {
        assert!(read_to_close(&mut s).is_empty(), "502 then close");
    }
    status
}

/// An absolute-form GET for `url`; asserts the guard closes with no reply.
fn assert_get_closed(guard: &GuardProxy, url: &str) {
    let mut s = client(guard);
    write!(s, "GET {url} HTTP/1.1\r\nHost: x\r\n\r\n").unwrap();
    assert_eq!(read_to_close(&mut s), b"", "{url}: no response");
}

#[test]
fn connect_tunnel_to_mapped_fake() {
    let echo = echo_server();
    let g = guard(TestHooks {
        connect_map: mapped(&[("www.example.test", 443, echo.addr)]),
        ..TestHooks::default()
    });
    let mut s = client(&g);
    s.write_all(b"CONNECT www.example.test:443 HTTP/1.1\r\nHost: www.example.test:443\r\nProxy-Connection: keep-alive\r\n\r\n")
        .unwrap();
    let (head, rest) = read_head(&mut s);
    assert!(head.starts_with("HTTP/1.1 200 "), "{head}");
    assert!(rest.is_empty());
    exchange_tunnel(&mut s, b"ping");
    exchange_tunnel(&mut s, &vec![7u8; 200_000]);

    // Bytes sent right behind the CONNECT head reach the target too.
    let mut s = client(&g);
    s.write_all(b"CONNECT www.example.test:443 HTTP/1.1\r\n\r\nearly")
        .unwrap();
    let (head, mut rest) = read_head(&mut s);
    assert!(head.starts_with("HTTP/1.1 200 "), "{head}");
    while rest.len() < 5 {
        let mut chunk = [0u8; 16];
        let n = s.read(&mut chunk).unwrap();
        assert!(n > 0);
        rest.extend_from_slice(&chunk[..n]);
    }
    assert_eq!(rest, b"early");

    // The tunnel ends when the client closes.
    s.shutdown(Shutdown::Write).unwrap();
    assert_eq!(read_to_close(&mut s), b"");

    // An unmapped target fails like a resolver error: 502.
    assert!(connect_status(&g, "other.test:443").starts_with("HTTP/1.1 502 "));
}

#[test]
fn absolute_form_get_is_forwarded() {
    let web = hello_server();
    let g = guard(TestHooks {
        connect_map: mapped(&[("www.example.test", 80, web.addr)]),
        ..TestHooks::default()
    });
    let mut s = client(&g);
    s.write_all(
        b"GET http://www.example.test/path?q=1 HTTP/1.1\r\n\
          Host: www.example.test\r\n\
          Proxy-Connection: keep-alive\r\n\
          Proxy-Authorization: Basic Y2xpZW50OnNlY3JldA==\r\n\
          User-Agent: test-agent\r\n\
          Accept: */*\r\n\r\n",
    )
    .unwrap();
    let (head, body) = read_response(&mut s);
    assert!(head.starts_with("HTTP/1.1 200 OK\r\n"), "{head}");
    assert_eq!(body, b"hello GET /path?q=1");
    // The target's `connection: close` is not passed on: the client
    // connection stays open.
    assert!(
        !head.to_ascii_lowercase().contains("connection: close"),
        "{head}"
    );

    // A POST with a body on the same client connection.
    s.write_all(
        b"POST http://www.example.test/form HTTP/1.1\r\nHost: www.example.test\r\nContent-Length: 7\r\n\r\na=1&b=2",
    )
    .unwrap();
    let (_, body) = read_response(&mut s);
    assert_eq!(body, b"hello POST /form");

    let requests = web.requests();
    assert_eq!(requests.len(), 2);
    let get = &requests[0];
    assert_eq!(
        (get.method.as_str(), get.target.as_str()),
        ("GET", "/path?q=1")
    );
    assert_eq!(get.header("host"), Some("www.example.test"));
    assert_eq!(get.header("connection"), Some("close"));
    assert_eq!(get.header("user-agent"), Some("test-agent"));
    assert_eq!(get.header("accept"), Some("*/*"));
    assert!(
        get.headers.iter().all(|(k, _)| !k.starts_with("proxy-")),
        "{:?}",
        get.headers
    );
    assert_eq!(requests[1].body, b"a=1&b=2");
    assert_eq!(requests[1].header("connection"), Some("close"));

    // The target is resolved from the URL, not from `Host`.
    let mut s = client(&g);
    s.write_all(b"GET http://www.example.test/h HTTP/1.1\r\nHost: evil.test\r\n\r\n")
        .unwrap();
    let (_, body) = read_response(&mut s);
    assert_eq!(body, b"hello GET /h");
    assert_eq!(web.requests()[2].header("host"), Some("www.example.test"));

    // A path-less URL is sent as `/`; a port goes into `Host`.
    let g2 = guard(TestHooks {
        connect_map: mapped(&[("www.example.test", 8080, web.addr)]),
        ..TestHooks::default()
    });
    let mut s = client(&g2);
    s.write_all(b"GET http://www.example.test:8080 HTTP/1.1\r\n\r\n")
        .unwrap();
    let (_, body) = read_response(&mut s);
    assert_eq!(body, b"hello GET /");
    assert_eq!(
        web.requests()[3].header("host"),
        Some("www.example.test:8080")
    );

    // Origin-form, a scheme other than http, and garbage are closed.
    for bad in [
        "GET / HTTP/1.1\r\n\r\n",
        "GET https://www.example.test/ HTTP/1.1\r\n\r\n",
        "GET ftp://www.example.test/ HTTP/1.1\r\n\r\n",
        "GET http://user@www.example.test/ HTTP/1.1\r\n\r\n",
        "garbage\r\n\r\n",
    ] {
        let mut s = client(&g);
        s.write_all(bad.as_bytes()).unwrap();
        assert_eq!(read_to_close(&mut s), b"", "{bad:?}");
    }
    assert_eq!(web.requests().len(), 4);
}

#[test]
fn keepalive_requests_routed_each() {
    let web = hello_server();
    let private = Untouched::bind(LOOPBACK).unwrap();
    let g = guard(TestHooks {
        connect_map: mapped(&[("public.test", 80, web.addr)]),
        resolve_map: resolved(&[("private.test", &[LOOPBACK])]),
        ..TestHooks::default()
    });
    let port = private.port();

    // GET public, then GET private on the same connection.
    let mut s = client(&g);
    s.write_all(b"GET http://public.test/one HTTP/1.1\r\nHost: public.test\r\n\r\n")
        .unwrap();
    let (_, body) = read_response(&mut s);
    assert_eq!(body, b"hello GET /one");
    write!(
        s,
        "GET http://private.test:{port}/two HTTP/1.1\r\nHost: public.test\r\n\r\n"
    )
    .unwrap();
    assert_eq!(read_to_close(&mut s), b"");

    // GET public, then CONNECT private on the same connection.
    let mut s = client(&g);
    s.write_all(b"GET http://public.test/three HTTP/1.1\r\n\r\n")
        .unwrap();
    let (_, body) = read_response(&mut s);
    assert_eq!(body, b"hello GET /three");
    write!(s, "CONNECT private.test:{port} HTTP/1.1\r\n\r\n").unwrap();
    let (head, _) = read_head(&mut s);
    assert!(head.starts_with("HTTP/1.1 502 "), "{head}");
    assert_eq!(read_to_close(&mut s), b"");

    // A pipelined pair in one write: the first answered, the second
    // refused on its own.
    let mut s = client(&g);
    write!(
        s,
        "GET http://public.test/four HTTP/1.1\r\n\r\nGET http://private.test:{port}/five HTTP/1.1\r\n\r\n"
    )
    .unwrap();
    let (_, body) = read_response(&mut s);
    assert_eq!(body, b"hello GET /four");
    assert_eq!(read_to_close(&mut s), b"");

    private.assert_untouched();
    let targets: Vec<String> = web.requests().into_iter().map(|r| r.target).collect();
    assert_eq!(targets, ["/one", "/three", "/four"]);
}

#[test]
fn private_target_refused_and_no_connection() {
    let listener = Untouched::bind(LOOPBACK).unwrap();
    let port = listener.port();
    let metadata = IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254));
    let g = guard(TestHooks {
        resolve_map: resolved(&[
            ("loop.test", &[LOOPBACK]),
            ("metadata.test", &[metadata]),
            (
                "mixed.test",
                &[LOOPBACK, IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), metadata],
            ),
        ]),
        ..TestHooks::default()
    });
    for host in ["loop.test", "metadata.test", "mixed.test"] {
        let started = Instant::now();
        let status = connect_status(&g, &format!("{host}:{port}"));
        assert!(status.starts_with("HTTP/1.1 502 "), "{host}: {status}");
        assert_get_closed(&g, &format!("http://{host}:{port}/"));
        assert!(started.elapsed() < Duration::from_millis(500), "{host}");
    }
    assert!(connect_status(&g, "metadata.test:80").starts_with("HTTP/1.1 502 "));
    assert_get_closed(&g, "http://metadata.test/latest/meta-data/");

    // Literal addresses through the system resolver (no DNS query: these
    // are all numeric to getaddrinfo, the inet_aton forms included).
    let g = guard(TestHooks::default());
    for host in [
        "127.0.0.1",
        "0.0.0.0",
        "10.1.2.3",
        "169.254.169.254",
        "2130706433",
        "127.1",
        "0x7f000001",
    ] {
        let status = connect_status(&g, &format!("{host}:{port}"));
        assert!(status.starts_with("HTTP/1.1 502 "), "{host}: {status}");
        assert_get_closed(&g, &format!("http://{host}:{port}/"));
    }
    listener.assert_untouched();
}

#[test]
fn ipv6_and_mapped_forms_refused() {
    let v4 = Untouched::bind(LOOPBACK).unwrap();
    let port = v4.port();
    // The same port on ::1, where the platform has it.
    let v6 = Untouched::bind_at("::1".parse().unwrap(), port);
    let g = guard(TestHooks::default());
    for host in [
        "[::1]",
        "[::ffff:127.0.0.1]",
        "[::ffff:7f00:1]",
        "[::127.0.0.1]",
        "[64:ff9b::7f00:1]",
        "[2002:7f00:1::1]",
        "[fe80::1]",
        "[fc00::1]",
        "[::]",
    ] {
        let status = connect_status(&g, &format!("{host}:{port}"));
        assert!(status.starts_with("HTTP/1.1 502 "), "{host}: {status}");
        assert_get_closed(&g, &format!("http://{host}:{port}/"));
    }
    // Unbracketed IPv6 is not an authority.
    let status = connect_status(&g, &format!("::1:{port}"));
    assert!(status.starts_with("HTTP/1.1 502 "), "{status}");

    let g = guard(TestHooks {
        resolve_map: resolved(&[(
            "six.test",
            &["::1".parse().unwrap(), "::ffff:127.0.0.1".parse().unwrap()],
        )]),
        ..TestHooks::default()
    });
    let status = connect_status(&g, &format!("six.test:{port}"));
    assert!(status.starts_with("HTTP/1.1 502 "), "{status}");
    assert_get_closed(&g, &format!("http://six.test:{port}/"));

    v4.assert_untouched();
    if let Some(v6) = v6 {
        v6.assert_untouched();
    }
}

/// An upstream proxy fake: records each request head; answers `CONNECT`
/// with [`CONNECT_OK`] (or 407 for a host containing `denied`) and then
/// echoes; answers anything else with a 200 naming the request target.
fn upstream_proxy(seen: Arc<Mutex<Vec<String>>>) -> ScriptedTcp {
    ScriptedTcp::start(move |mut conn: TcpStream, s: &Stopper| {
        let Some(req) = read_http_request(&mut conn, s) else {
            return;
        };
        let mut head = format!("{} {}", req.method, req.target);
        for (k, v) in &req.headers {
            head.push_str(&format!("\n{k}: {v}"));
        }
        seen.lock().unwrap().push(head);
        if req.method == "CONNECT" {
            if req.target.contains("denied") {
                let _ = conn.write_all(
                    b"HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\n\r\n",
                );
                return;
            }
            let _ = conn.write_all(CONNECT_OK);
            let mut chunk = [0u8; 4096];
            while !s.stopped() {
                match conn.read(&mut chunk) {
                    Ok(0) => return,
                    Ok(n) => {
                        if conn.write_all(&chunk[..n]).is_err() {
                            return;
                        }
                    }
                    Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {}
                    Err(_) => return,
                }
            }
        } else if req.target.contains("denied") {
            let _ = conn.write_all(
                b"HTTP/1.1 407 Proxy Authentication Required\r\n\
                  Proxy-Authenticate: Basic realm=\"p\"\r\nContent-Length: 4\r\n\r\nauth",
            );
        } else {
            let body = format!("via proxy {}", req.target);
            let _ = conn.write_all(&http_response(200, "OK", "text/html", body.as_bytes()));
        }
    })
}

#[test]
fn chains_to_upstream_proxy_without_bypass() {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let proxy = upstream_proxy(seen.clone());
    let proxies = Proxies::system(&TestHooks {
        proxies: Some(vec![
            (
                "http".to_string(),
                "http://us%65r:p%40ss@proxy.test:3128".to_string(),
            ),
            (
                "https".to_string(),
                "http://user:secret@proxy.test:3128".to_string(),
            ),
            // Upstream's Chrome has no bypass, so neither does the guard.
            ("no".to_string(), "*".to_string()),
        ]),
        ..TestHooks::default()
    });
    // `private.test` resolves to loopback locally; through the user's
    // proxy, the proxy resolves it (deviation 21: not covered).
    let g = guard_with(
        proxies,
        TestHooks {
            connect_map: mapped(&[("proxy.test", 3128, proxy.addr)]),
            resolve_map: resolved(&[("private.test", &[LOOPBACK])]),
            ..TestHooks::default()
        },
    );

    let mut s = client(&g);
    s.write_all(
        b"GET http://private.test/x?y HTTP/1.1\r\nHost: private.test\r\n\
          Proxy-Authorization: Basic Y2xpZW50\r\nProxy-Connection: keep-alive\r\n\r\n",
    )
    .unwrap();
    let (head, body) = read_response(&mut s);
    assert!(head.starts_with("HTTP/1.1 200 OK"), "{head}");
    assert_eq!(body, b"via proxy http://private.test/x?y");

    let mut t = client(&g);
    t.write_all(b"CONNECT private.test:443 HTTP/1.1\r\nHost: private.test:443\r\n\r\n")
        .unwrap();
    let (head, _) = read_head(&mut t);
    assert!(head.starts_with("HTTP/1.1 200 "), "{head}");
    exchange_tunnel(&mut t, b"through the upstream");

    // The upstream wants credentials (Plan 3 ruling R11: never sent). For
    // absolute-form its 407 is relayed; for CONNECT it becomes 502.
    let mut s = client(&g);
    s.write_all(b"GET http://denied.test/ HTTP/1.1\r\n\r\n")
        .unwrap();
    let (head, body) = read_response(&mut s);
    assert!(head.starts_with("HTTP/1.1 407 "), "{head}");
    assert!(head.contains("Proxy-Authenticate: Basic"), "{head}");
    assert_eq!(body, b"auth");
    assert!(connect_status(&g, "denied.test:443").starts_with("HTTP/1.1 502 "));

    let seen = seen.lock().unwrap().clone();
    assert_eq!(seen.len(), 4, "{seen:#?}");
    // No request carries credentials: neither the URL's nor the client's.
    for request in &seen {
        assert!(
            !request.contains("proxy-authorization"),
            "credentials sent: {request}"
        );
    }
    let get: Vec<&str> = seen[0].lines().collect();
    assert_eq!(get[0], "GET http://private.test/x?y");
    assert!(get.contains(&"host: private.test"), "{get:?}");
    assert!(get.contains(&"connection: close"), "{get:?}");
    assert!(!get.contains(&"proxy-connection: keep-alive"), "{get:?}");
    let connect: Vec<&str> = seen[1].lines().collect();
    assert_eq!(connect[0], "CONNECT private.test:443");
    assert!(connect.contains(&"host: private.test:443"), "{connect:?}");
    assert!(seen[2].starts_with("GET http://denied.test/"));
    assert!(seen[3].starts_with("CONNECT denied.test:443"));
}

/// The sockets of this process bound to `local` (with a peer, so not a
/// listener), or connected to `peer`.
fn sockets(local: Option<SocketAddr>, peer: Option<SocketAddr>) -> usize {
    let addr_of = |fd: i32, remote: bool| -> Option<SocketAddr> {
        // SAFETY: a zeroed sockaddr_storage with its true length is a
        // valid out buffer; a bad fd just fails.
        let mut ss: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
        let mut len = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
        let p = std::ptr::addr_of_mut!(ss).cast::<libc::sockaddr>();
        let rc = unsafe {
            if remote {
                libc::getpeername(fd, p, &mut len)
            } else {
                libc::getsockname(fd, p, &mut len)
            }
        };
        if rc != 0 || i32::from(ss.ss_family) != libc::AF_INET {
            return None;
        }
        // SAFETY: an AF_INET address is a sockaddr_in.
        let sin = unsafe { &*p.cast::<libc::sockaddr_in>() };
        Some(SocketAddr::from((
            Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr)),
            u16::from_be(sin.sin_port),
        )))
    };
    (0..4096)
        .filter(|&fd| {
            let (mine, theirs) = (addr_of(fd, false), addr_of(fd, true));
            theirs.is_some()
                && local.is_none_or(|l| mine == Some(l))
                && peer.is_none_or(|p| theirs == Some(p))
        })
        .count()
}

/// Waits (up to 2 s) until `f` gives `want`; returns the last value.
fn settle(want: usize, f: impl Fn() -> usize) -> usize {
    let end = Instant::now() + Duration::from_secs(2);
    loop {
        let got = f();
        if got == want || Instant::now() > end {
            return got;
        }
        thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn connections_hold_two_descriptors() {
    let echo = echo_server();
    let silent = FakeHttp::start(|_| HttpReply::Silent);
    let g = guard(TestHooks {
        connect_map: mapped(&[
            ("tunnel.test", 443, echo.addr),
            ("silent.test", 80, silent.addr),
        ]),
        ..TestHooks::default()
    });
    let at_guard = || sockets(Some(g.addr()), None);

    // A tunnel: one socket from the client, one to the target.
    let mut tunnel = client(&g);
    tunnel
        .write_all(b"CONNECT tunnel.test:443 HTTP/1.1\r\n\r\n")
        .unwrap();
    let (head, _) = read_head(&mut tunnel);
    assert!(head.starts_with("HTTP/1.1 200 "));
    exchange_tunnel(&mut tunnel, b"counted");
    assert_eq!(at_guard(), 1);
    assert_eq!(sockets(None, Some(echo.addr)), 1);
    drop(tunnel);
    assert_eq!(settle(0, at_guard), 0);
    assert_eq!(settle(0, || sockets(None, Some(echo.addr))), 0);

    // A forwarded request waiting for its response: the same.
    let mut waiting = client(&g);
    waiting
        .write_all(b"GET http://silent.test/ HTTP/1.1\r\n\r\n")
        .unwrap();
    assert_eq!(settle(1, || sockets(None, Some(silent.addr))), 1);
    assert_eq!(at_guard(), 1);
}

#[test]
fn oversized_head_is_rejected() {
    let web = hello_server();
    let g = guard(TestHooks {
        connect_map: mapped(&[("www.example.test", 80, web.addr)]),
        ..TestHooks::default()
    });

    // Just under 64 KiB in all: forwarded.
    let mut s = client(&g);
    let start = "GET http://www.example.test/big HTTP/1.1\r\nX-Big: ";
    let filler = "a".repeat(64 * 1024 - start.len() - 4);
    s.write_all(format!("{start}{filler}\r\n\r\n").as_bytes())
        .unwrap();
    let (_, body) = read_response(&mut s);
    assert_eq!(body, b"hello GET /big");
    assert_eq!(
        web.requests()[0].header("x-big").map(str::len),
        Some(filler.len())
    );

    // One byte more, and a head that never ends: closed with no reply.
    for extra in [1, 200_000] {
        let mut s = client(&g);
        let filler = "a".repeat(64 * 1024 - start.len() - 4 + extra);
        let head = format!("{start}{filler}\r\n\r\n");
        let writer = {
            let mut w = s.try_clone().unwrap();
            thread::spawn(move || {
                let _ = w.write_all(head.as_bytes());
            })
        };
        assert_eq!(read_to_close(&mut s), b"", "extra {extra}");
        writer.join().unwrap();
    }
    for method in [
        "CONNECT www.example.test:80",
        "GET http://www.example.test/",
    ] {
        let mut s = client(&g);
        let head = format!("{method} HTTP/1.1\r\nX: {}", "b".repeat(70_000));
        let writer = {
            let mut w = s.try_clone().unwrap();
            thread::spawn(move || {
                let _ = w.write_all(head.as_bytes());
            })
        };
        assert_eq!(read_to_close(&mut s), b"", "{method}");
        writer.join().unwrap();
    }
    assert_eq!(web.requests().len(), 1);
}

#[test]
fn drop_closes_connections() {
    let echo = echo_server();
    let silent = FakeHttp::start(|_| HttpReply::Silent);
    let g = guard(TestHooks {
        connect_map: mapped(&[
            ("tunnel.test", 443, echo.addr),
            ("silent.test", 80, silent.addr),
        ]),
        ..TestHooks::default()
    });
    let addr = g.addr();

    // An open tunnel.
    let mut tunnel = client(&g);
    tunnel
        .write_all(b"CONNECT tunnel.test:443 HTTP/1.1\r\n\r\n")
        .unwrap();
    let (head, _) = read_head(&mut tunnel);
    assert!(head.starts_with("HTTP/1.1 200 "));
    exchange_tunnel(&mut tunnel, b"open");
    // A request waiting for a reply that never comes.
    let mut waiting = client(&g);
    waiting
        .write_all(b"GET http://silent.test/ HTTP/1.1\r\n\r\n")
        .unwrap();
    // A half-sent head, and an idle connection.
    let mut partial = client(&g);
    partial.write_all(b"GET http://silent.te").unwrap();
    let mut idle = client(&g);
    thread::sleep(Duration::from_millis(300));
    assert_eq!(silent.connections(), 1);

    let started = Instant::now();
    drop(g);
    let took = started.elapsed();
    assert!(took < Duration::from_millis(200), "drop took {took:?}");

    for (name, s) in [
        ("tunnel", &mut tunnel),
        ("waiting", &mut waiting),
        ("partial", &mut partial),
        ("idle", &mut idle),
    ] {
        let t = Instant::now();
        assert_eq!(read_to_close(s), b"", "{name}");
        assert!(
            t.elapsed() < Duration::from_millis(200),
            "{name} still open"
        );
    }
    // Nothing listens any more.
    assert!(TcpStream::connect_timeout(&addr, Duration::from_millis(500)).is_err());
}

/// A target that answers by request target and never closes first, so a
/// response the guard delimits by closing would hang the client.
fn framing_server(seen: Arc<Mutex<Vec<Vec<u8>>>>) -> ScriptedTcp {
    ScriptedTcp::start(move |mut conn: TcpStream, s: &Stopper| {
        let mut buf = Vec::new();
        let mut chunk = [0u8; 4096];
        let complete = |buf: &[u8]| {
            let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") else {
                return false;
            };
            let head = String::from_utf8_lossy(&buf[..i]).to_ascii_lowercase();
            !head.contains("transfer-encoding: chunked") || buf.ends_with(b"\r\n0\r\n\r\n")
        };
        while !complete(&buf) {
            if s.stopped() {
                return;
            }
            match conn.read(&mut chunk) {
                Ok(0) => return,
                Ok(n) => buf.extend_from_slice(&chunk[..n]),
                Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {}
                Err(_) => return,
            }
        }
        seen.lock().unwrap().push(buf.clone());
        let target = String::from_utf8_lossy(&buf)
            .split(' ')
            .nth(1)
            .unwrap_or("")
            .to_string();
        let reply: &[u8] = match target.as_str() {
            "/chunked" => {
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n5\r\nhello\r\n0\r\nX-Trailer: 1\r\n\r\n"
            }
            "/head" => b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n",
            "/continue" => b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
            "/empty" => b"HTTP/1.1 204 No Content\r\n\r\n",
            "/post" => b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\npost",
            "/close" => {
                let _ = conn.write_all(b"HTTP/1.0 200 OK\r\n\r\nuntil close");
                return;
            }
            // Not HTTP (HTTP/0.9 to Chrome): long, short, and nothing.
            "/nonhttp" => {
                let _ = conn.write_all(b"SSH-2.0-OpenSSH_9.6\r\nProtocol mismatch.\n");
                return;
            }
            "/short" => {
                let _ = conn.write_all(b"abc");
                return;
            }
            "/nothing" => return,
            _ => b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n",
        };
        let _ = conn.write_all(reply);
        // Stay open until the guard closes its side.
        while !s.stopped() {
            match conn.read(&mut chunk) {
                Ok(0) => return,
                Ok(_) => {}
                Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {}
                Err(_) => return,
            }
        }
    })
}

#[test]
fn response_framing_is_relayed() {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let web = framing_server(seen.clone());
    let g = guard(TestHooks {
        connect_map: mapped(&[("f.test", 80, web.addr)]),
        ..TestHooks::default()
    });
    let mut s = client(&g);
    let deadline = Instant::now() + Duration::from_secs(5);

    // Chunked: relayed verbatim, trailer included; the client connection
    // stays open although the target never closed.
    s.write_all(b"GET http://f.test/chunked HTTP/1.1\r\n\r\n")
        .unwrap();
    let (head, mut rest) = read_head(&mut s);
    assert!(head.starts_with("HTTP/1.1 200 OK\r\n"), "{head}");
    assert!(!head.to_ascii_lowercase().contains("connection:"), "{head}");
    let want = b"5\r\nhello\r\n0\r\nX-Trailer: 1\r\n\r\n";
    while rest.len() < want.len() {
        let mut chunk = [0u8; 256];
        let n = s.read(&mut chunk).unwrap();
        assert!(n > 0);
        rest.extend_from_slice(&chunk[..n]);
    }
    assert_eq!(rest, want);

    // HEAD: no body despite Content-Length.
    s.write_all(b"HEAD http://f.test/head HTTP/1.1\r\n\r\n")
        .unwrap();
    let (head, rest) = read_head(&mut s);
    assert!(head.contains("Content-Length: 100"), "{head}");
    assert!(rest.is_empty());

    // 1xx is passed through before the final response; 204 has no body.
    s.write_all(b"GET http://f.test/continue HTTP/1.1\r\n\r\n")
        .unwrap();
    let want: &[u8] =
        b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
    let mut got = Vec::new();
    while got.len() < want.len() {
        let mut chunk = [0u8; 256];
        let n = s.read(&mut chunk).unwrap();
        assert!(n > 0);
        got.extend_from_slice(&chunk[..n]);
    }
    assert_eq!(String::from_utf8_lossy(&got), String::from_utf8_lossy(want));
    s.write_all(b"GET http://f.test/empty HTTP/1.1\r\n\r\n")
        .unwrap();
    let (head, rest) = read_head(&mut s);
    assert!(head.starts_with("HTTP/1.1 204 "), "{head}");
    assert!(rest.is_empty());

    // A chunked request body is relayed verbatim.
    s.write_all(
        b"POST http://f.test/post HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n",
    )
    .unwrap();
    let (_, body) = read_response(&mut s);
    assert_eq!(body, b"post");

    // Close-delimited (HTTP/1.0, no length): `Connection: close`, then
    // the client connection closes.
    s.write_all(b"GET http://f.test/close HTTP/1.1\r\n\r\n")
        .unwrap();
    let (head, rest) = read_head(&mut s);
    assert!(head.starts_with("HTTP/1.0 200 OK\r\n"), "{head}");
    assert!(head.contains("Connection: close\r\n"), "{head}");
    let mut body = rest;
    body.extend(read_to_close(&mut s));
    assert_eq!(body, b"until close");
    assert!(Instant::now() < deadline);

    // `Proxy-Connection: close` from the client: closed after the reply.
    let mut s = client(&g);
    s.write_all(b"HEAD http://f.test/head HTTP/1.1\r\nProxy-Connection: close\r\n\r\n")
        .unwrap();
    let (head, _) = read_head(&mut s);
    assert!(head.contains("Connection: close\r\n"), "{head}");
    assert_eq!(read_to_close(&mut s), b"");

    let seen = seen.lock().unwrap();
    let post = seen.iter().find(|r| r.starts_with(b"POST")).unwrap();
    assert!(post.ends_with(
        b"\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n3\r\nabc\r\n0\r\n\r\n"
    ));
}

/// Follow-up 2: a reply that is not HTTP (no `http` in its first bytes,
/// as Chrome tells) is relayed verbatim up to the target's close, then the
/// client connection closes, so Chrome reads what it would without the
/// guard. A target that closes without a byte, and a refused one, get the
/// client connection closed without a byte.
#[test]
fn non_http_reply_is_relayed_verbatim() {
    let web = framing_server(Arc::new(Mutex::new(Vec::new())));
    let g = guard(TestHooks {
        connect_map: mapped(&[("f.test", 80, web.addr)]),
        ..TestHooks::default()
    });
    for (path, want) in [
        (
            "/nonhttp",
            &b"SSH-2.0-OpenSSH_9.6\r\nProtocol mismatch.\n"[..],
        ),
        ("/short", b"abc"),
        ("/nothing", b""),
    ] {
        let mut s = client(&g);
        s.write_all(format!("GET http://f.test{path} HTTP/1.1\r\n\r\n").as_bytes())
            .unwrap();
        assert_eq!(read_to_close(&mut s), want, "{path}");
    }
    let private = Untouched::bind(IpAddr::V4(Ipv4Addr::LOCALHOST)).unwrap();
    let g = guard(TestHooks {
        resolve_map: resolved(&[("private.test", &[IpAddr::V4(Ipv4Addr::LOCALHOST)])]),
        ..TestHooks::default()
    });
    assert_get_closed(&g, &format!("http://private.test:{}/", private.port()));
    private.assert_untouched();
}

/// fix-plan Task 1: the guard logs why it answered each request, and the
/// log says so by the time the client has the answer (a refused HTTPS
/// upgrade reaches Chrome as `net::ERR_BLOCKED_BY_CLIENT`, which
/// `Browser::get` renders only when the log clears it). A policy refusal
/// (private addresses only, a name that does not resolve, an authority
/// that does not parse) blocks; a failure of a target the policy let
/// through (a closed port) does not.
#[test]
fn refusal_log_records_before_the_answer() {
    let closed = {
        let l = TcpListener::bind((LOOPBACK, 0)).unwrap();
        l.local_addr().unwrap()
    };
    let web = hello_server();
    let g = guard(TestHooks {
        connect_map: mapped(&[("pub.test", 443, closed), ("web.test", 80, web.addr)]),
        resolve_map: resolved(&[
            ("priv.example.org", &[LOOPBACK]),
            ("ten.example.org", &[IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))]),
        ]),
        ..TestHooks::default()
    });
    let log = g.refusals();
    let nav = log.navigation();
    let check = |host: &str| nav.check(Some(host));

    assert!(connect_status(&g, "priv.example.org:443").starts_with("HTTP/1.1 502"));
    assert_eq!(check("priv.example.org"), RefusalCheck::Blocked);
    assert!(connect_status(&g, "TEN.example.org.:443").starts_with("HTTP/1.1 502"));
    assert_eq!(check("ten.example.org"), RefusalCheck::Blocked);
    assert!(connect_status(&g, "nx.example.org:443").starts_with("HTTP/1.1 502"));
    assert_eq!(check("nx.example.org"), RefusalCheck::Blocked);
    // The target's own failure: cleared, so it renders as under upstream.
    assert!(connect_status(&g, "pub.test:443").starts_with("HTTP/1.1 502"));
    assert_eq!(check("pub.test"), RefusalCheck::Clear);
    assert_eq!(check("other.example.org"), RefusalCheck::Clear);

    // Absolute form: refused before the client connection is closed.
    let nav2 = log.navigation();
    assert_get_closed(&g, "http://priv.example.org/");
    assert_eq!(nav2.check(Some("priv.example.org")), RefusalCheck::Blocked);
    let mut s = client(&g);
    write!(s, "GET http://web.test/ HTTP/1.1\r\nHost: web.test\r\n\r\n").unwrap();
    let (head, _) = read_response(&mut s);
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    assert_eq!(nav2.check(Some("web.test")), RefusalCheck::Clear);

    // An authority that does not parse blocks every host.
    let nav3 = log.navigation();
    assert!(connect_status(&g, "a@b.example.org:443").starts_with("HTTP/1.1 502"));
    assert_eq!(nav3.check(Some("web.test")), RefusalCheck::Blocked);
}

/// fix-plan Task 1: a `CONNECT` the guard cannot route (an upstream proxy
/// it cannot chain) blocks every host, so nothing it refused renders.
#[test]
fn refusal_log_unchainable_proxy_blocks_every_host() {
    let hooks = TestHooks {
        proxies: Some(vec![(
            "https".to_string(),
            "socks5://proxy.test:1080".to_string(),
        )]),
        connect_map: mapped(&[]),
        ..TestHooks::default()
    };
    let g = guard_with(Proxies::system(&hooks), hooks);
    let log = g.refusals();
    let nav = log.navigation();
    assert!(connect_status(&g, "pub.example.org:443").starts_with("HTTP/1.1 502"));
    assert_eq!(nav.check(Some("pub.example.org")), RefusalCheck::Blocked);
    assert_eq!(nav.check(Some("any.example.org")), RefusalCheck::Blocked);
}

/// fix-plan Task 1: a request whose resolution is slow stays in flight
/// (pending) until the guard decides, then is refused for a private
/// address.
#[test]
fn refusal_log_slow_resolution_is_pending() {
    let g = GuardProxy::start(
        Arc::new(Proxies::default()),
        TestHooks {
            resolve_map: resolved(&[(
                "slow.example.org",
                &[IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))],
            )]),
            resolve_delay: Some(Duration::from_millis(600)),
            ..TestHooks::default()
        },
        Duration::from_secs(5),
    )
    .expect("guard starts");
    let log = g.refusals();
    let nav = log.navigation();
    let mut s = client(&g);
    write!(
        s,
        "CONNECT slow.example.org:443 HTTP/1.1\r\nHost: slow.example.org:443\r\n\r\n"
    )
    .unwrap();
    let deadline = Instant::now() + Duration::from_secs(2);
    while nav.check(Some("slow.example.org")) == RefusalCheck::Clear {
        assert!(Instant::now() < deadline, "the request was never logged");
        thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(nav.check(Some("slow.example.org")), RefusalCheck::Pending);
    let (head, _) = read_head(&mut s);
    assert!(head.starts_with("HTTP/1.1 502"), "{head}");
    assert_eq!(nav.check(Some("slow.example.org")), RefusalCheck::Blocked);
}
