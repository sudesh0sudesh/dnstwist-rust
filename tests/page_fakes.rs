//! The page-fetch fakes of `tests/support/fakes.rs` (the Rust side of
//! `tools/reference/fakes.py`): `http` routes, `delay_ms`, `body_repeat`,
//! `stall_after_headers`, TLS, the `proxy` kind (absolute-form and
//! `CONNECT`) and the raw request recording that the page goldens
//! (`tests/golden/page`, `golden.py --page-only`) store.

mod support;

use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName};
use serde_json::{Value, json};
use std::io::{ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};
use support::fakes::{CONNECT_OK, ConnectFakes, Scenario, page_scenarios, tls_dir};

const WWW: &str = "www.example.test:80";
const SECURE: &str = "secure.test:443";
const PROXY: &str = "proxy.test:3128";

fn start(connect: Value) -> ConnectFakes {
    Scenario {
        name: "smoke".to_string(),
        json: json!({ "connect": connect }),
        dns_servers: Vec::new(),
    }
    .start_connect()
}

fn addr(fakes: &ConnectFakes, key: &str) -> SocketAddr {
    fakes.endpoint(key).addr
}

fn connect(addr: SocketAddr) -> TcpStream {
    let tcp = TcpStream::connect(addr).unwrap();
    tcp.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    tcp
}

/// Sends `request` and reads to EOF (the fake half-closes after its reply).
fn exchange(mut stream: impl Read + Write, request: &[u8]) -> Vec<u8> {
    stream.write_all(request).unwrap();
    stream.flush().unwrap();
    let mut out = Vec::new();
    stream.read_to_end(&mut out).unwrap();
    out
}

/// A TLS client that trusts only the test certificate.
fn tls(tcp: TcpStream, name: &str) -> rustls::StreamOwned<rustls::ClientConnection, TcpStream> {
    let mut roots = rustls::RootCertStore::empty();
    for cert in CertificateDer::pem_file_iter(tls_dir().join("cert.pem")).unwrap() {
        roots.add(cert.unwrap()).unwrap();
    }
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let server = ServerName::try_from(name.to_string()).unwrap();
    let conn = rustls::ClientConnection::new(Arc::new(config), server).unwrap();
    rustls::StreamOwned::new(conn, tcp)
}

fn get(target: &str, host: &str) -> Vec<u8> {
    format!("GET {target} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n").into_bytes()
}

#[test]
fn fakes_serve_routes_and_tls() {
    let fakes = start(json!({
        WWW: {
            "kind": "http",
            "response": "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
            "routes": {
                "/big?x=1": {
                    "response": "HTTP/1.0 200 OK\r\n\r\n",
                    "body_repeat": {"chunk": "a\u{e9}", "times": 1000},
                },
                "/slow": {"response": "HTTP/1.1 204 No Content\r\n\r\n", "delay_ms": 200},
                "/stall": {
                    "response": "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nab",
                    "stall_after_headers": true,
                },
                "http://www.example.test/abs": {
                    "response": "HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nabs",
                },
            },
        },
        SECURE: {
            "kind": "http",
            "tls": true,
            "response": "HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nsecure",
        },
        PROXY: {"kind": "proxy"},
    }));
    let www = addr(&fakes, WWW);
    let mut sent_www = Vec::new();
    let mut sent_secure = Vec::new();

    // the fallback response, for a target without a route
    let req = get("/", "www.example.test");
    assert_eq!(
        exchange(connect(www), &req),
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
    );
    sent_www.push(req);

    // body_repeat: latin-1 chunk bytes, read to close
    let req = get("/big?x=1", "www.example.test");
    let mut want = b"HTTP/1.0 200 OK\r\n\r\n".to_vec();
    want.extend(b"a\xe9".repeat(1000));
    assert_eq!(exchange(connect(www), &req), want);
    sent_www.push(req);

    // delay_ms
    let req = get("/slow", "www.example.test");
    let t = Instant::now();
    assert_eq!(
        exchange(connect(www), &req),
        b"HTTP/1.1 204 No Content\r\n\r\n"
    );
    assert!(
        t.elapsed() >= Duration::from_millis(200),
        "{:?}",
        t.elapsed()
    );
    sent_www.push(req);

    // stall_after_headers: the head and 2 bytes, then silence, open
    let req = get("/stall", "www.example.test");
    let mut stream = connect(www);
    stream
        .set_read_timeout(Some(Duration::from_millis(400)))
        .unwrap();
    stream.write_all(&req).unwrap();
    let want = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nab";
    let mut got = Vec::new();
    let mut buf = [0u8; 256];
    let err = loop {
        match stream.read(&mut buf) {
            Ok(0) => panic!("stalled connection closed after {got:?}"),
            Ok(n) => got.extend_from_slice(&buf[..n]),
            Err(e) => break e,
        }
    };
    assert!(
        matches!(err.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut),
        "{err}"
    );
    assert_eq!(got, want);
    drop(stream);
    sent_www.push(req);

    // TLS, verified against the test certificate (it names every TLS host
    // of the page scenarios: secure.test, www.example.test, other.test)
    let req = get("/", "secure.test");
    let reply = exchange(tls(connect(addr(&fakes, SECURE)), "secure.test"), &req);
    assert_eq!(reply, b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nsecure");
    sent_secure.push(req);

    // proxy, absolute-form: forwarded as is, routed by the whole URL
    let req = get("http://www.example.test/abs", "www.example.test");
    assert_eq!(
        exchange(connect(addr(&fakes, PROXY)), &req),
        b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nabs"
    );
    sent_www.push(req.clone());
    let mut sent_proxy = vec![req];

    // proxy, CONNECT: 200, then TLS through the tunnel
    let connect_req = b"CONNECT secure.test:443 HTTP/1.1\r\nHost: secure.test:443\r\n\r\n".to_vec();
    let mut tunnel = connect(addr(&fakes, PROXY));
    tunnel.write_all(&connect_req).unwrap();
    let mut ok = vec![0u8; CONNECT_OK.len()];
    tunnel.read_exact(&mut ok).unwrap();
    assert_eq!(ok, CONNECT_OK);
    let req = get("/tunnelled", "secure.test");
    let reply = exchange(tls(tunnel, "secure.test"), &req);
    assert_eq!(reply, b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nsecure");
    sent_secure.push(req);
    sent_proxy.push(connect_req);

    // a proxy target that is not an endpoint: closed without a reply
    let req = get("http://nowhere.test/", "nowhere.test");
    assert_eq!(exchange(connect(addr(&fakes, PROXY)), &req), b"");
    sent_proxy.push(req);

    // every endpoint recorded what it received, per connection, in order
    // (the TLS endpoint the decrypted bytes, the proxy only the heads)
    let deadline = Instant::now() + Duration::from_secs(3);
    let recorded = loop {
        let r = fakes.requests();
        if r[WWW].len() == sent_www.len() || Instant::now() > deadline {
            break r;
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    assert_eq!(recorded[WWW], sent_www);
    assert_eq!(recorded[SECURE], sent_secure);
    assert_eq!(recorded[PROXY], sent_proxy);
}

/// As `fakes.py`: a head cut short by EOF still gets the (fallback)
/// response, and bytes sent after the reply are recorded too.
#[test]
fn partial_head_and_drain() {
    let fakes = start(json!({
        WWW: {"kind": "http", "response": "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"},
    }));
    let mut tcp = connect(addr(&fakes, WWW));
    tcp.write_all(b"GET /cut HTTP/1.1\r\nHost: x").unwrap();
    tcp.shutdown(std::net::Shutdown::Write).unwrap();
    let mut reply = Vec::new();
    tcp.read_to_end(&mut reply).unwrap();
    assert_eq!(reply, b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
    drop(tcp);

    let mut tcp = connect(addr(&fakes, WWW));
    tcp.write_all(b"GET / HTTP/1.1\r\n\r\n").unwrap();
    let mut reply = Vec::new();
    tcp.read_to_end(&mut reply).unwrap(); // the fake has half-closed
    tcp.write_all(b"late").unwrap();
    drop(tcp);

    let want = vec![
        b"GET /cut HTTP/1.1\r\nHost: x".to_vec(),
        b"GET / HTTP/1.1\r\n\r\nlate".to_vec(),
    ];
    let deadline = Instant::now() + Duration::from_secs(3);
    while fakes.requests()[WWW] != want && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(fakes.requests()[WWW], want);
}

/// A failed TLS handshake is recorded as an empty request.
#[test]
fn failed_handshake_records_nothing() {
    let fakes = start(json!({
        SECURE: {"kind": "http", "tls": true, "response": "HTTP/1.1 200 OK\r\n\r\n"},
    }));
    let mut tcp = connect(addr(&fakes, SECURE));
    tcp.write_all(b"GET / HTTP/1.1\r\n\r\n").unwrap(); // not a ClientHello
    let mut sink = Vec::new();
    let _ = tcp.read_to_end(&mut sink);
    drop(tcp);
    let deadline = Instant::now() + Duration::from_secs(3);
    while fakes.requests()[SECURE].is_empty() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(fakes.requests()[SECURE], vec![Vec::<u8>::new()]);
}

/// Every page scenario parses and its fakes start; each golden records the
/// same `connect` keys.
#[test]
fn page_scenarios_start() {
    let names = page_scenarios();
    assert!(names.len() >= 35, "{} page scenarios", names.len());
    let golden = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/golden/page");
    for name in names {
        let scenario = Scenario::load(&name);
        assert!(scenario.dns_servers.is_empty(), "{name}");
        let fakes = scenario.start_connect();
        let keys: Vec<&String> = scenario.json["connect"]
            .as_object()
            .unwrap()
            .keys()
            .collect();
        assert_eq!(fakes.endpoints.len(), keys.len(), "{name}");
        let fixture: Value = serde_json::from_str(
            &std::fs::read_to_string(golden.join(format!("{name}.json"))).unwrap(),
        )
        .unwrap();
        let recorded: Vec<&String> = fixture["requests"].as_object().unwrap().keys().collect();
        assert_eq!(recorded, keys, "{name}");
    }
}
