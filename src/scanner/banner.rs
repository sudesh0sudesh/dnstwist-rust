//! HTTP and SMTP banners and mxcheck, ported from upstream's
//! `_send_recv_tcp`, `_banner_http`, `_banner_smtp` and `_mxcheck`
//! (L921-985).
//!
//! # Banners
//!
//! Both banners are one `_send_recv_tcp`: connect with a fixed 2.0 s
//! timeout, send the request if there is one, and make a *single*
//! `recv(1024)`, so only what the first read returns (at most 1024 bytes)
//! is looked at. Any failure gives an empty response. The bytes are
//! decoded as UTF-8 with undecodable bytes dropped (Python
//! `errors='ignore'`), then split like `str.splitlines()` (which also
//! breaks at `\x0b`, `\x0c`, `\x1c`-`\x1e`, `\x85`, `U+2028` and `U+2029`).
//! Offsets count code points.
//!
//! # mxcheck and deviation 11
//!
//! Upstream reads once before each command and never looks at the reply to
//! `RCPT TO`, so any server that answers 2xx to the greeting, `EHLO` and
//! `MAIL FROM` is reported as accepting mail, and a multi-line `250-`
//! reply is read in pieces that desynchronise the dialogue. Here each step
//! reads one complete SMTP reply (continuation lines `ddd-` up to the final
//! `ddd ` line), every reply must be 2xx, and the reply to `RCPT TO` counts.
//!
//! # Deviation 17
//!
//! A null MX (`dns_mx[0] == ""`) is never contacted: upstream's
//! `connect(('', 25))` reaches the local host.
//!
//! # Time and cancellation
//!
//! Each connect, send and read gets its own timeout, as Python's socket
//! timeout does, but a whole banner or mxcheck never takes longer than 4
//! times that timeout (deviation 4), and every wait is cut into slices of
//! 100 ms that check the cancel token. Cancelled or timed out means "no
//! banner" and `false`.

use super::CancelToken;
use super::net::{self, WaitError};
use super::options::{TestHooks, Tunables};
use crate::py;
use std::io::{Read, Write};
use std::net::{IpAddr, TcpStream};
use std::time::{Duration, Instant};

/// `_send_recv_tcp`'s `timeout` default.
const BANNER_TIMEOUT: Duration = Duration::from_secs(2);
/// `_send_recv_tcp`'s `recv_bytes` default.
const BANNER_RECV: usize = 1024;
/// The most one SMTP reply may carry before mxcheck gives up on it.
const MAX_REPLY: usize = 64 * 1024;

/// What the network helpers need: tunables, test hooks and the token.
#[derive(Clone, Copy)]
pub(crate) struct NetCx<'a> {
    pub tunables: &'a Tunables,
    pub hooks: &'a TestHooks,
    pub cancel: &'a CancelToken,
    /// Deviation 21 opt-out.
    pub allow_private: bool,
}

/// The deadline for one operation: `timeout` from now, but never past the
/// overall `ceiling`.
fn op_deadline(timeout: Duration, ceiling: Instant) -> Instant {
    net::deadline_after(Instant::now(), timeout).min(ceiling)
}

/// Sends all of `data`, in slices.
fn send_all(
    stream: &mut TcpStream,
    data: &[u8],
    timeout: Duration,
    ceiling: Instant,
    cancel: &CancelToken,
) -> Result<(), WaitError> {
    let mut sent = 0;
    while sent < data.len() {
        let n = net::wait_slices(op_deadline(timeout, ceiling), cancel, |slice| {
            stream.set_write_timeout(Some(slice))?;
            match stream.write(&data[sent..]) {
                Ok(0) => Err(std::io::ErrorKind::WriteZero.into()),
                Ok(n) => Ok(Some(n)),
                Err(e) => Err(e),
            }
        })?;
        sent += n;
    }
    Ok(())
}

/// One `recv(max)`: what the first successful read returns (empty at
/// EOF).
fn recv_once(
    stream: &mut TcpStream,
    max: usize,
    timeout: Duration,
    ceiling: Instant,
    cancel: &CancelToken,
) -> Result<Vec<u8>, WaitError> {
    let mut buf = vec![0u8; max];
    let n = net::wait_slices(op_deadline(timeout, ceiling), cancel, |slice| {
        stream.set_read_timeout(Some(slice))?;
        stream.read(&mut buf).map(Some)
    })?;
    buf.truncate(n);
    Ok(buf)
}

/// Upstream `_send_recv_tcp`: the bytes of one `recv(1024)`, or nothing on
/// any failure.
fn send_recv_tcp(host: &str, port: u16, data: &[u8], cx: &NetCx<'_>) -> Vec<u8> {
    let ceiling = net::deadline_after(Instant::now(), BANNER_TIMEOUT.saturating_mul(4));
    let attempt = || -> Result<Vec<u8>, WaitError> {
        let mut stream = net::connect_cancellable(
            host,
            port,
            BANNER_TIMEOUT,
            cx.hooks,
            cx.allow_private,
            cx.cancel,
        )?;
        if !data.is_empty() {
            send_all(&mut stream, data, BANNER_TIMEOUT, ceiling, cx.cancel)?;
        }
        recv_once(&mut stream, BANNER_RECV, BANNER_TIMEOUT, ceiling, cx.cancel)
    };
    attempt().unwrap_or_default()
}

/// `bytes.decode('utf-8', errors='ignore')`.
fn decode_ignore(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len());
    for chunk in bytes.utf8_chunks() {
        out.push_str(chunk.valid());
    }
    out
}

/// Python `str.splitlines()`.
fn splitlines(text: &str) -> Vec<&str> {
    py::lines(text)
        .into_iter()
        .map(|line| {
            if let Some(rest) = line.strip_suffix("\r\n") {
                return rest;
            }
            let mut chars = line.chars();
            match chars.next_back() {
                Some(
                    '\n' | '\r' | '\x0b' | '\x0c' | '\x1c' | '\x1d' | '\x1e' | '\u{85}'
                    | '\u{2028}' | '\u{2029}',
                ) => chars.as_str(),
                _ => line,
            }
        })
        .collect()
}

/// Python `s[start:]` on code points.
fn tail(s: &str, start: usize) -> String {
    s.chars().skip(start).collect()
}

/// Upstream `_banner_http(ip, vhost)`: the value of the first `Server: `
/// header (as sent: nothing is stripped), if any.
pub(crate) fn banner_http(
    ip: IpAddr,
    vhost: &str,
    useragent: &str,
    cx: &NetCx<'_>,
) -> Option<String> {
    let request = format!("HEAD / HTTP/1.1\r\nHost: {vhost}\r\nUser-Agent: {useragent}\r\n\r\n");
    let response = decode_ignore(&send_recv_tcp(&ip.to_string(), 80, request.as_bytes(), cx));
    for field in splitlines(&response) {
        if py::py_lower(field).starts_with("server: ") {
            let banner = tail(field, 8);
            return (!banner.is_empty()).then_some(banner);
        }
    }
    None
}

/// Upstream `_banner_smtp(mx)`: the greeting's text after `220 `, stripped.
/// Nothing for a null MX (deviation 17).
pub(crate) fn banner_smtp(mx: &str, cx: &NetCx<'_>) -> Option<String> {
    if mx.is_empty() {
        return None;
    }
    let response = decode_ignore(&send_recv_tcp(mx, 25, b"", cx));
    let hello = *splitlines(&response).first()?;
    if hello.starts_with("220") {
        let banner = py::strip(&tail(hello, 4)).to_string();
        return (!banner.is_empty()).then_some(banner);
    }
    None
}

/// Reads one complete SMTP reply from `stream`: lines up to and including
/// the final one (a line whose fourth byte is not `-`). Bytes after it stay
/// in `pending` for the next reply. `None` on timeout, EOF, error or
/// cancel, or a reply larger than [`MAX_REPLY`].
fn read_reply(
    stream: &mut TcpStream,
    pending: &mut Vec<u8>,
    timeout: Duration,
    ceiling: Instant,
    cancel: &CancelToken,
) -> Option<Vec<Vec<u8>>> {
    let mut lines: Vec<Vec<u8>> = Vec::new();
    loop {
        while let Some(at) = pending.iter().position(|b| *b == b'\n') {
            let line: Vec<u8> = pending.drain(..=at).collect();
            let last = line.get(3) != Some(&b'-');
            lines.push(line);
            if last {
                return Some(lines);
            }
        }
        if pending.len() + lines.iter().map(Vec::len).sum::<usize>() > MAX_REPLY {
            return None;
        }
        let more = recv_once(stream, 512, timeout, ceiling, cancel).ok()?;
        if more.is_empty() {
            return None;
        }
        pending.extend_from_slice(&more);
    }
}

/// Whether every line of the reply starts with `2`.
fn is_2xx(reply: &[Vec<u8>]) -> bool {
    reply.iter().all(|line| line.first() == Some(&b'2'))
}

/// Upstream `_mxcheck(mxhost, domain_from, domain_rcpt)` with deviation 11:
/// true when the greeting and the replies to `EHLO`, `MAIL FROM` and
/// `RCPT TO` are all complete 2xx replies. Always false for a null MX
/// (deviation 17).
pub(crate) fn mxcheck(mx: &str, from: &str, rcpt: &str, cx: &NetCx<'_>) -> bool {
    if mx.is_empty() {
        return false;
    }
    let timeout = cx.tunables.smtp_timeout();
    let ceiling = net::deadline_after(Instant::now(), timeout.saturating_mul(4));
    let Ok(mut stream) =
        net::connect_cancellable(mx, 25, timeout, cx.hooks, cx.allow_private, cx.cancel)
    else {
        return false;
    };
    let mut pending = Vec::new();
    let commands = [
        format!("EHLO {mx}\r\n"),
        format!("MAIL FROM: randombob1986@{from}\r\n"),
        format!("RCPT TO: randomalice1986@{rcpt}\r\n"),
    ];
    // The greeting, then one reply per command.
    let mut next = commands.iter();
    loop {
        match read_reply(&mut stream, &mut pending, timeout, ceiling, cx.cancel) {
            Some(reply) if is_2xx(&reply) => {}
            _ => return false,
        }
        match next.next() {
            Some(command) => {
                if send_all(&mut stream, command.as_bytes(), timeout, ceiling, cx.cancel).is_err() {
                    return false;
                }
            }
            None => return true,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{SocketAddr, TcpListener};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::thread;

    /// A one-shot TCP server on 127.0.0.1: `script` runs on the first
    /// connection; the thread ends when it returns.
    fn serve(script: impl FnOnce(TcpStream) + Send + 'static) -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        thread::spawn(move || {
            if let Ok((conn, _)) = listener.accept() {
                script(conn);
            }
        });
        addr
    }

    fn hooks(host: &str, port: u16, addr: SocketAddr) -> TestHooks {
        TestHooks {
            connect_map: Some(vec![((host.to_string(), port), addr)]),
            ..TestHooks::default()
        }
    }

    fn tunables(smtp: f64) -> Tunables {
        Tunables {
            smtp_timeout: smtp,
            ..Tunables::default()
        }
    }

    /// Reads and discards until the peer closes.
    fn drain(mut conn: TcpStream) {
        let mut buf = [0u8; 256];
        while matches!(conn.read(&mut buf), Ok(n) if n > 0) {}
    }

    #[test]
    fn splitlines_breaks_like_python() {
        assert_eq!(splitlines("a\r\nb\nc\rd"), ["a", "b", "c", "d"]);
        assert_eq!(
            splitlines("a\u{85}b\u{2028}c\u{2029}d"),
            ["a", "b", "c", "d"]
        );
        assert_eq!(
            splitlines("a\x0bb\x0cc\x1cd\x1de\x1ef"),
            ["a", "b", "c", "d", "e", "f"]
        );
        assert_eq!(splitlines("x\n"), ["x"]);
        assert_eq!(splitlines("\n\nx"), ["", "", "x"]);
        assert!(splitlines("").is_empty());
    }

    #[test]
    fn decode_drops_invalid_bytes_and_slicing_counts_code_points() {
        assert_eq!(decode_ignore(b"caf\xe9-\xff\xfe-ok"), "caf--ok");
        // A multibyte character cut by the 1024-byte read is dropped.
        assert_eq!(decode_ignore(b"ab\xe2\x80"), "ab");
        assert_eq!(decode_ignore("é€x".as_bytes()), "é€x");
        assert_eq!(tail("αβγδεζηθικ", 8), "ικ");
        assert_eq!(tail("short", 8), "");
    }

    /// Runs `f` with a `NetCx` over `hooks` and a fresh token.
    fn with_cx<T>(smtp: f64, hooks: &TestHooks, f: impl FnOnce(&NetCx<'_>) -> T) -> T {
        let (t, c) = (tunables(smtp), CancelToken::new());
        f(&NetCx {
            tunables: &t,
            hooks,
            cancel: &c,
            allow_private: false,
        })
    }

    fn http_banner(response: &'static [u8]) -> Option<String> {
        let addr = serve(move |mut conn| {
            let mut buf = [0u8; 512];
            let _ = conn.read(&mut buf);
            let _ = conn.write_all(response);
        });
        with_cx(5.0, &hooks("192.0.2.1", 80, addr), |cx| {
            banner_http("192.0.2.1".parse().unwrap(), "v.test", "UA/1", cx)
        })
    }

    #[test]
    fn http_banner_splits_on_unicode_line_breaks() {
        // \x85 (as UTF-8 C2 85) and U+2028 (E2 80 A8) end a "line".
        assert_eq!(
            http_banner(b"HTTP/1.1 200 OK\r\nX: a\xc2\x85Server: hidden\r\n\r\n").as_deref(),
            Some("hidden")
        );
        assert_eq!(
            http_banner(b"X: a\xe2\x80\xa8SERVER: Loud\r\n").as_deref(),
            Some("Loud")
        );
        // The value is not stripped; the prefix match is case-insensitive.
        assert_eq!(
            http_banner(b"server:  Apache  \r\nServer: second\r\n").as_deref(),
            Some(" Apache  ")
        );
        assert_eq!(http_banner(b"Server:no-space\r\n"), None);
        assert_eq!(http_banner(b"Server: \r\n"), None);
    }

    #[test]
    fn http_request_is_upstreams() {
        let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
        let sink = seen.clone();
        let addr = serve(move |mut conn| {
            let mut buf = [0u8; 512];
            let n = conn.read(&mut buf).unwrap();
            sink.lock().unwrap().extend_from_slice(&buf[..n]);
        });
        let banner = with_cx(5.0, &hooks("192.0.2.1", 80, addr), |cx| {
            banner_http("192.0.2.1".parse().unwrap(), "v.test", "UA/1", cx)
        });
        assert_eq!(banner, None);
        assert_eq!(
            seen.lock().unwrap().as_slice(),
            b"HEAD / HTTP/1.1\r\nHost: v.test\r\nUser-Agent: UA/1\r\n\r\n"
        );
    }

    #[test]
    fn banner_reads_once_only() {
        // The greeting arrives in two writes; one recv sees only the first.
        let addr = serve(|mut conn| {
            let _ = conn.write_all(b"220 first");
            let _ = conn.flush();
            thread::sleep(Duration::from_millis(400));
            let _ = conn.write_all(b" second\r\n");
            drain(conn);
        });
        let banner = with_cx(5.0, &hooks("mx.test", 25, addr), |cx| {
            banner_smtp("mx.test", cx)
        });
        assert_eq!(banner.as_deref(), Some("first"));
    }

    #[test]
    fn smtp_banner_takes_first_line_and_strips() {
        let addr = serve(|mut conn| {
            let _ = conn.write_all(b"220-\t hello \t \r\n220 second\r\n");
            drain(conn);
        });
        let banner = with_cx(5.0, &hooks("mx.test", 25, addr), |cx| {
            banner_smtp("mx.test", cx)
        });
        assert_eq!(banner.as_deref(), Some("hello"));
    }

    #[test]
    fn null_mx_is_skipped_without_connecting() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let h = hooks("", 25, listener.local_addr().unwrap());
        with_cx(0.5, &h, |cx| {
            assert_eq!(banner_smtp("", cx), None);
            assert!(!mxcheck("", "o.test", "d.test", cx));
        });
        assert!(listener.accept().is_err());
    }

    #[test]
    fn mxcheck_reads_multiline_replies_whole() {
        // EHLO's three-line reply is one step; the later steps then stay
        // in lockstep with the commands.
        let addr = serve(|mut conn| {
            let mut buf = [0u8; 512];
            let _ = conn.write_all(b"220-hi\r\n220 there\r\n");
            let _ = conn.read(&mut buf); // EHLO
            let _ = conn.write_all(b"250-mx\r\n250-PIPELINING\r\n250 8BITMIME\r\n");
            let _ = conn.read(&mut buf); // MAIL
            let _ = conn.write_all(b"250 ok\r\n");
            let _ = conn.read(&mut buf); // RCPT
            let _ = conn.write_all(b"250 ok\r\n");
            drain(conn);
        });
        let ok = with_cx(2.0, &hooks("mx.test", 25, addr), |cx| {
            mxcheck("mx.test", "o.test", "d.test", cx)
        });
        assert!(ok);
    }

    #[test]
    fn mxcheck_needs_a_2xx_reply_to_rcpt() {
        // Deviation 11: upstream never reads the RCPT reply.
        let addr = serve(|mut conn| {
            let mut buf = [0u8; 512];
            let _ = conn.write_all(b"220 hi\r\n");
            for reply in [&b"250 ok\r\n"[..], b"250 ok\r\n", b"550 no such user\r\n"] {
                let _ = conn.read(&mut buf);
                let _ = conn.write_all(reply);
            }
            drain(conn);
        });
        let ok = with_cx(2.0, &hooks("mx.test", 25, addr), |cx| {
            mxcheck("mx.test", "o.test", "d.test", cx)
        });
        assert!(!ok);
    }

    #[test]
    fn mxcheck_rejects_a_mixed_multiline_reply() {
        let addr = serve(|mut conn| {
            let _ = conn.write_all(b"250-ok\r\n550 but no\r\n");
            drain(conn);
        });
        let ok = with_cx(2.0, &hooks("mx.test", 25, addr), |cx| {
            mxcheck("mx.test", "o.test", "d.test", cx)
        });
        assert!(!ok);
    }

    #[test]
    fn smtp_stall_returns_false_within_four_timeouts() {
        // One server greets and then never answers EHLO; the other dribbles
        // continuation lines forever, so no single read ever times out.
        for dribble in [false, true] {
            let stop = Arc::new(AtomicBool::new(false));
            let flag = stop.clone();
            let addr = serve(move |mut conn| {
                let _ = conn.write_all(b"220 hi\r\n");
                if dribble {
                    while !flag.load(Ordering::SeqCst) {
                        if conn.write_all(b"250-more\r\n").is_err() {
                            break;
                        }
                        thread::sleep(Duration::from_millis(60));
                    }
                } else {
                    drain(conn);
                }
            });
            let start = Instant::now();
            let ok = with_cx(0.3, &hooks("mx.test", 25, addr), |cx| {
                mxcheck("mx.test", "o.test", "d.test", cx)
            });
            let took = start.elapsed();
            stop.store(true, Ordering::SeqCst);
            assert!(!ok);
            assert!(took <= Duration::from_millis(2400), "{took:?}");
            if !dribble {
                assert!(took >= Duration::from_millis(250), "{took:?}");
            }
        }
    }

    #[test]
    fn cancel_ends_a_stalled_banner_and_mxcheck_promptly() {
        for check in [false, true] {
            let addr = serve(drain);
            let h = hooks("mx.test", 25, addr);
            let (t, c) = (tunables(5.0), CancelToken::new());
            let canceller = c.clone();
            thread::spawn(move || {
                thread::sleep(Duration::from_millis(200));
                canceller.cancel();
            });
            let cx = NetCx {
                tunables: &t,
                hooks: &h,
                cancel: &c,
                allow_private: false,
            };
            let start = Instant::now();
            if check {
                assert!(!mxcheck("mx.test", "o.test", "d.test", &cx));
            } else {
                assert_eq!(banner_smtp("mx.test", &cx), None);
            }
            let took = start.elapsed();
            assert!(took < Duration::from_millis(600), "{took:?}");
        }
    }

    #[test]
    fn unmapped_hosts_are_refused() {
        // Default deny: nothing outside the connect map is contacted.
        let h = TestHooks {
            connect_map: Some(Vec::new()),
            ..TestHooks::default()
        };
        with_cx(0.5, &h, |cx| {
            assert_eq!(banner_smtp("mx.example.test", cx), None);
            assert!(!mxcheck("mx.example.test", "o.test", "d.test", cx));
            assert_eq!(
                banner_http("192.0.2.9".parse().unwrap(), "v.test", "UA", cx),
                None
            );
        });
    }
}

#[cfg(test)]
mod reply_and_guard_tests {
    use super::*;
    use std::net::TcpListener;
    use std::thread;

    /// A connected pair: the client end, and a thread running `script` on
    /// the server end.
    fn pair(script: impl FnOnce(TcpStream) + Send + 'static) -> TcpStream {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        thread::spawn(move || {
            if let Ok((conn, _)) = listener.accept() {
                script(conn);
            }
        });
        TcpStream::connect(addr).unwrap()
    }

    fn read(
        stream: &mut TcpStream,
        pending: &mut Vec<u8>,
        timeout: Duration,
    ) -> Option<Vec<Vec<u8>>> {
        let ceiling = net::deadline_after(Instant::now(), timeout.saturating_mul(4));
        read_reply(stream, pending, timeout, ceiling, &CancelToken::new())
    }

    #[test]
    fn crlf_split_across_reads() {
        let mut stream = pair(|mut conn| {
            let _ = conn.write_all(b"250-a\r");
            let _ = conn.flush();
            thread::sleep(Duration::from_millis(150));
            let _ = conn.write_all(b"\n250 b\r\n");
            thread::sleep(Duration::from_millis(500));
        });
        let reply = read(&mut stream, &mut Vec::new(), Duration::from_secs(2)).unwrap();
        assert_eq!(reply, [b"250-a\r\n".to_vec(), b"250 b\r\n".to_vec()]);
    }

    #[test]
    fn leftover_bytes_carry_into_the_next_reply() {
        let mut stream = pair(|mut conn| {
            let _ = conn.write_all(b"250 one\r\n250-two\r\n250 three\r\n25");
            thread::sleep(Duration::from_millis(500));
        });
        let mut pending = Vec::new();
        let t = Duration::from_secs(2);
        assert_eq!(read(&mut stream, &mut pending, t).unwrap().len(), 1);
        let second = read(&mut stream, &mut pending, t).unwrap();
        assert_eq!(second, [b"250-two\r\n".to_vec(), b"250 three\r\n".to_vec()]);
        assert_eq!(pending, b"25");
    }

    #[test]
    fn oversized_reply_is_refused() {
        let mut stream = pair(|mut conn| {
            let line = format!("250-{}\r\n", "x".repeat(1000));
            for _ in 0..(MAX_REPLY / 1000 + 20) {
                if conn.write_all(line.as_bytes()).is_err() {
                    return;
                }
            }
            thread::sleep(Duration::from_millis(500));
        });
        assert!(read(&mut stream, &mut Vec::new(), Duration::from_secs(5)).is_none());
    }

    #[test]
    fn non_public_targets_are_refused_by_every_entry_point() {
        // No connect map: only the SSRF guard stands between these and a
        // real connection (10.0.0.1 would otherwise hang until timeout).
        let (t, c) = (
            Tunables {
                smtp_timeout: 5.0,
                ..Tunables::default()
            },
            CancelToken::new(),
        );
        let h = TestHooks::default();
        let cx = NetCx {
            tunables: &t,
            hooks: &h,
            cancel: &c,
            allow_private: false,
        };
        let start = Instant::now();
        for host in ["127.0.0.1", "10.0.0.1", "169.254.169.254", "192.168.1.1"] {
            assert_eq!(banner_smtp(host, &cx), None, "{host}");
            assert!(!mxcheck(host, "o.test", "d.test", &cx), "{host}");
            assert_eq!(
                banner_http(host.parse().unwrap(), "v.test", "UA", &cx),
                None,
                "{host}"
            );
        }
        assert!(start.elapsed() < Duration::from_secs(1));
    }
}
