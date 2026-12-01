//! Serving a client connection: routing, `CONNECT` tunnels, forwarding
//! absolute-form requests and refusals.
//!
//! **Routing.** When [`Proxies::for_scheme_no_bypass`] names an upstream
//! proxy (`https` for `CONNECT`, `http` for absolute-form), the request is
//! chained to it: `CONNECT` through it, or forwarded to it in absolute
//! form. Upstream's Chrome applies no bypass list, so neither does the
//! guard, and the upstream proxy resolves the target (deviation 21: not
//! covered). The proxy URL's credentials are never sent (Plan 3 ruling R11):
//! the guard is an unauthenticated local listener and must not lend the
//! user's proxy identity to other local users; upstream's Chrome does not
//! use them either. A `407` from the upstream proxy is relayed for
//! absolute-form and becomes `502` for `CONNECT`. Only `http` proxies chain (a URL with no scheme is one); any
//! other upstream scheme is refused. Otherwise the host is resolved
//! (`net::connect_host`: the system resolver, or the test hooks), the
//! non-public addresses are dropped and the rest are tried in order.
//!
//! **Refusals** never render a page: `CONNECT` gets `502` (Chrome:
//! `net::ERR_TUNNEL_CONNECTION_FAILED`); an absolute-form request gets
//! its client connection closed without a response (Chrome: a navigation
//! error such as `net::ERR_EMPTY_RESPONSE`). A connect failure is refused
//! the same way. A refusal thus never sends a byte that is not a
//! well-formed response, so it never reaches Chrome as
//! `net::ERR_INVALID_HTTP_RESPONSE`, which `Browser::get` renders. A
//! refused `CONNECT` of Chrome's HTTPS upgrade (`http://name/` on port
//! 80) ends the navigation as `net::ERR_BLOCKED_BY_CLIENT`, which
//! `Browser::get` renders for a target's own failure; so every request is
//! recorded in the guard's [`RefusalLog`](crate::scanner::refusals::RefusalLog) (in flight on arrival, then
//! cleared or refused, before the client is answered), and `get` renders
//! that error only when the log shows no refusal for the hosts concerned.

use super::Shared;
use super::conn::{COPY, Closed, Ctx, Peer, prepare};
use super::parse::{
    Body, Head, ReplyKind, authority, client_closes, http_url, request_body, request_line,
    response_body,
};
use crate::scanner::http::{ProxyEndpoint, get_hostport, proxy_endpoint};
use crate::scanner::proxy::Proxies;
use crate::scanner::refusals::ANY_HOST;
use std::net::{Shutdown, TcpStream};
use std::sync::Arc;
use std::sync::atomic::AtomicU64;
use std::thread;
use std::time::Instant;

/// The largest response head relayed (Chrome's `kMaxHeadersSize`).
const MAX_RESPONSE_HEAD: usize = 256 * 1024;
const CONNECT_OK: &[u8] = b"HTTP/1.1 200 Connection established\r\n\r\n";
const BAD_GATEWAY: &[u8] =
    b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";

/// Where a request goes.
#[derive(Debug, PartialEq, Eq)]
enum Route {
    Direct,
    /// An upstream `http` proxy's host and port; its URL's credentials are
    /// deliberately not kept (Plan 3 ruling R11).
    Upstream {
        host: String,
        port: i64,
    },
}

/// The upstream proxy for `scheme`, without bypass; `None` when the
/// entry cannot be chained (not an `http` proxy, or unparsable).
fn route(proxies: &Proxies, scheme: &str) -> Option<Route> {
    let Some(proxy) = proxies.for_scheme_no_bypass(scheme) else {
        return Some(Route::Direct);
    };
    let ProxyEndpoint {
        scheme, hostport, ..
    } = proxy_endpoint(proxy).ok()?;
    if !scheme.is_none_or(|s| s.eq_ignore_ascii_case("http")) {
        return None;
    }
    let (host, port) = get_hostport(&hostport, 80).ok()?;
    Some(Route::Upstream { host, port })
}

pub(super) fn serve(shared: &Shared, stream: TcpStream) {
    let cx = Ctx {
        shared,
        start: Instant::now(),
        last: AtomicU64::new(0),
    };
    if prepare(&stream).is_err() {
        return;
    }
    let stream = Arc::new(stream);
    let _registered = shared.register(&stream);
    let mut client = Peer::new(stream);
    loop {
        let Ok(Some(raw)) = client.head(&cx, shared.limits.head) else {
            return;
        };
        let Some(head) = Head::request(&raw) else {
            return;
        };
        let line = String::from_utf8_lossy(&head.line).into_owned();
        let Some((method, target, old)) = request_line(&line) else {
            return;
        };
        if method == "CONNECT" {
            return tunnel_request(&cx, client, target);
        }
        match forward(&cx, &mut client, &head, method, target, old) {
            Ok(true) => {}
            Ok(false) | Err(Closed) => return,
        }
    }
}

/// `CONNECT target`: `200` and a tunnel, or `502`. The request is in the
/// refusal log until it is answered: cleared once the guard's policy let
/// it through, else refused (an authority that does not parse, or a route
/// the guard cannot chain, for every host).
fn tunnel_request(cx: &Ctx<'_>, client: Peer, target: &str) {
    let shared = cx.shared;
    let Some((host, port)) = authority(target, None) else {
        shared.refusals.refuse(ANY_HOST);
        let _ = cx.write(&client.stream, BAD_GATEWAY);
        return;
    };
    let mut ticket = shared.refusals.begin(&host);
    let opened = (|| {
        let Some(route) = route(&shared.proxies, "https") else {
            shared.refusals.refuse(ANY_HOST);
            return Err(Closed);
        };
        let (stream, chained) = match route {
            Route::Direct => (
                cx.connect(&host, i64::from(port), true, &mut ticket)?,
                false,
            ),
            Route::Upstream { host, port } => (cx.connect(&host, port, false, &mut ticket)?, true),
        };
        let registered = shared.register(&stream);
        let mut server = Peer::new(stream);
        if chained {
            // No `Proxy-Authorization` (Plan 3 ruling R11): a 407 becomes 502.
            let msg = format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n");
            cx.write(&server.stream, msg.as_bytes())?;
            let raw = server.head(cx, MAX_RESPONSE_HEAD)?.ok_or(Closed)?;
            let (_, _, code) = Head::response(&raw).ok_or(Closed)?;
            if !(200..300).contains(&code) {
                return Err(Closed);
            }
        }
        Ok((server, registered))
    })();
    match opened {
        Ok((server, _registered)) => {
            drop(ticket);
            tunnel(cx, client, server);
        }
        Err(Closed) => {
            // Ended (refused unless cleared) before Chrome hears of it.
            drop(ticket);
            let _ = cx.write(&client.stream, BAD_GATEWAY);
        }
    }
}

/// Answers `200`, then relays both ways until both sides are done; an
/// EOF on one side half-closes the other, an error closes both. Both
/// directions share the two sockets (`&TcpStream` reads and writes), so a
/// tunnel holds two descriptors.
fn tunnel(cx: &Ctx<'_>, client: Peer, server: Peer) {
    let opened = (|| {
        cx.write(&client.stream, CONNECT_OK)?;
        cx.write(&server.stream, &client.buf)?;
        cx.write(&client.stream, &server.buf)
    })();
    if opened.is_err() {
        return;
    }
    let (client, server) = (&*client.stream, &*server.stream);
    thread::scope(|scope| {
        let down = thread::Builder::new()
            .name("dnstwist-guard-tunnel".into())
            .spawn_scoped(scope, || pump(cx, server, client));
        if down.is_err() {
            return;
        }
        pump(cx, client, server);
    });
}

/// Relays `src` to `dst` until EOF (then half-closes `dst`), or closes
/// both on an error.
fn pump(cx: &Ctx<'_>, src: &TcpStream, dst: &TcpStream) {
    let mut buf = [0u8; COPY];
    let result = loop {
        match cx.read(src, &mut buf) {
            Ok(0) => break Ok(()),
            Ok(n) => {
                if let Err(e) = cx.write(dst, &buf[..n]) {
                    break Err(e);
                }
            }
            Err(e) => break Err(e),
        }
    };
    match result {
        Ok(()) => {
            let _ = dst.shutdown(Shutdown::Write);
        }
        Err(Closed) => {
            let _ = src.shutdown(Shutdown::Both);
            let _ = dst.shutdown(Shutdown::Both);
        }
    }
}

/// An absolute-form request: forwarded, and its response relayed.
/// `Ok(true)`: the client connection stays open for the next request.
fn forward(
    cx: &Ctx<'_>,
    client: &mut Peer,
    head: &Head,
    method: &str,
    target: &str,
    old: bool,
) -> Result<bool, Closed> {
    let refusals = &cx.shared.refusals;
    let Some(url) = http_url(target) else {
        refusals.refuse(ANY_HOST);
        return Err(Closed);
    };
    // In the refusal log until connected (see `tunnel_request`); the
    // ticket ends, refused unless cleared, before the client is closed.
    let mut ticket = refusals.begin(&url.host);
    let body = request_body(head).ok_or(Closed)?;
    let Some(route) = route(&cx.shared.proxies, "http") else {
        refusals.refuse(ANY_HOST);
        return Err(Closed);
    };
    // Chained: absolute form, without `Proxy-Authorization` (Plan 3 ruling R11);
    // the upstream's 407, if any, is relayed like any response.
    let (stream, request_target) = match route {
        Route::Direct => (
            cx.connect(&url.host, i64::from(url.port), true, &mut ticket)?,
            url.path.as_str(),
        ),
        Route::Upstream { host, port } => (cx.connect(&host, port, false, &mut ticket)?, target),
    };
    drop(ticket);
    let _registered = cx.shared.register(&stream);
    let mut server = Peer::new(stream);

    let mut msg = format!("{method} {request_target} HTTP/1.1\r\n").into_bytes();
    msg.extend_from_slice(format!("Host: {}\r\n", url.authority).as_bytes());
    for (k, v) in head.end_to_end() {
        msg.extend_from_slice(k.as_bytes());
        msg.extend_from_slice(b": ");
        msg.extend_from_slice(v);
        msg.extend_from_slice(b"\r\n");
    }
    msg.extend_from_slice(b"Connection: close\r\n\r\n");
    cx.write(&server.stream, &msg)?;
    if body != Body::Length(0) {
        client.copy_body(cx, body, &server.stream)?;
    }

    match server.classify_reply(cx)? {
        // Closed before a byte: refused like a failed connect.
        ReplyKind::Empty => return Err(Closed),
        // Not HTTP: what Chrome would read without the guard.
        ReplyKind::NotHttp => {
            server.copy_to_end(cx, &client.stream)?;
            return Ok(false);
        }
        ReplyKind::Http => {}
    }
    loop {
        let raw = server.head(cx, MAX_RESPONSE_HEAD)?.ok_or(Closed)?;
        let (reply, reply_old, code) = Head::response(&raw).ok_or(Closed)?;
        if (100..200).contains(&code) && code != 101 {
            cx.write(&client.stream, &raw)?;
            continue;
        }
        let body = response_body(&reply, code, method.eq_ignore_ascii_case("HEAD"));
        let close = body == Body::ToClose || reply_old || client_closes(head, old);
        let mut out = reply.line.clone();
        out.extend_from_slice(b"\r\n");
        let listed = reply.tokens("connection");
        for (k, v) in &reply.headers {
            let lower = k.to_ascii_lowercase();
            if matches!(
                lower.as_str(),
                "connection" | "keep-alive" | "proxy-connection"
            ) || listed.contains(&lower)
            {
                continue;
            }
            out.extend_from_slice(k.as_bytes());
            out.extend_from_slice(b": ");
            out.extend_from_slice(v);
            out.extend_from_slice(b"\r\n");
        }
        if close {
            out.extend_from_slice(b"Connection: close\r\n");
        }
        out.extend_from_slice(b"\r\n");
        cx.write(&client.stream, &out)?;
        server.copy_body(cx, body, &client.stream)?;
        return Ok(!close);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scanner::options::TestHooks;

    #[test]
    fn routes_without_bypass() {
        let proxies = |entries: &[(&str, &str)]| {
            Proxies::system(&TestHooks {
                proxies: Some(
                    entries
                        .iter()
                        .map(|(k, v)| (k.to_string(), v.to_string()))
                        .collect(),
                ),
                ..TestHooks::default()
            })
        };
        let p = proxies(&[("http", "http://u:p@h:1"), ("https", "h2"), ("no", "*")]);
        // The credentials are dropped (Plan 3 ruling R11); no bypass applies.
        let upstream = |host: &str, port| {
            Some(Route::Upstream {
                host: host.to_string(),
                port,
            })
        };
        assert_eq!(route(&p, "http"), upstream("h", 1));
        assert_eq!(route(&p, "https"), upstream("h2", 80));
        assert!(matches!(route(&proxies(&[]), "http"), Some(Route::Direct)));
        assert!(route(&proxies(&[("https", "socks5://h:1")]), "https").is_none());
        assert!(route(&proxies(&[("https", "https://h:1")]), "https").is_none());
    }
}
