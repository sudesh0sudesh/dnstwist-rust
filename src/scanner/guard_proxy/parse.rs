//! Message parsing for the guard proxy.
//!
//! Every request on a kept-alive client connection is parsed, routed and
//! checked on its own. Request heads are parsed strictly (a malformed
//! header line or an ambiguous body framing is refused; a bare `\n` line
//! end is accepted, harmless since heads are re-serialised with `\r\n`);
//! response heads leniently, as Chrome reads them, and their framing
//! (length, chunked, to the close) decides whether the client connection
//! stays open. A reply with no status line at all (no `http`, in any case,
//! starting in its first 5 bytes: `reply_kind`) is relayed verbatim up to
//! the target's close, then the client connection is closed: Chrome sees
//! the bytes it would see without the guard (an HTTP/0.9 body on the
//! scheme's default port, else `net::ERR_INVALID_HTTP_RESPONSE`; deviation
//! 23). A reply that has `http` there but whose status line the guard
//! cannot parse (`HTTP/1.x DDD` exactly, at the start) is still closed
//! without a response, where Chrome would read some of them leniently
//! (leading junk, `http/1.1` in lower case, a missing code).

use std::net::Ipv6Addr;

/// What a target's reply is to Chrome.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ReplyKind {
    /// It starts like a status line.
    Http,
    /// HTTP/0.9 to Chrome: no status line.
    NotHttp,
    /// The target closed without a byte (`net::ERR_EMPTY_RESPONSE`).
    Empty,
}

/// How Chrome classifies a reply beginning with `buf`
/// (`HttpUtil::LocateStartOfStatusLine` and
/// `HttpStreamParser::FindAndParseResponseHeaders`): HTTP when `http`, in
/// any case, starts at one of its first 5 bytes; not HTTP once 8 bytes
/// hold none, or when the target closed (`eof`) after fewer; `None` while
/// that is undecided.
pub(super) fn reply_kind(buf: &[u8], eof: bool) -> Option<ReplyKind> {
    let http = (0..=4).any(|i| {
        buf.get(i..i + 4)
            .is_some_and(|w| w.eq_ignore_ascii_case(b"http"))
    });
    if http {
        Some(ReplyKind::Http)
    } else if buf.len() >= 8 || (eof && !buf.is_empty()) {
        Some(ReplyKind::NotHttp)
    } else if eof {
        Some(ReplyKind::Empty)
    } else {
        None
    }
}

/// The index just past the blank line ending a head (`\r\n\r\n` or a
/// bare `\n\n`), looking from `from`.
pub(super) fn head_end(buf: &[u8], from: usize) -> Option<usize> {
    (from..buf.len()).find_map(|i| {
        if buf[i] != b'\n' {
            return None;
        }
        match buf.get(i + 1..) {
            Some([b'\n', ..]) => Some(i + 2),
            Some([b'\r', b'\n', ..]) => Some(i + 3),
            _ => None,
        }
    })
}

pub(super) fn is_blank(line: &[u8]) -> bool {
    line == b"\r\n" || line == b"\n"
}

fn strip_eol(line: &[u8]) -> &[u8] {
    let line = line.strip_suffix(b"\n").unwrap_or(line);
    line.strip_suffix(b"\r").unwrap_or(line)
}

/// A chunk-size line: 1 to 16 hex digits, then optional whitespace and
/// `;` extensions.
pub(super) fn chunk_size(line: &[u8]) -> Option<u64> {
    let line = strip_eol(line);
    let digits = line.iter().take_while(|b| b.is_ascii_hexdigit()).count();
    if digits == 0 || digits > 16 {
        return None;
    }
    let rest = &line[digits..];
    let rest = &rest[rest
        .iter()
        .take_while(|&&b| b == b' ' || b == b'\t')
        .count()..];
    if !(rest.is_empty() || rest[0] == b';') {
        return None;
    }
    u64::from_str_radix(std::str::from_utf8(&line[..digits]).ok()?, 16).ok()
}

/// RFC 9110 `tchar`.
fn is_tchar(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b)
}

/// A parsed message head.
#[derive(Debug)]
pub(super) struct Head {
    /// The request or status line, without its line end.
    pub(super) line: Vec<u8>,
    /// Names as sent, values without surrounding whitespace.
    pub(super) headers: Vec<(String, Vec<u8>)>,
}

/// One `name: value` header line: a token name and a value without
/// surrounding whitespace, bare CR or NUL.
fn header_line(line: &[u8]) -> Option<(String, Vec<u8>)> {
    let colon = line.iter().position(|&b| b == b':')?;
    let (name, value) = (&line[..colon], &line[colon + 1..]);
    if name.is_empty() || !name.iter().all(|&b| is_tchar(b)) {
        return None;
    }
    if value.iter().any(|&b| b == b'\r' || b == 0) {
        return None;
    }
    let is_ows = |b: &&u8| **b == b' ' || **b == b'\t';
    let start = value.iter().take_while(is_ows).count();
    let end = value.len() - value[start..].iter().rev().take_while(is_ows).count();
    Some((
        String::from_utf8(name.to_vec()).ok()?,
        value[start..end].to_vec(),
    ))
}

impl Head {
    /// A request head, strictly: an ASCII first line and only valid
    /// header lines (no obsolete line folding); anything else is refused.
    pub(super) fn request(raw: &[u8]) -> Option<Head> {
        let mut lines = raw.split(|&b| b == b'\n').map(strip_eol);
        let first = lines.next()?;
        if first.is_empty() || first.iter().any(|&b| !(0x20..0x7f).contains(&b)) {
            return None;
        }
        let mut headers = Vec::new();
        for line in lines.take_while(|l| !l.is_empty()) {
            headers.push(header_line(line)?);
        }
        Some(Head {
            line: first.to_vec(),
            headers,
        })
    }

    /// A response head, leniently, as Chrome reads one: a status line
    /// `HTTP/1.x DDD` with any reason phrase; folded or malformed header
    /// lines are dropped rather than failing the page.
    pub(super) fn response(raw: &[u8]) -> Option<(Head, bool, u16)> {
        let mut lines = raw.split(|&b| b == b'\n').map(strip_eol);
        let first = lines.next()?;
        let (old, code) = status(first)?;
        let headers = lines
            .take_while(|l| !l.is_empty())
            .filter_map(header_line)
            .collect();
        let head = Head {
            line: first.to_vec(),
            headers,
        };
        Some((head, old, code))
    }

    fn values<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a [u8]> + 'a {
        self.headers
            .iter()
            .filter(move |(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_slice())
    }

    /// The comma-separated tokens of every `name` header, lowercased.
    pub(super) fn tokens(&self, name: &str) -> Vec<String> {
        self.values(name)
            .flat_map(|v| v.split(|&b| b == b','))
            .map(|t| String::from_utf8_lossy(t).trim().to_ascii_lowercase())
            .filter(|t| !t.is_empty())
            .collect()
    }

    /// The headers without the hop-by-hop ones (`Connection`, the names
    /// it lists, `Keep-Alive`, `TE`, `Upgrade`, `Proxy-*`) and `Host`.
    pub(super) fn end_to_end(&self) -> impl Iterator<Item = &(String, Vec<u8>)> {
        let listed = self.tokens("connection");
        self.headers.iter().filter(move |(k, _)| {
            let k = k.to_ascii_lowercase();
            !(matches!(
                k.as_str(),
                "connection" | "keep-alive" | "te" | "upgrade" | "host"
            ) || k.starts_with("proxy-")
                || listed.contains(&k))
        })
    }
}

/// How a message body is delimited.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Body {
    Length(u64),
    Chunked,
    ToClose,
}

/// A `Content-Length` value: 1 to 19 digits.
fn content_length(v: &[u8]) -> Option<u64> {
    if v.is_empty() || v.len() > 19 || !v.iter().all(u8::is_ascii_digit) {
        return None;
    }
    std::str::from_utf8(v).ok()?.parse().ok()
}

/// A request's body framing; `None` for an ambiguous one (both headers,
/// a coding other than `chunked`, differing lengths), which is refused.
pub(super) fn request_body(head: &Head) -> Option<Body> {
    let te = head.tokens("transfer-encoding");
    let lengths: Vec<&[u8]> = head.values("content-length").collect();
    if head.values("transfer-encoding").next().is_some() {
        return (lengths.is_empty() && te == ["chunked"]).then_some(Body::Chunked);
    }
    match lengths.split_first() {
        None => Some(Body::Length(0)),
        Some((first, rest)) => {
            let n = content_length(first)?;
            rest.iter().all(|v| v == first).then_some(Body::Length(n))
        }
    }
}

/// A response's body framing (RFC 9112 section 6.3), for a final status.
pub(super) fn response_body(head: &Head, code: u16, head_request: bool) -> Body {
    if code == 101 {
        return Body::ToClose;
    }
    if head_request || code == 204 || code == 304 {
        return Body::Length(0);
    }
    if head.values("transfer-encoding").next().is_some() {
        return match head.tokens("transfer-encoding").last() {
            Some(last) if last == "chunked" => Body::Chunked,
            _ => Body::ToClose,
        };
    }
    let lengths: Vec<&[u8]> = head.values("content-length").collect();
    match lengths.split_first() {
        Some((first, rest)) if rest.iter().all(|v| v == first) => {
            content_length(first).map_or(Body::ToClose, Body::Length)
        }
        _ => Body::ToClose,
    }
}

/// A status line `HTTP/1.x DDD[ reason]`: (whether HTTP/1.0, the code).
/// The reason phrase may hold any byte but NUL.
fn status(line: &[u8]) -> Option<(bool, u16)> {
    let rest = line.strip_prefix(b"HTTP/1.")?;
    let [minor, b' ', c1, c2, c3, reason @ ..] = rest else {
        return None;
    };
    let code = [*c1, *c2, *c3];
    if !minor.is_ascii_digit()
        || !code.iter().all(u8::is_ascii_digit)
        || !(reason.is_empty() || reason[0] == b' ')
        || reason.contains(&0)
    {
        return None;
    }
    let code = code.iter().fold(0u16, |n, d| n * 10 + u16::from(d - b'0'));
    Some((*minor == b'0', code))
}

/// A request line `METHOD target HTTP/1.x`: (method, target, HTTP/1.0).
pub(super) fn request_line(line: &str) -> Option<(&str, &str, bool)> {
    let mut parts = line.split(' ');
    let (method, target, version) = (parts.next()?, parts.next()?, parts.next()?);
    if parts.next().is_some() || method.is_empty() || !method.bytes().all(is_tchar) {
        return None;
    }
    if target.is_empty() {
        return None;
    }
    let old = match version {
        "HTTP/1.1" => false,
        "HTTP/1.0" => true,
        _ => None?,
    };
    Some((method, target, old))
}

/// An authority `host[:port]` (`[v6]` for IPv6): the host to resolve
/// (without brackets) and the port; `default` when there is no port.
pub(super) fn authority(text: &str, default: Option<u16>) -> Option<(String, u16)> {
    let (host, port) = if let Some(rest) = text.strip_prefix('[') {
        let (v6, after) = rest.split_once(']')?;
        v6.parse::<Ipv6Addr>().ok()?;
        let port = match after {
            "" => None,
            p => Some(p.strip_prefix(':')?),
        };
        (v6, port)
    } else {
        match text.rsplit_once(':') {
            Some((h, p)) => (h, Some(p)),
            None => (text, None),
        }
    };
    let port = match port {
        None | Some("") => default?,
        Some(p) if p.len() <= 5 && p.bytes().all(|b| b.is_ascii_digit()) => p.parse().ok()?,
        Some(_) => return None,
    };
    let bad = |b: u8| !b.is_ascii_graphic() || b"/\\?#@[]:".contains(&b);
    if port == 0 || host.is_empty() || (!text.starts_with('[') && host.bytes().any(bad)) {
        return None;
    }
    Some((host.to_string(), port))
}

/// An absolute-form `http://` target.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct HttpUrl<'a> {
    /// As sent, for `Host`.
    pub(super) authority: &'a str,
    pub(super) host: String,
    pub(super) port: u16,
    /// Origin form: the path and query, `/` when empty; no fragment.
    pub(super) path: String,
}

pub(super) fn http_url(target: &str) -> Option<HttpUrl<'_>> {
    let scheme = target.get(..7)?;
    if !scheme.eq_ignore_ascii_case("http://") {
        return None;
    }
    let rest = &target[7..];
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let (auth, path) = rest.split_at(end);
    let (host, port) = authority(auth, Some(80))?;
    let path = path.split('#').next().unwrap_or("");
    let path = match path.as_bytes().first() {
        None => "/".to_string(),
        Some(b'?') => format!("/{path}"),
        Some(_) => path.to_string(),
    };
    Some(HttpUrl {
        authority: auth,
        host,
        port,
        path,
    })
}

/// Whether the client asked to close after this exchange.
pub(super) fn client_closes(head: &Head, old: bool) -> bool {
    let mut tokens = head.tokens("connection");
    tokens.extend(head.tokens("proxy-connection"));
    tokens.iter().any(|t| t == "close") || (old && !tokens.iter().any(|t| t == "keep-alive"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn head(raw: &str) -> Head {
        Head::request(raw.as_bytes()).expect("parses")
    }

    #[test]
    fn reply_kinds() {
        use ReplyKind::*;
        for (buf, eof, want) in [
            (&b"HTTP/1.1 200 OK"[..], false, Some(Http)),
            (b"http", false, Some(Http)),
            (b"\r\nHtTp/1.0", false, Some(Http)),
            (b"xxxxhttp", false, Some(Http)),
            (b"xxxxxhttp", false, Some(NotHttp)),
            (b"SSH-2.0-", false, Some(NotHttp)),
            (b"SSH-2.0", false, None),
            (b"htt", false, None),
            (b"", false, None),
            (b"htt", true, Some(NotHttp)),
            (b"x", true, Some(NotHttp)),
            (b"", true, Some(Empty)),
        ] {
            assert_eq!(reply_kind(buf, eof), want, "{buf:?} {eof}");
        }
    }

    #[test]
    fn authorities() {
        let a = |t| authority(t, None);
        assert_eq!(a("example.test:443"), Some(("example.test".into(), 443)));
        assert_eq!(a("[::1]:8443"), Some(("::1".into(), 8443)));
        assert_eq!(
            a("[::ffff:127.0.0.1]:1"),
            Some(("::ffff:127.0.0.1".into(), 1))
        );
        assert_eq!(
            authority("example.test", Some(80)),
            Some(("example.test".into(), 80))
        );
        assert_eq!(
            authority("example.test:", Some(80)),
            Some(("example.test".into(), 80))
        );
        for bad in [
            "example.test",
            "example.test:0",
            "example.test:65536",
            "example.test:+1",
            "example.test:443x",
            "::1:443",
            "[::1]443",
            "[not-v6]:443",
            ":443",
            "a@b:443",
            "a/b:443",
            "a\\b:443",
            "a\u{e9}:443",
        ] {
            assert_eq!(a(bad), None, "{bad}");
        }
    }

    #[test]
    fn absolute_urls() {
        let u = http_url("http://example.test/a?b").unwrap();
        assert_eq!(
            (u.authority, u.host.as_str(), u.port),
            ("example.test", "example.test", 80)
        );
        assert_eq!(u.path, "/a?b");
        let u = http_url("HTTP://[::1]:81?q#f").unwrap();
        assert_eq!(
            (u.authority, u.host.as_str(), u.port),
            ("[::1]:81", "::1", 81)
        );
        assert_eq!(u.path, "/?q");
        assert_eq!(http_url("http://example.test").unwrap().path, "/");
        assert_eq!(http_url("http://e.test/p#frag").unwrap().path, "/p");
        for bad in [
            "/",
            "https://e.test/",
            "http://",
            "http://u@e.test/",
            "http:/e.test",
        ] {
            assert_eq!(http_url(bad), None, "{bad}");
        }
    }

    #[test]
    fn heads() {
        assert_eq!(head_end(b"GET / HTTP/1.1\r\n\r\nrest", 0), Some(18));
        assert_eq!(head_end(b"GET / HTTP/1.1\n\nrest", 0), Some(16));
        assert_eq!(head_end(b"GET / HTTP/1.1\r\nA: b\r\n", 0), None);
        let h = head("GET / HTTP/1.1\r\nA:  x y \t\r\nb: \r\n\r\n");
        assert_eq!(h.line, b"GET / HTTP/1.1");
        assert_eq!(
            h.headers,
            [("A".into(), b"x y".to_vec()), ("b".into(), Vec::new())]
        );
        for bad in [
            "\r\n\r\n",
            "GET / HTTP/1.1\r\n folded\r\n\r\n",
            "GET / HTTP/1.1\r\nno colon\r\n\r\n",
            "GET / HTTP/1.1\r\nbad name: x\r\n\r\n",
            "GET / HTTP/1.1\r\nA: x\ry\r\n\r\n",
            "GET /\u{e9} HTTP/1.1\r\n\r\n",
        ] {
            assert!(Head::request(bad.as_bytes()).is_none(), "{bad:?}");
        }
        assert_eq!(
            request_line("GET http://a/ HTTP/1.1"),
            Some(("GET", "http://a/", false))
        );
        assert_eq!(
            request_line("GET http://a/ HTTP/1.0"),
            Some(("GET", "http://a/", true))
        );
        for bad in [
            "GET  HTTP/1.1",
            "GET / HTTP/2",
            "GET / HTTP/1.1 x",
            "G(T / HTTP/1.1",
        ] {
            assert_eq!(request_line(bad), None, "{bad}");
        }
        assert_eq!(status(b"HTTP/1.1 200 OK"), Some((false, 200)));
        assert_eq!(status(b"HTTP/1.0 404"), Some((true, 404)));
        assert_eq!(
            status("HTTP/1.1 200 D\u{e9}j\u{e0}".as_bytes()),
            Some((false, 200))
        );
        assert_eq!(status(b"HTTP/1.1 599 \xff"), Some((false, 599)));
        for bad in [
            &b"HTTP/2 200"[..],
            b"HTTP/1.1 20",
            b"HTTP/1.1 2000",
            b"HTTP/1.1  200",
            b"HTTP/1.1 200 a\0",
            b"ICY 200 OK",
        ] {
            assert_eq!(status(bad), None, "{bad:?}");
        }
        // Responses: malformed and folded header lines are dropped.
        let raw = b"HTTP/1.1 200 \xe9\r\nA: 1\r\n folded\r\nno colon\r\nbad name: x\r\nB:2\n\r\n";
        let (h, old, code) = Head::response(raw).unwrap();
        assert_eq!(
            (h.line.as_slice(), old, code),
            (&b"HTTP/1.1 200 \xe9"[..], false, 200)
        );
        assert_eq!(
            h.headers,
            [("A".into(), b"1".to_vec()), ("B".into(), b"2".to_vec())]
        );
        for bad in [&b"HTTP/1.1 OK\r\n\r\n"[..], b"\r\n\r\n", b"<html>\r\n\r\n"] {
            assert!(Head::response(bad).is_none(), "{bad:?}");
        }
    }

    #[test]
    fn framing() {
        let req = |h: &str| request_body(&head(&format!("POST http://a/ HTTP/1.1\r\n{h}\r\n")));
        assert_eq!(req(""), Some(Body::Length(0)));
        assert_eq!(req("Content-Length: 5\r\n"), Some(Body::Length(5)));
        assert_eq!(
            req("Content-Length: 5\r\ncontent-length: 5\r\n"),
            Some(Body::Length(5))
        );
        assert_eq!(req("Transfer-Encoding: Chunked\r\n"), Some(Body::Chunked));
        for bad in [
            "Content-Length: 5\r\nContent-Length: 6\r\n",
            "Content-Length: 5, 5\r\n",
            "Content-Length: -1\r\n",
            "Content-Length: \r\n",
            "Transfer-Encoding: chunked\r\nContent-Length: 5\r\n",
            "Transfer-Encoding: gzip, chunked\r\n",
            "Transfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n",
            "Transfer-Encoding: \r\n",
        ] {
            assert_eq!(req(bad), None, "{bad:?}");
        }
        let resp = |h: &str, code, is_head| {
            response_body(
                &head(&format!("HTTP/1.1 {code} X\r\n{h}\r\n")),
                code,
                is_head,
            )
        };
        assert_eq!(resp("Content-Length: 3\r\n", 200, false), Body::Length(3));
        assert_eq!(resp("Content-Length: 3\r\n", 200, true), Body::Length(0));
        assert_eq!(resp("", 204, false), Body::Length(0));
        assert_eq!(resp("", 304, false), Body::Length(0));
        assert_eq!(resp("", 101, false), Body::ToClose);
        assert_eq!(resp("", 200, false), Body::ToClose);
        assert_eq!(resp("Content-Length: x\r\n", 200, false), Body::ToClose);
        assert_eq!(
            resp(
                "Transfer-Encoding: gzip, chunked\r\nContent-Length: 3\r\n",
                200,
                false
            ),
            Body::Chunked
        );
        assert_eq!(
            resp("Transfer-Encoding: gzip\r\n", 200, false),
            Body::ToClose
        );
        assert_eq!(chunk_size(b"1a\r\n"), Some(26));
        assert_eq!(chunk_size(b"0;ext=1\r\n"), Some(0));
        assert_eq!(chunk_size(b"5 \r\n"), Some(5));
        for bad in [
            &b"\r\n"[..],
            b"x\r\n",
            b"+5\r\n",
            b"0x5\r\n",
            b"11111111111111111\r\n",
        ] {
            assert_eq!(chunk_size(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn forwarded_headers_drop_hop_by_hop() {
        let h = head(
            "GET http://a/ HTTP/1.1\r\nHost: b\r\nConnection: X-Gone, keep-alive\r\nX-Gone: 1\r\n\
             Keep-Alive: 5\r\nTE: trailers\r\nUpgrade: ws\r\nProxy-Connection: keep-alive\r\n\
             Proxy-Authorization: Basic eA==\r\nAccept: */*\r\n\r\n",
        );
        let kept: Vec<&str> = h.end_to_end().map(|(k, _)| k.as_str()).collect();
        assert_eq!(kept, ["Accept"]);
        assert!(client_closes(
            &head("GET / HTTP/1.1\r\nProxy-Connection: close\r\n\r\n"),
            false
        ));
        assert!(client_closes(&head("GET / HTTP/1.0\r\n\r\n"), true));
        assert!(!client_closes(
            &head("GET / HTTP/1.0\r\nConnection: keep-alive\r\n\r\n"),
            true
        ));
        assert!(!client_closes(&head("GET / HTTP/1.1\r\n\r\n"), false));
    }
}
