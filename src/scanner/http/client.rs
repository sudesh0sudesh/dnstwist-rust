//! One `urllib.request.urlopen` exchange, as CPython 3.12.16 makes it for
//! upstream's `UrlOpener` (L274-316): `Request`, the request processing of
//! `AbstractHTTPHandler.do_request_`, `ProxyHandler.proxy_open`,
//! `AbstractHTTPHandler.do_open` and `http.client.HTTPConnection` /
//! `HTTPSConnection` underneath. No redirects: `fetch_page` follows them.
//!
//! Differences (deviations 21 and 22): connects are SSRF-checked when the
//! hop is `guarded`; TLS is rustls; a non-ASCII host is refused; the body
//! is capped and the whole exchange has a 4 x `timeout` ceiling.

use super::super::CancelToken;
use super::super::net::{ConnectError, connect_host, deadline_after};
use super::super::options::TestHooks;
use super::response::{self, BODY_CAP, Framing, ReadFail};
use super::wire::{IoFail, Wire};
use crate::py::{encode_error, os_error_text, py_bytes_repr, py_int, py_lower, py_repr, strip};
use std::fmt;
use std::time::{Duration, Instant};

/// `OpenerDirector.addheaders`' default `User-agent`.
const DEFAULT_USER_AGENT: &str = "Python-urllib/3.12";

/// Why a page fetch failed. `Display` is the `str(e)` upstream prints.
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FetchError {
    /// `urllib.error.HTTPError`: `HTTP Error {code}: {msg}`. `msg` is the
    /// server's reason phrase, or a redirect error's whole text.
    Http { code: u16, msg: String },
    /// `urllib.error.URLError`: `<urlopen error {0}>`. Connection-time
    /// failures: resolution, connect, TLS, the proxy tunnel.
    Url(String),
    /// Any other exception, unwrapped: `http.client`'s (`timed out`,
    /// `Remote end closed connection without response`,
    /// `IncompleteRead(...)`, a bad status line), `InvalidURL`, encoding
    /// errors, and (in `fetch_page`) gzip's.
    Raw(String),
    /// The body passed the size cap (deviation 22): `response too large`.
    TooLarge,
    /// The cancel token was cancelled: `cancelled`.
    Cancelled,
    /// The TLS handshake failed: `<urlopen error {0}>`, as [`Url`](Self::Url)
    /// displays it (rustls's text, deviation 22).
    Tls(String),
    /// The gzip body could not be decompressed: gzip's error, unwrapped,
    /// as [`Raw`](Self::Raw) displays it.
    Decode(String),
}

/// What kind of failure a [`FetchError`] is (see [`FetchError::kind`]), for
/// callers that act on the class of a failure rather than its text.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum FetchErrorKind {
    /// A socket operation, the connect or the whole fetch timed out.
    Timeout,
    /// The host could not be resolved or reached (refused, reset,
    /// unreachable, a non-public address refused by the guard, a proxy
    /// tunnel that failed).
    Connect,
    /// The TLS handshake failed (certificate, protocol, server name). A
    /// reset or close by the peer during it is [`Connect`](Self::Connect).
    Tls,
    /// The server answered with this non-2xx status (a redirect error
    /// included).
    HttpStatus(u16),
    /// The request could not be made or the response not read as HTTP: a
    /// bad URL or scheme, a malformed status line or header, a body cut
    /// short, the server closing without a response.
    Protocol,
    /// The gzip body could not be decompressed.
    Decode,
    /// The body passed the size cap.
    TooLarge,
    /// The cancel token fired.
    Cancelled,
}

impl FetchError {
    /// The class of this failure. The text ([`Display`](fmt::Display)) is
    /// upstream's and may change between releases; the kind is stable.
    pub fn kind(&self) -> FetchErrorKind {
        match self {
            FetchError::Http { code, .. } => FetchErrorKind::HttpStatus(*code),
            FetchError::Tls(_) => FetchErrorKind::Tls,
            FetchError::Decode(_) => FetchErrorKind::Decode,
            FetchError::TooLarge => FetchErrorKind::TooLarge,
            FetchError::Cancelled => FetchErrorKind::Cancelled,
            FetchError::Url(reason) if reason == "timed out" => FetchErrorKind::Timeout,
            // Refused before connecting: the URL or its scheme.
            FetchError::Url(reason)
                if [
                    "unknown url type",
                    "ftp not supported",
                    "non-ASCII host",
                    "no host given",
                ]
                .iter()
                .any(|p| reason.starts_with(p)) =>
            {
                FetchErrorKind::Protocol
            }
            FetchError::Url(_) => FetchErrorKind::Connect,
            FetchError::Raw(text) if text == "timed out" => FetchErrorKind::Timeout,
            // An OSError after the request was sent (a reset).
            FetchError::Raw(text) if text.starts_with("[Errno ") => FetchErrorKind::Connect,
            FetchError::Raw(_) => FetchErrorKind::Protocol,
        }
    }
}

/// Whether `e` is the peer resetting or closing the connection, which
/// during the TLS handshake [`FetchError::kind`] reports as
/// [`FetchErrorKind::Connect`], not [`FetchErrorKind::Tls`] (final review
/// M6).
fn is_connection_loss(e: &std::io::Error) -> bool {
    use std::io::ErrorKind as K;
    matches!(
        e.kind(),
        K::ConnectionReset | K::ConnectionAborted | K::UnexpectedEof | K::BrokenPipe
    )
}

impl fmt::Display for FetchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FetchError::Http { code, msg } => write!(f, "HTTP Error {code}: {msg}"),
            FetchError::Url(reason) => write!(f, "<urlopen error {reason}>"),
            FetchError::Raw(text) | FetchError::Decode(text) => f.write_str(text),
            FetchError::Tls(reason) => write!(f, "<urlopen error {reason}>"),
            FetchError::TooLarge => f.write_str("response too large"),
            FetchError::Cancelled => f.write_str("cancelled"),
        }
    }
}

impl std::error::Error for FetchError {}

/// One request of a page fetch. `Debug` hides the proxy URL's user and
/// password.
#[derive(Clone)]
pub struct Hop {
    /// The URL, as given to `urllib.request.Request`.
    pub url: String,
    /// The request headers in `Request(headers=...)` order (upstream's
    /// `http_headers` dict, lowercase names); `add_header` capitalises.
    pub headers: Vec<(String, String)>,
    /// Verify the server certificate (the reference) or not (candidates).
    pub verify: bool,
    /// Refuse non-public addresses (deviation 21).
    pub guarded: bool,
    /// The proxy URL `ProxyHandler` picked for this URL (its bypass
    /// already applied), if any.
    pub proxy: Option<String>,
}

impl fmt::Debug for Hop {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Hop")
            .field("url", &self.url)
            .field("headers", &self.headers)
            .field("verify", &self.verify)
            .field("guarded", &self.guarded)
            .field("proxy", &self.proxy.as_deref().map(redact_userinfo))
            .finish()
    }
}

/// A response whose body has been read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Response {
    /// The status code.
    pub code: u16,
    /// The reason phrase, stripped.
    pub reason: String,
    /// The headers in order (latin-1 text), as `email.parser` keeps them.
    pub headers: Vec<(String, String)>,
    /// The body, as `r.read()` returns it (not decompressed).
    pub body: Vec<u8>,
}

impl Response {
    /// `r.headers[name]`: the first header of that name, any case.
    pub fn header(&self, name: &str) -> Option<&str> {
        response::header(&self.headers, name)
    }
}

/// A response whose head has been read and whose body has not: what
/// `urlopen` hands the error handlers, which read the body only when they
/// follow a redirect.
pub struct OpenResponse {
    /// The status code.
    pub code: u16,
    /// The reason phrase, stripped.
    pub reason: String,
    /// The headers in order.
    pub headers: Vec<(String, String)>,
    /// `req.full_url`: the request URL, with its fragment (`r.url`).
    pub(crate) url: String,
    /// `req.headers` after `ProxyHandler` (capitalised names, a
    /// `Proxy-authorization` it added included): what
    /// `HTTPRedirectHandler.redirect_request` copies to the next request
    /// (`fetch_page` drops that `Proxy-authorization`, deviation 22).
    pub(crate) request_headers: Vec<(String, String)>,
    wire: Wire,
    framing: Framing,
}

impl fmt::Debug for OpenResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OpenResponse")
            .field("code", &self.code)
            .field("reason", &self.reason)
            .field("headers", &self.headers)
            .finish_non_exhaustive()
    }
}

impl OpenResponse {
    /// `r.read()`: the whole body, within the size cap and the ceiling.
    pub fn read_body(mut self) -> Result<Vec<u8>, FetchError> {
        response::read_body(&mut self.wire, self.framing, BODY_CAP).map_err(raw)
    }

    /// `r.headers[name]`.
    pub fn header(&self, name: &str) -> Option<&str> {
        response::header(&self.headers, name)
    }
}

/// One request and its whole response, as `urlopen(...).read()`.
/// Non-2xx responses are returned, not raised.
pub fn http_get(
    hop: &Hop,
    timeout: Duration,
    hooks: &TestHooks,
    cancel: &CancelToken,
) -> Result<Response, FetchError> {
    let open = http_open(hop, timeout, hooks, cancel)?;
    let (code, reason, headers) = (open.code, open.reason.clone(), open.headers.clone());
    let body = open.read_body()?;
    Ok(Response {
        code,
        reason,
        headers,
        body,
    })
}

/// One request up to the end of the response head. `timeout` is each
/// socket operation's (Python's socket timeout); the whole exchange,
/// including the body read through [`OpenResponse::read_body`], ends at
/// 4 x `timeout` (deviation 4).
pub fn http_open(
    hop: &Hop,
    timeout: Duration,
    hooks: &TestHooks,
    cancel: &CancelToken,
) -> Result<OpenResponse, FetchError> {
    http_open_until(hop, timeout, None, hooks, cancel)
}

/// [`http_open`], also ending at `deadline` when that comes before the
/// hop's own 4 x `timeout` ceiling (`fetch_page`'s whole-fetch ceiling).
pub(crate) fn http_open_until(
    hop: &Hop,
    timeout: Duration,
    deadline: Option<Instant>,
    hooks: &TestHooks,
    cancel: &CancelToken,
) -> Result<OpenResponse, FetchError> {
    let ceiling = deadline_after(Instant::now(), timeout.saturating_mul(4));
    let ceiling = deadline.map_or(ceiling, |d| d.min(ceiling));
    let mut req = Request::new(&hop.url)?;
    if req.host.as_deref().is_some_and(|h| !h.is_ascii()) {
        return Err(FetchError::Url("non-ASCII host not supported".to_string()));
    }
    for (k, v) in &hop.headers {
        dict_set(&mut req.headers, &capitalize(k), v);
    }
    let orig_type = req.scheme.clone();
    if !matches!(orig_type.as_str(), "http" | "https") {
        return Err(FetchError::Url(format!("unknown url type: {orig_type}")));
    }
    req.do_request()?;
    if let Some(proxy) = &hop.proxy {
        req.proxy_open(proxy)?;
    }
    let https = match req.scheme.as_str() {
        "http" => false,
        "https" => true,
        other => return Err(FetchError::Url(format!("unknown url type: {other}"))),
    };
    let conn = Connection {
        https,
        verify: hop.verify,
        // the proxy's own address is never filtered
        guarded: hop.guarded && hop.proxy.is_none(),
        timeout,
        ceiling,
        hooks,
        cancel,
    };
    conn.do_open(&req)
}

/// `req.type` and `req.host` of `urllib.request.Request(url)` (the host
/// unquoted, with its port; `None` without a `//` part), or the error its
/// constructor raises. `ProxyHandler` picks the proxy with these.
pub(crate) fn scheme_and_host(url: &str) -> Result<(String, Option<String>), FetchError> {
    let req = Request::new(url)?;
    Ok((req.scheme, req.host))
}

/// `ValueError`, `InvalidURL`, an encoding error...: raised as is.
fn raw_text(text: impl Into<String>) -> FetchError {
    FetchError::Raw(text.into())
}

/// A failure after the request was sent: `http.client` raises it as is.
fn raw(e: ReadFail) -> FetchError {
    match e {
        ReadFail::Http(text) => FetchError::Raw(text),
        ReadFail::TooLarge => FetchError::TooLarge,
        ReadFail::Io(IoFail::Timeout) => raw_text("timed out"),
        ReadFail::Io(IoFail::Cancelled) => FetchError::Cancelled,
        ReadFail::Io(IoFail::Io(e)) => FetchError::Raw(os_error_text(&e)),
    }
}

/// A failure inside `h.request(...)`: an `OSError` becomes `URLError`.
fn wrapped(e: IoFail) -> FetchError {
    match e {
        IoFail::Timeout => FetchError::Url("timed out".to_string()),
        IoFail::Cancelled => FetchError::Cancelled,
        IoFail::Io(e) => FetchError::Url(os_error_text(&e)),
    }
}

/// A response read inside `h.request(...)` (the `CONNECT` reply).
fn wrapped_read(e: ReadFail) -> FetchError {
    match e {
        ReadFail::Io(e) => wrapped(e),
        // `RemoteDisconnected` is a `ConnectionResetError`, so an `OSError`
        ReadFail::Http(text) if text == "Remote end closed connection without response" => {
            FetchError::Url(text)
        }
        other => raw(other),
    }
}

// ------------------------------------------------------------- request

/// A dict with Python's insertion order: setting an existing key keeps
/// its place.
fn dict_set(d: &mut Vec<(String, String)>, k: &str, v: &str) {
    match d.iter_mut().find(|(key, _)| key == k) {
        Some(entry) => entry.1 = v.to_string(),
        None => d.push((k.to_string(), v.to_string())),
    }
}

fn dict_has(d: &[(String, String)], k: &str) -> bool {
    d.iter().any(|(key, _)| key == k)
}

/// Python `str.capitalize()`: the first character upper-cased (title
/// case), the rest lower-cased.
fn capitalize(s: &str) -> String {
    let mut chars = s.chars();
    match chars.next() {
        Some(first) => first
            .to_uppercase()
            .chain(py_lower(chars.as_str()).chars())
            .collect(),
        None => String::new(),
    }
}

/// Python `str.title()`: each run of cased letters starts upper-case.
fn title(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut prev_cased = false;
    for c in s.chars() {
        if prev_cased {
            out.extend(c.to_lowercase());
        } else {
            out.extend(c.to_uppercase());
        }
        prev_cased = c.is_lowercase() || c.is_uppercase();
    }
    out
}

/// `urllib.parse.unquote`: `%XX` in ASCII runs decoded as UTF-8, with
/// replacement characters for invalid sequences.
pub(crate) fn unquote(s: &str) -> String {
    if !s.contains('%') {
        return s.to_string();
    }
    let mut out = String::with_capacity(s.len());
    let mut bytes: Vec<u8> = Vec::new();
    let flush = |bytes: &mut Vec<u8>, out: &mut String| {
        out.push_str(&String::from_utf8_lossy(bytes));
        bytes.clear();
    };
    let chars: Vec<char> = s.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if !c.is_ascii() {
            flush(&mut bytes, &mut out);
            out.push(c);
            i += 1;
            continue;
        }
        if c == '%'
            && let (Some(h), Some(l)) = (
                chars.get(i + 1).and_then(|c| c.to_digit(16)),
                chars.get(i + 2).and_then(|c| c.to_digit(16)),
            )
        {
            bytes.push((h * 16 + l) as u8);
            i += 3;
            continue;
        }
        bytes.push(c as u8);
        i += 1;
    }
    flush(&mut bytes, &mut out);
    out
}

/// `urllib.parse._splittype`: `scheme:rest` with the scheme lower-cased.
fn split_type(url: &str) -> (Option<String>, &str) {
    match url.find(':') {
        Some(i) if i > 0 && !url[..i].contains('/') => (Some(py_lower(&url[..i])), &url[i + 1..]),
        _ => (None, url),
    }
}

/// `urllib.parse._splithost`: `//host/path` into the host and a path
/// that starts with `/`.
fn split_host(url: &str) -> (Option<&str>, String) {
    let Some(rest) = url.strip_prefix("//") else {
        return (None, url.to_string());
    };
    let end = rest.find(['/', '#', '?']).unwrap_or(rest.len());
    let (host, path) = rest.split_at(end);
    let path = if !path.is_empty() && !path.starts_with('/') {
        format!("/{path}")
    } else {
        path.to_string()
    };
    (Some(host), path)
}

/// `urllib.request.Request` as far as one exchange needs it.
struct Request {
    /// `full_url` without the fragment.
    url: String,
    fragment: Option<String>,
    /// `type`.
    scheme: String,
    /// `host` (`None`: the URL has no `//` part).
    host: Option<String>,
    selector: String,
    tunnel_host: Option<String>,
    /// `headers` (capitalised names).
    headers: Vec<(String, String)>,
    unredirected: Vec<(String, String)>,
}

impl Request {
    /// `Request.__init__`: `unwrap`, `_splittag`, then `_parse`.
    fn new(url: &str) -> Result<Request, FetchError> {
        // `unwrap`
        let mut url = strip(url);
        if url.starts_with('<') && url.ends_with('>') && url.len() >= 2 {
            url = strip(&url[1..url.len() - 1]);
        }
        if let Some(rest) = url.strip_prefix("URL:") {
            url = strip(rest);
        }
        // `_splittag`
        let (url, fragment) = match url.rsplit_once('#') {
            Some((u, f)) => (u, Some(f.to_string())),
            None => (url, None),
        };
        let mut req = Request {
            url: url.to_string(),
            fragment,
            scheme: String::new(),
            host: None,
            selector: String::new(),
            tunnel_host: None,
            headers: Vec::new(),
            unredirected: Vec::new(),
        };
        let (scheme, rest) = split_type(url);
        let Some(scheme) = scheme else {
            return Err(raw_text(format!(
                "unknown url type: {}",
                py_repr(&req.full_url())
            )));
        };
        let (host, selector) = split_host(rest);
        req.scheme = scheme;
        req.host = host.map(|h| {
            if h.is_empty() {
                String::new()
            } else {
                unquote(h)
            }
        });
        req.selector = selector;
        Ok(req)
    }

    /// `full_url`: the URL with its fragment, if one is non-empty.
    fn full_url(&self) -> String {
        match self.fragment.as_deref() {
            Some(f) if !f.is_empty() => format!("{}#{f}", self.url),
            _ => self.url.clone(),
        }
    }

    fn has_header(&self, name: &str) -> bool {
        dict_has(&self.headers, name) || dict_has(&self.unredirected, name)
    }

    fn host_given(&self) -> Result<&str, FetchError> {
        match self.host.as_deref() {
            Some(h) if !h.is_empty() => Ok(h),
            _ => Err(FetchError::Url("no host given".to_string())),
        }
    }

    /// `AbstractHTTPHandler.do_request_` (it runs before the proxy is
    /// chosen, so `Host` is the URL's own `req.host`).
    fn do_request(&mut self) -> Result<(), FetchError> {
        let host = self.host_given()?.to_string();
        if !self.has_header("Host") {
            dict_set(&mut self.unredirected, "Host", &host);
        }
        if !self.has_header("User-agent") {
            dict_set(&mut self.unredirected, "User-agent", DEFAULT_USER_AGENT);
        }
        Ok(())
    }

    /// `ProxyHandler.proxy_open` and `Request.set_proxy`. Only one proxy
    /// is applied: when the proxy's scheme sends an `http` request through
    /// `https`, upstream's re-dispatch would consult `ProxyHandler` again
    /// for `https`; here the request goes straight to that proxy.
    fn proxy_open(&mut self, proxy: &str) -> Result<(), FetchError> {
        let orig_type = self.scheme.clone();
        let ProxyEndpoint {
            scheme: proxy_type,
            hostport,
            authorization,
        } = proxy_endpoint(proxy)?;
        let proxy_type = proxy_type.unwrap_or_else(|| orig_type.clone());
        if let Some(value) = authorization {
            dict_set(&mut self.headers, "Proxy-authorization", &value);
        }
        // `set_proxy`
        if self.scheme == "https" && self.tunnel_host.is_none() {
            self.tunnel_host = self.host.clone();
        } else {
            self.scheme = proxy_type;
            self.selector = self.full_url();
        }
        self.host = Some(hostport);
        Ok(())
    }
}

/// What `ProxyHandler.proxy_open` takes from a proxy URL.
pub(crate) struct ProxyEndpoint {
    /// The proxy URL's scheme, if it has one.
    pub(crate) scheme: Option<String>,
    /// `host:port`, unquoted.
    pub(crate) hostport: String,
    /// The `Proxy-Authorization` value: `Basic` with the unquoted user and
    /// password (UTF-8, then base64), only when both are non-empty.
    pub(crate) authorization: Option<String>,
}

/// `_parse_proxy` plus what `proxy_open` makes of it; shared with the
/// guard proxy's upstream chaining.
pub(crate) fn proxy_endpoint(proxy: &str) -> Result<ProxyEndpoint, FetchError> {
    let ProxyParts {
        scheme,
        user,
        password,
        hostport,
    } = parse_proxy(proxy)?;
    let authorization = match (&user, &password) {
        (Some(user), Some(password)) if !user.is_empty() && !password.is_empty() => {
            let creds = format!("{}:{}", unquote(user), unquote(password));
            Some(format!("Basic {}", base64(creds.as_bytes())))
        }
        _ => None,
    };
    Ok(ProxyEndpoint {
        scheme,
        hostport: unquote(&hostport),
        authorization,
    })
}

/// What `urllib.request._parse_proxy` returns. `Debug` hides the user
/// and password.
#[derive(PartialEq, Eq)]
struct ProxyParts {
    scheme: Option<String>,
    user: Option<String>,
    password: Option<String>,
    hostport: String,
}

impl fmt::Debug for ProxyParts {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let hidden = |v: &Option<String>| v.as_ref().map(|_| "***");
        f.debug_struct("ProxyParts")
            .field("scheme", &self.scheme)
            .field("user", &hidden(&self.user))
            .field("password", &hidden(&self.password))
            .field("hostport", &self.hostport)
            .finish()
    }
}

/// Where `_parse_proxy` finds the authority (`[user[:password]@]host[:port]`)
/// in `proxy`, as a byte range; `None` where it raises `proxy URL with no
/// authority` (a scheme followed by a single `/`). Without `scheme://`, the
/// whole value is the authority. With it, the authority ends at the first
/// `/` after the first `@`, or after the `//` when there is no `@`; `?` and
/// `#` do not end it.
fn proxy_authority(proxy: &str) -> Option<std::ops::Range<usize>> {
    let (_, r_scheme) = split_type(proxy);
    if !r_scheme.starts_with('/') {
        return Some(0..proxy.len());
    }
    if !r_scheme.starts_with("//") {
        return None;
    }
    let base = proxy.len() - r_scheme.len();
    let end = match r_scheme.find('@') {
        Some(at) => r_scheme[at..].find('/').map(|i| i + at),
        None => r_scheme[2..].find('/').map(|i| i + 2),
    };
    Some(base + 2..base + end.unwrap_or(r_scheme.len()))
}

/// A proxy URL for `Debug` output and error texts, with its credentials
/// hidden; fails closed:
/// - without any `@`, nothing can be userinfo, and the value is kept;
/// - a value `_parse_proxy` rejects becomes `***`;
/// - otherwise everything from the start of the authority to the last `@`
///   after it becomes `***`. That covers the userinfo urllib sends, and
///   also anything after the authority that a mistyped password may have
///   left there.
pub(crate) fn redact_userinfo(proxy: &str) -> String {
    if !proxy.contains('@') {
        return proxy.to_string();
    }
    let Some(authority) = proxy_authority(proxy) else {
        return "***".to_string();
    };
    match proxy[authority.start..].rfind('@') {
        Some(at) => format!(
            "{}***{}",
            &proxy[..authority.start],
            &proxy[authority.start + at..]
        ),
        None => proxy.to_string(),
    }
}

/// `urllib.request._parse_proxy`. Its `ValueError` shows the proxy URL
/// with the credentials hidden (deviation 22).
fn parse_proxy(proxy: &str) -> Result<ProxyParts, FetchError> {
    let (scheme, r_scheme) = split_type(proxy);
    let Some(span) = proxy_authority(proxy) else {
        return Err(raw_text(format!(
            "proxy URL with no authority: {}",
            py_repr(&redact_userinfo(proxy))
        )));
    };
    let scheme = if r_scheme.starts_with('/') {
        scheme
    } else {
        None
    };
    let authority = &proxy[span];
    // `_splituser` and `_splitpasswd`
    let (userinfo, hostport) = match authority.rsplit_once('@') {
        Some((u, h)) => (Some(u), h),
        None => (None, authority),
    };
    let (user, password) = match userinfo {
        Some(u) => match u.split_once(':') {
            Some((name, pass)) => (Some(name.to_string()), Some(pass.to_string())),
            None => (Some(u.to_string()), None),
        },
        None => (None, None),
    };
    Ok(ProxyParts {
        scheme,
        user,
        password,
        hostport: hostport.to_string(),
    })
}

/// Standard base64 with padding.
fn base64(data: &[u8]) -> String {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(char::from(ALPHABET[(n >> (18 - 6 * i)) as usize & 63]));
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// `[\x00-\x20\x7f]`: the characters `http.client` refuses in a URL.
fn disallowed_url_char(s: &str) -> Option<char> {
    s.chars().find(|&c| c <= '\x20' || c == '\x7f')
}

/// `HTTPConnection._validate_path` / `_validate_host`.
fn validate_url_part(s: &str) -> Result<(), FetchError> {
    match disallowed_url_char(s) {
        Some(c) => Err(raw_text(format!(
            "URL can't contain control characters. {} (found at least {})",
            py_repr(s),
            py_repr(&c.to_string())
        ))),
        None => Ok(()),
    }
}

/// `HTTPConnection._get_hostport`: (host, port), the port Python's `int`.
pub(crate) fn get_hostport(host: &str, default_port: i64) -> Result<(String, i64), FetchError> {
    let mut host = host;
    let mut port = default_port;
    let i = host.rfind(':');
    let j = host.rfind(']');
    if let Some(i) = i
        && j.is_none_or(|j| i > j)
    {
        let digits = &host[i + 1..];
        port = match py_int(digits) {
            Some(p) => p,
            None if digits.is_empty() => default_port,
            None => return Err(raw_text(format!("nonnumeric port: '{digits}'"))),
        };
        host = &host[..i];
    }
    if host.len() >= 2 && host.starts_with('[') && host.ends_with(']') {
        host = &host[1..host.len() - 1];
    }
    Ok((host.to_string(), port))
}

/// `_is_legal_header_name`: `[^:\s][^:\r\n]*`.
fn legal_header_name(b: &[u8]) -> bool {
    let Some((&first, rest)) = b.split_first() else {
        return false;
    };
    let space = |c: u8| matches!(c, b' ' | b'\t' | b'\n' | b'\r' | b'\x0b' | b'\x0c');
    first != b':' && !space(first) && rest.iter().all(|&c| !matches!(c, b':' | b'\r' | b'\n'))
}

/// `_is_illegal_header_value`: `\n(?![ \t])|\r(?![ \t\n])`.
fn illegal_header_value(b: &[u8]) -> bool {
    b.iter().enumerate().any(|(i, &c)| {
        let next = b.get(i + 1).copied();
        (c == b'\n' && !matches!(next, Some(b' ' | b'\t')))
            || (c == b'\r' && !matches!(next, Some(b' ' | b'\t' | b'\n')))
    })
}

/// `str.encode('latin-1')`.
fn encode_latin1(s: &str) -> Result<Vec<u8>, FetchError> {
    match encode_error("latin-1", s, 256) {
        Some(e) => Err(raw_text(e)),
        None => Ok(s.chars().map(|c| c as u8).collect()),
    }
}

/// `HTTPConnection.putheader(name, value)`: the encoded line.
fn header_line(name: &str, value: &str) -> Result<Vec<u8>, FetchError> {
    if let Some(e) = encode_error("ascii", name, 128) {
        return Err(raw_text(e));
    }
    if !legal_header_name(name.as_bytes()) {
        return Err(raw_text(format!(
            "Invalid header name {}",
            py_bytes_repr(name.as_bytes())
        )));
    }
    let value = encode_latin1(value)?;
    if illegal_header_value(&value) {
        return Err(raw_text(format!(
            "Invalid header value {}",
            py_bytes_repr(&value)
        )));
    }
    let mut line = name.as_bytes().to_vec();
    line.extend_from_slice(b": ");
    line.extend_from_slice(&value);
    Ok(line)
}

/// `_wrap_ipv6`.
fn wrap_ipv6(host: &str) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host.to_string()
    }
}

// ---------------------------------------------------------- connection

/// `HTTPConnection` / `HTTPSConnection` for one request.
struct Connection<'a> {
    https: bool,
    verify: bool,
    guarded: bool,
    timeout: Duration,
    ceiling: Instant,
    hooks: &'a TestHooks,
    cancel: &'a CancelToken,
}

/// What `set_tunnel` keeps.
struct Tunnel {
    host: String,
    port: i64,
    headers: Vec<(String, String)>,
}

impl Connection<'_> {
    fn default_port(&self) -> i64 {
        if self.https { 443 } else { 80 }
    }

    /// `AbstractHTTPHandler.do_open` up to `getresponse()`.
    fn do_open(&self, req: &Request) -> Result<OpenResponse, FetchError> {
        let host = req.host_given()?;
        // `HTTPConnection.__init__`
        let (host, port) = get_hostport(host, self.default_port())?;
        validate_url_part(&host)?;

        let mut headers = req.unredirected.clone();
        for (k, v) in &req.headers {
            if !dict_has(&headers, k) {
                headers.push((k.clone(), v.clone()));
            }
        }
        dict_set(&mut headers, "Connection", "close");
        let mut titled = Vec::new();
        for (k, v) in &headers {
            dict_set(&mut titled, &title(k), v);
        }
        let mut headers = titled;

        let tunnel = match &req.tunnel_host {
            Some(tunnel_host) => {
                let mut tunnel_headers = Vec::new();
                if let Some(i) = headers.iter().position(|(k, _)| k == "Proxy-Authorization") {
                    let (k, v) = headers.remove(i);
                    tunnel_headers.push((k, v));
                }
                Some(self.set_tunnel(tunnel_host, tunnel_headers)?)
            }
            None => None,
        };

        // `h.request(...)`: `putrequest`, the headers, then the connect
        let names: Vec<String> = headers.iter().map(|(k, _)| py_lower(k)).collect();
        let url = if req.selector.is_empty() {
            "/"
        } else {
            req.selector.as_str()
        };
        validate_url_part(url)?;
        let request_line = format!("GET {url} HTTP/1.1");
        if let Some(e) = encode_error("ascii", &request_line, 128) {
            return Err(raw_text(e));
        }
        let mut lines = vec![request_line.into_bytes()];
        if !names.iter().any(|n| n == "accept-encoding") {
            lines.push(b"Accept-Encoding: identity".to_vec());
        }
        // (`Host` always comes from urllib's headers, so putrequest skips
        // its own.)
        for (k, v) in &headers {
            lines.push(header_line(k, v)?);
        }
        lines.push(Vec::new());
        lines.push(Vec::new());
        let message = lines.join(&b"\r\n"[..]);

        let mut wire = self.connect(&host, port, tunnel.as_ref())?;
        wire.send_all(&message).map_err(wrapped)?;
        let head = response::begin(&mut wire).map_err(raw)?;
        Ok(OpenResponse {
            code: head.status.code,
            reason: head.status.reason,
            headers: head.headers,
            url: req.full_url(),
            request_headers: req.headers.clone(),
            wire,
            framing: head.framing,
        })
    }

    /// `HTTPConnection.set_tunnel(host, headers=...)`.
    fn set_tunnel(
        &self,
        host: &str,
        mut headers: Vec<(String, String)>,
    ) -> Result<Tunnel, FetchError> {
        let (host, port) = get_hostport(host, self.default_port())?;
        if !headers.iter().any(|(k, _)| py_lower(k) == "host") {
            crate::scanner::net::idna_check(&host).map_err(raw_text)?;
            headers.push(("Host".to_string(), format!("{host}:{port}")));
        }
        Ok(Tunnel {
            host,
            port,
            headers,
        })
    }

    /// `HTTPConnection.connect` (and `HTTPSConnection.connect`): the TCP
    /// connection, the `CONNECT` tunnel, then TLS. Everything here runs
    /// inside `h.request`, so `OSError`s become `URLError`s.
    fn connect(&self, host: &str, port: i64, tunnel: Option<&Tunnel>) -> Result<Wire, FetchError> {
        let tcp = connect_host(
            host,
            port,
            self.guarded,
            self.timeout,
            self.ceiling,
            self.hooks,
            self.cancel,
        )
        .map_err(|e| match e {
            ConnectError::Cancelled => FetchError::Cancelled,
            e if e.is_os_error() => FetchError::Url(e.text()),
            e => FetchError::Raw(e.text()),
        })?;
        let mut wire = Wire::new(tcp, self.timeout, self.ceiling, self.cancel)
            .map_err(|e| FetchError::Url(os_error_text(&e)))?;
        if let Some(tunnel) = tunnel {
            wire = self.tunnel(wire, tunnel)?;
        }
        if self.https {
            let server_name = tunnel.map_or(host, |t| t.host.as_str());
            wire = wire
                .start_tls(server_name, self.verify)
                .map_err(|e| match e {
                    // The peer resetting or closing mid-handshake (a
                    // common way to block) is a connection failure, not a
                    // TLS one; the text is the same either way.
                    IoFail::Io(e) if is_connection_loss(&e) => FetchError::Url(os_error_text(&e)),
                    IoFail::Io(e) => FetchError::Tls(os_error_text(&e)),
                    other => wrapped(other),
                })?;
        }
        Ok(wire)
    }

    /// `HTTPConnection._tunnel`.
    fn tunnel(&self, mut wire: Wire, tunnel: &Tunnel) -> Result<Wire, FetchError> {
        if disallowed_url_char(&tunnel.host).is_some() {
            return Err(raw_text(format!(
                "Tunnel host can't contain control characters {}",
                py_repr(&tunnel.host)
            )));
        }
        crate::scanner::net::idna_check(&tunnel.host).map_err(raw_text)?;
        let mut message = format!(
            "CONNECT {}:{} HTTP/1.1\r\n",
            wrap_ipv6(&tunnel.host),
            tunnel.port
        )
        .into_bytes();
        for (k, v) in &tunnel.headers {
            let name = encode_latin1(k)?;
            let value = encode_latin1(v)?;
            if !legal_header_name(&name) {
                return Err(raw_text(format!(
                    "Invalid header name {}",
                    py_bytes_repr(&name)
                )));
            }
            if illegal_header_value(&value) {
                return Err(raw_text(format!(
                    "Invalid header value {}",
                    py_bytes_repr(&value)
                )));
            }
            message.extend_from_slice(&name);
            message.extend_from_slice(b": ");
            message.extend_from_slice(&value);
            message.extend_from_slice(b"\r\n");
        }
        message.extend_from_slice(b"\r\n");
        wire.send_all(&message).map_err(wrapped)?;
        let status = response::read_status(&mut wire).map_err(wrapped_read)?;
        response::read_header_lines(&mut wire).map_err(wrapped_read)?;
        if status.code != 200 {
            return Err(FetchError::Url(format!(
                "Tunnel connection failed: {} {}",
                status.code,
                strip(&status.reason)
            )));
        }
        Ok(wire)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Expected values below come from CPython 3.12.16.

    #[test]
    fn kinds_follow_the_cause() {
        use FetchErrorKind as K;
        let cases = [
            (
                FetchError::Http {
                    code: 404,
                    msg: "Not Found".into(),
                },
                K::HttpStatus(404),
            ),
            (FetchError::Url("timed out".into()), K::Timeout),
            (FetchError::Raw("timed out".into()), K::Timeout),
            (
                FetchError::Url("[Errno 61] Connection refused".into()),
                K::Connect,
            ),
            (
                FetchError::Url("[Errno 8] nodename nor servname provided, or not known".into()),
                K::Connect,
            ),
            (
                FetchError::Url(
                    "Tunnel connection failed: 407 Proxy Authentication Required".into(),
                ),
                K::Connect,
            ),
            (
                FetchError::Raw("[Errno 54] Connection reset by peer".into()),
                K::Connect,
            ),
            (
                FetchError::Url("unknown url type: socks5".into()),
                K::Protocol,
            ),
            (FetchError::Url("ftp not supported".into()), K::Protocol),
            (
                FetchError::Raw("Remote end closed connection without response".into()),
                K::Protocol,
            ),
            (
                FetchError::Raw("IncompleteRead(3 bytes read, 7 more expected)".into()),
                K::Protocol,
            ),
            (
                FetchError::Tls("invalid peer certificate: UnknownIssuer".into()),
                K::Tls,
            ),
            (
                FetchError::Decode("Not a gzipped file (b'xx')".into()),
                K::Decode,
            ),
            (FetchError::TooLarge, K::TooLarge),
            (FetchError::Cancelled, K::Cancelled),
        ];
        for (e, want) in cases {
            assert_eq!(e.kind(), want, "{e}");
        }
        // The new variants display as before.
        assert_eq!(
            FetchError::Tls("invalid dns name".into()).to_string(),
            "<urlopen error invalid dns name>"
        );
        assert_eq!(
            FetchError::Decode("CRC check failed".into()).to_string(),
            "CRC check failed"
        );
        assert_eq!(
            super::super::gzip::decompress(b"xx", 100, &CancelToken::new())
                .unwrap_err()
                .kind(),
            K::Decode
        );
    }

    #[test]
    fn hostport_like_http_client() {
        let hp = |h: &str| get_hostport(h, 80).map_err(|e| e.to_string());
        let ok = |h: &str, p: i64| Ok((h.to_string(), p));
        assert_eq!(hp("a:+80"), ok("a", 80));
        assert_eq!(hp("a:"), ok("a", 80));
        assert_eq!(hp("[::1]:8080"), ok("::1", 8080));
        assert_eq!(hp("[::1]"), ok("::1", 80));
        assert_eq!(hp("a: 81 "), ok("a", 81));
        assert_eq!(hp("a:1_0"), ok("a", 10));
        assert_eq!(hp("[::1"), ok("[:", 1));
        assert_eq!(hp("a]:5"), ok("a]", 5));
        assert_eq!(hp("a:b"), Err("nonnumeric port: 'b'".to_string()));
        assert_eq!(
            hp("user:pass@h"),
            Err("nonnumeric port: 'pass@h'".to_string())
        );
    }

    #[test]
    fn header_names_like_python_str_methods() {
        assert_eq!(capitalize("user-agent"), "User-agent");
        assert_eq!(capitalize("ÉTÉ-éte"), "Été-éte");
        assert_eq!(title("User-agent"), "User-Agent");
        assert_eq!(title("x-ONE_two"), "X-One_Two");
        let mut d = Vec::new();
        dict_set(&mut d, "A", "1");
        dict_set(&mut d, "B", "2");
        dict_set(&mut d, "A", "3");
        assert_eq!(d, [("A".into(), "3".into()), ("B".into(), "2".into())]);
    }

    #[test]
    fn url_splitting_like_urllib() {
        assert_eq!(unquote("a%41%e9%C3%A9%zz%"), "aA\u{fffd}é%zz%");
        assert_eq!(unquote("é%41"), "éA");
        assert_eq!(unquote("%f0%9f%98%80%f0%9f"), "😀\u{fffd}");
        assert_eq!(split_type("HTTP://x"), (Some("http".into()), "//x"));
        assert_eq!(split_type("/a:b"), (None, "/a:b"));
        assert_eq!(split_type("1:2"), (Some("1".into()), "2"));
        assert_eq!(split_type(":x"), (None, ":x"));
        assert_eq!(split_host("//h?q"), (Some("h"), "/?q".into()));
        assert_eq!(split_host("//h"), (Some("h"), String::new()));
        assert_eq!(split_host("/x"), (None, "/x".into()));
        assert_eq!(split_host("//u@h:1/p#f"), (Some("u@h:1"), "/p#f".into()));
        let r = Request::new("  <URL: http://x/a#b#c > ").unwrap();
        assert_eq!(
            (
                r.full_url().as_str(),
                r.selector.as_str(),
                r.fragment.as_deref()
            ),
            ("http://x/a#b#c", "/a#b", Some("c"))
        );
        assert_eq!(
            Request::new("nourl").err().unwrap().to_string(),
            "unknown url type: 'nourl'"
        );
    }

    #[test]
    fn proxy_urls_like_parse_proxy() {
        let p = |s: &str| {
            parse_proxy(s).map_err(|e| e.to_string()).map(|p| {
                (
                    p.scheme.unwrap_or_default(),
                    p.user.unwrap_or_else(|| "-".into()),
                    p.password.unwrap_or_else(|| "-".into()),
                    p.hostport,
                )
            })
        };
        let ok = |a: &str, b: &str, c: &str, d: &str| {
            Ok((a.to_string(), b.to_string(), c.to_string(), d.to_string()))
        };
        assert_eq!(p("http://u:p@h:1/x"), ok("http", "u", "p", "h:1"));
        assert_eq!(p("h:1"), ok("", "-", "-", "h:1"));
        assert_eq!(p("socks5://h"), ok("socks5", "-", "-", "h"));
        assert_eq!(p("http://a@b@h/"), ok("http", "a@b", "-", "h"));
        assert_eq!(p("http://u:@h"), ok("http", "u", "", "h"));
        assert_eq!(
            p("http:/h"),
            Err("proxy URL with no authority: 'http:/h'".to_string())
        );
        // the credentials never reach the error text (deviation 22)
        assert_eq!(
            p("http:/u:s3cret@h"),
            Err("proxy URL with no authority: '***'".to_string())
        );
        assert_eq!(
            format!("{:?}", parse_proxy("http://u:s3cret@h:1").unwrap()),
            "ProxyParts { scheme: Some(\"http\"), user: Some(\"***\"), \
             password: Some(\"***\"), hostport: \"h:1\" }"
        );
        assert_eq!(base64(b"u:p"), "dTpw");
        assert_eq!(base64(b"uA:p@ss"), "dUE6cEBzcw==");
        assert_eq!(base64(b"ab"), "YWI=");
        assert_eq!(base64(b""), "");
    }

    #[test]
    fn header_lines_are_checked_like_putheader() {
        assert_eq!(header_line("X-A", "v\r\n w").unwrap(), b"X-A: v\r\n w");
        let err = |n: &str, v: &str| header_line(n, v).unwrap_err().to_string();
        assert_eq!(err("X-A", "a\nb"), "Invalid header value b'a\\nb'");
        assert_eq!(err("X-A", "a\rb"), "Invalid header value b'a\\rb'");
        assert_eq!(err(" X", "v"), "Invalid header name b' X'");
        assert_eq!(err("X:Y", "v"), "Invalid header name b'X:Y'");
        assert_eq!(
            err("X-A", "a\u{101}"),
            "'latin-1' codec can't encode character '\\u0101' in position 1: ordinal not in range(256)"
        );
        assert_eq!(header_line("X-A", "\u{e9}").unwrap(), b"X-A: \xe9");
    }
}
