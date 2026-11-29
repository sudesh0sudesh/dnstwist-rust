//! A port of upstream's `UrlOpener` (L274-316): [`fetch_page`].
//!
//! - [`client`]: one `urllib.request.urlopen` exchange ([`http_open`],
//!   [`http_get`]), on a port of `http.client` ([`response`]) over plain or
//!   TLS connections ([`wire`]).
//! - Here: the opener around it, as CPython 3.12.16 builds it for
//!   `urlopen(request, timeout=..., context=...)`: `ProxyHandler` per hop,
//!   `HTTPRedirectHandler`, `HTTPErrorProcessor` and
//!   `HTTPDefaultErrorHandler`; then `UrlOpener`'s gzip step ([`gzip`]),
//!   its meta refresh (L295-303) and `_normalize` (L305-316). Both regular
//!   expressions are hand-written matchers with Python `re`'s
//!   leftmost-first, backtracking semantics.
//!
//! Differences (deviations 7, 21 and 22): at most 8 meta refreshes; every
//! hop of a `guarded` fetch is SSRF-checked; `ftp:` and non-ASCII hosts
//! are refused; the body and the gzip output are capped.

mod client;
mod gzip;
mod response;
mod wire;

use super::CancelToken;
use super::net::deadline_after;
use super::options::TestHooks;
use super::proxy::Proxies;
use super::py_word::{caseless_eq, is_word};
use crate::py::py_lower;
use crate::url::{quote_latin1, urljoin, urlparse, urlunparse};
pub use client::{FetchError, FetchErrorKind, Hop, OpenResponse, Response, http_get, http_open};
pub(crate) use client::{ProxyEndpoint, get_hostport, proxy_endpoint, redact_userinfo};
use response::BODY_CAP;
use std::sync::Arc;
use std::time::{Duration, Instant};

/// The options of one page fetch: upstream's `UrlOpener` arguments.
/// `Debug` hides the proxy URLs' user and password.
#[non_exhaustive]
#[derive(Clone)]
pub struct FetchOptions {
    /// Each socket operation's timeout, as Python's socket timeout
    /// (`REQUEST_TIMEOUT_HTTP`); each hop also ends at 4 x this
    /// (deviation 4).
    pub timeout: Duration,
    /// The `User-Agent` header.
    pub useragent: String,
    /// Verify the server's certificate: true for the reference page,
    /// false for candidates (`_create_unverified_context`).
    pub verify: bool,
    /// Refuse non-public addresses on every hop (deviation 21): true for
    /// candidates unless `allow_private_targets` is set, false for the
    /// reference page.
    pub guarded: bool,
    /// `getproxies()` and `proxy_bypass()`.
    pub(crate) proxies: Arc<Proxies>,
    pub(crate) hooks: TestHooks,
}

impl std::fmt::Debug for FetchOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FetchOptions")
            .field("timeout", &self.timeout)
            .field("useragent", &self.useragent)
            .field("verify", &self.verify)
            .field("guarded", &self.guarded)
            .field("proxies", &self.proxies)
            .finish_non_exhaustive()
    }
}

impl FetchOptions {
    /// Options with the system's proxies, read now (`getproxies()`: the
    /// `*_proxy` environment, else on macOS `scutil --proxy`).
    pub fn new(
        timeout: Duration,
        useragent: impl Into<String>,
        verify: bool,
        guarded: bool,
    ) -> FetchOptions {
        let hooks = TestHooks::default();
        FetchOptions {
            timeout,
            useragent: useragent.into(),
            verify,
            guarded,
            proxies: Arc::new(Proxies::system(&hooks)),
            hooks,
        }
    }
}

/// [`FetchOptions`] with the given proxies and test hooks (tests only).
pub fn fetch_options(
    timeout: Duration,
    useragent: &str,
    verify: bool,
    guarded: bool,
    proxies: Proxies,
    hooks: TestHooks,
) -> FetchOptions {
    FetchOptions {
        timeout,
        useragent: useragent.to_string(),
        verify,
        guarded,
        proxies: Arc::new(proxies),
        hooks,
    }
}

/// A fetched page: the `UrlOpener` attributes upstream uses.
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Page {
    /// `r.url` of the last request (after redirects and meta refreshes),
    /// with its fragment.
    pub url: String,
    /// `r.code` of the last request.
    pub code: u16,
    /// The body, gzip-decompressed when it starts with gzip's magic.
    pub content: Vec<u8>,
    /// `_normalize()` of `content`.
    pub normalized_content: Vec<u8>,
}

/// The whole fetch (every redirect and meta refresh) ends at this many
/// times `timeout` (deviation 4): 60 s at the default 5 s.
const FETCH_CEILING_TIMEOUTS: u32 = 12;

/// Upstream follows meta refreshes without limit; the port follows at
/// most 8 (deviation 7), so a page fetches at most 9 URLs.
const MAX_META_REFRESHES: usize = 8;

/// `UrlOpener`'s gzip test (L293).
const GZIP_MAGIC: &[u8] = b"\x1f\x8b\x08";

/// `string.punctuation`: what `http_error_302` leaves unquoted.
const PUNCTUATION: &str = "!\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~";

/// `HTTPRedirectHandler.max_repeats`, `.max_redirections` and `.inf_msg`.
const MAX_REPEATS: u32 = 4;
const MAX_REDIRECTIONS: usize = 10;
const INF_MSG: &str = "The HTTP server returned a redirect error that would lead to an infinite \
                       loop.\nThe last 30x error message was:\n";

/// `UrlOpener(url, timeout=opts.timeout, headers={'user-agent':
/// opts.useragent}, verify=opts.verify)`: the page at `url`, after urllib's
/// redirects, gzip and meta refreshes. `Display` of the error is the
/// `str(e)` upstream logs.
///
/// Each hop ends at 4 x `timeout`, and the whole fetch at 12 x `timeout`
/// (deviation 4); past either, the hop fails as a socket timeout does at
/// that point (`<urlopen error timed out>` while connecting, `timed out`
/// after).
pub fn fetch_page(
    url: &str,
    opts: &FetchOptions,
    cancel: &CancelToken,
) -> Result<Page, FetchError> {
    let deadline = deadline_after(
        Instant::now(),
        opts.timeout.saturating_mul(FETCH_CEILING_TIMEOUTS),
    );
    let headers = opener_headers(&opts.useragent);
    let mut url = url.to_string();
    let mut refreshes = 0;
    loop {
        let (final_url, code, body) = urlopen(&url, &headers, opts, deadline, cancel)?;
        let content = if body.starts_with(GZIP_MAGIC) {
            gzip::decompress(&body, BODY_CAP, cancel)?
        } else {
            body
        };
        // `if 64 < len(self.content) < 1024:`, then a new `__init__` with
        // the same headers and `verify`
        if refreshes < MAX_META_REFRESHES
            && (65..1024).contains(&content.len())
            && let Some(next) = meta_refresh_url(&content)
        {
            url = next;
            refreshes += 1;
            continue;
        }
        let normalized_content = normalize(&content);
        return Ok(Page {
            url: final_url,
            code,
            content,
            normalized_content,
        });
    }
}

/// `gzip.decompress(data)` within the 16 MiB cap (tests only).
pub fn gzip_decompress(data: &[u8]) -> Result<Vec<u8>, FetchError> {
    gzip::decompress(data, BODY_CAP, &CancelToken::new())
}

/// `http_headers` (L276-283) for `headers={'user-agent': useragent}`.
fn opener_headers(useragent: &str) -> Vec<(String, String)> {
    [
        (
            "accept",
            "text/html,application/xhtml+xml,application/xml;q=0.9",
        ),
        ("accept-encoding", "gzip,identity"),
        ("accept-language", "en-GB,en-US;q=0.9,en;q=0.8"),
        ("user-agent", useragent),
    ]
    .iter()
    .map(|(k, v)| (k.to_string(), v.to_string()))
    .collect()
}

/// `urlopen(Request(url, headers=headers))`: `r.url`, `r.code` and
/// `r.read()` of the 2xx response it ends at.
fn urlopen(
    url: &str,
    headers: &[(String, String)],
    opts: &FetchOptions,
    deadline: Instant,
    cancel: &CancelToken,
) -> Result<(String, u16, Vec<u8>), FetchError> {
    let mut url = url.to_string();
    let mut headers = headers.to_vec();
    // `req.redirect_dict`, in insertion order; absent until a redirect
    let mut visited: Option<Vec<(String, u32)>> = None;
    loop {
        if cancel.is_cancelled() {
            return Err(FetchError::Cancelled);
        }
        let open = open_hop(&url, headers, opts, deadline, cancel)?;
        // `HTTPErrorProcessor`: anything but 2xx goes to the error handlers
        if (200..300).contains(&open.code) {
            let (r_url, code) = (open.url.clone(), open.code);
            return Ok((r_url, code, open.read_body()?));
        }
        let Some(next) = redirect(&open, &mut visited)? else {
            // `HTTPDefaultErrorHandler`, without reading the body
            return Err(FetchError::Http {
                code: open.code,
                msg: open.reason.clone(),
            });
        };
        // `fp.read()`, then `self.parent.open(new)`
        open.read_body()?;
        url = next.url;
        headers = next.headers;
    }
}

/// One request: `ProxyHandler` picks the proxy for its URL, then
/// `HTTPHandler`/`HTTPSHandler` opens it. `ftp:` is refused (deviation 22).
fn open_hop(
    url: &str,
    headers: Vec<(String, String)>,
    opts: &FetchOptions,
    deadline: Instant,
    cancel: &CancelToken,
) -> Result<OpenResponse, FetchError> {
    let (scheme, host) = client::scheme_and_host(url)?;
    if scheme == "ftp" {
        return Err(FetchError::Url("ftp not supported".to_string()));
    }
    // `proxy_open` parses the scheme's proxy URL before its bypass check,
    // so a malformed one fails a bypassed host too. `do_request_` runs
    // before it (`no host given` comes first), and a non-ASCII host is
    // refused first (deviation 22); `http_open` raises both.
    if let Some(proxy) = opts.proxies.for_scheme_no_bypass(&scheme)
        && matches!(scheme.as_str(), "http" | "https")
        && host
            .as_deref()
            .is_some_and(|h| !h.is_empty() && h.is_ascii())
    {
        proxy_endpoint(proxy)?;
    }
    let proxy = opts
        .proxies
        .for_url(&scheme, host.as_deref().unwrap_or(""))
        .map(str::to_string);
    let hop = Hop {
        url: url.to_string(),
        headers,
        verify: opts.verify,
        guarded: opts.guarded,
        proxy,
    };
    client::http_open_until(&hop, opts.timeout, Some(deadline), &opts.hooks, cancel)
}

/// The request a redirect leads to.
struct Redirect {
    url: String,
    headers: Vec<(String, String)>,
}

/// `HTTPRedirectHandler.http_error_302` (also 301, 303, 307 and 308) and
/// `redirect_request`, for a GET. `None`: the handler declines (another
/// status, or no `Location`/`URI`), so the default handler raises
/// `HTTPError` with the server's reason.
fn redirect(
    open: &OpenResponse,
    visited: &mut Option<Vec<(String, u32)>>,
) -> Result<Option<Redirect>, FetchError> {
    let (code, msg) = (open.code, open.reason.as_str());
    if !matches!(code, 301 | 302 | 303 | 307 | 308) {
        return Ok(None);
    }
    let Some(location) = open.header("location").or_else(|| open.header("uri")) else {
        return Ok(None);
    };
    let mut parts = urlparse(location, "").map_err(FetchError::Raw)?;
    if !matches!(parts.scheme.as_str(), "http" | "https" | "ftp" | "") {
        return Err(FetchError::Http {
            code,
            msg: format!("{msg} - Redirection to url '{location}' is not allowed"),
        });
    }
    if parts.path.is_empty() && !parts.netloc.is_empty() {
        parts.path = "/".to_string();
    }
    let newurl = quote_latin1(&urlunparse(&parts), PUNCTUATION).map_err(FetchError::Raw)?;
    let newurl = urljoin(&open.url, &newurl).map_err(FetchError::Raw)?;

    // `redirect_request`. Unlike CPython, the `Proxy-authorization` that
    // `ProxyHandler` added to this request is not copied (deviation 22):
    // the next hop's own proxy step adds it when that hop goes through a
    // proxy, so a bypassed host never sees the credentials.
    let target = newurl.replace(' ', "%20");
    let headers = open
        .request_headers
        .iter()
        .filter(|(k, _)| {
            !matches!(
                py_lower(k).as_str(),
                "content-length" | "content-type" | "proxy-authorization"
            )
        })
        .cloned()
        .collect();
    // `Request(newurl, ...)` raises here when the URL has no type
    client::scheme_and_host(&target)?;

    // loop detection
    let visited = match visited {
        Some(visited) => {
            let repeats = visited
                .iter()
                .find(|(u, _)| *u == newurl)
                .map_or(0, |(_, n)| *n);
            if repeats >= MAX_REPEATS || visited.len() >= MAX_REDIRECTIONS {
                return Err(FetchError::Http {
                    code,
                    msg: format!("{INF_MSG}{msg}"),
                });
            }
            visited
        }
        None => visited.insert(Vec::new()),
    };
    match visited.iter_mut().find(|(u, _)| *u == newurl) {
        Some((_, n)) => *n += 1,
        None => visited.push((newurl, 1)),
    }
    Ok(Some(Redirect {
        url: target,
        headers,
    }))
}

/// `bytes.split()` whitespace: `Py_ISSPACE`, so not `\x1c`-`\x1f`, which
/// `str.split()` would split on.
fn is_py_bytes_space(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\n' | b'\x0b' | b'\x0c' | b'\r')
}

/// The attribute names of `(action|src|href)=".+"`, tried in order.
const ATTRIBUTES: [&[u8]; 3] = [b"action", b"src", b"href"];

/// `UrlOpener._normalize`:
///
/// ```python
/// content = b' '.join(self.content.split())
/// for pattern, repl in {b'(action|src|href)=".+"': lambda m: m.group(0).split(b'=')[0] + b'=""',
///                       b'url(.+)': b'url()'}.items():
///     content = re.sub(pattern, repl, content, flags=re.IGNORECASE)
/// ```
///
/// After the join the content has no `\n`, so `.` matches every byte and
/// both greedy `.+` run to the end of the content (the first then backs up
/// to the last `"`). `IGNORECASE` on a bytes pattern folds ASCII only.
pub fn normalize(content: &[u8]) -> Vec<u8> {
    let joined = content
        .split(|&b| is_py_bytes_space(b))
        .filter(|part| !part.is_empty())
        .collect::<Vec<_>>()
        .join(&b' ');
    replace_url(&replace_attributes(&joined))
}

/// `re.sub(b'(action|src|href)=".+"', ..., flags=re.IGNORECASE)`.
fn replace_attributes(content: &[u8]) -> Vec<u8> {
    // `.+"` ends at the last `"`; it needs one byte before it.
    let Some(last_quote) = content.iter().rposition(|&b| b == b'"') else {
        return content.to_vec();
    };
    for start in 0..content.len() {
        let rest = &content[start..];
        let Some(name) = ATTRIBUTES
            .iter()
            .find(|name| rest.len() >= name.len() && rest[..name.len()].eq_ignore_ascii_case(name))
        else {
            continue;
        };
        let value = start + name.len() + 2;
        if !rest[name.len()..].starts_with(b"=\"") || last_quote < value + 1 {
            continue;
        }
        // m.group(0).split(b'=')[0] + b'=""', then the bytes after the match,
        // which hold no further `"` and so no further match
        let mut out = Vec::with_capacity(content.len());
        out.extend_from_slice(&content[..start + name.len()]);
        out.extend_from_slice(b"=\"\"");
        out.extend_from_slice(&content[last_quote + 1..]);
        return out;
    }
    content.to_vec()
}

/// `re.sub(b'url(.+)', b'url()', ..., flags=re.IGNORECASE)`: the parentheses
/// are a group, so everything from the first `url` that has a byte after
/// it is replaced.
fn replace_url(content: &[u8]) -> Vec<u8> {
    let found = content
        .windows(4)
        .position(|w| w[..3].eq_ignore_ascii_case(b"url"));
    match found {
        Some(start) => {
            let mut out = content[..start].to_vec();
            out.extend_from_slice(b"url()");
            out
        }
        None => content.to_vec(),
    }
}

/// Upstream's meta-refresh target (L295-299):
///
/// ```python
/// re.search(r'<meta[^>]*?url=(https?://[\w.,?!:;/*#@$&+=[\]()%~-]*?)"', self.content.decode(), re.IGNORECASE)
/// ```
///
/// `group(1)` of the first match, or `None` when there is none or the
/// content is not strict UTF-8 (`decode()` raises and upstream skips the
/// refresh). `UrlOpener` only looks when `64 < len(content) < 1024`; that
/// check is the caller's.
///
/// `\w` and the case-insensitive letters follow Python's `re` on a `str`
/// (`py_word`), so `ſ` (U+017F) matches `s` and `\w` takes any Unicode
/// letter or digit.
pub fn meta_refresh_url(content: &[u8]) -> Option<String> {
    let text: Vec<char> = std::str::from_utf8(content).ok()?.chars().collect();
    (0..text.len()).find_map(|start| meta_at(&text, start))
}

/// The pattern's case-insensitive literal at `pos`.
fn literal_at(text: &[char], pos: usize, literal: &[u8]) -> bool {
    text.len() >= pos + literal.len()
        && literal.iter().zip(&text[pos..]).all(|(&l, &c)| {
            if l.is_ascii_alphabetic() {
                caseless_eq(l, c)
            } else {
                c == char::from(l)
            }
        })
}

/// The pattern anchored at `start`.
fn meta_at(text: &[char], start: usize) -> Option<String> {
    if !literal_at(text, start, b"<meta") {
        return None;
    }
    // `[^>]*?` is lazy: try each `url=` from the left, never past a `>`.
    let mut pos = start + 5;
    loop {
        if let Some(url) = url_at(text, pos) {
            return Some(url);
        }
        if pos >= text.len() || text[pos] == '>' {
            return None;
        }
        pos += 1;
    }
}

/// `url=(https?://[...]*?)"` at `pos`. `s?` is greedy, but backing off it
/// leaves an `s` where `:` must be, so one try is enough; and the class has
/// no `"`, so the lazy run ends at the first `"` or fails.
fn url_at(text: &[char], pos: usize) -> Option<String> {
    if !literal_at(text, pos, b"url=http") {
        return None;
    }
    let group = pos + 4;
    let mut p = pos + 8;
    if p < text.len() && caseless_eq(b's', text[p]) {
        p += 1;
    }
    if !literal_at(text, p, b"://") {
        return None;
    }
    p += 3;
    while p < text.len() && is_url_class(text[p]) {
        p += 1;
    }
    (p < text.len() && text[p] == '"').then(|| text[group..p].iter().collect())
}

/// `[\w.,?!:;/*#@$&+=[\]()%~-]` with `IGNORECASE`; the generator checks
/// that case folding adds nothing to it.
fn is_url_class(c: char) -> bool {
    is_word(c) || ".,?!:;/*#@$&+=[]()%~-".contains(c)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalization_matches_python_byte_and_greedy_regex_rules() {
        assert_eq!(
            normalize(b" A\x0b\tHREF=\"a\" src=\"b\" Z Url(inside) \xff \r\n"),
            b"A HREF=\"\" Z url()"
        );
        assert_eq!(normalize(b"href=\"\xff\""), b"href=\"\"");
        assert_eq!(normalize(b"a\x1cb"), b"a\x1cb");
        assert_eq!(normalize(b"<a href=\"\">"), b"<a href=\"\">");
        assert_eq!(normalize(b"<a href=\"a=b\">"), b"<a href=\"\">");
        assert_eq!(normalize(b"curly"), b"curl()");
        assert_eq!(normalize(b"url"), b"url");
    }

    #[test]
    fn meta_refresh_examples() {
        let m = |s: &str| meta_refresh_url(s.as_bytes());
        assert_eq!(
            m("<meta content=\"0; url=http://a.com/\">").as_deref(),
            Some("http://a.com/")
        );
        assert_eq!(m("<META URL=HTTPſ://X\"").as_deref(), Some("HTTPſ://X"));
        assert_eq!(
            m("<meta content=\"url=ftp://a url=http://b/\">").as_deref(),
            Some("http://b/")
        );
        assert_eq!(m("<meta content=\"url=ftp://a\"> url=http://b/\""), None);
        assert_eq!(m("<meta url=http://a b\""), None);
        assert_eq!(meta_refresh_url(b"<meta url=http://a\"\xff"), None);
    }
}
