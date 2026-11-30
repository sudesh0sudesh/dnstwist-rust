//! URL parsing and FQDN validation.
//!
//! `Url::parse` ports dnstwist's `UrlParser.__init__` on top of the parts of
//! Python 3.12's `urllib.parse.urlparse` that it relies on.

use crate::idna::{decode, encode, py_lower};
use crate::py::{encode_error, py_repr};
use unicode_normalization::UnicodeNormalization;

/// A parsed domain or URL (upstream `UrlParser`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Url {
    /// `http` or `https`, lowercased; `http` when the input has none.
    pub scheme: String,
    /// The host, IDNA-encoded (ASCII) and lowercased: a bare host suitable
    /// for [`Fuzzer::new`](crate::Fuzzer::new).
    pub domain: String,
    /// User name from the authority, if any.
    pub username: Option<String>,
    /// Password from the authority, if any.
    pub password: Option<String>,
    /// Explicit port, if any.
    pub port: Option<u16>,
    /// Path, without `;params`.
    pub path: String,
    /// Query string, without the `?`.
    pub query: String,
    /// Fragment, without the `#`.
    pub fragment: String,
}

/// Why [`Url::parse`] rejected its input.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum UrlError {
    /// The input is empty.
    Empty,
    /// The scheme is neither `http` nor `https`.
    InvalidScheme,
    /// The host is missing or not a valid domain name, or the port is
    /// invalid.
    InvalidDomain,
}

impl std::fmt::Display for UrlError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            UrlError::Empty => "empty url",
            UrlError::InvalidScheme => "invalid scheme",
            UrlError::InvalidDomain => "invalid domain name",
        })
    }
}

impl std::error::Error for UrlError {}

/// `urllib.parse._WHATWG_C0_CONTROL_OR_SPACE`.
fn is_c0_or_space(c: char) -> bool {
    c <= ' '
}

/// `urllib.parse._checknetloc`: a netloc that gains a delimiter under
/// NFKC raises `ValueError`.
fn check_netloc(netloc: &str) -> Result<(), String> {
    if netloc.is_empty() || netloc.is_ascii() {
        return Ok(());
    }
    let n: String = netloc
        .chars()
        .filter(|c| !matches!(c, '@' | ':' | '#' | '?'))
        .collect();
    let n2: String = n.nfkc().collect();
    if n == n2 {
        return Ok(());
    }
    if n2.chars().any(|c| matches!(c, '/' | '?' | '#' | '@' | ':')) {
        return Err(format!(
            "netloc '{netloc}' contains invalid characters under NFKC normalization"
        ));
    }
    Ok(())
}

/// Split `hostinfo` (netloc after the last `@`) as `_hostinfo` does.
/// Returns `(hostname, port)`; `port` is `None` when empty.
fn host_info(netloc: &str) -> (&str, Option<&str>) {
    let hostinfo = netloc.rsplit_once('@').map_or(netloc, |(_, h)| h);
    let (host, port) = if let Some((_, bracketed)) = hostinfo.split_once('[') {
        let (host, rest) = bracketed.split_once(']').unwrap_or((bracketed, ""));
        let port = rest.split_once(':').map_or("", |(_, p)| p);
        (host, port)
    } else {
        hostinfo.split_once(':').unwrap_or((hostinfo, ""))
    };
    (host, if port.is_empty() { None } else { Some(port) })
}

const INVALID_IPV6_URL: &str = "Invalid IPv6 URL";

/// `_check_bracketed_netloc`.
fn check_bracketed_netloc(netloc: &str) -> Result<(), String> {
    let hostinfo = netloc.rsplit_once('@').map_or(netloc, |(_, h)| h);
    let host = if let Some((before, bracketed)) = hostinfo.split_once('[') {
        if !before.is_empty() {
            return Err(INVALID_IPV6_URL.to_string());
        }
        let (host, rest) = bracketed.split_once(']').unwrap_or((bracketed, ""));
        if !rest.is_empty() && !rest.starts_with(':') {
            return Err(INVALID_IPV6_URL.to_string());
        }
        host
    } else {
        hostinfo.split_once(':').map_or(hostinfo, |(h, _)| h)
    };
    check_bracketed_host(host)
}

/// `_check_bracketed_host`: an IPvFuture literal (`\Av[a-fA-F0-9]+\..+\Z`)
/// or an IPv6 address (`ipaddress.ip_address`, with an optional
/// `%scope`).
fn check_bracketed_host(host: &str) -> Result<(), String> {
    if let Some(r) = host.strip_prefix('v') {
        let hex = r.chars().take_while(char::is_ascii_hexdigit).count();
        let ok = hex > 0
            && r[hex..]
                .strip_prefix('.')
                .is_some_and(|tail| !tail.is_empty() && !tail.contains('\n'));
        return if ok {
            Ok(())
        } else {
            Err("IPvFuture address is invalid".to_string())
        };
    }
    if host.parse::<std::net::Ipv4Addr>().is_ok() {
        return Err("An IPv4 address cannot be in brackets".to_string());
    }
    let (addr, scope) = match host.split_once('%') {
        Some((a, s)) => (a, Some(s)),
        None => (host, None),
    };
    let scope_ok = scope.is_none_or(|s| !s.is_empty() && !s.contains('%'));
    if scope_ok && addr.parse::<std::net::Ipv6Addr>().is_ok() {
        return Ok(());
    }
    Err(format!(
        "{} does not appear to be an IPv4 or IPv6 address",
        py_repr(host)
    ))
}

/// The six fields of `urllib.parse.ParseResult` (`params` is empty for a
/// `urlsplit` result).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct UrlParts {
    pub(crate) scheme: String,
    pub(crate) netloc: String,
    pub(crate) path: String,
    pub(crate) params: String,
    pub(crate) query: String,
    pub(crate) fragment: String,
}

/// `urllib.parse.scheme_chars`.
fn is_scheme_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.')
}

/// `urllib.parse.urlsplit(url, scheme)` (Python 3.12.16, fragments
/// allowed). `Err` is the `ValueError` text.
pub(crate) fn urlsplit(url: &str, scheme: &str) -> Result<UrlParts, String> {
    let unsafe_byte = |c: &char| !matches!(c, '\t' | '\r' | '\n');
    let url: String = url
        .trim_start_matches(is_c0_or_space)
        .chars()
        .filter(unsafe_byte)
        .collect();
    let mut scheme: String = scheme
        .trim_matches(is_c0_or_space)
        .chars()
        .filter(unsafe_byte)
        .collect();
    let mut url = url.as_str();
    if let Some(i) = url.find(':')
        && i > 0
        && url.starts_with(|c: char| c.is_ascii_alphabetic())
        && url[..i].chars().all(is_scheme_char)
    {
        scheme = url[..i].to_ascii_lowercase();
        url = &url[i + 1..];
    }
    let mut netloc = "";
    if let Some(rest) = url.strip_prefix("//") {
        let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
        netloc = &rest[..end];
        url = &rest[end..];
        let (open, close) = (netloc.contains('['), netloc.contains(']'));
        if open != close {
            return Err(INVALID_IPV6_URL.to_string());
        }
        if open && close {
            check_bracketed_netloc(netloc)?;
        }
    }
    let mut fragment = "";
    if let Some((u, f)) = url.split_once('#') {
        url = u;
        fragment = f;
    }
    let mut query = "";
    if let Some((u, q)) = url.split_once('?') {
        url = u;
        query = q;
    }
    check_netloc(netloc)?;
    Ok(UrlParts {
        scheme,
        netloc: netloc.to_string(),
        path: url.to_string(),
        params: String::new(),
        query: query.to_string(),
        fragment: fragment.to_string(),
    })
}

/// `urllib.parse.uses_params`.
const USES_PARAMS: [&str; 16] = [
    "", "ftp", "hdl", "prospero", "http", "imap", "https", "shttp", "rtsp", "rtsps", "rtspu",
    "sip", "sips", "mms", "sftp", "tel",
];

/// `urllib.parse.uses_netloc`.
const USES_NETLOC: [&str; 27] = [
    "",
    "ftp",
    "http",
    "gopher",
    "nntp",
    "telnet",
    "imap",
    "wais",
    "file",
    "mms",
    "https",
    "shttp",
    "snews",
    "prospero",
    "rtsp",
    "rtsps",
    "rtspu",
    "rsync",
    "svn",
    "svn+ssh",
    "sftp",
    "nfs",
    "git",
    "git+ssh",
    "ws",
    "wss",
    "itms-services",
];

/// `urllib.parse.uses_relative`.
const USES_RELATIVE: [&str; 20] = [
    "", "ftp", "http", "gopher", "nntp", "imap", "wais", "file", "https", "shttp", "mms",
    "prospero", "rtsp", "rtsps", "rtspu", "sftp", "svn", "svn+ssh", "ws", "wss",
];

/// `urllib.parse._splitparams`: `;params` of the last path segment.
fn split_params(path: &str) -> (&str, &str) {
    let i = match path.rfind('/') {
        Some(slash) => match path[slash..].find(';') {
            Some(i) => slash + i,
            None => return (path, ""),
        },
        None => path.find(';').unwrap_or(path.len()),
    };
    match path.get(i + 1..) {
        Some(params) => (&path[..i], params),
        None => (path, ""),
    }
}

/// `urllib.parse.urlparse(url, scheme)`.
pub(crate) fn urlparse(url: &str, scheme: &str) -> Result<UrlParts, String> {
    let mut parts = urlsplit(url, scheme)?;
    if USES_PARAMS.contains(&parts.scheme.as_str()) && parts.path.contains(';') {
        let (path, params) = split_params(&parts.path);
        let (path, params) = (path.to_string(), params.to_string());
        parts.path = path;
        parts.params = params;
    }
    Ok(parts)
}

/// `urllib.parse.urlunparse` (and `urlunsplit` under it).
pub(crate) fn urlunparse(parts: &UrlParts) -> String {
    let mut url = if parts.params.is_empty() {
        parts.path.clone()
    } else {
        format!("{};{}", parts.path, parts.params)
    };
    if !parts.netloc.is_empty() {
        if !url.is_empty() && !url.starts_with('/') {
            url.insert(0, '/');
        }
        url = format!("//{}{url}", parts.netloc);
    } else if url.starts_with("//")
        || (!parts.scheme.is_empty()
            && USES_NETLOC.contains(&parts.scheme.as_str())
            && (url.is_empty() || url.starts_with('/')))
    {
        url = format!("//{url}");
    }
    if !parts.scheme.is_empty() {
        url = format!("{}:{url}", parts.scheme);
    }
    if !parts.query.is_empty() {
        url = format!("{url}?{}", parts.query);
    }
    if !parts.fragment.is_empty() {
        url = format!("{url}#{}", parts.fragment);
    }
    url
}

/// `urllib.parse.urljoin(base, url)`. `Err` is a `ValueError` text from
/// parsing either URL.
pub(crate) fn urljoin(base: &str, url: &str) -> Result<String, String> {
    if base.is_empty() {
        return Ok(url.to_string());
    }
    if url.is_empty() {
        return Ok(base.to_string());
    }
    let b = urlparse(base, "")?;
    let mut u = urlparse(url, &b.scheme)?;
    if u.scheme != b.scheme || !USES_RELATIVE.contains(&u.scheme.as_str()) {
        return Ok(url.to_string());
    }
    if USES_NETLOC.contains(&u.scheme.as_str()) {
        if !u.netloc.is_empty() {
            return Ok(urlunparse(&u));
        }
        u.netloc = b.netloc.clone();
    }
    if u.path.is_empty() && u.params.is_empty() {
        u.path = b.path;
        u.params = b.params;
        if u.query.is_empty() {
            u.query = b.query;
        }
        return Ok(urlunparse(&u));
    }

    let mut base_parts: Vec<&str> = b.path.split('/').collect();
    if base_parts.last() != Some(&"") {
        // the last item is not a directory
        base_parts.pop();
    }
    let segments: Vec<&str> = if u.path.starts_with('/') {
        u.path.split('/').collect()
    } else {
        let mut segments = base_parts;
        segments.extend(u.path.split('/'));
        // drop empty segments between the first and the last
        let n = segments.len();
        if n > 2 {
            let (first, last) = (segments[0], segments[n - 1]);
            let middle: Vec<&str> = segments[1..n - 1]
                .iter()
                .copied()
                .filter(|s| !s.is_empty())
                .collect();
            segments = std::iter::once(first)
                .chain(middle)
                .chain(std::iter::once(last))
                .collect();
        }
        segments
    };
    let mut resolved: Vec<&str> = Vec::new();
    for seg in &segments {
        match *seg {
            ".." => {
                resolved.pop();
            }
            "." => {}
            seg => resolved.push(seg),
        }
    }
    if matches!(segments.last(), Some(&".") | Some(&"..")) {
        resolved.push("");
    }
    let joined = resolved.join("/");
    u.path = if joined.is_empty() {
        "/".to_string()
    } else {
        joined
    };
    Ok(urlunparse(&u))
}

/// `urllib.parse.quote(s, safe, encoding="iso-8859-1")`, as
/// `HTTPRedirectHandler` calls it. `Err` is the `UnicodeEncodeError` text.
pub(crate) fn quote_latin1(s: &str, safe: &str) -> Result<String, String> {
    if let Some(e) = encode_error("latin-1", s, 256) {
        return Err(e);
    }
    let always_safe = |c: u8| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'.' | b'-' | b'~');
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        let b = c as u32 as u8;
        if b < 128 && (always_safe(b) || safe.contains(char::from(b))) {
            out.push(char::from(b));
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    Ok(out)
}

/// Python `int(port)` with the 0-65535 range check of `SplitResult.port`.
fn parse_port(p: &str) -> Result<u16, UrlError> {
    if !p.bytes().all(|b| b.is_ascii_digit()) {
        return Err(UrlError::InvalidDomain);
    }
    p.parse::<u16>().map_err(|_| UrlError::InvalidDomain)
}

fn validate_domain(domain: &str) -> bool {
    let n = domain.chars().count();
    if !(1..=253).contains(&n) || !valid_fqdn(domain) {
        return false;
    }
    decode(domain).is_ok()
}

impl Url {
    /// Parse a domain name or an `http`/`https` URL as upstream's
    /// `UrlParser` does, on Python 3.12 `urllib.parse` semantics. Input
    /// without `://` is treated as `//input`.
    pub fn parse(input: &str) -> Result<Url, UrlError> {
        if input.is_empty() {
            return Err(UrlError::Empty);
        }
        let prefixed;
        let raw = if input.contains("://") {
            input
        } else {
            prefixed = format!("//{input}");
            &prefixed
        };

        let parts = urlsplit(raw, "http").map_err(|_| UrlError::InvalidDomain)?;
        let netloc = parts.netloc.as_str();
        // urlparse: split ;params off the last segment (http/https/'' only,
        // and any other scheme is rejected below anyway).
        let path = split_params(&parts.path).0;
        let (query, fragment) = (parts.query.as_str(), parts.fragment.as_str());

        // UrlParser.__init__
        let scheme = py_lower(&parts.scheme);
        if scheme != "http" && scheme != "https" {
            return Err(UrlError::InvalidScheme);
        }
        let (host, port) = host_info(netloc);
        if host.is_empty() {
            return Err(UrlError::InvalidDomain);
        }
        let domain = encode(&py_lower(host)).map_err(|_| UrlError::InvalidDomain)?;
        if !validate_domain(&domain) {
            return Err(UrlError::InvalidDomain);
        }
        let (username, password) = match netloc.rsplit_once('@') {
            Some((userinfo, _)) => match userinfo.split_once(':') {
                Some((u, p)) => (Some(u.to_string()), Some(p.to_string())),
                None => (Some(userinfo.to_string()), None),
            },
            None => (None, None),
        };
        let port = port.map(parse_port).transpose()?;
        Ok(Url {
            scheme,
            domain,
            username,
            password,
            port,
            path: path.to_string(),
            query: query.to_string(),
            fragment: fragment.to_string(),
        })
    }

    /// `UrlParser.full_uri`: falsy username/password/port/path/query/fragment
    /// (empty string, port 0) are omitted.
    pub fn full_uri(&self, domain: Option<&str>) -> String {
        let mut uri = format!("{}://", self.scheme);
        if let Some(user) = self.username.as_deref().filter(|u| !u.is_empty()) {
            uri.push_str(user);
            if let Some(pw) = self.password.as_deref().filter(|p| !p.is_empty()) {
                uri.push(':');
                uri.push_str(pw);
            }
            uri.push('@');
        }
        uri.push_str(domain.filter(|d| !d.is_empty()).unwrap_or(&self.domain));
        if let Some(port) = self.port.filter(|&p| p != 0) {
            uri.push_str(&format!(":{port}"));
        }
        uri.push_str(&self.path);
        if !self.query.is_empty() {
            uri.push('?');
            uri.push_str(&self.query);
        }
        if !self.fragment.is_empty() {
            uri.push('#');
            uri.push_str(&self.fragment);
        }
        uri
    }
}

/// Characters matched by `[a-z0-9-]` under `re.IGNORECASE` (Unicode mode).
/// Besides ASCII this includes `ſ`, `K` (Kelvin), `İ` and `ı`.
fn is_label_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '-' | '\u{17f}' | '\u{212a}' | '\u{130}' | '\u{131}')
}

/// Whether `s` is a syntactically valid FQDN, as upstream's
/// `VALID_FQDN_REGEX.match(s)` truthiness:
/// `(?=^.{4,253}$)(^((?!-)[a-z0-9-]{1,63}(?<!-)\.)+[a-z0-9-]{2,63}$)` with
/// `re.IGNORECASE`.
///
/// Callers pass `idna::encode` output, which is ASCII. Python's `$` also
/// matches before one trailing `\n`, which is reproduced here.
pub fn valid_fqdn(s: &str) -> bool {
    if s.is_ascii() {
        return valid_fqdn_ascii(s.as_bytes());
    }
    valid_fqdn_chars(s)
}

/// [`valid_fqdn`] for ASCII input, on bytes: a byte is a char, and the only
/// ASCII label characters are letters, digits and `-`.
fn valid_fqdn_ascii(s: &[u8]) -> bool {
    let body = s.strip_suffix(b"\n").unwrap_or(s);
    if !(4..=253).contains(&body.len()) || body.contains(&b'\n') {
        return false;
    }
    // At least one `label.`, then the final label.
    let Some(dot) = body.iter().rposition(|&b| b == b'.') else {
        return false;
    };
    let ok = |b: &u8| b.is_ascii_alphanumeric() || *b == b'-';
    let (init, last) = (&body[..dot], &body[dot + 1..]);
    init.split(|&b| b == b'.').all(|l| {
        (1..=63).contains(&l.len())
            && l.iter().all(ok)
            && l.first() != Some(&b'-')
            && l.last() != Some(&b'-')
    }) && (2..=63).contains(&last.len())
        && last.iter().all(ok)
}

/// [`valid_fqdn`] on chars, for input with non-ASCII characters.
fn valid_fqdn_chars(s: &str) -> bool {
    let body = s.strip_suffix('\n').unwrap_or(s);
    let n = body.chars().count();
    if !(4..=253).contains(&n) || body.contains('\n') {
        return false;
    }
    // At least one `label.`, then the final label.
    let Some((init, last)) = body.rsplit_once('.') else {
        return false;
    };
    let len_in = |l: &str, lo: usize, hi: usize| (lo..=hi).contains(&l.chars().count());
    init.split('.').all(|l| {
        len_in(l, 1, 63) && l.chars().all(is_label_char) && !l.starts_with('-') && !l.ends_with('-')
    }) && len_in(last, 2, 63)
        && last.chars().all(is_label_char)
}

#[cfg(test)]
mod tests {
    use super::*;

    // Every expected value below is CPython 3.12.16's (`urllib.parse`),
    // printed by the reference venv.

    /// Bracketed IPv6 hosts now pass `urlsplit` and are still refused by
    /// `UrlParser` (values from upstream's `UrlParser`: `invalid scheme`,
    /// `invalid domain name`).
    #[test]
    fn bracketed_ipv6_hosts_are_refused_like_upstream() {
        assert_eq!(Url::parse("ftp://[::1]/"), Err(UrlError::InvalidScheme));
        assert_eq!(Url::parse("http://[::1]/"), Err(UrlError::InvalidDomain));
        assert_eq!(Url::parse("[::1]"), Err(UrlError::InvalidDomain));
    }

    #[test]
    fn urljoin_like_cpython() {
        let rfc = "http://a/b/c/d;p?q";
        let cases: &[(&str, &str, &str)] = &[
            (rfc, "g:h", "g:h"),
            (rfc, "g", "http://a/b/c/g"),
            (rfc, "./g", "http://a/b/c/g"),
            (rfc, "g/", "http://a/b/c/g/"),
            (rfc, "/g", "http://a/g"),
            (rfc, "//g", "http://g"),
            (rfc, "?y", "http://a/b/c/d;p?y"),
            (rfc, "g?y", "http://a/b/c/g?y"),
            (rfc, "#s", "http://a/b/c/d;p?q#s"),
            (rfc, "g#s", "http://a/b/c/g#s"),
            (rfc, ";x", "http://a/b/c/;x"),
            (rfc, "g;x", "http://a/b/c/g;x"),
            (rfc, "", "http://a/b/c/d;p?q"),
            (rfc, ".", "http://a/b/c/"),
            (rfc, "./", "http://a/b/c/"),
            (rfc, "..", "http://a/b/"),
            (rfc, "../", "http://a/b/"),
            (rfc, "../g", "http://a/b/g"),
            (rfc, "../..", "http://a/"),
            (rfc, "../../g", "http://a/g"),
            (rfc, "../../../g", "http://a/g"),
            (rfc, "/./g", "http://a/g"),
            (rfc, "/../g", "http://a/g"),
            (rfc, "g.", "http://a/b/c/g."),
            (rfc, "g/../h", "http://a/b/c/h"),
            (rfc, "g;x=1/../y", "http://a/b/c/y"),
            (rfc, "http:g", "http://a/b/c/g"),
            (rfc, "https:g", "https:g"),
            (
                "http://www.example.test/a/b/c?x=1",
                "../d/e?y=2",
                "http://www.example.test/a/d/e?y=2",
            ),
            (
                "http://www.example.test/",
                "http://other.test/",
                "http://other.test/",
            ),
            (
                "http://www.example.test/next#x",
                "#section-2",
                "http://www.example.test/next#section-2",
            ),
            ("https://h/a", "ftp://f/x", "ftp://f/x"),
            ("http://h/a//b", "c", "http://h/a/c"),
            ("http://h", "x", "http://h/x"),
            ("http://h/a", "//other.test", "http://other.test"),
            ("http://h/a", "HTTP://Up/X", "http://Up/X"),
            ("http://h/a/b/", "./../../../c", "http://h/c"),
            ("http://h/a", "file:///etc/passwd", "file:///etc/passwd"),
            ("http://h/a?q", "?", "http://h/a?q"),
            ("http://h/a", "mailto:x@y", "mailto:x@y"),
            ("http://h/a/", "%41", "http://h/a/%41"),
            (
                "http://h/",
                "/a%20b/%E9t?q=1%202#frag%20ment",
                "http://h/a%20b/%E9t?q=1%202#frag%20ment",
            ),
            ("", "x", "x"),
            ("http://h/a", "[::1]", "http://h/[::1]"),
            ("http://h/a", "http://[::1]:8/x", "http://[::1]:8/x"),
        ];
        for &(base, url, want) in cases {
            assert_eq!(urljoin(base, url).as_deref(), Ok(want), "{base} + {url}");
        }
    }

    #[test]
    fn quote_like_redirect_handler() {
        // quote(s, safe=string.punctuation, encoding="iso-8859-1")
        let punctuation = "!\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~";
        let cases: &[(&str, Result<&str, &str>)] = &[
            (
                "/a b/\u{e9}t\u{c3}\u{a9} %41?q=1 2&r=\u{ff}#frag ment",
                Ok("/a%20b/%E9t%C3%A9%20%41?q=1%202&r=%FF#frag%20ment"),
            ),
            ("http://other.test", Ok("http://other.test")),
            ("", Ok("")),
            ("\u{0}\u{1f}\u{7f} ~_-.", Ok("%00%1F%7F%20~_-.")),
            (punctuation, Ok(punctuation)),
            (
                "\u{20ac}",
                Err(
                    "'latin-1' codec can't encode character '\\u20ac' in position 0: ordinal not in range(256)",
                ),
            ),
            (
                "a\u{20ac}\u{20ac}b",
                Err(
                    "'latin-1' codec can't encode characters in position 1-2: ordinal not in range(256)",
                ),
            ),
        ];
        for &(s, want) in cases {
            let got = quote_latin1(s, punctuation);
            assert_eq!(got.as_deref().map_err(String::as_str), want, "{s:?}");
        }
    }

    #[test]
    fn urlparse_and_urlunparse_like_cpython() {
        type Parsed<'a> = Result<([&'a str; 6], &'a str), &'a str>;
        let cases: &[(&str, Parsed)] = &[
            (
                "http://other.test",
                Ok((["http", "other.test", "", "", "", ""], "http://other.test")),
            ),
            ("//h", Ok((["", "h", "", "", "", ""], "//h"))),
            ("/p;x?q#f", Ok((["", "", "/p", "x", "q", "f"], "/p;x?q#f"))),
            (
                "http://h/p;a;b/c;d?q#f",
                Ok((
                    ["http", "h", "/p;a;b/c", "d", "q", "f"],
                    "http://h/p;a;b/c;d?q#f",
                )),
            ),
            (
                "HTTP://H:80/x",
                Ok((["http", "H:80", "/x", "", "", ""], "http://H:80/x")),
            ),
            (
                "  http://h/\t\nx",
                Ok((["http", "h", "/x", "", "", ""], "http://h/x")),
            ),
            ("ftp://h/", Ok((["ftp", "h", "/", "", "", ""], "ftp://h/"))),
            (
                "file:///etc/passwd",
                Ok((
                    ["file", "", "/etc/passwd", "", "", ""],
                    "file:///etc/passwd",
                )),
            ),
            (
                "mailto:a@b",
                Ok((["mailto", "", "a@b", "", "", ""], "mailto:a@b")),
            ),
            ("x:y", Ok((["x", "", "y", "", "", ""], "x:y"))),
            (
                "1http://h",
                Ok((["", "", "1http://h", "", "", ""], "1http://h")),
            ),
            (
                "http://[::1]/",
                Ok((["http", "[::1]", "/", "", "", ""], "http://[::1]/")),
            ),
            ("http://[::1/", Err("Invalid IPv6 URL")),
            ("http://]h[/", Err("Invalid IPv6 URL")),
            (
                "http://[v1.x]/",
                Ok((["http", "[v1.x]", "/", "", "", ""], "http://[v1.x]/")),
            ),
            (
                "http://[1.2.3.4]/",
                Err("An IPv4 address cannot be in brackets"),
            ),
            (
                "http://[zz]/",
                Err("'zz' does not appear to be an IPv4 or IPv6 address"),
            ),
            (
                "http://h\u{2100}/",
                Err("netloc 'h\u{2100}' contains invalid characters under NFKC normalization"),
            ),
            (
                "http://a#b?c",
                Ok((["http", "a", "", "", "", "b?c"], "http://a#b?c")),
            ),
            (
                "g;x=1/../y",
                Ok((["", "", "g;x=1/../y", "", "", ""], "g;x=1/../y")),
            ),
            (";x", Ok((["", "", "", "x", "", ""], ";x"))),
            (
                "http://h?q;x",
                Ok((["http", "h", "", "", "q;x", ""], "http://h?q;x")),
            ),
            ("http:g", Ok((["http", "", "g", "", "", ""], "http:g"))),
            ("h:80/x", Ok((["h", "", "80/x", "", "", ""], "h:80/x"))),
        ];
        for &(url, want) in cases {
            let got = urlparse(url, "").map(|p| {
                let fields = [
                    p.scheme.clone(),
                    p.netloc.clone(),
                    p.path.clone(),
                    p.params.clone(),
                    p.query.clone(),
                    p.fragment.clone(),
                ];
                (fields, urlunparse(&p))
            });
            match (got, want) {
                (Ok((fields, unparsed)), Ok((want_fields, want_unparsed))) => {
                    assert_eq!(fields, want_fields.map(str::to_string), "{url:?}");
                    assert_eq!(unparsed, want_unparsed, "{url:?}");
                }
                (Err(e), Err(want)) => assert_eq!(e, want, "{url:?}"),
                (got, want) => panic!("{url:?}: {got:?} != {want:?}"),
            }
        }
    }

    /// The ASCII byte path agrees with the char path on random ASCII
    /// strings over an alphabet of label characters, dots, newlines and
    /// non-label bytes, plus long `a…a.b…b` names around the length limits.
    #[test]
    fn valid_fqdn_ascii_path_matches_char_path() {
        let alpha: Vec<char> = "ab9-.\n_Z".chars().collect();
        let mut x: u64 = 0x9E37_79B9_7F4A_7C15;
        let mut valid = 0;
        for _ in 0..300_000 {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            let len = (x % 80) as usize;
            let mut y = x;
            let mut s = String::new();
            for _ in 0..len {
                y = y
                    .wrapping_mul(6_364_136_223_846_793_005)
                    .wrapping_add(1_442_695_040_888_963_407);
                s.push(alpha[(y >> 59) as usize % alpha.len()]);
            }
            if x.is_multiple_of(7) {
                let (a, b) = ((x % 70) as usize, (x >> 8) as usize % 70);
                s = format!("{}.{}", "a".repeat(a), "b".repeat(b));
            }
            let want = valid_fqdn_chars(&s);
            assert_eq!(valid_fqdn_ascii(s.as_bytes()), want, "{s:?}");
            assert_eq!(valid_fqdn(&s), want, "{s:?}");
            valid += usize::from(want);
        }
        assert!(valid > 1000, "{valid}");
        let long = format!(
            "{}.{}.{}.{}",
            "a".repeat(63),
            "b".repeat(63),
            "c".repeat(63),
            "d".repeat(61)
        );
        assert_eq!(long.len(), 253);
        assert!(valid_fqdn(&long) && !valid_fqdn(&format!("x{long}")));
    }

    /// Non-ASCII input keeps the char path: `[a-z0-9-]` under IGNORECASE
    /// also matches `ſ`, `K` (Kelvin), `İ` and `ı`, and lengths count chars.
    #[test]
    fn valid_fqdn_non_ascii_keeps_char_rules() {
        for c in ['\u{17f}', '\u{212a}', '\u{130}', '\u{131}'] {
            assert!(valid_fqdn(&format!("a{c}.com")), "{c}");
            assert!(valid_fqdn(&format!("ab.c{c}")), "{c}");
        }
        assert!(!valid_fqdn("a\u{e9}.com"));
        // 63 chars of `ſ` (126 bytes) is still one valid label.
        assert!(valid_fqdn(&format!("{}.com", "\u{17f}".repeat(63))));
        assert!(!valid_fqdn(&format!("{}.com", "\u{17f}".repeat(64))));
    }
}
