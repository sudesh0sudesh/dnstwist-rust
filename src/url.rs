//! URL parsing and FQDN validation.
//!
//! `Url::parse` ports dnstwist's `UrlParser.__init__` on top of the parts of
//! Python 3.12's `urllib.parse.urlparse` that it relies on.

use crate::idna::{decode, encode, py_lower};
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

fn is_scheme_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.')
}

/// `urllib.parse._checknetloc`: reject netlocs that gain delimiters under NFKC.
fn check_netloc(netloc: &str) -> Result<(), UrlError> {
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
        return Err(UrlError::InvalidDomain);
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

/// `_check_bracketed_netloc` plus `_check_bracketed_host`. Only IPvFuture
/// hosts can pass; IP literals always fail later (colons are not IDNA).
fn check_bracketed(netloc: &str) -> Result<(), UrlError> {
    let hostinfo = netloc.rsplit_once('@').map_or(netloc, |(_, h)| h);
    let host = if let Some((before, bracketed)) = hostinfo.split_once('[') {
        if !before.is_empty() {
            return Err(UrlError::InvalidDomain);
        }
        let (host, rest) = bracketed.split_once(']').unwrap_or((bracketed, ""));
        if !rest.is_empty() && !rest.starts_with(':') {
            return Err(UrlError::InvalidDomain);
        }
        host
    } else {
        hostinfo.split_once(':').map_or(hostinfo, |(h, _)| h)
    };
    // `\Av[a-fA-F0-9]+\..+\Z`; any other host is an IP address check that
    // either raises or yields a colon-bearing/IPv4 host that cannot validate.
    let ok = host.strip_prefix('v').is_some_and(|r| {
        let hex = r.chars().take_while(char::is_ascii_hexdigit).count();
        hex > 0
            && r[hex..]
                .strip_prefix('.')
                .is_some_and(|tail| !tail.is_empty() && !tail.contains('\n'))
    });
    if ok {
        Ok(())
    } else {
        Err(UrlError::InvalidDomain)
    }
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

        // urlsplit
        let stripped = raw.trim_start_matches(is_c0_or_space);
        let cleaned: String = stripped
            .chars()
            .filter(|c| !matches!(c, '\t' | '\r' | '\n'))
            .collect();
        let mut url = cleaned.as_str();
        let mut scheme = String::from("http");
        if let Some(i) = url.find(':') {
            let first = url.chars().next();
            if i > 0
                && first.is_some_and(|c| c.is_ascii_alphabetic())
                && url[..i].chars().all(is_scheme_char)
            {
                scheme = url[..i].to_ascii_lowercase();
                url = &url[i + 1..];
            }
        }
        let mut netloc = "";
        if let Some(rest) = url.strip_prefix("//") {
            let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
            netloc = &rest[..end];
            url = &rest[end..];
            let (open, close) = (netloc.contains('['), netloc.contains(']'));
            if open != close {
                return Err(UrlError::InvalidDomain);
            }
            if open && close {
                check_bracketed(netloc)?;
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

        // urlparse: split ;params off the last segment (http/https/'' only,
        // and any other scheme is rejected below anyway).
        let path = if url.contains(';') {
            let from = url.rfind('/').unwrap_or(0);
            match url[from..].find(';') {
                Some(i) => &url[..from + i],
                None => url,
            }
        } else {
            url
        };

        // UrlParser.__init__
        let scheme = py_lower(&scheme);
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
