//! A port of upstream's `UrlOpener` (L274-316).
//!
//! - [`client`]: one `urllib.request.urlopen` exchange ([`http_get`]), on
//!   a port of `http.client` ([`response`]) over plain or TLS connections
//!   ([`wire`]).
//! - Here: the two pieces that need no network, the meta-refresh pattern
//!   (L297) and `_normalize` (L305-316). Both regular expressions are
//!   hand-written matchers with Python `re`'s leftmost-first, backtracking
//!   semantics.

mod client;
mod response;
mod wire;

use super::py_word::{caseless_eq, is_word};
pub use client::{FetchError, Hop, OpenResponse, Response, http_get, http_open};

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
