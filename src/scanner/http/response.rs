//! A port of CPython 3.12.16 `http.client.HTTPResponse`: the status line,
//! the headers (through `email.parser`'s compat32 rules) and the body
//! framing `read()` uses (chunked, `Content-Length` or to the close), with
//! its limits and its exception texts.

use super::wire::{IoFail, Wire};
use crate::py::{is_space, py_int, py_lower};

/// `_MAXLINE`.
const MAX_LINE: usize = 65536;
/// `_MAXHEADERS`.
const MAX_HEADERS: usize = 100;
/// `_MAXINTERIMRESPONSES`.
const MAX_INTERIM: usize = 100;
/// The body cap (deviation 4): 16 MiB as read.
pub(super) const BODY_CAP: usize = 16 << 20;

/// How reading the response failed.
#[derive(Debug)]
pub(super) enum ReadFail {
    /// An `http.client` exception, by its `str()`.
    Http(String),
    /// The connection failed.
    Io(IoFail),
    /// The body passed [`BODY_CAP`].
    TooLarge,
}

impl From<IoFail> for ReadFail {
    fn from(e: IoFail) -> ReadFail {
        ReadFail::Io(e)
    }
}

/// `LineTooLong(line_type)`.
fn line_too_long(what: &str) -> ReadFail {
    ReadFail::Http(format!(
        "got more than {MAX_LINE} bytes when reading {what}"
    ))
}

/// `str(bytes, "iso-8859-1")`.
pub(super) fn latin1(b: &[u8]) -> String {
    b.iter().map(|&c| char::from(c)).collect()
}

/// Python `str.split(None, maxsplit)`.
fn split_ws(s: &str, maxsplit: usize) -> Vec<&str> {
    let mut out = Vec::new();
    let mut rest = s.trim_start_matches(is_space);
    while !rest.is_empty() {
        if out.len() == maxsplit {
            out.push(rest);
            break;
        }
        let end = rest.find(is_space).unwrap_or(rest.len());
        out.push(&rest[..end]);
        rest = rest[end..].trim_start_matches(is_space);
    }
    out
}

/// What `_read_status` returns.
pub(super) struct Status {
    pub(super) version: String,
    pub(super) code: u16,
    pub(super) reason: String,
}

/// `HTTPResponse._read_status`.
pub(super) fn read_status(w: &mut Wire) -> Result<Status, ReadFail> {
    let raw = w.readline(MAX_LINE + 1)?;
    if raw.len() > MAX_LINE {
        return Err(line_too_long("status line"));
    }
    let line = latin1(&raw);
    if line.is_empty() {
        return Err(ReadFail::Http(
            "Remote end closed connection without response".to_string(),
        ));
    }
    let parts = split_ws(&line, 2);
    let (version, status, reason) = match parts.as_slice() {
        [v, s, r] => (*v, *s, *r),
        _ => match split_ws(&line, 1).as_slice() {
            [v, s] => (*v, *s, ""),
            _ => ("", "", ""),
        },
    };
    let bad = || ReadFail::Http(line.clone());
    if !version.starts_with("HTTP/") {
        return Err(bad());
    }
    let code = py_int(status)
        .filter(|c| (100..=999).contains(c))
        .ok_or_else(bad)?;
    Ok(Status {
        version: version.to_string(),
        code: code as u16,
        reason: reason.to_string(),
    })
}

/// `_read_headers`: the raw header lines, the terminating one included.
pub(super) fn read_header_lines(w: &mut Wire) -> Result<Vec<Vec<u8>>, ReadFail> {
    let mut lines = Vec::new();
    loop {
        let line = w.readline(MAX_LINE + 1)?;
        if line.len() > MAX_LINE {
            return Err(line_too_long("header line"));
        }
        let end = matches!(line.as_slice(), b"\r\n" | b"\n" | b"");
        lines.push(line);
        if lines.len() > MAX_HEADERS {
            return Err(ReadFail::Http(format!(
                "got more than {MAX_HEADERS} headers"
            )));
        }
        if end {
            return Ok(lines);
        }
    }
}

/// Splits like the feed parser's line splitting: at `\r\n`, `\r` or
/// `\n`, keeping the ends.
fn crack_lines(s: &str) -> Vec<&str> {
    let b = s.as_bytes();
    let mut out = Vec::new();
    let (mut start, mut i) = (0, 0);
    while i < b.len() {
        let end = match b[i] {
            b'\r' if b.get(i + 1) == Some(&b'\n') => i + 2,
            b'\r' | b'\n' => i + 1,
            _ => {
                i += 1;
                continue;
            }
        };
        out.push(&s[start..end]);
        start = end;
        i = end;
    }
    if start < b.len() {
        out.push(&s[start..]);
    }
    out
}

/// `headerRE`: `^(From |[\041-\071\073-\176]*:|[\t ])`.
fn is_header_line(line: &str) -> bool {
    if line.starts_with("From ") || line.starts_with([' ', '\t']) {
        return true;
    }
    let name_end = line
        .find(|c: char| !matches!(c, '\x21'..='\x39' | '\x3b'..='\x7e'))
        .unwrap_or(line.len());
    line[name_end..].starts_with(':')
}

/// `_parse_header_lines`: `email.parser.Parser` (compat32) over the
/// latin-1 header block, as `(name, value)` in order. The first line that
/// is not a header (normally the blank one) ends the headers.
pub(super) fn parse_headers(raw: &[Vec<u8>]) -> Vec<(String, String)> {
    let text = latin1(&raw.concat());
    let mut lines = Vec::new();
    for line in crack_lines(&text) {
        if !is_header_line(line) {
            break;
        }
        lines.push(line);
    }
    let mut headers = Vec::new();
    let mut current: Vec<&str> = Vec::new();
    let flush = |current: &mut Vec<&str>, headers: &mut Vec<(String, String)>| {
        if let Some((first, rest)) = current.split_first() {
            // compat32 `header_source_parse`
            let (name, value) = first.split_once(':').expect("a header line");
            let mut value = value.trim_start_matches([' ', '\t']).to_string();
            value.extend(rest.iter().copied());
            let value = value.trim_end_matches(['\r', '\n']).to_string();
            headers.push((name.to_string(), value));
        }
        current.clear();
    };
    for (lineno, &line) in lines.iter().enumerate() {
        if line.starts_with([' ', '\t']) {
            // a continuation; the first line being one is a defect, ignored
            if !current.is_empty() {
                current.push(line);
            }
            continue;
        }
        flush(&mut current, &mut headers);
        if line.starts_with("From ") {
            if lineno == 0 {
                continue; // the unix-from line
            }
            if lineno == lines.len() - 1 {
                break; // the first body line
            }
            continue; // misplaced, ignored
        }
        if line.starts_with(':') {
            continue; // "Missing header name."
        }
        current.push(line);
    }
    flush(&mut current, &mut headers);
    headers
}

/// `Message.get(name)`: the first header of that name, any case.
pub(super) fn header<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    let name = py_lower(name);
    headers
        .iter()
        .find(|(k, _)| py_lower(k) == name)
        .map(|(_, v)| v.as_str())
}

/// How the body is delimited.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Framing {
    Chunked,
    Length(u64),
    ToClose,
}

/// What `HTTPResponse.begin` leaves: the final status, the headers and
/// the body framing.
pub(super) struct Head {
    pub(super) status: Status,
    pub(super) headers: Vec<(String, String)>,
    pub(super) framing: Framing,
}

/// `HTTPResponse.begin`: the final status (skipping `100 Continue`s), the
/// headers and the body framing.
pub(super) fn begin(w: &mut Wire) -> Result<Head, ReadFail> {
    let mut interim = 0;
    let status = loop {
        let status = read_status(w)?;
        if status.code != 100 {
            break status;
        }
        read_header_lines(w)?;
        interim += 1;
        if interim == MAX_INTERIM {
            return Err(ReadFail::Http(format!(
                "got more than {MAX_INTERIM} interim responses"
            )));
        }
    };
    let version = status.version.as_str();
    if !(version == "HTTP/1.0" || version == "HTTP/0.9" || version.starts_with("HTTP/1.")) {
        return Err(ReadFail::Http(version.to_string()));
    }
    let headers = parse_headers(&read_header_lines(w)?);
    let chunked = header(&headers, "transfer-encoding").is_some_and(|t| py_lower(t) == "chunked");
    let mut framing = if chunked {
        Framing::Chunked
    } else {
        match header(&headers, "content-length").filter(|l| !l.is_empty()) {
            Some(l) => match py_int(l) {
                Some(n) if n >= 0 => Framing::Length(n as u64),
                _ => Framing::ToClose,
            },
            None => Framing::ToClose,
        }
    };
    let code = status.code;
    // `read()` checks `chunked` before `length`, so the zero length of
    // these statuses only matters for a body that is not chunked
    if !chunked && (code == 204 || code == 304 || (100..200).contains(&code)) {
        framing = Framing::Length(0);
    }
    let status = Status {
        reason: status.reason.trim_matches(is_space).to_string(),
        ..status
    };
    Ok(Head {
        status,
        headers,
        framing,
    })
}

/// `IncompleteRead(partial, expected)`'s text.
fn incomplete(read: usize, expected: Option<u64>) -> ReadFail {
    ReadFail::Http(match expected {
        Some(e) => format!("IncompleteRead({read} bytes read, {e} more expected)"),
        None => format!("IncompleteRead({read} bytes read)"),
    })
}

/// `HTTPResponse.read()` for `framing`, with the body capped at `cap`.
pub(super) fn read_body(w: &mut Wire, framing: Framing, cap: usize) -> Result<Vec<u8>, ReadFail> {
    let mut body = Vec::new();
    match framing {
        Framing::ToClose => {
            w.read_into(&mut body, u64::MAX, cap)?;
        }
        Framing::Length(n) => {
            // `_safe_read(length)`
            let got = w.read_into(&mut body, n, cap)?;
            if body.len() <= cap && got < n {
                return Err(incomplete(body.len(), Some(n - got)));
            }
        }
        Framing::Chunked => read_chunked(w, &mut body, cap)?,
    }
    if body.len() > cap {
        return Err(ReadFail::TooLarge);
    }
    Ok(body)
}

/// Python `int(line, 16)` on bytes: ASCII whitespace around, an optional
/// sign, an optional `0x`, hex digits with single underscores between
/// them (or right after the prefix). Saturates.
fn parse_chunk_size(line: &[u8]) -> Option<i128> {
    let s = std::str::from_utf8(line).ok()?;
    let s = s.trim_matches(|c: char| matches!(c, ' ' | '\t' | '\n' | '\r' | '\x0b' | '\x0c'));
    let (neg, s) = match s.as_bytes().first() {
        Some(b'-') => (true, &s[1..]),
        Some(b'+') => (false, &s[1..]),
        _ => (false, s),
    };
    let (prefixed, digits) = match s.get(..2) {
        Some(p) if p.eq_ignore_ascii_case("0x") => (true, &s[2..]),
        _ => (false, s),
    };
    let digits = if prefixed {
        digits.strip_prefix('_').unwrap_or(digits)
    } else {
        digits
    };
    if digits.is_empty()
        || digits.starts_with('_')
        || digits.ends_with('_')
        || digits.contains("__")
    {
        return None;
    }
    let mut value: i128 = 0;
    for c in digits.chars().filter(|&c| c != '_') {
        value = value
            .saturating_mul(16)
            .saturating_add(i128::from(c.to_digit(16)?));
    }
    Some(if neg { -value } else { value })
}

/// `_read_chunked(None)`: the chunks joined. An `IncompleteRead` inside
/// is raised again with the chunks completed so far.
fn read_chunked(w: &mut Wire, body: &mut Vec<u8>, cap: usize) -> Result<(), ReadFail> {
    let mut end_of_chunk = false;
    loop {
        if body.len() > cap {
            return Ok(());
        }
        // `_get_chunk_left`
        if end_of_chunk {
            // toss the CRLF at the end of the chunk (`_safe_read(2)`)
            let mut crlf = Vec::new();
            if w.read_into(&mut crlf, 2, usize::MAX - 1)? < 2 {
                return Err(incomplete(body.len(), None));
            }
        }
        let line = w.readline(MAX_LINE + 1)?;
        if line.len() > MAX_LINE {
            return Err(line_too_long("chunk size"));
        }
        let size_part = match line.iter().position(|&b| b == b';') {
            Some(i) => &line[..i],
            None => &line[..],
        };
        let Some(size) = parse_chunk_size(size_part) else {
            return Err(incomplete(body.len(), None));
        };
        if size == 0 {
            discard_trailer(w)?;
            return Ok(());
        }
        if size < 0 {
            // `_safe_read(negative)` reads to EOF and returns it all
            w.read_into(body, u64::MAX, cap)?;
        } else {
            let before = body.len();
            let n = u64::try_from(size).unwrap_or(u64::MAX);
            let got = w.read_into(body, n, cap)?;
            if body.len() <= cap && got < n {
                body.truncate(before);
                return Err(incomplete(before, None));
            }
        }
        end_of_chunk = true;
    }
}

/// `_read_and_discard_trailer`.
fn discard_trailer(w: &mut Wire) -> Result<(), ReadFail> {
    let mut count = 0;
    loop {
        let line = w.readline(MAX_LINE + 1)?;
        if line.len() > MAX_LINE {
            return Err(line_too_long("trailer line"));
        }
        if matches!(line.as_slice(), b"\r\n" | b"\n" | b"") {
            return Ok(());
        }
        count += 1;
        if count > MAX_HEADERS {
            return Err(ReadFail::Http(format!(
                "got more than {MAX_HEADERS} trailers"
            )));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split_like_python() {
        assert_eq!(
            split_ws("HTTP/1.1 200 OK\r\n", 2),
            ["HTTP/1.1", "200", "OK\r\n"]
        );
        assert_eq!(split_ws("HTTP/1.1 200 \r\n", 2), ["HTTP/1.1", "200"]);
        assert_eq!(split_ws("HTTP/1.1 200 \r\n", 1), ["HTTP/1.1", "200 \r\n"]);
        assert_eq!(split_ws(" a  b c d ", 2), ["a", "b", "c d "]);
        assert_eq!(split_ws("\r\n", 2), Vec::<&str>::new());
        assert_eq!(split_ws("a\u{a0}b\u{85}c", 2), ["a", "b", "c"]);
    }

    #[test]
    fn headers_follow_the_email_parser() {
        let raw: Vec<Vec<u8>> = [
            "Content-Length: 10\r\n",
            "X-Folded: a\r\n",
            " b\r\n",
            "\tc\r\n",
            ": nameless\r\n",
            "X-Bare\rCR: v\r\n",
            "Content-Length: 20\r\n",
            "X-Latin: \u{e9}\r\n",
            "\r\n",
        ]
        .iter()
        .map(|l| l.chars().map(|c| c as u8).collect())
        .collect();
        let h = parse_headers(&raw);
        assert_eq!(
            h,
            [
                ("Content-Length", "10"),
                ("X-Folded", "a\r\n b\r\n\tc"),
                // `X-Bare\r` is not a header line, so the headers end there
            ]
            .map(|(k, v)| (k.to_string(), v.to_string()))
        );
        assert_eq!(header(&h, "content-length"), Some("10"));
        let raw = vec![
            b"From x\r\n".to_vec(),
            b" cont\r\n".to_vec(),
            b"A:1\r\n".to_vec(),
        ];
        assert_eq!(parse_headers(&raw), [("A".to_string(), "1".to_string())]);
    }

    #[test]
    fn chunk_sizes_parse_as_python_int_base_16() {
        assert_eq!(parse_chunk_size(b"264\r\n"), Some(0x264));
        assert_eq!(parse_chunk_size(b" 0x_1F \r\n"), Some(0x1f));
        assert_eq!(parse_chunk_size(b"+a_b"), Some(0xab));
        assert_eq!(parse_chunk_size(b"-1"), Some(-1));
        assert_eq!(parse_chunk_size(b"0"), Some(0));
        for bad in [
            &b""[..],
            b"\r\n",
            b"_1",
            b"1_",
            b"1__2",
            b"0x",
            b"g",
            b"1 2",
        ] {
            assert_eq!(parse_chunk_size(bad), None, "{bad:?}");
        }
    }
}
