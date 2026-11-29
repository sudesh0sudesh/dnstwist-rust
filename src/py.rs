//! Python 3.12 string and I/O semantics shared by the ports.

use std::path::Path;

pub(crate) use crate::idna::py_lower;

/// Python `str.isspace()`: bidirectional class WS, B or S, or category Zs.
/// It is also the set `re`'s `\s` matches in a `str` pattern.
pub(crate) fn is_space(c: char) -> bool {
    matches!(
        c,
        '\t' | '\n'
            | '\x0b'
            | '\x0c'
            | '\r'
            | '\x1c'..='\x1f'
            | ' '
            | '\u{85}'
            | '\u{a0}'
            | '\u{1680}'
            | '\u{2000}'..='\u{200a}'
            | '\u{2028}'
            | '\u{2029}'
            | '\u{202f}'
            | '\u{205f}'
            | '\u{3000}'
    )
}

/// Python `str.split()` with no argument: split at runs of
/// [`is_space`] characters, no empty tokens.
pub(crate) fn split(s: &str) -> Vec<&str> {
    s.split(is_space).filter(|t| !t.is_empty()).collect()
}

/// Python `str.strip()` with no argument.
pub(crate) fn strip(s: &str) -> &str {
    s.trim_matches(is_space)
}

/// Python `str.splitlines(keepends=True)`, which is how iterating a
/// `codecs.open` file splits lines (\n, \r, \r\n, \v, \f, \x1c-\x1e, \x85,
///  ,  ).
pub(crate) fn lines(text: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut start = 0;
    let mut iter = text.char_indices().peekable();
    while let Some((i, c)) = iter.next() {
        let mut end = i + c.len_utf8();
        match c {
            '\r' => {
                if let Some(&(_, '\n')) = iter.peek() {
                    iter.next();
                    end += 1;
                }
            }
            '\n' | '\x0b' | '\x0c' | '\x1c' | '\x1d' | '\x1e' | '\u{85}' | '\u{2028}'
            | '\u{2029}' => {}
            _ => continue,
        }
        out.push(&text[start..end]);
        start = end;
    }
    if start < text.len() {
        out.push(&text[start..]);
    }
    out
}

/// Python `str.splitlines()` (no line ends kept).
pub(crate) fn splitlines(text: &str) -> Vec<&str> {
    lines(text)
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

/// Python `bytes.decode('utf-8', errors='ignore')`.
pub(crate) fn decode_ignore(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len());
    for chunk in bytes.utf8_chunks() {
        out.push_str(chunk.valid());
    }
    out
}

/// Python `err.strerror.lower()`: the C library's message for the error
/// number, lowercased, without Rust's " (os error N)" suffix.
pub(crate) fn os_reason(err: &std::io::Error) -> String {
    match err.raw_os_error().and_then(strerror) {
        Some(msg) => py_lower(&msg),
        None => py_lower(&err.to_string()),
    }
}

/// The C library's `strerror` text for `code`, as `os.strerror` gives it.
fn strerror(code: i32) -> Option<String> {
    let mut buf = [0 as libc::c_char; 512];
    // SAFETY: `buf` is writable for `buf.len()` bytes; XSI `strerror_r`
    // NUL-terminates within that length when it returns 0.
    let rc = unsafe { libc::strerror_r(code, buf.as_mut_ptr(), buf.len()) };
    if rc != 0 {
        return None;
    }
    // SAFETY: on success the buffer holds a NUL-terminated C string.
    let msg = unsafe { std::ffi::CStr::from_ptr(buf.as_ptr()) };
    Some(msg.to_string_lossy().into_owned())
}

/// `str(OSError(code, os.strerror(code)))`: `[Errno N] <strerror>`, the
/// text of a socket error raised from an errno.
pub fn errno_text(code: i32) -> String {
    let msg = strerror(code).unwrap_or_else(|| format!("Unknown error: {code}"));
    format!("[Errno {code}] {msg}")
}

/// `str(err)` for an `OSError` Python would raise for `err`: [`errno_text`]
/// when it carries an errno, else its own text.
pub(crate) fn os_error_text(err: &std::io::Error) -> String {
    match err.raw_os_error() {
        Some(code) => errno_text(code),
        None => err.to_string(),
    }
}

/// `str(socket.gaierror(code, gai_strerror(code)))`: `[Errno N] <text>`,
/// what Python's `getaddrinfo` raises for an `EAI_*` code.
pub fn gai_reason(code: i32) -> String {
    // SAFETY: gai_strerror returns a pointer to a static NUL-terminated
    // string (or NULL, checked).
    let ptr = unsafe { libc::gai_strerror(code) };
    let msg = if ptr.is_null() {
        "Unknown error".to_string()
    } else {
        // SAFETY: non-null, static and NUL-terminated.
        unsafe { std::ffi::CStr::from_ptr(ptr) }
            .to_string_lossy()
            .into_owned()
    };
    format!("[Errno {code}] {msg}")
}

/// `str(e)` of the `UnicodeEncodeError` that `s.encode(codec)` raises,
/// where `codec` maps exactly the code points below `limit` (`ascii`: 128,
/// `latin-1`: 256); `None` when it encodes. Positions count code points,
/// and the error covers the whole run of unencodable characters, as
/// CPython's encoders report it.
pub(crate) fn encode_error(codec: &str, s: &str, limit: u32) -> Option<String> {
    let chars: Vec<char> = s.chars().collect();
    let start = chars.iter().position(|&c| c as u32 >= limit)?;
    let end = start
        + chars[start..]
            .iter()
            .take_while(|&&c| c as u32 >= limit)
            .count();
    let range = format!("ordinal not in range({limit})");
    Some(if end - start == 1 {
        let c = chars[start] as u32;
        let esc = if c < 0x100 {
            format!("\\x{c:02x}")
        } else if c < 0x10000 {
            format!("\\u{c:04x}")
        } else {
            format!("\\U{c:08x}")
        };
        format!("'{codec}' codec can't encode character '{esc}' in position {start}: {range}")
    } else {
        format!(
            "'{codec}' codec can't encode characters in position {start}-{}: {range}",
            end - 1
        )
    })
}

/// Python `repr(bytes)`.
pub(crate) fn py_bytes_repr(b: &[u8]) -> String {
    let quote = if b.contains(&b'\'') && !b.contains(&b'"') {
        b'"'
    } else {
        b'\''
    };
    let mut out = String::with_capacity(b.len() + 3);
    out.push('b');
    out.push(char::from(quote));
    for &c in b {
        match c {
            b'\\' => out.push_str("\\\\"),
            b'\t' => out.push_str("\\t"),
            b'\n' => out.push_str("\\n"),
            b'\r' => out.push_str("\\r"),
            c if c == quote => {
                out.push('\\');
                out.push(char::from(c));
            }
            0x20..=0x7e => out.push(char::from(c)),
            c => out.push_str(&format!("\\x{c:02x}")),
        }
    }
    out.push(char::from(quote));
    out
}

/// Python `int(s)` for base 10, saturated to `i64`. ASCII digits only;
/// Python also accepts other Unicode decimal digits.
pub(crate) fn py_int(s: &str) -> Option<i64> {
    let s = strip(s);
    let (neg, digits) = match s.as_bytes().first() {
        Some(b'-') => (true, &s[1..]),
        Some(b'+') => (false, &s[1..]),
        _ => (false, s),
    };
    if digits.is_empty() || digits.starts_with('_') || digits.ends_with('_') {
        return None;
    }
    let mut value: i128 = 0;
    let mut prev_underscore = false;
    for c in digits.chars() {
        if c == '_' {
            if prev_underscore {
                return None;
            }
            prev_underscore = true;
            continue;
        }
        prev_underscore = false;
        let d = c.to_digit(10).filter(|_| c.is_ascii())?;
        value = (value * 10 + i128::from(d)).min(i128::from(i64::MAX) + 1);
    }
    let value = if neg { -value } else { value };
    Some(value.clamp(i128::from(i64::MIN), i128::from(i64::MAX)) as i64)
}

/// Python `float(s)` for ASCII text: surrounding whitespace stripped, an
/// optional sign, then `inf`, `infinity` or `nan` in any case, or a
/// decimal with optional fraction and exponent, where single underscores
/// may sit between digits. Out-of-range values become infinite, as in
/// Python. Python also accepts other Unicode decimal digits.
pub(crate) fn py_float(s: &str) -> Option<f64> {
    let s = strip(s);
    let (neg, body) = match s.as_bytes().first() {
        Some(b'-') => (true, &s[1..]),
        Some(b'+') => (false, &s[1..]),
        _ => (false, s),
    };
    let lower = body.to_ascii_lowercase();
    let value = match lower.as_str() {
        "inf" | "infinity" => f64::INFINITY,
        "nan" => f64::NAN,
        _ => {
            let (mantissa, exponent) = match lower.split_once('e') {
                Some((m, e)) => (m, Some(e)),
                None => (lower.as_str(), None),
            };
            let (int, frac) = match mantissa.split_once('.') {
                Some((i, f)) => (i, Some(f)),
                None => (mantissa, None),
            };
            let digits_ok = |d: &str, may_be_empty: bool| {
                if d.is_empty() {
                    return may_be_empty;
                }
                !d.starts_with('_')
                    && !d.ends_with('_')
                    && !d.contains("__")
                    && d.bytes().all(|c| c.is_ascii_digit() || c == b'_')
            };
            let frac_ok = frac.is_none_or(|f| digits_ok(f, true));
            let has_digits = !int.is_empty() || frac.is_some_and(|f| !f.is_empty());
            let exp_ok = exponent.is_none_or(|e| {
                let e = e.strip_prefix(['+', '-']).unwrap_or(e);
                digits_ok(e, false)
            });
            if !(digits_ok(int, true) && frac_ok && has_digits && exp_ok) {
                return None;
            }
            lower.replace('_', "").parse::<f64>().ok()?
        }
    };
    Some(if neg { -value } else { value })
}

/// Why [`read_text_file`] failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ReadError {
    /// The file could not be opened or read; the [`os_reason`] text.
    Open(String),
    /// The contents are not valid UTF-8.
    Utf8,
}

/// Read a whole file as UTF-8 text, as upstream's `open(path, encoding=
/// 'utf-8').read()` does.
pub(crate) fn read_text_file(path: &Path) -> Result<String, ReadError> {
    let bytes = std::fs::read(path).map_err(|e| ReadError::Open(os_reason(&e)))?;
    String::from_utf8(bytes).map_err(|_| ReadError::Utf8)
}

/// Python `str.isprintable` for one character, as far as it can be told
/// without the Unicode database: unassigned code points other than the
/// noncharacters count as printable.
fn py_printable(c: char) -> bool {
    if c == ' ' {
        return true;
    }
    let cp = c as u32;
    let format = matches!(
        cp,
        0xad | 0x600..=0x605
            | 0x61c
            | 0x6dd
            | 0x70f
            | 0x890..=0x891
            | 0x8e2
            | 0x180e
            | 0x200b..=0x200f
            | 0x202a..=0x202e
            | 0x2060..=0x2064
            | 0x2066..=0x206f
            | 0xfeff
            | 0xfff9..=0xfffb
            | 0x110bd
            | 0x110cd
            | 0x13430..=0x1343f
            | 0x1bca0..=0x1bca3
            | 0x1d173..=0x1d17a
            | 0xe0001
            | 0xe0020..=0xe007f
    );
    let private = matches!(cp, 0xe000..=0xf8ff | 0xf0000..=0xffffd | 0x100000..=0x10fffd);
    let nonchar = (0xfdd0..=0xfdef).contains(&cp) || cp & 0xfffe == 0xfffe;
    !(c.is_control() || c.is_whitespace() || format || private || nonchar)
}

/// Python `repr(str)`.
pub(crate) fn py_repr(s: &str) -> String {
    let quote = if s.contains('\'') && !s.contains('"') {
        '"'
    } else {
        '\''
    };
    let mut out = String::with_capacity(s.len() + 2);
    out.push(quote);
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '\t' => out.push_str("\\t"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            c if c == quote => {
                out.push('\\');
                out.push(c);
            }
            c if py_printable(c) => out.push(c),
            c if (c as u32) < 0x100 => out.push_str(&format!("\\x{:02x}", c as u32)),
            c if (c as u32) < 0x10000 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push_str(&format!("\\U{:08x}", c as u32)),
        }
    }
    out.push(quote);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn os_reason_has_no_rust_suffix() {
        let e = std::io::Error::from_raw_os_error(libc::ENOENT);
        assert_eq!(os_reason(&e), "no such file or directory");
        let e = std::io::Error::from_raw_os_error(libc::EACCES);
        assert_eq!(os_reason(&e), "permission denied");
    }

    #[test]
    fn python_error_texts() {
        // values from CPython 3.12.16
        let refused = errno_text(libc::ECONNREFUSED);
        assert_eq!(
            refused,
            format!("[Errno {}] Connection refused", libc::ECONNREFUSED)
        );
        let e = std::io::Error::from_raw_os_error(libc::ECONNREFUSED);
        assert_eq!(os_error_text(&e), refused);
        #[cfg(target_os = "macos")]
        assert_eq!(
            gai_reason(libc::EAI_NONAME),
            "[Errno 8] nodename nor servname provided, or not known"
        );
        #[cfg(target_os = "linux")]
        assert_eq!(
            gai_reason(libc::EAI_NONAME),
            "[Errno -2] Name or service not known"
        );
        assert_eq!(encode_error("ascii", "GET /", 128), None);
        assert_eq!(
            encode_error("ascii", "GET /a/b/été", 128).as_deref(),
            Some(
                "'ascii' codec can't encode character '\\xe9' in position 9: ordinal not in range(128)"
            )
        );
        assert_eq!(
            encode_error("ascii", "GET /éé x", 128).as_deref(),
            Some(
                "'ascii' codec can't encode characters in position 5-6: ordinal not in range(128)"
            )
        );
        assert_eq!(
            encode_error("ascii", "GET /\u{1f600} x", 128).as_deref(),
            Some(
                "'ascii' codec can't encode character '\\U0001f600' in position 5: ordinal not in range(128)"
            )
        );
        assert_eq!(
            encode_error("latin-1", "a\u{101}", 256).as_deref(),
            Some(
                "'latin-1' codec can't encode character '\\u0101' in position 1: ordinal not in range(256)"
            )
        );
        assert_eq!(
            py_bytes_repr(b"a\r\nb'\x7f\xff"),
            "b\"a\\r\\nb'\\x7f\\xff\""
        );
        assert_eq!(py_bytes_repr(b"x\"'\\\t"), "b'x\"\\'\\\\\\t'");
    }

    #[test]
    fn strip_matches_python_isspace() {
        // The 29 code points Python 3.12 `str.isspace()` accepts.
        let all = "\t\n\x0b\x0c\r\x1c\x1d\x1e\x1f \u{85}\u{a0}\u{1680}\u{2000}\u{2001}\
                   \u{2002}\u{2003}\u{2004}\u{2005}\u{2006}\u{2007}\u{2008}\u{2009}\
                   \u{200a}\u{2028}\u{2029}\u{202f}\u{205f}\u{3000}";
        assert_eq!(all.chars().count(), 29);
        assert_eq!(strip(&format!("{all}x{all}")), "x");
        assert_eq!(strip("\u{180e}x\u{200b}"), "\u{180e}x\u{200b}");
    }

    #[test]
    fn python_float() {
        assert_eq!(py_float(" 2.5 "), Some(2.5));
        assert_eq!(py_float("1_0.2_5"), Some(10.25));
        assert_eq!(py_float("+.5"), Some(0.5));
        assert_eq!(py_float("5."), Some(5.0));
        assert_eq!(py_float("-1e-3"), Some(-0.001));
        assert_eq!(py_float("1E1_0"), Some(1e10));
        assert_eq!(py_float("-Infinity"), Some(f64::NEG_INFINITY));
        assert_eq!(py_float("1e400"), Some(f64::INFINITY));
        assert!(py_float("nAn").unwrap().is_nan());
        for bad in [
            "", ".", "e5", "1e", "1_", "_1", "1__0", "1_.5", "1._5", "1e_5", "0x10", "1.2.3",
            "- 1", "infinit", "1,5", "+-1",
        ] {
            assert_eq!(py_float(bad), None, "{bad}");
        }
    }
}
