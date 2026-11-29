//! Python 3.12 string and I/O semantics shared by the ports.

use std::path::Path;

pub(crate) use crate::idna::py_lower;

/// Python `str.isspace()`: bidirectional class WS, B or S, or category Zs.
fn is_space(c: char) -> bool {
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

/// Python `err.strerror.lower()`: the C library's message for the error
/// number, lowercased, without Rust's " (os error N)" suffix.
pub(crate) fn os_reason(err: &std::io::Error) -> String {
    let Some(code) = err.raw_os_error() else {
        return py_lower(&err.to_string());
    };
    let mut buf = [0 as libc::c_char; 512];
    // SAFETY: `buf` is writable for `buf.len()` bytes; XSI `strerror_r`
    // NUL-terminates within that length when it returns 0.
    let rc = unsafe { libc::strerror_r(code, buf.as_mut_ptr(), buf.len()) };
    if rc != 0 {
        return py_lower(&err.to_string());
    }
    // SAFETY: on success the buffer holds a NUL-terminated C string.
    let msg = unsafe { std::ffi::CStr::from_ptr(buf.as_ptr()) };
    py_lower(&msg.to_string_lossy())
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
    fn strip_matches_python_isspace() {
        // The 29 code points Python 3.12 `str.isspace()` accepts.
        let all = "\t\n\x0b\x0c\r\x1c\x1d\x1e\x1f \u{85}\u{a0}\u{1680}\u{2000}\u{2001}\
                   \u{2002}\u{2003}\u{2004}\u{2005}\u{2006}\u{2007}\u{2008}\u{2009}\
                   \u{200a}\u{2028}\u{2029}\u{202f}\u{205f}\u{3000}";
        assert_eq!(all.chars().count(), 29);
        assert_eq!(strip(&format!("{all}x{all}")), "x");
        assert_eq!(strip("\u{180e}x\u{200b}"), "\u{180e}x\u{200b}");
    }
}
