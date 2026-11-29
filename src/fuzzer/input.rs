//! Dictionary and TLD list readers (upstream `main`, the `--dictionary` and
//! `--tld` blocks).
//!
//! Upstream reads the file as UTF-8 text, lowercases it, splits it with
//! `str.splitlines`, de-duplicates through a `set` and keeps the lines that
//! match a per-kind regex. Entries are returned in first-seen order; upstream
//! order is set order, which no caller relies on.

use crate::idna::py_lower;
use crate::tld::py_lines;
use std::collections::HashSet;
use std::fmt;
use std::path::Path;

/// A list file that could not be read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InputError {
    /// The file could not be opened or read; `reason` is [`os_reason`].
    Open { path: String, reason: String },
    /// The file is not valid UTF-8.
    Utf8 { path: String },
}

impl fmt::Display for InputError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            InputError::Open { path, reason } => write!(f, "unable to open {path} ({reason})"),
            InputError::Utf8 { path } => write!(f, "UTF-8 decode error when reading: {path}"),
        }
    }
}

impl std::error::Error for InputError {}

/// The bytes are not valid UTF-8.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NotUtf8;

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

/// `str.splitlines()` without line ends: strip the terminator that
/// [`py_lines`] keeps.
fn split_lines(text: &str) -> impl Iterator<Item = &str> {
    py_lines(text).into_iter().map(|line| {
        if let Some(l) = line.strip_suffix("\r\n") {
            return l;
        }
        match line.char_indices().next_back() {
            Some((
                i,
                '\n' | '\r' | '\x0b' | '\x0c' | '\x1c' | '\x1d' | '\x1e' | '\u{85}' | '\u{2028}'
                | '\u{2029}',
            )) => &line[..i],
            _ => line,
        }
    })
}

fn parse_with(bytes: &[u8], keep: fn(&str) -> bool) -> Result<Vec<String>, NotUtf8> {
    let text = std::str::from_utf8(bytes).map_err(|_| NotUtf8)?;
    let lower = py_lower(text);
    let mut seen = HashSet::new();
    Ok(split_lines(&lower)
        .filter(|l| keep(l) && seen.insert(*l))
        .map(str::to_string)
        .collect())
}

fn is_label_char(b: u8) -> bool {
    b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-'
}

fn label_ok(s: &str, min: usize) -> bool {
    (min..=63).contains(&s.len()) && s.bytes().all(is_label_char)
}

/// `^(?:(?:xn--)[a-z0-9-]{3,59}|[a-z0-9-]{1,63})$`. The `xn--` branch only
/// matches strings the second branch already matches.
fn dictionary_entry(s: &str) -> bool {
    label_ok(s, 1)
}

/// `^[a-z0-9-]{2,63}(?:\.[a-z0-9-]{2,63})?$`.
fn tld_entry(s: &str) -> bool {
    match s.split_once('.') {
        None => label_ok(s, 2),
        Some((a, b)) => label_ok(a, 2) && label_ok(b, 2),
    }
}

/// Parse `--dictionary` file contents.
pub fn parse_dictionary(bytes: &[u8]) -> Result<Vec<String>, NotUtf8> {
    parse_with(bytes, dictionary_entry)
}

/// Parse `--tld` file contents.
pub fn parse_tld_dictionary(bytes: &[u8]) -> Result<Vec<String>, NotUtf8> {
    parse_with(bytes, tld_entry)
}

fn read_with(
    path: &Path,
    parse: fn(&[u8]) -> Result<Vec<String>, NotUtf8>,
) -> Result<Vec<String>, InputError> {
    let shown = path.display().to_string();
    let bytes = std::fs::read(path).map_err(|e| InputError::Open {
        path: shown.clone(),
        reason: os_reason(&e),
    })?;
    parse(&bytes).map_err(|NotUtf8| InputError::Utf8 { path: shown })
}

/// Read a `--dictionary` file.
pub fn read_dictionary(path: &Path) -> Result<Vec<String>, InputError> {
    read_with(path, parse_dictionary)
}

/// Read a `--tld` file.
pub fn read_tld_dictionary(path: &Path) -> Result<Vec<String>, InputError> {
    read_with(path, parse_tld_dictionary)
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
    fn splitlines_boundaries() {
        let text = "a\nb\rc\r\nd\x0be\x0cf\x1cg\x1dh\x1ei\u{85}j\u{2028}k\u{2029}l\x1fm";
        let got: Vec<&str> = split_lines(text).collect();
        assert_eq!(
            got,
            [
                "a", "b", "c", "d", "e", "f", "g", "h", "i", "j", "k", "l\x1fm"
            ]
        );
        assert_eq!(split_lines("a\n\nb").collect::<Vec<_>>(), ["a", "", "b"]);
        assert_eq!(split_lines("").count(), 0);
    }

    #[test]
    fn tld_regex() {
        assert!(tld_entry("co.uk"));
        assert!(!tld_entry("a.b.c"));
        assert!(!tld_entry("c.uk"));
        assert!(!tld_entry("co."));
        assert!(!tld_entry("x"));
    }
}
