//! Dictionary and TLD list readers (upstream `main`, the `--dictionary` and
//! `--tld` blocks).
//!
//! Upstream reads the file as UTF-8 text, lowercases it, splits it with
//! `str.splitlines`, de-duplicates through a `set` and keeps the lines that
//! match a per-kind regex. Entries are returned in first-seen order; upstream
//! order is set order, which no caller relies on.

use crate::py::{self, ReadError, py_lower};
use std::collections::HashSet;
use std::fmt;
use std::path::Path;

/// A list file that could not be read.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum InputError {
    /// The file could not be opened or read. `reason` is the C library's
    /// error message, lowercased, as Python's `strerror.lower()` gives it.
    Open {
        /// The path as given.
        path: String,
        /// Lowercased OS error message, e.g. `no such file or directory`.
        reason: String,
    },
    /// The file is not valid UTF-8.
    Utf8 {
        /// The path as given.
        path: String,
    },
}

impl InputError {
    /// Attach the path as shown to the user to a low-level read error.
    pub(crate) fn from_read(err: ReadError, path: String) -> InputError {
        match err {
            ReadError::Open(reason) => InputError::Open { path, reason },
            ReadError::Utf8 => InputError::Utf8 { path },
        }
    }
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

impl fmt::Display for NotUtf8 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("invalid utf-8")
    }
}

impl std::error::Error for NotUtf8 {}

/// `str.splitlines()` without line ends: strip the terminator that
/// `py::lines` keeps.
fn split_lines(text: &str) -> impl Iterator<Item = &str> {
    py::lines(text).into_iter().map(|line| {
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

fn parse_text(text: &str, keep: fn(&str) -> bool) -> Vec<String> {
    let lower = py_lower(text);
    let mut seen = HashSet::new();
    split_lines(&lower)
        .filter(|l| keep(l) && seen.insert(*l))
        .map(str::to_string)
        .collect()
}

fn parse_with(bytes: &[u8], keep: fn(&str) -> bool) -> Result<Vec<String>, NotUtf8> {
    let text = std::str::from_utf8(bytes).map_err(|_| NotUtf8)?;
    Ok(parse_text(text, keep))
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

/// Parse `--dictionary` file contents: lowercased, de-duplicated labels.
pub fn parse_dictionary(bytes: &[u8]) -> Result<Vec<String>, NotUtf8> {
    parse_with(bytes, dictionary_entry)
}

/// Parse `--tld` file contents: lowercased, de-duplicated suffixes of one or
/// two labels.
pub fn parse_tld_dictionary(bytes: &[u8]) -> Result<Vec<String>, NotUtf8> {
    parse_with(bytes, tld_entry)
}

fn read_with(path: &Path, keep: fn(&str) -> bool) -> Result<Vec<String>, InputError> {
    let text = py::read_text_file(path)
        .map_err(|e| InputError::from_read(e, path.display().to_string()))?;
    Ok(parse_text(&text, keep))
}

/// Read a `--dictionary` file (see [`parse_dictionary`]).
pub fn read_dictionary(path: &Path) -> Result<Vec<String>, InputError> {
    read_with(path, dictionary_entry)
}

/// Read a `--tld` file (see [`parse_tld_dictionary`]).
pub fn read_tld_dictionary(path: &Path) -> Result<Vec<String>, InputError> {
    read_with(path, tld_entry)
}

#[cfg(test)]
mod tests {
    use super::*;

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
