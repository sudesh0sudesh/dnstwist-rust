//! The part of Python 3.12's `datetime.strptime` that upstream's
//! `Whois._brute_datetime` (L217-227) uses: its nine formats, in the C
//! locale.
//!
//! `_strptime` turns a format into a regex (compiled with `IGNORECASE`),
//! takes the first match `re.match` finds (backtracking, no end anchor),
//! fails if text is left over, then converts the groups. This module does
//! the same with a small backtracking matcher over the exact patterns
//! Python 3.12 builds:
//!
//! | directive | pattern |
//! |---|---|
//! | `%Y` | `\d\d\d\d` |
//! | `%m` | `1[0-2]\|0[1-9]\|[1-9]` |
//! | `%d` | `3[0-1]\|[1-2]\d\|0[1-9]\|[1-9]\| [1-9]` |
//! | `%H` | `2[0-3]\|[0-1]\d\|\d` |
//! | `%M` | `[0-5]\d\|\d` |
//! | `%S` | `6[0-1]\|[0-5]\d\|\d` |
//! | `%a` | `mon\|tue\|wed\|thu\|fri\|sat\|sun` |
//! | `%b` | `jan\|feb\|...\|dec` |
//! | `%z` | `[+-]\d\d:?[0-5]\d(:?[0-5]\d(\.\d{1,6})?)?\|(?-i:Z)` |
//!
//! and a run of whitespace in the format becomes `\s+`. So digit counts
//! are lenient (`2001-2-3`), `\d` is any Unicode decimal digit (and
//! `int()` reads them), `\s` is Python's whitespace, and letters match
//! case-insensitively the way `re` does (`i` also matches U+0130 and
//! U+0131, `s` U+017F). A name matched that way through a non-ASCII letter
//! then fails `list.index` after `.lower()`, as in Python. The parsed
//! values must make a valid `datetime`: seconds 60 and 61, impossible days
//! and year 0 fail, and a `%z` offset must be under 24 hours.

use crate::py::is_space;

/// What `datetime.strptime` returns, as far as anyone looks at it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PyDateTime {
    pub year: i32,
    pub month: u32,
    pub day: u32,
    pub hour: u32,
    pub minute: u32,
    pub second: u32,
    /// `utcoffset()` in microseconds, for a `%z` time.
    pub utcoffset_us: Option<i64>,
}

impl PyDateTime {
    /// `strftime('%Y-%m-%d')`. The pinned Python on macOS pads the year to
    /// four digits (glibc's would not, for years before 1000).
    pub fn ymd(&self) -> String {
        format!("{:04}-{:02}-{:02}", self.year, self.month, self.day)
    }
}

/// `Whois._brute_datetime`'s formats, in its order (L218-219).
pub(crate) const FORMATS: [&str; 9] = [
    "%Y-%m-%dT%H:%M:%SZ",
    "%Y-%m-%d %H:%M:%S%z",
    "%Y-%m-%d %H:%M",
    "%Y.%m.%d %H:%M",
    "%Y.%m.%d %H:%M:%S",
    "%d.%m.%Y %H:%M:%S",
    "%a %b %d %Y",
    "%d-%b-%Y",
    "%Y-%m-%d",
];

/// `Whois._brute_datetime(s)`: the first format that parses.
pub fn brute_datetime(s: &str) -> Option<PyDateTime> {
    FORMATS.iter().find_map(|f| py_strptime(s, f))
}

/// `datetime.strptime(s, format)` for the formats in [`FORMATS`]; `None`
/// where Python raises `ValueError`, and for any other format.
pub fn py_strptime(s: &str, format: &str) -> Option<PyDateTime> {
    if !FORMATS.contains(&format) {
        return None;
    }
    let tokens = compile(format);
    let text: Vec<char> = s.chars().collect();
    let mut spans = Vec::with_capacity(tokens.len());
    if !first_match(&tokens, &text, 0, &mut spans) {
        return None;
    }
    let end = spans.last().map_or(0, |&(_, e)| e);
    if end != text.len() {
        return None; // "unconverted data remains"
    }
    convert(&tokens, &text, &spans)
}

#[derive(Clone, Copy, Debug)]
enum Tok {
    /// A literal format character (`-`, `:`, `.`, `T`, `Z`).
    Lit(char),
    /// `\s+`.
    Space,
    /// `%<c>`.
    Dir(char),
}

fn compile(format: &str) -> Vec<Tok> {
    let mut out = Vec::new();
    let mut chars = format.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '%' => out.push(Tok::Dir(chars.next().unwrap_or('%'))),
            c if is_space(c) => {
                while chars.peek().is_some_and(|c| is_space(*c)) {
                    chars.next();
                }
                out.push(Tok::Space);
            }
            c => out.push(Tok::Lit(c)),
        }
    }
    out
}

/// `re.match`'s first match: tries each token's alternatives in the
/// regex's order, backtracking, and stops at the first full sequence.
/// `spans` gets each token's `(start, end)`.
fn first_match(tokens: &[Tok], text: &[char], at: usize, spans: &mut Vec<(usize, usize)>) -> bool {
    let Some((tok, rest)) = tokens.split_first() else {
        return true;
    };
    for end in candidates(*tok, text, at) {
        spans.push((at, end));
        if first_match(rest, text, end, spans) {
            return true;
        }
        spans.pop();
    }
    false
}

/// The end positions one token can match at `at`, in backtracking order.
fn candidates(tok: Tok, text: &[char], at: usize) -> Vec<usize> {
    let ch = |i: usize| text.get(at + i).copied();
    let digit = |i: usize| ch(i).is_some_and(|c| digit_value(c).is_some());
    let within = |i: usize, lo: char, hi: char| ch(i).is_some_and(|c| (lo..=hi).contains(&c));
    let is = |i: usize, want: char| ch(i) == Some(want);
    // Each alternative: its length when it matches.
    let alts = |list: &[(bool, usize)]| -> Vec<usize> {
        list.iter()
            .filter(|(ok, _)| *ok)
            .map(|(_, n)| at + n)
            .collect()
    };
    match tok {
        Tok::Lit(c) => {
            if ch(0).is_some_and(|t| ci_eq(t, c)) {
                vec![at + 1]
            } else {
                vec![]
            }
        }
        Tok::Space => {
            let run = text[at.min(text.len())..]
                .iter()
                .take_while(|c| is_space(**c))
                .count();
            (1..=run).rev().map(|n| at + n).collect()
        }
        Tok::Dir('Y') => alts(&[(digit(0) && digit(1) && digit(2) && digit(3), 4)]),
        Tok::Dir('m') => alts(&[
            (is(0, '1') && within(1, '0', '2'), 2),
            (is(0, '0') && within(1, '1', '9'), 2),
            (within(0, '1', '9'), 1),
        ]),
        Tok::Dir('d') => alts(&[
            (is(0, '3') && within(1, '0', '1'), 2),
            (within(0, '1', '2') && digit(1), 2),
            (is(0, '0') && within(1, '1', '9'), 2),
            (within(0, '1', '9'), 1),
            (is(0, ' ') && within(1, '1', '9'), 2),
        ]),
        Tok::Dir('H') => alts(&[
            (is(0, '2') && within(1, '0', '3'), 2),
            (within(0, '0', '1') && digit(1), 2),
            (digit(0), 1),
        ]),
        Tok::Dir('M') => alts(&[(within(0, '0', '5') && digit(1), 2), (digit(0), 1)]),
        Tok::Dir('S') => alts(&[
            (is(0, '6') && within(1, '0', '1'), 2),
            (within(0, '0', '5') && digit(1), 2),
            (digit(0), 1),
        ]),
        Tok::Dir('a') => names(text, at, &WEEKDAYS),
        Tok::Dir('b') => names(text, at, &MONTHS),
        Tok::Dir('z') => offset_candidates(text, at),
        Tok::Dir(_) => vec![],
    }
}

const WEEKDAYS: [&str; 7] = ["mon", "tue", "wed", "thu", "fri", "sat", "sun"];
const MONTHS: [&str; 12] = [
    "jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec",
];

/// The alternation of C-locale names (all three letters long).
fn names(text: &[char], at: usize, list: &[&str]) -> Vec<usize> {
    list.iter()
        .filter(|name| {
            name.chars()
                .enumerate()
                .all(|(i, n)| text.get(at + i).is_some_and(|c| ci_eq(*c, n)))
        })
        .map(|name| at + name.len())
        .collect()
}

/// `[+-]\d\d:?[0-5]\d(:?[0-5]\d(\.\d{1,6})?)?|(?-i:Z)`, every way it can
/// match, greedy choices first.
fn offset_candidates(text: &[char], at: usize) -> Vec<usize> {
    let ch = |i: usize| text.get(i).copied();
    let digit = |i: usize| ch(i).is_some_and(|c| digit_value(c).is_some());
    let sixty = |i: usize| ch(i).is_some_and(|c| ('0'..='5').contains(&c)) && digit(i + 1);
    let mut out = Vec::new();
    if matches!(ch(at), Some('+' | '-')) && digit(at + 1) && digit(at + 2) {
        let hh = at + 3;
        for mm in [hh + 1, hh] {
            if mm == hh + 1 && ch(hh) != Some(':') {
                continue;
            }
            if !sixty(mm) {
                continue;
            }
            let after_mm = mm + 2;
            // The optional seconds group, tried before leaving it out.
            for ss in [after_mm + 1, after_mm] {
                if ss == after_mm + 1 && ch(after_mm) != Some(':') {
                    continue;
                }
                if !sixty(ss) {
                    continue;
                }
                let after_ss = ss + 2;
                if ch(after_ss) == Some('.') {
                    let run = (after_ss + 1..).take(6).take_while(|i| digit(*i)).count();
                    out.extend((1..=run).rev().map(|n| after_ss + 1 + n));
                }
                out.push(after_ss);
            }
            out.push(after_mm);
        }
    }
    if ch(at) == Some('Z') {
        out.push(at + 1);
    }
    out
}

/// Case-insensitive match of a text character against a pattern
/// character, as `re.IGNORECASE` does for the letters used here.
pub(crate) fn ci_eq(c: char, pattern: char) -> bool {
    let p = pattern.to_ascii_lowercase();
    c.to_ascii_lowercase() == p
        || match p {
            'i' => matches!(c, '\u{130}' | '\u{131}'),
            's' => c == '\u{17f}',
            'k' => c == '\u{212a}',
            _ => false,
        }
}

/// The value of a Unicode decimal digit (category Nd, which `re`'s `\d`
/// and `int()` accept), per the Unicode 15.0 tables of Python 3.12.
pub(crate) fn digit_value(c: char) -> Option<u32> {
    let cp = u32::from(c);
    // First and last code point of each run of Nd digits; every run
    // starts at a zero.
    const RUNS: [(u32, u32); 64] = [
        (0x30, 0x39),
        (0x660, 0x669),
        (0x6F0, 0x6F9),
        (0x7C0, 0x7C9),
        (0x966, 0x96F),
        (0x9E6, 0x9EF),
        (0xA66, 0xA6F),
        (0xAE6, 0xAEF),
        (0xB66, 0xB6F),
        (0xBE6, 0xBEF),
        (0xC66, 0xC6F),
        (0xCE6, 0xCEF),
        (0xD66, 0xD6F),
        (0xDE6, 0xDEF),
        (0xE50, 0xE59),
        (0xED0, 0xED9),
        (0xF20, 0xF29),
        (0x1040, 0x1049),
        (0x1090, 0x1099),
        (0x17E0, 0x17E9),
        (0x1810, 0x1819),
        (0x1946, 0x194F),
        (0x19D0, 0x19D9),
        (0x1A80, 0x1A89),
        (0x1A90, 0x1A99),
        (0x1B50, 0x1B59),
        (0x1BB0, 0x1BB9),
        (0x1C40, 0x1C49),
        (0x1C50, 0x1C59),
        (0xA620, 0xA629),
        (0xA8D0, 0xA8D9),
        (0xA900, 0xA909),
        (0xA9D0, 0xA9D9),
        (0xA9F0, 0xA9F9),
        (0xAA50, 0xAA59),
        (0xABF0, 0xABF9),
        (0xFF10, 0xFF19),
        (0x104A0, 0x104A9),
        (0x10D30, 0x10D39),
        (0x11066, 0x1106F),
        (0x110F0, 0x110F9),
        (0x11136, 0x1113F),
        (0x111D0, 0x111D9),
        (0x112F0, 0x112F9),
        (0x11450, 0x11459),
        (0x114D0, 0x114D9),
        (0x11650, 0x11659),
        (0x116C0, 0x116C9),
        (0x11730, 0x11739),
        (0x118E0, 0x118E9),
        (0x11950, 0x11959),
        (0x11C50, 0x11C59),
        (0x11D50, 0x11D59),
        (0x11DA0, 0x11DA9),
        (0x11F50, 0x11F59),
        (0x16A60, 0x16A69),
        (0x16AC0, 0x16AC9),
        (0x16B50, 0x16B59),
        (0x1D7CE, 0x1D7FF),
        (0x1E140, 0x1E149),
        (0x1E2F0, 0x1E2F9),
        (0x1E4F0, 0x1E4F9),
        (0x1E950, 0x1E959),
        (0x1FBF0, 0x1FBF9),
    ];
    RUNS.iter()
        .find(|(lo, hi)| (*lo..=*hi).contains(&cp))
        .map(|(lo, _)| (cp - lo) % 10)
}

/// Python `int()` of a matched digit group (a leading space, from `%d`'s
/// ` [1-9]`, is allowed).
fn int(chars: &[char]) -> i64 {
    chars
        .iter()
        .filter(|c| **c != ' ')
        .fold(0, |n, c| n * 10 + i64::from(digit_value(*c).unwrap_or(0)))
}

/// `_strptime`'s conversion of the groups, then `datetime(...)`.
fn convert(tokens: &[Tok], text: &[char], spans: &[(usize, usize)]) -> Option<PyDateTime> {
    let (mut year, mut month, mut day) = (1900_i64, 1_i64, 1_i64);
    let (mut hour, mut minute, mut second) = (0_i64, 0_i64, 0_i64);
    let mut offset = None;
    for (tok, &(start, end)) in tokens.iter().zip(spans) {
        let group = &text[start..end];
        match tok {
            Tok::Dir('Y') => year = int(group),
            Tok::Dir('m') => month = int(group),
            Tok::Dir('d') => day = int(group),
            Tok::Dir('H') => hour = int(group),
            Tok::Dir('M') => minute = int(group),
            Tok::Dir('S') => second = int(group),
            Tok::Dir('a') => {
                // locale_time.a_weekday.index(found.lower()): a name matched
                // through a non-ASCII letter is not in the list.
                if !group.iter().all(char::is_ascii) {
                    return None;
                }
            }
            Tok::Dir('b') => {
                if !group.iter().all(char::is_ascii) {
                    return None;
                }
                let name: String = group.iter().map(char::to_ascii_lowercase).collect();
                month = MONTHS.iter().position(|m| *m == name)? as i64 + 1;
            }
            Tok::Dir('z') => offset = Some(utcoffset(group)?),
            _ => {}
        }
    }
    // datetime(year, month, day, hour, minute, second, tzinfo=...)
    if !(1..=9999).contains(&year) || !(1..=12).contains(&month) {
        return None;
    }
    if day < 1 || day > days_in_month(year, month) || hour > 23 || minute > 59 || second > 59 {
        return None;
    }
    Some(PyDateTime {
        year: year as i32,
        month: month as u32,
        day: day as u32,
        hour: hour as u32,
        minute: minute as u32,
        second: second as u32,
        utcoffset_us: offset,
    })
}

fn days_in_month(year: i64, month: i64) -> i64 {
    match month {
        2 if year % 4 == 0 && (year % 100 != 0 || year % 400 == 0) => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

/// `_strptime`'s `%z` handling, then `timezone(timedelta(...))`, which
/// needs the offset strictly within a day.
fn utcoffset(z: &[char]) -> Option<i64> {
    if z == ['Z'] {
        return Some(0);
    }
    let mut z = z.to_vec();
    if z.get(3) == Some(&':') {
        z.remove(3);
        if z.len() > 5 {
            if z.get(5) != Some(&':') {
                return None; // "Inconsistent use of :"
            }
            z.remove(5);
        }
    }
    // int(z[1:3]), int(z[3:5]), int(z[5:7] or 0): each slice must be all
    // digits (a stray ':' makes int() fail).
    let number = |from: usize, to: usize| -> Option<i64> {
        let part = &z[from.min(z.len())..to.min(z.len())];
        if part.is_empty() {
            return Some(0);
        }
        part.iter()
            .try_fold(0, |n, c| Some(n * 10 + i64::from(digit_value(*c)?)))
    };
    let hours = number(1, 3)?;
    let minutes = number(3, 5)?;
    let seconds = number(5, 7)?;
    let fraction: String = z.get(8..).unwrap_or_default().iter().collect();
    let micros = number(8, 8 + fraction.chars().count())?
        * 10_i64.pow(6 - fraction.chars().count().min(6) as u32);
    let mut total = (hours * 3600 + minutes * 60 + seconds) * 1_000_000 + micros;
    if z[0] == '-' {
        total = -total;
    }
    (total.abs() < 86_400 * 1_000_000).then_some(total)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_compile_to_upstreams_tokens() {
        let t = compile("%a %b %d %Y");
        assert_eq!(t.len(), 7);
        assert!(matches!(t[1], Tok::Space));
        assert!(matches!(compile("%Y-%m-%dT%H:%M:%SZ")[5], Tok::Lit('T')));
    }

    #[test]
    fn first_match_is_not_anchored_at_the_end() {
        // %Y-%m-%d takes "2001-1-1" and leaves " 10:00": unconverted data.
        assert_eq!(py_strptime("2001-1-1 10:00", "%Y-%m-%d"), None);
        assert_eq!(
            py_strptime("2001-1-1 10:00", "%Y-%m-%d %H:%M").map(|d| d.hour),
            Some(10)
        );
    }

    #[test]
    fn offsets() {
        let off = |s: &str| {
            py_strptime(&format!("2001-02-03 04:05:06{s}"), "%Y-%m-%d %H:%M:%S%z")
                .and_then(|d| d.utcoffset_us)
        };
        assert_eq!(off("+0100"), Some(3_600_000_000));
        assert_eq!(off("-01:30"), Some(-5_400_000_000));
        assert_eq!(off("+01:00:30.5"), Some(3_630_500_000));
        assert_eq!(off("+2359"), Some(86_340_000_000));
        assert_eq!(off("+2400"), None);
        assert_eq!(off("z"), None);
    }

    #[test]
    fn unicode_digits() {
        assert_eq!(digit_value('\u{1d7d6}'), Some(8));
        assert_eq!(digit_value('\u{ff13}'), Some(3));
        assert_eq!(digit_value('a'), None);
        assert_eq!(digit_value('\u{b2}'), None); // superscript two is No, not Nd
    }
}
