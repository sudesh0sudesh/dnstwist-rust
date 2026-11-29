//! IDNA 2008 encode and decode: a port of Python `idna` 3.20 `encode` and
//! `decode` with their defaults (`strict=False`, `uts46=False`,
//! `std3_rules=False`, `transitional=False`), plus `py_lower`, Python
//! 3.12.16 `str.lower()`.
//!
//! Lengths are counted the way Python counts them: code points for a `str`,
//! octets for the ASCII result of `encode`.

mod punycode;
mod tables;

use tables::{
    BIDI, CATEGORY_M, COMBINING_9, CONTEXTJ, CONTEXTO, JOINING_TYPES, LOWER, PVALID, SCRIPT_GREEK,
    SCRIPT_HAN, SCRIPT_HEBREW, SCRIPT_HIRAGANA, SCRIPT_KATAKANA, SIGMA_CASED, SIGMA_IGNORABLE,
    UNNAMED,
};

/// Why `encode`/`decode` failed. Each variant stands for one family of
/// Python `IDNAError` codes; Python's message text is not reproduced.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum IdnaError {
    /// `empty_domain`, `empty_label`.
    Empty,
    /// `input_too_long`, `label_too_long`, `domain_too_long`.
    TooLong,
    /// `hyphen_3_4`, `hyphen_start_end`.
    Hyphen,
    /// `leading_combiner`.
    InitialCombiner,
    /// `disallowed_codepoint`. A punycode label that decodes to a surrogate
    /// (which Python also rejects in `check_label`) reports U+FFFD.
    InvalidCodepoint(char),
    /// `contextj`, and `unknown_codepoint` (a joiner next to a code point
    /// unnamed in Unicode 15.0.0).
    ContextJ(char),
    /// `contexto`.
    ContextO(char),
    /// `bidi_rule_1` to `bidi_rule_6`, `bidi_unknown_direction`.
    Bidi,
    /// `not_nfc`.
    NotNfc,
    /// `invalid_alabel`, `non_canonical_alabel`.
    Punycode,
}

impl std::fmt::Display for IdnaError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            IdnaError::Empty => f.write_str("empty domain or label"),
            IdnaError::TooLong => f.write_str("domain or label too long"),
            IdnaError::Hyphen => f.write_str("label has a misplaced hyphen"),
            IdnaError::InitialCombiner => f.write_str("label begins with a combining mark"),
            IdnaError::InvalidCodepoint(c) => write!(f, "disallowed codepoint U+{:04X}", *c as u32),
            IdnaError::ContextJ(c) => write!(f, "contextj rule failed for U+{:04X}", *c as u32),
            IdnaError::ContextO(c) => write!(f, "contexto rule failed for U+{:04X}", *c as u32),
            IdnaError::Bidi => f.write_str("bidi rule failed"),
            IdnaError::NotNfc => f.write_str("label is not in nfc"),
            IdnaError::Punycode => f.write_str("invalid a-label"),
        }
    }
}

impl std::error::Error for IdnaError {}

const MAX_INPUT_LENGTH: usize = 1024;
const MAX_DOMAIN_LENGTH: usize = 253;
const ALABEL_PREFIX: &str = "xn--";
const DOTS: [char; 4] = ['.', '\u{3002}', '\u{ff0e}', '\u{ff61}'];

fn in_ranges(table: &[(u32, u32)], cp: char) -> bool {
    let cp = u32::from(cp);
    let i = table.partition_point(|&(start, _)| start <= cp);
    i > 0 && cp < table[i - 1].1
}

fn lookup<T: Copy>(table: &[(u32, u32, T)], cp: char) -> Option<T> {
    let cp = u32::from(cp);
    let i = table.partition_point(|&(start, _, _)| start <= cp);
    (i > 0 && cp < table[i - 1].1).then(|| table[i - 1].2)
}

fn valid_label_length(len: usize) -> bool {
    len <= 63
}

fn valid_string_length(len: usize, trailing_dot: bool) -> bool {
    len <= MAX_DOMAIN_LENGTH + usize::from(trailing_dot)
}

/// Splits on the four label separators and drops one trailing empty label,
/// as `encode` and `decode` do. Returns the labels and the trailing-dot
/// flag.
fn split_labels(s: &str) -> Result<(Vec<&str>, bool), IdnaError> {
    let mut labels: Vec<&str> = s.split(DOTS).collect();
    if labels == [""] {
        return Err(IdnaError::Empty);
    }
    let trailing_dot = labels.last() == Some(&"");
    if trailing_dot {
        labels.pop();
    }
    Ok((labels, trailing_dot))
}

/// `idna.encode(s).decode()` with default arguments.
pub fn encode(s: &str) -> Result<String, IdnaError> {
    let len = s.chars().count();
    if len > MAX_INPUT_LENGTH || !valid_string_length(len, true) {
        return Err(IdnaError::TooLong);
    }
    if !s.is_empty() && !s.contains(DOTS) {
        // One label: the general path below without its allocations.
        let a = alabel(s)?;
        if a.is_empty() {
            return Err(IdnaError::Empty);
        }
        if !valid_string_length(a.len(), false) {
            return Err(IdnaError::TooLong);
        }
        return Ok(a);
    }
    let (labels, trailing_dot) = split_labels(s)?;
    let mut result = Vec::with_capacity(labels.len() + 1);
    for label in labels {
        let a = alabel(label)?;
        if a.is_empty() {
            return Err(IdnaError::Empty);
        }
        result.push(a);
    }
    if trailing_dot {
        result.push(String::new());
    }
    let out = result.join(".");
    if !valid_string_length(out.len(), trailing_dot) {
        return Err(IdnaError::TooLong);
    }
    Ok(out)
}

/// `idna.decode(s)` with default arguments.
pub fn decode(s: &str) -> Result<String, IdnaError> {
    let len = s.chars().count();
    if len > MAX_INPUT_LENGTH || !valid_string_length(len, true) {
        return Err(IdnaError::TooLong);
    }
    let (labels, trailing_dot) = split_labels(s)?;
    let mut result = Vec::with_capacity(labels.len() + 1);
    for label in labels {
        let u = ulabel(label)?;
        if u.is_empty() {
            return Err(IdnaError::Empty);
        }
        result.push(u);
    }
    if trailing_dot {
        result.push(String::new());
    }
    Ok(result.join("."))
}

fn has_alabel_prefix(label: &str) -> bool {
    label
        .as_bytes()
        .get(..ALABEL_PREFIX.len())
        .is_some_and(|p| p.eq_ignore_ascii_case(ALABEL_PREFIX.as_bytes()))
}

/// `idna.alabel(label).decode()`. ASCII labels come back in their original
/// case.
pub(crate) fn alabel(label: &str) -> Result<String, IdnaError> {
    if label.is_ascii() && !has_alabel_prefix(label) {
        alabel_ascii(label)
    } else {
        alabel_full(label)
    }
}

/// The checks idna 3.20 applies to an ASCII label without the `xn--`
/// prefix, in the same order: `alabel` hands it to `ulabel`, which
/// lowercases it and runs `check_label`. For ASCII, NFC, the leading
/// combiner rule and the Bidi Rule always pass (asserted by the table
/// generator), and the only valid code points are `a-z`, `0-9` and `-`.
fn alabel_ascii(label: &str) -> Result<String, IdnaError> {
    let bytes = label.as_bytes();
    let len = bytes.len();
    if len > MAX_INPUT_LENGTH {
        return Err(IdnaError::TooLong);
    }
    if len == 0 {
        return Err(IdnaError::Empty);
    }
    if !valid_string_length(len, true) {
        return Err(IdnaError::TooLong);
    }
    if bytes.get(2..4) == Some(b"--") || bytes[0] == b'-' || bytes[len - 1] == b'-' {
        return Err(IdnaError::Hyphen);
    }
    if let Some(&b) = bytes
        .iter()
        .find(|b| !matches!(b.to_ascii_lowercase(), b'a'..=b'z' | b'0'..=b'9' | b'-'))
    {
        return Err(IdnaError::InvalidCodepoint(char::from(
            b.to_ascii_lowercase(),
        )));
    }
    if !valid_label_length(len) {
        return Err(IdnaError::TooLong);
    }
    Ok(label.to_string())
}

/// `alabel` without the ASCII fast path.
fn alabel_full(label: &str) -> Result<String, IdnaError> {
    if label.chars().count() > MAX_INPUT_LENGTH {
        return Err(IdnaError::TooLong);
    }
    if label.is_ascii() {
        ulabel(label)?;
        if !valid_label_length(label.len()) {
            return Err(IdnaError::TooLong);
        }
        return Ok(label.to_string());
    }
    let chars: Vec<char> = label.chars().collect();
    check_label(&chars)?;
    let mut out = String::with_capacity(ALABEL_PREFIX.len() + chars.len() + 16);
    out.push_str(ALABEL_PREFIX);
    punycode::encode_into(&mut out, &chars);
    if !valid_label_length(out.len()) {
        return Err(IdnaError::TooLong);
    }
    Ok(out)
}

/// `idna.ulabel(label)` for a `str` argument.
fn ulabel(label: &str) -> Result<String, IdnaError> {
    if label.chars().count() > MAX_INPUT_LENGTH {
        return Err(IdnaError::TooLong);
    }
    if !label.is_ascii() {
        check_label(&label.chars().collect::<Vec<_>>())?;
        return Ok(label.to_string());
    }
    let lower = label.to_ascii_lowercase();
    let Some(rest) = lower.strip_prefix(ALABEL_PREFIX) else {
        check_label(&lower.chars().collect::<Vec<_>>())?;
        return Ok(lower);
    };
    if rest.is_empty() || rest.ends_with('-') {
        return Err(IdnaError::Punycode);
    }
    let decoded = punycode::decode(rest).ok_or(IdnaError::Punycode)?;
    // RFC 5891 section 5.3: only the canonical spelling is accepted.
    if punycode::encode(&decoded) != rest {
        return Err(IdnaError::Punycode);
    }
    let chars: Vec<char> = decoded
        .iter()
        .map(|&cp| char::from_u32(cp))
        .collect::<Option<_>>()
        .ok_or(IdnaError::InvalidCodepoint(char::REPLACEMENT_CHARACTER))?;
    check_label(&chars)?;
    Ok(chars.into_iter().collect())
}

/// `idna.check_label`, with every check in idna 3.20's order.
fn check_label(label: &[char]) -> Result<(), IdnaError> {
    let len = label.len();
    if len > MAX_INPUT_LENGTH {
        return Err(IdnaError::TooLong);
    }
    if len == 0 {
        return Err(IdnaError::Empty);
    }
    if !valid_string_length(len, true) {
        return Err(IdnaError::TooLong);
    }
    // check_nfc
    // `is_nfc` on the collected string, skipping the collection when the
    // quick check decides (`is_nfc` runs the same quick check first).
    let nfc = match unicode_normalization::is_nfc_quick(label.iter().copied()) {
        unicode_normalization::IsNormalized::Yes => true,
        unicode_normalization::IsNormalized::No => false,
        unicode_normalization::IsNormalized::Maybe => {
            unicode_normalization::is_nfc(&label.iter().collect::<String>())
        }
    };
    if !nfc {
        return Err(IdnaError::NotNfc);
    }
    // check_hyphen_ok
    if label.get(2..4) == Some(&['-', '-']) || label[0] == '-' || label[len - 1] == '-' {
        return Err(IdnaError::Hyphen);
    }
    // check_initial_combiner
    if in_ranges(CATEGORY_M, label[0]) {
        return Err(IdnaError::InitialCombiner);
    }
    for (pos, &cp) in label.iter().enumerate() {
        if is_ascii_ldh(cp) || in_ranges(PVALID, cp) {
            continue;
        }
        if in_ranges(CONTEXTJ, cp) {
            if !valid_contextj(label, pos).map_err(|()| IdnaError::ContextJ(cp))? {
                return Err(IdnaError::ContextJ(cp));
            }
        } else if in_ranges(CONTEXTO, cp) {
            if !valid_contexto(label, pos) {
                return Err(IdnaError::ContextO(cp));
            }
        } else {
            return Err(IdnaError::InvalidCodepoint(cp));
        }
    }
    check_bidi(label)
}

/// `_combining_class(cp) == 9`; `Err` where Python raises `ValueError`
/// (class 0 and no name in Unicode 15.0.0).
fn is_virama(cp: char) -> Result<bool, ()> {
    if in_ranges(COMBINING_9, cp) {
        Ok(true)
    } else if in_ranges(UNNAMED, cp) {
        Err(())
    } else {
        Ok(false)
    }
}

fn joining_type(cp: char) -> Option<u8> {
    lookup(JOINING_TYPES, cp)
}

/// `idna.valid_contextj`; `Err` where Python raises `ValueError`.
fn valid_contextj(label: &[char], pos: usize) -> Result<bool, ()> {
    match u32::from(label[pos]) {
        0x200C => {
            if pos > 0 && is_virama(label[pos - 1])? {
                return Ok(true);
            }
            let before = label[..pos]
                .iter()
                .rev()
                .map(|&c| joining_type(c))
                .find(|&jt| jt != Some(b'T'));
            if !matches!(before, Some(Some(b'L' | b'D'))) {
                return Ok(false);
            }
            let after = label[pos + 1..]
                .iter()
                .map(|&c| joining_type(c))
                .find(|&jt| jt != Some(b'T'));
            Ok(matches!(after, Some(Some(b'R' | b'D'))))
        }
        0x200D => Ok(pos > 0 && is_virama(label[pos - 1])?),
        _ => Ok(false),
    }
}

/// `idna.valid_contexto`.
fn valid_contexto(label: &[char], pos: usize) -> bool {
    let len = label.len();
    match u32::from(label[pos]) {
        0x00B7 => 0 < pos && pos + 1 < len && label[pos - 1] == 'l' && label[pos + 1] == 'l',
        0x0375 => pos + 1 < len && len > 1 && in_ranges(SCRIPT_GREEK, label[pos + 1]),
        0x05F3 | 0x05F4 => pos > 0 && in_ranges(SCRIPT_HEBREW, label[pos - 1]),
        0x30FB => label.iter().any(|&c| {
            c != '\u{30fb}'
                && (in_ranges(SCRIPT_HIRAGANA, c)
                    || in_ranges(SCRIPT_KATAKANA, c)
                    || in_ranges(SCRIPT_HAN, c))
        }),
        0x660..=0x669 => !label.iter().any(|&c| ('\u{6f0}'..='\u{6f9}').contains(&c)),
        0x6F0..=0x6F9 => !label.iter().any(|&c| ('\u{660}'..='\u{669}').contains(&c)),
        _ => false,
    }
}

/// `unicodedata.bidirectional` (15.0.0); `""` for unassigned. Only called
/// on code points that passed the PVALID/CONTEXT checks, all of which the
/// table covers.
fn bidi(cp: char) -> &'static str {
    match cp {
        'a'..='z' => "L",
        '0'..='9' => "EN",
        '-' => "ES",
        _ => lookup(BIDI, cp).unwrap_or(""),
    }
}

/// `a-z`, `0-9` or `-`: the ASCII code points that are PVALID. A fast path
/// ahead of the table searches in `check_label` and `bidi`; the
/// `ascii_fast_paths_match_tables` test pins it to the tables.
fn is_ascii_ldh(cp: char) -> bool {
    matches!(cp, 'a'..='z' | '0'..='9' | '-')
}

/// `idna.check_bidi(label)` (RFC 5893).
fn check_bidi(label: &[char]) -> Result<(), IdnaError> {
    if label.len() > MAX_INPUT_LENGTH {
        return Err(IdnaError::TooLong);
    }
    let mut bidi_label = false;
    for &cp in label {
        match bidi(cp) {
            "" => return Err(IdnaError::Bidi),
            "R" | "AL" | "AN" => bidi_label = true,
            _ => {}
        }
    }
    if !bidi_label {
        return Ok(());
    }
    // Rule 1
    let rtl = match bidi(label[0]) {
        "R" | "AL" => true,
        "L" => false,
        _ => return Err(IdnaError::Bidi),
    };
    let mut valid_ending = false;
    let mut number_type: Option<&str> = None;
    for &cp in label {
        let direction = bidi(cp);
        if rtl {
            // Rule 2
            if !matches!(
                direction,
                "R" | "AL" | "AN" | "EN" | "ES" | "CS" | "ET" | "ON" | "BN" | "NSM"
            ) {
                return Err(IdnaError::Bidi);
            }
            // Rule 3
            if matches!(direction, "R" | "AL" | "EN" | "AN") {
                valid_ending = true;
            } else if direction != "NSM" {
                valid_ending = false;
            }
            // Rule 4
            if matches!(direction, "AN" | "EN") {
                match number_type {
                    None => number_type = Some(direction),
                    Some(t) if t != direction => return Err(IdnaError::Bidi),
                    Some(_) => {}
                }
            }
        } else {
            // Rule 5
            if !matches!(
                direction,
                "L" | "EN" | "ES" | "CS" | "ET" | "ON" | "BN" | "NSM"
            ) {
                return Err(IdnaError::Bidi);
            }
            // Rule 6
            if matches!(direction, "L" | "EN") {
                valid_ending = true;
            } else if direction != "NSM" {
                valid_ending = false;
            }
        }
    }
    if valid_ending {
        Ok(())
    } else {
        Err(IdnaError::Bidi)
    }
}

/// Python 3.12 str.lower(); exposed for tests only.
///
/// Python 3.12.16 `str.lower()` (Unicode 15.0.0), including multi-character
/// mappings and the Final_Sigma rule for U+03A3.
#[doc(hidden)]
pub fn py_lower(s: &str) -> String {
    if s.is_ascii() {
        return s.to_ascii_lowercase();
    }
    let chars: Vec<char> = s.chars().collect();
    let mut out = String::with_capacity(s.len());
    for (i, &c) in chars.iter().enumerate() {
        if c == '\u{3a3}' {
            out.push(if final_sigma(&chars, i) {
                '\u{3c2}'
            } else {
                '\u{3c3}'
            });
            continue;
        }
        match LOWER.binary_search_by_key(&u32::from(c), |&(cp, _)| cp) {
            Ok(k) => out.push_str(LOWER[k].1),
            Err(_) => out.push(c),
        }
    }
    out
}

/// CPython `handle_capital_sigma`: U+03A3 at `i` is final when preceded by
/// a cased letter and not followed by one, skipping case-ignorables.
fn final_sigma(chars: &[char], i: usize) -> bool {
    let ignorable = |c: char| in_ranges(SIGMA_IGNORABLE, c);
    let cased = |c: char| in_ranges(SIGMA_CASED, c);
    let before = chars[..i].iter().rev().copied().find(|&c| !ignorable(c));
    let mut fin = before.is_some_and(cased);
    if fin && i + 1 < chars.len() {
        let after = chars[i + 1..].iter().copied().find(|&c| !ignorable(c));
        fin = after.is_none_or(|c| !cased(c));
    }
    fin
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ascii_fast_paths_match_tables() {
        for b in 0u8..0x80 {
            let c = char::from(b);
            assert_eq!(is_ascii_ldh(c), in_ranges(PVALID, c), "{c:?}");
            if is_ascii_ldh(c) {
                assert_eq!(bidi(c), lookup(BIDI, c).unwrap_or(""), "{c:?}");
            }
        }
    }

    /// xorshift64* so the property test needs no extra dependency.
    struct Rng(u64);
    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 >> 12;
            self.0 ^= self.0 << 25;
            self.0 ^= self.0 >> 27;
            self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
        }
    }

    #[test]
    fn ascii_fast_path_equals_full_check() {
        const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-";
        let mut rng = Rng(0x9E37_79B9_7F4A_7C15);
        for i in 0..20_000 {
            let len = (rng.next() % 71) as usize;
            let mut label: String = (0..len)
                .map(|_| ALPHABET[(rng.next() % ALPHABET.len() as u64) as usize] as char)
                .collect();
            // Force the prefixes the fast path must hand over to the full path.
            match i % 50 {
                0 => label.insert_str(0, "xn--"),
                1 => label.insert_str(0, "XN--"),
                2 => label.insert(0, '-'),
                3 => label.push('-'),
                _ => {}
            }
            assert_eq!(alabel(&label), alabel_full(&label), "label {label:?}");
        }
    }
}
