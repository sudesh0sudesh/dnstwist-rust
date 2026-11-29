//! The LSH page digests behind `--lsh`: ssdeep (a port of ppdeep 20260221,
//! which upstream imports as `ssdeep` because the `ssdeep` module fails to
//! build) and TLSH (`fast-tlsh` with py-tlsh 5.0.0's string and error
//! rules).
//!
//! Both work on whole byte strings: upstream hashes `normalized_content`
//! (`http::normalize`), never a stream.

use tlsh::FuzzyHashType as _;

// ---------------------------------------------------------------- ssdeep

const BLOCKSIZE_MIN: u64 = 3;
const SPAMSUM_LENGTH: usize = 64;
const HASH_INIT: u8 = 0x27;
const ROLL_WINDOW: usize = 7;
const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// ppdeep's `f_table`. Its `byte_table[b][h]` is `f_table[h] ^ (b & 0x3f)`.
#[rustfmt::skip]
const F_TABLE: [u8; 64] = [
    0x00, 0x13, 0x26, 0x39, 0x0c, 0x1f, 0x32, 0x05,
    0x18, 0x2b, 0x3e, 0x11, 0x24, 0x37, 0x0a, 0x1d,
    0x30, 0x03, 0x16, 0x29, 0x3c, 0x0f, 0x22, 0x35,
    0x08, 0x1b, 0x2e, 0x01, 0x14, 0x27, 0x3a, 0x0d,
    0x20, 0x33, 0x06, 0x19, 0x2c, 0x3f, 0x12, 0x25,
    0x38, 0x0b, 0x1e, 0x31, 0x04, 0x17, 0x2a, 0x3d,
    0x10, 0x23, 0x36, 0x09, 0x1c, 0x2f, 0x02, 0x15,
    0x28, 0x3b, 0x0e, 0x21, 0x34, 0x07, 0x1a, 0x2d,
];

fn fnv_step(h: u8, b: u8) -> u8 {
    F_TABLE[usize::from(h)] ^ (b & 0x3f)
}

/// `ppdeep.hash(data)`: `"<block size>:<hash 1>:<hash 2>"`, `"3::"` for
/// empty input.
///
/// A port of ppdeep's `_spamsum`, including its quirks: the rolling hash
/// of the last byte decides whether the final characters are the running
/// block hashes or the last ones cut off by the length limits, and no run
/// of repeated characters is stripped (only `compare` does that).
pub fn ssdeep_hash(data: &[u8]) -> String {
    let slen = data.len() as u64;
    let mut block_size = BLOCKSIZE_MIN;
    while block_size * (SPAMSUM_LENGTH as u64) < slen {
        block_size *= 2;
    }
    // ppdeep keeps `rh` across the passes, but it is recomputed for every
    // byte, so at the end it is the rolling hash of the last 7 bytes. It is
    // 0 (and the final characters come from `last_char`) for an empty input
    // and for any input ending in 7 zero bytes, which empty the window and
    // shift `roll_h3` to 0.
    let mut rh: u64 = 0;
    loop {
        let mut roll_win = [0i64; ROLL_WINDOW];
        let (mut roll_h1, mut roll_h2, mut roll_h3) = (0i64, 0i64, 0u32);
        let mut roll_n = 0;
        let (mut block_hash1, mut block_hash2) = (HASH_INIT, HASH_INIT);
        let mut hash_string1 = String::new();
        let mut hash_string2 = String::new();
        let (mut last_char1, mut last_char2) = (None, None);

        for &b in data {
            block_hash1 = fnv_step(block_hash1, b);
            block_hash2 = fnv_step(block_hash2, b);

            let bi = i64::from(b);
            roll_h2 = roll_h2 - roll_h1 + ROLL_WINDOW as i64 * bi;
            roll_h1 = roll_h1 + bi - roll_win[roll_n];
            roll_win[roll_n] = bi;
            roll_n = (roll_n + 1) % ROLL_WINDOW;
            roll_h3 = (roll_h3 << 5) ^ u32::from(b);

            rh = ((roll_h1 + roll_h2 + i64::from(roll_h3)) & 0xFFFF_FFFF) as u64;

            if rh % block_size == block_size - 1 {
                last_char1 = Some(B64[usize::from(block_hash1)]);
                if hash_string1.len() < SPAMSUM_LENGTH - 1 {
                    hash_string1.push(char::from(B64[usize::from(block_hash1)]));
                    block_hash1 = HASH_INIT;
                    last_char1 = None;
                }
                if rh % (block_size * 2) == block_size * 2 - 1 {
                    last_char2 = Some(B64[usize::from(block_hash2)]);
                    if hash_string2.len() < SPAMSUM_LENGTH / 2 - 1 {
                        hash_string2.push(char::from(B64[usize::from(block_hash2)]));
                        block_hash2 = HASH_INIT;
                        last_char2 = None;
                    }
                }
            }
        }

        if block_size > BLOCKSIZE_MIN && hash_string1.len() < SPAMSUM_LENGTH / 2 {
            block_size /= 2;
            continue;
        }
        if rh != 0 {
            hash_string1.push(char::from(B64[usize::from(block_hash1)]));
            hash_string2.push(char::from(B64[usize::from(block_hash2)]));
        } else {
            hash_string1.extend(last_char1.map(char::from));
            hash_string2.extend(last_char2.map(char::from));
        }
        return format!("{block_size}:{hash_string1}:{hash_string2}");
    }
}

/// Python `int(s)` for the ASCII spellings: surrounding whitespace, a sign,
/// and underscores between digits. `None` where `int` raises, and also for
/// non-ASCII digits and values outside `i128` (which `int` accepts).
fn py_int(s: &str) -> Option<i128> {
    let s = s.trim_matches(|c: char| c.is_whitespace() || ('\x1c'..='\x1f').contains(&c));
    let (neg, digits) = match s.as_bytes().first()? {
        b'-' => (true, &s[1..]),
        b'+' => (false, &s[1..]),
        _ => (false, s),
    };
    let bytes = digits.as_bytes();
    if bytes.is_empty() || !bytes[0].is_ascii_digit() || !bytes[bytes.len() - 1].is_ascii_digit() {
        return None;
    }
    let mut value: i128 = 0;
    for (i, &c) in bytes.iter().enumerate() {
        if c == b'_' {
            // only single underscores between digits
            if !bytes[i + 1].is_ascii_digit() {
                return None;
            }
            continue;
        }
        if !c.is_ascii_digit() {
            return None;
        }
        value = value.checked_mul(10)?.checked_add(i128::from(c - b'0'))?;
    }
    Some(if neg { -value } else { value })
}

/// ppdeep `_strip_sequences`: drop each character equal to the three
/// before it.
fn strip_sequences(s: &str) -> Vec<char> {
    let s: Vec<char> = s.chars().collect();
    let mut r: Vec<char> = s.iter().take(3).copied().collect();
    for i in 3..s.len() {
        if s[i] != s[i - 1] || s[i] != s[i - 2] || s[i] != s[i - 3] {
            r.push(s[i]);
        }
    }
    r
}

/// ppdeep `_common_substring`: a common substring of at least 7
/// characters. Computed as the longest common substring by dynamic
/// programming, which gives the same answer in O(m·n).
fn has_common_substring(s1: &[char], s2: &[char]) -> bool {
    let mut prev = vec![0usize; s2.len() + 1];
    let mut cur = vec![0usize; s2.len() + 1];
    for &a in s1 {
        for (j, &b) in s2.iter().enumerate() {
            cur[j + 1] = if a == b { prev[j] + 1 } else { 0 };
            if cur[j + 1] >= ROLL_WINDOW {
                return true;
            }
        }
        std::mem::swap(&mut prev, &mut cur);
    }
    false
}

/// ppdeep `_levenshtein`.
fn levenshtein(s: &[char], t: &[char]) -> usize {
    if s == t {
        return 0;
    }
    if s.is_empty() {
        return t.len();
    }
    if t.is_empty() {
        return s.len();
    }
    let mut v0: Vec<usize> = (0..=t.len()).collect();
    let mut v1 = vec![0usize; t.len() + 1];
    for (i, &a) in s.iter().enumerate() {
        v1[0] = i + 1;
        for (j, &b) in t.iter().enumerate() {
            let cost = usize::from(a != b);
            v1[j + 1] = (v1[j] + 1).min(v0[j + 1] + 1).min(v0[j] + cost);
        }
        v0.copy_from_slice(&v1);
    }
    v1[t.len()]
}

/// ppdeep `_score_strings`.
fn score_strings(s1: &[char], s2: &[char], block_size: i128) -> i128 {
    if !has_common_substring(s1, s2) {
        return 0;
    }
    let total = (s1.len() + s2.len()) as i128;
    let mut score = levenshtein(s1, s2) as i128;
    score = score * SPAMSUM_LENGTH as i128 / total;
    score = 100 * score / SPAMSUM_LENGTH as i128;
    score = 100 - score;
    // Python's `//`: floor division (the divisor is positive)
    let cap = block_size
        .div_euclid(BLOCKSIZE_MIN as i128)
        .saturating_mul(s1.len().min(s2.len()) as i128);
    score.min(cap)
}

/// `ppdeep.compare(a, b)`: the similarity of two ssdeep digests, 0 to 100.
///
/// Where ppdeep raises `ValueError('Invalid hash format')` (not exactly
/// three `:`-separated fields, or a block size `int` rejects) this returns
/// 0. So do block sizes this port does not parse (non-ASCII digits, beyond
/// `i128`) and, as a clamp, the negative scores ppdeep would return for
/// negative block sizes.
pub fn ssdeep_compare(a: &str, b: &str) -> u8 {
    fn split(h: &str) -> Option<(i128, &str, &str)> {
        let mut it = h.split(':');
        let (bs, s1, s2) = (it.next()?, it.next()?, it.next()?);
        if it.next().is_some() {
            return None;
        }
        Some((py_int(bs)?, s1, s2))
    }
    let (Some((bs1, a1, a2)), Some((bs2, b1, b2))) = (split(a), split(b)) else {
        return 0;
    };
    if bs1 != bs2 && Some(bs1) != bs2.checked_mul(2) && Some(bs2) != bs1.checked_mul(2) {
        return 0;
    }
    let (a1, a2, b1, b2) = (
        strip_sequences(a1),
        strip_sequences(a2),
        strip_sequences(b1),
        strip_sequences(b2),
    );
    if bs1 == bs2 && a1 == b1 {
        return 100;
    }
    let score = if bs1 == bs2 {
        let score1 = score_strings(&a1, &b1, bs1);
        let score2 = score_strings(&a2, &b2, bs2.saturating_mul(2));
        score1.max(score2)
    } else if Some(bs1) == bs2.checked_mul(2) {
        score_strings(&a1, &b2, bs1)
    } else {
        score_strings(&a2, &b1, bs2)
    };
    score.clamp(0, 100) as u8
}

// ---------------------------------------------------------------- TLSH

/// The digest length after `T1`: 1-byte checksum, length, Q ratios and
/// 128 buckets, in hex.
const TLSH_HEX_LEN: usize = 70;

/// `tlsh.hash(data)` (py-tlsh 5.0.0): `"T1"` and 70 uppercase hex digits,
/// or `"TNULL"` when the data is shorter than 50 bytes or too uniform.
pub fn tlsh_hash(data: &[u8]) -> String {
    match tlsh::hash_buf(data) {
        Ok(h) => h.to_string(),
        Err(_) => "TNULL".to_string(),
    }
}

/// A digest as py-tlsh's `Tlsh.fromTlshStr` reads it: an optional `T1`
/// (uppercase only), 70 hex digits of either case, and then anything but
/// another hex digit. A NUL anywhere is `ValueError('embedded null
/// character')` from the argument parser.
fn parse_py_tlsh(s: &str) -> Option<tlsh::Tlsh> {
    if s.contains('\0') {
        return None;
    }
    let bytes = s.as_bytes();
    let body = bytes.strip_prefix(b"T1").unwrap_or(bytes);
    let hex = body.get(..TLSH_HEX_LEN)?;
    if !hex.iter().all(u8::is_ascii_hexdigit)
        || body.get(TLSH_HEX_LEN).is_some_and(u8::is_ascii_hexdigit)
    {
        return None;
    }
    let mut canonical = String::with_capacity(TLSH_HEX_LEN + 2);
    canonical.push_str("T1");
    canonical.extend(hex.iter().map(|&c| char::from(c.to_ascii_uppercase())));
    canonical.parse().ok()
}

/// `tlsh.diff(a, b)` (py-tlsh 5.0.0): the distance, length difference
/// included. `None` where py-tlsh raises `ValueError`: either digest is
/// `TNULL` or otherwise not a TLSH hex string.
pub fn tlsh_diff(a: &str, b: &str) -> Option<u32> {
    Some(parse_py_tlsh(a)?.compare(&parse_py_tlsh(b)?))
}

/// Upstream's TLSH score (L1163): `int(100 - (min(diff, 300) / 3))`.
pub fn tlsh_score(diff: u32) -> u8 {
    // the same IEEE double operations as Python, truncated as `int` does
    (100.0 - f64::from(diff.min(300)) / 3.0) as u8
}

/// Upstream's rule for a reference digest that turns LSH off (L1511):
/// `lsh_init in (None, '', 'TNULL', '3::')`.
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "the scan's LSH step uses it (Plan 3, Task 9)")
)]
pub(crate) fn lsh_disabled(digest: &str) -> bool {
    matches!(digest, "" | "TNULL" | "3::")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_and_tiny_inputs() {
        assert_eq!(ssdeep_hash(b""), "3::");
        assert_eq!(tlsh_hash(b""), "TNULL");
        assert_eq!(tlsh_hash(&[b'a'; 1000]), "TNULL");
        assert!(lsh_disabled("3::") && lsh_disabled("TNULL") && lsh_disabled(""));
        assert!(!lsh_disabled("3:a:b"));
    }

    #[test]
    fn compare_rejects_what_ppdeep_rejects() {
        assert_eq!(ssdeep_compare("3::", "3::"), 100);
        assert_eq!(ssdeep_compare("3:a", "3::"), 0);
        assert_eq!(ssdeep_compare("x::", "3::"), 0);
        assert_eq!(ssdeep_compare("3:::", "3::"), 0);
        assert_eq!(ssdeep_compare(" 3 ::", "3_0::"), 0);
        assert_eq!(ssdeep_compare(" 3 :abc:", "3:abc:"), 100);
        assert_eq!(py_int("1_000"), Some(1000));
        assert_eq!(py_int("1__0"), None);
        assert_eq!(py_int("_1"), None);
        assert_eq!(py_int("-6"), Some(-6));
        assert_eq!(py_int(""), None);
    }

    #[test]
    fn score_expression() {
        assert_eq!(tlsh_score(0), 100);
        assert_eq!(tlsh_score(1), 99);
        assert_eq!(tlsh_score(3), 99);
        assert_eq!(tlsh_score(4), 98);
        assert_eq!(tlsh_score(300), 0);
        assert_eq!(tlsh_score(u32::MAX), 0);
    }
}
