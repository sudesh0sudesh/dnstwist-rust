//! Port of CPython 3.12 `encodings/punycode.py` (RFC 3492), strict errors.
//!
//! Python works on code points with unbounded integers; this port works on
//! `u32` code points and saturating `u64` arithmetic. Saturation can only
//! happen for deltas above 2^64, which Python rejects anyway because the
//! resulting character exceeds U+10FFFF (labels are far shorter than the
//! 2^40 code points that would be needed to keep such a delta in range).

const DIGITS: &[u8; 36] = b"abcdefghijklmnopqrstuvwxyz0123456789";

fn t(j: u64, bias: u64) -> u64 {
    // tmin = 1, tmax = 26, base = 36
    (36 * (j + 1)).saturating_sub(bias).clamp(1, 26)
}

fn adapt(delta: u64, first: bool, numchars: u64) -> u64 {
    let mut delta = if first { delta / 700 } else { delta / 2 };
    delta += delta / numchars;
    let mut divisions = 0;
    while delta > 455 {
        delta /= 35;
        divisions += 36;
    }
    divisions + (36 * delta / (delta + 38))
}

/// `str.encode("punycode")`, decoded as ASCII.
///
/// Python's three phases (segregation, insertion unsort coding, then
/// variable-length integers with bias adaptation) are fused into one pass
/// that writes a single buffer: each delta is encoded as soon as it is
/// known, which is the order Python encodes them in.
pub(crate) fn encode<T: Copy + Into<u32>>(text: &[T]) -> String {
    let mut out = String::with_capacity(text.len() + 16);
    encode_into(&mut out, text);
    out
}

/// [`encode`], appending to `out`.
pub(crate) fn encode_into<T: Copy + Into<u32>>(out: &mut String, text: &[T]) {
    let cp = |i: usize| -> u32 { text[i].into() };
    let cps = || (0..text.len()).map(cp);
    // 3.1 Basic code point segregation
    let start = out.len();
    out.extend(cps().filter(|&c| c < 0x80).map(|c| char::from(c as u8)));
    let baselen = (out.len() - start) as u64;
    if baselen > 0 {
        out.push('-');
    }

    // 3.2 Insertion unsort coding over the distinct extended code points in
    // ascending order, each delta then encoded per 3.3/3.4.
    let mut bias = 72;
    let mut points: u64 = 0;
    let mut oldchar = 0x80i64;
    let mut oldindex: i64 = -1;
    let mut prev = 0x7f;
    while let Some(c) = cps().filter(|&x| x > prev).min() {
        prev = c;
        let curlen = cps().filter(|&x| x < c).count() as i64;
        let mut delta = (curlen + 1) * (i64::from(c) - oldchar);
        // selective_find: index counts characters <= c, pos all characters.
        let mut index: i64 = -1;
        for x in cps() {
            if x == c {
                index += 1;
                delta += index - oldindex;
                let d = (delta - 1) as u64;
                push_varint(out, d, bias);
                bias = adapt(d, points == 0, baselen + points + 1);
                points += 1;
                oldindex = index;
                delta = 0;
            } else if x < c {
                index += 1;
            }
        }
        oldchar = i64::from(c);
    }
}

/// 3.3 Generalized variable-length integer for `delta` at `bias`.
fn push_varint(out: &mut String, delta: u64, bias: u64) {
    let mut n = delta;
    let mut j = 0;
    loop {
        let tt = t(j, bias);
        if n < tt {
            out.push(char::from(DIGITS[n as usize]));
            return;
        }
        out.push(char::from(DIGITS[(tt + (n - tt) % (36 - tt)) as usize]));
        n = (n - tt) / (36 - tt);
        j += 1;
    }
}

/// `bytes.decode("punycode")` with `errors="strict"`; `None` where Python
/// raises `UnicodeError`. The input must be ASCII. The result may contain
/// surrogate code points, exactly as Python's would.
pub(crate) fn decode(text: &str) -> Option<Vec<u32>> {
    debug_assert!(text.is_ascii());
    let (mut base, extended): (Vec<u32>, &[u8]) = match text.rfind('-') {
        None => (Vec::new(), text.as_bytes()),
        Some(pos) => (
            text[..pos].bytes().map(u32::from).collect(),
            &text.as_bytes()[pos + 1..],
        ),
    };
    // 3.2 Insertion sort coding
    let mut ch = 0x80u64;
    let mut pos: u64 = 0; // Python's pos + 1, which starts at -1
    let mut first = true;
    let mut bias = 72;
    let mut extpos = 0;
    while extpos < extended.len() {
        // 3.3 decode_generalized_number
        let mut result = 0u64;
        let mut w = 1u64;
        let mut j = 0;
        let delta = loop {
            let c = *extended.get(extpos)?;
            extpos += 1;
            let digit = match c.to_ascii_uppercase() {
                d @ b'A'..=b'Z' => u64::from(d - b'A'),
                d @ b'0'..=b'9' => u64::from(d) - 22,
                _ => return None,
            };
            let tt = t(j, bias);
            result = result.saturating_add(digit.saturating_mul(w));
            if digit < tt {
                break result;
            }
            w = w.saturating_mul(36 - tt);
            j += 1;
        };
        // Python: pos += delta + 1 (from -1), so this pos is Python's pos.
        let p = pos.saturating_add(delta);
        let len = base.len() as u64 + 1;
        ch = ch.saturating_add(p / len);
        if ch > 0x10FFFF {
            return None;
        }
        let at = (p % len) as usize;
        base.insert(at, ch as u32);
        bias = adapt(delta, first, base.len() as u64);
        first = false;
        pos = at as u64 + 1;
    }
    Some(base)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cps(s: &str) -> Vec<u32> {
        s.chars().map(u32::from).collect()
    }

    #[test]
    fn rfc_examples() {
        assert_eq!(encode(&cps("bücher")), "bcher-kva");
        assert_eq!(encode(&cps("abc")), "abc-");
        assert_eq!(encode(&cps("日本")), "wgv71a");
        assert_eq!(decode("bcher-kva"), Some(cps("bücher")));
        // Python keeps the case of basic code points.
        assert_eq!(decode("BCHER-KVA"), Some(cps("BüCHER")));
        assert_eq!(decode("abc-"), Some(cps("abc")));
        assert_eq!(decode("wgv71a"), Some(cps("日本")));
        // Expected values below come from CPython 3.12.16.
        assert_eq!(decode("a"), Some(vec![0x80]));
        assert_eq!(decode("a!"), None); // invalid extended code point
        assert_eq!(decode("99999999999999"), None); // incomplete
        assert_eq!(decode("99999999a"), None); // beyond U+10FFFF
        assert_eq!(
            decode("zzzzzzzzzzzzzza"),
            Some(vec![0x885e, 0x9ce5, 0x7ba5, 0x9ce9, 0x7cea, 0x7e16])
        );
    }

    /// The previous, phase-by-phase transcription of Python's encoder, kept
    /// as an oracle for the fused single-pass `encode`.
    fn encode_reference(text: &[u32]) -> String {
        let base: String = text
            .iter()
            .filter(|&&c| c < 0x80)
            .map(|&c| char::from(c as u8))
            .collect();
        let mut extended: Vec<u32> = text.iter().copied().filter(|&c| c >= 0x80).collect();
        extended.sort_unstable();
        extended.dedup();
        let mut deltas = Vec::new();
        let mut oldchar = 0x80i64;
        let mut oldindex: i64 = -1;
        for &c in &extended {
            let curlen = text.iter().filter(|&&x| x < c).count() as i64;
            let mut delta = (curlen + 1) * (i64::from(c) - oldchar);
            let mut index: i64 = -1;
            for &x in text {
                if x == c {
                    index += 1;
                    delta += index - oldindex;
                    deltas.push((delta - 1) as u64);
                    oldindex = index;
                    delta = 0;
                } else if x < c {
                    index += 1;
                }
            }
            oldchar = i64::from(c);
        }
        let mut out = Vec::new();
        let mut bias = 72;
        for (points, &delta) in deltas.iter().enumerate() {
            let mut n = delta;
            let mut j = 0;
            loop {
                let tt = t(j, bias);
                if n < tt {
                    out.push(DIGITS[n as usize]);
                    break;
                }
                out.push(DIGITS[(tt + (n - tt) % (36 - tt)) as usize]);
                n = (n - tt) / (36 - tt);
                j += 1;
            }
            bias = adapt(delta, points == 0, base.len() as u64 + points as u64 + 1);
        }
        let extended = String::from_utf8(out).unwrap();
        if base.is_empty() {
            extended
        } else {
            format!("{base}-{extended}")
        }
    }

    #[test]
    fn fused_encode_matches_reference() {
        // xorshift64*; code points drawn from ASCII, Latin, CJK and astral
        // ranges, with repeats, so every phase is exercised.
        let mut s: u64 = 0x9E37_79B9_7F4A_7C15;
        let mut next = || {
            s ^= s >> 12;
            s ^= s << 25;
            s ^= s >> 27;
            s.wrapping_mul(0x2545_F491_4F6C_DD1D)
        };
        let pools: [(u32, u32); 5] = [
            (0x61, 26),
            (0x30, 10),
            (0xC0, 0x180),
            (0x4E00, 64),
            (0x1F600, 40),
        ];
        for _ in 0..20_000 {
            let len = (next() % 24) as usize;
            let text: Vec<u32> = (0..len)
                .map(|_| {
                    let (start, span) = pools[(next() % 5) as usize];
                    start + (next() % u64::from(span)) as u32
                })
                .collect();
            assert_eq!(encode(&text), encode_reference(&text), "{text:x?}");
        }
        assert_eq!(encode::<u32>(&[]), encode_reference(&[]));
    }
}
