//! The homoglyph fuzzer (upstream `Fuzzer._homoglyph`).
//!
//! Upstream merges `glyphs_ascii` with the suffix's IDN table (or
//! `glyphs_unicode`), runs `mix` over the label, then runs `mix` again over
//! every first-pass result and returns the union. Results are sets there, so
//! only membership matters here: the second pass expands each distinct
//! first-pass result once.

use super::fxhash::FxHashSet;
use super::tables::{GLYPHS_ASCII, GLYPHS_BY_SUFFIX, GLYPHS_UNICODE, GlyphTable};

/// The merged glyph table, split by key length. Every upstream key is one or
/// two ASCII characters; `mix` only ever looks up one character or a
/// two-character window, so any other key could never match.
struct Glyphs {
    single: Vec<Vec<&'static str>>,
    pair: Vec<((char, char), Vec<&'static str>)>,
}

impl Glyphs {
    /// `md(glyphs_ascii, glyphs_idn_by_tld.get(tld, glyphs_unicode))`.
    fn for_tld(tld: &str) -> Glyphs {
        let idn = GLYPHS_BY_SUFFIX
            .binary_search_by(|(k, _)| (*k).cmp(tld))
            .map_or(GLYPHS_UNICODE, |i| GLYPHS_BY_SUFFIX[i].1);
        let mut g = Glyphs {
            single: vec![Vec::new(); 128],
            pair: Vec::new(),
        };
        for table in [GLYPHS_ASCII, idn] {
            g.merge(table);
        }
        for v in g.single.iter_mut().chain(g.pair.iter_mut().map(|(_, v)| v)) {
            v.sort_unstable();
            v.dedup();
        }
        g
    }

    fn merge(&mut self, table: GlyphTable) {
        for &(key, values) in table {
            let mut chars = key.chars();
            match (chars.next(), chars.next(), chars.next()) {
                (Some(a), None, None) if a.is_ascii() => {
                    self.single[a as usize].extend_from_slice(values);
                }
                (Some(a), Some(b), None) => {
                    match self.pair.iter_mut().find(|(k, _)| *k == (a, b)) {
                        Some((_, v)) => v.extend_from_slice(values),
                        None => self.pair.push(((a, b), values.to_vec())),
                    }
                }
                _ => {}
            }
        }
    }

    fn single(&self, c: char) -> &[&'static str] {
        self.single.get(c as usize).map_or(&[], Vec::as_slice)
    }

    fn pair(&self, a: char, b: char) -> &[&'static str] {
        self.pair
            .iter()
            .find(|(k, _)| *k == (a, b))
            .map_or(&[], |(_, v)| v.as_slice())
    }
}

/// Upstream `mix(domain)`: every variant is passed to `emit` as
/// `prefix`, replacement, `suffix` byte ranges of `domain`.
fn mix(domain: &str, g: &Glyphs, emit: &mut impl FnMut(&str, &str, &str)) {
    let offs: Vec<usize> = domain
        .char_indices()
        .map(|(i, _)| i)
        .chain(std::iter::once(domain.len()))
        .collect();
    let chars: Vec<char> = domain.chars().collect();
    let n = chars.len();
    for i in 0..n {
        let (pre, suf) = (&domain[..offs[i]], &domain[offs[i + 1]..]);
        for r in g.single(chars[i]) {
            emit(pre, r, suf);
        }
    }
    let mut buf = String::new();
    for i in 0..n.saturating_sub(1) {
        let (a, b) = (chars[i], chars[i + 1]);
        let (pre, suf) = (&domain[..offs[i]], &domain[offs[i + 2]..]);
        // for c in {win[0], win[1], win}: win.replace(c, g)
        for r in g.single(a) {
            buf.clear();
            buf.push_str(r);
            if a == b {
                buf.push_str(r);
            } else {
                buf.push(b);
            }
            emit(pre, &buf, suf);
        }
        if a != b {
            for r in g.single(b) {
                buf.clear();
                buf.push(a);
                buf.push_str(r);
                emit(pre, &buf, suf);
            }
        }
        for r in g.pair(a, b) {
            emit(pre, r, suf);
        }
    }
}

/// Collect the `mix(domain)` results that `keep` accepts into `set`,
/// allocating only for new strings.
fn mix_into(
    domain: &str,
    g: &Glyphs,
    set: &mut FxHashSet<String>,
    buf: &mut String,
    keep: fn(&str) -> bool,
) {
    mix(domain, g, &mut |pre, mid, suf| {
        buf.clear();
        buf.push_str(pre);
        buf.push_str(mid);
        buf.push_str(suf);
        if keep(buf) && !set.contains(buf.as_str()) {
            set.insert(buf.clone());
        }
    });
}

fn any(_: &str) -> bool {
    true
}

/// At most one non-ASCII character: the `fast` cut.
fn light(s: &str) -> bool {
    s.chars().filter(|c| !c.is_ascii()).nth(1).is_none()
}

/// `result1 | result2`, in no particular order. With `fast`, a
/// second-pass result is kept only when it has at most one non-ASCII
/// character (first-pass results are all kept).
///
/// Every glyph key is ASCII, so `mix` never removes a non-ASCII
/// character: a first-pass result that already has two cannot make a
/// light one, and fast mode skips its second pass.
pub(super) fn homoglyph(domain: &str, tld: &str, fast: bool) -> Vec<String> {
    let g = Glyphs::for_tld(tld);
    let mut buf = String::new();
    let mut first = FxHashSet::default();
    mix_into(domain, &g, &mut first, &mut buf, any);
    let mut all = first.clone();
    let keep = if fast { light } else { any };
    for r in first.iter().filter(|r| keep(r)) {
        mix_into(r, &g, &mut all, &mut buf, keep);
    }
    all.into_iter().collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sorted(mut v: Vec<String>) -> Vec<String> {
        v.sort();
        v
    }

    #[test]
    fn window_replace_hits_both_equal_characters() {
        // 'oo' -> '00' through win.replace('o', '0'); plus the single swaps.
        let got = sorted(homoglyph("oo", "uk", false));
        assert!(got.contains(&"00".to_string()));
        assert!(got.contains(&"0o".to_string()));
        assert!(got.contains(&"o0".to_string()));
        // second pass maps '0' back to 'o'
        assert!(got.contains(&"oo".to_string()));
    }

    #[test]
    fn pair_keys_and_idn_tables() {
        // 'rn' -> 'm' is an ASCII pair key; '.uk' has an empty IDN table.
        let got = homoglyph("rn", "uk", false);
        assert!(got.contains(&"m".to_string()));
        assert!(got.iter().all(|s| s.is_ascii()));
        // '.info' allows 'ae' -> 'æ'.
        assert!(homoglyph("ae", "info", false).contains(&"æ".to_string()));
        assert!(!homoglyph("ae", "uk", false).contains(&"æ".to_string()));
    }

    #[test]
    fn fast_cuts_only_heavy_second_pass_results() {
        // '.info' maps 'a' to several non-ASCII glyphs; the first pass
        // over "aaa" has two-glyph windows ('aa' -> 'áá'), which fast mode
        // keeps, and the second pass has many heavier results it drops.
        let normal: FxHashSet<String> = homoglyph("aaa", "info", false).into_iter().collect();
        let fast: FxHashSet<String> = homoglyph("aaa", "info", true).into_iter().collect();
        assert!(fast.is_subset(&normal));
        assert!(fast.len() < normal.len());
        let mut first = FxHashSet::default();
        mix_into(
            "aaa",
            &Glyphs::for_tld("info"),
            &mut first,
            &mut String::new(),
            any,
        );
        for r in &normal {
            assert_eq!(fast.contains(r), first.contains(r) || light(r), "{r}");
        }
        assert!(light("abc") && light("ábc") && !light("ábć"));
    }
}
