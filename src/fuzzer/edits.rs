//! The edit-based fuzzers (upstream `Fuzzer._addition` .. `._vowel_swap`).
//!
//! Each function works on the Unicode label as `&[char]` and returns the
//! edited labels. Duplicates may be returned; `Fuzzer::generate` dedups.

use super::tables::{CYRILLIC, KEYBOARDS};

fn s(c: &[char]) -> String {
    c.iter().collect()
}

fn splice(d: &[char], pre_end: usize, mid: &str, suf_start: usize) -> String {
    let mut out = s(&d[..pre_end]);
    out.push_str(mid);
    out.push_str(&s(&d[suf_start..]));
    out
}

fn keys(layout: usize, c: char) -> &'static str {
    KEYBOARDS[layout]
        .iter()
        .find(|(k, _)| *k == c)
        .map_or("", |(_, v)| v)
}

pub(super) fn bitsquatting(d: &[char]) -> Vec<String> {
    let mut out = Vec::new();
    for (i, &c) in d.iter().enumerate() {
        for shift in 0..8 {
            let Some(b) = char::from_u32((c as u32) ^ (1 << shift)) else {
                continue;
            };
            if b.is_ascii_lowercase() || b.is_ascii_digit() || b == '-' {
                out.push(splice(d, i, &b.to_string(), i + 1));
            }
        }
    }
    out
}

pub(super) fn cyrillic(d: &[char]) -> Vec<String> {
    let mapped: Vec<char> = d
        .iter()
        .map(|&c| {
            CYRILLIC
                .iter()
                .find(|(l, _)| *l == c)
                .map_or(c, |(_, r)| *r)
        })
        .collect();
    if mapped.iter().zip(d).any(|(a, b)| a == b) {
        return Vec::new();
    }
    vec![s(&mapped)]
}

pub(super) fn hyphenation(d: &[char]) -> Vec<String> {
    (1..d.len()).map(|i| splice(d, i, "-", i)).collect()
}

pub(super) fn insertion(d: &[char]) -> Vec<String> {
    let mut out = Vec::new();
    for i in 0..d.len().saturating_sub(1) {
        let orig = d[i];
        for layout in 0..KEYBOARDS.len() {
            for c in keys(layout, orig).chars() {
                out.push(format!("{}{c}{orig}{}", s(&d[..i]), s(&d[i + 1..])));
                out.push(format!("{}{orig}{c}{}", s(&d[..i]), s(&d[i + 1..])));
            }
        }
    }
    out
}

pub(super) fn omission(d: &[char]) -> Vec<String> {
    (0..d.len()).map(|i| splice(d, i, "", i + 1)).collect()
}

pub(super) fn repetition(d: &[char]) -> Vec<String> {
    d.iter()
        .enumerate()
        .map(|(i, c)| splice(d, i, &c.to_string(), i))
        .collect()
}

pub(super) fn replacement(d: &[char]) -> Vec<String> {
    let mut out = Vec::new();
    for (i, &c) in d.iter().enumerate() {
        for layout in 0..KEYBOARDS.len() {
            for r in keys(layout, c).chars() {
                out.push(splice(d, i, &r.to_string(), i + 1));
            }
        }
    }
    out
}

pub(super) fn subdomain(d: &[char]) -> Vec<String> {
    let mut out = Vec::new();
    for i in 1..d.len().saturating_sub(1) {
        if !matches!(d[i], '-' | '.') && !matches!(d[i - 1], '-' | '.') {
            out.push(splice(d, i, ".", i));
        }
    }
    out
}

pub(super) fn transposition(d: &[char]) -> Vec<String> {
    (0..d.len().saturating_sub(1))
        .map(|i| {
            let mut v = d.to_vec();
            v.swap(i, i + 1);
            s(&v)
        })
        .collect()
}

pub(super) fn vowel_swap(d: &[char]) -> Vec<String> {
    const VOWELS: [char; 5] = ['a', 'e', 'i', 'o', 'u'];
    let mut out = Vec::new();
    for (i, c) in d.iter().enumerate() {
        if VOWELS.contains(c) {
            for v in VOWELS {
                out.push(splice(d, i, &v.to_string(), i + 1));
            }
        }
    }
    out
}

pub(super) fn plural(d: &[char]) -> Vec<String> {
    let mut out = Vec::new();
    for i in 2..d.len().saturating_sub(2) {
        let suffix = if matches!(d[i], 's' | 'x' | 'z') {
            "es"
        } else {
            "s"
        };
        out.push(splice(d, i + 1, suffix, i + 1));
    }
    out
}

pub(super) fn addition(d: &[char]) -> Vec<String> {
    let mut out = Vec::new();
    let chars: Vec<char> = ('0'..='9').chain('a'..='z').collect();
    let whole = s(d);
    if whole.contains('-') {
        let parts: Vec<&str> = whole.split('-').collect();
        for &c in &chars {
            for p in 1..parts.len() {
                out.push(format!(
                    "{}{c}-{}",
                    parts[..p].join("-"),
                    parts[p..].join("-")
                ));
            }
        }
    }
    for c in chars {
        out.push(format!("{whole}{c}"));
    }
    out
}
