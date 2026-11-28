use super::{Mode, Rules, changed, tables};
use crate::Result;
use std::collections::{BTreeMap, BTreeSet};

pub(super) fn edits(
    label: &str,
    alternates: &BTreeSet<String>,
    rules: &mut Rules<'_, impl FnMut(Mode, &str, String) -> Result<()>>,
) -> Result<()> {
    let letters: Vec<_> = label.chars().collect();
    if rules.enabled(Mode::Bitsquatting) {
        for (index, letter) in letters.iter().copied().enumerate() {
            for bit in 0..8 {
                let swapped = u32::from(letter) ^ (1 << bit);
                if let Some(value) = char::from_u32(swapped)
                    && (value.is_ascii_lowercase() || value.is_ascii_digit() || value == '-')
                {
                    rules.propose(Mode::Bitsquatting, || {
                        changed(&letters[..index], [value], &letters[index + 1..])
                    })?;
                }
            }
        }
    }

    if rules.enabled(Mode::Cyrillic) && letters.iter().all(|&letter| cyrillic(letter).is_some()) {
        rules.propose(Mode::Cyrillic, || {
            letters
                .iter()
                .filter_map(|&letter| cyrillic(letter))
                .collect()
        })?;
    }

    if rules.enabled(Mode::Homoglyph) {
        homoglyph(label, rules)?;
    }

    if rules.enabled(Mode::Insertion) || rules.enabled(Mode::Replacement) {
        for (index, &letter) in letters.iter().enumerate() {
            let left = &letters[..index];
            let right = &letters[index + 1..];
            for board in tables::KEYBOARDS {
                if let Some((_, nearby)) = board.iter().find(|(key, _)| *key == letter) {
                    for neighbor in nearby.chars() {
                        if !right.is_empty() {
                            rules.propose(Mode::Insertion, || {
                                changed(left, [neighbor, letter], right)
                            })?;
                            rules.propose(Mode::Insertion, || {
                                changed(left, [letter, neighbor], right)
                            })?;
                        }
                        rules.propose(Mode::Replacement, || changed(left, [neighbor], right))?;
                    }
                }
            }
        }
    }

    let suffix = rules.suffix;
    for alternate in alternates {
        if alternate != suffix {
            rules.propose_at(Mode::TldSwap, alternate, || label.to_owned())?;
        }
    }
    if let Some((prefix, remainder)) = suffix.split_once('.') {
        let last_label = remainder.rsplit('.').next().unwrap_or(remainder);
        rules.propose_at(Mode::Various, last_label, || label.to_owned())?;
        rules.propose_at(Mode::Various, remainder, || format!("{label}{prefix}"))?;
    } else {
        rules.propose(Mode::Various, || format!("{label}{suffix}"))?;
        if suffix != "com" {
            rules.propose_at(Mode::Various, "com", || format!("{label}-{suffix}"))?;
            rules.propose_at(Mode::Various, "com", || format!("{label}{suffix}"))?;
        }
    }
    let subdomain = rules.subdomain;
    if !subdomain.is_empty() && rules.enabled(Mode::Various) {
        rules.propose_joined(|| format!("{subdomain}{label}"))?;
        rules.propose_joined(|| format!("{}{label}", subdomain.replace('.', "")))?;
        rules.propose_joined(|| format!("{subdomain}-{label}"))?;
        rules.propose_joined(|| format!("{}-{label}", subdomain.replace('.', "-")))?;
    }
    Ok(())
}

fn cyrillic(letter: char) -> Option<char> {
    tables::CYRILLIC
        .iter()
        .find_map(|&(from, to)| (from == letter).then_some(to))
}

type Glyphs = BTreeMap<&'static str, BTreeSet<&'static str>>;

fn glyphs_for_suffix(suffix: &str) -> Glyphs {
    let localized = tables::GLYPHS_BY_SUFFIX
        .iter()
        .find_map(|&(key, glyphs)| (key == suffix).then_some(glyphs))
        .unwrap_or(tables::GLYPHS_UNICODE);
    let mut glyphs = Glyphs::new();
    for &(key, alternatives) in tables::GLYPHS_ASCII.iter().chain(localized) {
        glyphs.entry(key).or_default().extend(alternatives);
    }
    glyphs
}

fn homoglyph(
    label: &str,
    rules: &mut Rules<'_, impl FnMut(Mode, &str, String) -> Result<()>>,
) -> Result<()> {
    let glyphs = glyphs_for_suffix(rules.suffix);
    let mut first = BTreeSet::new();
    substitutions(label, &glyphs, |substitution| {
        rules.charge()?;
        first.insert(substitution.apply());
        Ok(())
    })?;

    // First-pass entries were already charged before construction. Move them
    // into the collector after using each entry as the second-pass input.
    for variant in first {
        substitutions(&variant, &glyphs, |substitution| {
            rules.propose(Mode::Homoglyph, || substitution.apply())
        })?;
        rules.emit_with_subdomain(Mode::Homoglyph, rules.suffix, variant)?;
    }
    Ok(())
}

struct Substitution<'a> {
    left: &'a str,
    window: &'a str,
    right: &'a str,
    needle: &'a str,
    alternative: &'static str,
}

impl Substitution<'_> {
    fn apply(self) -> String {
        let mut next = String::from(self.left);
        let mut parts = self.window.split(self.needle);
        if let Some(first) = parts.next() {
            next.push_str(first);
        }
        for part in parts {
            next.push_str(self.alternative);
            next.push_str(part);
        }
        next.push_str(self.right);
        next
    }
}

fn substitutions(
    label: &str,
    glyphs: &Glyphs,
    mut emit: impl FnMut(Substitution<'_>) -> Result<()>,
) -> Result<()> {
    let offsets: Vec<_> = label
        .char_indices()
        .map(|(index, _)| index)
        .chain([label.len()])
        .collect();
    for positions in offsets.windows(2) {
        let start = positions[0];
        let end = positions[1];
        let letter = &label[start..end];
        for &alternative in glyphs.get(letter).into_iter().flatten() {
            emit(Substitution {
                left: &label[..start],
                window: letter,
                right: &label[end..],
                needle: letter,
                alternative,
            })?;
        }
    }
    for positions in offsets.windows(3) {
        let start = positions[0];
        let middle = positions[1];
        let end = positions[2];
        let left = &label[start..middle];
        let right = &label[middle..end];
        let window = &label[start..end];
        for needle in [Some(left), (left != right).then_some(right), Some(window)]
            .into_iter()
            .flatten()
        {
            for &alternative in glyphs.get(needle).into_iter().flatten() {
                emit(Substitution {
                    left: &label[..start],
                    window,
                    right: &label[end..],
                    needle,
                    alternative,
                })?;
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn explicit_empty_localized_glyph_table_keeps_ascii_only() {
        assert!(
            glyphs_for_suffix("co.uk")
                .values()
                .flatten()
                .all(|glyph| glyph.is_ascii())
        );
        assert!(
            glyphs_for_suffix("test")
                .values()
                .flatten()
                .any(|glyph| !glyph.is_ascii())
        );
    }
}
