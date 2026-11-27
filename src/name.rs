use crate::Result;

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Name(String);

impl Name {
    pub(crate) fn parse(input: &str) -> Result<Self> {
        if input.is_empty() || input.len() > 1024 {
            return Err("invalid DNS name".into());
        }
        let input = input
            .strip_suffix(['.', '\u{3002}', '\u{ff0e}', '\u{ff61}'])
            .unwrap_or(input);
        let ascii = idna::domain_to_ascii_strict(input).map_err(|_| "invalid DNS name")?;
        if !ascii.contains('.')
            || ascii.len() > 253
            || ascii
                .bytes()
                .all(|byte| byte.is_ascii_digit() || byte == b'.')
            || ascii.split('.').any(|label| {
                label.is_empty()
                    || label.len() > 63
                    || label.starts_with('-')
                    || label.ends_with('-')
                    || !label
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
            })
        {
            return Err("invalid DNS name".into());
        }
        Ok(Self(ascii))
    }

    pub(crate) fn registrable(input: &str) -> Result<Self> {
        let name = Self::parse(input)?;
        if name.suffix().is_none() || psl::domain_str(name.as_str()) != Some(name.as_str()) {
            return Err("scope must be a registrable domain under a known public suffix".into());
        }
        Ok(name)
    }

    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }

    pub(crate) fn suffix(&self) -> Option<&str> {
        let suffix = psl::suffix(self.0.as_bytes()).filter(psl::Suffix::is_known)?;
        std::str::from_utf8(suffix.as_bytes()).ok()
    }
}

pub(crate) fn public_suffix(input: &str) -> Option<String> {
    if input.is_empty() || input.len() > 1024 {
        return None;
    }
    let canonical = idna::domain_to_ascii_strict(input).ok()?;
    if canonical.split('.').any(str::is_empty) {
        return None;
    }
    let suffix = psl::suffix(canonical.as_bytes())?;
    (suffix.typ() == Some(psl::Type::Icann) && suffix.as_bytes() == canonical.as_bytes())
        .then_some(canonical)
}

#[cfg(test)]
mod tests {
    use super::Name;

    #[test]
    fn scope_requires_canonical_registrable_name() {
        assert!(
            Name::registrable("CAFÉ.Example.ORG").is_err(),
            "a subordinate name is not a scope"
        );
        assert_eq!(
            Name::registrable("CAFÉ.org.").unwrap().as_str(),
            "xn--caf-dma.org"
        );
        assert_eq!(
            Name::registrable("ExAmPlE.GITHUB.io").unwrap().as_str(),
            "example.github.io"
        );
        for invalid in ["github.io", "example.test", "www.example.org"] {
            assert!(Name::registrable(invalid).is_err(), "{invalid}");
        }
    }

    #[test]
    fn hostnames_have_strict_label_boundaries() {
        for invalid in [
            "https://example.org",
            "127.0.0.1",
            "a..example.org",
            "a_b.example.org",
            ".example.org",
            "example.org..",
            " example.org",
            "-example.org",
        ] {
            assert!(Name::parse(invalid).is_err(), "{invalid}");
        }
        assert!(Name::parse(&format!("{}.org", "a".repeat(63))).is_ok());
        assert!(Name::parse(&format!("{}.org", "a".repeat(64))).is_err());
        let label = "a".repeat(63);
        assert!(Name::parse(&[label.as_str(); 4].join(".")).is_err());
    }

    #[test]
    fn accepts_one_idna_root_separator_in_each_form() {
        let expected = Name::registrable("café.org.").unwrap();
        for separator in ['\u{3002}', '\u{ff0e}', '\u{ff61}'] {
            assert_eq!(
                Name::registrable(&format!("café.org{separator}")).unwrap(),
                expected
            );
            assert!(Name::registrable(&format!("café.org.{separator}")).is_err());
        }
    }
}
