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

    pub(crate) fn from_target(input: &str) -> Result<Self> {
        if !input.contains(['/', ':', '?', '#', '@']) {
            return Self::parse(input);
        }
        if input.len() > 8192
            || input.trim() != input
            || input.contains(char::is_control)
            || input.contains('\\')
        {
            return Err("invalid HTTP or HTTPS URL".into());
        }
        let explicit = input
            .split_once("://")
            .filter(|(prefix, _)| !prefix.contains(['/', '?', '#', '@']));
        let authority = explicit
            .map_or(input, |(_, rest)| rest)
            .split(['/', '?', '#'])
            .next()
            .unwrap_or_default();
        if authority.is_empty() || authority.contains(char::is_whitespace) {
            return Err("target URL must have a DNS hostname".into());
        }
        let url = if explicit.is_some() {
            url::Url::parse(input)
        } else {
            url::Url::parse(&format!("http://{input}"))
        }
        .map_err(|_| "invalid HTTP or HTTPS URL")?;
        if !matches!(url.scheme(), "http" | "https") {
            return Err("target URL must use HTTP or HTTPS".into());
        }
        match url.host() {
            Some(url::Host::Domain(host)) => Self::parse(host),
            _ => Err("target URL must have a DNS hostname".into()),
        }
    }

    pub(crate) fn registrable_domain(&self) -> Result<Self> {
        self.suffix()
            .and_then(|_| psl::domain_str(self.as_str()))
            .map(|domain| Self(domain.to_owned()))
            .ok_or_else(|| {
                "target must have a registrable domain under a known public suffix".into()
            })
    }

    pub(crate) fn python_scope(&self) -> Result<Self> {
        if self.0.rsplit('.').next().is_some_and(|tld| tld.len() < 2) {
            return Err("invalid DNS name".into());
        }
        let end_of_label = self.0.len() - self.python_suffix().len() - 1;
        let start = self.0[..end_of_label].rfind('.').map_or(0, |dot| dot + 1);
        Ok(Self(self.0[start..].to_owned()))
    }

    pub(crate) fn python_suffix(&self) -> &str {
        let (prefix, tld) = self
            .0
            .rsplit_once('.')
            .expect("DNS name has multiple labels");
        // The pinned Python reference uses this split without the optional tld package.
        if let Some((_, label)) = prefix.rsplit_once('.')
            && matches!(
                label,
                "org"
                    | "com"
                    | "net"
                    | "gov"
                    | "edu"
                    | "co"
                    | "mil"
                    | "nom"
                    | "ac"
                    | "info"
                    | "biz"
                    | "ne"
            )
        {
            &self.0[prefix.len() - label.len()..]
        } else {
            tld
        }
    }

    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }

    pub(crate) fn suffix(&self) -> Option<&str> {
        let suffix = psl::suffix(self.0.as_bytes()).filter(psl::Suffix::is_known)?;
        std::str::from_utf8(suffix.as_bytes()).ok()
    }
}

pub(crate) fn public_suffix(input: &str) -> Result<Option<String>> {
    let invalid = "invalid public suffix dictionary entry";
    if input.is_empty() || input.len() > 1024 {
        return Err(invalid.into());
    }
    let canonical = idna::domain_to_ascii_strict(input).map_err(|_| invalid)?;
    if canonical
        .split('.')
        .any(|label| label.is_empty() || label.starts_with('-') || label.ends_with('-'))
    {
        return Err(invalid.into());
    }
    let suffix = psl::suffix(canonical.as_bytes()).ok_or(invalid)?;
    match suffix.typ() {
        Some(psl::Type::Icann) if suffix.as_bytes() == canonical.as_bytes() => Ok(Some(canonical)),
        None if !canonical.contains('.') && canonical.len() >= 2 => Ok(None),
        _ => Err(invalid.into()),
    }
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

    #[test]
    fn target_extracts_a_dns_host_from_an_unambiguous_http_url() {
        for input in [
            "https://user:pass@X.Y.Example.com:443/path?q=1",
            "x.y.example.com:443/path?redirect=https://example.net",
        ] {
            let target = Name::from_target(input).unwrap();
            assert_eq!(target.as_str(), "x.y.example.com");
            assert_eq!(target.registrable_domain().unwrap().as_str(), "example.com");
        }
        for input in [
            "https://x.y.example.com\\@example.net",
            "https:////x.y.example.com",
            "///x.y.example.com",
            "https:// x.y.example.com",
            "file://x.y.example.com",
            "https://127.0.0.1",
        ] {
            assert!(Name::from_target(input).is_err(), "{input}");
        }
    }
}
