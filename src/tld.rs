//! Public-suffix based domain splitting.
//!
//! Port of the Python `tld` 0.13.2 package (`Trie`, `MozillaTLDSourceParser`,
//! `process_url`, `get_tld`) together with upstream dnstwist's `domain_tld`.

use std::collections::HashMap;
use std::sync::OnceLock;

const EMBEDDED: &str = include_str!("tld/effective_tld_names.dat.txt");

#[derive(Debug, Default)]
struct Node {
    children: Option<HashMap<String, Node>>,
    exception: Option<String>,
    leaf: bool,
}

/// Reversed-label trie of public suffix rules.
#[derive(Debug, Default)]
pub struct SuffixList {
    root: Node,
}

/// Result of splitting a host into subdomain, domain and suffix.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DomainParts {
    pub subdomain: String,
    pub domain: String,
    pub tld: String,
}

impl SuffixList {
    /// The list embedded in the binary, built once.
    pub fn embedded() -> &'static SuffixList {
        static LIST: OnceLock<SuffixList> = OnceLock::new();
        LIST.get_or_init(|| SuffixList::parse(EMBEDDED))
    }

    /// Mirrors `MozillaTLDSourceParser.get_tld_names` (private rules included).
    pub fn parse(text: &str) -> SuffixList {
        let mut list = SuffixList::default();
        for raw in py_lines(text) {
            let mut line = raw;
            if raw.contains("// xn--") {
                // Python: line.split()[1]; always present after "// xn--".
                match raw.split_whitespace().nth(1) {
                    Some(tok) => line = tok,
                    None => continue,
                }
            }
            match line.chars().next() {
                None | Some('/') | Some('\n') => continue,
                _ => {}
            }
            // Python str.strip() also strips \x1c-\x1f.
            list.add(
                line.trim_matches(|c: char| c.is_whitespace() || ('\x1c'..='\x1f').contains(&c)),
            );
        }
        list
    }

    fn add(&mut self, rule: &str) {
        let mut node = &mut self.root;
        for part in rule.split('.').rev() {
            if let Some(exc) = part.strip_prefix('!') {
                node.exception = Some(exc.to_string());
                break;
            }
            node = node
                .children
                .get_or_insert_with(HashMap::new)
                .entry(part.to_string())
                .or_default();
        }
        node.leaf = true;
    }

    /// Port of `process_url` + `get_tld(as_object=True)` + `parse_tld`, for a
    /// bare host. Returns `(tld, domain, subdomain)`, or `None` when no rule
    /// matches.
    pub fn parse_tld(&self, host: &str) -> Option<(String, String, String)> {
        // urlsplit(...).hostname is lowercased and must be non-empty.
        let host = host.to_lowercase();
        if host.is_empty() {
            return None;
        }
        let name = host.trim_end_matches('.');
        let parts: Vec<&str> = name.split('.').collect();
        let n = parts.len();

        let mut node = &self.root;
        let mut current = 0;
        let mut tld_length = 0;
        let mut matched = false;
        for part in parts.iter().rev() {
            let Some(children) = node.children.as_ref() else {
                break;
            };
            if node.exception.as_deref() == Some(*part) {
                break;
            }
            let Some(child) = children.get(*part).or_else(|| children.get("*")) else {
                break;
            };
            current += 1;
            node = child;
            if node.leaf {
                tld_length = current;
                matched = true;
            }
        }
        if !matched {
            return None;
        }

        if n == tld_length {
            // hostname = tld
            return Some((host.clone(), host.clone(), String::new()));
        }
        let non_zero_i = std::cmp::max(1, n - tld_length);
        let subdomain = parts[..non_zero_i - 1].join(".");
        let mut domain = parts[non_zero_i - 1..non_zero_i].join(".");
        let tld = parts[non_zero_i..].join(".");
        // tld.result.Result.__init__: domain if domain != "" else tld
        if domain.is_empty() {
            domain = tld.clone();
        }
        Some((tld, domain, subdomain))
    }
}

/// Python `str.splitlines(keepends=True)`, which is how iterating a
/// `codecs.open` file splits lines (\n, \r, \r\n, \v, \f, \x1c-\x1e, \x85,
/// \u2028, \u2029).
pub(crate) fn py_lines(text: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut start = 0;
    let mut iter = text.char_indices().peekable();
    while let Some((i, c)) = iter.next() {
        let mut end = i + c.len_utf8();
        match c {
            '\r' => {
                if let Some(&(_, '\n')) = iter.peek() {
                    iter.next();
                    end += 1;
                }
            }
            '\n' | '\x0b' | '\x0c' | '\x1c' | '\x1d' | '\x1e' | '\u{85}' | '\u{2028}'
            | '\u{2029}' => {}
            _ => continue,
        }
        out.push(&text[start..end]);
        start = end;
    }
    if start < text.len() {
        out.push(&text[start..]);
    }
    out
}

/// Split a bare host (no scheme, credentials or port) using the embedded list.
pub fn domain_tld(domain: &str) -> DomainParts {
    domain_tld_with(SuffixList::embedded(), domain)
}

/// Split a bare host (no scheme, credentials or port) using `list`.
pub fn domain_tld_with(list: &SuffixList, domain: &str) -> DomainParts {
    if let Some((tld, dom, sub)) = list.parse_tld(domain) {
        return DomainParts {
            subdomain: sub,
            domain: dom,
            tld,
        };
    }
    // Fallback: domain.rsplit('.', 2), left-padded with empty strings.
    let mut parts: Vec<&str> = domain.rsplitn(3, '.').collect();
    parts.reverse();
    while parts.len() < 3 {
        parts.insert(0, "");
    }
    DomainParts {
        subdomain: parts[0].to_string(),
        domain: parts[1].to_string(),
        tld: parts[2].to_string(),
    }
}
