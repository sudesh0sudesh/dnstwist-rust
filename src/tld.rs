// This file is a port of the Python `tld` package (Artur Barseghyan) and is
// licensed under the Mozilla Public License 1.1 (one of tld's license
// options: MPL-1.1 OR GPL-2.0-only OR LGPL-2.1-or-later); the rest of the
// crate is Apache-2.0.
//
// The contents of this file are subject to the Mozilla Public License
// Version 1.1 (the "License"); you may not use this file except in
// compliance with the License. You may obtain a copy of the License at
// http://www.mozilla.org/MPL/
//
// Software distributed under the License is distributed on an "AS IS"
// basis, WITHOUT WARRANTY OF ANY KIND, either express or implied. See the
// License for the specific language governing rights and limitations
// under the License.
//
// The Original Code is tld.
//
// The Initial Developer of the Original Code is Artur Barseghyan.
// Portions created by Artur Barseghyan are Copyright (C) 2013-2026
// Artur Barseghyan. All Rights Reserved.
//
// Contributor(s): the dnstwist-rust contributors (Rust port, 2026).

//! Public-suffix based domain splitting.
//!
//! Port of the Python `tld` 0.13.2 package (`Trie`, `MozillaTLDSourceParser`,
//! `process_url`, `get_tld`) together with upstream dnstwist's `domain_tld`.
//! Unlike the rest of the crate, this module is licensed under MPL-1.1 (see
//! the header of `src/tld.rs`).

use crate::py;
use std::collections::HashMap;
use std::sync::OnceLock;

const EMBEDDED: &str = include_str!("tld/effective_tld_names.dat.txt");

#[derive(Clone, Debug, Default)]
struct Node {
    children: Option<HashMap<String, Node>>,
    exception: Option<String>,
    leaf: bool,
    /// A rule from the PSL's ICANN section ends here (not part of the
    /// Python port: splitting never reads it).
    icann: bool,
    /// An ICANN rule ends at or below this node.
    icann_below: bool,
}

/// Reversed-label trie of public suffix rules.
#[derive(Clone, Debug, Default)]
pub struct SuffixList {
    root: Node,
}

/// Result of splitting a host into subdomain, domain and suffix.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DomainParts {
    /// Labels left of the registrable domain, joined with `.` (may be empty).
    pub subdomain: String,
    /// The registrable label.
    pub domain: String,
    /// The public suffix, joined with `.`.
    pub tld: String,
}

impl SuffixList {
    /// The list embedded in the binary, built once.
    pub fn embedded() -> &'static SuffixList {
        static LIST: OnceLock<SuffixList> = OnceLock::new();
        LIST.get_or_init(|| SuffixList::parse(EMBEDDED))
    }

    /// Parse Public Suffix List text, as `MozillaTLDSourceParser.get_tld_names`
    /// does (private rules included).
    ///
    /// Rules between the `===BEGIN ICANN DOMAINS===` and
    /// `===END ICANN DOMAINS===` comment lines are also remembered as ICANN
    /// rules, for [`SuffixList::is_icann_tld`] and
    /// [`SuffixList::is_icann_suffix`]. Splitting hosts ignores that.
    pub fn parse(text: &str) -> SuffixList {
        let mut list = SuffixList::default();
        let mut icann = false;
        for raw in py::lines(text) {
            if raw.starts_with("//") {
                if raw.contains("===BEGIN ICANN DOMAINS===") {
                    icann = true;
                } else if raw.contains("===END ICANN DOMAINS===") {
                    icann = false;
                }
            }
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
            list.add(py::strip(line), icann);
        }
        list
    }

    fn add(&mut self, rule: &str, icann: bool) {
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
            node.icann_below |= icann;
        }
        node.leaf = true;
        node.icann |= icann;
    }

    /// True when `label` is a top-level domain of the list's ICANN section:
    /// the last label of an ICANN rule, wildcard rules (`*.ck`) included.
    /// Compared case-insensitively; IDN TLDs match in the forms the list
    /// stores them (the embedded list: both `xn--fiqs8s` and `中国`).
    /// A name with a dot is never a TLD.
    pub fn is_icann_tld(&self, label: &str) -> bool {
        if label.is_empty() || label.contains('.') {
            return false;
        }
        self.root
            .children
            .as_ref()
            .and_then(|c| c.get(py::py_lower(label).as_str()))
            .is_some_and(|n| n.icann_below)
    }

    /// True when `suffix` is a public suffix under the list's ICANN rules:
    /// it matches an ICANN rule exactly or through a wildcard, and no
    /// exception rule removes it. As in the PSL algorithm and the trie
    /// [`domain_tld`] uses, the parent of an exception (`ck` for
    /// `!www.ck`) is a suffix. Compared case-insensitively.
    pub fn is_icann_suffix(&self, suffix: &str) -> bool {
        fn walk(node: &Node, labels: &[&str]) -> bool {
            let Some((last, rest)) = labels.split_last() else {
                return node.icann;
            };
            if node.exception.as_deref() == Some(*last) {
                return false;
            }
            let Some(children) = node.children.as_ref() else {
                return false;
            };
            [children.get(*last), children.get("*")]
                .into_iter()
                .flatten()
                .any(|child| walk(child, rest))
        }
        let suffix = py::py_lower(suffix);
        let labels: Vec<&str> = suffix.split('.').collect();
        !labels.iter().any(|l| l.is_empty()) && walk(&self.root, &labels)
    }

    /// Port of `process_url` + `get_tld(as_object=True)` + `parse_tld`, for a
    /// bare host. Returns `(tld, domain, subdomain)`, or `None` when no rule
    /// matches.
    pub(crate) fn parse_tld(&self, host: &str) -> Option<(String, String, String)> {
        // urlsplit(...).hostname is lowercased and must be non-empty.
        let host = py::py_lower(host);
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

/// [`SuffixList::is_icann_tld`] on the embedded list.
pub fn is_icann_tld(label: &str) -> bool {
    SuffixList::embedded().is_icann_tld(label)
}

/// [`SuffixList::is_icann_suffix`] on the embedded list.
pub fn is_icann_suffix(suffix: &str) -> bool {
    SuffixList::embedded().is_icann_suffix(suffix)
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
