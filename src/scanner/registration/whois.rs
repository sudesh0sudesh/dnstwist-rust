//! Port of upstream's `Whois` class (L193-271).
//!
//! # Query
//!
//! `query(name, server)` picks `server`, else the server cached for the
//! name's public suffix, else `whois.iana.org`; connects to port 43 with a
//! 2.0 s timeout, sends `name\r\n` and reads until the server closes. The
//! reply is decoded as UTF-8 with bad bytes dropped. A `refer:` line sends
//! the same query to the server it names. A server that answered (and is
//! not IANA) is remembered for the suffix, as upstream's `whois_tld` does;
//! here the cache belongs to one [`Registration`](super::Registration)
//! instead of the class (deviation 7).
//!
//! As upstream: a timeout gives an empty reply, any other connection
//! failure fails the lookup (upstream raises and `run()` skips the
//! domain). Both end in no registrar and no date. Python also maps a name
//! resolution failure to an empty reply; that is not told apart here
//! because the outcome is the same.
//!
//! # Deviations
//!
//! - **7:** referrals are followed at most 8 times. A ninth `refer:` fails
//!   the lookup, as upstream's unbounded recursion ends in `RecursionError`.
//! - **21 (ruling R11):** every connection, to referral servers named by
//!   the (attacker-influenced) reply too, goes through the guarded
//!   `net::connect`: first IPv4 address only, non-public targets refused.
//! - **4:** one exchange never takes longer than 4 x 2.0 s, and at most
//!   the first 1 MiB of a reply is read (the rest is dropped and the
//!   connection closed; upstream reads it all), so a hostile server can
//!   hold neither a worker nor memory.
//!
//! # Extraction
//!
//! `_extract`: drop the lines that start with `%`, strip the others, join
//! them with `\r\n`, then take the first match of
//!
//! ```text
//! [\r\n]registrar[ .]*:\s+(?:name:\s)?(?P<registrar>[^\r\n]+)
//! [\r\n](?:created(?: on)?|creation date|registered(?: on)?)[ .]*:\s+(?P<creation_date>[^\r\n]+)
//! ```
//!
//! (`IGNORECASE`), by an exact hand port of those two patterns with the
//! regex engine's backtracking order. The first line can never match: the
//! patterns need a line break before the key. The date goes through
//! [`brute_datetime`](super::strptime::brute_datetime).

use super::strptime::{PyDateTime, brute_datetime, ci_eq};
use crate::py::{decode_ignore, is_space, splitlines, strip};
use crate::scanner::CancelToken;
use crate::scanner::banner::{recv_once, send_all};
use crate::scanner::net::{self, WaitError};
use crate::scanner::options::TestHooks;
use crate::tld::{SuffixList, domain_tld_with};
use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// `Whois.WHOIS_IANA`.
pub(crate) const WHOIS_IANA: &str = "whois.iana.org";
/// `Whois.TIMEOUT`.
const TIMEOUT: Duration = Duration::from_secs(2);
/// Referrals followed at most (deviation 7).
pub(crate) const MAX_REFERRALS: usize = 8;
/// The most of a reply that is read (deviation 4).
pub(crate) const MAX_REPLY: usize = 1024 * 1024;
/// `sock.recv(4096)`.
const RECV: usize = 4096;

/// `Whois.WHOIS_TLD`.
const WHOIS_TLD: [(&str, &str); 16] = [
    ("com", "whois.verisign-grs.com"),
    ("net", "whois.verisign-grs.com"),
    ("org", "whois.pir.org"),
    ("info", "whois.afilias.net"),
    ("pl", "whois.dns.pl"),
    ("us", "whois.nic.us"),
    ("co", "whois.nic.co"),
    ("cn", "whois.cnnic.cn"),
    ("ru", "whois.tcinet.ru"),
    ("in", "whois.registry.in"),
    ("eu", "whois.eu"),
    ("uk", "whois.nic.uk"),
    ("de", "whois.denic.de"),
    ("nl", "whois.domain-registry.nl"),
    ("br", "whois.registro.br"),
    ("jp", "whois.jprs.jp"),
];

/// Why a WHOIS lookup produced nothing.
#[derive(Debug)]
pub(crate) enum WhoisError {
    /// The cancel token fired.
    Cancelled,
    /// What upstream raises out of `query` (and `run()` passes to
    /// `_debug`): a connection error, or too many referrals.
    Failed(String),
}

/// One run's WHOIS client: upstream's `Whois` with its own server cache.
pub(crate) struct WhoisClient {
    /// `whois_tld`: upstream's table plus the servers learnt by referral.
    whois_tld: Mutex<HashMap<String, String>>,
    hooks: TestHooks,
    allow_private: bool,
}

impl WhoisClient {
    pub(crate) fn new(hooks: TestHooks, allow_private: bool) -> WhoisClient {
        WhoisClient {
            whois_tld: Mutex::new(
                WHOIS_TLD
                    .iter()
                    .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
                    .collect(),
            ),
            hooks,
            allow_private,
        }
    }

    /// Deviation 21 opt-out.
    pub(crate) fn set_allow_private(&mut self, allow: bool) {
        self.allow_private = allow;
    }

    /// `Whois.whois(name)`: the registrar and creation date.
    pub(crate) fn whois(
        &self,
        suffixes: &SuffixList,
        name: &str,
        cancel: &CancelToken,
    ) -> Result<(Option<String>, Option<PyDateTime>), WhoisError> {
        let response = self.query(suffixes, name, None, 0, cancel)?;
        Ok(extract(&response))
    }

    /// `Whois.query(query, server)`; `hops` referrals followed so far.
    fn query(
        &self,
        suffixes: &SuffixList,
        query: &str,
        server: Option<String>,
        hops: usize,
        cancel: &CancelToken,
    ) -> Result<String, WhoisError> {
        let tld = domain_tld_with(suffixes, query).tld;
        let server = match server {
            Some(server) => server,
            None => self
                .lock()
                .get(&tld)
                .cloned()
                .unwrap_or_else(|| WHOIS_IANA.to_string()),
        };
        let bytes = match self.exchange(&server, query, cancel) {
            Ok(bytes) => bytes,
            Err(WaitError::Cancelled) => return Err(WhoisError::Cancelled),
            // socket.timeout: an empty reply (no referral, nothing cached).
            Err(WaitError::Timeout) => return Ok(String::new()),
            Err(WaitError::Io(e)) => return Err(WhoisError::Failed(format!("{server}: {e}"))),
        };
        if server != WHOIS_IANA {
            self.lock().entry(tld).or_insert_with(|| server.clone());
        }
        let response = decode_ignore(&bytes);
        if let Some(next) = refer(&response) {
            if hops == MAX_REFERRALS {
                return Err(WhoisError::Failed(format!(
                    "{query}: more than {MAX_REFERRALS} WHOIS referrals"
                )));
            }
            return self.query(suffixes, query, Some(next), hops + 1, cancel);
        }
        Ok(response)
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<String, String>> {
        self.whois_tld.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Connect, send the query, read until EOF or [`MAX_REPLY`] bytes.
    /// `Timeout` for any socket timeout and the deviation-4 ceiling.
    fn exchange(
        &self,
        server: &str,
        query: &str,
        cancel: &CancelToken,
    ) -> Result<Vec<u8>, WaitError> {
        let ceiling = net::deadline_after(Instant::now(), TIMEOUT.saturating_mul(4));
        let mut stream =
            net::connect_cancellable(server, 43, TIMEOUT, &self.hooks, self.allow_private, cancel)?;
        let request = format!("{query}\r\n");
        send_all(&mut stream, request.as_bytes(), TIMEOUT, ceiling, cancel)?;
        let mut response = Vec::new();
        while response.len() < MAX_REPLY {
            let want = RECV.min(MAX_REPLY - response.len());
            let chunk = recv_once(&mut stream, want, TIMEOUT, ceiling, cancel)?;
            if chunk.is_empty() {
                break;
            }
            response.extend_from_slice(&chunk);
        }
        Ok(response)
    }
}

/// The server a reply refers to: `re.search(r'refer:\s+(?P<server>[-.a-z0-9]+)',
/// response, re.IGNORECASE | re.MULTILINE)`.
pub fn whois_refer(response: &str) -> Option<String> {
    refer(response)
}

fn refer(response: &str) -> Option<String> {
    let text: Vec<char> = response.chars().collect();
    let server_char = |c: char| {
        c.is_ascii_alphanumeric()
            || c == '-'
            || c == '.'
            // IGNORECASE: these fold onto a-z too.
            || matches!(c, '\u{130}' | '\u{131}' | '\u{17f}' | '\u{212a}')
    };
    for start in 0..text.len() {
        if !keyword_at(&text, start, "refer:") {
            continue;
        }
        let after = start + "refer:".len();
        // \s+ then the class: giving back whitespace never helps, since a
        // whitespace character is not in the class.
        let ws = run(&text, after, is_space);
        if ws == 0 {
            continue;
        }
        let name = run(&text, after + ws, server_char);
        if name > 0 {
            return Some(text[after + ws..after + ws + name].iter().collect());
        }
    }
    None
}

/// The length of the run of `pred` characters at `at`.
fn run(text: &[char], at: usize, pred: impl Fn(char) -> bool) -> usize {
    text.get(at..)
        .unwrap_or_default()
        .iter()
        .take_while(|c| pred(**c))
        .count()
}

/// Whether `keyword` (ASCII, matched case-insensitively) starts at `at`.
fn keyword_at(text: &[char], at: usize, keyword: &str) -> bool {
    keyword
        .chars()
        .enumerate()
        .all(|(i, k)| text.get(at + i).is_some_and(|c| ci_eq(*c, k)))
}

/// `Whois._extract(response)`: the registrar and the parsed creation date.
pub fn whois_extract(response: &str) -> (Option<String>, Option<PyDateTime>) {
    extract(response)
}

fn extract(response: &str) -> (Option<String>, Option<PyDateTime>) {
    let reduced = splitlines(response)
        .into_iter()
        .filter(|line| !line.starts_with('%'))
        .map(strip)
        .collect::<Vec<_>>()
        .join("\r\n");
    let text: Vec<char> = reduced.chars().collect();
    let registrar = search(&text, &["registrar"], true);
    let created = search(
        &text,
        &[
            "created on",
            "created",
            "creation date",
            "registered on",
            "registered",
        ],
        false,
    )
    .and_then(|value| brute_datetime(&value));
    (registrar, created)
}

/// The first match of `[\r\n](?:<keys>)[ .]*:\s+<name>?(?P<value>[^\r\n]+)`,
/// where `<name>` is `(?:name:\s)` when `name` is set; the value.
fn search(text: &[char], keys: &[&str], name: bool) -> Option<String> {
    for start in 0..text.len() {
        if !matches!(text[start], '\r' | '\n') {
            continue;
        }
        for key in keys {
            if !keyword_at(text, start + 1, key) {
                continue;
            }
            // [ .]* then ':'; giving back a space or dot never puts a ':'
            // in its place, so the greedy run decides.
            let mut at = start + 1 + key.len();
            at += run(text, at, |c| c == ' ' || c == '.');
            if text.get(at) != Some(&':') {
                continue;
            }
            if let Some(value) = value_after_colon(text, at + 1, name) {
                return Some(value);
            }
        }
    }
    None
}

/// `\s+(?:name:\s)?(?P<value>[^\r\n]+)` at `at`, with the regex engine's
/// backtracking: `\s+` gives back one character at a time, and at each
/// length the optional group is tried before it is skipped.
fn value_after_colon(text: &[char], at: usize, name: bool) -> Option<String> {
    let line_char = |i: usize| text.get(i).is_some_and(|c| !matches!(c, '\r' | '\n'));
    let to_eol = |from: usize| -> String {
        text[from..]
            .iter()
            .take_while(|c| !matches!(c, '\r' | '\n'))
            .collect()
    };
    let ws = run(text, at, is_space);
    for len in (1..=ws).rev() {
        let j = at + len;
        if name
            && keyword_at(text, j, "name:")
            && text.get(j + 5).is_some_and(|c| is_space(*c))
            && line_char(j + 6)
        {
            return Some(to_eol(j + 6));
        }
        if line_char(j) {
            return Some(to_eol(j));
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn first_line_never_matches() {
        assert_eq!(extract("Registrar: X\r\n").0, None);
        assert_eq!(extract("\nRegistrar: X\r\n").0.as_deref(), Some("X"));
    }

    #[test]
    fn name_group_backtracks() {
        assert_eq!(
            extract("a\nRegistrar:\nName:\nFoo").0.as_deref(),
            Some("Name:")
        );
        assert_eq!(
            extract("a\nRegistrar:\n  Name: Foo").0.as_deref(),
            Some("Foo")
        );
    }

    #[test]
    fn refer_skips_unusable_matches() {
        assert_eq!(
            refer("refer: _x\nREFER:\tok.test").as_deref(),
            Some("ok.test")
        );
        assert_eq!(refer("refer:x.test"), None);
    }

    #[test]
    fn referral_servers_go_through_the_ssrf_guard() {
        // Ruling R11: without test hooks, a server named by a reply (here
        // given directly) that is not a public address is refused before
        // any connection, and the lookup fails like an unreachable host.
        let client = WhoisClient::new(TestHooks::default(), false);
        let list = SuffixList::parse("");
        for server in ["127.0.0.1", "10.1.2.3", "169.254.169.254"] {
            match client.query(&list, "x.test", Some(server.into()), 1, &CancelToken::new()) {
                Err(WhoisError::Failed(msg)) => {
                    assert!(msg.contains("not a public address"), "{msg}")
                }
                other => panic!("{server}: {other:?}"),
            }
        }
        // Nothing was learnt from the refused servers.
        assert_eq!(client.lock().get("test"), None);
    }
}
