//! Proxy settings: a port of CPython 3.12.16 `urllib.request`'s
//! `getproxies()` and `proxy_bypass()`, which upstream uses through
//! `urlopen` (the `ProxyHandler`) and for Chrome's `--proxy-server`
//! (L472-475, L1485-1487).
//!
//! - The environment: `getproxies_environment()` and
//!   `proxy_bypass_environment()`.
//! - macOS, when the environment gives nothing: the system settings that
//!   `_scproxy` reads from SystemConfiguration, here read from
//!   `scutil --proxy`, and `_proxy_bypass_macosx_sysconf()`.
//!
//! The settings are read once per run ([`Proxies::system`]), not on every
//! request as urllib does.

use super::http::redact_userinfo;
use super::options::TestHooks;
use super::registration::digit_value;
use crate::py::{py_lower, strip};

/// How long `scutil --proxy` may take.
#[cfg(target_os = "macos")]
const SCUTIL_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(2);

/// What `urllib.request.getproxies()` returned, and where `proxy_bypass()`
/// looks. `Debug` hides the user and password of the proxy URLs.
#[derive(Clone, Default)]
pub struct Proxies {
    /// Scheme → proxy URL, in Python dict order.
    entries: Vec<(String, String)>,
    bypass: Bypass,
}

impl std::fmt::Debug for Proxies {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let entries: Vec<(&str, String)> = self
            .entries
            .iter()
            .map(|(k, v)| (k.as_str(), redact_userinfo(v)))
            .collect();
        f.debug_struct("Proxies")
            .field("entries", &entries)
            .field("bypass", &self.bypass)
            .finish()
    }
}

/// Where `proxy_bypass(host)` looks: the `no` entry when the environment
/// gave the proxies, else the macOS settings.
#[derive(Clone, Debug, Default)]
enum Bypass {
    #[default]
    Environment,
    Sysconf(SysconfSettings),
}

/// The dict `_scproxy._get_proxy_settings()` returns.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SysconfSettings {
    /// `exclude_simple`: `ExcludeSimpleHostnames` (false when absent).
    pub exclude_simple: bool,
    /// `exceptions`: `ExceptionsList` (empty when absent).
    pub exceptions: Vec<String>,
}

impl Proxies {
    /// The proxies for one run:
    /// - `hooks.proxies` when set (the bypass comes from a `no` entry);
    /// - else none when a network hook (`connect_map`, `resolve_map`,
    ///   `dns_servers`) is set, so tests never use the machine's proxies;
    /// - else the environment (entries that are not UTF-8 are skipped);
    /// - on macOS, when that gives nothing, `scutil --proxy` (2 s timeout,
    ///   not cancellable; a failure or unparsable output means no
    ///   proxies).
    pub fn system(hooks: &TestHooks) -> Proxies {
        if let Some(entries) = &hooks.proxies {
            return Proxies {
                entries: entries.clone(),
                bypass: Bypass::Environment,
            };
        }
        if hooks.network_hooked() {
            return Proxies::default();
        }
        let env = environment();
        #[cfg(target_os = "macos")]
        if getproxies_environment(&env).is_empty() {
            return Proxies::from_parts(&env, scutil_proxy().as_deref());
        }
        Proxies::from_parts(&env, None)
    }

    /// `getproxies()` and `proxy_bypass()` over `env` (in `os.environ`
    /// order) and, when the environment gives nothing, `scutil` (the
    /// output of `scutil --proxy`).
    pub fn from_parts(env: &[(String, String)], scutil: Option<&str>) -> Proxies {
        let entries = getproxies_environment(env);
        if !entries.is_empty() {
            return Proxies {
                entries,
                bypass: Bypass::Environment,
            };
        }
        match scutil.and_then(parse_scutil) {
            Some((entries, settings)) => Proxies {
                entries,
                bypass: Bypass::Sysconf(settings),
            },
            None => Proxies::default(),
        }
    }

    /// The entries, as `getproxies()` returned them.
    pub fn entries(&self) -> &[(String, String)] {
        &self.entries
    }

    /// `if proxies:`.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// urllib's `proxy_bypass(host)`: whether `host` (a request's
    /// `req.host`, with its port if the URL has one) goes direct.
    pub fn bypass(&self, host: &str) -> bool {
        match &self.bypass {
            Bypass::Environment => proxy_bypass_environment(host, &self.entries),
            Bypass::Sysconf(settings) => settings.bypass(host),
        }
    }

    /// The proxy `ProxyHandler` uses for a `scheme` URL to `host`
    /// (`req.host`): the entry for the scheme, unless `host` is non-empty
    /// and bypassed.
    pub fn for_url(&self, scheme: &str, host: &str) -> Option<&str> {
        let proxy = self.for_scheme_no_bypass(scheme)?;
        if !host.is_empty() && self.bypass(host) {
            return None;
        }
        Some(proxy)
    }

    /// The entry for `scheme`, with no bypass (upstream's `--proxy-server`
    /// string gives Chrome no bypass list either), as the guard proxy
    /// chains to it. A key is matched lowercased, a later one replacing an
    /// earlier one, as `ProxyHandler` registers them.
    ///
    /// This is not all of what Chrome makes of that string: Chromium uses
    /// a `socks=` entry as the fallback for every scheme without an entry
    /// of its own, and the guard proxy does not speak SOCKS. So the caller
    /// must not use the guard when [`has_socks`](Self::has_socks) is true
    /// (Plan 3 ruling R7: Chrome then gets upstream's string unchanged).
    pub fn for_scheme_no_bypass(&self, scheme: &str) -> Option<&str> {
        self.entries
            .iter()
            .rev()
            .find(|(k, _)| py_lower(k) == scheme)
            .map(|(_, v)| v.as_str())
    }

    /// Whether there is a `socks` entry (any case), which Chromium would
    /// use for every scheme without an entry of its own.
    pub fn has_socks(&self) -> bool {
        self.entries.iter().any(|(k, _)| py_lower(k) == "socks")
    }

    /// `--proxy-server=` and `';'.join('{}={}'.format(scheme, url))` over
    /// every entry in order, `no` included (L472-475); `None` without
    /// proxies.
    pub fn chrome_argument(&self) -> Option<String> {
        if self.is_empty() {
            return None;
        }
        let list: Vec<String> = self
            .entries
            .iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect();
        Some(format!("--proxy-server={}", list.join(";")))
    }

    /// The distinct proxy values in first-seen order, for the
    /// `using proxy:` line (deviation 24: upstream joins
    /// `set(proxies.values())`, whose order varies).
    pub fn distinct_values(&self) -> Vec<&str> {
        let mut out: Vec<&str> = Vec::new();
        for (_, v) in &self.entries {
            if !out.contains(&v.as_str()) {
                out.push(v);
            }
        }
        out
    }
}

/// The environment as `os.environ` holds it: the first of duplicate names
/// wins, as in CPython's `convertenviron`. Entries that are not UTF-8 are
/// skipped, except that `REQUEST_METHOD` counts whatever its value.
fn environment() -> Vec<(String, String)> {
    let mut seen = std::collections::HashSet::new();
    let mut out = Vec::new();
    for (k, v) in std::env::vars_os() {
        if !seen.insert(k.clone()) {
            continue;
        }
        let Ok(k) = k.into_string() else { continue };
        let v = match v.into_string() {
            Ok(v) => v,
            Err(v) if k == "REQUEST_METHOD" => v.to_string_lossy().into_owned(),
            Err(_) => continue,
        };
        out.push((k, v));
    }
    out
}

/// A Python dict's `d[k] = v`: in place when present, else appended.
fn dict_set(d: &mut Vec<(String, String)>, k: &str, v: &str) {
    match d.iter_mut().find(|(key, _)| key == k) {
        Some(entry) => entry.1 = v.to_string(),
        None => d.push((k.to_string(), v.to_string())),
    }
}

/// A Python dict's `d.pop(k, None)`.
fn dict_pop(d: &mut Vec<(String, String)>, k: &str) {
    d.retain(|(key, _)| key != k);
}

/// `getproxies_environment()` over `env` in `os.environ` order.
fn getproxies_environment(env: &[(String, String)]) -> Vec<(String, String)> {
    let mut proxies = Vec::new();
    let mut environment = Vec::new();
    for (name, value) in env {
        let chars: Vec<char> = name.chars().collect();
        let n = chars.len();
        // `len(name) > 5 and name[-6] == "_" and name[-5:].lower() ==
        // "proxy"`: only ASCII letters lowercase to those five.
        if n > 5
            && chars[n - 6] == '_'
            && chars[n - 5..]
                .iter()
                .collect::<String>()
                .eq_ignore_ascii_case("proxy")
        {
            let proxy_name = py_lower(&chars[..n - 6].iter().collect::<String>());
            if !value.is_empty() {
                dict_set(&mut proxies, &proxy_name, value);
            }
            environment.push((name, value, proxy_name));
        }
    }
    // CVE-2016-1000110: under CGI, HTTP_PROXY may come from a client's
    // `Proxy:` header.
    if env.iter().any(|(k, _)| k == "REQUEST_METHOD") {
        dict_pop(&mut proxies, "http");
    }
    for (name, value, proxy_name) in environment {
        if name.ends_with("_proxy") {
            if value.is_empty() {
                dict_pop(&mut proxies, &proxy_name);
            } else {
                dict_set(&mut proxies, &proxy_name, value);
            }
        }
    }
    proxies
}

/// `urllib.parse._splitport(host)[0]`: `(.*):([0-9]*)` as a full match
/// drops the last `:` and the ASCII digits after it, even none.
fn splitport_host(host: &str) -> &str {
    match host.rfind(':') {
        Some(i) if host[i + 1..].bytes().all(|b| b.is_ascii_digit()) => &host[..i],
        _ => host,
    }
}

/// `proxy_bypass_environment(host, proxies)`.
fn proxy_bypass_environment(host: &str, proxies: &[(String, String)]) -> bool {
    let Some((_, no_proxy)) = proxies.iter().rev().find(|(k, _)| k == "no") else {
        return false;
    };
    if no_proxy == "*" {
        return true;
    }
    let host = py_lower(host);
    let hostonly = splitport_host(&host);
    for name in no_proxy.split(',') {
        let name = strip(name);
        if name.is_empty() {
            continue;
        }
        let name = py_lower(name.trim_start_matches('.'));
        if hostonly == name || host == name {
            return true;
        }
        let name = format!(".{name}");
        if hostonly.ends_with(&name) || host.ends_with(&name) {
            return true;
        }
    }
    false
}

impl SysconfSettings {
    /// `_proxy_bypass_macosx_sysconf(host, settings)`.
    pub fn bypass(&self, host: &str) -> bool {
        let hostonly = splitport_host(host);
        if !host.contains('.') && self.exclude_simple {
            return true;
        }
        let host_ip = ipv4_address(hostonly);
        for value in &self.exceptions {
            if value.is_empty() {
                continue;
            }
            match (ip_prefix(value), host_ip) {
                (Some((base, mask)), Some(host_ip)) => {
                    // `mask < 0 or mask > 32`: the system ignores it.
                    let Some(mask) = mask.filter(|&m| m <= 32) else {
                        continue;
                    };
                    let shift = 32 - mask;
                    // A base of 2**32 or more never matches.
                    if base.is_some_and(|base| u64::from(host_ip) >> shift == base >> shift) {
                        return true;
                    }
                }
                _ => {
                    if fnmatch(host, value) {
                        return true;
                    }
                }
            }
        }
        false
    }
}

/// `int(IPv4Address(s))`: four dot-separated decimal octets of one to
/// three ASCII digits, no leading zero, each at most 255.
fn ipv4_address(s: &str) -> Option<u32> {
    let octets: Vec<&str> = s.split('.').collect();
    if octets.len() != 4 {
        return None;
    }
    let mut ip = 0u32;
    for octet in octets {
        if octet.is_empty()
            || octet.len() > 3
            || !octet.bytes().all(|b| b.is_ascii_digit())
            || (octet != "0" && octet.starts_with('0'))
        {
            return None;
        }
        let value: u32 = octet.parse().ok()?;
        if value > 255 {
            return None;
        }
        ip = ip << 8 | value;
    }
    Some(ip)
}

/// A run of `re`'s `\d` (Unicode decimal digits) at the start of `chars`:
/// its length and its `int()` value, `None` from `u64::MAX` up.
fn digits(chars: &[char]) -> (usize, Option<u64>) {
    let mut value = Some(0u64);
    let mut n = 0;
    while let Some(d) = chars.get(n).and_then(|&c| digit_value(c)) {
        value = value
            .and_then(|v| v.checked_mul(10))
            .and_then(|v| v.checked_add(u64::from(d)));
        n += 1;
    }
    (n, value)
}

/// `re.match(r"(\d+(?:\.\d+)*)(/\d+)?", value)` and what
/// `_proxy_bypass_macosx_sysconf` makes of it: `None` without a match,
/// else `ip2num(group 1)` (`None` when it is 2**32 or more) and the prefix
/// length (`None` when it is too large to matter).
fn ip_prefix(value: &str) -> Option<(Option<u64>, Option<u32>)> {
    let chars: Vec<char> = value.chars().collect();
    let (n, first) = digits(&chars);
    if n == 0 {
        return None;
    }
    let mut parts = vec![first];
    let mut pos = n;
    while chars.get(pos) == Some(&'.') {
        let (n, part) = digits(&chars[pos + 1..]);
        if n == 0 {
            break;
        }
        parts.push(part);
        pos += 1 + n;
    }
    // ip2num: the first four parts, zero-padded, as one 32-bit number.
    let mut base = Some(0u64);
    for i in 0..4 {
        let part = parts.get(i).copied().unwrap_or(Some(0));
        let shift = 24 - 8 * i as u32;
        base = match (base, part) {
            (Some(b), Some(p)) if p < 1u64 << (32 - shift) => Some(b | p << shift),
            _ => None,
        };
    }
    let mask = if chars.get(pos) == Some(&'/') {
        match digits(&chars[pos + 1..]) {
            (0, _) => default_mask(parts.len()),
            (_, m) => m.and_then(|m| u32::try_from(m).ok()),
        }
    } else {
        default_mask(parts.len())
    };
    Some((base, mask))
}

/// `8 * (group(1).count('.') + 1)`.
fn default_mask(parts: usize) -> Option<u32> {
    u32::try_from(parts).ok().and_then(|p| p.checked_mul(8))
}

/// One element of a translated `fnmatch` pattern; each matches exactly one
/// character except `Star`.
enum Glob {
    Star,
    Char(char),
    Any,
    /// `[...]`: inclusive ranges, negated or not.
    Set(bool, Vec<(char, char)>),
    /// `(?!)`: an empty set never matches.
    Never,
}

/// `fnmatch.fnmatch(name, pat)` on POSIX (no case folding): the pattern as
/// `fnmatch.translate` turns it into a regular expression, with each set
/// parsed as `re` parses the class `translate` writes.
fn fnmatch(name: &str, pat: &str) -> bool {
    let globs = translate(pat);
    let name: Vec<char> = name.chars().collect();
    // translate's `(?>.*?fixed)` commits to the first match of each fixed
    // run, which is also what this backtracking matcher finds first.
    let (mut g, mut c) = (0, 0);
    let mut star: Option<(usize, usize)> = None;
    while c < name.len() {
        let one = |glob: &Glob, ch: char| match glob {
            Glob::Char(x) => *x == ch,
            Glob::Any => true,
            Glob::Set(negate, ranges) => {
                ranges.iter().any(|&(lo, hi)| lo <= ch && ch <= hi) != *negate
            }
            Glob::Star | Glob::Never => false,
        };
        match globs.get(g) {
            Some(Glob::Star) => {
                star = Some((g, c));
                g += 1;
            }
            Some(glob) if one(glob, name[c]) => {
                g += 1;
                c += 1;
            }
            _ => match star {
                Some((sg, sc)) => {
                    star = Some((sg, sc + 1));
                    g = sg + 1;
                    c = sc + 1;
                }
                None => return false,
            },
        }
    }
    globs[g..].iter().all(|glob| matches!(glob, Glob::Star))
}

/// `fnmatch.translate(pat)`, as [`Glob`]s.
fn translate(pat: &str) -> Vec<Glob> {
    let pat: Vec<char> = pat.chars().collect();
    let n = pat.len();
    let mut out = Vec::new();
    let mut i = 0;
    while i < n {
        let c = pat[i];
        i += 1;
        match c {
            '*' => {
                if !matches!(out.last(), Some(Glob::Star)) {
                    out.push(Glob::Star);
                }
            }
            '?' => out.push(Glob::Any),
            '[' => {
                let mut j = i;
                if j < n && pat[j] == '!' {
                    j += 1;
                }
                if j < n && pat[j] == ']' {
                    j += 1;
                }
                while j < n && pat[j] != ']' {
                    j += 1;
                }
                if j >= n {
                    out.push(Glob::Char('['));
                    continue;
                }
                out.push(set(&pat, i, j));
                i = j + 1;
            }
            c => out.push(Glob::Char(c)),
        }
    }
    out
}

/// The set `pat[i..j]` (between `[` and `]`): the class text `translate`
/// writes, then `re`'s reading of it.
fn set(pat: &[char], mut i: usize, j: usize) -> Glob {
    let escape = |s: &[char], hyphen: bool| -> Vec<char> {
        let mut out = Vec::new();
        for &c in s {
            if c == '\\' || (hyphen && c == '-') {
                out.push('\\');
            }
            out.push(c);
        }
        out
    };
    // translate also escapes `&`, `~` and `|` (set operations), which `re`
    // then reads as themselves: nothing to do here.
    let stuff: Vec<char> = if !pat[i..j].contains(&'-') {
        escape(&pat[i..j], false)
    } else {
        let mut chunks: Vec<Vec<char>> = Vec::new();
        let mut k = if pat[i] == '!' { i + 2 } else { i + 1 };
        while let Some(found) = (k..j).find(|&x| pat[x] == '-') {
            chunks.push(pat[i..found].to_vec());
            i = found + 1;
            k = found + 3;
        }
        let chunk = &pat[i..j];
        if !chunk.is_empty() {
            chunks.push(chunk.to_vec());
        } else if let Some(last) = chunks.last_mut() {
            last.push('-');
        }
        // Remove empty ranges: invalid in `re`.
        for k in (1..chunks.len()).rev() {
            if let (Some(&a), Some(&b)) = (chunks[k - 1].last(), chunks[k].first())
                && a > b
            {
                let tail = chunks.remove(k);
                chunks[k - 1].pop();
                chunks[k - 1].extend_from_slice(&tail[1..]);
            }
        }
        let mut joined = Vec::new();
        for (n, chunk) in chunks.iter().enumerate() {
            if n > 0 {
                joined.push('-');
            }
            joined.extend(escape(chunk, true));
        }
        joined
    };
    match stuff.as_slice() {
        [] => return Glob::Never,
        ['!'] => return Glob::Any,
        _ => {}
    }
    let negate = stuff[0] == '!';
    let class = if negate { &stuff[1..] } else { &stuff[..] };
    // A leading `^` or `[` is escaped, so `re` reads it literally; that is
    // what the class reader below does anyway.
    class_ranges(class).map_or(Glob::Never, |ranges| Glob::Set(negate, ranges))
}

/// `re`'s reading of a character class body (after any `^`): `\x` is the
/// literal `x` (translate escapes only punctuation), and `a-b` is a range.
/// `None` where `re` would raise (never for translate's output).
fn class_ranges(class: &[char]) -> Option<Vec<(char, char)>> {
    let mut items = Vec::new();
    let mut pos = 0;
    let item = |pos: &mut usize| -> Option<char> {
        let c = *class.get(*pos)?;
        *pos += 1;
        if c == '\\' {
            let c = *class.get(*pos)?;
            *pos += 1;
            return Some(c);
        }
        Some(c)
    };
    while pos < class.len() {
        let lo = item(&mut pos)?;
        if class.get(pos) == Some(&'-') && pos + 1 < class.len() {
            pos += 1;
            let hi = item(&mut pos)?;
            if hi < lo {
                return None;
            }
            items.push((lo, hi));
        } else {
            items.push((lo, lo));
        }
    }
    Some(items)
}

/// The two dicts `_scproxy` builds, read from `scutil --proxy` output:
/// `_get_proxies()` (http, https, ftp and gopher, in that order: when
/// `<P>Enable` is a non-zero number and `<P>Proxy` is present,
/// `http://<P>Proxy:<P>Port`, or `http://<P>Proxy` without a port) and
/// `_get_proxy_settings()`. `None` when the text does not have scutil's
/// shape or a number does not parse.
pub fn parse_scutil(text: &str) -> Option<(Vec<(String, String)>, SysconfSettings)> {
    let mut lines = text.strip_suffix('\n').unwrap_or(text).split('\n');
    if lines.next()? != "<dictionary> {" {
        return None;
    }
    let mut keys: Vec<(&str, &str)> = Vec::new();
    let mut exceptions: Option<Vec<String>> = None;
    // The nested container being read: whether it is ExceptionsList.
    let mut nested: Option<bool> = None;
    let mut closed = false;
    for line in lines {
        if closed {
            return None;
        }
        if line == "}" {
            if nested.is_some() {
                return None;
            }
            closed = true;
            continue;
        }
        let body = line.strip_prefix("  ")?;
        if let Some(is_exceptions) = nested {
            if body == "}" {
                nested = None;
                continue;
            }
            let item = body.strip_prefix("  ")?;
            if is_exceptions && !item.starts_with(' ') {
                let (_, value) = key_value(item)?;
                if value.ends_with(" {") && value.starts_with('<') {
                    return None;
                }
                exceptions
                    .get_or_insert_with(Vec::new)
                    .push(value.to_string());
            }
            continue;
        }
        let (key, value) = key_value(body)?;
        match value {
            "<array> {" | "<dictionary> {" => {
                let is_exceptions = key == "ExceptionsList" && value == "<array> {";
                if is_exceptions {
                    exceptions = Some(Vec::new());
                }
                nested = Some(is_exceptions);
            }
            _ => keys.push((key, value)),
        }
    }
    if !closed {
        return None;
    }
    // `cfnum_to_int32`; an absent number is `None`.
    let number = |name: &str| -> Result<Option<i32>, ()> {
        match keys.iter().find(|(k, _)| *k == name) {
            None => Ok(None),
            // CFNumberGetValue's lossy conversion to SInt32.
            Some((_, v)) => v.parse::<i64>().map(|n| Some(n as i32)).map_err(|_| ()),
        }
    };
    let string = |name: &str| keys.iter().find(|(k, _)| *k == name).map(|(_, v)| *v);
    let mut proxies = Vec::new();
    for (proto, prefix) in [
        ("http", "HTTP"),
        ("https", "HTTPS"),
        ("ftp", "FTP"),
        ("gopher", "Gopher"),
    ] {
        let enabled = number(&format!("{prefix}Enable")).ok()?;
        let port = number(&format!("{prefix}Port")).ok()?;
        if enabled.unwrap_or(0) == 0 {
            continue;
        }
        if let Some(host) = string(&format!("{prefix}Proxy")) {
            let url = match port {
                Some(port) => format!("http://{host}:{port}"),
                None => format!("http://{host}"),
            };
            proxies.push((proto.to_string(), url));
        }
    }
    let settings = SysconfSettings {
        exclude_simple: number("ExcludeSimpleHostnames").ok()?.unwrap_or(0) != 0,
        exceptions: exceptions.unwrap_or_default(),
    };
    Some((proxies, settings))
}

/// `KEY : VALUE` as scutil prints it; an empty value may have lost its
/// trailing space.
fn key_value(s: &str) -> Option<(&str, &str)> {
    match s.split_once(" : ") {
        Some(kv) => Some(kv),
        None => s.strip_suffix(" :").map(|k| (k, "")),
    }
}

/// `scutil --proxy`'s output, or `None` when it fails, exits non-zero,
/// is not UTF-8 or takes longer than [`SCUTIL_TIMEOUT`].
#[cfg(target_os = "macos")]
fn scutil_proxy() -> Option<String> {
    use std::io::Read;
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};

    let mut child = Command::new("/usr/sbin/scutil")
        .arg("--proxy")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let mut stdout = child.stdout.take()?;
    let reader = std::thread::Builder::new()
        .name("dnstwist-scutil".into())
        .spawn(move || {
            let mut out = Vec::new();
            stdout.read_to_end(&mut out).map(|_| out)
        });
    let deadline = Instant::now() + SCUTIL_TIMEOUT;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) if reader.is_ok() => break Some(status),
            Ok(None) if reader.is_ok() && Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(10));
            }
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                break None;
            }
        }
    };
    // Once scutil has exited (or been killed) the pipe is closed.
    let out = reader.ok()?.join().ok()?.ok()?;
    if !status?.success() {
        return None;
    }
    String::from_utf8(out).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splitport_drops_only_a_numeric_suffix() {
        assert_eq!(splitport_host("a.test:80"), "a.test");
        assert_eq!(splitport_host("a.test:"), "a.test");
        assert_eq!(splitport_host("a:b:"), "a:b");
        assert_eq!(splitport_host("[::1]"), "[::1]");
        assert_eq!(splitport_host("a.test:8x"), "a.test:8x");
        assert_eq!(splitport_host("a.test:\u{661}"), "a.test:\u{661}");
    }

    #[test]
    fn ip_prefix_reads_like_ip2num() {
        assert_eq!(ip_prefix("10"), Some((Some(10 << 24), Some(8))));
        assert_eq!(ip_prefix("10.0/16x"), Some((Some(10 << 24), Some(16))));
        assert_eq!(ip_prefix("1.2.3.4.5"), Some((Some(0x0102_0304), Some(40))));
        assert_eq!(ip_prefix("1.2.3/"), Some((Some(0x0102_0300), Some(24))));
        assert_eq!(ip_prefix("256.0.0.0"), Some((None, Some(32))));
        // Parts are ORed in, unchecked: 0.0.0.256 is 0.0.1.0.
        assert_eq!(ip_prefix("0.0.0.256/0"), Some((Some(256), Some(0))));
        assert_eq!(ip_prefix("0.0.0.4294967296/0"), Some((None, Some(0))));
        assert_eq!(
            ip_prefix("1/99999999999999999999"),
            Some((Some(1 << 24), None))
        );
        assert_eq!(ip_prefix("*.local"), None);
    }

    #[test]
    fn scutil_tolerates_an_empty_value_without_its_space() {
        let text = "<dictionary> {\n  ExceptionsList : <array> {\n    0 :\n  }\n}\n";
        let (_, settings) = parse_scutil(text).unwrap();
        assert_eq!(settings.exceptions, [""]);
    }

    #[test]
    fn debug_hides_proxy_credentials() {
        // bounds as `_parse_proxy`'s: `/`, `?`, `#` and `@` in a password,
        // no scheme, a single slash (unparsable), and nothing to hide
        let cases = [
            (
                "http://u:pa/ss@proxy.test:3128",
                "http://***@proxy.test:3128",
            ),
            (
                "http://u:pa?ss@proxy.test:3128/",
                "http://***@proxy.test:3128/",
            ),
            (
                "http://u:pa#ss@proxy.test:3128",
                "http://***@proxy.test:3128",
            ),
            (
                "http://u:p@ss@proxy.test:3128",
                "http://***@proxy.test:3128",
            ),
            (
                "http://u:p@s/s@proxy.test:3128",
                "http://***@proxy.test:3128",
            ),
            (
                "http://us%65r:s3cret@proxy.test:3128/p",
                "http://***@proxy.test:3128/p",
            ),
            ("user:pw@proxy.test:1", "***@proxy.test:1"),
            ("//user:pw@proxy.test:1", "//***@proxy.test:1"),
            ("http:/u:p@proxy.test", "***"),
            ("http:/proxy.test", "http:/proxy.test"),
            ("http://proxy.test:1", "http://proxy.test:1"),
            ("", ""),
        ];
        for (proxy, want) in cases {
            assert_eq!(redact_userinfo(proxy), want, "{proxy}");
        }
        let proxies = Proxies::from_parts(
            &[(
                "http_proxy".to_string(),
                "http://user:s3#cr?et@proxy.test:3128".to_string(),
            )],
            None,
        );
        let text = format!("{proxies:?}");
        assert!(!text.contains("s3") && !text.contains("user"), "{text}");
        assert!(text.contains("http://***@proxy.test:3128"), "{text}");
    }
}
