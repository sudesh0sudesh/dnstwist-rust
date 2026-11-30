//! Upstream's option table parsed with Python 3.12 `argparse` semantics, and
//! its `HelpFormatter` output.
//!
//! The parser follows `ArgumentParser._parse_known_args`: every argument is
//! classified as an option (`O`), a positional (`A`) or the `--` marker
//! (`-`), then options and the single `domain` positional are consumed
//! alternately, left to right, so errors surface in argparse's order.

use crate::VERSION;
use crate::fuzzer::HomoglyphMode;
use crate::py::{py_float, py_int, py_repr, strip as py_strip};
use crate::run::lsh_choice_error;
use crate::scanner::phash::PhashAlgorithm;

/// Parsed command line.
#[derive(Debug, Clone, PartialEq)]
pub struct Args {
    pub domain: String,
    pub all: bool,
    pub banners: bool,
    pub dictionary: Option<String>,
    pub format: String,
    pub fuzzers: Option<String>,
    pub geoip: bool,
    pub lsh: Option<String>,
    pub lsh_url: Option<String>,
    pub mxcheck: bool,
    pub output: Option<String>,
    pub registered: bool,
    pub unregistered: bool,
    pub phash: bool,
    pub phash_url: Option<String>,
    pub screenshots: Option<String>,
    pub ssdeep: bool,
    pub ssdeep_url: Option<String>,
    pub threads: i64,
    pub whois: bool,
    pub tld: Option<String>,
    pub nameservers: Option<String>,
    pub useragent: String,
    pub psl_file: Option<String>,
    /// Hidden `--strict-parity` (deviations 20 and 26).
    pub strict_parity: bool,
    /// Hidden `--dns-status` (deviation 20).
    pub dns_status: bool,
    /// Hidden `--dns-outage-budget SECONDS` (deviation 20), as Python's
    /// `float()` parsed it.
    pub dns_outage_budget: Option<f64>,
    /// Hidden `--allow-private-targets` (deviation 21): banners, mxcheck,
    /// WHOIS, candidate page fetches and Chrome's candidate renders may
    /// reach non-public addresses.
    pub allow_private_targets: bool,
    /// Hidden `--chrome PATH` (deviation 23): the Chrome or Chromium
    /// binary for pHash, instead of the standard locations.
    pub chrome: Option<String>,
    /// `--homoglyph-mode {normal,fast}` (deviation 28; listed in `--help`).
    pub homoglyph_mode: HomoglyphMode,
    /// Hidden `--wildcard-check` (deviation 29).
    pub wildcard_check: bool,
    /// Hidden `--resolver-check` (deviation 30).
    pub resolver_check: bool,
    /// Hidden `--phash-settle` (deviation 23, Plan 4 user decision U-D3):
    /// the animation settle wait before each pHash screenshot.
    pub phash_settle: bool,
    /// `--phash-algo {ahash,dct}` (deviation 31): the pHash algorithm.
    pub phash_algo: PhashAlgorithm,
}

/// What a successful parse asks for.
#[derive(Debug, Clone, PartialEq)]
pub enum Parsed {
    Args(Box<Args>),
    /// `--version` was reached; argparse prints it and exits 0.
    Version,
}

/// `Mozilla/5.0 ({platform} 64-bit) dnstwist/20250130` on 64-bit builds:
/// the library's default (`ScanOptions::default().useragent` on this
/// build's platform).
pub fn default_useragent(platform: &str) -> String {
    crate::scanner::options::useragent_for(platform)
}

/// `min(32, os.cpu_count() + 4)`: the library's default
/// (`ScanOptions::default().threads`).
pub fn default_threads() -> usize {
    crate::scanner::options::default_threads()
}

/// Python's `sys.platform` for this build.
pub fn python_platform() -> &'static str {
    crate::scanner::options::python_platform()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    /// `store_true` (`nargs=0`).
    Flag,
    /// `store`, one argument.
    Value,
    /// `store`, `type=int`.
    Int,
    /// `store`, `type=float`.
    Float,
    /// `--lsh`: `nargs='?'`, `const='ssdeep'`, choices.
    Choice,
    /// `action='version'` (`nargs=0`).
    Version,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Dest {
    All,
    Banners,
    Dictionary,
    Format,
    Fuzzers,
    Geoip,
    Lsh,
    LshUrl,
    Mxcheck,
    Output,
    Registered,
    Unregistered,
    Phash,
    PhashUrl,
    Screenshots,
    Ssdeep,
    SsdeepUrl,
    Threads,
    Whois,
    Tld,
    Nameservers,
    Useragent,
    Version,
    PslFile,
    StrictParity,
    DnsStatus,
    DnsOutageBudget,
    AllowPrivateTargets,
    Chrome,
    HomoglyphMode,
    WildcardCheck,
    ResolverCheck,
    PhashSettle,
    PhashAlgo,
}

struct Opt {
    dest: Dest,
    short: Option<&'static str>,
    long: &'static str,
    kind: Kind,
    metavar: Option<&'static str>,
    /// `None` is `argparse.SUPPRESS`. `%(default)s` is substituted.
    help: Option<&'static str>,
    /// The options that are not upstream's (`--psl-file`, deviation 14,
    /// the hidden health, SSRF and Chrome flags, deviations 20, 21
    /// and 23, `--homoglyph-mode`, deviation 28, the scan-trust
    /// flags, deviations 29 and 30, and `--phash-algo`, deviation 31) refuse
    /// abbreviations, so every upstream command line keeps its meaning.
    abbrev: bool,
}

const fn opt(
    dest: Dest,
    short: Option<&'static str>,
    long: &'static str,
    kind: Kind,
    metavar: Option<&'static str>,
    help: Option<&'static str>,
) -> Opt {
    Opt {
        dest,
        short,
        long,
        kind,
        metavar,
        help,
        abbrev: true,
    }
}

/// Not upstream's: hidden from help, exact match only.
const fn hidden(dest: Dest, long: &'static str, kind: Kind, metavar: Option<&'static str>) -> Opt {
    port(dest, long, kind, metavar, None)
}

/// Not upstream's: exact match only. With `help`, it is listed in
/// `--help` (deviation 28), except under `--strict-parity`.
const fn port(
    dest: Dest,
    long: &'static str,
    kind: Kind,
    metavar: Option<&'static str>,
    help: Option<&'static str>,
) -> Opt {
    Opt {
        abbrev: false,
        ..opt(dest, None, long, kind, metavar, help)
    }
}

/// Upstream L1259-1286, in order, then the port's hidden options.
#[rustfmt::skip]
const OPTS: [Opt; 34] = [
    opt(Dest::All, Some("-a"), "--all", Kind::Flag, None,
        Some("Print all DNS records instead of the first ones")),
    opt(Dest::Banners, Some("-b"), "--banners", Kind::Flag, None,
        Some("Determine HTTP and SMTP service banners")),
    opt(Dest::Dictionary, Some("-d"), "--dictionary", Kind::Value, Some("FILE"),
        Some("Generate more domains using dictionary FILE")),
    opt(Dest::Format, Some("-f"), "--format", Kind::Value, None,
        Some("Output format: cli, csv, json, list (default: cli)")),
    opt(Dest::Fuzzers, None, "--fuzzers", Kind::Value, Some("LIST"),
        Some("Use only selected fuzzing algorithms (separated with commas)")),
    opt(Dest::Geoip, Some("-g"), "--geoip", Kind::Flag, None,
        Some("Lookup for GeoIP location")),
    opt(Dest::Lsh, None, "--lsh", Kind::Choice, Some("LSH"),
        Some("Evaluate web page similarity with LSH algorithm: ssdeep, tlsh (default: ssdeep)")),
    opt(Dest::LshUrl, None, "--lsh-url", Kind::Value, Some("URL"),
        Some("Override URL to fetch the original web page from")),
    opt(Dest::Mxcheck, Some("-m"), "--mxcheck", Kind::Flag, None,
        Some("Check if MX host can be used to intercept emails")),
    opt(Dest::Output, Some("-o"), "--output", Kind::Value, Some("FILE"),
        Some("Save output to FILE")),
    opt(Dest::Registered, Some("-r"), "--registered", Kind::Flag, None,
        Some("Show only registered domain names")),
    opt(Dest::Unregistered, Some("-u"), "--unregistered", Kind::Flag, None,
        Some("Show only unregistered domain names")),
    opt(Dest::Phash, Some("-p"), "--phash", Kind::Flag, None,
        Some("Render web pages and evaluate visual similarity")),
    opt(Dest::PhashUrl, None, "--phash-url", Kind::Value, Some("URL"),
        Some("Override URL to render the original web page from")),
    opt(Dest::Screenshots, None, "--screenshots", Kind::Value, Some("DIR"),
        Some("Save web page screenshots into DIR")),
    opt(Dest::Ssdeep, Some("-s"), "--ssdeep", Kind::Flag, None, None),
    opt(Dest::SsdeepUrl, None, "--ssdeep-url", Kind::Value, None, None),
    opt(Dest::Threads, Some("-t"), "--threads", Kind::Int, Some("NUM"),
        Some("Start specified NUM of threads (default: %(default)s)")),
    opt(Dest::Whois, Some("-w"), "--whois", Kind::Flag, None,
        Some("Lookup WHOIS database for creation date and registrar")),
    opt(Dest::Tld, None, "--tld", Kind::Value, Some("FILE"),
        Some("Swap TLD for the original domain from FILE")),
    opt(Dest::Nameservers, None, "--nameservers", Kind::Value, Some("LIST"),
        Some("DNS or DoH servers to query (separated with commas)")),
    opt(Dest::Useragent, None, "--useragent", Kind::Value, Some("STRING"),
        Some("Set User-Agent STRING (default: %(default)s)")),
    opt(Dest::Version, None, "--version", Kind::Version, None, None),
    hidden(Dest::PslFile, "--psl-file", Kind::Value, Some("FILE")),
    hidden(Dest::StrictParity, "--strict-parity", Kind::Flag, None),
    hidden(Dest::DnsStatus, "--dns-status", Kind::Flag, None),
    hidden(Dest::DnsOutageBudget, "--dns-outage-budget", Kind::Float, Some("SECONDS")),
    hidden(Dest::AllowPrivateTargets, "--allow-private-targets", Kind::Flag, None),
    hidden(Dest::Chrome, "--chrome", Kind::Value, Some("PATH")),
    port(Dest::HomoglyphMode, "--homoglyph-mode", Kind::Value, Some("{normal,fast}"),
        Some("Homoglyph mode (default: normal); fast is quicker but can miss registered domains")),
    hidden(Dest::WildcardCheck, "--wildcard-check", Kind::Flag, None),
    hidden(Dest::ResolverCheck, "--resolver-check", Kind::Flag, None),
    hidden(Dest::PhashSettle, "--phash-settle", Kind::Flag, None),
    port(Dest::PhashAlgo, "--phash-algo", Kind::Value, Some("{ahash,dct}"),
        Some("pHash algorithm (default: ahash); dct ranks clones better, no score for blank pages")),
];

const DESCRIPTION: &str = "Domain name permutation engine for detecting homograph phishing attacks, \
                           typosquatting, fraud and brand impersonation.";

/// `_option_string_actions` in insertion order: each option's strings,
/// short first.
fn option_strings() -> impl Iterator<Item = (&'static str, usize)> {
    OPTS.iter().enumerate().flat_map(|(i, o)| {
        o.short
            .into_iter()
            .map(move |s| (s, i))
            .chain(std::iter::once((o.long, i)))
    })
}

fn lookup(s: &str) -> Option<usize> {
    option_strings().find(|(o, _)| *o == s).map(|(_, i)| i)
}

/// `_get_action_name`: the option strings joined with `/`.
fn action_name(o: &Opt) -> String {
    match o.short {
        Some(s) => format!("{s}/{}", o.long),
        None => o.long.to_string(),
    }
}

/// One interpretation of an option string: the option, the option string it
/// matched, the separator (`None`, `""` or `"="`) and the explicit argument.
#[derive(Debug, Clone)]
struct OptTuple {
    opt: Option<usize>,
    string: String,
    sep: Option<String>,
    explicit: Option<String>,
}

enum Class {
    Positional,
    Optional(Vec<OptTuple>),
}

/// `re.match(r'^-\d+$|^-\d*\.\d+$', s)`, where `$` also matches before a
/// final newline.
fn negative_number(s: &str) -> bool {
    let body = s.strip_prefix('-').unwrap_or("\0");
    let body = body.strip_suffix('\n').unwrap_or(body);
    let digits = |t: &str| t.bytes().all(|b| b.is_ascii_digit());
    match body.split_once('.') {
        None => !body.is_empty() && digits(body),
        Some((a, b)) => digits(a) && !b.is_empty() && digits(b),
    }
}

/// `ArgumentParser._parse_optional`.
fn parse_optional(arg: &str) -> Class {
    if !arg.starts_with('-') {
        return Class::Positional;
    }
    if let Some(i) = lookup(arg) {
        return Class::Optional(vec![OptTuple {
            opt: Some(i),
            string: arg.to_string(),
            sep: None,
            explicit: None,
        }]);
    }
    if arg.chars().count() == 1 {
        return Class::Positional;
    }
    if let Some((name, value)) = arg.split_once('=')
        && let Some(i) = lookup(name)
    {
        return Class::Optional(vec![OptTuple {
            opt: Some(i),
            string: name.to_string(),
            sep: Some("=".to_string()),
            explicit: Some(value.to_string()),
        }]);
    }
    let tuples = option_tuples(arg);
    if !tuples.is_empty() {
        return Class::Optional(tuples);
    }
    if negative_number(arg) || arg.contains(' ') {
        return Class::Positional;
    }
    Class::Optional(vec![OptTuple {
        opt: None,
        string: arg.to_string(),
        sep: None,
        explicit: None,
    }])
}

/// `ArgumentParser._get_option_tuples` (`allow_abbrev=True`).
fn option_tuples(arg: &str) -> Vec<OptTuple> {
    let (prefix, sep, explicit) = match arg.split_once('=') {
        Some((p, e)) => (p, Some("=".to_string()), Some(e.to_string())),
        None => (arg, None, None),
    };
    let mut out = Vec::new();
    if arg.starts_with("--") {
        for (s, i) in option_strings() {
            if OPTS[i].abbrev && s.starts_with(prefix) {
                out.push(OptTuple {
                    opt: Some(i),
                    string: s.to_string(),
                    sep: sep.clone(),
                    explicit: explicit.clone(),
                });
            }
        }
    } else {
        let split = arg.char_indices().nth(2).map_or(arg.len(), |(i, _)| i);
        let (short, rest) = arg.split_at(split);
        for (s, i) in option_strings() {
            if s == short {
                out.push(OptTuple {
                    opt: Some(i),
                    string: s.to_string(),
                    sep: Some(String::new()),
                    explicit: Some(rest.to_string()),
                });
            } else if OPTS[i].abbrev && s.starts_with(prefix) {
                out.push(OptTuple {
                    opt: Some(i),
                    string: s.to_string(),
                    sep: sep.clone(),
                    explicit: explicit.clone(),
                });
            }
        }
    }
    out
}

/// `ArgumentError` text for an option.
fn arg_error(o: &Opt, msg: &str) -> String {
    format!("argument {}: {msg}", action_name(o))
}

/// Parse `args` (without `argv[0]`). `Err` is the message for
/// `parser.error`.
pub fn parse(args: &[String], threads: i64, useragent: &str) -> Result<Parsed, String> {
    let mut ns = Args {
        domain: String::new(),
        all: false,
        banners: false,
        dictionary: None,
        format: "cli".to_string(),
        fuzzers: None,
        geoip: false,
        lsh: None,
        lsh_url: None,
        mxcheck: false,
        output: None,
        registered: false,
        unregistered: false,
        phash: false,
        phash_url: None,
        screenshots: None,
        ssdeep: false,
        ssdeep_url: None,
        threads,
        whois: false,
        tld: None,
        nameservers: None,
        useragent: useragent.to_string(),
        psl_file: None,
        strict_parity: false,
        dns_status: false,
        dns_outage_budget: None,
        allow_private_targets: false,
        chrome: None,
        homoglyph_mode: HomoglyphMode::Normal,
        wildcard_check: false,
        phash_algo: PhashAlgorithm::Ahash,
        resolver_check: false,
        phash_settle: false,
    };

    // Classify: 'O' option, 'A' argument, '-' for the first `--`.
    let mut pattern = Vec::with_capacity(args.len());
    let mut options: Vec<Option<Vec<OptTuple>>> = Vec::with_capacity(args.len());
    let mut rest = false;
    for arg in args {
        if rest {
            pattern.push(b'A');
            options.push(None);
        } else if arg == "--" {
            rest = true;
            pattern.push(b'-');
            options.push(None);
        } else {
            match parse_optional(arg) {
                Class::Positional => {
                    pattern.push(b'A');
                    options.push(None);
                }
                Class::Optional(t) => {
                    pattern.push(b'O');
                    options.push(Some(t));
                }
            }
        }
    }

    let mut domain_seen = false;
    let mut extras: Vec<String> = Vec::new();

    // `consume_positionals`: the one `domain` positional, pattern '-*A-*'.
    let consume_positionals = |start: usize, seen: &mut bool, ns: &mut Args| -> usize {
        if *seen {
            return start;
        }
        let mut i = start;
        while i < pattern.len() && pattern[i] == b'-' {
            i += 1;
        }
        if i >= pattern.len() || pattern[i] != b'A' {
            return start;
        }
        i += 1;
        while i < pattern.len() && pattern[i] == b'-' {
            i += 1;
        }
        let mut taken: Vec<&String> = args[start..i].iter().collect();
        if pattern[start..i].contains(&b'-')
            && let Some(at) = taken.iter().position(|a| *a == "--")
        {
            taken.remove(at);
        }
        ns.domain = taken[0].clone();
        *seen = true;
        i
    };

    let last_option = options.iter().rposition(Option::is_some);
    let mut start = 0;
    if let Some(last) = last_option {
        while start <= last {
            let next = (start..args.len())
                .find(|&i| options[i].is_some())
                .unwrap_or(last);
            if start != next {
                let end = consume_positionals(start, &mut domain_seen, &mut ns);
                if end > start {
                    start = end;
                    continue;
                }
            }
            if options[start].is_none() {
                extras.extend(args[start..next].iter().cloned());
                start = next;
            }
            match consume_optional(args, &pattern, &options, start, &mut ns, &mut extras)? {
                Some(stop) => start = stop,
                None => return Ok(Parsed::Version),
            }
        }
    }
    let stop = consume_positionals(start, &mut domain_seen, &mut ns);
    extras.extend(args[stop..].iter().cloned());

    if !domain_seen {
        return Err("the following arguments are required: domain".to_string());
    }
    if !extras.is_empty() {
        return Err(format!("unrecognized arguments: {}", extras.join(" ")));
    }
    Ok(Parsed::Args(Box::new(ns)))
}

/// `consume_optional`. `Ok(None)` when `--version` ran.
fn consume_optional(
    args: &[String],
    pattern: &[u8],
    options: &[Option<Vec<OptTuple>>],
    start: usize,
    ns: &mut Args,
    extras: &mut Vec<String>,
) -> Result<Option<usize>, String> {
    let tuples = options[start].as_ref().expect("an option index");
    if tuples.len() > 1 {
        let matches: Vec<&str> = tuples.iter().map(|t| t.string.as_str()).collect();
        return Err(format!(
            "ambiguous option: {} could match {}",
            args[start],
            matches.join(", ")
        ));
    }
    let OptTuple {
        opt,
        string: mut option_string,
        mut sep,
        mut explicit,
    } = tuples[0].clone();
    let Some(mut idx) = opt else {
        extras.push(args[start].clone());
        return Ok(Some(start + 1));
    };

    let mut actions: Vec<(usize, Vec<String>)> = Vec::new();
    let stop;
    loop {
        let o = &OPTS[idx];
        let takes_none = matches!(o.kind, Kind::Flag | Kind::Version);
        if let Some(exp) = explicit.clone() {
            let is_short = !option_string[1..].starts_with('-');
            if takes_none && is_short && !exp.is_empty() {
                if sep.as_deref().is_some_and(|s| !s.is_empty()) || exp.starts_with('-') {
                    return Err(arg_error(
                        o,
                        &format!("ignored explicit argument {}", py_repr(&exp)),
                    ));
                }
                actions.push((idx, Vec::new()));
                let first = exp.chars().next().expect("non-empty");
                option_string = format!("-{first}");
                let tail = &exp[first.len_utf8()..];
                if let Some(next) = lookup(&option_string) {
                    idx = next;
                    if tail.is_empty() {
                        sep = None;
                        explicit = None;
                    } else if let Some(t) = tail.strip_prefix('=') {
                        sep = Some("=".to_string());
                        explicit = Some(t.to_string());
                    } else {
                        sep = Some(String::new());
                        explicit = Some(tail.to_string());
                    }
                } else {
                    extras.push(format!("-{exp}"));
                    stop = start + 1;
                    break;
                }
            } else if !takes_none {
                actions.push((idx, vec![exp]));
                stop = start + 1;
                break;
            } else {
                return Err(arg_error(
                    o,
                    &format!("ignored explicit argument {}", py_repr(&exp)),
                ));
            }
        } else {
            let next_is_arg = pattern.get(start + 1) == Some(&b'A');
            let count = match o.kind {
                Kind::Flag | Kind::Version => 0,
                Kind::Choice => usize::from(next_is_arg),
                Kind::Value | Kind::Int | Kind::Float if next_is_arg => 1,
                Kind::Value | Kind::Int | Kind::Float => {
                    return Err(arg_error(o, "expected one argument"));
                }
            };
            actions.push((idx, args[start + 1..start + 1 + count].to_vec()));
            stop = start + 1 + count;
            break;
        }
    }

    for (idx, values) in actions {
        if !take_action(&OPTS[idx], values, ns)? {
            return Ok(None);
        }
    }
    Ok(Some(stop))
}

/// Store one option's value. `Ok(false)` for `--version`.
fn take_action(o: &Opt, values: Vec<String>, ns: &mut Args) -> Result<bool, String> {
    let value = values.into_iter().next();
    let text = || value.clone().unwrap_or_default();
    match o.kind {
        Kind::Version => return Ok(false),
        Kind::Flag => {
            let flag = match o.dest {
                Dest::All => &mut ns.all,
                Dest::Banners => &mut ns.banners,
                Dest::Geoip => &mut ns.geoip,
                Dest::Mxcheck => &mut ns.mxcheck,
                Dest::Registered => &mut ns.registered,
                Dest::Unregistered => &mut ns.unregistered,
                Dest::Phash => &mut ns.phash,
                Dest::Ssdeep => &mut ns.ssdeep,
                Dest::Whois => &mut ns.whois,
                Dest::StrictParity => &mut ns.strict_parity,
                Dest::DnsStatus => &mut ns.dns_status,
                Dest::AllowPrivateTargets => &mut ns.allow_private_targets,
                Dest::WildcardCheck => &mut ns.wildcard_check,
                Dest::ResolverCheck => &mut ns.resolver_check,
                Dest::PhashSettle => &mut ns.phash_settle,
                d => unreachable!("{d:?} is not a flag"),
            };
            *flag = true;
        }
        Kind::Int => {
            let v = text();
            ns.threads = py_int(&v)
                .ok_or_else(|| arg_error(o, &format!("invalid int value: {}", py_repr(&v))))?;
        }
        Kind::Float => {
            // Python's float(), then (not upstream's option, so the
            // wording is the port's) finite and not negative.
            let v = text();
            let seconds = py_float(&v)
                .ok_or_else(|| arg_error(o, &format!("invalid float value: {}", py_repr(&v))))?;
            if !(seconds.is_finite() && seconds >= 0.0) {
                return Err(arg_error(
                    o,
                    &format!("invalid finite non-negative float value: {}", py_repr(&v)),
                ));
            }
            ns.dns_outage_budget = Some(seconds);
        }
        Kind::Choice => {
            let v = value.unwrap_or_else(|| "ssdeep".to_string());
            if let Some(msg) = lsh_choice_error(&v) {
                return Err(msg);
            }
            ns.lsh = Some(v);
        }
        Kind::Value => {
            let v = text();
            match o.dest {
                Dest::Format => ns.format = v,
                Dest::Useragent => ns.useragent = v,
                Dest::HomoglyphMode => {
                    // argparse's `choices` check and message. Fast mode
                    // can miss registered domains (see `HomoglyphMode::Fast`).
                    ns.homoglyph_mode = v.parse().map_err(|_| {
                        arg_error(
                            o,
                            &format!("invalid choice: {} (choose from normal, fast)", py_repr(&v)),
                        )
                    })?;
                }
                Dest::PhashAlgo => {
                    // argparse's `choices` check and message.
                    ns.phash_algo = v.parse().map_err(|_| {
                        arg_error(
                            o,
                            &format!("invalid choice: {} (choose from ahash, dct)", py_repr(&v)),
                        )
                    })?;
                }
                d => {
                    *match d {
                        Dest::Dictionary => &mut ns.dictionary,
                        Dest::Fuzzers => &mut ns.fuzzers,
                        Dest::LshUrl => &mut ns.lsh_url,
                        Dest::Output => &mut ns.output,
                        Dest::PhashUrl => &mut ns.phash_url,
                        Dest::Screenshots => &mut ns.screenshots,
                        Dest::SsdeepUrl => &mut ns.ssdeep_url,
                        Dest::Tld => &mut ns.tld,
                        Dest::Nameservers => &mut ns.nameservers,
                        Dest::PslFile => &mut ns.psl_file,
                        Dest::Chrome => &mut ns.chrome,
                        d => unreachable!("{d:?} takes no string"),
                    } = Some(v);
                }
            }
        }
    }
    Ok(true)
}

// ------------------------------------------------------------- textwrap

fn tw_space(c: char) -> bool {
    matches!(c, '\t' | '\n' | '\x0b' | '\x0c' | '\r' | ' ')
}

/// `\w`.
fn tw_word(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

/// `[^\d\W]`.
fn tw_letter(c: char) -> bool {
    tw_word(c) && !c.is_numeric()
}

/// `[\w!"\'&.,?]`.
fn tw_punct(c: char) -> bool {
    tw_word(c) || "!\"'&.,?".contains(c)
}

/// `-{2,}\w` at `i`.
fn em_dash_at(t: &[char], i: usize) -> bool {
    let mut j = i;
    while j < t.len() && t[j] == '-' {
        j += 1;
    }
    j - i >= 2 && j < t.len() && tw_word(t[j])
}

/// `TextWrapper._split` with `break_on_hyphens=True`: `wordsep_re.split`.
fn tw_split(text: &str) -> Vec<String> {
    let t: Vec<char> = text.chars().collect();
    let letter = |i: usize| t.get(i).is_some_and(|&c| tw_letter(c));
    let mut chunks = Vec::new();
    let mut i = 0;
    while i < t.len() {
        let end = if tw_space(t[i]) {
            let mut j = i;
            while j < t.len() && tw_space(t[j]) {
                j += 1;
            }
            j
        } else if t[i] == '-' && i > 0 && tw_punct(t[i - 1]) && em_dash_at(&t, i) {
            let mut j = i;
            while t[j] == '-' {
                j += 1;
            }
            j
        } else {
            // `\S+?` followed by a compound hyphen, the end of the word or
            // an em-dash, tried lazily in that order.
            let mut k = i + 1;
            loop {
                if t.get(k) == Some(&'-') {
                    let p = k + 1;
                    let behind = (p >= 3 && letter(p - 3) && letter(p - 2))
                        || (p >= 4 && letter(p - 4) && t[p - 3] == '-' && letter(p - 2));
                    let ahead = letter(p)
                        && (letter(p + 1) || (t.get(p + 1) == Some(&'-') && letter(p + 2)));
                    if behind && ahead {
                        break p;
                    }
                }
                if k == t.len() || tw_space(t[k]) {
                    break k;
                }
                if tw_punct(t[k - 1]) && em_dash_at(&t, k) {
                    break k;
                }
                k += 1;
            }
        };
        chunks.push(t[i..end].iter().collect());
        i = end;
    }
    chunks
}

fn clen(s: &str) -> i64 {
    s.chars().count() as i64
}

/// `textwrap.wrap(text, width)` with the default options, on text whose
/// whitespace argparse has already collapsed.
fn tw_wrap(text: &str, width: i64) -> Vec<String> {
    let mut chunks = tw_split(text);
    chunks.reverse();
    let blank = |s: &str| py_strip(s).is_empty();
    let mut lines: Vec<String> = Vec::new();
    while !chunks.is_empty() {
        let mut cur: Vec<String> = Vec::new();
        let mut cur_len = 0;
        if !lines.is_empty() && chunks.last().is_some_and(|c| blank(c)) {
            chunks.pop();
        }
        while let Some(c) = chunks.last() {
            let l = clen(c);
            if cur_len + l <= width {
                cur_len += l;
                cur.push(chunks.pop().expect("non-empty"));
            } else {
                break;
            }
        }
        if chunks.last().is_some_and(|c| clen(c) > width) {
            // `_handle_long_word`.
            let space_left = if width < 1 { 1 } else { width - cur_len };
            let chunk: Vec<char> = chunks.last().expect("non-empty").chars().collect();
            let mut end = space_left as usize;
            if chunk.len() > end {
                let hyphen = chunk[..end].iter().rposition(|&c| c == '-');
                if let Some(h) = hyphen
                    && h > 0
                    && chunk[..h].iter().any(|&c| c != '-')
                {
                    end = h + 1;
                }
            }
            let end = end.min(chunk.len());
            cur.push(chunk[..end].iter().collect());
            *chunks.last_mut().expect("non-empty") = chunk[end..].iter().collect();
        }
        if cur.last().is_some_and(|c| blank(c)) {
            cur.pop();
        }
        if !cur.is_empty() {
            lines.push(cur.concat());
        }
    }
    lines
}

/// `HelpFormatter._whitespace_matcher.sub(' ', text).strip()`.
fn collapse(text: &str) -> String {
    let words: Vec<&str> = text
        .split(|c: char| c.is_ascii_whitespace() || c == '\x0b')
        .filter(|w| !w.is_empty())
        .collect();
    py_strip(&words.join(" ")).to_string()
}

/// `HelpFormatter._fill_text` with no indent.
fn fill(text: &str, width: i64) -> String {
    tw_wrap(&collapse(text), width).join("\n")
}

/// `HelpFormatter.format_help`'s final clean-up.
fn finish(help: &str) -> String {
    let mut out = String::with_capacity(help.len());
    let mut newlines = 0;
    for c in help.chars() {
        if c == '\n' {
            newlines += 1;
            continue;
        }
        out.push_str(if newlines >= 3 {
            "\n\n"
        } else {
            &"\n\n"[..newlines]
        });
        newlines = 0;
        out.push(c);
    }
    out.push_str(if newlines >= 3 {
        "\n\n"
    } else {
        &"\n\n"[..newlines]
    });
    format!("{}\n", out.trim_matches('\n'))
}

/// `formatter_class(prog)` widths: `(width, max_help_position)`.
fn widths(columns: usize) -> (i64, i64) {
    let width = columns as i64 - 2;
    (width, 30.min((width - 20).max(4)))
}

/// `parser.format_usage()`.
pub fn usage_text(argv0: &str) -> String {
    finish(&format!("usage: {argv0} [OPTION]... DOMAIN\n\n"))
}

/// The `--version` action's output.
pub fn version_text(columns: usize) -> String {
    let (width, _) = widths(columns);
    finish(&format!(
        "{}\n\n",
        fill(&format!("dnstwist {VERSION}"), width.max(11))
    ))
}

/// `parser.format_help()` for the port's parser: upstream's help plus the
/// port options that have help (`--homoglyph-mode`, deviation 28, and
/// `--phash-algo`, deviation 31).
pub fn help_text(argv0: &str, columns: usize, platform: &str, threads: usize) -> String {
    format_help(argv0, columns, platform, threads, true)
}

/// `parser.format_help()` for upstream's parser, byte for byte: what
/// `--help` prints under `--strict-parity`.
pub fn upstream_help_text(argv0: &str, columns: usize, platform: &str, threads: usize) -> String {
    format_help(argv0, columns, platform, threads, false)
}

fn format_help(
    argv0: &str,
    columns: usize,
    platform: &str,
    threads: usize,
    port_options: bool,
) -> String {
    let (width, max_help_position) = widths(columns);
    let indent = 2;
    let useragent = default_useragent(platform);

    // (invocation, help) for the positional, then each visible option.
    let positional = vec![(
        "domain".to_string(),
        "Domain name or URL to scan".to_string(),
    )];
    let optional: Vec<(String, String)> = OPTS
        .iter()
        // Only the port's options refuse abbreviations.
        .filter(|o| port_options || o.abbrev)
        .filter_map(|o| {
            let help = o.help?;
            let default = match o.dest {
                Dest::Threads => threads.to_string(),
                Dest::Useragent => useragent.clone(),
                _ => String::new(),
            };
            let help = help.replace("%(default)s", &default);
            let strings: Vec<&str> = o.short.into_iter().chain([o.long]).collect();
            let invocation = match o.kind {
                Kind::Flag | Kind::Version => strings.join(", "),
                _ => {
                    let upper = format!("{:?}", o.dest).to_uppercase();
                    let metavar = o.metavar.unwrap_or(&upper);
                    let args = if o.kind == Kind::Choice {
                        format!("[{metavar}]")
                    } else {
                        metavar.to_string()
                    };
                    strings
                        .iter()
                        .map(|s| format!("{s} {args}"))
                        .collect::<Vec<_>>()
                        .join(", ")
                }
            };
            Some((invocation, help))
        })
        .collect();

    let max_len = positional
        .iter()
        .chain(&optional)
        .map(|(inv, _)| clen(inv) + indent)
        .max()
        .unwrap_or(0);
    let help_position = (max_len + 2).min(max_help_position);
    let help_width = (width - help_position).max(11);
    let action_width = help_position - indent - 2;

    let action = |(inv, help): &(String, String)| -> String {
        let pad = " ".repeat(indent as usize);
        let (mut out, indent_first) = if clen(inv) <= action_width {
            let fill = " ".repeat((action_width - clen(inv)) as usize);
            (format!("{pad}{inv}{fill}  "), 0)
        } else {
            (format!("{pad}{inv}\n"), help_position)
        };
        let lines = tw_wrap(&collapse(help), help_width);
        for (i, line) in lines.iter().enumerate() {
            let n = if i == 0 { indent_first } else { help_position };
            out.push_str(&" ".repeat(n as usize));
            out.push_str(line);
            out.push('\n');
        }
        out
    };
    let section = |heading: &str, items: &[(String, String)]| -> String {
        let body: String = items.iter().map(action).collect();
        format!("\n{heading}:\n{body}\n")
    };

    let help = format!(
        "usage: {argv0} [OPTION]... DOMAIN\n\n{}\n\n{}{}",
        fill(DESCRIPTION, width.max(11)),
        section("positional arguments", &positional),
        section("options", &optional),
    );
    finish(&help)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(args: &[&str]) -> Result<Parsed, String> {
        let v: Vec<String> = args.iter().map(|s| s.to_string()).collect();
        parse(&v, 16, "ua")
    }

    fn args(a: &[&str]) -> Args {
        match p(a) {
            Ok(Parsed::Args(a)) => *a,
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn textwrap_chunks() {
        assert_eq!(
            tw_split("Look, goof-ball -- use the -b option!"),
            [
                "Look,", " ", "goof-", "ball", " ", "--", " ", "use", " ", "the", " ", "-b", " ",
                "option!"
            ]
        );
        assert_eq!(tw_split("User-Agent"), ["User-", "Agent"]);
        assert_eq!(tw_split("a-b-c-d"), ["a-b-", "c-d"]);
        assert_eq!(tw_split("x--y"), ["x", "--", "y"]);
    }

    #[test]
    fn textwrap_long_words() {
        assert_eq!(tw_wrap("abcdefghij", 4), ["abcd", "efgh", "ij"]);
        // Values from Python 3.12 `textwrap.wrap`.
        assert_eq!(tw_wrap("ab-cdefgh xy", 5), ["ab-cd", "efgh", "xy"]);
        assert_eq!(tw_wrap("a1-defghijkl", 6), ["a1-", "defghi", "jkl"]);
        assert_eq!(tw_wrap("--abcdefgh", 5), ["--abc", "defgh"]);
        assert_eq!(tw_wrap("x abcdefgh", 4), ["x ab", "cdef", "gh"]);
        assert_eq!(tw_wrap("a b", 1), ["a", "b"]);
    }

    #[test]
    fn python_int_and_repr() {
        assert_eq!(py_int(" 1_0 "), Some(10));
        assert_eq!(py_int("+7"), Some(7));
        assert_eq!(py_int("-0"), Some(0));
        assert_eq!(py_int("99999999999999999999999"), Some(i64::MAX));
        assert_eq!(py_int("-99999999999999999999999"), Some(i64::MIN));
        for bad in ["", "_1", "1_", "1__0", "0x1", "- 1", "1.0", "abc"] {
            assert_eq!(py_int(bad), None, "{bad}");
        }
        assert_eq!(py_repr("abc"), "'abc'");
        assert_eq!(py_repr("a'b"), "\"a'b\"");
        assert_eq!(py_repr("a'\"b"), "'a\\'\"b'");
        assert_eq!(py_repr("\t\x01\u{200b}é\\"), "'\\t\\x01\\u200bé\\\\'");
    }

    #[test]
    fn parses_argparse_forms() {
        let a = args(&["-rb", "-t5", "--form=list", "--reg", "x.com"]);
        assert!(a.registered && a.banners);
        assert_eq!(
            (a.threads, a.format.as_str(), a.domain.as_str()),
            (5, "list", "x.com")
        );
        let a = args(&["-f=list", "--lsh", "--", "-x"]);
        assert_eq!(
            (a.format.as_str(), a.lsh.as_deref()),
            ("list", Some("ssdeep"))
        );
        assert_eq!(a.domain, "-x");
        let a = args(&["-rt=7", "-1"]);
        assert_eq!((a.threads, a.domain.as_str()), (7, "-1"));
        assert_eq!(p(&["--vers", "-t", "x"]), Ok(Parsed::Version));
    }

    #[test]
    fn argparse_errors() {
        let e = |a: &[&str]| p(a).unwrap_err();
        assert_eq!(
            e(&["--ls", "x"]),
            "ambiguous option: --ls could match --lsh, --lsh-url"
        );
        assert_eq!(
            e(&["-rb=x", "x"]),
            "argument -b/--banners: ignored explicit argument 'x'"
        );
        assert_eq!(
            e(&["--all=", "x"]),
            "argument -a/--all: ignored explicit argument ''"
        );
        assert_eq!(
            e(&["-r-b", "x"]),
            "argument -r/--registered: ignored explicit argument '-b'"
        );
        assert_eq!(e(&["-rx", "x"]), "unrecognized arguments: -x");
        assert_eq!(e(&["x", "y"]), "unrecognized arguments: y");
        assert_eq!(
            e(&["-f", "--", "list"]),
            "argument -f/--format: expected one argument"
        );
        assert_eq!(
            e(&["-f", "list"]),
            "the following arguments are required: domain"
        );
        assert_eq!(
            e(&["--lsh", "x.com"]),
            "argument --lsh: invalid choice: 'x.com' (choose from ssdeep, tlsh)"
        );
        assert!(e(&["--=x", "a"]).ends_with("--useragent, --version"));
    }
}
