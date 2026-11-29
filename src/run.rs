//! The library entry point [`run`]: upstream `run(**kwargs)` (L1250-1626)
//! without the printing (deviation 10), and the option validation it shares
//! with the CLI.
//!
//! Upstream validates in two parts around opening `-o`
//! (`sys.stdout = open(...)`), so whether a bad option or an unwritable
//! output file is reported first depends on the option. The CLI keeps that
//! order by calling [`validate_pre_output`], opening `-o` itself, then
//! calling [`validate_post_output`]. Each step stops at the first failed
//! check, in upstream's order, with upstream's `parser.error` text.

use crate::fuzzer::{
    ALL_FUZZERS, Fuzzer, InputError, Permutation, permutations, read_dictionary,
    read_tld_dictionary, sort_permutations,
};
use crate::py::{py_lower, read_text_file, strip as py_strip};
use crate::scanner::geoip::GeoIp;
use crate::scanner::{
    CancelToken, Registration, ScanCallbacks, ScanError, ScanOptions, Scanner,
    fill_registration_debug,
};
use crate::tld::SuffixList;
use crate::url::{Url, UrlError};
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// The output formats upstream accepts (`--format`).
const FORMATS: [&str; 4] = ["cli", "csv", "json", "list"];

/// What [`run`] does: upstream's command-line options, as a library
/// caller sets them. [`Options::new`] gives upstream's defaults.
///
/// Strings and paths follow Python truthiness, as upstream tests them:
/// `Some("")` counts as not given.
#[non_exhaustive]
#[derive(Clone, Debug)]
pub struct Options {
    /// The domain name or URL to permute (upstream's `domain`).
    pub domain: String,
    /// Comma-separated fuzzer names (`--fuzzers`); `None`: all of them.
    pub fuzzers: Option<String>,
    /// A dictionary file for the `dictionary` fuzzer (`--dictionary`).
    pub dictionary: Option<PathBuf>,
    /// A TLD file for the `tld-swap` fuzzer (`--tld`).
    pub tld: Option<PathBuf>,
    /// A public suffix list replacing the embedded one (`--psl-file`,
    /// deviation 14).
    pub psl_file: Option<PathBuf>,
    /// Keep only registered rows (`--registered`).
    pub registered: bool,
    /// Keep only unregistered rows (`--unregistered`).
    pub unregistered: bool,
    /// Keep every DNS record, not just the first of each type (`--all`).
    pub all: bool,
    /// Look up registration data for the registered rows (`--whois`).
    pub whois: bool,
    /// `cli`, `csv`, `json` or `list` (`--format`). `list` returns the
    /// generated rows without scanning; the others scan. `None` scans.
    pub format: Option<String>,
    /// LSH algorithm, `ssdeep` or `tlsh` (`--lsh`). Not available yet: a
    /// scan with it fails with [`Error::Unsupported`].
    pub lsh: Option<String>,
    /// The page whose content LSH compares against (`--lsh-url`).
    pub lsh_url: Option<String>,
    /// Perceptual hashing of screenshots (`--phash`). Not available yet:
    /// a scan with it fails with [`Error::Unsupported`].
    pub phash: bool,
    /// The page pHash compares against (`--phash-url`).
    pub phash_url: Option<String>,
    /// Where pHash saves screenshots (`--screenshots`).
    pub screenshots: Option<PathBuf>,
    /// How the scan runs: threads, nameservers, the GeoIP database,
    /// banners, mxcheck, User-Agent, timeouts and DNS health.
    pub scan: ScanOptions,
}

impl Options {
    /// Upstream's defaults for `domain`: every fuzzer, no filters, a scan
    /// with [`ScanOptions::default`].
    pub fn new(domain: impl Into<String>) -> Options {
        Options {
            domain: domain.into(),
            fuzzers: None,
            dictionary: None,
            tld: None,
            psl_file: None,
            registered: false,
            unregistered: false,
            all: false,
            whois: false,
            format: None,
            lsh: None,
            lsh_url: None,
            phash: false,
            phash_url: None,
            screenshots: None,
            scan: ScanOptions::default(),
        }
    }
}

/// Why [`run`] or a validation step failed.
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Error {
    /// An invalid option: upstream's `parser.error` message, word for word
    /// (the CLI prints it after the usage line and exits 2).
    Usage(String),
    /// A dictionary, TLD or suffix list file could not be read. Its
    /// message is upstream's `parser.error` text too.
    Input(InputError),
    /// The scan could not start (no resolvers, a bad nameserver, or a
    /// GeoIP database that cannot be opened).
    Scan(ScanError),
    /// A URL that does not parse. The validation steps do not produce it:
    /// an unparsable `domain` or `lsh_url` is [`Error::Usage`], whose
    /// upstream text names the input.
    Url(UrlError),
    /// A feature this port does not have yet (LSH and pHash).
    Unsupported(String),
    /// The cancel token fired before the run finished.
    Cancelled,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Usage(msg) | Error::Unsupported(msg) => f.write_str(msg),
            Error::Input(e) => e.fmt(f),
            Error::Scan(e) => e.fmt(f),
            Error::Url(e) => e.fmt(f),
            Error::Cancelled => f.write_str("cancelled"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Error::Input(e) => Some(e),
            Error::Scan(e) => Some(e),
            Error::Url(e) => Some(e),
            Error::Usage(_) | Error::Unsupported(_) | Error::Cancelled => None,
        }
    }
}

impl From<InputError> for Error {
    fn from(e: InputError) -> Error {
        Error::Input(e)
    }
}

impl From<ScanError> for Error {
    fn from(e: ScanError) -> Error {
        Error::Scan(e)
    }
}

impl From<UrlError> for Error {
    fn from(e: UrlError) -> Error {
        Error::Url(e)
    }
}

/// What [`validate_pre_output`] read: the fuzzer selection, the dictionary
/// and TLD lists and the suffix list.
pub struct Prepared {
    fuzzers: Vec<String>,
    dictionary: Vec<String>,
    tld: Vec<String>,
    /// `--psl-file`'s list; `None`: the embedded one.
    suffixes: Option<Arc<SuffixList>>,
}

impl fmt::Debug for Prepared {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Prepared")
            .field("fuzzers", &self.fuzzers)
            .field("dictionary", &self.dictionary)
            .field("tld", &self.tld)
            .field("psl_file", &self.suffixes.is_some())
            .finish()
    }
}

/// Options that passed both validation steps, with what they read and
/// opened (the parsed domain, the open GeoIP database).
pub struct Validated {
    prepared: Prepared,
    /// `domain` as given, for error messages.
    input: String,
    url: Url,
    /// The parsed `lsh_url` (used once LSH arrives).
    #[allow(dead_code)]
    lsh_url: Option<Url>,
    geoip: Option<GeoIp>,
}

impl fmt::Debug for Validated {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Validated")
            .field("prepared", &self.prepared)
            .field("url", &self.url)
            .field("geoip", &self.geoip.is_some())
            .finish_non_exhaustive()
    }
}

impl Validated {
    /// The parsed domain (upstream's `url`).
    pub fn url(&self) -> &Url {
        &self.url
    }

    /// The suffix list in use: `psl_file`'s, else the embedded one.
    pub fn suffix_list(&self) -> &SuffixList {
        self.prepared
            .suffixes
            .as_deref()
            .unwrap_or_else(|| SuffixList::embedded())
    }

    /// The candidate rows, in generation order (L1455-1461): an
    /// [`Error::Usage`] when the domain cannot be permuted or the selected
    /// fuzzers give nothing.
    pub fn generate(&self) -> Result<Vec<Permutation>, Error> {
        let p = &self.prepared;
        let mut fuzz =
            Fuzzer::with_suffix_list(self.suffix_list(), &self.url.domain, &p.dictionary, &p.tld)
                .map_err(|_| invalid_domain(&self.input))?;
        fuzz.generate(&p.fuzzers);
        let rows = fuzz.into_domains();
        if rows.is_empty() {
            return Err(usage(
                "selected fuzzing algorithms do not generate any permutations for provided input domain",
            ));
        }
        Ok(rows)
    }
}

fn usage(msg: &str) -> Error {
    Error::Usage(msg.to_string())
}

fn invalid_domain(input: &str) -> Error {
    Error::Usage(format!("invalid domain name: {input}"))
}

/// Python truthiness of an optional string.
fn given(s: &Option<String>) -> Option<&str> {
    s.as_deref().filter(|s| !s.is_empty())
}

/// Python truthiness of an optional path.
fn given_path(p: &Option<PathBuf>) -> Option<&Path> {
    p.as_deref().filter(|p| !p.as_os_str().is_empty())
}

/// Upstream's `--nameservers` checks, plus IPv6 (deviation 13).
fn valid_nameserver(addr: &str) -> bool {
    // `$` also matches before a final newline.
    let a = addr.strip_suffix('\n').unwrap_or(addr);
    // ^https://[a-z0-9.-]{4,253}/dns-query$
    if let Some(host) = a
        .strip_prefix("https://")
        .and_then(|r| r.strip_suffix("/dns-query"))
        && (4..=253).contains(&host.len())
        && host
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'-')
    {
        return true;
    }
    // ^((25[0-5]|(2[0-4]|1\d|[1-9]|)\d)(\.(?!$)|$)){4}$
    let octets: Vec<&str> = a.split('.').collect();
    let octet = |o: &str| {
        (1..=3).contains(&o.len())
            && o.bytes().all(|b| b.is_ascii_digit())
            && (o.len() == 1 || !o.starts_with('0'))
            && o.parse::<u16>().is_ok_and(|n| n <= 255)
    };
    if octets.len() == 4 && octets.iter().all(|o| octet(o)) {
        return true;
    }
    addr.parse::<std::net::Ipv6Addr>().is_ok()
}

/// The checks upstream makes before opening `-o` (L1327-1405), in its
/// order, and the files they read:
///
/// 1. `registered` with `unregistered`;
/// 2. `lsh_url` without `lsh`; `phash_url` or `screenshots` without
///    `phash`;
/// 3. `format`, then `threads` (`scan.threads` 0);
/// 4. `fuzzers`: `dictionary` or `tld` without their fuzzer, then unknown
///    names;
/// 5. `scan.nameservers`;
/// 6. reading `dictionary`, `tld`, then `psl_file` (deviation 14).
///
/// (Upstream's `--ssdeep` and `--ssdeep-url` deprecation warnings sit
/// between 1 and 2; they are the CLI's.)
pub fn validate_pre_output(o: &Options) -> Result<Prepared, Error> {
    if o.registered && o.unregistered {
        return Err(usage(
            "arguments --registered and --unregistered are mutually exclusive",
        ));
    }
    if given(&o.lsh).is_none() && given(&o.lsh_url).is_some() {
        return Err(usage("argument --lsh-url requires --lsh"));
    }
    if !o.phash {
        if given(&o.phash_url).is_some() {
            return Err(usage("argument --phash-url requires --phash"));
        }
        if given_path(&o.screenshots).is_some() {
            return Err(usage("argument --screenshots requires --phash"));
        }
    }
    if let Some(format) = &o.format
        && !FORMATS.contains(&format.as_str())
    {
        return Err(usage(
            "invalid output format (choose from cli, csv, json, list)",
        ));
    }
    if o.scan.threads < 1 {
        return Err(usage("number of threads must be greater than zero"));
    }

    let mut fuzzers: Vec<String> = Vec::new();
    if let Some(list) = given(&o.fuzzers) {
        for name in list.split(',') {
            let name = py_lower(py_strip(name));
            if !fuzzers.contains(&name) {
                fuzzers.push(name);
            }
        }
        let has = |f: &str| fuzzers.iter().any(|x| x == f);
        if given_path(&o.dictionary).is_some() && !has("dictionary") {
            return Err(usage(
                "argument --dictionary cannot be used with selected fuzzing algorithms (consider enabling fuzzer: dictionary)",
            ));
        }
        if given_path(&o.tld).is_some() && !has("tld-swap") {
            return Err(usage(
                "argument --tld cannot be used with selected fuzzing algorithms (consider enabling fuzzer: tld-swap)",
            ));
        }
        if !fuzzers.iter().all(|f| ALL_FUZZERS.contains(&f.as_str())) {
            return Err(Error::Usage(format!(
                "argument --fuzzers takes a comma-separated list with at least one of the following: {}",
                ALL_FUZZERS.join(" ")
            )));
        }
    }

    if let Some(bad) = o.scan.nameservers.iter().find(|a| !valid_nameserver(a)) {
        return Err(Error::Usage(format!("invalid nameserver: {bad}")));
    }

    let dictionary = match given_path(&o.dictionary) {
        Some(path) => read_dictionary(path)?,
        None => Vec::new(),
    };
    let tld = match given_path(&o.tld) {
        Some(path) => read_tld_dictionary(path)?,
        None => Vec::new(),
    };
    let suffixes = match given_path(&o.psl_file) {
        Some(path) => {
            let text = read_text_file(path)
                .map_err(|e| InputError::from_read(e, path.display().to_string()))?;
            Some(Arc::new(SuffixList::parse(&text)))
        }
        None => None,
    };
    Ok(Prepared {
        fuzzers,
        dictionary,
        tld,
        suffixes,
    })
}

/// The checks upstream makes after opening `-o` (L1414-1453), in its
/// order: the `lsh_url` parse, the GeoIP database open (`scan.geoip`;
/// [`Error::Scan`] with [`ScanError::GeoipDatabase`]), then the `domain`
/// parse. The headless browser probe and the `screenshots` access check
/// for pHash are not ported yet.
pub fn validate_post_output(o: &Options, p: Prepared) -> Result<Validated, Error> {
    let mut lsh_url = None;
    if given(&o.lsh).is_some()
        && let Some(url) = given(&o.lsh_url)
    {
        lsh_url = Some(Url::parse(url).map_err(|_| invalid_domain(url))?);
    }
    // pHash (L1428-1444): not ported yet; run() refuses it.
    let geoip = o.scan.geoip.as_deref().map(GeoIp::open).transpose()?;
    let url = Url::parse(&o.domain).map_err(|_| invalid_domain(&o.domain))?;
    Ok(Validated {
        prepared: p,
        input: o.domain.clone(),
        url,
        lsh_url,
        geoip,
    })
}

/// Upstream's `run(**kwargs)`, without printing (deviation 10):
///
/// 1. [`validate_pre_output`] and [`validate_post_output`];
/// 2. generate the candidates ([`Validated::generate`]);
/// 3. for `format` `list`: return them sorted, without scanning
///    (L1466-1470);
/// 4. otherwise scan them, streaming rows to `cb`, keep the rows
///    `registered`/`unregistered` select (first records only unless
///    `all`), fill registration data if `whois` (WHOIS errors go to
///    `cb.on_debug`), and return them sorted.
///
/// `cancel` stops the scan or the registration lookups and gives
/// [`Error::Cancelled`].
pub fn run(
    o: &Options,
    cancel: &CancelToken,
    cb: ScanCallbacks<'_>,
) -> Result<Vec<Permutation>, Error> {
    let prepared = validate_pre_output(o)?;
    let validated = validate_post_output(o, prepared)?;
    let mut rows = validated.generate()?;
    if o.format.as_deref() == Some("list") {
        sort_permutations(&mut rows);
        return Ok(rows);
    }
    if given(&o.lsh).is_some() || o.phash {
        return Err(Error::Unsupported(
            "LSH and pHash are not available yet".to_string(),
        ));
    }

    let Validated {
        prepared,
        url,
        geoip,
        ..
    } = validated;
    let scanner = Scanner::with_geoip(o.scan.clone(), &url, geoip)?;
    let on_debug = cb.on_debug;
    scanner.scan(&mut rows, cancel, cb);
    if cancel.is_cancelled() {
        return Err(Error::Cancelled);
    }
    let mut rows = permutations(&rows, o.registered, o.unregistered, o.all, false);

    if o.whois {
        let tunables = &o.scan.tunables;
        let hooks = &o.scan.test_hooks;
        let reg = match prepared.suffixes {
            Some(list) => Registration::new_shared(tunables, list, hooks),
            None => Registration::new(tunables, SuffixList::embedded(), hooks),
        }
        .allow_private_targets(o.scan.allow_private_targets);
        fill_registration_debug(&mut rows, &reg, cancel, o.scan.threads, on_debug);
        if cancel.is_cancelled() {
            return Err(Error::Cancelled);
        }
    }
    sort_permutations(&mut rows);
    Ok(rows)
}
