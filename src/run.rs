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
    ALL_FUZZERS, DnsStatus, Fuzzer, HomoglyphMode, InputError, OPT_IN_FUZZERS, Permutation,
    permutations, read_dictionary, read_tld_dictionary, sort_permutations,
};
use crate::py::{py_lower, py_repr, read_text_file, strip as py_strip};
use crate::scanner::geoip::GeoIp;
use crate::scanner::page::{lsh_reference_with, phash_reference_with, probe_browser_with};
use crate::scanner::proxy::Proxies;
use crate::scanner::{
    BrowserError, BrowserRegistry, CancelToken, FetchError, LshAlgorithm, PageReferences,
    ReferencePage, Registration, Resolvers, ScanCallbacks, ScanError, ScanOptions, ScanReport,
    Scanner, fill_registration_debug,
};
use crate::tld::SuffixList;
use crate::url::Url;
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};

const LSH_CHOICES: [&str; 2] = ["ssdeep", "tlsh"];

/// argparse's error for an `--lsh` value outside `choices`, or `None` for
/// a valid one. The library's validation uses it too: upstream's library
/// mode turns its keyword arguments into an argv for this parser.
pub(crate) fn lsh_choice_error(value: &str) -> Option<String> {
    (!LSH_CHOICES.contains(&value)).then(|| {
        format!(
            "argument --lsh: invalid choice: {} (choose from {})",
            py_repr(value),
            LSH_CHOICES.join(", ")
        )
    })
}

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
    /// The homoglyph fuzzer's mode (`--homoglyph-mode`, deviation 28):
    /// [`HomoglyphMode::Normal`], upstream's output, by default.
    /// [`HomoglyphMode::Fast`] can miss registered domains.
    pub homoglyph_mode: HomoglyphMode,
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
    /// LSH algorithm, `ssdeep` or `tlsh` (`--lsh`): the reference page
    /// (`lsh_url`, else `domain`) is fetched before the scan and each row
    /// whose page could be fetched gets `ssdeep` or `tlsh`.
    pub lsh: Option<String>,
    /// The page whose content LSH compares against (`--lsh-url`).
    pub lsh_url: Option<String>,
    /// Perceptual hashing of screenshots (`--phash`): needs Chrome
    /// ([`ScanOptions::chrome_path`] or the standard locations). The
    /// reference page (`phash_url`, else `domain`) is rendered before the
    /// scan and each rendered row gets `phash`.
    pub phash: bool,
    /// The page pHash compares against (`--phash-url`).
    pub phash_url: Option<String>,
    /// Where pHash saves screenshots (`--screenshots`).
    pub screenshots: Option<PathBuf>,
    /// How the scan runs: threads, resolvers, the GeoIP database,
    /// banners, mxcheck, User-Agent, timeouts and DNS health.
    pub scan: ScanOptions,
}

impl Options {
    /// Upstream's defaults for `domain`: every fuzzer, no filters, a scan
    /// with [`ScanOptions::default`] (whose timeouts are upstream's
    /// defaults, not read from the environment: use
    /// [`ScanOptions::from_env`] for that).
    pub fn new(domain: impl Into<String>) -> Options {
        Options {
            domain: domain.into(),
            fuzzers: None,
            homoglyph_mode: HomoglyphMode::Normal,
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
#[derive(Debug)]
pub enum Error {
    /// An invalid option: upstream's `parser.error` message, word for word
    /// (the CLI prints it after the usage line and exits 2). An unparsable
    /// `domain` or `lsh_url` is one too: `invalid domain name: <input>`.
    Usage(String),
    /// A dictionary, TLD or suffix list file could not be read. Its
    /// message is upstream's `parser.error` text too.
    Input(InputError),
    /// The scan could not start (no resolvers, a bad nameserver, or a
    /// GeoIP database that cannot be opened).
    Scan(ScanError),
    /// No longer returned: LSH and pHash are available. Kept so that
    /// matches on it still compile.
    Unsupported(String),
    /// The LSH reference page could not be fetched (upstream prints
    /// `str(e)` and exits 1; [`FetchError::kind`] gives its class).
    Fetch(FetchError),
    /// The pHash reference page could not be rendered (upstream prints
    /// `str(e)` and exits 1).
    Browser(BrowserError),
    /// The cancel token fired before the run finished (see [`run`]).
    Cancelled,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Usage(msg) | Error::Unsupported(msg) => f.write_str(msg),
            Error::Input(e) => e.fmt(f),
            Error::Scan(e) => e.fmt(f),
            Error::Fetch(e) => e.fmt(f),
            Error::Browser(e) => e.fmt(f),
            Error::Cancelled => f.write_str("cancelled"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Error::Input(e) => Some(e),
            Error::Scan(e) => Some(e),
            Error::Fetch(e) => Some(e),
            Error::Browser(e) => Some(e),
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

/// What [`run`] returns: the rows, and what the scan had to say about the
/// run (the DNS health counts, deviation 20).
#[non_exhaustive]
#[derive(Clone, Debug, Default)]
pub struct RunOutput {
    /// The rows: generated (`list`), or scanned, filtered (`registered`,
    /// `unregistered`), cut to the first records (unless `all`) and filled
    /// with registration data (`whois`); always sorted.
    pub rows: Vec<Permutation>,
    /// [`Scanner::scan`]'s report; the default for `list`, which does not
    /// scan.
    pub report: ScanReport,
    /// With `phash` and [`ScanOptions::phash_reference_self_score`]: the
    /// pHash reference's self-score (see
    /// [`PhashReference::self_score`](crate::PhashReference::self_score)).
    /// Library only (deviation 31).
    pub reference_self_score: Option<u8>,
}

/// What [`validate_pre_output`] read: the fuzzer selection, the dictionary
/// and TLD lists and the suffix list.
pub struct Prepared {
    fuzzers: Vec<String>,
    homoglyph_mode: HomoglyphMode,
    dictionary: Vec<String>,
    tld: Vec<String>,
    /// `--psl-file`'s list; `None`: the embedded one.
    suffixes: Option<Arc<SuffixList>>,
}

impl fmt::Debug for Prepared {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Prepared")
            .field("fuzzers", &self.fuzzers)
            .field("homoglyph_mode", &self.homoglyph_mode)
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
    /// The parsed `lsh_url`.
    lsh_url: Option<Url>,
    /// The parsed `phash_url`.
    phash_url: Option<Url>,
    /// Shared with every [`Scanner`] built from this.
    geoip: Option<Arc<GeoIp>>,
    /// Where the run's browsers (the probe, the reference, the scan's) are
    /// registered, so that a signal handler can kill them.
    registry: BrowserRegistry,
    /// The proxy settings, read once per run, the first time they are
    /// needed (`scutil` can take up to 2 s on macOS).
    proxies: OnceLock<Arc<Proxies>>,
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

    /// A [`Scanner`] for this run, as [`run`] builds it: for the parsed
    /// domain, with the GeoIP database validation opened (shared, not
    /// opened again: `options.geoip` is not read) and the run's suffix list
    /// (`psl_file`'s, else the embedded one) for the DNS health recursion
    /// check. Pass the [`Options::scan`] that was validated.
    pub fn scanner(&self, options: ScanOptions) -> Result<Scanner, ScanError> {
        Scanner::with_geoip(options, &self.url, self.geoip.clone(), self.suffix_list())
    }

    /// `psl_file`'s list, shared; `None`: the embedded one.
    pub(crate) fn shared_suffixes(&self) -> Option<Arc<SuffixList>> {
        self.prepared.suffixes.clone()
    }

    /// The run's proxy settings, read the first time.
    pub(crate) fn proxies(&self, o: &ScanOptions) -> Arc<Proxies> {
        self.proxies
            .get_or_init(|| Arc::new(Proxies::system(&o.test_hooks)))
            .clone()
    }

    /// The pHash and LSH references of the run (L1484-1530), reported to
    /// `step` as upstream's CLI prints them:
    ///
    /// 1. with `lsh` or `phash`, the proxies in use (when there are any);
    /// 2. with `lsh`: the reference fetch (`lsh_url`, else `domain`) and,
    ///    once fetched, the page; a blank digest leaves LSH off;
    /// 3. with `phash`: the reference render (`phash_url`, else `domain`),
    ///    then [`RefStep::Debug`] when it rendered Chrome's error page.
    ///
    /// A failed fetch is [`Error::Fetch`], a failed render
    /// [`Error::Browser`]; either one cut short by `cancel` is
    /// [`Error::Cancelled`]. A `step` error stops here and is returned.
    pub(crate) fn page_references<E: From<Error>>(
        &self,
        o: &Options,
        cancel: &CancelToken,
        step: &mut dyn FnMut(RefStep<'_>) -> Result<(), E>,
    ) -> Result<PageReferences, E> {
        let mut refs = PageReferences::default();
        let lsh = given(&o.lsh);
        if lsh.is_none() && !o.phash {
            return Ok(refs);
        }
        let proxies = self.proxies(&o.scan);
        if !proxies.is_empty() {
            step(RefStep::Proxies(&proxies.distinct_values().join(" ")))?;
        }
        if let Some(name) = lsh {
            let algorithm = if name == "tlsh" {
                LshAlgorithm::Tlsh
            } else {
                LshAlgorithm::Ssdeep
            };
            let url = self.lsh_url.as_ref().unwrap_or(&self.url).full_uri(None);
            step(RefStep::Fetching(&url))?;
            let page = lsh_reference_with(&url, algorithm, &o.scan, &proxies, cancel).map_err(
                |e| match e {
                    FetchError::Cancelled => Error::Cancelled,
                    _ if cancel.is_cancelled() => Error::Cancelled,
                    e => Error::Fetch(e),
                },
            )?;
            step(RefStep::Fetched(&page))?;
            refs.lsh = Some((algorithm, page));
        }
        if o.phash {
            let url = self.phash_url.as_ref().unwrap_or(&self.url).full_uri(None);
            step(RefStep::Rendering(&url))?;
            let lines = Mutex::new(Vec::new());
            let on_debug = |m: &str| {
                lines
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .push(m.to_string())
            };
            let reference = phash_reference_with(
                &url,
                &o.scan,
                &proxies,
                &self.registry,
                cancel,
                Some(&on_debug),
            )
            .map_err(|e| {
                if cancel.is_cancelled() {
                    Error::Cancelled
                } else {
                    Error::Browser(e)
                }
            })?;
            for line in lines.into_inner().unwrap_or_else(|e| e.into_inner()) {
                step(RefStep::Debug(&line))?;
            }
            refs.phash = Some(reference.hash);
            refs.reference_self_score = reference.self_score;
            // Upstream sets the screenshot directory only with --phash.
            refs.screenshot_dir = given_path(&o.screenshots).map(Path::to_path_buf);
        }
        Ok(refs)
    }

    /// The scan of this run: [`scanner`](Self::scanner), then
    /// [`with_references`](Self::with_references).
    pub(crate) fn run_scanner(
        &self,
        options: ScanOptions,
        refs: PageReferences,
    ) -> Result<Scanner, ScanError> {
        let scanner = self.scanner(options.clone())?;
        Ok(self.with_references(scanner, &options, refs))
    }

    /// `scanner` with `refs`, the run's browser registry and, when `refs`
    /// has page steps, the run's proxies (read once).
    pub(crate) fn with_references(
        &self,
        scanner: Scanner,
        options: &ScanOptions,
        refs: PageReferences,
    ) -> Scanner {
        let page_steps = refs.lsh.is_some() || refs.phash.is_some();
        let scanner = scanner
            .with_page_references(refs)
            .with_browser_registry(self.registry.clone());
        if page_steps {
            scanner.with_proxies(self.proxies(options))
        } else {
            scanner
        }
    }

    /// The candidate rows, in generation order (L1455-1461): an
    /// [`Error::Usage`] when the domain cannot be permuted or the selected
    /// fuzzers give nothing.
    pub fn generate(&self) -> Result<Vec<Permutation>, Error> {
        let p = &self.prepared;
        let mut fuzz =
            Fuzzer::with_suffix_list(self.suffix_list(), &self.url.domain, &p.dictionary, &p.tld)
                .map_err(|_| invalid_domain(&self.input))?;
        fuzz.set_homoglyph_mode(p.homoglyph_mode);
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

/// A step of [`Validated::page_references`], for the CLI's lines.
pub(crate) enum RefStep<'a> {
    /// The proxies in use, space-separated (deviation 24).
    Proxies(&'a str),
    /// The LSH reference is being fetched from this URL.
    Fetching(&'a str),
    /// The LSH reference was fetched.
    Fetched(&'a ReferencePage),
    /// The pHash reference is being rendered from this URL.
    Rendering(&'a str),
    /// A debug line (for `on_debug`; the CLI prints it when the `DEBUG`
    /// environment variable is set, deviation 19).
    Debug(&'a str),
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
/// 0. `lsh` outside `ssdeep`/`tlsh`, `Some("")` included: argparse's
///    `choices` error, which upstream's library mode raises first, as it
///    parses an argv built from its keyword arguments (the CLI meets it
///    while parsing);
/// 1. `registered` with `unregistered`;
/// 2. `lsh_url` without `lsh`; `phash_url` or `screenshots` without
///    `phash`;
/// 3. `format`, then `threads` (`scan.threads` 0);
/// 4. `fuzzers`: `dictionary` or `tld` without their fuzzer, then unknown
///    names;
/// 5. the `scan.resolvers` list ([`Resolvers::Custom`]);
/// 6. reading `dictionary`, `tld`, then `psl_file` (deviation 14).
///
/// (Upstream's `--ssdeep` and `--ssdeep-url` deprecation warnings sit
/// between 1 and 2; they are the CLI's.)
pub fn validate_pre_output(o: &Options) -> Result<Prepared, Error> {
    if let Some(msg) = o.lsh.as_deref().and_then(lsh_choice_error) {
        return Err(Error::Usage(msg));
    }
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
    // Checked in the library too, where upstream's kwargs mode skips it
    // (deviation 33).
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
        // Upstream's `[x.strip().lower() for x in set(split(','))]`
        // de-duplicates before stripping and lowering, so it can keep
        // equal names twice ("a, a"). Here they are de-duplicated after:
        // the checks below only ask whether a name is present, and the
        // Fuzzer runs each named fuzzer once either way, so the result is
        // the same. The order is the first-seen order (upstream's is set
        // order, which no check depends on).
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
        // The opt-in fuzzers are accepted too; the error lists only
        // upstream's names, as upstream prints it.
        if !fuzzers
            .iter()
            .all(|f| ALL_FUZZERS.contains(&f.as_str()) || OPT_IN_FUZZERS.contains(&f.as_str()))
        {
            return Err(Error::Usage(format!(
                "argument --fuzzers takes a comma-separated list with at least one of the following: {}",
                ALL_FUZZERS.join(" ")
            )));
        }
    }

    if let Resolvers::Custom(list) = &o.scan.resolvers
        && let Some(bad) = list.iter().find(|a| !valid_nameserver(a))
    {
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
        homoglyph_mode: o.homoglyph_mode,
        dictionary,
        tld,
        suffixes,
    })
}

/// The checks upstream makes after opening `-o` (L1414-1453), in its
/// order:
///
/// 1. the `lsh_url` parse (with `lsh`);
/// 2. with `phash`: whether a browser can be started (upstream's
///    `_ = HeadlessBrowser()`, [`probe_browser`](crate::probe_browser)),
///    whose error text is a usage error; then write and search access to
///    `screenshots` (`insufficient access permissions: <dir>`); then the
///    `phash_url` parse. The probe runs for `format` `list` too, as
///    upstream's does;
/// 3. the GeoIP database open (`scan.geoip`; [`Error::Scan`] with
///    [`ScanError::GeoipDatabase`]);
/// 4. the `domain` parse.
pub fn validate_post_output(o: &Options, p: Prepared) -> Result<Validated, Error> {
    validate_post_output_with(o, p, BrowserRegistry::default())
}

/// [`validate_post_output`] with the run's browser registry (the CLI's,
/// which its signal handler kills).
pub(crate) fn validate_post_output_with(
    o: &Options,
    p: Prepared,
    registry: BrowserRegistry,
) -> Result<Validated, Error> {
    let mut lsh_url = None;
    if given(&o.lsh).is_some()
        && let Some(url) = given(&o.lsh_url)
    {
        lsh_url = Some(Url::parse(url).map_err(|_| invalid_domain(url))?);
    }
    let proxies: OnceLock<Arc<Proxies>> = OnceLock::new();
    let mut phash_url = None;
    // Upstream's `if args.phash or args.screenshots`: `screenshots`
    // without `phash` was refused before.
    if o.phash {
        let read = || {
            Proxies::clone(proxies.get_or_init(|| Arc::new(Proxies::system(&o.scan.test_hooks))))
        };
        probe_browser_with(&o.scan, read, &registry).map_err(|e| Error::Usage(e.to_string()))?;
        if let Some(dir) = given_path(&o.screenshots) {
            let flags = nix::unistd::AccessFlags::W_OK | nix::unistd::AccessFlags::X_OK;
            if nix::unistd::access(dir, flags).is_err() {
                return Err(Error::Usage(format!(
                    "insufficient access permissions: {}",
                    dir.display()
                )));
            }
        }
        if let Some(url) = given(&o.phash_url) {
            phash_url = Some(Url::parse(url).map_err(|_| invalid_domain(url))?);
        }
    }
    let geoip = o
        .scan
        .geoip
        .as_deref()
        .map(GeoIp::open)
        .transpose()?
        .map(Arc::new);
    let url = Url::parse(&o.domain).map_err(|_| invalid_domain(&o.domain))?;
    Ok(Validated {
        prepared: p,
        input: o.domain.clone(),
        url,
        lsh_url,
        phash_url,
        geoip,
        registry,
        proxies,
    })
}

/// Upstream's `run(**kwargs)`, without printing (deviation 10):
///
/// 1. [`validate_pre_output`] and [`validate_post_output`];
/// 2. generate the candidates ([`Validated::generate`]);
/// 3. for `format` `list`: return them sorted, without scanning
///    (L1466-1470);
/// 4. with `lsh`, fetch the LSH reference page ([`Error::Fetch`] if it
///    fails); with `phash`, render the pHash reference page
///    ([`Error::Browser`] if it fails). The proxy settings are read once
///    for the whole run;
/// 5. otherwise scan them with [`Scanner::scan`], keep the rows
///    `registered`/`unregistered` select (first records only unless
///    `all`; with DNS health handling on, `unregistered` leaves out the
///    rows an outage left `NotScanned`), fill registration data if
///    `whois`, and return them sorted, with the scan's [`ScanReport`].
///
/// # Callbacks
///
/// `cb` goes to the scan. `on_row` therefore sees **every** scanned row,
/// as it finishes: before the `registered`/`unregistered` filter, with
/// all its DNS records (the `all` cut comes later), and without
/// registration fields (`whois` runs after the scan). The returned rows
/// are the filtered, cut and filled ones. `on_progress` follows the scan;
/// `on_debug` also gets the error of each failed WHOIS lookup.
///
/// # Cancellation
///
/// Once `cancel` fires during the scan or the registration lookups, `run`
/// stops them and returns [`Error::Cancelled`]: no partial result is
/// returned, but the rows finished before that have already reached
/// `on_row`. A cancel during the reference fetch or render returns
/// [`Error::Cancelled`] too, and kills the reference browser. The token
/// is not consulted while validating nor on the `list` path, which never
/// touches the network. With `phash`, validation includes the browser
/// probe, which cannot be cancelled: up to 30 s for Chrome to start (it
/// is then killed at once, not closed), and on macOS first up to 2 s for
/// `scutil --proxy` when the environment sets no proxy. A cancel during
/// it takes effect once validation is over.
pub fn run(o: &Options, cancel: &CancelToken, cb: ScanCallbacks<'_>) -> Result<RunOutput, Error> {
    let prepared = validate_pre_output(o)?;
    let validated = validate_post_output(o, prepared)?;
    let mut rows = validated.generate()?;
    if o.format.as_deref() == Some("list") {
        sort_permutations(&mut rows);
        return Ok(RunOutput {
            rows,
            report: ScanReport::default(),
            reference_self_score: None,
        });
    }
    let refs = validated.page_references(o, cancel, &mut |step| {
        if let (RefStep::Debug(m), Some(f)) = (step, cb.on_debug) {
            f(m);
        }
        Ok::<(), Error>(())
    })?;
    let reference_self_score = refs.reference_self_score;
    let scanner = validated.run_scanner(o.scan.clone(), refs)?;
    let on_debug = cb.on_debug;
    let report = scanner.scan(&mut rows, cancel, cb);
    if cancel.is_cancelled() {
        return Err(Error::Cancelled);
    }
    let mut rows = select_rows(&rows, o);

    if o.whois {
        let reg = registration(o, validated.shared_suffixes());
        fill_registration_debug(&mut rows, &reg, cancel, o.scan.threads, on_debug, None);
        if cancel.is_cancelled() {
            return Err(Error::Cancelled);
        }
    }
    sort_permutations(&mut rows);
    Ok(RunOutput {
        rows,
        report,
        reference_self_score,
    })
}

/// The scanned rows `registered` and `unregistered` keep, with only the
/// first record of each type unless `all` (upstream's
/// `fuzz.permutations()`, L1584), sorted. With DNS health handling on,
/// `unregistered` also leaves out the `NotScanned` rows (deviation 20):
/// they were never looked up, so they are not known to be unregistered.
pub(crate) fn select_rows(rows: &[Permutation], o: &Options) -> Vec<Permutation> {
    let mut rows = permutations(rows, o.registered, o.unregistered, o.all, false);
    if o.unregistered && !o.registered && !o.scan.strict_parity {
        rows.retain(|r| r.dns_status != Some(DnsStatus::NotScanned));
    }
    rows
}

/// The registration lookups of a run: over `psl_file`'s list
/// (`suffixes`) or the embedded one.
pub(crate) fn registration(o: &Options, suffixes: Option<Arc<SuffixList>>) -> Registration {
    Registration::for_run(&o.scan.tunables, suffixes, &o.scan.test_hooks)
        .allow_private_targets(o.scan.allow_private_targets)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unregistered_leaves_out_rows_never_scanned() {
        let mut timeout = Permutation::new("addition", "slow.test");
        timeout.dns_status = Some(DnsStatus::Timeout);
        let mut skipped = Permutation::new("addition", "skipped.test");
        skipped.dns_status = Some(DnsStatus::NotScanned);
        let mut found = Permutation::new("addition", "found.test");
        found.dns_a = Some(vec!["192.0.2.1".to_string()]);
        found.dns_status = Some(DnsStatus::Resolved);
        let rows = [timeout, skipped, found];
        let domains = |o: &Options| -> Vec<String> {
            select_rows(&rows, o)
                .into_iter()
                .map(|r| r.domain)
                .collect()
        };
        let mut o = Options::new("origin.test");
        assert_eq!(
            domains(&o),
            ["found.test", "skipped.test", "slow.test"],
            "no filter"
        );
        o.unregistered = true;
        // Timeout rows stay, as upstream lists them.
        assert_eq!(domains(&o), ["slow.test"]);
        o.scan.strict_parity = true;
        assert_eq!(domains(&o), ["skipped.test", "slow.test"]);
        o.scan.strict_parity = false;
        o.unregistered = false;
        o.registered = true;
        assert_eq!(domains(&o), ["found.test"]);
    }
}
