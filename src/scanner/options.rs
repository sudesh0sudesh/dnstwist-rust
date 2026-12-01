//! Scanner options: [`ScanOptions`], the timeout [`Tunables`] and the
//! test hooks.

use crate::py::{py_float, py_int};
use crate::scanner::phash::PhashAlgorithm;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// `REQUEST_TIMEOUT_DNS` (L144).
const DEFAULT_DNS_TIMEOUT: f64 = 2.5;
/// `REQUEST_RETRIES_DNS` (L145).
const DEFAULT_DNS_RETRIES: i64 = 2;
/// `REQUEST_TIMEOUT_HTTP` (L146).
const DEFAULT_HTTP_TIMEOUT: f64 = 5.0;
/// `REQUEST_TIMEOUT_SMTP` (L147).
const DEFAULT_SMTP_TIMEOUT: f64 = 5.0;
/// `WEBDRIVER_PAGELOAD_TIMEOUT` (L148).
const DEFAULT_PAGELOAD_TIMEOUT: f64 = 12.0;
/// `ScanOptions::dns_outage_budget` (deviation 20).
const DEFAULT_DNS_OUTAGE_BUDGET: Duration = Duration::from_secs(60);

/// The network and page-load timeouts, in seconds as upstream keeps them
/// (L143-153).
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq)]
pub struct Tunables {
    /// `REQUEST_TIMEOUT_DNS`: the per-attempt DNS timeout.
    pub dns_timeout: f64,
    /// `REQUEST_RETRIES_DNS`: one resolution may take `dns_timeout` times
    /// this in all.
    pub dns_retries: i64,
    /// `REQUEST_TIMEOUT_HTTP`.
    pub http_timeout: f64,
    /// `REQUEST_TIMEOUT_SMTP`.
    pub smtp_timeout: f64,
    /// `WEBDRIVER_PAGELOAD_TIMEOUT`: how long Chrome may take to load a
    /// page for pHash.
    pub pageload_timeout: f64,
}

impl Default for Tunables {
    fn default() -> Tunables {
        Tunables {
            dns_timeout: DEFAULT_DNS_TIMEOUT,
            dns_retries: DEFAULT_DNS_RETRIES,
            http_timeout: DEFAULT_HTTP_TIMEOUT,
            smtp_timeout: DEFAULT_SMTP_TIMEOUT,
            pageload_timeout: DEFAULT_PAGELOAD_TIMEOUT,
        }
    }
}

impl Tunables {
    /// The tunables from the environment, as L143-153 reads them: each
    /// variable through Python's `float()` or `int()`, falling back to the
    /// default when it is unset or does not parse (a value that is not
    /// UTF-8 cannot parse either).
    pub fn from_env() -> Tunables {
        Tunables::from_lookup(|name| std::env::var_os(name).and_then(|v| v.into_string().ok()))
    }

    /// [`from_env`](Self::from_env) over any variable lookup.
    pub(crate) fn from_lookup(get: impl Fn(&str) -> Option<String>) -> Tunables {
        let float =
            |name: &str, default: f64| get(name).and_then(|v| py_float(&v)).unwrap_or(default);
        Tunables {
            dns_timeout: float("REQUEST_TIMEOUT_DNS", DEFAULT_DNS_TIMEOUT),
            dns_retries: get("REQUEST_RETRIES_DNS")
                .and_then(|v| py_int(&v))
                .unwrap_or(DEFAULT_DNS_RETRIES),
            http_timeout: float("REQUEST_TIMEOUT_HTTP", DEFAULT_HTTP_TIMEOUT),
            smtp_timeout: float("REQUEST_TIMEOUT_SMTP", DEFAULT_SMTP_TIMEOUT),
            pageload_timeout: float("WEBDRIVER_PAGELOAD_TIMEOUT", DEFAULT_PAGELOAD_TIMEOUT),
        }
    }

    /// `dns_timeout` as a `Duration`.
    pub(crate) fn dns_timeout(&self) -> Duration {
        seconds(self.dns_timeout, DEFAULT_DNS_TIMEOUT)
    }

    /// `http_timeout` as a `Duration` (RDAP; banners use upstream's fixed
    /// 2.0 s).
    pub(crate) fn http_timeout(&self) -> Duration {
        seconds(self.http_timeout, DEFAULT_HTTP_TIMEOUT)
    }

    /// `smtp_timeout` as a `Duration`.
    pub(crate) fn smtp_timeout(&self) -> Duration {
        seconds(self.smtp_timeout, DEFAULT_SMTP_TIMEOUT)
    }

    /// `pageload_timeout` as a `Duration`.
    pub(crate) fn pageload_timeout(&self) -> Duration {
        seconds(self.pageload_timeout, DEFAULT_PAGELOAD_TIMEOUT)
    }
}

/// [`Tunables::from_lookup`] for the integration tests.
#[doc(hidden)]
pub fn tunables_from_lookup(get: impl Fn(&str) -> Option<String>) -> Tunables {
    Tunables::from_lookup(get)
}

/// Seconds as a `Duration`. NaN, infinite and negative values fall back to
/// `default` (deviation 19: upstream would crash later); a finite value too
/// large for a `Duration` saturates.
fn seconds(value: f64, default: f64) -> Duration {
    let value = if value.is_finite() && value >= 0.0 {
        value
    } else {
        default
    };
    Duration::try_from_secs_f64(value).unwrap_or(Duration::MAX)
}

/// Which DNS servers a scan queries ([`ScanOptions::resolvers`]).
///
/// Only the DNS fields (`dns_ns`, `dns_a`, `dns_aaaa`, `dns_mx`) come from
/// these. Banners, mxcheck, WHOIS, page fetches and Chrome resolve their
/// targets through the system resolver, as upstream does.
#[non_exhaustive]
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum Resolvers {
    /// Cloudflare and Google (deviation 25, the default): `1.1.1.1`,
    /// `1.0.0.1`, `8.8.8.8`, `8.8.4.4`, plus `2606:4700:4700::1111`,
    /// `2606:4700:4700::1001`, `2001:4860:4860::8888` and
    /// `2001:4860:4860::8844` when the host has a usable IPv6 route (a UDP
    /// `connect` towards `2606:4700:4700::1111` picks a global unicast
    /// source address that is not a 6to4 or Teredo tunnel's; nothing is
    /// sent). Upstream uses the system's
    /// resolvers instead; filtering ISP resolvers hide 12-23 % of the
    /// registered rows behind a block page.
    #[default]
    Public,
    /// The system's resolvers, as upstream: the nameservers in
    /// `/etc/resolv.conf` (CLI `--nameservers system`). None there, or no
    /// readable file, is `ScanError::NoResolvers` (deviation 18).
    System,
    /// These servers (upstream `--nameservers LIST`, already split at
    /// commas): IPv4 or IPv6 addresses (deviation 13) or DoH `https` URLs.
    /// An empty list is `ScanError::NoResolvers`.
    Custom(Vec<String>),
}

/// How a [`Scanner`](crate::Scanner) runs.
#[non_exhaustive]
#[derive(Clone, Debug)]
pub struct ScanOptions {
    /// Worker threads (upstream `--threads`); 0 counts as 1.
    pub threads: usize,
    /// Which DNS servers to query. Default [`Resolvers::Public`]
    /// (deviation 25); upstream queries the system's
    /// ([`Resolvers::System`]).
    pub resolvers: Resolvers,
    /// The GeoIP database (upstream `--geoip`): the country of each row's
    /// first A address. [`Scanner::new`](crate::Scanner::new) opens it and
    /// fails with `ScanError::GeoipDatabase` when it cannot.
    /// [`default_geoip_path`](crate::default_geoip_path) is where the CLI
    /// looks.
    pub geoip: Option<PathBuf>,
    /// Fetch HTTP and SMTP banners (upstream `--banners`).
    pub banners: bool,
    /// Check whether mail servers accept any recipient (upstream
    /// `--mxcheck`).
    pub mxcheck: bool,
    /// Allow banners, mxcheck, WHOIS (referral servers included), the
    /// candidates' page fetches for LSH (every redirect and meta-refresh
    /// hop) and Chrome's renders for pHash (every connection the page
    /// makes, through the in-process guard proxy) to connect to
    /// non-public addresses (loopback, private, link-local, CGNAT,
    /// multicast, documentation, reserved ...). Off by default (deviation
    /// 21): a candidate domain's A and MX records, its web server's
    /// redirects and subresources, and the `refer:` lines of WHOIS replies
    /// are attacker-controlled and would otherwise point the scanner at
    /// the operator's own network. The reference pages (`--lsh-url`,
    /// `--phash-url`, the input URL) and requests sent through a
    /// user-configured proxy are never guarded. Independent of
    /// `strict_parity`.
    pub allow_private_targets: bool,
    /// The HTTP `User-Agent` (upstream `--useragent`).
    pub useragent: String,
    /// The network and page-load timeouts.
    pub tunables: Tunables,
    /// The Chrome or Chromium executable for pHash (hidden CLI flag
    /// `--chrome PATH`); a path that is not an executable file is an error
    /// (`Chrome not found at <path> (not an executable file)`). `None`: the
    /// standard install locations (`/Applications` and `~/Applications` on
    /// macOS, `PATH` elsewhere). Chrome is never downloaded (deviation
    /// 23).
    pub chrome_path: Option<PathBuf>,
    /// Turn the DNS health handling off (deviation 20): no probes, no
    /// skipping of down resolvers, no pause or re-queue, no warm retry
    /// after a timeout (deviation 26), and no `dns_status` on the rows.
    /// The [`ScanReport`](crate::ScanReport) counts only `timeouts`. Off
    /// by default.
    pub strict_parity: bool,
    /// How long, in all, every resolver may be down before the scan stops
    /// and leaves the unfinished rows `NotScanned` (deviation 20). Default
    /// 60 s.
    pub dns_outage_budget: Duration,
    /// The wildcard probe (deviation 29; CLI `--wildcard-check`): each
    /// registered row gets [`Permutation::wildcard`](crate::Permutation::wildcard),
    /// from one probe per distinct parent (the domain without its first
    /// label): `true` when `<16 random hex>.<parent> A` gets NOERROR (an
    /// answer or NODATA), `false` when it gets NXDOMAIN, left out when the
    /// probe gets neither. Rows are marked, never dropped. Off by default;
    /// independent of `strict_parity`.
    pub wildcard_check: bool,
    /// The filtered-resolver check (deviation 30; CLI `--resolver-check`):
    /// each scan call first runs
    /// [`Scanner::check_resolvers`](crate::Scanner::check_resolvers) and
    /// puts what it finds in
    /// [`ScanReport::resolver_warnings`](crate::ScanReport::resolver_warnings).
    /// Warnings only: the rows are the same. Off by default; independent
    /// of `strict_parity`.
    pub resolver_check: bool,
    /// The extra DNS records (deviation 36; CLI `--extra-dns`): each row
    /// that is registered after upstream's lookups (NS, A, AAAA or MX
    /// answered) also asks for TXT at the domain and at `_dmarc.<domain>`
    /// and for CAA, and gets
    /// [`Permutation::dns_spf`](crate::Permutation::dns_spf),
    /// [`dns_dmarc`](crate::Permutation::dns_dmarc) and
    /// [`dns_caa`](crate::Permutation::dns_caa) when such records exist.
    /// Any lookup error leaves the field out. The lookups never change
    /// `dns_status` and do not feed the DNS health handling. Off by
    /// default; independent of `strict_parity`.
    pub extra_dns: bool,
    /// The animation settle wait for pHash (deviation 23; hidden CLI flag
    /// `--phash-settle`; Plan 4 user decision U-D3): before each
    /// screenshot (the reference's too), wait until the page's running
    /// finite CSS and Web Animations that can end within 1.5 s have
    /// ended, then two animation frames. Infinite animations and longer
    /// ones are not waited for; the wait never takes more than 2 s, a page
    /// that does not answer is captured anyway, and a cancel ends it. A
    /// page whose load-time fade upstream catches at a random point then
    /// gives the same pHash every run. It captures later than
    /// chromedriver, so it is off by default (upstream's capture point);
    /// independent of `strict_parity`. Used only with pHash.
    pub phash_settle_animations: bool,
    /// The visual hash pHash scores with (deviation 31; CLI
    /// `--phash-algo`): [`PhashAlgorithm::Ahash`], upstream's, by default.
    /// [`PhashAlgorithm::Dct`] is the opt-in DCT hash; with it, a row
    /// whose page (or a reference whose page) is blank gets no `phash`.
    /// The reference ([`phash_reference`](crate::phash_reference)) is
    /// hashed with it, and each row with the reference's algorithm.
    pub phash_algorithm: PhashAlgorithm,
    /// The reference self-score (deviation 31; library only): the pHash
    /// reference page is loaded again in the same browser, a warm reload
    /// (its cache and cookies kept, not an independent cold load), and
    /// the two captures scored against each other
    /// ([`PhashReference::self_score`](crate::PhashReference::self_score),
    /// [`RunOutput::reference_self_score`](crate::RunOutput::reference_self_score)).
    /// A low score means the reference changes between renders
    /// (animations, rotating banners, slow loads), so its row scores are
    /// unreliable. It costs one more load of the reference page, so it is
    /// off by default.
    pub phash_reference_self_score: bool,
    #[doc(hidden)]
    pub test_hooks: TestHooks,
}

impl Default for ScanOptions {
    /// Upstream's defaults, except the resolvers: `min(32, CPUs + 4)`
    /// threads, the public resolvers (deviation 25), no GeoIP, banners or mxcheck, upstream's User-Agent and
    /// the default tunables (not read from the environment); DNS health
    /// handling on, with a 60 s outage budget; no wildcard probe,
    /// resolver check, extra DNS records or animation settle wait; upstream's pHash, without
    /// a reference self-score.
    fn default() -> ScanOptions {
        ScanOptions {
            threads: default_threads(),
            resolvers: Resolvers::Public,
            geoip: None,
            banners: false,
            mxcheck: false,
            allow_private_targets: false,
            useragent: default_useragent(),
            tunables: Tunables::default(),
            chrome_path: None,
            strict_parity: false,
            dns_outage_budget: DEFAULT_DNS_OUTAGE_BUDGET,
            wildcard_check: false,
            resolver_check: false,
            extra_dns: false,
            phash_settle_animations: false,
            phash_algorithm: PhashAlgorithm::Ahash,
            phash_reference_self_score: false,
            test_hooks: TestHooks::default(),
        }
    }
}

impl ScanOptions {
    /// [`default`](Self::default) with the tunables read from the
    /// environment ([`Tunables::from_env`]), as the CLI and upstream do.
    /// The library reads the environment only through this (or
    /// `Tunables::from_env`).
    pub fn from_env() -> ScanOptions {
        ScanOptions {
            tunables: Tunables::from_env(),
            ..ScanOptions::default()
        }
    }
}

/// `THREAD_COUNT_DEFAULT = min(32, os.cpu_count() + 4)` (L140). The one
/// source of the default, for the library and the CLI's help text.
pub(crate) fn default_threads() -> usize {
    let cpus = std::thread::available_parallelism().map_or(1, |n| n.get());
    32.min(cpus + 4)
}

/// Python's `sys.platform` for this build.
pub(crate) fn python_platform() -> &'static str {
    match std::env::consts::OS {
        "macos" => "darwin",
        "windows" => "win32",
        os => os,
    }
}

/// `USER_AGENT_STRING` (L139) as Python on `platform` builds it:
/// `sys.maxsize.bit_length() + 1` is the pointer width (64 on 64-bit
/// builds). The one source of the default, for the library and the CLI.
pub(crate) fn useragent_for(platform: &str) -> String {
    let bits = usize::BITS;
    format!(
        "Mozilla/5.0 ({platform} {bits}-bit) dnstwist/{}",
        crate::VERSION
    )
}

/// `USER_AGENT_STRING` (L139) for this build.
fn default_useragent() -> String {
    useragent_for(python_platform())
}

/// Hooks for tests. Not part of the public API.
///
/// With the `test-hooks` feature the binary reads them as JSON from
/// `DNSTWIST_RUST_TEST_HOOKS` (durations in seconds; `health_log` cannot
/// be set that way).
#[doc(hidden)]
#[derive(Clone, Debug, Default)]
#[cfg_attr(
    feature = "test-hooks",
    derive(serde::Deserialize),
    serde(default, deny_unknown_fields)
)]
pub struct TestHooks {
    /// Non-empty: the scanner queries exactly these Do53 servers (UDP, with
    /// TCP fallback, on the given ports) and never reads the system's
    /// configuration nor `ScanOptions::resolvers`.
    pub dns_servers: Vec<SocketAddr>,
    /// `Some`: [`Resolvers::Public`] takes this as the answer to "does the
    /// host have a usable IPv6 route?" instead of checking.
    pub public_ipv6: Option<bool>,
    /// `Some`: [`Resolvers::System`] reads this file instead of
    /// `/etc/resolv.conf`.
    pub resolv_conf: Option<PathBuf>,
    /// `None`: connect for real. `Some(map)`: every TCP connect is looked
    /// up by the literal `(host, port)` it was given and goes to the mapped
    /// address instead, bypassing the private-target guard (deviation 21).
    /// - Banners, SMTP and WHOIS (`net::connect`): anything unmapped fails
    ///   with `ConnectionRefused` (default deny).
    /// - Page fetches (`net::connect_host`): anything unmapped goes to
    ///   `resolve_map`, and fails like getaddrinfo's `EAI_NONAME` when
    ///   that does not list it either; the system resolver is never asked.
    pub connect_map: Option<Vec<((String, u16), SocketAddr)>>,
    /// `Some(map)`: page fetches resolve a host through this list instead
    /// of the system resolver (any port); a name it does not list fails
    /// like getaddrinfo's `EAI_NONAME`, and so does a port outside
    /// 0-65535. Unlike `connect_map`, the private-target guard still
    /// applies to the addresses, so tests can point a name at a loopback
    /// fake and check that a guarded fetch refuses it. JSON:
    /// `[["name", ["127.0.0.1", "::1"]], ...]`.
    pub resolve_map: Option<Vec<(String, Vec<IpAddr>)>>,
    /// With `resolve_map`: each lookup through it takes this long (a slow
    /// resolver), cancellable and bounded by the connect's ceiling.
    #[cfg_attr(feature = "test-hooks", serde(deserialize_with = "seconds_opt"))]
    pub resolve_delay: Option<Duration>,
    /// Where RDAP fetches its bootstrap file (plain `http` allowed). With
    /// `connect_map` set and this `None`, RDAP is off: tests never reach
    /// IANA.
    pub rdap_bootstrap_url: Option<String>,
    /// `Some`: the resolvers shuffle their nameservers from this seed
    /// instead of OS randomness.
    pub shuffle_seed: Option<u64>,
    /// The DNS health layer's backoff unit: a down resolver is re-probed
    /// after 1, 2, 4 ... 30 of these. `None`: one second.
    #[cfg_attr(feature = "test-hooks", serde(deserialize_with = "seconds_opt"))]
    pub health_backoff_unit: Option<Duration>,
    /// `Some`: the DNS health layer appends each event here (`suspect N`,
    /// `probe N pass`, `down N`, `requeue DOMAIN`, `pause` ...).
    #[cfg_attr(feature = "test-hooks", serde(skip))]
    pub health_log: Option<Arc<Mutex<Vec<String>>>>,
    /// CLI only: `Some` replaces the generated candidates with these
    /// `(fuzzer, domain)` rows, once the options are validated.
    pub candidates: Option<Vec<(String, String)>>,
    /// CLI only: wait this long before starting the scan workers (after
    /// the banner), so that a test can interrupt the run before they
    /// start.
    #[cfg_attr(feature = "test-hooks", serde(deserialize_with = "seconds_opt"))]
    pub scan_start_delay: Option<Duration>,
    /// CLI only: the SIGINT/SIGTERM handler waits this long (after
    /// cancelling the run) before it writes to stderr, as a blocked stderr
    /// would make it wait.
    #[cfg_attr(feature = "test-hooks", serde(deserialize_with = "seconds_opt"))]
    pub signal_write_delay: Option<Duration>,
    /// `Some`: the proxy settings, replacing the system's (the environment
    /// and macOS's), as `urllib.request.getproxies()` would return them
    /// (scheme, proxy URL); a `no` entry is the bypass list. `None` with a
    /// network hook (`connect_map`, `resolve_map`, `dns_servers`) set: no
    /// proxies.
    pub proxies: Option<Vec<(String, String)>>,
    /// `Some`: the browser probe (does Chrome launch?) gives this instead
    /// of launching Chrome, for tests that need pHash validation to pass
    /// or fail without a browser. JSON: `{"Ok": null}` or
    /// `{"Err": "reason"}`.
    pub browser_probe: Option<Result<(), String>>,
}

impl TestHooks {
    /// Whether a hook replaces the network (`connect_map`, `resolve_map`
    /// or `dns_servers`): tests must then never reach the machine's own
    /// settings (proxies) or the real network.
    pub(crate) fn network_hooked(&self) -> bool {
        self.connect_map.is_some() || self.resolve_map.is_some() || !self.dns_servers.is_empty()
    }
}

/// An optional duration given in seconds (`DNSTWIST_RUST_TEST_HOOKS`).
#[cfg(feature = "test-hooks")]
fn seconds_opt<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<Duration>, D::Error> {
    let secs: Option<f64> = serde::Deserialize::deserialize(d)?;
    secs.map(|s| Duration::try_from_secs_f64(s).map_err(serde::de::Error::custom))
        .transpose()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn tunables(vars: &[(&str, &str)]) -> Tunables {
        let vars: HashMap<String, String> = vars
            .iter()
            .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
            .collect();
        Tunables::from_lookup(|name| vars.get(name).cloned())
    }

    #[test]
    fn tunables_parse_like_python() {
        assert_eq!(tunables(&[]), Tunables::default());
        let t = tunables(&[
            ("REQUEST_TIMEOUT_DNS", " 0.3 "),
            ("REQUEST_RETRIES_DNS", "1_0"),
            ("REQUEST_TIMEOUT_HTTP", "1e1"),
            ("REQUEST_TIMEOUT_SMTP", "-2"),
        ]);
        assert_eq!(t.dns_timeout, 0.3);
        assert_eq!(t.dns_retries, 10);
        assert_eq!(t.http_timeout, 10.0);
        assert_eq!(t.smtp_timeout, -2.0);
        // A parse error keeps the default.
        let t = tunables(&[
            ("REQUEST_TIMEOUT_DNS", "fast"),
            ("REQUEST_RETRIES_DNS", "2.0"),
            ("REQUEST_TIMEOUT_HTTP", ""),
        ]);
        assert_eq!(t, Tunables::default());
    }

    #[test]
    fn durations_clamp_unusable_values() {
        let mut t = Tunables {
            dns_timeout: 0.25,
            ..Tunables::default()
        };
        assert_eq!(t.dns_timeout(), Duration::from_millis(250));
        for bad in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY, -1.0] {
            t.dns_timeout = bad;
            t.http_timeout = bad;
            t.smtp_timeout = bad;
            assert_eq!(t.dns_timeout(), Duration::from_millis(2500));
            assert_eq!(t.http_timeout(), Duration::from_secs(5));
            assert_eq!(t.smtp_timeout(), Duration::from_secs(5));
        }
        t.dns_timeout = 1e300;
        assert_eq!(t.dns_timeout(), Duration::MAX);
        t.dns_timeout = 0.0;
        assert_eq!(t.dns_timeout(), Duration::ZERO);
    }

    #[cfg(feature = "test-hooks")]
    #[test]
    fn browser_probe_hook_json() {
        let ok: TestHooks = serde_json::from_str(r#"{"browser_probe": {"Ok": null}}"#).unwrap();
        assert_eq!(ok.browser_probe, Some(Ok(())));
        let err: TestHooks =
            serde_json::from_str(r#"{"browser_probe": {"Err": "no Chrome"}}"#).unwrap();
        assert_eq!(err.browser_probe, Some(Err("no Chrome".to_string())));
        let none: TestHooks = serde_json::from_str("{}").unwrap();
        assert_eq!(none.browser_probe, None);
    }

    #[test]
    fn pageload_timeout_falls_back_like_the_others() {
        let mut t = Tunables::default();
        assert_eq!(t.pageload_timeout(), Duration::from_secs(12));
        t.pageload_timeout = 0.5;
        assert_eq!(t.pageload_timeout(), Duration::from_millis(500));
        for bad in [f64::NAN, f64::INFINITY, -1.0] {
            t.pageload_timeout = bad;
            assert_eq!(t.pageload_timeout(), Duration::from_secs(12));
        }
    }

    #[test]
    fn default_useragent_matches_upstream_shape() {
        let ua = default_useragent();
        assert!(ua.starts_with("Mozilla/5.0 ("), "{ua}");
        assert!(ua.ends_with(") dnstwist/20250130"), "{ua}");
    }

    #[test]
    fn default_useragent_uses_the_platform_name() {
        #[cfg(target_pointer_width = "64")]
        assert_eq!(
            useragent_for("darwin"),
            "Mozilla/5.0 (darwin 64-bit) dnstwist/20250130"
        );
    }
}
