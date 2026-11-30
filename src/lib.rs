//! Rust port of dnstwist, matching the pinned upstream byte for byte.
//!
//! The items re-exported here are the library's public API. The `cli`
//! module backs the `dnstwist-rust` binary and is not part of it.

#[doc(hidden)]
pub mod cli;
pub mod format;
pub mod fuzzer;
pub mod idna;
mod py;
mod run;
mod scanner;
pub mod tld;
pub mod url;

pub use format::{CliStyle, Format};
pub use fuzzer::{
    ALL_FUZZERS, DEFAULT_FUZZERS, DnsStatus, Fuzzer, FuzzerError, HomoglyphMode, InputError,
    NotUtf8, OPT_IN_FUZZERS, Permutation, UnknownHomoglyphMode, parse_dictionary,
    parse_tld_dictionary, permutations, read_dictionary, read_tld_dictionary, sort_permutations,
};
pub use idna::{IdnaError, decode, encode};
pub use run::{
    Error, Options, Prepared, RunOutput, Validated, run, validate_post_output, validate_pre_output,
};
pub use scanner::{
    BrowserError, BrowserRegistry, CancelToken, FetchError, FetchErrorKind, FetchOptions,
    LshAlgorithm, MAX_WHOIS_AT_ONCE, PHash, Page, PageReferences, PhashAlgorithm, PhashError,
    PhashReference, Progress, ReferencePage, Registration, ResolverProblem, ResolverWarning,
    Resolvers, ScanCallbacks, ScanError, ScanOptions, ScanReport, Scanner, Tunables,
    default_geoip_path, fetch_page, fill_registration, lsh_reference, phash_reference,
    phash_reference_checked, phash_reference_debug, probe_browser, ssdeep_compare, ssdeep_hash,
    tlsh_diff, tlsh_hash, tlsh_score,
};
pub use tld::{
    DomainParts, SuffixList, domain_tld, domain_tld_with, is_icann_suffix, is_icann_tld,
};
pub use url::{Url, UrlError, valid_fqdn};

/// Crate-internal items exposed for the integration tests. Not part of
/// the public API: no stability guarantee, may change at any time.
#[doc(hidden)]
pub mod testing {
    pub use crate::py::{errno_text, gai_reason};
    pub use crate::scanner::browser::{
        Browser, BrowserConfig, BrowserError, BrowserRegistry, CHROMEDRIVER_SWITCHES,
        WEBDRIVER_ARGUMENTS, chrome_arguments, find_chrome, find_chrome_among, standard_locations,
    };
    pub use crate::scanner::dns::resolver::{
        Answer, AttemptObserver, AttemptOutcome, ExchangeFn, Resolution, ResolvConf, ResolveError,
        Resolver, answer_to_list, parse_resolv_conf,
    };
    pub use crate::scanner::dns::transport::{
        NsAddr, TransportError, exchange, exchange_allow_http,
    };
    pub use crate::scanner::dns::wire::{RRset, merge_rrsets, name_to_text, rdata_to_text};
    pub use crate::scanner::guard_proxy::GuardProxy;
    pub use crate::scanner::http::{
        FetchError, Hop, OpenResponse, Response, fetch_options, gzip_decompress, http_get,
        http_open, meta_refresh_url, normalize,
    };
    pub use crate::scanner::net::connect as net_connect;
    pub use crate::scanner::options::{TestHooks, tunables_from_lookup};
    pub use crate::scanner::phash::phash_from_bits;
    pub use crate::scanner::proxy::{Proxies, SysconfSettings, parse_scutil};
    pub use crate::scanner::refusals::{Navigation, RefusalCheck, RefusalLog};
    pub use crate::scanner::registration::{
        PyDateTime, brute_datetime, py_strptime, whois_extract, whois_refer,
    };
    pub use crate::scanner::{CancelToken, ScanError, scan_resolver};
}

// The public types are `Send + Sync`: callers share them across threads
// (a `Scanner` or `Registration` behind an `Arc`, results sent to another
// thread, `run` from `spawn_blocking`). Losing that is a breaking change,
// so it fails the build here.
const _: () = {
    const fn send_sync<T: Send + Sync>() {}
    send_sync::<Scanner>();
    send_sync::<Registration>();
    send_sync::<Options>();
    send_sync::<ScanOptions>();
    send_sync::<Error>();
    send_sync::<ScanError>();
    send_sync::<RunOutput>();
    send_sync::<CancelToken>();
    send_sync::<Validated>();
    send_sync::<Prepared>();
    send_sync::<ScanReport>();
    send_sync::<ResolverWarning>();
    send_sync::<PHash>();
    send_sync::<PhashError>();
    send_sync::<PhashAlgorithm>();
    send_sync::<PhashReference>();
    send_sync::<FetchError>();
    send_sync::<FetchErrorKind>();
    send_sync::<FetchOptions>();
    send_sync::<Page>();
    send_sync::<LshAlgorithm>();
    send_sync::<ReferencePage>();
    send_sync::<PageReferences>();
    send_sync::<BrowserError>();
    send_sync::<BrowserRegistry>();
    send_sync::<Progress>();
    send_sync::<Permutation>();
    send_sync::<DnsStatus>();
    send_sync::<SuffixList>();
    send_sync::<Url>();
};

/// The upstream dnstwist version this crate reproduces.
pub const VERSION: &str = "20250130";
