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
    ALL_FUZZERS, DEFAULT_FUZZERS, DnsStatus, Fuzzer, FuzzerError, InputError, NotUtf8, Permutation,
    parse_dictionary, parse_tld_dictionary, permutations, read_dictionary, read_tld_dictionary,
    sort_permutations,
};
pub use idna::{IdnaError, decode, encode};
pub use run::{
    Error, Options, Prepared, RunOutput, Validated, run, validate_post_output, validate_pre_output,
};
pub use scanner::{
    CancelToken, MAX_WHOIS_AT_ONCE, Progress, Registration, ScanCallbacks, ScanError, ScanOptions,
    ScanReport, Scanner, Tunables, default_geoip_path, fill_registration,
};
pub use tld::{DomainParts, SuffixList, domain_tld, domain_tld_with};
pub use url::{Url, UrlError, valid_fqdn};

/// Crate-internal items exposed for the integration tests. Not part of
/// the public API: no stability guarantee, may change at any time.
#[doc(hidden)]
pub mod testing {
    pub use crate::scanner::dns::resolver::{
        Answer, AttemptObserver, AttemptOutcome, ExchangeFn, Resolution, ResolvConf, ResolveError,
        Resolver, answer_to_list, parse_resolv_conf,
    };
    pub use crate::scanner::dns::transport::{
        NsAddr, TransportError, exchange, exchange_allow_http,
    };
    pub use crate::scanner::dns::wire::{RRset, merge_rrsets, name_to_text, rdata_to_text};
    pub use crate::scanner::net::connect as net_connect;
    pub use crate::scanner::options::TestHooks;
    pub use crate::scanner::registration::{
        PyDateTime, brute_datetime, py_strptime, whois_extract, whois_refer,
    };
    pub use crate::scanner::{CancelToken, ScanError};
}

/// The upstream dnstwist version this crate reproduces.
pub const VERSION: &str = "20250130";
