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
pub mod tld;
pub mod url;

pub use format::{CliStyle, Format};
pub use fuzzer::{
    ALL_FUZZERS, DEFAULT_FUZZERS, Fuzzer, FuzzerError, InputError, NotUtf8, Permutation,
    parse_dictionary, parse_tld_dictionary, permutations, read_dictionary, read_tld_dictionary,
    sort_permutations,
};
pub use idna::{IdnaError, decode, encode};
pub use tld::{DomainParts, SuffixList, domain_tld, domain_tld_with};
pub use url::{Url, UrlError, valid_fqdn};

/// The upstream dnstwist version this crate reproduces.
pub const VERSION: &str = "20250130";
