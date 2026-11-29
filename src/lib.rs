//! Rust port of dnstwist, matching the pinned upstream byte for byte.

pub mod cli;
pub mod format;
pub mod fuzzer;
pub mod idna;
pub mod tld;
pub mod url;

pub const VERSION: &str = "20250130";
