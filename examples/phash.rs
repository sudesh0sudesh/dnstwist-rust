//! Prints the pHash of a page the way upstream's `HeadlessBrowser` sees it:
//! `cargo run --example phash -- URL`.
//!
//! Needs Chrome. The target check is off, so a local URL works: only point
//! it at pages you trust. `tools/phash_compare.py` drives this. `cargo test`
//! only builds it.

use std::process::ExitCode;

use dnstwist::{BrowserRegistry, CancelToken, ScanOptions, phash_reference};

fn main() -> ExitCode {
    let Some(url) = std::env::args().nth(1) else {
        eprintln!("usage: phash URL");
        return ExitCode::from(2);
    };
    let mut options = ScanOptions::default();
    options.allow_private_targets = true;
    let registry = BrowserRegistry::default();
    match phash_reference(&url, &options, &registry, &CancelToken::new()) {
        Ok(hash) => {
            println!("{hash}");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}
