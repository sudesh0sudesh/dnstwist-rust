//! Scans a domain through the library: `cargo run --example scan -- example.com`.
//!
//! This sends real DNS queries for every permutation of the domain. Only
//! run it on domains you are authorised to test. `cargo test` only builds it.

use dnstwist::{CancelToken, Error, Format, Options, Progress, ScanCallbacks, Scanner, Url};
use dnstwist::{validate_post_output, validate_pre_output};

fn main() -> Result<(), Error> {
    let domain = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "example.com".into());

    // 1. One call: validate, generate, scan, filter, sort.
    let mut options = Options::new(domain.clone());
    options.fuzzers = Some("omission,homoglyph".into());
    options.registered = true;
    options.scan.threads = 8;

    let cancel = CancelToken::new(); // `cancel.cancel()` from any thread stops the run
    let mut on_row = |row: &dnstwist::Permutation| {
        // Every scanned row, in completion order, before the filter.
        if row.is_registered() {
            eprintln!("found {}", row.domain);
        }
    };
    let mut on_progress = |p: Progress| eprintln!("{}/{}", p.completed, p.total);
    let on_debug = |msg: &str| eprintln!("debug: {msg}");
    let callbacks = ScanCallbacks {
        on_row: Some(&mut on_row),
        on_progress: Some(&mut on_progress),
        on_debug: Some(&on_debug),
    };
    let output = dnstwist::run(&options, &cancel, callbacks)?;
    println!("{}", Format::new(&output.rows).json());
    if output.report.outage_exceeded || output.report.servfail_outage {
        eprintln!("DNS was unhealthy: {:?}", output.report);
    }

    // 2. The same in steps, as the CLI does: validation in two phases
    // (before and after opening any output file), then a `Scanner`.
    let prepared = validate_pre_output(&options)?; // option checks, dictionaries
    // ... the caller opens its output file here ...
    let validated = validate_post_output(&options, prepared)?; // GeoIP, domain
    let mut rows = validated.generate()?;
    let url = Url::parse(&domain).expect("validated above");
    let scanner = Scanner::new(options.scan.clone(), &url)?;
    let report = scanner.scan(&mut rows, &cancel, ScanCallbacks::default());
    println!("{} rows, {} timeouts", rows.len(), report.timeouts);
    Ok(())
}
