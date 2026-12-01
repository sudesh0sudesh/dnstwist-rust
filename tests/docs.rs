//! The README, the design spec and the Plan 4 feature review keep the
//! numbered deviations and the port's own options documented (Plan 4 Task
//! D1; fix-plan Tasks 10 and 12).

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

const SPEC: &str = "docs/superpowers/specs/2026-11-29-pure-port-rebuild-design.md";
const FEATURE_REVIEW: &str = "docs/superpowers/plans/plan-4-evidence/feature-review.md";

fn read(rel: &str) -> String {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join(rel);
    fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

/// The text from the line `start` up to the line `end` (exclusive).
fn section<'a>(text: &'a str, start: &str, end: &str) -> &'a str {
    let from = text
        .find(&format!("\n{start}\n"))
        .unwrap_or_else(|| panic!("no section {start:?}"));
    let to = text[from + 1..]
        .find(&format!("\n{end}"))
        .map(|i| from + 1 + i)
        .unwrap_or_else(|| panic!("no section end {end:?}"));
    &text[from..to]
}

/// The item numbers of the top-level numbered list (`N. ` at column 0).
fn numbered(text: &str) -> BTreeSet<u32> {
    text.lines()
        .filter_map(|line| {
            let (n, rest) = line.split_once(". ")?;
            if rest.is_empty() || n.is_empty() || !n.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            n.parse().ok()
        })
        .collect()
}

fn spec_deviations() -> BTreeSet<u32> {
    let spec = read(SPEC);
    numbered(section(
        &spec,
        "### Intentional deviations from upstream",
        "### Improvements beyond upstream",
    ))
}

fn readme_deviations() -> BTreeSet<u32> {
    let readme = read("README.md");
    numbered(section(
        &readme,
        "## Deviations from upstream",
        "## Bundled dictionaries",
    ))
}

#[test]
fn readme_and_spec_number_the_same_deviations() {
    let spec = spec_deviations();
    let readme = readme_deviations();
    let max = *spec.iter().max().unwrap();
    let all: BTreeSet<u32> = (1..=max).collect();
    assert_eq!(spec, all, "spec deviations are not 1..={max}");
    assert_eq!(readme, spec, "README and spec list different deviations");
}

#[test]
fn plan_4_deviations_are_numbered() {
    // 25 and 26 (user decisions U-D1, U-D2), the opt-in options 27-31, and
    // the differences fix-plan Task 12 records (progress line, library
    // format check, library surface, binary name).
    let readme = readme_deviations();
    for n in 25..=35 {
        assert!(readme.contains(&n), "README has no deviation {n}");
    }
}

/// Every option the port adds to upstream's (hidden, or listed in `--help`
/// as a port option) is described in the README and in the spec.
#[test]
fn every_port_option_is_documented() {
    let args = read("src/cli/args.rs");
    let readme = read("README.md");
    let spec = read(SPEC);
    let mut found = 0;
    for line in args.lines() {
        let line = line.trim_start();
        if !(line.starts_with("hidden(Dest::") || line.starts_with("port(Dest::")) {
            continue;
        }
        let flag = line
            .split('"')
            .find(|s| s.starts_with("--"))
            .unwrap_or_else(|| panic!("no flag in {line:?}"));
        found += 1;
        assert!(
            readme.contains(&format!("`{flag}")),
            "README does not mention {flag}"
        );
        assert!(
            spec.contains(&format!("`{flag}")),
            "spec does not mention {flag}"
        );
    }
    assert!(found >= 11, "only {found} port options found in args.rs");
    // `--nameservers system` (deviation 25) is a keyword, not an option.
    assert!(readme.contains("`--nameservers system`"));
    assert!(spec.contains("`--nameservers system`"));
}

/// fix-plan Task 12: each difference the parity review found unrecorded is
/// in both the spec and the README.
#[test]
fn task_12_differences_are_in_spec_and_readme() {
    let readme = read("README.md");
    let spec = read(SPEC);
    for label in [
        "Progress line",
        "Library format check",
        "Library surface",
        "Binary name",
        "TLS fingerprint",
        "Slow multi-line greetings",
        "Warm DNS retry",
    ] {
        let bold = format!("**{label}");
        assert!(readme.contains(&bold), "README lacks {bold}");
        assert!(spec.contains(&bold), "spec lacks {bold}");
    }
    // The two unnumbered minor choices.
    for text in [&readme, &spec] {
        assert!(text.contains("`available_parallelism`"));
        assert!(text.contains("`GeoLite2-Country.mmdb` next to the executable"));
    }
}

/// fix-plan Task 10: the chromedriver error rule and the refusal-log gate.
#[test]
fn task_10_browser_error_rule_is_documented() {
    let readme = read("README.md");
    let spec = read(SPEC);
    for text in [&readme, &spec] {
        assert!(text.contains("-100 to -199"));
        assert!(text.contains("ERR_BLOCKED_BY_CLIENT"));
        assert!(text.contains("refusal log"));
    }
    assert!(spec.contains("upstream_matrix.py"));
}

/// The Plan 4 feature review's table has no status left as unrecorded.
#[test]
fn feature_review_has_no_unrecorded_difference() {
    let review = read(FEATURE_REVIEW);
    let rows: Vec<&str> = review
        .lines()
        .filter(|l| l.starts_with("| ") && l.contains("DIFF(unrec"))
        .collect();
    assert!(rows.is_empty(), "unrecorded rows: {rows:#?}");
}
