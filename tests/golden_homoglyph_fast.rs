//! Homoglyph `fast` mode (Plan 4 Task A3, user decision U-D4,
//! deviation 28).
//!
//! Upstream has no such mode, so `tests/golden/homoglyph_fast.json` comes
//! from a Python oracle (`tools/reference/homoglyph_fast.py`): upstream's
//! own `_homoglyph` with the second pass cut to results with at most one
//! non-ASCII character, run through upstream's `generate`. Each case pins
//! the row count and the SHA-256 of the sorted rows, for `--fuzzers
//! homoglyph` and for all fuzzers, in both modes; `normal` is upstream's
//! output unchanged.

mod support;

use dnstwist::cli::{help_text, upstream_help_text};
use dnstwist::fuzzer::Fuzzer;
use dnstwist::{CancelToken, HomoglyphMode, Options, ScanCallbacks, run};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use support::golden;

fn run_cli(args: &[&str]) -> (String, String, i32) {
    let args: Vec<String> = args.iter().map(|s| s.to_string()).collect();
    let env: HashMap<String, String> = [("COLUMNS".to_string(), "80".to_string())].into();
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let exit = dnstwist::cli::run("dnstwist", &args, &env, &mut out, &mut err, false);
    (
        String::from_utf8(out).unwrap(),
        String::from_utf8(err).unwrap(),
        exit,
    )
}

fn rows(domain: &str, fuzzers: &[&str], mode: HomoglyphMode) -> Vec<String> {
    let mut f = Fuzzer::new(domain, &[], &[]).unwrap();
    f.set_homoglyph_mode(mode);
    let names: Vec<String> = fuzzers.iter().map(|s| s.to_string()).collect();
    f.generate(&names);
    f.domains().iter().map(|p| p.domain.clone()).collect()
}

/// `(count, sha256)` of the sorted rows, as the oracle writes them.
fn summary(mut rows: Vec<String>) -> (u64, String) {
    rows.sort();
    let digest: String = Sha256::digest(rows.join("\n").as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    (rows.len() as u64, digest)
}

fn non_ascii(s: &str) -> usize {
    s.chars().filter(|c| !c.is_ascii()).count()
}

#[test]
fn modes_match_oracle() {
    let cases = golden::json(&golden::dir("").join("homoglyph_fast.json"));
    let cases = cases.as_array().unwrap();
    assert_eq!(cases.len(), 8);
    for case in cases {
        let domain = case["domain"].as_str().unwrap();
        for (mode, key) in [
            (HomoglyphMode::Normal, "normal"),
            (HomoglyphMode::Fast, "fast"),
        ] {
            for (fuzzers, sel) in [(&["homoglyph"][..], "homoglyph"), (&[][..], "all")] {
                let want = &case[key][sel];
                let got = summary(rows(domain, fuzzers, mode));
                assert_eq!(
                    (got.0, got.1.as_str()),
                    (
                        want["count"].as_u64().unwrap(),
                        want["sha256"].as_str().unwrap()
                    ),
                    "{domain} {key} {sel}"
                );
            }
        }
    }
}

/// The pinned fast-mode `--fuzzers homoglyph` row counts (and upstream's,
/// for the cut each one makes), so a change shows up as a number here and
/// not only as a hash mismatch.
#[test]
fn fast_mode_counts() {
    let want: [(&str, usize, usize); 8] = [
        ("dforensics.org", 5755, 1146),
        ("dfir.report", 784, 239),
        ("pentestpeople.com", 7288, 1172),
        ("worknest.com", 3510, 589),
        ("github.com", 2293, 531),
        ("microsoft.com", 4094, 812),
        ("x.y.example.com", 1788, 512),
        ("xn--caf-dma.example.com", 1788, 512),
    ];
    for (domain, normal, fast) in want {
        let n = rows(domain, &["homoglyph"], HomoglyphMode::Normal);
        let f = rows(domain, &["homoglyph"], HomoglyphMode::Fast);
        assert_eq!((n.len(), f.len()), (normal, fast), "{domain}");
        // Fast is a subset of normal: it only drops rows.
        let n: HashSet<String> = n.into_iter().collect();
        assert!(f.iter().all(|r| n.contains(r)), "{domain}");
    }
}

/// Every fast row is a first-pass result (one substitution, possibly a
/// two-character window) or has at most one non-ASCII character; every
/// normal row with at most one non-ASCII character survives.
#[test]
fn fast_mode_keeps_light_second_pass_rows() {
    let dom = |d: &str| dnstwist::decode(d.split('.').next().unwrap()).unwrap();
    for domain in ["microsoft.com", "dforensics.org", "github.com"] {
        let normal = rows(domain, &["homoglyph"], HomoglyphMode::Normal);
        let fast: HashSet<String> = rows(domain, &["homoglyph"], HomoglyphMode::Fast)
            .into_iter()
            .collect();
        let mut heavy_kept = 0;
        for r in &normal {
            let label = dom(r);
            if non_ascii(&label) <= 1 {
                assert!(fast.contains(r), "{domain}: {label} dropped");
            } else if fast.contains(r) {
                heavy_kept += 1;
            }
        }
        // Heavy rows that survive come from the first pass, which a
        // two-character window can make with two non-ASCII characters.
        for r in &fast {
            assert!(non_ascii(&dom(r)) <= 2, "{domain}: {r}");
        }
        assert!(heavy_kept < fast.len() / 4, "{domain}: {heavy_kept}");
    }
}

/// The default stays upstream's: no flag, `--homoglyph-mode normal` and
/// the library default all give upstream's recorded `-f list` output.
#[test]
fn default_list_output_is_unchanged() {
    assert_eq!(HomoglyphMode::default(), HomoglyphMode::Normal);
    assert_eq!(Options::new("x.com").homoglyph_mode, HomoglyphMode::Normal);
    let dir = golden::dir("cli");
    for domain in ["dforensics.org", "github.com", "microsoft.com"] {
        let case = golden::json(&dir.join(format!("list-{domain}.json")));
        let want = case["stdout"].as_str().unwrap();
        for args in [
            &["-f", "list", domain][..],
            &["-f", "list", "--homoglyph-mode", "normal", domain][..],
            &["--homoglyph-mode=normal", "-f", "list", domain][..],
        ] {
            let (out, err, exit) = run_cli(args);
            assert_eq!((err.as_str(), exit), ("", 0), "{args:?}");
            assert!(out == want, "{args:?}: -f list differs from upstream");
        }
    }
}

#[test]
fn cli_fast_mode() {
    let (out, err, exit) = run_cli(&[
        "-f",
        "list",
        "--fuzzers",
        "homoglyph",
        "--homoglyph-mode",
        "fast",
        "github.com",
    ]);
    assert_eq!((err.as_str(), exit), ("", 0));
    let mut want = rows("github.com", &["homoglyph"], HomoglyphMode::Fast);
    want.sort();
    let mut got: Vec<String> = out.lines().map(str::to_string).collect();
    got.sort();
    assert_eq!(got.len(), 531);
    assert_eq!(got, want);

    // All fuzzers: the oracle's count for github.com.
    let (out, _, exit) = run_cli(&["-f", "list", "--homoglyph-mode", "fast", "github.com"]);
    assert_eq!(exit, 0);
    let cases = golden::json(&golden::dir("").join("homoglyph_fast.json"));
    let case = cases
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["domain"] == "github.com")
        .unwrap();
    assert_eq!(
        out.lines().count() as u64,
        case["fast"]["all"]["count"].as_u64().unwrap()
    );
}

#[test]
fn cli_rejects_bad_mode_and_abbreviations() {
    let (out, err, exit) = run_cli(&["--homoglyph-mode", "lite", "x.com"]);
    assert_eq!((out.as_str(), exit), ("", 2));
    assert!(
        err.ends_with(
            "error: argument --homoglyph-mode: invalid choice: 'lite' (choose from normal, fast)\n"
        ),
        "{err}"
    );
    // Not upstream's option: no abbreviation, as for the other port flags.
    let (_, err, exit) = run_cli(&["--homoglyph", "fast", "x.com"]);
    assert_eq!(exit, 2);
    assert!(err.contains("unrecognized arguments"), "{err}");
    // Missing value.
    let (_, err, exit) = run_cli(&["x.com", "--homoglyph-mode"]);
    assert_eq!(exit, 2);
    assert!(
        err.ends_with("error: argument --homoglyph-mode: expected one argument\n"),
        "{err}"
    );
}

/// The option is listed in `--help` with its warning (U-D4); removing
/// its entry, `--phash-algo`'s (deviation 31) and `--extra-dns`'s
/// (deviation 36) gives upstream's help byte for byte, at every width, and
/// `--strict-parity` prints upstream's help.
#[test]
fn help_lists_the_option_with_its_warning() {
    for cols in [60usize, 80, 120] {
        let port = help_text("dnstwist", cols, "darwin", 16);
        let upstream = upstream_help_text("dnstwist", cols, "darwin", 16);
        assert!(!upstream.contains("homoglyph-mode"));
        let entry = |text: &str, option: &str| -> String {
            let lines: Vec<&str> = text.lines().collect();
            let start = lines
                .iter()
                .position(|l| l.trim_start().starts_with(option))
                .unwrap();
            let end = lines[start + 1..]
                .iter()
                .position(|l| !l.starts_with("    "))
                .map_or(lines.len(), |n| start + 1 + n);
            lines[start..end].iter().map(|l| format!("{l}\n")).collect()
        };
        let homoglyph = entry(&port, "--homoglyph-mode");
        let stripped = port.replacen(&homoglyph, "", 1);
        let stripped = stripped.replacen(&entry(&stripped, "--phash-algo"), "", 1);
        let stripped = stripped.replacen(&entry(&stripped, "--extra-dns"), "", 1);
        assert_eq!(stripped, upstream, "cols {cols}");
        let flat = homoglyph.split_whitespace().collect::<Vec<_>>().join(" ");
        assert_eq!(
            flat,
            "--homoglyph-mode {normal,fast} Homoglyph mode (default: normal); fast is quicker \
             but can miss registered domains",
            "cols {cols}"
        );
    }
    let (out, _, exit) = run_cli(&["--help"]);
    assert_eq!(exit, 0);
    assert!(out.contains("--homoglyph-mode {normal,fast}"));
    assert!(out.contains("can miss registered"));
    for args in [
        &["--strict-parity", "--help"][..],
        &["-h", "--strict-parity"],
    ] {
        let (out, _, exit) = run_cli(args);
        assert_eq!(exit, 0);
        assert!(out.ends_with(&upstream_help_text(
            "dnstwist",
            80,
            dnstwist::cli::python_platform(),
            dnstwist::cli::default_threads()
        )));
        assert!(!out.contains("homoglyph"));
    }
}

#[test]
fn library_option_selects_fast_mode() {
    let mut o = Options::new("github.com");
    o.fuzzers = Some("homoglyph".into());
    o.format = Some("list".into());
    o.homoglyph_mode = HomoglyphMode::Fast;
    let got = run(&o, &CancelToken::new(), ScanCallbacks::new())
        .unwrap()
        .rows;
    assert_eq!(got.len(), 531);
    o.homoglyph_mode = HomoglyphMode::Normal;
    let got = run(&o, &CancelToken::new(), ScanCallbacks::new())
        .unwrap()
        .rows;
    assert_eq!(got.len(), 2293);
}

#[test]
fn mode_names() {
    assert_eq!("fast".parse::<HomoglyphMode>(), Ok(HomoglyphMode::Fast));
    assert_eq!("normal".parse::<HomoglyphMode>(), Ok(HomoglyphMode::Normal));
    assert!("FAST".parse::<HomoglyphMode>().is_err());
    assert_eq!(HomoglyphMode::Fast.as_str(), "fast");
    assert_eq!(HomoglyphMode::Normal.to_string(), "normal");
}
