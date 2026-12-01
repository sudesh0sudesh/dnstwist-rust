//! The CLI against upstream's recorded behaviour (`tests/golden/cli`).

mod support;

use dnstwist::cli::{default_threads, help_text, python_platform, run, upstream_help_text};
use dnstwist::format::Format;
use dnstwist::fuzzer::Fuzzer;
use dnstwist::tld::SuffixList;
use std::collections::HashMap;
use std::fs;
use support::cli::{Placeholders, fixtures};

const HEADER: &str = "dnstwist 20250130 by <marcin@ulikowski.pl>\n\n";

struct Outcome {
    stdout: String,
    stderr: String,
    exit: i32,
}

fn invoke(args: &[String], env: &HashMap<String, String>, tty: bool) -> Outcome {
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let exit = run("dnstwist", args, env, &mut out, &mut err, tty);
    Outcome {
        stdout: String::from_utf8(out).unwrap(),
        stderr: String::from_utf8(err).unwrap(),
        exit,
    }
}

fn first_difference(a: &str, b: &str) -> String {
    let at = a
        .char_indices()
        .zip(b.chars())
        .find(|((_, x), y)| x != y)
        .map_or(a.len().min(b.len()), |((i, _), _)| i);
    let from = a[..at].rfind('\n').map_or(0, |i| i + 1);
    let snip = |s: &str| {
        s.get(from..(at + 60).min(s.len()))
            .unwrap_or("")
            .to_string()
    };
    format!("at byte {at}: got {:?} want {:?}", snip(a), snip(b))
}

#[test]
fn cli_matches_python() {
    let ph = Placeholders::new("golden");
    let cases = fixtures();
    assert_eq!(cases.len(), 72);
    let mut failures = Vec::new();
    for (name, case) in &cases {
        assert_eq!(case["argv0"], "dnstwist");
        let args: Vec<String> = case["args"]
            .as_array()
            .unwrap()
            .iter()
            .map(|a| ph.subst(a.as_str().unwrap()))
            .collect();
        let env: HashMap<String, String> = case["env"]
            .as_object()
            .unwrap()
            .iter()
            .map(|(k, v)| (k.clone(), ph.subst(v.as_str().unwrap())))
            .collect();
        // `-o {EXISTING}` must find the file there on every run.
        fs::write(ph.subst("{EXISTING}"), b"").unwrap();
        let want_out = ph.subst(case["stdout"].as_str().unwrap());
        let want_err = ph.subst(case["stderr"].as_str().unwrap());
        let want_exit = case["exit"].as_i64().unwrap() as i32;
        let got = invoke(&args, &env, false);

        let mut problems = Vec::new();
        if want_out.starts_with(HEADER) {
            // Help depends on the machine; compare through help_text.
            // The fixture is upstream's help; the port's adds
            // `--homoglyph-mode` (deviation 28, golden_homoglyph_fast.rs),
            // `--phash-algo` (deviation 31) and `--extra-dns` (deviation
            // 36).
            let cols: usize = env["COLUMNS"].parse().unwrap();
            let machine = &case["machine"];
            let recorded = upstream_help_text(
                "dnstwist",
                cols,
                machine["platform"].as_str().unwrap(),
                machine["threads"].as_u64().unwrap() as usize,
            );
            let recorded = format!("{HEADER}{recorded}");
            if recorded != want_out {
                problems.push(format!(
                    "help_text vs fixture {}",
                    first_difference(&recorded, &want_out)
                ));
            }
            let local = format!(
                "{HEADER}{}",
                help_text("dnstwist", cols, python_platform(), default_threads())
            );
            if got.stdout != local {
                problems.push(format!("stdout {}", first_difference(&got.stdout, &local)));
            }
        } else if got.stdout != want_out {
            problems.push(format!(
                "stdout {}",
                first_difference(&got.stdout, &want_out)
            ));
        }
        if got.stderr != want_err {
            problems.push(format!("stderr got {:?} want {:?}", got.stderr, want_err));
        }
        if got.exit != want_exit {
            problems.push(format!("exit got {} want {}", got.exit, want_exit));
        }
        if !problems.is_empty() {
            failures.push(format!("{name}: {}", problems.join("; ")));
        }
    }
    assert!(
        failures.is_empty(),
        "{} of {} cases differ:\n{}",
        failures.len(),
        cases.len(),
        failures.join("\n")
    );
}

#[test]
fn psl_file_overrides_suffix_list() {
    let ph = Placeholders::new("psl");
    let psl = ph.subst("{PSL}");
    let env = HashMap::from([("COLUMNS".to_string(), "80".to_string())]);
    let args = |extra: &[&str]| -> Vec<String> {
        extra
            .iter()
            .chain(["-f", "list", "x.example.zz"].iter())
            .map(|s| s.to_string())
            .collect()
    };

    let got = invoke(&args(&["--psl-file", &psl]), &env, false);
    assert_eq!((got.exit, got.stderr.as_str()), (0, ""));
    let lines: Vec<&str> = got.stdout.lines().collect();
    // With `example.zz` as the suffix, `x` is the registrable label.
    for want in ["x.example.zz", "x0.example.zz", "xx.example.zz", "x.zz"] {
        assert!(lines.contains(&want), "{want} missing");
    }
    assert!(!lines.contains(&"x.example0.zz"));

    let list = SuffixList::parse("zz\nexample.zz\n");
    let mut fuzz = Fuzzer::with_suffix_list(&list, "x.example.zz", &[], &[]).unwrap();
    fuzz.generate(&[]);
    assert_eq!(
        got.stdout,
        format!("{}\n", Format::new(fuzz.domains()).list())
    );

    // The embedded list does not know `zz`: the result differs.
    let plain = invoke(&args(&[]), &env, false);
    assert_eq!(plain.exit, 0);
    assert_ne!(plain.stdout, got.stdout);

    // The equals form and an unreadable file.
    let eq = invoke(&args(&[&format!("--psl-file={psl}")]), &env, false);
    assert_eq!(eq.stdout, got.stdout);
    let missing = ph.subst("{MISSING}");
    let bad = invoke(&args(&["--psl-file", &missing]), &env, false);
    assert_eq!(bad.exit, 2);
    assert_eq!(
        bad.stderr,
        format!(
            "usage: dnstwist [OPTION]... DOMAIN\ndnstwist: error: unable to open {missing} (no such file or directory)\n"
        )
    );
}

#[test]
fn psl_file_is_hidden_and_not_abbreviated() {
    let env = HashMap::from([("COLUMNS".to_string(), "80".to_string())]);
    assert!(!help_text("dnstwist", 80, "darwin", 16).contains("psl"));
    // Upstream behaviour for `--p` and `--ps` is unchanged by the option.
    let got = invoke(&["--p".to_string(), "x.com".to_string()], &env, false);
    assert_eq!(
        got.stderr,
        "usage: dnstwist [OPTION]... DOMAIN\ndnstwist: error: ambiguous option: --p could match --phash, --phash-url\n"
    );
    let got = invoke(&["--ps".to_string(), "x".to_string()], &env, false);
    assert_eq!(
        got.stderr,
        "usage: dnstwist [OPTION]... DOMAIN\ndnstwist: error: unrecognized arguments: --ps\n"
    );
}

#[test]
fn header_is_bold_only_on_a_tty() {
    let env = HashMap::from([("COLUMNS".to_string(), "80".to_string())]);
    let got = invoke(&[], &env, true);
    assert!(got.stdout.starts_with(
        "\x1b[1mdnstwist 20250130 by <marcin@ulikowski.pl>\x1b[0m\n\nusage: dnstwist"
    ));
    assert_eq!(got.exit, 0);
}

#[test]
fn geoip_database_is_opened_after_validation() {
    let args: Vec<String> = ["-g", "-f", "list", "x.com"]
        .iter()
        .map(|s| s.to_string())
        .collect();
    let env = |db: &str| HashMap::from([("GEOLITE2_MMDB".to_string(), db.to_string())]);
    let got = invoke(&args, &env("/nonexistent/GeoLite2-Country.mmdb"), false);
    assert_eq!(
        (got.exit, got.stdout.as_str(), got.stderr.as_str()),
        (
            2,
            "",
            "usage: dnstwist [OPTION]... DOMAIN\ndnstwist: error: missing geoip2 library or database file (check $GEOLITE2_MMDB environment variable)\n"
        )
    );
    // A bad --fuzzers is reported first (before the -o open).
    let mut bad = args.clone();
    bad.splice(0..0, ["--fuzzers".to_string(), "nope".to_string()]);
    let got = invoke(&bad, &env("/nonexistent/GeoLite2-Country.mmdb"), false);
    assert!(
        got.stderr.contains("argument --fuzzers takes"),
        "{}",
        got.stderr
    );

    let db = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/data/GeoIP2-Country-Test.mmdb"
    );
    let got = invoke(&args, &env(db), false);
    assert_eq!((got.exit, got.stderr.as_str()), (0, ""));
    assert!(got.stdout.starts_with("x.com\n"));
}

fn owned(args: &[&str]) -> Vec<String> {
    args.iter().map(|s| (*s).to_string()).collect()
}

#[test]
fn health_and_ssrf_flags_are_hidden_and_exact() {
    let env = HashMap::from([("COLUMNS".to_string(), "80".to_string())]);
    let help = help_text("dnstwist", 80, "darwin", 16);
    for word in ["strict", "dns-status", "outage", "private"] {
        assert!(!help.contains(word), "{word}");
    }
    let usage = "usage: dnstwist [OPTION]... DOMAIN\ndnstwist: error: ";
    let list = invoke(&owned(&["-f", "list", "x.com"]), &env, false);
    assert_eq!(list.exit, 0);

    // Accepted, and no effect on `-f list`.
    for flags in [
        &["--strict-parity"][..],
        &["--dns-status"],
        &["--allow-private-targets"],
        &["--dns-outage-budget", "5"],
        &["--dns-outage-budget=1e1"],
    ] {
        let mut args = owned(flags);
        args.extend(owned(&["-f", "list", "x.com"]));
        let got = invoke(&args, &env, false);
        assert_eq!(
            (got.exit, &got.stdout, got.stderr.as_str()),
            (0, &list.stdout, ""),
            "{flags:?}"
        );
    }
    // Exact match only: an abbreviation is an unknown argument.
    for abbrev in ["--strict", "--dns-s", "--allow", "--dns-outage", "--dns"] {
        let got = invoke(&owned(&[abbrev, "-f", "list", "x.com"]), &env, false);
        assert_eq!(
            got.stderr,
            format!("{usage}unrecognized arguments: {abbrev}\n"),
            "{abbrev}"
        );
    }
    let got = invoke(
        &owned(&["--dns-status", "--strict-parity", "-f", "list", "x.com"]),
        &env,
        false,
    );
    assert_eq!(
        (got.exit, got.stderr),
        (
            2,
            format!("{usage}argument --dns-status cannot be used with --strict-parity\n")
        )
    );
    for (value, shown) in [("abc", "'abc'"), ("", "''"), ("1s", "'1s'")] {
        let got = invoke(
            &owned(&["--dns-outage-budget", value, "-f", "list", "x.com"]),
            &env,
            false,
        );
        assert_eq!(
            (got.exit, got.stderr),
            (
                2,
                format!("{usage}argument --dns-outage-budget: invalid float value: {shown}\n")
            ),
            "{value:?}"
        );
    }
    // Not upstream's: a budget must be a finite, non-negative number.
    // (`-inf` alone would be read as an option, as argparse reads it.)
    for value in ["-1", "-0.5", "nan", "inf", "-inf", "Infinity"] {
        let flag = format!("--dns-outage-budget={value}");
        let got = invoke(&owned(&[&flag, "-f", "list", "x.com"]), &env, false);
        assert_eq!(
            (got.exit, got.stderr),
            (
                2,
                format!(
                    "{usage}argument --dns-outage-budget: invalid finite non-negative float value: '{value}'\n"
                )
            ),
            "{value:?}"
        );
    }
    let got = invoke(&owned(&["x.com", "--dns-outage-budget"]), &env, false);
    assert_eq!(
        got.stderr,
        format!("{usage}argument --dns-outage-budget: expected one argument\n")
    );
}

#[test]
fn hidden_flags_reach_the_scan_options() {
    use dnstwist::cli::args::{Parsed, parse};
    use dnstwist::cli::options_from_args;
    use std::time::Duration;
    let options = |args: &[&str]| {
        let Ok(Parsed::Args(a)) = parse(&owned(args), 4, "ua") else {
            panic!("{args:?}");
        };
        options_from_args(&a, &HashMap::new())
    };
    let o = options(&["x.com"]);
    assert!(!o.scan.strict_parity && !o.scan.allow_private_targets);
    assert_eq!(o.scan.dns_outage_budget, Duration::from_secs(60));
    let o = options(&[
        "--strict-parity",
        "--allow-private-targets",
        "--dns-outage-budget",
        " 5 ",
        "x.com",
    ]);
    assert!(o.scan.strict_parity && o.scan.allow_private_targets);
    assert_eq!(o.scan.dns_outage_budget, Duration::from_secs(5));
    assert_eq!(
        options(&["--dns-outage-budget", "0.25", "x.com"])
            .scan
            .dns_outage_budget,
        Duration::from_millis(250)
    );
    // Zero stops at the first outage; too large for a Duration saturates.
    for (value, want) in [
        ("0", Duration::ZERO),
        ("-0", Duration::ZERO),
        ("1e300", Duration::MAX),
    ] {
        assert_eq!(
            options(&["--dns-outage-budget", value, "x.com"])
                .scan
                .dns_outage_budget,
            want,
            "{value}"
        );
    }
}

#[test]
fn nameservers_accept_ipv6_and_doh_only_as_upstream_regex() {
    // Deviation 13: IPv6 literals are accepted (upstream rejects them).
    let run_ns = |ns: &str| {
        let args: Vec<String> = ["--nameservers", ns, "-f", "list", "x.com"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        invoke(&args, &HashMap::new(), false)
    };
    let got = run_ns("1.2.3.4,::1");
    assert_eq!((got.exit, got.stderr.as_str()), (0, ""));
    assert!(got.stdout.starts_with("x.com\n"), "{}", got.stdout);
    let got = run_ns("https://dns.google/dns-query");
    assert_eq!((got.exit, got.stderr.as_str()), (0, ""));
    // Deviation 25: the keyword `system` (upstream: "invalid nameserver")
    // leaves the list output as it is without the flag.
    let got = run_ns("system");
    let plain = invoke(
        &["-f".to_string(), "list".into(), "x.com".into()],
        &HashMap::new(),
        false,
    );
    assert_eq!((got.exit, got.stderr.as_str()), (0, ""));
    assert_eq!(got.stdout, plain.stdout);
    for (given, bad) in [
        ("system,1.2.3.4", "system"),
        ("https://bad/dns-query", "https://bad/dns-query"),
        ("dns.google", "dns.google"),
        ("1.2.3.4,bad", "bad"),
    ] {
        let got = run_ns(given);
        assert_eq!(got.exit, 2, "{bad}");
        assert!(
            got.stderr
                .ends_with(&format!("error: invalid nameserver: {bad}\n")),
            "{}",
            got.stderr
        );
    }
}

#[test]
fn cli_uses_the_library_defaults() {
    let o = dnstwist::ScanOptions::default();
    assert_eq!(
        dnstwist::cli::default_useragent(python_platform()),
        o.useragent
    );
    assert_eq!(default_threads(), o.threads);
}

/// Plan 4 Task A5 (U-D3): `--phash-settle` is hidden, exact match only,
/// sets `ScanOptions::phash_settle_animations` (off by default) and leaves
/// `-f list` output and upstream's abbreviations alone.
#[test]
fn phash_settle_flag_is_hidden_exact_and_reaches_the_scan_options() {
    use dnstwist::cli::args::{Parsed, parse};
    use dnstwist::cli::options_from_args;
    let options = |args: &[&str]| {
        let Ok(Parsed::Args(a)) = parse(&owned(args), 4, "ua") else {
            panic!("{args:?}");
        };
        options_from_args(&a, &HashMap::new())
    };
    assert!(!options(&["x.com"]).scan.phash_settle_animations);
    assert!(!dnstwist::ScanOptions::default().phash_settle_animations);
    assert!(
        options(&["--phash-settle", "x.com"])
            .scan
            .phash_settle_animations
    );
    // `--phash-` still abbreviates upstream's `--phash-url` only.
    let o = options(&["--phash-", "http://u.test/", "x.com"]);
    assert_eq!(o.phash_url.as_deref(), Some("http://u.test/"));
    assert!(!o.scan.phash_settle_animations);

    let env = HashMap::from([("COLUMNS".to_string(), "80".to_string())]);
    let help = invoke(&owned(&["--help"]), &env, false);
    assert!(!help.stdout.contains("settle"), "{}", help.stdout);
    let list = invoke(&owned(&["-f", "list", "x.com"]), &env, false);
    assert_eq!(list.exit, 0);
    let settled = invoke(
        &owned(&["--phash-settle", "-f", "list", "x.com"]),
        &env,
        false,
    );
    assert_eq!(
        (settled.exit, &settled.stdout, &settled.stderr),
        (list.exit, &list.stdout, &list.stderr)
    );
    let abbrev = invoke(&owned(&["--phash-s", "-f", "list", "x.com"]), &env, false);
    assert_eq!(abbrev.exit, 2);
    assert_eq!(
        abbrev.stderr,
        "usage: dnstwist [OPTION]... DOMAIN\ndnstwist: error: unrecognized arguments: --phash-s\n"
    );
}

/// Plan 4 Task S2 (deviation 31): `--phash-algo {ahash,dct}` is listed in
/// `--help`, exact match only, sets `ScanOptions::phash_algorithm`
/// (upstream's `ahash` by default), refuses other names with argparse's
/// `choices` error, and leaves `-f list` output and upstream's `--phash-`
/// abbreviation alone.
#[test]
fn phash_algo_option_reaches_the_scan_options() {
    use dnstwist::PhashAlgorithm;
    use dnstwist::cli::args::{Parsed, parse};
    use dnstwist::cli::options_from_args;
    let options = |args: &[&str]| {
        let Ok(Parsed::Args(a)) = parse(&owned(args), 4, "ua") else {
            panic!("{args:?}");
        };
        options_from_args(&a, &HashMap::new())
    };
    assert_eq!(
        options(&["x.com"]).scan.phash_algorithm,
        PhashAlgorithm::Ahash
    );
    for (args, want) in [
        (&["--phash-algo", "dct", "x.com"][..], PhashAlgorithm::Dct),
        (&["--phash-algo=dct", "x.com"], PhashAlgorithm::Dct),
        (&["--phash-algo", "ahash", "x.com"], PhashAlgorithm::Ahash),
        (
            &["--phash-algo", "dct", "--phash-algo", "ahash", "x.com"],
            PhashAlgorithm::Ahash,
        ),
    ] {
        assert_eq!(options(args).scan.phash_algorithm, want, "{args:?}");
    }
    // `--phash-` still abbreviates upstream's `--phash-url` only.
    let o = options(&["--phash-", "http://u.test/", "x.com"]);
    assert_eq!(o.phash_url.as_deref(), Some("http://u.test/"));
    assert_eq!(o.scan.phash_algorithm, PhashAlgorithm::Ahash);

    let env = HashMap::from([("COLUMNS".to_string(), "80".to_string())]);
    let usage = "usage: dnstwist [OPTION]... DOMAIN\ndnstwist: error: ";
    for (args, err) in [
        (
            &["--phash-algo", "dhash", "x.com"][..],
            "argument --phash-algo: invalid choice: 'dhash' (choose from ahash, dct)",
        ),
        (
            &["--phash-algo", "DCT", "x.com"],
            "argument --phash-algo: invalid choice: 'DCT' (choose from ahash, dct)",
        ),
        (
            &["x.com", "--phash-algo"],
            "argument --phash-algo: expected one argument",
        ),
        // argparse: `dct` becomes the domain, `x.com` is left over
        (
            &["--phash-a", "dct", "x.com"],
            "unrecognized arguments: --phash-a x.com",
        ),
    ] {
        let got = invoke(&owned(args), &env, false);
        assert_eq!(got.exit, 2, "{args:?}");
        assert_eq!(got.stdout, "", "{args:?}");
        assert_eq!(got.stderr, format!("{usage}{err}\n"), "{args:?}");
    }

    // Default output unchanged: `-f list` is the same with either value.
    let list = invoke(&owned(&["-f", "list", "github.com"]), &env, false);
    assert_eq!(list.exit, 0);
    for algo in ["ahash", "dct"] {
        let got = invoke(
            &owned(&["--phash-algo", algo, "-f", "list", "github.com"]),
            &env,
            false,
        );
        assert_eq!(
            (got.exit, &got.stdout, &got.stderr),
            (list.exit, &list.stdout, &list.stderr),
            "{algo}"
        );
    }
}

/// The port's `--help` lists `--phash-algo` with its warning; removing
/// it, `--homoglyph-mode` and `--extra-dns` (deviation 36) gives upstream's
/// help byte for byte at every width, and `--strict-parity --help` prints
/// upstream's.
#[test]
fn help_lists_phash_algo() {
    for cols in [60usize, 80, 120] {
        let port = help_text("dnstwist", cols, "darwin", 16);
        let upstream = upstream_help_text("dnstwist", cols, "darwin", 16);
        assert!(!upstream.contains("phash-algo"));
        let mut stripped = port.clone();
        let mut entries = Vec::new();
        for option in ["--homoglyph-mode", "--phash-algo", "--extra-dns"] {
            let lines: Vec<&str> = stripped.lines().collect();
            let start = lines
                .iter()
                .position(|l| l.trim_start().starts_with(option))
                .unwrap();
            let end = lines[start + 1..]
                .iter()
                .position(|l| !l.starts_with("    "))
                .map_or(lines.len(), |n| start + 1 + n);
            let entry: String = lines[start..end].iter().map(|l| format!("{l}\n")).collect();
            stripped = stripped.replacen(&entry, "", 1);
            entries.push(entry.split_whitespace().collect::<Vec<_>>().join(" "));
        }
        assert_eq!(stripped, upstream, "cols {cols}");
        assert_eq!(
            entries[1],
            "--phash-algo {ahash,dct} pHash algorithm (default: ahash); dct ranks clones \
             better, no score for blank pages",
            "cols {cols}"
        );
    }
    let env = HashMap::from([("COLUMNS".to_string(), "80".to_string())]);
    let help = invoke(&owned(&["--help"]), &env, false);
    assert!(help.stdout.contains("--phash-algo {ahash,dct}"));
    let strict = invoke(&owned(&["--strict-parity", "--help"]), &env, false);
    assert!(!strict.stdout.contains("phash-algo"));
}
