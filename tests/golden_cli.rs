//! The CLI against upstream's recorded behaviour (`tests/golden/cli`).

mod support;

use dnstwist::cli::{default_threads, help_text, python_platform, run};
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
            let cols: usize = env["COLUMNS"].parse().unwrap();
            let machine = &case["machine"];
            let recorded = help_text(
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

#[test]
fn other_formats_are_not_available_yet() {
    let env = HashMap::new();
    let got = invoke(&["x.com".to_string()], &env, false);
    assert_eq!(
        (got.exit, got.stdout.as_str(), got.stderr.as_str()),
        (1, "", "error: scanning is not available yet\n")
    );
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
    for (given, bad) in [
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
