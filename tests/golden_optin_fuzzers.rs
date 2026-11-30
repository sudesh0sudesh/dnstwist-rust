//! The opt-in `tld-typo` and `brand-tld` fuzzers (Plan 4 Task A2) and the
//! ICANN membership helpers they use.
//!
//! Upstream has neither fuzzer, so `tests/golden/optin_fuzzers.json` comes
//! from an independent Python oracle (`tools/reference/optin_fuzzers.py`)
//! built on upstream's own edit methods and the ICANN section of the
//! embedded Public Suffix List. The default output must not change: the
//! `-f list` fixtures recorded from upstream still match byte for byte.

mod support;

use dnstwist::fuzzer::{ALL_FUZZERS, DEFAULT_FUZZERS, Fuzzer, OPT_IN_FUZZERS};
use dnstwist::tld::{SuffixList, is_icann_suffix, is_icann_tld};
use dnstwist::{CancelToken, Options, ScanCallbacks, run};
use std::collections::HashMap;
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

fn generated(domain: &str, fuzzers: &[&str]) -> Vec<(String, String)> {
    let mut f = Fuzzer::new(domain, &[], &[]).unwrap();
    let names: Vec<String> = fuzzers.iter().map(|s| s.to_string()).collect();
    f.generate(&names);
    f.domains()
        .iter()
        .map(|p| (p.fuzzer.clone(), p.domain.clone()))
        .collect()
}

#[test]
fn icann_tld_membership() {
    for tld in ["com", "org", "co", "cm", "om", "cam", "bom", "uk", "report"] {
        assert!(is_icann_tld(tld), "{tld}");
    }
    // Only a wildcard rule (`*.ck`) names these; they are still TLDs.
    for tld in ["ck", "er", "fk", "jm"] {
        assert!(is_icann_tld(tld), "{tld}");
    }
    // The embedded list holds IDN TLDs in both forms (its `// xn--`
    // comment lines and the Unicode rule lines).
    assert!(is_icann_tld("xn--fiqs8s"));
    assert!(is_icann_tld("\u{4e2d}\u{56fd}"));
    for not in ["", "zzz", "cmo", "ocm", "co.uk", "blogspot", ".com", "com."] {
        assert!(!is_icann_tld(not), "{not:?}");
    }
    // Case-insensitive, as the rest of the suffix matching is.
    assert!(is_icann_tld("COM"));
}

#[test]
fn icann_suffix_membership() {
    // `ck` and `kawasaki.jp` are suffixes through their exception rules
    // (`!www.ck`, `!city.kawasaki.jp`), as the PSL algorithm makes them.
    for s in [
        "com",
        "co.uk",
        "com.au",
        "k12.ca.us",
        "foo.ck",
        "ck",
        "kawasaki.jp",
    ] {
        assert!(is_icann_suffix(s), "{s}");
    }
    // Private-section rules, exception names and non-suffixes are not
    // ICANN public suffixes.
    for s in [
        "blogspot.com",
        "github.io",
        "www.ck",
        "city.kawasaki.jp",
        "a.co.uk",
        "",
        "zzz",
        ".com",
        "com.",
        "co..uk",
    ] {
        assert!(!is_icann_suffix(s), "{s:?}");
    }
}

#[test]
fn icann_section_is_tracked_per_list() {
    let text = "// ===BEGIN ICANN DOMAINS===\nicann\n*.wild\nco.icann\n// ===END ICANN DOMAINS===\n\
                // ===BEGIN PRIVATE DOMAINS===\npriv\nx.icann\n// ===END PRIVATE DOMAINS===\n";
    let list = SuffixList::parse(text);
    assert!(list.is_icann_tld("icann") && list.is_icann_tld("wild"));
    assert!(!list.is_icann_tld("priv"));
    assert!(list.is_icann_suffix("co.icann") && list.is_icann_suffix("a.wild"));
    assert!(!list.is_icann_suffix("x.icann") && !list.is_icann_suffix("priv"));
    // A list without the section markers has no ICANN rules.
    let bare = SuffixList::parse("com\nco.uk\n");
    assert!(!bare.is_icann_tld("com") && !bare.is_icann_suffix("co.uk"));
    // The markers do not change how hosts are split.
    assert_eq!(
        dnstwist::tld::domain_tld_with(&list, "a.b.x.icann").tld,
        "x.icann"
    );
}

#[test]
fn optin_fuzzers_match_oracle() {
    let cases = golden::json(&golden::dir("").join("optin_fuzzers.json"));
    let cases = cases.as_array().unwrap();
    assert!(cases.len() >= 13);
    let mut failures = Vec::new();
    for case in cases {
        let domain = case["domain"].as_str().unwrap();
        for fuzzer in OPT_IN_FUZZERS {
            let mut want: Vec<String> = case[fuzzer]
                .as_array()
                .unwrap()
                .iter()
                .map(|v| v.as_str().unwrap().to_string())
                .collect();
            want.sort();
            let rows = generated(domain, &[fuzzer]);
            assert!(rows.iter().all(|(f, _)| f == fuzzer), "{domain} {fuzzer}");
            let mut got: Vec<String> = rows.into_iter().map(|(_, d)| d).collect();
            got.sort();
            if got != want {
                failures.push(format!("{domain} {fuzzer}: got {got:?} want {want:?}"));
            }
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[test]
fn reference_domain_spot_checks() {
    let typo = |d: &str| -> Vec<String> {
        let mut v: Vec<String> = generated(d, &["tld-typo"])
            .into_iter()
            .map(|r| r.1)
            .collect();
        v.sort();
        v
    };
    // The algorithm review's measured candidates (section 3, item 1).
    assert_eq!(
        typo("github.com"),
        [
            "github.bom",
            "github.cam",
            "github.cm",
            "github.co",
            "github.om"
        ]
    );
    assert!(typo("dforensics.org").is_empty());
    assert!(typo("dfir.report").is_empty());
    let brand: Vec<String> = generated("microsoft.com", &["brand-tld"])
        .into_iter()
        .map(|r| r.1)
        .collect();
    assert_eq!(
        brand,
        [
            "microsoft-com.com",
            "microsoft-com.net",
            "microsoft-com.org",
            "microsoftcom.net",
            "microsoftcom.org",
        ]
    );
}

#[test]
fn optin_fuzzers_are_not_in_the_default_set() {
    for f in OPT_IN_FUZZERS {
        assert!(!DEFAULT_FUZZERS.contains(&f) && !ALL_FUZZERS.contains(&f));
    }
    for domain in ["github.com", "dfir.report", "x.y.example.com"] {
        let rows = generated(domain, &[]);
        assert!(!rows.is_empty());
        assert!(
            rows.iter()
                .all(|(f, _)| !OPT_IN_FUZZERS.contains(&f.as_str())),
            "{domain}"
        );
    }
}

/// Default `-f list` output, byte for byte against upstream's recorded
/// output, for every reference domain: the new fuzzers add nothing unless
/// they are named.
#[test]
fn default_list_output_is_unchanged() {
    let dir = golden::dir("cli");
    for domain in [
        "dforensics.org",
        "dfir.report",
        "pentestpeople.com",
        "worknest.com",
        "github.com",
        "microsoft.com",
        "x.y.example.com",
        "xn--caf-dma.example.com",
    ] {
        let case = golden::json(&dir.join(format!("list-{domain}.json")));
        let args: Vec<&str> = case["args"]
            .as_array()
            .unwrap()
            .iter()
            .map(|a| a.as_str().unwrap())
            .collect();
        assert_eq!(args, ["-f", "list", domain]);
        let (out, err, exit) = run_cli(&args);
        assert_eq!((err.as_str(), exit), ("", 0), "{domain}");
        assert!(
            out == case["stdout"].as_str().unwrap(),
            "{domain}: -f list differs from upstream"
        );
        // No opt-in name shows up unless a default fuzzer makes it too.
        let default: Vec<String> = generated(domain, &[]).into_iter().map(|r| r.1).collect();
        let optin = generated(domain, &OPT_IN_FUZZERS);
        assert!(!optin.is_empty(), "{domain}");
        for (_, name) in optin {
            assert!(
                default.contains(&name) || !out.lines().any(|l| l == name),
                "{domain}: {name} in the default output"
            );
        }
    }
}

#[test]
fn cli_selects_optin_fuzzers() {
    let (out, err, exit) = run_cli(&[
        "-f",
        "list",
        "--fuzzers",
        "*original, TLD-Typo,brand-tld",
        "github.com",
    ]);
    assert_eq!((err.as_str(), exit), ("", 0));
    assert_eq!(
        out,
        "github.com\n\
         github-com.com\ngithub-com.net\ngithub-com.org\ngithubcom.net\ngithubcom.org\n\
         github.bom\ngithub.cam\ngithub.cm\ngithub.co\ngithub.om\n"
    );
    // An unknown name still gets upstream's error, which lists only
    // upstream's fuzzers.
    let (out, err, exit) = run_cli(&["--fuzzers", "tld-typo,nope", "x.com"]);
    assert_eq!((out.as_str(), exit), ("", 2));
    assert!(err.ends_with(&format!(
        "argument --fuzzers takes a comma-separated list with at least one of the following: {}\n",
        ALL_FUZZERS.join(" ")
    )));
}

#[test]
fn library_options_select_optin_fuzzers() {
    let mut o = Options::new("github.com");
    o.fuzzers = Some("tld-typo,brand-tld".into());
    o.format = Some("list".into());
    let rows = run(&o, &CancelToken::new(), ScanCallbacks::new())
        .unwrap()
        .rows;
    let got: Vec<(&str, &str)> = rows
        .iter()
        .map(|r| (r.fuzzer.as_str(), r.domain.as_str()))
        .collect();
    assert_eq!(got.len(), 10);
    assert_eq!(got[0], ("brand-tld", "github-com.com"));
    assert_eq!(got[9], ("tld-typo", "github.om"));
}
