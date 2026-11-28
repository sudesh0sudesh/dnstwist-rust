use std::process::Command;

#[test]
fn offline_tld_swap_preserves_names_that_python_generates() {
    let dir = tempfile::tempdir().unwrap();
    let suffixes = dir.path().join("suffixes");
    let report = dir.path().join("report.json");
    std::fs::write(&suffixes, "app\nio\nza\n").unwrap();
    std::fs::write(&report, "[]").unwrap();

    for command in ["generate", "inspect"] {
        for compatible in [false, true] {
            let mut cli = Command::new(env!("CARGO_BIN_EXE_dnstwist-rust"));
            cli.args([
                command,
                "github.com",
                "--profile",
                "offline-edits-v2",
                "--modes",
                "tld-swap",
                "--format",
                "list",
                "--tld",
            ])
            .arg(&suffixes);
            if command == "inspect" {
                cli.arg("--upstream-report").arg(&report);
            }
            if compatible {
                cli.arg("--python-compatible");
            }
            let result = cli.output().unwrap();
            assert!(result.status.success(), "{command}: {:?}", result.stderr);
            assert_eq!(result.stdout, b"github.app\ngithub.io\ngithub.za\n");
        }
    }
}

#[test]
fn various_generates_pythons_builtin_com_variants_without_a_suffix_list() {
    let result = Command::new(env!("CARGO_BIN_EXE_dnstwist-rust"))
        .args([
            "generate",
            "example.net",
            "--python-compatible",
            "--modes",
            "various",
            "--format",
            "list",
        ])
        .output()
        .unwrap();
    assert!(result.status.success(), "{:?}", result.stderr);
    assert_eq!(
        result.stdout,
        b"example-net.com\nexamplenet.com\nexamplenet.net\n"
    );
}

#[test]
fn offline_generation_uses_pythons_input_suffix_split() {
    for (domain, expected) in [
        ("example.test", "exampl.test"),
        ("aab.github.io", "aab.githu.io"),
    ] {
        let result = Command::new(env!("CARGO_BIN_EXE_dnstwist-rust"))
            .args([
                "generate",
                domain,
                "--python-compatible",
                "--modes",
                "omission",
                "--format",
                "list",
            ])
            .output()
            .unwrap();
        assert!(result.status.success(), "{domain}: {:?}", result.stderr);
        let names = String::from_utf8(result.stdout).unwrap();
        assert!(names.lines().any(|name| name == expected), "{names}");
    }
}

#[test]
fn python_compatible_generation_rejects_invalid_mode_options_and_empty_results() {
    let dir = tempfile::tempdir().unwrap();
    let words = dir.path().join("words");
    let suffixes = dir.path().join("suffixes");
    std::fs::write(&words, "guide\n").unwrap();
    std::fs::write(&suffixes, "net\n").unwrap();
    let cases: &[(&[&str], &str)] = &[
        (
            &[
                "--modes",
                "omission",
                "--dictionary",
                words.to_str().unwrap(),
            ],
            "dictionary",
        ),
        (
            &["--modes", "various", "--tld", suffixes.to_str().unwrap()],
            "tld-swap",
        ),
        (
            &["--modes", "dictionary"],
            "do not generate any permutations",
        ),
    ];
    for &(flags, diagnostic) in cases {
        let result = Command::new(env!("CARGO_BIN_EXE_dnstwist-rust"))
            .args([
                "generate",
                "example.com",
                "--python-compatible",
                "--format",
                "list",
            ])
            .args(flags)
            .output()
            .unwrap();
        assert_eq!(result.status.code(), Some(2), "{flags:?}: {result:?}");
        assert!(result.stdout.is_empty());
        assert!(String::from_utf8_lossy(&result.stderr).contains(diagnostic));
    }
}

#[test]
fn offline_cli_needs_no_scope_state() {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("state");
    let result = Command::new(env!("CARGO_BIN_EXE_dnstwist-rust"))
        .arg("--state-dir")
        .arg(&state)
        .args([
            "inspect",
            "example.com",
            "--dictionary",
            "missing-dictionary",
            "--evidence",
            "missing-evidence",
        ])
        .output()
        .unwrap();
    assert_eq!(result.status.code(), Some(1));
    assert!(result.stdout.is_empty());
    let error = String::from_utf8(result.stderr).unwrap();
    assert!(error.contains("input file"));
    assert!(!state.exists());
}

#[test]
fn candidate_scan_validates_limits_without_scope_state() {
    let dir = tempfile::tempdir().unwrap();
    let result = Command::new(env!("CARGO_BIN_EXE_dnstwist-rust"))
        .arg("--state-dir")
        .arg(dir.path().join("state"))
        .args([
            "scan",
            "example.com",
            "--modes",
            "omission",
            "--threads",
            "0",
            "--format",
            "json",
        ])
        .output()
        .unwrap();
    assert_eq!(result.status.code(), Some(1));
    assert!(result.stdout.is_empty());
    assert!(String::from_utf8_lossy(&result.stderr).contains("--threads must be between"));
    assert!(!dir.path().join("state").exists());
}

#[test]
fn empty_dns_scan_does_not_require_a_web_url_or_resolver() {
    let result = Command::new(env!("CARGO_BIN_EXE_dnstwist-rust"))
        .args([
            "scan",
            "example.42",
            "--modes",
            "dictionary",
            "--format",
            "list",
        ])
        .output()
        .unwrap();
    assert!(result.status.success(), "{:?}", result.stderr);
    assert!(result.stdout.is_empty());
}

#[test]
fn omission_of_a_one_character_label_preserves_a_multilabel_suffix() {
    let output = Command::new(env!("CARGO_BIN_EXE_dnstwist-rust"))
        .args([
            "generate",
            "a.co.uk",
            "--python-compatible",
            "--modes",
            "omission",
            "--format",
            "list",
        ])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(output.stdout, b"co.uk\n");
}

#[test]
fn compatible_offline_list_enforces_the_resolver_count_limit() {
    let output = Command::new(env!("CARGO_BIN_EXE_dnstwist-rust"))
        .args([
            "scan",
            "example.test",
            "--python-compatible",
            "--modes",
            "omission",
            "--format",
            "list",
            "--nameservers",
            "192.0.2.1,192.0.2.2,192.0.2.3,192.0.2.4,192.0.2.5",
        ])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    assert!(output.stdout.is_empty());
    assert!(String::from_utf8_lossy(&output.stderr).contains("at most four nameservers"));
}

#[test]
fn dns_only_scan_accepts_the_full_generated_batch() {
    let run = |extra: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_dnstwist-rust"))
            .args([
                "scan",
                "pentestpeople.com",
                "--registered",
                "--threads",
                "0",
            ])
            .args(extra)
            .output()
            .unwrap()
    };
    let dns = run(&[]);
    assert_eq!(dns.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&dns.stderr).contains("--threads must be between"));
    assert!(dns.stdout.is_empty());

    let enrichment = run(&["--banners"]);
    assert_eq!(enrichment.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&enrichment.stderr).contains("4096 candidate limit"));
    assert!(enrichment.stdout.is_empty());
}

#[test]
fn usage_and_scope_errors_have_different_statuses() {
    let binary = env!("CARGO_BIN_EXE_dnstwist-rust");
    let usage = Command::new(binary)
        .args(["generate", "example.com", "--format", "unknown"])
        .output()
        .unwrap();
    assert_eq!(usage.status.code(), Some(2));
    assert!(usage.stdout.is_empty());

    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("state");
    let unknown = Command::new(binary)
        .arg("--state-dir")
        .arg(&state)
        .args(["scope", "begin", "fictional.test"])
        .output()
        .unwrap();
    assert_eq!(unknown.status.code(), Some(2));
    assert!(unknown.stdout.is_empty());
    assert!(!state.exists());
}

#[test]
fn offline_profiles_share_options_without_receipts() {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("state");
    for command in ["generate", "inspect"] {
        let run = |flags: &[&str]| {
            let mut cli = Command::new(env!("CARGO_BIN_EXE_dnstwist-rust"));
            cli.arg("--state-dir")
                .arg(&state)
                .args([command, "example.com"]);
            if command == "inspect" {
                cli.args(["--evidence", "missing-evidence"]);
            }
            cli.args(flags).output().unwrap()
        };
        let implicit = run(&[]);
        let explicit = run(&["--profile", "offline-edits-v1"]);
        assert_eq!(
            implicit.status.code(),
            Some(if command == "generate" { 0 } else { 1 })
        );
        assert_eq!(
            explicit.status, implicit.status,
            "{command}: {:?}",
            explicit
        );
        assert_eq!(explicit.stdout, implicit.stdout);
        assert_eq!(explicit.stderr, implicit.stderr);
        let expanded = run(&[
            "--profile",
            "offline-edits-v2",
            "--modes",
            "tld-swap,omission",
            "--dictionary",
            "missing-words",
            "--tld-dictionary",
            "missing-suffixes",
        ]);
        assert_eq!(expanded.status.code(), Some(1), "{command}: {expanded:?}");
        assert!(expanded.stdout.is_empty());
        assert!(!String::from_utf8_lossy(&expanded.stderr).contains("verification receipt"));
        for flags in [
            &["--profile", "unknown"][..],
            &[
                "--profile",
                "offline-edits-v2",
                "--profile",
                "offline-edits-v2",
            ],
            &["--modes", "omission"],
            &["--tld-dictionary", "missing-suffixes"],
            &["--profile", "offline-edits-v2", "--modes", ""],
            &["--profile", "offline-edits-v2", "--modes", "omission,"],
            &[
                "--profile",
                "offline-edits-v2",
                "--modes",
                "omission,omission",
            ],
            &["--profile", "offline-edits-v2", "--modes", "unknown"],
            &[
                "--profile",
                "offline-edits-v2",
                "--modes",
                "omission",
                "--modes",
                "addition",
            ],
            &[
                "--profile",
                "offline-edits-v2",
                "--modes",
                "omission",
                "--tld-dictionary",
                "missing",
            ],
        ] {
            let denied = run(flags);
            assert_eq!(
                denied.status.code(),
                Some(2),
                "{command} {flags:?}: {denied:?}"
            );
            assert!(denied.stdout.is_empty());
        }
    }
}
