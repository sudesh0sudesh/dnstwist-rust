use std::process::Command;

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
