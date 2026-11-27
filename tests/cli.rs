use std::process::Command;

#[test]
fn offline_cli_rejects_unverified_scope_before_opening_inputs() {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("state");
    let result = Command::new(env!("CARGO_BIN_EXE_dnstwist-rust"))
        .arg("--state-dir")
        .arg(state)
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
    assert!(error.contains("no valid verification receipt"));
    assert!(!error.contains("input file"));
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
    assert_eq!(unknown.status.code(), Some(1));
    assert!(unknown.stdout.is_empty());
    assert!(!state.exists());
}
