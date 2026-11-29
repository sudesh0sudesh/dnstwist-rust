//! The built `dnstwist-rust` binary: exit codes, streams and broken pipes.

use dnstwist::{Format, Fuzzer};
use serde_json::Value;
use std::io::Read;
use std::path::Path;
use std::process::{Command, Stdio};

const EXE: &str = env!("CARGO_BIN_EXE_dnstwist-rust");

fn golden(name: &str) -> Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/golden/cli")
        .join(format!("{name}.json"));
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn run(args: &[&str]) -> (i32, String, String) {
    let out = Command::new(EXE)
        .args(args)
        .env("COLUMNS", "80")
        .output()
        .unwrap();
    (
        out.status.code().unwrap(),
        String::from_utf8(out.stdout).unwrap(),
        String::from_utf8(out.stderr).unwrap(),
    )
}

#[test]
fn list_example_com() {
    // There is no recorded `-f list example.com` fixture; compare with the
    // library, whose output the golden tests pin.
    let (code, stdout, stderr) = run(&["-f", "list", "example.com"]);
    let mut fuzzer = Fuzzer::new("example.com", &[], &[]).unwrap();
    fuzzer.generate(&[]);
    let want = format!("{}\n", Format::new(fuzzer.domains()).list());
    assert_eq!((code, stderr.as_str()), (0, ""));
    assert_eq!(stdout, want);
    assert!(stdout.starts_with("example.com\n"));
}

#[test]
fn list_matches_recorded_upstream() {
    let case = golden("list-github.com");
    let (code, stdout, stderr) = run(&["-f", "list", "github.com"]);
    assert_eq!(code, 0);
    assert_eq!(stderr, case["stderr"].as_str().unwrap());
    assert_eq!(stdout, case["stdout"].as_str().unwrap());
}

#[test]
fn registered_and_unregistered_is_a_usage_error() {
    let (code, stdout, stderr) = run(&["-r", "-u", "x.com"]);
    assert_eq!(code, 2);
    assert_eq!(stdout, "");
    // Usage shows argv[0] as given; the error line uses its basename.
    assert_eq!(
        stderr,
        format!(
            "usage: {EXE} [OPTION]... DOMAIN\ndnstwist-rust: error: arguments --registered and --unregistered are mutually exclusive\n"
        )
    );
}

#[test]
fn broken_pipe_exits_quietly() {
    let mut child = Command::new(EXE)
        .args(["-f", "list", "internationalbusinessmachines.com"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdout = child.stdout.take().unwrap();
    let mut buf = [0u8; 16];
    stdout.read_exact(&mut buf).unwrap();
    assert_eq!(&buf, b"internationalbus");
    drop(stdout);
    let out = child.wait_with_output().unwrap();
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(String::from_utf8_lossy(&out.stderr), "");
}
