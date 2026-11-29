//! The built `dnstwist-rust` binary: exit codes, streams and broken pipes;
//! with the `test-hooks` feature, SIGINT and SIGTERM mid-scan.

#[cfg(feature = "test-hooks")]
mod support;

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

/// SIGINT and SIGTERM against upstream's recorded behaviour
/// (`tests/golden/signals.json`, from `tools/reference/golden.py
/// --signals-only`). The binary reads its DNS servers from
/// `DNSTWIST_RUST_TEST_HOOKS`, which only a `test-hooks` build honours.
#[cfg(feature = "test-hooks")]
mod signals {
    use super::support::fakes::{DnsControls, DnsTable, FakeDns};
    use super::*;
    use serde_json::json;
    use std::os::unix::process::ExitStatusExt;
    use std::time::{Duration, Instant};

    fn recorded() -> Vec<Value> {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/golden/signals.json");
        let doc: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
        doc["cases"].as_array().unwrap().clone()
    }

    /// A resolver that never answers.
    fn silent_dns() -> FakeDns {
        FakeDns::start_with(
            DnsTable::default(),
            DnsControls {
                drop_unknown: true,
                ..DnsControls::default()
            },
        )
    }

    /// The hooks JSON pointing the binary at `fake`, plus `extra` keys.
    fn hooks(fake: &FakeDns, extra: Value) -> String {
        let mut h = json!({
            "dns_servers": [fake.addr.to_string()],
            "connect_map": [],
        });
        for (k, v) in extra.as_object().unwrap() {
            h[k] = v.clone();
        }
        h.to_string()
    }

    struct Interrupted {
        signal: Option<i32>,
        stdout: String,
        stderr: String,
        died_in: Duration,
    }

    /// Starts the binary, sends `signal` 300 ms later, once `ready` holds,
    /// and waits for it to end.
    fn interrupt(
        args: &[String],
        hooks: &str,
        signal: i32,
        ready: impl Fn() -> bool,
    ) -> Interrupted {
        // The first start of a freshly built binary can be slow (macOS
        // checks it); pay that here.
        let warm = Command::new(EXE).arg("--version").output().unwrap();
        assert!(warm.status.success());
        let mut child = Command::new(EXE)
            .args(args)
            .env("DNSTWIST_RUST_TEST_HOOKS", hooks)
            .env("REQUEST_TIMEOUT_DNS", "30")
            .env_remove("DEBUG")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        std::thread::sleep(Duration::from_millis(300));
        let waiting = Instant::now();
        while !ready() {
            assert!(waiting.elapsed() < Duration::from_secs(10), "never ready");
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(
            child.try_wait().unwrap().is_none(),
            "ended before the signal"
        );
        let sent = Instant::now();
        // SAFETY: kill(2) on our own child's pid.
        let rc = unsafe { libc::kill(child.id() as libc::pid_t, signal) };
        assert_eq!(rc, 0);
        let status = loop {
            if let Some(status) = child.try_wait().unwrap() {
                break status;
            }
            if sent.elapsed() > Duration::from_secs(10) {
                let _ = child.kill();
                panic!("still running 10 s after the signal");
            }
            std::thread::sleep(Duration::from_millis(5));
        };
        let died_in = sent.elapsed();
        let (mut stdout, mut stderr) = (String::new(), String::new());
        child
            .stdout
            .take()
            .unwrap()
            .read_to_string(&mut stdout)
            .unwrap();
        child
            .stderr
            .take()
            .unwrap()
            .read_to_string(&mut stderr)
            .unwrap();
        // A test-hooks build announces its hooks first.
        let stderr = stderr
            .strip_prefix(HOOKS_WARNING)
            .unwrap_or_else(|| panic!("no hooks warning: {stderr:?}"))
            .to_string();
        Interrupted {
            signal: status.signal(),
            stdout,
            stderr,
            died_in,
        }
    }

    /// What a `test-hooks` build prints first when the hooks are set.
    const HOOKS_WARNING: &str = "dnstwist-rust: warning: test hooks active\n";

    fn strings(v: &Value) -> Vec<String> {
        v.as_array()
            .unwrap()
            .iter()
            .map(|a| a.as_str().unwrap().to_string())
            .collect()
    }

    #[test]
    fn sigint_and_sigterm_stop_like_upstream() {
        let cases = recorded();
        assert_eq!(cases.len(), 2);
        for case in cases {
            let signal = match case["signal"].as_str().unwrap() {
                "SIGINT" => libc::SIGINT,
                "SIGTERM" => libc::SIGTERM,
                other => panic!("{other}"),
            };
            // Upstream died by SIGINT both times: its handler raises
            // KeyboardInterrupt, which Python ends with SIGINT.
            assert_eq!(case["returncode"], -2);
            assert_eq!(case["died_within_1s"], true);
            let fake = silent_dns();
            // Mid-scan: once the workers are querying.
            let got = interrupt(
                &strings(&case["args"]),
                &hooks(&fake, json!({})),
                signal,
                || !fake.queries().is_empty(),
            );
            let name = case["name"].as_str().unwrap();
            assert_eq!(got.stderr, case["stderr"].as_str().unwrap(), "{name}");
            assert_eq!(got.stdout, case["stdout"].as_str().unwrap(), "{name}");
            assert_eq!(got.signal, Some(libc::SIGINT), "{name}");
            assert!(
                got.died_in < Duration::from_secs(1),
                "{name}: {:?}",
                got.died_in
            );
        }
    }

    #[test]
    fn sigint_before_the_workers_start() {
        let fake = silent_dns();
        let args = ["-f", "json", "--fuzzers", "addition", "example.test"].map(String::from);
        // The workers wait 30 s to start; the handler is in place well
        // within the first second.
        let started = Instant::now();
        let got = interrupt(
            &args,
            &hooks(&fake, json!({"scan_start_delay": 30.0})),
            libc::SIGINT,
            || started.elapsed() > Duration::from_secs(1),
        );
        assert!(fake.queries().is_empty());
        assert_eq!(got.stderr, "KeyboardInterrupt\n");
        assert_eq!(got.stdout, "");
        assert_eq!(got.signal, Some(libc::SIGINT));
        assert!(got.died_in < Duration::from_secs(1), "{:?}", got.died_in);
    }

    #[test]
    fn interrupted_output_file_is_left_empty() {
        // Upstream opened -o with exclusive create and wrote nothing yet.
        let dir = std::env::temp_dir().join(format!("dnstwist-sigint-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let out = dir.join("out.json");
        let fake = silent_dns();
        let args = [
            "-f",
            "json",
            "-o",
            out.to_str().unwrap(),
            "--fuzzers",
            "addition",
            "example.test",
        ]
        .map(String::from);
        let got = interrupt(&args, &hooks(&fake, json!({})), libc::SIGINT, || {
            !fake.queries().is_empty()
        });
        assert_eq!(got.stderr, "\nstopping threads... \nKeyboardInterrupt\n");
        assert_eq!(got.signal, Some(libc::SIGINT));
        assert_eq!(std::fs::read(&out).unwrap(), b"");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn unreadable_test_hooks_are_an_error() {
        let out = Command::new(EXE)
            .args(["-f", "json", "example.test"])
            .env("DNSTWIST_RUST_TEST_HOOKS", "{\"nope\": 1}")
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(1));
        let stderr = String::from_utf8(out.stderr).unwrap();
        assert!(
            stderr.starts_with(&format!("{HOOKS_WARNING}error: DNSTWIST_RUST_TEST_HOOKS: ")),
            "{stderr}"
        );
        // Without the variable: no warning.
        let out = Command::new(EXE)
            .args(["-f", "list", "example.test"])
            .env_remove("DNSTWIST_RUST_TEST_HOOKS")
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(0));
        assert_eq!(String::from_utf8(out.stderr).unwrap(), "");
    }

    #[test]
    fn nothing_is_printed_after_the_signal() {
        // The handler thread is slow to write (a blocked stderr): the scan
        // returns at once when cancelled, but the main thread must print
        // nothing more (no results, no exit) until the handler has raised
        // SIGINT, as upstream's synchronous KeyboardInterrupt does.
        for signal in [libc::SIGINT, libc::SIGTERM] {
            let fake = silent_dns();
            let args = [
                "-f",
                "json",
                "--fuzzers",
                "addition",
                "-t",
                "4",
                "example.test",
            ]
            .map(String::from);
            let got = interrupt(
                &args,
                &hooks(&fake, json!({"signal_write_delay": 0.5})),
                signal,
                || !fake.queries().is_empty(),
            );
            assert_eq!(got.stdout, "", "{signal}");
            assert_eq!(got.stderr, "\nstopping threads... \nKeyboardInterrupt\n");
            assert_eq!(got.signal, Some(libc::SIGINT), "{signal}");
            assert!(
                got.died_in >= Duration::from_millis(500) && got.died_in < Duration::from_secs(2),
                "{:?}",
                got.died_in
            );
        }
        // The same with a terminal-less cli run (progress code paths).
        let fake = silent_dns();
        let args = ["-f", "cli", "--fuzzers", "addition", "example.test"].map(String::from);
        let got = interrupt(
            &args,
            &hooks(&fake, json!({"signal_write_delay": 0.5})),
            libc::SIGINT,
            || !fake.queries().is_empty(),
        );
        assert_eq!((got.stdout.as_str(), got.signal), ("", Some(libc::SIGINT)));
    }
}
