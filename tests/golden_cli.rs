//! The CLI against upstream's recorded behaviour (`tests/golden/cli`).

use dnstwist::cli::{default_threads, help_text, python_platform, run};
use dnstwist::format::Format;
use dnstwist::fuzzer::Fuzzer;
use dnstwist::tld::SuffixList;
use serde_json::Value;
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};

const HEADER: &str = "dnstwist 20250130 by <marcin@ulikowski.pl>\n\n";

/// Placeholder files, created as `tools/reference/golden.py` creates them.
struct Placeholders {
    dir: PathBuf,
    tokens: Vec<(&'static str, String)>,
}

impl Placeholders {
    fn new(tag: &str) -> Placeholders {
        let dir = std::env::temp_dir().join(format!("dnstwist-cli-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let files: [(&str, &str, Option<&[u8]>); 6] = [
            ("{EXISTING}", "existing", Some(b"")),
            ("{MISSING}", "missing", None),
            ("{INVALIDUTF8}", "invalid-utf8", Some(b"ab\xffcd\n")),
            ("{DICT}", "dict", Some(b"foo\nbar\n")),
            ("{TLDS}", "tlds", Some(b"net\norg\n")),
            ("{PSL}", "psl", Some(b"zz\nexample.zz\n")),
        ];
        let mut tokens = Vec::new();
        for (token, name, data) in files {
            let path = dir.join(name);
            if let Some(data) = data {
                fs::write(&path, data).unwrap();
            }
            tokens.push((token, path.to_str().unwrap().to_string()));
        }
        Placeholders { dir, tokens }
    }

    fn subst(&self, s: &str) -> String {
        let mut s = s.to_string();
        for (token, path) in &self.tokens {
            s = s.replace(token, path);
        }
        s
    }
}

impl Drop for Placeholders {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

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

fn fixtures() -> Vec<(String, Value)> {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/golden/cli");
    let mut files: Vec<PathBuf> = fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|x| x == "json"))
        .collect();
    files.sort();
    files
        .into_iter()
        .map(|p| {
            let name = p.file_stem().unwrap().to_str().unwrap().to_string();
            let value = serde_json::from_str(&fs::read_to_string(&p).unwrap()).unwrap();
            (name, value)
        })
        .collect()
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
    assert_eq!(cases.len(), 69);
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
            .map(|(k, v)| (k.clone(), v.as_str().unwrap().to_string()))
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
fn other_formats_are_not_available_yet() {
    let env = HashMap::new();
    let got = invoke(&["x.com".to_string()], &env, false);
    assert_eq!(
        (got.exit, got.stdout.as_str(), got.stderr.as_str()),
        (1, "", "error: scanning is not available yet\n")
    );
}
