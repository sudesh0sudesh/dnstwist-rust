//! Command-line entry point: upstream `run()` (L1250-1470).

pub mod args;

pub use args::{Args, Parsed, default_threads, default_useragent, help_text, python_platform};

use crate::format::Format;
use crate::fuzzer::{
    ALL_FUZZERS, Fuzzer, input::os_reason, parse_dictionary, parse_tld_dictionary,
};
use crate::tld::SuffixList;
use crate::url::Url;
use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io::{self, IsTerminal, Write};

/// `os.devnull`, which upstream opens in `'w'` mode rather than `'x'`.
const DEVNULL: &str = "/dev/null";

/// How `run` ends early.
enum Exit {
    /// `parser.error(msg)`: usage and message on stderr, status 2.
    Usage(String),
    /// Writing stdout failed with a broken pipe: quiet status 0
    /// (deviation 2).
    Pipe,
    /// Any other failure: message on stderr, status 1.
    Fail(String),
}

impl From<io::Error> for Exit {
    fn from(e: io::Error) -> Exit {
        if e.kind() == io::ErrorKind::BrokenPipe {
            Exit::Pipe
        } else {
            Exit::Fail(format!("error: {}", os_reason(&e)))
        }
    }
}

/// Run with the real argv, environment and standard streams.
pub fn main() -> i32 {
    let mut argv = std::env::args_os().map(|a| a.to_string_lossy().into_owned());
    let argv0 = argv.next().unwrap_or_default();
    let args: Vec<String> = argv.collect();
    let env: HashMap<String, String> = std::env::vars_os()
        .map(|(k, v)| {
            (
                k.to_string_lossy().into_owned(),
                v.to_string_lossy().into_owned(),
            )
        })
        .collect();
    let tty = io::stdout().is_terminal();
    let mut stdout = io::stdout().lock();
    let mut stderr = io::stderr().lock();
    run(&argv0, &args, &env, &mut stdout, &mut stderr, tty)
}

/// Terminal width of stdout, as `os.get_terminal_size` reports it.
fn terminal_columns() -> Option<usize> {
    // SAFETY: `winsize` is plain data; TIOCGWINSZ writes at most one.
    let mut ws: libc::winsize = unsafe { std::mem::zeroed() };
    // SAFETY: fd 1 and a valid `winsize` pointer.
    let rc = unsafe { libc::ioctl(1, libc::TIOCGWINSZ, &mut ws) };
    (rc == 0).then_some(usize::from(ws.ws_col))
}

/// `shutil.get_terminal_size().columns`: `COLUMNS`, then the terminal, then
/// 80.
fn columns(env: &HashMap<String, String>, stdout_is_tty: bool) -> usize {
    if let Some(c) = env.get("COLUMNS").and_then(|c| args::py_int(c))
        && c > 0
    {
        return usize::try_from(c).unwrap_or(usize::MAX);
    }
    match stdout_is_tty.then(terminal_columns).flatten() {
        Some(c) if c > 0 => c,
        _ => 80,
    }
}

/// Python truthiness of an optional string argument.
fn given(o: &Option<String>) -> Option<&str> {
    o.as_deref().filter(|s| !s.is_empty())
}

/// Upstream's `--nameservers` checks, plus IPv6 (deviation 13).
fn valid_nameserver(addr: &str) -> bool {
    // `$` also matches before a final newline.
    let a = addr.strip_suffix('\n').unwrap_or(addr);
    // ^https://[a-z0-9.-]{4,253}/dns-query$
    if let Some(host) = a
        .strip_prefix("https://")
        .and_then(|r| r.strip_suffix("/dns-query"))
        && (4..=253).contains(&host.len())
        && host
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'-')
    {
        return true;
    }
    // ^((25[0-5]|(2[0-4]|1\d|[1-9]|)\d)(\.(?!$)|$)){4}$
    let octets: Vec<&str> = a.split('.').collect();
    let octet = |o: &str| {
        (1..=3).contains(&o.len())
            && o.bytes().all(|b| b.is_ascii_digit())
            && (o.len() == 1 || !o.starts_with('0'))
            && o.parse::<u16>().is_ok_and(|n| n <= 255)
    };
    if octets.len() == 4 && octets.iter().all(|o| octet(o)) {
        return true;
    }
    addr.parse::<std::net::Ipv6Addr>().is_ok()
}

/// Read a list file as upstream does, with its error messages built from
/// the argument as typed.
fn read_list(
    path: &str,
    parse: fn(&[u8]) -> Result<Vec<String>, crate::fuzzer::NotUtf8>,
) -> Result<Vec<String>, Exit> {
    let bytes = std::fs::read(path)
        .map_err(|e| Exit::Usage(format!("unable to open {path} ({})", os_reason(&e))))?;
    parse(&bytes).map_err(|_| Exit::Usage(format!("UTF-8 decode error when reading: {path}")))
}

/// Run the CLI. Returns the exit status.
pub fn run(
    argv0: &str,
    args: &[String],
    env: &HashMap<String, String>,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
    stdout_is_tty: bool,
) -> i32 {
    let result = run_inner(argv0, args, env, stdout, stderr, stdout_is_tty)
        .and_then(|()| stdout.flush().map_err(Exit::from));
    match result {
        Ok(()) | Err(Exit::Pipe) => 0,
        Err(Exit::Usage(msg)) => {
            let prog = argv0.rsplit('/').next().unwrap_or(argv0);
            let _ = writeln!(stderr, "{}{prog}: error: {msg}", args::usage_text(argv0));
            2
        }
        Err(Exit::Fail(msg)) => {
            let _ = writeln!(stderr, "{msg}");
            1
        }
    }
}

fn run_inner(
    argv0: &str,
    raw: &[String],
    env: &HashMap<String, String>,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
    stdout_is_tty: bool,
) -> Result<(), Exit> {
    // Upstream checks the raw sys.argv, argv[0] included.
    let help = |a: &str| a == "-h" || a == "--help";
    if raw.is_empty() || help(argv0) || raw.iter().any(|a| help(a)) {
        let (bold, reset) = if stdout_is_tty {
            ("\x1b[1m", "\x1b[0m")
        } else {
            ("", "")
        };
        let text = help_text(
            argv0,
            columns(env, stdout_is_tty),
            python_platform(),
            default_threads(),
        );
        write!(
            stdout,
            "{bold}dnstwist {} by <marcin@ulikowski.pl>{reset}\n\n{text}",
            crate::VERSION
        )?;
        return Ok(());
    }

    let threads = i64::try_from(default_threads()).unwrap_or(i64::MAX);
    let args = match args::parse(raw, threads, &default_useragent(python_platform())) {
        Ok(Parsed::Args(a)) => *a,
        Ok(Parsed::Version) => {
            stdout.write_all(args::version_text(columns(env, stdout_is_tty)).as_bytes())?;
            return Ok(());
        }
        Err(msg) => return Err(Exit::Usage(msg)),
    };
    let mut args = args;
    let usage = |msg: &str| Err(Exit::Usage(msg.to_string()));

    if args.registered && args.unregistered {
        return usage("arguments --registered and --unregistered are mutually exclusive");
    }
    if args.ssdeep {
        let _ = writeln!(
            stderr,
            "WARNING: argument --ssdeep is deprecated, use --lsh ssdeep instead"
        );
        args.lsh = Some("ssdeep".to_string());
    }
    if given(&args.ssdeep_url).is_some() {
        let _ = writeln!(
            stderr,
            "WARNING: argument --ssdeep-url is deprecated, use --lsh-url instead"
        );
        args.lsh_url = args.ssdeep_url.clone();
    }
    if given(&args.lsh).is_none() && given(&args.lsh_url).is_some() {
        return usage("argument --lsh-url requires --lsh");
    }
    if !args.phash {
        if given(&args.phash_url).is_some() {
            return usage("argument --phash-url requires --phash");
        }
        if given(&args.screenshots).is_some() {
            return usage("argument --screenshots requires --phash");
        }
    }
    if !["cli", "csv", "json", "list"].contains(&args.format.as_str()) {
        return usage("invalid output format (choose from cli, csv, json, list)");
    }
    if args.threads < 1 {
        return usage("number of threads must be greater than zero");
    }

    let mut fuzzers: Vec<String> = Vec::new();
    if let Some(list) = given(&args.fuzzers) {
        // `set(split(','))` de-duplicates before stripping.
        for name in list.split(',') {
            let name = args::fuzzer_name(name);
            if !fuzzers.contains(&name) {
                fuzzers.push(name);
            }
        }
        let has = |f: &str| fuzzers.iter().any(|x| x == f);
        if given(&args.dictionary).is_some() && !has("dictionary") {
            return usage(
                "argument --dictionary cannot be used with selected fuzzing algorithms (consider enabling fuzzer: dictionary)",
            );
        }
        if given(&args.tld).is_some() && !has("tld-swap") {
            return usage(
                "argument --tld cannot be used with selected fuzzing algorithms (consider enabling fuzzer: tld-swap)",
            );
        }
        if !fuzzers.iter().all(|f| ALL_FUZZERS.contains(&f.as_str())) {
            return Err(Exit::Usage(format!(
                "argument --fuzzers takes a comma-separated list with at least one of the following: {}",
                ALL_FUZZERS.join(" ")
            )));
        }
    }

    if let Some(list) = given(&args.nameservers)
        && let Some(bad) = list.split(',').find(|a| !valid_nameserver(a))
    {
        return Err(Exit::Usage(format!("invalid nameserver: {bad}")));
    }

    let dictionary = match given(&args.dictionary) {
        Some(path) => read_list(path, parse_dictionary)?,
        None => Vec::new(),
    };
    let tld = match given(&args.tld) {
        Some(path) => read_list(path, parse_tld_dictionary)?,
        None => Vec::new(),
    };
    // Deviation 14: read right after `--tld`.
    let suffix_list = match given(&args.psl_file) {
        Some(path) => {
            let bytes = std::fs::read(path)
                .map_err(|e| Exit::Usage(format!("unable to open {path} ({})", os_reason(&e))))?;
            let text = String::from_utf8(bytes)
                .map_err(|_| Exit::Usage(format!("UTF-8 decode error when reading: {path}")))?;
            Some(SuffixList::parse(&text))
        }
        None => None,
    };

    let mut output: Option<File> = None;
    if let Some(path) = given(&args.output) {
        let opened = if path == DEVNULL {
            File::create(path)
        } else {
            OpenOptions::new().write(true).create_new(true).open(path)
        };
        output = Some(
            opened
                .map_err(|e| Exit::Usage(format!("unable to open {path} ({})", os_reason(&e))))?,
        );
    }

    if given(&args.lsh).is_some() {
        // Plan 2: the ssdeep / py-tlsh availability checks.
        if let Some(url) = given(&args.lsh_url) {
            Url::parse(url).map_err(|_| Exit::Usage(format!("invalid domain name: {url}")))?;
        }
    }
    if args.phash || given(&args.screenshots).is_some() {
        // Plan 3: the headless browser probe, the --screenshots access
        // check and --phash-url parsing. Accepted for now.
    }
    if args.geoip {
        // Plan 2: the GeoIP database check. Accepted for now.
    }

    let url = Url::parse(&args.domain)
        .map_err(|_| Exit::Usage(format!("invalid domain name: {}", args.domain)))?;

    let list = suffix_list
        .as_ref()
        .unwrap_or_else(|| SuffixList::embedded());
    let mut fuzz = Fuzzer::with_suffix_list(list, &url.domain, &dictionary, &tld)
        .map_err(|_| Exit::Usage(format!("invalid domain name: {}", args.domain)))?;
    fuzz.generate(&fuzzers);
    if fuzz.domains().is_empty() {
        return usage(
            "selected fuzzing algorithms do not generate any permutations for provided input domain",
        );
    }

    if args.format == "list" {
        let text = format!("{}\n", Format::new(fuzz.domains()).list());
        match output.as_mut() {
            Some(file) => file
                .write_all(text.as_bytes())
                .map_err(|e| Exit::Fail(format!("error: {}", os_reason(&e))))?,
            None => stdout.write_all(text.as_bytes())?,
        }
        return Ok(());
    }

    // Plan 2 replaces this with the scan.
    Err(Exit::Fail(
        "error: scanning is not available yet".to_string(),
    ))
}
