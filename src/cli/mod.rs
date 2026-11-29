//! Implementation of the dnstwist-rust binary. Not part of the library's
//! public API; not covered by semver.
//!
//! Command-line entry point: upstream `run()` (L1250-1470). The option
//! checks are the library's ([`validate_pre_output`] and
//! [`validate_post_output`]); this module parses argv, prints, and opens
//! `-o` between the two steps as upstream does.

pub mod args;

pub use args::{Args, Parsed, default_threads, default_useragent, help_text, python_platform};

use crate::format::Format;
use crate::py::os_reason;
use crate::run::{Error, Options, validate_post_output, validate_pre_output};
use crate::scanner::geoip::geoip_path_from;
use crate::scanner::{ScanError, Tunables};
use std::collections::HashMap;
use std::ffi::OsString;
use std::fs::{File, OpenOptions};
use std::io::{self, IsTerminal, Write};
use std::path::PathBuf;

/// `os.devnull`, which upstream opens in `'w'` mode rather than `'x'`.
const DEVNULL: &str = "/dev/null";

/// Upstream's `parser.error` when `--geoip` has no usable database
/// (L1446-1448).
const GEOIP_MISSING: &str =
    "missing geoip2 library or database file (check $GEOLITE2_MMDB environment variable)";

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

impl From<Error> for Exit {
    /// Option errors are a `parser.error`: an unreadable list or PSL file
    /// too (its path displays as typed, so the message names the
    /// argument), and a GeoIP database that cannot be opened, with
    /// upstream's message.
    fn from(e: Error) -> Exit {
        match e {
            Error::Usage(msg) => Exit::Usage(msg),
            Error::Input(e) => Exit::Usage(e.to_string()),
            Error::Scan(ScanError::GeoipDatabase(_)) => Exit::Usage(GEOIP_MISSING.to_string()),
            other => Exit::Fail(format!("error: {other}")),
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
    if let Some(c) = env.get("COLUMNS").and_then(|c| crate::py::py_int(c))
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

/// The library options for a parsed command line, with the environment's
/// tunables and GeoIP database path (`$GEOLITE2_MMDB`). The deprecated
/// `--ssdeep` and `--ssdeep-url` are not applied here: `run` applies them,
/// with their warnings, where upstream does.
#[doc(hidden)]
pub fn options_from_args(args: &Args, env: &HashMap<String, String>) -> Options {
    let path = |s: &Option<String>| given(s).map(PathBuf::from);
    let mut o = Options::new(args.domain.clone());
    o.fuzzers = args.fuzzers.clone();
    o.dictionary = path(&args.dictionary);
    o.tld = path(&args.tld);
    o.psl_file = path(&args.psl_file);
    o.registered = args.registered;
    o.unregistered = args.unregistered;
    o.all = args.all;
    o.whois = args.whois;
    o.format = Some(args.format.clone());
    o.lsh = args.lsh.clone();
    o.lsh_url = args.lsh_url.clone();
    o.phash = args.phash;
    o.phash_url = args.phash_url.clone();
    o.screenshots = path(&args.screenshots);
    let scan = &mut o.scan;
    // Below 1 fails validation, as 0 does.
    scan.threads = if args.threads < 1 {
        0
    } else {
        usize::try_from(args.threads).unwrap_or(usize::MAX)
    };
    scan.nameservers = given(&args.nameservers)
        .map(|list| list.split(',').map(str::to_string).collect())
        .unwrap_or_default();
    scan.geoip = args.geoip.then(|| {
        geoip_path_from(
            env.get("GEOLITE2_MMDB").map(OsString::from),
            std::env::current_exe().ok(),
        )
    });
    scan.banners = args.banners;
    scan.mxcheck = args.mxcheck;
    scan.useragent = args.useragent.clone();
    scan.tunables = Tunables::from_lookup(|name| env.get(name).cloned());
    o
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
    let mut options = options_from_args(&args, env);

    // Upstream warns about the deprecated flags right after the
    // --registered/--unregistered check, before every other one.
    if !(options.registered && options.unregistered) {
        if args.ssdeep {
            let _ = writeln!(
                stderr,
                "WARNING: argument --ssdeep is deprecated, use --lsh ssdeep instead"
            );
            options.lsh = Some("ssdeep".to_string());
        }
        if given(&args.ssdeep_url).is_some() {
            let _ = writeln!(
                stderr,
                "WARNING: argument --ssdeep-url is deprecated, use --lsh-url instead"
            );
            options.lsh_url = args.ssdeep_url.clone();
        }
    }

    let prepared = validate_pre_output(&options)?;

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

    let validated = validate_post_output(&options, prepared)?;
    let rows = validated.generate()?;

    if args.format == "list" {
        let text = format!("{}\n", Format::new(&rows).list());
        match output.as_mut() {
            Some(file) => file
                .write_all(text.as_bytes())
                .map_err(|e| Exit::Fail(format!("error: {}", os_reason(&e))))?,
            None => stdout.write_all(text.as_bytes())?,
        }
        return Ok(());
    }

    // Task 10 replaces this with the scan.
    Err(Exit::Fail(
        "error: scanning is not available yet".to_string(),
    ))
}
