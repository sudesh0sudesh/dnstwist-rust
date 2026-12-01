//! Implementation of the dnstwist-rust binary. Not part of the library's
//! public API; not covered by semver.
//!
//! Command-line entry point: upstream `run()` (L1250-1626). The option
//! checks are the library's ([`validate_pre_output`] and
//! [`validate_post_output`](crate::validate_post_output)); this module
//! parses argv, prints, and opens `-o` between the two steps as upstream
//! does. The scan itself, with
//! upstream's terminal output, is in `scan`; the SIGINT/SIGTERM handler
//! in `signals`.

pub mod args;
mod scan;
mod signals;

pub use args::{
    Args, Parsed, default_threads, default_useragent, help_text, python_platform,
    upstream_help_text,
};

use crate::format::Format;
use crate::fuzzer::Permutation;
use crate::py::os_reason;
use crate::run::{Error, Options, validate_post_output_with, validate_pre_output};
use crate::scanner::geoip::geoip_path_from;
use crate::scanner::options::TestHooks;
use crate::scanner::{Resolvers, ScanError, Tunables};
use std::collections::HashMap;
use std::ffi::OsString;
use std::fs::{File, OpenOptions};
use std::io::{self, IsTerminal, Write};
use std::path::PathBuf;
use std::time::Duration;

/// `os.devnull`, which upstream opens in `'w'` mode rather than `'x'`.
const DEVNULL: &str = "/dev/null";

/// Upstream's `parser.error` when `--geoip` has no usable database
/// (L1446-1448).
const GEOIP_MISSING: &str =
    "missing geoip2 library or database file (check $GEOLITE2_MMDB environment variable)";

/// The environment variable a `test-hooks` build reads its [`TestHooks`]
/// from, as JSON.
#[cfg(feature = "test-hooks")]
const TEST_HOOKS_VAR: &str = "DNSTWIST_RUST_TEST_HOOKS";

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
            // Upstream's `p_err(e)` and `sys.exit(1)` (L1495-1499,
            // L1521-1525).
            Error::Fetch(e) => Exit::Fail(e.to_string()),
            Error::Browser(e) => Exit::Fail(e.to_string()),
            other => Exit::Fail(format!("error: {other}")),
        }
    }
}

/// Where the results go: stdout, or the `-o` file.
enum Output<'a> {
    Stdout { out: &'a mut dyn Write, tty: bool },
    File(File),
}

impl Output<'_> {
    /// Whether the stream is a terminal (upstream's `sys.stdout.isatty()`
    /// after `-o` replaced it).
    fn is_tty(&self) -> bool {
        match self {
            Output::Stdout { tty, .. } => *tty,
            Output::File(file) => file.is_terminal(),
        }
    }

    /// Writes `text`. A broken stdout pipe ends the run quietly; any other
    /// failure is an error.
    fn write(&mut self, text: &str) -> Result<(), Exit> {
        match self {
            Output::Stdout { out, .. } => out.write_all(text.as_bytes()).map_err(Exit::from),
            Output::File(file) => file
                .write_all(text.as_bytes())
                .map_err(|e| Exit::Fail(format!("error: {}", os_reason(&e)))),
        }
    }

    /// Writes `text` and flushes it, as upstream's `p_cli` prints.
    fn print(&mut self, text: &str) -> Result<(), Exit> {
        self.write(text)?;
        match self {
            Output::Stdout { out, .. } => out.flush().map_err(Exit::from),
            Output::File(_) => Ok(()),
        }
    }
}

/// What a run may use beyond argv, the environment and the streams.
struct Context {
    /// Scanner test hooks: [`run_with_hooks`]'s, or, in a `test-hooks`
    /// build, the binary's `DNSTWIST_RUST_TEST_HOOKS`.
    hooks: Option<TestHooks>,
    /// Handle SIGINT and SIGTERM as upstream does (the binary only).
    signals: bool,
    /// The run's cancel token and signal state.
    interrupt: signals::Interrupt,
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
    let hooks = match hooks_from_env() {
        Ok(hooks) => hooks,
        Err(msg) => {
            eprintln!("{msg}");
            return 1;
        }
    };
    let tty = io::stdout().is_terminal();
    let mut stdout = io::stdout().lock();
    // Not locked for the whole run: the signal handler writes to it too.
    let mut stderr = io::stderr();
    let ctx = Context {
        hooks,
        signals: true,
        interrupt: signals::Interrupt::default(),
    };
    run_ctx(&argv0, &args, &env, &mut stdout, &mut stderr, tty, ctx)
}

/// `DNSTWIST_RUST_TEST_HOOKS`, in a `test-hooks` build. The hooks can
/// send every DNS query and TCP connection elsewhere, so a run that has
/// them says so on stderr first. Release and distribution builds must not
/// enable the feature.
#[cfg(feature = "test-hooks")]
fn hooks_from_env() -> Result<Option<TestHooks>, String> {
    match std::env::var_os(TEST_HOOKS_VAR) {
        Some(json) => {
            eprintln!("dnstwist-rust: warning: test hooks active");
            serde_json::from_str(&json.to_string_lossy())
                .map(Some)
                .map_err(|e| format!("error: {TEST_HOOKS_VAR}: {e}"))
        }
        None => Ok(None),
    }
}

/// Without the `test-hooks` feature the binary has no test hooks.
#[cfg(not(feature = "test-hooks"))]
fn hooks_from_env() -> Result<Option<TestHooks>, String> {
    Ok(None)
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

/// `--dns-outage-budget` (finite and not negative: the parser refuses
/// the rest) as a duration; a value too large for one saturates.
fn outage_budget(seconds: f64) -> Duration {
    Duration::try_from_secs_f64(seconds).unwrap_or(Duration::MAX)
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
    o.homoglyph_mode = args.homoglyph_mode;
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
    // Deviation 25: no list means the public resolvers, and the keyword
    // `system` (on its own) means upstream's /etc/resolv.conf.
    scan.resolvers = match given(&args.nameservers) {
        None => Resolvers::Public,
        Some("system") => Resolvers::System,
        Some(list) => Resolvers::Custom(list.split(',').map(str::to_string).collect()),
    };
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
    scan.strict_parity = args.strict_parity;
    if let Some(seconds) = args.dns_outage_budget {
        scan.dns_outage_budget = outage_budget(seconds);
    }
    scan.allow_private_targets = args.allow_private_targets;
    scan.wildcard_check = args.wildcard_check;
    scan.resolver_check = args.resolver_check;
    scan.phash_settle_animations = args.phash_settle;
    scan.phash_algorithm = args.phash_algo;
    scan.extra_dns = args.extra_dns;
    scan.chrome_path = given(&args.chrome).map(PathBuf::from);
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
    let ctx = Context {
        hooks: None,
        signals: false,
        interrupt: signals::Interrupt::default(),
    };
    run_ctx(argv0, args, env, stdout, stderr, stdout_is_tty, ctx)
}

/// [`run`] with the scanner's test hooks, for in-process tests (fake DNS
/// servers, a connect map, replacement candidates). The binary never
/// calls it.
#[doc(hidden)]
pub fn run_with_hooks(
    argv0: &str,
    args: &[String],
    env: &HashMap<String, String>,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
    stdout_is_tty: bool,
    hooks: TestHooks,
) -> i32 {
    let ctx = Context {
        hooks: Some(hooks),
        signals: false,
        interrupt: signals::Interrupt::default(),
    };
    run_ctx(argv0, args, env, stdout, stderr, stdout_is_tty, ctx)
}

fn run_ctx(
    argv0: &str,
    args: &[String],
    env: &HashMap<String, String>,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
    stdout_is_tty: bool,
    ctx: Context,
) -> i32 {
    let interrupt = ctx.interrupt.clone();
    let result = run_inner(argv0, args, env, stdout, stderr, stdout_is_tty, ctx);
    // After a signal the handler ends the process: no flush, no message,
    // no exit status of our own.
    interrupt.halt_if_interrupted();
    let result = result.and_then(|code| stdout.flush().map(|()| code).map_err(Exit::from));
    match result {
        Ok(code) => code,
        Err(Exit::Pipe) => 0,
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
    ctx: Context,
) -> Result<i32, Exit> {
    let interrupt = &ctx.interrupt;
    // Upstream checks the raw sys.argv, argv[0] included.
    let help = |a: &str| a == "-h" || a == "--help";
    if raw.is_empty() || help(argv0) || raw.iter().any(|a| help(a)) {
        let (bold, reset) = if stdout_is_tty {
            ("\x1b[1m", "\x1b[0m")
        } else {
            ("", "")
        };
        // Port options are exact-match only, so a raw scan finds
        // `--strict-parity` as the parser would.
        let format = if raw.iter().any(|a| a == "--strict-parity") {
            upstream_help_text
        } else {
            help_text
        };
        let text = format(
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
        return Ok(0);
    }

    let threads = i64::try_from(default_threads()).unwrap_or(i64::MAX);
    let args = match args::parse(raw, threads, &default_useragent(python_platform())) {
        Ok(Parsed::Args(a)) => *a,
        Ok(Parsed::Version) => {
            stdout.write_all(args::version_text(columns(env, stdout_is_tty)).as_bytes())?;
            return Ok(0);
        }
        Err(msg) => return Err(Exit::Usage(msg)),
    };
    // Not upstream's options: checked before any of upstream's checks.
    if args.dns_status && args.strict_parity {
        return Err(Exit::Usage(
            "argument --dns-status cannot be used with --strict-parity".to_string(),
        ));
    }
    let mut options = options_from_args(&args, env);
    let mut candidates = None;
    if let Some(mut hooks) = ctx.hooks {
        candidates = hooks.candidates.take();
        options.scan.test_hooks = hooks;
    }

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

    let mut output = Output::Stdout {
        out: stdout,
        tty: stdout_is_tty,
    };
    if let Some(path) = given(&args.output) {
        let opened = if path == DEVNULL {
            File::create(path)
        } else {
            OpenOptions::new().write(true).create_new(true).open(path)
        };
        output = Output::File(
            opened
                .map_err(|e| Exit::Usage(format!("unable to open {path} ({})", os_reason(&e))))?,
        );
    }

    // Upstream installs its SIGINT/SIGTERM handler after validation
    // (L1450-1452). With pHash it is installed first here: the browser
    // probe launches Chrome, in a process group of its own, which only
    // the handler can kill (upstream's Python dies there with a
    // traceback; deviation 23).
    let install = |interrupt: &signals::Interrupt| {
        if ctx.signals {
            signals::install(interrupt, options.scan.test_hooks.signal_write_delay);
        }
    };
    if options.phash {
        install(interrupt);
    }
    let validated = validate_post_output_with(&options, prepared, interrupt.registry.clone())?;
    if !options.phash {
        install(interrupt);
    }

    let mut rows = validated.generate()?;
    if let Some(list) = candidates {
        rows = list
            .iter()
            .map(|(fuzzer, domain)| Permutation::new(fuzzer, domain))
            .collect();
    }

    if args.format == "list" {
        let text = format!("{}\n", Format::new(&rows).list());
        interrupt.halt_if_interrupted();
        output.write(&text)?;
        return Ok(0);
    }
    let run = scan::ScanRun {
        args: &args,
        options: &options,
        debug: env.contains_key("DEBUG"),
        interrupt,
    };
    run.scan(validated, rows, &mut output, stderr)
}
