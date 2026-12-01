//! Headless Chrome over the DevTools pipe, for pHash (upstream's
//! `HeadlessBrowser`, L427-500; deviation 23).
//!
//! Upstream drives Chrome through selenium and chromedriver. The port
//! launches Chrome itself with `--remote-debugging-pipe` and speaks the
//! DevTools protocol over two pipes: the child reads commands on fd 3 and
//! writes replies and events on fd 4, each message one JSON object ended by
//! a NUL byte.
//!
//! # Command line
//!
//! In this order ([`chrome_arguments`]):
//! - upstream's [`WEBDRIVER_ARGUMENTS`] (L429-466), in its order;
//! - [`CHROMEDRIVER_SWITCHES`]: the switches chromedriver adds, as recorded
//!   from the pinned selenium by `tools/reference/chrome_switches.py`, minus
//!   `--enable-automation` (upstream's `excludeSwitches`),
//!   `--remote-debugging-port` and chromedriver's `--user-data-dir`;
//! - `--remote-debugging-pipe`;
//! - `--user-data-dir=` a fresh directory under the temporary directory,
//!   with a random name and mode 0700, whose `Default/Preferences` set the
//!   download directory to its `Downloads` (`prepare_profile`);
//! - the guard proxy's flags (deviation 21) when [`BrowserConfig::guard`] is
//!   set, else upstream's `--proxy-server` ([`BrowserConfig::proxy_server`]),
//!   if any;
//! - `about:blank`.
//!
//! No automation extension is loaded (upstream's `useAutomationExtension:
//! False`).
//!
//! # Process
//!
//! Chrome runs in its own process group with stdin, stdout and stderr on
//! `/dev/null`, with the profile's `tmp` (or, where its path is too long,
//! a private directory in `/tmp`) as its temporary directory (see
//! `ChromeDirs`). Its pid and directories are entered in a
//! [`BrowserRegistry`] in the same locked step that spawns it, so
//! [`BrowserRegistry::kill_all`] (the CLI's signal path) can always find
//! it. Every kill follows one rule, under the registry mutex: deregister,
//! kill the group (SIGKILL), reap the leader. Whichever of `Drop` and
//! `kill_all` comes second finds no entry and does nothing, and nothing
//! else ever reaps the leader, so a group id is never signalled after its
//! leader was reaped (its id could then belong to another process). The
//! directories are removed once the group is dead.
//!
//! # Session
//!
//! After launch the browser attaches (`Target.attachToTarget`, `flatten`)
//! to the tab Chrome opened for `about:blank`: with `--incognito` that tab
//! lives in the off-the-record context, as chromedriver's does, whereas a
//! tab made with `Target.createTarget` would not. [`Browser::call`] sends
//! its commands to that session. A reader thread routes replies by id and
//! queues events; every wait is sliced at 100 ms against the cancel token,
//! and a closed pipe (Chrome exited) fails the call at once.
//!
//! The user agent is [`BrowserConfig::useragent`] when non-empty, else
//! Chrome's own `navigator.userAgent` with `Headless` removed (L478-480),
//! set with `Network.setUserAgentOverride`.
//!
//! # Navigation
//!
//! [`Browser::get`] waits for the `load` lifecycle event of the loader its
//! `Page.navigate` started, bounded by the page-load timeout (see its
//! docs); [`Browser::screenshot`] is the viewport as a PNG. Only the
//! lifecycle and crash/detach events are queued at all.
//!
//! Writing to a pipe whose reader has exited raises `SIGPIPE`; Rust
//! programs ignore it (the standard runtime sets it to `SIG_IGN`), and the
//! write then fails with `EPIPE`.

use super::CancelToken;
use super::net::{self, SLICE};
use super::refusals::{Navigation, RefusalCheck, RefusalLog, url_host_key};
use command_fds::{CommandFdExt, FdMapping};
use nix::fcntl::{FcntlArg, OFlag, fcntl};
use nix::sys::signal::{Signal, killpg};
use nix::unistd::{Pid, Uid};
use serde_json::{Value, json};
use std::collections::{HashMap, HashSet, VecDeque};
use std::fmt;
use std::io::{self, PipeReader, PipeWriter, Read, Write};
use std::net::SocketAddr;
use std::os::fd::OwnedFd;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::thread;
use std::time::{Duration, Instant};

/// Upstream's `HeadlessBrowser.WEBDRIVER_ARGUMENTS` (L429-466), in order.
pub const WEBDRIVER_ARGUMENTS: &[&str] = &[
    "--disable-dev-shm-usage",
    "--ignore-certificate-errors",
    "--headless",
    "--incognito",
    "--no-sandbox",
    "--disable-gpu",
    "--disable-extensions",
    "--disk-cache-size=0",
    "--aggressive-cache-discard",
    "--disable-notifications",
    "--disable-remote-fonts",
    "--disable-sync",
    "--window-size=1366,768",
    "--hide-scrollbars",
    "--disable-audio-output",
    "--dns-prefetch-disable",
    "--no-default-browser-check",
    "--disable-background-networking",
    "--enable-features=NetworkService,NetworkServiceInProcess",
    "--disable-background-timer-throttling",
    "--disable-backgrounding-occluded-windows",
    "--disable-breakpad",
    "--disable-client-side-phishing-detection",
    "--disable-component-extensions-with-background-pages",
    "--disable-default-apps",
    "--disable-features=TranslateUI",
    "--disable-hang-monitor",
    "--disable-ipc-flooding-protection",
    "--disable-prompt-on-repost",
    "--disable-renderer-backgrounding",
    "--force-color-profile=srgb",
    "--metrics-recording-only",
    "--no-first-run",
    "--password-store=basic",
    "--use-mock-keychain",
    "--disable-blink-features=AutomationControlled",
];

/// The switches chromedriver 158 (selenium 4.54.0) gives Chrome on top of
/// [`WEBDRIVER_ARGUMENTS`], in its (sorted) order, as recorded in
/// `tests/golden/phash/chromedriver_command_line.json`, without
/// `--enable-automation`, `--remote-debugging-port=0` and its
/// `--user-data-dir`. chromedriver merges its own `--disable-features`
/// values into upstream's; Chrome takes the last of repeated switches, so
/// the merged list given after upstream's is the one in effect, as under
/// chromedriver.
pub const CHROMEDRIVER_SWITCHES: &[&str] = &[
    "--allow-pre-commit-input",
    "--disable-features=IgnoreDuplicateNavs,Prewarm,TranslateUI",
    "--disable-popup-blocking",
    "--enable-logging=stderr",
    "--log-level=0",
    "--no-service-autorun",
    "--test-type=webdriver",
];

/// The guard proxy's flags (deviation 21), after `--proxy-server=`.
const GUARD_BYPASS: &str = "--proxy-bypass-list=<-loopback>";
const GUARD_WEBRTC: &str = "--force-webrtc-ip-handling-policy=disable_non_proxied_udp";

/// How long a launch may take, up to an attached session with its user
/// agent set.
const STARTUP_TIMEOUT: Duration = Duration::from_secs(30);
/// The bound on one [`Browser::call`].
const CALL_TIMEOUT: Duration = Duration::from_secs(30);
/// How long [`Browser::is_alive`] waits for Chrome to answer.
const ALIVE_TIMEOUT: Duration = Duration::from_secs(2);
/// How long [`Browser::close`] waits for Chrome to exit by itself.
const CLOSE_WAIT: Duration = Duration::from_secs(2);
/// The largest DevTools message accepted (a screenshot is a few MiB).
const MAX_MESSAGE: usize = 64 * 1024 * 1024;
/// Queued events beyond this many, or this many bytes (as received),
/// drop the oldest: a hostile page can make Chrome send events at will.
const MAX_EVENTS: usize = 10_000;
const MAX_EVENT_BYTES: usize = 64 * 1024 * 1024;
/// The page-session events kept for navigation ([`Browser::get`],
/// [`Browser::screenshot`]): [`NAVIGATION_EVENTS`] and the page's crash
/// or detach; any other event is dropped as it arrives.
const SESSION_EVENTS: &[&str] = &[
    LIFECYCLE_EVENT,
    SCHEDULED_NAVIGATION,
    CLEARED_SCHEDULED_NAVIGATION,
    REQUESTED_NAVIGATION,
    STARTED_NAVIGATING,
    STARTED_LOADING,
    STOPPED_LOADING,
    "Inspector.detached",
    "Inspector.targetCrashed",
];
/// The kept events that describe navigation; every other kept event means
/// the page is gone ([`page_gone`]).
const NAVIGATION_EVENTS: &[&str] = &[
    LIFECYCLE_EVENT,
    SCHEDULED_NAVIGATION,
    CLEARED_SCHEDULED_NAVIGATION,
    REQUESTED_NAVIGATION,
    STARTED_NAVIGATING,
    STARTED_LOADING,
    STOPPED_LOADING,
];
const LIFECYCLE_EVENT: &str = "Page.lifecycleEvent";
const SCHEDULED_NAVIGATION: &str = "Page.frameScheduledNavigation";
const CLEARED_SCHEDULED_NAVIGATION: &str = "Page.frameClearedScheduledNavigation";
const REQUESTED_NAVIGATION: &str = "Page.frameRequestedNavigation";
const STARTED_NAVIGATING: &str = "Page.frameStartedNavigating";
const STARTED_LOADING: &str = "Page.frameStartedLoading";
const STOPPED_LOADING: &str = "Page.frameStoppedLoading";
/// How long [`Browser::get`]'s check for a navigation started right after
/// the load may take (a page can stall the timer it waits on).
const SETTLE_CHECK_TIMEOUT: Duration = Duration::from_secs(1);
/// What [`Browser::get`]'s settle check evaluates: one round of the
/// page's task queue, so a navigation the `load` handlers or a 0 s meta
/// refresh start has been requested by the time it resolves. It runs only
/// on a loaded document: a wait ended at a commit returns without one.
const SETTLE_CHECK: &str = "new Promise(r => setTimeout(r, 0))";
/// The internal error that ends a wait because the page started to
/// navigate.
const NAVIGATING: &str = "the page is navigating";
/// How many documents committed during load [`Browser::get`] follows
/// (Plan 3 ruling R18).
pub const MAX_FOLLOWS: usize = 8;
/// How long [`Browser::screenshot`] waits for Chrome's page handler to
/// follow a navigation into another renderer process.
const SCREENSHOT_SETTLE: Duration = Duration::from_secs(2);
/// The pause between those retries.
const SCREENSHOT_RETRY: Duration = Duration::from_millis(50);
/// The DevTools deadline of [`Browser::settle_animations`] (both of its
/// commands): a page whose main thread does not yield is captured anyway.
const ANIMATION_SETTLE_TIMEOUT: Duration = Duration::from_secs(2);
/// The isolated world [`Browser::settle_animations`] evaluates in: the
/// page's own `getAnimations`, `Promise`, timers and `requestAnimationFrame`
/// are not its.
const ANIMATION_SETTLE_WORLD: &str = "dnstwist-settle";
/// What [`Browser::settle_animations`] evaluates. Within a 1.5 s page
/// timer: while a running animation with a finite end can end before that
/// timer, wait for the last such end (and look again: one may start
/// another); then two animation frames, so the end state is painted. An
/// infinite animation, or one ending later, is not waited for. Any error
/// ends the wait at once.
const ANIMATION_SETTLE: &str = r#"new Promise(function (done) {
  var budget = 1500, start = performance.now(), over = false;
  function finish() { if (!over) { over = true; done(true); } }
  setTimeout(finish, budget);
  function frames() {
    requestAnimationFrame(function () { requestAnimationFrame(finish); });
  }
  function check() {
    if (over) return;
    var wait = 0;
    try {
      var left = budget - (performance.now() - start);
      var all = document.getAnimations();
      for (var i = 0; i < all.length; i++) {
        var a = all[i];
        if (a.playState !== 'running' || !a.effect) continue;
        var t = a.effect.getComputedTiming();
        var rate = Math.abs(a.playbackRate);
        if (!rate) continue;
        var at = t.localTime == null ? 0 : t.localTime;
        var rest = (a.playbackRate > 0 ? t.endTime - at : at) / rate;
        if (isFinite(rest) && rest <= left && rest > wait) wait = rest;
      }
    } catch (e) { finish(); return; }
    if (wait > 0) setTimeout(check, Math.ceil(wait) + 1); else frames();
  }
  check();
})"#;
/// `Page.captureScreenshot`'s error while the page handler still points at
/// the previous renderer process.
const NOT_ATTACHED: &str = "Not attached to an active page";
/// How long `Page.stopLoading` may take after a page-load timeout.
const STOP_TIMEOUT: Duration = Duration::from_secs(1);
/// The `Page.navigate` errors chromedriver 158 renders (it raises exactly
/// for net's connection and SSL codes, -100 to -199) that no refusal of
/// the guard can cause: each needs response bytes from a target the guard
/// let through, or comes from inside Chrome. Chrome commits its error
/// document, whose load [`Browser::get`] waits for. Measured (fix-plan
/// Task 1): an error status with an empty body, a reply that is not HTTP
/// (on a port other than the scheme's default), a redirect loop, a
/// redirect to `chrome://`, an invalid or doubled `Location`, two
/// different `Content-Length`s, and a port Chrome blocks.
const RENDERED_ERRORS: &[&str] = &[
    "net::ERR_HTTP_RESPONSE_CODE_FAILURE",
    "net::ERR_INVALID_HTTP_RESPONSE",
    "net::ERR_TOO_MANY_REDIRECTS",
    "net::ERR_UNSAFE_REDIRECT",
    "net::ERR_INVALID_REDIRECT",
    "net::ERR_RESPONSE_HEADERS_MULTIPLE_LOCATION",
    "net::ERR_RESPONSE_HEADERS_MULTIPLE_CONTENT_LENGTH",
    "net::ERR_UNSAFE_PORT",
];
/// The `Page.navigate` error when Chrome's HTTPS upgrade of an `http` URL
/// fails: Chrome commits a blank error document and never fetches the
/// `http` fallback; chromedriver renders it. A guard refusal of the
/// upgrade's `CONNECT` ends the same way, so through the guard it renders
/// only when the guard's refusal log clears it (`refusals`).
const BLOCKED_BY_CLIENT: &str = "net::ERR_BLOCKED_BY_CLIENT";
/// The `Page.navigate` error for a 204 or a download, which chromedriver
/// renders (no document is committed; the page shown stays).
const ABORTED: &str = "net::ERR_ABORTED";
/// How often `get` looks at the refusal log again while a request it
/// concerns is still undecided.
const REFUSAL_POLL: Duration = Duration::from_millis(20);
/// Browser-level target events kept when they name our target or session.
const TARGET_EVENTS: &[&str] = &[
    "Target.detachedFromTarget",
    "Target.targetCrashed",
    "Target.targetDestroyed",
];
/// The profile directory's name prefix.
const PROFILE_PREFIX: &str = "dnstwist-chrome-";
/// The download directory, in the profile (see `prepare_profile`).
const PROFILE_DOWNLOADS: &str = "Downloads";
/// Chrome's temporary directory, in the profile (see `prepare_profile`).
const PROFILE_TMP: &str = "tmp";
/// Where Chrome's temporary directory goes when the profile's is too long
/// (see [`ChromeDirs`]).
const SHORT_TMP_BASE: &str = "/tmp";

const NOT_FOUND: &str = "Chrome or Chromium not found (set ScanOptions::chrome_path or --chrome)";

/// A browser failure: launch, protocol, crash, timeout or cancel.
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BrowserError(String);

impl fmt::Display for BrowserError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for BrowserError {}

impl BrowserError {
    /// Whether the page's target or session went away (detached or
    /// destroyed): the browser cannot navigate any more, though it may
    /// still run.
    pub(crate) fn page_went_away(&self) -> bool {
        self.0.starts_with("page went away (")
    }
}

pub(crate) fn error(text: impl Into<String>) -> BrowserError {
    BrowserError(text.into())
}

/// How to launch a browser. No `Debug`: `proxy_server` may hold proxy
/// credentials.
#[derive(Clone)]
pub struct BrowserConfig {
    /// The Chrome or Chromium executable ([`find_chrome`]).
    pub chrome: PathBuf,
    /// Upstream's `--useragent`; `None` or empty: Chrome's own without
    /// `Headless`.
    pub useragent: Option<String>,
    /// `WEBDRIVER_PAGELOAD_TIMEOUT` (for navigation, Task 8).
    pub pageload_timeout: Duration,
    /// Upstream's whole `--proxy-server=...` argument, as
    /// `Proxies::chrome_argument` builds it. Used only without `guard`.
    pub proxy_server: Option<String>,
    /// The guard proxy (deviation 21): Chrome is pointed at it with
    /// `--proxy-server=http://<addr>`, `--proxy-bypass-list=<-loopback>` and
    /// `--force-webrtc-ip-handling-policy=disable_non_proxied_udp`; the
    /// guard chains to the user's proxies itself.
    pub guard: Option<SocketAddr>,
    /// That guard's refusal log ([`GuardProxy::refusals`]), which decides
    /// whether `net::ERR_BLOCKED_BY_CLIENT` renders. With `guard` set and
    /// no log, it never does (fails closed).
    ///
    /// [`GuardProxy::refusals`]: super::guard_proxy::GuardProxy::refusals
    pub refusals: Option<Arc<RefusalLog>>,
}

/// Chrome's arguments (after the program) for `cfg` with the profile
/// directory `profile`; see the module docs.
pub fn chrome_arguments(cfg: &BrowserConfig, profile: &Path) -> Vec<String> {
    let mut args: Vec<String> = WEBDRIVER_ARGUMENTS
        .iter()
        .chain(CHROMEDRIVER_SWITCHES)
        .map(|s| s.to_string())
        .collect();
    args.push("--remote-debugging-pipe".to_string());
    args.push(format!("--user-data-dir={}", profile.display()));
    if let Some(guard) = cfg.guard {
        args.push(format!("--proxy-server=http://{guard}"));
        args.push(GUARD_BYPASS.to_string());
        args.push(GUARD_WEBRTC.to_string());
    } else if let Some(proxy) = &cfg.proxy_server {
        args.push(proxy.clone());
    }
    args.push("about:blank".to_string());
    args
}

/// Finds Chrome: `explicit` when given (an error unless it is an
/// executable file), else the standard locations ([`find_chrome_among`]
/// over [`standard_locations`]).
pub fn find_chrome(explicit: Option<&Path>) -> Result<PathBuf, BrowserError> {
    find_chrome_among(explicit, &standard_locations())
}

/// [`find_chrome`] over the given candidates: `explicit` when given (it
/// must be an executable file: `Chrome not found at <path> (not an
/// executable file)`), else the first candidate that is one.
pub fn find_chrome_among(
    explicit: Option<&Path>,
    candidates: &[PathBuf],
) -> Result<PathBuf, BrowserError> {
    if let Some(path) = explicit {
        return if is_executable_file(path) {
            Ok(path.to_path_buf())
        } else {
            Err(error(format!(
                "Chrome not found at {} (not an executable file)",
                path.display()
            )))
        };
    }
    candidates
        .iter()
        .find(|p| is_executable_file(p))
        .cloned()
        .ok_or_else(|| error(NOT_FOUND))
}

fn is_executable_file(path: &Path) -> bool {
    std::fs::metadata(path).is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
}

/// Where Chrome is looked for:
/// - macOS: `Google Chrome.app` under `/Applications`, then under
///   `~/Applications`, then `Chromium.app` the same way;
/// - elsewhere: `google-chrome`, `google-chrome-stable`, `chromium` and
///   `chromium-browser`, each searched along `PATH` (its empty and
///   relative entries skipped: they would name the working directory).
pub fn standard_locations() -> Vec<PathBuf> {
    if cfg!(target_os = "macos") {
        let home = std::env::var_os("HOME").map(PathBuf::from);
        let mut out = Vec::new();
        for (app, exe) in [
            ("Google Chrome.app", "Google Chrome"),
            ("Chromium.app", "Chromium"),
        ] {
            let roots = [Some(PathBuf::from("/")), home.clone()];
            for root in roots.into_iter().flatten() {
                out.push(
                    root.join("Applications")
                        .join(app)
                        .join("Contents/MacOS")
                        .join(exe),
                );
            }
        }
        out
    } else {
        let path = std::env::var_os("PATH").unwrap_or_default();
        let dirs: Vec<PathBuf> = std::env::split_paths(&path)
            .filter(|d| d.is_absolute())
            .collect();
        [
            "google-chrome",
            "google-chrome-stable",
            "chromium",
            "chromium-browser",
        ]
        .iter()
        .flat_map(|name| dirs.iter().map(move |d| d.join(name)))
        .collect()
    }
}

// ---------------------------------------------------------------- registry

/// The live browsers of one scan or run: each one's process group and
/// directories, so that [`kill_all`](Self::kill_all) can end them
/// from any thread (a signal handler's, say). Cloning shares it. Callers
/// that need no such cleanup pass `&BrowserRegistry::default()`: every
/// browser is killed and removed when dropped anyway.
#[derive(Clone, Default)]
pub struct BrowserRegistry {
    inner: Arc<Mutex<Registry>>,
}

#[derive(Default)]
struct Registry {
    /// Set by `kill_all`: no browser may start afterwards.
    closed: bool,
    next: u64,
    live: HashMap<u64, Entry>,
}

struct Entry {
    /// Chrome, the leader of its process group (pgid = pid).
    child: Child,
    dirs: ChromeDirs,
}

/// The directories of one browser, removed together once it is dead.
///
/// Chrome's temporary directory is the profile's `tmp` (see
/// `prepare_profile`), unless its singleton socket would not fit there
/// (`singleton_socket_fits`: Linux with a long `TMPDIR`). Then it is
/// `short_tmp`, a directory of its own in `/tmp` with a random name and
/// mode 0700, as the profile is ([`make_private_dir`]). Where that cannot
/// be made safely, Chrome keeps the system temporary directory and leaves
/// its singleton directory there.
struct ChromeDirs {
    profile: PathBuf,
    short_tmp: Option<PathBuf>,
    /// What Chrome gets as its temporary directory; `None`: the system's.
    tmp: Option<PathBuf>,
}

impl ChromeDirs {
    fn create() -> io::Result<ChromeDirs> {
        ChromeDirs::create_with(singleton_socket_fits, Path::new(SHORT_TMP_BASE))
    }

    /// [`create`](Self::create) with its test for a temporary directory
    /// that is short enough and the base of `short_tmp`.
    fn create_with(fits: impl Fn(&Path) -> bool, short_base: &Path) -> io::Result<ChromeDirs> {
        let profile = make_profile()?;
        let tmp = profile.join(PROFILE_TMP);
        if fits(&tmp) {
            return Ok(ChromeDirs {
                profile,
                short_tmp: None,
                tmp: Some(tmp),
            });
        }
        let short_tmp = make_short_tmp(short_base);
        Ok(ChromeDirs {
            profile,
            tmp: short_tmp.clone(),
            short_tmp,
        })
    }

    /// Removes them; Chrome's group must be dead (or never started).
    fn remove(&self) {
        remove_dir(&self.profile);
        if let Some(dir) = &self.short_tmp {
            remove_dir(dir);
        }
    }
}

impl std::fmt::Debug for BrowserRegistry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BrowserRegistry")
            .field("live", &self.live())
            .finish_non_exhaustive()
    }
}

impl BrowserRegistry {
    fn lock(&self) -> MutexGuard<'_, Registry> {
        // A panic elsewhere must not stop the cleanup.
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Kills every registered browser's process group, reaps it and removes
    /// its directories. Afterwards the registry is closed: launches
    /// fail. Safe to call from any thread, the CLI's signal thread
    /// included, and more than once.
    pub fn kill_all(&self) {
        let ended: Vec<ChromeDirs> = {
            let mut reg = self.lock();
            reg.closed = true;
            let entries: Vec<Entry> = reg.live.drain().map(|(_, e)| e).collect();
            entries.into_iter().map(end).collect()
        };
        for dirs in ended {
            dirs.remove();
        }
    }

    /// How many browsers are registered.
    pub fn live(&self) -> usize {
        self.lock().live.len()
    }

    /// Deregisters, kills and reaps browser `id` (the race rule); `None` if
    /// `kill_all` came first. Returns the directories to remove.
    fn end(&self, id: u64) -> Option<ChromeDirs> {
        let mut reg = self.lock();
        let entry = reg.live.remove(&id)?;
        Some(end(entry))
    }
}

/// Kills the group of a deregistered entry and reaps its leader (the
/// caller holds the registry lock). `ECHILD` and `ESRCH` are tolerated.
fn end(mut entry: Entry) -> ChromeDirs {
    let pgid = Pid::from_raw(entry.child.id() as i32);
    let _ = killpg(pgid, Signal::SIGKILL);
    // Should the group kill fail, the leader still dies, so the reap below
    // cannot block (std never signals a child it has reaped).
    let _ = entry.child.kill();
    let _ = entry.child.wait();
    entry.dirs
}

/// Removes a browser's directory once its group is dead, retrying briefly
/// (5 x 20 ms) while the file system still reports it busy or not empty.
fn remove_dir(dir: &Path) {
    for attempt in 0..5 {
        match std::fs::remove_dir_all(dir) {
            Err(e)
                if attempt < 4
                    && matches!(
                        e.kind(),
                        io::ErrorKind::DirectoryNotEmpty | io::ErrorKind::ResourceBusy
                    ) =>
            {
                thread::sleep(Duration::from_millis(20));
            }
            _ => return,
        }
    }
}

/// A fresh profile directory: mode 0700, a random name, under the
/// temporary directory.
fn make_profile() -> io::Result<PathBuf> {
    let base = std::env::temp_dir();
    // The preferences name a directory in the profile, and JSON (and
    // Chrome) take only UTF-8 paths.
    if base.to_str().is_none() {
        return Err(io::Error::other(format!(
            "the temporary directory {} is not valid UTF-8; set TMPDIR to a UTF-8 path",
            base.display()
        )));
    }
    let dir = make_private_dir(&base)?;
    if let Err(e) = prepare_profile(&dir) {
        remove_dir(&dir);
        return Err(e);
    }
    Ok(dir)
}

/// Makes `<base>/dnstwist-chrome-<16 random hex>` with mode 0700. `mkdir`
/// fails if the name exists in any form (a symlink included), so the
/// directory is always new and ours.
fn make_private_dir(base: &Path) -> io::Result<PathBuf> {
    let mut last = None;
    for _ in 0..8 {
        let mut bytes = [0u8; 8];
        getrandom::fill(&mut bytes).map_err(|e| io::Error::other(e.to_string()))?;
        let name: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
        let dir = base.join(format!("{PROFILE_PREFIX}{name}"));
        match std::fs::DirBuilder::new().mode(0o700).create(&dir) {
            Ok(()) => return Ok(dir),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => last = Some(e),
            Err(e) => return Err(e),
        }
    }
    Err(last.unwrap_or_else(|| io::Error::other("no unused directory name")))
}

/// A private directory in `base` for Chrome's temporary files, or `None`
/// when `base` is not [`safe_parent`], the directory cannot be made, or
/// its path is too long as well.
fn make_short_tmp(base: &Path) -> Option<PathBuf> {
    if !safe_parent(base) {
        return None;
    }
    let dir = make_private_dir(base).ok()?;
    if !socket_path_fits(&dir) {
        remove_dir(&dir);
        return None;
    }
    Some(dir)
}

/// Whether no other user (root aside) can rename or replace a directory
/// of ours in `base`: `base` is a directory of root's or ours, and either
/// only its owner can write to it or it is sticky, as `/tmp` is.
fn safe_parent(base: &Path) -> bool {
    std::fs::metadata(base).is_ok_and(|m| {
        m.is_dir()
            && (m.uid() == 0 || m.uid() == Uid::effective().as_raw())
            && (m.mode() & 0o022 == 0 || m.mode() & 0o1000 != 0)
    })
}

/// Whether Chrome's singleton socket fits a Unix socket path when its
/// temporary directory is `tmp`. Chrome binds
/// `<tmp>/org.chromium.Chromium.XXXXXX/SingletonSocket` (Google Chrome's
/// `com.google.Chrome.XXXXXX` is shorter), and on Linux a path longer than
/// `sun_path` (107 bytes and the NUL) makes Chrome exit at startup; Chrome
/// on macOS binds longer ones (measured: 126 bytes). When it does not fit,
/// Chrome gets a shorter one (see [`ChromeDirs`]).
fn singleton_socket_fits(tmp: &Path) -> bool {
    cfg!(target_os = "macos") || socket_path_fits(tmp)
}

/// [`singleton_socket_fits`] by Linux's limit, on any system.
fn socket_path_fits(tmp: &Path) -> bool {
    const SUFFIX: usize = "/org.chromium.Chromium.XXXXXX/SingletonSocket".len();
    tmp.as_os_str().len() + SUFFIX <= 107
}

/// Fills a new profile: `Downloads`, `tmp` and `Default/Preferences`.
///
/// **Downloads** stay in the profile (deviation 23). A candidate page can
/// start a download (an attachment, `net::ERR_ABORTED`); headless Chrome
/// 158 cancels it, but first writes the bytes received into a temporary
/// file (`.com.google.Chrome.XXXXXX`, `.org.chromium.Chromium.XXXXXX`) in
/// the download directory, which is the user's `~/Downloads` by default.
/// The profile's `download.default_directory` (which its off-the-record
/// context shares) moves that directory to `<profile>/Downloads`, removed
/// with the profile, and `download_restrictions` 3 blocks every download.
/// DevTools' `setDownloadBehavior` does not do: the browser-level command
/// reaches only the default context (the off-the-record context is unknown
/// to it by id), and with the page-level one (`deny`) Chrome still creates
/// the temporary file, then in `~/Downloads` whatever the preference says,
/// and may write bytes to it before the denial lands (measured with Chrome
/// 158 on macOS and Linux).
///
/// **`tmp`** is Chrome's temporary directory (`TMPDIR`, `TMP`, `TEMP` and,
/// read on macOS, `MAC_CHROMIUM_TMPDIR` in its environment): Chrome creates its process-singleton directory
/// (`com.google.Chrome.XXXXXX`, `org.chromium.Chromium.XXXXXX`) there,
/// which a killed Chrome leaves behind; in the profile it goes with it.
/// (Unless the socket path would be too long: see [`ChromeDirs`].)
fn prepare_profile(profile: &Path) -> io::Result<()> {
    let downloads = profile.join(PROFILE_DOWNLOADS);
    let default = profile.join("Default");
    for dir in [&downloads, &default, &profile.join(PROFILE_TMP)] {
        std::fs::DirBuilder::new().mode(0o700).create(dir)?;
    }
    let downloads = downloads
        .to_str()
        .ok_or_else(|| io::Error::other("the profile path is not valid UTF-8"))?;
    let prefs = json!({
        "download": {
            "default_directory": downloads,
            "prompt_for_download": false,
        },
        "download_restrictions": 3,
        "savefile": {"default_directory": downloads},
    });
    std::fs::write(default.join("Preferences"), prefs.to_string())
}

// ---------------------------------------------------------------- inbox

/// What the reader thread has received.
#[derive(Default)]
pub(crate) struct Inbox {
    state: Mutex<InboxState>,
    cond: Condvar,
}

#[derive(Default)]
pub(crate) struct InboxState {
    /// Ids whose callers still wait; replies to others are dropped.
    pending: HashSet<u64>,
    replies: HashMap<u64, Value>,
    /// The kept events (see `SESSION_EVENTS`, `TARGET_EVENTS`), oldest
    /// first, each with its size as received.
    events: VecDeque<(Value, usize)>,
    /// The sum of the queued events' sizes.
    event_bytes: usize,
    /// The attached target and session; before attaching no event is kept.
    target: Option<String>,
    session: Option<String>,
    /// Why the pipe closed, once it has.
    pub(crate) closed: Option<String>,
}

impl InboxState {
    /// Removes and returns the oldest event for which `want` holds.
    pub(crate) fn take_event(&mut self, mut want: impl FnMut(&Value) -> bool) -> Option<Value> {
        let at = self.events.iter().position(|(e, _)| want(e))?;
        let (event, bytes) = self.events.remove(at)?;
        self.event_bytes -= bytes;
        Some(event)
    }

    /// Whether `event` is one navigation needs, for our session.
    fn keeps(&self, event: &Value) -> bool {
        let method = event["method"].as_str().unwrap_or("");
        if SESSION_EVENTS.contains(&method) {
            return self.session.is_some()
                && event["sessionId"].as_str() == self.session.as_deref();
        }
        if TARGET_EVENTS.contains(&method) {
            let params = &event["params"];
            let ours = |key: &str, value: &Option<String>| {
                value.is_some() && params[key].as_str() == value.as_deref()
            };
            return ours("sessionId", &self.session)
                || ours("targetId", &self.target)
                || params["targetInfo"]["targetId"].as_str() == self.target.as_deref()
                    && self.target.is_some();
        }
        false
    }

    /// Whether a queued event satisfies `pred`.
    pub(crate) fn any_event(&self, mut pred: impl FnMut(&Value) -> bool) -> bool {
        self.events.iter().any(|(e, _)| pred(e))
    }

    /// Removes every event for which `unwanted` holds.
    pub(crate) fn drop_events(&mut self, mut unwanted: impl FnMut(&Value) -> bool) {
        let mut freed = 0;
        self.events.retain(|(e, bytes)| {
            let drop = unwanted(e);
            if drop {
                freed += bytes;
            }
            !drop
        });
        self.event_bytes -= freed;
    }

    fn push_event(&mut self, event: Value, bytes: usize) {
        self.events.push_back((event, bytes));
        self.event_bytes += bytes;
        while self.events.len() > MAX_EVENTS || self.event_bytes > MAX_EVENT_BYTES {
            let Some((_, dropped)) = self.events.pop_front() else {
                break;
            };
            self.event_bytes -= dropped;
        }
    }
}

impl Inbox {
    fn lock(&self) -> MutexGuard<'_, InboxState> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn close(&self, why: String) {
        let mut st = self.lock();
        st.closed.get_or_insert(why);
        self.cond.notify_all();
    }

    /// Routes one message of `bytes` bytes: a reply to its waiting caller
    /// (if any), a kept event to the queue; everything else is dropped.
    fn deliver(&self, message: Value, bytes: usize) {
        let mut st = self.lock();
        match message.get("id").and_then(Value::as_u64) {
            Some(id) => {
                if st.pending.contains(&id) {
                    st.replies.insert(id, message);
                }
            }
            None => {
                if !st.keeps(&message) {
                    return;
                }
                st.push_event(message, bytes);
            }
        }
        self.cond.notify_all();
    }

    /// Sets the attached target and session whose events are kept.
    fn attach(&self, target: &str, session: &str) {
        let mut st = self.lock();
        st.target = Some(target.to_string());
        st.session = Some(session.to_string());
    }
}

/// One message from Chrome. One that is not valid JSON (say, a lone
/// surrogate escape, which serde_json rejects) but starts like a reply,
/// `{"id":N,`, becomes a protocol error for that id, so its caller fails
/// at once instead of at its deadline; anything else is skipped.
fn parse_message(bytes: &[u8]) -> Option<Value> {
    if let Ok(message) = serde_json::from_slice::<Value>(bytes) {
        return Some(message);
    }
    let rest = bytes.strip_prefix(b"{\"id\":")?;
    let digits = rest.iter().take_while(|b| b.is_ascii_digit()).count();
    if digits == 0 || rest.get(digits) != Some(&b',') {
        return None;
    }
    let id: u64 = std::str::from_utf8(&rest[..digits]).ok()?.parse().ok()?;
    Some(json!({"id": id, "error": {"message": "invalid DevTools message"}}))
}

/// Reads NUL-delimited messages until the pipe closes.
fn read_loop(mut pipe: PipeReader, inbox: &Inbox) {
    let mut buf: Vec<u8> = Vec::new();
    let mut chunk = vec![0u8; 64 * 1024];
    let why = loop {
        let n = match pipe.read(&mut chunk) {
            Ok(0) => break "browser exited".to_string(),
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => break format!("DevTools pipe: {e}"),
        };
        let mut start = buf.len();
        buf.extend_from_slice(&chunk[..n]);
        while let Some(at) = buf[start..].iter().position(|&b| b == 0) {
            let end = start + at;
            if let Some(message) = parse_message(&buf[..end]) {
                inbox.deliver(message, end);
            }
            buf.drain(..=end);
            start = 0;
        }
        if buf.len() > MAX_MESSAGE {
            break "DevTools message too large".to_string();
        }
    };
    inbox.close(why);
}

// ---------------------------------------------------------------- browser

/// One headless Chrome with an attached page session. Dropping it kills
/// Chrome's process group at once, reaps it and removes the profile
/// directory; [`close`](Self::close) first lets Chrome exit by itself.
pub struct Browser {
    registry: BrowserRegistry,
    id: u64,
    pid: u32,
    profile: PathBuf,
    /// Chrome's temporary directory (`ChromeDirs::tmp`).
    tmp: Option<PathBuf>,
    commands: PipeWriter,
    inbox: Arc<Inbox>,
    next_id: u64,
    session: String,
    target: String,
    pageload_timeout: Duration,
    /// Whether `Page.enable` and lifecycle events are on ([`Browser::get`]).
    page_events: bool,
    /// The page's main frame, from the last `Page.navigate` reply (in
    /// Chrome it is the target id, the default).
    main_frame: Option<String>,
    /// Whether Chrome renders through the guard proxy.
    guarded: bool,
    /// The guard's refusal log (`BrowserConfig::refusals`).
    refusals: Option<Arc<RefusalLog>>,
    /// The `errorText` of the error document the last [`Browser::get`]
    /// rendered ([`Browser::last_error_page`]).
    last_error_page: Option<String>,
}

const _: () = {
    const fn send<T: Send>() {}
    send::<Browser>();
    send::<BrowserRegistry>();
};

impl Browser {
    /// Launches Chrome as configured, attaches to its tab and sets the
    /// user agent. A cancel, a Chrome that exits or stops answering, or a
    /// registry already closed by `kill_all` fail it; whatever was started
    /// is killed and removed.
    pub fn launch(
        cfg: &BrowserConfig,
        registry: &BrowserRegistry,
        cancel: &CancelToken,
    ) -> Result<Browser, BrowserError> {
        if cancel.is_cancelled() {
            return Err(error("cancelled"));
        }
        let deadline = Instant::now() + STARTUP_TIMEOUT;
        let mut browser = Browser::spawn(cfg, registry)?;
        browser.start_session(cfg, deadline, cancel)?;
        Ok(browser)
    }

    /// Spawns Chrome and registers it, both under the registry lock (so a
    /// concurrent `kill_all` either sees it or has closed the registry
    /// before it starts), and starts the reader thread.
    fn spawn(cfg: &BrowserConfig, registry: &BrowserRegistry) -> Result<Browser, BrowserError> {
        let (commands_in, commands) =
            io::pipe().map_err(|e| error(format!("unable to create a pipe: {e}")))?;
        let (replies, replies_out) =
            io::pipe().map_err(|e| error(format!("unable to create a pipe: {e}")))?;
        // Writes never block: a hung Chrome cannot stall a cancel.
        fcntl(&commands, FcntlArg::F_SETFL(OFlag::O_NONBLOCK))
            .map_err(|e| error(format!("unable to set up the DevTools pipe: {e}")))?;

        let mut command = Command::new(&cfg.chrome);
        command
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .process_group(0)
            .fd_mappings(vec![
                FdMapping {
                    parent_fd: OwnedFd::from(commands_in),
                    child_fd: 3,
                },
                FdMapping {
                    parent_fd: OwnedFd::from(replies_out),
                    child_fd: 4,
                },
            ])
            .map_err(|e| error(e.to_string()))?;

        let mut reg = registry.lock();
        if reg.closed {
            return Err(error("browsers were shut down"));
        }
        let dirs = ChromeDirs::create()
            .map_err(|e| error(format!("unable to create a Chrome profile directory: {e}")))?;
        let (profile, tmp) = (dirs.profile.clone(), dirs.tmp.clone());
        command.args(chrome_arguments(cfg, &profile));
        if let Some(tmp) = &tmp {
            // `MAC_CHROMIUM_TMPDIR`: Chrome on macOS reads it instead of
            // `TMPDIR` (base's `GetTempDir`).
            for var in ["TMPDIR", "TMP", "TEMP", "MAC_CHROMIUM_TMPDIR"] {
                command.env(var, tmp);
            }
        }
        let spawned = command.spawn();
        // The child's pipe ends live in `command`: close them here, so that
        // Chrome's exit closes the replies pipe.
        drop(command);
        let child = match spawned {
            Ok(child) => child,
            Err(e) => {
                dirs.remove();
                return Err(error(format!(
                    "unable to launch {}: {e}",
                    cfg.chrome.display()
                )));
            }
        };
        let pid = child.id();
        let id = reg.next;
        reg.next += 1;
        reg.live.insert(id, Entry { child, dirs });
        drop(reg);

        let inbox = Arc::new(Inbox::default());
        let browser = Browser {
            registry: registry.clone(),
            id,
            pid,
            profile,
            tmp,
            commands,
            inbox: inbox.clone(),
            next_id: 0,
            session: String::new(),
            target: String::new(),
            pageload_timeout: cfg.pageload_timeout,
            page_events: false,
            main_frame: None,
            guarded: cfg.guard.is_some(),
            refusals: cfg.refusals.clone(),
            last_error_page: None,
        };
        thread::Builder::new()
            .name("dnstwist-chrome".into())
            .spawn(move || read_loop(replies, &inbox))
            .map_err(|e| error(format!("unable to start the DevTools reader: {e}")))?;
        Ok(browser)
    }

    /// Attaches to the `about:blank` tab and sets the user agent.
    fn start_session(
        &mut self,
        cfg: &BrowserConfig,
        deadline: Instant,
        cancel: &CancelToken,
    ) -> Result<(), BrowserError> {
        let target = loop {
            let targets = self.send("Target.getTargets", json!({}), None, deadline, cancel)?;
            let page = targets["targetInfos"].as_array().and_then(|list| {
                list.iter()
                    .find(|t| t["type"] == "page")
                    .and_then(|t| t["targetId"].as_str())
                    .map(str::to_string)
            });
            if let Some(page) = page {
                break page;
            }
            self.sleep(Duration::from_millis(50), deadline, cancel)?;
        };
        let attached = self.send(
            "Target.attachToTarget",
            json!({"targetId": target, "flatten": true}),
            None,
            deadline,
            cancel,
        )?;
        self.session = attached["sessionId"]
            .as_str()
            .ok_or_else(|| error("Target.attachToTarget: no sessionId"))?
            .to_string();
        self.inbox.attach(&target, &self.session);
        self.target = target;

        let useragent = match cfg.useragent.as_deref().filter(|ua| !ua.is_empty()) {
            Some(ua) => ua.to_string(),
            None => {
                let r = self.call_until(
                    "Runtime.evaluate",
                    json!({"expression": "navigator.userAgent", "returnByValue": true}),
                    deadline,
                    cancel,
                )?;
                r["result"]["value"]
                    .as_str()
                    .ok_or_else(|| error("navigator.userAgent is not a string"))?
                    .replace("Headless", "")
            }
        };
        self.call_until(
            "Network.setUserAgentOverride",
            json!({ "userAgent": useragent }),
            deadline,
            cancel,
        )?;
        Ok(())
    }

    /// Sends a command to the page session and waits for its result
    /// (at most 30 s). A DevTools error reply is `<method>: <message>`.
    pub fn call(
        &mut self,
        method: &str,
        params: Value,
        cancel: &CancelToken,
    ) -> Result<Value, BrowserError> {
        let deadline = Instant::now() + CALL_TIMEOUT;
        self.call_until(method, params, deadline, cancel)
    }

    /// [`call`](Self::call) with its own deadline.
    pub(crate) fn call_until(
        &mut self,
        method: &str,
        params: Value,
        deadline: Instant,
        cancel: &CancelToken,
    ) -> Result<Value, BrowserError> {
        let session = std::mem::take(&mut self.session);
        let result = self.send(method, params, Some(&session), deadline, cancel);
        self.session = session;
        result
    }

    /// Sends a browser-level command (no session), at most 30 s.
    pub fn call_browser(
        &mut self,
        method: &str,
        params: Value,
        cancel: &CancelToken,
    ) -> Result<Value, BrowserError> {
        let deadline = Instant::now() + CALL_TIMEOUT;
        self.send(method, params, None, deadline, cancel)
    }

    /// The attached target's id.
    pub fn target_id(&self) -> &str {
        &self.target
    }

    /// Whether Chrome still answers (a browser-level command within 2 s).
    pub fn is_alive(&mut self) -> bool {
        self.is_alive_unless(&CancelToken::new())
    }

    /// [`is_alive`](Self::is_alive), cut short by `cancel`: once it fires
    /// the answer is `false` within one slice.
    pub(crate) fn is_alive_unless(&mut self, cancel: &CancelToken) -> bool {
        if self.inbox.lock().closed.is_some() {
            return false;
        }
        let deadline = Instant::now() + ALIVE_TIMEOUT;
        self.send("Browser.getVersion", json!({}), None, deadline, cancel)
            .is_ok()
    }

    /// Ends the browser gracefully: `Browser.close`, up to 2 s for Chrome
    /// to exit, then the kill and cleanup of `Drop`. The scanner itself
    /// never closes: it drops its browsers (killed at once), since a
    /// graceful close of a young Chrome takes about 0.8 s and gains
    /// nothing (fix-plan Task 6).
    pub fn close(mut self) {
        let deadline = Instant::now() + CLOSE_WAIT;
        let cancel = CancelToken::new();
        // Chrome may exit before it replies: wait for the pipe either way.
        let _ = self.send("Browser.close", json!({}), None, deadline, &cancel);
        let _ = self.wait_for(deadline, &cancel, |st| st.closed.as_ref().map(|_| ()));
    }

    /// Chrome's pid, also its process group id.
    pub fn pid(&self) -> u32 {
        self.pid
    }

    /// The profile directory (removed on drop).
    pub fn profile_dir(&self) -> &Path {
        &self.profile
    }

    /// Chrome's temporary directory (removed on drop); `None` when it
    /// keeps the system's, which is not removed.
    pub fn temp_dir(&self) -> Option<&Path> {
        self.tmp.as_deref()
    }

    /// `WEBDRIVER_PAGELOAD_TIMEOUT`, for navigation.
    pub(crate) fn pageload_timeout(&self) -> Duration {
        self.pageload_timeout
    }

    /// The `errorText` (such as `net::ERR_TOO_MANY_REDIRECTS`) when the
    /// last [`get`](Self::get) succeeded on Chrome's error document, which
    /// is then what is shown (blank, or Chrome's error text); `None` after
    /// any other `get`, failed or not, and before the first.
    pub fn last_error_page(&self) -> Option<&str> {
        self.last_error_page.as_deref()
    }

    /// Navigates the page to `url` and waits for its load (upstream's
    /// `driver.get`, like chromedriver's `normal` page-load strategy).
    ///
    /// - `Page.navigate` failing (`errorText`, such as
    ///   `net::ERR_CONNECTION_REFUSED`) fails with that text, except for
    ///   errors chromedriver 158 renders (it raises exactly for net's
    ///   connection and SSL codes, -100 to -199; deviation 23). Three
    ///   lists, by name; any other text fails (closed):
    ///   - `RENDERED_ERRORS`, which no guard refusal can cause (an error
    ///     status with an empty body, a reply that is not HTTP, a
    ///     redirect loop, an unsafe or invalid redirect, a doubled
    ///     `Location` or `Content-Length`, an unsafe port): Chrome's
    ///     error document is waited for like any page;
    ///   - `net::ERR_BLOCKED_BY_CLIENT` (Chrome's HTTPS upgrade of an
    ///     `http` URL failed; Chrome commits a blank error document): the
    ///     same, except through the guard, where a refused upgrade ends
    ///     so too (deviation 21). There it renders only while the guard's
    ///     refusal log shows no refusal, since this navigation started,
    ///     of the URL's host, nor, once the error document has loaded, of
    ///     the host of the URL it shows (the last hop of a redirect
    ///     chain); a request for them still undecided is waited for up to
    ///     the page-load deadline, and a full log, an unparsable host or
    ///     a missing log fail it;
    ///   - `net::ERR_ABORTED` (a 204 or a download): it returns at once,
    ///     and the page shown stays.
    ///
    ///   A rendered error document is recorded in
    ///   [`last_error_page`](Self::last_error_page).
    ///
    ///   `net::ERR_EMPTY_RESPONSE` (rendered by chromedriver) still fails:
    ///   it is how the guard's refusals of plain `http` reach Chrome.
    ///   `net::ERR_TUNNEL_CONNECTION_FAILED` fails, as chromedriver
    ///   raises it.
    /// - A reply without a `loaderId` (a same-document navigation, such as
    ///   a `#fragment`) returns at once.
    /// - Otherwise it waits for the `Page.lifecycleEvent` named `load` of
    ///   that frame and loader. Every event from the moment `Page.navigate`
    ///   is sent is kept, since the new loader's events may come before the
    ///   reply, and they are read in arrival order.
    /// - A new document committed in that frame after the navigation (its
    ///   `init` with another loader: a script or meta-refresh redirect
    ///   during load) becomes the awaited loader (Plan 3 ruling R18;
    ///   deviation 23). Other events (an iframe's, or a previous
    ///   navigation's arriving late, which can never be an `init`) never
    ///   end the wait.
    /// - After the load, a settle check lets one round of the page's task
    ///   queue run (`setTimeout(0)` awaited, at most 1 s). A navigation of
    ///   the frame announced by then (an `onload` or 0 ms timer redirect,
    ///   a meta refresh after 0 s, which Chrome may start only after the
    ///   load) is waited for up to its commit, and the call returns there
    ///   with the new document still loading, as chromedriver 158's `get`
    ///   does (fix-plan Task 3); no settle check runs after that commit.
    ///   One scheduled later (a meta refresh after 1 s) is not waited for.
    ///   A navigation that never commits (a 204) ends when its loading
    ///   stops, and a settle check follows it. At most [`MAX_FOLLOWS`]
    ///   navigations are followed in all (see `LoadWait`).
    /// - The whole call, the first call's `Page.enable` and
    ///   `Page.setLifecycleEventsEnabled` included, is bounded by
    ///   `pageload_timeout`: past it, the load is stopped
    ///   (`Page.stopLoading`) and the call fails with
    ///   `page load timed out after <s> s`.
    /// - A crashed or detached page fails it at once, also while waiting
    ///   for the navigate reply. A crash queued before the call (an
    ///   earlier page's renderer) is dropped: navigating starts a new
    ///   renderer (final review M4).
    pub fn get(&mut self, url: &str, cancel: &CancelToken) -> Result<(), BrowserError> {
        self.last_error_page = None;
        let deadline = Instant::now() + self.pageload_timeout();
        if !self.page_events {
            self.page_request("Page.enable", json!({}), deadline, cancel)?;
            self.page_request(
                "Page.setLifecycleEventsEnabled",
                json!({"enabled": true}),
                deadline,
                cancel,
            )?;
            self.page_events = true;
        }
        // Earlier navigations' events are of no use; from here on every
        // event is kept until this navigation has its `load`. A renderer
        // crash queued before this navigation belongs to an earlier one
        // (this navigation starts a new renderer), so it goes too; a
        // detach or destroy stays fatal.
        self.inbox
            .lock()
            .drop_events(|e| is_navigation_event(e) || is_crash_event(e));
        // Taken before the navigation is sent: the guard logs its requests
        // from their arrival.
        let log = self.refusals.clone();
        let nav = log.as_deref().map(RefusalLog::navigation);
        let reply = self.page_request("Page.navigate", json!({ "url": url }), deadline, cancel)?;
        let mut blocked = false;
        let error_page = match reply["errorText"].as_str().filter(|t| !t.is_empty()) {
            None => None,
            // Chrome commits its error document, whose load is awaited as
            // any page's.
            Some(text) if RENDERED_ERRORS.contains(&text) => Some(text.to_string()),
            Some(BLOCKED_BY_CLIENT) => {
                self.refusal_check(nav.as_ref(), &[url], BLOCKED_BY_CLIENT, deadline, cancel)?;
                blocked = true;
                Some(BLOCKED_BY_CLIENT.to_string())
            }
            // A 204 or a download: no new document is committed, so there
            // is no load to wait for; what is shown stays.
            Some(ABORTED) => return Ok(()),
            Some(text) => return Err(error(text)),
        };
        self.await_load(&reply, deadline, cancel)?;
        if blocked && self.guarded {
            // The error document's URL: the last hop of a redirect chain,
            // which may name another host than `url`.
            let history =
                self.page_request("Page.getNavigationHistory", json!({}), deadline, cancel)?;
            let shown = usize::try_from(history["currentIndex"].as_u64().unwrap_or(u64::MAX))
                .ok()
                .and_then(|i| history["entries"].get(i))
                .and_then(|e| e["url"].as_str())
                .unwrap_or("")
                .to_string();
            self.refusal_check(
                nav.as_ref(),
                &[url, &shown],
                BLOCKED_BY_CLIENT,
                deadline,
                cancel,
            )?;
        }
        self.last_error_page = error_page;
        Ok(())
    }

    /// Through the guard: fails with `text` unless the refusal log clears
    /// the hosts of `urls` for `nav`, waiting (up to `deadline`) for the
    /// requests still undecided. Without the guard it passes.
    fn refusal_check(
        &self,
        nav: Option<&Navigation<'_>>,
        urls: &[&str],
        text: &str,
        deadline: Instant,
        cancel: &CancelToken,
    ) -> Result<(), BrowserError> {
        if !self.guarded {
            return Ok(());
        }
        let Some(nav) = nav else {
            return Err(error(text));
        };
        let hosts: Vec<Option<String>> = urls.iter().map(|u| url_host_key(u)).collect();
        loop {
            let mut pending = false;
            for host in &hosts {
                match nav.check(host.as_deref()) {
                    RefusalCheck::Blocked => return Err(error(text)),
                    RefusalCheck::Pending => pending = true,
                    RefusalCheck::Clear => {}
                }
            }
            if !pending {
                return Ok(());
            }
            match self.check(deadline, cancel) {
                Ok(()) => {}
                Err(Wait::Timeout) => return Err(error(text)),
                Err(Wait::Failed(e)) => return Err(e),
            }
            thread::sleep(REFUSAL_POLL.min(deadline.saturating_duration_since(Instant::now())));
        }
    }

    /// The load wait of [`get`](Self::get) after a `Page.navigate` reply
    /// that did not fail.
    fn await_load(
        &mut self,
        reply: &Value,
        deadline: Instant,
        cancel: &CancelToken,
    ) -> Result<(), BrowserError> {
        let Some(loader) = reply["loaderId"].as_str() else {
            return Ok(());
        };
        if let Some(frame) = reply["frameId"].as_str() {
            self.main_frame = Some(frame.to_string());
        }
        let mut wait = LoadWait::new(reply["frameId"].as_str(), loader);
        // After each load, one settle check (bounded by the follows) for a
        // navigation started right after it. A navigation found by it ends
        // the wait at its commit: no settle check runs on the half-loaded
        // document.
        for _ in 0..=MAX_FOLLOWS {
            self.feed_until_loaded(&mut wait, deadline, cancel)?;
            wait.after_load = true;
            if wait.ended_at_commit {
                return Ok(());
            }
            let Some(frame) = wait.frame.clone() else {
                return Ok(());
            };
            self.settle_check(&frame, deadline, cancel)?;
            self.feed_queued(&mut wait)?;
            if wait.done() {
                return Ok(());
            }
        }
        self.feed_until_loaded(&mut wait, deadline, cancel)
    }

    /// Feeds queued and new events to `wait` until its document has
    /// loaded with no navigation pending, bounded by `deadline` (then the
    /// page-load timeout). A crash or detach fails it.
    fn feed_until_loaded(
        &mut self,
        wait: &mut LoadWait,
        deadline: Instant,
        cancel: &CancelToken,
    ) -> Result<(), BrowserError> {
        let outcome = self.wait_for(deadline, cancel, |st| {
            if wait.done() {
                return Some(Ok(()));
            }
            while let Some(e) = st.take_event(|_| true) {
                if !is_navigation_event(&e) {
                    return Some(Err(page_gone(&e)));
                }
                wait.feed(&e);
                if wait.done() {
                    return Some(Ok(()));
                }
            }
            None
        });
        match outcome {
            Ok(result) => result,
            Err(Wait::Timeout) => Err(self.page_load_timed_out(cancel)),
            Err(Wait::Failed(e)) => Err(e),
        }
    }

    /// Feeds every queued event to `wait`, without waiting.
    fn feed_queued(&self, wait: &mut LoadWait) -> Result<(), BrowserError> {
        let mut st = self.inbox.lock();
        while let Some(e) = st.take_event(|_| true) {
            if !is_navigation_event(&e) {
                return Err(page_gone(&e));
            }
            wait.feed(&e);
        }
        Ok(())
    }

    /// Lets one round of the page's task queue run (`SETTLE_CHECK`), so a
    /// navigation started by the `load` handlers or a 0 s meta refresh has
    /// been announced. A navigation event in `frame` ends it early; an
    /// error from the evaluation (its context destroyed by a navigation)
    /// or its own bound passing is no failure.
    fn settle_check(
        &mut self,
        frame: &str,
        deadline: Instant,
        cancel: &CancelToken,
    ) -> Result<(), BrowserError> {
        let until = deadline.min(Instant::now() + SETTLE_CHECK_TIMEOUT);
        let session = std::mem::take(&mut self.session);
        let result = self.request_or(
            "Runtime.evaluate",
            json!({"expression": SETTLE_CHECK, "awaitPromise": true}),
            Some(&session),
            until,
            cancel,
            |st| navigation_or_gone(st, frame),
        );
        self.session = session;
        match result {
            Err(Wait::Failed(e)) if cancel.is_cancelled() || is_gone_error(&e) => Err(e),
            _ => Ok(()),
        }
    }

    /// A page-session command for [`get`](Self::get): a timeout is the
    /// page-load timeout, and a queued crash or detach event fails it at
    /// once.
    fn page_request(
        &mut self,
        method: &str,
        params: Value,
        deadline: Instant,
        cancel: &CancelToken,
    ) -> Result<Value, BrowserError> {
        let session = std::mem::take(&mut self.session);
        let reply = self.request_or(method, params, Some(&session), deadline, cancel, |st| {
            st.take_event(|e| !is_navigation_event(e))
                .map(|e| page_gone(&e))
        });
        self.session = session;
        match reply {
            Ok(reply) => Ok(reply),
            Err(Wait::Timeout) => Err(self.page_load_timed_out(cancel)),
            Err(Wait::Failed(e)) => Err(e),
        }
    }

    /// Stops the page load (best effort, briefly) and gives the timeout
    /// error.
    fn page_load_timed_out(&mut self, cancel: &CancelToken) -> BrowserError {
        let deadline = Instant::now() + STOP_TIMEOUT;
        if self
            .call_until("Page.stopLoading", json!({}), deadline, cancel)
            .is_err()
            && cancel.is_cancelled()
        {
            return error("cancelled");
        }
        error(format!(
            "page load timed out after {:?} s",
            self.pageload_timeout().as_secs_f64()
        ))
    }

    /// The animation settle wait (`ScanOptions::phash_settle_animations`,
    /// deviation 23): waits, at most 2 s, until the page's running finite
    /// animations that can end within 1.5 s have ended, then two animation
    /// frames ([`ANIMATION_SETTLE`], evaluated in an isolated world of the
    /// main frame). A page that does not answer in time, a script error,
    /// or a navigation of the page ends the wait without an error: the
    /// screenshot is taken anyway. Fails only when `cancel` is cancelled
    /// or the page is gone.
    pub fn settle_animations(&mut self, cancel: &CancelToken) -> Result<(), BrowserError> {
        let deadline = Instant::now() + ANIMATION_SETTLE_TIMEOUT;
        let frame = self
            .main_frame
            .clone()
            .unwrap_or_else(|| self.target.clone());
        let session = std::mem::take(&mut self.session);
        let world = self.request_or(
            "Page.createIsolatedWorld",
            json!({"frameId": frame, "worldName": ANIMATION_SETTLE_WORLD}),
            Some(&session),
            deadline,
            cancel,
            |st| navigation_or_gone(st, &frame),
        );
        let result = world.and_then(|world| match world["executionContextId"].as_i64() {
            Some(context) => self.request_or(
                "Runtime.evaluate",
                json!({
                    "expression": ANIMATION_SETTLE,
                    "contextId": context,
                    "awaitPromise": true,
                    "returnByValue": true,
                }),
                Some(&session),
                deadline,
                cancel,
                |st| navigation_or_gone(st, &frame),
            ),
            None => Ok(Value::Null),
        });
        self.session = session;
        match result {
            Err(Wait::Failed(e)) if cancel.is_cancelled() || is_gone_error(&e) => Err(e),
            Err(Wait::Timeout) if cancel.is_cancelled() => Err(error("cancelled")),
            _ => Ok(()),
        }
    }

    /// A PNG screenshot of the page's viewport (`Page.captureScreenshot`).
    ///
    /// Right after a navigation that moved the page into another renderer
    /// process (one after a Chrome error page, say), Chrome may answer
    /// `Not attached to an active page` for a moment, though the load
    /// has fired (ruling R19). And a capture still pending when the page
    /// navigates is never answered at all. Either way the command is sent
    /// again, every 50 ms for up to 2 s, a pending capture being given up
    /// as soon as a navigation event of the page arrives.
    pub fn screenshot(&mut self, cancel: &CancelToken) -> Result<Vec<u8>, BrowserError> {
        use base64::Engine as _;
        let settle = Instant::now() + SCREENSHOT_SETTLE;
        let r = loop {
            // Navigation events from before the capture are of no use.
            self.inbox.lock().drop_events(is_navigation_event);
            let deadline = Instant::now() + CALL_TIMEOUT;
            let target = self
                .main_frame
                .clone()
                .unwrap_or_else(|| self.target.clone());
            let session = std::mem::take(&mut self.session);
            let result = self.request_or(
                "Page.captureScreenshot",
                json!({"format": "png"}),
                Some(&session),
                deadline,
                cancel,
                |st| navigation_or_gone(st, &target),
            );
            self.session = session;
            let result = result.map_err(|e| match e {
                Wait::Timeout => error("Page.captureScreenshot: timed out"),
                Wait::Failed(e) => e,
            });
            match result {
                Err(e)
                    if (e.0.ends_with(NOT_ATTACHED) || e.0 == NAVIGATING)
                        && Instant::now() < settle =>
                {
                    let pause = Instant::now() + SCREENSHOT_RETRY;
                    let waited = net::wait_slices(pause, cancel, |slice| {
                        thread::sleep(slice);
                        Ok(None::<()>)
                    });
                    if let Err(net::WaitError::Cancelled) = waited {
                        return Err(error("cancelled"));
                    }
                }
                Err(e) if e.0 == NAVIGATING => {
                    return Err(error("Page.captureScreenshot: the page kept navigating"));
                }
                other => break other?,
            }
        };
        let data = r["data"]
            .as_str()
            .ok_or_else(|| error("Page.captureScreenshot: no data"))?;
        base64::engine::general_purpose::STANDARD
            .decode(data)
            .map_err(|e| error(format!("Page.captureScreenshot: {e}")))
    }

    /// Sends one command (to `session`, or to the browser) and waits for
    /// its reply.
    fn send(
        &mut self,
        method: &str,
        params: Value,
        session: Option<&str>,
        deadline: Instant,
        cancel: &CancelToken,
    ) -> Result<Value, BrowserError> {
        self.request(method, params, session, deadline, cancel)
            .map_err(|e| match e {
                Wait::Timeout => error(format!("{method}: timed out")),
                Wait::Failed(e) => e,
            })
    }

    /// [`send`](Self::send), telling a timeout apart.
    fn request(
        &mut self,
        method: &str,
        params: Value,
        session: Option<&str>,
        deadline: Instant,
        cancel: &CancelToken,
    ) -> Result<Value, Wait> {
        self.request_or(method, params, session, deadline, cancel, |_| None)
    }

    /// [`request`](Self::request), failing early with what `abort` finds
    /// in the inbox while the reply is awaited.
    fn request_or(
        &mut self,
        method: &str,
        params: Value,
        session: Option<&str>,
        deadline: Instant,
        cancel: &CancelToken,
        mut abort: impl FnMut(&mut InboxState) -> Option<BrowserError>,
    ) -> Result<Value, Wait> {
        self.next_id += 1;
        let id = self.next_id;
        let mut message = json!({"id": id, "method": method, "params": params});
        if let Some(session) = session {
            message["sessionId"] = Value::from(session);
        }
        let mut bytes =
            serde_json::to_vec(&message).map_err(|e| Wait::Failed(error(e.to_string())))?;
        bytes.push(0);
        {
            let mut st = self.inbox.lock();
            if let Some(why) = &st.closed {
                return Err(Wait::Failed(error(why.clone())));
            }
            st.pending.insert(id);
        }
        let result = self
            .write(&bytes, deadline, cancel)
            .and_then(|()| {
                self.wait_for(deadline, cancel, |st| match st.replies.remove(&id) {
                    Some(reply) => Some(Ok(reply)),
                    None => abort(st).map(Err),
                })
            })
            .and_then(|r| r.map_err(Wait::Failed));
        {
            // A reply that arrived after the wait gave up must not linger.
            let mut st = self.inbox.lock();
            st.pending.remove(&id);
            st.replies.remove(&id);
        }
        let reply = result?;
        if let Some(err) = reply.get("error") {
            let text = err["message"].as_str().unwrap_or("unknown error");
            return Err(Wait::Failed(error(format!("{method}: {text}"))));
        }
        Ok(reply.get("result").cloned().unwrap_or(Value::Null))
    }

    /// Writes `bytes` to the non-blocking command pipe, in slices.
    fn write(
        &mut self,
        mut bytes: &[u8],
        deadline: Instant,
        cancel: &CancelToken,
    ) -> Result<(), Wait> {
        while !bytes.is_empty() {
            self.check(deadline, cancel)?;
            match self.commands.write(bytes) {
                Ok(0) => return Err(Wait::Failed(error("browser exited"))),
                Ok(n) => bytes = &bytes[n..],
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(e) if e.kind() == io::ErrorKind::BrokenPipe => {
                    return Err(Wait::Failed(error("browser exited")));
                }
                Err(e) => return Err(Wait::Failed(error(format!("DevTools pipe: {e}")))),
            }
        }
        Ok(())
    }

    /// Fails with the cancel, the deadline or the closed pipe, if any.
    fn check(&self, deadline: Instant, cancel: &CancelToken) -> Result<(), Wait> {
        if cancel.is_cancelled() {
            return Err(Wait::Failed(error("cancelled")));
        }
        if let Some(why) = &self.inbox.lock().closed {
            return Err(Wait::Failed(error(why.clone())));
        }
        if Instant::now() >= deadline {
            return Err(Wait::Timeout);
        }
        Ok(())
    }

    /// Waits, in slices of at most 100 ms, until `take` yields a value from
    /// the inbox. The closed pipe fails it once `take` has nothing left.
    pub(crate) fn wait_for<T>(
        &self,
        deadline: Instant,
        cancel: &CancelToken,
        mut take: impl FnMut(&mut InboxState) -> Option<T>,
    ) -> Result<T, Wait> {
        let mut st = self.inbox.lock();
        loop {
            if let Some(value) = take(&mut st) {
                return Ok(value);
            }
            if cancel.is_cancelled() {
                return Err(Wait::Failed(error("cancelled")));
            }
            if let Some(why) = &st.closed {
                return Err(Wait::Failed(error(why.clone())));
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(Wait::Timeout);
            }
            st = self
                .inbox
                .cond
                .wait_timeout(st, remaining.min(SLICE))
                .unwrap_or_else(|e| e.into_inner())
                .0;
        }
    }

    /// Sleeps up to `d`, in slices, failing on cancel, deadline or exit.
    fn sleep(
        &self,
        d: Duration,
        deadline: Instant,
        cancel: &CancelToken,
    ) -> Result<(), BrowserError> {
        let until = Instant::now() + d;
        loop {
            self.check(deadline, cancel).map_err(|e| match e {
                Wait::Timeout => error("Chrome did not start in time"),
                Wait::Failed(e) => e,
            })?;
            let left = until.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Ok(());
            }
            thread::sleep(left.min(SLICE));
        }
    }
}

/// Which document [`Browser::get`] waits for, and whether it is done.
///
/// It starts as the navigation's own loader. A new document committed in
/// the navigation's frame (its lifecycle `init` with another loader: a
/// script or meta-refresh redirect) becomes the awaited one (ruling R18).
/// A navigation of that frame announced after the load (requested,
/// started, or a meta refresh scheduled after 0 s) is pending until its
/// document commits or its loading stops without a new document (a 204,
/// a download). Once `after_load` is set, that commit ends the wait
/// (`ended_at_commit`) and the new document's load is not awaited, as
/// chromedriver's `get` returns at it (fix-plan Task 3). At most
/// [`MAX_FOLLOWS`] navigations are followed or awaited; after that the
/// last document's load ends it.
struct LoadWait {
    frame: Option<String>,
    loader: String,
    follows: usize,
    /// The awaited document's `load` has come.
    loaded: bool,
    /// A navigation of the frame is announced and not yet over.
    pending: bool,
    /// The pending navigation has started loading (`frameStartedLoading`).
    started: bool,
    /// The pending navigation's request was sent (`frameStartedNavigating`).
    navigating: bool,
    /// The navigation's first wait is over ([`Browser::get`] sets it after
    /// the first load): a document committed from here on ends the wait
    /// at its commit, as chromedriver's `get` returns there (fix-plan
    /// Task 3).
    after_load: bool,
    /// The wait ended at a commit after the load, not at a `load`.
    ended_at_commit: bool,
}

impl LoadWait {
    fn new(frame: Option<&str>, loader: &str) -> LoadWait {
        LoadWait {
            frame: frame.map(str::to_string),
            loader: loader.to_string(),
            follows: 0,
            loaded: false,
            pending: false,
            started: false,
            navigating: false,
            after_load: false,
            ended_at_commit: false,
        }
    }

    /// The awaited document has loaded and no navigation is pending.
    fn done(&self) -> bool {
        self.loaded && !self.pending
    }

    /// Notes a navigation announced in the frame, unless the follows are
    /// used up.
    fn expect(&mut self) {
        if self.follows < MAX_FOLLOWS {
            self.pending = true;
        }
    }

    /// Takes the next navigation event, in arrival order.
    fn feed(&mut self, event: &Value) {
        let p = &event["params"];
        let method = event["method"].as_str().unwrap_or("");
        let Some(frame) = &self.frame else {
            // Without the frame, only the navigation's own load counts.
            if method == LIFECYCLE_EVENT
                && p["name"] == "load"
                && p["loaderId"].as_str() == Some(&self.loader)
            {
                self.loaded = true;
            }
            return;
        };
        if p["frameId"].as_str() != Some(frame) {
            return;
        }
        match method {
            LIFECYCLE_EVENT => {
                let Some(loader) = p["loaderId"].as_str() else {
                    return;
                };
                if loader == self.loader {
                    if p["name"] == "load" {
                        self.loaded = true;
                    }
                } else if p["name"] == "init" && self.follows < MAX_FOLLOWS {
                    self.loader = loader.to_string();
                    self.follows += 1;
                    // During the load its document's load is awaited
                    // (R18); after it, the commit ends the wait.
                    self.loaded = self.after_load;
                    self.ended_at_commit = self.after_load;
                    self.pending = false;
                    self.started = false;
                    self.navigating = false;
                }
            }
            SCHEDULED_NAVIGATION if p["delay"].as_f64() == Some(0.0) => self.expect(),
            REQUESTED_NAVIGATION if p["disposition"].as_str().is_none_or(|d| d == "currentTab") => {
                self.expect();
            }
            STARTED_NAVIGATING
                if p["loaderId"].as_str() != Some(&self.loader)
                    && p["navigationType"] != "sameDocument" =>
            {
                self.expect();
                self.navigating = self.pending;
            }
            STARTED_LOADING => self.started = self.pending,
            STOPPED_LOADING if self.pending && self.started => {
                self.pending = false;
                self.started = false;
                self.navigating = false;
            }
            CLEARED_SCHEDULED_NAVIGATION if !self.navigating => {
                self.pending = false;
                self.started = false;
            }
            _ => {}
        }
    }
}

/// Whether `event` is one of [`NAVIGATION_EVENTS`].
fn is_navigation_event(event: &Value) -> bool {
    NAVIGATION_EVENTS.contains(&event["method"].as_str().unwrap_or(""))
}

/// Whether `event` is the page's renderer crash.
fn is_crash_event(event: &Value) -> bool {
    matches!(
        event["method"].as_str(),
        Some("Inspector.targetCrashed" | "Target.targetCrashed")
    )
}

/// Whether `event` announces or commits a navigation of `frame`.
fn starts_navigation(event: &Value, frame: &str) -> bool {
    let p = &event["params"];
    if p["frameId"].as_str() != Some(frame) {
        return false;
    }
    match event["method"].as_str().unwrap_or("") {
        LIFECYCLE_EVENT => p["name"] == "init",
        SCHEDULED_NAVIGATION | REQUESTED_NAVIGATION | STARTED_NAVIGATING => true,
        _ => false,
    }
}

/// For a wait on a reply that a navigation of `frame` makes moot: a queued
/// crash or detach is its error; a queued navigation of `frame` ends it
/// with [`NAVIGATING`] (the events stay queued).
fn navigation_or_gone(st: &mut InboxState, frame: &str) -> Option<BrowserError> {
    if let Some(e) = st.take_event(|e| !is_navigation_event(e)) {
        return Some(page_gone(&e));
    }
    st.any_event(|e| starts_navigation(e, frame))
        .then(|| error(NAVIGATING))
}

/// Whether `e` is [`page_gone`]'s.
fn is_gone_error(e: &BrowserError) -> bool {
    e.0 == "page crashed" || e.0.starts_with("page went away (")
}

/// The error for a kept event other than a lifecycle event: the page
/// crashed, or its target or session went away.
fn page_gone(event: &Value) -> BrowserError {
    match event["method"].as_str().unwrap_or("") {
        "Inspector.targetCrashed" | "Target.targetCrashed" => error("page crashed"),
        method => error(format!("page went away ({method})")),
    }
}

/// How a wait ended without a value.
pub(crate) enum Wait {
    Timeout,
    Failed(BrowserError),
}

impl Drop for Browser {
    fn drop(&mut self) {
        if let Some(dirs) = self.registry.end(self.id) {
            dirs.remove();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn singleton_socket_fits_sun_path() {
        let tmp = |n: usize| PathBuf::from(format!("/{}", "a".repeat(n - 1)));
        // `/tmp/dnstwist-chrome-<16 hex>/tmp`: 41 bytes.
        assert!(singleton_socket_fits(Path::new(
            "/tmp/dnstwist-chrome-0123456789abcdef/tmp"
        )));
        assert!(singleton_socket_fits(&tmp(62)));
        assert_eq!(singleton_socket_fits(&tmp(63)), cfg!(target_os = "macos"));
        assert!(socket_path_fits(&tmp(62)) && !socket_path_fits(&tmp(63)));
    }

    /// The directory Chrome gets on Linux when `TMPDIR` is long, made here
    /// on any system.
    #[test]
    fn short_tmp_is_private_random_and_short() {
        let base = Path::new(SHORT_TMP_BASE);
        assert!(safe_parent(base));
        let dirs = [(); 2].map(|()| make_short_tmp(base).expect("a directory"));
        assert_ne!(dirs[0], dirs[1]);
        for dir in &dirs {
            let meta = std::fs::symlink_metadata(dir).unwrap();
            assert!(meta.is_dir());
            assert_eq!(meta.mode() & 0o7777, 0o700);
            assert_eq!(meta.uid(), Uid::effective().as_raw());
            assert_eq!(dir.parent(), Some(base));
            let name = dir.file_name().unwrap().to_str().unwrap();
            let hex = name.strip_prefix(PROFILE_PREFIX).unwrap();
            assert!(hex.len() == 16 && hex.bytes().all(|b| b.is_ascii_hexdigit()));
            assert!(socket_path_fits(dir), "{dir:?}");
            remove_dir(dir);
            assert!(!dir.exists());
        }
    }

    /// A parent where another user could replace the directory is not
    /// used, nor is one that is missing or not a directory.
    #[test]
    fn short_tmp_needs_a_safe_parent() {
        let dir = make_private_dir(&std::env::temp_dir()).unwrap();
        let base = dir.join("base");
        std::fs::create_dir(&base).unwrap();
        for (mode, safe) in [
            (0o700, true),
            (0o755, true),
            (0o1777, true),
            (0o777, false),
            (0o775, false),
            (0o757, false),
        ] {
            std::fs::set_permissions(&base, PermissionsExt::from_mode(mode)).unwrap();
            assert_eq!(safe_parent(&base), safe, "{mode:o}");
            if !safe {
                assert_eq!(make_short_tmp(&base), None, "{mode:o}");
            }
        }
        let file = dir.join("file");
        std::fs::write(&file, "").unwrap();
        assert_eq!(make_short_tmp(&file), None);
        assert_eq!(make_short_tmp(&dir.join("missing")), None);
        // Nothing was left in it.
        assert_eq!(std::fs::read_dir(&base).unwrap().count(), 0);
        // Without one, Chrome keeps the system temporary directory.
        let dirs = ChromeDirs::create_with(|_| false, &dir.join("missing")).unwrap();
        assert_eq!((&dirs.short_tmp, &dirs.tmp), (&None, &None));
        dirs.remove();
        assert!(!dirs.profile.exists());
        remove_dir(&dir);
    }

    /// The fallback: when the profile's `tmp` is too long and the base of
    /// `short_tmp` is an existing directory that another user could write
    /// to (short enough that a directory in it would fit), nothing is made
    /// in it and Chrome keeps the system temporary directory.
    #[test]
    fn unsafe_short_tmp_base_keeps_the_system_temp_dir() {
        let base = nix::unistd::mkdtemp("/tmp/dt-XXXXXX").unwrap();
        std::fs::set_permissions(&base, PermissionsExt::from_mode(0o777)).unwrap();
        assert!(!safe_parent(&base));
        // A directory of ours in it would be short enough.
        assert!(socket_path_fits(
            &base.join("dnstwist-chrome-0123456789abcdef")
        ));
        let dirs = ChromeDirs::create_with(|_| false, &base).unwrap();
        let made = std::fs::read_dir(&base).unwrap().count();
        let got = (dirs.short_tmp.clone(), dirs.tmp.clone());
        dirs.remove();
        remove_dir(&base);
        assert_eq!(got, (None, None));
        assert_eq!(made, 0);
        assert!(!dirs.profile.exists());
    }

    /// A browser that ends (`Drop`) and `kill_all` remove both directories,
    /// with what Chrome left in them.
    #[test]
    fn short_tmp_goes_with_the_browser() {
        for kill_all in [false, true] {
            let registry = BrowserRegistry::default();
            let dirs = ChromeDirs::create_with(|_| false, Path::new(SHORT_TMP_BASE)).unwrap();
            let short = dirs.short_tmp.clone().expect("a short directory");
            assert_eq!(dirs.tmp.as_ref(), Some(&short));
            let profile = dirs.profile.clone();
            let left = short.join("org.chromium.Chromium.AbCdEf");
            std::fs::create_dir(&left).unwrap();
            std::fs::write(left.join("SingletonSocket"), "").unwrap();
            let child = Command::new("sleep")
                .arg("60")
                .process_group(0)
                .spawn()
                .unwrap();
            registry.lock().live.insert(7, Entry { child, dirs });
            if kill_all {
                registry.kill_all();
            } else {
                registry.end(7).expect("still registered").remove();
            }
            assert_eq!(registry.live(), 0);
            assert!(!short.exists(), "{short:?}, kill_all {kill_all}");
            assert!(!profile.exists(), "{profile:?}, kill_all {kill_all}");
        }
    }

    fn attached() -> Inbox {
        let inbox = Inbox::default();
        inbox.attach("T1", "S1");
        inbox
    }

    fn event(method: &str, session: Option<&str>, params: Value) -> Value {
        let mut e = json!({"method": method, "params": params});
        if let Some(s) = session {
            e["sessionId"] = Value::from(s);
        }
        e
    }

    #[test]
    fn events_are_filtered() {
        let inbox = Inbox::default();
        // Before attaching nothing is kept.
        inbox.deliver(event("Page.lifecycleEvent", Some("S1"), json!({})), 10);
        assert!(inbox.lock().events.is_empty());

        let inbox = attached();
        let kept = [
            event("Page.lifecycleEvent", Some("S1"), json!({"name": "load"})),
            event("Inspector.targetCrashed", Some("S1"), json!({})),
            event(
                "Target.detachedFromTarget",
                None,
                json!({"sessionId": "S1"}),
            ),
            event("Target.targetCrashed", None, json!({"targetId": "T1"})),
            event("Page.frameScheduledNavigation", Some("S1"), json!({})),
            event("Page.frameRequestedNavigation", Some("S1"), json!({})),
            event("Page.frameStartedNavigating", Some("S1"), json!({})),
            event(
                "Page.frameClearedScheduledNavigation",
                Some("S1"),
                json!({}),
            ),
            event("Page.frameStartedLoading", Some("S1"), json!({})),
            event("Page.frameStoppedLoading", Some("S1"), json!({})),
        ];
        let dropped = [
            event("Page.lifecycleEvent", Some("S2"), json!({})),
            event("Page.lifecycleEvent", None, json!({})),
            // Navigation uses lifecycle and frame navigation events only.
            event("Page.loadEventFired", Some("S1"), json!({})),
            event("Page.frameNavigated", Some("S1"), json!({})),
            event("Page.frameStoppedLoading", Some("S2"), json!({})),
            event(
                "Page.navigatedWithinDocument",
                Some("S1"),
                json!({"url": "x"}),
            ),
            event("Network.requestWillBeSent", Some("S1"), json!({})),
            event(
                "Target.detachedFromTarget",
                None,
                json!({"sessionId": "S2"}),
            ),
            event("Target.targetDestroyed", None, json!({"targetId": "T2"})),
            json!({"no": "method"}),
        ];
        for e in kept.iter().chain(&dropped) {
            inbox.deliver(e.clone(), 10);
        }
        let st = inbox.lock();
        let got: Vec<&Value> = st.events.iter().map(|(e, _)| e).collect();
        assert_eq!(got, kept.iter().collect::<Vec<_>>());
        assert_eq!(st.event_bytes, 10 * kept.len());
    }

    #[test]
    fn event_queue_is_byte_bounded() {
        let inbox = attached();
        let big = MAX_EVENT_BYTES / 4 + 1;
        for i in 0..10 {
            inbox.deliver(
                event("Page.lifecycleEvent", Some("S1"), json!({"n": i})),
                big,
            );
        }
        let mut st = inbox.lock();
        assert!(st.event_bytes <= MAX_EVENT_BYTES, "{}", st.event_bytes);
        assert_eq!(st.events.len(), 3);
        assert_eq!(st.event_bytes, 3 * big);
        // The oldest went first.
        let first = st.take_event(|_| true).unwrap();
        assert_eq!(first["params"]["n"], 7);
        assert_eq!(st.event_bytes, 2 * big);
        drop(st);

        // And by count.
        let inbox = attached();
        for _ in 0..MAX_EVENTS + 5 {
            inbox.deliver(event("Page.lifecycleEvent", Some("S1"), json!({})), 1);
        }
        let st = inbox.lock();
        assert_eq!(st.events.len(), MAX_EVENTS);
        assert_eq!(st.event_bytes, MAX_EVENTS);
    }

    #[test]
    fn drop_events_keeps_the_byte_total() {
        let inbox = attached();
        for (i, name) in ["init", "load", "load"].into_iter().enumerate() {
            inbox.deliver(
                event("Page.lifecycleEvent", Some("S1"), json!({"name": name})),
                10 + i,
            );
        }
        inbox.deliver(event("Inspector.targetCrashed", Some("S1"), json!({})), 7);
        let mut st = inbox.lock();
        st.drop_events(|e| e["params"]["name"] == "load");
        assert_eq!(st.events.len(), 2);
        assert_eq!(st.event_bytes, 10 + 7);
    }

    #[test]
    fn only_the_navigations_own_load_ends_the_wait() {
        let lifecycle = |name: &str, frame: &str, loader: &str| {
            event(
                "Page.lifecycleEvent",
                Some("S1"),
                json!({"name": name, "frameId": frame, "loaderId": loader}),
            )
        };
        let page = |method: &str, params: Value| event(method, Some("S1"), params);
        let fed = |w: &mut LoadWait, e: Value| {
            w.feed(&e);
            w.done()
        };
        let mut w = LoadWait::new(Some("F"), "L2");
        // An earlier navigation's late load, an iframe's, other names,
        // other methods, a missing loader.
        assert!(!fed(&mut w, lifecycle("load", "F", "L1")));
        assert!(!fed(&mut w, lifecycle("load", "IF", "L2")));
        assert!(!fed(&mut w, lifecycle("init", "IF", "L9")));
        assert!(!fed(&mut w, lifecycle("DOMContentLoaded", "F", "L2")));
        assert!(!fed(
            &mut w,
            page(
                "Page.loadEventFired",
                json!({"name": "load", "frameId": "F", "loaderId": "L2"})
            )
        ));
        assert!(!fed(
            &mut w,
            page(
                "Page.lifecycleEvent",
                json!({"name": "load", "frameId": "F"})
            )
        ));
        // The navigation's own request starting is not another one.
        assert!(!fed(
            &mut w,
            page(
                STARTED_NAVIGATING,
                json!({"frameId": "F", "loaderId": "L2", "navigationType": "differentDocument"})
            )
        ));
        assert!(fed(&mut w, lifecycle("load", "F", "L2")));

        // A document committed during load (its `init`) is followed, and
        // the replaced one's load no longer counts.
        let mut w = LoadWait::new(Some("F"), "L2");
        assert!(!fed(&mut w, lifecycle("init", "F", "L3")));
        assert!(!fed(&mut w, lifecycle("load", "F", "L2")));
        assert!(fed(&mut w, lifecycle("load", "F", "L3")));

        // After the load: a 0 s meta refresh (Chrome's order of events),
        // then its document.
        let mut w = LoadWait::new(Some("F"), "L2");
        assert!(fed(&mut w, lifecycle("load", "F", "L2")));
        for e in [
            page(SCHEDULED_NAVIGATION, json!({"frameId": "F", "delay": 0})),
            page(STOPPED_LOADING, json!({"frameId": "F"})),
            page(
                REQUESTED_NAVIGATION,
                json!({"frameId": "F", "disposition": "currentTab"}),
            ),
            page(
                STARTED_NAVIGATING,
                json!({"frameId": "F", "loaderId": "L3", "navigationType": "differentDocument"}),
            ),
            page(STARTED_LOADING, json!({"frameId": "F"})),
            page(CLEARED_SCHEDULED_NAVIGATION, json!({"frameId": "F"})),
            lifecycle("init", "F", "L3"),
        ] {
            assert!(!fed(&mut w, e));
        }
        assert!(fed(&mut w, lifecycle("load", "F", "L3")));

        // A refresh after 1 s, a new tab, a same-document navigation, an
        // iframe's: none is waited for.
        let mut w = LoadWait::new(Some("F"), "L2");
        assert!(fed(&mut w, lifecycle("load", "F", "L2")));
        for e in [
            page(SCHEDULED_NAVIGATION, json!({"frameId": "F", "delay": 1})),
            page(
                REQUESTED_NAVIGATION,
                json!({"frameId": "F", "disposition": "newForegroundTab"}),
            ),
            page(
                STARTED_NAVIGATING,
                json!({"frameId": "F", "loaderId": "L4", "navigationType": "sameDocument"}),
            ),
            page(
                REQUESTED_NAVIGATION,
                json!({"frameId": "IF", "disposition": "currentTab"}),
            ),
        ] {
            assert!(fed(&mut w, e));
        }

        // A navigation that never commits (a 204): over when the frame
        // stops loading after it started; a scheduled one cleared before
        // it started is over too.
        let mut w = LoadWait::new(Some("F"), "L2");
        assert!(fed(&mut w, lifecycle("load", "F", "L2")));
        assert!(!fed(
            &mut w,
            page(
                REQUESTED_NAVIGATION,
                json!({"frameId": "F", "disposition": "currentTab"})
            )
        ));
        assert!(!fed(
            &mut w,
            page(
                STARTED_NAVIGATING,
                json!({"frameId": "F", "loaderId": "L5", "navigationType": "differentDocument"})
            )
        ));
        assert!(!fed(&mut w, page(STARTED_LOADING, json!({"frameId": "F"}))));
        assert!(fed(&mut w, page(STOPPED_LOADING, json!({"frameId": "F"}))));
        assert!(!fed(
            &mut w,
            page(SCHEDULED_NAVIGATION, json!({"frameId": "F", "delay": 0}))
        ));
        assert!(fed(
            &mut w,
            page(CLEARED_SCHEDULED_NAVIGATION, json!({"frameId": "F"}))
        ));

        // At most MAX_FOLLOWS follows; then the last followed one is kept,
        // and no further navigation is awaited.
        let mut w = LoadWait::new(Some("F"), "L0");
        for i in 1..=MAX_FOLLOWS + 1 {
            assert!(!fed(&mut w, lifecycle("init", "F", &format!("L{i}"))));
        }
        let last = MAX_FOLLOWS + 1;
        assert!(!fed(&mut w, lifecycle("load", "F", &format!("L{last}"))));
        assert!(fed(
            &mut w,
            lifecycle("load", "F", &format!("L{MAX_FOLLOWS}"))
        ));
        assert!(fed(
            &mut w,
            page(SCHEDULED_NAVIGATION, json!({"frameId": "F", "delay": 0}))
        ));

        // Without a frame in the reply, nothing is followed.
        let mut w = LoadWait::new(None, "L2");
        assert!(!fed(&mut w, lifecycle("init", "F", "L3")));
        assert!(!fed(&mut w, lifecycle("load", "F", "L3")));
        assert!(fed(&mut w, lifecycle("load", "F", "L2")));

        assert_eq!(
            page_gone(&event("Inspector.targetCrashed", Some("S1"), json!({}))).to_string(),
            "page crashed"
        );
        assert_eq!(
            page_gone(&event("Target.detachedFromTarget", None, json!({}))).to_string(),
            "page went away (Target.detachedFromTarget)"
        );
    }

    #[test]
    fn load_wait_after_load_ends_at_commit() {
        let lifecycle = |name: &str, frame: &str, loader: &str| {
            event(
                "Page.lifecycleEvent",
                Some("S1"),
                json!({"name": name, "frameId": frame, "loaderId": loader}),
            )
        };
        let page = |method: &str, params: Value| event(method, Some("S1"), params);
        let fed = |w: &mut LoadWait, e: Value| {
            w.feed(&e);
            w.done()
        };
        let requested = || {
            page(
                REQUESTED_NAVIGATION,
                json!({"frameId": "F", "disposition": "currentTab"}),
            )
        };

        // A commit after the load (as `get` marks it) ends the wait at
        // once; that document's load is not awaited.
        let mut w = LoadWait::new(Some("F"), "L2");
        assert!(fed(&mut w, lifecycle("load", "F", "L2")));
        w.after_load = true;
        assert!(!fed(&mut w, requested()));
        assert!(!fed(&mut w, page(STARTED_LOADING, json!({"frameId": "F"}))));
        assert!(fed(&mut w, lifecycle("init", "F", "L3")));
        assert!(w.ended_at_commit);
        assert_eq!(w.loader, "L3");

        // A commit during the load still waits for the new document's
        // load (R18), also when announced before the first one's load.
        let mut w = LoadWait::new(Some("F"), "L2");
        assert!(!fed(&mut w, requested()));
        assert!(!fed(&mut w, lifecycle("load", "F", "L2")));
        assert!(!fed(&mut w, lifecycle("init", "F", "L3")));
        assert!(!w.ended_at_commit);
        assert!(fed(&mut w, lifecycle("load", "F", "L3")));
        assert!(!w.ended_at_commit);

        // A 204 after the load ends on its loading stopped.
        let mut w = LoadWait::new(Some("F"), "L2");
        assert!(fed(&mut w, lifecycle("load", "F", "L2")));
        w.after_load = true;
        assert!(!fed(&mut w, requested()));
        assert!(!fed(&mut w, page(STARTED_LOADING, json!({"frameId": "F"}))));
        assert!(fed(&mut w, page(STOPPED_LOADING, json!({"frameId": "F"}))));
        assert!(!w.ended_at_commit);

        // MAX_FOLLOWS is honoured: with the follows used up, a commit
        // after the load is neither followed nor awaited.
        let mut w = LoadWait::new(Some("F"), "L0");
        for i in 1..=MAX_FOLLOWS {
            assert!(!fed(&mut w, lifecycle("init", "F", &format!("L{i}"))));
        }
        assert!(fed(
            &mut w,
            lifecycle("load", "F", &format!("L{MAX_FOLLOWS}"))
        ));
        w.after_load = true;
        assert!(fed(&mut w, requested()));
        assert!(fed(&mut w, lifecycle("init", "F", "L99")));
        assert!(!w.ended_at_commit);
        assert_eq!(w.loader, format!("L{MAX_FOLLOWS}"));

        // Without a frame in the reply, nothing is followed.
        let mut w = LoadWait::new(None, "L2");
        w.after_load = true;
        assert!(!fed(&mut w, lifecycle("init", "F", "L3")));
        assert!(!w.ended_at_commit);
    }

    #[test]
    fn replies_reach_only_waiting_callers() {
        let inbox = attached();
        inbox.lock().pending.insert(7);
        inbox.deliver(json!({"id": 7, "result": {}}), 20);
        inbox.deliver(json!({"id": 8, "result": {}}), 20);
        let st = inbox.lock();
        assert!(st.replies.contains_key(&7));
        assert!(!st.replies.contains_key(&8));
        assert!(st.events.is_empty());
    }

    #[test]
    fn unparsable_reply_becomes_an_error_for_its_id() {
        let lone = br#"{"id":12,"result":{"v":"\ud800"}}"#;
        assert!(serde_json::from_slice::<Value>(lone).is_err());
        assert_eq!(
            parse_message(lone),
            Some(json!({"id": 12, "error": {"message": "invalid DevTools message"}}))
        );
        for skipped in [
            &br#"{"method":"Page.x","params":{"id":3,"v":"\ud800"}}"#[..],
            br#"{"id":"3","v":"\ud800"}"#,
            br#"{"id":,"#,
            b"garbage",
        ] {
            assert_eq!(parse_message(skipped), None);
        }
        assert_eq!(
            parse_message(br#"{"id":1,"result":{}}"#),
            Some(json!({"id": 1, "result": {}}))
        );
    }
}
