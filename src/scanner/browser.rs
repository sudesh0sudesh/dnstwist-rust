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
//!   with a random name and mode 0700;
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
//! `/dev/null`. Its pid and profile directory are entered in a
//! [`BrowserRegistry`] in the same locked step that spawns it, so
//! [`BrowserRegistry::kill_all`] (the CLI's signal path) can always find
//! it. Every kill follows one rule, under the registry mutex: deregister,
//! kill the group (SIGKILL), reap the leader. Whichever of `Drop` and
//! `kill_all` comes second finds no entry and does nothing, and nothing
//! else ever reaps the leader, so a group id is never signalled after its
//! leader was reaped (its id could then belong to another process). The
//! profile directory is removed once the group is dead.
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
//! Writing to a pipe whose reader has exited raises `SIGPIPE`; Rust
//! programs ignore it (the standard runtime sets it to `SIG_IGN`), and the
//! write then fails with `EPIPE`.

use super::CancelToken;
use super::net::SLICE;
use command_fds::{CommandFdExt, FdMapping};
use nix::fcntl::{FcntlArg, OFlag, fcntl};
use nix::sys::signal::{Signal, killpg};
use nix::unistd::Pid;
use serde_json::{Value, json};
use std::collections::{HashMap, HashSet, VecDeque};
use std::fmt;
use std::io::{self, PipeReader, PipeWriter, Read, Write};
use std::net::SocketAddr;
use std::os::fd::OwnedFd;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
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
/// Queued events beyond this drop the oldest.
const MAX_EVENTS: usize = 10_000;
/// The profile directory's name prefix.
const PROFILE_PREFIX: &str = "dnstwist-chrome-";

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

fn error(text: impl Into<String>) -> BrowserError {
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

/// Finds Chrome: `explicit` if it is an executable file, else the standard
/// locations ([`find_chrome_among`] over [`standard_locations`]).
pub fn find_chrome(explicit: Option<&Path>) -> Result<PathBuf, BrowserError> {
    find_chrome_among(explicit, &standard_locations())
}

/// [`find_chrome`] over the given candidates: `explicit` if it is an
/// executable file, else the first candidate that is.
pub fn find_chrome_among(
    explicit: Option<&Path>,
    candidates: &[PathBuf],
) -> Result<PathBuf, BrowserError> {
    explicit
        .map(Path::to_path_buf)
        .into_iter()
        .chain(candidates.iter().cloned())
        .find(|p| is_executable_file(p))
        .ok_or_else(|| error(NOT_FOUND))
}

fn is_executable_file(path: &Path) -> bool {
    std::fs::metadata(path).is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
}

/// Where Chrome is looked for:
/// - macOS: `Google Chrome.app` under `/Applications`, then under
///   `~/Applications`, then `Chromium.app` the same way;
/// - elsewhere: `google-chrome`, `google-chrome-stable`, `chromium` and
///   `chromium-browser`, each searched along `PATH`.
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
        let dirs: Vec<PathBuf> = std::env::split_paths(&path).collect();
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
/// profile directory, so that [`kill_all`](Self::kill_all) can end them
/// from any thread. Cloning shares it.
#[doc(hidden)]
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
    profile: PathBuf,
}

impl BrowserRegistry {
    fn lock(&self) -> MutexGuard<'_, Registry> {
        // A panic elsewhere must not stop the cleanup.
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Kills every registered browser's process group, reaps it and removes
    /// its profile directory. Afterwards the registry is closed: launches
    /// fail. Safe to call from any thread, the CLI's signal thread
    /// included, and more than once.
    pub fn kill_all(&self) {
        let profiles: Vec<PathBuf> = {
            let mut reg = self.lock();
            reg.closed = true;
            let entries: Vec<Entry> = reg.live.drain().map(|(_, e)| e).collect();
            entries.into_iter().map(end).collect()
        };
        for profile in profiles {
            remove_profile(&profile);
        }
    }

    /// How many browsers are registered.
    pub fn live(&self) -> usize {
        self.lock().live.len()
    }

    /// Deregisters, kills and reaps browser `id` (the race rule); `None` if
    /// `kill_all` came first. Returns the profile directory to remove.
    fn end(&self, id: u64) -> Option<PathBuf> {
        let mut reg = self.lock();
        let entry = reg.live.remove(&id)?;
        Some(end(entry))
    }
}

/// Kills the group of a deregistered entry and reaps its leader (the
/// caller holds the registry lock). `ECHILD` and `ESRCH` are tolerated.
fn end(mut entry: Entry) -> PathBuf {
    let pgid = Pid::from_raw(entry.child.id() as i32);
    let _ = killpg(pgid, Signal::SIGKILL);
    // Should the group kill fail, the leader still dies, so the reap below
    // cannot block (std never signals a child it has reaped).
    let _ = entry.child.kill();
    let _ = entry.child.wait();
    entry.profile
}

fn remove_profile(profile: &Path) {
    let _ = std::fs::remove_dir_all(profile);
}

/// A fresh profile directory: mode 0700, a random name, under the
/// temporary directory.
fn make_profile() -> io::Result<PathBuf> {
    let base = std::env::temp_dir();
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
    Err(last.unwrap_or_else(|| io::Error::other("no profile directory")))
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
    /// Events (messages without an id, `sessionId` kept), oldest first.
    #[allow(dead_code)] // read by navigation (Task 8)
    pub(crate) events: VecDeque<Value>,
    /// Why the pipe closed, once it has.
    pub(crate) closed: Option<String>,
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

    fn deliver(&self, message: Value) {
        let mut st = self.lock();
        match message.get("id").and_then(Value::as_u64) {
            Some(id) => {
                if st.pending.contains(&id) {
                    st.replies.insert(id, message);
                }
            }
            None => {
                if st.events.len() >= MAX_EVENTS {
                    st.events.pop_front();
                }
                st.events.push_back(message);
            }
        }
        self.cond.notify_all();
    }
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
            // Chrome only sends JSON objects; anything else is skipped.
            if let Ok(message) = serde_json::from_slice::<Value>(&buf[..end]) {
                inbox.deliver(message);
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
    commands: PipeWriter,
    inbox: Arc<Inbox>,
    next_id: u64,
    session: String,
    pageload_timeout: Duration,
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
        let profile = make_profile()
            .map_err(|e| error(format!("unable to create a Chrome profile directory: {e}")))?;
        command.args(chrome_arguments(cfg, &profile));
        let spawned = command.spawn();
        // The child's pipe ends live in `command`: close them here, so that
        // Chrome's exit closes the replies pipe.
        drop(command);
        let child = match spawned {
            Ok(child) => child,
            Err(e) => {
                remove_profile(&profile);
                return Err(error(format!(
                    "unable to launch {}: {e}",
                    cfg.chrome.display()
                )));
            }
        };
        let pid = child.id();
        let id = reg.next;
        reg.next += 1;
        reg.live.insert(
            id,
            Entry {
                child,
                profile: profile.clone(),
            },
        );
        drop(reg);

        let inbox = Arc::new(Inbox::default());
        let browser = Browser {
            registry: registry.clone(),
            id,
            pid,
            profile,
            commands,
            inbox: inbox.clone(),
            next_id: 0,
            session: String::new(),
            pageload_timeout: cfg.pageload_timeout,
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

    /// Whether Chrome still answers (a browser-level command within 2 s).
    pub fn is_alive(&mut self) -> bool {
        if self.inbox.lock().closed.is_some() {
            return false;
        }
        let deadline = Instant::now() + ALIVE_TIMEOUT;
        self.send(
            "Browser.getVersion",
            json!({}),
            None,
            deadline,
            &CancelToken::new(),
        )
        .is_ok()
    }

    /// Ends the browser gracefully: `Browser.close`, up to 2 s for Chrome
    /// to exit, then the kill and cleanup of `Drop`. Only for a scan that
    /// was not cancelled; otherwise drop it.
    pub fn close(mut self) {
        let deadline = Instant::now() + CLOSE_WAIT;
        let never = CancelToken::new();
        // Chrome may exit before it replies: wait for the pipe either way.
        let _ = self.send("Browser.close", json!({}), None, deadline, &never);
        let _ = self.wait_for(deadline, &never, |st| st.closed.as_ref().map(|_| ()));
    }

    /// Chrome's pid, also its process group id.
    pub fn pid(&self) -> u32 {
        self.pid
    }

    /// The profile directory (removed on drop).
    pub fn profile_dir(&self) -> &Path {
        &self.profile
    }

    /// `WEBDRIVER_PAGELOAD_TIMEOUT`, for navigation.
    #[allow(dead_code)] // Task 8
    pub(crate) fn pageload_timeout(&self) -> Duration {
        self.pageload_timeout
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
        self.next_id += 1;
        let id = self.next_id;
        let mut message = json!({"id": id, "method": method, "params": params});
        if let Some(session) = session {
            message["sessionId"] = Value::from(session);
        }
        let mut bytes = serde_json::to_vec(&message).map_err(|e| error(e.to_string()))?;
        bytes.push(0);
        {
            let mut st = self.inbox.lock();
            if let Some(why) = &st.closed {
                return Err(error(why.clone()));
            }
            st.pending.insert(id);
        }
        let result = self
            .write(&bytes, deadline, cancel)
            .and_then(|()| self.wait_for(deadline, cancel, |st| st.replies.remove(&id)));
        self.inbox.lock().pending.remove(&id);
        let reply = result.map_err(|e| match e {
            Wait::Timeout => error(format!("{method}: timed out")),
            Wait::Failed(e) => e,
        })?;
        if let Some(err) = reply.get("error") {
            let text = err["message"].as_str().unwrap_or("unknown error");
            return Err(error(format!("{method}: {text}")));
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

/// How a wait ended without a value.
pub(crate) enum Wait {
    Timeout,
    Failed(BrowserError),
}

impl Drop for Browser {
    fn drop(&mut self) {
        if let Some(profile) = self.registry.end(self.id) {
            remove_profile(&profile);
        }
    }
}
