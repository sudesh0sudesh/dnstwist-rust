//! Launching Chrome: its command line, where it is found, and the page
//! session it starts with.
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
//! # Session
//!
//! After launch the browser attaches (`Target.attachToTarget`, `flatten`)
//! to the tab Chrome opened for `about:blank`: with `--incognito` that tab
//! lives in the off-the-record context, as chromedriver's does, whereas a
//! tab made with `Target.createTarget` would not.
//!
//! The user agent is [`BrowserConfig::useragent`] when non-empty, else
//! Chrome's own `navigator.userAgent` with `Headless` removed (L478-480),
//! set with `Network.setUserAgentOverride`.

use super::inbox::{Inbox, read_loop};
use super::profile::ChromeDirs;
use super::registry::Entry;
use super::{Browser, BrowserError, BrowserRegistry, error};
use crate::scanner::CancelToken;
use crate::scanner::refusals::RefusalLog;
use command_fds::{CommandFdExt, FdMapping};
use nix::fcntl::{FcntlArg, OFlag, fcntl};
use serde_json::json;
use std::io;
use std::net::SocketAddr;
use std::os::fd::OwnedFd;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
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
/// How long [`Browser::close`] waits for Chrome to exit by itself.
const CLOSE_WAIT: Duration = Duration::from_secs(2);
const NOT_FOUND: &str = "Chrome or Chromium not found (set ScanOptions::chrome_path or --chrome)";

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
    /// [`GuardProxy::refusals`]: crate::scanner::guard_proxy::GuardProxy::refusals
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

    /// The attached target's id.
    pub fn target_id(&self) -> &str {
        &self.target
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
}
