//! Headless Chrome over the DevTools pipe (deviation 23): the command line
//! against the one chromedriver gave upstream's `HeadlessBrowser`
//! (recorded by `tools/reference/chrome_switches.py`), the user agent
//! override, and the process lifecycle (process group, profile directory,
//! registry, crash, cancel).
//!
//! The tests that start Chrome run only when `DNSTWIST_RUST_CHROME_TESTS=1`
//! (otherwise they print `skipped: DNSTWIST_RUST_CHROME_TESTS not set` and
//! pass). They load only `about:blank` and `chrome://version`: no network.

use dnstwist::testing::{
    Browser, BrowserConfig, BrowserRegistry, CHROMEDRIVER_SWITCHES, CancelToken,
    WEBDRIVER_ARGUMENTS, chrome_arguments, find_chrome, find_chrome_among, tunables_from_lookup,
};
use nix::errno::Errno;
use nix::sys::signal::{Signal, kill, killpg};
use nix::unistd::Pid;
use serde_json::{Value, json};
use std::collections::HashMap;
use std::fs;
use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

const MISSING: &str = "Chrome or Chromium not found (set ScanOptions::chrome_path or --chrome)";

/// The installed Chrome, or `None` (and the skip line) without the gate.
fn chrome() -> Option<PathBuf> {
    if std::env::var_os("DNSTWIST_RUST_CHROME_TESTS").is_none_or(|v| v != "1") {
        println!("skipped: DNSTWIST_RUST_CHROME_TESTS not set");
        return None;
    }
    Some(find_chrome(None).expect("DNSTWIST_RUST_CHROME_TESTS=1 needs Chrome"))
}

fn config(chrome: PathBuf, useragent: Option<&str>) -> BrowserConfig {
    BrowserConfig {
        chrome,
        useragent: useragent.map(str::to_string),
        pageload_timeout: Duration::from_secs(12),
        proxy_server: None,
        guard: None,
    }
}

fn launch(cfg: &BrowserConfig, registry: &BrowserRegistry) -> Browser {
    Browser::launch(cfg, registry, &CancelToken::new()).expect("Chrome launches")
}

fn recording() -> Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/golden/phash/chromedriver_command_line.json");
    serde_json::from_str(&fs::read_to_string(path).unwrap()).unwrap()
}

fn strings(v: &Value) -> Vec<String> {
    v.as_array()
        .unwrap()
        .iter()
        .map(|s| s.as_str().unwrap().to_string())
        .collect()
}

/// The recorded chromedriver switches the port must pass: all but
/// `enable-automation` (upstream's `excludeSwitches`), the debugging port
/// and chromedriver's own profile.
fn recorded_switches() -> Vec<String> {
    strings(&recording()["chromedriver_switches"])
        .into_iter()
        .filter(|s| {
            ![
                "--enable-automation",
                "--remote-debugging-port",
                "--user-data-dir",
            ]
            .iter()
            .any(|x| s == x || s.starts_with(&format!("{x}=")))
        })
        .collect()
}

/// A scratch directory under the temporary directory.
fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "dnstwist-test-browser-{name}-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn write_script(path: &Path, body: &str) {
    fs::write(path, body).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
}

/// Waits until no process is left in the group `pgid`.
fn assert_group_gone(pgid: u32) {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        match killpg(Pid::from_raw(pgid as i32), None) {
            Err(Errno::ESRCH) => return,
            Err(e) => panic!("killpg({pgid}, 0): {e}"),
            Ok(()) => {}
        }
        assert!(
            Instant::now() < deadline,
            "process group {pgid} still alive"
        );
        thread::sleep(Duration::from_millis(50));
    }
}

/// Evaluates `expression` in the page and returns its value.
fn evaluate(b: &mut Browser, expression: &str) -> Value {
    let r = b
        .call(
            "Runtime.evaluate",
            json!({"expression": expression, "returnByValue": true}),
            &CancelToken::new(),
        )
        .expect("Runtime.evaluate");
    r["result"]["value"].clone()
}

/// The browser's command line as chrome://version shows it (space-joined).
fn command_line(b: &mut Browser) -> String {
    b.call(
        "Page.navigate",
        json!({"url": "chrome://version"}),
        &CancelToken::new(),
    )
    .expect("navigate to chrome://version");
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let v = evaluate(
            b,
            "(document.getElementById('command_line') || {}).innerText",
        );
        if let Some(s) = v.as_str().filter(|s| !s.is_empty()) {
            return s.to_string();
        }
        assert!(Instant::now() < deadline, "chrome://version showed nothing");
        thread::sleep(Duration::from_millis(100));
    }
}

/// Whether `want` appears in `have` in order (other items may sit between).
fn assert_subsequence(have: &[String], want: &[String]) {
    let mut it = have.iter();
    for w in want {
        assert!(
            it.any(|h| h == w),
            "{w:?} missing or out of order in {have:#?}"
        );
    }
}

// ------------------------------------------------------------ without Chrome

#[test]
fn constants_match_the_recording() {
    let rec = recording();
    assert_eq!(rec["selenium"], "4.54.0");
    assert_eq!(
        WEBDRIVER_ARGUMENTS.to_vec(),
        strings(&rec["webdriver_arguments"])
    );
    assert_eq!(CHROMEDRIVER_SWITCHES.to_vec(), recorded_switches());
}

#[test]
fn chrome_arguments_in_order() {
    let profile = Path::new("/tmp/dnstwist-chrome-0123456789abcdef");
    let mut cfg = config(PathBuf::from("/bin/chrome"), None);
    let base: Vec<String> = strings(&recording()["webdriver_arguments"])
        .into_iter()
        .chain(recorded_switches())
        .chain([
            "--remote-debugging-pipe".to_string(),
            format!("--user-data-dir={}", profile.display()),
        ])
        .collect();
    let with = |extra: &[&str]| -> Vec<String> {
        let mut v = base.clone();
        v.extend(extra.iter().map(|s| s.to_string()));
        v.push("about:blank".to_string());
        v
    };
    assert_eq!(chrome_arguments(&cfg, profile), with(&[]));

    // Upstream's --proxy-server, as Proxies::chrome_argument builds it.
    cfg.proxy_server = Some("--proxy-server=http=http://proxy:3128".to_string());
    assert_eq!(
        chrome_arguments(&cfg, profile),
        with(&["--proxy-server=http=http://proxy:3128"])
    );

    // The guard (deviation 21) replaces it: it chains to the proxies itself.
    cfg.guard = Some("127.0.0.1:4321".parse::<SocketAddr>().unwrap());
    assert_eq!(
        chrome_arguments(&cfg, profile),
        with(&[
            "--proxy-server=http://127.0.0.1:4321",
            "--proxy-bypass-list=<-loopback>",
            "--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
        ])
    );
    let args = chrome_arguments(&cfg, profile);
    assert!(!args.iter().any(|a| a.starts_with("--enable-automation")));
    assert!(
        !args
            .iter()
            .any(|a| a.starts_with("--remote-debugging-port"))
    );
}

#[test]
fn find_chrome_explicit_path() {
    let dir = scratch("find");
    let exe = dir.join("chrome");
    write_script(&exe, "#!/bin/sh\nexit 0\n");
    assert_eq!(find_chrome(Some(&exe)).unwrap(), exe);
    assert_eq!(find_chrome_among(Some(&exe), &[]).unwrap(), exe);

    // Not executable, a directory, missing: an error naming the path, never
    // a fallback to the standard locations (ruling R16).
    let plain = dir.join("plain");
    fs::write(&plain, "").unwrap();
    for bad in [plain.as_path(), dir.as_path(), &dir.join("missing")] {
        let want = format!(
            "Chrome not found at {} (not an executable file)",
            bad.display()
        );
        assert_eq!(find_chrome(Some(bad)).unwrap_err().to_string(), want);
        assert_eq!(
            find_chrome_among(Some(bad), std::slice::from_ref(&exe))
                .unwrap_err()
                .to_string(),
            want
        );
    }
    // Without one, the first executable candidate.
    assert_eq!(
        find_chrome_among(None, &[plain.clone(), exe.clone()]).unwrap(),
        exe
    );
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn missing_chrome_message() {
    let dir = scratch("missing");
    let err = find_chrome_among(None, &[dir.join("Google Chrome"), dir.clone()]).unwrap_err();
    assert_eq!(err.to_string(), MISSING);
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn pageload_timeout_parses_like_python() {
    let t = |value: Option<&str>| {
        let vars: HashMap<&str, &str> = value
            .map(|v| ("WEBDRIVER_PAGELOAD_TIMEOUT", v))
            .into_iter()
            .collect();
        tunables_from_lookup(|name| vars.get(name).map(|v| v.to_string())).pageload_timeout
    };
    assert_eq!(t(None), 12.0);
    assert_eq!(t(Some(" 3.5 ")), 3.5);
    assert_eq!(t(Some("1_0")), 10.0);
    assert_eq!(t(Some("1e1")), 10.0);
    assert_eq!(t(Some("-2")), -2.0);
    assert!(t(Some("nan")).is_nan());
    assert_eq!(t(Some("slow")), 12.0);
    assert_eq!(t(Some("")), 12.0);
}

#[test]
fn launch_failure_is_an_error_not_a_hang() {
    let dir = scratch("launch-failure");
    let fake = dir.join("chrome");
    let args = dir.join("args");
    write_script(
        &fake,
        &format!(
            "#!/bin/sh\nfor a; do echo \"$a\"; done > '{}'\nexit 1\n",
            args.display()
        ),
    );
    let registry = BrowserRegistry::default();
    let start = Instant::now();
    let err = Browser::launch(&config(fake, None), &registry, &CancelToken::new())
        .err()
        .expect("a chrome that exits at once fails the launch");
    assert!(start.elapsed() < Duration::from_secs(5), "{err}");
    assert_eq!(registry.live(), 0);

    // It got the full command line, and its profile is gone.
    let argv: Vec<String> = fs::read_to_string(&args)
        .unwrap()
        .lines()
        .map(str::to_string)
        .collect();
    let profile = argv
        .iter()
        .find_map(|a| a.strip_prefix("--user-data-dir="))
        .expect("a --user-data-dir");
    assert_eq!(
        argv,
        chrome_arguments(&config(PathBuf::new(), None), Path::new(profile))
    );
    assert!(!Path::new(profile).exists(), "{profile} left behind");

    // A program that cannot start fails too.
    let err = Browser::launch(
        &config(dir.join("missing"), None),
        &registry,
        &CancelToken::new(),
    )
    .err()
    .expect("a missing program fails the launch");
    assert!(err.to_string().contains("missing"), "{err}");
    assert_eq!(registry.live(), 0);
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn standard_locations_skip_relative_path_entries() {
    let locations = dnstwist::testing::standard_locations();
    assert!(!locations.is_empty());
    for p in &locations {
        assert!(p.is_absolute(), "{p:?}");
    }
}

#[test]
fn unparsable_reply_fails_the_call_at_once() {
    // A fake Chrome that answers the first command with a reply serde_json
    // rejects (a lone surrogate), then stays alive with the pipe open.
    let dir = scratch("unparsable");
    let fake = dir.join("chrome");
    write_script(
        &fake,
        "#!/bin/sh\nhead -c 1 <&3 >/dev/null\nprintf '{\"id\":1,\"result\":{\"v\":\"\\\\ud800\"}}\\000' >&4\nexec sleep 60\n",
    );
    let registry = BrowserRegistry::default();
    let start = Instant::now();
    let err = Browser::launch(&config(fake, None), &registry, &CancelToken::new())
        .err()
        .expect("an invalid reply fails the launch");
    assert!(
        start.elapsed() < Duration::from_secs(5),
        "{:?}",
        start.elapsed()
    );
    assert!(
        err.to_string().contains("invalid DevTools message"),
        "{err}"
    );
    assert_eq!(registry.live(), 0);
    fs::remove_dir_all(&dir).unwrap();
}

// ---------------------------------------------------------------- Chrome

#[test]
fn page_is_off_the_record() {
    // R15: the attached tab is in --incognito's off-the-record context,
    // not Chrome's default context, as chromedriver's tab is.
    let Some(chrome) = chrome() else { return };
    let registry = BrowserRegistry::default();
    let mut b = launch(&config(chrome, None), &registry);
    let cancel = CancelToken::new();
    let target = b.target_id().to_string();
    let info = b
        .call_browser("Target.getTargetInfo", json!({"targetId": target}), &cancel)
        .unwrap();
    let contexts = b
        .call_browser("Target.getBrowserContexts", json!({}), &cancel)
        .unwrap();
    let ours = info["targetInfo"]["browserContextId"].as_str().unwrap();
    let default = contexts["defaultBrowserContextId"].as_str().unwrap();
    assert_ne!(ours, default, "the page is in the default context");
    assert_eq!(info["targetInfo"]["type"], "page");
}

#[test]
fn command_line_matches_upstream() {
    let Some(chrome) = chrome() else { return };
    let registry = BrowserRegistry::default();
    let mut b = launch(&config(chrome, None), &registry);
    let line = command_line(&mut b);
    // chrome://version joins argv with spaces; the program path may hold
    // spaces, the switches do not.
    let at = line.find(" --").expect("switches");
    let tokens: Vec<String> = line[at + 1..].split(' ').map(str::to_string).collect();

    let want: Vec<String> = strings(&recording()["webdriver_arguments"])
        .into_iter()
        .chain(recorded_switches())
        .chain([
            "--remote-debugging-pipe".to_string(),
            format!("--user-data-dir={}", b.profile_dir().display()),
            "about:blank".to_string(),
        ])
        .collect();
    assert_subsequence(&tokens, &want);
    for banned in ["--enable-automation", "--remote-debugging-port"] {
        assert!(
            !tokens.iter().any(|t| t.starts_with(banned)),
            "{banned} in {tokens:#?}"
        );
    }
}

#[test]
fn useragent_override_applies() {
    let Some(chrome) = chrome() else { return };
    let registry = BrowserRegistry::default();
    let mut b = launch(
        &config(chrome.clone(), Some("dnstwist-test/1.0")),
        &registry,
    );
    assert_eq!(evaluate(&mut b, "navigator.userAgent"), "dnstwist-test/1.0");
    drop(b);

    // None or empty: Chrome's own, with `Headless` removed (L478-480).
    for ua in [None, Some("")] {
        let mut b = launch(&config(chrome.clone(), ua), &registry);
        let agent = evaluate(&mut b, "navigator.userAgent");
        let agent = agent.as_str().unwrap();
        assert!(agent.contains(" Chrome/"), "{agent}");
        assert!(!agent.contains("Headless"), "{agent}");
    }
}

#[test]
fn drop_kills_process_group_and_removes_profile() {
    let Some(chrome) = chrome() else { return };
    let registry = BrowserRegistry::default();
    let b = launch(&config(chrome, None), &registry);
    let (pid, profile) = (b.pid(), b.profile_dir().to_path_buf());
    let meta = fs::metadata(&profile).unwrap();
    assert!(meta.is_dir());
    assert_eq!(meta.permissions().mode() & 0o777, 0o700);
    let name = profile.file_name().unwrap().to_str().unwrap();
    assert!(name.starts_with("dnstwist-chrome-"), "{name}");
    assert!(profile.starts_with(std::env::temp_dir()), "{profile:?}");
    assert_eq!(registry.live(), 1);
    // Chrome is the leader of its own process group.
    killpg(Pid::from_raw(pid as i32), None).expect("the group exists");

    drop(b);
    assert!(!profile.exists(), "{profile:?} left behind");
    assert_eq!(registry.live(), 0);
    assert_group_gone(pid);
}

#[test]
fn registry_kill_all_from_another_thread() {
    let Some(chrome) = chrome() else { return };
    let registry = BrowserRegistry::default();
    let cfg = config(chrome, None);
    let mut browsers = vec![launch(&cfg, &registry), launch(&cfg, &registry)];
    let seen: Vec<(u32, PathBuf)> = browsers
        .iter()
        .map(|b| (b.pid(), b.profile_dir().to_path_buf()))
        .collect();
    assert_eq!(registry.live(), 2);

    let r = registry.clone();
    thread::spawn(move || r.kill_all()).join().unwrap();
    assert_eq!(registry.live(), 0);
    for (pid, profile) in &seen {
        assert!(!profile.exists(), "{profile:?} left behind");
        assert_group_gone(*pid);
    }
    for b in &mut browsers {
        assert!(!b.is_alive());
        assert!(
            b.call(
                "Runtime.evaluate",
                json!({"expression": "1"}),
                &CancelToken::new()
            )
            .is_err()
        );
    }
    // The registry is closed: a launch after kill_all fails at once.
    let err = Browser::launch(&cfg, &registry, &CancelToken::new())
        .err()
        .expect("no launch after kill_all");
    assert!(!err.to_string().is_empty());
    assert_eq!(registry.live(), 0);
    // Dropping the dead browsers is a no-op (no reaped group is signalled).
    drop(browsers);
    registry.kill_all();
}

#[test]
fn crashed_browser_reports_dead() {
    let Some(chrome) = chrome() else { return };
    let registry = BrowserRegistry::default();
    let mut b = launch(&config(chrome, None), &registry);
    assert!(b.is_alive());
    let (pid, profile) = (b.pid(), b.profile_dir().to_path_buf());
    kill(Pid::from_raw(pid as i32), Signal::SIGKILL).unwrap();
    assert!(!b.is_alive());
    let err = b
        .call(
            "Runtime.evaluate",
            json!({"expression": "1"}),
            &CancelToken::new(),
        )
        .unwrap_err();
    assert!(!err.to_string().is_empty());
    drop(b);
    assert!(!profile.exists());
    assert_group_gone(pid);
}

#[test]
fn cancel_within_200ms() {
    let Some(chrome) = chrome() else { return };
    let registry = BrowserRegistry::default();
    let mut b = launch(&config(chrome, None), &registry);
    let cancel = CancelToken::new();
    let at: Arc<Mutex<Option<Instant>>> = Arc::default();
    let (c, a) = (cancel.clone(), at.clone());
    let canceller = thread::spawn(move || {
        thread::sleep(Duration::from_millis(300));
        *a.lock().unwrap() = Some(Instant::now());
        c.cancel();
    });
    // A promise that never settles: the call waits until cancelled.
    let err = b
        .call(
            "Runtime.evaluate",
            json!({"expression": "new Promise(() => {})", "awaitPromise": true}),
            &cancel,
        )
        .unwrap_err();
    let ended = Instant::now();
    canceller.join().unwrap();
    let cancelled_at = at.lock().unwrap().expect("cancelled");
    assert!(
        ended.duration_since(cancelled_at) < Duration::from_millis(200),
        "{:?} after cancel: {err}",
        ended.duration_since(cancelled_at)
    );
    // A cancelled browser is dropped (killed), not closed.
    drop(b);
    assert_eq!(registry.live(), 0);
}

#[test]
fn close_is_graceful() {
    let Some(chrome) = chrome() else { return };
    let registry = BrowserRegistry::default();
    let b = launch(&config(chrome, None), &registry);
    let (pid, profile) = (b.pid(), b.profile_dir().to_path_buf());
    let start = Instant::now();
    b.close();
    assert!(start.elapsed() < Duration::from_secs(3));
    assert!(!profile.exists());
    assert_eq!(registry.live(), 0);
    assert_group_gone(pid);
}
