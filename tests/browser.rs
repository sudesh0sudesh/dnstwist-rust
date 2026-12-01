//! Headless Chrome over the DevTools pipe (deviation 23): the command line
//! against the one chromedriver gave upstream's `HeadlessBrowser`
//! (recorded by `tools/reference/chrome_switches.py`), the user agent
//! override, and the process lifecycle (process group, profile directory,
//! registry, crash, cancel).
//!
//! The tests that start Chrome run only when `DNSTWIST_RUST_CHROME_TESTS=1`
//! (otherwise they print `skipped: DNSTWIST_RUST_CHROME_TESTS not set` and
//! pass). Navigation (`get`, `screenshot`) loads pages only from local fakes
//! on 127.0.0.1, through a [`GuardProxy`] whose `connect_map` routes the
//! test hosts to them: no network.

mod support;

use dnstwist::testing::{
    Browser, BrowserConfig, BrowserRegistry, CHROMEDRIVER_SWITCHES, CancelToken, GuardProxy,
    Proxies, TestHooks, WEBDRIVER_ARGUMENTS, chrome_arguments, find_chrome, find_chrome_among,
    phash_from_bits, tunables_from_lookup,
};
use dnstwist::{
    Options, PHash, PageReferences, Permutation, ScanCallbacks, ScanOptions, Scanner, Url,
    phash_reference, phash_reference_debug, probe_browser, run,
};
use nix::errno::Errno;
use nix::sys::signal::{Signal, kill, killpg};
use nix::unistd::Pid;
use serde_json::{Value, json};
use std::collections::HashMap;
use std::fs;
use std::io::ErrorKind;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};
use support::fakes::{
    DnsEntry, DnsTable, Endpoint, FakeDns, FakeEndpoint, FakeHttp, HttpReply, Rr, ScriptedTcp,
    Stopper, http_response, read_http_request,
};
use support::golden;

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
        refusals: None,
    }
}

fn launch(cfg: &BrowserConfig, registry: &BrowserRegistry) -> Browser {
    Browser::launch(cfg, registry, &CancelToken::new()).expect("Chrome launches")
}

fn recording() -> Value {
    golden::json(&golden::dir("phash").join("chromedriver_command_line.json"))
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
    // a fallback to the standard locations (Plan 3 ruling R16).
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
    // Plan 3 ruling R15: the attached tab is in --incognito's off-the-record context,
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

/// Whether `name` is Chrome's process-singleton directory
/// (`com.google.Chrome.XXXXXX` on macOS, `org.chromium.Chromium.XXXXXX` on
/// Linux), which Chrome makes in its temporary directory.
fn is_singleton_dir(name: &str) -> bool {
    ["com.google.Chrome.", "org.chromium.Chromium."]
        .iter()
        .any(|p| name.starts_with(p) || name.strip_prefix('.').is_some_and(|n| n.starts_with(p)))
}

/// The singleton directories in `dir`.
fn singleton_dirs(dir: &Path) -> std::collections::BTreeSet<String> {
    fs::read_dir(dir)
        .map(|entries| {
            entries
                .flatten()
                .filter_map(|e| e.file_name().into_string().ok())
                .filter(|n| is_singleton_dir(n))
                .collect()
        })
        .unwrap_or_default()
}

/// Chrome's temporary directory is its own (`TMPDIR`, `TMP`, `TEMP`): the
/// profile's `tmp`, or a short one in `/tmp` ([`assert_temp_dir`]). So
/// the singleton directory a killed Chrome leaves goes with the browser,
/// not into the system temporary directory, where it piled up (one per
/// killed Chrome).
#[test]
fn killed_chrome_leaves_nothing_in_the_temp_dir() {
    let Some(chrome) = chrome() else { return };
    let temp = std::env::temp_dir();
    let before = singleton_dirs(&temp);
    let registry = BrowserRegistry::default();
    let mut fallback = false;
    for _ in 0..2 {
        let b = launch(&config(chrome.clone(), None), &registry);
        let profile = b.profile_dir().to_path_buf();
        let Some(tmp) = b.temp_dir().map(Path::to_path_buf) else {
            assert_system_temp_fallback(&profile);
            fallback = true;
            drop(b);
            assert!(!profile.exists(), "{profile:?} left behind");
            continue;
        };
        assert_temp_dir(&tmp, &profile);
        let inside = singleton_dirs(&tmp);
        println!("in {}: {inside:?}", tmp.display());
        assert!(!inside.is_empty(), "Chrome did not use {tmp:?}");
        drop(b);
        assert!(!profile.exists(), "{profile:?} left behind");
        assert!(!tmp.exists(), "{tmp:?} left behind");
    }
    let after = singleton_dirs(&temp);
    let new: Vec<_> = after.difference(&before).collect();
    if fallback {
        // Documented: Chrome leaves its singleton directory there.
        println!(
            "system temporary directory kept; left in {}: {new:?}",
            temp.display()
        );
    } else {
        assert!(new.is_empty(), "left in {}: {new:?}", temp.display());
    }
}

/// Checks that a browser with this profile may keep the system temporary
/// directory (`temp_dir` is `None`): only on Linux, when the path of
/// Chrome's singleton socket would be too long in the profile's `tmp` and
/// `/tmp` is not a safe parent for a short one (another user could
/// replace a directory of ours in it).
fn assert_system_temp_fallback(profile: &Path) {
    use std::os::unix::fs::MetadataExt;
    assert_eq!(
        std::env::consts::OS,
        "linux",
        "no temporary directory of its own"
    );
    let in_profile = profile.join("tmp");
    assert!(
        in_profile.as_os_str().len() > 62,
        "{in_profile:?} is short enough"
    );
    let meta = fs::metadata("/tmp").expect("/tmp");
    let owner_ok = meta.uid() == 0 || meta.uid() == nix::unistd::Uid::effective().as_raw();
    let mode_ok = meta.mode() & 0o022 == 0 || meta.mode() & 0o1000 != 0;
    assert!(
        !(meta.is_dir() && owner_ok && mode_ok),
        "/tmp is a safe parent, mode {:o}, owner {}",
        meta.mode(),
        meta.uid()
    );
    println!(
        "{}: the system temporary directory (fallback)",
        profile.display()
    );
}

/// Checks the temporary directory of a browser with this profile: mode
/// 0700, and the profile's `tmp` unless (on Linux) the path of Chrome's
/// singleton socket would be too long there; then a directory with a
/// random name directly in `/tmp`.
fn assert_temp_dir(tmp: &Path, profile: &Path) {
    let meta = fs::symlink_metadata(tmp).unwrap();
    assert!(meta.is_dir(), "{tmp:?}");
    assert_eq!(meta.permissions().mode() & 0o777, 0o700, "{tmp:?}");
    let in_profile = profile.join("tmp");
    if cfg!(target_os = "macos") || in_profile.as_os_str().len() <= 62 {
        assert_eq!(tmp, in_profile);
        return;
    }
    assert_eq!(tmp.parent(), Some(Path::new("/tmp")));
    let name = tmp.file_name().unwrap().to_str().unwrap();
    let hex = name.strip_prefix("dnstwist-chrome-").expect(name);
    assert!(hex.len() == 16 && hex.bytes().all(|b| b.is_ascii_hexdigit()));
    assert_ne!(Some(tmp.file_name()), Some(profile.file_name()));
}

/// Set in the test binary that [`with_long_tmpdir`] runs.
const LONG_TMPDIR: &str = "DNSTWIST_RUST_LONG_TMPDIR";

/// Runs `test` alone in another process whose `TMPDIR` is a new directory
/// with a path of more than 25 bytes, in `/tmp`, and checks that nothing
/// is left in it. The path is short enough for Chrome on macOS.
fn with_long_tmpdir(test: &str, tag: &str) {
    // mkdtemp: a random name, made with mode 0700 (never one that exists).
    let long =
        nix::unistd::mkdtemp(format!("/tmp/dnstwist-test-long-tmpdir-{tag}-XXXXXX").as_str())
            .expect("mkdtemp");
    let _cleanup = Cleanup(long.clone());
    assert!(long.as_os_str().len() > 25);
    let out = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", test, "--nocapture"])
        .env("TMPDIR", &long)
        .env(LONG_TMPDIR, "1")
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    println!("{stdout}");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{stdout}{stderr}");
    assert!(stdout.contains("1 passed"), "{stdout}");
    let left: Vec<_> = fs::read_dir(&long).unwrap().flatten().collect();
    assert!(left.is_empty(), "{left:?}");
}

/// [`killed_chrome_leaves_nothing_in_the_temp_dir`] with a long `TMPDIR`.
#[test]
fn killed_chrome_leaves_nothing_with_a_long_tmpdir() {
    if chrome().is_some() {
        with_long_tmpdir("killed_chrome_leaves_nothing_in_the_temp_dir", "chrome");
    }
}

/// Without Chrome: with a long `TMPDIR`, the temporary directory Chrome
/// gets is private, and is removed after a drop, `kill_all` and a launch
/// that fails.
#[test]
fn long_tmpdir_is_private_and_removed() {
    if std::env::var_os(LONG_TMPDIR).is_none() {
        return with_long_tmpdir("long_tmpdir_is_private_and_removed", "script");
    }
    let dir = scratch("long");
    let _cleanup = Cleanup(dir.clone());
    let inner = scripted_chrome(&dir);
    let seen = dir.join("tmpdirs");
    let log = format!("#!/bin/sh\necho \"$TMPDIR\" >> '{}'\n", seen.display());
    let works = dir.join("works");
    write_script(&works, &format!("{log}exec '{}' \"$@\"\n", inner.display()));
    let fails = dir.join("fails");
    write_script(&fails, &format!("{log}exit 1\n"));
    let last_seen = || {
        let text = fs::read_to_string(&seen).unwrap();
        PathBuf::from(text.lines().last().unwrap())
    };
    for kill_all in [false, true] {
        let registry = BrowserRegistry::default();
        let b = launch(&config(works.clone(), Some("ua")), &registry);
        let (tmp, profile) = (last_seen(), b.profile_dir().to_path_buf());
        println!("TMPDIR of Chrome: {}", tmp.display());
        assert_eq!(b.temp_dir(), Some(tmp.as_path()));
        assert_temp_dir(&tmp, &profile);
        if kill_all {
            registry.kill_all();
        } else {
            drop(b);
        }
        assert!(!tmp.exists(), "{tmp:?}, kill_all {kill_all}");
        assert!(!profile.exists(), "{profile:?}, kill_all {kill_all}");
    }
    let registry = BrowserRegistry::default();
    let launched = Browser::launch(&config(fails, None), &registry, &CancelToken::new());
    assert!(launched.is_err());
    let tmp = last_seen();
    assert!(!tmp.exists(), "{tmp:?} after a failed launch");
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

/// The pids of the `--type=renderer` processes in the process group
/// `pgid`.
fn renderers(pgid: u32) -> Vec<i32> {
    let out = std::process::Command::new("ps")
        .args(["-A", "-o", "pid=,pgid=,args="])
        .output()
        .expect("ps runs");
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(|l| {
            let mut f = l.split_whitespace();
            let pid: i32 = f.next()?.parse().ok()?;
            let group: u32 = f.next()?.parse().ok()?;
            let renderer = f.any(|a| a == "--type=renderer");
            (group == pgid && renderer).then_some(pid)
        })
        .collect()
}

/// Final review M4: a renderer crash between two rows is the earlier
/// page's; the next `get` navigates in a new renderer and succeeds,
/// instead of failing on the queued crash event.
#[test]
fn renderer_crash_does_not_fail_the_next_page() {
    let Some(chrome) = chrome() else { return };
    let registry = BrowserRegistry::default();
    let mut b = launch(&config(chrome, None), &registry);
    let c = CancelToken::new();
    b.get("data:text/html,<p>first</p>", &c).expect("first get");
    b.screenshot(&c).expect("first screenshot");
    let killed = renderers(b.pid());
    assert!(!killed.is_empty(), "no renderer found");
    for pid in &killed {
        let _ = kill(Pid::from_raw(*pid), Signal::SIGKILL);
    }
    thread::sleep(Duration::from_secs(1));
    assert!(b.is_alive());
    b.get("data:text/html,<p>second</p>", &c)
        .expect("the next get after the crash");
    let png = b.screenshot(&c).expect("the next screenshot");
    assert_eq!(&png[..8], b"\x89PNG\r\n\x1a\n");
    assert_eq!(evaluate(&mut b, "document.body.innerText"), "second");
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
    assert!(
        start.elapsed() < Duration::from_secs(5),
        "{:?}",
        start.elapsed()
    );
    assert!(!profile.exists());
    assert_eq!(registry.live(), 0);
    assert_group_gone(pid);
}

// ------------------------------------------------------------ navigation

/// A 1x1 transparent GIF.
const GIF: &[u8] = b"GIF89a\x01\x00\x01\x00\x80\x00\x00\x00\x00\x00\xff\xff\xff!\xf9\x04\x01\x00\x00\x00\x00,\x00\x00\x00\x00\x01\x00\x01\x00\x00\x02\x02D\x01\x00;";

fn html(body: &str) -> HttpReply {
    HttpReply::Bytes(http_response(200, "OK", "text/html", body.as_bytes()))
}

/// The page fake, `http://page.test/`:
/// - `/` and `/fast`: a page with no subresources;
/// - `/img?ms=N`: a GIF after `N` ms;
/// - `/slowimg?ms=N`: a page whose load waits for `/img?ms=N`;
/// - `/frames?ms=N`: a page with an iframe (`/fast`, which loads at once)
///   and an image that takes `N` ms, so the iframe's `load` comes first;
/// - `/script-redirect`: `location.replace('/fast')` in its head, so the
///   new document commits before the first one's load;
/// - `/meta-redirect`: a meta refresh to `/fast` after 0 s;
/// - `/parity-meta`: tools/phash_compare.py's `/meta` page, a meta refresh
///   to `/text` after 0 s, which Chrome may start only after the page's
///   own load; `/text` is its target;
/// - `/meta-later`: a meta refresh to `/text` after 1 s;
/// - `/onload-redirect` and `/timeout-redirect`: `location.href` set in
///   `onload`, directly or in a 0 ms timer;
/// - with the query `held`, `/parity-meta`, `/onload-redirect` and
///   `/timeout-redirect` go to `/slowimg?ms=500` instead (a page B whose
///   load is held by a 500 ms image);
/// - `/onload-replace`: `location.replace('/slowimg?ms=500')` run
///   synchronously in `onload`;
/// - `/chain`: `location.href = '/chain-b'` in a 0 ms timer started in
///   `onload`; `/chain-b` runs `location.replace('/held')` in its head;
/// - `/held`: a page whose load never comes (its image is `/silent`);
/// - `/e404-empty` and `/e500-empty`: an error status with an empty body
///   (`net::ERR_HTTP_RESPONSE_CODE_FAILURE` in Chrome);
/// - `/e204` and `/dl`: a 204 and an attachment (`net::ERR_ABORTED`);
/// - `/dl-named?name=F`: an attachment named `F`;
/// - `/empty`: the connection closed without a response
///   (`net::ERR_EMPTY_RESPONSE`);
/// - `/nonhttp`: a reply that is not HTTP (an SSH banner), then the close
///   (`net::ERR_INVALID_HTTP_RESPONSE` on a port other than 80);
/// - `/drip`: a head promising 1 MB, then one byte every 100 ms;
/// - `/silent`: no response at all;
/// - `/anim-fade`, `/anim-infinite`, `/anim-long`, `/anim-hostile`,
///   `/anim-busy`: pages for the animation settle wait ([`anim_page`]).
fn page_server() -> FakeHttp {
    FakeHttp::start(|r| {
        let (path, query) = r.target.split_once('?').unwrap_or((&r.target, ""));
        let ms: u64 = query
            .strip_prefix("ms=")
            .and_then(|v| v.parse().ok())
            .unwrap_or(0);
        // Where the redirect pages go: `/text`, or with `?held` a page
        // whose load is held by a 500 ms image.
        let to = if query == "held" {
            "/slowimg?ms=500"
        } else {
            "/text"
        };
        match path {
            "/" | "/fast" => html("<html><body>fast page</body></html>"),
            "/img" => {
                thread::sleep(Duration::from_millis(ms));
                HttpReply::Bytes(http_response(200, "OK", "image/gif", GIF))
            }
            "/slowimg" => html(&format!(
                "<html><body>slow image<img src=\"/img?ms={ms}\"></body></html>"
            )),
            "/frames" => html(&format!(
                "<html><body>frames<iframe src=\"/fast\"></iframe>\
                 <img src=\"/img?ms={ms}\"></body></html>"
            )),
            "/script-redirect" => html(
                "<html><head><script>location.replace('/fast')</script></head>\
                 <body>first page</body></html>",
            ),
            // The page from tools/phash_compare.py, verbatim, and its target.
            "/parity-meta" => html(&format!(
                "<html><head><meta http-equiv='refresh' content='0;url={to}'>\
                 </head><body>meta</body></html>"
            )),
            "/text" => html("<html><body><h1>Hello</h1><p>Plain text page.</p></body></html>"),
            "/meta-later" => html(
                "<html><head><meta http-equiv='refresh' content='1;url=/text'>\
                 </head><body>meta later</body></html>",
            ),
            "/onload-redirect" => html(&format!(
                "<html><body onload=\"location.href='{to}'\">onload</body></html>"
            )),
            "/timeout-redirect" => html(&format!(
                "<html><body onload=\"setTimeout(function(){{location.href='{to}'}},0)\">\
                 timeout</body></html>"
            )),
            "/onload-replace" => html(
                "<html><body onload=\"location.replace('/slowimg?ms=500')\">\
                 onload replace</body></html>",
            ),
            "/chain" => html(
                "<html><body onload=\"setTimeout(function(){location.href='/chain-b'},0)\">\
                 chain</body></html>",
            ),
            "/chain-b" => html(
                "<html><head><script>location.replace('/held')</script></head>\
                 <body>chain b</body></html>",
            ),
            "/held" => html("<html><body>held<img src=\"/silent\"></body></html>"),
            "/meta-redirect" => html(
                "<html><head><meta http-equiv=\"refresh\" content=\"0;url=/fast\"></head>\
                 <body>first page</body></html>",
            ),
            "/e404-empty" => HttpReply::Bytes(http_response(404, "Not Found", "text/html", b"")),
            "/e500-empty" => HttpReply::Bytes(http_response(
                500,
                "Internal Server Error",
                "text/html",
                b"",
            )),
            "/e204" => HttpReply::Bytes(b"HTTP/1.1 204 No Content\r\nconnection: close\r\n\r\n".to_vec()),
            "/dl" => HttpReply::Bytes(
                b"HTTP/1.1 200 OK\r\ncontent-type: application/octet-stream\r\n\
                  content-disposition: attachment; filename=x.bin\r\n\
                  content-length: 10\r\nconnection: close\r\n\r\nnot a page"
                    .to_vec(),
            ),
            "/dl-named" => HttpReply::Bytes(
                format!(
                    "HTTP/1.1 200 OK\r\ncontent-type: application/octet-stream\r\n\
                     content-disposition: attachment; filename={}\r\n\
                     content-length: 10\r\nconnection: close\r\n\r\nnot a page",
                    query.strip_prefix("name=").unwrap_or("x.bin")
                )
                .into_bytes(),
            ),
            "/empty" => HttpReply::Bytes(Vec::new()),
            "/nonhttp" => HttpReply::Bytes(NON_HTTP.to_vec()),
            "/drip" => HttpReply::Drip {
                head: b"HTTP/1.1 200 OK\r\ncontent-type: text/html\r\ncontent-length: 1000000\r\n\r\n<html><body>drip"
                    .to_vec(),
                every: Duration::from_millis(100),
            },
            "/silent" => HttpReply::Silent,
            "/anim-fade" => html(&anim_page(
                "@keyframes f{from{opacity:0}to{opacity:1}}\
                 #b{animation:f 300ms linear forwards}",
                "",
            )),
            "/anim-infinite" => html(&anim_page(
                "@keyframes f{from{opacity:0}to{opacity:1}}\
                 #b{animation:f 400ms linear infinite alternate}",
                "",
            )),
            "/anim-long" => html(&anim_page(
                "@keyframes f{from{opacity:0}to{opacity:1}}\
                 #b{animation:f 10s linear forwards}",
                "",
            )),
            // The page's own world breaks every API the wait uses, and a
            // 300 ms fade runs: the wait (in an isolated world) still
            // sees the fade and ends after it.
            "/anim-hostile" => html(&anim_page(
                "@keyframes f{from{opacity:0}to{opacity:1}}\
                 #b{animation:f 300ms linear forwards}",
                "Document.prototype.getAnimations=function(){while(true){}};\
                 document.getAnimations=Document.prototype.getAnimations;\
                 window.Promise=undefined;window.setTimeout=function(){};\
                 window.requestAnimationFrame=function(){};",
            )),
            // A main thread busy for 8 s from just after the load.
            "/anim-busy" => html(&anim_page(
                "",
                "addEventListener('load',function(){setTimeout(function(){\
                 var t=Date.now();while(Date.now()-t<8000){}},0)});",
            )),
            _ => HttpReply::Bytes(http_response(404, "Not Found", "text/html", b"no")),
        }
    })
}

/// `/nonhttp`'s reply.
const NON_HTTP: &[u8] = b"SSH-2.0-OpenSSH_9.6\r\nProtocol mismatch.\n";

/// The guard with `hooks`, as the scanner starts it.
fn guard_with(proxies: Proxies, hooks: TestHooks) -> GuardProxy {
    GuardProxy::start(Arc::new(proxies), hooks, Duration::from_secs(5)).expect("guard starts")
}

/// A guard routing `page.test:80` to `web`.
fn page_guard(web: &FakeHttp) -> GuardProxy {
    guard_with(
        Proxies::default(),
        TestHooks {
            connect_map: Some(vec![(("page.test".to_string(), 80), web.addr)]),
            ..TestHooks::default()
        },
    )
}

fn guarded(chrome: PathBuf, guard: &GuardProxy, pageload: Duration) -> BrowserConfig {
    BrowserConfig {
        pageload_timeout: pageload,
        guard: Some(guard.addr()),
        refusals: Some(guard.refusals()),
        ..config(chrome, None)
    }
}

/// `get` with a fresh cancel token.
fn get(b: &mut Browser, url: &str) -> Result<(), String> {
    b.get(url, &CancelToken::new()).map_err(|e| e.to_string())
}

/// A loopback listener that must never be connected to.
struct Untouched(TcpListener);

impl Untouched {
    fn bind() -> Untouched {
        let l = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        l.set_nonblocking(true).unwrap();
        Untouched(l)
    }

    fn port(&self) -> u16 {
        self.0.local_addr().unwrap().port()
    }

    fn assert_untouched(&self) {
        match self.0.accept() {
            Err(e) if e.kind() == ErrorKind::WouldBlock => {}
            other => panic!("a refused target got a connection: {other:?}"),
        }
    }
}

/// What the page shows: its URL, readiness and text.
fn page_state(b: &mut Browser) -> Value {
    evaluate(
        b,
        "({href: location.href, ready: document.readyState, \
          text: document.body ? document.body.innerText : ''})",
    )
}

/// [`page_state`] once the document's `readyState` is `complete`, polled
/// until `limit`; the last state when it never is (the caller's
/// assertions then report it).
fn loaded_page_state(b: &mut Browser, limit: Duration) -> Value {
    let deadline = Instant::now() + limit;
    loop {
        let state = page_state(b);
        if state["ready"] == "complete" || Instant::now() >= deadline {
            return state;
        }
        thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn useragent_reaches_server() {
    let Some(chrome) = chrome() else { return };
    let web = page_server();
    let g = page_guard(&web);
    let registry = BrowserRegistry::default();
    let cfg = BrowserConfig {
        useragent: Some("dnstwist-test/8.0 (navigation)".to_string()),
        ..guarded(chrome, &g, Duration::from_secs(12))
    };
    let mut b = launch(&cfg, &registry);
    get(&mut b, "http://page.test/").expect("get");
    let first = web
        .requests()
        .into_iter()
        .find(|r| r.target == "/")
        .expect("the page was requested");
    assert_eq!(
        first.header("user-agent"),
        Some("dnstwist-test/8.0 (navigation)")
    );
    assert_eq!(page_state(&mut b)["text"], "fast page");
}

#[test]
fn screenshot_is_1366x768_png() {
    let Some(chrome) = chrome() else { return };
    let web = page_server();
    let g = page_guard(&web);
    let registry = BrowserRegistry::default();
    let mut b = launch(&guarded(chrome, &g, Duration::from_secs(12)), &registry);
    get(&mut b, "http://page.test/").expect("get");
    let png = b.screenshot(&CancelToken::new()).expect("screenshot");
    assert_eq!(&png[..8], b"\x89PNG\r\n\x1a\n", "PNG signature");
    assert_eq!(&png[12..16], b"IHDR");
    let width = u32::from_be_bytes(png[16..20].try_into().unwrap());
    let height = u32::from_be_bytes(png[20..24].try_into().unwrap());
    // `--window-size=1366,768` sizes the window; the screenshot is the
    // viewport, 1366x681 in headless Chrome 158, the same PNG size
    // chromedriver 158 gives upstream (measured with its W3C screenshot
    // command and upstream's options).
    let sizes = evaluate(&mut b, "[outerWidth, outerHeight, innerWidth, innerHeight]");
    assert_eq!(sizes[0], 1366, "{sizes}");
    assert_eq!(sizes[1], 768, "{sizes}");
    assert_eq!((width, height), (1366, 681));
    assert_eq!(json!([width, height]), json!([sizes[2], sizes[3]]));
}

#[test]
fn net_error_fails_get() {
    let Some(chrome) = chrome() else { return };
    // A port with nothing listening.
    let closed = {
        let l = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        l.local_addr().unwrap()
    };
    let registry = BrowserRegistry::default();

    // Directly (no guard): Chrome's own connection error.
    let mut b = launch(&config(chrome.clone(), None), &registry);
    let err = get(&mut b, &format!("http://{closed}/")).unwrap_err();
    assert_eq!(err, "net::ERR_CONNECTION_REFUSED");

    // Through the guard: the guard cannot connect, so it closes Chrome's
    // request without a response.
    let g = guard_with(
        Proxies::default(),
        TestHooks {
            connect_map: Some(vec![(("down.test".to_string(), 80), closed)]),
            ..TestHooks::default()
        },
    );
    let mut b = launch(&guarded(chrome, &g, Duration::from_secs(12)), &registry);
    let started = Instant::now();
    let err = get(&mut b, "http://down.test/").unwrap_err();
    println!("through the guard: {err}");
    assert!(err.starts_with("net::ERR_"), "{err}");
    assert!(started.elapsed() < Duration::from_secs(5));
}

/// Review Focus 2: a private target refused by the guard is a navigation
/// error in Chrome, for `http` (closed without a response) and `https`
/// (`CONNECT` answered 502), and nothing of it renders.
#[test]
fn guard_refusal_is_a_navigation_error() {
    let Some(chrome) = chrome() else { return };
    let private = Untouched::bind();
    let port = private.port();
    let g = guard_with(
        Proxies::default(),
        TestHooks {
            resolve_map: Some(vec![(
                "private.test".to_string(),
                vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
            )]),
            ..TestHooks::default()
        },
    );
    let registry = BrowserRegistry::default();
    let mut b = launch(&guarded(chrome, &g, Duration::from_secs(12)), &registry);
    for url in [
        format!("http://private.test:{port}/"),
        format!("https://private.test:{port}/"),
        "http://private.test/".to_string(),
    ] {
        let started = Instant::now();
        let err = get(&mut b, &url).unwrap_err();
        let state = page_state(&mut b);
        println!("{url}: {err}; page {state}");
        assert!(err.starts_with("net::ERR_"), "{url}: {err}");
        assert!(started.elapsed() < Duration::from_secs(5), "{url}");
        // Chrome shows its own error page, never content from the target.
        assert_ne!(state["href"], url.as_str(), "{url}: {state}");
    }
    private.assert_untouched();
}

/// Final review M1 (deviation 23): the navigation errors chromedriver 158
/// still renders and the guard never causes are no failure. An error
/// status with an empty body (`net::ERR_HTTP_RESPONSE_CODE_FAILURE`)
/// waits for Chrome's error document; a 204 or a download
/// (`net::ERR_ABORTED`) returns at once with the page shown before. A
/// closed connection (`net::ERR_EMPTY_RESPONSE`, as a guard refusal looks)
/// still fails.
#[test]
fn rendered_navigation_errors() {
    let Some(chrome) = chrome() else { return };
    let web = page_server();
    let g = page_guard(&web);
    let registry = BrowserRegistry::default();
    let mut b = launch(&guarded(chrome, &g, Duration::from_secs(12)), &registry);
    let png_ok = |b: &mut Browser, what: &str| {
        let png = b
            .screenshot(&CancelToken::new())
            .unwrap_or_else(|e| panic!("{what}: {e}"));
        assert_eq!(&png[..8], b"\x89PNG\r\n\x1a\n", "{what}");
    };
    get(&mut b, "http://page.test/fast").expect("get");
    for aborted in ["/e204", "/dl"] {
        let url = format!("http://page.test{aborted}");
        let started = Instant::now();
        get(&mut b, &url).unwrap_or_else(|e| panic!("{url}: {e}"));
        let elapsed = started.elapsed();
        let state = page_state(&mut b);
        println!("{url}: Ok after {elapsed:?}; page {state}");
        assert!(elapsed < Duration::from_secs(2), "{url}: {elapsed:?}");
        assert_eq!(state["href"], "http://page.test/fast", "{url}: {state}");
        assert_eq!(state["text"], "fast page", "{url}: {state}");
        png_ok(&mut b, &url);
    }
    for failure in ["/e404-empty", "/e500-empty"] {
        let url = format!("http://page.test{failure}");
        let started = Instant::now();
        get(&mut b, &url).unwrap_or_else(|e| panic!("{url}: {e}"));
        let elapsed = started.elapsed();
        let state = page_state(&mut b);
        println!("{url}: Ok after {elapsed:?}; page {state}");
        assert!(elapsed < Duration::from_secs(5), "{url}: {elapsed:?}");
        assert_eq!(state["ready"], "complete", "{url}: {state}");
        assert_ne!(state["text"], "fast page", "{url}: {state}");
        png_ok(&mut b, &url);
    }
    let started = Instant::now();
    let err = get(&mut b, "http://page.test/empty").unwrap_err();
    assert_eq!(err, "net::ERR_EMPTY_RESPONSE");
    assert!(started.elapsed() < Duration::from_secs(5));
}

/// Follow-up 2 (deviation 23): a reply that is not HTTP renders as under
/// upstream. On a port other than the scheme's default Chrome reports
/// `net::ERR_INVALID_HTTP_RESPONSE` and commits its error document, which
/// `get` waits for (directly and through the guard, which relays such a
/// reply verbatim); on port 80 Chrome reads it as an HTTP/0.9 body. A
/// target the guard refuses still fails.
#[test]
fn non_http_reply_renders() {
    let Some(chrome) = chrome() else { return };
    let web = page_server();
    let private = Untouched::bind();
    let g = guard_with(
        Proxies::default(),
        TestHooks {
            connect_map: Some(vec![
                (("page.test".to_string(), 80), web.addr),
                (("page.test".to_string(), 8080), web.addr),
            ]),
            resolve_map: Some(vec![(
                "private.test".to_string(),
                vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
            )]),
            ..TestHooks::default()
        },
    );
    let registry = BrowserRegistry::default();
    let mut direct = launch(&config(chrome.clone(), None), &registry);
    let mut guarded_b = launch(&guarded(chrome, &g, Duration::from_secs(12)), &registry);
    let shot = |b: &mut Browser, what: &str| {
        let png = b
            .screenshot(&CancelToken::new())
            .unwrap_or_else(|e| panic!("{what}: {e}"));
        assert_eq!(&png[..8], b"\x89PNG\r\n\x1a\n", "{what}");
    };

    // Chrome's error page, directly and through the guard.
    for (b, url) in [
        (&mut direct, format!("http://{}/nonhttp", web.addr)),
        (&mut guarded_b, "http://page.test:8080/nonhttp".to_string()),
    ] {
        let started = Instant::now();
        get(b, &url).unwrap_or_else(|e| panic!("{url}: {e}"));
        let elapsed = started.elapsed();
        let state = page_state(b);
        println!("{url}: Ok after {elapsed:?}; page {state}");
        assert!(elapsed < Duration::from_secs(5), "{url}: {elapsed:?}");
        assert_eq!(
            state["href"], "chrome-error://chromewebdata/",
            "{url}: {state}"
        );
        assert_eq!(state["ready"], "complete", "{url}: {state}");
        assert!(
            state["text"]
                .as_str()
                .unwrap()
                .contains("ERR_INVALID_HTTP_RESPONSE"),
            "{url}: {state}"
        );
        shot(b, &url);
    }

    // Port 80: the bytes are the page (HTTP/0.9).
    let url = "http://page.test/nonhttp";
    get(&mut guarded_b, url).unwrap_or_else(|e| panic!("{url}: {e}"));
    let state = page_state(&mut guarded_b);
    println!("{url}: page {state}");
    assert_eq!(state["href"], url, "{state}");
    assert!(
        state["text"]
            .as_str()
            .unwrap()
            .contains("SSH-2.0-OpenSSH_9.6"),
        "{state}"
    );
    shot(&mut guarded_b, url);

    // A refused target is still a navigation error, never rendered.
    for url in [
        format!("http://private.test:{}/", private.port()),
        "http://private.test/".to_string(),
    ] {
        let err = get(&mut guarded_b, &url).unwrap_err();
        println!("{url}: {err}");
        assert!(err.starts_with("net::ERR_"), "{url}: {err}");
        assert_ne!(err, "net::ERR_INVALID_HTTP_RESPONSE", "{url}");
    }
    private.assert_untouched();
}

/// Whether `name` is the download's file, or (`temporary`) Chrome's
/// temporary file for a download (`.com.google.Chrome.XXXXXX` on macOS,
/// `.org.chromium.Chromium.XXXXXX` on Linux), which it creates in the
/// download directory when a download starts. The profile has temporary
/// files of its own by those names, so it is searched for the first only.
fn is_download_file(name: &str, unique: &str, temporary: bool) -> bool {
    name.contains(unique)
        || name.ends_with(".crdownload")
        || (temporary
            && (name.starts_with(".com.google.Chrome.")
                || name.starts_with(".org.chromium.Chromium.")))
}

/// The download files (see `is_download_file`) modified at or after
/// `since`, with their sizes: in the user's folder `dir` at its top, or
/// through the whole `profile`. Older files (another program's) are
/// ignored.
fn download_files(
    dir: &Path,
    unique: &str,
    profile: bool,
    since: std::time::SystemTime,
    found: &mut Vec<(PathBuf, u64)>,
) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        if entry.file_type().is_ok_and(|t| t.is_dir()) {
            if profile {
                download_files(&entry.path(), unique, true, since, found);
            }
        } else if is_download_file(&entry.file_name().to_string_lossy(), unique, !profile) {
            let Ok(meta) = entry.metadata() else {
                continue;
            };
            if meta.modified().is_ok_and(|m| m >= since) {
                found.push((entry.path(), meta.len()));
            }
        }
    }
}

/// Deviation 23: downloads stay in the profile. A page served as an
/// attachment (`net::ERR_ABORTED`) still returns at once with the page
/// shown before and a screenshot, and nothing of it reaches the user's
/// Downloads folder (Chrome's default download directory in headless mode
/// on macOS and Linux) or is left in the profile. Headless Chrome 158
/// cancels the download, but first writes the bytes into a temporary file
/// in the download directory; with the default directory that file shows
/// up in `~/Downloads` while the download runs, which fails the test
/// (measured: without the profile's preference the watcher sees it).
#[test]
fn downloads_stay_in_the_profile() {
    let Some(chrome) = chrome() else { return };
    // Only files this test can have caused count (1 s of slack for
    // coarse timestamps).
    let since = std::time::SystemTime::now() - Duration::from_secs(1);
    let web = page_server();
    let g = page_guard(&web);
    let registry = BrowserRegistry::default();
    let mut b = launch(&guarded(chrome, &g, Duration::from_secs(12)), &registry);
    let downloads = PathBuf::from(std::env::var_os("HOME").expect("HOME")).join("Downloads");
    // (directory, whether it is the profile)
    let dirs = [
        (downloads.clone(), false),
        (b.profile_dir().to_path_buf(), true),
    ];
    let unique = format!("dnstwist-download-test-{}.bin", std::process::id());

    // Watches the user's folder while the download runs.
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let watcher = {
        let (unique, stop) = (unique.clone(), stop.clone());
        thread::spawn(move || {
            let mut seen = Vec::new();
            while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                download_files(&downloads, &unique, false, since, &mut seen);
                thread::sleep(Duration::from_millis(1));
            }
            seen.sort();
            seen.dedup();
            seen
        })
    };
    get(&mut b, "http://page.test/fast").expect("get");
    let url = format!("http://page.test/dl-named?name={unique}");
    let started = Instant::now();
    get(&mut b, &url).unwrap_or_else(|e| panic!("{url}: {e}"));
    let elapsed = started.elapsed();
    let state = page_state(&mut b);
    println!("{url}: Ok after {elapsed:?}; page {state}");
    assert!(elapsed < Duration::from_secs(2), "{url}: {elapsed:?}");
    assert_eq!(state["href"], "http://page.test/fast", "{state}");
    let png = b.screenshot(&CancelToken::new()).expect("screenshot");
    assert_eq!(&png[..8], b"\x89PNG\r\n\x1a\n");
    assert!(
        web.requests()
            .iter()
            .any(|r| r.target.starts_with("/dl-named")),
        "the attachment was requested"
    );

    // Long enough for Chrome to finish or cancel the download.
    thread::sleep(Duration::from_secs(2));
    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    let seen = watcher.join().unwrap();
    println!("seen while downloading: {seen:?}");
    assert!(seen.is_empty(), "download files seen: {seen:?}");
    let mut left = Vec::new();
    for (dir, profile) in &dirs {
        download_files(dir, &unique, *profile, since, &mut left);
    }
    assert!(left.is_empty(), "files left: {left:?}");
}

/// An upstream proxy that answers every request `407` (credentials are
/// never sent, Plan 3 ruling R11): for absolute-form the guard relays the 407,
/// for `CONNECT` it becomes 502. Either way `get` must fail, or at least
/// not show the candidate, and must not wait for the page-load timeout.
#[test]
fn upstream_proxy_407_is_a_navigation_error() {
    let Some(chrome) = chrome() else { return };
    let proxy = ScriptedTcp::start(|mut conn: TcpStream, s: &Stopper| {
        if read_http_request(&mut conn, s).is_some() {
            use std::io::Write;
            let _ = conn.write_all(
                b"HTTP/1.1 407 Proxy Authentication Required\r\n\
                  Proxy-Authenticate: Basic realm=\"p\"\r\n\
                  Content-Type: text/html\r\nContent-Length: 13\r\n\r\nproxy says no",
            );
        }
    });
    let hooks = TestHooks {
        proxies: Some(vec![
            ("http".to_string(), "http://proxy.test:3128".to_string()),
            ("https".to_string(), "http://proxy.test:3128".to_string()),
        ]),
        connect_map: Some(vec![(("proxy.test".to_string(), 3128), proxy.addr)]),
        ..TestHooks::default()
    };
    let g = guard_with(Proxies::system(&hooks), hooks);
    let registry = BrowserRegistry::default();
    let mut b = launch(&guarded(chrome, &g, Duration::from_secs(5)), &registry);
    for url in ["http://page.test/", "https://page.test/"] {
        let started = Instant::now();
        let result = get(&mut b, url);
        let elapsed = started.elapsed();
        let state = page_state(&mut b);
        println!("{url}: {result:?} after {elapsed:?}; page {state}");
        assert!(elapsed < Duration::from_secs(4), "{url}: {elapsed:?}");
        let err = result.expect_err(url);
        assert!(err.starts_with("net::ERR_"), "{url}: {err}");
        assert_ne!(state["text"], "fast page", "{url}");
    }
}

#[test]
fn slow_page_times_out() {
    let Some(chrome) = chrome() else { return };
    let web = page_server();
    let g = page_guard(&web);
    let registry = BrowserRegistry::default();
    let mut b = launch(&guarded(chrome, &g, Duration::from_secs(1)), &registry);
    // `/drip` commits and never finishes; `/silent` never even commits.
    for slow in ["http://page.test/drip", "http://page.test/silent"] {
        let started = Instant::now();
        let err = get(&mut b, slow).unwrap_err();
        let elapsed = started.elapsed();
        assert_eq!(err, "page load timed out after 1.0 s", "{slow}");
        assert!(elapsed < Duration::from_millis(1500), "{slow}: {elapsed:?}");
        assert!(elapsed >= Duration::from_secs(1), "{slow}: {elapsed:?}");

        // The next page (whose load waits 300 ms for an image) completes on
        // its own load, not on the old page's.
        let started = Instant::now();
        get(&mut b, "http://page.test/slowimg?ms=300").expect("the next get");
        assert!(started.elapsed() >= Duration::from_millis(300));
        let state = page_state(&mut b);
        assert_eq!(state["href"], "http://page.test/slowimg?ms=300");
        assert_eq!(state["ready"], "complete", "{state}");
    }
}

/// `load` events of other loaders (an iframe's, and a stopped page's that
/// may come late) never finish the wait.
#[test]
fn late_load_event_is_ignored() {
    let Some(chrome) = chrome() else { return };
    let web = page_server();
    let g = page_guard(&web);
    let registry = BrowserRegistry::default();
    let mut b = launch(&guarded(chrome, &g, Duration::from_secs(1)), &registry);
    // A page stopped at the timeout while its image is still coming.
    let err = get(&mut b, "http://page.test/slowimg?ms=1300").unwrap_err();
    assert_eq!(err, "page load timed out after 1.0 s");
    // At once, a page whose iframe loads first and whose own load waits
    // 700 ms for an image.
    let started = Instant::now();
    get(&mut b, "http://page.test/frames?ms=700").expect("get");
    assert!(
        started.elapsed() >= Duration::from_millis(700),
        "{:?}",
        started.elapsed()
    );
    let state = page_state(&mut b);
    assert_eq!(state["href"], "http://page.test/frames?ms=700");
    assert_eq!(state["ready"], "complete", "{state}");
}

#[test]
fn early_lifecycle_events_are_not_lost() {
    let Some(chrome) = chrome() else { return };
    let web = page_server();
    let g = page_guard(&web);
    let registry = BrowserRegistry::default();
    let mut b = launch(&guarded(chrome, &g, Duration::from_secs(5)), &registry);
    // Pages that load at once, so `load` can come right after (or, for a
    // blank page, before) the navigate reply.
    for i in 0..10 {
        for url in [
            format!("http://page.test/fast?{i}"),
            "about:blank".to_string(),
            format!("data:text/html,<p>{i}</p>"),
        ] {
            let started = Instant::now();
            get(&mut b, &url).unwrap_or_else(|e| panic!("{url}: {e}"));
            assert!(
                started.elapsed() < Duration::from_secs(2),
                "{url}: {:?}",
                started.elapsed()
            );
        }
    }
}

#[test]
fn same_document_navigation_returns() {
    let Some(chrome) = chrome() else { return };
    let web = page_server();
    let g = page_guard(&web);
    let registry = BrowserRegistry::default();
    let mut b = launch(&guarded(chrome, &g, Duration::from_secs(12)), &registry);
    get(&mut b, "http://page.test/fast").expect("get");
    let started = Instant::now();
    get(&mut b, "http://page.test/fast#fragment").expect("same-document get");
    assert!(started.elapsed() < Duration::from_secs(1));
    assert_eq!(evaluate(&mut b, "location.hash"), "#fragment");
    // Only the page itself counts: Chrome may ask for `/favicon.ico` at
    // any time.
    let pages = |web: &FakeHttp| {
        web.requests()
            .iter()
            .filter(|r| r.target.starts_with("/fast"))
            .count()
    };
    assert_eq!(pages(&web), 1, "no new request for the page");
}

#[test]
fn cancel_within_200ms_during_get() {
    let Some(chrome) = chrome() else { return };
    let web = page_server();
    let g = page_guard(&web);
    let registry = BrowserRegistry::default();
    let mut b = launch(&guarded(chrome, &g, Duration::from_secs(12)), &registry);
    for url in ["http://page.test/silent", "http://page.test/drip"] {
        let cancel = CancelToken::new();
        let at: Arc<Mutex<Option<Instant>>> = Arc::default();
        let (c, a) = (cancel.clone(), at.clone());
        let canceller = thread::spawn(move || {
            thread::sleep(Duration::from_millis(500));
            *a.lock().unwrap() = Some(Instant::now());
            c.cancel();
        });
        let err = b.get(url, &cancel).unwrap_err().to_string();
        let ended = Instant::now();
        canceller.join().unwrap();
        let cancelled_at = at.lock().unwrap().expect("cancelled");
        assert_eq!(err, "cancelled", "{url}");
        assert!(
            ended.duration_since(cancelled_at) < Duration::from_millis(200),
            "{url}: {:?} after cancel",
            ended.duration_since(cancelled_at)
        );
    }
    drop(b);
    assert_eq!(registry.live(), 0);
}

/// Ruling R18 (deviation 23): a script or meta-refresh redirect that
/// commits during load is followed, as chromedriver's `normal` strategy
/// does, so the screenshot is of the final page.
#[test]
fn redirect_during_load_is_followed() {
    let Some(chrome) = chrome() else { return };
    let web = page_server();
    let g = page_guard(&web);
    let registry = BrowserRegistry::default();
    let mut b = launch(&guarded(chrome, &g, Duration::from_secs(3)), &registry);
    for first in ["/script-redirect", "/meta-redirect"] {
        let url = format!("http://page.test{first}");
        let started = Instant::now();
        get(&mut b, &url).unwrap_or_else(|e| panic!("{url}: {e}"));
        let elapsed = started.elapsed();
        let state = page_state(&mut b);
        println!("{url}: Ok after {elapsed:?}; page {state}");
        assert!(elapsed < Duration::from_secs(2), "{url}: {elapsed:?}");
        assert_eq!(state["href"], "http://page.test/fast", "{url}");
        // A 0 s meta refresh announced after the first page's load ends
        // get() at the target's commit (as chromedriver's does), so the
        // target may still be loading: wait for it before reading it.
        let state = loaded_page_state(&mut b, Duration::from_secs(5));
        assert_eq!(state["href"], "http://page.test/fast", "{url}");
        assert_eq!(state["text"], "fast page", "{url}");
        assert_eq!(state["ready"], "complete", "{url}");
        let png = b.screenshot(&CancelToken::new()).expect("screenshot");
        assert_eq!(&png[..8], b"\x89PNG\r\n\x1a\n");
    }
}

/// A navigation announced right after the page's own load (a meta
/// refresh after 0 s, a 0 ms timer started in `onload`) ends the wait at
/// its commit, as chromedriver 158's `get` does (fix-plan Task 3;
/// measured on loopback: B `interactive` 6 of 6 and 5 of 6): page B is
/// shown, its load still held by a 500 ms image, and the screenshot is of
/// it as it stands. One scheduled later (a 1 s refresh) is not waited for
/// at all, as under chromedriver.
#[test]
fn navigation_right_after_load_is_followed() {
    let Some(chrome) = chrome() else { return };
    let web = page_server();
    let g = page_guard(&web);
    let registry = BrowserRegistry::default();
    // Through the guard, and directly (no guard, as the reference page
    // and `allow_private_targets` render).
    let direct_base = format!("http://{}", web.addr);
    for (cfg, base) in [
        (
            guarded(chrome.clone(), &g, Duration::from_secs(5)),
            "http://page.test",
        ),
        (
            BrowserConfig {
                pageload_timeout: Duration::from_secs(5),
                ..config(chrome.clone(), None)
            },
            direct_base.as_str(),
        ),
    ] {
        let target = format!("{base}/slowimg?ms=500");
        let mut b = launch(&cfg, &registry);
        for round in 0..3 {
            for first in ["/parity-meta", "/timeout-redirect"] {
                // Each first on a fresh browser too, as a reference render is.
                if round == 0 {
                    b = launch(&cfg, &registry);
                }
                let url = format!("{base}{first}?held");
                get(&mut b, &url).unwrap_or_else(|e| panic!("{url}: {e}"));
                let state = page_state(&mut b);
                assert_eq!(state["href"], target.as_str(), "{url} ({round}): {state}");
                assert_ne!(state["ready"], "complete", "{url} ({round}): {state}");
                let png = b
                    .screenshot(&CancelToken::new())
                    .unwrap_or_else(|e| panic!("{url}: {e}"));
                assert_eq!(&png[..8], b"\x89PNG\r\n\x1a\n", "{url}");
            }
        }
        let later = format!("{base}/meta-later");
        get(&mut b, &later).expect("get");
        assert_eq!(page_state(&mut b)["href"], later.as_str());
        b.screenshot(&CancelToken::new()).expect("screenshot");
    }
}

/// A navigation started synchronously in `onload` (`location.href` or
/// `location.replace`) is announced before the page's `load` lifecycle
/// event, so it is a redirect during load (R18) and its document's load
/// is waited for, as chromedriver 158 does (measured on loopback: B
/// `complete` 6 of 6 for each).
#[test]
fn navigation_in_onload_waits_for_its_load() {
    let Some(chrome) = chrome() else { return };
    let web = page_server();
    let g = page_guard(&web);
    let registry = BrowserRegistry::default();
    let mut b = launch(&guarded(chrome, &g, Duration::from_secs(5)), &registry);
    for round in 0..3 {
        for url in [
            "http://page.test/onload-replace",
            "http://page.test/onload-redirect?held",
        ] {
            get(&mut b, url).unwrap_or_else(|e| panic!("{url}: {e}"));
            let state = page_state(&mut b);
            assert_eq!(
                state["href"], "http://page.test/slowimg?ms=500",
                "{url} ({round}): {state}"
            );
            assert_eq!(state["ready"], "complete", "{url} ({round}): {state}");
        }
    }
}

/// A navigation after the load ends `get` at its commit; when that page
/// navigates again from its head, the screenshot follows it through the
/// retry on a capture lost to a navigation (R19), with no "kept
/// navigating" error. The chain's last page never finishes loading, so a
/// `get` that waited for it would time out.
#[test]
fn chain_after_load_is_captured() {
    let Some(chrome) = chrome() else { return };
    let web = page_server();
    let g = page_guard(&web);
    let registry = BrowserRegistry::default();
    let mut b = launch(&guarded(chrome, &g, Duration::from_secs(5)), &registry);
    for round in 0..3 {
        let url = "http://page.test/chain";
        get(&mut b, url).unwrap_or_else(|e| panic!("{url} ({round}): {e}"));
        let png = b
            .screenshot(&CancelToken::new())
            .unwrap_or_else(|e| panic!("{url} ({round}): {e}"));
        assert_eq!(&png[..8], b"\x89PNG\r\n\x1a\n", "{url} ({round})");
    }
}

// ------------------------------------------- navigation against a fake Chrome

/// Set in the environment of the test binary when it runs as the fake
/// Chrome ([`fake_chrome_main`]).
const FAKE_CHROME: &str = "DNSTWIST_RUST_FAKE_CHROME";

/// Where the fake Chrome appends the method of every command it reads.
const FAKE_CHROME_LOG: &str = "DNSTWIST_RUST_FAKE_CHROME_LOG";

/// A scripted DevTools peer: when this test binary runs with
/// [`FAKE_CHROME`] set, this "test" reads commands on fd 3 and answers on
/// fd 4 in an order real Chrome rarely shows (a lifecycle event before
/// the navigate reply, other loaders' `load` events, a crash), so `get`'s
/// handling of each is checked deterministically. Otherwise it does
/// nothing.
#[test]
fn fake_chrome_main() {
    use std::io::{BufRead, BufReader, Write};
    use std::os::fd::FromRawFd;
    if std::env::var_os(FAKE_CHROME).is_none() {
        return;
    }
    // SAFETY: the launcher maps the DevTools pipes to fds 3 and 4, and
    // nothing else in this process uses them.
    let (input, mut output) = unsafe { (fs::File::from_raw_fd(3), fs::File::from_raw_fd(4)) };
    let mut send = |v: Value| {
        let mut bytes = serde_json::to_vec(&v).unwrap();
        bytes.push(0);
        output.write_all(&bytes).unwrap();
    };
    let lifecycle = |name: &str, frame: &str, loader: &str| {
        json!({"method": "Page.lifecycleEvent", "sessionId": "S1",
               "params": {"name": name, "frameId": frame, "loaderId": loader}})
    };
    let page_event = |method: &str, params: Value| json!({"method": method, "sessionId": "S1", "params": params});
    // What the next `Runtime.evaluate` (after a load) brings: events sent
    // before its reply, and events sent 300 ms after it.
    let mut on_evaluate: Option<(Vec<Value>, Vec<Value>)> = None;
    // Whether the next capture is lost to a navigation (never answered).
    let mut lose_capture = false;
    // Whether the next capture is a real PNG (`PNG_1X1`).
    let mut real_png = false;
    let mut input = BufReader::new(input);
    let mut message = Vec::new();
    while input.read_until(0, &mut message).unwrap_or(0) > 0 {
        message.pop();
        let command: Value = serde_json::from_slice(&message).unwrap();
        if let Some(log) = std::env::var_os(FAKE_CHROME_LOG) {
            let mut f = fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(log)
                .unwrap();
            writeln!(f, "{}", command["method"].as_str().unwrap()).unwrap();
        }
        message.clear();
        let id = command["id"].clone();
        let reply =
            |result: Value| json!({"id": id, "sessionId": command["sessionId"], "result": result});
        match command["method"].as_str().unwrap() {
            "Target.getTargets" => send(reply(
                json!({"targetInfos": [{"type": "page", "targetId": "T1"}]}),
            )),
            "Target.attachToTarget" => send(reply(json!({"sessionId": "S1"}))),
            "Page.captureScreenshot" if lose_capture => {
                lose_capture = false;
                send(page_event(
                    "Page.frameStartedNavigating",
                    json!({"frameId": "F1", "loaderId": "L46",
                           "navigationType": "differentDocument"}),
                ));
                send(lifecycle("init", "F1", "L46"));
                send(lifecycle("load", "F1", "L46"));
            }
            "Page.captureScreenshot" if real_png => {
                real_png = false;
                send(reply(json!({"data": PNG_1X1})));
            }
            "Page.captureScreenshot" => send(reply(json!({"data": "UE5HREFUQQ=="}))),
            // Launched without a user agent (the probe): Chrome's own.
            "Runtime.evaluate" if command["params"]["expression"] == "navigator.userAgent" => {
                send(reply(json!({"result": {"type": "string",
                                             "value": "Mozilla/5.0 HeadlessChrome/158"}})))
            }
            "Runtime.evaluate" if on_evaluate.is_some() => {
                let (before, after) = on_evaluate.take().unwrap();
                for e in before {
                    send(e);
                }
                send(reply(json!({"result": {}})));
                if !after.is_empty() {
                    thread::sleep(Duration::from_millis(300));
                    for e in after {
                        send(e);
                    }
                }
            }
            "Page.navigate" => match command["params"]["url"].as_str().unwrap() {
                // Loaded; the next capture is a real PNG.
                "http://png.test/" => {
                    send(reply(json!({"frameId": "F1", "loaderId": "L50"})));
                    send(lifecycle("init", "F1", "L50"));
                    send(lifecycle("load", "F1", "L50"));
                    real_png = true;
                }
                // The whole load before the reply.
                "http://early.test/" => {
                    send(lifecycle("init", "F1", "L1"));
                    send(lifecycle("load", "F1", "L1"));
                    send(reply(json!({"frameId": "F1", "loaderId": "L1"})));
                }
                // An old loader's load and an iframe's, then nothing.
                "http://other.test/" => {
                    send(lifecycle("load", "F1", "L0"));
                    send(reply(json!({"frameId": "F1", "loaderId": "L2"})));
                    send(lifecycle("load", "F2", "L3"));
                    send(lifecycle("DOMContentLoaded", "F1", "L2"));
                }
                // A redirect committed during load (its `init`), an
                // iframe's load, then the new document's load.
                "http://redirect.test/" => {
                    send(reply(json!({"frameId": "F1", "loaderId": "L6"})));
                    send(lifecycle("init", "F1", "L6"));
                    send(lifecycle("init", "F1", "L7"));
                    send(lifecycle("load", "F2", "L8"));
                    send(lifecycle("load", "F1", "L7"));
                }
                // Nine documents committed in turn: only eight are
                // followed, so the ninth's load does not end the wait.
                "http://cap.test/" => {
                    send(reply(json!({"frameId": "F1", "loaderId": "L20"})));
                    for i in 21..=29 {
                        send(lifecycle("init", "F1", &format!("L{i}")));
                    }
                    send(lifecycle("load", "F1", "L29"));
                }
                // An old loader's late load, then this one's init and load
                // after a redirect: only the latter ends it.
                "http://late.test/" => {
                    send(lifecycle("load", "F1", "L6"));
                    send(reply(json!({"frameId": "F1", "loaderId": "L30"})));
                    send(lifecycle("load", "F1", "L7"));
                    send(lifecycle("init", "F1", "L31"));
                    send(lifecycle("load", "F1", "L31"));
                }
                // Loaded; then a meta refresh after 0 s is scheduled and
                // runs 300 ms later (Chrome's order of events). The new
                // document commits and never loads: its commit ends the
                // wait (fix-plan Task 3).
                "http://after-load.test/" => {
                    send(reply(json!({"frameId": "F1", "loaderId": "L40"})));
                    send(lifecycle("init", "F1", "L40"));
                    send(lifecycle("load", "F1", "L40"));
                    on_evaluate = Some((
                        vec![
                            page_event(
                                "Page.frameScheduledNavigation",
                                json!({"frameId": "F1", "delay": 0,
                                       "reason": "metaTagRefresh"}),
                            ),
                            page_event("Page.frameStoppedLoading", json!({"frameId": "F1"})),
                        ],
                        vec![
                            page_event(
                                "Page.frameRequestedNavigation",
                                json!({"frameId": "F1", "disposition": "currentTab"}),
                            ),
                            page_event(
                                "Page.frameStartedNavigating",
                                json!({"frameId": "F1", "loaderId": "L41",
                                       "navigationType": "differentDocument"}),
                            ),
                            page_event("Page.frameStartedLoading", json!({"frameId": "F1"})),
                            page_event(
                                "Page.frameClearedScheduledNavigation",
                                json!({"frameId": "F1"}),
                            ),
                            lifecycle("init", "F1", "L41"),
                        ],
                    ));
                }
                // A refresh scheduled after 1 s is not waited for.
                "http://later.test/" => {
                    send(reply(json!({"frameId": "F1", "loaderId": "L42"})));
                    send(lifecycle("init", "F1", "L42"));
                    send(lifecycle("load", "F1", "L42"));
                    on_evaluate = Some((
                        vec![page_event(
                            "Page.frameScheduledNavigation",
                            json!({"frameId": "F1", "delay": 1, "reason": "metaTagRefresh"}),
                        )],
                        Vec::new(),
                    ));
                }
                // A navigation after load that never commits (a 204):
                // it ends with the frame's loading stopped.
                "http://nocontent.test/" => {
                    send(reply(json!({"frameId": "F1", "loaderId": "L43"})));
                    send(lifecycle("init", "F1", "L43"));
                    send(lifecycle("load", "F1", "L43"));
                    on_evaluate = Some((
                        vec![page_event(
                            "Page.frameRequestedNavigation",
                            json!({"frameId": "F1", "disposition": "currentTab"}),
                        )],
                        vec![
                            page_event(
                                "Page.frameStartedNavigating",
                                json!({"frameId": "F1", "loaderId": "L44",
                                       "navigationType": "differentDocument"}),
                            ),
                            page_event("Page.frameStartedLoading", json!({"frameId": "F1"})),
                            page_event("Page.frameStoppedLoading", json!({"frameId": "F1"})),
                        ],
                    ));
                }
                // Loaded; the next capture is lost to a navigation.
                "http://shot-nav.test/" => {
                    send(reply(json!({"frameId": "F1", "loaderId": "L45"})));
                    send(lifecycle("init", "F1", "L45"));
                    send(lifecycle("load", "F1", "L45"));
                    lose_capture = true;
                }
                // A crash before any reply: the reply never comes.
                "http://crash-early.test/" => send(json!({
                    "method": "Inspector.targetCrashed", "sessionId": "S1", "params": {}})),
                "http://crash.test/" => {
                    send(reply(json!({"frameId": "F1", "loaderId": "L4"})));
                    send(
                        json!({"method": "Inspector.targetCrashed", "sessionId": "S1",
                                "params": {}}),
                    );
                }
                "http://error.test/" => send(reply(json!({
                    "frameId": "F1", "loaderId": "L5",
                    "errorText": "net::ERR_NAME_NOT_RESOLVED"}))),
                // `http://rendered.test/<ERR>`: the error `net::<ERR>`,
                // whose error document loads. From `rendered-png.test`
                // the next capture is a real PNG; otherwise it is not one.
                url if url.starts_with("http://rendered") => {
                    let name = url.rsplit('/').next().unwrap();
                    send(reply(json!({"frameId": "F1", "loaderId": "L51",
                                      "errorText": format!("net::{name}")})));
                    send(lifecycle("init", "F1", "L51"));
                    send(lifecycle("load", "F1", "L51"));
                    real_png = url.starts_with("http://rendered-png.test/");
                }
                // Same document: no loader.
                _ => send(reply(json!({"frameId": "F1"}))),
            },
            _ => send(reply(json!({}))),
        }
    }
}

/// A 1x1 white PNG, base64.
const PNG_1X1: &str =
    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAIAAACQd1PeAAAADElEQVR4nGP4//8/AAX+Av4N70a4AAAAAElFTkSuQmCC";

/// Removes a scratch directory, also when the test panics.
struct Cleanup(PathBuf);

impl Drop for Cleanup {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// A "Chrome" in `dir` that runs [`fake_chrome_main`], appends
/// `<pid> <arguments>` to `dir/launches` for each launch (`exec` keeps
/// the pid, which is also the process group) and the method of every
/// command it reads to `dir/methods`.
fn scripted_chrome(dir: &Path) -> PathBuf {
    let exe = std::env::current_exe().unwrap();
    let script = dir.join("chrome");
    write_script(
        &script,
        &format!(
            "#!/bin/sh\necho \"$$ $*\" >> '{}'\n{FAKE_CHROME}=1 {FAKE_CHROME_LOG}='{}' exec '{}' --exact fake_chrome_main --test-threads=1 >/dev/null\n",
            dir.join("launches").display(),
            dir.join("methods").display(),
            exe.display()
        ),
    );
    script
}

/// Each launch of a [`scripted_chrome`]: its pid and profile directory.
fn launches(dir: &Path) -> Vec<(u32, PathBuf)> {
    fs::read_to_string(dir.join("launches"))
        .unwrap_or_default()
        .lines()
        .map(|line| {
            let pid = line.split(' ').next().unwrap().parse().unwrap();
            let profile = line
                .split(' ')
                .find_map(|a| a.strip_prefix("--user-data-dir="))
                .expect("a profile directory");
            (pid, PathBuf::from(profile))
        })
        .collect()
}

/// Every launch of a [`scripted_chrome`] in `dir` is gone: its process
/// group and its profile directory. None was asked to close
/// (`Browser.close`): each was killed (fix-plan Task 6).
fn assert_launches_gone(dir: &Path, want: usize) {
    let methods = fs::read_to_string(dir.join("methods")).unwrap_or_default();
    assert!(methods.contains("Target.attachToTarget"), "{methods}");
    assert!(!methods.contains("Browser.close"), "{methods}");
    let launched = launches(dir);
    assert_eq!(launched.len(), want, "{launched:?}");
    for (pid, profile) in launched {
        assert_group_gone(pid);
        assert!(!profile.exists(), "{}", profile.display());
    }
}

#[test]
fn navigation_against_a_scripted_chrome() {
    const TIMEOUT: Duration = Duration::from_secs(3);
    const FAST: Duration = Duration::from_millis(2000);
    let dir = scratch("scripted");
    let _cleanup = Cleanup(dir.clone());
    let script = scripted_chrome(&dir);
    let registry = BrowserRegistry::default();
    let cfg = BrowserConfig {
        useragent: Some("ua".to_string()),
        pageload_timeout: TIMEOUT,
        ..config(script, None)
    };
    let mut b = launch(&cfg, &registry);
    // Every wait that must end early is checked against FAST, well below
    // the page-load timeout it would otherwise run into, so a loaded host
    // does not turn a prompt end into a timeout; the fake Chrome's only
    // fixed delay is the 300 ms before an after-load navigation.

    // A `load` that came before the navigate reply still ends the wait.
    let started = Instant::now();
    get(&mut b, "http://early.test/").expect("early load");
    assert!(started.elapsed() < FAST, "{:?}", started.elapsed());

    // Other loaders' `load` events never end it.
    let started = Instant::now();
    let err = get(&mut b, "http://other.test/").unwrap_err();
    assert_eq!(err, "page load timed out after 3.0 s");
    assert!(started.elapsed() >= TIMEOUT);

    // A navigation scheduled right after load is waited for up to its
    // commit (its load never comes); one scheduled later is not; one that
    // never commits ends the wait too.
    let started = Instant::now();
    get(&mut b, "http://after-load.test/").expect("after load");
    let elapsed = started.elapsed();
    assert!(elapsed >= Duration::from_millis(300), "{elapsed:?}");
    assert!(elapsed < FAST, "{elapsed:?}");
    let started = Instant::now();
    get(&mut b, "http://later.test/").expect("later");
    assert!(started.elapsed() < FAST, "{:?}", started.elapsed());
    let started = Instant::now();
    get(&mut b, "http://nocontent.test/").expect("no content");
    assert!(started.elapsed() < FAST, "{:?}", started.elapsed());

    // A capture lost to a navigation is sent again, not waited out.
    get(&mut b, "http://shot-nav.test/").expect("shot-nav");
    let started = Instant::now();
    assert_eq!(
        b.screenshot(&CancelToken::new()).expect("screenshot"),
        b"PNGDATA"
    );
    // Waited out, a lost capture would take CALL_TIMEOUT (30 s).
    assert!(started.elapsed() < FAST, "{:?}", started.elapsed());

    // Redirects committed during load are followed, up to eight.
    get(&mut b, "http://redirect.test/").expect("followed redirect");
    get(&mut b, "http://late.test/").expect("redirect after a late load");
    let err = get(&mut b, "http://cap.test/").unwrap_err();
    assert_eq!(err, "page load timed out after 3.0 s");

    assert_eq!(
        get(&mut b, "http://error.test/").unwrap_err(),
        "net::ERR_NAME_NOT_RESOLVED"
    );
    get(&mut b, "http://early.test/#fragment").expect("same document");
    assert_eq!(
        get(&mut b, "http://crash.test/").unwrap_err(),
        "page crashed"
    );
    let started = Instant::now();
    assert_eq!(
        get(&mut b, "http://crash-early.test/").unwrap_err(),
        "page crashed"
    );
    assert!(started.elapsed() < FAST, "{:?}", started.elapsed());
    assert_eq!(
        b.screenshot(&CancelToken::new()).expect("screenshot"),
        b"PNGDATA"
    );
    drop(b);
    assert_eq!(registry.live(), 0);
}

// ------------------------------------------------ fix-plan Task 1 (U1)

/// A port with nothing listening.
fn closed_port() -> SocketAddr {
    let l = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    l.local_addr().unwrap()
}

/// The screenshot's pHash, as text (`0` for a blank page).
fn phash_text(b: &mut Browser, what: &str) -> String {
    let png = b
        .screenshot(&CancelToken::new())
        .unwrap_or_else(|e| panic!("{what}: screenshot: {e}"));
    PHash::from_png(&png)
        .unwrap_or_else(|e| panic!("{what}: pHash: {e}"))
        .to_string()
}

/// A guard whose `CONNECT`s and requests for `private` names resolve to
/// `ip`; `page.test:80` goes to `web`, and `extra` adds `connect_map`
/// entries.
fn private_guard(
    web: &FakeHttp,
    ip: IpAddr,
    extra: Vec<((String, u16), SocketAddr)>,
    resolve_delay: Option<Duration>,
    timeout: Duration,
) -> GuardProxy {
    let mut connect = vec![(("page.test".to_string(), 80), web.addr)];
    connect.extend(extra);
    GuardProxy::start(
        Arc::new(Proxies::default()),
        TestHooks {
            connect_map: Some(connect),
            resolve_map: Some(vec![
                ("priv.example.org".to_string(), vec![ip]),
                ("priv.example.org.".to_string(), vec![ip]),
            ]),
            resolve_delay,
            ..TestHooks::default()
        },
        timeout,
    )
    .expect("guard starts")
}

/// Chrome 158's HTTPS upgrade of `http://upg.example.org/` fails (the
/// guard cannot connect to `:443`, the target's own failure): Chrome
/// commits a blank error document (`net::ERR_BLOCKED_BY_CLIENT`) and
/// never fetches the `http` fallback. chromedriver renders it, and so
/// does `get`: pHash 0, as upstream scores it.
#[test]
fn blocked_by_client_renders_blank() {
    let Some(chrome) = chrome() else { return };
    let web = page_server();
    let g = guard_with(
        Proxies::default(),
        TestHooks {
            connect_map: Some(vec![
                (("upg.example.org".to_string(), 80), web.addr),
                (("upg.example.org".to_string(), 443), closed_port()),
            ]),
            ..TestHooks::default()
        },
    );
    let registry = BrowserRegistry::default();
    // Kept in a variable: it must still run when Chrome connects.
    let proxy = refusing_proxy();
    for cfg in [
        guarded(chrome.clone(), &g, Duration::from_secs(12)),
        // Without the guard (the reference browser): Chrome connects
        // itself, through a proxy that answers every `CONNECT` 502.
        BrowserConfig {
            proxy_server: Some(format!("--proxy-server=http://{}", proxy.addr)),
            ..config(chrome.clone(), None)
        },
    ] {
        let mut b = launch(&cfg, &registry);
        let url = "http://upg.example.org/";
        get(&mut b, url).unwrap_or_else(|e| panic!("{url}: {e}"));
        let state = page_state(&mut b);
        println!("{url}: page {state}");
        assert_eq!(state["text"], "", "{state}");
        assert_eq!(phash_text(&mut b, url), "0");
    }
    assert!(web.requests().is_empty(), "the http fallback was fetched");
}

/// A proxy that answers every request 502 and closes.
fn refusing_proxy() -> ScriptedTcp {
    ScriptedTcp::start(|mut conn: TcpStream, s: &Stopper| {
        if read_http_request(&mut conn, s).is_some() {
            use std::io::Write;
            let _ = conn.write_all(
                b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            );
        }
    })
}

/// A private name refused by the guard on Chrome's HTTPS upgrade reaches
/// Chrome as `net::ERR_BLOCKED_BY_CLIENT` too; the refusal log keeps it
/// failing (deviation 21: no pHash). The `http` fallback (`:80`, mapped
/// to a listener) is never connected to.
#[test]
fn upgrade_refusal_never_renders() {
    let Some(chrome) = chrome() else { return };
    let web = page_server();
    let registry = BrowserRegistry::default();
    for ip in [
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
    ] {
        let fallback = Untouched::bind();
        let fallback_addr = fallback.0.local_addr().unwrap();
        let g = private_guard(
            &web,
            ip,
            vec![(("priv.example.org".to_string(), 80), fallback_addr)],
            None,
            Duration::from_secs(5),
        );
        let mut b = launch(
            &guarded(chrome.clone(), &g, Duration::from_secs(12)),
            &registry,
        );
        let url = "http://priv.example.org/";
        let started = Instant::now();
        let err = get(&mut b, url).unwrap_err();
        println!("{url} -> {ip}: {err} after {:?}", started.elapsed());
        assert_eq!(err, "net::ERR_BLOCKED_BY_CLIENT", "{ip}");
        fallback.assert_untouched();
    }
}

/// The in-flight rule: the guard's resolution of a private name outlasts
/// Chrome's upgrade timer (about 5 s), so Chrome reports
/// `net::ERR_BLOCKED_BY_CLIENT` while the guard has not decided yet. `get`
/// waits for the decision, which is a refusal.
#[test]
fn slow_private_resolution_never_renders() {
    let Some(chrome) = chrome() else { return };
    let web = page_server();
    let g = private_guard(
        &web,
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        Vec::new(),
        Some(Duration::from_millis(6500)),
        Duration::from_secs(12),
    );
    let registry = BrowserRegistry::default();
    let mut b = launch(&guarded(chrome, &g, Duration::from_secs(12)), &registry);
    let url = "http://priv.example.org/";
    let started = Instant::now();
    let err = get(&mut b, url).unwrap_err();
    let elapsed = started.elapsed();
    println!("{url}: {err} after {elapsed:?}");
    assert_eq!(err, "net::ERR_BLOCKED_BY_CLIENT");
    assert!(elapsed >= Duration::from_millis(6000), "{elapsed:?}");
}

/// A page the guard lets through that redirects to a private name: the
/// redirect's upgrade is refused, and the error document shows that
/// host, not the row's. Over `http` and over `https`.
#[test]
fn redirect_to_private_name_never_renders() {
    let Some(chrome) = chrome() else { return };
    let web = FakeHttp::start(|_| {
        HttpReply::Bytes(
            b"HTTP/1.1 302 Found\r\nLocation: http://priv.example.org/\r\n\
              Content-Length: 0\r\nConnection: close\r\n\r\n"
                .to_vec(),
        )
    });
    let tls = FakeEndpoint::start(Endpoint::Http {
        response: b"HTTP/1.1 302 Found\r\nLocation: http://priv.example.org/\r\n\
                    Content-Length: 0\r\nConnection: close\r\n\r\n"
            .to_vec(),
        routes: Default::default(),
        tls: true,
    });
    let g = private_guard(
        &web,
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        vec![(("tls.example.org".to_string(), 443), tls.addr)],
        None,
        Duration::from_secs(5),
    );
    let registry = BrowserRegistry::default();
    let mut b = launch(&guarded(chrome, &g, Duration::from_secs(12)), &registry);
    for url in ["http://page.test/", "https://tls.example.org/"] {
        let err = get(&mut b, url).unwrap_err();
        println!("{url}: {err}");
        assert_eq!(err, "net::ERR_BLOCKED_BY_CLIENT", "{url}");
    }
}

/// The URL's host in another case, with a trailing dot: the same key as
/// the guard's, so still refused.
#[test]
fn error_document_host_case_and_dot_never_render() {
    let Some(chrome) = chrome() else { return };
    let web = page_server();
    let g = private_guard(
        &web,
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        Vec::new(),
        None,
        Duration::from_secs(5),
    );
    let registry = BrowserRegistry::default();
    let mut b = launch(&guarded(chrome, &g, Duration::from_secs(12)), &registry);
    for url in ["http://PRIV.example.org./", "http://Priv.Example.Org/"] {
        let err = get(&mut b, url).unwrap_err();
        println!("{url}: {err}");
        assert_eq!(err, "net::ERR_BLOCKED_BY_CLIENT", "{url}");
    }
}

/// A guard that cannot chain the user's `https` proxy refuses every
/// `CONNECT`, for every host: Chrome's failed upgrade still fails.
#[test]
fn unchainable_proxy_still_fails_closed() {
    let Some(chrome) = chrome() else { return };
    let web = page_server();
    let hooks = TestHooks {
        proxies: Some(vec![(
            "https".to_string(),
            "socks5://proxy.test:1080".to_string(),
        )]),
        connect_map: Some(vec![(("upg.example.org".to_string(), 80), web.addr)]),
        ..TestHooks::default()
    };
    let g = guard_with(Proxies::system(&hooks), hooks);
    let registry = BrowserRegistry::default();
    let mut b = launch(&guarded(chrome, &g, Duration::from_secs(12)), &registry);
    let err = get(&mut b, "http://upg.example.org/").unwrap_err();
    assert_eq!(err, "net::ERR_BLOCKED_BY_CLIENT");
    assert!(web.requests().is_empty());
}

/// A guarded browser whose configuration has no refusal log never renders
/// `net::ERR_BLOCKED_BY_CLIENT` (fails closed).
#[test]
fn blocked_by_client_without_log_fails() {
    let Some(chrome) = chrome() else { return };
    let web = page_server();
    let g = guard_with(
        Proxies::default(),
        TestHooks {
            connect_map: Some(vec![
                (("upg.example.org".to_string(), 80), web.addr),
                (("upg.example.org".to_string(), 443), closed_port()),
            ]),
            ..TestHooks::default()
        },
    );
    let registry = BrowserRegistry::default();
    let cfg = BrowserConfig {
        refusals: None,
        ..guarded(chrome, &g, Duration::from_secs(12))
    };
    let mut b = launch(&cfg, &registry);
    let err = get(&mut b, "http://upg.example.org/").unwrap_err();
    assert_eq!(err, "net::ERR_BLOCKED_BY_CLIENT");
}

/// The HTTP-class errors chromedriver 158 renders (deviation 23): a
/// redirect loop, a redirect to `chrome://`, an invalid `Location`, two
/// `Location`s and two different `Content-Length`s. Each is Chrome's error
/// document, through the guard and directly.
#[test]
fn http_class_errors_render() {
    let Some(chrome) = chrome() else { return };
    let web = FakeHttp::start(|r| {
        let reply: &[u8] = match r.target.as_str() {
            "/loop" => b"HTTP/1.1 302 Found\r\nLocation: /loop\r\nContent-Length: 0\r\n\r\n",
            "/unsafe-redirect" => {
                b"HTTP/1.1 302 Found\r\nLocation: chrome://settings/\r\nContent-Length: 0\r\n\r\n"
            }
            "/bad-redirect" => {
                b"HTTP/1.1 302 Found\r\nLocation: http://[bad\r\nContent-Length: 0\r\n\r\n"
            }
            "/multi-location" => {
                b"HTTP/1.1 302 Found\r\nLocation: /a\r\nLocation: /b\r\nContent-Length: 0\r\n\r\n"
            }
            "/multi-cl" => {
                b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 5\r\n\
                  Content-Length: 6\r\n\r\nhello!"
            }
            "/ok" => b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 2\r\n\r\nok",
            _ => b"HTTP/1.1 404 Not Found\r\nContent-Length: 2\r\n\r\nno",
        };
        HttpReply::Bytes(reply.to_vec())
    });
    let g = page_guard(&web);
    let registry = BrowserRegistry::default();
    let mut guarded_b = launch(
        &guarded(chrome.clone(), &g, Duration::from_secs(12)),
        &registry,
    );
    let mut direct = launch(&config(chrome, None), &registry);
    for (path, text) in [
        ("/loop", "ERR_TOO_MANY_REDIRECTS"),
        ("/unsafe-redirect", "ERR_UNSAFE_REDIRECT"),
        ("/bad-redirect", "ERR_INVALID_REDIRECT"),
        ("/multi-location", "ERR_RESPONSE_HEADERS_MULTIPLE_LOCATION"),
        ("/multi-cl", "ERR_RESPONSE_HEADERS_MULTIPLE_CONTENT_LENGTH"),
    ] {
        for (b, url) in [
            (&mut guarded_b, format!("http://page.test{path}")),
            (&mut direct, format!("http://{}{path}", web.addr)),
        ] {
            let started = Instant::now();
            get(b, &url).unwrap_or_else(|e| panic!("{url}: {e}"));
            let state = page_state(b);
            println!("{url}: Ok after {:?}; page {state}", started.elapsed());
            assert_eq!(
                state["href"], "chrome-error://chromewebdata/",
                "{url}: {state}"
            );
            assert!(
                state["text"].as_str().unwrap().contains(text),
                "{url}: {state}"
            );
            assert_eq!(
                b.last_error_page(),
                Some(format!("net::{text}").as_str()),
                "{url}"
            );
            let hash = phash_text(b, &url);
            println!("{url}: pHash {hash}");
        }
    }
    // A page that loads clears it.
    for (b, url) in [
        (&mut guarded_b, "http://page.test/ok".to_string()),
        (&mut direct, format!("http://{}/ok", web.addr)),
    ] {
        get(b, &url).unwrap_or_else(|e| panic!("{url}: {e}"));
        assert_eq!(b.last_error_page(), None, "{url}");
    }
}

/// A port Chrome blocks (1, tcpmux): nothing is connected to, and its
/// error document renders, through the guard and directly.
#[test]
fn unsafe_port_renders() {
    let Some(chrome) = chrome() else { return };
    let web = page_server();
    let g = page_guard(&web);
    let registry = BrowserRegistry::default();
    for (cfg, url) in [
        (
            guarded(chrome.clone(), &g, Duration::from_secs(12)),
            "http://page.test:1/",
        ),
        (config(chrome.clone(), None), "http://127.0.0.1:1/"),
    ] {
        let mut b = launch(&cfg, &registry);
        get(&mut b, url).unwrap_or_else(|e| panic!("{url}: {e}"));
        assert_eq!(b.last_error_page(), Some("net::ERR_UNSAFE_PORT"), "{url}");
        println!("{url}: pHash {}", phash_text(&mut b, url));
    }
    assert!(web.requests().is_empty());
}

/// Without Chrome: `ERR_UNSAFE_PORT` renders with and without the guard,
/// and `ERR_BLOCKED_BY_CLIENT` without it. Through a guard that has no
/// refusal log, `ERR_BLOCKED_BY_CLIENT` fails (closed).
#[test]
fn rendered_errors_against_a_scripted_chrome() {
    let dir = scratch("rendered");
    let _cleanup = Cleanup(dir.clone());
    let registry = BrowserRegistry::default();
    let direct = config(scripted_chrome(&dir), Some("ua"));
    let guarded = BrowserConfig {
        guard: Some(closed_port()),
        ..direct.clone()
    };
    for (cfg, name, renders) in [
        (&direct, "ERR_UNSAFE_PORT", true),
        (&direct, "ERR_BLOCKED_BY_CLIENT", true),
        (&guarded, "ERR_UNSAFE_PORT", true),
        (&guarded, "ERR_BLOCKED_BY_CLIENT", false),
        (&direct, "ERR_EMPTY_RESPONSE", false),
    ] {
        let mut b = launch(cfg, &registry);
        let text = format!("net::{name}");
        let got = get(&mut b, &format!("http://rendered.test/{name}"));
        let what = format!("{name}, guard {:?}", cfg.guard);
        if renders {
            assert_eq!(got, Ok(()), "{what}");
            assert_eq!(b.last_error_page(), Some(text.as_str()), "{what}");
        } else {
            assert_eq!(got, Err(text), "{what}");
            assert_eq!(b.last_error_page(), None, "{what}");
        }
    }
    assert_eq!(registry.live(), 0);
}

/// What the reference's debug callback hears when Chrome renders an error
/// page for it.
const ERROR_PAGE_LINE: &str = "reference rendered Chrome's error page: \
     net::ERR_TOO_MANY_REDIRECTS; scores compare against it";

/// No score compares against a reference whose screenshot does not
/// decode, so the line is not printed for it.
#[test]
fn error_page_line_needs_a_decoded_reference() {
    let dir = scratch("ref-line");
    let _cleanup = Cleanup(dir.clone());
    let o = scripted_options(&dir);
    let registry = BrowserRegistry::default();
    for (host, want) in [
        ("rendered.test", None),
        ("rendered-png.test", Some(ERROR_PAGE_LINE)),
    ] {
        let lines = Mutex::new(Vec::<String>::new());
        let on_debug = |m: &str| lines.lock().unwrap().push(m.to_string());
        let got = phash_reference_debug(
            &format!("http://{host}/ERR_TOO_MANY_REDIRECTS"),
            &o,
            &registry,
            &CancelToken::new(),
            &on_debug,
        );
        assert_eq!(got.is_ok(), want.is_some(), "{host}: {got:?}");
        let lines = lines.into_inner().unwrap();
        assert_eq!(lines, want.into_iter().collect::<Vec<_>>(), "{host}");
    }
}

/// `run` forwards the reference's debug line to its `on_debug`.
#[test]
fn run_forwards_the_reference_debug_line() {
    let dir = scratch("run-line");
    let _cleanup = Cleanup(dir.clone());
    let dns = FakeDns::start(DnsTable::default());
    let mut o = Options::new("ref.test");
    o.fuzzers = Some("*original".into());
    o.phash = true;
    o.phash_url = Some("http://rendered-png.test/ERR_TOO_MANY_REDIRECTS".into());
    o.scan = scripted_options(&dir);
    o.scan.threads = 1;
    o.scan.strict_parity = true;
    o.scan.test_hooks.dns_servers = vec![dns.addr];
    o.scan.test_hooks.connect_map = Some(Vec::new());
    let lines = Mutex::new(Vec::<String>::new());
    let on_debug = |m: &str| lines.lock().unwrap().push(m.to_string());
    let callbacks = ScanCallbacks::new().on_debug(&on_debug);
    run(&o, &CancelToken::new(), callbacks).expect("the run ends");
    let lines = lines.into_inner().unwrap();
    let found = lines.iter().filter(|l| *l == ERROR_PAGE_LINE).count();
    assert_eq!(found, 1, "{lines:?}");
}

// ------------------------------------------- fix-plan Task 6: kill, not close

fn b64(data: &str) -> Vec<u8> {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD
        .decode(data)
        .unwrap()
}

/// Options whose Chrome is a [`scripted_chrome`] in `dir`, with no proxies.
fn scripted_options(dir: &Path) -> ScanOptions {
    let mut o = ScanOptions::default();
    o.chrome_path = Some(scripted_chrome(dir));
    o.test_hooks.proxies = Some(Vec::new());
    o
}

#[test]
fn probe_and_reference_kill_their_browsers() {
    let dir = scratch("kill-refs");
    let _cleanup = Cleanup(dir.clone());
    let o = scripted_options(&dir);
    let registry = BrowserRegistry::default();

    // The scripted Chrome answers `Browser.close` but never exits, so a
    // graceful close would wait `CLOSE_WAIT` (2 s). Timing is too loose a
    // check under a loaded test run: the method log is the real one.
    let started = Instant::now();
    probe_browser(&o, &registry).expect("the probe launches");
    println!("probe: {:?}", started.elapsed());
    assert_eq!(registry.live(), 0);
    assert_launches_gone(&dir, 1);

    let started = Instant::now();
    let hash = phash_reference("http://png.test/", &o, &registry, &CancelToken::new())
        .expect("the reference renders");
    println!("reference: {:?}", started.elapsed());
    assert_eq!(hash, PHash::from_png(&b64(PNG_1X1)).unwrap());
    assert_eq!(registry.live(), 0);
    assert_launches_gone(&dir, 2);
}

#[test]
fn scan_end_kills_worker_browsers() {
    let dir = scratch("kill-workers");
    let _cleanup = Cleanup(dir.clone());
    let mut table = DnsTable::default();
    let entry = |line: &str| DnsEntry {
        answer: vec![Rr::parse(line)],
        ..DnsEntry::default()
    };
    table.0.insert(
        "png.test NS".into(),
        entry("png.test. 300 IN NS ns.png.test."),
    );
    table
        .0
        .insert("png.test A".into(), entry("png.test. 300 IN A 192.0.2.10"));
    let dns = FakeDns::start(table);
    let mut o = scripted_options(&dir);
    o.threads = 1;
    o.strict_parity = true;
    o.tunables.dns_timeout = 0.3;
    o.test_hooks.dns_servers = vec![dns.addr];
    o.test_hooks.connect_map = Some(Vec::new());
    let mut refs = PageReferences::default();
    refs.phash = Some(phash_from_bits(0));
    let registry = BrowserRegistry::default();
    let scanner = Scanner::new(o, &Url::parse("http://ref.test/").unwrap())
        .unwrap()
        .with_page_references(refs)
        .with_browser_registry(registry.clone());
    let mut rows = vec![Permutation::new("addition", "png.test")];
    let messages = Mutex::new(Vec::<String>::new());
    let on_debug = |m: &str| messages.lock().unwrap().push(m.to_string());

    let started = Instant::now();
    scanner.scan(
        &mut rows,
        &CancelToken::new(),
        ScanCallbacks::new().on_debug(&on_debug),
    );
    println!("scan: {:?}", started.elapsed());
    assert!(rows[0].phash.is_some(), "{:?}", messages.lock().unwrap());
    assert_eq!(registry.live(), 0);
    assert_launches_gone(&dir, 1);
}

// ------------------------------------- Plan 4 Task A5 (U-D3): settle wait

/// A page with a black block `#b` styled by `css`, and `script` run in
/// its head.
fn anim_page(css: &str, script: &str) -> String {
    format!(
        "<html><head><style>body{{margin:0;background:#fff}}\
         #b{{position:absolute;left:0;top:0;width:683px;height:681px;background:#000}}\
         {css}</style><script>{script}</script></head><body><div id=\"b\"></div></body></html>"
    )
}

/// `settle_animations` on `url` after `get`: its time and result.
fn settle(b: &mut Browser, url: &str) -> (Duration, Result<(), String>) {
    get(b, url).unwrap_or_else(|e| panic!("{url}: {e}"));
    let started = Instant::now();
    let r = b
        .settle_animations(&CancelToken::new())
        .map_err(|e| e.to_string());
    (started.elapsed(), r)
}

/// The block's animations still running.
fn running_animations(b: &mut Browser) -> Value {
    evaluate(
        b,
        "document.getElementById('b').getAnimations()\
         .filter(a => a.playState === 'running').length",
    )
}

#[test]
fn settle_animations_waits_for_a_fade() {
    let Some(chrome) = chrome() else { return };
    let web = page_server();
    let g = page_guard(&web);
    let registry = BrowserRegistry::default();
    let mut b = launch(&guarded(chrome, &g, Duration::from_secs(12)), &registry);

    // A static page costs about two frames.
    let (took, r) = settle(&mut b, "http://page.test/fast");
    println!("static: {took:?}");
    r.expect("static");
    assert!(took < Duration::from_millis(300), "static: {took:?}");

    // A 300 ms fade has finished when the wait ends.
    let (took, r) = settle(&mut b, "http://page.test/anim-fade");
    println!("fade: {took:?}");
    r.expect("fade");
    assert_eq!(running_animations(&mut b), 0, "fade: {took:?}");
    assert!(took < Duration::from_millis(1000), "fade: {took:?}");

    // An infinite animation, or one longer than the bound, is not
    // waited for.
    for url in [
        "http://page.test/anim-infinite",
        "http://page.test/anim-long",
    ] {
        let (took, r) = settle(&mut b, url);
        println!("{url}: {took:?}");
        r.unwrap_or_else(|e| panic!("{url}: {e}"));
        assert_eq!(running_animations(&mut b), 1, "{url}");
        assert!(took < Duration::from_millis(300), "{url}: {took:?}");
    }

    // The page's own getAnimations, Promise, setTimeout and rAF are not
    // the wait's: it runs in an isolated world.
    let (took, r) = settle(&mut b, "http://page.test/anim-hostile");
    println!("hostile: {took:?}");
    r.expect("hostile");
    let left = evaluate(
        &mut b,
        "Element.prototype.getAnimations.call(document.getElementById('b'))\
         .filter(a => a.playState === 'running').length",
    );
    assert_eq!(left, 0, "hostile: {took:?}");
    assert!(took < Duration::from_millis(1500), "hostile: {took:?}");

    // A page whose main thread never yields is captured anyway: the wait
    // gives up at its 2 s bound, without an error.
    let (took, r) = settle(&mut b, "http://page.test/anim-busy");
    println!("busy: {took:?}");
    r.expect("busy");
    assert!(took < Duration::from_millis(2500), "busy: {took:?}");
    drop(b);
    assert_eq!(registry.live(), 0);
}

#[test]
fn settle_animations_cancels_within_200ms() {
    let Some(chrome) = chrome() else { return };
    let web = page_server();
    let g = page_guard(&web);
    let registry = BrowserRegistry::default();
    let mut b = launch(&guarded(chrome, &g, Duration::from_secs(12)), &registry);
    get(&mut b, "http://page.test/anim-busy").expect("get");
    let cancel = CancelToken::new();
    let at: Arc<Mutex<Option<Instant>>> = Arc::default();
    let (c, a) = (cancel.clone(), at.clone());
    let canceller = thread::spawn(move || {
        thread::sleep(Duration::from_millis(300));
        *a.lock().unwrap() = Some(Instant::now());
        c.cancel();
    });
    let err = b.settle_animations(&cancel).unwrap_err().to_string();
    let ended = Instant::now();
    canceller.join().unwrap();
    let cancelled_at = at.lock().unwrap().expect("cancelled");
    assert_eq!(err, "cancelled");
    assert!(
        ended.duration_since(cancelled_at) < Duration::from_millis(200),
        "{:?} after cancel",
        ended.duration_since(cancelled_at)
    );
    drop(b);
    assert_eq!(registry.live(), 0);
}
