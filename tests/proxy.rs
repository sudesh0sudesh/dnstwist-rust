//! Proxy settings against CPython 3.12.16's `urllib.request`:
//! `getproxies_environment`, `proxy_bypass_environment`,
//! `_proxy_bypass_macosx_sysconf` and the darwin `getproxies` /
//! `proxy_bypass` over `_scproxy` dicts read from `scutil --proxy`. Written
//! by `tools/reference/golden.py --proxy-only`.

mod support;

use dnstwist::testing::{Proxies, SysconfSettings, TestHooks, parse_scutil};
use serde_json::Value;

fn golden() -> Value {
    support::golden::json(&support::golden::dir("").join("proxy.json"))
}

fn section<'a>(value: &'a Value, name: &str) -> &'a Vec<Value> {
    let rows = value[name].as_array().unwrap();
    assert!(!rows.is_empty(), "{name} is empty");
    rows
}

fn pairs(value: &Value) -> Vec<(String, String)> {
    value
        .as_array()
        .unwrap()
        .iter()
        .map(|p| {
            (
                p[0].as_str().unwrap().to_string(),
                p[1].as_str().unwrap().to_string(),
            )
        })
        .collect()
}

fn hosts(value: &Value) -> Vec<(&str, bool)> {
    value
        .as_array()
        .unwrap()
        .iter()
        .map(|p| (p[0].as_str().unwrap(), p[1].as_bool().unwrap()))
        .collect()
}

fn settings(value: &Value) -> SysconfSettings {
    SysconfSettings {
        exclude_simple: value["exclude_simple"].as_bool().unwrap(),
        exceptions: value
            .get("exceptions")
            .map(|e| {
                e.as_array()
                    .unwrap()
                    .iter()
                    .map(|s| s.as_str().unwrap().to_string())
                    .collect()
            })
            .unwrap_or_default(),
    }
}

fn report(what: &str, total: usize, failures: Vec<String>) {
    assert!(
        failures.is_empty(),
        "{what}: {} of {total} cases differ:\n{}",
        failures.len(),
        failures.join("\n")
    );
}

/// Checks `bypass` and `for_url` against urllib's `proxy_bypass(host)`.
fn check_bypass(p: &Proxies, case: &Value, failures: &mut Vec<String>) -> usize {
    let rows = hosts(&case["bypass"]);
    let http = p
        .entries()
        .iter()
        .rev()
        .find(|(k, _)| k == "http")
        .map(|(_, v)| v.as_str());
    for &(host, want) in &rows {
        if p.bypass(host) != want {
            failures.push(format!("{case}: bypass({host:?}) != {want}"));
        }
        // ProxyHandler: `if req.host and proxy_bypass(req.host): return None`.
        let via = if !host.is_empty() && want { None } else { http };
        if p.for_url("http", host) != via {
            failures.push(format!("{case}: for_url(http, {host:?}) != {via:?}"));
        }
    }
    rows.len()
}

#[test]
fn environment_matches_getproxies() {
    let g = golden();
    let cases = section(&g, "environment");
    assert!(cases.len() >= 30, "only {} environments", cases.len());
    let mut failures = Vec::new();
    for case in cases {
        let p = Proxies::from_parts(&pairs(&case["env"]), None);
        let want = pairs(&case["getproxies"]);
        if p.entries() != want.as_slice() {
            failures.push(format!("{case}: got {:?}", p.entries()));
        }
        if p.is_empty() != want.is_empty() {
            failures.push(format!("{case}: is_empty {}", p.is_empty()));
        }
    }
    report("getproxies_environment", cases.len(), failures);
}

#[test]
fn bypass_matches_proxy_bypass_environment() {
    let g = golden();
    let cases = section(&g, "environment");
    let mut failures = Vec::new();
    let mut total = 0;
    for case in cases {
        let p = Proxies::from_parts(&pairs(&case["env"]), None);
        total += check_bypass(&p, case, &mut failures);
    }
    assert!(total >= 800, "only {total} cases");
    report("proxy_bypass_environment", total, failures);
}

#[test]
fn sysconf_bypass_matches() {
    let g = golden();
    let cases = section(&g, "sysconf");
    assert!(cases.len() >= 20, "only {} settings", cases.len());
    let mut failures = Vec::new();
    let mut total = 0;
    for case in cases {
        let s = settings(&case["settings"]);
        for (host, want) in hosts(&case["bypass"]) {
            total += 1;
            if s.bypass(host) != want {
                failures.push(format!("{}: bypass({host:?}) != {want}", case["settings"]));
            }
        }
    }
    report("_proxy_bypass_macosx_sysconf", total, failures);
}

#[test]
fn scutil_parse() {
    let g = golden();
    let samples = section(&g, "scutil");
    assert_eq!(samples.len(), 4);
    let mut failures = Vec::new();
    let mut total = 0;
    let text_of = |name: &str| {
        samples
            .iter()
            .find(|s| s["name"] == name)
            .unwrap()
            .get("text")
            .unwrap()
            .as_str()
            .unwrap()
            .to_string()
    };
    for s in samples {
        let text = s["text"].as_str().unwrap();
        let (proxies, sysconf) = parse_scutil(text).expect("parses");
        assert_eq!(proxies, pairs(&s["scproxy_get_proxies"]), "{}", s["name"]);
        assert_eq!(
            sysconf,
            settings(&s["scproxy_get_proxy_settings"]),
            "{}",
            s["name"]
        );
        let p = Proxies::from_parts(&[], Some(text));
        assert_eq!(p.entries(), pairs(&s["getproxies"]).as_slice());
        total += check_bypass(&p, s, &mut failures);
    }
    // getproxies() and proxy_bypass(): the environment wins when it gives
    // anything at all.
    for case in section(&g, "dispatch") {
        let text = text_of(case["scutil"].as_str().unwrap());
        let p = Proxies::from_parts(&pairs(&case["env"]), Some(&text));
        assert_eq!(p.entries(), pairs(&case["getproxies"]).as_slice(), "{case}");
        total += check_bypass(&p, case, &mut failures);
    }
    report("darwin getproxies/proxy_bypass", total, failures);

    // Output that does not have scutil's shape gives no proxies.
    let enabled = "<dictionary> {\n  HTTPEnable : 1\n  HTTPProxy : p.test\n}\n";
    assert!(!Proxies::from_parts(&[], Some(enabled)).is_empty());
    for bad in [
        "",
        "No proxies\n",
        "<dictionary> {\n  HTTPEnable : 1\n  HTTPProxy : p.test\n",
        "<dictionary> {\n  HTTPEnable : yes\n  HTTPProxy : p.test\n}\n",
        "<dictionary> {\n  HTTPEnable : 1\n  HTTPPort : 80x\n  HTTPProxy : p.test\n}\n",
        "<dictionary> {\n  HTTPEnable : 1\n  HTTPProxy : p.test\n}\ntrailing\n",
        "<array> {\n  0 : x\n}\n",
    ] {
        assert_eq!(parse_scutil(bad), None, "{bad:?}");
        assert!(Proxies::from_parts(&[], Some(bad)).is_empty(), "{bad:?}");
    }
}

fn env(vars: &[(&str, &str)]) -> Vec<(String, String)> {
    vars.iter()
        .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
        .collect()
}

#[test]
fn chrome_argument_order() {
    let p = Proxies::from_parts(
        &env(&[
            ("https_proxy", "http://s:1"),
            ("no_proxy", "example.com"),
            ("HTTP_PROXY", "http://h:1"),
        ]),
        None,
    );
    assert_eq!(
        p.chrome_argument().as_deref(),
        Some("--proxy-server=https=http://s:1;no=example.com;http=http://h:1")
    );
    // Chrome gets no bypass: the `no` entry is only another scheme to it.
    assert_eq!(p.for_scheme_no_bypass("https"), Some("http://s:1"));
    assert_eq!(p.for_scheme_no_bypass("http"), Some("http://h:1"));
    assert_eq!(p.for_scheme_no_bypass("ftp"), None);
    assert_eq!(p.for_url("http", "example.com"), None);
    assert_eq!(p.for_url("http", "other.test"), Some("http://h:1"));
    assert_eq!(p.for_url("ftp", "other.test"), None);
    let none = Proxies::from_parts(&[], None);
    assert!(none.is_empty());
    assert_eq!(none.chrome_argument(), None);
    assert_eq!(none.for_scheme_no_bypass("http"), None);
    assert_eq!(Proxies::default().chrome_argument(), None);
}

/// Chromium uses a `socks=` entry for every scheme without its own, which
/// the guard proxy cannot chain to (Plan 3 ruling R7).
#[test]
fn socks_entry_is_reported() {
    let p = |vars: &[(&str, &str)]| Proxies::from_parts(&env(vars), None);
    assert!(p(&[("SOCKS_PROXY", "socks5://h:1")]).has_socks());
    assert!(p(&[("http_proxy", "http://h:1"), ("socks_proxy", "h:2")]).has_socks());
    assert!(!p(&[("http_proxy", "socks5://h:1")]).has_socks());
    assert!(!p(&[("socks5_proxy", "socks5://h:1")]).has_socks());
    assert!(!p(&[]).has_socks());
    // `_scproxy` reads no SOCKS setting, so macOS's never gives one.
    let scutil =
        "<dictionary> {\n  SOCKSEnable : 1\n  SOCKSPort : 1080\n  SOCKSProxy : s.test\n}\n";
    assert!(!Proxies::from_parts(&[], Some(scutil)).has_socks());
}

#[test]
fn distinct_values_first_seen() {
    let p = Proxies::from_parts(
        &env(&[
            ("https_proxy", "http://b:1"),
            ("http_proxy", "http://a:1"),
            ("ftp_proxy", "http://b:1"),
            ("no_proxy", "localhost"),
            ("all_proxy", "http://a:1"),
        ]),
        None,
    );
    assert_eq!(
        p.distinct_values(),
        ["http://b:1", "http://a:1", "localhost"]
    );
    assert!(Proxies::default().distinct_values().is_empty());
}

fn hook_proxies() -> Vec<(String, String)> {
    env(&[("http", "http://hook.test:8080"), ("no", "skip.test")])
}

#[test]
fn hook_overrides_system() {
    for hooks in [
        TestHooks {
            proxies: Some(hook_proxies()),
            ..TestHooks::default()
        },
        TestHooks {
            proxies: Some(hook_proxies()),
            connect_map: Some(Vec::new()),
            dns_servers: vec!["127.0.0.1:9".parse().unwrap()],
            ..TestHooks::default()
        },
    ] {
        let p = Proxies::system(&hooks);
        assert_eq!(p.entries(), hook_proxies().as_slice());
        // The bypass comes from the `no` entry.
        assert_eq!(p.for_url("http", "a.skip.test"), None);
        assert_eq!(p.for_url("http", "a.test"), Some("http://hook.test:8080"));
    }
    let empty = TestHooks {
        proxies: Some(Vec::new()),
        ..TestHooks::default()
    };
    assert!(Proxies::system(&empty).is_empty());
}

/// Set in the process that runs [`network_hooks_mean_no_system_proxies`]
/// with a proxy in its environment.
const CHILD: &str = "DNSTWIST_RUST_PROXY_CHILD";

#[test]
fn network_hooks_mean_no_system_proxies() {
    if std::env::var_os(CHILD).is_none() {
        let out = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "network_hooks_mean_no_system_proxies"])
            .env("http_proxy", "http://env.test:3128")
            .env(CHILD, "1")
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(out.status.success(), "{stdout}");
        assert!(stdout.contains("1 passed"), "{stdout}");
        return;
    }
    let plain = Proxies::system(&TestHooks::default());
    assert_eq!(
        plain.for_scheme_no_bypass("http"),
        Some("http://env.test:3128")
    );
    for hooks in [
        TestHooks {
            connect_map: Some(Vec::new()),
            ..TestHooks::default()
        },
        TestHooks {
            dns_servers: vec!["127.0.0.1:9".parse().unwrap()],
            ..TestHooks::default()
        },
        TestHooks {
            resolve_map: Some(Vec::new()),
            ..TestHooks::default()
        },
    ] {
        let p = Proxies::system(&hooks);
        assert!(p.is_empty(), "{:?}", p.entries());
        assert_eq!(p.chrome_argument(), None);
    }
}

#[cfg(feature = "test-hooks")]
#[test]
fn hooks_json_sets_proxies() {
    let hooks: TestHooks =
        serde_json::from_str(r#"{"proxies": [["http", "http://p.test:1"], ["no", "*"]]}"#).unwrap();
    assert_eq!(
        hooks.proxies,
        Some(env(&[("http", "http://p.test:1"), ("no", "*")]))
    );
    let p = Proxies::system(&hooks);
    assert_eq!(p.for_url("http", "any.test"), None);
    assert_eq!(p.for_scheme_no_bypass("http"), Some("http://p.test:1"));
}

#[cfg(feature = "test-hooks")]
#[test]
fn hooks_json_sets_resolve_map() {
    let hooks: TestHooks =
        serde_json::from_str(r#"{"resolve_map": [["a.test", ["127.0.0.1", "::1"]]]}"#).unwrap();
    let want: Vec<(String, Vec<std::net::IpAddr>)> = vec![(
        "a.test".to_string(),
        vec!["127.0.0.1".parse().unwrap(), "::1".parse().unwrap()],
    )];
    assert_eq!(hooks.resolve_map, Some(want));
    // a network hook: no system proxies
    assert!(Proxies::system(&hooks).is_empty());
}
