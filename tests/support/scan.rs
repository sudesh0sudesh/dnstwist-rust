//! Shared helpers for the scanner tests: upstream's scan fixtures, the
//! options a scenario runs with, and rows as upstream's dicts.

use super::fakes::{FakeDns, Scenario, scenario_dir};
use dnstwist::testing::TestHooks;
use dnstwist::{CliStyle, Format, Permutation, ScanOptions};
use serde_json::{Map, Value, json};
use std::path::PathBuf;

/// `tests/golden/scan/<name>.json`.
pub fn fixture(name: &str) -> Value {
    let path =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(format!("tests/golden/scan/{name}.json"));
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

/// Scenarios the DNS pipeline alone decides: no banners, mxcheck, WHOIS
/// or GeoIP (those arrive with later tasks).
pub fn dns_only(scenario: &Scenario) -> bool {
    let o = &scenario.json["options"];
    ["banners", "mxcheck", "whois", "geoip"]
        .iter()
        .all(|k| !o[k].as_bool().unwrap())
}

/// Scenarios that add banners or mxcheck to the DNS pipeline, but no
/// WHOIS or GeoIP.
pub fn net_only(scenario: &Scenario) -> bool {
    let o = &scenario.json["options"];
    let flag = |k: &str| o[k].as_bool().unwrap();
    (flag("banners") || flag("mxcheck")) && !flag("whois") && !flag("geoip")
}

fn names_where(keep: impl Fn(&Scenario) -> bool) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(scenario_dir())
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .filter_map(|n| n.strip_suffix(".json").map(str::to_string))
        .filter(|n| keep(&Scenario::load(n)))
        .collect();
    names.sort();
    names
}

/// The names of the DNS-only scenarios, sorted.
pub fn dns_only_names() -> Vec<String> {
    names_where(dns_only)
}

/// The names of the banner and mxcheck scenarios, sorted.
pub fn net_only_names() -> Vec<String> {
    names_where(net_only)
}

/// The names of the WHOIS scenarios, sorted.
pub fn whois_names() -> Vec<String> {
    names_where(|s| s.json["options"]["whois"].as_bool().unwrap())
}

/// The names of the GeoIP scenarios, sorted.
pub fn geoip_names() -> Vec<String> {
    names_where(|s| s.json["options"]["geoip"].as_bool().unwrap())
}

/// A scenario's vendored GeoIP database (`geoip_db`), if any.
pub fn geoip_db(scenario: &Scenario) -> Option<PathBuf> {
    let file = match scenario.json["geoip_db"].as_str()? {
        "country" => "GeoIP2-Country-Test.mmdb",
        "city" => "GeoIP2-City-Test.mmdb",
        other => panic!("unknown geoip_db {other}"),
    };
    Some(
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests/data")
            .join(file),
    )
}

/// The fixture's expected rows and output: `rows_expected_rust` and
/// `output_expected_rust` when present, else `rows` and `output`.
pub fn expected(fixture: &Value) -> (Vec<Value>, String) {
    let pick = |rust: &str, plain: &str| {
        if fixture.get(rust).is_some() {
            fixture[rust].clone()
        } else {
            fixture[plain].clone()
        }
    };
    (
        pick("rows_expected_rust", "rows")
            .as_array()
            .unwrap()
            .clone(),
        pick("output_expected_rust", "output")
            .as_str()
            .unwrap()
            .to_string(),
    )
}

/// Options for a scenario: the fixture's tunables and the fakes' addresses.
pub fn options(fixture: &Value, fakes: &[FakeDns], threads: usize) -> ScanOptions {
    let t = &fixture["tunables"];
    let mut o = ScanOptions::default();
    o.threads = threads;
    o.tunables.dns_timeout = t["REQUEST_TIMEOUT_DNS"].as_f64().unwrap();
    o.tunables.dns_retries = t["REQUEST_RETRIES_DNS"].as_i64().unwrap();
    o.tunables.http_timeout = t["REQUEST_TIMEOUT_HTTP"].as_f64().unwrap();
    o.tunables.smtp_timeout = t["REQUEST_TIMEOUT_SMTP"].as_f64().unwrap();
    o.test_hooks = TestHooks {
        dns_servers: fakes.iter().map(|f| f.addr).collect(),
        connect_map: Some(Vec::new()),
        shuffle_seed: Some(7),
        ..TestHooks::default()
    };
    o
}

pub fn scenario_rows(scenario: &Scenario) -> Vec<Permutation> {
    scenario.json["rows"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| Permutation::new(r["fuzzer"].as_str().unwrap(), r["domain"].as_str().unwrap()))
        .collect()
}

/// A row as upstream's dict: only the present keys (never `dns_status`,
/// which upstream does not have).
pub fn row_json(p: &Permutation) -> Value {
    let mut m = Map::new();
    m.insert("fuzzer".into(), json!(p.fuzzer));
    m.insert("domain".into(), json!(p.domain));
    let lists = [
        ("dns_ns", &p.dns_ns),
        ("dns_a", &p.dns_a),
        ("dns_aaaa", &p.dns_aaaa),
        ("dns_mx", &p.dns_mx),
    ];
    for (k, v) in lists {
        if let Some(v) = v {
            m.insert(k.into(), json!(v));
        }
    }
    let strs = [
        ("geoip", &p.geoip),
        ("banner_http", &p.banner_http),
        ("banner_smtp", &p.banner_smtp),
        ("whois_registrar", &p.whois_registrar),
        ("whois_created", &p.whois_created),
    ];
    for (k, v) in strs {
        if let Some(v) = v {
            m.insert(k.into(), json!(v));
        }
    }
    if let Some(v) = p.mx_spy {
        m.insert("mx_spy".into(), json!(v));
    }
    for (k, v) in [("ssdeep", p.ssdeep), ("tlsh", p.tlsh), ("phash", p.phash)] {
        if let Some(v) = v {
            m.insert(k.into(), json!(v));
        }
    }
    Value::Object(m)
}

/// `Format` as run() prints it; nothing for no rows.
pub fn render(rows: &[Permutation], format: &str) -> String {
    if rows.is_empty() {
        return String::new();
    }
    let f = Format::new(rows);
    match format {
        "json" => f.json(),
        "csv" => f.csv(),
        "cli" => f.cli(&CliStyle::PLAIN),
        other => panic!("unknown format {other}"),
    }
}
