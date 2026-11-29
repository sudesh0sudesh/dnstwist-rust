use dnstwist::format::{CliStyle, Format};
use dnstwist::fuzzer::Permutation;
use serde_json::Value;
use std::fs;

const DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/golden/format/");

fn read(name: &str) -> String {
    fs::read_to_string(format!("{DIR}{name}")).unwrap()
}

fn strs(v: &Value) -> Option<Vec<String>> {
    v.as_array()
        .map(|a| a.iter().map(|x| x.as_str().unwrap().to_string()).collect())
}

fn rows() -> Vec<Permutation> {
    let v: Value = serde_json::from_str(&read("rows.json")).unwrap();
    v.as_array()
        .unwrap()
        .iter()
        .map(|o| {
            let s = |k: &str| o.get(k).map(|x| x.as_str().unwrap().to_string());
            let i = |k: &str| o.get(k).map(|x| x.as_i64().unwrap());
            Permutation {
                fuzzer: s("fuzzer").unwrap(),
                domain: s("domain").unwrap(),
                dns_a: o.get("dns_a").and_then(strs),
                dns_aaaa: o.get("dns_aaaa").and_then(strs),
                dns_ns: o.get("dns_ns").and_then(strs),
                dns_mx: o.get("dns_mx").and_then(strs),
                geoip: s("geoip"),
                banner_http: s("banner_http"),
                banner_smtp: s("banner_smtp"),
                mx_spy: o.get("mx_spy").map(|x| x.as_bool().unwrap()),
                ssdeep: i("ssdeep"),
                tlsh: i("tlsh"),
                phash: i("phash"),
                whois_registrar: s("whois_registrar"),
                whois_created: s("whois_created"),
                dns_status: None,
            }
        })
        .collect()
}

#[test]
fn json_matches_python() {
    assert_eq!(Format::new(&rows()).json(), read("out.json"));
}

#[test]
fn csv_matches_python_except_deviation_12() {
    let got = Format::new(&rows()).csv();
    let expected = read("out.csv.expected_rust");
    assert_eq!(got, expected);
    let py = read("out.csv");
    let diff: Vec<_> = py
        .lines()
        .zip(expected.lines())
        .filter(|(a, b)| a != b)
        .collect();
    assert_eq!(diff.len(), 1);
    assert!(diff[0].0.contains('"'));
}

#[test]
fn list_matches_python() {
    assert_eq!(Format::new(&rows()).list(), read("out.list"));
}

#[test]
fn cli_matches_python_plain_and_tty() {
    let r = rows();
    let f = Format::new(&r);
    assert_eq!(f.cli(&CliStyle::PLAIN), read("out.cli.plain.expected_rust"));
    assert_eq!(f.cli(&CliStyle::TTY), read("out.cli.tty.expected_rust"));
}

#[test]
fn empty_rows() {
    let f = Format::new(&[]);
    assert_eq!(f.json(), "[]");
    assert_eq!(f.csv(), "fuzzer,domain");
    assert_eq!(f.list(), "");
    assert_eq!(f.cli(&CliStyle::PLAIN), "");
}

#[test]
fn dns_status_column_always_there_when_on() {
    use dnstwist::DnsStatus;
    let r = rows();
    let on = Format::new(&r).with_dns_status(true);
    // No row has a status: JSON is upstream's, CSV still gets the column.
    assert_eq!(on.json(), read("out.json"));
    let csv = on.csv();
    let header = csv.lines().next().unwrap();
    let cols: Vec<&str> = header.split(',').collect();
    assert!(cols.contains(&"dns_status"), "{header}");
    let mut sorted = cols[2..].to_vec();
    sorted.sort_unstable();
    assert_eq!(cols[2..], sorted[..], "sorted key order");
    // Its cells are empty: exactly where a status would go.
    let marked: Vec<Permutation> = r
        .iter()
        .map(|p| Permutation {
            dns_status: Some(DnsStatus::NotScanned),
            ..p.clone()
        })
        .collect();
    let filled = Format::new(&marked).with_dns_status(true).csv();
    assert_eq!(filled.matches(",not_scanned").count(), r.len());
    assert_eq!(filled.replace(",not_scanned", ","), csv);
    assert_eq!(
        Format::new(&[]).with_dns_status(true).csv(),
        "fuzzer,domain,dns_status"
    );
}
