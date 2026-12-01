//! The format fixtures (`tests/golden/format`): upstream's rows and its
//! renderings of them.

use super::golden;
use dnstwist::fuzzer::Permutation;
use serde_json::Value;

/// A file of `tests/golden/format`.
pub fn read(name: &str) -> String {
    golden::read(&golden::dir("format").join(name))
}

fn strs(v: &Value) -> Option<Vec<String>> {
    v.as_array()
        .map(|a| a.iter().map(|x| x.as_str().unwrap().to_string()).collect())
}

/// `rows.json` as rows.
pub fn rows() -> Vec<Permutation> {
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
                dns_spf: o.get("dns_spf").and_then(strs),
                dns_dmarc: o.get("dns_dmarc").and_then(strs),
                dns_caa: o.get("dns_caa").and_then(strs),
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
                wildcard: None,
            }
        })
        .collect()
}
