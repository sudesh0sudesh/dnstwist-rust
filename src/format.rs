//! Output formats: json, csv, list, cli.

use crate::fuzzer::Permutation;
use crate::idna;
use std::collections::BTreeSet;
use std::fmt::Write as _;

pub struct CliStyle {
    pub blue: &'static str,
    pub yellow: &'static str,
    pub cyan: &'static str,
    pub reset_fg: &'static str,
}

impl CliStyle {
    pub const PLAIN: CliStyle = CliStyle {
        blue: "",
        yellow: "",
        cyan: "",
        reset_fg: "",
    };
    pub const TTY: CliStyle = CliStyle {
        blue: "\x1b[34m",
        yellow: "\x1b[33m",
        cyan: "\x1b[36m",
        reset_fg: "\x1b[39m",
    };
}

pub struct Format<'a> {
    rows: &'a [Permutation],
}

/// A present field value, in the shapes the upstream dict can hold.
enum Val<'a> {
    Str(&'a str),
    List(&'a [String]),
    Bool(bool),
    Int(i64),
}

/// Present fields of a row, sorted by key (matches `sort_keys=True`).
fn fields(p: &Permutation) -> Vec<(&'static str, Val<'_>)> {
    let mut v: Vec<(&'static str, Val<'_>)> = vec![
        ("domain", Val::Str(&p.domain)),
        ("fuzzer", Val::Str(&p.fuzzer)),
    ];
    fn list<'a>(k: &'static str, o: &'a Option<Vec<String>>, v: &mut Vec<(&'static str, Val<'a>)>) {
        if let Some(x) = o {
            v.push((k, Val::List(x)));
        }
    }
    fn string<'a>(k: &'static str, o: &'a Option<String>, v: &mut Vec<(&'static str, Val<'a>)>) {
        if let Some(x) = o {
            v.push((k, Val::Str(x)));
        }
    }
    fn int(k: &'static str, o: &Option<i64>, v: &mut Vec<(&'static str, Val<'_>)>) {
        if let Some(x) = o {
            v.push((k, Val::Int(*x)));
        }
    }
    string("banner_http", &p.banner_http, &mut v);
    string("banner_smtp", &p.banner_smtp, &mut v);
    list("dns_a", &p.dns_a, &mut v);
    list("dns_aaaa", &p.dns_aaaa, &mut v);
    list("dns_mx", &p.dns_mx, &mut v);
    list("dns_ns", &p.dns_ns, &mut v);
    string("geoip", &p.geoip, &mut v);
    if let Some(b) = p.mx_spy {
        v.push(("mx_spy", Val::Bool(b)));
    }
    int("phash", &p.phash, &mut v);
    int("ssdeep", &p.ssdeep, &mut v);
    int("tlsh", &p.tlsh, &mut v);
    string("whois_created", &p.whois_created, &mut v);
    string("whois_registrar", &p.whois_registrar, &mut v);
    v.sort_by(|a, b| a.0.cmp(b.0));
    v
}

fn json_str(s: &str, out: &mut String) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            c if (' '..'\u{7f}').contains(&c) => out.push(c),
            c => {
                let mut buf = [0u16; 2];
                for u in c.encode_utf16(&mut buf) {
                    let _ = write!(out, "\\u{u:04x}");
                }
            }
        }
    }
    out.push('"');
}

fn csv_str(s: &str) -> String {
    if s.contains('"') {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else if s.contains(',') {
        format!("\"{s}\"")
    } else {
        s.to_string()
    }
}

impl<'a> Format<'a> {
    pub fn new(rows: &'a [Permutation]) -> Self {
        Self { rows }
    }

    pub fn json(&self) -> String {
        if self.rows.is_empty() {
            return "[]".to_string();
        }
        let mut out = String::from("[\n");
        for (ri, row) in self.rows.iter().enumerate() {
            if ri > 0 {
                out.push_str(",\n");
            }
            out.push_str("    {\n");
            for (fi, (k, v)) in fields(row).iter().enumerate() {
                if fi > 0 {
                    out.push_str(",\n");
                }
                out.push_str("        ");
                json_str(k, &mut out);
                out.push_str(": ");
                match v {
                    Val::Str(s) => json_str(s, &mut out),
                    Val::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
                    Val::Int(i) => {
                        let _ = write!(out, "{i}");
                    }
                    Val::List([]) => out.push_str("[]"),
                    Val::List(l) => {
                        out.push_str("[\n");
                        for (i, s) in l.iter().enumerate() {
                            if i > 0 {
                                out.push_str(",\n");
                            }
                            out.push_str("            ");
                            json_str(s, &mut out);
                        }
                        out.push_str("\n        ]");
                    }
                }
            }
            out.push_str("\n    }");
        }
        out.push_str("\n]");
        out
    }

    pub fn csv(&self) -> String {
        let mut extra: BTreeSet<&'static str> = BTreeSet::new();
        for r in self.rows {
            for (k, _) in fields(r) {
                if k != "fuzzer" && k != "domain" {
                    extra.insert(k);
                }
            }
        }
        let mut cols = vec!["fuzzer", "domain"];
        cols.extend(extra);
        let mut lines = vec![cols.join(",")];
        for r in self.rows {
            let f = fields(r);
            let row: Vec<String> = cols
                .iter()
                .map(|c| match f.iter().find(|(k, _)| k == c) {
                    None => String::new(),
                    Some((_, Val::Str(s))) => csv_str(s),
                    Some((_, Val::List(l))) => l.join(";"),
                    Some((_, Val::Bool(b))) => (if *b { "True" } else { "False" }).to_string(),
                    Some((_, Val::Int(i))) => i.to_string(),
                })
                .collect();
            lines.push(row.join(","));
        }
        lines.join("\n")
    }

    pub fn list(&self) -> String {
        let mut sorted: Vec<&Permutation> = self.rows.iter().collect();
        sorted.sort();
        sorted
            .iter()
            .map(|p| p.domain.as_str())
            .collect::<Vec<_>>()
            .join("\n")
    }

    pub fn cli(&self, style: &CliStyle) -> String {
        if self.rows.is_empty() {
            return String::new();
        }
        let domains: Vec<String> = self
            .rows
            .iter()
            .map(|r| idna::decode(&r.domain).unwrap_or_else(|_| r.domain.clone()))
            .collect();
        let wfuz = self
            .rows
            .iter()
            .map(|r| r.fuzzer.chars().count())
            .max()
            .unwrap()
            + 1;
        let wdom = domains.iter().map(|d| d.chars().count()).max().unwrap() + 1;
        let kv = |k: &str, v: &str| {
            if k.is_empty() {
                format!("{}{}{}", style.cyan, v, style.reset_fg)
            } else {
                format!("{}{}{}{}{}", style.yellow, k, style.cyan, v, style.reset_fg)
            }
        };
        let mut out = Vec::new();
        for (r, dom) in self.rows.iter().zip(&domains) {
            let mut inf: Vec<String> = Vec::new();
            if let Some(a) = &r.dns_a {
                let mut s = a.join(";");
                if let Some(g) = &r.geoip {
                    s.push_str(&kv("/", &g.replace(' ', "")));
                }
                inf.push(s);
            }
            if let Some(a) = &r.dns_aaaa {
                inf.push(a.join(";"));
            }
            if let Some(a) = &r.dns_ns {
                inf.push(kv("NS:", &a.join(";")));
            }
            if let Some(a) = &r.dns_mx {
                let k = if r.mx_spy == Some(true) {
                    "SPYING-MX:"
                } else {
                    "MX:"
                };
                inf.push(kv(k, &a.join(";")));
            }
            for (k, v) in [
                ("HTTP:", &r.banner_http),
                ("SMTP:", &r.banner_smtp),
                ("REGISTRAR:", &r.whois_registrar),
                ("CREATED:", &r.whois_created),
            ] {
                if let Some(v) = v {
                    inf.push(kv(k, v));
                }
            }
            for (k, v) in [
                ("SSDEEP:", r.ssdeep),
                ("TLSH:", r.tlsh),
                ("PHASH:", r.phash),
            ] {
                if let Some(v) = v.filter(|v| *v > 0) {
                    inf.push(kv(k, &format!("{v}%")));
                }
            }
            let info = if inf.is_empty() {
                "-".to_string()
            } else {
                inf.join(" ")
            };
            out.push(format!(
                "{}{:<wfuz$}{} {:<wdom$} {}",
                style.blue, r.fuzzer, style.reset_fg, dom, info
            ));
        }
        out.join("\n")
    }
}
