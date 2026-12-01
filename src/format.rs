//! Output formats: json, csv, list, cli.

use crate::fuzzer::Permutation;
use crate::idna;
use std::collections::BTreeSet;
use std::fmt::Write as _;

/// Colour escapes for [`Format::cli`].
pub struct CliStyle {
    /// Start of the fuzzer column.
    pub blue: &'static str,
    /// Start of an info key such as `NS:`.
    pub yellow: &'static str,
    /// Start of an info value.
    pub cyan: &'static str,
    /// Reset the foreground colour.
    pub reset_fg: &'static str,
}

impl CliStyle {
    /// No escapes, for output that is not a terminal.
    pub const PLAIN: CliStyle = CliStyle {
        blue: "",
        yellow: "",
        cyan: "",
        reset_fg: "",
    };
    /// Upstream's ANSI colours, for a terminal.
    pub const TTY: CliStyle = CliStyle {
        blue: "\x1b[34m",
        yellow: "\x1b[33m",
        cyan: "\x1b[36m",
        reset_fg: "\x1b[39m",
    };
}

/// Upstream `Format`: renders rows as upstream's output formats, byte for
/// byte (apart from the documented deviations).
pub struct Format<'a> {
    rows: &'a [Permutation],
    /// Print `dns_status` in `json` and `csv` (deviation 20).
    dns_status: bool,
    /// Print `wildcard` in `json` and `csv` (deviation 29).
    wildcard: bool,
}

/// A present field value, in the shapes the upstream dict can hold.
enum Val<'a> {
    Str(&'a str),
    List(&'a [String]),
    Bool(bool),
    Int(i64),
}

/// The fields of the opt-in extra records (deviation 36), joined with
/// ` | ` in `csv` and `cli` because DMARC records contain `;`.
const EXTRA_DNS: [&str; 3] = ["dns_caa", "dns_dmarc", "dns_spf"];

/// The separator for several values of list field `key` in `csv` and `cli`:
/// upstream's `;`, or ` | ` for the extra records (deviation 36).
fn list_sep(key: &str) -> &'static str {
    if EXTRA_DNS.contains(&key) { " | " } else { ";" }
}

/// Present fields of a row, sorted by key (matches `sort_keys=True`), with
/// `dns_status` only when `status` is set and `wildcard` only when
/// `wildcard` is. The extra records (deviation 36) are there whenever the
/// row has them.
fn fields(p: &Permutation, status: bool, wildcard: bool) -> Vec<(&'static str, Val<'_>)> {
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
    list("dns_caa", &p.dns_caa, &mut v);
    list("dns_dmarc", &p.dns_dmarc, &mut v);
    list("dns_mx", &p.dns_mx, &mut v);
    list("dns_ns", &p.dns_ns, &mut v);
    list("dns_spf", &p.dns_spf, &mut v);
    if status && let Some(s) = p.dns_status {
        v.push(("dns_status", Val::Str(s.as_str())));
    }
    string("geoip", &p.geoip, &mut v);
    if let Some(b) = p.mx_spy {
        v.push(("mx_spy", Val::Bool(b)));
    }
    int("phash", &p.phash, &mut v);
    int("ssdeep", &p.ssdeep, &mut v);
    int("tlsh", &p.tlsh, &mut v);
    string("whois_created", &p.whois_created, &mut v);
    string("whois_registrar", &p.whois_registrar, &mut v);
    if wildcard && let Some(b) = p.wildcard {
        v.push(("wildcard", Val::Bool(b)));
    }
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
    if s.contains(['"', '\r', '\n']) {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else if s.contains(',') {
        format!("\"{s}\"")
    } else {
        s.to_string()
    }
}

/// Deviation 15: C0/C1 controls and DEL in server-supplied text become `\xNN`.
fn escape_ctrl(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        if c.is_ascii_control() || ('\u{80}'..='\u{9f}').contains(&c) {
            let _ = write!(out, "\\x{:02x}", c as u32);
        } else {
            out.push(c);
        }
    }
    out
}

impl<'a> Format<'a> {
    /// A formatter over `rows`, rendered in the given order (except
    /// [`Format::list`], which sorts).
    pub fn new(rows: &'a [Permutation]) -> Self {
        Self {
            rows,
            dns_status: false,
            wildcard: false,
        }
    }

    /// With `on`, [`json`](Self::json) and [`csv`](Self::csv) include each
    /// row's [`DnsStatus`](crate::DnsStatus) (deviation 20): the JSON key
    /// `dns_status` with its snake_case name, omitted when the row has
    /// none, and a CSV column of the same name in sorted key order, always
    /// present, empty when the row has none. Off by default, which keeps the output
    /// upstream's. The other formats never show it.
    pub fn with_dns_status(self, on: bool) -> Self {
        Self {
            dns_status: on,
            ..self
        }
    }

    /// With `on`, [`json`](Self::json) and [`csv`](Self::csv) include each
    /// row's [`wildcard`](crate::Permutation::wildcard) mark (deviation
    /// 29): the JSON key `wildcard` (`true` or `false`), omitted when the
    /// row has none, and a CSV column of the same name in sorted key order
    /// (`True`, `False` or empty), always present. Off by default, which
    /// keeps the output upstream's. The other formats never show it.
    pub fn with_wildcard(self, on: bool) -> Self {
        Self {
            wildcard: on,
            ..self
        }
    }

    /// `json.dumps(rows, indent=4, sort_keys=True)`; absent fields are
    /// omitted. No trailing newline.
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
            for (fi, (k, v)) in fields(row, self.dns_status, self.wildcard)
                .iter()
                .enumerate()
            {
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

    /// CSV with a `fuzzer,domain,...` header and one column per field
    /// present in any row; lists are `;`-joined, except the extra records
    /// (`dns_spf`, `dns_dmarc`, `dns_caa`; deviation 36), which are
    /// ` | `-joined. Quoting follows deviation 12. No trailing newline.
    pub fn csv(&self) -> String {
        let mut extra: BTreeSet<&'static str> = BTreeSet::new();
        if self.dns_status {
            // Asked for: the column is there even if no row has a status.
            extra.insert("dns_status");
        }
        if self.wildcard {
            extra.insert("wildcard");
        }
        for r in self.rows {
            for (k, _) in fields(r, self.dns_status, self.wildcard) {
                if k != "fuzzer" && k != "domain" {
                    extra.insert(k);
                }
            }
        }
        let mut cols = vec!["fuzzer", "domain"];
        cols.extend(extra);
        let mut lines = vec![cols.join(",")];
        for r in self.rows {
            let f = fields(r, self.dns_status, self.wildcard);
            let row: Vec<String> = cols
                .iter()
                .map(|c| match f.iter().find(|(k, _)| k == c) {
                    None => String::new(),
                    Some((_, Val::Str(s))) => csv_str(s),
                    Some((k, Val::List(l))) => csv_str(&l.join(list_sep(k))),
                    Some((_, Val::Bool(b))) => (if *b { "True" } else { "False" }).to_string(),
                    Some((_, Val::Int(i))) => i.to_string(),
                })
                .collect();
            lines.push(row.join(","));
        }
        lines.join("\n")
    }

    /// Domain names only, one per line, in [`sort_permutations`] order.
    /// No trailing newline.
    ///
    /// [`sort_permutations`]: crate::sort_permutations
    pub fn list(&self) -> String {
        let order = crate::fuzzer::display_order(self.rows);
        let len = self.rows.iter().map(|p| p.domain.len() + 1).sum::<usize>();
        let mut out = String::with_capacity(len.saturating_sub(1));
        for (n, &i) in order.iter().enumerate() {
            if n > 0 {
                out.push('\n');
            }
            out.push_str(&self.rows[i].domain);
        }
        out
    }

    /// Upstream's aligned table: fuzzer, Unicode domain, then the present
    /// scanner fields (`-` if none), coloured with `style`. The extra
    /// records (deviation 36) follow MX as `SPF:`, `DMARC:` and `CAA:`,
    /// ` | `-joined. Control characters in server-supplied text are
    /// escaped (deviation 15). No trailing newline.
    pub fn cli(&self, style: &CliStyle) -> String {
        if self.rows.is_empty() {
            return String::new();
        }
        let domains: Vec<String> = self
            .rows
            .iter()
            // Keeps the ASCII form where upstream would raise (unreachable for generated candidates).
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
                    s.push_str(&kv("/", &escape_ctrl(&g.replace(' ', ""))));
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
            // Deviation 36: the extra records, when the scan looked them up.
            for (k, key, v) in [
                ("SPF:", "dns_spf", &r.dns_spf),
                ("DMARC:", "dns_dmarc", &r.dns_dmarc),
                ("CAA:", "dns_caa", &r.dns_caa),
            ] {
                if let Some(v) = v {
                    inf.push(kv(k, &escape_ctrl(&v.join(list_sep(key)))));
                }
            }
            for (k, v) in [
                ("HTTP:", &r.banner_http),
                ("SMTP:", &r.banner_smtp),
                ("REGISTRAR:", &r.whois_registrar),
                ("CREATED:", &r.whois_created),
            ] {
                if let Some(v) = v {
                    inf.push(kv(k, &escape_ctrl(v)));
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

#[cfg(test)]
mod tests {
    use super::*;

    fn row_with(f: impl FnOnce(&mut Permutation)) -> Permutation {
        let mut p = Permutation::new("addition", "example.com");
        f(&mut p);
        p
    }

    #[test]
    fn csv_quotes_per_rfc4180() {
        let rows = [row_with(|p| {
            p.banner_http = Some("a\rb".into());
            p.banner_smtp = Some("a\nb".into());
            p.geoip = Some("a,b".into());
            p.whois_registrar = Some("q\"x".into());
            p.dns_ns = Some(vec!["x,y".into(), "z".into()]);
            p.whois_created = Some("=1+1".into());
        })];
        assert_eq!(
            Format::new(&rows).csv(),
            "fuzzer,domain,banner_http,banner_smtp,dns_ns,geoip,whois_created,whois_registrar\n\
             addition,example.com,\"a\rb\",\"a\nb\",\"x,y;z\",\"a,b\",=1+1,\"q\"\"x\""
        );
    }

    #[test]
    fn cli_escapes_control_chars_in_info() {
        let rows = [row_with(|p| {
            p.banner_http = Some("\x1b[31mX\x07\u{85}".into())
        })];
        assert_eq!(
            Format::new(&rows).cli(&CliStyle::PLAIN),
            "addition  example.com  HTTP:\\x1b[31mX\\x07\\x85"
        );
    }

    fn strings(v: &[&str]) -> Option<Vec<String>> {
        Some(v.iter().map(|s| (*s).to_string()).collect())
    }

    /// Deviation 36: the extra records sort in with the other keys and are
    /// JSON arrays.
    #[test]
    fn json_lists_extra_records_in_sorted_key_order() {
        let rows = [row_with(|p| {
            p.dns_a = strings(&["192.0.2.1"]);
            p.dns_mx = strings(&["mx.example.com"]);
            p.dns_spf = strings(&["v=spf1 -all"]);
            p.dns_dmarc = strings(&["v=DMARC1; p=none", "v=DMARC1; p=reject"]);
            p.dns_caa = strings(&[r#"0 issue "ca.test""#]);
        })];
        assert_eq!(
            Format::new(&rows).json(),
            r#"[
    {
        "dns_a": [
            "192.0.2.1"
        ],
        "dns_caa": [
            "0 issue \"ca.test\""
        ],
        "dns_dmarc": [
            "v=DMARC1; p=none",
            "v=DMARC1; p=reject"
        ],
        "dns_mx": [
            "mx.example.com"
        ],
        "dns_spf": [
            "v=spf1 -all"
        ],
        "domain": "example.com",
        "fuzzer": "addition"
    }
]"#
        );
    }

    /// Deviation 36: the columns appear only when a row has the field, and
    /// several records join with ` | ` (DMARC records contain `;`).
    #[test]
    fn csv_adds_columns_only_when_present_and_joins_with_pipe() {
        let plain = [row_with(|p| p.dns_a = strings(&["192.0.2.1", "192.0.2.2"]))];
        assert_eq!(
            Format::new(&plain).csv(),
            "fuzzer,domain,dns_a\naddition,example.com,192.0.2.1;192.0.2.2"
        );
        let rows = [
            row_with(|p| {
                p.dns_a = strings(&["192.0.2.1", "192.0.2.2"]);
                p.dns_dmarc = strings(&["v=DMARC1; p=none", "v=DMARC1; p=reject"]);
                p.dns_caa = strings(&[r#"0 issue "a.test""#, r#"0 iodef "mailto:x@a.test""#]);
            }),
            row_with(|p| p.dns_spf = strings(&["v=spf1 ip4:192.0.2.1,x -all"])),
        ];
        assert_eq!(
            Format::new(&rows).csv(),
            "fuzzer,domain,dns_a,dns_caa,dns_dmarc,dns_spf\n\
             addition,example.com,192.0.2.1;192.0.2.2,\
             \"0 issue \"\"a.test\"\" | 0 iodef \"\"mailto:x@a.test\"\"\",\
             v=DMARC1; p=none | v=DMARC1; p=reject,\n\
             addition,example.com,,,,\"v=spf1 ip4:192.0.2.1,x -all\""
        );
    }

    /// Deviation 36: `SPF:`, `DMARC:` and `CAA:` follow `MX:`, joined with
    /// ` | `, with control characters escaped.
    #[test]
    fn cli_shows_extras_after_mx_escaped() {
        let rows = [row_with(|p| {
            p.dns_a = strings(&["192.0.2.1"]);
            p.dns_mx = strings(&["mx.example.com"]);
            p.dns_spf = strings(&["v=spf1 \x1b[31m-all"]);
            p.dns_dmarc = strings(&["v=DMARC1; p=none", "v=DMARC1; p=reject"]);
            p.dns_caa = strings(&[r#"0 issue "ca.test""#]);
            p.banner_http = Some("nginx".into());
        })];
        assert_eq!(
            Format::new(&rows).cli(&CliStyle::PLAIN),
            "addition  example.com  192.0.2.1 MX:mx.example.com \
             SPF:v=spf1 \\x1b[31m-all DMARC:v=DMARC1; p=none | v=DMARC1; p=reject \
             CAA:0 issue \"ca.test\" HTTP:nginx"
        );
        let tty = Format::new(&rows).cli(&CliStyle::TTY);
        assert!(
            tty.contains("\x1b[33mSPF:\x1b[36mv=spf1 \\x1b[31m-all\x1b[39m"),
            "{tty:?}"
        );
    }

    #[test]
    fn json_str_escapes() {
        let mut out = String::new();
        json_str("\x7f\x00\u{1F600}", &mut out);
        assert_eq!(out, "\"\\u007f\\u0000\\ud83d\\ude00\"");
    }
}
