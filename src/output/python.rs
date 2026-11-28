use crate::{
    Format, Result,
    engine::{Batch, Mode},
    evidence::UpstreamReport,
};
use serde::Serialize;
use serde_json::{Map, Value};
use std::collections::BTreeSet;
use std::fmt::Write as _;

struct Row<'a> {
    fuzzer: &'static str,
    domain: &'a str,
    fields: Map<String, Value>,
}

pub fn serialize(
    batch: &Batch,
    upstream: Option<&UpstreamReport>,
    format: Format,
    all_dns: bool,
) -> Result<Vec<u8>> {
    serialize_with_modes(batch, upstream, format, all_dns, None)
}

/// Serialize a compatible report using the supplied order for ordinary fuzzers.
/// The original row and suffix modes retain Python's fixed precedence.
pub fn serialize_with_modes(
    batch: &Batch,
    upstream: Option<&UpstreamReport>,
    format: Format,
    all_dns: bool,
    modes: Option<&[Mode]>,
) -> Result<Vec<u8>> {
    let mut rows: Vec<_> = batch
        .candidates
        .iter()
        .map(|candidate| {
            let mut fields = upstream
                .and_then(|report| report.get(&candidate.name))
                .cloned()
                .unwrap_or_default();
            for (field, value) in &mut fields {
                if !all_dns
                    && field.starts_with("dns_")
                    && let Some(records) = value.as_array_mut()
                {
                    records.truncate(1);
                }
            }
            Ok(Row {
                fuzzer: candidate
                    .reasons
                    .contains(&Mode::Original)
                    .then_some(Mode::Original)
                    .or_else(|| {
                        modes.and_then(|modes| {
                            modes.iter().copied().find(|mode| {
                                !mode.alternate_suffix() && candidate.reasons.contains(mode)
                            })
                        })
                    })
                    .or_else(|| Mode::python_primary(&candidate.reasons))
                    .ok_or("candidate must have at least one reason")?
                    .label(),
                domain: &candidate.name,
                fields,
            })
        })
        .collect::<Result<_>>()?;
    rows.sort_unstable_by_key(|row| (row.fuzzer, row.domain));
    for group in rows.chunk_by_mut(|left, right| left.fuzzer == right.fuzzer) {
        // With mixed evidence Python's pairwise ordering is not transitive.
        // Use domain order for that group and the upstream DNS key otherwise.
        if group.iter().all(|row| !row.fields.is_empty()) {
            group.sort_by_cached_key(|row| {
                let address = row
                    .fields
                    .get("dns_a")
                    .and_then(Value::as_array)
                    .and_then(|addresses| addresses.first())
                    .and_then(Value::as_str)
                    .unwrap_or_default();
                format!("{address}{}", row.domain)
            });
        }
    }
    match format {
        Format::List => {
            let mut bytes = Vec::new();
            for row in rows {
                bytes.extend_from_slice(row.domain.as_bytes());
                bytes.push(b'\n');
            }
            Ok(bytes)
        }
        Format::Json => {
            let records: Vec<_> = rows
                .into_iter()
                .map(|mut row| {
                    row.fields.insert("fuzzer".into(), row.fuzzer.into());
                    row.fields.insert("domain".into(), row.domain.into());
                    row.fields
                })
                .collect();
            let formatter = serde_json::ser::PrettyFormatter::with_indent(b"    ");
            let mut bytes = Vec::new();
            records.serialize(&mut serde_json::Serializer::with_formatter(
                &mut bytes, formatter,
            ))?;
            bytes.push(b'\n');
            Ok(bytes)
        }
        Format::Csv => csv(&rows),
        Format::Cli => Ok(terminal(&rows).into_bytes()),
    }
}

fn csv(rows: &[Row<'_>]) -> Result<Vec<u8>> {
    let columns: BTreeSet<_> = rows
        .iter()
        .flat_map(|row| row.fields.keys().map(String::as_str))
        .collect();
    let mut writer = csv::Writer::from_writer(Vec::new());
    writer.write_record(
        ["fuzzer", "domain"]
            .into_iter()
            .chain(columns.iter().copied()),
    )?;
    for row in rows {
        let fields: Vec<_> = columns
            .iter()
            .map(|key| row.fields.get(*key).map_or_else(String::new, display_value))
            .collect();
        writer.write_record(
            [row.fuzzer, row.domain]
                .into_iter()
                .chain(fields.iter().map(String::as_str))
                .map(|value| super::safe_cell(value).into_owned()),
        )?;
    }
    writer
        .into_inner()
        .map_err(|_| "could not serialize CSV output".into())
}

fn display_value(value: &Value) -> String {
    match value {
        Value::Array(values) => values
            .iter()
            .filter_map(Value::as_str)
            .collect::<Vec<_>>()
            .join(";"),
        Value::String(value) => value.clone(),
        Value::Bool(value) => if *value { "True" } else { "False" }.into(),
        _ => value.to_string(),
    }
}

fn terminal(rows: &[Row<'_>]) -> String {
    let domains: Vec<_> = rows
        .iter()
        .map(|row| idna::domain_to_unicode(row.domain).0)
        .collect();
    let fuzzer_width = rows.iter().map(|row| row.fuzzer.len()).max().unwrap_or(0) + 1;
    let domain_width = domains
        .iter()
        .map(|domain| domain.chars().count())
        .max()
        .unwrap_or(0)
        + 1;
    let mut output = String::new();
    for (row, domain) in rows.iter().zip(domains) {
        let _ = write!(
            output,
            "{:<fuzzer_width$} {domain:<domain_width$} ",
            row.fuzzer
        );
        let details = terminal_details(&row.fields);
        for ch in details.chars() {
            if ch.is_ascii() && !ch.is_ascii_control() {
                output.push(ch);
            } else {
                output.extend(ch.escape_debug());
            }
        }
        output.push('\n');
    }
    output
}

fn terminal_details(fields: &Map<String, Value>) -> String {
    let mut details = Vec::new();
    if let Some(addresses) = fields.get("dns_a") {
        let mut addresses = display_value(addresses);
        if let Some(country) = fields.get("geoip").and_then(Value::as_str) {
            addresses.push('/');
            addresses.push_str(&country.replace(' ', ""));
        }
        details.push(addresses);
    }
    let mx_label = if fields.get("mx_spy").and_then(Value::as_bool) == Some(true) {
        "SPYING-MX:"
    } else {
        "MX:"
    };
    for (key, label) in [
        ("dns_aaaa", ""),
        ("dns_ns", "NS:"),
        ("dns_mx", mx_label),
        ("banner_http", "HTTP:"),
        ("banner_smtp", "SMTP:"),
        ("whois_registrar", "REGISTRAR:"),
        ("whois_created", "CREATED:"),
    ] {
        if let Some(value) = fields.get(key) {
            details.push(format!("{label}{}", display_value(value)));
        }
    }
    for (key, label) in [("ssdeep", "SSDEEP"), ("tlsh", "TLSH"), ("phash", "PHASH")] {
        if let Some(score) = fields
            .get(key)
            .and_then(Value::as_u64)
            .filter(|score| *score > 0)
        {
            details.push(format!("{label}:{score}%"));
        }
    }
    if details.is_empty() {
        "-".into()
    } else {
        details.join(" ")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::Candidate;
    use serde_json::json;

    #[test]
    fn compatible_rows_rank_by_fuzzer_then_dns_and_trim_records_by_default() {
        let mut batch = crate::evidence::tests::sample_batch();
        batch.candidates.push(Candidate {
            name: "xample.com".into(),
            reasons: vec![Mode::Omission],
        });
        let upstream = UpstreamReport::from([
            (
                "exmple.com".into(),
                json!({"dns_a": ["192.0.2.9"], "dns_aaaa": ["2001:db8::9"]})
                    .as_object()
                    .unwrap()
                    .clone(),
            ),
            (
                "xample.com".into(),
                json!({"dns_a": ["192.0.2.1", "192.0.2.2"]})
                    .as_object()
                    .unwrap()
                    .clone(),
            ),
        ]);
        let export = |all| {
            let data = serialize(&batch, Some(&upstream), Format::Json, all).unwrap();
            serde_json::from_slice::<Value>(&data).unwrap()
        };
        let first = export(false);
        assert_eq!(first[0]["domain"], "xample.com");
        assert_eq!(first[0]["fuzzer"], "omission");
        assert_eq!(first[0]["dns_a"], json!(["192.0.2.1"]));
        assert_eq!(export(true)[0]["dns_a"], json!(["192.0.2.1", "192.0.2.2"]));
    }
}
