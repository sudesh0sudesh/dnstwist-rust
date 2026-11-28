pub(crate) mod python;

use crate::{
    Format, Result,
    engine::{Batch, Candidate},
    evidence::{Inspection, Observation, UpstreamReport},
};
use serde::Serialize;
use serde_json::{Map, Value};
use std::borrow::Cow;
use std::io::Write as _;
use std::path::Path;

#[derive(Serialize)]
struct JsonBatch<'a> {
    version: u8,
    scope: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    target: Option<&'a str>,
    profile: &'static str,
    truncated: bool,
    candidates: Vec<JsonCandidate<'a>>,
}

#[derive(Serialize)]
struct JsonCandidate<'a> {
    #[serde(flatten)]
    candidate: &'a Candidate,
    #[serde(skip_serializing_if = "Option::is_none")]
    evidence: Option<&'a [Observation]>,
    #[serde(skip_serializing_if = "Option::is_none")]
    upstream: Option<&'a Map<String, Value>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    records: Option<&'a Map<String, Value>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    scan: Option<&'a Map<String, Value>>,
}

pub fn serialize(
    batch: &Batch,
    inspection: Option<&Inspection>,
    upstream: Option<&UpstreamReport>,
    format: Format,
) -> Result<Vec<u8>> {
    serialize_details(
        batch,
        inspection,
        upstream.map(|report| ("upstream", report)),
        format,
    )
}

pub(crate) fn serialize_details(
    batch: &Batch,
    inspection: Option<&Inspection>,
    metadata: Option<(&'static str, &UpstreamReport)>,
    format: Format,
) -> Result<Vec<u8>> {
    match format {
        Format::Cli => Ok(
            terminal_output(batch, inspection, metadata.map(|(_, report)| report))?.into_bytes(),
        ),
        Format::List => {
            let mut bytes = Vec::new();
            for candidate in &batch.candidates {
                bytes.extend_from_slice(candidate.name.as_bytes());
                bytes.push(b'\n');
            }
            Ok(bytes)
        }
        Format::Json => {
            let result = JsonBatch {
                version: 1,
                scope: &batch.scope,
                target: batch.target.as_deref(),
                profile: batch.profile,
                // Retain the field for readers of the existing JSON schema.
                truncated: false,
                candidates: batch
                    .candidates
                    .iter()
                    .map(|candidate| JsonCandidate {
                        candidate,
                        evidence: inspection.map(|items| observations(items, &candidate.name)),
                        upstream: metadata
                            .filter(|(label, _)| *label == "upstream")
                            .and_then(|(_, report)| report.get(&candidate.name)),
                        records: metadata
                            .filter(|(label, _)| *label == "records")
                            .and_then(|(_, report)| report.get(&candidate.name)),
                        scan: metadata
                            .filter(|(label, _)| *label == "scan")
                            .and_then(|(_, report)| report.get(&candidate.name)),
                    })
                    .collect(),
            };
            json_line(&result)
        }
        Format::Csv => csv_output(batch, inspection, metadata),
    }
}

pub(crate) fn write_file(path: &Path, bytes: &[u8]) -> Result<()> {
    let parent = path
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let mut file = tempfile::NamedTempFile::new_in(parent)?;
    file.write_all(bytes)?;
    file.persist_noclobber(path).map_err(|error| error.error)?;
    Ok(())
}

fn terminal_output(
    batch: &Batch,
    inspection: Option<&Inspection>,
    upstream: Option<&UpstreamReport>,
) -> Result<String> {
    use std::fmt::Write as _;

    let mut result = String::new();
    for candidate in &batch.candidates {
        let (name, status) = idna::domain_to_unicode(&candidate.name);
        let name = if status.is_ok() {
            &name
        } else {
            &candidate.name
        };
        let reasons = reasons(candidate, ", ");
        let _ = write!(result, "{name}\t{reasons}");
        if let Some(items) = inspection {
            let rows = observations(items, &candidate.name);
            result.push('\t');
            if rows.is_empty() {
                result.push('-');
            }
            for (index, row) in rows.iter().enumerate() {
                if index > 0 {
                    result.push_str(", ");
                }
                let _ = write!(result, "{}={}", row.kind.label(), row.status.label());
            }
        }
        if let Some(report) = upstream {
            result.push('\t');
            let details = report
                .get(&candidate.name)
                .map(serde_json::to_string)
                .transpose()?;
            for ch in details.as_deref().unwrap_or("-").chars() {
                if ch.is_ascii() && !ch.is_ascii_control() {
                    result.push(ch);
                } else {
                    result.extend(ch.escape_debug());
                }
            }
        }
        result.push('\n');
    }
    Ok(result)
}

pub(crate) fn json_line(result: &impl Serialize) -> Result<Vec<u8>> {
    let mut bytes = serde_json::to_vec(result).map_err(|_| "could not serialize JSON output")?;
    bytes.push(b'\n');
    Ok(bytes)
}

fn observations<'a>(inspection: &'a Inspection, name: &str) -> &'a [Observation] {
    inspection.get(name).map_or(&[], Vec::as_slice)
}

fn reasons(candidate: &Candidate, separator: &str) -> String {
    candidate
        .reasons
        .iter()
        .map(|mode| mode.label())
        .collect::<Vec<_>>()
        .join(separator)
}

fn csv_output(
    batch: &Batch,
    inspection: Option<&Inspection>,
    metadata: Option<(&'static str, &UpstreamReport)>,
) -> Result<Vec<u8>> {
    let mut writer = csv::Writer::from_writer(Vec::new());
    let header = [
        "candidate",
        "reasons",
        "evidence_kind",
        "evidence_status",
        "observed_at",
        "source",
    ];
    writer.write_record(header.into_iter().chain(metadata.map(|(label, _)| label)))?;
    for candidate in &batch.candidates {
        let reasons = reasons(candidate, ";");
        let name = safe_cell(&candidate.name);
        let reasons = safe_cell(&reasons);
        let rows = inspection.map_or(&[][..], |items| observations(items, &candidate.name));
        let details = metadata
            .and_then(|(_, report)| report.get(&candidate.name))
            .map(serde_json::to_string)
            .transpose()?
            .unwrap_or_default();
        let rows = rows.iter().map(Some).chain(rows.is_empty().then_some(None));
        for (index, record) in rows.enumerate() {
            let observed_at = record.map(|row| row.observed_at.to_string());
            let source = record.map(|row| safe_cell(&row.source));
            let cells = [
                name.as_ref(),
                reasons.as_ref(),
                record.map_or("", |row| row.kind.label()),
                record.map_or("", |row| row.status.label()),
                observed_at.as_deref().unwrap_or_default(),
                source.as_deref().unwrap_or_default(),
            ];
            let details = metadata.map(|_| if index == 0 { details.as_str() } else { "" });
            writer.write_record(cells.into_iter().chain(details))?;
        }
    }
    writer
        .into_inner()
        .map_err(|_| "could not serialize CSV output".into())
}

fn safe_cell(value: &str) -> Cow<'_, str> {
    let first = value
        .trim_start_matches(|c: char| c.is_whitespace() || c == '\u{feff}')
        .chars()
        .next();
    if matches!(
        first,
        Some('=' | '+' | '-' | '@' | '＝' | '＋' | '－' | '＠')
    ) {
        Cow::Owned(format!("'{value}"))
    } else {
        Cow::Borrowed(value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::evidence::{Kind, Observation, Status, tests::sample_batch};

    #[test]
    fn output_round_trips_and_protects_spreadsheet_cells() {
        let batch = sample_batch();
        let inspection = Inspection::from([(
            "exmple.com".into(),
            vec![Observation {
                domain: "exmple.com".into(),
                kind: Kind::Ct,
                source: " =1+1, local".into(),
                observed_at: 42,
                status: Status::Observed,
            }],
        )]);
        let json = serialize(&batch, Some(&inspection), None, Format::Json).unwrap();
        let report: serde_json::Value = serde_json::from_slice(&json).unwrap();
        assert_eq!(
            report["candidates"][0]["evidence"][0]["source"],
            " =1+1, local"
        );

        let csv = serialize(&batch, Some(&inspection), None, Format::Csv).unwrap();
        let mut reader = csv::Reader::from_reader(csv.as_slice());
        let record = reader.records().next().unwrap().unwrap();
        assert_eq!(&record[0], "exmple.com");
        assert_eq!(&record[5], "' =1+1, local");

        let list = serialize(&batch, Some(&inspection), None, Format::List).unwrap();
        assert_eq!(list, b"exmple.com\n");
    }

    #[test]
    fn csv_protects_full_width_formula_prefixes_without_changing_json() {
        for marker in ['＝', '＋', '－', '＠'] {
            let source = format!("\u{feff} {marker}fixture");
            let bytes = serde_json::to_vec(&serde_json::json!({
                "version": 1,
                "rows": [{
                    "domain": "exmple.com", "kind": "ct", "source": source,
                    "observed_at": 42, "status": "observed",
                }],
            }))
            .unwrap();
            let batch = sample_batch();
            let inspection = crate::evidence::inspect(&batch, bytes.as_slice()).unwrap();
            let csv = serialize(&batch, Some(&inspection), None, Format::Csv).unwrap();
            let mut reader = csv::Reader::from_reader(csv.as_slice());
            let row = reader.records().next().unwrap().unwrap();
            assert_eq!(&row[5], format!("'{source}"));

            let json = serialize(&batch, Some(&inspection), None, Format::Json).unwrap();
            let report: serde_json::Value = serde_json::from_slice(&json).unwrap();
            assert_eq!(report["candidates"][0]["evidence"][0]["source"], source);
        }
    }

    #[test]
    fn terminal_escapes_invisible_characters_from_saved_reports() {
        let batch = sample_batch();
        let report = crate::evidence::import_upstream(
            &batch,
            br#"[{"domain":"exmple.com","banner_http":"hello\n\u007f\u202e"}]"#.as_slice(),
        )
        .unwrap();
        let terminal = terminal_output(&batch, None, Some(&report)).unwrap();
        assert_eq!(terminal.lines().count(), 1);
        assert!(!terminal.contains(['\u{7f}', '\u{202e}']));
        assert!(terminal.contains(r"hello\n\u{7f}\u{202e}"));
    }
}
