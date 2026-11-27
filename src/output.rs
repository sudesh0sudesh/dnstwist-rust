use crate::{
    Format, Result,
    engine::{Batch, Candidate},
    evidence::{Inspection, Observation},
};
use serde::Serialize;
use std::borrow::Cow;

#[derive(Serialize)]
struct JsonBatch<'a> {
    version: u8,
    scope: &'a str,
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
}

pub(crate) fn serialize(
    batch: &Batch,
    inspection: Option<&Inspection>,
    format: Format,
) -> Result<Vec<u8>> {
    match format {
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
                profile: batch.profile,
                // Retain the field for readers of the existing JSON schema.
                truncated: false,
                candidates: batch
                    .candidates
                    .iter()
                    .map(|candidate| JsonCandidate {
                        candidate,
                        evidence: inspection.map(|items| observations(items, &candidate.name)),
                    })
                    .collect(),
            };
            json_line(&result)
        }
        Format::Csv => csv_output(batch, inspection),
    }
}

pub(crate) fn json_line(result: &impl Serialize) -> Result<Vec<u8>> {
    let mut bytes = serde_json::to_vec(result).map_err(|_| "could not serialize JSON output")?;
    bytes.push(b'\n');
    Ok(bytes)
}

fn observations<'a>(inspection: &'a Inspection, name: &str) -> &'a [Observation] {
    inspection.get(name).map_or(&[], Vec::as_slice)
}

fn csv_output(batch: &Batch, inspection: Option<&Inspection>) -> Result<Vec<u8>> {
    let mut writer = csv::Writer::from_writer(Vec::new());
    writer.write_record([
        "candidate",
        "reasons",
        "evidence_kind",
        "evidence_status",
        "observed_at",
        "source",
    ])?;
    for candidate in &batch.candidates {
        let reasons = candidate
            .reasons
            .iter()
            .map(|mode| mode.label())
            .collect::<Vec<_>>()
            .join(";");
        let name = safe_cell(&candidate.name);
        let reasons = safe_cell(&reasons);
        let rows = inspection.map_or(&[][..], |items| observations(items, &candidate.name));
        if rows.is_empty() {
            writer.write_record([name.as_ref(), reasons.as_ref(), "", "", "", ""])?;
        }
        for record in rows {
            writer.write_record([
                name.as_ref(),
                reasons.as_ref(),
                record.kind.label(),
                record.status.label(),
                &record.observed_at.to_string(),
                safe_cell(&record.source).as_ref(),
            ])?;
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
        let json = serialize(&batch, Some(&inspection), Format::Json).unwrap();
        let report: serde_json::Value = serde_json::from_slice(&json).unwrap();
        assert_eq!(
            report["candidates"][0]["evidence"][0]["source"],
            " =1+1, local"
        );

        let csv = serialize(&batch, Some(&inspection), Format::Csv).unwrap();
        let mut reader = csv::Reader::from_reader(csv.as_slice());
        let record = reader.records().next().unwrap().unwrap();
        assert_eq!(&record[0], "exmple.com");
        assert_eq!(&record[5], "' =1+1, local");

        let list = serialize(&batch, Some(&inspection), Format::List).unwrap();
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
            let csv = serialize(&batch, Some(&inspection), Format::Csv).unwrap();
            let mut reader = csv::Reader::from_reader(csv.as_slice());
            let row = reader.records().next().unwrap().unwrap();
            assert_eq!(&row[5], format!("'{source}"));

            let json = serialize(&batch, Some(&inspection), Format::Json).unwrap();
            let report: serde_json::Value = serde_json::from_slice(&json).unwrap();
            assert_eq!(report["candidates"][0]["evidence"][0]["source"], source);
        }
    }
}
