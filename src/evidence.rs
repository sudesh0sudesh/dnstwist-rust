use crate::{Result, engine::Batch, input::bounded, name::Name};
use serde::de::{MapAccess, Visitor, value::MapAccessDeserializer};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::io::Read;
use std::marker::PhantomData;

const MAX_BYTES: usize = 1024 * 1024;
const MAX_ROWS: usize = 10_000;

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    Registration,
    Ct,
}

impl Kind {
    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::Registration => "registration",
            Self::Ct => "ct",
        }
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    Registered,
    NotFound,
    Observed,
    NotObserved,
    Unknown,
}

impl Status {
    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::Registered => "registered",
            Self::NotFound => "not_found",
            Self::Observed => "observed",
            Self::NotObserved => "not_observed",
            Self::Unknown => "unknown",
        }
    }
}

#[derive(Debug, Deserialize, Serialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(deny_unknown_fields)]
pub struct Observation {
    pub domain: String,
    pub kind: Kind,
    pub source: String,
    pub observed_at: u64,
    pub status: Status,
}

pub type Inspection = BTreeMap<String, Vec<Observation>>;
pub type UpstreamReport = BTreeMap<String, Map<String, Value>>;

pub(crate) fn filter_registration(batch: &mut Batch, inspection: &Inspection, status: Status) {
    batch.candidates.retain(|candidate| {
        let Some(rows) = inspection.get(&candidate.name) else {
            return false;
        };
        let registration = rows.iter().filter(|row| row.kind == Kind::Registration);
        let latest = registration.clone().map(|row| row.observed_at).max();
        latest.is_some_and(|latest| {
            registration
                .filter(|row| row.observed_at == latest)
                .all(|row| row.status == status)
        })
    });
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EvidenceFile {
    version: u8,
    rows: Vec<ObjectObservation>,
}

#[derive(Deserialize)]
#[serde(transparent)]
struct ObjectObservation(#[serde(deserialize_with = "object")] Observation);

struct UpstreamRow(Map<String, Value>);

impl<'de> Deserialize<'de> for UpstreamRow {
    fn deserialize<D: serde::Deserializer<'de>>(source: D) -> std::result::Result<Self, D::Error> {
        struct RowVisitor;

        impl<'de> Visitor<'de> for RowVisitor {
            type Value = UpstreamRow;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("an upstream report object with unique fields")
            }

            fn visit_map<A: MapAccess<'de>>(
                self,
                mut map: A,
            ) -> std::result::Result<Self::Value, A::Error> {
                let mut row = Map::new();
                while let Some((key, value)) = map.next_entry()? {
                    if row.insert(key, value).is_some() {
                        return Err(serde::de::Error::custom("duplicate upstream report field"));
                    }
                }
                Ok(UpstreamRow(row))
            }
        }

        source.deserialize_map(RowVisitor)
    }
}

fn object<'de, D, T>(source: D) -> std::result::Result<T, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    struct Object<T>(PhantomData<T>);

    impl<'de, T: Deserialize<'de>> Visitor<'de> for Object<T> {
        type Value = T;

        fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            formatter.write_str("a JSON object")
        }

        fn visit_map<A: MapAccess<'de>>(self, map: A) -> std::result::Result<T, A::Error> {
            T::deserialize(MapAccessDeserializer::new(map))
        }
    }

    source.deserialize_map(Object(PhantomData))
}

pub fn inspect(batch: &Batch, input: impl Read) -> Result<Inspection> {
    let bytes = bounded(input, MAX_BYTES, "evidence")?;
    let mut decoder = serde_json::Deserializer::from_slice(&bytes);
    let source: EvidenceFile =
        object(&mut decoder).map_err(|_| "invalid evidence JSON or schema")?;
    decoder
        .end()
        .map_err(|_| "invalid evidence JSON or schema")?;
    if source.version != 1 || source.rows.len() > MAX_ROWS {
        return Err("unsupported evidence version or record count".into());
    }

    let candidates = candidate_names(batch);
    let mut unique = BTreeSet::new();
    for ObjectObservation(mut row) in source.rows {
        let domain = Name::parse(&row.domain).map_err(|_| "invalid evidence domain")?;
        row.domain = domain.as_str().to_owned();
        if row.source.trim().is_empty()
            || row.source.chars().count() > 128
            || row.source.chars().any(char::is_control)
        {
            return Err("invalid evidence source".into());
        }
        let valid = matches!(
            (row.kind, row.status),
            (
                Kind::Registration,
                Status::Registered | Status::NotFound | Status::Unknown
            ) | (
                Kind::Ct,
                Status::Observed | Status::NotObserved | Status::Unknown
            )
        );
        if !valid {
            return Err("evidence status does not match its kind".into());
        }
        if candidates.contains(row.domain.as_str()) {
            unique.insert(row);
        }
    }

    let mut matched = Inspection::new();
    for row in unique {
        matched.entry(row.domain.clone()).or_default().push(row);
    }
    Ok(matched)
}

pub fn import_upstream(batch: &Batch, input: impl Read) -> Result<UpstreamReport> {
    import_upstream_with_membership(batch, input).map(|(report, _)| report)
}

pub(crate) fn import_upstream_with_membership(
    batch: &Batch,
    input: impl Read,
) -> Result<(UpstreamReport, BTreeSet<String>)> {
    let bytes = bounded(input, MAX_BYTES, "upstream report")?;
    let rows: Vec<UpstreamRow> =
        serde_json::from_slice(&bytes).map_err(|_| "invalid upstream report JSON or schema")?;
    if rows.len() > MAX_ROWS {
        return Err("upstream report exceeds the record count limit".into());
    }

    let candidates = candidate_names(batch);
    let mut report = UpstreamReport::new();
    for UpstreamRow(row) in rows {
        let domain = row
            .get("domain")
            .and_then(Value::as_str)
            .ok_or("upstream report row requires a domain")?;
        let domain = Name::parse(domain).map_err(|_| "invalid upstream report domain")?;
        let text = |value: &Value| value.as_str().is_some_and(|s| s.len() <= 1024);
        let mut details = Map::new();
        for (key, value) in row {
            let valid = match key.as_str() {
                "dns_a" | "dns_aaaa" | "dns_ns" | "dns_mx" => value
                    .as_array()
                    .is_some_and(|records| records.iter().all(text)),
                "geoip" | "whois_registrar" | "whois_created" | "banner_http" | "banner_smtp" => {
                    text(&value)
                }
                "ssdeep" | "tlsh" | "phash" => value.as_u64().is_some_and(|score| score <= 100),
                "mx_spy" => value.is_boolean(),
                _ => continue,
            };
            if !valid {
                return Err("invalid upstream report observation".into());
            }
            details.insert(key, value);
        }
        if !candidates.contains(domain.as_str()) {
            continue;
        }
        if let Some(previous) = report.insert(domain.as_str().to_owned(), details)
            && report[domain.as_str()] != previous
        {
            return Err("conflicting upstream report rows for one domain".into());
        }
    }
    let matched = report.keys().cloned().collect();
    report.retain(|_, details| !details.is_empty());
    Ok((report, matched))
}

fn candidate_names(batch: &Batch) -> BTreeSet<&str> {
    batch
        .candidates
        .iter()
        .map(|row| row.name.as_str())
        .collect()
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::engine::{Candidate, Mode, Profile};

    pub(crate) fn sample_batch() -> Batch {
        Batch {
            scope: "example.com".into(),
            target: None,
            profile: Profile::V1.label(),
            candidates: vec![Candidate {
                name: "exmple.com".into(),
                reasons: vec![Mode::Omission],
            }],
        }
    }

    #[test]
    fn conflicting_saved_rows_include_rows_without_observations() {
        let empty = r#"{"domain":"EXMPLE.COM","fuzzer":"omission"}"#;
        let positive = r#"{"domain":"exmple.com","dns_a":["192.0.2.1"]}"#;
        for (a, b) in [(empty, positive), (positive, empty)] {
            let input = format!("[{a},{b}]");
            assert!(import_upstream(&sample_batch(), input.as_bytes()).is_err());
        }
        for row in [empty, positive] {
            let input = format!("[{row},{row}]");
            assert!(import_upstream(&sample_batch(), input.as_bytes()).is_ok());
        }
    }

    #[test]
    fn registration_and_ct_remain_independent() {
        let rows = [
            serde_json::json!({"domain":"EXMPLE.com。","kind":"registration","source":"file","observed_at":10,"status":"registered"}),
            serde_json::json!({"domain":"exmple.com","kind":"registration","source":"file","observed_at":10,"status":"not_found"}),
            serde_json::json!({"domain":"exmple.com","kind":"ct","source":"archive","observed_at":15,"status":"observed"}),
            serde_json::json!({"domain":"example.net","kind":"ct","source":"other","observed_at":30,"status":"observed"}),
        ];
        let encoded = |records| {
            serde_json::to_vec(&serde_json::json!({"version": 1, "rows": records})).unwrap()
        };
        let batch = sample_batch();
        let first = inspect(&batch, encoded(rows.to_vec()).as_slice()).unwrap();
        let reversed = rows
            .iter()
            .rev()
            .cloned()
            .chain([rows[0].clone()])
            .collect::<Vec<_>>();
        assert_eq!(
            first,
            inspect(&batch, encoded(reversed).as_slice()).unwrap()
        );
        assert_eq!(first.len(), 1);
        assert_eq!(first["exmple.com"].len(), 3);
        assert_eq!(first["exmple.com"][2].kind, Kind::Ct);
        assert_eq!(first["exmple.com"][2].observed_at, 15);
    }

    #[test]
    fn malformed_or_incompatible_evidence_is_rejected() {
        let input = br#"{"version":1,"rows":[{"domain":"exmple.com","kind":"ct","source":"private marker","observed_at":1,"status":"registered"}]}"#;
        let error = inspect(&sample_batch(), input.as_slice())
            .unwrap_err()
            .to_string();
        assert!(!error.contains("private marker"));
    }

    #[test]
    fn evidence_reader_stops_after_one_overflow_byte() {
        let mut reader = std::io::Cursor::new(vec![b' '; MAX_BYTES + 100]);
        assert!(inspect(&sample_batch(), &mut reader).is_err());
        assert_eq!(reader.position(), (MAX_BYTES + 1) as u64);
    }

    #[test]
    fn evidence_envelope_and_observations_require_objects() {
        let batch = sample_batch();
        assert!(inspect(&batch, br#"[1,[]]"#.as_slice()).is_err());
        let row = br#"{"version":1,"rows":[["exmple.com","ct","fixture",42,"observed"]]}"#;
        assert!(inspect(&batch, row.as_slice()).is_err());
        let empty = br#"{"version":1,"rows":[]}"#;
        assert!(inspect(&batch, empty.as_slice()).unwrap().is_empty());
    }

    #[test]
    fn upstream_report_rejects_ambiguous_observation_owners() {
        let batch = sample_batch();
        for input in [
            br#"[{"domain":"example.org","domain":"exmple.com","phash":90}]"#.as_slice(),
            br#"[{"domain":"exmple.com","phash":10,"phash":90}]"#.as_slice(),
            br#"[{"domain":"exmple.com","phash":10},{"domain":"EXMPLE.COM.","phash":90}]"#
                .as_slice(),
        ] {
            assert!(import_upstream(&batch, input).is_err());
        }
    }
}
