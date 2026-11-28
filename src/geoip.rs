use crate::{Result, UpstreamReport, input};
use maxminddb::Reader;
use std::net::{IpAddr, Ipv4Addr};
use std::path::Path;

const DATABASE_LIMIT: usize = 64 * 1024 * 1024;

/// Enrich saved DNS A records using a local GeoIP2 or GeoLite2 database.
pub fn enrich_geoip(report: &mut UpstreamReport, path: &Path) -> Result<()> {
    let bytes = input::bounded(input::regular_file(path)?, DATABASE_LIMIT, "GeoIP database")?;
    let database = Reader::from_source(bytes).map_err(|_| "invalid GeoIP database")?;
    let mut countries = Vec::new();
    for (domain, fields) in report.iter() {
        let Some(ip) = fields
            .get("dns_a")
            .and_then(serde_json::Value::as_array)
            .and_then(|records| records.first())
            .and_then(serde_json::Value::as_str)
            .and_then(|record| record.parse::<Ipv4Addr>().ok())
        else {
            continue;
        };
        let record = database
            .lookup(IpAddr::V4(ip))
            .map_err(|_| "GeoIP lookup failed")?;
        let country: Option<&str> = record
            .decode_path(&["country".into(), "names".into(), "en".into()])
            .map_err(|_| "invalid GeoIP country record")?;
        if let Some(name) = country
            .and_then(|name| name.split(',').next())
            .filter(|name| !name.is_empty())
        {
            countries.push((domain.clone(), name));
        }
    }
    for (domain, name) in countries {
        report
            .get_mut(&domain)
            .expect("source row still present")
            .insert("geoip".into(), name.into());
    }
    Ok(())
}
