use super::{DnsRecords, Registration, agent, banner, candidate_dns, check_mx, dns};
use crate::{
    Result, UpstreamReport,
    engine::Batch,
    name::Name,
    similarity::{SimilarityAlgorithm, compare_bytes},
};
use serde_json::{Map, Value};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::PathBuf;
use std::sync::Mutex;
use url::Url;

const MAX_CANDIDATES: usize = 4096;

#[derive(clap::Args)]
pub(crate) struct ScanOptions {
    /// Number of concurrent candidate scans (1–32).
    #[arg(short, long, default_value_t = 8)]
    pub(crate) threads: usize,
    /// DNS or DoH resolvers, tried in order.
    #[arg(long, value_delimiter = ',', value_name = "SERVER[,SERVER...]")]
    nameservers: Vec<dns::Endpoint>,
    /// Read HTTP and SMTP service banners from each candidate.
    #[arg(short, long)]
    banners: bool,
    /// Test whether a candidate's MX accepts a recipient address.
    #[arg(short = 'm', long = "mxcheck")]
    mxcheck: bool,
    /// Score each candidate page against the original using ssdeep or TLSH.
    #[arg(long, value_enum, num_args = 0..=1, default_missing_value = "ssdeep")]
    lsh: Option<Lsh>,
    /// Use this HTTP(S) page as the LSH reference.
    #[arg(long, requires = "lsh")]
    lsh_url: Option<String>,
    /// Render and compare candidate pages with the original page.
    #[arg(short, long)]
    phash: bool,
    /// Use this HTTP(S) page as the screenshot reference.
    #[arg(long, requires = "phash")]
    phash_url: Option<String>,
    /// Save candidate screenshots to an existing directory.
    #[arg(long, requires = "phash")]
    screenshots: Option<PathBuf>,
    /// Set the User-Agent for candidate page requests.
    #[arg(long)]
    useragent: Option<String>,
    /// Enrich the first A record with a local GeoIP2 or GeoLite2 database.
    #[arg(short, long)]
    pub(crate) geoip_db: Option<PathBuf>,
    /// Query registry RDAP for candidate registrar and creation date.
    #[arg(long, visible_alias = "whois")]
    registration: bool,
    /// Show only candidates with a positive DNS response.
    #[arg(short, long, conflicts_with = "unregistered")]
    pub(crate) registered: bool,
    /// Show only candidates with NXDOMAIN DNS responses.
    #[arg(short, long)]
    pub(crate) unregistered: bool,
}

#[derive(Clone, Copy, clap::ValueEnum)]
enum Lsh {
    Ssdeep,
    Tlsh,
}

impl From<Lsh> for SimilarityAlgorithm {
    fn from(value: Lsh) -> Self {
        match value {
            Lsh::Ssdeep => Self::Ssdeep,
            Lsh::Tlsh => Self::Tlsh,
        }
    }
}

struct PageContext {
    template: Url,
    lsh_reference: Option<Vec<u8>>,
    phash_reference: Option<Vec<u8>>,
    rdap_bootstrap: Option<Vec<u8>>,
}

pub(crate) fn run(
    original: &Name,
    batch: &Batch,
    input: &str,
    options: &ScanOptions,
) -> Result<ScanResult> {
    if batch.candidates.len() > MAX_CANDIDATES {
        return Err(format!(
            "scan exceeds the {MAX_CANDIDATES} candidate limit; select fewer modes"
        )
        .into());
    }
    if !(1..=32).contains(&options.threads) {
        return Err("--threads must be between 1 and 32".into());
    }
    if options.nameservers.len() > 4 {
        return Err("at most four nameservers may be supplied".into());
    }
    if options.useragent.as_ref().is_some_and(|value| {
        value.is_empty() || value.len() > 512 || value.contains(char::is_control)
    }) {
        return Err("invalid User-Agent".into());
    }
    if let Some(path) = &options.screenshots {
        let metadata = std::fs::symlink_metadata(path)?;
        if !metadata.is_dir() || metadata.file_type().is_symlink() {
            return Err("screenshots path must be a real directory".into());
        }
        for candidate in &batch.candidates {
            let screenshot = path.join(format!("{}.png", candidate.name));
            match std::fs::symlink_metadata(&screenshot) {
                Ok(_) => return Err("candidate screenshot already exists".into()),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => return Err(error.into()),
            }
        }
    }
    let template = page_url(input)?;
    let reference = |override_url: Option<&String>| -> Result<Vec<u8>> {
        let url = override_url.map_or_else(|| Ok(template.clone()), |url| page_url(url))?;
        let host = Name::parse(url.host_str().ok_or("page URL has no DNS hostname")?)?;
        let address =
            public_page_address(&agent(), &host)?.ok_or("reference page has no public address")?;
        banner::fetch_page(
            agent().config().clone(),
            &url,
            address,
            options.useragent.as_deref(),
        )
        .ok_or_else(|| "could not fetch reference page".into())
    };
    let lsh_reference = options
        .lsh
        .map(|_| reference(options.lsh_url.as_ref()))
        .transpose()?;
    let phash_reference = if options.phash {
        let html = reference(options.phash_url.as_ref())?;
        Some(crate::render::screenshot(&html, false)?)
    } else {
        None
    };
    let rdap_bootstrap = if options.registration {
        let mut response = agent().get(super::RDAP_BOOTSTRAP).call()?;
        if response.status().as_u16() != 200 {
            return Err("IANA RDAP bootstrap request failed".into());
        }
        Some(crate::input::bounded(
            response.body_mut().as_reader(),
            super::RDAP_LIMIT,
            "IANA RDAP bootstrap",
        )?)
    } else {
        None
    };
    let page = PageContext {
        template,
        lsh_reference,
        phash_reference,
        rdap_bootstrap,
    };
    let pending = Mutex::new(
        batch
            .candidates
            .iter()
            .map(|row| row.name.clone())
            .collect::<VecDeque<_>>(),
    );
    let results = Mutex::new(BTreeMap::new());
    let failure = Mutex::new(None);
    std::thread::scope(|scope| {
        for _ in 0..options.threads.min(batch.candidates.len()) {
            let pending = &pending;
            let results = &results;
            let failure = &failure;
            let page = &page;
            scope.spawn(move || {
                let agent = agent();
                loop {
                    if failure.lock().unwrap().is_some() {
                        break;
                    }
                    let Some(domain) = pending.lock().unwrap().pop_front() else {
                        break;
                    };
                    let scanned = Name::parse(&domain)
                        .and_then(|name| scan_one(&agent, &name, original, options, page));
                    match scanned {
                        Ok(fields) => {
                            results.lock().unwrap().insert(domain, fields);
                        }
                        Err(error) => {
                            *failure.lock().unwrap() = Some(error.to_string());
                            break;
                        }
                    }
                }
            });
        }
    });
    if let Some(error) = failure.into_inner().unwrap() {
        return Err(error.into());
    }
    let mut output = ScanResult::default();
    for (domain, row) in results.into_inner().unwrap() {
        match row.status {
            DnsStatus::Registered => {
                output.registered.insert(domain.clone());
            }
            DnsStatus::NotFound => {
                output.unregistered.insert(domain.clone());
            }
            DnsStatus::Unknown => {}
        }
        if !row.fields.is_empty() {
            output.report.insert(domain, row.fields);
        }
    }
    Ok(output)
}

#[derive(Default)]
pub(crate) struct ScanResult {
    pub(crate) report: UpstreamReport,
    pub(crate) registered: BTreeSet<String>,
    pub(crate) unregistered: BTreeSet<String>,
}

enum DnsStatus {
    Registered,
    NotFound,
    Unknown,
}

struct Scanned {
    fields: Map<String, Value>,
    status: DnsStatus,
}

fn scan_one(
    agent: &ureq::Agent,
    name: &Name,
    original: &Name,
    options: &ScanOptions,
    page: &PageContext,
) -> Result<Scanned> {
    let resolved = match candidate_dns(agent, name, &options.nameservers) {
        Ok(value) => value,
        Err(_) => {
            return Ok(Scanned {
                fields: Map::new(),
                status: DnsStatus::Unknown,
            });
        }
    };
    let mut fields = Map::new();
    let status = dns_status(&resolved.records);
    for (kind, key) in [
        ("A", "dns_a"),
        ("AAAA", "dns_aaaa"),
        ("NS", "dns_ns"),
        ("MX", "dns_mx"),
    ] {
        let DnsRecords { rcode, records } = &resolved.records[kind];
        if !records.is_empty() {
            if kind == "MX" {
                fields.insert(
                    key.into(),
                    serde_json::to_value(python_mx_records(records))?,
                );
            } else {
                fields.insert(key.into(), serde_json::to_value(records)?);
            }
        } else if *rcode == 2 {
            fields.insert(key.into(), serde_json::json!(["!ServFail"]));
        }
    }
    if options.banners {
        if let Some(address) = resolved.address
            && let Some(text) = banner::http_plain(
                agent.config().clone(),
                name.as_str(),
                address,
                options.useragent.as_deref(),
            )
            .text(None)
        {
            fields.insert("banner_http".into(), text.into());
        }
        if let Some(address) = first_mx_address(agent, &resolved.records["MX"])?
            && let Some(text) = banner::smtp(Some(address)).text(Some(220))
        {
            fields.insert("banner_smtp".into(), text.into());
        }
    }
    if options.mxcheck
        && check_mx(&resolved.records["MX"]) == super::MxCheck::Advertised
        && let Some(address) = first_mx_address(agent, &resolved.records["MX"])?
        && name != original
        && banner::accepts_recipient(address, original.as_str(), name.as_str())
    {
        fields.insert("mx_spy".into(), true.into());
    }
    if matches!(status, DnsStatus::Registered)
        && let Some(bootstrap) = &page.rdap_bootstrap
        && let Ok(registrable) = name.registrable_domain()
        && let Ok(endpoint) = super::rdap_endpoint(bootstrap, &registrable)
        && let Ok(mut response) = agent
            .get(endpoint.as_str())
            .header("accept", "application/rdap+json")
            .call()
        && response.status().as_u16() == 200
        && let Ok(bytes) = crate::input::bounded(
            response.body_mut().as_reader(),
            super::RDAP_LIMIT,
            "RDAP response",
        )
        && let Ok(Registration::Registered {
            registrar,
            created_at,
        }) = super::rdap_registration(&bytes, &registrable)
    {
        if let Some(registrar) = registrar {
            fields.insert("whois_registrar".into(), registrar.into());
        }
        if let Some(created_at) = created_at {
            fields.insert(
                "whois_created".into(),
                created_at.split('T').next().unwrap_or(&created_at).into(),
            );
        }
    }
    if (options.lsh.is_some() || options.phash)
        && let Some(address) = resolved.address
    {
        let mut url = page.template.clone();
        url.set_host(Some(name.as_str()))?;
        if let Some(html) = banner::fetch_page(
            agent.config().clone(),
            &url,
            address,
            options.useragent.as_deref(),
        ) {
            if let (Some(algorithm), Some(reference)) = (options.lsh, &page.lsh_reference)
                && let Some(score) = compare_bytes(algorithm.into(), reference, &html)?.score
            {
                fields.insert(
                    match algorithm {
                        Lsh::Ssdeep => "ssdeep",
                        Lsh::Tlsh => "tlsh",
                    }
                    .into(),
                    score.into(),
                );
            }
            if let Some(reference) = &page.phash_reference
                && let Ok(screenshot) = crate::render::screenshot(&html, false)
            {
                if let Some(path) = &options.screenshots {
                    crate::output::write_file(
                        &path.join(format!("{}.png", name.as_str())),
                        &screenshot,
                    )?;
                }
                if let Some(score) =
                    compare_bytes(SimilarityAlgorithm::Phash, reference, &screenshot)?.score
                {
                    fields.insert("phash".into(), score.into());
                }
            }
        }
    }
    Ok(Scanned { fields, status })
}

fn python_mx_records(records: &BTreeSet<String>) -> Vec<String> {
    let mut exchanges = records
        .iter()
        .map(|record| {
            record
                .split_once(' ')
                .expect("normalized MX record has a priority")
                .1
                .trim_end_matches('.')
                .to_owned()
        })
        .collect::<Vec<_>>();
    exchanges.sort();
    exchanges
}

fn dns_status(records: &BTreeMap<String, DnsRecords>) -> DnsStatus {
    if !records.is_empty() && records.values().all(|row| row.rcode == 3) {
        DnsStatus::NotFound
    } else if records.values().any(|row| !row.records.is_empty()) {
        DnsStatus::Registered
    } else {
        DnsStatus::Unknown
    }
}

fn page_url(input: &str) -> Result<Url> {
    let source = if input.contains("://") {
        input.to_owned()
    } else {
        format!("http://{input}")
    };
    let url = Url::parse(&source).map_err(|_| "invalid page URL")?;
    if !matches!(url.scheme(), "http" | "https")
        || url.host().is_none()
        || url.username() != ""
        || url.password().is_some()
        || url.fragment().is_some()
        || url.port_or_known_default() != Some(if url.scheme() == "https" { 443 } else { 80 })
    {
        return Err("page URL requires a public HTTP(S) hostname and standard port".into());
    }
    Name::parse(url.host_str().ok_or("page URL has no DNS hostname")?)?;
    Ok(url)
}

fn public_page_address(agent: &ureq::Agent, name: &Name) -> Result<Option<std::net::IpAddr>> {
    for (kind, label) in [(1, "A"), (28, "AAAA")] {
        let response = super::google_response(agent, name, label)?;
        if let Some(address) = super::routed_public_address(&response, name, kind) {
            return Ok(Some(address));
        }
    }
    Ok(None)
}

fn first_mx_address(agent: &ureq::Agent, mx: &DnsRecords) -> Result<Option<std::net::IpAddr>> {
    let Some(record) = mx.records.iter().next() else {
        return Ok(None);
    };
    let Some((_, host)) = record.split_once(' ') else {
        return Ok(None);
    };
    let host = host.trim_end_matches('.');
    let Ok(name) = Name::parse(host) else {
        return Ok(None);
    };
    for (kind, label) in [(1, "A"), (28, "AAAA")] {
        let Ok(response) = super::google_response(agent, &name, label) else {
            continue;
        };
        if let Some(address) = super::routed_public_address(&response, &name, kind) {
            return Ok(Some(address));
        }
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn python_mx_output_omits_priority_and_sorts_exchanges() {
        let records = BTreeSet::from([
            "20 z.example.com".to_owned(),
            "10 a.example.com".to_owned(),
            "30 a.example.com".to_owned(),
        ]);
        assert_eq!(
            python_mx_records(&records),
            ["a.example.com", "a.example.com", "z.example.com"]
        );
    }

    #[test]
    fn only_definite_dns_results_drive_registration_filters() {
        let row = |rcode, entries: &[&str]| DnsRecords {
            rcode,
            records: entries.iter().map(|value| (*value).to_owned()).collect(),
        };
        assert!(matches!(
            dns_status(&BTreeMap::from([("A".into(), row(3, &[]))])),
            DnsStatus::NotFound
        ));
        assert!(matches!(
            dns_status(&BTreeMap::from([("A".into(), row(0, &["203.0.113.1"]))])),
            DnsStatus::Registered
        ));
        assert!(matches!(
            dns_status(&BTreeMap::from([("A".into(), row(2, &[]))])),
            DnsStatus::Unknown
        ));
        assert!(matches!(
            dns_status(&BTreeMap::from([("A".into(), row(0, &[]))])),
            DnsStatus::Unknown
        ));
    }

    #[test]
    fn page_url_rejects_credentials_nonstandard_ports_and_ip_hosts() {
        assert!(page_url("https://example.com/path?q=1").is_ok());
        assert!(page_url("http://example.com:8080/").is_err());
        assert!(page_url("http://user@example.com/").is_err());
        assert!(page_url("http://127.0.0.1/").is_err());
    }
}
