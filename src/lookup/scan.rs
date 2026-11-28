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
    /// Keep positive DNS results. Python-compatible reports keep rows with
    /// scanner fields; Python-compatible list output ignores this filter.
    #[arg(short, long, conflicts_with = "unregistered")]
    pub(crate) registered: bool,
    /// Keep definite NXDOMAIN results. Python-compatible reports keep rows
    /// without scanner fields; Python-compatible list output ignores this filter.
    #[arg(short, long)]
    pub(crate) unregistered: bool,
}

impl ScanOptions {
    pub(crate) fn is_dns_only(&self) -> bool {
        !(self.banners || self.mxcheck || self.lsh.is_some() || self.phash || self.registration)
    }

    pub(crate) fn validate_limits(&self) -> Result<()> {
        if !(1..=32).contains(&self.threads) {
            return Err("--threads must be between 1 and 32".into());
        }
        if self.nameservers.len() > 4 {
            return Err("at most four nameservers may be supplied".into());
        }
        Ok(())
    }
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
    template: Option<Url>,
    lsh_reference: Option<Vec<u8>>,
    phash_reference: Option<Vec<u8>>,
    rdap_bootstrap: Option<Vec<u8>>,
}

impl PageContext {
    fn candidate_url(&self, name: &Name) -> Result<Url> {
        let mut url = self.template.clone().ok_or("missing page URL")?;
        url.set_host(Some(name.as_str()))?;
        url.set_path("/");
        url.set_query(None);
        Ok(url)
    }
}

pub(crate) fn run(
    original: &Name,
    batch: &Batch,
    input: &str,
    options: &ScanOptions,
    python_compatible: bool,
) -> Result<ScanResult> {
    let dns_only = options.is_dns_only();
    if !dns_only && batch.candidates.len() > MAX_CANDIDATES {
        return Err(format!(
            "scan exceeds the {MAX_CANDIDATES} candidate limit; select fewer modes"
        )
        .into());
    }
    options.validate_limits()?;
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
    if dns_only && batch.candidates.is_empty() {
        return Ok(ScanResult::default());
    }
    let system_nameservers = (dns_only && options.nameservers.is_empty())
        .then(dns::system_nameservers)
        .transpose()?;
    let nameservers = system_nameservers
        .as_deref()
        .unwrap_or(&options.nameservers);
    let template = (options.lsh.is_some() || options.phash)
        .then(|| page_url(input))
        .transpose()?;
    let reference = |override_url: Option<&String>| -> Result<Vec<u8>> {
        let url = match override_url {
            Some(url) => page_url(url)?,
            None => template.clone().ok_or("missing reference page URL")?,
        };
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
                    let scanned = Name::parse(&domain).and_then(|name| {
                        scan_one(
                            &agent,
                            &name,
                            original,
                            options,
                            page,
                            python_compatible,
                            |route| {
                                candidate_dns(&agent, &name, nameservers, route, python_compatible)
                            },
                        )
                    });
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
    collect_scan_results(results.into_inner().unwrap())
}

fn collect_scan_results(rows: BTreeMap<String, Scanned>) -> Result<ScanResult> {
    if !rows.is_empty() && rows.values().all(|row| !row.dns_responded) {
        return Err("no DNS responses received from the configured resolvers; check --nameservers and connectivity".into());
    }
    let incomplete = rows.values().filter(|row| !row.dns_complete).count();
    if incomplete > 0 {
        eprintln!(
            "warning: DNS lookup coverage incomplete for {incomplete} of {} candidates",
            rows.len()
        );
    }
    let mut output = ScanResult::default();
    for (domain, row) in rows {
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
    dns_responded: bool,
    dns_complete: bool,
}

fn scan_one(
    agent: &ureq::Agent,
    name: &Name,
    original: &Name,
    options: &ScanOptions,
    page: &PageContext,
    python_compatible: bool,
    resolve: impl FnOnce(bool) -> Result<super::ResolvedDns>,
) -> Result<Scanned> {
    let route = options.banners || options.lsh.is_some() || options.phash;
    let resolved = match resolve(route) {
        Ok(value) => value,
        Err(_) => {
            return Ok(Scanned {
                fields: Map::new(),
                status: DnsStatus::Unknown,
                dns_responded: false,
                dns_complete: false,
            });
        }
    };
    let mut fields = Map::new();
    let dns_responded = !resolved.records.is_empty();
    let dns_complete = complete_dns_answers(&resolved.records, python_compatible);
    let status = dns_status(&resolved.records);
    for (kind, key) in [
        ("A", "dns_a"),
        ("AAAA", "dns_aaaa"),
        ("NS", "dns_ns"),
        ("MX", "dns_mx"),
    ] {
        let Some(DnsRecords { rcode, records, .. }) = resolved.records.get(kind) else {
            continue;
        };
        if !records.is_empty() {
            if kind == "MX" && python_compatible {
                fields.insert(
                    key.into(),
                    serde_json::to_value(python_mx_records(records))?,
                );
            } else {
                fields.insert(key.into(), serde_json::to_value(records)?);
            }
        } else if *rcode == 2 || (python_compatible && matches!(*rcode, 1 | 4 | 5)) {
            fields.insert(key.into(), serde_json::json!(["!ServFail"]));
        }
    }
    let mx = resolved.records.get("MX");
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
        if let Some(mx) = mx
            && let Some(address) = first_mx_address(agent, mx)?
            && let Some(text) = banner::smtp(Some(address)).text(Some(220))
        {
            fields.insert("banner_smtp".into(), text.into());
        }
    }
    if options.mxcheck
        && let Some(mx) = mx
        && check_mx(mx) == super::MxCheck::Advertised
        && let Some(address) = first_mx_address(agent, mx)?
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
        let url = page.candidate_url(name)?;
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
    Ok(Scanned {
        fields,
        status,
        dns_responded,
        dns_complete,
    })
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

fn complete_dns_answers(records: &BTreeMap<String, DnsRecords>, python_compatible: bool) -> bool {
    let first = if python_compatible { "NS" } else { "A" };
    if records.len() == 1
        && records
            .get(first)
            .is_some_and(DnsRecords::names_nonexistent)
    {
        return true;
    }
    let mx_expected =
        !python_compatible || records.get("NS").is_some_and(|row| !row.records.is_empty());
    records.len() == if mx_expected { 4 } else { 3 } && records.values().all(DnsRecords::definitive)
}

fn dns_status(records: &BTreeMap<String, DnsRecords>) -> DnsStatus {
    if records.values().any(|row| !row.records.is_empty()) {
        DnsStatus::Registered
    } else if records.values().any(DnsRecords::names_nonexistent)
        && !records
            .values()
            .any(|row| row.alias || (row.rcode == 0 && row.definitive()))
    {
        DnsStatus::NotFound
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
    let Some(host) = preferred_mx_exchange(&mx.records) else {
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

fn preferred_mx_exchange(records: &BTreeSet<String>) -> Option<&str> {
    records
        .iter()
        .filter_map(|record| {
            let (preference, host) = record.split_once(' ')?;
            Some((preference.parse::<u16>().ok()?, host))
        })
        .min()
        .map(|(_, host)| host)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn native_scan_keeps_null_mx_and_preference_in_dns_observations() {
        use clap::Parser;

        #[derive(Parser)]
        struct Fixture {
            #[command(flatten)]
            scan: ScanOptions,
        }

        let name = Name::parse("example.com").unwrap();
        let options = Fixture::parse_from(["fixture"]).scan;
        let page = PageContext {
            template: None,
            lsh_reference: None,
            phash_reference: None,
            rdap_bootstrap: None,
        };
        for (record, python) in [("0 .", ""), ("20 mx.example.com", "mx.example.com")] {
            for (compatible, expected) in [(false, record), (true, python)] {
                let output = scan_one(&agent(), &name, &name, &options, &page, compatible, |_| {
                    Ok(super::super::ResolvedDns {
                        resolver: "fixture".into(),
                        records: BTreeMap::from([(
                            "MX".into(),
                            DnsRecords {
                                records: [record.into()].into(),
                                ..Default::default()
                            },
                        )]),
                        address: None,
                    })
                })
                .unwrap();
                assert_eq!(output.fields["dns_mx"], serde_json::json!([expected]));
            }
        }
    }

    #[test]
    fn all_transport_failures_abort_but_partial_answers_survive() {
        let unavailable = || Scanned {
            fields: Map::new(),
            status: DnsStatus::Unknown,
            dns_responded: false,
            dns_complete: false,
        };
        assert!(
            collect_scan_results(BTreeMap::from([("one.test".into(), unavailable())])).is_err()
        );
        let output = collect_scan_results(BTreeMap::from([
            ("one.test".into(), unavailable()),
            (
                "two.test".into(),
                Scanned {
                    fields: Map::new(),
                    status: DnsStatus::Registered,
                    dns_responded: true,
                    dns_complete: false,
                },
            ),
        ]))
        .unwrap();
        assert_eq!(output.registered, ["two.test".into()].into());
    }
    #[test]
    fn dns_only_scan_does_not_request_a_connection_route() {
        use clap::Parser;

        #[derive(Parser)]
        struct Fixture {
            #[command(flatten)]
            scan: ScanOptions,
        }

        let name = Name::parse("example.com").unwrap();
        let page = PageContext {
            template: Some(page_url("https://example.com/").unwrap()),
            lsh_reference: None,
            phash_reference: None,
            rdap_bootstrap: None,
        };
        for (flags, needs_route) in [
            (&[][..], false),
            (&["--mxcheck"][..], false),
            (&["--banners"][..], true),
            (&["--lsh"][..], true),
            (&["--phash"][..], true),
        ] {
            let fixture = Fixture::try_parse_from(
                ["fixture", "--nameservers", "192.0.2.53"]
                    .into_iter()
                    .chain(flags.iter().copied()),
            )
            .unwrap();
            let output = scan_one(
                &agent(),
                &name,
                &name,
                &fixture.scan,
                &page,
                false,
                |route| {
                    assert_eq!(route, needs_route, "{flags:?}");
                    Err("offline test resolver".into())
                },
            )
            .unwrap();
            assert!(matches!(output.status, DnsStatus::Unknown));
        }
    }

    #[test]
    fn candidate_urls_use_the_root_without_the_reference_query() {
        let page = PageContext {
            template: Some(page_url("https://example.com/reference?key=fixture").unwrap()),
            lsh_reference: None,
            phash_reference: None,
            rdap_bootstrap: None,
        };
        let name = Name::parse("example.net").unwrap();
        assert_eq!(
            page.candidate_url(&name).unwrap().as_str(),
            "https://example.net/"
        );
        assert_eq!(
            page.template.as_ref().unwrap().as_str(),
            "https://example.com/reference?key=fixture"
        );
    }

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
    fn mx_connections_prefer_the_lowest_numeric_priority_then_the_hostname() {
        let records = BTreeSet::from([
            "100 first.example.com".into(),
            "20 z.example.com".into(),
            "20 a.example.com".into(),
        ]);
        assert_eq!(preferred_mx_exchange(&records), Some("a.example.com"));
    }

    #[test]
    fn only_definite_dns_results_drive_registration_filters() {
        let status = |records: BTreeMap<String, DnsRecords>| dns_status(&records);
        let row = |rcode, entries: &[&str]| DnsRecords {
            rcode,
            records: entries.iter().map(|value| (*value).to_owned()).collect(),
            ..Default::default()
        };
        assert!(matches!(
            status(BTreeMap::from([("A".into(), row(3, &[]))])),
            DnsStatus::NotFound
        ));
        let after_timeout = BTreeMap::from([
            ("AAAA".into(), row(3, &[])),
            ("NS".into(), row(3, &[])),
            ("MX".into(), row(3, &[])),
        ]);
        assert!(!complete_dns_answers(&after_timeout, false));
        assert!(matches!(status(after_timeout), DnsStatus::NotFound));
        assert!(matches!(
            status(BTreeMap::from([
                ("AAAA".into(), row(3, &[])),
                ("NS".into(), row(0, &[]))
            ])),
            DnsStatus::Unknown
        ));
        assert!(matches!(
            status(BTreeMap::from([("A".into(), row(0, &["203.0.113.1"]))])),
            DnsStatus::Registered
        ));
        assert!(matches!(
            status(BTreeMap::from([("A".into(), row(2, &[]))])),
            DnsStatus::Unknown
        ));
        assert!(matches!(
            status(BTreeMap::from([("A".into(), row(0, &[]))])),
            DnsStatus::Unknown
        ));
        assert!(matches!(
            status(BTreeMap::from([(
                "A".into(),
                DnsRecords {
                    alias: true,
                    ..row(3, &[])
                }
            )])),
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
