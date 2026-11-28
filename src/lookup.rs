mod banner;
mod dns;
pub(crate) mod scan;

use crate::{
    Result, UpstreamReport,
    engine::Batch,
    evidence::Status,
    input::{bounded, regular_file},
    name::Name,
    render::assets,
};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::collections::{BTreeMap, BTreeSet, btree_map::Entry};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::PathBuf;
use std::time::Duration;
use url::{Host, Url};

pub(crate) const DNS_LIMIT: usize = 64 * 1024;
const RDAP_LIMIT: usize = 512 * 1024;
const DNS_URL: &str = "https://dns.google/resolve";
const RDAP_BOOTSTRAP: &str = "https://data.iana.org/rdap/dns.json";
const DNS_TYPES: [(&str, u16); 4] = [("A", 1), ("AAAA", 28), ("NS", 2), ("MX", 15)];

pub(crate) fn agent() -> ureq::Agent {
    ureq::Agent::config_builder()
        .proxy(None)
        .max_redirects(0)
        .timeout_global(Some(Duration::from_secs(5)))
        .http_status_as_error(false)
        .build()
        .new_agent()
}

pub(crate) fn google_query(agent: &ureq::Agent, owner: &str, kind: &str) -> Result<Vec<u8>> {
    let mut response = agent
        .get(DNS_URL)
        .query("name", format!("{owner}."))
        .query("type", kind)
        .call()
        .map_err(|_| "public DNS request failed")?;
    if response.status().as_u16() != 200 {
        return Err("public DNS request failed".into());
    }
    bounded(response.body_mut().as_reader(), DNS_LIMIT, "DNS response")
}

#[derive(Deserialize)]
pub(crate) struct DnsResponse {
    #[serde(rename = "Status")]
    pub(crate) status: u16,
    #[serde(rename = "TC")]
    pub(crate) truncated: bool,
    #[serde(rename = "Answer", default)]
    pub(crate) answers: Vec<Answer>,
}

#[derive(Deserialize)]
pub(crate) struct Answer {
    pub(crate) name: String,
    #[serde(rename = "type")]
    pub(crate) kind: u16,
    pub(crate) data: String,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct DnsRecords {
    rcode: u16,
    records: BTreeSet<String>,
}

fn dns_response(body: &[u8]) -> Result<DnsResponse> {
    let response: DnsResponse = serde_json::from_slice(body).map_err(|_| "invalid DNS response")?;
    if response.truncated {
        return Err("DNS response was truncated".into());
    }
    Ok(response)
}

fn dns_records(response: &DnsResponse, scope: &Name, kind: u16) -> Result<DnsRecords> {
    let mut records = BTreeSet::new();
    if response.status == 0 {
        for answer in &response.answers {
            if answer.kind != kind
                || !answer
                    .name
                    .trim_end_matches('.')
                    .eq_ignore_ascii_case(scope.as_str())
            {
                continue;
            }
            records.insert(normalize_record(kind, &answer.data)?);
        }
    }
    Ok(DnsRecords {
        rcode: response.status,
        records,
    })
}

fn normalize_record(kind: u16, record: &str) -> Result<String> {
    Ok(match kind {
        1 => record.parse::<Ipv4Addr>()?.to_string(),
        28 => record.parse::<Ipv6Addr>()?.to_string(),
        2 => Name::parse(record)?.as_str().to_owned(),
        15 => {
            let (priority, exchange) = record.split_once(' ').ok_or("invalid MX record")?;
            let priority = priority.parse::<u16>()?;
            let exchange = exchange.trim();
            if exchange == "." {
                format!("{priority} .")
            } else {
                format!("{priority} {}", Name::parse(exchange)?.as_str())
            }
        }
        _ => return Err("unsupported DNS record type".into()),
    })
}

fn read_lookup_dns<'de, D: serde::Deserializer<'de>>(
    source: D,
) -> std::result::Result<BTreeMap<String, DnsRecords>, D::Error> {
    #[derive(Deserialize)]
    #[serde(rename_all = "UPPERCASE", deny_unknown_fields)]
    struct Sets {
        a: DnsRecords,
        aaaa: DnsRecords,
        ns: DnsRecords,
        mx: DnsRecords,
    }
    let sets = Sets::deserialize(source)?;
    let mut dns = BTreeMap::new();
    for ((name, kind), mut set) in DNS_TYPES
        .into_iter()
        .zip([sets.a, sets.aaaa, sets.ns, sets.mx])
    {
        if set.rcode != 0 && !set.records.is_empty() {
            return Err(serde::de::Error::custom("DNS error has answer records"));
        }
        set.records = set
            .records
            .iter()
            .map(|value| normalize_record(kind, value))
            .collect::<Result<_>>()
            .map_err(|_| serde::de::Error::custom("invalid DNS answer record"))?;
        dns.insert(name.to_owned(), set);
    }
    Ok(dns)
}

#[derive(Deserialize)]
struct Bootstrap {
    services: Vec<(Vec<String>, Vec<String>)>,
}

fn rdap_endpoint(bootstrap: &[u8], scope: &Name) -> Result<Url> {
    let data: Bootstrap =
        serde_json::from_slice(bootstrap).map_err(|_| "invalid IANA RDAP bootstrap")?;
    let suffix = scope
        .as_str()
        .rsplit('.')
        .next()
        .ok_or("scope has no TLD")?;
    let mut endpoint = data
        .services
        .into_iter()
        .filter(|(suffixes, _)| {
            suffixes
                .iter()
                .any(|entry| entry.eq_ignore_ascii_case(suffix))
        })
        .flat_map(|(_, endpoints)| endpoints)
        .filter_map(|entry| Url::parse(&entry).ok())
        .find(|url| {
            url.scheme() == "https"
                && matches!(url.host(), Some(Host::Domain(_)))
                && url.port_or_known_default() == Some(443)
                && url.username().is_empty()
                && url.password().is_none()
                && url.query().is_none()
                && url.fragment().is_none()
        })
        .ok_or("no HTTPS RDAP service for this scope")?;
    endpoint
        .path_segments_mut()
        .map_err(|_| "invalid RDAP endpoint")?
        .pop_if_empty()
        .extend(["domain", scope.as_str()]);
    Ok(endpoint)
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
enum Registration {
    Registered {
        registrar: Option<String>,
        created_at: Option<String>,
    },
    NotFound,
}

fn rdap_registration(body: &[u8], scope: &Name) -> Result<Registration> {
    let data: Value = serde_json::from_slice(body).map_err(|_| "invalid RDAP domain response")?;
    if data["objectClassName"].as_str() != Some("domain")
        || !data["ldhName"]
            .as_str()
            .is_some_and(|name| name.eq_ignore_ascii_case(scope.as_str()))
    {
        return Err("RDAP response does not identify the scope".into());
    }
    let clean = |value: &Value| {
        value
            .as_str()
            .filter(|value| {
                !value.trim().is_empty() && value.len() <= 1024 && !value.contains(char::is_control)
            })
            .map(str::to_owned)
    };
    let created_at = data["events"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|event| event["eventAction"].as_str() == Some("registration"))
        .find_map(|event| clean(&event["eventDate"]));
    let registrar = data["entities"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|entity| {
            entity["roles"]
                .as_array()
                .into_iter()
                .flatten()
                .any(|role| role.as_str() == Some("registrar"))
        })
        .find_map(|entity| {
            let fields = entity["vcardArray"][1].as_array()?;
            ["fn", "org"].into_iter().find_map(|key| {
                fields
                    .iter()
                    .filter(|field| field[0].as_str() == Some(key))
                    .find_map(|field| clean(&field[3]))
            })
        });
    Ok(Registration::Registered {
        registrar,
        created_at,
    })
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ScopeRecords {
    scope: String,
    observed_at: u64,
    dns_resolver: String,
    #[serde(deserialize_with = "read_lookup_dns")]
    dns: BTreeMap<String, DnsRecords>,
    #[serde(skip_serializing_if = "Option::is_none")]
    rdap: Option<Registration>,
    #[serde(rename = "whois", default, skip_serializing)]
    _legacy_whois: Option<serde::de::IgnoredAny>,
    #[serde(skip_serializing_if = "Option::is_none")]
    mx_check: Option<MxCheck>,
    #[serde(skip_serializing_if = "Option::is_none")]
    http_banner: Option<banner::Banner>,
    #[serde(skip_serializing_if = "Option::is_none")]
    smtp_banner: Option<banner::Banner>,
}

#[derive(clap::Args)]
pub(crate) struct LookupOptions {
    /// Include registrar and creation date from the registry's RDAP service.
    #[arg(long)]
    registration: bool,
    /// Comma-separated resolver IP addresses or HTTPS DNS endpoints.
    #[arg(long, value_delimiter = ',', value_name = "SERVER[,SERVER...]")]
    nameservers: Vec<dns::Endpoint>,
    /// Check the domain's published MX configuration.
    #[arg(long)]
    mx_check: bool,
    /// Read the HTTPS banner and SMTP greeting for the domain.
    #[arg(short, long)]
    banners: bool,
    /// Read the HTTPS status and Server header of the domain.
    #[arg(long)]
    http_banner: bool,
    /// Read the first SMTP greeting from the domain's own address.
    #[arg(long)]
    smtp_banner: bool,
}

#[derive(Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum MxCheck {
    DnsError,
    NoExplicitMx,
    NullMx,
    InvalidNullMx,
    Advertised,
}

fn check_mx(records: &DnsRecords) -> MxCheck {
    if records.rcode != 0 {
        MxCheck::DnsError
    } else if records.records.is_empty() {
        MxCheck::NoExplicitMx
    } else if records.records.iter().any(|record| record.ends_with(" .")) {
        if records.records.len() == 1 && records.records.contains("0 .") {
            MxCheck::NullMx
        } else {
            MxCheck::InvalidNullMx
        }
    } else {
        MxCheck::Advertised
    }
}

fn routed_public_address(response: &DnsResponse, scope: &Name, kind: u16) -> Option<IpAddr> {
    if response.status != 0 {
        return None;
    }
    let mut owner = scope.clone();
    let mut seen = BTreeSet::new();
    for _ in 0..=16 {
        if !seen.insert(owner.clone()) {
            return None;
        }
        let matches_owner = |answer: &&Answer| {
            answer
                .name
                .strip_suffix('.')
                .unwrap_or(&answer.name)
                .eq_ignore_ascii_case(owner.as_str())
        };
        let records = response.answers.iter().filter(matches_owner);
        let mut aliases = records.clone().filter(|answer| answer.kind == 5);
        if let Some(alias) = aliases.next() {
            let target = Name::parse(&alias.data).ok()?;
            if records.clone().any(|answer| matches!(answer.kind, 1 | 28))
                || aliases.any(|answer| Name::parse(&answer.data).ok().as_ref() != Some(&target))
            {
                return None;
            }
            owner = target;
            continue;
        }
        return records
            .filter(|answer| answer.kind == kind)
            .filter_map(|answer| answer.data.parse::<IpAddr>().ok())
            .filter(|address| address.is_ipv4() == (kind == 1) && banner::is_public(*address))
            .min();
    }
    None
}

fn collect_dns(
    mut query: impl FnMut(&str, u16) -> Result<DnsRecords>,
) -> Result<BTreeMap<String, DnsRecords>> {
    DNS_TYPES
        .into_iter()
        .map(|(name, kind)| Ok((name.to_owned(), query(name, kind)?)))
        .collect()
}

fn google_response(agent: &ureq::Agent, scope: &Name, kind: &str) -> Result<DnsResponse> {
    dns_response(&google_query(agent, scope.as_str(), kind)?)
}

struct ResolvedDns {
    resolver: String,
    records: BTreeMap<String, DnsRecords>,
    address: Option<IpAddr>,
}

fn lookup_dns(
    agent: &ureq::Agent,
    scope: &Name,
    endpoints: &[dns::Endpoint],
    route: bool,
) -> Result<ResolvedDns> {
    if endpoints.is_empty() {
        let mut address = None;
        let records = collect_dns(|name, kind| {
            let response = google_response(agent, scope, name)?;
            if route && address.is_none() && matches!(kind, 1 | 28) {
                address = routed_public_address(&response, scope, kind);
            }
            dns_records(&response, scope, kind)
        })?;
        return Ok(ResolvedDns {
            resolver: DNS_URL.to_owned(),
            records,
            address,
        });
    }
    if endpoints.len() > 4 {
        return Err("at most four nameservers may be supplied".into());
    }
    let mut last_response = None;
    for endpoint in endpoints {
        let records = collect_dns(|_, kind| endpoint.lookup(agent, scope, kind, || Ok(())));
        if let Ok(records) = records {
            let retryable = records
                .values()
                .any(|records| matches!(records.rcode, 2 | 5));
            let response = ResolvedDns {
                resolver: endpoint.to_string(),
                records,
                address: None,
            };
            if !retryable {
                last_response = Some(response);
                break;
            }
            last_response = Some(response);
        }
    }
    let mut response =
        last_response.ok_or("none of the configured nameservers returned a complete response")?;
    if route {
        response.address = public_address(agent, scope)?;
    }
    Ok(response)
}

fn candidate_dns(
    agent: &ureq::Agent,
    name: &Name,
    endpoints: &[dns::Endpoint],
) -> Result<ResolvedDns> {
    if endpoints.len() > 4 {
        return Err("at most four nameservers may be supplied".into());
    }
    if endpoints.is_empty() {
        let mut address = None;
        let mut records = BTreeMap::new();
        for (label, kind) in DNS_TYPES {
            let response = google_response(agent, name, label)?;
            if address.is_none() && matches!(kind, 1 | 28) {
                address = routed_public_address(&response, name, kind);
            }
            records.insert(label.to_owned(), dns_records(&response, name, kind)?);
        }
        return Ok(ResolvedDns {
            resolver: DNS_URL.to_owned(),
            records,
            address,
        });
    }
    let mut last = None;
    for endpoint in endpoints {
        let records: Result<BTreeMap<_, _>> = DNS_TYPES
            .into_iter()
            .map(|(label, kind)| {
                Ok((
                    label.to_owned(),
                    endpoint.lookup(agent, name, kind, || Ok(()))?,
                ))
            })
            .collect();
        if let Ok(records) = records {
            let retryable = records.values().any(|row| matches!(row.rcode, 2 | 5));
            last = Some(ResolvedDns {
                resolver: endpoint.to_string(),
                records,
                address: None,
            });
            if !retryable {
                break;
            }
        }
    }
    let mut answer =
        last.ok_or("none of the configured nameservers returned a complete response")?;
    for (label, kind) in [("A", 1), ("AAAA", 28)] {
        if let Ok(response) = google_response(agent, name, label)
            && let Some(address) = routed_public_address(&response, name, kind)
        {
            answer.address = Some(address);
            break;
        }
    }
    Ok(answer)
}

fn public_address(agent: &ureq::Agent, scope: &Name) -> Result<Option<IpAddr>> {
    for (label, kind) in [("A", 1), ("AAAA", 28)] {
        let response = google_response(agent, scope, label)?;
        if let Some(address) = routed_public_address(&response, scope, kind) {
            return Ok(Some(address));
        }
    }
    Ok(None)
}

pub(crate) fn snapshot(
    scope: &Name,
    path: &str,
    user_agent: Option<&str>,
    asset_paths: &[String],
    follow_css_imports: bool,
) -> Result<Vec<u8>> {
    let url = snapshot_url(scope, path)?;
    if asset_paths.len() > assets::MAX_ASSETS {
        return Err("at most eight snapshot asset paths may be supplied".into());
    }
    let asset_urls: BTreeSet<_> = asset_paths
        .iter()
        .map(|path| snapshot_url(scope, path))
        .collect::<Result<_>>()?;
    if user_agent.is_some_and(|value| {
        value.trim().is_empty()
            || value.len() > 256
            || !value.bytes().all(|byte| (32..127).contains(&byte))
    }) {
        return Err("invalid HTTP User-Agent".into());
    }
    let dns = agent();
    let address = public_address(&dns, scope)?.ok_or("scope has no usable public address")?;
    let agent = banner::pinned_https(dns.config().clone(), scope.as_str(), address);
    let mut response =
        snapshot_response(&agent, &url, user_agent, "text/html, application/xhtml+xml")?;
    if !snapshot_media_type(&response).is_some_and(|value| {
        value.eq_ignore_ascii_case("text/html")
            || value.eq_ignore_ascii_case("application/xhtml+xml")
    }) {
        return Err("HTTPS snapshot requires an HTML response".into());
    }
    let html = bounded(
        response.body_mut().as_reader(),
        crate::similarity::HTML_LIMIT,
        "HTML snapshot",
    )?;
    if asset_urls.is_empty() {
        return Ok(html);
    }
    let fetch_asset = |url: &Url, accept: &str| {
        let mut response = snapshot_response(&agent, url, user_agent, accept)?;
        let media_type = snapshot_media_type(&response)
            .unwrap_or_default()
            .to_owned();
        assets::Asset::read(&media_type, response.body_mut().as_reader())
    };
    let mut captured = BTreeMap::new();
    for asset in asset_urls {
        let data = fetch_asset(
            &asset,
            "text/css, text/javascript, application/javascript, image/png, image/jpeg, image/webp, image/gif",
        )?;
        captured.insert(asset, data);
    }
    if follow_css_imports {
        assets::follow_css_imports(&mut captured, |url| fetch_asset(url, "text/css"))?;
    }
    assets::embed(&html, &url, &captured)
}

fn snapshot_response(
    agent: &ureq::Agent,
    url: &Url,
    user_agent: Option<&str>,
    accept: &str,
) -> Result<ureq::http::Response<ureq::Body>> {
    let mut request = agent
        .get(url.as_str())
        .header("accept", accept)
        .header("accept-encoding", "gzip, identity");
    if let Some(value) = user_agent {
        request = request.header("user-agent", value);
    }
    let response = request
        .call()
        .map_err(|_| "HTTPS snapshot request failed")?;
    if response.status().as_u16() != 200 {
        return Err(format!(
            "HTTPS snapshot returned status {}",
            response.status().as_u16()
        )
        .into());
    }
    if response
        .headers()
        .get("content-encoding")
        .is_some_and(|header| {
            !header
                .to_str()
                .is_ok_and(|encoding| matches!(encoding.trim(), "gzip" | "identity"))
        })
    {
        return Err("unsupported HTTPS snapshot content encoding".into());
    }
    Ok(response)
}

fn snapshot_media_type(response: &ureq::http::Response<ureq::Body>) -> Option<&str> {
    response
        .headers()
        .get("content-type")
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(';').next())
        .map(str::trim)
}

fn snapshot_url(scope: &Name, path: &str) -> Result<Url> {
    if path.len() > 4096
        || !path.starts_with('/')
        || path.starts_with("//")
        || path.contains(['\\', '#'])
        || path.contains(char::is_control)
    {
        return Err("snapshot path must start with a single slash and contain no fragment".into());
    }
    let url = Url::parse(&format!("https://{}{path}", scope.as_str()))?;
    Ok(url)
}

pub(crate) fn lookup(
    scope: &Name,
    options: LookupOptions,
    clock: impl Fn() -> Result<u64>,
) -> Result<ScopeRecords> {
    let agent = agent();
    let read_http = options.banners || options.http_banner;
    let read_smtp = options.banners || options.smtp_banner;
    let ResolvedDns {
        resolver: dns_resolver,
        records: dns,
        address,
    } = lookup_dns(&agent, scope, &options.nameservers, read_http || read_smtp)?;
    let rdap = if options.registration {
        let mut response = agent
            .get(RDAP_BOOTSTRAP)
            .call()
            .map_err(|_| "IANA RDAP bootstrap request failed")?;
        if response.status().as_u16() != 200 {
            return Err("IANA RDAP bootstrap request failed".into());
        }
        let bytes = bounded(
            response.body_mut().as_reader(),
            RDAP_LIMIT,
            "IANA RDAP bootstrap",
        )?;
        let endpoint = rdap_endpoint(&bytes, scope)?;
        let mut response = agent
            .get(endpoint.as_str())
            .header("Accept", "application/rdap+json")
            .call()
            .map_err(|_| "registry RDAP request failed")?;
        Some(match response.status().as_u16() {
            200 => {
                let bytes = bounded(response.body_mut().as_reader(), RDAP_LIMIT, "RDAP response")?;
                rdap_registration(&bytes, scope)?
            }
            404 => Registration::NotFound,
            _ => return Err("registry RDAP request failed".into()),
        })
    } else {
        None
    };
    let mx_check = options.mx_check.then(|| check_mx(&dns["MX"]));
    let http_banner = if read_http {
        Some(banner::http(
            agent.config().clone(),
            scope.as_str(),
            address,
        ))
    } else {
        None
    };
    let smtp_banner = if read_smtp {
        Some(banner::smtp(address))
    } else {
        None
    };
    Ok(ScopeRecords {
        scope: scope.as_str().to_owned(),
        observed_at: clock()?,
        dns_resolver,
        dns,
        rdap,
        _legacy_whois: None,
        mx_check,
        http_banner,
        smtp_banner,
    })
}

pub(crate) struct ImportedRecords {
    pub(crate) details: UpstreamReport,
    pub(crate) registration: BTreeMap<String, Status>,
}

struct Observation {
    details: Map<String, Value>,
    registration: Option<Status>,
}

pub(crate) fn import_record_files(
    batch: &Batch,
    paths: &[PathBuf],
    compatible: bool,
    before_read: impl Fn() -> Result<()>,
) -> Result<ImportedRecords> {
    if paths.len() > 64 {
        return Err("at most 64 native lookup reports may be supplied".into());
    }
    let mut latest = BTreeMap::<String, (ScopeRecords, bool)>::new();
    for path in paths {
        before_read()?;
        let Some(report) = read_record(batch, regular_file(path)?)? else {
            continue;
        };
        match latest.entry(report.scope.clone()) {
            Entry::Vacant(entry) => {
                entry.insert((report, false));
            }
            Entry::Occupied(mut entry) => {
                let (current, conflict) = entry.get_mut();
                if report.observed_at > current.observed_at {
                    *current = report;
                    *conflict = false;
                } else if report.observed_at == current.observed_at
                    && serde_json::to_value(&report)? != serde_json::to_value(&*current)?
                {
                    *conflict = true;
                }
            }
        }
    }
    let mut result = ImportedRecords {
        details: UpstreamReport::new(),
        registration: BTreeMap::new(),
    };
    for (name, (report, conflict)) in latest {
        if conflict {
            return Err("conflicting native lookup reports share the latest timestamp".into());
        }
        let observation = project_record(report, compatible)?;
        if let Some(registration) = observation.registration {
            result.registration.insert(name.clone(), registration);
        }
        if !observation.details.is_empty() {
            result.details.insert(name, observation.details);
        }
    }
    Ok(result)
}

fn read_record(batch: &Batch, input: impl std::io::Read) -> Result<Option<ScopeRecords>> {
    let bytes = bounded(input, 1024 * 1024, "lookup report")?;
    let mut report: ScopeRecords =
        serde_json::from_slice(&bytes).map_err(|_| "invalid lookup report JSON or schema")?;
    let scope = Name::registrable(&report.scope)?;
    if report
        .mx_check
        .as_ref()
        .is_some_and(|check| check != &check_mx(&report.dns["MX"]))
    {
        return Err("lookup report MX check does not match its DNS response".into());
    }
    if !batch
        .candidates
        .iter()
        .any(|candidate| candidate.name == scope.as_str())
    {
        return Ok(None);
    }
    report.scope = scope.as_str().to_owned();
    Ok(Some(report))
}

fn project_record(report: ScopeRecords, compatible: bool) -> Result<Observation> {
    let status = match &report.rdap {
        Some(Registration::Registered { .. }) => Some(Status::Registered),
        Some(Registration::NotFound)
            if psl::suffix(report.scope.as_bytes())
                .is_some_and(|suffix| suffix.typ() == Some(psl::Type::Icann)) =>
        {
            Some(Status::NotFound)
        }
        _ => None,
    };
    let mut fields = Map::new();
    if !compatible {
        fields.insert("observed_at".into(), report.observed_at.into());
        fields.insert("dns_resolver".into(), report.dns_resolver.into());
        let codes: BTreeMap<_, _> = report
            .dns
            .iter()
            .map(|(kind, set)| (kind, set.rcode))
            .collect();
        fields.insert("dns_rcodes".into(), serde_json::to_value(codes)?);
        for (key, data) in [
            ("rdap", serde_json::to_value(&report.rdap)?),
            ("mx_check", serde_json::to_value(&report.mx_check)?),
            ("http_banner", serde_json::to_value(&report.http_banner)?),
            ("smtp_banner", serde_json::to_value(&report.smtp_banner)?),
        ] {
            if !data.is_null() {
                fields.insert(key.into(), data);
            }
        }
    } else {
        if let Some(Registration::Registered {
            registrar,
            created_at,
        }) = report.rdap
        {
            if let Some(value) = registrar {
                fields.insert("whois_registrar".into(), value.into());
            }
            if let Some(value) = created_at {
                fields.insert(
                    "whois_created".into(),
                    value.split('T').next().unwrap_or(&value).into(),
                );
            }
        }
        if let Some(value) = report.http_banner.and_then(|banner| banner.text(None)) {
            fields.insert("banner_http".into(), value.into());
        }
        if let Some(value) = report.smtp_banner.and_then(|banner| banner.text(Some(220))) {
            fields.insert("banner_smtp".into(), value.into());
        }
    }
    for (kind, set) in report.dns {
        let mut values = set.records;
        if compatible {
            if set.rcode == 2 {
                values.insert("!ServFail".into());
            } else if kind == "MX" {
                values = values
                    .into_iter()
                    .filter_map(|record| {
                        let (_, exchange) = record.split_once(' ')?;
                        Some(exchange.trim_end_matches('.').to_owned())
                    })
                    .collect();
            }
        }
        if !values.is_empty() {
            fields.insert(
                format!("dns_{}", kind.to_ascii_lowercase()),
                serde_json::to_value(values)?,
            );
        }
    }
    Ok(Observation {
        details: fields,
        registration: status,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snapshot_keeps_requests_on_the_requested_host() {
        let scope = Name::registrable("example.com").unwrap();
        assert_eq!(
            snapshot_url(&scope, "/docs?q=one").unwrap().as_str(),
            "https://example.com/docs?q=one"
        );
        for path in [
            "//example.net/",
            "/\\example.net/",
            "https://example.net/",
            "/#fragment",
            "/q\n",
        ] {
            assert!(snapshot_url(&scope, path).is_err());
        }
    }

    #[test]
    fn native_lookup_import_rejects_bad_records_and_preserves_smtp_status() {
        let batch = crate::evidence::tests::sample_batch();
        let fixture = r#"{
            "scope":"exmple.com","observed_at":1,"dns_resolver":"https://dns.google/resolve",
            "dns":{"A":{"rcode":0,"records":["192.0.2.1"]},
                "AAAA":{"rcode":0,"records":[]},"NS":{"rcode":0,"records":["ns.example.com"]},
                "MX":{"rcode":0,"records":["0 ."]}},
            "smtp_banner":{"status":"response","code":421,"text":"Service unavailable"}
        }"#;
        for (from, to) in [
            ("192.0.2.1", "not-an-ip"),
            ("0 .", "invalid-mx"),
            (r#""NS":{"rcode":0"#, r#""NS":{"rcode":3"#),
        ] {
            assert!(read_record(&batch, fixture.replace(from, to).as_bytes()).is_err());
        }
        let duplicate = fixture.replace(r#""AAAA":"#, r#""A":{"rcode":0,"records":[]},"AAAA":"#);
        assert!(read_record(&batch, duplicate.as_bytes()).is_err());
        let record = || read_record(&batch, fixture.as_bytes()).unwrap().unwrap();
        let compatible = project_record(record(), true).unwrap();
        assert!(!compatible.details.contains_key("banner_smtp"));
        let native = project_record(record(), false).unwrap();
        assert_eq!(native.details["smtp_banner"]["code"], 421);
    }

    #[test]
    fn mx_check_distinguishes_empty_null_and_invalid_records() {
        for (rcode, records, expected) in [
            (2, &[][..], MxCheck::DnsError),
            (0, &[][..], MxCheck::NoExplicitMx),
            (0, &["0 ."][..], MxCheck::NullMx),
            (0, &["10 ."][..], MxCheck::InvalidNullMx),
            (0, &["0 .", "10 mx.example.com"][..], MxCheck::InvalidNullMx),
            (0, &["10 mx.example.com"][..], MxCheck::Advertised),
        ] {
            let records = DnsRecords {
                rcode,
                records: records.iter().map(|record| (*record).into()).collect(),
            };
            assert_eq!(check_mx(&records), expected);
        }
    }

    #[test]
    fn dns_records_keep_only_the_requested_owner_and_type() {
        let scope = Name::registrable("example.com").unwrap();
        let response = br#"{"Status":0,"TC":false,"Answer":[
            {"name":"EXAMPLE.COM.","type":15,"data":"0 ."},
            {"name":"example.com.","type":15,"data":"10 mail.example.com."},
            {"name":"other.example.com.","type":15,"data":"20 other.example.com."},
            {"name":"example.com.","type":1,"data":"192.0.2.4"}
        ]}"#;
        let records = dns_records(&dns_response(response).unwrap(), &scope, 15).unwrap();
        assert_eq!(
            records.records,
            BTreeSet::from(["0 .".into(), "10 mail.example.com".into()])
        );
    }

    #[test]
    fn routes_only_to_public_addresses_at_the_end_of_a_cname_chain() {
        let scope = Name::registrable("example.com").unwrap();
        let fixture = r#"{"Status":0,"TC":false,"Answer":[
            {"name":"unrelated.example.net.","type":1,"data":"1.1.1.1"},
            {"name":"EXAMPLE.COM.","type":5,"data":"proxy.example.net."},
            {"name":"edge.example.net.","type":1,"data":"127.0.0.1"},
            {"name":"proxy.example.net.","type":5,"data":"EDGE.EXAMPLE.NET."},
            {"name":"edge.example.net.","type":1,"data":"8.8.8.8"},
            {"name":"edge.example.net.","type":28,"data":"2606:4700:4700::1111"}
        ]}"#;
        let response = dns_response(fixture.as_bytes()).unwrap();
        assert_eq!(
            routed_public_address(&response, &scope, 1),
            Some("8.8.8.8".parse().unwrap())
        );
        assert_eq!(
            routed_public_address(&response, &scope, 28),
            Some("2606:4700:4700::1111".parse().unwrap())
        );
        assert!(
            dns_records(&response, &scope, 1)
                .unwrap()
                .records
                .is_empty()
        );
        for response in [
            fixture.replace("EDGE.EXAMPLE.NET.", "example.com."),
            fixture.replace("8.8.8.8", "192.168.1.1"),
            fixture.replace("\"Status\":0", "\"Status\":3"),
            fixture.replace("unrelated.example.net.", "proxy.example.net."),
            fixture.replace(
                r#"{"name":"unrelated.example.net.","type":1,"data":"1.1.1.1"}"#,
                r#"{"name":"example.com.","type":5,"data":"unrelated.example.net."}"#,
            ),
        ] {
            assert_eq!(
                routed_public_address(&dns_response(response.as_bytes()).unwrap(), &scope, 1),
                None
            );
        }
    }

    #[test]
    fn rdap_uses_the_registry_for_the_suffix_and_checks_the_response_name() {
        let scope = Name::registrable("example.com").unwrap();
        let bootstrap = br#"{"services":[[["net"],["https://registry.example.net"]],[["com"],[
            "http://unsafe.example.com","https://registry.example.com/com/v1/"
        ]]]}"#;
        let endpoint = rdap_endpoint(bootstrap, &scope).unwrap();
        assert_eq!(
            endpoint.as_str(),
            "https://registry.example.com/com/v1/domain/example.com"
        );
        let data = br#"{"objectClassName":"domain","ldhName":"EXAMPLE.COM",
            "events":[{"eventAction":"registration","eventDate":"2020-01-01T00:00:00Z"}],
            "entities":[{"roles":["registrar"],"vcardArray":["vcard",[["fn",{},"text","Example Registrar"]]]}]
        }"#;
        let registration = serde_json::to_value(rdap_registration(data, &scope).unwrap()).unwrap();
        assert_eq!(registration["registrar"], "Example Registrar");
        assert_eq!(registration["created_at"], "2020-01-01T00:00:00Z");
        assert!(rdap_registration(data, &Name::registrable("example.org").unwrap()).is_err());
    }
}
