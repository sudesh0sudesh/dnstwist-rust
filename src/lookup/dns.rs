use super::{DNS_LIMIT, DnsProjection, DnsRecords, unresolved_empty_answer};
use crate::{Result, input::bounded, name::Name};
use hickory_proto::{
    op::{Message, MessageType, OpCode, Query},
    rr::{DNSClass, Name as DnsName, RData, RecordType},
};
use std::collections::BTreeSet;
use std::fmt;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv6Addr, SocketAddr, SocketAddrV6, TcpStream, UdpSocket};
use std::str::FromStr;
use std::time::{Duration, Instant};
use url::{Host, Url};

const TIMEOUT: Duration = Duration::from_secs(3);
const DNS_PORT: u16 = 53;

fn read_nameservers(input: &str) -> Vec<Endpoint> {
    let mut addresses = BTreeSet::new();
    input
        .lines()
        .filter_map(|line| {
            let mut fields = line.split_whitespace();
            if fields.next() != Some("nameserver") {
                return None;
            }
            let Endpoint::Dns(address) = fields.next()?.parse().ok()? else {
                return None;
            };
            addresses.insert(address).then_some(Endpoint::Dns(address))
        })
        .take(4)
        .collect()
}

pub(super) fn system_nameservers() -> Result<Vec<Endpoint>> {
    configured_nameservers(std::fs::read_to_string("/etc/resolv.conf"))
}

fn configured_nameservers(input: std::io::Result<String>) -> Result<Vec<Endpoint>> {
    let file = input
        .map_err(|error| format!("cannot read /etc/resolv.conf: {error}; use --nameservers"))?;
    let endpoints = read_nameservers(&file);
    if endpoints.is_empty() {
        return Err("no usable DNS resolvers in /etc/resolv.conf; use --nameservers".into());
    }
    Ok(endpoints)
}

#[derive(Clone)]
pub(super) enum Endpoint {
    Dns(SocketAddr),
    Https(Url),
}

impl FromStr for Endpoint {
    type Err = &'static str;

    fn from_str(input: &str) -> std::result::Result<Self, Self::Err> {
        if input.len() > 1024
            || input.trim() != input
            || input.contains('\\')
            || input.contains(char::is_control)
        {
            return Err("invalid nameserver address");
        }
        if let Some(address) = resolver_address(input)? {
            if address.ip().is_unspecified() || address.ip().is_multicast() {
                return Err("nameserver must be a unicast address");
            }
            return Ok(Self::Dns(address));
        }
        let url = Url::parse(input).map_err(|_| "nameserver must be an IP address or HTTPS URL")?;
        if url.scheme() != "https"
            || !matches!(url.host(), Some(Host::Domain(_)))
            || url.port_or_known_default() != Some(443)
            || url.username() != ""
            || url.password().is_some()
            || url.path() != "/dns-query"
            || url.query().is_some()
            || url.fragment().is_some()
        {
            return Err("invalid DNS-over-HTTPS endpoint");
        }
        Ok(Self::Https(url))
    }
}

fn resolver_address(input: &str) -> std::result::Result<Option<SocketAddr>, &'static str> {
    if let Ok(address) = input.parse::<IpAddr>() {
        return Ok(Some(SocketAddr::new(address, DNS_PORT)));
    }
    if let Some((address, scope)) = input.split_once('%')
        && let Ok(address) = address.parse::<Ipv6Addr>()
    {
        let index = scope.parse::<u32>().ok().or_else(|| interface_index(scope));
        let index = index
            .filter(|index| *index != 0)
            .ok_or("invalid IPv6 nameserver scope")?;
        return Ok(Some(SocketAddrV6::new(address, DNS_PORT, 0, index).into()));
    }
    Ok(None)
}

fn interface_index(name: &str) -> Option<u32> {
    #[cfg(unix)]
    {
        let name = std::ffi::CString::new(name).ok()?;
        // SAFETY: the C string is NUL-terminated and lives through the call.
        let index = unsafe { libc::if_nametoindex(name.as_ptr()) };
        (index != 0).then_some(index)
    }
    #[cfg(not(unix))]
    {
        let _ = name;
        None
    }
}

impl fmt::Display for Endpoint {
    fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Dns(SocketAddr::V6(address)) if address.scope_id() != 0 => {
                write!(output, "{}%{}", address.ip(), address.scope_id())
            }
            Self::Dns(address) => address.ip().fmt(output),
            Self::Https(url) => url.fmt(output),
        }
    }
}

impl Endpoint {
    pub(super) fn lookup(
        &self,
        agent: &ureq::Agent,
        scope: &Name,
        kind: u16,
        projection: DnsProjection,
        before_retry: impl FnOnce() -> Result<()>,
    ) -> Result<DnsRecords> {
        let id = match self {
            Self::Https(_) => 0,
            Self::Dns(_) => {
                let mut random = [0; 2];
                getrandom::fill(&mut random)
                    .map_err(|_| "operating system randomness unavailable")?;
                u16::from_ne_bytes(random)
            }
        };
        let query = message(scope, kind, id)?;
        let bytes = query.to_vec()?;
        let reply = match self {
            Self::Dns(address) => udp_query(*address, &bytes, &query, before_retry)?,
            Self::Https(url) => {
                let mut response = agent
                    .post(url.as_str())
                    .header("accept", "application/dns-message")
                    .header("content-type", "application/dns-message")
                    .send(&bytes)
                    .map_err(|_| "DNS-over-HTTPS request failed")?;
                if response.status().as_u16() != 200 {
                    return Err("DNS-over-HTTPS request failed".into());
                }
                let bytes = bounded(response.body_mut().as_reader(), DNS_LIMIT, "DNS response")?;
                response_message(&bytes, &query)?
            }
        };
        records(reply, &query, kind, projection)
    }
}

fn message(scope: &Name, kind: u16, id: u16) -> Result<Message> {
    let mut query = Message::new();
    let owner = DnsName::from_ascii(format!("{}.", scope.as_str()))?;
    query
        .set_id(id)
        .set_recursion_desired(true)
        .add_query(Query::query(owner, kind.into()));
    Ok(query)
}

fn response_message(bytes: &[u8], request: &Message) -> Result<Message> {
    let response = Message::from_vec(bytes).map_err(|_| "invalid DNS message")?;
    let empty_error = response.queries().is_empty()
        && matches!(u16::from(response.response_code()), 1 | 2 | 4 | 5);
    if response.id() != request.id()
        || response.message_type() != MessageType::Response
        || response.op_code() != OpCode::Query
        || (!empty_error && response.queries() != request.queries())
    {
        return Err("DNS response did not match the query".into());
    }
    Ok(response)
}

fn records(
    reply: Message,
    query: &Message,
    kind: u16,
    projection: DnsProjection,
) -> Result<DnsRecords> {
    if reply.truncated() {
        return Err("DNS response was truncated".into());
    }
    let rcode = u16::from(reply.response_code());
    let queried = query.query().ok_or("missing DNS question")?.name();
    let record_type = RecordType::from(kind);
    let answers = reply
        .answers()
        .iter()
        .filter(|answer| answer.dns_class() == DNSClass::IN);
    let mut owner = queried;
    if matches!(projection, DnsProjection::Candidate { .. }) && matches!(rcode, 0 | 3) {
        let mut seen = BTreeSet::new();
        loop {
            if seen.len() > 16 || !seen.insert(owner) {
                return Err("invalid DNS CNAME chain".into());
            }
            let at_owner = answers.clone().filter(|answer| answer.name() == owner);
            let mut aliases = at_owner.clone().filter_map(|answer| match answer.data() {
                RData::CNAME(target) => Some(&target.0),
                _ => None,
            });
            let Some(target) = aliases.next() else { break };
            if aliases.any(|other| other != target)
                || at_owner
                    .clone()
                    .any(|answer| answer.record_type() == record_type)
            {
                return Err("conflicting DNS CNAME records".into());
            }
            owner = target;
        }
    }
    let mut records = BTreeSet::new();
    if rcode == 0 {
        for answer in
            answers.filter(|answer| answer.name() == owner && answer.record_type() == record_type)
        {
            let data = match (projection, answer.data()) {
                (DnsProjection::Candidate { .. }, RData::NS(target)) => target.0.to_ascii(),
                (DnsProjection::Candidate { .. }, RData::MX(mx)) => {
                    format!("{} {}", mx.preference(), mx.exchange().to_ascii())
                }
                (_, data) => data.to_string(),
            };
            records.insert(projection.normalize(kind, &data)?);
        }
    }
    Ok(DnsRecords {
        rcode,
        unresolved: rcode == 0
            && records.is_empty()
            && unresolved_empty_answer(
                owner != queried,
                reply
                    .name_servers()
                    .iter()
                    .filter(|answer| {
                        answer.dns_class() == DNSClass::IN && answer.name().zone_of(owner)
                    })
                    .map(|answer| answer.record_type().into()),
            ),
        records,
        alias: owner != queried,
    })
}

fn udp_query(
    server: SocketAddr,
    bytes: &[u8],
    request: &Message,
    before_retry: impl FnOnce() -> Result<()>,
) -> Result<Message> {
    let socket = UdpSocket::bind(if server.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    })?;
    socket.connect(server)?;
    socket.set_read_timeout(Some(TIMEOUT))?;
    socket.set_write_timeout(Some(TIMEOUT))?;
    socket.send(bytes)?;
    let mut wire = vec![0; DNS_LIMIT];
    let length = socket.recv(&mut wire)?;
    let response = response_message(&wire[..length], request)?;
    if response.truncated() {
        before_retry()?;
        tcp_query(server, bytes, request)
    } else {
        Ok(response)
    }
}

fn tcp_query(server: SocketAddr, bytes: &[u8], request: &Message) -> Result<Message> {
    let mut stream = TcpStream::connect_timeout(&server, TIMEOUT)?;
    stream.set_write_timeout(Some(TIMEOUT))?;
    stream.write_all(&u16::try_from(bytes.len())?.to_be_bytes())?;
    stream.write_all(bytes)?;
    let deadline = Instant::now() + TIMEOUT;
    let mut read_exact = |mut buffer: &mut [u8]| -> Result<()> {
        while !buffer.is_empty() {
            stream.set_read_timeout(Some(deadline.saturating_duration_since(Instant::now())))?;
            let count = stream.read(buffer)?;
            if count == 0 {
                return Err("incomplete TCP DNS response".into());
            }
            buffer = &mut buffer[count..];
        }
        Ok(())
    };
    let mut size = [0; 2];
    read_exact(&mut size)?;
    let mut wire = vec![0; usize::from(u16::from_be_bytes(size))];
    read_exact(&mut wire)?;
    response_message(&wire, request)
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::rr::{RData, Record, rdata::A};
    const COMPATIBLE: DnsProjection = DnsProjection::Candidate {
        preserve_case: true,
    };

    #[test]
    fn a_cname_without_target_evidence_allows_resolver_failover() {
        use hickory_proto::rr::rdata::{CNAME, SOA};

        let scope = Name::parse("alias.example.test").unwrap();
        let query = message(&scope, 1, 7).unwrap();
        let mut reply = query.clone();
        reply
            .set_message_type(MessageType::Response)
            .add_answer(Record::from_rdata(
                query.query().unwrap().name().clone(),
                30,
                RData::CNAME(CNAME(DnsName::from_ascii("end.example.test.").unwrap())),
            ));
        let unresolved = || records(reply.clone(), &query, 1, COMPATIBLE).unwrap();
        assert!(!unresolved().definitive());
        let negative = || DnsRecords {
            rcode: 3,
            ..Default::default()
        };
        let answer =
            super::super::first_dns_answer([Ok(unresolved()), Ok(negative())].into_iter()).unwrap();
        assert!(answer.alias);
        assert!(!answer.names_nonexistent());
        let working = DnsRecords {
            records: ["192.0.2.1".into()].into(),
            ..Default::default()
        };
        let answer = super::super::first_dns_answer(
            [Ok(unresolved()), Ok(negative()), Ok(working)].into_iter(),
        )
        .unwrap();
        assert!(answer.records.contains("192.0.2.1"));
        let zone = DnsName::from_ascii("example.test.").unwrap();
        let soa = RData::SOA(SOA::new(zone.clone(), zone.clone(), 1, 60, 60, 60, 60));
        reply.add_name_server(Record::from_rdata(zone, 30, soa));
        assert!(records(reply, &query, 1, COMPATIBLE).unwrap().definitive());
    }

    #[test]
    fn nameserver_config_preserves_scoped_ipv6_addresses() {
        let endpoints =
            read_nameservers("nameserver fe80::1%3\nnameserver fe80::1%4\nnameserver fe80::1%3\n");
        let addresses = endpoints
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>();
        assert_eq!(addresses, ["fe80::1%3", "fe80::1%4"]);
        assert_eq!(
            "fe80::1%3".parse::<Endpoint>().unwrap().to_string(),
            "fe80::1%3"
        );
        assert!("fe80::1%0".parse::<Endpoint>().is_err());
        for (enabled, name) in [
            (cfg!(target_os = "linux"), "lo"),
            (cfg!(target_os = "macos"), "lo0"),
        ] {
            if enabled {
                let Endpoint::Dns(SocketAddr::V6(address)) =
                    format!("fe80::1%{name}").parse().unwrap()
                else {
                    panic!("expected a scoped IPv6 resolver");
                };
                assert_ne!(address.scope_id(), 0);
                assert_eq!(address.port(), DNS_PORT);
            }
        }
    }

    #[test]
    fn candidate_ns_accepts_single_label_targets_and_preserves_wire_case() {
        use hickory_proto::rr::rdata::NS;

        let scope = Name::parse("example.test").unwrap();
        let query = message(&scope, 2, 7).unwrap();
        let mut reply = query.clone();
        reply.set_message_type(MessageType::Response);
        for target in ["ns.", "Z.example.test.", "a.example.test."] {
            reply.add_answer(Record::from_rdata(
                query.query().unwrap().name().clone(),
                60,
                RData::NS(NS(DnsName::from_ascii(target).unwrap())),
            ));
        }
        let bytes = reply.to_vec().unwrap();
        let result = records(
            response_message(&bytes, &query).unwrap(),
            &query,
            2,
            COMPATIBLE,
        )
        .unwrap();
        assert_eq!(
            result.records.into_iter().collect::<Vec<_>>(),
            ["Z.example.test", "a.example.test", "ns"]
        );
    }

    #[test]
    fn response_without_a_question_is_only_accepted_for_matching_resolver_errors() {
        use hickory_proto::op::ResponseCode;

        let scope = Name::parse("example.test").unwrap();
        let query = message(&scope, 1, 7).unwrap();
        for code in [
            ResponseCode::FormErr,
            ResponseCode::ServFail,
            ResponseCode::NotImp,
            ResponseCode::Refused,
        ] {
            let mut reply = Message::new();
            reply
                .set_id(7)
                .set_message_type(MessageType::Response)
                .set_response_code(code);
            assert!(response_message(&reply.to_vec().unwrap(), &query).is_ok());
            reply.set_id(8);
            assert!(response_message(&reply.to_vec().unwrap(), &query).is_err());
            reply.set_id(7).add_query(Query::query(
                DnsName::from_ascii("other.test.").unwrap(),
                RecordType::A,
            ));
            assert!(response_message(&reply.to_vec().unwrap(), &query).is_err());
        }
        let mut reply = Message::new();
        reply
            .set_id(7)
            .set_message_type(MessageType::Response)
            .set_response_code(ResponseCode::NXDomain);
        assert!(response_message(&reply.to_vec().unwrap(), &query).is_err());
    }

    #[test]
    fn resolver_referrals_are_not_definitive_answers() {
        use hickory_proto::rr::rdata::NS;

        let scope = Name::parse("alias.example.test").unwrap();
        let query = message(&scope, 1, 7).unwrap();
        let mut response = query.clone();
        response.set_message_type(MessageType::Response);
        assert!(
            records(response.clone(), &query, 1, COMPATIBLE)
                .unwrap()
                .definitive()
        );
        response.add_name_server(Record::from_rdata(
            DnsName::from_ascii("example.test.").unwrap(),
            60,
            RData::NS(NS(DnsName::from_ascii("ns.example.test.").unwrap())),
        ));
        let referral = records(response, &query, 1, COMPATIBLE).unwrap();
        assert!(!referral.definitive());
        let working_resolver = DnsRecords {
            records: ["192.0.2.1".into()].into(),
            ..Default::default()
        };
        let answer =
            super::super::first_dns_answer([Ok(referral), Ok(working_resolver)].into_iter())
                .unwrap();
        assert!(answer.records.contains("192.0.2.1"));
    }

    #[test]
    fn missing_system_nameservers_are_an_error() {
        assert!(configured_nameservers(Ok("# no resolvers\n".into())).is_err());
        assert!(configured_nameservers(Err(std::io::ErrorKind::NotFound.into())).is_err());
    }

    #[test]
    fn candidate_answers_follow_only_the_queried_alias_chain() {
        use hickory_proto::{op::ResponseCode, rr::rdata::CNAME};

        let scope = Name::parse("alias.example.test").unwrap();
        let query = message(&scope, 1, 7).unwrap();
        let mut reply = query.clone();
        reply
            .set_message_type(MessageType::Response)
            .add_answer(Record::from_rdata(
                query.query().unwrap().name().clone(),
                30,
                RData::CNAME(CNAME(DnsName::from_ascii("end.example.test.").unwrap())),
            ));

        let mut negative = reply.clone();
        negative.set_response_code(ResponseCode::NXDomain);
        let negative = records(negative, &query, 1, COMPATIBLE).unwrap();
        assert!(negative.alias);
        assert!(!negative.names_nonexistent());

        for (owner, address) in [
            ("end.example.test.", A::new(192, 0, 2, 1)),
            ("unrelated.example.test.", A::new(192, 0, 2, 2)),
        ] {
            reply.add_answer(Record::from_rdata(
                DnsName::from_ascii(owner).unwrap(),
                30,
                RData::A(address),
            ));
        }
        let scoped = records(reply.clone(), &query, 1, DnsProjection::Scope).unwrap();
        assert!(scoped.records.is_empty());
        let candidate = records(reply, &query, 1, COMPATIBLE).unwrap();
        assert_eq!(candidate.records, ["192.0.2.1".into()].into());
    }

    #[test]
    fn reads_unique_usable_addresses_from_resolver_config() {
        let input = "# test fixture\n\
            nameserver 127.0.0.53 # local resolver\n\
            nameserver 127.0.0.53\n\
            search example.test\n\
            nameserver 0.0.0.0\n\
            nameserver 2001:db8::53\n\
            nameserver https://example.com/dns-query\n";
        let endpoints: Vec<_> = read_nameservers(input)
            .iter()
            .map(ToString::to_string)
            .collect();
        assert_eq!(endpoints, ["127.0.0.53", "2001:db8::53"]);
    }

    #[test]
    fn wire_lookup_validates_question_and_filters_unrelated_answers() {
        let scope = Name::registrable("example.com").unwrap();
        let query = message(&scope, 1, 7).unwrap();
        let mut reply = query.clone();
        reply.set_message_type(MessageType::Response);
        for (name, address) in [
            ("example.com.", A::new(192, 0, 2, 1)),
            ("other.example.com.", A::new(192, 0, 2, 2)),
        ] {
            reply.add_answer(Record::from_rdata(
                DnsName::from_ascii(name).unwrap(),
                300,
                RData::A(address),
            ));
        }
        let wire = reply.to_vec().unwrap();
        let result = records(
            response_message(&wire, &query).unwrap(),
            &query,
            1,
            DnsProjection::Scope,
        )
        .unwrap();
        assert_eq!(result.records, BTreeSet::from(["192.0.2.1".into()]));
        assert!(response_message(&wire, &message(&scope, 28, 7).unwrap()).is_err());
    }

    #[test]
    fn nameservers_parse_only_ips_and_restricted_https_urls() {
        for valid in [
            "1.1.1.1",
            "2606:4700:4700::1111",
            "https://cloudflare-dns.com/dns-query",
        ] {
            assert!(valid.parse::<Endpoint>().is_ok());
        }
        for invalid in [
            "0.0.0.0",
            "224.0.0.1",
            "http://example.com/dns-query",
            "https://example.com:25/",
            "https://x@example.com/",
            "https://example.com/?name=provided",
        ] {
            assert!(invalid.parse::<Endpoint>().is_err());
        }
    }
}
