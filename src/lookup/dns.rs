use super::{DNS_LIMIT, DnsRecords, normalize_record};
use crate::{Result, input::bounded, name::Name};
use hickory_proto::{
    op::{Message, MessageType, OpCode, Query},
    rr::{DNSClass, Name as DnsName, RecordType},
};
use std::collections::BTreeSet;
use std::fmt;
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream, UdpSocket};
use std::str::FromStr;
use std::time::{Duration, Instant};
use url::{Host, Url};

const TIMEOUT: Duration = Duration::from_secs(3);

#[derive(Clone)]
pub(super) enum Endpoint {
    Dns(IpAddr),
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
        if let Ok(address) = input.parse::<IpAddr>() {
            if address.is_unspecified() || address.is_multicast() {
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

impl fmt::Display for Endpoint {
    fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Dns(address) => address.fmt(output),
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
            Self::Dns(address) => {
                udp_query(SocketAddr::new(*address, 53), &bytes, &query, before_retry)?
            }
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
        records(reply, &query, kind)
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
    if response.id() != request.id()
        || response.message_type() != MessageType::Response
        || response.op_code() != OpCode::Query
        || response.queries() != request.queries()
    {
        return Err("DNS response did not match the query".into());
    }
    Ok(response)
}

fn records(reply: Message, query: &Message, kind: u16) -> Result<DnsRecords> {
    if reply.truncated() {
        return Err("DNS response was truncated".into());
    }
    let rcode = u16::from(reply.response_code());
    let mut records = BTreeSet::new();
    if rcode == 0 {
        for answer in reply.answers() {
            if answer.dns_class() == DNSClass::IN
                && answer.record_type() == RecordType::from(kind)
                && Some(answer.name()) == query.query().map(Query::name)
            {
                records.insert(normalize_record(kind, &answer.data().to_string())?);
            }
        }
    }
    Ok(DnsRecords { rcode, records })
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
        let result = records(response_message(&wire, &query).unwrap(), &query, 1).unwrap();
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
