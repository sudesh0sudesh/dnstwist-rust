//! hickory-proto adapters with dnspython 2.9.2 semantics: name and rdata
//! text, rrset grouping, message parsing and the response check.
//!
//! hickory-proto only encodes and decodes. Everything a scan result can
//! depend on (how records group into rrsets, how names and addresses read
//! as text, which replies count as answers) follows dnspython here.

use hickory_proto::op::{Message, Metadata, OpCode, Query, ResponseCode};
use hickory_proto::rr::{DNSClass, Name, RData, Record, RecordType};
use hickory_proto::serialize::binary::{BinDecodable, BinDecoder};
use std::net::{Ipv4Addr, Ipv6Addr};

/// dnspython `Name.to_text(omit_final_dot)` for an absolute name given as
/// its labels without the root label (`[]` is the root, always `"."`).
///
/// `.` `\` `"` `(` `)` `;` `@` `$` are escaped with a backslash and bytes
/// outside 0x21-0x7e become `\DDD`. This is the single escape point for
/// server-supplied names.
pub fn name_to_text(labels: &[&[u8]], omit_final_dot: bool) -> String {
    if labels.is_empty() {
        return ".".to_string();
    }
    let mut out = String::new();
    for (i, label) in labels.iter().enumerate() {
        if i > 0 {
            out.push('.');
        }
        for &b in *label {
            if b"\"().;\\@$".contains(&b) {
                out.push('\\');
                out.push(char::from(b));
            } else if (0x21..0x7f).contains(&b) {
                out.push(char::from(b));
            } else {
                out.push_str(&format!("\\{b:03}"));
            }
        }
    }
    if !omit_final_dot {
        out.push('.');
    }
    out
}

/// [`name_to_text`] for a hickory name read from the wire (always absolute).
pub(crate) fn hname_to_text(name: &Name, omit_final_dot: bool) -> String {
    let labels: Vec<&[u8]> = name.iter().collect();
    name_to_text(&labels, omit_final_dot)
}

/// dnspython `str(rdata)` for the types the scanner reads: A, AAAA, NS,
/// MX (`"10 mx.x.test."`) and CNAME. Other types fall back to hickory's
/// rendering, which the scanner never uses.
pub fn rdata_to_text(rd: &RData) -> String {
    match rd {
        RData::A(a) => a.0.to_string(),
        RData::AAAA(a) => ipv6_to_text(&a.0),
        RData::NS(ns) => hname_to_text(&ns.0, false),
        RData::CNAME(cname) => hname_to_text(&cname.0, false),
        RData::MX(mx) => format!("{} {}", mx.preference, hname_to_text(&mx.exchange, false)),
        other => other.to_string(),
    }
}

/// dnspython `dns.ipv6.inet_ntoa`: lower-case hex without leading zeros,
/// the first longest run (of two or more) of zero groups as `::`, and a
/// dotted quad after `::` or `::ffff:` when that run is groups 0-5 or 0-4.
fn ipv6_to_text(ip: &Ipv6Addr) -> String {
    let seg = ip.segments();
    let chunks: Vec<String> = seg.iter().map(|s| format!("{s:x}")).collect();
    let (mut best_start, mut best_len) = (0, 0);
    let mut i = 0;
    while i < 8 {
        if seg[i] == 0 {
            let start = i;
            while i < 8 && seg[i] == 0 {
                i += 1;
            }
            if i - start > best_len {
                (best_start, best_len) = (start, i - start);
            }
        } else {
            i += 1;
        }
    }
    if best_len < 2 {
        return chunks.join(":");
    }
    if best_start == 0 && (best_len == 6 || (best_len == 5 && seg[5] == 0xffff)) {
        let o = ip.octets();
        let prefix = if best_len == 6 { "::" } else { "::ffff:" };
        return format!("{prefix}{}", Ipv4Addr::new(o[12], o[13], o[14], o[15]));
    }
    format!(
        "{}::{}",
        chunks[..best_start].join(":"),
        chunks[best_start + best_len..].join(":")
    )
}

/// One rrset as dnspython's message parser builds it.
#[derive(Clone, Debug, PartialEq)]
pub struct RRset {
    /// The owner name as the first record of the set spelled it.
    pub name: Name,
    pub rtype: RecordType,
    pub class: DNSClass,
    /// The covered type, for RRSIG and SIG sets only.
    pub covers: Option<u16>,
    /// The smallest TTL seen (`Rdataset.update_ttl`).
    pub ttl: u32,
    /// Distinct rdatas in first-seen order.
    pub rdatas: Vec<RData>,
}

/// Groups records like dnspython's `_WireReader._get_section`: one rrset
/// per owner (ASCII case-insensitive), type, class and covered type, in
/// first-seen order. Within a set, rdatas are deduplicated (names inside
/// rdata compare case-insensitively, as dnspython compares the canonical
/// form), the TTL is the minimum (TTLs above 2^31-1 count as 0), and a
/// singleton type (CNAME, SOA, DNAME, NSEC, NXT) keeps only its last rdata.
pub fn merge_rrsets(records: &[Record]) -> Vec<RRset> {
    let mut sets: Vec<RRset> = Vec::new();
    for record in records {
        let rtype = record.record_type();
        let covers = covered_type(record);
        let ttl = if record.ttl > 0x7fff_ffff {
            0
        } else {
            record.ttl
        };
        let index = sets.iter().position(|s| {
            s.rtype == rtype
                && s.class == record.dns_class
                && s.covers == covers
                && s.name == record.name
        });
        let set = match index {
            Some(i) => &mut sets[i],
            None => {
                sets.push(RRset {
                    name: record.name.clone(),
                    rtype,
                    class: record.dns_class,
                    covers,
                    ttl,
                    rdatas: Vec::new(),
                });
                sets.last_mut().expect("just pushed")
            }
        };
        if set.rdatas.is_empty() || ttl < set.ttl {
            set.ttl = ttl;
        }
        if is_singleton(rtype) {
            set.rdatas.clear();
        }
        if !set.rdatas.contains(&record.data) {
            set.rdatas.push(record.data.clone());
        }
    }
    sets
}

/// `dns.rdatatype._singletons`.
fn is_singleton(rtype: RecordType) -> bool {
    matches!(
        u16::from(rtype),
        6 /* SOA */ | 30 /* NXT */ | 39 /* DNAME */ | 47 /* NSEC */ | 5 /* CNAME */
    )
}

/// The type covered by an RRSIG or SIG record (first two rdata bytes).
fn covered_type(record: &Record) -> Option<u16> {
    if !matches!(u16::from(record.record_type()), 24 | 46) {
        return None;
    }
    match &record.data {
        RData::Unknown { rdata, .. } => rdata
            .anything
            .get(..2)
            .map(|b| u16::from_be_bytes([b[0], b[1]])),
        _ => Some(0),
    }
}

/// Why a message failed to parse; every case is a dnspython `FormError`.
#[derive(Debug)]
pub(crate) struct FormError;

/// dnspython `dns.message.from_wire`: fewer than 12 bytes is `ShortHeader`
/// and bytes left over after the last section are `TrailingJunk`.
pub(crate) fn parse_message(wire: &[u8]) -> Result<Message, FormError> {
    if wire.len() < 12 {
        return Err(FormError);
    }
    let mut decoder = BinDecoder::new(wire);
    let message = Message::read(&mut decoder).map_err(|_| FormError)?;
    if !decoder.is_empty() {
        return Err(FormError);
    }
    Ok(message)
}

/// The header and as many questions as parse: what dnspython's partially
/// read message holds when it raises `Truncated` from a broken TC reply.
pub(crate) fn parse_head(wire: &[u8]) -> Option<(Metadata, Vec<Query>)> {
    if wire.len() < 12 {
        return None;
    }
    let mut decoder = BinDecoder::new(wire);
    let header = hickory_proto::op::Header::read(&mut decoder).ok()?;
    let mut questions = Vec::new();
    for _ in 0..header.counts.queries {
        match Query::read(&mut decoder) {
            Ok(q) => questions.push(q),
            Err(_) => break,
        }
    }
    Some((header.metadata, questions))
}

/// dnspython `Message.is_response(other)` for a standard query: QR set,
/// same ID and opcode; FORMERR, SERVFAIL, NOTIMP and REFUSED replies may
/// omit the question; otherwise both question sets are equal (names
/// compared case-insensitively).
pub(crate) fn is_response(query: &Message, reply: &Metadata, questions: &[Query]) -> bool {
    use hickory_proto::op::MessageType;
    if reply.message_type != MessageType::Response
        || reply.id != query.metadata.id
        || u8::from(reply.op_code) != u8::from(query.metadata.op_code)
    {
        return false;
    }
    if questions.is_empty()
        && matches!(
            reply.response_code,
            ResponseCode::FormErr
                | ResponseCode::ServFail
                | ResponseCode::NotImp
                | ResponseCode::Refused
        )
    {
        return true;
    }
    if query.metadata.op_code == OpCode::Update {
        return true;
    }
    let same = |a: &Query, b: &Query| {
        a.name() == b.name()
            && a.query_type() == b.query_type()
            && a.query_class() == b.query_class()
    };
    query
        .queries
        .iter()
        .all(|q| questions.iter().any(|r| same(q, r)))
        && questions
            .iter()
            .all(|r| query.queries.iter().any(|q| same(q, r)))
}
