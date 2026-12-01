//! Extra DNS records (deviation 36): SPF, DMARC and CAA.
//!
//! With `ScanOptions::extra_dns`, a row that is registered after
//! upstream's lookups (NS, A, AAAA or MX answered) also asks for:
//!
//! - TXT at `<domain>`, keeping the SPF records (`dns_spf`): text that
//!   starts with `v=spf1`, ASCII case-insensitive, followed by a space or
//!   the end (RFC 7208 4.5);
//! - TXT at `_dmarc.<domain>`, keeping the DMARC records (`dns_dmarc`):
//!   RFC 7489's `v` (any case), `*WSP`, `=`, `*WSP`, `DMARC1` (exact
//!   case), then the end or `*WSP` `;`;
//! - CAA at `<domain>` (`dns_caa`), as `<flags> <tag> "<value>"`.
//!
//! The records are kept raw, as text: the character-strings of one TXT
//! record are joined with no separator (RFC 7208 3.3) and bytes outside
//! 0x20..=0x7E become `\ddd` (dnspython's escape); in the CAA value, `"`
//! and `\` are also backslash-escaped, as in dnspython's presentation
//! form, while TXT text keeps them as they are. Records are read from the
//! raw bytes, not hickory's lossy `Display`.
//!
//! The lookups are unobserved by DNS health, like the wildcard probes
//! (deviation 29): `_dmarc.` names very often get NXDOMAIN, and broken
//! authoritative servers time out on TXT more than on A, so counting them
//! could mark a healthy resolver as suspect and rescan rows that were
//! fine. They never change `dns_status` and never make a row registered.

use super::dns::resolver::{Answer, RType, ResolveError};
use super::pipeline::helper_thread;
use super::{CancelToken, Cancelled, Debug, DnsLane, Lanes, debug};
use crate::fuzzer::Permutation;
use hickory_proto::rr::RData;
use hickory_proto::rr::rdata::{CAA, TXT};
use std::fmt::Write as _;
use std::{io, panic, thread};

/// One extra lookup's result.
type Asked = Result<Answer, ResolveError>;

/// The pipeline step (deviation 36) for a registered `row`: SPF (TXT at
/// the domain) on the main lane, DMARC (TXT at `_dmarc.<domain>`) on the
/// AAAA lane and CAA on the MX lane, all at the same time; a lookup
/// without a spare thread runs on this one. The lookups are unobserved
/// by DNS health. A field is set only when its answer holds a record of
/// its kind; any other error leaves it out and goes to `on_debug`, as the
/// upstream lookups' errors do. A cancel ends the row with no field set.
/// `no_helpers` (tests only) makes every helper spawn fail, as when no
/// thread can be had.
pub(super) fn lookup_extra(
    lanes: &Lanes,
    row: &mut Permutation,
    no_helpers: bool,
    cancel: &CancelToken,
    on_debug: Debug<'_>,
) -> Result<(), Cancelled> {
    let domain = row.domain.clone();
    let dmarc_name = format!("_dmarc.{domain}");
    let (spf, dmarc, caa) = thread::scope(|s| {
        let dmarc = helper_thread(no_helpers, "dnstwist-dmarc")
            .and_then(|b| b.spawn_scoped(s, || ask(&lanes.aaaa, &dmarc_name, RType::TXT, cancel)));
        let caa = helper_thread(no_helpers, "dnstwist-caa")
            .and_then(|b| b.spawn_scoped(s, || ask(&lanes.mx, &domain, RType::CAA, cancel)));
        let spf = ask(&lanes.main, &domain, RType::TXT, cancel);
        let join = |helper: io::Result<thread::ScopedJoinHandle<'_, Asked>>,
                    lane: &DnsLane,
                    qname: &str,
                    rdtype: RType| match helper {
            Ok(handle) => handle
                .join()
                .unwrap_or_else(|payload| panic::resume_unwind(payload)),
            Err(_) => ask(lane, qname, rdtype, cancel),
        };
        let dmarc = join(dmarc, &lanes.aaaa, &dmarc_name, RType::TXT);
        let caa = join(caa, &lanes.mx, &domain, RType::CAA);
        (spf, dmarc, caa)
    });
    if [&spf, &dmarc, &caa]
        .iter()
        .any(|r| matches!(r, Err(ResolveError::Cancelled)))
    {
        return Err(Cancelled);
    }
    let pick = |asked: Asked, qname: &str, rdtype: RType, select: fn(&Answer) -> Vec<String>| {
        match asked {
            Ok(answer) => Some(select(&answer)).filter(|v| !v.is_empty()),
            Err(e) => {
                debug(on_debug, || format!("{qname} {rdtype}: {e}"));
                None
            }
        }
    };
    row.dns_spf = pick(spf, &domain, RType::TXT, spf_records);
    row.dns_dmarc = pick(dmarc, &dmarc_name, RType::TXT, dmarc_records);
    row.dns_caa = pick(caa, &domain, RType::CAA, caa_records);
    Ok(())
}

fn ask(lane: &DnsLane, qname: &str, rdtype: RType, cancel: &CancelToken) -> Asked {
    lane.resolve_unobserved(qname, rdtype, cancel)
}

/// The SPF records of a TXT answer, as text, sorted.
pub(crate) fn spf_records(a: &Answer) -> Vec<String> {
    txt_records(a, is_spf)
}

/// The DMARC records of a TXT answer (at `_dmarc.<domain>`), as text,
/// sorted.
pub(crate) fn dmarc_records(a: &Answer) -> Vec<String> {
    txt_records(a, is_dmarc)
}

/// The CAA records of an answer, in presentation form, sorted.
pub(crate) fn caa_records(a: &Answer) -> Vec<String> {
    let mut out: Vec<String> = a
        .rrset
        .rdatas
        .iter()
        .filter_map(|rd| match rd {
            RData::CAA(c) => Some(caa_text(c)),
            _ => None,
        })
        .collect();
    out.sort();
    out
}

/// The TXT records of `a` whose joined text `keep` accepts, as text,
/// sorted.
fn txt_records(a: &Answer, keep: fn(&str) -> bool) -> Vec<String> {
    let mut out: Vec<String> = a
        .rrset
        .rdatas
        .iter()
        .filter_map(|rd| match rd {
            RData::TXT(t) if keep(&String::from_utf8_lossy(&t.txt_data.concat())) => {
                Some(txt_text(t))
            }
            _ => None,
        })
        .collect();
    out.sort();
    out
}

/// A TXT record's character-strings joined with no separator, escaped.
fn txt_text(t: &TXT) -> String {
    escape(&t.txt_data.concat(), false)
}

/// `<flags> <tag> "<value>"`, e.g. `0 issue "letsencrypt.org"`.
fn caa_text(c: &CAA) -> String {
    format!(
        "{} {} \"{}\"",
        c.flags(),
        escape(c.tag.as_bytes(), false),
        escape(&c.value, true)
    )
}

/// Bytes outside 0x20..=0x7E as `\ddd`; with `quote`, `"` and `\` as
/// `\"` and `\\`.
fn escape(bytes: &[u8], quote: bool) -> String {
    let mut out = String::with_capacity(bytes.len());
    for &b in bytes {
        if quote && (b == b'"' || b == b'\\') {
            out.push('\\');
            out.push(char::from(b));
        } else if (0x20..=0x7e).contains(&b) {
            out.push(char::from(b));
        } else {
            let _ = write!(out, "\\{b:03}");
        }
    }
    out
}

/// RFC 7208 4.5: `v=spf1` (ASCII case-insensitive), then a space or the
/// end.
fn is_spf(s: &str) -> bool {
    let b = s.as_bytes();
    b.get(..6)
        .is_some_and(|v| v.eq_ignore_ascii_case(b"v=spf1"))
        && matches!(b.get(6), None | Some(b' '))
}

/// RFC 7489's `dmarc-version` and what may follow it: `v` or `V`,
/// `*WSP`, `=`, `*WSP`, `DMARC1`, then the end or `*WSP` `;`.
fn is_dmarc(s: &str) -> bool {
    fn skip_wsp(b: &[u8]) -> &[u8] {
        let n = b.iter().take_while(|&&c| c == b' ' || c == b'\t').count();
        &b[n..]
    }
    let Some(rest) = s
        .as_bytes()
        .strip_prefix(b"v")
        .or_else(|| s.as_bytes().strip_prefix(b"V"))
    else {
        return false;
    };
    let Some(rest) = skip_wsp(rest).strip_prefix(b"=") else {
        return false;
    };
    let Some(rest) = skip_wsp(rest).strip_prefix(b"DMARC1") else {
        return false;
    };
    rest.is_empty() || skip_wsp(rest).starts_with(b";")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scanner::dns::resolver::Answer;
    use crate::scanner::dns::transport::NsAddr;
    use crate::scanner::dns::wire::RRset;
    use hickory_proto::op::{Message, MessageType, OpCode};
    use hickory_proto::rr::rdata::{A, TXT};
    use hickory_proto::rr::{DNSClass, Name, RData, RecordType};
    use hickory_proto::serialize::binary::{BinDecoder, Restrict};

    fn answer(rtype: RecordType, rdatas: Vec<RData>) -> Answer {
        let name = Name::from_ascii("x.test.").unwrap();
        Answer {
            qname: name.clone(),
            rdtype: rtype,
            canonical_name: name.clone(),
            rrset: RRset {
                name,
                rtype,
                class: DNSClass::IN,
                covers: None,
                ttl: 60,
                rdatas,
            },
            nameserver: NsAddr::Udp("127.0.0.1:53".parse().unwrap()),
            response: Message::new(0, MessageType::Response, OpCode::Query),
        }
    }

    fn txt(strings: &[&[u8]]) -> RData {
        RData::TXT(TXT::try_new(strings.iter().copied()).unwrap())
    }

    fn txts(records: &[&[&[u8]]]) -> Answer {
        answer(RecordType::TXT, records.iter().map(|r| txt(r)).collect())
    }

    /// A CAA rdata decoded from its wire form, as the resolver gets it.
    fn caa(flags: u8, tag: &str, value: &[u8]) -> RData {
        let mut wire = vec![flags, u8::try_from(tag.len()).unwrap()];
        wire.extend_from_slice(tag.as_bytes());
        wire.extend_from_slice(value);
        let len = u16::try_from(wire.len()).unwrap();
        let mut decoder = BinDecoder::new(&wire);
        RData::read(&mut decoder, RecordType::CAA, Restrict::new(len)).unwrap()
    }

    #[test]
    fn spf_keeps_only_spf_and_joins_strings() {
        let a = txts(&[
            &[b"v=spf1 ", b"include:x.test -all"],
            &[b"google-site-verification=abc"],
            &[b"V=SPF1"],
            &[b"v=spf10 -all"],
        ]);
        assert_eq!(
            spf_records(&a),
            vec!["V=SPF1", "v=spf1 include:x.test -all"]
        );
    }

    #[test]
    fn spf_needs_a_space_after_the_version() {
        let a = txts(&[&[b"v=spf1\t-all"], &[b"v=spf1-all"], &[b" v=spf1"]]);
        assert!(spf_records(&a).is_empty());
    }

    #[test]
    fn dmarc_follows_the_rfc_grammar() {
        let a = txts(&[
            &[b"v=DMARC1; p=reject"],
            &[b"V = DMARC1 ;p=none"],
            &[b"v=DMARC1"],
            &[b"v\t=\tDMARC1\t;"],
            &[b"v=dmarc1; p=none"],
            &[b" v=DMARC1"],
            &[b"v=DMARC10"],
            &[b"p=reject; v=DMARC1"],
            &[b"v=DMARC1 p=none"],
            &[b"x=DMARC1"],
        ]);
        assert_eq!(
            dmarc_records(&a),
            vec![
                "V = DMARC1 ;p=none",
                "v=DMARC1",
                "v=DMARC1; p=reject",
                r"v\009=\009DMARC1\009;",
            ]
        );
    }

    #[test]
    fn txt_escapes_non_printable_bytes_only() {
        let a = txts(&[&[b"v=spf1 \"a\\b\" \xc3\xa9\x00\x7f"]]);
        assert_eq!(spf_records(&a), vec![r#"v=spf1 "a\b" \195\169\000\127"#]);
    }

    #[test]
    fn txt_with_empty_strings_concatenates() {
        let a = txts(&[&[b"", b"v=spf1", b"", b" -all"]]);
        assert_eq!(spf_records(&a), vec!["v=spf1 -all"]);
        let empty = txts(&[&[b""]]);
        assert!(spf_records(&empty).is_empty());
        assert!(dmarc_records(&empty).is_empty());
    }

    #[test]
    fn records_are_sorted() {
        let a = txts(&[&[b"v=spf1 b"], &[b"v=spf1 a"]]);
        assert_eq!(spf_records(&a), vec!["v=spf1 a", "v=spf1 b"]);
    }

    #[test]
    fn caa_presentation_form() {
        let a = answer(
            RecordType::CAA,
            vec![
                caa(0, "issue", b"letsencrypt.org"),
                caa(128, "iodef", b"mailto:x@x.test"),
                caa(0, "issue", b"a\"b\\c\x01"),
                caa(0, "issue", b""),
            ],
        );
        assert_eq!(
            caa_records(&a),
            vec![
                r#"0 issue """#,
                r#"0 issue "a\"b\\c\001""#,
                r#"0 issue "letsencrypt.org""#,
                r#"128 iodef "mailto:x@x.test""#,
            ]
        );
    }

    #[test]
    fn non_txt_and_non_caa_rdata_are_ignored() {
        let a = answer(RecordType::A, vec![RData::A(A::new(192, 0, 2, 1))]);
        assert!(spf_records(&a).is_empty());
        assert!(dmarc_records(&a).is_empty());
        assert!(caa_records(&a).is_empty());
        let t = txts(&[&[b"v=spf1 -all"]]);
        assert!(caa_records(&t).is_empty());
        let c = answer(RecordType::CAA, vec![caa(0, "issue", b"v=spf1 -all")]);
        assert!(spf_records(&c).is_empty());
    }
}
