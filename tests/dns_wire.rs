//! DNS wire adapters, dnspython-compatible text rendering, and the UDP, TCP
//! and DoH transports (Plan 2 Task 2). Network tests use 127.0.0.1 fakes only.

mod support;

use dnstwist::testing::{
    CancelToken, NsAddr, TestHooks, TransportError, exchange, exchange_allow_http, merge_rrsets,
    name_to_text, net_connect, rdata_to_text,
};
use hickory_proto::op::{Edns, Message, MessageType, OpCode, Query};
use hickory_proto::rr::rdata::{A, AAAA, CNAME, MX, NS};
use hickory_proto::rr::{DNSClass, Name, RData, Record, RecordType};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, UdpSocket};
use std::str::FromStr;
use std::thread;
use std::time::{Duration, Instant};
use support::fakes::{
    DnsEntry, DnsTable, FakeDns, FakeHttp, HttpReply, Rr, Scenario, ScriptedTcp, ScriptedUdp,
    dns_reply, http_response, read_dns_frame,
};

// ------------------------------------------------------------- helpers

/// A query shaped like upstream's: RD, EDNS0 with payload 1232.
fn query(name: &str, rtype: RecordType) -> Message {
    let mut m = Message::new(0, MessageType::Query, OpCode::Query);
    m.metadata.recursion_desired = true;
    m.add_query(Query::query(Name::from_ascii(name).unwrap(), rtype));
    let mut edns = Edns::new();
    edns.set_max_payload(1232);
    m.set_edns(edns);
    m
}

fn a_values(m: &Message) -> Vec<String> {
    m.answers.iter().map(|r| rdata_to_text(&r.data)).collect()
}

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn entry(answer: &[&str]) -> DnsEntry {
    DnsEntry {
        answer: answer.iter().map(|l| Rr::parse(l)).collect(),
        ..DnsEntry::default()
    }
}

/// A reply to `data` built by the fake encoder, then patched by `edit`.
fn reply_to(data: &[u8], answer: &[&str], edit: impl FnOnce(&mut Vec<u8>)) -> Vec<u8> {
    let msg = Message::from_vec(data).unwrap();
    let q = &msg.queries[0];
    let labels: Vec<Vec<u8>> = q.name().iter().map(<[u8]>::to_vec).collect();
    let key = support::fakes::dns_key(&labels, &q.query_type().to_string());
    let table = DnsTable([(key, entry(answer))].into_iter().collect());
    let mut wire = dns_reply(&table, data, false).wire.unwrap();
    edit(&mut wire);
    wire
}

fn udp(addr: SocketAddr) -> NsAddr {
    NsAddr::Udp(addr)
}

const T: Duration = Duration::from_millis(300);

// ------------------------------------------------------------- text

#[test]
fn name_to_text_escapes_like_dnspython() {
    assert_eq!(
        name_to_text(&[&b"a\x00b"[..], b"test"], false),
        r"a\000b.test."
    );
    assert_eq!(name_to_text(&[b"a.b"], false), r"a\.b.");
    // Values recorded from dnspython 2.9.2 `Name.to_text()`.
    assert_eq!(
        name_to_text(&[&b"x\"();@$\\"[..], b"t"], false),
        r#"x\"\(\)\;\@\$\\.t."#
    );
    assert_eq!(
        name_to_text(&[b" \x7f\x80\xff~!"], false),
        r"\032\127\128\255~!."
    );
    assert_eq!(
        name_to_text(&[&b"a\x00b"[..], b"test"], true),
        r"a\000b.test"
    );
    assert_eq!(name_to_text(&[], false), ".");
    assert_eq!(name_to_text(&[], true), ".");
}

#[test]
fn aaaa_text_matches_dnspython() {
    // (input, dnspython 2.9.2 `str(rdata)`), recorded from the reference venv.
    let cases = [
        ("::ffff:1.2.3.4", "::ffff:1.2.3.4"),
        ("2001:db8::1", "2001:db8::1"),
        ("::1.2.3.4", "::1.2.3.4"),
        ("::", "::"),
        ("::1", "::1"),
        ("1::", "1::"),
        ("2001:db8:0:0:1:0:0:1", "2001:db8::1:0:0:1"),
        ("2001:0:0:1:0:0:0:1", "2001:0:0:1::1"),
        ("::ffff:0:0", "::ffff:0.0.0.0"),
        ("fe80::", "fe80::"),
        ("0:0:0:0:0:1:0:0", "::1:0:0"),
        ("2001:db8::", "2001:db8::"),
        ("::ffff:1:2", "::ffff:0.1.0.2"),
        ("1:0:0:0:0:0:0:0", "1::"),
        ("::0:1.2.3.4", "::1.2.3.4"),
        ("0:0:0:0:0:ffff:102:304", "::ffff:1.2.3.4"),
        ("1:2:3:4:5:6:7:8", "1:2:3:4:5:6:7:8"),
        ("1:0:2:0:3:0:4:0", "1:0:2:0:3:0:4:0"),
    ];
    for (input, expected) in cases {
        let rd = RData::AAAA(AAAA(Ipv6Addr::from_str(input).unwrap()));
        assert_eq!(rdata_to_text(&rd), expected, "{input}");
    }
}

#[test]
fn rdata_text_for_a_ns_mx_cname() {
    let name = |s: &str| Name::from_ascii(s).unwrap();
    assert_eq!(
        rdata_to_text(&RData::A(A(Ipv4Addr::new(1, 2, 3, 4)))),
        "1.2.3.4"
    );
    assert_eq!(
        rdata_to_text(&RData::MX(MX::new(10, name("mx.x.test.")))),
        "10 mx.x.test."
    );
    assert_eq!(rdata_to_text(&RData::MX(MX::new(0, Name::root()))), "0 .");
    assert_eq!(
        rdata_to_text(&RData::NS(NS(name("NS1.Dup.Test.")))),
        "NS1.Dup.Test."
    );
    let odd = Name::from_labels(vec![&b"a.b"[..], b"test"]).unwrap();
    assert_eq!(rdata_to_text(&RData::CNAME(CNAME(odd))), r"a\.b.test.");
}

// ------------------------------------------------------------- rrsets

#[test]
fn merge_rrsets_groups_case_insensitively_and_dedups() {
    let a = |owner: &str, ttl, ip: [u8; 4]| {
        Record::from_rdata(
            Name::from_ascii(owner).unwrap(),
            ttl,
            RData::A(A(ip.into())),
        )
    };
    let records = vec![
        a("X.test.", 300, [1, 2, 3, 4]),
        a("x.test.", 60, [1, 2, 3, 4]),
        a("x.test.", 300, [5, 6, 7, 8]),
    ];
    let sets = merge_rrsets(&records);
    assert_eq!(sets.len(), 1);
    let set = &sets[0];
    assert_eq!(set.name.to_ascii(), "X.test.");
    assert_eq!(set.rtype, RecordType::A);
    assert_eq!(set.class, DNSClass::IN);
    assert_eq!(set.ttl, 60);
    let texts: Vec<String> = set.rdatas.iter().map(rdata_to_text).collect();
    assert_eq!(texts, ["1.2.3.4", "5.6.7.8"]);
}

#[test]
fn merge_rrsets_keeps_types_apart_and_dedups_names_ignoring_case() {
    let n = |s: &str| Name::from_ascii(s).unwrap();
    let records = vec![
        Record::from_rdata(n("d.test."), 300, RData::NS(NS(n("ns1.d.test.")))),
        Record::from_rdata(n("d.test."), 300, RData::A(A(Ipv4Addr::new(1, 1, 1, 1)))),
        Record::from_rdata(n("D.TEST."), 300, RData::NS(NS(n("NS1.D.TEST.")))),
        Record::from_rdata(n("d.test."), 300, RData::NS(NS(n("ns2.d.test.")))),
    ];
    let sets = merge_rrsets(&records);
    assert_eq!(sets.len(), 2);
    assert_eq!(sets[0].rtype, RecordType::NS);
    let ns: Vec<String> = sets[0].rdatas.iter().map(rdata_to_text).collect();
    assert_eq!(ns, ["ns1.d.test.", "ns2.d.test."]);
    assert_eq!(sets[1].rtype, RecordType::A);
}

#[test]
fn duplicate_rrsets_scenario_merges_over_the_wire() {
    let sc = Scenario::load("duplicate_rrsets");
    let servers = sc.start_dns();
    let cancel = CancelToken::new();
    let reply = exchange(
        &udp(servers[0].addr),
        &query("dup.test.", RecordType::A),
        false,
        T,
        &cancel,
    )
    .unwrap();
    let sets = merge_rrsets(&reply.answers);
    assert_eq!(sets.len(), 2);
    assert_eq!(sets[0].rtype, RecordType::A);
    assert_eq!(sets[0].ttl, 60);
    let a: Vec<String> = sets[0].rdatas.iter().map(rdata_to_text).collect();
    assert_eq!(a, ["192.0.2.5", "192.0.2.4", "192.0.2.6"]);
    assert_eq!(sets[1].rtype, RecordType::AAAA);

    let reply = exchange(
        &udp(servers[0].addr),
        &query("dup.test.", RecordType::NS),
        false,
        T,
        &cancel,
    )
    .unwrap();
    let sets = merge_rrsets(&reply.answers);
    let ns: Vec<String> = sets[0].rdatas.iter().map(rdata_to_text).collect();
    assert_eq!(ns, ["ns1.dup.test.", "ns2.dup.test."]);
}

// ------------------------------------------------------------- the fake itself

#[test]
fn fake_txt_and_caa_round_trip() {
    let q = query("x.test.", RecordType::TXT).to_vec().unwrap();
    let wire = reply_to(
        &q,
        &[
            r#"x.test. 60 IN TXT "v=spf1 " "a\"b\\c\195\000""#,
            r#"x.test. 60 IN TXT """#,
            r#"x.test. 60 IN CAA 128 issue "letsencrypt.org; x=\"y\"""#,
            r#"x.test. 60 IN CAA 0 iodef """#,
        ],
        |_| {},
    );
    let msg = Message::from_vec(&wire).unwrap();
    let data: Vec<&RData> = msg.answers.iter().map(|r| &r.data).collect();
    let [
        RData::TXT(spf),
        RData::TXT(empty),
        RData::CAA(issue),
        RData::CAA(iodef),
    ] = data[..]
    else {
        panic!("unexpected answers {data:?}");
    };
    let strings: Vec<&[u8]> = spf.txt_data.iter().map(|s| &s[..]).collect();
    assert_eq!(strings, [&b"v=spf1 "[..], &b"a\"b\\c\xc3\x00"[..]]);
    let strings: Vec<&[u8]> = empty.txt_data.iter().map(|s| &s[..]).collect();
    assert_eq!(strings, [&b""[..]]);
    assert_eq!(
        (issue.flags(), issue.tag.as_str(), &issue.value[..]),
        (128, "issue", &b"letsencrypt.org; x=\"y\""[..])
    );
    assert_eq!(
        (iodef.flags(), iodef.tag.as_str(), &iodef.value[..]),
        (0, "iodef", &b""[..])
    );
}

#[test]
fn fake_dns_encodes_like_dnspython() {
    // (query, udp reply, tcp reply) recorded from tools/reference/fakes.py
    // `FakeDns._reply` under dnspython 2.9.2, scenario duplicate_rrsets.
    let a_reply = "1234810000010005000000010364757004746573740000010001c00c000100010000012c0004c0000205c00c000100010000012c0004c0000205c00c001c00010000012c001020010db8000000000000000000000099c00c000100010000003c0004c0000204c00c000100010000012c0004c00002060000292000000000000000";
    let mixed_reply = "1234810000010005000000010344755004546553740000010001c00c000100010000012c0004c0000205c00c000100010000012c0004c0000205c00c001c00010000012c001020010db8000000000000000000000099c00c000100010000003c0004c0000204c00c000100010000012c0004c00002060000292000000000000000";
    let ns_reply = "1234810000010003000000010364757004746573740000020001c00c000200010000012c0006036e7331c00cc00c000200010000012c0002c026c00c000200010000012c0006036e7332c00c0000292000000000000000";
    let mx_reply = "12348100000100040000000003647570047465737400000f0001c00c000f00010000012c0007000a026d78c00cc00c000f00010000012c0004000ac028c00c000f00010000012c00040014c028c00c000f00010000012c000600050161c00c";
    let nx_reply = "123481030001000000000001046e6f7065047465737400000100010000292000000000000000";
    let vectors = [
        (
            "123401000001000000000001036475700474657374000001000100002904d0000000000000",
            a_reply,
            a_reply,
        ),
        (
            "123401000001000000000001034475500454655374000001000100002904d0000000000000",
            mixed_reply,
            mixed_reply,
        ),
        (
            "123401000001000000000001036475700474657374000002000100002904d0000000000000",
            ns_reply,
            ns_reply,
        ),
        (
            "12340100000100000000000003647570047465737400000f0001",
            mx_reply,
            mx_reply,
        ),
        (
            "123401000001000000000001046e6f70650474657374000001000100002904d0000000000000",
            nx_reply,
            nx_reply,
        ),
    ];
    let sc = Scenario::load("duplicate_rrsets");
    let table = &sc.dns_servers[0];
    for (q, udp_hex, tcp_hex) in vectors {
        assert_eq!(
            dns_reply(table, &hex(q), false).wire.unwrap(),
            hex(udp_hex),
            "udp {q}"
        );
        assert_eq!(
            dns_reply(table, &hex(q), true).wire.unwrap(),
            hex(tcp_hex),
            "tcp {q}"
        );
    }
    // `truncate: true` on the AAAA entry: header + question + OPT over UDP.
    let mut truncating = table.clone();
    truncating.0.get_mut("dup.test AAAA").unwrap().truncate = true;
    let q = hex("12340100000100000000000103647570047465737400001c000100002904d0000000000000");
    assert_eq!(
        dns_reply(&truncating, &q, false).wire.unwrap(),
        hex("12348300000100000000000103647570047465737400001c00010000292000000000000000")
    );
    assert_eq!(
        dns_reply(&truncating, &q, true).wire.unwrap(),
        hex(
            "12348100000100030000000103647570047465737400001c0001c00c001c00010000012c001020010db8000000000000000000000005c00c001c00010000012c001020010db8000000000000000000000005c00c001c00010000012c001020010db80000000000000000000000060000292000000000000000"
        )
    );
}

// ------------------------------------------------------------- UDP

#[test]
fn udp_closed_port_is_a_timeout_not_an_os_error() {
    let port = UdpSocket::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap();
    // The socket is dropped: the port is closed and answers ICMP unreachable.
    let start = Instant::now();
    let got = exchange(
        &udp(port),
        &query("a.test.", RecordType::A),
        false,
        T,
        &CancelToken::new(),
    );
    assert!(matches!(got, Err(TransportError::Timeout)), "{got:?}");
    assert!(start.elapsed() >= T - Duration::from_millis(20));
}

#[test]
fn udp_ignores_wrong_source_malformed_and_mismatched_replies() {
    let server = ScriptedUdp::start(|sock, data, peer| {
        let good = reply_to(data, &["a.test. 60 IN A 192.0.2.1"], |_| {});
        // 1. A perfect reply from another address (different source port).
        let other = UdpSocket::bind("127.0.0.1:0").unwrap();
        let spoof = reply_to(data, &["a.test. 60 IN A 192.0.2.66"], |_| {});
        other.send_to(&spoof, peer).unwrap();
        // 2. Malformed packets: short header, then trailing junk.
        sock.send_to(&good[..5], peer).unwrap();
        let mut junk = good.clone();
        junk.push(0);
        sock.send_to(&junk, peer).unwrap();
        // 3. Mismatched ID.
        let wrong_id = reply_to(data, &["a.test. 60 IN A 192.0.2.67"], |w| w[1] ^= 0xff);
        sock.send_to(&wrong_id, peer).unwrap();
        // 4. Mismatched question (qtype AAAA instead of A).
        let mut other_q = Message::from_vec(data).unwrap();
        other_q.queries[0].query_type = RecordType::AAAA;
        let other_q = reply_to(&other_q.to_vec().unwrap(), &[], |_| {});
        sock.send_to(&other_q, peer).unwrap();
        // 5. Not a response (QR clear).
        let query_echo = reply_to(data, &["a.test. 60 IN A 192.0.2.68"], |w| w[2] &= 0x7f);
        sock.send_to(&query_echo, peer).unwrap();
        thread::sleep(Duration::from_millis(30));
        sock.send_to(&good, peer).unwrap();
    });
    let got = exchange(
        &udp(server.addr),
        &query("a.test.", RecordType::A),
        false,
        Duration::from_secs(2),
        &CancelToken::new(),
    )
    .unwrap();
    assert_eq!(a_values(&got), ["192.0.2.1"]);
}

#[test]
fn udp_matching_reply_with_tc_is_truncated() {
    let server = ScriptedUdp::start(|sock, data, peer| {
        // A TC reply that does not match (wrong ID) is ignored ...
        let tc_wrong = reply_to(data, &[], |w| {
            w[1] ^= 0xff;
            w[2] |= 0x02;
        });
        sock.send_to(&tc_wrong, peer).unwrap();
        // ... a matching TC reply whose body is cut short still counts:
        // dnspython raises Truncated from the header and question alone.
        let mut tc = reply_to(data, &["a.test. 60 IN A 192.0.2.1"], |w| w[2] |= 0x02);
        tc.truncate(tc.len() - 8);
        sock.send_to(&tc, peer).unwrap();
    });
    let got = exchange(
        &udp(server.addr),
        &query("a.test.", RecordType::A),
        false,
        Duration::from_secs(2),
        &CancelToken::new(),
    );
    assert!(matches!(got, Err(TransportError::Truncated)), "{got:?}");
}

#[test]
fn truncated_udp_scenario_answers_over_tcp() {
    let sc = Scenario::load("truncated_udp");
    let servers = sc.start_dns();
    let ns = udp(servers[0].addr);
    let cancel = CancelToken::new();
    let q = query("tc.test.", RecordType::A);
    let got = exchange(&ns, &q, false, T, &cancel);
    assert!(matches!(got, Err(TransportError::Truncated)), "{got:?}");
    let got = exchange(&ns, &q, true, T, &cancel).unwrap();
    assert_eq!(a_values(&got), ["192.0.2.60", "192.0.2.61"]);
    let got = exchange(&ns, &query("Plain.Test.", RecordType::A), false, T, &cancel).unwrap();
    assert_eq!(a_values(&got), ["192.0.2.62"]);
    assert_eq!(got.queries[0].name().to_ascii(), "Plain.Test.");
    let got = exchange(
        &ns,
        &query("unknown.test.", RecordType::A),
        false,
        T,
        &cancel,
    )
    .unwrap();
    assert_eq!(u16::from(got.metadata.response_code), 3);
    assert_eq!(
        servers[0].queries(),
        [
            ("udp".to_string(), "tc.test A".to_string()),
            ("tcp".to_string(), "tc.test A".to_string()),
            ("udp".to_string(), "plain.test A".to_string()),
            ("udp".to_string(), "unknown.test A".to_string()),
        ]
    );
}

// ------------------------------------------------------------- TCP

#[test]
fn tcp_framing_round_trips() {
    let table = DnsTable::from_entries([("a.test MX", entry(&["a.test. 60 IN MX 10 mx.a.test."]))]);
    let fake = FakeDns::start(table);
    let got = exchange(
        &udp(fake.addr),
        &query("a.test.", RecordType::MX),
        true,
        T,
        &CancelToken::new(),
    )
    .unwrap();
    assert_eq!(a_values(&got), ["10 mx.a.test."]);
    assert_eq!(
        fake.queries(),
        [("tcp".to_string(), "a.test MX".to_string())]
    );
}

#[test]
fn tcp_mismatched_id_is_a_form_error() {
    let server = ScriptedTcp::start(|mut conn, s| {
        let Some(q) = read_dns_frame(&mut conn, s) else {
            return;
        };
        let wire = reply_to(&q, &["a.test. 60 IN A 192.0.2.1"], |w| w[0] ^= 0xff);
        let mut framed = u16::try_from(wire.len()).unwrap().to_be_bytes().to_vec();
        framed.extend_from_slice(&wire);
        std::io::Write::write_all(&mut conn, &framed).unwrap();
        support::fakes::finish(conn, s);
    });
    let got = exchange(
        &udp(server.addr),
        &query("a.test.", RecordType::A),
        true,
        T,
        &CancelToken::new(),
    );
    assert!(matches!(got, Err(TransportError::FormError)), "{got:?}");
}

#[test]
fn tcp_early_close_is_eof_and_tc_is_not_an_error() {
    let closing = ScriptedTcp::start(|mut conn, s| {
        let _ = read_dns_frame(&mut conn, s);
        std::io::Write::write_all(&mut conn, &[0, 40, 1, 2]).unwrap();
        support::fakes::finish(conn, s);
    });
    let got = exchange(
        &udp(closing.addr),
        &query("a.test.", RecordType::A),
        true,
        T,
        &CancelToken::new(),
    );
    assert!(matches!(got, Err(TransportError::Eof)), "{got:?}");

    // dnspython's tcp() never raises Truncated: a TC reply is returned.
    let tc = ScriptedTcp::start(|mut conn, s| {
        let Some(q) = read_dns_frame(&mut conn, s) else {
            return;
        };
        let wire = reply_to(&q, &["a.test. 60 IN A 192.0.2.1"], |w| w[2] |= 0x02);
        let mut framed = u16::try_from(wire.len()).unwrap().to_be_bytes().to_vec();
        framed.extend_from_slice(&wire);
        std::io::Write::write_all(&mut conn, &framed).unwrap();
        support::fakes::finish(conn, s);
    });
    let got = exchange(
        &udp(tc.addr),
        &query("a.test.", RecordType::A),
        true,
        T,
        &CancelToken::new(),
    )
    .unwrap();
    assert!(got.metadata.truncation);
    assert_eq!(a_values(&got), ["192.0.2.1"]);
}

#[test]
fn tcp_connection_refused_is_an_os_error() {
    let addr = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap();
    let got = exchange(
        &udp(addr),
        &query("a.test.", RecordType::A),
        true,
        T,
        &CancelToken::new(),
    );
    assert!(
        matches!(
            got,
            Err(TransportError::Os(std::io::ErrorKind::ConnectionRefused))
        ),
        "{got:?}"
    );
}

// ------------------------------------------------------------- DoH

fn doh_table() -> DnsTable {
    DnsTable::from_entries([("a.test A", entry(&["a.test. 60 IN A 192.0.2.9"]))])
}

#[test]
fn doh_posts_dns_message_with_the_attempts_random_id() {
    let table = doh_table();
    let http = FakeHttp::start(move |req| {
        let wire = dns_reply(&table, &req.body, true).wire.unwrap();
        HttpReply::Bytes(http_response(200, "OK", "application/dns-message", &wire))
    });
    let url = format!("http://{}/dns-query", http.addr);
    // The caller's query has ID 0; each attempt gets its own random ID
    // (dnspython's set_random_id(); https() never resets it to 0).
    let q = query("a.test.", RecordType::A);
    assert_eq!(q.metadata.id, 0);
    let mut reply_ids = Vec::new();
    for _ in 0..3 {
        let got = exchange_allow_http(
            &NsAddr::Doh(url.clone()),
            &q,
            false,
            Duration::from_secs(2),
            &CancelToken::new(),
        )
        .unwrap();
        assert_eq!(a_values(&got), ["192.0.2.9"]);
        reply_ids.push(got.metadata.id);
    }
    let reqs = http.requests();
    assert_eq!(reqs.len(), 3);
    let mut sent_ids = Vec::new();
    for req in &reqs {
        assert_eq!(req.method, "POST");
        assert_eq!(req.target, "/dns-query");
        assert_eq!(req.header("content-type"), Some("application/dns-message"));
        assert_eq!(req.header("accept"), Some("application/dns-message"));
        assert_eq!(
            req.header("content-length"),
            Some(req.body.len().to_string().as_str())
        );
        let sent = Message::from_vec(&req.body).unwrap();
        assert_eq!(sent.queries, q.queries);
        sent_ids.push(sent.metadata.id);
    }
    // The reply that was accepted echoes the ID each request carried.
    assert_eq!(reply_ids, sent_ids);
    // Three fresh 16-bit IDs are all equal with probability 2^-32.
    assert!(
        sent_ids.iter().any(|&id| id != sent_ids[0]),
        "IDs are not random: {sent_ids:?}"
    );
}

#[test]
fn doh_non_2xx_status_is_http_error() {
    let http = FakeHttp::start(|_| {
        HttpReply::Bytes(http_response(503, "Unavailable", "text/plain", b"busy"))
    });
    let got = exchange_allow_http(
        &NsAddr::Doh(format!("http://{}/dns-query", http.addr)),
        &query("a.test.", RecordType::A),
        false,
        Duration::from_secs(2),
        &CancelToken::new(),
    );
    assert!(matches!(got, Err(TransportError::Http(503))), "{got:?}");
}

#[test]
fn doh_production_path_refuses_plain_http() {
    let http = FakeHttp::start(|_| HttpReply::Silent);
    let got = exchange(
        &NsAddr::Doh(format!("http://{}/dns-query", http.addr)),
        &query("a.test.", RecordType::A),
        false,
        T,
        &CancelToken::new(),
    );
    assert!(
        matches!(got, Err(TransportError::NotImplemented)),
        "{got:?}"
    );
    assert_eq!(http.connections(), 0);
}

// ------------------------------------------------------------- cancel and ceilings

fn assert_cancelled_quickly(ns: NsAddr, tcp: bool, allow_http: bool) {
    let cancel = CancelToken::new();
    let c = cancel.clone();
    let canceller = thread::spawn(move || {
        thread::sleep(Duration::from_millis(300));
        c.cancel();
        Instant::now()
    });
    let q = query("a.test.", RecordType::A);
    let got = if allow_http {
        exchange_allow_http(&ns, &q, tcp, Duration::from_secs(2), &cancel)
    } else {
        exchange(&ns, &q, tcp, Duration::from_secs(2), &cancel)
    };
    let returned = Instant::now();
    let cancelled_at = canceller.join().unwrap();
    assert!(matches!(got, Err(TransportError::Cancelled)), "{got:?}");
    let lag = returned.saturating_duration_since(cancelled_at);
    assert!(
        lag < Duration::from_millis(200),
        "returned {lag:?} after cancel"
    );
}

#[test]
fn cancel_interrupts_silent_udp_tcp_and_doh_waits() {
    let silent_udp = ScriptedUdp::start(|_, _, _| {});
    assert_cancelled_quickly(udp(silent_udp.addr), false, false);
    let silent_tcp = ScriptedTcp::start(|mut conn, s| {
        let _ = read_dns_frame(&mut conn, s);
        while !s.sleep(Duration::from_millis(20)) {}
    });
    assert_cancelled_quickly(udp(silent_tcp.addr), true, false);
    let silent_http = FakeHttp::start(|_| HttpReply::Silent);
    assert_cancelled_quickly(
        NsAddr::Doh(format!("http://{}/dns-query", silent_http.addr)),
        false,
        true,
    );
}

#[test]
fn already_cancelled_token_returns_at_once() {
    let cancel = CancelToken::new();
    cancel.cancel();
    assert!(cancel.is_cancelled());
    let silent = ScriptedUdp::start(|_, _, _| {});
    let start = Instant::now();
    let got = exchange(
        &udp(silent.addr),
        &query("a.test.", RecordType::A),
        false,
        T,
        &cancel,
    );
    assert!(matches!(got, Err(TransportError::Cancelled)), "{got:?}");
    assert!(start.elapsed() < Duration::from_millis(50));
}

#[test]
fn byte_dripping_tcp_server_is_cut_off_within_4x_timeout() {
    let drip = ScriptedTcp::start(|mut conn, s| {
        let _ = read_dns_frame(&mut conn, s);
        // Claims a 4000-byte reply, then sends one byte every 20 ms.
        if std::io::Write::write_all(&mut conn, &[0x0f, 0xa0]).is_err() {
            return;
        }
        while !s.sleep(Duration::from_millis(20)) {
            if std::io::Write::write_all(&mut conn, &[0]).is_err() {
                return;
            }
        }
    });
    let start = Instant::now();
    let got = exchange(
        &udp(drip.addr),
        &query("a.test.", RecordType::A),
        true,
        T,
        &CancelToken::new(),
    );
    let elapsed = start.elapsed();
    assert!(matches!(got, Err(TransportError::Timeout)), "{got:?}");
    assert!(elapsed <= T * 4 + Duration::from_millis(150), "{elapsed:?}");
}

#[test]
fn byte_dripping_doh_server_is_cut_off_at_4x_timeout() {
    // Each read makes progress, so a per-read timeout (httpx semantics) never
    // fires; only the deviation-4 ceiling of 4x the timeout ends the request.
    let http = FakeHttp::start(|_| {
        HttpReply::Drip {
        head: b"HTTP/1.1 200 OK\r\ncontent-type: application/dns-message\r\ncontent-length: 4000\r\n\r\n".to_vec(),
        every: Duration::from_millis(20),
    }
    });
    let start = Instant::now();
    let got = exchange_allow_http(
        &NsAddr::Doh(format!("http://{}/dns-query", http.addr)),
        &query("a.test.", RecordType::A),
        false,
        T,
        &CancelToken::new(),
    );
    let elapsed = start.elapsed();
    assert!(matches!(got, Err(TransportError::Timeout)), "{got:?}");
    assert!(elapsed >= T * 4 - Duration::from_millis(50), "{elapsed:?}");
    assert!(elapsed <= T * 4 + Duration::from_millis(250), "{elapsed:?}");
}

// ------------------------------------------------------------- net::connect

#[test]
fn connect_map_is_default_deny() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let target = listener.local_addr().unwrap();
    let hooks = TestHooks {
        connect_map: Some(vec![(("mx.example.test".to_string(), 25), target)]),
        ..TestHooks::default()
    };
    let cancel = CancelToken::new();
    let stream: TcpStream = net_connect("mx.example.test", 25, T, &hooks, false, &cancel).unwrap();
    assert_eq!(stream.peer_addr().unwrap(), target);
    let denied = net_connect("other.example.test", 25, T, &hooks, false, &cancel).unwrap_err();
    assert_eq!(denied.kind(), std::io::ErrorKind::ConnectionRefused);
    let denied = net_connect("mx.example.test", 587, T, &hooks, false, &cancel).unwrap_err();
    assert_eq!(denied.kind(), std::io::ErrorKind::ConnectionRefused);
    // Without a map, literal addresses connect directly.
    let direct = net_connect(
        "127.0.0.1",
        target.port(),
        T,
        &TestHooks::default(),
        true,
        &cancel,
    )
    .unwrap();
    assert_eq!(direct.peer_addr().unwrap(), target);
}

#[test]
fn connect_honours_cancel_token() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let target = listener.local_addr().unwrap();
    let cancel = CancelToken::new();
    cancel.cancel();
    let err = net_connect(
        "127.0.0.1",
        target.port(),
        T,
        &TestHooks::default(),
        true,
        &cancel,
    )
    .unwrap_err();
    assert_eq!(err.to_string(), "cancelled");
    // A zero timeout never connects.
    let err = net_connect(
        "127.0.0.1",
        target.port(),
        Duration::ZERO,
        &TestHooks::default(),
        true,
        &CancelToken::new(),
    )
    .unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::TimedOut);
}
