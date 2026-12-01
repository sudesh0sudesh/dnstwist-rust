//! Rust fake servers for the scanner tests, loopback only.
//!
//! The DNS fake reads the same scenario files as `tools/reference/fakes.py`
//! (`tools/reference/scenarios/*.json`); that module's docstring is the
//! contract. In short:
//!
//! - every `dns_servers` entry is one server, UDP and TCP on the same
//!   ephemeral 127.0.0.1 port;
//! - keys are `"<qname> <TYPE>"`, qname lower-case without the final dot;
//! - an entry has `rcode`, `answer`, `authority` (RR text, one RR per
//!   line, repeated lines repeated on the wire), `delay_ms`, `truncate`
//!   (UDP gets header + question + TC only) and `drop`;
//! - unknown questions get NXDOMAIN.
//!
//! Replies are encoded the way dnspython's `make_response(query).to_wire()`
//! encodes them: ID, opcode, RD and question echoed, EDNS answered with
//! payload 8192 when the query had EDNS, and names compressed through a
//! case-insensitive table (so `X.test.` after `x.test.` is a pointer and
//! case variation never reaches the wire).
//!
//! The scripted servers (`ScriptedUdp`, `ScriptedTcp`, `FakeHttp`) let a
//! test misbehave on purpose. A scenario's `connect` endpoints (HTTP, SMTP,
//! WHOIS and proxy) are served by [`FakeEndpoint`]; [`FakeRdap`] serves an
//! RDAP bootstrap file and per-domain RDAP replies over plain HTTP. All
//! scenario payload strings are latin-1 byte strings (see [`latin1`]).
//!
//! Page scenarios (`page_*.json`, [`page_scenarios`]) have only `connect`.
//! Their `http` endpoints may have `routes` (by request target as sent,
//! each with `response`, `delay_ms`, `body_repeat` and
//! `stall_after_headers`) and `tls: true` (served with
//! `tests/data/tls/{cert,key}.pem`); the `proxy` kind answers `CONNECT`
//! with [`CONNECT_OK`] and tunnels to the endpoint, or forwards an
//! absolute-form request to it. Every endpoint records the raw bytes it
//! received per connection, in accept order ([`ConnectFakes::requests`];
//! decrypted for TLS and only up to the fake's close_notify, empty for a
//! failed handshake), as the page goldens' `requests` do.

use hickory_proto::op::Message;
use serde_json::Value;
use std::collections::{BTreeMap, HashMap};
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, Ipv6Addr, Shutdown, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

pub const LOOPBACK: Ipv4Addr = Ipv4Addr::LOCALHOST;
/// Every blocking wait in the fakes is sliced to this, to notice shutdown.
pub const TICK: Duration = Duration::from_millis(20);

// ------------------------------------------------------------- scenarios

pub fn scenario_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tools/reference/scenarios")
}

/// Page scenarios (`gen_page`) share [`scenario_dir`] with the scan ones.
pub const PAGE_PREFIX: &str = "page_";

/// Every scenario name in [`scenario_dir`], sorted; `page` selects the page
/// scenarios, else the scan ones.
pub fn scenario_names(page: bool) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(scenario_dir())
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .filter_map(|n| n.strip_suffix(".json").map(str::to_string))
        .filter(|n| n.starts_with(PAGE_PREFIX) == page)
        .collect();
    names.sort();
    names
}

/// The page scenario names, sorted.
pub fn page_scenarios() -> Vec<String> {
    scenario_names(true)
}

/// The directory of the TLS fakes' certificate and key.
pub fn tls_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/data/tls")
}

/// A scenario file, with the parts the Rust fakes understand so far.
pub struct Scenario {
    pub name: String,
    pub json: Value,
    pub dns_servers: Vec<DnsTable>,
}

impl Scenario {
    pub fn load(name: &str) -> Scenario {
        let path = scenario_dir().join(format!("{name}.json"));
        let text =
            std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        let json: Value = serde_json::from_str(&text).expect("scenario JSON");
        // only page scenarios may leave out `dns_servers` (they have none)
        let dns_servers = match json.get("dns_servers") {
            None if name.starts_with(PAGE_PREFIX) => Vec::new(),
            v => v
                .and_then(Value::as_array)
                .unwrap_or_else(|| panic!("{name}: dns_servers list"))
                .iter()
                .map(DnsTable::from_json)
                .collect(),
        };
        Scenario {
            name: json["name"].as_str().expect("name").to_string(),
            json,
            dns_servers,
        }
    }

    /// Starts one fake DNS server per `dns_servers` entry, in order.
    pub fn start_dns(&self) -> Vec<FakeDns> {
        self.dns_servers
            .iter()
            .cloned()
            .map(FakeDns::start)
            .collect()
    }
}

/// Scenario payload strings are latin-1 code points standing for raw bytes.
pub fn latin1(text: &str) -> Vec<u8> {
    text.chars()
        .map(|c| u8::try_from(u32::from(c)).expect("payload is not latin-1"))
        .collect()
}

// ------------------------------------------------------------- DNS table

#[derive(Clone, Debug, Default)]
pub struct DnsEntry {
    pub rcode: u8,
    pub answer: Vec<Rr>,
    pub authority: Vec<Rr>,
    pub delay_ms: u64,
    pub truncate: bool,
    pub drop: bool,
}

#[derive(Clone, Debug, Default)]
pub struct DnsTable(pub BTreeMap<String, DnsEntry>);

impl DnsTable {
    pub fn from_json(table: &Value) -> DnsTable {
        let mut out = BTreeMap::new();
        for (key, entry) in table.as_object().expect("dns table object") {
            let obj = entry.as_object().expect("dns entry object");
            for field in obj.keys() {
                assert!(
                    matches!(
                        field.as_str(),
                        "rcode" | "answer" | "authority" | "delay_ms" | "truncate" | "drop"
                    ),
                    "{key}: unknown field {field}"
                );
            }
            let rrs = |field: &str| -> Vec<Rr> {
                obj.get(field)
                    .map(|v| {
                        v.as_array()
                            .expect("rr list")
                            .iter()
                            .map(|line| Rr::parse(line.as_str().expect("rr text")))
                            .collect()
                    })
                    .unwrap_or_default()
            };
            let parsed = DnsEntry {
                rcode: rcode_value(
                    obj.get("rcode")
                        .and_then(Value::as_str)
                        .unwrap_or("NOERROR"),
                ),
                answer: rrs("answer"),
                authority: rrs("authority"),
                delay_ms: obj.get("delay_ms").and_then(Value::as_u64).unwrap_or(0),
                truncate: obj
                    .get("truncate")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
                drop: obj.get("drop").and_then(Value::as_bool).unwrap_or(false),
            };
            out.insert(key.clone(), parsed);
        }
        DnsTable(out)
    }

    /// Builds a table from `(key, entry)` pairs, for hand-written tests.
    pub fn from_entries(entries: impl IntoIterator<Item = (&'static str, DnsEntry)>) -> DnsTable {
        DnsTable(
            entries
                .into_iter()
                .map(|(k, v)| (k.to_string(), v))
                .collect(),
        )
    }
}

pub fn rcode_value(name: &str) -> u8 {
    match name {
        "NOERROR" => 0,
        "SERVFAIL" => 2,
        "NXDOMAIN" => 3,
        "REFUSED" => 5,
        "YXDOMAIN" => 6,
        other => panic!("unsupported rcode {other}"),
    }
}

/// One resource record from scenario text `"<owner> <ttl> <class> <type> <rdata>"`.
#[derive(Clone, Debug)]
pub struct Rr {
    pub owner: Vec<Vec<u8>>,
    pub ttl: u32,
    pub data: RrData,
}

#[derive(Clone, Debug)]
pub enum RrData {
    A(Ipv4Addr),
    Aaaa(Ipv6Addr),
    Ns(Vec<Vec<u8>>),
    Cname(Vec<Vec<u8>>),
    Mx(u16, Vec<Vec<u8>>),
    /// The character-strings, in order.
    Txt(Vec<Vec<u8>>),
    /// Flags, tag and value.
    Caa(u8, String, Vec<u8>),
}

impl Rr {
    pub fn parse(line: &str) -> Rr {
        let parts: Vec<&str> = line.splitn(5, char::is_whitespace).collect();
        let [owner, ttl, class, rtype, rdata] = parts[..] else {
            panic!("bad RR text {line:?}");
        };
        assert_eq!(class, "IN", "{line}");
        let rdata = rdata.trim();
        let data = match rtype {
            "A" => RrData::A(rdata.parse().expect("A")),
            "AAAA" => RrData::Aaaa(rdata.parse().expect("AAAA")),
            "NS" => RrData::Ns(parse_name(rdata)),
            "CNAME" => RrData::Cname(parse_name(rdata)),
            "MX" => {
                let (pref, exchange) = rdata.split_once(' ').expect("MX");
                RrData::Mx(
                    pref.parse().expect("MX preference"),
                    parse_name(exchange.trim()),
                )
            }
            "TXT" => RrData::Txt(parse_quoted(rdata)),
            "CAA" => {
                let mut fields = rdata.splitn(3, ' ');
                let (Some(flags), Some(tag), Some(value)) =
                    (fields.next(), fields.next(), fields.next())
                else {
                    panic!("bad CAA text {rdata:?}");
                };
                let [value] = &parse_quoted(value)[..] else {
                    panic!("CAA value is one quoted string: {rdata:?}");
                };
                RrData::Caa(
                    flags.parse().expect("CAA flags"),
                    tag.to_string(),
                    value.clone(),
                )
            }
            other => panic!("RR type {other} not supported by the Rust fake yet"),
        };
        Rr {
            owner: parse_name(owner),
            ttl: ttl.parse().expect("ttl"),
            data,
        }
    }

    fn type_code(&self) -> u16 {
        match self.data {
            RrData::A(_) => 1,
            RrData::Ns(_) => 2,
            RrData::Cname(_) => 5,
            RrData::Mx(..) => 15,
            RrData::Txt(_) => 16,
            RrData::Aaaa(_) => 28,
            RrData::Caa(..) => 257,
        }
    }
}

/// One or more double-quoted master-file strings separated by spaces,
/// with `\"`, `\\` and `\DDD` escapes, to their bytes.
pub fn parse_quoted(text: &str) -> Vec<Vec<u8>> {
    let bytes = text.trim().as_bytes();
    let mut strings = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i].is_ascii_whitespace() {
            i += 1;
            continue;
        }
        assert_eq!(bytes[i], b'"', "strings are double-quoted: {text:?}");
        i += 1;
        let mut s = Vec::new();
        loop {
            match bytes.get(i) {
                None => panic!("unterminated string in {text:?}"),
                Some(b'"') => {
                    i += 1;
                    break;
                }
                Some(b'\\') => {
                    let digits = bytes.get(i + 1..i + 4);
                    if let Some(d) = digits.filter(|d| d.iter().all(u8::is_ascii_digit)) {
                        let value: u16 = std::str::from_utf8(d).unwrap().parse().unwrap();
                        s.push(u8::try_from(value).expect("\\DDD escape > 255"));
                        i += 4;
                    } else {
                        s.push(*bytes.get(i + 1).expect("dangling backslash"));
                        i += 2;
                    }
                }
                Some(&c) => {
                    s.push(c);
                    i += 1;
                }
            }
        }
        strings.push(s);
    }
    assert!(!strings.is_empty(), "no string in {text:?}");
    strings
}

/// Absolute master-file name text to labels (`\.` and `\DDD` escapes).
pub fn parse_name(text: &str) -> Vec<Vec<u8>> {
    if text == "." {
        return Vec::new();
    }
    assert!(text.ends_with('.'), "scenario names are absolute: {text:?}");
    let bytes = text.as_bytes();
    let mut labels = Vec::new();
    let mut label = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'\\' => {
                let digits = bytes.get(i + 1..i + 4);
                if let Some(d) = digits.filter(|d| d.iter().all(u8::is_ascii_digit)) {
                    let value: u16 = std::str::from_utf8(d).unwrap().parse().unwrap();
                    label.push(u8::try_from(value).expect("\\DDD escape > 255"));
                    i += 4;
                    continue;
                }
                label.push(bytes[i + 1]);
                i += 2;
                continue;
            }
            b'.' => {
                assert!(!label.is_empty(), "empty label in {text:?}");
                labels.push(std::mem::take(&mut label));
            }
            c => label.push(c),
        }
        i += 1;
    }
    labels
}

/// dnspython label escaping, as `Name.to_text` does it.
fn label_text(label: &[u8]) -> String {
    let mut out = String::new();
    for &b in label {
        if b"\"().;\\@$".contains(&b) {
            out.push('\\');
            out.push(char::from(b));
        } else if (0x21..0x7f).contains(&b) {
            out.push(char::from(b));
        } else {
            out.push_str(&format!("\\{b:03}"));
        }
    }
    out
}

/// The table key for a question: `fakes.py` `dns_key(q.name.to_text(), TYPE)`.
pub fn dns_key<L: AsRef<[u8]>>(labels: &[L], rtype: &str) -> String {
    let name = if labels.is_empty() {
        ".".to_string()
    } else {
        labels
            .iter()
            .map(|l| label_text(l.as_ref()))
            .collect::<Vec<_>>()
            .join(".")
            .to_lowercase()
    };
    format!("{name} {}", rtype.to_uppercase())
}

// ------------------------------------------------------------- DNS encoding

/// What the fake does with one query.
#[derive(Debug, Default)]
pub struct DnsReply {
    /// The table key, when the query parsed and had one question.
    pub key: Option<String>,
    pub delay: Duration,
    /// `None`: send nothing (unparseable, dropped or too big).
    pub wire: Option<Vec<u8>>,
}

/// `FakeDns._reply` without the delay: parse the query, look it up and
/// encode the response like dnspython.
pub fn dns_reply(table: &DnsTable, data: &[u8], tcp: bool) -> DnsReply {
    dns_reply_mode(table, data, tcp, Mode::Normal)
}

/// What a controlled fake does with the next query (see [`DnsControls`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    /// Answer from the table.
    Normal,
    /// Like `Normal`, but names missing from the table get no reply.
    DropUnknown,
    /// SERVFAIL (no records) for every question.
    ServFail,
    /// No reply at all.
    Down,
}

/// [`dns_reply`] under a [`Mode`].
pub fn dns_reply_mode(table: &DnsTable, data: &[u8], tcp: bool, mode: Mode) -> DnsReply {
    let Ok(query) = Message::from_vec(data) else {
        return DnsReply::default();
    };
    if query.queries.len() != 1
        || query.metadata.message_type == hickory_proto::op::MessageType::Response
    {
        return DnsReply::default();
    }
    let q = &query.queries[0];
    let qlabels: Vec<Vec<u8>> = q.name().iter().map(<[u8]>::to_vec).collect();
    let key = dns_key(&qlabels, &q.query_type().to_string());
    let mut reply = DnsReply {
        key: Some(key.clone()),
        ..DnsReply::default()
    };
    let mut entry = table.0.get(&key);
    // A wildcard entry (`*.<parent> TYPE`) answers every name under
    // `<parent>` the table does not list, with `*` in its owners replaced
    // by the question name (RFC 4592 synthesis, enough for these tests).
    let mut synthesized = None;
    if entry.is_none() {
        let rtype = q.query_type().to_string();
        for start in 1..qlabels.len() {
            let wild = format!("*.{}", dns_key(&qlabels[start..], &rtype));
            if let Some(found) = table.0.get(&wild) {
                let mut found = found.clone();
                for rr in found.answer.iter_mut() {
                    if rr.owner.first().is_some_and(|l| l.as_slice() == b"*") {
                        rr.owner = qlabels.clone();
                    }
                }
                synthesized = Some(found);
                break;
            }
        }
    }
    if synthesized.is_some() {
        entry = synthesized.as_ref();
    }
    if mode == Mode::Down
        || entry.is_some_and(|e| e.drop)
        || (mode == Mode::DropUnknown && entry.is_none())
    {
        return reply;
    }
    let empty = DnsEntry {
        rcode: 3,
        ..DnsEntry::default()
    };
    let servfail = DnsEntry {
        rcode: 2,
        ..DnsEntry::default()
    };
    let (entry, known) = match entry {
        _ if mode == Mode::ServFail => (&servfail, false),
        Some(e) => (e, true),
        None => (&empty, false),
    };
    if known {
        reply.delay = Duration::from_millis(entry.delay_ms);
    }
    let truncated = known && entry.truncate && !tcp;
    let (answer, authority): (&[Rr], &[Rr]) = if truncated {
        (&[], &[])
    } else {
        (&entry.answer, &entry.authority)
    };

    let mut flags: u16 = 0x8000 | (u16::from(u8::from(query.metadata.op_code)) << 11);
    if query.metadata.recursion_desired {
        flags |= 0x0100;
    }
    if truncated {
        flags |= 0x0200;
    }
    flags |= u16::from(entry.rcode & 0x0f);

    let mut enc = Encoder::default();
    enc.u16(query.metadata.id);
    enc.u16(flags);
    enc.u16(1);
    enc.u16(u16::try_from(answer.len()).unwrap());
    enc.u16(u16::try_from(authority.len()).unwrap());
    enc.u16(u16::from(query.edns.is_some()));
    enc.name(&qlabels);
    enc.u16(u16::from(q.query_type()));
    enc.u16(u16::from(q.query_class()));
    for rr in answer.iter().chain(authority) {
        enc.rr(rr);
    }
    let mut max_size = 65535;
    if let Some(edns) = &query.edns {
        // make_response: use_edns(0, 0, our_payload=8192, query.payload);
        // to_wire() then renders up to the request payload (TooBig = no reply).
        enc.buf
            .extend_from_slice(&[0, 0, 41, 0x20, 0, 0, 0, 0, 0, 0, 0]);
        // Message.to_wire clamps the size to 512..=65535.
        max_size = usize::from(edns.max_payload()).clamp(512, 65535);
    }
    if enc.buf.len() <= max_size {
        reply.wire = Some(enc.buf);
    }
    reply
}

#[derive(Default)]
struct Encoder {
    buf: Vec<u8>,
    /// Lower-cased suffix (wire form) -> offset: dnspython's `compress`
    /// dict is keyed by `Name`, whose equality ignores ASCII case.
    compress: HashMap<Vec<u8>, u16>,
}

impl Encoder {
    fn u16(&mut self, v: u16) {
        self.buf.extend_from_slice(&v.to_be_bytes());
    }

    fn name(&mut self, labels: &[Vec<u8>]) {
        for i in 0..labels.len() {
            let mut key = Vec::new();
            for l in &labels[i..] {
                key.push(u8::try_from(l.len()).unwrap());
                key.extend(l.iter().map(u8::to_ascii_lowercase));
            }
            if let Some(&pos) = self.compress.get(&key) {
                self.u16(0xc000 | pos);
                return;
            }
            let pos = self.buf.len();
            if pos <= 0x3fff {
                self.compress.insert(key, u16::try_from(pos).unwrap());
            }
            self.buf.push(u8::try_from(labels[i].len()).unwrap());
            self.buf.extend_from_slice(&labels[i]);
        }
        self.buf.push(0);
    }

    fn rr(&mut self, rr: &Rr) {
        self.name(&rr.owner);
        self.u16(rr.type_code());
        self.u16(1);
        self.buf.extend_from_slice(&rr.ttl.to_be_bytes());
        let len_at = self.buf.len();
        self.u16(0);
        match &rr.data {
            RrData::A(ip) => self.buf.extend_from_slice(&ip.octets()),
            RrData::Aaaa(ip) => self.buf.extend_from_slice(&ip.octets()),
            RrData::Ns(n) | RrData::Cname(n) => self.name(n),
            RrData::Mx(pref, n) => {
                self.u16(*pref);
                self.name(n);
            }
            RrData::Txt(strings) => {
                for s in strings {
                    self.buf
                        .push(u8::try_from(s.len()).expect("TXT string > 255"));
                    self.buf.extend_from_slice(s);
                }
            }
            RrData::Caa(flags, tag, value) => {
                self.buf.push(*flags);
                self.buf
                    .push(u8::try_from(tag.len()).expect("CAA tag > 255"));
                self.buf.extend_from_slice(tag.as_bytes());
                self.buf.extend_from_slice(value);
            }
        }
        let len = u16::try_from(self.buf.len() - len_at - 2).unwrap();
        self.buf[len_at..len_at + 2].copy_from_slice(&len.to_be_bytes());
    }
}

// ------------------------------------------------------------- plumbing

/// Threads plus a stop flag; `shutdown` joins everything.
#[derive(Clone, Default)]
pub struct Stopper {
    stop: Arc<AtomicBool>,
    threads: Arc<Mutex<Vec<JoinHandle<()>>>>,
}

impl Stopper {
    pub fn stopped(&self) -> bool {
        self.stop.load(Ordering::SeqCst)
    }

    pub fn spawn(&self, f: impl FnOnce() + Send + 'static) {
        let handle = thread::spawn(f);
        self.threads.lock().unwrap().push(handle);
    }

    /// Sleeps for `d` in ticks; true if the server stopped meanwhile.
    pub fn sleep(&self, d: Duration) -> bool {
        let end = Instant::now() + d;
        while Instant::now() < end {
            if self.stopped() {
                return true;
            }
            thread::sleep(TICK.min(end.saturating_duration_since(Instant::now())));
        }
        self.stopped()
    }

    pub fn shutdown(&self) {
        self.stop.store(true, Ordering::SeqCst);
        loop {
            let next = self.threads.lock().unwrap().pop();
            match next {
                Some(handle) => {
                    let _ = handle.join();
                }
                None => break,
            }
        }
    }
}

fn is_tick(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut | io::ErrorKind::Interrupted
    )
}

/// A TCP listener and a UDP socket on the same free 127.0.0.1 port.
fn bind_pair() -> (TcpListener, UdpSocket) {
    for _ in 0..50 {
        let tcp = TcpListener::bind((LOOPBACK, 0)).expect("bind tcp");
        let port = tcp.local_addr().unwrap().port();
        if let Ok(udp) = UdpSocket::bind((LOOPBACK, port)) {
            return (tcp, udp);
        }
    }
    panic!("no free port pair");
}

/// Owns one accepted connection.
type ConnHandler = Arc<dyn Fn(TcpStream, &Stopper) + Send + Sync>;

/// Accept loop on a non-blocking listener; one thread per connection.
fn serve_tcp(stopper: &Stopper, listener: TcpListener, handler: ConnHandler) {
    listener.set_nonblocking(true).unwrap();
    let s = stopper.clone();
    stopper.spawn(move || {
        while !s.stopped() {
            match listener.accept() {
                Ok((conn, _)) => {
                    conn.set_nonblocking(false).unwrap();
                    conn.set_read_timeout(Some(TICK)).unwrap();
                    let (h, s2) = (handler.clone(), s.clone());
                    s.spawn(move || h(conn, &s2));
                }
                Err(_) => thread::sleep(TICK),
            }
        }
    });
}

/// Reads exactly `buf.len()` bytes unless EOF, error or shutdown.
pub fn read_full(conn: &mut TcpStream, buf: &mut [u8], stopper: &Stopper) -> bool {
    let mut got = 0;
    while got < buf.len() {
        if stopper.stopped() {
            return false;
        }
        match conn.read(&mut buf[got..]) {
            Ok(0) => return false,
            Ok(n) => got += n,
            Err(e) if is_tick(&e) => {}
            Err(_) => return false,
        }
    }
    true
}

/// Half-close, then wait (bounded) for the peer to close, so unread
/// request bytes never turn our close into an RST that eats the reply.
pub fn finish(mut conn: TcpStream, stopper: &Stopper) {
    let _ = conn.shutdown(Shutdown::Write);
    let end = Instant::now() + Duration::from_secs(3);
    let mut sink = [0u8; 4096];
    while Instant::now() < end && !stopper.stopped() {
        match conn.read(&mut sink) {
            Ok(0) => break,
            Ok(_) => {}
            Err(e) if is_tick(&e) => {}
            Err(_) => break,
        }
    }
}

// ------------------------------------------------------------- DNS server

/// Switches that make a [`FakeDns`] misbehave on schedule, for the DNS
/// health tests. Queries are counted per server, UDP and TCP together,
/// from 1; a dropped query counts too. Not part of the scenario JSON.
#[derive(Clone, Debug, Default)]
pub struct DnsControls {
    /// After this many queries the server goes down: no reply to anything.
    pub down_after: Option<usize>,
    /// Once down (by `down_after` or [`FakeDns::set_down`]), the server
    /// comes back this long afterwards. `down_after` trips only once.
    pub up_after: Option<Duration>,
    /// After this many queries every question gets SERVFAIL.
    pub servfail_after: Option<usize>,
    /// Names missing from the table get no reply (a cache-only resolver)
    /// instead of NXDOMAIN.
    pub drop_unknown: bool,
    /// The first health probe query (see [`is_probe_key`]) gets no reply:
    /// one lost datagram.
    pub drop_first_probe: bool,
    /// A lame delegation behind a caching resolver: `(recursion, names)`.
    /// The first query for a key (`"<name> <TYPE>"`) of one of `names`
    /// starts a recursion that takes `recursion`. Queries for that key get
    /// no reply until it has finished, and the table's reply afterwards
    /// (the answer is then cached).
    pub slow_recursion: Option<(Duration, Vec<String>)>,
    /// Only these keys (`"<name> <TYPE>"`) get a reply; every other query,
    /// health probes included, gets none. A server that is down for all
    /// but a fixed set of questions, whatever order they arrive in.
    pub answer_only: Option<Vec<String>>,
}

#[derive(Default)]
struct Control {
    controls: DnsControls,
    count: AtomicUsize,
    /// When the server went down, while it is down.
    down_since: Mutex<Option<Instant>>,
    /// `down_after` has fired.
    tripped: AtomicBool,
    /// `drop_first_probe` has dropped its query.
    probe_dropped: AtomicBool,
    /// When each `slow_recursion` key was first asked.
    recursing: Mutex<HashMap<String, Instant>>,
}

impl Control {
    /// Whether to swallow the reply to the query with this key.
    fn swallow(&self, key: Option<&String>) -> bool {
        let Some(key) = key else {
            return false;
        };
        if let Some(keys) = &self.controls.answer_only
            && !keys.iter().any(|k| k == key)
        {
            return true;
        }
        if self.controls.drop_first_probe
            && is_probe_key(key)
            && !self.probe_dropped.swap(true, Ordering::SeqCst)
        {
            return true;
        }
        let Some((recursion, names)) = &self.controls.slow_recursion else {
            return false;
        };
        let name = key.rsplit_once(' ').map_or(key.as_str(), |(n, _)| n);
        if !names.iter().any(|n| n == name) {
            return false;
        }
        let mut recursing = self.recursing.lock().unwrap();
        let since = *recursing.entry(key.clone()).or_insert_with(Instant::now);
        since.elapsed() < *recursion
    }

    /// The mode for the next query, counting it.
    fn next(&self) -> Mode {
        let n = self.count.fetch_add(1, Ordering::SeqCst) + 1;
        let c = &self.controls;
        let mut down = self.down_since.lock().unwrap();
        if let Some(k) = c.down_after
            && n > k
            && !self.tripped.swap(true, Ordering::SeqCst)
        {
            *down = Some(Instant::now());
        }
        if let Some(since) = *down {
            if c.up_after.is_some_and(|d| since.elapsed() >= d) {
                *down = None;
            } else {
                return Mode::Down;
            }
        }
        if c.servfail_after.is_some_and(|k| n > k) {
            return Mode::ServFail;
        }
        if c.drop_unknown {
            return Mode::DropUnknown;
        }
        Mode::Normal
    }
}

/// One scenario DNS server (UDP and TCP on `addr`).
pub struct FakeDns {
    pub addr: SocketAddr,
    queries: Arc<Mutex<Vec<(String, String)>>>,
    control: Arc<Control>,
    stopper: Stopper,
}

impl FakeDns {
    pub fn start(table: DnsTable) -> FakeDns {
        FakeDns::start_with(table, DnsControls::default())
    }

    /// [`start`](Self::start) under `controls`.
    pub fn start_with(table: DnsTable, controls: DnsControls) -> FakeDns {
        let (tcp, udp) = bind_pair();
        let addr = udp.local_addr().unwrap();
        udp.set_read_timeout(Some(TICK)).unwrap();
        let stopper = Stopper::default();
        let table = Arc::new(table);
        let queries = Arc::new(Mutex::new(Vec::new()));
        let control = Arc::new(Control {
            controls,
            ..Control::default()
        });

        let (s, t, q, c) = (
            stopper.clone(),
            table.clone(),
            queries.clone(),
            control.clone(),
        );
        stopper.spawn(move || {
            let mut buf = vec![0u8; 65535];
            while !s.stopped() {
                let Ok((n, peer)) = udp.recv_from(&mut buf) else {
                    continue;
                };
                let data = buf[..n].to_vec();
                let (s2, t2, q2, c2) = (s.clone(), t.clone(), q.clone(), c.clone());
                let mode = c.next();
                let sock = udp.try_clone().unwrap();
                s.spawn(move || {
                    let mut reply = dns_reply_mode(&t2, &data, false, mode);
                    if c2.swallow(reply.key.as_ref()) {
                        reply.wire = None;
                    }
                    if let Some(key) = &reply.key {
                        q2.lock().unwrap().push(("udp".to_string(), key.clone()));
                    }
                    if let Some(wire) = reply.wire {
                        if s2.sleep(reply.delay) {
                            return;
                        }
                        assert_eq!(peer.ip(), LOOPBACK);
                        let _ = sock.send_to(&wire, peer);
                    }
                });
            }
        });

        let (t, q, c) = (table, queries.clone(), control.clone());
        serve_tcp(
            &stopper,
            tcp,
            Arc::new(move |mut conn: TcpStream, s: &Stopper| {
                loop {
                    let mut len = [0u8; 2];
                    if !read_full(&mut conn, &mut len, s) {
                        return;
                    }
                    let mut msg = vec![0u8; usize::from(u16::from_be_bytes(len))];
                    if !read_full(&mut conn, &mut msg, s) {
                        return;
                    }
                    let mut reply = dns_reply_mode(&t, &msg, true, c.next());
                    if c.swallow(reply.key.as_ref()) {
                        reply.wire = None;
                    }
                    if let Some(key) = &reply.key {
                        q.lock().unwrap().push(("tcp".to_string(), key.clone()));
                    }
                    if let Some(wire) = reply.wire {
                        if s.sleep(reply.delay) {
                            return;
                        }
                        let mut framed = u16::try_from(wire.len()).unwrap().to_be_bytes().to_vec();
                        framed.extend_from_slice(&wire);
                        if conn.write_all(&framed).is_err() {
                            return;
                        }
                    }
                }
            }),
        );
        FakeDns {
            addr,
            queries,
            control,
            stopper,
        }
    }

    /// `(proto, key)` for every query seen so far, in arrival order.
    pub fn queries(&self) -> Vec<(String, String)> {
        self.queries.lock().unwrap().clone()
    }

    /// Queries that look like the scanner's health probes: the root
    /// `. NS` liveness check and `<16 hex>.<tld> A` recursion checks.
    pub fn probe_queries(&self) -> usize {
        self.queries()
            .iter()
            .filter(|(_, key)| is_probe_key(key))
            .count()
    }

    /// Takes the server down (no replies) or brings it back up.
    pub fn set_down(&self, down: bool) {
        *self.control.down_since.lock().unwrap() = down.then(Instant::now);
    }
}

/// See [`FakeDns::probe_queries`].
pub fn is_probe_key(key: &str) -> bool {
    if key == ". NS" {
        return true;
    }
    let Some(name) = key.strip_suffix(" A") else {
        return false;
    };
    let label = name.split('.').next().unwrap_or("");
    label.len() == 16 && label.bytes().all(|b| b.is_ascii_hexdigit())
}

impl Drop for FakeDns {
    fn drop(&mut self) {
        self.stopper.shutdown();
    }
}

// ------------------------------------------------------------- scripted servers

/// A UDP server whose handler decides, per datagram, what to send back.
/// The handler runs on the server thread, one datagram at a time.
pub struct ScriptedUdp {
    pub addr: SocketAddr,
    stopper: Stopper,
}

impl ScriptedUdp {
    pub fn start(handler: impl Fn(&UdpSocket, &[u8], SocketAddr) + Send + 'static) -> ScriptedUdp {
        let sock = UdpSocket::bind((LOOPBACK, 0)).unwrap();
        sock.set_read_timeout(Some(TICK)).unwrap();
        let addr = sock.local_addr().unwrap();
        let stopper = Stopper::default();
        let s = stopper.clone();
        stopper.spawn(move || {
            let mut buf = vec![0u8; 65535];
            while !s.stopped() {
                if let Ok((n, peer)) = sock.recv_from(&mut buf) {
                    handler(&sock, &buf[..n], peer);
                }
            }
        });
        ScriptedUdp { addr, stopper }
    }
}

impl Drop for ScriptedUdp {
    fn drop(&mut self) {
        self.stopper.shutdown();
    }
}

/// A TCP server; the handler owns each connection (on its own thread) and
/// should return promptly once `stopper.stopped()`.
pub struct ScriptedTcp {
    pub addr: SocketAddr,
    stopper: Stopper,
}

impl ScriptedTcp {
    pub fn start(handler: impl Fn(TcpStream, &Stopper) + Send + Sync + 'static) -> ScriptedTcp {
        let listener = TcpListener::bind((LOOPBACK, 0)).unwrap();
        let addr = listener.local_addr().unwrap();
        let stopper = Stopper::default();
        serve_tcp(&stopper, listener, Arc::new(handler));
        ScriptedTcp { addr, stopper }
    }
}

impl Drop for ScriptedTcp {
    fn drop(&mut self) {
        self.stopper.shutdown();
    }
}

/// Reads one DNS-over-TCP frame (length prefix + message).
pub fn read_dns_frame(conn: &mut TcpStream, stopper: &Stopper) -> Option<Vec<u8>> {
    let mut len = [0u8; 2];
    if !read_full(conn, &mut len, stopper) {
        return None;
    }
    let mut msg = vec![0u8; usize::from(u16::from_be_bytes(len))];
    read_full(conn, &mut msg, stopper).then_some(msg)
}

// ------------------------------------------------------------- HTTP

#[derive(Clone, Debug)]
pub struct HttpRequest {
    pub method: String,
    pub target: String,
    /// Header names lower-cased, in arrival order.
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl HttpRequest {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    }
}

/// How the HTTP fake answers a request.
pub enum HttpReply {
    /// Send these bytes, then close.
    Bytes(Vec<u8>),
    /// Send `head`, then one byte (`x`) every `every`, forever.
    Drip { head: Vec<u8>, every: Duration },
    /// Send nothing and keep the connection open.
    Silent,
}

/// A complete HTTP/1.1 response with `Content-Length` and `Connection: close`.
pub fn http_response(status: u16, reason: &str, content_type: &str, body: &[u8]) -> Vec<u8> {
    let mut out = format!(
        "HTTP/1.1 {status} {reason}\r\ncontent-type: {content_type}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    out.extend_from_slice(body);
    out
}

/// Reads a request head and a `content-length` body (bounded by 3 s).
pub fn read_http_request(conn: &mut TcpStream, stopper: &Stopper) -> Option<HttpRequest> {
    let end = Instant::now() + Duration::from_secs(3);
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let head_end = loop {
        if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break i;
        }
        if Instant::now() > end || stopper.stopped() {
            return None;
        }
        match conn.read(&mut chunk) {
            Ok(0) => return None,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
            Err(e) if is_tick(&e) => {}
            Err(_) => return None,
        }
    };
    let head = String::from_utf8_lossy(&buf[..head_end]).into_owned();
    let mut lines = head.split("\r\n");
    let mut first = lines.next()?.split(' ');
    let method = first.next()?.to_string();
    let target = first.next()?.to_string();
    let headers: Vec<(String, String)> = lines
        .filter_map(|l| l.split_once(':'))
        .map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_string()))
        .collect();
    let length: usize = headers
        .iter()
        .find(|(k, _)| k == "content-length")
        .map_or(0, |(_, v)| v.parse().unwrap_or(0));
    let mut body = buf[head_end + 4..].to_vec();
    while body.len() < length {
        if Instant::now() > end || stopper.stopped() {
            return None;
        }
        match conn.read(&mut chunk) {
            Ok(0) => return None,
            Ok(n) => body.extend_from_slice(&chunk[..n]),
            Err(e) if is_tick(&e) => {}
            Err(_) => return None,
        }
    }
    body.truncate(length);
    Some(HttpRequest {
        method,
        target,
        headers,
        body,
    })
}

/// A plain-HTTP server (one request per connection) recording requests.
pub struct FakeHttp {
    pub addr: SocketAddr,
    requests: Arc<Mutex<Vec<HttpRequest>>>,
    connections: Arc<Mutex<usize>>,
    stopper: Stopper,
}

impl FakeHttp {
    pub fn start(handler: impl Fn(&HttpRequest) -> HttpReply + Send + Sync + 'static) -> FakeHttp {
        let listener = TcpListener::bind((LOOPBACK, 0)).unwrap();
        let addr = listener.local_addr().unwrap();
        let stopper = Stopper::default();
        let requests = Arc::new(Mutex::new(Vec::new()));
        let connections = Arc::new(Mutex::new(0));
        let (r, c) = (requests.clone(), connections.clone());
        serve_tcp(
            &stopper,
            listener,
            Arc::new(move |mut conn: TcpStream, s: &Stopper| {
                *c.lock().unwrap() += 1;
                let Some(request) = read_http_request(&mut conn, s) else {
                    return;
                };
                r.lock().unwrap().push(request.clone());
                match handler(&request) {
                    HttpReply::Bytes(bytes) => {
                        let _ = conn.write_all(&bytes);
                        finish(conn, s);
                    }
                    HttpReply::Drip { head, every } => {
                        if conn.write_all(&head).is_err() {
                            return;
                        }
                        while !s.sleep(every) {
                            if conn.write_all(b"x").is_err() {
                                return;
                            }
                        }
                    }
                    HttpReply::Silent => while !s.sleep(TICK) {},
                }
            }),
        );
        FakeHttp {
            addr,
            requests,
            connections,
            stopper,
        }
    }

    pub fn requests(&self) -> Vec<HttpRequest> {
        self.requests.lock().unwrap().clone()
    }

    pub fn connections(&self) -> usize {
        *self.connections.lock().unwrap()
    }
}

impl Drop for FakeHttp {
    fn drop(&mut self) {
        self.stopper.shutdown();
    }
}

// ------------------------------------------------- scenario `connect` fakes

/// What a `proxy` endpoint answers to `CONNECT` before tunnelling.
pub const CONNECT_OK: &[u8] = b"HTTP/1.1 200 Connection established\r\n\r\n";

/// One `routes` entry of an `http` endpoint.
#[derive(Clone, Debug, Default)]
pub struct Route {
    pub response: Vec<u8>,
    /// Wait this long before answering.
    pub delay_ms: u64,
    /// After sending, stay open and silent until the client closes.
    pub stall_after_headers: bool,
    /// `(chunk, times)`: `chunk` sent `times` times after `response`.
    pub body_repeat: Option<(Vec<u8>, usize)>,
}

impl Route {
    pub fn from_json(route: &Value) -> Route {
        let obj = route.as_object().expect("route object");
        for field in obj.keys() {
            assert!(
                matches!(
                    field.as_str(),
                    "response" | "delay_ms" | "stall_after_headers" | "body_repeat"
                ),
                "route: unknown field {field}"
            );
        }
        Route {
            response: latin1(obj["response"].as_str().expect("route response")),
            delay_ms: obj.get("delay_ms").and_then(Value::as_u64).unwrap_or(0),
            stall_after_headers: obj
                .get("stall_after_headers")
                .and_then(Value::as_bool)
                .unwrap_or(false),
            body_repeat: obj.get("body_repeat").map(|r| {
                (
                    latin1(r["chunk"].as_str().expect("body_repeat chunk")),
                    usize::try_from(r["times"].as_u64().expect("body_repeat times")).unwrap(),
                )
            }),
        }
    }
}

/// What a scenario `connect` endpoint says.
#[derive(Clone, Debug)]
pub enum Endpoint {
    /// Reads the request up to the blank line; answers with
    /// `routes[target]` (the request target as sent), else with
    /// `response`; closes after sending unless the route stalls. `tls`:
    /// served over TLS with [`tls_dir`]'s certificate.
    Http {
        response: Vec<u8>,
        routes: BTreeMap<String, Route>,
        tls: bool,
    },
    /// Sends `greeting` on accept, then one of `replies` per line received;
    /// silent (connection kept) after `stall_after` replies; closes on the
    /// next line once `replies` run out.
    Smtp {
        greeting: Vec<u8>,
        replies: Vec<Vec<u8>>,
        stall_after: Option<usize>,
    },
    /// Reads one line (the query, CR/LF stripped), sends
    /// `replies["<server> <query>"]` (nothing if absent), then closes.
    Whois {
        server: String,
        replies: BTreeMap<String, Vec<u8>>,
    },
    /// Reads and records a request head. `CONNECT host:port`: answers
    /// [`CONNECT_OK`], then tunnels to `targets[(host, port)]`. Any other
    /// request (absolute-form): forwards it unchanged to the target of its
    /// URL's host and port (80 by default) and tunnels the reply back. An
    /// unknown target is closed without a reply. `targets` is the
    /// scenario's connect map ([`Scenario::start_connect`] fills it).
    Proxy {
        targets: Vec<((String, u16), SocketAddr)>,
    },
}

impl Endpoint {
    /// From a scenario's endpoint object; `host` is the host part of its
    /// `connect` key and `whois` the scenario's `whois` table.
    pub fn from_json(ep: &Value, host: &str, whois: &Value) -> Option<Endpoint> {
        let bytes = |v: &Value| latin1(v.as_str().expect("payload string"));
        match ep["kind"].as_str().expect("kind") {
            "whois" => Some(Endpoint::Whois {
                server: host.to_string(),
                replies: whois
                    .as_object()
                    .expect("whois table")
                    .iter()
                    .map(|(k, v)| (k.clone(), bytes(v)))
                    .collect(),
            }),
            "http" => Some(Endpoint::Http {
                response: bytes(&ep["response"]),
                routes: ep
                    .get("routes")
                    .map(|r| {
                        r.as_object()
                            .expect("routes object")
                            .iter()
                            .map(|(target, route)| (target.clone(), Route::from_json(route)))
                            .collect()
                    })
                    .unwrap_or_default(),
                tls: ep.get("tls").and_then(Value::as_bool).unwrap_or(false),
            }),
            "proxy" => Some(Endpoint::Proxy {
                targets: Vec::new(),
            }),
            "smtp" => Some(Endpoint::Smtp {
                greeting: bytes(&ep["greeting"]),
                replies: ep["replies"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(bytes)
                    .collect(),
                stall_after: ep["stall_after"]
                    .as_u64()
                    .map(|n| usize::try_from(n).unwrap()),
            }),
            _ => None,
        }
    }
}

/// The TLS fakes' server configuration: [`tls_dir`]'s certificate and key,
/// TLS 1.2 and 1.3 (ring).
pub fn tls_server_config() -> Arc<rustls::ServerConfig> {
    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer};
    let certs = CertificateDer::pem_file_iter(tls_dir().join("cert.pem"))
        .expect("cert.pem")
        .collect::<Result<Vec<_>, _>>()
        .expect("cert.pem certificates");
    let key = PrivateKeyDer::from_pem_file(tls_dir().join("key.pem")).expect("key.pem");
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("protocol versions")
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .expect("server certificate");
    Arc::new(config)
}

/// A served connection, plain or TLS.
enum Io {
    Plain(TcpStream),
    Tls(Box<rustls::StreamOwned<rustls::ServerConnection, TcpStream>>),
}

impl Read for Io {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Io::Plain(s) => s.read(buf),
            Io::Tls(s) => s.read(buf),
        }
    }
}

impl Write for Io {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            Io::Plain(s) => s.write(buf),
            Io::Tls(s) => s.write(buf),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            Io::Plain(s) => s.flush(),
            Io::Tls(s) => s.flush(),
        }
    }
}

/// The raw bytes received on one connection.
type Record = Arc<Mutex<Vec<u8>>>;

/// A served connection whose received bytes go to `record` while
/// `recording` is set.
struct Conn {
    io: Io,
    record: Record,
    recording: bool,
}

impl Read for Conn {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.io.read(buf)?;
        if self.recording {
            self.record.lock().unwrap().extend_from_slice(&buf[..n]);
        }
        Ok(n)
    }
}

impl Write for Conn {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.io.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.io.flush()
    }
}

impl Conn {
    /// Reads a request head, as `fakes.py` `recv_until(conn, CRLFCRLF, 3 s)`
    /// does: until the blank line, EOF, an error or 3 s, returning what
    /// arrived, complete or not; `None` only on shutdown.
    fn read_head(&mut self, stopper: &Stopper) -> Option<Vec<u8>> {
        let end = Instant::now() + Duration::from_secs(3);
        let mut head = Vec::new();
        let mut buf = [0u8; 1024];
        while !head.windows(4).any(|w| w == b"\r\n\r\n") && Instant::now() < end {
            if stopper.stopped() {
                return None;
            }
            match self.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => head.extend_from_slice(&buf[..n]),
                Err(e) if is_tick(&e) => {}
                Err(_) => break,
            }
        }
        Some(head)
    }

    /// Reads (and records) until the peer closes, an error, shutdown or
    /// `limit` elapses.
    fn drain(&mut self, stopper: &Stopper, limit: Option<Duration>) {
        let end = limit.map(|d| Instant::now() + d);
        let mut sink = [0u8; 4096];
        while !stopper.stopped() && end.is_none_or(|e| Instant::now() < e) {
            match self.read(&mut sink) {
                Ok(0) => break,
                Ok(_) => {}
                Err(e) if is_tick(&e) => {}
                Err(_) => break,
            }
        }
    }

    /// [`finish`] for either kind: half-close (TLS: close_notify), then
    /// wait (bounded) for the peer to close. A plain connection records
    /// that drain; a TLS one stops recording at its close_notify, as
    /// `fakes.py` does (its `unwrap()` reads the peer's shutdown itself).
    fn finish(mut self, stopper: &Stopper) {
        match &mut self.io {
            Io::Plain(s) => {
                let _ = s.shutdown(Shutdown::Write);
            }
            Io::Tls(s) => {
                s.conn.send_close_notify();
                let _ = s.flush();
                self.recording = false;
            }
        }
        self.drain(stopper, Some(Duration::from_secs(3)));
    }
}

/// The request target of a request head, as sent (latin-1), if the request
/// line has at least three parts.
pub fn request_target(head: &[u8]) -> Option<String> {
    let line = head.split(|b| *b == b'\r').next().unwrap_or_default();
    let parts: Vec<&[u8]> = line.split(|b| *b == b' ').collect();
    (parts.len() >= 3).then(|| parts[1].iter().map(|b| char::from(*b)).collect())
}

/// Copies `from` to `to` until EOF, an error or shutdown, then half-closes
/// `to`. A write that cannot finish in 3 s (a peer that stopped reading)
/// ends the copy, so a stuck peer cannot stall the fake's shutdown.
fn pump(mut from: TcpStream, mut to: TcpStream, stopper: &Stopper) {
    let _ = from.set_read_timeout(Some(TICK));
    let _ = to.set_write_timeout(Some(Duration::from_secs(3)));
    let mut buf = [0u8; 16384];
    while !stopper.stopped() {
        match from.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                if to.write_all(&buf[..n]).is_err() {
                    break;
                }
            }
            Err(e) if is_tick(&e) => {}
            Err(_) => break,
        }
    }
    let _ = to.shutdown(Shutdown::Write);
}

/// One scripted TCP endpoint on 127.0.0.1.
pub struct FakeEndpoint {
    pub addr: SocketAddr,
    stopper: Stopper,
    lines: Arc<Mutex<Vec<String>>>,
    requests: Arc<Mutex<Vec<Record>>>,
}

impl FakeEndpoint {
    pub fn start(endpoint: Endpoint) -> FakeEndpoint {
        let listener = TcpListener::bind((LOOPBACK, 0)).unwrap();
        let addr = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();
        let stopper = Stopper::default();
        let lines = Arc::new(Mutex::new(Vec::new()));
        let requests: Arc<Mutex<Vec<Record>>> = Arc::new(Mutex::new(Vec::new()));
        let tls = matches!(endpoint, Endpoint::Http { tls: true, .. }).then(tls_server_config);
        let endpoint = Arc::new(endpoint);
        let (s, seen, reqs) = (stopper.clone(), lines.clone(), requests.clone());
        stopper.spawn(move || {
            while !s.stopped() {
                let Ok((tcp, _)) = listener.accept() else {
                    thread::sleep(TICK);
                    continue;
                };
                tcp.set_nonblocking(false).unwrap();
                tcp.set_read_timeout(Some(TICK)).unwrap();
                // one record per connection, in accept order
                let record = Arc::new(Mutex::new(Vec::new()));
                reqs.lock().unwrap().push(record.clone());
                let (ep, seen, s2, tls) = (endpoint.clone(), seen.clone(), s.clone(), tls.clone());
                s.spawn(move || {
                    let io = match tls {
                        Some(config) => Io::Tls(Box::new(rustls::StreamOwned::new(
                            rustls::ServerConnection::new(config).expect("TLS server"),
                            tcp,
                        ))),
                        None => Io::Plain(tcp),
                    };
                    let conn = Conn {
                        io,
                        record,
                        recording: true,
                    };
                    serve_endpoint(&ep, conn, &seen, &s2);
                });
            }
        });
        FakeEndpoint {
            addr,
            stopper,
            lines,
            requests,
        }
    }

    /// What the client sent: the HTTP or proxy request head, each SMTP
    /// line, or each WHOIS query (one per connection).
    pub fn received(&self) -> Vec<String> {
        self.lines.lock().unwrap().clone()
    }

    /// The raw bytes received on each connection so far, in accept order
    /// (TLS: decrypted; a proxy: the request head only).
    pub fn requests(&self) -> Vec<Vec<u8>> {
        self.requests
            .lock()
            .unwrap()
            .iter()
            .map(|r| r.lock().unwrap().clone())
            .collect()
    }
}

impl Drop for FakeEndpoint {
    fn drop(&mut self) {
        self.stopper.shutdown();
    }
}

fn serve_http(
    response: &[u8],
    routes: &BTreeMap<String, Route>,
    mut conn: Conn,
    seen: &Mutex<Vec<String>>,
    stopper: &Stopper,
) {
    let Some(head) = conn.read_head(stopper) else {
        return;
    };
    seen.lock()
        .unwrap()
        .push(String::from_utf8_lossy(&head).into_owned());
    let fallback;
    let route = match request_target(&head).and_then(|t| routes.get(&t)) {
        Some(route) => route,
        None => {
            fallback = Route {
                response: response.to_vec(),
                ..Route::default()
            };
            &fallback
        }
    };
    if stopper.sleep(Duration::from_millis(route.delay_ms)) {
        return;
    }
    if conn.write_all(&route.response).is_err() {
        return;
    }
    if let Some((chunk, times)) = &route.body_repeat {
        for _ in 0..*times {
            if stopper.stopped() || conn.write_all(chunk).is_err() {
                return;
            }
        }
    }
    if route.stall_after_headers {
        let _ = conn.flush();
        conn.drain(stopper, None); // silent until the client closes
        return;
    }
    conn.finish(stopper);
}

fn serve_proxy(
    targets: &[((String, u16), SocketAddr)],
    mut conn: Conn,
    seen: &Mutex<Vec<String>>,
    stopper: &Stopper,
) {
    let Some(head) = conn.read_head(stopper) else {
        return;
    };
    conn.recording = false; // the target endpoint records the rest
    seen.lock()
        .unwrap()
        .push(String::from_utf8_lossy(&head).into_owned());
    let line: String = head
        .split(|b| *b == b'\r')
        .next()
        .unwrap_or_default()
        .iter()
        .map(|b| char::from(*b))
        .collect();
    let parts: Vec<&str> = line.split(' ').collect();
    if parts.len() < 3 {
        return;
    }
    let (method, target) = (parts[0], parts[1]);
    let (host, port, forward) = if method == "CONNECT" {
        let Some((host, port)) = target.rsplit_once(':') else {
            return;
        };
        let Ok(port) = port.parse::<u16>() else {
            return;
        };
        let rest = head
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .map_or_else(Vec::new, |at| head[at + 4..].to_vec());
        (host.to_string(), port, rest)
    } else {
        // urlsplit(target).netloc, then rpartition(':') as fakes.py does
        let rest = target.split_once("://").map_or("", |(_, r)| r);
        let netloc = rest.split(['/', '?', '#']).next().unwrap_or_default();
        let (host, port) = match netloc.rsplit_once(':') {
            Some((h, p)) if !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) => {
                (h, p.parse::<u16>().unwrap_or(0))
            }
            _ => (netloc, 80),
        };
        (host.to_string(), port, head.clone())
    };
    let Some(&(_, addr)) = targets.iter().find(|((h, p), _)| *h == host && *p == port) else {
        return;
    };
    if method == "CONNECT" && conn.write_all(CONNECT_OK).is_err() {
        return;
    }
    let Ok(mut upstream) = TcpStream::connect_timeout(&addr, Duration::from_secs(3)) else {
        return;
    };
    if !forward.is_empty() && upstream.write_all(&forward).is_err() {
        return;
    }
    let Io::Plain(client) = conn.io else {
        return; // a proxy is never TLS
    };
    let (client2, upstream2) = (client.try_clone().unwrap(), upstream.try_clone().unwrap());
    let s2 = stopper.clone();
    stopper.spawn(move || pump(client2, upstream2, &s2));
    pump(upstream, client, stopper);
}

fn serve_endpoint(
    endpoint: &Endpoint,
    mut conn: Conn,
    seen: &Mutex<Vec<String>>,
    stopper: &Stopper,
) {
    match endpoint {
        Endpoint::Http {
            response, routes, ..
        } => serve_http(response, routes, conn, seen, stopper),
        Endpoint::Proxy { targets } => serve_proxy(targets, conn, seen, stopper),
        Endpoint::Smtp {
            greeting,
            replies,
            stall_after,
        } => {
            if !greeting.is_empty() && conn.write_all(greeting).is_err() {
                return;
            }
            let mut sent = 0;
            let mut pending = Vec::new();
            let mut buf = [0u8; 1024];
            loop {
                if stopper.stopped() {
                    return;
                }
                while let Some(at) = pending.iter().position(|b| *b == b'\n') {
                    let line: Vec<u8> = pending.drain(..=at).collect();
                    seen.lock()
                        .unwrap()
                        .push(String::from_utf8_lossy(&line).into_owned());
                    if *stall_after == Some(sent) {
                        continue; // silent, connection kept
                    }
                    match replies.get(sent) {
                        Some(reply) => {
                            if conn.write_all(reply).is_err() {
                                return;
                            }
                            sent += 1;
                        }
                        None => return, // exhausted: close
                    }
                }
                match conn.read(&mut buf) {
                    Ok(0) => return,
                    Ok(n) => pending.extend_from_slice(&buf[..n]),
                    Err(e) if is_tick(&e) => {}
                    Err(_) => return,
                }
            }
        }
        Endpoint::Whois { server, replies } => {
            let end = Instant::now() + Duration::from_secs(3);
            let mut line = Vec::new();
            let mut buf = [0u8; 1024];
            while !line.contains(&b'\n') {
                if stopper.stopped() || Instant::now() > end {
                    return;
                }
                match conn.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => line.extend_from_slice(&buf[..n]),
                    Err(e) if is_tick(&e) => {}
                    Err(_) => return,
                }
            }
            let first = line.split(|b| *b == b'\n').next().unwrap_or_default();
            let first = first.strip_suffix(b"\r").unwrap_or(first);
            // latin-1: every byte is the code point of the same value
            let query: String = first.iter().map(|b| char::from(*b)).collect();
            seen.lock().unwrap().push(query.clone());
            if let Some(reply) = replies.get(&format!("{server} {query}"))
                && conn.write_all(reply).is_err()
            {
                return;
            }
            conn.finish(stopper);
        }
    }
}

/// A scenario's `connect` section, served; `map` is the
/// `TestHooks::connect_map` that routes to it.
pub struct ConnectFakes {
    pub map: Vec<((String, u16), SocketAddr)>,
    pub endpoints: Vec<(String, FakeEndpoint)>,
}

impl ConnectFakes {
    /// `connect` key -> the raw bytes received on each connection so far,
    /// in accept order: the page goldens' `requests` (base64-decoded).
    pub fn requests(&self) -> BTreeMap<String, Vec<Vec<u8>>> {
        self.endpoints
            .iter()
            .map(|(key, fake)| (key.clone(), fake.requests()))
            .collect()
    }

    /// The fake for a `connect` key.
    pub fn endpoint(&self, key: &str) -> &FakeEndpoint {
        &self
            .endpoints
            .iter()
            .find(|(k, _)| k == key)
            .unwrap_or_else(|| panic!("no endpoint {key}"))
            .1
    }
}

impl Scenario {
    /// Starts one fake per endpoint of `connect`; proxies last, so that
    /// they can tunnel to the others.
    pub fn start_connect(&self) -> ConnectFakes {
        let mut map = Vec::new();
        let mut endpoints = Vec::new();
        let mut proxies = Vec::new();
        for (key, ep) in self.json["connect"].as_object().expect("connect map") {
            let (host, port) = key.rsplit_once(':').expect("host:port key");
            if ep["kind"] == "refused" {
                // A port with nothing listening: bound, then released.
                let addr = TcpListener::bind((LOOPBACK, 0))
                    .unwrap()
                    .local_addr()
                    .unwrap();
                map.push(((host.to_string(), port.parse().unwrap()), addr));
                continue;
            }
            let Some(endpoint) = Endpoint::from_json(ep, host, &self.json["whois"]) else {
                continue;
            };
            let host_port = (host.to_string(), port.parse().unwrap());
            if matches!(endpoint, Endpoint::Proxy { .. }) {
                proxies.push((key.clone(), host_port));
                continue;
            }
            let fake = FakeEndpoint::start(endpoint);
            map.push((host_port, fake.addr));
            endpoints.push((key.clone(), fake));
        }
        let targets = map.clone();
        for (key, host_port) in proxies {
            let fake = FakeEndpoint::start(Endpoint::Proxy {
                targets: targets.clone(),
            });
            map.push((host_port, fake.addr));
            endpoints.push((key, fake));
        }
        ConnectFakes { map, endpoints }
    }
}

// ------------------------------------------------------------- RDAP

/// An RDAP registry and the IANA bootstrap file pointing at it, over plain
/// HTTP on 127.0.0.1. `GET /dns.json` is the bootstrap: one service for
/// `tlds` whose base URL is this server's `/rdap/`. `GET
/// /rdap/domain/<name>` answers from `domains`, else 404.
pub struct FakeRdap {
    pub http: FakeHttp,
    /// `http://127.0.0.1:<port>/dns.json`, for `TestHooks::rdap_bootstrap_url`.
    pub bootstrap_url: String,
}

/// How [`FakeRdap`] answers one path.
#[derive(Clone)]
pub enum RdapReply {
    /// This status, `application/rdap+json`, and this body.
    Json(u16, String),
    /// Raw bytes (a redirect, a broken reply ...), then close.
    Raw(Vec<u8>),
    /// Nothing, connection kept open.
    Silent,
}

impl FakeRdap {
    /// `bootstrap`: `None` serves the one-service file; `Some` serves this
    /// reply for `/dns.json` instead.
    pub fn start(
        tlds: &[&str],
        bootstrap: Option<RdapReply>,
        domains: Vec<(String, RdapReply)>,
    ) -> FakeRdap {
        let base = Arc::new(Mutex::new(String::new()));
        let tlds: Vec<String> = tlds.iter().map(|t| (*t).to_string()).collect();
        let b = base.clone();
        let http = FakeHttp::start(move |req| {
            let reply = if req.target == "/dns.json" {
                bootstrap.clone().unwrap_or_else(|| {
                    let services = serde_json::json!({
                        "version": "1.0",
                        "services": [[tlds, [format!("{}/rdap/", b.lock().unwrap())]]],
                    });
                    RdapReply::Json(200, services.to_string())
                })
            } else {
                let name = req.target.strip_prefix("/rdap/domain/").unwrap_or("");
                domains
                    .iter()
                    .find(|(d, _)| d == name)
                    .map(|(_, r)| r.clone())
                    .unwrap_or_else(|| RdapReply::Json(404, r#"{"errorCode":404}"#.to_string()))
            };
            match reply {
                RdapReply::Json(status, body) => HttpReply::Bytes(http_response(
                    status,
                    "X",
                    "application/rdap+json",
                    body.as_bytes(),
                )),
                RdapReply::Raw(bytes) => HttpReply::Bytes(bytes),
                RdapReply::Silent => HttpReply::Silent,
            }
        });
        *base.lock().unwrap() = format!("http://{}", http.addr);
        let bootstrap_url = format!("http://{}/dns.json", http.addr);
        FakeRdap {
            http,
            bootstrap_url,
        }
    }

    /// How many requests reached `target`.
    pub fn hits(&self, target: &str) -> usize {
        self.http
            .requests()
            .iter()
            .filter(|r| r.target == target)
            .count()
    }
}

/// An RDAP domain object: `registrar` is the `fn` of a `registrar`-role
/// entity (listed after a `registrant` one), `created` the `registration`
/// event (listed after a `last changed` one).
pub fn rdap_domain(name: &str, registrar: Option<&str>, created: Option<&str>) -> String {
    let vcard = |name: &str| {
        serde_json::json!([
            "vcard",
            [["version", {}, "text", "4.0"], ["fn", {}, "text", name]]
        ])
    };
    let mut entities = vec![serde_json::json!({
        "objectClassName": "entity",
        "roles": ["registrant"],
        "vcardArray": vcard("Registrant Person"),
    })];
    if let Some(r) = registrar {
        entities.push(serde_json::json!({
            "objectClassName": "entity",
            "roles": ["technical", "registrar"],
            "vcardArray": vcard(r),
        }));
    }
    let mut events = vec![serde_json::json!({
        "eventAction": "last changed", "eventDate": "2024-05-06T07:08:09Z"
    })];
    if let Some(c) = created {
        events.push(serde_json::json!({ "eventAction": "registration", "eventDate": c }));
    }
    serde_json::json!({
        "objectClassName": "domain",
        "ldhName": name.to_uppercase(),
        "entities": entities,
        "events": events,
    })
    .to_string()
}
