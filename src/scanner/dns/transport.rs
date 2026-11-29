//! One DNS exchange over UDP, TCP or DoH, with dnspython 2.9.2 semantics.
//!
//! - **UDP** is `dns.query.udp(..., raise_on_truncation=True,
//!   ignore_errors=True, ignore_unexpected=True)` as `Do53Nameserver`
//!   calls it: an unconnected socket, so ICMP unreachable never surfaces
//!   and a closed port times out; datagrams from another address, that do
//!   not parse, or that do not answer the query are skipped until the
//!   matching reply or the deadline. A matching reply with TC set is
//!   `Truncated`, decided from the header and question alone.
//! - **TCP** is `dns.query.tcp`: 2-byte length framing, EOF is `Eof`, a
//!   reply that does not parse or does not answer the query is
//!   `FormError` (`BadResponse`). There is no truncation check over TCP.
//! - **DoH** is `dns.query.https` as dnspython 2.9.2 runs it with its
//!   `doh` extra (`httpx2`, `h2`) installed (deviation 16): POST
//!   `application/dns-message` carrying the attempt's random ID (only
//!   dnspython's HTTP/3 and QUIC paths reset it to 0), and any status
//!   outside 200-299 is `Http(status)`. The ureq client differs in shape:
//!   HTTP/1.1 only, its own User-Agent, no Accept-Encoding, the URL host
//!   resolved by the system resolver, and a 65535-byte body cap.
//!
//! UDP and TCP use one absolute expiration, `timeout` after the start, as
//! dnspython does, so a byte-dripping server is cut off at `timeout`. DoH
//! applies `timeout` per connect, read and write like httpx2, under the
//! deviation-4 ceiling of 4x `timeout` for the whole request. No transport
//! falls back to another: retrying over TCP is the resolver's decision.

use super::wire::{self, is_response, parse_head, parse_message};
use crate::scanner::CancelToken;
use crate::scanner::net::{self, WaitError};
use hickory_proto::op::Message;
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, UdpSocket};
use std::time::{Duration, Instant};

/// The largest DNS message.
const MAX_WIRE: usize = 65535;
const DNS_MESSAGE: &str = "application/dns-message";

/// A nameserver: a Do53 address (UDP, or TCP when asked) or a DoH URL.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NsAddr {
    Udp(SocketAddr),
    /// An `https://` URL (validated by the caller).
    Doh(String),
}

/// Why an exchange produced no message. The resolver maps these the way
/// dnspython's `_Resolution.query_result` maps exceptions.
#[derive(Debug)]
pub enum TransportError {
    /// `dns.exception.Timeout` (or an HTTP timeout): the server is kept.
    Timeout,
    /// `dns.message.Truncated` from a UDP reply with TC set.
    Truncated,
    /// `OSError`: the server is removed.
    Os(io::ErrorKind),
    /// `EOFError` (TCP closed mid-message): the server is removed.
    Eof,
    /// `dns.exception.FormError`, including `BadResponse`: removed.
    FormError,
    /// `NotImplementedError`: removed. Also used for a DoH URL whose
    /// scheme is not `https`.
    NotImplemented,
    /// A DoH reply outside 200-299 (`ValueError` in dnspython), or `0`
    /// when the request failed without an HTTP status (connect, TLS or
    /// protocol error). httpx2 raises neither as `OSError`, so the
    /// resolver keeps the server.
    Http(u16),
    /// The cancel token fired.
    Cancelled,
}

/// Sends `query` to `ns` and returns the reply that answers it.
///
/// The query is sent with a fresh random ID from `getrandom`, over every
/// transport (dnspython's `set_random_id()` before each attempt). `tcp` picks
/// TCP for a Do53 server and is ignored for DoH. `timeout` is the
/// per-attempt timeout; `cancel` is checked at least every 100 ms.
pub fn exchange(
    ns: &NsAddr,
    query: &Message,
    tcp: bool,
    timeout: Duration,
    cancel: &CancelToken,
) -> Result<Message, TransportError> {
    exchange_with(ns, query, tcp, timeout, cancel, false)
}

/// [`exchange`], but DoH also accepts a plain `http://` URL. Tests only:
/// it lets a local fake stand in for a DoH server.
#[doc(hidden)]
pub fn exchange_allow_http(
    ns: &NsAddr,
    query: &Message,
    tcp: bool,
    timeout: Duration,
    cancel: &CancelToken,
) -> Result<Message, TransportError> {
    exchange_with(ns, query, tcp, timeout, cancel, true)
}

fn exchange_with(
    ns: &NsAddr,
    query: &Message,
    tcp: bool,
    timeout: Duration,
    cancel: &CancelToken,
    allow_http: bool,
) -> Result<Message, TransportError> {
    if cancel.is_cancelled() {
        return Err(TransportError::Cancelled);
    }
    let start = Instant::now();
    let mut query = query.clone();
    match ns {
        NsAddr::Udp(addr) => {
            query.metadata.id = random_id()?;
            let bytes = query.to_vec().map_err(|_| TransportError::FormError)?;
            let expiration = net::deadline_after(start, timeout);
            if tcp {
                tcp_exchange(*addr, &bytes, &query, expiration, cancel)
            } else {
                udp_exchange(*addr, &bytes, &query, expiration, cancel)
            }
        }
        NsAddr::Doh(url) => {
            let scheme_ok =
                has_prefix(url, "https://") || (allow_http && has_prefix(url, "http://"));
            if !scheme_ok {
                return Err(TransportError::NotImplemented);
            }
            query.metadata.id = random_id()?;
            let bytes = query.to_vec().map_err(|_| TransportError::FormError)?;
            let ceiling = net::deadline_after(start, timeout.saturating_mul(4));
            doh_exchange(url, bytes, &query, timeout, ceiling, cancel, allow_http)
        }
    }
}

fn has_prefix(url: &str, prefix: &str) -> bool {
    url.get(..prefix.len())
        .is_some_and(|p| p.eq_ignore_ascii_case(prefix))
}

/// A query ID from the operating system's randomness.
fn random_id() -> Result<u16, TransportError> {
    let mut bytes = [0u8; 2];
    getrandom::fill(&mut bytes).map_err(|_| TransportError::Os(io::ErrorKind::Other))?;
    Ok(u16::from_ne_bytes(bytes))
}

fn os(e: io::Error) -> TransportError {
    TransportError::Os(e.kind())
}

fn waited(e: WaitError) -> TransportError {
    match e {
        WaitError::Timeout => TransportError::Timeout,
        WaitError::Cancelled => TransportError::Cancelled,
        WaitError::Io(e) => os(e),
    }
}

// ------------------------------------------------------------------ UDP

fn udp_exchange(
    addr: SocketAddr,
    bytes: &[u8],
    query: &Message,
    expiration: Instant,
    cancel: &CancelToken,
) -> Result<Message, TransportError> {
    let local: SocketAddr = if addr.is_ipv4() {
        (Ipv4Addr::UNSPECIFIED, 0).into()
    } else {
        (Ipv6Addr::UNSPECIFIED, 0).into()
    };
    let sock = UdpSocket::bind(local).map_err(os)?;
    sock.send_to(bytes, addr).map_err(os)?;
    let mut buf = vec![0u8; MAX_WIRE];
    loop {
        let (len, from) = net::wait_slices(expiration, cancel, |slice| {
            sock.set_read_timeout(Some(slice))?;
            match sock.recv_from(&mut buf) {
                Ok(got) => Ok(Some(got)),
                // Linux and macOS never report ICMP errors on an
                // unconnected socket; should a platform do so, the
                // datagram that caused it is ignored like any other.
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::ConnectionRefused | io::ErrorKind::ConnectionReset
                    ) =>
                {
                    Ok(None)
                }
                Err(e) => Err(e),
            }
        })
        .map_err(waited)?;
        // `_matches_destination(..., ignore_unexpected=True)`; its multicast
        // destination exemption is not ported (no multicast nameservers).
        if from != addr {
            continue;
        }
        if let Some(result) = udp_reply(&buf[..len], query) {
            return result;
        }
    }
}

/// `receive_udp` with `ignore_errors=True` for one datagram: `None` to
/// keep listening, else the result.
fn udp_reply(data: &[u8], query: &Message) -> Option<Result<Message, TransportError>> {
    // TC is read from the raw header before the full parse: dnspython
    // raises `Truncated` with whatever header and question it read, and
    // `receive_udp` re-raises it if that partial message answers the query.
    if data.len() >= 12 && data[2] & 0x02 != 0 {
        let (header, questions) = parse_head(data)?;
        return is_response(query, &header, &questions).then_some(Err(TransportError::Truncated));
    }
    let reply = parse_message(data).ok()?;
    is_response(query, &reply.metadata, &reply.queries).then_some(Ok(reply))
}

// ------------------------------------------------------------------ TCP

fn tcp_exchange(
    addr: SocketAddr,
    bytes: &[u8],
    query: &Message,
    expiration: Instant,
    cancel: &CancelToken,
) -> Result<Message, TransportError> {
    let mut stream = net::connect_addr(addr, expiration, cancel).map_err(waited)?;
    let len = u16::try_from(bytes.len()).map_err(|_| TransportError::FormError)?;
    let mut framed = Vec::with_capacity(bytes.len() + 2);
    framed.extend_from_slice(&len.to_be_bytes());
    framed.extend_from_slice(bytes);

    let mut sent = 0;
    net::wait_slices(expiration, cancel, |slice| {
        stream.set_write_timeout(Some(slice))?;
        match stream.write(&framed[sent..])? {
            0 => Err(io::ErrorKind::WriteZero.into()),
            n => {
                sent += n;
                Ok((sent == framed.len()).then_some(()))
            }
        }
    })
    .map_err(waited)?;

    let mut size = [0u8; 2];
    read_exact(&mut stream, &mut size, expiration, cancel)?;
    let mut wire = vec![0u8; usize::from(u16::from_be_bytes(size))];
    read_exact(&mut stream, &mut wire, expiration, cancel)?;
    let reply = parse_message(&wire).map_err(|wire::FormError| TransportError::FormError)?;
    if !is_response(query, &reply.metadata, &reply.queries) {
        return Err(TransportError::FormError);
    }
    Ok(reply)
}

/// dnspython `_net_read`: EOF before `buf` is full is `Eof`.
fn read_exact(
    stream: &mut TcpStream,
    buf: &mut [u8],
    expiration: Instant,
    cancel: &CancelToken,
) -> Result<(), TransportError> {
    if buf.is_empty() {
        return Ok(());
    }
    let mut got = 0;
    net::wait_slices(expiration, cancel, |slice| {
        stream.set_read_timeout(Some(slice))?;
        match stream.read(&mut buf[got..])? {
            0 => Err(io::ErrorKind::UnexpectedEof.into()),
            n => {
                got += n;
                Ok((got == buf.len()).then_some(()))
            }
        }
    })
    .map_err(|e| match e {
        WaitError::Io(e) if e.kind() == io::ErrorKind::UnexpectedEof => TransportError::Eof,
        other => waited(other),
    })
}

// ------------------------------------------------------------------ DoH

fn doh_exchange(
    url: &str,
    bytes: Vec<u8>,
    query: &Message,
    timeout: Duration,
    ceiling: Instant,
    cancel: &CancelToken,
    allow_http: bool,
) -> Result<Message, TransportError> {
    let url = url.to_string();
    let total = ceiling.saturating_duration_since(Instant::now());
    let body = net::run_sliced(ceiling, cancel, move || {
        doh_request(&url, &bytes, timeout, total, allow_http)
    })
    .map_err(waited)??;
    let reply = parse_message(&body).map_err(|wire::FormError| TransportError::FormError)?;
    if !is_response(query, &reply.metadata, &reply.queries) {
        return Err(TransportError::FormError);
    }
    Ok(reply)
}

/// One blocking POST, shaped like dnspython's `https()` request: headers
/// `accept` and `content-type: application/dns-message` plus the length;
/// no redirects and no proxy from the environment (httpx2 ignores both with
/// dnspython's custom transport).
fn doh_request(
    url: &str,
    bytes: &[u8],
    timeout: Duration,
    total: Duration,
    allow_http: bool,
) -> Result<Vec<u8>, TransportError> {
    let config = ureq::Agent::config_builder()
        .https_only(!allow_http)
        .proxy(None)
        .http_status_as_error(false)
        .max_redirects(0)
        .max_redirects_will_error(false)
        .timeout_global(Some(total))
        .timeout_resolve(Some(timeout))
        .timeout_connect(Some(timeout))
        .timeout_per_read(Some(timeout))
        .timeout_per_write(Some(timeout))
        .build();
    let agent = ureq::Agent::new_with_config(config);
    let mut response = agent
        .post(url)
        .header("accept", DNS_MESSAGE)
        .header("content-type", DNS_MESSAGE)
        .send(bytes)
        .map_err(http_error)?;
    let status = response.status().as_u16();
    if !(200..=299).contains(&status) {
        return Err(TransportError::Http(status));
    }
    response
        .body_mut()
        .with_config()
        .limit(MAX_WIRE as u64)
        .read_to_vec()
        .map_err(http_error)
}

fn http_error(e: ureq::Error) -> TransportError {
    match e {
        ureq::Error::Timeout(_) => TransportError::Timeout,
        ureq::Error::Io(e) if e.kind() == io::ErrorKind::TimedOut => TransportError::Timeout,
        ureq::Error::StatusCode(status) => TransportError::Http(status),
        // A body over 65535 bytes cannot be one DNS message.
        ureq::Error::BodyExceedsLimit(_) => TransportError::FormError,
        _ => TransportError::Http(0),
    }
}
