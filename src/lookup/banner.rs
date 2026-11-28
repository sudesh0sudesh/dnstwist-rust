use std::io::{BufReader, ErrorKind, Read, Result as IoResult, Write};
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::time::{Duration, Instant};
use ureq::config::Config;
use ureq::http::Uri;
use ureq::unversioned::{
    resolver::{ResolvedSocketAddrs, Resolver},
    transport::{DefaultConnector, NextTimeout},
};

use serde::Serialize;

const TIMEOUT: Duration = Duration::from_secs(5);
const GREETING_LIMIT: usize = 512;

#[derive(serde::Deserialize, Serialize)]
#[serde(rename_all = "snake_case", tag = "status")]
pub(super) enum Banner {
    Response {
        code: u16,
        #[serde(skip_serializing_if = "Option::is_none")]
        address: Option<IpAddr>,
        #[serde(skip_serializing_if = "Option::is_none")]
        text: Option<String>,
    },
    NoPublicAddress,
    Unavailable,
}

impl Banner {
    pub(super) fn text(self, expected_code: Option<u16>) -> Option<String> {
        match self {
            Self::Response { text, code, .. }
                if expected_code.is_none_or(|expected| expected == code) =>
            {
                text
            }
            _ => None,
        }
    }
}

pub(super) fn http(config: Config, host: &str, address: Option<IpAddr>) -> Banner {
    let Some(address) = address else {
        return Banner::NoPublicAddress;
    };
    let agent = pinned_https(config, host, address);
    match agent.head(format!("https://{host}/")).call() {
        Ok(response) => Banner::Response {
            code: response.status().as_u16(),
            address: Some(address),
            text: response
                .headers()
                .get("server")
                .and_then(|server| server.to_str().ok())
                .and_then(clean_text),
        },
        Err(_) => Banner::Unavailable,
    }
}

pub(super) fn http_plain(
    config: Config,
    host: &str,
    address: IpAddr,
    useragent: Option<&str>,
) -> Banner {
    let resolver = PinnedHttp {
        host: host.to_owned(),
        address,
    };
    let agent = ureq::Agent::with_parts(config, DefaultConnector::default(), resolver);
    let mut request = agent.head(format!("http://{host}/"));
    if let Some(useragent) = useragent {
        request = request.header("user-agent", useragent);
    }
    match request.call() {
        Ok(response) => Banner::Response {
            code: response.status().as_u16(),
            address: Some(address),
            text: response
                .headers()
                .get("server")
                .and_then(|value| value.to_str().ok())
                .and_then(clean_text),
        },
        Err(_) => Banner::Unavailable,
    }
}

pub(super) fn fetch_page(
    config: Config,
    url: &url::Url,
    address: IpAddr,
    useragent: Option<&str>,
) -> Option<Vec<u8>> {
    let host = url.host_str()?;
    let mut request = if url.scheme() == "https" {
        ureq::Agent::with_parts(
            config,
            DefaultConnector::default(),
            PinnedHttps {
                host: host.to_owned(),
                address,
            },
        )
        .get(url.as_str())
    } else if url.scheme() == "http" {
        ureq::Agent::with_parts(
            config,
            DefaultConnector::default(),
            PinnedHttp {
                host: host.to_owned(),
                address,
            },
        )
        .get(url.as_str())
    } else {
        return None;
    };
    if let Some(useragent) = useragent {
        request = request.header("user-agent", useragent);
    }
    let mut response = request.call().ok()?;
    if response.status().as_u16() != 200 {
        return None;
    }
    crate::input::bounded(
        response.body_mut().as_reader(),
        crate::similarity::HTML_LIMIT,
        "web page",
    )
    .ok()
}

#[derive(Debug)]
struct PinnedHttp {
    host: String,
    address: IpAddr,
}

impl Resolver for PinnedHttp {
    fn resolve(
        &self,
        uri: &Uri,
        _config: &Config,
        _timeout: NextTimeout,
    ) -> Result<ResolvedSocketAddrs, ureq::Error> {
        if uri.scheme_str() != Some("http")
            || uri.host() != Some(self.host.as_str())
            || uri.port_u16().is_some_and(|port| port != 80)
        {
            return Err(ureq::Error::HostNotFound);
        }
        let mut addresses = self.empty();
        addresses.push(SocketAddr::new(self.address, 80));
        Ok(addresses)
    }
}

pub(super) fn pinned_https(config: Config, host: &str, address: IpAddr) -> ureq::Agent {
    let resolver = PinnedHttps {
        host: host.to_owned(),
        address,
    };
    ureq::Agent::with_parts(config, DefaultConnector::default(), resolver)
}

#[derive(Debug)]
struct PinnedHttps {
    host: String,
    address: IpAddr,
}

impl Resolver for PinnedHttps {
    fn resolve(
        &self,
        uri: &Uri,
        _config: &Config,
        _timeout: NextTimeout,
    ) -> Result<ResolvedSocketAddrs, ureq::Error> {
        if uri.scheme_str() != Some("https")
            || uri.host() != Some(self.host.as_str())
            || uri.port_u16().is_some_and(|port| port != 443)
        {
            return Err(ureq::Error::HostNotFound);
        }
        let mut addresses = self.empty();
        addresses.push(SocketAddr::new(self.address, 443));
        Ok(addresses)
    }
}

pub(super) fn is_public(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(ip) => {
            let [a, b, c, _] = ip.octets();
            a != 0
                && a < 224
                && !ip.is_private()
                && !ip.is_loopback()
                && !ip.is_link_local()
                && !ip.is_documentation()
                && !matches!(
                    (a, b, c),
                    (100, 64..=127, _) | (192, 0, 0) | (192, 88, 99) | (198, 18..=19, _)
                )
        }
        IpAddr::V6(ip) => {
            let [a, b, ..] = ip.segments();
            (0x2000..0x4000).contains(&a)
                && !matches!(a, 0x2002 | 0x3fff)
                && !(a == 0x2001 && (b < 0x200 || b == 0xdb8))
        }
    }
}

pub(super) fn smtp(address: Option<IpAddr>) -> Banner {
    let Some(address) = address else {
        return Banner::NoPublicAddress;
    };
    smtp_greeting(address).unwrap_or(Banner::Unavailable)
}

pub(super) fn accepts_recipient(address: IpAddr, original: &str, candidate: &str) -> bool {
    let Ok(stream) = SmtpConnection::connect(address) else {
        return false;
    };
    smtp_exchange(stream, original, candidate)
}

fn smtp_exchange(stream: impl Read + Write, original: &str, candidate: &str) -> bool {
    let mut reader = BufReader::new(stream);
    if smtp_reply(&mut reader) != Some(220) {
        return false;
    }
    for command in [
        format!("EHLO {original}\r\n"),
        format!("MAIL FROM:<randombob1986@{original}>\r\n"),
        format!("RCPT TO:<randomalice1986@{candidate}>\r\n"),
    ] {
        if reader.get_mut().write_all(command.as_bytes()).is_err()
            || !smtp_reply(&mut reader).is_some_and(|code| (200..300).contains(&code))
        {
            return false;
        }
    }
    true
}

fn smtp_reply(reader: &mut impl std::io::BufRead) -> Option<u16> {
    use std::io::{BufRead, Read};
    for _ in 0..16 {
        let mut line = Vec::new();
        let size = reader.take(513).read_until(b'\n', &mut line).ok()?;
        if size == 0 || size > 512 || line.last() != Some(&b'\n') {
            return None;
        }
        let code = std::str::from_utf8(line.get(..3)?).ok()?.parse().ok()?;
        match line.get(3) {
            Some(b' ') => return Some(code),
            Some(b'-') => continue,
            _ => return None,
        }
    }
    None
}

struct SmtpConnection {
    stream: TcpStream,
    deadline: Instant,
}

impl SmtpConnection {
    fn connect(address: IpAddr) -> IoResult<Self> {
        let deadline = Instant::now() + TIMEOUT;
        let stream = TcpStream::connect_timeout(&SocketAddr::new(address, 25), TIMEOUT)?;
        Ok(Self { stream, deadline })
    }

    fn remaining(&self) -> IoResult<Duration> {
        let remaining = self.deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(ErrorKind::TimedOut.into());
        }
        Ok(remaining)
    }
}

impl Read for SmtpConnection {
    fn read(&mut self, buffer: &mut [u8]) -> IoResult<usize> {
        self.stream.set_read_timeout(Some(self.remaining()?))?;
        self.stream.read(buffer)
    }
}

impl Write for SmtpConnection {
    fn write(&mut self, buffer: &[u8]) -> IoResult<usize> {
        self.stream.set_write_timeout(Some(self.remaining()?))?;
        self.stream.write(buffer)
    }

    fn flush(&mut self) -> IoResult<()> {
        self.stream.flush()
    }
}

fn smtp_greeting(address: IpAddr) -> IoResult<Banner> {
    let mut stream = SmtpConnection::connect(address)?;
    let greeting = read_greeting(|buffer| stream.read(buffer))?;
    Ok(match greeting {
        Banner::Response { code, text, .. } => Banner::Response {
            code,
            text,
            address: Some(address),
        },
        other => other,
    })
}

fn read_greeting(mut read: impl FnMut(&mut [u8]) -> IoResult<usize>) -> IoResult<Banner> {
    let mut greeting = [0; GREETING_LIMIT];
    let mut length = 0;
    while length < greeting.len() {
        let count = read(&mut greeting[length..])?;
        if count == 0 {
            break;
        }
        length += count;
        if let Some(end) = greeting[..length].iter().position(|&byte| byte == b'\n') {
            return Ok(parse_greeting(&greeting[..end]));
        }
    }
    Ok(Banner::Unavailable)
}

fn parse_greeting(line: &[u8]) -> Banner {
    let Ok(line) = std::str::from_utf8(line) else {
        return Banner::Unavailable;
    };
    let line = line.trim_end_matches('\r');
    let Some(code) = line.get(..3).and_then(|code| code.parse::<u16>().ok()) else {
        return Banner::Unavailable;
    };
    let text = match line.as_bytes().get(3) {
        None => None,
        Some(b' ' | b'-') => clean_text(&line[4..]),
        _ => return Banner::Unavailable,
    };
    if !(200..600).contains(&code) {
        return Banner::Unavailable;
    }
    Banner::Response {
        code,
        text,
        address: None,
    }
}

fn clean_text(value: &str) -> Option<String> {
    let value = value.trim();
    (!value.is_empty() && !value.contains(char::is_control))
        .then(|| value.chars().take(GREETING_LIMIT).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn banner_targets_exclude_local_and_special_addresses() {
        for input in [
            "127.0.0.1",
            "10.0.0.1",
            "100.64.0.1",
            "169.254.169.254",
            "192.0.2.1",
            "::1",
            "::ffff:8.8.8.8",
            "fc00::1",
            "2001:db8::1",
        ] {
            assert!(!is_public(input.parse().unwrap()), "{input}");
        }
        assert!(is_public("8.8.8.8".parse().unwrap()));
        assert!(is_public("2001:4860::8888".parse().unwrap()));
    }

    #[test]
    fn smtp_reads_one_bounded_greeting() {
        let mut input = std::io::Cursor::new(b"220-mail.example.test ready\r\n220 next\r\n");
        let result = read_greeting(|buffer| input.read(buffer)).unwrap();
        assert!(
            matches!(result, Banner::Response { code: 220, text: Some(text), .. } if text == "mail.example.test ready")
        );
        assert!(matches!(parse_greeting(b"not smtp"), Banner::Unavailable));
        let mut input = std::io::repeat(b'x');
        assert!(matches!(
            read_greeting(|buffer| input.read(buffer)).unwrap(),
            Banner::Unavailable
        ));
    }

    #[test]
    fn smtp_probe_requires_a_successful_recipient_reply() {
        let mut replies = std::io::Cursor::new(
            b"220 ready\r\n250-hello\r\n250 done\r\n250 sender\r\n250 accepted\r\n",
        );
        assert_eq!(smtp_reply(&mut replies), Some(220));
        assert_eq!(smtp_reply(&mut replies), Some(250));
        assert_eq!(smtp_reply(&mut replies), Some(250));
        assert_eq!(smtp_reply(&mut replies), Some(250));
        let mut rejected = std::io::Cursor::new(b"550 rejected\r\n");
        assert_eq!(smtp_reply(&mut rejected), Some(550));
        let mut oversized = std::io::Cursor::new(vec![b'x'; 600]);
        assert_eq!(smtp_reply(&mut oversized), None);
    }
}
