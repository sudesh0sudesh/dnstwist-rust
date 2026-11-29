//! The connection under the HTTP client: plain TCP or rustls over it, read
//! through a buffer the way `sock.makefile("rb")` reads.
//!
//! Every socket operation has the per-operation `timeout` (Python's socket
//! timeout), nothing outlasts the request's ceiling (deviation 4), and the
//! waits are cut into slices that check the cancel token.

use super::super::CancelToken;
use super::super::net::{WaitError, deadline_after, wait_slices};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, ClientConnection, DigitallySignedStruct, SignatureScheme, StreamOwned};
use std::io::{self, Read, Write};
use std::net::TcpStream;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

/// `io.DEFAULT_BUFFER_SIZE`, the read size of `makefile("rb")`.
const BUFFER: usize = 8192;

/// How an operation on the connection failed.
#[derive(Debug)]
pub(super) enum IoFail {
    /// The per-operation timeout or the ceiling passed: `timed out`.
    Timeout,
    /// The token was cancelled.
    Cancelled,
    /// The socket or TLS layer failed.
    Io(io::Error),
}

impl From<WaitError> for IoFail {
    fn from(e: WaitError) -> IoFail {
        match e {
            WaitError::Timeout => IoFail::Timeout,
            WaitError::Cancelled => IoFail::Cancelled,
            WaitError::Io(e) => IoFail::Io(e),
        }
    }
}

enum Stream {
    Plain(TcpStream),
    Tls(Box<StreamOwned<ClientConnection, TcpStream>>),
}

/// A connection and its read buffer.
pub(super) struct Wire {
    stream: Stream,
    /// A handle on the same socket, to set its timeouts per slice.
    ctl: TcpStream,
    buf: Vec<u8>,
    pos: usize,
    timeout: Duration,
    ceiling: Instant,
    cancel: CancelToken,
}

impl Wire {
    /// A plain connection.
    pub(super) fn new(
        tcp: TcpStream,
        timeout: Duration,
        ceiling: Instant,
        cancel: &CancelToken,
    ) -> io::Result<Wire> {
        Ok(Wire {
            ctl: tcp.try_clone()?,
            stream: Stream::Plain(tcp),
            buf: Vec::new(),
            pos: 0,
            timeout,
            ceiling,
            cancel: cancel.clone(),
        })
    }

    /// The deadline of one socket operation starting now.
    fn op_deadline(&self) -> Instant {
        deadline_after(Instant::now(), self.timeout).min(self.ceiling)
    }

    /// Wraps the (plain) connection in TLS for `server_name` and completes
    /// the handshake, as `SSLContext.wrap_socket` does on connect. Bytes
    /// already buffered are dropped, as the `makefile` reader of a
    /// `CONNECT` response drops them.
    pub(super) fn start_tls(self, server_name: &str, verify: bool) -> Result<Wire, IoFail> {
        let Stream::Plain(tcp) = self.stream else {
            unreachable!("TLS is started once, on a plain connection");
        };
        // A host rustls cannot use as a server name fails here with
        // rustls's text (`<urlopen error invalid dns name>`), under
        // deviation 22's "TLS error text is rustls's"; Python would still
        // attempt the handshake.
        let name = ServerName::try_from(server_name.to_string())
            .map_err(|e| IoFail::Io(io::Error::new(io::ErrorKind::InvalidInput, e)))?;
        let conn = ClientConnection::new(client_config(verify), name)
            .map_err(|e| IoFail::Io(io::Error::new(io::ErrorKind::InvalidData, e)))?;
        let mut tls = Box::new(StreamOwned::new(conn, tcp));
        let deadline = deadline_after(Instant::now(), self.timeout).min(self.ceiling);
        let ctl = self.ctl;
        wait_slices(deadline, &self.cancel, |slice| {
            ctl.set_read_timeout(Some(slice))?;
            ctl.set_write_timeout(Some(slice))?;
            let StreamOwned { conn, sock } = &mut *tls;
            conn.complete_io(sock)?;
            Ok((!conn.is_handshaking()).then_some(()))
        })?;
        Ok(Wire {
            stream: Stream::Tls(tls),
            ctl,
            buf: Vec::new(),
            pos: 0,
            timeout: self.timeout,
            ceiling: self.ceiling,
            cancel: self.cancel,
        })
    }

    /// `sock.sendall(data)`: one deadline for the whole send.
    pub(super) fn send_all(&mut self, data: &[u8]) -> Result<(), IoFail> {
        let deadline = self.op_deadline();
        let (ctl, stream) = (&self.ctl, &mut self.stream);
        let mut sent = 0;
        wait_slices(deadline, &self.cancel, |slice| {
            ctl.set_write_timeout(Some(slice))?;
            while sent < data.len() {
                let n = match stream {
                    Stream::Plain(s) => s.write(&data[sent..])?,
                    Stream::Tls(s) => s.write(&data[sent..])?,
                };
                if n == 0 {
                    return Err(io::ErrorKind::WriteZero.into());
                }
                sent += n;
            }
            if let Stream::Tls(s) = stream {
                s.flush()?;
            }
            Ok(Some(()))
        })?;
        Ok(())
    }

    /// One `recv` into the buffer (when it is empty): the number of bytes
    /// read, 0 at EOF. A TCP close without TLS `close_notify` is EOF, as
    /// Python's `suppress_ragged_eofs` makes it.
    fn fill(&mut self) -> Result<usize, IoFail> {
        debug_assert!(self.pos >= self.buf.len());
        let deadline = self.op_deadline();
        let mut chunk = [0u8; BUFFER];
        let (ctl, stream) = (&self.ctl, &mut self.stream);
        let n = wait_slices(deadline, &self.cancel, |slice| {
            ctl.set_read_timeout(Some(slice))?;
            let read = match stream {
                Stream::Plain(s) => s.read(&mut chunk),
                Stream::Tls(s) => match s.read(&mut chunk) {
                    Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => Ok(0),
                    other => other,
                },
            };
            read.map(Some)
        })?;
        self.buf.clear();
        self.buf.extend_from_slice(&chunk[..n]);
        self.pos = 0;
        Ok(n)
    }

    /// `fp.readline(limit)`: up to and including the next `\n`, at most
    /// `limit` bytes, or what is left at EOF.
    pub(super) fn readline(&mut self, limit: usize) -> Result<Vec<u8>, IoFail> {
        let mut line = Vec::new();
        while line.len() < limit {
            if self.pos >= self.buf.len() && self.fill()? == 0 {
                break;
            }
            let avail = &self.buf[self.pos..];
            let want = (limit - line.len()).min(avail.len());
            let take = match avail[..want].iter().position(|&b| b == b'\n') {
                Some(i) => i + 1,
                None => want,
            };
            line.extend_from_slice(&avail[..take]);
            self.pos += take;
            if line.last() == Some(&b'\n') {
                break;
            }
        }
        Ok(line)
    }

    /// `fp.read(amt)`, appended to `out`: blocks until `amt` bytes or EOF.
    /// Stops early, with what it has, once `out` would exceed `cap`
    /// (the caller reports that). Returns the number of bytes appended.
    pub(super) fn read_into(
        &mut self,
        out: &mut Vec<u8>,
        amt: u64,
        cap: usize,
    ) -> Result<u64, IoFail> {
        let mut got = 0u64;
        while got < amt && out.len() <= cap {
            if self.pos >= self.buf.len() && self.fill()? == 0 {
                break;
            }
            let avail = &self.buf[self.pos..];
            let room = cap + 1 - out.len();
            let want = usize::try_from(amt - got)
                .unwrap_or(usize::MAX)
                .min(avail.len())
                .min(room);
            out.extend_from_slice(&avail[..want]);
            self.pos += want;
            got += want as u64;
        }
        Ok(got)
    }
}

/// The client configurations: verified against the Mozilla roots
/// (`webpki-roots`), or not verified at all (`_create_unverified_context`);
/// TLS 1.2 and 1.3, no ALPN (urllib passes a context, so `http.client`
/// sets none), and no session resumption (each request is on its own, as
/// Python's are).
fn client_config(verify: bool) -> Arc<ClientConfig> {
    static VERIFIED: OnceLock<Arc<ClientConfig>> = OnceLock::new();
    static UNVERIFIED: OnceLock<Arc<ClientConfig>> = OnceLock::new();
    let cell = if verify { &VERIFIED } else { &UNVERIFIED };
    cell.get_or_init(|| {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let builder = ClientConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()
            .expect("ring supports the default versions");
        let mut config = if verify {
            let roots = rustls::RootCertStore {
                roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
            };
            builder.with_root_certificates(roots).with_no_client_auth()
        } else {
            builder
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(AnyCertificate(provider)))
                .with_no_client_auth()
        };
        config.resumption = rustls::client::Resumption::disabled();
        Arc::new(config)
    })
    .clone()
}

/// `CERT_NONE` without `check_hostname`: any certificate chain and name
/// are accepted; the handshake signatures are still checked, as OpenSSL
/// checks them.
#[derive(Debug)]
struct AnyCertificate(Arc<rustls::crypto::CryptoProvider>);

impl ServerCertVerifier for AnyCertificate {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}
