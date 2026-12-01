//! Per-connection plumbing for the guard proxy: reads and writes in
//! slices that check the idle limit and the stop token, connecting to a
//! target, and a socket with its unread bytes ([`Peer`]).

use super::Shared;
use super::accept::FULL_IDLE;
use super::parse::{Body, ReplyKind, chunk_size, head_end, is_blank, reply_kind};
use crate::scanner::net::{SLICE, connect_host_cleared, deadline_after};
use crate::scanner::refusals::Ticket;
use std::io::{self, Read, Write};
use std::net::TcpStream;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

/// The relay buffer.
pub(super) const COPY: usize = 16 * 1024;

/// The connection is over (EOF where more was needed, an error, a
/// malformed message, the idle limit or the stop).
#[derive(Debug)]
pub(super) struct Closed;

/// One client connection's context.
pub(super) struct Ctx<'a> {
    pub(super) shared: &'a Shared,
    pub(super) start: Instant,
    /// Milliseconds from `start` to the last byte moved either way.
    pub(super) last: AtomicU64,
}

impl Ctx<'_> {
    fn now_ms(&self) -> u64 {
        u64::try_from(self.start.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    fn touch(&self) {
        self.last.store(self.now_ms(), Ordering::Relaxed);
    }

    fn alive(&self) -> bool {
        let idle = self
            .now_ms()
            .saturating_sub(self.last.load(Ordering::Relaxed));
        let mut limit = self.shared.limits.idle;
        if self.shared.full.load(Ordering::Relaxed) {
            limit = limit.min(FULL_IDLE);
        }
        !self.shared.stop.is_cancelled() && u128::from(idle) < limit.as_millis()
    }

    /// One read, in slices; `Ok(0)` at EOF.
    pub(super) fn read(&self, mut stream: &TcpStream, buf: &mut [u8]) -> Result<usize, Closed> {
        loop {
            if !self.alive() {
                return Err(Closed);
            }
            match stream.read(buf) {
                Ok(n) => {
                    if n > 0 {
                        self.touch();
                    }
                    return Ok(n);
                }
                Err(e) if is_slice_end(&e) => {}
                Err(_) => return Err(Closed),
            }
        }
    }

    pub(super) fn write(&self, mut stream: &TcpStream, mut data: &[u8]) -> Result<(), Closed> {
        while !data.is_empty() {
            if !self.alive() {
                return Err(Closed);
            }
            match stream.write(data) {
                Ok(0) => return Err(Closed),
                Ok(n) => {
                    data = &data[n..];
                    self.touch();
                }
                Err(e) if is_slice_end(&e) => {}
                Err(_) => return Err(Closed),
            }
        }
        Ok(())
    }

    /// `net::connect_host` with the guard's timeout and stop token;
    /// `ticket` is cleared once the guard's policy let the host through
    /// (before the connect itself).
    pub(super) fn connect(
        &self,
        host: &str,
        port: i64,
        guarded: bool,
        ticket: &mut Ticket<'_>,
    ) -> Result<Arc<TcpStream>, Closed> {
        let timeout = self.shared.timeout;
        let ceiling = deadline_after(Instant::now(), timeout);
        let stream = connect_host_cleared(
            host,
            port,
            guarded,
            timeout,
            ceiling,
            &self.shared.hooks,
            &self.shared.stop,
            || ticket.clear(),
        )
        .map_err(|_| Closed)?;
        prepare(&stream)?;
        self.touch();
        Ok(Arc::new(stream))
    }
}

fn is_slice_end(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut | io::ErrorKind::Interrupted
    )
}

/// Blocking with slice timeouts, so that every wait checks the stop.
pub(super) fn prepare(stream: &TcpStream) -> Result<(), Closed> {
    stream.set_nonblocking(false).map_err(|_| Closed)?;
    stream.set_read_timeout(Some(SLICE)).map_err(|_| Closed)?;
    stream.set_write_timeout(Some(SLICE)).map_err(|_| Closed)?;
    let _ = stream.set_nodelay(true);
    Ok(())
}

/// A socket and the bytes read from it but not used yet.
pub(super) struct Peer {
    pub(super) stream: Arc<TcpStream>,
    pub(super) buf: Vec<u8>,
}

impl Peer {
    pub(super) fn new(stream: Arc<TcpStream>) -> Peer {
        Peer {
            stream,
            buf: Vec::new(),
        }
    }

    /// Reads more into `buf`; false at EOF.
    fn fill(&mut self, cx: &Ctx<'_>) -> Result<bool, Closed> {
        let mut chunk = [0u8; COPY];
        let n = cx.read(&self.stream, &mut chunk)?;
        self.buf.extend_from_slice(&chunk[..n]);
        Ok(n > 0)
    }

    /// A message head, through its blank line, of at most `max` bytes.
    /// `None` at EOF before any byte of it.
    pub(super) fn head(&mut self, cx: &Ctx<'_>, max: usize) -> Result<Option<Vec<u8>>, Closed> {
        let mut from = 0;
        loop {
            if let Some(end) = head_end(&self.buf, from) {
                if end > max {
                    return Err(Closed);
                }
                return Ok(Some(self.buf.drain(..end).collect()));
            }
            if self.buf.len() >= max {
                return Err(Closed);
            }
            from = self.buf.len().saturating_sub(2);
            if !self.fill(cx)? {
                return if self.buf.is_empty() {
                    Ok(None)
                } else {
                    Err(Closed)
                };
            }
        }
    }

    /// What the reply starting in `buf` is (`reply_kind`), reading as
    /// much as that takes (at most 8 bytes).
    pub(super) fn classify_reply(&mut self, cx: &Ctx<'_>) -> Result<ReplyKind, Closed> {
        loop {
            if let Some(kind) = reply_kind(&self.buf, false) {
                return Ok(kind);
            }
            if !self.fill(cx)? {
                return Ok(reply_kind(&self.buf, true).unwrap_or(ReplyKind::NotHttp));
            }
        }
    }

    /// One line, through its `\n`, of at most `max` bytes.
    fn line(&mut self, cx: &Ctx<'_>, max: usize) -> Result<Vec<u8>, Closed> {
        let mut from = 0;
        loop {
            if let Some(i) = self.buf[from..].iter().position(|&b| b == b'\n') {
                let end = from + i + 1;
                if end > max {
                    return Err(Closed);
                }
                return Ok(self.buf.drain(..end).collect());
            }
            if self.buf.len() >= max {
                return Err(Closed);
            }
            from = self.buf.len();
            if !self.fill(cx)? {
                return Err(Closed);
            }
        }
    }

    /// Relays exactly `n` bytes to `dst`.
    fn copy_exact(&mut self, cx: &Ctx<'_>, mut n: u64, dst: &TcpStream) -> Result<(), Closed> {
        while n > 0 {
            if self.buf.is_empty() && !self.fill(cx)? {
                return Err(Closed);
            }
            let k = self.buf.len().min(usize::try_from(n).unwrap_or(usize::MAX));
            cx.write(dst, &self.buf[..k])?;
            self.buf.drain(..k);
            n -= k as u64;
        }
        Ok(())
    }

    /// Relays everything up to EOF to `dst`.
    pub(super) fn copy_to_end(&mut self, cx: &Ctx<'_>, dst: &TcpStream) -> Result<(), Closed> {
        loop {
            if !self.buf.is_empty() {
                cx.write(dst, &self.buf)?;
                self.buf.clear();
            }
            if !self.fill(cx)? {
                return Ok(());
            }
        }
    }

    /// Relays a chunked body, verbatim, through its trailer section.
    fn copy_chunked(&mut self, cx: &Ctx<'_>, dst: &TcpStream) -> Result<(), Closed> {
        let max = cx.shared.limits.head;
        loop {
            let line = self.line(cx, max)?;
            let size = chunk_size(&line).ok_or(Closed)?;
            cx.write(dst, &line)?;
            if size == 0 {
                loop {
                    let line = self.line(cx, max)?;
                    cx.write(dst, &line)?;
                    if is_blank(&line) {
                        return Ok(());
                    }
                }
            }
            self.copy_exact(cx, size, dst)?;
            let end = self.line(cx, 2)?;
            if !is_blank(&end) {
                return Err(Closed);
            }
            cx.write(dst, &end)?;
        }
    }

    pub(super) fn copy_body(
        &mut self,
        cx: &Ctx<'_>,
        body: Body,
        dst: &TcpStream,
    ) -> Result<(), Closed> {
        match body {
            Body::Length(n) => self.copy_exact(cx, n, dst),
            Body::Chunked => self.copy_chunked(cx, dst),
            Body::ToClose => self.copy_to_end(cx, dst),
        }
    }
}
