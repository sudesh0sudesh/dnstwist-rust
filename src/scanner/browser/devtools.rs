//! Commands over the DevTools pipe. [`Browser::call`] sends its commands
//! to the attached page session; every wait is sliced at 100 ms against
//! the cancel token, and a closed pipe (Chrome exited) fails the call at
//! once.
//!
//! Writing to a pipe whose reader has exited raises `SIGPIPE`; Rust
//! programs ignore it (the standard runtime sets it to `SIG_IGN`), and the
//! write then fails with `EPIPE`.

use super::inbox::InboxState;
use super::{Browser, BrowserError, Wait, error};
use crate::scanner::CancelToken;
use crate::scanner::net::SLICE;
use serde_json::{Value, json};
use std::io::{self, Write};
use std::thread;
use std::time::{Duration, Instant};

/// The bound on one [`Browser::call`].
pub(super) const CALL_TIMEOUT: Duration = Duration::from_secs(30);
/// How long [`Browser::is_alive`] waits for Chrome to answer.
const ALIVE_TIMEOUT: Duration = Duration::from_secs(2);

impl Browser {
    /// Sends a command to the page session and waits for its result
    /// (at most 30 s). A DevTools error reply is `<method>: <message>`.
    pub fn call(
        &mut self,
        method: &str,
        params: Value,
        cancel: &CancelToken,
    ) -> Result<Value, BrowserError> {
        let deadline = Instant::now() + CALL_TIMEOUT;
        self.call_until(method, params, deadline, cancel)
    }

    /// [`call`](Self::call) with its own deadline.
    pub(crate) fn call_until(
        &mut self,
        method: &str,
        params: Value,
        deadline: Instant,
        cancel: &CancelToken,
    ) -> Result<Value, BrowserError> {
        let session = std::mem::take(&mut self.session);
        let result = self.send(method, params, Some(&session), deadline, cancel);
        self.session = session;
        result
    }

    /// Sends a browser-level command (no session), at most 30 s.
    pub fn call_browser(
        &mut self,
        method: &str,
        params: Value,
        cancel: &CancelToken,
    ) -> Result<Value, BrowserError> {
        let deadline = Instant::now() + CALL_TIMEOUT;
        self.send(method, params, None, deadline, cancel)
    }

    /// Whether Chrome still answers (a browser-level command within 2 s).
    pub fn is_alive(&mut self) -> bool {
        self.is_alive_unless(&CancelToken::new())
    }

    /// [`is_alive`](Self::is_alive), cut short by `cancel`: once it fires
    /// the answer is `false` within one slice.
    pub(crate) fn is_alive_unless(&mut self, cancel: &CancelToken) -> bool {
        if self.inbox.lock().closed.is_some() {
            return false;
        }
        let deadline = Instant::now() + ALIVE_TIMEOUT;
        self.send("Browser.getVersion", json!({}), None, deadline, cancel)
            .is_ok()
    }

    /// Sends one command (to `session`, or to the browser) and waits for
    /// its reply.
    pub(super) fn send(
        &mut self,
        method: &str,
        params: Value,
        session: Option<&str>,
        deadline: Instant,
        cancel: &CancelToken,
    ) -> Result<Value, BrowserError> {
        self.request(method, params, session, deadline, cancel)
            .map_err(|e| match e {
                Wait::Timeout => error(format!("{method}: timed out")),
                Wait::Failed(e) => e,
            })
    }

    /// [`send`](Self::send), telling a timeout apart.
    fn request(
        &mut self,
        method: &str,
        params: Value,
        session: Option<&str>,
        deadline: Instant,
        cancel: &CancelToken,
    ) -> Result<Value, Wait> {
        self.request_or(method, params, session, deadline, cancel, |_| None)
    }

    /// [`request`](Self::request), failing early with what `abort` finds
    /// in the inbox while the reply is awaited.
    pub(super) fn request_or(
        &mut self,
        method: &str,
        params: Value,
        session: Option<&str>,
        deadline: Instant,
        cancel: &CancelToken,
        mut abort: impl FnMut(&mut InboxState) -> Option<BrowserError>,
    ) -> Result<Value, Wait> {
        self.next_id += 1;
        let id = self.next_id;
        let mut message = json!({"id": id, "method": method, "params": params});
        if let Some(session) = session {
            message["sessionId"] = Value::from(session);
        }
        let mut bytes =
            serde_json::to_vec(&message).map_err(|e| Wait::Failed(error(e.to_string())))?;
        bytes.push(0);
        {
            let mut st = self.inbox.lock();
            if let Some(why) = &st.closed {
                return Err(Wait::Failed(error(why.clone())));
            }
            st.pending.insert(id);
        }
        let result = self
            .write(&bytes, deadline, cancel)
            .and_then(|()| {
                self.wait_for(deadline, cancel, |st| match st.replies.remove(&id) {
                    Some(reply) => Some(Ok(reply)),
                    None => abort(st).map(Err),
                })
            })
            .and_then(|r| r.map_err(Wait::Failed));
        {
            // A reply that arrived after the wait gave up must not linger.
            let mut st = self.inbox.lock();
            st.pending.remove(&id);
            st.replies.remove(&id);
        }
        let reply = result?;
        if let Some(err) = reply.get("error") {
            let text = err["message"].as_str().unwrap_or("unknown error");
            return Err(Wait::Failed(error(format!("{method}: {text}"))));
        }
        Ok(reply.get("result").cloned().unwrap_or(Value::Null))
    }

    /// Writes `bytes` to the non-blocking command pipe, in slices.
    fn write(
        &mut self,
        mut bytes: &[u8],
        deadline: Instant,
        cancel: &CancelToken,
    ) -> Result<(), Wait> {
        while !bytes.is_empty() {
            self.check(deadline, cancel)?;
            match self.commands.write(bytes) {
                Ok(0) => return Err(Wait::Failed(error("browser exited"))),
                Ok(n) => bytes = &bytes[n..],
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(e) if e.kind() == io::ErrorKind::BrokenPipe => {
                    return Err(Wait::Failed(error("browser exited")));
                }
                Err(e) => return Err(Wait::Failed(error(format!("DevTools pipe: {e}")))),
            }
        }
        Ok(())
    }

    /// Fails with the cancel, the deadline or the closed pipe, if any.
    pub(super) fn check(&self, deadline: Instant, cancel: &CancelToken) -> Result<(), Wait> {
        if cancel.is_cancelled() {
            return Err(Wait::Failed(error("cancelled")));
        }
        if let Some(why) = &self.inbox.lock().closed {
            return Err(Wait::Failed(error(why.clone())));
        }
        if Instant::now() >= deadline {
            return Err(Wait::Timeout);
        }
        Ok(())
    }

    /// Waits, in slices of at most 100 ms, until `take` yields a value from
    /// the inbox. The closed pipe fails it once `take` has nothing left.
    pub(crate) fn wait_for<T>(
        &self,
        deadline: Instant,
        cancel: &CancelToken,
        mut take: impl FnMut(&mut InboxState) -> Option<T>,
    ) -> Result<T, Wait> {
        let mut st = self.inbox.lock();
        loop {
            if let Some(value) = take(&mut st) {
                return Ok(value);
            }
            if cancel.is_cancelled() {
                return Err(Wait::Failed(error("cancelled")));
            }
            if let Some(why) = &st.closed {
                return Err(Wait::Failed(error(why.clone())));
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(Wait::Timeout);
            }
            st = self
                .inbox
                .cond
                .wait_timeout(st, remaining.min(SLICE))
                .unwrap_or_else(|e| e.into_inner())
                .0;
        }
    }

    /// Sleeps up to `d`, in slices, failing on cancel, deadline or exit.
    pub(super) fn sleep(
        &self,
        d: Duration,
        deadline: Instant,
        cancel: &CancelToken,
    ) -> Result<(), BrowserError> {
        let until = Instant::now() + d;
        loop {
            self.check(deadline, cancel).map_err(|e| match e {
                Wait::Timeout => error("Chrome did not start in time"),
                Wait::Failed(e) => e,
            })?;
            let left = until.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Ok(());
            }
            thread::sleep(left.min(SLICE));
        }
    }
}
