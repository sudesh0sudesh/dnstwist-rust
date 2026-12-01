//! The screenshot: [`Browser::screenshot`] is the viewport as a PNG;
//! [`Browser::settle_animations`] is the optional wait before it for the
//! page's animations to end (`ScanOptions::phash_settle_animations`).

use super::devtools::CALL_TIMEOUT;
use super::navigation::{NAVIGATING, is_gone_error, is_navigation_event, navigation_or_gone};
use super::{Browser, BrowserError, Wait, error};
use crate::scanner::CancelToken;
use crate::scanner::net;
use serde_json::{Value, json};
use std::thread;
use std::time::{Duration, Instant};

/// How long [`Browser::screenshot`] waits for Chrome's page handler to
/// follow a navigation into another renderer process.
const SCREENSHOT_SETTLE: Duration = Duration::from_secs(2);
/// The pause between those retries.
const SCREENSHOT_RETRY: Duration = Duration::from_millis(50);
/// The DevTools deadline of [`Browser::settle_animations`] (both of its
/// commands): a page whose main thread does not yield is captured anyway.
const ANIMATION_SETTLE_TIMEOUT: Duration = Duration::from_secs(2);
/// The isolated world [`Browser::settle_animations`] evaluates in: the
/// page's own `getAnimations`, `Promise`, timers and `requestAnimationFrame`
/// are not its.
const ANIMATION_SETTLE_WORLD: &str = "dnstwist-settle";
/// What [`Browser::settle_animations`] evaluates. Within a 1.5 s page
/// timer: while a running animation with a finite end can end before that
/// timer, wait for the last such end (and look again: one may start
/// another); then two animation frames, so the end state is painted. An
/// infinite animation, or one ending later, is not waited for. Any error
/// ends the wait at once.
const ANIMATION_SETTLE: &str = r#"new Promise(function (done) {
  var budget = 1500, start = performance.now(), over = false;
  function finish() { if (!over) { over = true; done(true); } }
  setTimeout(finish, budget);
  function frames() {
    requestAnimationFrame(function () { requestAnimationFrame(finish); });
  }
  function check() {
    if (over) return;
    var wait = 0;
    try {
      var left = budget - (performance.now() - start);
      var all = document.getAnimations();
      for (var i = 0; i < all.length; i++) {
        var a = all[i];
        if (a.playState !== 'running' || !a.effect) continue;
        var t = a.effect.getComputedTiming();
        var rate = Math.abs(a.playbackRate);
        if (!rate) continue;
        var at = t.localTime == null ? 0 : t.localTime;
        var rest = (a.playbackRate > 0 ? t.endTime - at : at) / rate;
        if (isFinite(rest) && rest <= left && rest > wait) wait = rest;
      }
    } catch (e) { finish(); return; }
    if (wait > 0) setTimeout(check, Math.ceil(wait) + 1); else frames();
  }
  check();
})"#;
/// `Page.captureScreenshot`'s error while the page handler still points at
/// the previous renderer process.
const NOT_ATTACHED: &str = "Not attached to an active page";

impl Browser {
    /// The animation settle wait (`ScanOptions::phash_settle_animations`,
    /// deviation 23): waits, at most 2 s, until the page's running finite
    /// animations that can end within 1.5 s have ended, then two animation
    /// frames ([`ANIMATION_SETTLE`], evaluated in an isolated world of the
    /// main frame). A page that does not answer in time, a script error,
    /// or a navigation of the page ends the wait without an error: the
    /// screenshot is taken anyway. Fails only when `cancel` is cancelled
    /// or the page is gone.
    pub fn settle_animations(&mut self, cancel: &CancelToken) -> Result<(), BrowserError> {
        let deadline = Instant::now() + ANIMATION_SETTLE_TIMEOUT;
        let frame = self
            .main_frame
            .clone()
            .unwrap_or_else(|| self.target.clone());
        let session = std::mem::take(&mut self.session);
        let world = self.request_or(
            "Page.createIsolatedWorld",
            json!({"frameId": frame, "worldName": ANIMATION_SETTLE_WORLD}),
            Some(&session),
            deadline,
            cancel,
            |st| navigation_or_gone(st, &frame),
        );
        let result = world.and_then(|world| match world["executionContextId"].as_i64() {
            Some(context) => self.request_or(
                "Runtime.evaluate",
                json!({
                    "expression": ANIMATION_SETTLE,
                    "contextId": context,
                    "awaitPromise": true,
                    "returnByValue": true,
                }),
                Some(&session),
                deadline,
                cancel,
                |st| navigation_or_gone(st, &frame),
            ),
            None => Ok(Value::Null),
        });
        self.session = session;
        match result {
            Err(Wait::Failed(e)) if cancel.is_cancelled() || is_gone_error(&e) => Err(e),
            Err(Wait::Timeout) if cancel.is_cancelled() => Err(error("cancelled")),
            _ => Ok(()),
        }
    }

    /// A PNG screenshot of the page's viewport (`Page.captureScreenshot`).
    ///
    /// Right after a navigation that moved the page into another renderer
    /// process (one after a Chrome error page, say), Chrome may answer
    /// `Not attached to an active page` for a moment, though the load
    /// has fired (ruling R19). And a capture still pending when the page
    /// navigates is never answered at all. Either way the command is sent
    /// again, every 50 ms for up to 2 s, a pending capture being given up
    /// as soon as a navigation event of the page arrives.
    pub fn screenshot(&mut self, cancel: &CancelToken) -> Result<Vec<u8>, BrowserError> {
        use base64::Engine as _;
        let settle = Instant::now() + SCREENSHOT_SETTLE;
        let r = loop {
            // Navigation events from before the capture are of no use.
            self.inbox.lock().drop_events(is_navigation_event);
            let deadline = Instant::now() + CALL_TIMEOUT;
            let target = self
                .main_frame
                .clone()
                .unwrap_or_else(|| self.target.clone());
            let session = std::mem::take(&mut self.session);
            let result = self.request_or(
                "Page.captureScreenshot",
                json!({"format": "png"}),
                Some(&session),
                deadline,
                cancel,
                |st| navigation_or_gone(st, &target),
            );
            self.session = session;
            let result = result.map_err(|e| match e {
                Wait::Timeout => error("Page.captureScreenshot: timed out"),
                Wait::Failed(e) => e,
            });
            match result {
                Err(e)
                    if (e.0.ends_with(NOT_ATTACHED) || e.0 == NAVIGATING)
                        && Instant::now() < settle =>
                {
                    let pause = Instant::now() + SCREENSHOT_RETRY;
                    let waited = net::wait_slices(pause, cancel, |slice| {
                        thread::sleep(slice);
                        Ok(None::<()>)
                    });
                    if let Err(net::WaitError::Cancelled) = waited {
                        return Err(error("cancelled"));
                    }
                }
                Err(e) if e.0 == NAVIGATING => {
                    return Err(error("Page.captureScreenshot: the page kept navigating"));
                }
                other => break other?,
            }
        };
        let data = r["data"]
            .as_str()
            .ok_or_else(|| error("Page.captureScreenshot: no data"))?;
        base64::engine::general_purpose::STANDARD
            .decode(data)
            .map_err(|e| error(format!("Page.captureScreenshot: {e}")))
    }
}
