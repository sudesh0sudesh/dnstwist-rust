//! Navigation: [`Browser::get`] waits for the `load` lifecycle event of the
//! loader its `Page.navigate` started ([`LoadWait`]), bounded by the
//! page-load timeout (see its docs).

use super::inbox::InboxState;
use super::{Browser, BrowserError, Wait, error};
use crate::scanner::CancelToken;
use crate::scanner::refusals::{Navigation, RefusalCheck, RefusalLog, url_host_key};
use serde_json::{Value, json};
use std::thread;
use std::time::{Duration, Instant};

/// The kept events that describe navigation; every other kept event means
/// the page is gone ([`page_gone`]).
pub(super) const NAVIGATION_EVENTS: &[&str] = &[
    LIFECYCLE_EVENT,
    SCHEDULED_NAVIGATION,
    CLEARED_SCHEDULED_NAVIGATION,
    REQUESTED_NAVIGATION,
    STARTED_NAVIGATING,
    STARTED_LOADING,
    STOPPED_LOADING,
];
pub(super) const LIFECYCLE_EVENT: &str = "Page.lifecycleEvent";
pub(super) const SCHEDULED_NAVIGATION: &str = "Page.frameScheduledNavigation";
pub(super) const CLEARED_SCHEDULED_NAVIGATION: &str = "Page.frameClearedScheduledNavigation";
pub(super) const REQUESTED_NAVIGATION: &str = "Page.frameRequestedNavigation";
pub(super) const STARTED_NAVIGATING: &str = "Page.frameStartedNavigating";
pub(super) const STARTED_LOADING: &str = "Page.frameStartedLoading";
pub(super) const STOPPED_LOADING: &str = "Page.frameStoppedLoading";
/// How long [`Browser::get`]'s check for a navigation started right after
/// the load may take (a page can stall the timer it waits on).
const SETTLE_CHECK_TIMEOUT: Duration = Duration::from_secs(1);
/// What [`Browser::get`]'s settle check evaluates: one round of the
/// page's task queue, so a navigation the `load` handlers or a 0 s meta
/// refresh start has been requested by the time it resolves. It runs only
/// on a loaded document: a wait ended at a commit returns without one.
const SETTLE_CHECK: &str = "new Promise(r => setTimeout(r, 0))";
/// The internal error that ends a wait because the page started to
/// navigate.
pub(super) const NAVIGATING: &str = "the page is navigating";
/// How many documents committed during load [`Browser::get`] follows
/// (Plan 3 ruling R18).
pub const MAX_FOLLOWS: usize = 8;
/// How long `Page.stopLoading` may take after a page-load timeout.
const STOP_TIMEOUT: Duration = Duration::from_secs(1);
/// The `Page.navigate` errors chromedriver 158 renders (it raises exactly
/// for net's connection and SSL codes, -100 to -199) that no refusal of
/// the guard can cause: each needs response bytes from a target the guard
/// let through, or comes from inside Chrome. Chrome commits its error
/// document, whose load [`Browser::get`] waits for. Measured (fix-plan
/// Task 1): an error status with an empty body, a reply that is not HTTP
/// (on a port other than the scheme's default), a redirect loop, a
/// redirect to `chrome://`, an invalid or doubled `Location`, two
/// different `Content-Length`s, and a port Chrome blocks.
const RENDERED_ERRORS: &[&str] = &[
    "net::ERR_HTTP_RESPONSE_CODE_FAILURE",
    "net::ERR_INVALID_HTTP_RESPONSE",
    "net::ERR_TOO_MANY_REDIRECTS",
    "net::ERR_UNSAFE_REDIRECT",
    "net::ERR_INVALID_REDIRECT",
    "net::ERR_RESPONSE_HEADERS_MULTIPLE_LOCATION",
    "net::ERR_RESPONSE_HEADERS_MULTIPLE_CONTENT_LENGTH",
    "net::ERR_UNSAFE_PORT",
];
/// The `Page.navigate` error when Chrome's HTTPS upgrade of an `http` URL
/// fails: Chrome commits a blank error document and never fetches the
/// `http` fallback; chromedriver renders it. A guard refusal of the
/// upgrade's `CONNECT` ends the same way, so through the guard it renders
/// only when the guard's refusal log clears it (`refusals`).
const BLOCKED_BY_CLIENT: &str = "net::ERR_BLOCKED_BY_CLIENT";
/// The `Page.navigate` error for a 204 or a download, which chromedriver
/// renders (no document is committed; the page shown stays).
const ABORTED: &str = "net::ERR_ABORTED";
/// How often `get` looks at the refusal log again while a request it
/// concerns is still undecided.
const REFUSAL_POLL: Duration = Duration::from_millis(20);

impl Browser {
    /// `WEBDRIVER_PAGELOAD_TIMEOUT`, for navigation.
    pub(crate) fn pageload_timeout(&self) -> Duration {
        self.pageload_timeout
    }

    /// The `errorText` (such as `net::ERR_TOO_MANY_REDIRECTS`) when the
    /// last [`get`](Self::get) succeeded on Chrome's error document, which
    /// is then what is shown (blank, or Chrome's error text); `None` after
    /// any other `get`, failed or not, and before the first.
    pub fn last_error_page(&self) -> Option<&str> {
        self.last_error_page.as_deref()
    }

    /// Navigates the page to `url` and waits for its load (upstream's
    /// `driver.get`, like chromedriver's `normal` page-load strategy).
    ///
    /// - `Page.navigate` failing (`errorText`, such as
    ///   `net::ERR_CONNECTION_REFUSED`) fails with that text, except for
    ///   errors chromedriver 158 renders (it raises exactly for net's
    ///   connection and SSL codes, -100 to -199; deviation 23). Three
    ///   lists, by name; any other text fails (closed):
    ///   - `RENDERED_ERRORS`, which no guard refusal can cause (an error
    ///     status with an empty body, a reply that is not HTTP, a
    ///     redirect loop, an unsafe or invalid redirect, a doubled
    ///     `Location` or `Content-Length`, an unsafe port): Chrome's
    ///     error document is waited for like any page;
    ///   - `net::ERR_BLOCKED_BY_CLIENT` (Chrome's HTTPS upgrade of an
    ///     `http` URL failed; Chrome commits a blank error document): the
    ///     same, except through the guard, where a refused upgrade ends
    ///     so too (deviation 21). There it renders only while the guard's
    ///     refusal log shows no refusal, since this navigation started,
    ///     of the URL's host, nor, once the error document has loaded, of
    ///     the host of the URL it shows (the last hop of a redirect
    ///     chain); a request for them still undecided is waited for up to
    ///     the page-load deadline, and a full log, an unparsable host or
    ///     a missing log fail it;
    ///   - `net::ERR_ABORTED` (a 204 or a download): it returns at once,
    ///     and the page shown stays.
    ///
    ///   A rendered error document is recorded in
    ///   [`last_error_page`](Self::last_error_page).
    ///
    ///   `net::ERR_EMPTY_RESPONSE` (rendered by chromedriver) still fails:
    ///   it is how the guard's refusals of plain `http` reach Chrome.
    ///   `net::ERR_TUNNEL_CONNECTION_FAILED` fails, as chromedriver
    ///   raises it.
    /// - A reply without a `loaderId` (a same-document navigation, such as
    ///   a `#fragment`) returns at once.
    /// - Otherwise it waits for the `Page.lifecycleEvent` named `load` of
    ///   that frame and loader. Every event from the moment `Page.navigate`
    ///   is sent is kept, since the new loader's events may come before the
    ///   reply, and they are read in arrival order.
    /// - A new document committed in that frame after the navigation (its
    ///   `init` with another loader: a script or meta-refresh redirect
    ///   during load) becomes the awaited loader (Plan 3 ruling R18;
    ///   deviation 23). Other events (an iframe's, or a previous
    ///   navigation's arriving late, which can never be an `init`) never
    ///   end the wait.
    /// - After the load, a settle check lets one round of the page's task
    ///   queue run (`setTimeout(0)` awaited, at most 1 s). A navigation of
    ///   the frame announced by then (an `onload` or 0 ms timer redirect,
    ///   a meta refresh after 0 s, which Chrome may start only after the
    ///   load) is waited for up to its commit, and the call returns there
    ///   with the new document still loading, as chromedriver 158's `get`
    ///   does (fix-plan Task 3); no settle check runs after that commit.
    ///   One scheduled later (a meta refresh after 1 s) is not waited for.
    ///   A navigation that never commits (a 204) ends when its loading
    ///   stops, and a settle check follows it. At most [`MAX_FOLLOWS`]
    ///   navigations are followed in all (see `LoadWait`).
    /// - The whole call, the first call's `Page.enable` and
    ///   `Page.setLifecycleEventsEnabled` included, is bounded by
    ///   `pageload_timeout`: past it, the load is stopped
    ///   (`Page.stopLoading`) and the call fails with
    ///   `page load timed out after <s> s`.
    /// - A crashed or detached page fails it at once, also while waiting
    ///   for the navigate reply. A crash queued before the call (an
    ///   earlier page's renderer) is dropped: navigating starts a new
    ///   renderer (final review M4).
    pub fn get(&mut self, url: &str, cancel: &CancelToken) -> Result<(), BrowserError> {
        self.last_error_page = None;
        let deadline = Instant::now() + self.pageload_timeout();
        if !self.page_events {
            self.page_request("Page.enable", json!({}), deadline, cancel)?;
            self.page_request(
                "Page.setLifecycleEventsEnabled",
                json!({"enabled": true}),
                deadline,
                cancel,
            )?;
            self.page_events = true;
        }
        // Earlier navigations' events are of no use; from here on every
        // event is kept until this navigation has its `load`. A renderer
        // crash queued before this navigation belongs to an earlier one
        // (this navigation starts a new renderer), so it goes too; a
        // detach or destroy stays fatal.
        self.inbox
            .lock()
            .drop_events(|e| is_navigation_event(e) || is_crash_event(e));
        // Taken before the navigation is sent: the guard logs its requests
        // from their arrival.
        let log = self.refusals.clone();
        let nav = log.as_deref().map(RefusalLog::navigation);
        let reply = self.page_request("Page.navigate", json!({ "url": url }), deadline, cancel)?;
        let mut blocked = false;
        let error_page = match reply["errorText"].as_str().filter(|t| !t.is_empty()) {
            None => None,
            // Chrome commits its error document, whose load is awaited as
            // any page's.
            Some(text) if RENDERED_ERRORS.contains(&text) => Some(text.to_string()),
            Some(BLOCKED_BY_CLIENT) => {
                self.refusal_check(nav.as_ref(), &[url], BLOCKED_BY_CLIENT, deadline, cancel)?;
                blocked = true;
                Some(BLOCKED_BY_CLIENT.to_string())
            }
            // A 204 or a download: no new document is committed, so there
            // is no load to wait for; what is shown stays.
            Some(ABORTED) => return Ok(()),
            Some(text) => return Err(error(text)),
        };
        self.await_load(&reply, deadline, cancel)?;
        if blocked && self.guarded {
            // The error document's URL: the last hop of a redirect chain,
            // which may name another host than `url`.
            let history =
                self.page_request("Page.getNavigationHistory", json!({}), deadline, cancel)?;
            let shown = usize::try_from(history["currentIndex"].as_u64().unwrap_or(u64::MAX))
                .ok()
                .and_then(|i| history["entries"].get(i))
                .and_then(|e| e["url"].as_str())
                .unwrap_or("")
                .to_string();
            self.refusal_check(
                nav.as_ref(),
                &[url, &shown],
                BLOCKED_BY_CLIENT,
                deadline,
                cancel,
            )?;
        }
        self.last_error_page = error_page;
        Ok(())
    }

    /// Through the guard: fails with `text` unless the refusal log clears
    /// the hosts of `urls` for `nav`, waiting (up to `deadline`) for the
    /// requests still undecided. Without the guard it passes.
    fn refusal_check(
        &self,
        nav: Option<&Navigation<'_>>,
        urls: &[&str],
        text: &str,
        deadline: Instant,
        cancel: &CancelToken,
    ) -> Result<(), BrowserError> {
        if !self.guarded {
            return Ok(());
        }
        let Some(nav) = nav else {
            return Err(error(text));
        };
        let hosts: Vec<Option<String>> = urls.iter().map(|u| url_host_key(u)).collect();
        loop {
            let mut pending = false;
            for host in &hosts {
                match nav.check(host.as_deref()) {
                    RefusalCheck::Blocked => return Err(error(text)),
                    RefusalCheck::Pending => pending = true,
                    RefusalCheck::Clear => {}
                }
            }
            if !pending {
                return Ok(());
            }
            match self.check(deadline, cancel) {
                Ok(()) => {}
                Err(Wait::Timeout) => return Err(error(text)),
                Err(Wait::Failed(e)) => return Err(e),
            }
            thread::sleep(REFUSAL_POLL.min(deadline.saturating_duration_since(Instant::now())));
        }
    }

    /// The load wait of [`get`](Self::get) after a `Page.navigate` reply
    /// that did not fail.
    fn await_load(
        &mut self,
        reply: &Value,
        deadline: Instant,
        cancel: &CancelToken,
    ) -> Result<(), BrowserError> {
        let Some(loader) = reply["loaderId"].as_str() else {
            return Ok(());
        };
        if let Some(frame) = reply["frameId"].as_str() {
            self.main_frame = Some(frame.to_string());
        }
        let mut wait = LoadWait::new(reply["frameId"].as_str(), loader);
        // After each load, one settle check (bounded by the follows) for a
        // navigation started right after it. A navigation found by it ends
        // the wait at its commit: no settle check runs on the half-loaded
        // document.
        for _ in 0..=MAX_FOLLOWS {
            self.feed_until_loaded(&mut wait, deadline, cancel)?;
            wait.after_load = true;
            if wait.ended_at_commit {
                return Ok(());
            }
            let Some(frame) = wait.frame.clone() else {
                return Ok(());
            };
            self.settle_check(&frame, deadline, cancel)?;
            self.feed_queued(&mut wait)?;
            if wait.done() {
                return Ok(());
            }
        }
        self.feed_until_loaded(&mut wait, deadline, cancel)
    }

    /// Feeds queued and new events to `wait` until its document has
    /// loaded with no navigation pending, bounded by `deadline` (then the
    /// page-load timeout). A crash or detach fails it.
    fn feed_until_loaded(
        &mut self,
        wait: &mut LoadWait,
        deadline: Instant,
        cancel: &CancelToken,
    ) -> Result<(), BrowserError> {
        let outcome = self.wait_for(deadline, cancel, |st| {
            if wait.done() {
                return Some(Ok(()));
            }
            while let Some(e) = st.take_event(|_| true) {
                if !is_navigation_event(&e) {
                    return Some(Err(page_gone(&e)));
                }
                wait.feed(&e);
                if wait.done() {
                    return Some(Ok(()));
                }
            }
            None
        });
        match outcome {
            Ok(result) => result,
            Err(Wait::Timeout) => Err(self.page_load_timed_out(cancel)),
            Err(Wait::Failed(e)) => Err(e),
        }
    }

    /// Feeds every queued event to `wait`, without waiting.
    fn feed_queued(&self, wait: &mut LoadWait) -> Result<(), BrowserError> {
        let mut st = self.inbox.lock();
        while let Some(e) = st.take_event(|_| true) {
            if !is_navigation_event(&e) {
                return Err(page_gone(&e));
            }
            wait.feed(&e);
        }
        Ok(())
    }

    /// Lets one round of the page's task queue run (`SETTLE_CHECK`), so a
    /// navigation started by the `load` handlers or a 0 s meta refresh has
    /// been announced. A navigation event in `frame` ends it early; an
    /// error from the evaluation (its context destroyed by a navigation)
    /// or its own bound passing is no failure.
    fn settle_check(
        &mut self,
        frame: &str,
        deadline: Instant,
        cancel: &CancelToken,
    ) -> Result<(), BrowserError> {
        let until = deadline.min(Instant::now() + SETTLE_CHECK_TIMEOUT);
        let session = std::mem::take(&mut self.session);
        let result = self.request_or(
            "Runtime.evaluate",
            json!({"expression": SETTLE_CHECK, "awaitPromise": true}),
            Some(&session),
            until,
            cancel,
            |st| navigation_or_gone(st, frame),
        );
        self.session = session;
        match result {
            Err(Wait::Failed(e)) if cancel.is_cancelled() || is_gone_error(&e) => Err(e),
            _ => Ok(()),
        }
    }

    /// A page-session command for [`get`](Self::get): a timeout is the
    /// page-load timeout, and a queued crash or detach event fails it at
    /// once.
    fn page_request(
        &mut self,
        method: &str,
        params: Value,
        deadline: Instant,
        cancel: &CancelToken,
    ) -> Result<Value, BrowserError> {
        let session = std::mem::take(&mut self.session);
        let reply = self.request_or(method, params, Some(&session), deadline, cancel, |st| {
            st.take_event(|e| !is_navigation_event(e))
                .map(|e| page_gone(&e))
        });
        self.session = session;
        match reply {
            Ok(reply) => Ok(reply),
            Err(Wait::Timeout) => Err(self.page_load_timed_out(cancel)),
            Err(Wait::Failed(e)) => Err(e),
        }
    }

    /// Stops the page load (best effort, briefly) and gives the timeout
    /// error.
    fn page_load_timed_out(&mut self, cancel: &CancelToken) -> BrowserError {
        let deadline = Instant::now() + STOP_TIMEOUT;
        if self
            .call_until("Page.stopLoading", json!({}), deadline, cancel)
            .is_err()
            && cancel.is_cancelled()
        {
            return error("cancelled");
        }
        error(format!(
            "page load timed out after {:?} s",
            self.pageload_timeout().as_secs_f64()
        ))
    }
}

/// Which document [`Browser::get`] waits for, and whether it is done.
///
/// It starts as the navigation's own loader. A new document committed in
/// the navigation's frame (its lifecycle `init` with another loader: a
/// script or meta-refresh redirect) becomes the awaited one (ruling R18).
/// A navigation of that frame announced after the load (requested,
/// started, or a meta refresh scheduled after 0 s) is pending until its
/// document commits or its loading stops without a new document (a 204,
/// a download). Once `after_load` is set, that commit ends the wait
/// (`ended_at_commit`) and the new document's load is not awaited, as
/// chromedriver's `get` returns at it (fix-plan Task 3). At most
/// [`MAX_FOLLOWS`] navigations are followed or awaited; after that the
/// last document's load ends it.
struct LoadWait {
    frame: Option<String>,
    loader: String,
    follows: usize,
    /// The awaited document's `load` has come.
    loaded: bool,
    /// A navigation of the frame is announced and not yet over.
    pending: bool,
    /// The pending navigation has started loading (`frameStartedLoading`).
    started: bool,
    /// The pending navigation's request was sent (`frameStartedNavigating`).
    navigating: bool,
    /// The navigation's first wait is over ([`Browser::get`] sets it after
    /// the first load): a document committed from here on ends the wait
    /// at its commit, as chromedriver's `get` returns there (fix-plan
    /// Task 3).
    after_load: bool,
    /// The wait ended at a commit after the load, not at a `load`.
    ended_at_commit: bool,
}

impl LoadWait {
    fn new(frame: Option<&str>, loader: &str) -> LoadWait {
        LoadWait {
            frame: frame.map(str::to_string),
            loader: loader.to_string(),
            follows: 0,
            loaded: false,
            pending: false,
            started: false,
            navigating: false,
            after_load: false,
            ended_at_commit: false,
        }
    }

    /// The awaited document has loaded and no navigation is pending.
    fn done(&self) -> bool {
        self.loaded && !self.pending
    }

    /// Notes a navigation announced in the frame, unless the follows are
    /// used up.
    fn expect(&mut self) {
        if self.follows < MAX_FOLLOWS {
            self.pending = true;
        }
    }

    /// Takes the next navigation event, in arrival order.
    fn feed(&mut self, event: &Value) {
        let p = &event["params"];
        let method = event["method"].as_str().unwrap_or("");
        let Some(frame) = &self.frame else {
            // Without the frame, only the navigation's own load counts.
            if method == LIFECYCLE_EVENT
                && p["name"] == "load"
                && p["loaderId"].as_str() == Some(&self.loader)
            {
                self.loaded = true;
            }
            return;
        };
        if p["frameId"].as_str() != Some(frame) {
            return;
        }
        match method {
            LIFECYCLE_EVENT => {
                let Some(loader) = p["loaderId"].as_str() else {
                    return;
                };
                if loader == self.loader {
                    if p["name"] == "load" {
                        self.loaded = true;
                    }
                } else if p["name"] == "init" && self.follows < MAX_FOLLOWS {
                    self.loader = loader.to_string();
                    self.follows += 1;
                    // During the load its document's load is awaited
                    // (R18); after it, the commit ends the wait.
                    self.loaded = self.after_load;
                    self.ended_at_commit = self.after_load;
                    self.pending = false;
                    self.started = false;
                    self.navigating = false;
                }
            }
            SCHEDULED_NAVIGATION if p["delay"].as_f64() == Some(0.0) => self.expect(),
            REQUESTED_NAVIGATION if p["disposition"].as_str().is_none_or(|d| d == "currentTab") => {
                self.expect();
            }
            STARTED_NAVIGATING
                if p["loaderId"].as_str() != Some(&self.loader)
                    && p["navigationType"] != "sameDocument" =>
            {
                self.expect();
                self.navigating = self.pending;
            }
            STARTED_LOADING => self.started = self.pending,
            STOPPED_LOADING if self.pending && self.started => {
                self.pending = false;
                self.started = false;
                self.navigating = false;
            }
            CLEARED_SCHEDULED_NAVIGATION if !self.navigating => {
                self.pending = false;
                self.started = false;
            }
            _ => {}
        }
    }
}

/// Whether `event` is one of [`NAVIGATION_EVENTS`].
pub(super) fn is_navigation_event(event: &Value) -> bool {
    NAVIGATION_EVENTS.contains(&event["method"].as_str().unwrap_or(""))
}

/// Whether `event` is the page's renderer crash.
fn is_crash_event(event: &Value) -> bool {
    matches!(
        event["method"].as_str(),
        Some("Inspector.targetCrashed" | "Target.targetCrashed")
    )
}

/// Whether `event` announces or commits a navigation of `frame`.
fn starts_navigation(event: &Value, frame: &str) -> bool {
    let p = &event["params"];
    if p["frameId"].as_str() != Some(frame) {
        return false;
    }
    match event["method"].as_str().unwrap_or("") {
        LIFECYCLE_EVENT => p["name"] == "init",
        SCHEDULED_NAVIGATION | REQUESTED_NAVIGATION | STARTED_NAVIGATING => true,
        _ => false,
    }
}

/// For a wait on a reply that a navigation of `frame` makes moot: a queued
/// crash or detach is its error; a queued navigation of `frame` ends it
/// with [`NAVIGATING`] (the events stay queued).
pub(super) fn navigation_or_gone(st: &mut InboxState, frame: &str) -> Option<BrowserError> {
    if let Some(e) = st.take_event(|e| !is_navigation_event(e)) {
        return Some(page_gone(&e));
    }
    st.any_event(|e| starts_navigation(e, frame))
        .then(|| error(NAVIGATING))
}

/// Whether `e` is [`page_gone`]'s.
pub(super) fn is_gone_error(e: &BrowserError) -> bool {
    e.0 == "page crashed" || e.0.starts_with("page went away (")
}

/// The error for a kept event other than a lifecycle event: the page
/// crashed, or its target or session went away.
fn page_gone(event: &Value) -> BrowserError {
    match event["method"].as_str().unwrap_or("") {
        "Inspector.targetCrashed" | "Target.targetCrashed" => error("page crashed"),
        method => error(format!("page went away ({method})")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scanner::browser::tests::event;

    #[test]
    fn only_the_navigations_own_load_ends_the_wait() {
        let lifecycle = |name: &str, frame: &str, loader: &str| {
            event(
                "Page.lifecycleEvent",
                Some("S1"),
                json!({"name": name, "frameId": frame, "loaderId": loader}),
            )
        };
        let page = |method: &str, params: Value| event(method, Some("S1"), params);
        let fed = |w: &mut LoadWait, e: Value| {
            w.feed(&e);
            w.done()
        };
        let mut w = LoadWait::new(Some("F"), "L2");
        // An earlier navigation's late load, an iframe's, other names,
        // other methods, a missing loader.
        assert!(!fed(&mut w, lifecycle("load", "F", "L1")));
        assert!(!fed(&mut w, lifecycle("load", "IF", "L2")));
        assert!(!fed(&mut w, lifecycle("init", "IF", "L9")));
        assert!(!fed(&mut w, lifecycle("DOMContentLoaded", "F", "L2")));
        assert!(!fed(
            &mut w,
            page(
                "Page.loadEventFired",
                json!({"name": "load", "frameId": "F", "loaderId": "L2"})
            )
        ));
        assert!(!fed(
            &mut w,
            page(
                "Page.lifecycleEvent",
                json!({"name": "load", "frameId": "F"})
            )
        ));
        // The navigation's own request starting is not another one.
        assert!(!fed(
            &mut w,
            page(
                STARTED_NAVIGATING,
                json!({"frameId": "F", "loaderId": "L2", "navigationType": "differentDocument"})
            )
        ));
        assert!(fed(&mut w, lifecycle("load", "F", "L2")));

        // A document committed during load (its `init`) is followed, and
        // the replaced one's load no longer counts.
        let mut w = LoadWait::new(Some("F"), "L2");
        assert!(!fed(&mut w, lifecycle("init", "F", "L3")));
        assert!(!fed(&mut w, lifecycle("load", "F", "L2")));
        assert!(fed(&mut w, lifecycle("load", "F", "L3")));

        // After the load: a 0 s meta refresh (Chrome's order of events),
        // then its document.
        let mut w = LoadWait::new(Some("F"), "L2");
        assert!(fed(&mut w, lifecycle("load", "F", "L2")));
        for e in [
            page(SCHEDULED_NAVIGATION, json!({"frameId": "F", "delay": 0})),
            page(STOPPED_LOADING, json!({"frameId": "F"})),
            page(
                REQUESTED_NAVIGATION,
                json!({"frameId": "F", "disposition": "currentTab"}),
            ),
            page(
                STARTED_NAVIGATING,
                json!({"frameId": "F", "loaderId": "L3", "navigationType": "differentDocument"}),
            ),
            page(STARTED_LOADING, json!({"frameId": "F"})),
            page(CLEARED_SCHEDULED_NAVIGATION, json!({"frameId": "F"})),
            lifecycle("init", "F", "L3"),
        ] {
            assert!(!fed(&mut w, e));
        }
        assert!(fed(&mut w, lifecycle("load", "F", "L3")));

        // A refresh after 1 s, a new tab, a same-document navigation, an
        // iframe's: none is waited for.
        let mut w = LoadWait::new(Some("F"), "L2");
        assert!(fed(&mut w, lifecycle("load", "F", "L2")));
        for e in [
            page(SCHEDULED_NAVIGATION, json!({"frameId": "F", "delay": 1})),
            page(
                REQUESTED_NAVIGATION,
                json!({"frameId": "F", "disposition": "newForegroundTab"}),
            ),
            page(
                STARTED_NAVIGATING,
                json!({"frameId": "F", "loaderId": "L4", "navigationType": "sameDocument"}),
            ),
            page(
                REQUESTED_NAVIGATION,
                json!({"frameId": "IF", "disposition": "currentTab"}),
            ),
        ] {
            assert!(fed(&mut w, e));
        }

        // A navigation that never commits (a 204): over when the frame
        // stops loading after it started; a scheduled one cleared before
        // it started is over too.
        let mut w = LoadWait::new(Some("F"), "L2");
        assert!(fed(&mut w, lifecycle("load", "F", "L2")));
        assert!(!fed(
            &mut w,
            page(
                REQUESTED_NAVIGATION,
                json!({"frameId": "F", "disposition": "currentTab"})
            )
        ));
        assert!(!fed(
            &mut w,
            page(
                STARTED_NAVIGATING,
                json!({"frameId": "F", "loaderId": "L5", "navigationType": "differentDocument"})
            )
        ));
        assert!(!fed(&mut w, page(STARTED_LOADING, json!({"frameId": "F"}))));
        assert!(fed(&mut w, page(STOPPED_LOADING, json!({"frameId": "F"}))));
        assert!(!fed(
            &mut w,
            page(SCHEDULED_NAVIGATION, json!({"frameId": "F", "delay": 0}))
        ));
        assert!(fed(
            &mut w,
            page(CLEARED_SCHEDULED_NAVIGATION, json!({"frameId": "F"}))
        ));

        // At most MAX_FOLLOWS follows; then the last followed one is kept,
        // and no further navigation is awaited.
        let mut w = LoadWait::new(Some("F"), "L0");
        for i in 1..=MAX_FOLLOWS + 1 {
            assert!(!fed(&mut w, lifecycle("init", "F", &format!("L{i}"))));
        }
        let last = MAX_FOLLOWS + 1;
        assert!(!fed(&mut w, lifecycle("load", "F", &format!("L{last}"))));
        assert!(fed(
            &mut w,
            lifecycle("load", "F", &format!("L{MAX_FOLLOWS}"))
        ));
        assert!(fed(
            &mut w,
            page(SCHEDULED_NAVIGATION, json!({"frameId": "F", "delay": 0}))
        ));

        // Without a frame in the reply, nothing is followed.
        let mut w = LoadWait::new(None, "L2");
        assert!(!fed(&mut w, lifecycle("init", "F", "L3")));
        assert!(!fed(&mut w, lifecycle("load", "F", "L3")));
        assert!(fed(&mut w, lifecycle("load", "F", "L2")));

        assert_eq!(
            page_gone(&event("Inspector.targetCrashed", Some("S1"), json!({}))).to_string(),
            "page crashed"
        );
        assert_eq!(
            page_gone(&event("Target.detachedFromTarget", None, json!({}))).to_string(),
            "page went away (Target.detachedFromTarget)"
        );
    }

    #[test]
    fn load_wait_after_load_ends_at_commit() {
        let lifecycle = |name: &str, frame: &str, loader: &str| {
            event(
                "Page.lifecycleEvent",
                Some("S1"),
                json!({"name": name, "frameId": frame, "loaderId": loader}),
            )
        };
        let page = |method: &str, params: Value| event(method, Some("S1"), params);
        let fed = |w: &mut LoadWait, e: Value| {
            w.feed(&e);
            w.done()
        };
        let requested = || {
            page(
                REQUESTED_NAVIGATION,
                json!({"frameId": "F", "disposition": "currentTab"}),
            )
        };

        // A commit after the load (as `get` marks it) ends the wait at
        // once; that document's load is not awaited.
        let mut w = LoadWait::new(Some("F"), "L2");
        assert!(fed(&mut w, lifecycle("load", "F", "L2")));
        w.after_load = true;
        assert!(!fed(&mut w, requested()));
        assert!(!fed(&mut w, page(STARTED_LOADING, json!({"frameId": "F"}))));
        assert!(fed(&mut w, lifecycle("init", "F", "L3")));
        assert!(w.ended_at_commit);
        assert_eq!(w.loader, "L3");

        // A commit during the load still waits for the new document's
        // load (R18), also when announced before the first one's load.
        let mut w = LoadWait::new(Some("F"), "L2");
        assert!(!fed(&mut w, requested()));
        assert!(!fed(&mut w, lifecycle("load", "F", "L2")));
        assert!(!fed(&mut w, lifecycle("init", "F", "L3")));
        assert!(!w.ended_at_commit);
        assert!(fed(&mut w, lifecycle("load", "F", "L3")));
        assert!(!w.ended_at_commit);

        // A 204 after the load ends on its loading stopped.
        let mut w = LoadWait::new(Some("F"), "L2");
        assert!(fed(&mut w, lifecycle("load", "F", "L2")));
        w.after_load = true;
        assert!(!fed(&mut w, requested()));
        assert!(!fed(&mut w, page(STARTED_LOADING, json!({"frameId": "F"}))));
        assert!(fed(&mut w, page(STOPPED_LOADING, json!({"frameId": "F"}))));
        assert!(!w.ended_at_commit);

        // MAX_FOLLOWS is honoured: with the follows used up, a commit
        // after the load is neither followed nor awaited.
        let mut w = LoadWait::new(Some("F"), "L0");
        for i in 1..=MAX_FOLLOWS {
            assert!(!fed(&mut w, lifecycle("init", "F", &format!("L{i}"))));
        }
        assert!(fed(
            &mut w,
            lifecycle("load", "F", &format!("L{MAX_FOLLOWS}"))
        ));
        w.after_load = true;
        assert!(fed(&mut w, requested()));
        assert!(fed(&mut w, lifecycle("init", "F", "L99")));
        assert!(!w.ended_at_commit);
        assert_eq!(w.loader, format!("L{MAX_FOLLOWS}"));

        // Without a frame in the reply, nothing is followed.
        let mut w = LoadWait::new(None, "L2");
        w.after_load = true;
        assert!(!fed(&mut w, lifecycle("init", "F", "L3")));
        assert!(!w.ended_at_commit);
    }
}
