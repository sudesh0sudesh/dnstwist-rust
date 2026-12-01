//! Headless Chrome over the DevTools pipe, for pHash (upstream's
//! `HeadlessBrowser`, L427-500; deviation 23).
//!
//! Upstream drives Chrome through selenium and chromedriver. The port
//! launches Chrome itself with `--remote-debugging-pipe` and speaks the
//! DevTools protocol over two pipes: the child reads commands on fd 3 and
//! writes replies and events on fd 4, each message one JSON object ended by
//! a NUL byte.
//!
//! - [`launch`]: Chrome's command line, finding Chrome, and the launch up
//!   to an attached page session ([`Browser::launch`]);
//! - [`registry`]: the [`BrowserRegistry`] of live browsers, and how a
//!   browser's process group is ended;
//! - [`profile`]: a browser's profile and temporary directories;
//! - [`devtools`]: commands and their replies ([`Browser::call`]);
//! - [`inbox`]: the reader thread and what it has received;
//! - [`navigation`]: [`Browser::get`] and its wait for the load;
//! - [`screenshot`]: [`Browser::screenshot`] and the animation settle wait
//!   before it ([`Browser::settle_animations`]).
//!
//! Here: [`Browser`] itself and [`BrowserError`].

mod devtools;
mod inbox;
mod launch;
mod navigation;
mod profile;
mod registry;
mod screenshot;

use super::refusals::RefusalLog;
use inbox::Inbox;
use std::fmt;
use std::io::PipeWriter;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

pub use launch::{
    BrowserConfig, CHROMEDRIVER_SWITCHES, WEBDRIVER_ARGUMENTS, chrome_arguments, find_chrome,
    find_chrome_among, standard_locations,
};
pub use registry::BrowserRegistry;

/// A browser failure: launch, protocol, crash, timeout or cancel.
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BrowserError(String);

impl fmt::Display for BrowserError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for BrowserError {}

impl BrowserError {
    /// Whether the page's target or session went away (detached or
    /// destroyed): the browser cannot navigate any more, though it may
    /// still run.
    pub(crate) fn page_went_away(&self) -> bool {
        self.0.starts_with("page went away (")
    }
}

pub(crate) fn error(text: impl Into<String>) -> BrowserError {
    BrowserError(text.into())
}

/// One headless Chrome with an attached page session. Dropping it kills
/// Chrome's process group at once, reaps it and removes the profile
/// directory; [`close`](Self::close) first lets Chrome exit by itself.
pub struct Browser {
    registry: BrowserRegistry,
    id: u64,
    pid: u32,
    profile: PathBuf,
    /// Chrome's temporary directory (`ChromeDirs::tmp`).
    tmp: Option<PathBuf>,
    commands: PipeWriter,
    inbox: Arc<Inbox>,
    next_id: u64,
    session: String,
    target: String,
    pageload_timeout: Duration,
    /// Whether `Page.enable` and lifecycle events are on ([`Browser::get`]).
    page_events: bool,
    /// The page's main frame, from the last `Page.navigate` reply (in
    /// Chrome it is the target id, the default).
    main_frame: Option<String>,
    /// Whether Chrome renders through the guard proxy.
    guarded: bool,
    /// The guard's refusal log (`BrowserConfig::refusals`).
    refusals: Option<Arc<RefusalLog>>,
    /// The `errorText` of the error document the last [`Browser::get`]
    /// rendered ([`Browser::last_error_page`]).
    last_error_page: Option<String>,
}

const _: () = {
    const fn send<T: Send>() {}
    send::<Browser>();
    send::<BrowserRegistry>();
};

/// How a wait ended without a value.
pub(crate) enum Wait {
    Timeout,
    Failed(BrowserError),
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    pub(super) fn event(method: &str, session: Option<&str>, params: Value) -> Value {
        let mut e = json!({"method": method, "params": params});
        if let Some(s) = session {
            e["sessionId"] = Value::from(s);
        }
        e
    }
}
