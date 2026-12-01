//! The reading side of the DevTools pipe: a reader thread ([`read_loop`])
//! routes replies by id and queues events in the [`Inbox`]. Only the
//! lifecycle and crash/detach events are queued at all.

use super::navigation::{
    CLEARED_SCHEDULED_NAVIGATION, LIFECYCLE_EVENT, REQUESTED_NAVIGATION, SCHEDULED_NAVIGATION,
    STARTED_LOADING, STARTED_NAVIGATING, STOPPED_LOADING,
};
use serde_json::{Value, json};
use std::collections::{HashMap, HashSet, VecDeque};
use std::io::{self, PipeReader, Read};
use std::sync::{Condvar, Mutex, MutexGuard};

/// The largest DevTools message accepted (a screenshot is a few MiB).
const MAX_MESSAGE: usize = 64 * 1024 * 1024;
/// Queued events beyond this many, or this many bytes (as received),
/// drop the oldest: a hostile page can make Chrome send events at will.
const MAX_EVENTS: usize = 10_000;
const MAX_EVENT_BYTES: usize = 64 * 1024 * 1024;
/// The page-session events kept for navigation ([`Browser::get`],
/// [`Browser::screenshot`]): [`NAVIGATION_EVENTS`] and the page's crash
/// or detach; any other event is dropped as it arrives.
///
/// [`Browser::get`]: super::Browser::get
/// [`Browser::screenshot`]: super::Browser::screenshot
/// [`NAVIGATION_EVENTS`]: super::navigation::NAVIGATION_EVENTS
const SESSION_EVENTS: &[&str] = &[
    LIFECYCLE_EVENT,
    SCHEDULED_NAVIGATION,
    CLEARED_SCHEDULED_NAVIGATION,
    REQUESTED_NAVIGATION,
    STARTED_NAVIGATING,
    STARTED_LOADING,
    STOPPED_LOADING,
    "Inspector.detached",
    "Inspector.targetCrashed",
];
/// Browser-level target events kept when they name our target or session.
const TARGET_EVENTS: &[&str] = &[
    "Target.detachedFromTarget",
    "Target.targetCrashed",
    "Target.targetDestroyed",
];

/// What the reader thread has received.
#[derive(Default)]
pub(crate) struct Inbox {
    state: Mutex<InboxState>,
    pub(super) cond: Condvar,
}

#[derive(Default)]
pub(crate) struct InboxState {
    /// Ids whose callers still wait; replies to others are dropped.
    pub(super) pending: HashSet<u64>,
    pub(super) replies: HashMap<u64, Value>,
    /// The kept events (see `SESSION_EVENTS`, `TARGET_EVENTS`), oldest
    /// first, each with its size as received.
    events: VecDeque<(Value, usize)>,
    /// The sum of the queued events' sizes.
    event_bytes: usize,
    /// The attached target and session; before attaching no event is kept.
    target: Option<String>,
    session: Option<String>,
    /// Why the pipe closed, once it has.
    pub(crate) closed: Option<String>,
}

impl InboxState {
    /// Removes and returns the oldest event for which `want` holds.
    pub(crate) fn take_event(&mut self, mut want: impl FnMut(&Value) -> bool) -> Option<Value> {
        let at = self.events.iter().position(|(e, _)| want(e))?;
        let (event, bytes) = self.events.remove(at)?;
        self.event_bytes -= bytes;
        Some(event)
    }

    /// Whether `event` is one navigation needs, for our session.
    fn keeps(&self, event: &Value) -> bool {
        let method = event["method"].as_str().unwrap_or("");
        if SESSION_EVENTS.contains(&method) {
            return self.session.is_some()
                && event["sessionId"].as_str() == self.session.as_deref();
        }
        if TARGET_EVENTS.contains(&method) {
            let params = &event["params"];
            let ours = |key: &str, value: &Option<String>| {
                value.is_some() && params[key].as_str() == value.as_deref()
            };
            return ours("sessionId", &self.session)
                || ours("targetId", &self.target)
                || params["targetInfo"]["targetId"].as_str() == self.target.as_deref()
                    && self.target.is_some();
        }
        false
    }

    /// Whether a queued event satisfies `pred`.
    pub(crate) fn any_event(&self, mut pred: impl FnMut(&Value) -> bool) -> bool {
        self.events.iter().any(|(e, _)| pred(e))
    }

    /// Removes every event for which `unwanted` holds.
    pub(crate) fn drop_events(&mut self, mut unwanted: impl FnMut(&Value) -> bool) {
        let mut freed = 0;
        self.events.retain(|(e, bytes)| {
            let drop = unwanted(e);
            if drop {
                freed += bytes;
            }
            !drop
        });
        self.event_bytes -= freed;
    }

    fn push_event(&mut self, event: Value, bytes: usize) {
        self.events.push_back((event, bytes));
        self.event_bytes += bytes;
        while self.events.len() > MAX_EVENTS || self.event_bytes > MAX_EVENT_BYTES {
            let Some((_, dropped)) = self.events.pop_front() else {
                break;
            };
            self.event_bytes -= dropped;
        }
    }
}

impl Inbox {
    pub(super) fn lock(&self) -> MutexGuard<'_, InboxState> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn close(&self, why: String) {
        let mut st = self.lock();
        st.closed.get_or_insert(why);
        self.cond.notify_all();
    }

    /// Routes one message of `bytes` bytes: a reply to its waiting caller
    /// (if any), a kept event to the queue; everything else is dropped.
    fn deliver(&self, message: Value, bytes: usize) {
        let mut st = self.lock();
        match message.get("id").and_then(Value::as_u64) {
            Some(id) => {
                if st.pending.contains(&id) {
                    st.replies.insert(id, message);
                }
            }
            None => {
                if !st.keeps(&message) {
                    return;
                }
                st.push_event(message, bytes);
            }
        }
        self.cond.notify_all();
    }

    /// Sets the attached target and session whose events are kept.
    pub(super) fn attach(&self, target: &str, session: &str) {
        let mut st = self.lock();
        st.target = Some(target.to_string());
        st.session = Some(session.to_string());
    }
}

/// One message from Chrome. One that is not valid JSON (say, a lone
/// surrogate escape, which serde_json rejects) but starts like a reply,
/// `{"id":N,`, becomes a protocol error for that id, so its caller fails
/// at once instead of at its deadline; anything else is skipped.
fn parse_message(bytes: &[u8]) -> Option<Value> {
    if let Ok(message) = serde_json::from_slice::<Value>(bytes) {
        return Some(message);
    }
    let rest = bytes.strip_prefix(b"{\"id\":")?;
    let digits = rest.iter().take_while(|b| b.is_ascii_digit()).count();
    if digits == 0 || rest.get(digits) != Some(&b',') {
        return None;
    }
    let id: u64 = std::str::from_utf8(&rest[..digits]).ok()?.parse().ok()?;
    Some(json!({"id": id, "error": {"message": "invalid DevTools message"}}))
}

/// Reads NUL-delimited messages until the pipe closes.
pub(super) fn read_loop(mut pipe: PipeReader, inbox: &Inbox) {
    let mut buf: Vec<u8> = Vec::new();
    let mut chunk = vec![0u8; 64 * 1024];
    let why = loop {
        let n = match pipe.read(&mut chunk) {
            Ok(0) => break "browser exited".to_string(),
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => break format!("DevTools pipe: {e}"),
        };
        let mut start = buf.len();
        buf.extend_from_slice(&chunk[..n]);
        while let Some(at) = buf[start..].iter().position(|&b| b == 0) {
            let end = start + at;
            if let Some(message) = parse_message(&buf[..end]) {
                inbox.deliver(message, end);
            }
            buf.drain(..=end);
            start = 0;
        }
        if buf.len() > MAX_MESSAGE {
            break "DevTools message too large".to_string();
        }
    };
    inbox.close(why);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scanner::browser::tests::event;

    fn attached() -> Inbox {
        let inbox = Inbox::default();
        inbox.attach("T1", "S1");
        inbox
    }

    #[test]
    fn events_are_filtered() {
        let inbox = Inbox::default();
        // Before attaching nothing is kept.
        inbox.deliver(event("Page.lifecycleEvent", Some("S1"), json!({})), 10);
        assert!(inbox.lock().events.is_empty());

        let inbox = attached();
        let kept = [
            event("Page.lifecycleEvent", Some("S1"), json!({"name": "load"})),
            event("Inspector.targetCrashed", Some("S1"), json!({})),
            event(
                "Target.detachedFromTarget",
                None,
                json!({"sessionId": "S1"}),
            ),
            event("Target.targetCrashed", None, json!({"targetId": "T1"})),
            event("Page.frameScheduledNavigation", Some("S1"), json!({})),
            event("Page.frameRequestedNavigation", Some("S1"), json!({})),
            event("Page.frameStartedNavigating", Some("S1"), json!({})),
            event(
                "Page.frameClearedScheduledNavigation",
                Some("S1"),
                json!({}),
            ),
            event("Page.frameStartedLoading", Some("S1"), json!({})),
            event("Page.frameStoppedLoading", Some("S1"), json!({})),
        ];
        let dropped = [
            event("Page.lifecycleEvent", Some("S2"), json!({})),
            event("Page.lifecycleEvent", None, json!({})),
            // Navigation uses lifecycle and frame navigation events only.
            event("Page.loadEventFired", Some("S1"), json!({})),
            event("Page.frameNavigated", Some("S1"), json!({})),
            event("Page.frameStoppedLoading", Some("S2"), json!({})),
            event(
                "Page.navigatedWithinDocument",
                Some("S1"),
                json!({"url": "x"}),
            ),
            event("Network.requestWillBeSent", Some("S1"), json!({})),
            event(
                "Target.detachedFromTarget",
                None,
                json!({"sessionId": "S2"}),
            ),
            event("Target.targetDestroyed", None, json!({"targetId": "T2"})),
            json!({"no": "method"}),
        ];
        for e in kept.iter().chain(&dropped) {
            inbox.deliver(e.clone(), 10);
        }
        let st = inbox.lock();
        let got: Vec<&Value> = st.events.iter().map(|(e, _)| e).collect();
        assert_eq!(got, kept.iter().collect::<Vec<_>>());
        assert_eq!(st.event_bytes, 10 * kept.len());
    }

    #[test]
    fn event_queue_is_byte_bounded() {
        let inbox = attached();
        let big = MAX_EVENT_BYTES / 4 + 1;
        for i in 0..10 {
            inbox.deliver(
                event("Page.lifecycleEvent", Some("S1"), json!({"n": i})),
                big,
            );
        }
        let mut st = inbox.lock();
        assert!(st.event_bytes <= MAX_EVENT_BYTES, "{}", st.event_bytes);
        assert_eq!(st.events.len(), 3);
        assert_eq!(st.event_bytes, 3 * big);
        // The oldest went first.
        let first = st.take_event(|_| true).unwrap();
        assert_eq!(first["params"]["n"], 7);
        assert_eq!(st.event_bytes, 2 * big);
        drop(st);

        // And by count.
        let inbox = attached();
        for _ in 0..MAX_EVENTS + 5 {
            inbox.deliver(event("Page.lifecycleEvent", Some("S1"), json!({})), 1);
        }
        let st = inbox.lock();
        assert_eq!(st.events.len(), MAX_EVENTS);
        assert_eq!(st.event_bytes, MAX_EVENTS);
    }

    #[test]
    fn drop_events_keeps_the_byte_total() {
        let inbox = attached();
        for (i, name) in ["init", "load", "load"].into_iter().enumerate() {
            inbox.deliver(
                event("Page.lifecycleEvent", Some("S1"), json!({"name": name})),
                10 + i,
            );
        }
        inbox.deliver(event("Inspector.targetCrashed", Some("S1"), json!({})), 7);
        let mut st = inbox.lock();
        st.drop_events(|e| e["params"]["name"] == "load");
        assert_eq!(st.events.len(), 2);
        assert_eq!(st.event_bytes, 10 + 7);
    }

    #[test]
    fn replies_reach_only_waiting_callers() {
        let inbox = attached();
        inbox.lock().pending.insert(7);
        inbox.deliver(json!({"id": 7, "result": {}}), 20);
        inbox.deliver(json!({"id": 8, "result": {}}), 20);
        let st = inbox.lock();
        assert!(st.replies.contains_key(&7));
        assert!(!st.replies.contains_key(&8));
        assert!(st.events.is_empty());
    }

    #[test]
    fn unparsable_reply_becomes_an_error_for_its_id() {
        let lone = br#"{"id":12,"result":{"v":"\ud800"}}"#;
        assert!(serde_json::from_slice::<Value>(lone).is_err());
        assert_eq!(
            parse_message(lone),
            Some(json!({"id": 12, "error": {"message": "invalid DevTools message"}}))
        );
        for skipped in [
            &br#"{"method":"Page.x","params":{"id":3,"v":"\ud800"}}"#[..],
            br#"{"id":"3","v":"\ud800"}"#,
            br#"{"id":,"#,
            b"garbage",
        ] {
            assert_eq!(parse_message(skipped), None);
        }
        assert_eq!(
            parse_message(br#"{"id":1,"result":{}}"#),
            Some(json!({"id": 1, "result": {}}))
        );
    }
}
