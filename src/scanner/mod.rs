//! Live scanning, ported from upstream's `Scanner` (Plan 2).
//!
//! So far this holds the DNS wire layer and transports (`dns`), the
//! connect and sliced-wait helpers (`net`), the cancellation token and the
//! test hooks. The scanner pipeline itself arrives with Task 4.

pub(crate) mod dns;
pub(crate) mod net;
pub(crate) mod options;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

/// Cooperative cancellation shared between a caller and scanner threads.
///
/// Every blocking network wait is cut into slices of at most 100 ms that
/// check this token, so a cancelled operation returns within about 100 ms.
#[derive(Clone, Debug, Default)]
pub struct CancelToken(Arc<AtomicBool>);

impl CancelToken {
    /// A token that is not cancelled.
    pub fn new() -> CancelToken {
        CancelToken::default()
    }

    /// Cancels every operation holding a clone of this token.
    pub fn cancel(&self) {
        self.0.store(true, Ordering::SeqCst);
    }

    /// Whether [`cancel`](Self::cancel) was called on any clone.
    pub fn is_cancelled(&self) -> bool {
        self.0.load(Ordering::SeqCst)
    }
}
