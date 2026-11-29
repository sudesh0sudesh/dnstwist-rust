//! SIGINT and SIGTERM, as upstream's `signal_handler` (L1317-1325) ends a
//! run: `\nstopping threads... ` on stderr once the workers have started,
//! then the `KeyboardInterrupt` that Python prints for the exception the
//! handler raises, and death by SIGINT (Python's exit for an uncaught
//! KeyboardInterrupt, whichever of the two signals came). No result is
//! printed and the workers are not waited for.

use crate::scanner::CancelToken;
use signal_hook::consts::{SIGINT, SIGTERM};
use signal_hook::iterator::Signals;
use std::io::{self, Write};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;

/// What the handler acts on.
#[derive(Clone, Debug, Default)]
pub(super) struct Interrupt {
    /// Stops the scan and the registration lookups.
    pub cancel: CancelToken,
    /// Upstream's `threads` list is not empty: the scan workers have
    /// started (it stays so after they finish).
    pub started: Arc<AtomicBool>,
}

impl Interrupt {
    /// The workers are about to start.
    pub fn start(&self) {
        self.started.store(true, Ordering::SeqCst);
    }
}

/// Handles SIGINT and SIGTERM from now on, on a thread of its own. If the
/// handler cannot be installed, the signals keep their default action.
pub(super) fn install(interrupt: &Interrupt) {
    let Ok(mut signals) = Signals::new([SIGINT, SIGTERM]) else {
        return;
    };
    let interrupt = interrupt.clone();
    let _ = thread::Builder::new()
        .name("dnstwist-signals".to_string())
        .spawn(move || {
            if signals.forever().next().is_some() {
                interrupt.cancel.cancel();
                let mut stderr = io::stderr();
                if interrupt.started.load(Ordering::SeqCst) {
                    let _ = stderr.write_all(b"\nstopping threads... \n");
                }
                let _ = stderr.write_all(b"KeyboardInterrupt\n");
                let _ = stderr.flush();
                // Restores SIGINT's default action and raises it; aborts
                // if that fails.
                let _ = signal_hook::low_level::emulate_default_handler(SIGINT);
            }
        });
}
