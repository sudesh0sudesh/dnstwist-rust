//! SIGINT and SIGTERM, as upstream's `signal_handler` (L1317-1325) ends a
//! run: `\nstopping threads... ` on stderr once the workers have started,
//! then the `KeyboardInterrupt` that Python prints for the exception the
//! handler raises, and death by SIGINT (Python's exit for an uncaught
//! KeyboardInterrupt, whichever of the two signals came; exit status 130
//! where a signal cannot kill the process, as PID 1). No result is
//! printed and the workers are not waited for. The run's browsers (the
//! pHash probe, the reference render, the scan's) are killed and their
//! profile directories removed before the process dies.

use crate::scanner::{BrowserRegistry, CancelToken};
use signal_hook::consts::{SIGINT, SIGTERM};
use signal_hook::iterator::Signals;
use std::io::{self, Write};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::Duration;

/// What the handler acts on.
#[derive(Clone, Debug, Default)]
pub(super) struct Interrupt {
    /// Stops the scan and the registration lookups.
    pub cancel: CancelToken,
    /// Upstream's `threads` list is not empty: the scan workers have
    /// started (it stays so after they finish).
    pub started: Arc<AtomicBool>,
    /// A signal came: the handler owns the rest of the run.
    pub interrupted: Arc<AtomicBool>,
    /// The run's browsers, killed by the handler.
    pub registry: BrowserRegistry,
}

impl Interrupt {
    /// The workers are about to start.
    pub fn start(&self) {
        self.started.store(true, Ordering::SeqCst);
    }

    /// Called before every write and before the run returns: once a
    /// signal came, never comes back, so that nothing more is printed and
    /// the process does not exit on its own. The handler thread finishes
    /// its stderr lines and kills the process with SIGINT, as upstream's
    /// KeyboardInterrupt, raised in the main thread, stops it on the spot.
    pub fn halt_if_interrupted(&self) {
        if self.interrupted.load(Ordering::SeqCst) {
            loop {
                thread::park();
            }
        }
    }
}

/// Handles SIGINT and SIGTERM from now on, on a thread of its own. If the
/// handler cannot be installed, the signals keep their default action.
pub(super) fn install(interrupt: &Interrupt, write_delay: Option<Duration>) {
    let Ok(mut signals) = Signals::new([SIGINT, SIGTERM]) else {
        return;
    };
    let interrupt = interrupt.clone();
    let _ = thread::Builder::new()
        .name("dnstwist-signals".to_string())
        .spawn(move || {
            if signals.forever().next().is_some() {
                // First, so that the main thread stops printing before the
                // cancelled scan can return.
                interrupt.interrupted.store(true, Ordering::SeqCst);
                interrupt.cancel.cancel();
                // Chrome runs in process groups of its own: SIGINT would
                // not reach it.
                interrupt.registry.kill_all();
                if let Some(delay) = write_delay {
                    thread::sleep(delay);
                }
                let mut stderr = io::stderr();
                if interrupt.started.load(Ordering::SeqCst) {
                    let _ = stderr.write_all(b"\nstopping threads... \n");
                }
                let _ = stderr.write_all(b"KeyboardInterrupt\n");
                let _ = stderr.flush();
                die_by_sigint();
            }
        });
}

/// Dies by SIGINT: restores its default action and raises it. When that
/// does not end the process (as the init of a PID namespace, PID 1 in a
/// container, the kernel drops a default-action signal it sends itself),
/// exits 130, as a shell reports a death by SIGINT and as CPython exits
/// there (final review M3).
fn die_by_sigint() -> ! {
    // SAFETY: an all-zero `sigaction` with `SIG_DFL` and an all-zero
    // signal set filled by `sigemptyset` are valid arguments; none of
    // these calls touches memory of ours beyond them.
    unsafe {
        let mut action: libc::sigaction = std::mem::zeroed();
        action.sa_sigaction = libc::SIG_DFL;
        libc::sigaction(SIGINT, &action, std::ptr::null_mut());
        let mut set: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut set);
        libc::sigaddset(&mut set, SIGINT);
        libc::pthread_sigmask(libc::SIG_UNBLOCK, &set, std::ptr::null_mut());
        libc::raise(SIGINT);
    }
    std::process::exit(130)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc;

    #[test]
    fn halt_returns_only_without_a_signal() {
        let interrupt = Interrupt::default();
        interrupt.halt_if_interrupted();
        interrupt.interrupted.store(true, Ordering::SeqCst);
        let (tx, rx) = mpsc::channel();
        let parked = interrupt.clone();
        // The thread stays parked until the test process ends.
        thread::spawn(move || {
            parked.halt_if_interrupted();
            let _ = tx.send(());
        });
        assert!(rx.recv_timeout(Duration::from_millis(200)).is_err());
    }
}
