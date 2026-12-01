//! What [`Scanner::scan`](super::Scanner::scan) takes and gives back
//! besides the rows: its callbacks, the progress they are given and the
//! run's report.

use super::trust;
use crate::fuzzer::Permutation;

/// How far a scan has got, as upstream's progress line counts it.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Progress {
    /// Rows to scan.
    pub total: usize,
    /// Rows finished so far.
    pub completed: usize,
    /// Rows that are registered (any scanner field present), finished or
    /// not, like upstream's `sum(is_registered() for x in domains)`.
    pub found: usize,
    /// Every DNS resolver is down and the workers wait for one to come
    /// back (deviation 20). Reported when it starts and when it ends.
    pub paused: bool,
}

/// What a finished [`Scanner::scan`](super::Scanner::scan) has to say about the run.
#[non_exhaustive]
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ScanReport {
    /// Rows with at least one DNS field lost to a resolution timeout.
    pub timeouts: usize,
    /// Rows left `NotScanned` by a DNS outage or the outage budget
    /// (deviation 20).
    pub not_scanned: usize,
    /// The DNS outage budget ran out and the scan stopped early.
    pub outage_exceeded: bool,
    /// A resolver failed the recursion check after a run of `!ServFail`
    /// rows, or its recursion check got only refusals, and it had not
    /// recovered at the end.
    ///
    /// With `strict_parity`, only `timeouts` is counted: the other
    /// fields stay 0 and false.
    pub servfail_outage: bool,
    /// What the resolver check found before the scan
    /// ([`ScanOptions::resolver_check`](super::ScanOptions::resolver_check);
    /// deviation 30): empty when it is off or every resolver passed.
    pub resolver_warnings: Vec<trust::ResolverWarning>,
}

/// Callbacks for [`Scanner::scan`](super::Scanner::scan) and [`run`](crate::run). `on_row` and
/// `on_progress` run on the thread that called `scan`, so they need not
/// be `Send`; `on_debug` runs on the worker threads.
///
/// Start from [`new`](Self::new) (or `default()`), which sets none, and
/// add callbacks with the methods of the same names:
///
/// ```
/// # use dnstwist::{Permutation, Progress, ScanCallbacks};
/// let mut found = Vec::new();
/// let mut on_row = |row: &Permutation| found.push(row.domain.clone());
/// let mut on_progress = |p: Progress| eprintln!("{}/{}", p.completed, p.total);
/// let on_debug = |msg: &str| eprintln!("debug: {msg}");
/// let callbacks = ScanCallbacks::new()
///     .on_row(&mut on_row)
///     .on_progress(&mut on_progress)
///     .on_debug(&on_debug);
/// # drop(callbacks);
/// ```
///
/// A panic in `on_row` or `on_progress` stops the scan (workers take no
/// new rows) and then propagates to the caller of `scan`. A panic in
/// `on_debug` is caught and treated as a failure of the row being
/// processed (deviation 1).
#[non_exhaustive]
#[derive(Default)]
pub struct ScanCallbacks<'a> {
    /// Called with each row once it is final, in the order rows finish:
    /// mostly the rows whose fuzzer is not `homoglyph` first, as they are
    /// scanned first (also with `strict_parity`).
    pub on_row: Option<&'a mut dyn FnMut(&Permutation)>,
    /// Called after each final row, and when a DNS pause starts or ends.
    pub on_progress: Option<&'a mut dyn FnMut(Progress)>,
    /// Called with the text of each error upstream passes to `_debug`.
    pub on_debug: Option<&'a (dyn Fn(&str) + Sync)>,
}

impl<'a> ScanCallbacks<'a> {
    /// No callbacks.
    pub fn new() -> ScanCallbacks<'a> {
        ScanCallbacks::default()
    }

    /// Sets `on_row`: called with each row once it is final.
    pub fn on_row(mut self, f: &'a mut dyn FnMut(&Permutation)) -> ScanCallbacks<'a> {
        self.on_row = Some(f);
        self
    }

    /// Sets `on_progress`: called after each final row, and when a DNS
    /// pause starts or ends.
    pub fn on_progress(mut self, f: &'a mut dyn FnMut(Progress)) -> ScanCallbacks<'a> {
        self.on_progress = Some(f);
        self
    }

    /// Sets `on_debug`: called, from the worker threads, with the text of
    /// each error upstream passes to `_debug`.
    pub fn on_debug(mut self, f: &'a (dyn Fn(&str) + Sync)) -> ScanCallbacks<'a> {
        self.on_debug = Some(f);
        self
    }
}
