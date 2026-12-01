//! The worker pool of [`Scanner::scan`]: its dispatch, its workers and
//! the calling thread's side.
//!
//! # Pool and streaming
//!
//! [`Scanner::scan`] runs `threads` workers in a `std::thread::scope`. They
//! take the rows whose fuzzer is not `homoglyph` first, each group in row
//! order, and process a copy of each row. Upstream queues from a set, in
//! hash order (L1461), so its dispatch order is arbitrary; homoglyph rows
//! are most of the candidates and few of them resolve, so taking them last
//! keeps the high-yield rows from forming a tail served by one worker.
//! Results go back to each row's own index, so the output is unchanged;
//! after a cancel or an outage-budget stop, the rows that were scanned are
//! mostly not homoglyph rows. Each final row goes back over a channel to the calling thread,
//! which writes it into the caller's slice and fires `on_row` and
//! `on_progress`; so those callbacks always run on the caller's thread,
//! one at a time. `on_debug` is called from the workers. If no worker
//! thread can be spawned, the calling thread does the work itself and
//! hands each row to the callbacks as soon as it is final.
//!
//! # Failures and cancellation
//!
//! A panic while processing one domain is caught: that row is left as it
//! was before (no half-filled rows), `on_row` still fires for it, the
//! panic goes to `on_debug` (a panic there is caught too), and the other
//! rows carry on (deviation 1). A panic in `on_row` or `on_progress`
//! stops the scan as a cancel does and then propagates to the caller of
//! `scan`. Once the cancel token fires, workers take no new rows and the
//! resolution in progress returns within about 100 ms; a row interrupted
//! this way is left as it was and gets no `on_row`. A row that had
//! finished but still awaited a DNS health verdict is written back and
//! reported with what it found.

use super::health::{self, Health, HealthConfig, RowOutcome};
use super::page::{PageRun, WorkerBrowser};
use super::{
    CancelToken, Cancelled, Debug, Lanes, PageStep, Progress, ScanCallbacks, ScanReport, Scanner,
    debug, panic_message, trust,
};
use crate::fuzzer::Permutation;
use std::panic::{self, AssertUnwindSafe};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

/// A final row, sent to the calling thread.
pub(crate) struct Done {
    pub(crate) index: usize,
    /// `None`: processing panicked and the row stays as it was.
    pub(crate) row: Option<Permutation>,
    /// A field was lost to `LifetimeTimeout`.
    pub(crate) timeout: bool,
    /// The row is `NotScanned`.
    pub(crate) not_scanned: bool,
}

/// What the workers and probes tell the calling thread.
pub(crate) enum Msg {
    Done(Box<Done>),
    /// Every resolver went down (`true`), or one came back (`false`).
    Paused(bool),
    /// The last worker has exited.
    Shutdown,
}

/// The row indices in dispatch order: the rows whose fuzzer is not
/// `homoglyph` (`*original` among them, so it stays first), then the
/// homoglyph rows, each group in row order (fix-plan Task 5).
pub(super) fn dispatch_order(rows: &[Permutation]) -> Arc<[usize]> {
    let homoglyph = |i: &usize| rows[*i].fuzzer == "homoglyph";
    let (mut order, last): (Vec<usize>, Vec<usize>) = (0..rows.len()).partition(|i| !homoglyph(i));
    order.extend(last);
    order.into()
}

/// One scan call's state shared by its workers.
struct Ctx<'s> {
    snapshot: &'s [Permutation],
    /// Cancelled by the caller's token, by the outage budget, or by the
    /// last worker to exit.
    stop: CancelToken,
    tx: mpsc::Sender<Msg>,
    /// The next position in `order` to start (`strict_parity`; the
    /// health layer keeps its own queue).
    next: AtomicUsize,
    /// Row indices in dispatch order ([`dispatch_order`]).
    order: Arc<[usize]>,
    /// Workers not yet exited.
    alive: AtomicUsize,
    health: Option<Arc<Health>>,
    on_debug: Debug<'s>,
    /// The pHash and LSH steps, if any.
    page: Option<&'s PageRun>,
    /// The wildcard verdicts per parent (`wildcard_check`).
    wildcards: Option<trust::WildcardCache>,
}

impl Ctx<'_> {
    fn next_job(&self, pump: &mut dyn FnMut()) -> Option<(usize, u8)> {
        match &self.health {
            Some(h) => h.next_job(pump),
            None if self.stop.is_cancelled() => None,
            None => {
                let n = self.next.fetch_add(1, Ordering::SeqCst);
                self.order.get(n).map(|&index| (index, 0))
            }
        }
    }

    fn finish(&self, index: usize, attempt: u8, mut row: Permutation, outcome: RowOutcome) {
        match &self.health {
            Some(h) => {
                row.dns_status = outcome.status;
                h.finish(index, attempt, row, outcome);
            }
            None => self.send(Done {
                index,
                row: Some(row),
                timeout: outcome.timeout,
                not_scanned: false,
            }),
        }
    }

    fn finish_panicked(&self, index: usize) {
        match &self.health {
            Some(h) => h.finish_panicked(index),
            None => self.send(Done {
                index,
                row: None,
                timeout: false,
                not_scanned: false,
            }),
        }
    }

    fn abandon(&self) {
        if let Some(h) = &self.health {
            h.abandon();
        }
    }

    fn send(&self, done: Done) {
        let _ = self.tx.send(Msg::Done(Box::new(done)));
    }

    /// `n` workers are gone. After the last one, the scan stops and the
    /// calling thread hears `Shutdown`.
    fn release(&self, n: usize) {
        if n == 0 || self.alive.fetch_sub(n, Ordering::SeqCst) != n {
            return;
        }
        self.stop.cancel();
        if let Some(h) = &self.health {
            h.notify();
        }
        let _ = self.tx.send(Msg::Shutdown);
    }
}

/// Releases its worker however the worker ends, panics included.
struct ExitGuard<'c, 's>(&'c Ctx<'s>);

impl Drop for ExitGuard<'_, '_> {
    fn drop(&mut self) {
        self.0.release(1);
    }
}

/// Stops the scan when the calling thread unwinds (a panicking `on_row`
/// or `on_progress`), so the workers take no new rows while the scope
/// waits for them before the panic propagates.
struct StopOnUnwind<'c, 's>(&'c Ctx<'s>);

impl Drop for StopOnUnwind<'_, '_> {
    fn drop(&mut self) {
        if thread::panicking() {
            self.0.stop.cancel();
            if let Some(h) = &self.0.health {
                h.notify();
            }
        }
    }
}

/// The calling thread's side: writes final rows back and fires the
/// callbacks.
struct Sink<'r, 'c, 'p> {
    rows: &'r mut [Permutation],
    on_row: Option<&'c mut dyn FnMut(&Permutation)>,
    on_progress: Option<&'c mut dyn FnMut(Progress)>,
    finals: Vec<bool>,
    completed: usize,
    found: usize,
    paused: bool,
    report: ScanReport,
    page: Option<&'p PageRun>,
}

impl Sink<'_, '_, '_> {
    fn progress(&mut self) {
        if let Some(f) = self.on_progress.as_mut() {
            f(Progress {
                total: self.rows.len(),
                completed: self.completed,
                found: self.found,
                paused: self.paused,
            });
        }
    }

    /// Handles one message; false for `Shutdown`.
    fn handle(&mut self, msg: Msg) -> bool {
        match msg {
            Msg::Done(done) => self.done(*done),
            Msg::Paused(paused) => {
                self.paused = paused;
                self.progress();
            }
            Msg::Shutdown => return false,
        }
        true
    }

    fn done(&mut self, done: Done) {
        if self.finals[done.index] {
            return;
        }
        self.finals[done.index] = true;
        let row = &mut self.rows[done.index];
        if let Some(new) = done.row {
            self.found =
                self.found + usize::from(new.is_registered()) - usize::from(row.is_registered());
            *row = new;
            self.report.timeouts += usize::from(done.timeout);
            self.report.not_scanned += usize::from(done.not_scanned);
            if done.not_scanned
                && let Some(page) = self.page
            {
                page.discard_screenshot(done.index);
            }
        }
        self.completed += 1;
        if let Some(f) = self.on_row.as_mut() {
            f(&self.rows[done.index]);
        }
        self.progress();
    }

    /// Handles whatever is waiting in the channel.
    fn drain(&mut self, rx: &mpsc::Receiver<Msg>) {
        while let Ok(msg) = rx.try_recv() {
            self.handle(msg);
        }
    }
}

impl Scanner {
    /// The health layer of one scan call (none with `strict_parity`).
    fn health(
        &self,
        snapshot: &Arc<[Permutation]>,
        order: &Arc<[usize]>,
        stop: &CancelToken,
        tx: &mpsc::Sender<Msg>,
    ) -> Option<Health> {
        if self.options.strict_parity {
            return None;
        }
        let hooks = &self.options.test_hooks;
        let cfg = HealthConfig {
            resolver: self.pool.template.clone(),
            tld: self.origin_tld.clone(),
            unit: hooks.health_backoff_unit.unwrap_or(Duration::from_secs(1)),
            budget: self.options.dns_outage_budget,
            log: hooks.health_log.clone(),
        };
        Some(Health::new(
            cfg,
            snapshot.clone(),
            order.clone(),
            stop.clone(),
            tx.clone(),
        ))
    }

    /// Scans `rows` in place, filling their scanner fields, and returns
    /// once every row is final, the outage budget ran out, or `cancel`
    /// fired (see the module docs).
    pub fn scan(
        &self,
        rows: &mut [Permutation],
        cancel: &CancelToken,
        callbacks: ScanCallbacks<'_>,
    ) -> ScanReport {
        let ScanCallbacks {
            on_row,
            on_progress,
            on_debug,
        } = callbacks;
        let resolver_warnings = if self.options.resolver_check {
            self.check_resolvers(cancel)
        } else {
            Vec::new()
        };
        let total = rows.len();
        if total == 0 {
            return ScanReport {
                resolver_warnings,
                ..ScanReport::default()
            };
        }
        let snapshot: Arc<[Permutation]> = rows.to_vec().into();
        let stop = cancel.child();
        let (tx, rx) = mpsc::channel::<Msg>();
        let order = dispatch_order(&snapshot);
        let health = self.health(&snapshot, &order, &stop, &tx).map(Arc::new);
        let threads = self.options.threads.clamp(1, total);
        // Dropped after the workers: its guard proxy outlives every browser.
        let page = PageRun::new(
            &self.options,
            &self.origin,
            &self.page_refs,
            self.registry.as_ref(),
            self.proxies.as_ref(),
        );
        let ctx = Ctx {
            snapshot: &snapshot,
            stop,
            tx,
            next: AtomicUsize::new(0),
            order,
            alive: AtomicUsize::new(threads),
            health,
            on_debug,
            page: page.as_ref(),
            wildcards: self
                .options
                .wildcard_check
                .then(trust::WildcardCache::default),
        };
        let mut sink = Sink {
            found: rows.iter().filter(|r| r.is_registered()).count(),
            rows,
            on_row,
            on_progress,
            finals: vec![false; total],
            completed: 0,
            paused: false,
            report: ScanReport::default(),
            page: page.as_ref(),
        };
        #[cfg(test)]
        let inline = self.force_inline;
        #[cfg(not(test))]
        let inline = false;

        thread::scope(|s| {
            let _stop_on_unwind = StopOnUnwind(&ctx);
            let mut spawned = 0;
            for n in 0..threads {
                if inline {
                    break;
                }
                let ctx = &ctx;
                let worker = thread::Builder::new()
                    .name(format!("dnstwist-scan-{n}"))
                    .spawn_scoped(s, move || self.worker(ctx, &mut || {}));
                if worker.is_ok() {
                    spawned += 1;
                }
            }
            if spawned == 0 {
                // No thread to be had: work on this one, handing each row
                // to the callbacks as soon as it is final.
                ctx.release(threads - 1);
                self.worker(&ctx, &mut || sink.drain(&rx));
            } else {
                ctx.release(threads - spawned);
                for msg in rx.iter() {
                    if !sink.handle(msg) {
                        break;
                    }
                }
            }
        });
        // With `strict_parity` only `timeouts` is counted.
        let (outage_exceeded, servfail_outage) = match &ctx.health {
            Some(h) => {
                h.join();
                h.outcome()
            }
            None => (false, false),
        };
        sink.drain(&rx);
        if !outage_exceeded && let Some(h) = &ctx.health {
            // Cancelled: rows that finished but still awaited a verdict
            // keep what they found (the verdict is abandoned).
            for done in h.take_pending() {
                sink.done(done);
            }
        }
        if outage_exceeded {
            for (index, original) in snapshot.iter().enumerate() {
                if !sink.finals[index] {
                    sink.done(Done {
                        index,
                        row: Some(health::not_scanned(original)),
                        timeout: false,
                        not_scanned: true,
                    });
                }
            }
        }
        sink.report.outage_exceeded = outage_exceeded;
        sink.report.servfail_outage = servfail_outage;
        sink.report.resolver_warnings = resolver_warnings;
        sink.report
    }

    /// One worker: takes rows until there are none left or the scan
    /// stopped. Each row is processed on a copy; a panic is caught and
    /// reported as a row left as it was. `pump` runs between rows.
    fn worker(&self, ctx: &Ctx<'_>, pump: &mut dyn FnMut()) {
        let _exit = ExitGuard(ctx);
        let lanes = Lanes {
            main: self.pool.lane(ctx.health.clone()),
            aaaa: self.pool.lane(ctx.health.clone()),
            mx: self.pool.lane(ctx.health.clone()),
        };
        // Dropped (its Chrome killed) however the worker ends.
        let mut browser = WorkerBrowser::default();
        loop {
            pump();
            let Some((index, attempt)) = ctx.next_job(pump) else {
                break;
            };
            let original = &ctx.snapshot[index];
            let mut row = original.clone();
            let page = PageStep {
                run: ctx.page,
                index,
                browser: &mut browser,
            };
            let result = panic::catch_unwind(AssertUnwindSafe(|| {
                self.process(
                    &mut row,
                    &lanes,
                    &ctx.stop,
                    ctx.on_debug,
                    ctx.wildcards.as_ref(),
                    page,
                )
            }));
            match result {
                Ok(Ok(outcome)) => ctx.finish(index, attempt, row, outcome),
                Ok(Err(Cancelled)) => {
                    // The row stays as it was: no screenshot either.
                    if let Some(page) = ctx.page {
                        page.discard_screenshot(index);
                    }
                    ctx.abandon();
                    break;
                }
                Err(payload) => {
                    // The browser may be mid-command: throw it away. The
                    // row stays as it was: no screenshot either.
                    browser.discard();
                    if let Some(page) = ctx.page {
                        page.discard_screenshot(index);
                    }
                    let msg = panic_message(payload.as_ref());
                    // The user's callback may panic too: that must not
                    // take the worker down with the row (deviation 1).
                    let _ = panic::catch_unwind(AssertUnwindSafe(|| {
                        debug(ctx.on_debug, || {
                            format!("{}: scanning panicked: {msg}", original.domain)
                        });
                    }));
                    ctx.finish_panicked(index);
                }
            }
        }
        browser.finish();
        pump();
    }
}
