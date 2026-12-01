//! DNS health handling (deviation 20): per-resolver circuit breakers with
//! control probes, pause and re-queue during outages, a cumulative outage
//! budget, and each row's final verdict.
//!
//! One [`Health`] lives per [`Scanner::scan`](super::Scanner::scan) call,
//! so the scanner stays re-entrant. "Resolver" here means one configured
//! nameserver (an index into the resolver's list); an *attempt* is one
//! exchange with it.
//!
//! # Resolver states
//!
//! - **Healthy.** Consecutive attempt timeouts form a *streak*, which any
//!   answer from the resolver ends ("cleared"). The third timeout in a
//!   streak makes it Suspect.
//! - **Suspect.** Still used. One probe runs for it (never more than one
//!   per resolver): `. NS` (any parseable reply passes), then the
//!   recursion check `<16 random hex>.<origin tld> A` (NOERROR or
//!   NXDOMAIN passes; a timeout, SERVFAIL, REFUSED, any other rcode or a
//!   DoH status outside 2xx fails). Both go only to that resolver, with
//!   `dns_timeout`, and each is asked twice before it counts as failed.
//!   Pass: Healthy, streak cleared. Fail: Down, streak failed.
//! - **Down.** Left out of every resolution that starts from now on, and
//!   re-probed after 1, 2, 4, 8, 16, then every 30 backoff units (1 s
//!   each), back to Healthy on a pass. A resolution already in flight
//!   keeps it: nothing is taken out of a resolution by this layer.
//!
//! # Rows
//!
//! A finished row is *final* unless its DNS lookups failed
//! (`LifetimeTimeout` or `NoNameservers`) on attempts whose verdict is
//! still open, or ended up failed:
//!
//! - attempts in a streak that is still open wait for it to end;
//! - attempts against a Down resolver, or in a streak that ended in a
//!   failed probe, send the row back to the queue, once: it is scanned
//!   again from scratch. A second failure leaves it `NotScanned`.
//!
//! A row with any `NoNameservers` lookup (`!ServFail`) waits too, as part
//! of the current SERVFAIL run. Five rows in a run whose lookups *all*
//! ended so trigger the recursion check on every resolver not Down. A
//! failure counts like a failed probe: the resolver goes Down and every
//! row of the run is re-queued. Passes leave them final. A row without
//! `!ServFail` ends the run and makes its rows final.
//!
//! A lookup whose first resolution timed out is resolved once more before
//! the row finishes (deviation 26, in the scanner's `DnsLane`). Its tags
//! are dropped when the retry gets any other result, and both
//! resolutions' tags are kept when it fails too.
//!
//! When no row is left to start and none is being processed, rows still
//! waiting are settled: a short SERVFAIL run is final, and a streak on a
//! Healthy resolver is verified with a probe. So a row is re-queued only
//! when a probe really failed, and workers exit only when no verdict is
//! pending.
//!
//! # Pause and budget
//!
//! While every resolver is Down, resolutions wait at the seam (in slices
//! of 50 ms that check the cancel token) and the caller hears
//! `Progress { paused: true, .. }`.
//!
//! The outage budget is wall-clock time: it runs from the moment the last
//! resolver goes Down until one comes back, whether or not any worker is
//! waiting (one may be busy with a banner or rendering a page). These
//! outages are summed over the scan; past `dns_outage_budget` the scan
//! stops and every unfinished row becomes `NotScanned`.

use super::dns::resolver::{AttemptOutcome, Resolver, name_from_text};
use super::dns::transport::TransportError;
use super::{CancelToken, Done, Msg};
use crate::fuzzer::{DnsStatus, Permutation};
use hickory_proto::rr::{Name, RecordType};
use std::collections::{HashMap, HashSet, VecDeque};
use std::fmt::Write as _;
use std::sync::mpsc::Sender;
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

/// Consecutive attempt timeouts that make a resolver Suspect.
const SUSPECT_AFTER: u32 = 3;
/// Consecutive `!ServFail`-only rows that trigger the recursion check.
pub(crate) const SERVFAIL_ROWS: usize = 5;
/// The longest re-probe backoff, in units.
const MAX_BACKOFF_UNITS: u32 = 30;
/// The longest single wait on the condition variable.
const WAIT_SLICE: Duration = Duration::from_millis(50);
/// Tries per probe question before it counts as failed.
const PROBE_TRIES: usize = 2;

/// How one probe ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ProbeVerdict {
    Pass,
    /// No usable reply (timeouts, transport errors).
    Fail,
    /// The recursion check got answers, all with a failing rcode.
    RecursionRefused,
}

/// What one failed lookup's attempts tie its row to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Tag {
    /// A timeout streak `(resolver, streak id)`: its end decides.
    Streak(usize, u64),
    /// An attempt against a resolver already Down.
    Failed,
}

/// How a processed row's lookups ended, for [`Health::finish`].
#[derive(Debug, Default)]
pub(crate) struct RowOutcome {
    /// A field was lost to `LifetimeTimeout`.
    pub timeout: bool,
    /// The row's [`DnsStatus`], by precedence over its lookups.
    pub status: Option<DnsStatus>,
    /// From lookups that failed with `LifetimeTimeout` or `NoNameservers`.
    pub tags: Vec<Tag>,
    /// Some lookup ended in `NoNameservers` (`!ServFail`).
    pub servfail: bool,
}

impl RowOutcome {
    /// Adds one lookup's status (by precedence) and tags.
    pub(crate) fn note(&mut self, status: DnsStatus, tags: Vec<Tag>) {
        self.status = Some(self.status.map_or(status, |s| s.max(status)));
        self.servfail |= status == DnsStatus::ServFail;
        self.tags.extend(tags);
    }
}

/// What the health layer needs from the scanner.
pub(crate) struct HealthConfig {
    /// The upstream-configured resolver: its nameservers, transport and
    /// per-attempt timeout serve the probes.
    pub resolver: Resolver,
    /// The origin's public suffix, for the recursion check's name.
    pub tld: String,
    /// The backoff unit (1 s, or a test hook).
    pub unit: Duration,
    pub budget: Duration,
    pub log: Option<Arc<Mutex<Vec<String>>>>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    Healthy,
    Suspect,
    Down,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    /// Liveness (`. NS`), then the recursion check.
    Full,
    /// The recursion check alone (SERVFAIL outages).
    Recursion,
}

/// A resolver's probe, scheduled or running.
struct Job {
    kind: Kind,
    due: Instant,
    running: bool,
    /// SERVFAIL runs waiting on this verdict.
    servfail_runs: Vec<u64>,
}

struct Res {
    phase: Phase,
    /// Timeouts in the open streak.
    timeouts: u32,
    /// The id of the open (or last) streak.
    streak: u64,
    streak_open: bool,
    /// Streaks that ended in a failed probe.
    failed: HashSet<u64>,
    job: Option<Job>,
    /// A thread runs this resolver's probes. Without one (it could not be
    /// spawned), the workers run them between rows.
    thread: bool,
    /// Failed re-probes since the resolver went Down.
    backoff: u32,
    /// Down because of a SERVFAIL outage.
    servfail: bool,
}

/// A processed row waiting for verdicts.
struct Pending {
    index: usize,
    attempt: u8,
    row: Permutation,
    timeout: bool,
    streaks: Vec<(usize, u64)>,
    servfail_run: Option<u64>,
}

/// One SERVFAIL recursion check.
struct ServfailCheck {
    outstanding: usize,
    failed: bool,
}

#[derive(Default)]
struct ServfailRun {
    /// The current run's id.
    id: u64,
    /// `!ServFail`-only rows in it.
    count: usize,
    /// Its recursion check has started.
    checking: bool,
}

struct State {
    res: Vec<Res>,
    total: usize,
    /// The next position in `Health::order` never started.
    next: usize,
    /// Rows to scan again (their second attempt).
    retry: VecDeque<usize>,
    /// Rows being processed.
    in_flight: usize,
    pending: Vec<Pending>,
    run: ServfailRun,
    checks: HashMap<u64, ServfailCheck>,
    /// Since when every resolver has been Down.
    down_since: Option<Instant>,
    /// Earlier all-down time, summed.
    down_total: Duration,
    outage_exceeded: bool,
}

enum Verdict {
    Final,
    Requeue,
    Wait,
}

/// The DNS health layer of one scan (see the module docs).
pub(crate) struct Health {
    cfg: HealthConfig,
    /// The scan's stop token: cancelled by the caller's token, by the
    /// budget, or when the last worker exits.
    stop: CancelToken,
    tx: Sender<Msg>,
    /// The rows as they were before the scan.
    snapshot: Arc<[Permutation]>,
    /// Row indices in dispatch order (non-homoglyph rows first); `next`
    /// is a position in it. Everything else is keyed by row index.
    order: Arc<[usize]>,
    state: Mutex<State>,
    cv: Condvar,
    threads: Mutex<Vec<JoinHandle<()>>>,
}

impl Health {
    pub(crate) fn new(
        cfg: HealthConfig,
        snapshot: Arc<[Permutation]>,
        order: Arc<[usize]>,
        stop: CancelToken,
        tx: Sender<Msg>,
    ) -> Health {
        debug_assert_eq!(order.len(), snapshot.len());
        let total = snapshot.len();
        let res = (0..cfg.resolver.nameservers.len())
            .map(|_| Res {
                phase: Phase::Healthy,
                timeouts: 0,
                streak: 0,
                streak_open: false,
                failed: HashSet::new(),
                job: None,
                thread: false,
                backoff: 0,
                servfail: false,
            })
            .collect();
        Health {
            cfg,
            snapshot,
            order,
            stop,
            tx,
            state: Mutex::new(State {
                res,
                total,
                next: 0,
                retry: VecDeque::new(),
                in_flight: 0,
                pending: Vec::new(),
                run: ServfailRun::default(),
                checks: HashMap::new(),
                down_since: None,
                down_total: Duration::ZERO,
                outage_exceeded: false,
            }),
            cv: Condvar::new(),
            threads: Mutex::new(Vec::new()),
        }
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn wait<'a>(&self, st: MutexGuard<'a, State>, d: Duration) -> MutexGuard<'a, State> {
        self.cv
            .wait_timeout(st, d.min(WAIT_SLICE))
            .unwrap_or_else(PoisonError::into_inner)
            .0
    }

    fn log(&self, event: impl FnOnce() -> String) {
        if let Some(log) = &self.cfg.log {
            log.lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(event());
        }
    }

    /// Wakes every waiter (the scan is ending).
    pub(crate) fn notify(&self) {
        self.cv.notify_all();
    }

    // ------------------------------------------------------------ workers

    /// The next row to scan and its attempt (0, or 1 for a retry), or
    /// `None` once the scan stopped or no row is left and no verdict is
    /// pending. Meanwhile it settles waiting rows and runs orphaned
    /// probes; `pump` runs between waits.
    pub(crate) fn next_job(self: &Arc<Self>, pump: &mut dyn FnMut()) -> Option<(usize, u8)> {
        let mut st = self.lock();
        loop {
            if self.stop.is_cancelled() {
                return None;
            }
            if let Some(index) = st.retry.pop_front() {
                st.in_flight += 1;
                return Some((index, 1));
            }
            if st.next < st.total {
                let index = self.order[st.next];
                st.next += 1;
                st.in_flight += 1;
                return Some((index, 0));
            }
            if st.pending.is_empty() {
                self.cv.notify_all();
                return None;
            }
            if st.in_flight == 0 {
                self.flush(&mut st);
                if !st.retry.is_empty() || st.pending.is_empty() {
                    continue;
                }
            }
            if self.check_budget(&mut st) {
                return None;
            }
            st = self.run_orphan(st);
            drop(st);
            pump();
            st = self.lock();
            if st.retry.is_empty() && !st.pending.is_empty() && !self.stop.is_cancelled() {
                st = self.wait(st, WAIT_SLICE);
            }
        }
    }

    /// The seam before each resolution: waits while every resolver is
    /// Down, then returns the resolvers to use (`None`: all of them, so
    /// the shuffle draws exactly as without this layer). `Err` when the
    /// scan stopped meanwhile.
    pub(crate) fn wait_allowed(
        self: &Arc<Self>,
        cancel: &CancelToken,
    ) -> Result<Option<Vec<usize>>, ()> {
        let mut st = self.lock();
        loop {
            if cancel.is_cancelled() || self.check_budget(&mut st) {
                return Err(());
            }
            if !all_down(&st) {
                if st.res.iter().all(|r| r.phase != Phase::Down) {
                    return Ok(None);
                }
                let allowed = (0..st.res.len())
                    .filter(|&r| st.res[r].phase != Phase::Down)
                    .collect();
                return Ok(Some(allowed));
            }
            st = self.run_orphan(st);
            if all_down(&st) {
                st = self.wait(st, WAIT_SLICE);
            }
        }
    }

    /// One attempt's outcome against resolver `r`. Returns the tag that
    /// ties a failed resolution to this attempt's verdict, if any.
    pub(crate) fn observe(self: &Arc<Self>, r: usize, outcome: AttemptOutcome) -> Option<Tag> {
        let mut st = self.lock();
        let res = &mut st.res[r];
        match (res.phase, outcome) {
            (Phase::Down, _) => Some(Tag::Failed),
            (phase, AttemptOutcome::Timeout) => {
                if !res.streak_open {
                    res.streak += 1;
                    res.streak_open = true;
                    res.timeouts = 0;
                }
                res.timeouts += 1;
                let tag = Tag::Streak(r, res.streak);
                if phase == Phase::Healthy && res.timeouts >= SUSPECT_AFTER {
                    res.phase = Phase::Suspect;
                    self.log(|| format!("suspect {r}"));
                    self.want_probe(&mut st, r, Kind::Full, None);
                }
                Some(tag)
            }
            (Phase::Suspect, _) => Some(Tag::Streak(r, res.streak)),
            (Phase::Healthy, AttemptOutcome::Answered) => {
                if res.streak_open {
                    // It answered: the streak was the names, not the resolver.
                    res.streak_open = false;
                    res.timeouts = 0;
                    self.settle(&mut st);
                }
                None
            }
            (Phase::Healthy, AttemptOutcome::Error) => None,
        }
    }

    /// A processed row: final, waiting for verdicts, or re-queued.
    pub(crate) fn finish(
        self: &Arc<Self>,
        index: usize,
        attempt: u8,
        row: Permutation,
        outcome: RowOutcome,
    ) {
        let mut st = self.lock();
        st.in_flight -= 1;
        if outcome.tags.contains(&Tag::Failed) {
            self.requeue(&mut st, index, attempt);
        } else {
            // Any `!ServFail` ties the row to the current run's verdict;
            // only `!ServFail`-only rows count towards the check, and only
            // a row without `!ServFail` ends the run.
            let servfail_run = if outcome.servfail {
                let id = st.run.id;
                if outcome.status == Some(DnsStatus::ServFail) {
                    st.run.count += 1;
                    if st.run.count >= SERVFAIL_ROWS && !st.run.checking {
                        self.start_servfail_check(&mut st, id);
                    }
                }
                Some(id)
            } else {
                new_run(&mut st);
                None
            };
            let streaks = outcome
                .tags
                .iter()
                .filter_map(|t| match t {
                    Tag::Streak(r, s) => Some((*r, *s)),
                    Tag::Failed => None,
                })
                .collect();
            st.pending.push(Pending {
                index,
                attempt,
                row,
                timeout: outcome.timeout,
                streaks,
                servfail_run,
            });
            self.settle(&mut st);
        }
        self.cv.notify_all();
    }

    /// A row whose processing panicked: final, left as it was.
    pub(crate) fn finish_panicked(&self, index: usize) {
        let mut st = self.lock();
        st.in_flight -= 1;
        self.send_done(Done {
            index,
            row: None,
            timeout: false,
            not_scanned: false,
        });
        self.cv.notify_all();
    }

    /// A row abandoned because the scan stopped.
    pub(crate) fn abandon(&self) {
        let mut st = self.lock();
        st.in_flight -= 1;
        self.cv.notify_all();
    }

    // ------------------------------------------------------------ end of scan

    /// Waits for the probe threads, once the scan has stopped.
    pub(crate) fn join(&self) {
        self.cv.notify_all();
        loop {
            let handle = self
                .threads
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .pop();
            match handle {
                Some(h) => {
                    let _ = h.join();
                }
                None => break,
            }
        }
    }

    /// Rows that finished but still await a verdict, in row order, as
    /// final rows with what they found (the scan was cancelled).
    pub(crate) fn take_pending(&self) -> Vec<Done> {
        let mut st = self.lock();
        let mut pending = std::mem::take(&mut st.pending);
        pending.sort_by_key(|p| p.index);
        pending
            .into_iter()
            .map(|p| Done {
                index: p.index,
                row: Some(p.row),
                timeout: p.timeout,
                not_scanned: false,
            })
            .collect()
    }

    /// `(outage_exceeded, servfail_outage)` for the report.
    pub(crate) fn outcome(&self) -> (bool, bool) {
        let st = self.lock();
        let servfail = st.res.iter().any(|r| r.phase == Phase::Down && r.servfail);
        (st.outage_exceeded, servfail)
    }

    // ------------------------------------------------------------ verdicts

    fn send_done(&self, done: Done) {
        let _ = self.tx.send(Msg::Done(Box::new(done)));
    }

    /// Re-queues a failed row once; a second failure is `NotScanned`.
    fn requeue(&self, st: &mut State, index: usize, attempt: u8) {
        let original = &self.snapshot[index];
        if attempt == 0 {
            self.log(|| format!("requeue {}", original.domain));
            st.retry.push_back(index);
        } else {
            self.log(|| format!("not_scanned {}", original.domain));
            self.send_done(Done {
                index,
                row: Some(not_scanned(original)),
                timeout: false,
                not_scanned: true,
            });
        }
    }

    fn verdict(st: &State, p: &Pending) -> Verdict {
        let mut wait = false;
        for &(r, s) in &p.streaks {
            let res = &st.res[r];
            if res.failed.contains(&s) {
                return Verdict::Requeue;
            }
            wait |= res.streak_open && res.streak == s;
        }
        if let Some(id) = p.servfail_run {
            match st.checks.get(&id) {
                Some(c) if c.failed => return Verdict::Requeue,
                Some(c) => wait |= c.outstanding > 0,
                None => wait |= id == st.run.id,
            }
        }
        if wait { Verdict::Wait } else { Verdict::Final }
    }

    /// Releases every waiting row whose verdicts are all in.
    fn settle(&self, st: &mut State) {
        let mut i = 0;
        while i < st.pending.len() {
            match Health::verdict(st, &st.pending[i]) {
                Verdict::Wait => i += 1,
                Verdict::Final => {
                    let p = st.pending.swap_remove(i);
                    self.send_done(Done {
                        index: p.index,
                        row: Some(p.row),
                        timeout: p.timeout,
                        not_scanned: false,
                    });
                }
                Verdict::Requeue => {
                    let p = st.pending.swap_remove(i);
                    self.requeue(st, p.index, p.attempt);
                }
            }
        }
        self.cv.notify_all();
    }

    /// Nothing is left to start or in flight: settle what still waits.
    fn flush(self: &Arc<Self>, st: &mut State) {
        if !st.run.checking {
            // Fewer than five `!ServFail`-only rows at the end: final.
            new_run(st);
        }
        let mut verify = Vec::new();
        for p in &st.pending {
            for &(r, s) in &p.streaks {
                let res = &st.res[r];
                if res.phase == Phase::Healthy
                    && res.streak_open
                    && res.streak == s
                    && res.job.is_none()
                    && !verify.contains(&r)
                {
                    verify.push(r);
                }
            }
        }
        for r in verify {
            self.log(|| format!("verify {r}"));
            self.want_probe(st, r, Kind::Full, None);
        }
        self.settle(st);
    }

    fn start_servfail_check(self: &Arc<Self>, st: &mut State, id: u64) {
        self.log(|| "servfail_check".to_string());
        st.run.checking = true;
        let targets: Vec<usize> = (0..st.res.len())
            .filter(|&r| st.res[r].phase != Phase::Down)
            .collect();
        st.checks.insert(
            id,
            ServfailCheck {
                outstanding: targets.len(),
                // Nothing left to ask: their resolvers are all Down.
                failed: targets.is_empty(),
            },
        );
        for r in targets {
            self.want_probe(st, r, Kind::Recursion, Some(id));
        }
    }

    // ------------------------------------------------------------ probes

    /// Schedules a probe of `kind` for `r` now, or joins the one it has.
    fn want_probe(self: &Arc<Self>, st: &mut State, r: usize, kind: Kind, run: Option<u64>) {
        let res = &mut st.res[r];
        match &mut res.job {
            Some(job) => {
                if kind == Kind::Full && !job.running {
                    job.kind = Kind::Full;
                }
                job.servfail_runs.extend(run);
            }
            None => {
                res.job = Some(Job {
                    kind,
                    due: Instant::now(),
                    running: false,
                    servfail_runs: run.into_iter().collect(),
                });
            }
        }
        self.ensure_thread(st, r);
    }

    /// Starts `r`'s probe thread if it has none. If the thread cannot be
    /// spawned, the workers run the probe (see [`run_orphan`](Self::run_orphan)).
    fn ensure_thread(self: &Arc<Self>, st: &mut State, r: usize) {
        if st.res[r].thread || self.stop.is_cancelled() {
            return;
        }
        let me = Arc::clone(self);
        let spawned = thread::Builder::new()
            .name("dnstwist-probe".into())
            .spawn(move || me.probe_loop(r));
        if let Ok(handle) = spawned {
            st.res[r].thread = true;
            self.threads
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(handle);
        }
    }

    /// A probe thread: runs `r`'s probes as they fall due, until it has
    /// none left or the scan stops.
    fn probe_loop(self: Arc<Self>, r: usize) {
        let mut st = self.lock();
        loop {
            let now = Instant::now();
            let due = match &st.res[r].job {
                Some(job) if !self.stop.is_cancelled() => job.due,
                _ => {
                    st.res[r].thread = false;
                    return;
                }
            };
            if due <= now {
                st = self.run_job(st, r);
                continue;
            }
            self.check_budget(&mut st);
            st = self.wait(st, due - now);
        }
    }

    /// Runs one due orphaned probe (one without a thread), if any.
    fn run_orphan<'a>(self: &'a Arc<Self>, st: MutexGuard<'a, State>) -> MutexGuard<'a, State> {
        let now = Instant::now();
        let orphan = st.res.iter().position(|res| {
            !res.thread && res.job.as_ref().is_some_and(|j| !j.running && j.due <= now)
        });
        match orphan {
            Some(r) => self.run_job(st, r),
            None => st,
        }
    }

    /// Runs `r`'s job (due, not running) without the lock, then applies
    /// the verdict.
    fn run_job<'a>(
        self: &'a Arc<Self>,
        mut st: MutexGuard<'a, State>,
        r: usize,
    ) -> MutexGuard<'a, State> {
        let Some(job) = st.res[r].job.as_mut() else {
            return st;
        };
        job.running = true;
        let kind = job.kind;
        drop(st);
        let verdict = self.probe(r, kind);
        let mut st = self.lock();
        match verdict {
            Some(verdict) => self.apply(&mut st, r, kind, verdict),
            None => {
                if let Some(job) = st.res[r].job.as_mut() {
                    job.running = false;
                }
            }
        }
        st
    }

    /// One probe of resolver `r`, or `None` if the scan stopped
    /// meanwhile. Each question is asked up to [`PROBE_TRIES`] times, so
    /// one lost datagram does not take a healthy resolver down.
    fn probe(&self, r: usize, kind: Kind) -> Option<ProbeVerdict> {
        let resolver = &self.cfg.resolver;
        let timeout = resolver.timeout;
        if kind == Kind::Full {
            let query = resolver.make_query(Name::root(), RecordType::NS);
            let mut alive = false;
            for _ in 0..PROBE_TRIES {
                match resolver.exchange_with(r, &query, false, timeout, &self.stop) {
                    // A truncated reply parsed far enough: it is alive.
                    Ok(_) | Err(TransportError::Truncated) => {
                        alive = true;
                        break;
                    }
                    Err(TransportError::Cancelled) => return None,
                    Err(_) => {}
                }
            }
            if !alive {
                return Some(ProbeVerdict::Fail);
            }
        }
        let query = resolver.make_query(self.probe_name(), RecordType::A);
        let mut verdict = ProbeVerdict::Fail;
        for _ in 0..PROBE_TRIES {
            let reply = match resolver.exchange_with(r, &query, false, timeout, &self.stop) {
                Err(TransportError::Truncated) => {
                    resolver.exchange_with(r, &query, true, timeout, &self.stop)
                }
                other => other,
            };
            verdict = match reply {
                // NOERROR or NXDOMAIN: it recursed (or knows the name is
                // not there).
                Ok(m) if matches!(u16::from(m.metadata.response_code), 0 | 3) => {
                    return Some(ProbeVerdict::Pass);
                }
                // SERVFAIL, REFUSED or any other rcode: it answers but
                // cannot resolve.
                Ok(_) => ProbeVerdict::RecursionRefused,
                Err(TransportError::Cancelled) => return None,
                Err(_) => ProbeVerdict::Fail,
            };
        }
        Some(verdict)
    }

    /// `<16 random hex>.<origin tld>`: never cached, and it only reaches
    /// registry servers the scan already queries.
    fn probe_name(&self) -> Name {
        let label = random_label();
        let text = if self.cfg.tld.is_empty() {
            label.clone()
        } else {
            format!("{label}.{}", self.cfg.tld)
        };
        name_from_text(&text)
            .or_else(|| name_from_text(&label))
            .unwrap_or_else(Name::root)
    }

    /// Applies resolver `r`'s probe verdict and releases what it decides.
    fn apply(self: &Arc<Self>, st: &mut State, r: usize, kind: Kind, verdict: ProbeVerdict) {
        let pass = verdict == ProbeVerdict::Pass;
        let was_down = all_down(st);
        let job = st.res[r].job.take();
        let runs = job.map(|j| j.servfail_runs).unwrap_or_default();
        self.log(|| format!("probe {r} {}", if pass { "pass" } else { "fail" }));
        let unit = self.cfg.unit;
        let res = &mut st.res[r];
        if pass {
            match kind {
                Kind::Full => {
                    if res.phase != Phase::Healthy {
                        self.log(|| format!("healthy {r}"));
                    }
                    res.phase = Phase::Healthy;
                    res.timeouts = 0;
                    res.streak_open = false;
                    res.backoff = 0;
                    res.servfail = false;
                }
                // A Suspect resolver still owes its full probe.
                Kind::Recursion if res.phase == Phase::Suspect => {
                    res.job = Some(Job {
                        kind: Kind::Full,
                        due: Instant::now(),
                        running: false,
                        servfail_runs: Vec::new(),
                    });
                }
                Kind::Recursion => {}
            }
        } else {
            if res.streak_open {
                res.failed.insert(res.streak);
                res.streak_open = false;
            }
            res.timeouts = 0;
            if res.phase != Phase::Down {
                self.log(|| format!("down {r}"));
                // A SERVFAIL outage only when the recursion check failed:
                // the one a `!ServFail` run asked for, or one that got an
                // answer refusing to resolve. Timeouts are a plain outage.
                res.servfail = kind == Kind::Recursion || verdict == ProbeVerdict::RecursionRefused;
            }
            res.phase = Phase::Down;
            let units = (1u32 << res.backoff.min(5)).min(MAX_BACKOFF_UNITS);
            res.backoff += 1;
            res.job = Some(Job {
                kind: Kind::Full,
                due: Instant::now() + unit * units,
                running: false,
                servfail_runs: Vec::new(),
            });
        }
        for id in runs {
            if let Some(check) = st.checks.get_mut(&id) {
                check.outstanding = check.outstanding.saturating_sub(1);
                check.failed |= !pass;
                if (check.failed || check.outstanding == 0) && st.run.id == id {
                    new_run(st);
                }
            }
        }
        let down = all_down(st);
        if down != was_down {
            let now = Instant::now();
            if down {
                st.down_since = Some(now);
                self.log(|| "pause".to_string());
            } else {
                if let Some(since) = st.down_since.take() {
                    st.down_total += now - since;
                }
                self.log(|| "resume".to_string());
            }
            let _ = self.tx.send(Msg::Paused(down));
        }
        if st.res[r].job.is_some() {
            self.ensure_thread(st, r);
        }
        self.settle(st);
    }

    /// Stops the scan once the all-down time exceeds the budget. True when
    /// it has.
    fn check_budget(&self, st: &mut State) -> bool {
        if st.outage_exceeded {
            return true;
        }
        let Some(since) = st.down_since else {
            return false;
        };
        if st.down_total + since.elapsed() <= self.cfg.budget {
            return false;
        }
        st.outage_exceeded = true;
        self.log(|| "budget_exceeded".to_string());
        self.stop.cancel();
        self.cv.notify_all();
        true
    }
}

/// 16 random lower-case hex digits: a DNS label no zone lists (the health
/// probes, the wildcard probe and the resolver check).
pub(crate) fn random_label() -> String {
    let mut bytes = [0u8; 8];
    if getrandom::fill(&mut bytes).is_err() {
        // No OS randomness: the clock is unpredictable enough here.
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        bytes = (nanos as u64).to_ne_bytes();
    }
    let mut label = String::with_capacity(16);
    for b in bytes {
        let _ = write!(label, "{b:02x}");
    }
    label
}

fn all_down(st: &State) -> bool {
    !st.res.is_empty() && st.res.iter().all(|r| r.phase == Phase::Down)
}

/// Ends the current SERVFAIL run; its rows no longer wait for more.
fn new_run(st: &mut State) {
    st.run.id += 1;
    st.run.count = 0;
    st.run.checking = false;
}

/// `original` as a `NotScanned` row: DNS fields cleared.
pub(crate) fn not_scanned(original: &Permutation) -> Permutation {
    let mut row = original.clone();
    row.dns_a = None;
    row.dns_aaaa = None;
    row.dns_ns = None;
    row.dns_mx = None;
    row.dns_spf = None;
    row.dns_dmarc = None;
    row.dns_caa = None;
    row.dns_status = Some(DnsStatus::NotScanned);
    row
}

#[cfg(test)]
mod tests;
