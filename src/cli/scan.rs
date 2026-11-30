//! The CLI's scan path: upstream `run()` L1472-1626, printing as upstream
//! does.
//!
//! When the format is `cli` and the output stream is a terminal (upstream's
//! `p_cli`), the output stream also gets the random-colour banner, the
//! LSH and pHash reference lines (`using proxy:`, `fetching content
//! from:`, `> url [n KB]`, `rendering web page:`), the "started" line, the progress line every 0.2 s, the WHOIS progress and
//! the blank lines between them. The results follow in the chosen format;
//! the DNS health warnings (deviation 20), the resolver check's warnings
//! (`--resolver-check`, deviation 30; before the scan) and `DEBUG` lines
//! (deviation 19) go to stderr.
//!
//! The scan and the registration lookups run on a helper thread while
//! this one prints: it receives their progress and debug messages over a
//! channel, so only this thread writes to the output and stderr.

use super::signals::Interrupt;
use super::{Exit, Output};
use crate::format::{CliStyle, Format};
use crate::fuzzer::Permutation;
use crate::run::{Error, Options, RefStep, Validated, registration, select_rows};
use crate::scanner::{
    CancelToken, Progress, ResolverWarning, ScanCallbacks, ScanReport, fill_registration_debug,
};
use std::io::Write;
use std::sync::Mutex;
use std::sync::mpsc::{self, RecvTimeoutError, Sender};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Upstream's banner (L1476-1482), between the colour escapes.
const BANNER: &str = concat!(
    "     _           _            _     _\n",
    "  __| |_ __  ___| |___      _(_)___| |_\n",
    " / _` | '_ \\/ __| __\\ \\ /\\ / / / __| __|\n",
    "| (_| | | | \\__ \\ |_ \\ V  V /| \\__ \\ |_\n",
    " \\__,_|_| |_|___/\\__| \\_/\\_/ |_|___/\\__| {",
);

/// `ST_CLR + '\r'`: clear the line, back to its start.
const CLEAR_LINE: &str = "\x1b[1K\r";

/// The progress loop's `ival` (L1569).
const TICK: Duration = Duration::from_millis(200);
/// `ival` as the float upstream adds up.
const TICK_SECONDS: f64 = 0.2;

/// The banner in colour `colour` (upstream's `FG_RND`, 1 to 8), bright,
/// then reset (L1475-1482).
fn banner(colour: u64) -> String {
    format!(
        "\x1b[3{colour}m\x1b[1m{BANNER}{}}}\n\n\x1b[39m\x1b[0m",
        crate::VERSION
    )
}

/// `FG_RND`'s colour: `int(time.time()) % 8 + 1`.
fn random_colour() -> u64 {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    secs % 8 + 1
}

/// Python's `'{:.1f} KB'.format(len / 1024)`.
fn kilobytes(len: usize) -> String {
    format!("{:.1} KB", len as f64 / 1024.0)
}

/// Python's `'{:.2%}'.format(x)`.
fn percent(x: f64) -> String {
    format!("{:.2}%", x * 100.0)
}

/// One progress line (L1572-1575), with upstream's arithmetic: `ttime`
/// is the sum of the 0.2 s ticks so far. Upstream counts the rows taken
/// from the queue; this counts the rows finished (deviation 32).
fn progress_line(completed: usize, total: usize, found: usize, ttime: f64) -> String {
    let rate = (completed as f64 / ttime) as u64 + 1;
    let eta = (total - completed) as u64 / rate;
    format!(
        "{CLEAR_LINE}permutations: {} of {total} | found: {found} | eta: {}m {:02}s | speed: {rate} qps",
        percent(completed as f64 / total as f64),
        eta / 60,
        eta % 60,
    )
}

/// One WHOIS progress line (L1593): the `done`th of `total` lookups.
fn whois_line(domain: &str, done: usize, total: usize) -> String {
    format!(
        "{CLEAR_LINE}WHOIS: {domain} ({})",
        percent(done as f64 / total as f64)
    )
}

/// The progress loop's state (L1566-1580).
struct Ticker {
    total: usize,
    /// `ttime`.
    ttime: f64,
    latest: Option<Progress>,
    /// The rows finished in the last line printed.
    printed: Option<usize>,
}

impl Ticker {
    fn new(total: usize) -> Ticker {
        Ticker {
            total,
            ttime: 0.0,
            latest: None,
            printed: None,
        }
    }

    /// One tick: the line to print, if a row has finished.
    fn tick(&mut self) -> Option<String> {
        self.ttime += TICK_SECONDS;
        let p = self.latest?;
        if p.completed == 0 {
            return None;
        }
        self.printed = Some(p.completed);
        Some(progress_line(p.completed, self.total, p.found, self.ttime))
    }

    /// The scan ended: the tick on which upstream's loop would see the
    /// queue empty, unless the last line already showed every row.
    fn finish(&mut self) -> Option<String> {
        let done = self.latest.map(|p| p.completed);
        if self.printed.is_some() && self.printed == done {
            return None;
        }
        self.tick()
    }
}

/// What the helper thread reports.
enum Event {
    Progress(Progress),
    Debug(String),
    /// A WHOIS lookup starts, for this row's domain.
    Whois(String),
}

/// Runs `work` on a helper thread, handing its events to `handle` on this
/// thread as they come, and `None` every `tick` if given. Once `handle`
/// fails, `cancel` fires and the rest of the events are dropped; the error
/// is returned when `work` ends. If no thread can be had, `work` runs here
/// and its events are handled after it.
fn pump<T: Send>(
    cancel: &CancelToken,
    tick: Option<Duration>,
    work: impl FnOnce(&Sender<Event>) -> T + Send,
    mut handle: impl FnMut(Option<Event>) -> Result<(), Exit>,
) -> Result<T, Exit> {
    let (tx, rx) = mpsc::channel::<Event>();
    let job = Mutex::new(Some((work, tx)));
    let take = || job.lock().unwrap_or_else(|e| e.into_inner()).take();
    thread::scope(|s| {
        let helper = thread::Builder::new()
            .name("dnstwist-scan".to_string())
            .spawn_scoped(s, || take().map(|(work, tx)| work(&tx)));
        let inline = match &helper {
            Ok(_) => None,
            Err(_) => take().map(|(work, tx)| work(&tx)),
        };
        let mut failed = None;
        let mut next = tick.map(|t| Instant::now() + t);
        loop {
            let event = match (next, tick) {
                (Some(at), Some(t)) => {
                    match rx.recv_timeout(at.saturating_duration_since(Instant::now())) {
                        Ok(event) => Some(event),
                        Err(RecvTimeoutError::Timeout) => {
                            next = Some(at + t);
                            None
                        }
                        Err(RecvTimeoutError::Disconnected) => break,
                    }
                }
                _ => match rx.recv() {
                    Ok(event) => Some(event),
                    Err(_) => break,
                },
            };
            if failed.is_none()
                && let Err(e) = handle(event)
            {
                cancel.cancel();
                failed = Some(e);
            }
        }
        let value = match helper {
            Ok(h) => h.join().unwrap_or_else(|p| std::panic::resume_unwind(p)),
            Err(_) => inline,
        }
        .expect("the work ran once");
        match failed {
            Some(e) => Err(e),
            None => Ok(value),
        }
    })
}

/// The resolver check's warnings (deviation 30) on stderr: one line per
/// finding, then the advice, when there is any.
fn resolver_warnings(warnings: &[ResolverWarning], stderr: &mut dyn Write) {
    for w in warnings {
        let _ = writeln!(stderr, "warning: DNS resolver {w}");
    }
    if !warnings.is_empty() {
        let _ = writeln!(
            stderr,
            "warning: the DNS resolvers may filter or rewrite answers, so results may describe \
             their block pages; use --nameservers with an unfiltered resolver"
        );
    }
}

/// A scan run from the command line.
pub(super) struct ScanRun<'a> {
    pub args: &'a super::Args,
    pub options: &'a Options,
    /// `DEBUG` is set: debug messages go to stderr (deviation 19).
    pub debug: bool,
    pub interrupt: &'a Interrupt,
}

impl ScanRun<'_> {
    /// Scans `rows`, then prints as L1472-1626 do, and the DNS health
    /// warnings. Returns the exit status: 1 when the outage budget ran
    /// out or a SERVFAIL outage persisted (deviation 20).
    pub fn scan(
        &self,
        validated: Validated,
        mut rows: Vec<Permutation>,
        out: &mut Output<'_>,
        stderr: &mut dyn Write,
    ) -> Result<i32, Exit> {
        let o = self.options;
        let cancel = &self.interrupt.cancel;
        let tty = self.args.format == "cli" && out.is_tty();

        // Built first: its errors (no resolvers, a bad nameserver) come
        // before any terminal output, as upstream's do. The resolver check
        // runs here, not in the scan, so its warnings come first.
        let mut scan_options = o.scan.clone();
        scan_options.resolver_check = false;
        let scanner = validated.scanner(scan_options).map_err(Error::Scan)?;
        if tty {
            self.print(out, &banner(random_colour()))?;
        }
        if o.scan.resolver_check {
            let warnings = scanner.check_resolvers(cancel);
            self.interrupt.halt_if_interrupted();
            resolver_warnings(&warnings, stderr);
        }

        // The pHash and LSH references (L1484-1530), with upstream's lines.
        let refs = validated.page_references(o, cancel, &mut |step| {
            if let RefStep::Debug(m) = step {
                if self.debug {
                    self.debug_line(stderr, m);
                }
                return Ok(());
            }
            if !tty {
                return Ok(());
            }
            let line = match step {
                RefStep::Proxies(list) => format!("using proxy: {list}\n"),
                RefStep::Fetching(url) => format!("fetching content from: {url} "),
                RefStep::Fetched(page) => {
                    format!("> {} [{}]\n", page.url, kilobytes(page.content_len))
                }
                RefStep::Rendering(url) => format!("rendering web page: {url}\n"),
                RefStep::Debug(_) => return Ok(()),
            };
            self.print(out, &line)
        });
        // A signal cancelled it: the handler ends the run.
        self.interrupt.halt_if_interrupted();
        let scanner = validated.with_references(scanner, &o.scan, refs?);

        if let Some(delay) = o.scan.test_hooks.scan_start_delay {
            thread::sleep(delay);
        }
        self.interrupt.start();
        if tty {
            self.print(
                out,
                &format!("started {} scanner threads\n", self.args.threads),
            )?;
        }

        let total = rows.len();
        let mut ticker = Ticker::new(total);
        let report: ScanReport = pump(
            cancel,
            tty.then_some(TICK),
            |tx| {
                let mut on_progress = |p: Progress| {
                    let _ = tx.send(Event::Progress(p));
                };
                let on_debug = |m: &str| {
                    let _ = tx.send(Event::Debug(m.to_string()));
                };
                let mut callbacks = ScanCallbacks::new().on_progress(&mut on_progress);
                if self.debug {
                    callbacks = callbacks.on_debug(&on_debug);
                }
                scanner.scan(&mut rows, cancel, callbacks)
            },
            |event| match event {
                Some(Event::Progress(p)) => {
                    ticker.latest = Some(p);
                    Ok(())
                }
                Some(Event::Debug(m)) => {
                    self.debug_line(stderr, &m);
                    Ok(())
                }
                Some(Event::Whois(_)) => Ok(()),
                None => match ticker.tick() {
                    Some(line) => self.print(out, &line),
                    None => Ok(()),
                },
            },
        )?;
        // A cancelled scan returns at once: stop here if a signal did it.
        self.interrupt.halt_if_interrupted();
        if tty {
            if let Some(line) = ticker.finish() {
                self.print(out, &line)?;
            }
            self.print(out, "\n")?;
        }

        let mut rows = select_rows(&rows, o);
        if o.whois {
            let reg = registration(o, validated.shared_suffixes());
            let lookups = rows.iter().filter(|r| r.is_registered()).count();
            let mut done = 0;
            pump(
                cancel,
                None,
                |tx| {
                    let on_debug = |m: &str| {
                        let _ = tx.send(Event::Debug(m.to_string()));
                    };
                    let on_lookup = |d: &str| {
                        let _ = tx.send(Event::Whois(d.to_string()));
                    };
                    fill_registration_debug(
                        &mut rows,
                        &reg,
                        cancel,
                        o.scan.threads,
                        self.debug.then_some(&on_debug as &(dyn Fn(&str) + Sync)),
                        tty.then_some(&on_lookup as &(dyn Fn(&str) + Sync)),
                    );
                },
                |event| match event {
                    Some(Event::Whois(domain)) => {
                        done += 1;
                        self.print(out, &whois_line(&domain, done, lookups))
                    }
                    Some(Event::Debug(m)) => {
                        self.debug_line(stderr, &m);
                        Ok(())
                    }
                    _ => Ok(()),
                },
            )?;
            self.interrupt.halt_if_interrupted();
            if tty {
                self.print(out, "\n")?;
            }
        }
        if tty {
            self.print(out, "\n")?;
        }

        if !rows.is_empty() {
            let f = Format::new(&rows)
                .with_dns_status(self.args.dns_status)
                .with_wildcard(o.scan.wildcard_check);
            let text = match self.args.format.as_str() {
                "csv" => f.csv(),
                "json" => f.json(),
                _ => f.cli(if out.is_tty() {
                    &CliStyle::TTY
                } else {
                    &CliStyle::PLAIN
                }),
            };
            self.interrupt.halt_if_interrupted();
            out.write(&format!("{text}\n"))?;
        }
        Ok(self.warn(&report, total, stderr))
    }

    /// `p_cli`: prints `text` to the output stream and flushes it, unless
    /// a signal came (then it never returns).
    fn print(&self, out: &mut Output<'_>, text: &str) -> Result<(), Exit> {
        self.interrupt.halt_if_interrupted();
        out.print(text)
    }

    /// A `DEBUG` line on stderr (deviation 19), unless a signal came.
    fn debug_line(&self, stderr: &mut dyn Write, msg: &str) {
        self.interrupt.halt_if_interrupted();
        let _ = writeln!(stderr, "dnstwist-rust: {msg}");
    }

    /// The DNS health warnings (deviation 20) and the exit status they
    /// imply; nothing with `--strict-parity`.
    fn warn(&self, report: &ScanReport, total: usize, stderr: &mut dyn Write) -> i32 {
        self.interrupt.halt_if_interrupted();
        if self.options.scan.strict_parity {
            return 0;
        }
        if report.timeouts > 0 {
            let _ = writeln!(
                stderr,
                "warning: {} of {total} domains had DNS timeouts; results may be incomplete",
                report.timeouts
            );
        }
        if report.outage_exceeded || report.not_scanned > 0 {
            let _ = writeln!(
                stderr,
                "warning: DNS resolvers unreachable; {} of {total} domains not scanned",
                report.not_scanned
            );
        }
        if report.servfail_outage {
            let _ = writeln!(
                stderr,
                "warning: DNS resolvers answer SERVFAIL to every query; results may be incomplete"
            );
        }
        i32::from(report.outage_exceeded || report.servfail_outage)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn banner_is_upstreams() {
        assert_eq!(
            banner(5),
            concat!(
                "\x1b[35m\x1b[1m",
                "     _           _            _     _\n",
                "  __| |_ __  ___| |___      _(_)___| |_\n",
                " / _` | '_ \\/ __| __\\ \\ /\\ / / / __| __|\n",
                "| (_| | | | \\__ \\ |_ \\ V  V /| \\__ \\ |_\n",
                " \\__,_|_| |_|___/\\__| \\_/\\_/ |_|___/\\__| {20250130}\n",
                "\n",
                "\x1b[39m\x1b[0m",
            )
        );
        assert!((1..=8).contains(&random_colour()));
    }

    /// `ttime` after `n` ticks, added up as upstream does.
    fn ttime(n: usize) -> f64 {
        let mut t = 0.0;
        for _ in 0..n {
            t += TICK_SECONDS;
        }
        t
    }

    #[test]
    fn progress_lines_match_python() {
        // From Python 3.12 running L1572-1575's arithmetic.
        let cases = [
            (
                (1, 3, 0, 1),
                "permutations: 33.33% of 3 | found: 0 | eta: 0m 00s | speed: 6 qps",
            ),
            (
                (3, 7, 2, 7),
                "permutations: 42.86% of 7 | found: 2 | eta: 0m 01s | speed: 3 qps",
            ),
            (
                (5, 5, 3, 1),
                "permutations: 100.00% of 5 | found: 3 | eta: 0m 00s | speed: 26 qps",
            ),
            (
                (1, 1000, 1, 15),
                "permutations: 0.10% of 1000 | found: 1 | eta: 16m 39s | speed: 1 qps",
            ),
            (
                (7, 20000, 0, 3),
                "permutations: 0.03% of 20000 | found: 0 | eta: 27m 46s | speed: 12 qps",
            ),
            (
                (150, 151, 99, 1),
                "permutations: 99.34% of 151 | found: 99 | eta: 0m 00s | speed: 751 qps",
            ),
        ];
        for ((completed, total, found, ticks), want) in cases {
            assert_eq!(
                progress_line(completed, total, found, ttime(ticks)),
                format!("\x1b[1K\r{want}")
            );
        }
    }

    #[test]
    fn kilobytes_round_like_python() {
        // '{:.1f}'.format(n / 1024) in Python 3.12: ties go to even.
        for (n, want) in [
            (0, "0.0 KB"),
            (1, "0.0 KB"),
            (51, "0.0 KB"),
            (52, "0.1 KB"),
            (256, "0.2 KB"),
            (768, "0.8 KB"),
            (1024, "1.0 KB"),
            (3090, "3.0 KB"),
            (2_621_440, "2560.0 KB"),
        ] {
            assert_eq!(kilobytes(n), want, "{n}");
        }
    }

    #[test]
    fn percent_rounds_like_python() {
        // '{:.2%}'.format(c / d): ties go to even.
        for (c, d, want) in [
            (9, 800, "1.12%"),
            (1, 8, "12.50%"),
            (5, 800, "0.62%"),
            (13, 800, "1.62%"),
            (21, 800, "2.62%"),
            (1, 1600, "0.06%"),
            (2, 3, "66.67%"),
            (1, 7, "14.29%"),
            (1, 1, "100.00%"),
        ] {
            assert_eq!(percent(f64::from(c) / f64::from(d)), want, "{c}/{d}");
        }
        assert_eq!(whois_line("a.com", 1, 3), "\x1b[1K\rWHOIS: a.com (33.33%)");
    }

    #[test]
    fn ticker_prints_once_a_row_finished_and_ends_on_the_last() {
        let progress = |completed, found| Progress {
            total: 4,
            completed,
            found,
            paused: false,
        };
        let mut t = Ticker::new(4);
        assert_eq!(t.tick(), None, "nothing yet");
        t.latest = Some(progress(0, 0));
        assert_eq!(t.tick(), None, "no row finished");
        t.latest = Some(progress(1, 1));
        assert_eq!(
            t.tick().unwrap(),
            progress_line(1, 4, 1, ttime(3)),
            "the third tick"
        );
        t.latest = Some(progress(4, 2));
        assert_eq!(t.finish().unwrap(), progress_line(4, 4, 2, ttime(4)));
        // Already shown: no second line.
        assert_eq!(t.finish(), None);
    }

    #[test]
    fn pump_hands_events_to_this_thread_and_stops_on_error() {
        let cancel = CancelToken::new();
        let mut seen = Vec::new();
        let value = pump(
            &cancel,
            None,
            |tx| {
                for n in 0..3 {
                    tx.send(Event::Debug(n.to_string())).unwrap();
                }
                7
            },
            |e| {
                if let Some(Event::Debug(m)) = e {
                    seen.push(m);
                }
                Ok(())
            },
        );
        assert!(matches!(value, Ok(7)));
        assert_eq!(seen, ["0", "1", "2"]);
        assert!(!cancel.is_cancelled());

        let failed = pump(
            &cancel,
            Some(Duration::from_millis(10)),
            |_| {
                let c = cancel.clone();
                while !c.is_cancelled() {
                    thread::sleep(Duration::from_millis(5));
                }
            },
            |_| Err(Exit::Pipe),
        );
        assert!(matches!(failed, Err(Exit::Pipe)));
        assert!(cancel.is_cancelled());
    }
}
