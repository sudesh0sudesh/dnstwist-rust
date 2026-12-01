//! The per-row pHash and LSH steps (L1124-1166), their references
//! (L1486-1530) and the browsers of one scan call (deviation 23).
//!
//! # References
//!
//! [`lsh_reference`] and [`phash_reference`] fetch and render the
//! reference page as upstream's `run()` does, unguarded (deviation 21:
//! the reference pages are not covered). The caller hands the results to
//! [`Scanner::with_page_references`](crate::Scanner::with_page_references).
//!
//! # Per row, after the banners
//!
//! When the row's A or AAAA lookup answered (a `!ServFail` is no answer):
//!
//! 1. **pHash** (with a reference pHash or a screenshot directory): the
//!    worker's browser loads `url.full_uri(domain)` and takes a screenshot;
//!    the row gets `phash` (reference score, with the reference's
//!    algorithm; none for a DCT hash when either page is blank) and the
//!    screenshot is written as `{run id:08x}_{domain}.png`.
//! 2. **LSH** (with a reference digest): the page is fetched
//!    (`verify=False`, guarded unless `allow_private_targets`); unless its
//!    effective URL, cut at `?`, is the reference's, the row gets `ssdeep`
//!    or `tlsh`.
//!
//! Every failure goes to `on_debug` and leaves the field absent.
//!
//! # Browsers
//!
//! Browsers belong to the scan call. Each worker launches its own the
//! first time a row needs it; after three failed launches the worker
//! scans its remaining rows without pHash. A browser that crashed is
//! dropped and relaunched on the next row, as is one whose row panicked.
//! When `scan` returns, cancelled or not, they are killed at once
//! (process group SIGKILL, reap, profile removed), not closed with
//! `Browser.close`: on a young Chrome a graceful close takes about 0.8 s
//! against 10 ms for the kill, and nothing is lost by it (fix-plan
//! Task 6). The validation probe and the pHash reference browser are
//! killed the same way. Unless `allow_private_targets` is set or the user's
//! proxies hold an entry it cannot chain to, Chrome renders through one
//! [`GuardProxy`] shared by the call's browsers (deviation 21).

use super::browser::{self, Browser, BrowserConfig, BrowserError, BrowserRegistry, find_chrome};
use super::guard_proxy::GuardProxy;
use super::http::{FetchError, FetchOptions, fetch_options, fetch_page, proxy_endpoint};
use super::lsh::{lsh_disabled, ssdeep_compare, ssdeep_hash, tlsh_diff, tlsh_hash, tlsh_score};
use super::options::ScanOptions;
use super::phash::PHash;
use super::proxy::Proxies;
use super::{CancelToken, Cancelled, Debug, debug};
use crate::fuzzer::Permutation;
use crate::url::Url;
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

/// After this many failed launches a worker gives up on pHash.
const MAX_FAILED_LAUNCHES: u8 = 3;

/// Upstream's `--lsh` algorithms.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LshAlgorithm {
    /// ssdeep (ppdeep), the `ssdeep` field.
    Ssdeep,
    /// TLSH, the `tlsh` field.
    Tlsh,
}

impl LshAlgorithm {
    fn hash(self, data: &[u8]) -> String {
        match self {
            LshAlgorithm::Ssdeep => ssdeep_hash(data),
            LshAlgorithm::Tlsh => tlsh_hash(data),
        }
    }
}

/// The LSH reference page, as upstream's `run()` fetched it (L1486-1514).
#[non_exhaustive]
#[derive(Clone, Debug)]
pub struct ReferencePage {
    /// The effective URL (after redirects and meta refreshes) cut at its
    /// first `?`: candidates that end there are skipped.
    pub url: String,
    /// The length of the page content (after gzip), for the CLI's
    /// `> url [x KB]` line.
    pub content_len: usize,
    /// The digest of the normalised content; `None` when it is blank (too
    /// short or too little entropy: `3::`, `TNULL` or empty), which turns
    /// LSH off.
    pub digest: Option<String>,
}

/// What the per-row pHash and LSH steps compare against (see
/// [`Scanner::with_page_references`](crate::Scanner::with_page_references)).
/// The default compares nothing: no page step runs.
#[non_exhaustive]
#[derive(Clone, Debug, Default)]
pub struct PageReferences {
    /// The LSH algorithm and reference page; rows get `ssdeep` or `tlsh`
    /// only when the reference has a digest.
    pub lsh: Option<(LshAlgorithm, ReferencePage)>,
    /// The reference pHash; rows get `phash`, hashed with its algorithm.
    pub phash: Option<PHash>,
    /// The reference self-score, when it was asked for
    /// ([`ScanOptions::phash_reference_self_score`]); the scan does not
    /// use it.
    pub reference_self_score: Option<u8>,
    /// Where each rendered row's screenshot is written
    /// (`{id:08x}_{domain}.png`, one random 32-bit id per scan call), as
    /// upstream's `--screenshots`. Rows are rendered when this or `phash`
    /// is set, as upstream's `if self.option_phash or self.screenshot_dir`.
    pub screenshot_dir: Option<PathBuf>,
}

/// The LSH reference: `url` fetched with `verify=True`, unguarded
/// (L1486-1514), and its digest; see [`ReferencePage`].
pub fn lsh_reference(
    url: &str,
    algorithm: LshAlgorithm,
    options: &ScanOptions,
    cancel: &CancelToken,
) -> Result<ReferencePage, FetchError> {
    lsh_reference_with(
        url,
        algorithm,
        options,
        &Proxies::system(&options.test_hooks),
        cancel,
    )
}

/// [`lsh_reference`] with the run's proxy settings, read once.
pub(crate) fn lsh_reference_with(
    url: &str,
    algorithm: LshAlgorithm,
    options: &ScanOptions,
    proxies: &Proxies,
    cancel: &CancelToken,
) -> Result<ReferencePage, FetchError> {
    let opts = fetch_options(
        options.tunables.http_timeout(),
        &options.useragent,
        true,
        false,
        proxies.clone(),
        options.test_hooks.clone(),
    );
    let page = fetch_page(url, &opts, cancel)?;
    let digest = algorithm.hash(&page.normalized_content);
    Ok(ReferencePage {
        url: cut_query(&page.url).to_string(),
        content_len: page.content.len(),
        digest: (!lsh_disabled(&digest)).then_some(digest),
    })
}

/// The pHash reference with its self-score
/// ([`phash_reference_checked`]).
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PhashReference {
    /// The reference pHash, with [`ScanOptions::phash_algorithm`].
    pub hash: PHash,
    /// With [`ScanOptions::phash_reference_self_score`]: the score of a
    /// second render of the reference against the first (100: the same
    /// hash). The second render is a warm reload in the same browser
    /// (cache and cookies kept), so it can miss what only a cold load
    /// changes. `None` without the option, when the second render
    /// failed, or with the DCT hash when either capture is blank. The
    /// Plan 4 S1 corpus suggests distrusting the row scores when it is
    /// below 80 or the reference is blank ([`PHash::is_blank`]).
    pub self_score: Option<u8>,
}

/// The pHash reference: `url` rendered by a browser of its own, unguarded
/// (L1516-1530), which is killed afterwards (fix-plan Task 6).
/// `registry` lets a signal handler kill it meanwhile.
///
/// A `url` that ends on Chrome's error document (a redirect loop, an
/// error status with an empty body, a failed HTTPS upgrade: the errors
/// chromedriver renders, deviation 23) gives that page's hash, as
/// upstream's does, so every row's score compares against a blank or
/// error page; [`phash_reference_debug`] reports it.
pub fn phash_reference(
    url: &str,
    options: &ScanOptions,
    registry: &BrowserRegistry,
    cancel: &CancelToken,
) -> Result<PHash, BrowserError> {
    let proxies = Proxies::system(&options.test_hooks);
    phash_reference_with(url, options, &proxies, registry, cancel, None).map(|r| r.hash)
}

/// [`phash_reference`], calling `on_debug` with
/// `reference rendered Chrome's error page: <errorText>; scores compare
/// against it` when the reference is Chrome's error document.
pub fn phash_reference_debug(
    url: &str,
    options: &ScanOptions,
    registry: &BrowserRegistry,
    cancel: &CancelToken,
    on_debug: &(dyn Fn(&str) + Sync),
) -> Result<PHash, BrowserError> {
    let proxies = Proxies::system(&options.test_hooks);
    phash_reference_with(url, options, &proxies, registry, cancel, Some(on_debug)).map(|r| r.hash)
}

/// [`phash_reference_debug`] with the self-score
/// ([`ScanOptions::phash_reference_self_score`]). `on_debug` also gets
/// `reference is blank; DCT scores are off` for a blank DCT reference,
/// `reference self-score: <n>` and, when the second render fails,
/// `reference self-score: <error>`.
pub fn phash_reference_checked(
    url: &str,
    options: &ScanOptions,
    registry: &BrowserRegistry,
    cancel: &CancelToken,
    on_debug: Option<&(dyn Fn(&str) + Sync)>,
) -> Result<PhashReference, BrowserError> {
    let proxies = Proxies::system(&options.test_hooks);
    phash_reference_with(url, options, &proxies, registry, cancel, on_debug)
}

/// [`phash_reference_checked`] with the run's proxy settings, read once.
pub(crate) fn phash_reference_with(
    url: &str,
    options: &ScanOptions,
    proxies: &Proxies,
    registry: &BrowserRegistry,
    cancel: &CancelToken,
    on_debug: Debug<'_>,
) -> Result<PhashReference, BrowserError> {
    let algorithm = options.phash_algorithm;
    let settle = options.phash_settle_animations;
    let cfg = unguarded_config(options, Some(options.useragent.clone()), proxies)?;
    let mut b = Browser::launch(&cfg, registry, cancel)?;
    let png = capture(&mut b, url, settle, cancel)?;
    let hash = PHash::from_png_with(&png, algorithm).map_err(|e| browser::error(e.to_string()))?;
    if let Some(text) = b.last_error_page() {
        debug(on_debug, || {
            format!("reference rendered Chrome's error page: {text}; scores compare against it")
        });
    }
    if hash.is_blank() == Some(true) {
        debug(on_debug, || {
            "reference is blank; DCT scores are off".to_string()
        });
    }
    let mut self_score = None;
    if options.phash_reference_self_score {
        // A warm reload in the same browser (its cache and cookies kept),
        // not an independent cold load.
        let again = capture(&mut b, url, settle, cancel).and_then(|png| {
            PHash::from_png_with(&png, algorithm).map_err(|e| browser::error(e.to_string()))
        });
        match again {
            Ok(second) => {
                self_score = hash.score_checked(&second);
                match self_score {
                    Some(n) => debug(on_debug, || format!("reference self-score: {n}")),
                    None => debug(on_debug, || {
                        "reference self-score: none (a capture is blank)".to_string()
                    }),
                }
            }
            Err(e) if cancel.is_cancelled() => return Err(e),
            Err(e) => debug(on_debug, || format!("reference self-score: {e}")),
        }
    }
    // Killed, not closed: a graceful close costs about 0.8 s.
    drop(b);
    Ok(PhashReference { hash, self_score })
}

/// Whether a browser can be started: upstream's `_ = HeadlessBrowser()`
/// during validation, which launches Chrome without a user agent; it is
/// killed at once, not closed (fix-plan Task 6). `TestHooks::browser_probe` replaces it.
pub fn probe_browser(
    options: &ScanOptions,
    registry: &BrowserRegistry,
) -> Result<(), BrowserError> {
    probe_browser_with(options, || Proxies::system(&options.test_hooks), registry)
}

/// [`probe_browser`] with the run's proxy settings, read (by `proxies`)
/// only when Chrome is launched.
pub(crate) fn probe_browser_with(
    options: &ScanOptions,
    proxies: impl FnOnce() -> Proxies,
    registry: &BrowserRegistry,
) -> Result<(), BrowserError> {
    if let Some(result) = &options.test_hooks.browser_probe {
        return result.clone().map_err(browser::error);
    }
    let cfg = unguarded_config(options, None, &proxies())?;
    // Dropped: killed, not closed (a graceful close costs about 0.8 s).
    drop(Browser::launch(&cfg, registry, &CancelToken::new())?);
    Ok(())
}

/// `get`, then (with `settle`, `ScanOptions::phash_settle_animations`)
/// the animation settle wait, then the screenshot.
fn capture(
    b: &mut Browser,
    url: &str,
    settle: bool,
    cancel: &CancelToken,
) -> Result<Vec<u8>, BrowserError> {
    b.get(url, cancel)?;
    if settle {
        b.settle_animations(cancel)?;
    }
    b.screenshot(cancel)
}

/// A browser with upstream's `--proxy-server`, for the references.
fn unguarded_config(
    options: &ScanOptions,
    useragent: Option<String>,
    proxies: &Proxies,
) -> Result<BrowserConfig, BrowserError> {
    Ok(BrowserConfig {
        chrome: find_chrome(options.chrome_path.as_deref())?,
        useragent,
        pageload_timeout: options.tunables.pageload_timeout(),
        proxy_server: proxies.chrome_argument(),
        guard: None,
        refusals: None,
    })
}

/// `url.split('?')[0]`.
fn cut_query(url: &str) -> &str {
    url.split('?').next().unwrap_or(url)
}

/// Whether the guard proxy can stand in for the user's proxies in Chrome
/// (Plan 3 rulings R7, R7b): no `socks` entry, and every proxy URL (the `no`
/// bypass list aside) is `http` or has no scheme. One it cannot parse
/// keeps the guard, which refuses it: the render fails, closed.
fn guard_can_chain(proxies: &Proxies) -> bool {
    !proxies.has_socks()
        && proxies.entries().iter().all(|(scheme, url)| {
            scheme.eq_ignore_ascii_case("no")
                || proxy_endpoint(url)
                    .map(|ep| ep.scheme.is_none_or(|s| s.eq_ignore_ascii_case("http")))
                    .unwrap_or(true)
        })
}

/// How a scan call's workers launch their browsers.
struct Render {
    /// The configuration, or why there is none (no Chrome, no guard).
    config: Result<BrowserConfig, BrowserError>,
    registry: BrowserRegistry,
    /// Chrome's proxy (deviation 21); dropped after every browser.
    _guard: Option<GuardProxy>,
}

/// The page steps of one scan call.
pub(crate) struct PageRun {
    refs: PageReferences,
    origin: Url,
    /// Upstream's `sid`: one random 32-bit id per call, for screenshots.
    run_id: u32,
    /// The candidates' fetch options, when LSH is on.
    fetch: Option<FetchOptions>,
    /// When rows are rendered.
    render: Option<Render>,
    /// `ScanOptions::phash_settle_animations`.
    settle: bool,
    /// The screenshot written for each row index (deleted if the row
    /// ends `NotScanned`).
    written: Mutex<HashMap<usize, PathBuf>>,
}

impl PageRun {
    /// The page steps for `refs`, or `None` when there is nothing to do.
    /// Reads the proxy settings (unless `proxies` gives the run's) and
    /// starts the guard proxy when needed.
    pub(crate) fn new(
        options: &ScanOptions,
        origin: &Url,
        refs: &PageReferences,
        registry: Option<&BrowserRegistry>,
        proxies: Option<&Arc<Proxies>>,
    ) -> Option<PageRun> {
        let lsh = refs.lsh.as_ref().is_some_and(|(_, r)| r.digest.is_some());
        let rendered = refs.phash.is_some() || refs.screenshot_dir.is_some();
        if !lsh && !rendered {
            return None;
        }
        let hooks = &options.test_hooks;
        let proxies = proxies
            .cloned()
            .unwrap_or_else(|| Arc::new(Proxies::system(hooks)));
        let guarded = !options.allow_private_targets;
        let fetch = lsh.then(|| {
            fetch_options(
                options.tunables.http_timeout(),
                &options.useragent,
                false,
                guarded,
                (*proxies).clone(),
                hooks.clone(),
            )
        });
        let render = rendered.then(|| render(options, &proxies, guarded, registry));
        Some(PageRun {
            refs: refs.clone(),
            origin: origin.clone(),
            run_id: getrandom::u32().unwrap_or_else(|_| rand_fallback()),
            fetch,
            render,
            settle: options.phash_settle_animations,
            written: Mutex::new(HashMap::new()),
        })
    }

    /// The pHash and LSH steps for row `index` (L1124-1166). `resolved`:
    /// its A or AAAA lookup answered.
    ///
    /// A screenshot an earlier attempt of this row wrote is deleted first:
    /// each attempt starts from the snapshot, so only this attempt's render
    /// may leave one.
    pub(crate) fn process(
        &self,
        index: usize,
        row: &mut Permutation,
        resolved: bool,
        worker: &mut WorkerBrowser,
        cancel: &CancelToken,
        on_debug: Debug<'_>,
    ) -> Result<(), Cancelled> {
        self.discard_screenshot(index);
        if !resolved {
            return Ok(());
        }
        let url = self.origin.full_uri(Some(&row.domain));
        if let Some(render) = &self.render
            && let Some(path) = self.render_row(row, &url, render, worker, cancel, on_debug)?
        {
            self.lock_written().insert(index, path);
        }
        if let (Some(opts), Some((algorithm, reference))) = (&self.fetch, &self.refs.lsh)
            && let Some(digest) = &reference.digest
        {
            match fetch_page(&url, opts, cancel) {
                Err(_) if cancel.is_cancelled() => return Err(Cancelled),
                Err(e) => debug(on_debug, || format!("{} LSH: {e}", row.domain)),
                Ok(page) if cut_query(&page.url) == reference.url => {}
                Ok(page) => {
                    let current = algorithm.hash(&page.normalized_content);
                    match algorithm {
                        LshAlgorithm::Ssdeep if current != "3::" => {
                            row.ssdeep = Some(i64::from(ssdeep_compare(digest, &current)));
                        }
                        LshAlgorithm::Tlsh if !matches!(current.as_str(), "" | "TNULL") => {
                            row.tlsh =
                                tlsh_diff(digest, &current).map(|d| i64::from(tlsh_score(d)));
                        }
                        _ => {}
                    }
                }
            }
        }
        Ok(())
    }

    /// The pHash step: render, score, write the screenshot. Returns the
    /// screenshot's path when one was written.
    fn render_row(
        &self,
        row: &mut Permutation,
        url: &str,
        render: &Render,
        worker: &mut WorkerBrowser,
        cancel: &CancelToken,
        on_debug: Debug<'_>,
    ) -> Result<Option<PathBuf>, Cancelled> {
        let domain = row.domain.clone();
        let Some(browser) = worker.browser(render, cancel, |e| {
            debug(on_debug, || {
                format!("{domain} pHash: unable to start Chrome: {e}")
            });
        })?
        else {
            return Ok(None);
        };
        let shot = capture(browser, url, self.settle, cancel);
        let png = match shot {
            Ok(png) => png,
            Err(_) if cancel.is_cancelled() => return Err(Cancelled),
            Err(e) => {
                debug(on_debug, || format!("{domain} pHash: {e}"));
                if e.page_went_away() {
                    // its page is gone for good: the next row launches
                    // another
                    worker.discard();
                } else if !browser.is_alive_unless(cancel) {
                    if cancel.is_cancelled() {
                        return Err(Cancelled);
                    }
                    // crashed: the next row launches another
                    worker.discard();
                }
                return Ok(None);
            }
        };
        if let Some(reference) = &self.refs.phash {
            match PHash::from_png_with(&png, reference.algorithm()) {
                Ok(hash) => match reference.score_checked(&hash) {
                    Some(score) => row.phash = Some(i64::from(score)),
                    // A blank reference is reported once, before the scan.
                    None if hash.is_blank() == Some(true) => {
                        debug(on_debug, || {
                            format!("{domain} pHash: blank page, no DCT score")
                        });
                    }
                    None => {}
                },
                Err(e) => debug(on_debug, || format!("{domain} pHash: {e}")),
            }
        }
        if let Some(dir) = &self.refs.screenshot_dir {
            let path = dir.join(format!("{:08x}_{domain}.png", self.run_id));
            match std::fs::write(&path, &png) {
                Ok(()) => return Ok(Some(path)),
                Err(e) => debug(on_debug, || {
                    format!("{domain} screenshot: {}: {e}", path.display())
                }),
            }
        }
        Ok(None)
    }

    fn lock_written(&self) -> std::sync::MutexGuard<'_, HashMap<usize, PathBuf>> {
        self.written.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Deletes the screenshot this call wrote for row `index`, if any: the
    /// row ended `NotScanned` (deviation 23), was interrupted (cancel,
    /// panic) and stays as it was, or starts another attempt.
    pub(crate) fn discard_screenshot(&self, index: usize) {
        if let Some(path) = self.lock_written().remove(&index) {
            let _ = std::fs::remove_file(path);
        }
    }
}

/// The browser configuration of a scan call, with its guard proxy.
fn render(
    options: &ScanOptions,
    proxies: &Arc<Proxies>,
    guarded: bool,
    registry: Option<&BrowserRegistry>,
) -> Render {
    let registry = registry.cloned().unwrap_or_default();
    let chrome = match find_chrome(options.chrome_path.as_deref()) {
        Ok(chrome) => chrome,
        Err(e) => {
            return Render {
                config: Err(e),
                registry,
                _guard: None,
            };
        }
    };
    let mut cfg = BrowserConfig {
        chrome,
        useragent: Some(options.useragent.clone()),
        pageload_timeout: options.tunables.pageload_timeout(),
        proxy_server: None,
        guard: None,
        refusals: None,
    };
    let mut guard = None;
    if guarded && guard_can_chain(proxies) {
        match GuardProxy::start(
            proxies.clone(),
            options.test_hooks.clone(),
            options.tunables.pageload_timeout(),
        ) {
            Ok(g) => {
                cfg.guard = Some(g.addr());
                cfg.refusals = Some(g.refusals());
                guard = Some(g);
            }
            Err(e) => {
                return Render {
                    config: Err(browser::error(format!(
                        "unable to start the guard proxy: {e}"
                    ))),
                    registry,
                    _guard: None,
                };
            }
        }
    } else {
        cfg.proxy_server = proxies.chrome_argument();
    }
    Render {
        config: Ok(cfg),
        registry,
        _guard: guard,
    }
}

/// When the OS has no randomness to give: the clock's low bits.
fn rand_fallback() -> u32 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.subsec_nanos() ^ d.as_secs() as u32)
}

/// One worker's browser (deviation 23).
#[derive(Default)]
pub(crate) struct WorkerBrowser {
    browser: Option<Browser>,
    failed_launches: u8,
}

impl WorkerBrowser {
    /// The worker's browser, launched if it has none. `None` once three
    /// launches failed; each failure goes to `failed`.
    fn browser(
        &mut self,
        render: &Render,
        cancel: &CancelToken,
        failed: impl FnOnce(&BrowserError),
    ) -> Result<Option<&mut Browser>, Cancelled> {
        if self.browser.is_none() {
            if self.failed_launches >= MAX_FAILED_LAUNCHES {
                return Ok(None);
            }
            let launched = render
                .config
                .as_ref()
                .map_err(Clone::clone)
                .and_then(|cfg| Browser::launch(cfg, &render.registry, cancel));
            match launched {
                Ok(b) => self.browser = Some(b),
                Err(_) if cancel.is_cancelled() => return Err(Cancelled),
                Err(e) => {
                    self.failed_launches += 1;
                    failed(&e);
                    return Ok(None);
                }
            }
        }
        Ok(self.browser.as_mut())
    }

    /// Throws the browser away (killed at once): it crashed, or its row
    /// panicked.
    pub(crate) fn discard(&mut self) {
        self.browser = None;
    }

    /// The worker is done: the browser is killed at once, not closed
    /// (fix-plan Task 6).
    pub(crate) fn finish(&mut self) {
        self.browser = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn proxies(entries: &[(&str, &str)]) -> Proxies {
        let hooks = crate::scanner::options::TestHooks {
            proxies: Some(
                entries
                    .iter()
                    .map(|(k, v)| (k.to_string(), v.to_string()))
                    .collect(),
            ),
            ..Default::default()
        };
        Proxies::system(&hooks)
    }

    #[test]
    fn guard_chains_only_to_http_proxies() {
        assert!(guard_can_chain(&proxies(&[])));
        assert!(guard_can_chain(&proxies(&[
            ("http", "http://proxy.test:3128"),
            ("https", "proxy.test:3128"),
            ("HTTPS", "HTTP://u:p@proxy.test"),
            ("no", "localhost,.internal"),
        ])));
        // Plan 3 ruling R7: a socks entry; R7b: any other scheme
        assert!(!guard_can_chain(&proxies(&[("socks", "proxy.test:1080")])));
        assert!(!guard_can_chain(&proxies(&[("SOCKS", "proxy.test:1080")])));
        assert!(!guard_can_chain(&proxies(&[(
            "https",
            "socks5://proxy.test:1080"
        )])));
        assert!(!guard_can_chain(&proxies(&[(
            "http",
            "https://proxy.test:443"
        )])));
        // unparsable: the guard stays and refuses it
        assert!(guard_can_chain(&proxies(&[("http", "http:/proxy.test")])));
    }

    #[test]
    fn effective_url_is_cut_at_the_first_query() {
        assert_eq!(cut_query("http://a.test/p?x=1?y"), "http://a.test/p");
        assert_eq!(cut_query("http://a.test/p#f?x"), "http://a.test/p#f");
        assert_eq!(cut_query("http://a.test/"), "http://a.test/");
    }
}
