# dnstwist-rust Pure Port, Plan 3: LSH and pHash Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Port upstream's page-similarity features, the last missing part of the scanner:
- `--lsh [ssdeep|tlsh]` and `--lsh-url` (page fetch with `UrlOpener` semantics, then fuzzy hashing);
- `-p/--phash`, `--phash-url` and `--screenshots` (headless Chrome render, then perceptual hash).

The interim `LSH and pHash are not available yet` error goes away, and the CLI and `run(Options)` behave as upstream does with these flags.

**Architecture:** The new scanner pieces each mirror one upstream class:
- `http.rs` ports `UrlOpener` (L274-316) as a small HTTP/1.1 client over our own sockets and `rustls`. It ports the urllib and `http.client` behaviour that shows in results and errors: request bytes, redirects, proxies, status reasons and error text.
- `lsh.rs` (ssdeep ported from ppdeep, TLSH via `fast-tlsh`) and `phash.rs` (Pillow-equivalent grayscale and Lanczos, salvaged) are pure functions, proven against goldens from the pinned Python packages.
- `browser.rs` drives a local Chrome over the DevTools protocol through `--remote-debugging-pipe` (no TCP debugging port). It launches Chrome with upstream's `WEBDRIVER_ARGUMENTS` plus the switches chromedriver adds.
- `guard_proxy.rs` is an in-process HTTP proxy that Chrome is pointed at, so every connection Chrome makes for a candidate passes the deviation-21 SSRF check.
- `proxy.rs` ports `urllib.request.getproxies()` and `proxy_bypass()`.
- `Scanner` takes the reference digests through a new builder method and runs the two per-row steps in upstream's order. `run()` computes the references, and validation gains the browser probe.

**Tech Stack:**
- Rust 1.89, edition 2024. No async runtime anywhere.
- New runtime crates:
  - `rustls` 0.23 and `webpki-roots` (both already in the tree through `ureq`; now direct);
  - `fast-tlsh` 0.1 (TLSH);
  - `command-fds` 0.3 (maps the DevTools pipe onto the child's fds 3 and 4);
  - `image` 0.25 (PNG decode only, default features off);
  - `flate2` 1 (gzip, `rust_backend`);
  - `base64` 0.22.
- Python 3.12.16 with the pinned venv for the LSH, proxy and page goldens. A second venv, `venv-phash` (Pillow 13.0.0, selenium 4.54.0), is used for the pHash goldens and the two opt-in Chrome tools.
- Local Chrome for the browser tests (Google Chrome 158 on the development machine).

**Spec:** `docs/superpowers/specs/2026-11-29-pure-port-rebuild-design.md` (Behaviour: Page fetch / LSH, pHash, Config, Output; deviations 4, 7, 19, 20, 21; Runtime shape). Plans 1 and 2 are merged on `dnstwist-expanded-offline` (c1d7203).

## Global Constraints

- **Upstream reference:** dnstwist `341395377f40761fe4152f43fd18eea757b6069a`:
  - `UrlOpener` L274-316, `pHash` L406-426, `HeadlessBrowser` L427-500;
  - Scanner pHash and LSH steps L1124-1166 (after banners: pHash first, then LSH);
  - `run()` validation L1414-1444, proxies and reference fetch/render L1478-1530, worker setup L1532-1558.
- **Python reference pins:**
  - ppdeep 20260221: `import ssdeep` fails in the full install, so upstream uses ppdeep.
  - py-tlsh 5.0.0.
  - CPython 3.12.16 `urllib.request` and `http.client`. Find them with `venv/bin/python -c 'import urllib.request as u, http.client as h; print(u.__file__, h.__file__)'`.
  - Pillow 13.0.0 and selenium 4.54.0 are installed **only** in `venv-phash`. The main venv must stay without them so that Plan 2's goldens stay valid.
- **Runtime:**
  - No async runtime inside the library. The API is blocking and owns its threads.
  - Cancellable within about 100 ms: every wait goes through `net::wait_slices`/`run_sliced`, and a cancelled browser is killed, not closed gracefully.
  - Re-entrant: browsers, the guard proxy and proxy settings belong to one scan call or one run, never to global state.
- **Library code never prints.** Reference-fetch progress lines are the CLI's. Errors reach the caller as values, and per-row failures go to `on_debug`.
- **Tunables:**
  - Add `WEBDRIVER_PAGELOAD_TIMEOUT` as `Tunables::pageload_timeout`: default 12.0, parsed with Python `float()` and its fallback; a non-finite or negative value falls back (deviation 19).
  - Page fetches use `http_timeout` (`REQUEST_TIMEOUT_HTTP`, default 5) as urllib does: as the timeout of each socket operation.
- **Deviations used here** (spec numbering): 1, 4, 7 (meta-refresh cap 8), 10, 19, 20 and 21, plus the new ones below. Each is added to the spec in the task named.
  - **21, extended (Task 5a and Task 6).**
    - **Page fetches.** Every hop of a candidate's fetch (each redirect and each meta refresh) resolves the host through the system resolver and drops non-public addresses (`is_public_target`). It then connects only to a remaining address, trying them in getaddrinfo order as `socket.create_connection` does. When none remain, the hop fails like a refused connection.
    - **Chrome.** Unless `allow_private_targets` is set, Chrome renders candidates through the in-process guard proxy. It is launched with `--proxy-server=http://127.0.0.1:<port>`, `--proxy-bypass-list=<-loopback>` and `--force-webrtc-ip-handling-policy=disable_non_proxied_udp`, and the guard applies the same check to every connection. Test hooks (`connect_map`, `resolve_map`) are honoured by the guard, so tests always go through it.
    - **Not covered (user-chosen):**
      - the reference pages (`url`, `--lsh-url`, `--phash-url`), their redirects and their subresources: internal sites must keep working;
      - requests sent through a user-configured proxy (`*_proxy` or the macOS system setting), which that proxy resolves.
    - **Known limitation.** While a pHash scan runs, the guard is an unauthenticated proxy on 127.0.0.1, so other local users could use it to reach public addresses, through the user's upstream proxy if one is set. It never reaches private addresses.
    - `ScanOptions::allow_private_targets` docs and the hidden CLI flag's help now name page fetches and Chrome too.
  - **22. Page fetch differences (Task 5a and Task 5b).**
    - **TLS:** TLS 1.2+ only (rustls). The reference (`verify=True`) is checked against the Mozilla roots (`webpki-roots`); candidates skip verification, as `_create_unverified_context` does. TLS error text is rustls's, inside urllib's `<urlopen error ...>` wrapper.
    - **Size caps** (deviation 4): the body is capped at 16 MiB as read and at 16 MiB after gzip decompression. Over either cap the fetch fails with `response too large`.
    - **Time ceiling:** each hop has a wall-clock ceiling of 4 × `http_timeout` (deviation 4).
    - **`ftp:`** redirects and meta refreshes fail with `<urlopen error ftp not supported>`; upstream's FTPHandler would fetch them.
    - **Non-ASCII hosts** in a redirect or meta refresh fail with `<urlopen error non-ASCII host not supported>`. Upstream resolves them with the stdlib's IDNA 2003 codec and sends `Host` as latin-1. Candidate URLs are always ASCII (punycode), so only third-party redirects are affected.
    - Everything else matches urllib byte for byte: request bytes, header casing and order, `Connection: close`, `Host`, proxy absolute-form and `CONNECT`, the server's own reason phrase in `HTTP Error <code>: <reason>`, the redirect errors, and raw `http.client` errors (`Remote end closed connection without response`, `timed out`, `IncompleteRead(...)`). `[Errno N] <strerror>` and getaddrinfo text come from the platform's `strerror`/`gai_strerror`, as Python's do.
  - **23. Browser differences (Task 7, Task 8 and Task 9).**
    - **Script redirects.** `get` returns at the `load` of the navigation it started. chromedriver's `normal` strategy also waits for a navigation scheduled during load (a JS or meta-refresh redirect), so the port screenshots the first page where upstream may screenshot the second. HTTP redirects are the same navigation and are followed. Task 11 measures it.
    - **Protocol.** Chrome is driven over the DevTools protocol through a pipe, not through chromedriver. It gets:
      - upstream's `WEBDRIVER_ARGUMENTS`;
      - the switches chromedriver adds, recorded from the pinned selenium in Task 7, without `enable-automation` (upstream's `excludeSwitches`);
      - no automation extension (upstream's `useAutomationExtension: False`);
      - the user agent override and the page-load timeout.
    - **Discovery.** Chrome is found at `ScanOptions::chrome_path` (hidden CLI flag `--chrome PATH`), else at the standard install locations. It is never downloaded. Upstream's Selenium Manager would download Chrome for Testing.
    - **Lazy launch.** Each worker launches its browser the first time a row needs it, not when the worker starts. The output is the same and no browser sits idle.
    - **Failures.**
      - A failed launch, or a browser that crashed, is retried on the next row.
      - After 3 failed launches the worker scans its remaining rows without pHash.
      - Upstream's worker thread dies instead, leaving its rows to the others.
      - A browser whose row panicked is thrown away.
    - **Error text** is the DevTools error (`net::ERR_CONNECTION_REFUSED`, `page load timed out after 12.0 s`), not selenium's `Message: ...` with a stack trace.
    - **Screenshots of rows that end `NotScanned`** (deviation 20) are deleted.
  - **24. `using proxy:` line (Task 10).** Upstream joins `set(proxies.values())`, whose order changes between runs. The port prints the distinct values in first-seen order.
- **Tests:**
  - **Fakes only.** Network-touching tests use only local fakes on 127.0.0.1, through the default-deny `TestHooks::connect_map` and the new `TestHooks::resolve_map` (guarded resolution). Both route page fetches and the guard proxy, so they cover Chrome too.
    - No test reaches a real third party or fetches a real web page.
    - Selenium Manager runs only in the two opt-in tools: Task 7 Step 1 and Task 11.
  - **Proxies are hermetic.** `TestHooks::proxies` replaces the system's proxy settings, and is settable through `DNSTWIST_RUST_TEST_HOOKS`. When any network hook (`connect_map`, `resolve_map`, `dns_servers`) is set and `proxies` is not, there are no proxies; the environment and `scutil` are never read. The Python harness stubs `urllib.request.getproxies` and `proxy_bypass`, and CLI tests clear `*_proxy`.
  - **Chrome gate.** Chrome tests run only when `DNSTWIST_RUST_CHROME_TESTS=1`. Otherwise they print `skipped: DNSTWIST_RUST_CHROME_TESTS not set` and pass. Every task that adds one runs it with the variable set before committing.
  - **Browser probe hook.** Tests that only need the browser probe to pass use `TestHooks::browser_probe: Option<Result<(), String>>` instead of Chrome.
  - **Goldens** stay byte-identical, existing ones included.
  - **Gate.** Every task ends with `cargo fmt --check && cargo clippy --locked --all-targets -- -D warnings && cargo test --locked` green, plus `--all-features`.

## Review Focus

These five input classes are most likely to bite users. Each is pinned by a test in the task listed.

1. **A hostile web server on a candidate.**
   - Inputs: an endless or 100 MB body, a gzip bomb, 50 redirects, a meta-refresh loop, a body that is not UTF-8, and a server that sends headers and then stalls.
   - Expected: each is bounded (caps, ceiling, cap of 8), gives no score and one `on_debug` line, never panics, and leaves other rows alone.
   - Task 5a and Task 5b.
2. **Private targets.**
   - Inputs: a candidate that resolves to, or redirects to, loopback, RFC 1918 or 169.254.169.254; and a rendered page whose subresources or redirects point there.
   - Expected: no connection reaches the private address, for the fetch or for Chrome. A refused plain-http candidate gives a navigation error in Chrome, so the row gets no `phash`.
   - Task 5a, Task 6 and Task 8. Task 8's `guard_refusal_is_a_navigation_error` is mandatory: if Chrome renders anything for a refused target, the guard's refusal is redesigned before Task 9 starts.
3. **Chrome missing, crashing mid-scan, or a page that never finishes loading.**
   - A missing Chrome is a usage error at validation (exit 2), with the reason.
   - A crash costs that row its pHash, and the next row relaunches the browser.
   - A hung page is cut at `WEBDRIVER_PAGELOAD_TIMEOUT`, and a late load event never completes a later navigation.
   - No Chrome process or profile directory outlives the scan, whether it ends normally, is cancelled or a worker panics.
   - Task 8 and Task 9.
4. **Ctrl-C during the reference fetch, the reference render, or mid-scan with browsers open.**
   - Expected: upstream's signal output, death by SIGINT within 1 s, and no Chrome process or profile directory left behind.
   - Task 10.
5. **A reference page that is blank, tiny, low-entropy or missing.**
   - Blank, tiny or low-entropy (ssdeep `3::`, TLSH `TNULL`): the `> url [x KB]` line still prints, LSH is silently off, and no row has `ssdeep`/`tlsh`.
   - A 404: prints `HTTP Error 404: <the server's reason>` and exits 1.
   - Task 10.

---

## File Structure

```
src/scanner/lsh.rs          ssdeep (port of ppdeep 20260221) and TLSH (fast-tlsh, py-tlsh 5.0.0 rules)
src/scanner/phash.rs        PHash: Pillow-equivalent convert('L') + LANCZOS 8x8, __sub__ score (salvaged)
src/scanner/py_word.rs      generated: Python 3.12 `re` str `\w` ranges and IGNORECASE equivalents (meta regex)
src/scanner/proxy.rs        Proxies: urllib getproxies()/proxy_bypass() port, macOS `scutil --proxy` reader
src/scanner/http.rs         fetch_page: UrlOpener port over an http.client-equivalent HTTP/1.1 client + rustls
src/scanner/guard_proxy.rs  GuardProxy: in-process HTTP/CONNECT proxy for Chrome (deviation 21)
src/scanner/browser.rs      Browser: discovery, launch over --remote-debugging-pipe, CDP, get, screenshot, kill
src/scanner/mod.rs          PageReferences, per-row pHash and LSH steps, lazy per-worker browsers, screenshots
src/scanner/options.rs      ScanOptions::chrome_path, Tunables::pageload_timeout, TestHooks additions
src/run.rs                  validation (probe, screenshots access, phash_url), reference fetch/render, Error variants
src/cli/{mod.rs,args.rs,scan.rs,signals.rs}  progress lines, --chrome, exit codes, browser kill on signal
tools/reference/            requirements-phash.lock, setup.sh (venv-phash), golden.py (lsh, phash, proxy, page), fakes.py (http routes, TLS)
tools/reference/chrome_switches.py  opt-in: records chromedriver's Chrome command line (venv-phash)
tools/phash_compare.py      opt-in: upstream HeadlessBrowser+pHash vs examples/phash.rs on local pages
tests/{golden_lsh.rs,golden_phash.rs,proxy.rs,page_fetch.rs,guard_proxy.rs,browser.rs,scan_page.rs}
tests/golden/{lsh,phash,page}/, tests/golden/proxy.json, tests/golden/scan/lsh_*.json, tests/data/tls/
```

---

### Task 1: LSH hashes and the page normalisation

**Files:**
- Create: `src/scanner/lsh.rs`, `src/scanner/http.rs` (only `normalize` and `meta_refresh_url` in this task), `src/scanner/py_word.rs` (generated), `tests/golden_lsh.rs`, `tests/golden/lsh/{ssdeep,tlsh,normalize,meta}.json`.
- Modify: `Cargo.toml` (`fast-tlsh`), `src/scanner/mod.rs` (modules), `src/lib.rs` (re-exports), `tools/reference/golden.py` (`gen_lsh`, and the `py_word.rs` generator), `UPSTREAM-NOTICE.md` (ppdeep).
- Reference only, not salvage: `git show 5717e67:src/similarity/ssdeep.rs` keeps no base64 and strips long runs while hashing, which ppdeep does not do. Port ppdeep's `hash` and `compare` directly (ppdeep.py in the venv). Salvage `normalize` and its tests from `git show 5717e67:src/similarity.rs` after re-review.

**Interfaces — Produces:**
- `pub fn ssdeep_hash(data: &[u8]) -> String` — `ppdeep.hash(bytes)`; `"3::"` for empty input.
- `pub fn ssdeep_compare(a: &str, b: &str) -> u8` — `ppdeep.compare`.
- `pub fn tlsh_hash(data: &[u8]) -> String` — py-tlsh 5.0.0 `tlsh.hash`: `"T1"` + 70 uppercase hex, or `"TNULL"`.
- `pub fn tlsh_diff(a: &str, b: &str) -> Option<u32>` — `tlsh.diff`, length included. `None` where py-tlsh raises `ValueError` (either digest `TNULL` or unparsable).
- `pub fn tlsh_score(diff: u32) -> u8` — `int(100 - (min(diff, 300) / 3))`.
- `pub(crate) fn lsh_disabled(digest: &str) -> bool` — `digest in ('', 'TNULL', '3::')`, upstream's reference rule.
- `pub(crate) fn normalize(content: &[u8]) -> Vec<u8>` and `pub(crate) fn meta_refresh_url(content: &[u8]) -> Option<String>`, in `http.rs`.

- [ ] **Step 1: Generate goldens.** Add `gen_lsh` to `golden.py` and run it in the main venv. Inputs are made in Python (seeded `random.Random(20261129)`) and stored base64 in the JSON, so Rust needs no PRNG.
  - **`ssdeep.json`:**
    - about 300 inputs: empty, every length 1-130, 4095/4096/4097/8191/8192 bytes, low-entropy runs (including runs longer than 3), repeated short HTML, and seeded random data up to 256 KiB, each with `ppdeep.hash`;
    - 200 hash pairs with `ppdeep.compare`: near-duplicates made by small edits, unrelated pairs, equal hashes, and block sizes 3 apart and 2× apart.
  - **`tlsh.json`:**
    - the same inputs with `tlsh.hash`;
    - the pairs with `tlsh.diff` (or `"ValueError"`) and upstream's score expression;
    - lengths 49, 50 and 51, and inputs that give `TNULL` from low variance.
  - **`normalize.json`:** about 60 byte strings with `UrlOpener._normalize` applied, calling the method on an instance built with `object.__new__` (no network). Cover:
    - every byte `bytes.split()` treats as whitespace (`\t\n\v\f\r` and space, and not `\x1c-\x1f`);
    - mixed-case `HREF`/`Src`/`ACTION`;
    - the greedy `".+"` spanning several attributes;
    - `url(` inside a line and across lines;
    - non-UTF-8 bytes;
    - `=` inside the value.
  - **`meta.json`:** about 50 bodies through upstream's regex and `content.decode()` rule (strict UTF-8; a decode error means no refresh). Cover:
    - a plain match;
    - no closing quote;
    - `URL=` in uppercase;
    - single quotes (no match);
    - invalid UTF-8;
    - characters outside the class;
    - Unicode `\w` (`bücher`);
    - Unicode case folding of the literals (`httpſ://`, `URL` with U+212A KELVIN SIGN);
    - one tag with two `url=`, where the first does not match and `[^>]*?` backtracks to the second;
    - a `>` between the two, so the lazy `[^>]*?` cannot reach the second.
  - **`py_word.rs`:** generated with:
    - the code-point ranges where `re.fullmatch(r'\w', c)` holds for a `str`;
    - for each ASCII letter in the meta pattern, every code point that `re.fullmatch('(?i)' + letter, c)` accepts.
- [ ] **Step 2: Write the failing tests** in `tests/golden_lsh.rs`:
  - `ssdeep_matches_ppdeep`;
  - `ssdeep_compare_matches_ppdeep`;
  - `tlsh_matches_py_tlsh`;
  - `tlsh_diff_and_score_match`;
  - `normalize_matches_urlopener`;
  - `meta_refresh_matches_urlopener`.

  Each iterates its JSON and asserts equality per case, naming the case index on failure.
- [ ] **Step 3: Run** `cargo test --test golden_lsh`. Expected: FAIL (functions missing).
- [ ] **Step 4: Implement.**
  - ssdeep is a port of ppdeep.
  - TLSH wraps `fast-tlsh`. Check that its default is 128 buckets with a 1-byte checksum and that its hex is the `T1` form. If it disagrees with py-tlsh on any golden, fix the wrapper, or port py-tlsh's digest and diff into `lsh.rs`; record that ruling in the ledger.
  - `normalize` is hand-written byte matchers equivalent to the two patterns with `IGNORECASE` on bytes, which is ASCII folding, and Python's leftmost-greedy semantics.
  - `meta_refresh_url` is a matcher for the one pattern, using `py_word.rs` for `\w` and for the case-insensitive literals.
- [ ] **Step 5: Run** `cargo test --test golden_lsh` and the full gate. Expected: PASS.
- [ ] **Step 6: Commit** with the message `feat(scanner): ssdeep and TLSH digests and the UrlOpener normalisation (golden-tested)`.

---

### Task 2: pHash scoring

**Files:**
- Create:
  - `src/scanner/phash.rs`;
  - `tests/golden_phash.rs`;
  - `tests/golden/phash/{images/*.png,phash.json,sub.json}`;
  - `tools/reference/requirements-phash.lock`.
- Modify:
  - `Cargo.toml` (`image`, png only);
  - `tools/reference/setup.sh` (create `venv-phash` beside `venv`, from the main lock plus `requirements-phash.lock`);
  - `tools/reference/golden.py` (`gen_phash`, which re-executes itself under `venv-phash`);
  - `UPSTREAM-NOTICE.md` (Pillow resampling).
- Salvage: `visual_hash`, `grayscale`, `lanczos_weights` and `sample` from `git show 5717e67:src/similarity.rs`.

**Interfaces — Produces:**
- `#[derive(Clone, Copy, Debug, PartialEq, Eq)] pub struct PHash(u64)`. Bit 63 is the first pixel (row-major), as upstream's `'1'/'0'` string read as a binary number.
- `PHash::from_png(png: &[u8]) -> Result<PHash, PhashError>`. `PhashError` implements `Display` and `std::error::Error`.
- `PHash::score(&self, candidate: &PHash) -> u8` — upstream's `self.phash_init - phash` (`__sub__`, L417-422): `int((1 + e**((64 - ham)/64) - e) * 100)`, floored at 0, with `e = 2.718281828459045`.
- `impl fmt::LowerHex` and `Display`, giving upstream's `__repr__` (`{:x}`, no padding).

- [ ] **Step 1: Pin and generate.**
  - **Pins.** `requirements-phash.lock` pins `Pillow==13.0.0`, `selenium==4.54.0`, and selenium's dependencies at the versions pip resolves today.
  - **PNG corpus.** `gen_phash` writes it with Pillow, with deterministic content, and it is committed:
    - sizes 1×1, 7×7, 8×8, 9×9, 64×64, 1366×768, 1367×769 and 4000×3000;
    - modes `1`, `L`, `LA`, `P`, `P` with `tRNS`, `RGB`, `RGBA`, `I;16` and 16-bit RGB;
    - patterns: flat, gradient, checkerboard, seeded noise and a page-like layout.
  - **`phash.json`:** for each image, `str(pHash(path))` in hex and the bit string.
  - **`sub.json`:** `pHash.__sub__` for every Hamming distance 0-64.
  - Keep `images/` under 3 MB; make the 4000×3000 image a flat-colour PNG.
- [ ] **Step 2: Write the failing tests:**
  - `phash_matches_pillow`: every image.
  - `sub_matches_upstream`: every distance, via two hashes differing in exactly that many bits.
  - `rejects_non_png_and_truncated_png`: an error, no panic.
  - `oversized_image_is_refused`: a crafted IHDR claiming 100000×100000 gives an error, with bounded memory.
- [ ] **Step 3: Run** `cargo test --test golden_phash`. Expected: FAIL.
- [ ] **Step 4: Implement** from the salvage, keeping Pillow's rules:
  - `convert('L')` uses `L24` rounding: `(r*19595 + g*38470 + b*7471 + 0x8000) >> 16`;
  - alpha is ignored, `I;16` is clamped to 255, and `P` goes through the palette;
  - the horizontal pass comes before the vertical one;
  - coefficients are 22-bit fixed point, rounded half away from zero;
  - each pass is clipped to `u8`.

  Decode limits are 8192×8192 pixels and a 256 MiB allocation (deviation 4). Pillow raises `DecompressionBombError` only above 178,956,970 pixels; record the difference in the spec's deviation 4 list.
- [ ] **Step 5: Run** the tests and the full gate. Expected: PASS.
- [ ] **Step 6: Commit** with the message `feat(scanner): pHash with Pillow-equivalent grayscale and Lanczos (golden-tested)`.

---

### Task 3: Proxy settings

**Files:**
- Create: `src/scanner/proxy.rs`, `tests/proxy.rs`, `tests/golden/proxy.json`.
- Modify: `tools/reference/golden.py` (`gen_proxy`), `src/scanner/mod.rs`, `src/scanner/options.rs` (`TestHooks::proxies`), `src/lib.rs` (`testing` re-exports).

**Interfaces — Produces:**
- `#[derive(Clone, Debug, Default)] pub(crate) struct Proxies`. It holds `entries: Vec<(String, String)>` (scheme → proxy URL, in Python dict order) and the bypass source: the environment's `no` entry, or the macOS exceptions list with `ExcludeSimpleHostnames`.
- `Proxies::system(hooks: &TestHooks) -> Proxies`:
  - `hooks.proxies` when set;
  - else no proxies when any network hook (`connect_map`, `resolve_map`, `dns_servers`) is set;
  - else the environment (`std::env::vars_os`; entries that are not UTF-8 are skipped);
  - if that gives nothing on macOS, `scutil --proxy`, run with a 2 s timeout. A failure or unparsable output means no proxies.
- `Proxies::from_parts(env: &[(String, String)], scutil: Option<&str>) -> Proxies`, used by tests and by `system`.
- `Proxies::for_url(&self, scheme: &str, host: &str) -> Option<&str>`: the proxy urllib's `ProxyHandler` would use, after `proxy_bypass`.
- `Proxies::for_scheme_no_bypass(&self, scheme: &str) -> Option<&str>`: what Chrome does with upstream's `--proxy-server` string (no bypass). The guard proxy chains with this.
- `Proxies::chrome_argument(&self) -> Option<String>`: `--proxy-server=` followed by `';'.join('{}={}')` over all entries in order (upstream L469-472; `no` is included, as upstream does).
- `Proxies::distinct_values(&self) -> Vec<&str>`: deviation 24.
- `Proxies::is_empty(&self) -> bool`.
- `TestHooks::proxies: Option<Vec<(String, String)>>`: the entries as `getproxies()` would return them; the bypass comes from a `no` entry.

- [ ] **Step 1: Generate goldens.** `gen_proxy` produces three kinds of case:
  - **Environment.** It calls CPython 3.12.16's `getproxies_environment()` and `proxy_bypass_environment(host, proxies)` with `os.environ` replaced by about 30 ordered environments. These cover mixed case, empty values, `REQUEST_METHOD` set, and `no_proxy` with `*`, leading dots, ports and IPv6 literals.
  - **macOS bypass.** It calls `_proxy_bypass_macosx_sysconf(host, settings)` with about 20 settings dicts (exceptions with globs and `a.b.c.d/nn` masks, and `ExcludeSimpleHostnames`) against a host table.
  - **`scutil` samples.** For 4 committed sample `scutil --proxy` outputs, it records the dict `_scproxy._get_proxies()` would return and the resulting `getproxies_macosx_sysconf()`. That dict is written by hand from the `scutil` keys, and the JSON documents how.
- [ ] **Step 2: Write the failing tests** in `tests/proxy.rs` (through `dnstwist::testing`):
  - `environment_matches_getproxies`;
  - `bypass_matches_proxy_bypass_environment`;
  - `sysconf_bypass_matches`;
  - `scutil_parse`;
  - `chrome_argument_order`;
  - `distinct_values_first_seen`;
  - `hook_overrides_system`;
  - `network_hooks_mean_no_system_proxies` (with `connect_map` set, `*_proxy` in the environment is ignored).
- [ ] **Step 3: Run** `cargo test --test proxy`. Expected: FAIL.
- [ ] **Step 4: Implement** as a straight port of those CPython functions. Reading `scutil --proxy` uses only the keys `_scproxy` uses:
  - `HTTPEnable`, `HTTPProxy` and `HTTPPort`;
  - the same three for HTTPS, FTP and Gopher;
  - `ExceptionsList` and `ExcludeSimpleHostnames`.
- [ ] **Step 5: Run** the tests and the full gate. Expected: PASS.
- [ ] **Step 6: Commit** with the message `feat(scanner): urllib getproxies/proxy_bypass port with macOS system proxies`.

---

### Task 4: Page fakes and goldens

**Files:**
- Modify:
  - `tools/reference/fakes.py` and `tests/support/fakes.rs` (HTTP routes, TLS, request recording);
  - `tools/reference/golden.py` (`gen_page`).
- Create:
  - `tools/reference/scenarios/page_*.json` and `tests/golden/page/*.json`;
  - `tests/data/tls/{cert.pem,key.pem}`: self-signed for `*.test`, `127.0.0.1` and `localhost`, valid 100 years, generated once with `openssl req` and committed. The command goes in `tools/reference/setup.sh` as a comment.

**Fakes:**
- An `http` endpoint gains:
  - optional `tls: true`, serving with `tests/data/tls`;
  - `routes`: request target (path and query, as sent) → `{ "response": <latin-1 raw bytes>, "delay_ms", "stall_after_headers": bool, "body_repeat": {"chunk": .., "times": ..} }`, falling back to `response` when no route matches.
- Every endpoint records the raw request bytes it received.
- A new `proxy` kind records the request (absolute-form or `CONNECT`). For `CONNECT` it answers `200` and then serves the routed endpoint.
- `NetworkGuard.getaddrinfo` answers a connect-map host name with that fake's loopback address, and connects to fake addresses pass, so urllib's `create_connection` works unchanged.
- `gen_page` stubs `urllib.request.getproxies` (and `proxy_bypass`) per scenario, so the machine's settings never leak in.
- The Rust fakes mirror all of this.

- [ ] **Step 1: Write about 35 `page_*` scenarios.** Each has the URL fetched, `verify`, `useragent` and optional `proxies`. `gen_page` runs upstream's `UrlOpener` under `NetworkGuard` and records `{url, code, content_b64, normalized_b64, requests: [raw bytes per endpoint]}` or `{error: str(e), error_type: type(e).__name__}`. Cover:
  - **Plain responses:**
    - a 200;
    - HTTP/1.0 with no length (read to close);
    - chunked;
    - `Content-Length` shorter than the body;
    - a stalled body (`timed out`, raw);
    - a premature close (`IncompleteRead`, raw);
    - no status line (`RemoteDisconnected`);
    - a garbage status line (`BadStatusLine`).
  - **Gzip:** with and without `Content-Encoding`, and gzip magic with a corrupt stream (raw gzip error text).
  - **Redirects:**
    - 301, 302, 303, 307 and 308 chains;
    - a relative `Location`;
    - a `Location` with spaces and non-ASCII, which exercises `quote(..., safe=string.punctuation)`;
    - a `Location` without a path;
    - a fragment;
    - a `uri:` header;
    - a missing `Location`.
  - **Redirect limits:** 11 redirects (`max_redirections`), and a loop of 5 repeats (`max_repeats`) with a non-canonical reason phrase (`302 Moved Somewhere`).
  - **Disallowed and unsupported redirects:** a redirect to `file:` (not allowed: exact text), and a redirect to `ftp:` (deviation 22: the Rust test asserts the port's text; the golden records upstream's attempt).
  - **Error statuses:** 404 with `Not Found`, 404 with `Gone Fishing`, and 500 (`HTTP Error ...`).
  - **Meta refresh:**
    - one hop, and a chain;
    - a self-loop that upstream follows forever: record upstream with a patched recursion limit of 9 hops; the port's cap of 8 gives the 9th page's content (deviation 7);
    - 63, 64, 1023 and 1024-byte bodies at the meta-refresh bounds;
    - a refresh to a non-ASCII host (deviation 22: the golden records upstream, and the Rust test asserts the port's text).
  - **HTTPS:** `verify=False` works; `verify=True` fails (deviation 22: TLS text).
  - **URLs:**
    - with `user:pass@` (`InvalidURL nonnumeric port`, raw);
    - with `user@` only (a getaddrinfo failure);
    - a path containing a space and non-ASCII (as an `--lsh-url` would give it).
  - **Proxies:** an `http` proxy for `http` (absolute-form), an `https` proxy for `https` (plain `CONNECT`), and a host listed in `no`.
- [ ] **Step 2: Check the fakes.** `python3 tools/reference/golden.py page` runs clean twice with identical output, and a Rust smoke test, `fakes_serve_routes_and_tls`, passes.
- [ ] **Step 3: Commit** with the message `test: page-fetch fakes (routes, TLS, proxies) and upstream UrlOpener goldens`.

---

### Task 5a: HTTP/1.1 client (`http.client` equivalent)

**Files:**
- Modify:
  - `src/scanner/http.rs`;
  - `Cargo.toml` (`rustls`, `webpki-roots` direct);
  - `src/scanner/options.rs` (`TestHooks::resolve_map`; `connect_map` docs);
  - `src/py.rs` (`gai_reason`);
  - the spec (deviation 21 extended, and the TLS and caps parts of deviation 22). Extend the `allow_private_targets` docs.
- Create: `tests/page_fetch.rs`.

**Interfaces — Consumes:** Task 4 (the fakes and goldens); `net::is_public_target`, `TestHooks::connect_map`, `CancelToken`, `net::wait_slices`, `py::os_reason`.

**Produces:**
- `pub(crate) struct Hop { url: String, headers: Vec<(String, String)>, verify: bool, guarded: bool, proxy: Option<String> }`.
- `pub(crate) fn http_get(hop: &Hop, timeout: Duration, hooks: &TestHooks, cancel: &CancelToken) -> Result<Response, FetchError>`: one request, no redirects.
- `pub(crate) struct Response { code: u16, reason: String, headers: Vec<(String, String)>, body: Vec<u8> }`.
- `#[non_exhaustive] pub enum FetchError`, whose `Display` is the `str(e)` upstream prints:
  - `Http { code: u16, msg: String }` → `HTTP Error {code}: {msg}`. `msg` is the whole message urllib passes: the server's reason, or a redirect error's full text;
  - `Url(String)` → `<urlopen error {reason}>`;
  - `Raw(String)`: unwrapped `http.client`, gzip and `InvalidURL` errors;
  - `TooLarge`;
  - `Cancelled`.
- `pub(crate) fn gai_reason(code: i32) -> String` in `src/py.rs`: `[Errno {code}] {gai_strerror(code)}`, as Python's `socket.gaierror` prints.
- `TestHooks::resolve_map: Option<Vec<(String, Vec<IpAddr>)>>`.
  - It stands in for the system resolver; unlisted names fail like `EAI_NONAME`.
  - The guard still applies, so tests can point a name at a loopback fake and check that the guard refuses it.
  - `connect_map` entries still bypass the guard, as in Plan 2.

- [ ] **Step 1: Write the failing tests** in `tests/page_fetch.rs`, through a `dnstwist::testing` re-export of `http_get`:
  - `single_responses_match_upstream`: the Task 4 scenarios without redirects, meta refresh, gzip or proxies. Code, reason, body, error text and the raw request bytes are byte-equal.
  - `private_targets_are_refused`: `resolve_map` points the host at a listening loopback fake and at 169.254.169.254. The request is refused and the fake sees no connection.
  - `unguarded_reaches_private`: with `guarded: false`, the same request succeeds.
  - `body_cap`: a 100 MB body gives `TooLarge`, with bounded memory.
  - `stall_is_bounded`: headers, then a body that drips one byte every `timeout - 0.1 s`. The request fails within 4 × timeout + 200 ms.
  - `cancel_within_200ms`.
- [ ] **Step 2: Run** `cargo test --test page_fetch`. Expected: FAIL.
- [ ] **Step 3: Implement.**
  - **Request.**
    - Header handling follows urllib: `Request.add_header` capitalises, and `do_open` title-cases and adds `Connection: close`.
    - `http.client` adds `Host` (port omitted when it is the default) and skips `Accept-Encoding` because one is given.
    - Header order is whatever produces the recorded bytes.
    - The host part is `Request.host` exactly (netloc with userinfo, unquoted), parsed by a port of `http.client`'s `_get_hostport`. That reproduces the userinfo failures.
    - A non-ASCII host fails per deviation 22.
  - **Connection.**
    - Resolution calls `libc::getaddrinfo` directly (`AF_UNSPEC`, `SOCK_STREAM`) so that the EAI code reaches `gai_reason`. When `guarded`, `is_public_target` filtering follows. The proxy's own address is never filtered. `resolve_map` or `connect_map` replace resolution under the hooks.
    - Addresses are tried in order, each with `timeout`, as `create_connection` does.
    - Errors raised here are wrapped in `URLError`, because they come from `h.request`. Errno text is `py::os_reason`.
  - **TLS:** `rustls` with SNI. `verify=false` uses a verifier that accepts any certificate.
  - **Response.**
    - A port of `http.client.HTTPResponse` status-line and header parsing, with its limits (65536-byte lines, 100 headers) and its exception texts.
    - Body framing is chunked, `Content-Length` or read-to-close.
    - Every read has the per-operation `timeout`, and the request is bounded by the deviation-4 ceiling, waited in slices that check `cancel`.
    - Errors after `h.request` are `Raw`.
    - Non-2xx responses are returned, not raised; Task 5b decides.
  - **Proxy:**
    - an `http` URL through a proxy sends an absolute-form request to the proxy;
    - an `https` URL sends a plain `CONNECT host:port`, whatever the proxy URL's scheme, with `Proxy-Authorization` from the proxy URL's userinfo, then TLS through the tunnel.
- [ ] **Step 4: Run** the tests and the full gate. Expected: PASS.
- [ ] **Step 5: Commit** with the message `feat(scanner): http.client-equivalent HTTP/1.1 client with SSRF-checked connects (deviations 21, 22)`.

---

### Task 5b: `UrlOpener` (`fetch_page`)

**Files:** Modify `src/scanner/http.rs`, `Cargo.toml` (`flate2` direct), `src/url.rs` (`urljoin`, `quote`, `urlunparse`, if not already ported), `tests/page_fetch.rs`, and the spec (the rest of deviation 22).

**Interfaces — Consumes:** Task 1 (`normalize`, `meta_refresh_url`), Task 3 (`Proxies`) and Task 5a (`http_get`, `FetchError`).

**Produces:**
- `#[non_exhaustive] pub struct FetchOptions { pub timeout: Duration, pub useragent: String, pub verify: bool, pub guarded: bool }`, built with `FetchOptions::new(timeout, useragent, verify, guarded)`. `pub(crate)` fields carry `Arc<Proxies>` and `TestHooks`.
  - `guarded` is true for candidates unless `allow_private_targets` is set, and false for references.
- `pub fn fetch_page(url: &str, opts: &FetchOptions, cancel: &CancelToken) -> Result<Page, FetchError>`.
- `#[non_exhaustive] pub struct Page { pub url: String, pub code: u16, pub content: Vec<u8>, pub normalized_content: Vec<u8> }`, with upstream's attribute names. `content` is after gzip.

- [ ] **Step 1: Write the failing tests** in `tests/page_fetch.rs`:
  - `pages_match_upstream`: every Task 4 scenario. Fields, error text and the raw request bytes are byte-equal, except the deviation-22 cases, which match on the documented text.
  - `redirect_to_private_is_refused`: a `connect_map` hop answers `Location: http://internal.test/`, and `resolve_map` points `internal.test` at a listening loopback fake. The fetch is refused and that fake sees no connection.
  - `gzip_bomb_cap`.
  - `meta_refresh_cap_is_8`.
- [ ] **Step 2: Run** `cargo test --test page_fetch`. Expected: FAIL.
- [ ] **Step 3: Implement.**
  - **Headers:** as L276-283.
  - **Proxy per hop:** `Proxies::for_url(scheme, host)`.
  - **Redirects:** a port of CPython 3.12.16 `HTTPRedirectHandler`:
    - `redirect_request` and `http_error_302`;
    - `max_repeats = 4` and `max_redirections = 10`;
    - the not-allowed text `"%s - Redirection to url '%s' is not allowed" % (msg, newurl)`;
    - `inf_msg` plus the server's reason;
    - `urljoin` and `quote` from `src/url.rs`.
  - **Then:**
    - non-2xx → `Http` with the server's reason;
    - gzip-decompress on the magic `\x1f\x8b\x08` (multi-member, as `gzip.decompress`), capped;
    - meta refresh when `64 < len < 1024`, recursing with the same headers and `verify`, at most 8 times (deviation 7);
    - `normalize`.
- [ ] **Step 4: Run** the tests and the full gate. Expected: PASS.
- [ ] **Step 5: Commit** with the message `feat(scanner): UrlOpener port — urllib redirects, gzip magic, meta refresh (deviations 7, 22)`.

---

### Task 6: Guard proxy for Chrome

**Files:** Create `src/scanner/guard_proxy.rs` and `tests/guard_proxy.rs`. Modify `src/scanner/mod.rs`.

**Interfaces — Consumes:** Task 3 (`Proxies::for_scheme_no_bypass`), Task 5a (resolution and guarded connect helpers, shared rather than duplicated), and `TestHooks::{connect_map, resolve_map}`.

**Produces:**
- `pub(crate) struct GuardProxy`.
- `GuardProxy::start(proxies: Arc<Proxies>, hooks: TestHooks, timeout: Duration) -> io::Result<GuardProxy>` binds `127.0.0.1:0` and serves on its own threads.
- `GuardProxy::addr(&self) -> SocketAddr`.
- `Drop` stops it and closes every open connection within 200 ms.

**Behaviour:**
- **Requests.** It handles `CONNECT host:port` (a tunnel) and absolute-form requests (`GET http://host/path`).
  - Every request on a kept-alive client connection is parsed, routed and checked on its own.
  - Absolute-form requests are forwarded in origin form with `Proxy-*` headers dropped and `Connection: close` set towards the target.
- **Routing.**
  - If `Proxies::for_scheme_no_bypass` names an upstream proxy, the request is chained to it: `CONNECT` through it, or forwarded in absolute form. Upstream's Chrome has no bypass, so neither does the guard.
  - Otherwise `host` is resolved, public addresses are kept, and they are tried in order.
- **Refusals.**
  - `CONNECT` is answered with `502`; Chrome reports `net::ERR_TUNNEL_CONNECTION_FAILED`.
  - An absolute-form request gets its client connection closed with no response; Chrome reports a navigation error such as `net::ERR_EMPTY_RESPONSE`.
  - Neither may render a page. Task 8 verifies both with Chrome.
- **Bounds:**
  - at most `min(256, max(16, soft RLIMIT_NOFILE / 8))` concurrent connections, per guard (more wait; ruling R12);
  - a request head of at most 64 KiB;
  - a connect timeout of `timeout`, which the scanner sets to `pageload_timeout`, because Chrome itself would wait that long;
  - idle connections closed after 60 s.

- [ ] **Step 1: Write the failing tests** (raw `TcpStream` clients, no Chrome):
  - `connect_tunnel_to_mapped_fake`;
  - `absolute_form_get_is_forwarded`;
  - `keepalive_requests_routed_each` (two hosts over one client connection, the second private, so it is refused);
  - `private_target_refused_and_no_connection` (through `resolve_map`, for `CONNECT` and absolute-form);
  - `ipv6_and_mapped_forms_refused`;
  - `chains_to_upstream_proxy_without_bypass`;
  - `oversized_head_is_rejected`;
  - `drop_closes_connections`.
- [ ] **Step 2: Run** `cargo test --test guard_proxy`. Expected: FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** the tests and the full gate. Expected: PASS.
- [ ] **Step 5: Commit** with the message `feat(scanner): SSRF guard proxy for the headless browser (deviation 21)`.

---

### Task 7: Chrome launch and the DevTools pipe

**Files:**
- Create:
  - `src/scanner/browser.rs` (launch, pipe transport, CDP session, kill);
  - `tests/browser.rs`;
  - `tools/reference/chrome_switches.py`;
  - `tests/golden/phash/chromedriver_command_line.json`.
- Modify:
  - `Cargo.toml` (`base64`, `command-fds`);
  - `src/scanner/options.rs` (`Tunables::pageload_timeout` from `WEBDRIVER_PAGELOAD_TIMEOUT`; `ScanOptions::chrome_path: Option<PathBuf>`; `TestHooks::browser_probe`);
  - the spec (deviation 23).

**Interfaces — Consumes:** Task 3 (`Proxies::chrome_argument`) and Task 6 (`GuardProxy::addr`).

**Produces:**
- `pub(crate) struct BrowserConfig { chrome: PathBuf, useragent: Option<String>, pageload_timeout: Duration, proxy_server: Option<String>, guard: Option<SocketAddr> }`.
- `pub(crate) fn find_chrome(explicit: Option<&Path>) -> Result<PathBuf, BrowserError>`:
  - the explicit path, if it is an executable file;
  - else, on macOS, `/Applications/Google Chrome.app/Contents/MacOS/Google Chrome`, the same under `~/Applications`, and `Chromium.app`;
  - else, on Linux, `google-chrome`, `google-chrome-stable`, `chromium` or `chromium-browser` on `PATH`.

  When none is found, the error text is `Chrome or Chromium not found (set ScanOptions::chrome_path or --chrome)`.
- `#[derive(Clone, Default)] pub(crate) struct BrowserRegistry`: an `Arc<Mutex<…>>` of live `(process group id, profile dir)` pairs.
  - `#[doc(hidden)] pub`, because the public reference and probe functions take it.
  - `BrowserRegistry::kill_all(&self)` sends SIGKILL to each group, waits for it and removes each directory. It is safe to call from the CLI's signal thread.
  - **Race rule.** `kill_all` and `Browser`'s `Drop` both do "deregister, then kill the group, then reap" with the registry mutex held from deregistering until the reap ends. Whichever comes second finds the entry gone and does nothing, so a reaped group id is never signalled. `ECHILD` from `waitpid` is tolerated.
- `pub(crate) struct Browser`:
  - `Browser::launch(cfg: &BrowserConfig, registry: &BrowserRegistry, cancel: &CancelToken) -> Result<Browser, BrowserError>`;
  - `call(&mut self, method: &str, params: serde_json::Value, cancel) -> Result<serde_json::Value, BrowserError>`, the session-scoped CDP call;
  - `is_alive(&mut self) -> bool`;
  - `close(self)`: graceful (`Browser.close`, wait up to 2 s, then kill). Used only after a scan that was not cancelled;
  - `Drop`: kill the process group at once, reap it, remove the profile directory, and deregister.
- `#[non_exhaustive] pub struct BrowserError(String)`, with `Display`.

**Behaviour:**
- **Command line,** in this order:
  - `WEBDRIVER_ARGUMENTS`, exactly as L429-466 and in that order;
  - the chromedriver switches recorded in Step 1, minus `enable-automation`, `remote-debugging-port` and `user-data-dir`;
  - `--remote-debugging-pipe`;
  - a fresh `--user-data-dir` under the temporary directory, with a random name and mode 0700;
  - either `Proxies::chrome_argument` (no guard), or the deviation-21 flags pointing at the guard, which chains to the user's proxies itself;
  - `about:blank`.
- **Process:**
  - Spawned in its own process group (`CommandExt::process_group(0)`), with stdin, stdout and stderr null.
  - The child's fds 3 (commands in) and 4 (replies out) are pipes, mapped with the `command-fds` crate (0.3). It handles the case where a pipe end already is fd 3 or 4 and clears close-on-exec. No new `unsafe` in this crate.
  - Registered in the `BrowserRegistry` before anything else can fail.
- **Session.**
  - Messages are NUL-delimited JSON.
  - Startup: `Target.createTarget about:blank`, then `Target.attachToTarget` with `flatten: true`. Later calls carry that `sessionId`.
  - A reader thread routes replies by id and queues events. Every wait is sliced at 100 ms against `cancel`, and a closed pipe or exited process fails the call.
- **User agent:** `cfg.useragent` if non-empty, else `Runtime.evaluate("navigator.userAgent")` with `Headless` removed (L478-480). Then `Network.setUserAgentOverride`.

- [ ] **Step 1: Record chromedriver's switches** (an opt-in tool, run once here).
  - Run `chrome_switches.py` with `venv-phash`. It first says that Selenium Manager may download a matching chromedriver from Google's Chrome for Testing site.
  - It builds upstream's `HeadlessBrowser`, reads `Browser.getBrowserCommandLine` via `execute_cdp_cmd`, and writes the arguments, the Chrome version and the selenium version to the JSON.
  - Commit the JSON.
- [ ] **Step 2: Write the failing tests.**
  - **Chrome-gated:**
    - `command_line_matches_upstream`: `Browser.getBrowserCommandLine` shows every upstream and chromedriver switch, in order, and no `enable-automation` or `remote-debugging-port`;
    - `useragent_override_applies`: `navigator.userAgent` after the override, and `Headless` stripped when no user agent is given;
    - `drop_kills_process_group_and_removes_profile`;
    - `registry_kill_all_from_another_thread`;
    - `crashed_browser_reports_dead`: kill the pid, then `is_alive` is false and `call` errs;
    - `cancel_within_200ms` while a call waits.
  - **Without Chrome:**
    - `find_chrome_explicit_path`;
    - `missing_chrome_message`;
    - `pageload_timeout_parses_like_python`;
    - `launch_failure_is_an_error_not_a_hang` (a `chrome` that exits at once).
- [ ] **Step 3: Run** `DNSTWIST_RUST_CHROME_TESTS=1 cargo test --test browser`. Expected: FAIL.
- [ ] **Step 4: Implement,** and add deviation 23 to the spec.
- [ ] **Step 5: Run** the tests with and without `DNSTWIST_RUST_CHROME_TESTS=1`, and the full gate. Expected: PASS.
- [ ] **Step 6: Commit** with the message `feat(scanner): headless Chrome over a DevTools pipe with upstream's options (deviation 23)`.

---

### Task 8: Navigation and screenshots

**Files:** Modify `src/scanner/browser.rs` and `tests/browser.rs`.

**Interfaces — Produces:**
- `Browser::get(&mut self, url: &str, cancel) -> Result<(), BrowserError>`.
- `Browser::screenshot(&mut self, cancel) -> Result<Vec<u8>, BrowserError>`.

**Behaviour:**
- **get:**
  - Once per session: `Page.enable` and `Page.setLifecycleEventsEnabled {enabled: true}`.
  - Every event received from the moment `Page.navigate` is sent is buffered, because lifecycle events for the new loader can arrive before its reply.
  - `Page.navigate` returns a `loaderId`. An `errorText` in its reply fails the call with that text. A reply without a `loaderId` (a same-document navigation) returns at once.
  - It then looks in the buffer and in new events for the `Page.lifecycleEvent` named `load` whose `loaderId` matches. Events with other loader ids are ignored, never used to finish the wait. This is chromedriver's `normal` strategy, except for script redirects (deviation 23).
  - The wait is bounded by `pageload_timeout`. On timeout it sends `Page.stopLoading` and fails with `page load timed out after <s> s`.
- **screenshot:** `Page.captureScreenshot {format: "png"}`, decoded from base64.

- [ ] **Step 1: Write the failing tests** (Chrome-gated; pages come from fakes through a `GuardProxy` with `connect_map`):
  - `useragent_reaches_server`: the fake records the header;
  - `screenshot_is_1366x768_png`;
  - `net_error_fails_get`;
  - `guard_refusal_is_a_navigation_error`: a private target, both `http` and `https`; `get` errs and no page renders;
  - `slow_page_times_out`: page-load timeout 1 s, on a page that never finishes. `get` errs within 1.5 s, and the next `get` of a fast page succeeds and is not completed early by the old load;
  - `late_load_event_is_ignored`;
  - `early_lifecycle_events_are_not_lost`: a page that loads instantly;
  - `same_document_navigation_returns`: `#fragment` on the current page;
  - `cancel_within_200ms` during `get`.
- [ ] **Step 2: Run** `DNSTWIST_RUST_CHROME_TESTS=1 cargo test --test browser`. Expected: FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** the tests with and without the variable, and the full gate. Expected: PASS.
- [ ] **Step 5: Commit** with the message `feat(scanner): browser navigation with loader-matched load events, and screenshots`.

---

### Task 9: Scanner steps

**Files:**
- Modify:
  - `src/scanner/mod.rs`, `src/lib.rs`;
  - `tools/reference/golden.py` (`gen_scan` drives upstream's `Scanner` with `option_lsh`, `lsh_init`, `lsh_effective_url` and `url`, with `getproxies` stubbed);
  - `tests/support/scan.rs`.
- Create:
  - `tests/scan_page.rs`;
  - `tests/golden/scan/lsh_*.json` and `tools/reference/scenarios/lsh_*.json`.

**Interfaces — Consumes:** Tasks 1-8. **Produces:**
- `#[non_exhaustive] #[derive(Clone, Copy, Debug, PartialEq, Eq)] pub enum LshAlgorithm { Ssdeep, Tlsh }`.
- `#[non_exhaustive] #[derive(Clone, Debug)] pub struct ReferencePage { pub url: String, pub content_len: usize, pub digest: Option<String> }`:
  - `url` is the effective URL split at the first `?`;
  - `content_len` is `len(r.content)`, for the CLI's KB line;
  - `digest` is `None` when `lsh_disabled`.
- `#[non_exhaustive] #[derive(Clone, Debug, Default)] pub struct PageReferences { pub lsh: Option<(LshAlgorithm, ReferencePage)>, pub phash: Option<PHash>, pub screenshot_dir: Option<PathBuf> }`.
- `Scanner::with_page_references(self, refs: PageReferences) -> Scanner`. The Scanner can then be built before the banner, as `cli/scan.rs` does now, and get the references after it. `ScanOptions` carries no references.
- `Scanner::with_browser_registry(self, registry: BrowserRegistry) -> Scanner`, `#[doc(hidden)]`, for the CLI's signal handler.
- `pub fn lsh_reference(url: &str, algorithm: LshAlgorithm, options: &ScanOptions, cancel: &CancelToken) -> Result<ReferencePage, FetchError>`: L1486-1514, with `verify=True` and unguarded.
- `pub fn phash_reference(url: &str, options: &ScanOptions, registry: &BrowserRegistry, cancel: &CancelToken) -> Result<PHash, BrowserError>`: L1516-1530, unguarded, with its own browser closed afterwards (killed on cancel).
- `pub fn probe_browser(options: &ScanOptions, registry: &BrowserRegistry) -> Result<(), BrowserError>`: upstream's `_ = HeadlessBrowser()`, which launches without a user agent and closes. `TestHooks::browser_probe` replaces it.
- Library callers that do not need signal-time cleanup pass `&BrowserRegistry::default()`; `Drop` cleans up either way.

**Behaviour (per row, after banners, L1124-1166):**
1. **pHash** runs when `refs.phash` is set and `dns_a` or `dns_aaaa` resolved (a real answer, not `!ServFail`).
   - The worker's browser (launched on first need, deviation 23) gets `url.full_uri(domain)`, then takes the screenshot.
   - `phash = reference.score(PHash::from_png(..))`.
   - With `screenshot_dir`, it writes `{:08x}_{domain}.png`, using the scan call's random 32-bit id (`getrandom`).
   - Any error goes to `on_debug` and leaves the field absent. A file-write error goes to `on_debug` and does not affect `phash`.
2. **LSH** runs when `refs.lsh` has a digest and `dns_a` or `dns_aaaa` resolved.
   - It calls `fetch_page(full_uri(domain), verify=false, guarded unless allow_private_targets, useragent)`.
   - The row is skipped when `page.url` split at `?` equals the reference `url`.
   - ssdeep: `ssdeep_compare(reference, ssdeep_hash(normalized))`, unless the candidate digest is `3::`.
   - TLSH: `tlsh_score(tlsh_diff(..))`, unless the candidate digest is `TNULL` or empty. A `None` diff gives no field.
3. **Re-queued rows.** A row re-queued by DNS health restarts from the snapshot, so its page fields are already clear. A row that ends `NotScanned` has the screenshot this scan wrote for it deleted (deviation 23).
4. **Browser lifetime.**
   - Browsers belong to the scan call. They are closed gracefully when `scan` returns normally, and killed at once on cancel.
   - A worker that caught a row panic drops its browser.
   - With the guard needed (deviation 21), the scan call starts one `GuardProxy`, shared by its browsers.

- [ ] **Step 1: Write the scenarios and goldens.** The harness computes the reference with upstream's `UrlOpener` against the same fakes, then runs upstream's `Scanner`. Scenarios:
  - `lsh_ssdeep` and `lsh_tlsh`;
  - `lsh_skip_same_url`: the candidate redirects to the reference URL;
  - `lsh_redirect_query`: same path, different query, so skipped;
  - `lsh_tnull_candidate`;
  - `lsh_fetch_errors`: refused, 404 and timeout give no field;
  - `lsh_ipv6_only`: only AAAA resolved, so the page is fetched, as `dns_aaaa is True`.
- [ ] **Step 2: Write the failing tests.** `golden_scan.rs` picks up the new scenarios through the existing loop. In `tests/scan_page.rs`:
  - `phash_identical_page_scores_100` (Chrome-gated): the reference and a candidate serve the same HTML.
  - `phash_different_page_scores_lower`.
  - `screenshots_named_with_run_id`: one shared 8-hex id per scan, and files only for rendered rows.
  - `browser_launch_failure_is_per_row`: a `chrome_path` that exits at once. Rows have no `phash`, there are at most three launch errors per worker in `on_debug`, and the scan finishes.
  - `no_chrome_left_after_cancel_and_panic`.
  - `not_scanned_rows_lose_screenshots`.
  - `servfail_rows_get_no_page_steps`.
  - `cancel_returns_within_200ms_with_browsers_open`.
- [ ] **Step 3: Run** `cargo test --test golden_scan --test scan_page`, with and without `DNSTWIST_RUST_CHROME_TESTS=1`. Expected: FAIL.
- [ ] **Step 4: Implement.**
- [ ] **Step 5: Run** the tests and the full gate, with and without the Chrome variable. Expected: PASS.
- [ ] **Step 6: Commit** with the message `feat(scanner): per-row pHash and LSH steps with per-worker browsers and screenshots`.

---

### Task 10: `run()`, validation and the CLI

**Files:**
- Modify:
  - `src/run.rs`, `src/cli/{mod.rs,args.rs,scan.rs,signals.rs}`;
  - `tests/golden_scan.rs` (remove `cli_lsh_and_phash_are_not_available_yet`);
  - `tests/run_api.rs`, `tests/support/cli.rs`;
  - `tools/reference/golden.py` (CLI cases for `--lsh` through `NetworkGuard`, with `getproxies` stubbed);
  - `README.md`;
  - the spec: the Plan 3 status replaces the Plan 2 status paragraph, plus deviation 24 and the `Error` variants.

**Interfaces — Consumes:** Task 9.

**Produces:**
- **Errors.**
  - `Error::Fetch(FetchError)`: the reference fetch failed; the CLI prints `str(e)` and exits 1.
  - `Error::Browser(BrowserError)`: the reference render failed; exit 1.
  - `Error::Unsupported` stays (removing a variant breaks callers), marked in its docs as no longer returned.
- **`validate_post_output`,** in upstream's order (L1414-1444):
  1. the `lsh_url` parse;
  2. with `phash`:
     - `probe_browser`, which fails as `Error::Usage(str(e))`, exit 2;
     - access to `screenshots` (`libc::access(W_OK | X_OK)`, else `insufficient access permissions: <dir>`);
     - the `phash_url` parse (`invalid domain name: <input>`);
  3. GeoIP;
  4. `domain`.

  The probe runs even for `-f list`, as upstream does.
- **`run()`,** after generating and the `list` return:
  1. the LSH reference (`lsh_url.full_uri()` or `url.full_uri()`);
  2. the pHash reference (`phash_url` or `url`);
  3. the scan, with `with_page_references`.

  A cancel during either reference step returns `Error::Cancelled`.
- **CLI,** through the existing `p_cli` (only `-f cli` on a TTY), at upstream's points:
  - `using proxy: <values joined by space>\n`, when `--lsh` or `-p` is given and proxies exist (deviation 24);
  - `fetching content from: <url> `;
  - `> <url> [<content_len/1024:.1f> KB]\n`, even when LSH then turns off;
  - `rendering web page: <url>\n`.

  On an error, `str(e)` and `\n` go to stderr, with exit 1.
  - Hidden `--chrome PATH` sets `ScanOptions::chrome_path`.
  - `WEBDRIVER_PAGELOAD_TIMEOUT` is read with the other tunables.
  - One `BrowserRegistry` per CLI run is passed to the validation probe, the reference render and the Scanner. The signal thread calls its `kill_all()` after cancelling and before `emulate_default_handler(SIGINT)`. `run()` keeps its own registry internally, and `Options` gains no field for it.

- [ ] **Step 1: Generate CLI goldens** through upstream's real `run()` under `NetworkGuard`:
  - `--lsh` (ssdeep and tlsh) with `-f json` and `-f csv`;
  - `--lsh --lsh-url` pointing at another fake page;
  - a reference 404 with a non-canonical reason: `HTTP Error 404: <reason>`, exit 1, nothing on stdout;
  - a blank reference: LSH off, no `ssdeep` keys;
  - `--lsh-url` with an invalid domain;
  - the `--phash` validation errors that come after the probe (`--screenshots` without access, an invalid `--phash-url`), recorded with upstream's `HeadlessBrowser` replaced by a no-op class. The Rust side uses `TestHooks::browser_probe = Ok(())`.
- [ ] **Step 2: Write the failing tests:**
  - the goldens;
  - in `run_api.rs`:
    - `lsh_reference_error_is_fetch_error`;
    - `phash_probe_failure_is_usage` (a bad `chrome_path`, no Chrome needed);
    - `screenshots_access_checked_after_probe` (probe hook);
    - `list_format_still_probes_browser` (probe hook recording that it ran);
    - `cancel_during_reference_fetch`;
  - CLI, Chrome-gated: `ctrl_c_during_probe_kills_chrome`, `ctrl_c_during_reference_render_kills_chrome` and `ctrl_c_mid_scan_kills_chrome`. Both check the signal output in `tests/golden/signals.json`, exit by SIGINT within 1 s, no Chrome process in the run's process groups, and no profile directory left.
- [ ] **Step 3: Run** them. Expected: FAIL.
- [ ] **Step 4: Implement.** Update the README (LSH and pHash usage, the Chrome requirement, `--chrome`, deviations 21-24) and the spec status.
- [ ] **Step 5: Run** the full gate, with and without the Chrome variable. Expected: PASS.
- [ ] **Step 6: Commit** with the message `feat: LSH and pHash end to end — reference fetch/render, browser probe, CLI lines, signal cleanup (deviation 24)`.

---

### Task 11: Opt-in Chrome parity check

**Files:** Create `tools/phash_compare.py` and `examples/phash.rs`. Modify `README.md` (one paragraph under the tools).

- [ ] **Step 1: Write `examples/phash.rs URL`.** It calls `phash_reference` (unguarded, as a reference) and prints the hash as upstream's `repr` (`{:x}`).
- [ ] **Step 2: Write `tools/phash_compare.py --example PATH [--pages DIR]`.**
  - It serves a set of local HTML pages on 127.0.0.1. The default is 8 built-in pages: text, images as data URIs, a CSS layout, an HTTP redirect, a JS redirect during load, a meta-refresh redirect, a slow page and a 404. The two script redirects measure deviation 23's difference; record the result in the spec.
  - For each page it computes upstream's `pHash` from upstream's `HeadlessBrowser` (run with `venv-phash`) and the example's hash.
  - It prints a table of both hex hashes and their `__sub__` score.
  - It says first that Selenium Manager may download chromedriver.
  - It is never run by `cargo test` or CI.
- [ ] **Step 3: Run it once** on the development machine and record the table in the ledger. Expected: identical hashes for the static pages. Any difference (switches, viewport, timing) is investigated before the plan is called done.
- [ ] **Step 4: Commit** with the message `tools: opt-in pHash parity check against upstream's HeadlessBrowser`.
