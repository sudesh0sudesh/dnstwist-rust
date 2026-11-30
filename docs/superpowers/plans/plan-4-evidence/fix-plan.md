# dnstwist-rust: gap fix plan (offline and live)

Base: branch `dnstwist-expanded-offline` at 5f3e2dd. One implementer, tasks run in order.

Sources:
- Parity report: `scratchpad/parity/PARITY-REPORT.md`
- Investigations and skeptic reviews: `scratchpad/gaps/{chrome-errors,screenshot-timing,dns-timeouts,live-runtime,offline-speed}/NOTES.md` and `scratchpad/gaps/*-review/`

`scratchpad` means `/private/tmp/claude-501/-Users-sudesh-Documents-remote-olares-projects-dnstwist-rust/6906772a-9c2b-4097-b0a2-2e635462489e/scratchpad`.

Rules for every task:
- Write the test first.
- Keep the offline golden suites byte-identical. Nothing in this plan may change offline output.
- Commit once per task, with the attribution trailer.
- Under the parity rule, results matter and error text is informational.
- Live traffic only to lookalikes of the 8 authorised reference domains (dforensics.org, dfir.report, pentestpeople.com, worknest.com, github.com, microsoft.com, x.y.example.com, xn--caf-dma.example.com). Keep it minimal and at low concurrency. Everything else goes to 127.0.0.1 only.

## Decisions the user must make before Tasks 4 and 11

- **D1, Task 4 (warm DNS retry, new deviation 25).** In default mode the port would find rows that upstream loses on a cold resolver cache. The difference is in the port's favour, it is off under `--strict-parity`, and it depends on the resolver. Implement Task 4 only if the user approves; otherwise skip to Task 5. Task 4b (MX in parallel) lands with Task 4 or not at all.
- **D2, Task 11 (animation-settle wait, "option B").** This deliberately captures later than chromedriver. The default in this plan is not to adopt it, and Task 11 documents the race instead. If the user opts in, implement it as described under "Optional, behind D2".

Incident the user should hear about: the offline-speed investigation ran a real `-r` DNS scan of lookalikes of internationalbusinessmachines.com, which is not an authorised domain. It ran for up to about 10 minutes before it was stopped. None of its output was used (`gaps/offline-speed/NOTES.md`).

---

## Task 1: Render the Chrome error documents that chromedriver renders (U1, about 220 parity rows)

**Root cause (measured).**
- Chrome 158's HTTPS-Upgrades turns `http://name/` into `https://name/`. When the HTTPS attempt fails, the navigation ends with `net::ERR_BLOCKED_BY_CLIENT`: Chrome commits a blank chrome-error document and never tries the http fallback.
- chromedriver 158's `get()` raises only for net codes -100..-199 (23 cases measured). It renders every other code, so upstream scores the blank page (pHash 0, then the constant blank-vs-reference score 0, 46 or 57).
- The port's `Browser::get` (`src/scanner/browser.rs` ~L1102-1112) renders only HTTP_RESPONSE_CODE_FAILURE, INVALID_HTTP_RESPONSE and ABORTED, and fails on everything else.
- Evidence: `gaps/chrome-errors/` (up-local*, up-live, up-upg, up-proxy, rs-guard-*.txt, rs-fix-*).

**SSRF constraint (measured).** Under the guard, a policy refusal of a private hostname on port 80 also reaches Chrome as BLOCKED_BY_CLIENT, because Chrome first sends CONNECT name:443. No guard reply shape changes this: close, RST, 400, 403, 407, 502 and 503 were all tried. So the guard itself has to say why it refused.

**Files.**
- `src/scanner/browser.rs`: `Browser::get` ~L1081-1132, the errorText constants ~L221-230, the `Browser` struct, `BrowserConfig` (guard field ~L290), and a new `host_key`.
- `src/scanner/guard_proxy.rs`: `Shared`, `Ctx::connect` ~L382, `tunnel_request` ~L966, `forward` ~L1050, and a new `RefusalLog`.
- `src/scanner/page.rs`: plumbing for `Render`/`BrowserConfig` ~L203-245.

**Change.**

1. **Error lists in `Browser::get`.** Replace the `Some(text) => Err` fallthrough with three name lists. Any name not in a list fails closed.
   - **Group (a): wait for the error document's load, then screenshot.**
     - Existing: HTTP_RESPONSE_CODE_FAILURE, INVALID_HTTP_RESPONSE.
     - New: TOO_MANY_REDIRECTS, UNSAFE_REDIRECT, INVALID_REDIRECT, RESPONSE_HEADERS_MULTIPLE_LOCATION, RESPONSE_HEADERS_MULTIPLE_CONTENT_LENGTH, UNSAFE_PORT.
     - All of these were measured to render under chromedriver. Each one either needs response bytes from a target the guard already allowed, or comes from inside Chrome (UNSAFE_PORT). A guard refusal cannot produce any of them.
   - **Group (b): ERR_BLOCKED_BY_CLIENT only.** Render it unless the refusal log blocks it (step 4). Do not add ERR_TIMED_OUT: it was never measured to render.
   - **Group (c): ABORTED.** Unchanged.
   - **Everything else still fails.** That includes EMPTY_RESPONSE, TUNNEL_CONNECTION_FAILED, every -1xx code and any unknown text.

2. **One host normaliser, `host_key()`, used by both the guard and `get`.**
   - Lower-case the host and map it to IDNA ASCII.
   - Strip one trailing dot and any IPv6 brackets.
   - Drop the port and any userinfo.
   - Put it in one module that both sides import, for example `src/scanner/net.rs` or a small new module.

3. **Guard `RefusalLog` (in `Shared`, `Arc`-shared with browsers).**
   - Log every CONNECT and every absolute-form request on arrival as an in-flight entry `(host_key, start: Instant)`.
   - When the request finishes, change the entry to one of two states:
     - **refused**: `ConnectError::{Refused, Gai, Empty, Idna}`, an authority that does not parse, or `route()` returning None. The last two are recorded with host `*`.
     - **ok**: connected, or `Os`/`Timeout`. Those last two are the target's own failures, which upstream also renders blank.
   - Change the state before the 502 is written or the client is closed.
   - Bound the log by time only: prune entries older than the oldest active `started` minus the pageload timeout.
   - Add a hard size cap, but never evict silently. Hitting the cap sets `saturated`, and while `saturated` is set every group (b) check fails, until pruning brings the log back under the cap.

4. **Group (b) decision in `get`.**
   - Take `started = Instant::now()` before `Page.navigate`.
   - On BLOCKED_BY_CLIENT, check the URL's host first. Fail if, since `started`, it has a refused entry, an in-flight entry, a `*` entry, or the log is saturated.
   - Otherwise wait for the error document's load. Read `Page.getNavigationHistory`'s current entry (the last redirect hop) and apply the same check to that host.
   - Optionally wait for in-flight entries to resolve, bounded by the remaining pageload deadline. An entry that is still in flight at the deadline fails.
   - The in-flight rule closes the race with Chrome's roughly 5 s upgrade fallback timer: a slow guard getaddrinfo for a private name can no longer render.
   - An unguarded browser (the reference browser, or `allow_private_targets`) always renders group (b), as chromedriver does.

5. **Doc comments.** Fix the `get` doc comment (~L1036-1052) and the constant docs in this task. In particular, remove the claim that chromedriver renders TUNNEL_CONNECTION_FAILED: it raises, as measured in up-proxy.

**Tests.** `tests/browser.rs` and `tests/guard_proxy.rs` are Chrome-gated (`DNSTWIST_RUST_CHROME_TESTS=1`); the unit tests are not.
1. `blocked_by_client_renders_blank`: connect_map `upg.example.org:80` to FakeHttp and `:443` to a closed port. `get` returns Ok, pHash is 0, and FakeHttp received no request.
2. `upgrade_refusal_never_renders`: resolve_map `priv.example.org` to 127.0.0.1, and separately to 10.0.0.1. `get` returns Err `net::ERR_BLOCKED_BY_CLIENT`, and the untouched listener was never connected to.
3. `slow_private_resolution_never_renders`: a resolve hook sleeps past Chrome's upgrade timer (more than 5.5 s) and then yields 10.0.0.1. The result is Err. This is the in-flight case.
4. `redirect_to_private_name_never_renders`: FakeHttp `page.test` returns 302 to `http://priv.example.org/`. Err. Also test an https 302 to a private name.
5. Error-document host with a different case or a trailing dot (`PRIV.example.org.`). Still Err.
6. `unchainable_proxy_still_fails_closed`.
7. `http_class_errors_render`: FakeHttp pages for a redirect loop, a `chrome://` Location, a bad Location, two Locations, and two Content-Lengths. Each returns Ok with a screenshot.
8. Keep the existing EMPTY_RESPONSE and TUNNEL_CONNECTION_FAILED failure tests unchanged.
9. Unit tests:
   - `host_key` on shared inputs, including a Unicode host, punycode, a trailing dot, upper case, `[::1]:443` and userinfo. Assert that the guard side and the browser side give equal keys.
   - RefusalLog: the time window and pruning; in-flight then refused; in-flight then ok; past the cap the log is saturated and the check fails; `*` entries block.
10. `tools/phash_compare.py`: add the HTTP-class pages. Both tools must give equal hashes.

**Verification.**
```
cargo test --lib host_key refusal
DNSTWIST_RUST_CHROME_TESTS=1 cargo test --all-features --test browser --test guard_proxy
python3 tools/phash_compare.py      # HTTP-class pages equal (MULTI_CL 60303806040000, UNSAFE_REDIRECT 603c3c20000000)
cargo run --release --example phash -- http://lforensics.org/   # prints 0 (HEAD: error net::ERR_BLOCKED_BY_CLIENT)
```

**Risks.**
- **SSRF.** There is no new fetch path. Every new render is Chrome's own error document or blank document, with no target bytes. Any doubt (in-flight, saturated, `*`, host mismatch) fails closed, which is today's behaviour. If the same host is refused for another worker inside the window, the row fails closed too: a false positive, also today's behaviour.
- **Parity.** The guarded runs' nondeterministic TIMED_OUT (3 rows) and SSL_UNRECOGNIZED_NAME_ALERT (2 rows) stay different from upstream. They could not be reproduced, and both tools now give BLOCKED_BY_CLIENT for them.
- **Chrome drift.** The lists fail closed if codes change. Re-measure with `gaps/chrome-errors/upstream_matrix.py` whenever the pinned chromedriver changes.
- **API.** `BrowserConfig` (pub under `testing`) gains a field.

## Task 2: A reference that hits a rendered error page continues, as upstream does

**Files.** `src/scanner/page.rs` (`phash_reference` / `unguarded_config` ~L195-215), `src/scanner/browser.rs`, `README.md`.

**Change.**
- With Task 1 in place, the unguarded reference browser renders group (a) and group (b) errors, and the reference hash is the blank or error page's. The run continues: upstream exits only when `get()` or `screenshot()` raise (dnstwist.py L1516-1530).
- Record the rendered errorText on `Browser`, for example `last_error_page: Option<String>`, not as a new `Ok` variant.
- `phash_reference` emits one debug line: `reference rendered Chrome's error page: <errorText>; scores compare against it`.
- README: such a reference makes every score a blank-page comparison, as it does upstream.

**Tests.** An unguarded Browser through a FakeHttp redirect loop (TOO_MANY_REDIRECTS): `phash_reference` returns Ok, and the debug callback receives the line.

**Verification.**
```
DNSTWIST_RUST_CHROME_TESTS=1 cargo test --all-features --test scan_page reference
```
Live: `--phash-url http://pentestp.eople.com/` on a pentestpeople.com `--phash` scan completes instead of exiting with `net::ERR_BLOCKED_BY_CLIENT`.

**Risks.** Low. The reference browser is unguarded, as upstream's is.

## Task 3: A navigation announced after the load ends at its commit (workneat.com, chromedriver parity)

**Root cause (measured, `gaps/screenshot-timing/cd_wn.log`).**
- www.neat.com's 404 page starts a script navigation 14 ms after its load.
- chromedriver 158 returns from `get()` without waiting for it. The screenshot's pending-navigation wait then ends at the new document's commit, and the capture follows 1 ms later. Upstream scores 95.
- The port follows the navigation to its load and scores 53-57.
- Loopback with a slow subresource on page B: chromedriver returned at B's commit, not its load, in 14 of 16 runs. Spec deviation 23's "measured: followed" (spec L947-967) is wrong as a general claim.

**Files.** `src/scanner/browser.rs` (`LoadWait` struct, `LoadWait::new`, the `LoadWait::feed` init branch ~L1557, and the `Browser::get` loop and doc ~L1039-1135).

**Change.**
- Add `after_load: bool` and `ended_at_commit: bool` to `LoadWait`.
- `Browser::get` sets `wait.after_load = true` after the first `feed_until_loaded`.
- In `feed`'s `init` branch for a new loader: when `after_load` is set, set `loaded = true` and `ended_at_commit = true`.
- In the `get` loop, after `feed_until_loaded`, return `Ok(())` at once if `ended_at_commit` is set. Do not run another `settle_check` on the half-loaded document.
- Keep the rest unchanged:
  - R18: commits during the load still wait for the final load.
  - A 204 still ends on `frameStoppedLoading`.
  - `MAX_FOLLOWS`, `pageload_timeout` and cancellation.
- Update the `get`, `SETTLE_CHECK` and `LoadWait` docs.

**Tests.**
1. Rewrite `tests/browser.rs::navigation_right_after_load_is_followed` (L1432-1490) deliberately; do not loosen it. Pages:
   - `/onload-redirect`, `/timeout-redirect` and `/parity-meta`, each going to a page B whose load is held by a 500 ms subresource.
   - Assert that `location.href` is B, that `readyState != "complete"`, and that the screenshot succeeds.
2. A synchronous `location.replace` in onload still waits for B's load (`readyState == "complete"`).
3. Chain: A redirects to B after its load, and B's head runs `location.replace(C)`. The screenshot succeeds through the R19/NAVIGATING retry, with no "kept navigating" error.
4. Fake-Chrome `LoadWait` unit tests:
   - A commit after the load ends the wait.
   - A commit during the load still waits.
   - A 204 after the load ends the wait.
   - `MAX_FOLLOWS` is honoured.
5. Review the fake-Chrome `after-load.test` script (L1610-1645) so it still exercises the new path.

**Verification.**
```
cargo test --lib load_wait
DNSTWIST_RUST_CHROME_TESTS=1 cargo test --all-features --test browser navigation
```
Live: workneat.com scores 95 from fresh browsers, 3 of 3 runs. Use a worknest.com scan with `--phash`, or the phash example on workneat.com's URL.

**Risks.**
- SSRF: none. No network path or ERR_* handling changes.
- Results: rows that redirect right after the load now get near-blank captures, as upstream's do. On fast loopback pages chromedriver itself is a coin flip.
- `phash_reference` changes the same way, as upstream's does.

## Task 4 (only if D1 is approved): Warm DNS retry after LifetimeTimeout (deviation 25)

**Root cause (measured, `gaps/dns-timeouts/`).**
- Lame-delegated lookalikes such as worknet.com make the ISP resolver recurse for about 4.8-4.9 s.
- dnspython's budget is 2.5 s per attempt and 5 s per lifetime, across 2 resolvers with separate caches, so whichever tool queries first loses the row.
- In the parity campaign the port always ran first: `rs.json` predates `up.json` in all 8 domain directories. When upstream ran first, upstream lost worknet.com.
- The port does not time out more often than upstream (see the 3+3 interleaved runs table).

**Files.**
- `src/scanner/mod.rs` (`DnsLane::resolve`; health is `None` exactly under strict parity, mod.rs:764).
- `src/scanner/health.rs` (tag merging).
- The spec (new deviation 25).

**Change (step 1 only).**
- In `DnsLane::resolve`, a retry runs when all of these hold:
  - the result is `Err(LifetimeTimeout)`;
  - `self.health` is `Some`;
  - the cancel token has not fired.
- The retry: `health.wait_allowed(cancel)`, then exactly one more `resolve_with` with the normal rotate shuffle.
- Optional: skip the retry when none of the nameservers the first resolution tried is still Healthy. That looks like an outage, and the existing re-queue path handles outages.
- Tags:
  - If the retry answers, clear all tags.
  - If it fails, concatenate both sets of tags, and never drop a `Failed` or Down tag.
- `RowOutcome.timeout` and the "N of M domains had DNS timeouts" warning then count only lookups that failed twice.
- Deferred step 2: an oldest-first nameserver order on `resolve_with`. It is not needed for correctness, and it changes how a lane draws from a seeded shuffle.

**Spec text.**
- Deviation 25 is resolver-dependent: it helps only when recursion finishes within about 7.5 s of the first attempt. micreosoft.com-type names (SERVFAIL after 5.2-19.3 s) are not recovered.
- At the start of a real resolver outage, in-flight lookups cost 10 s instead of 5 s before the health layer reaches Down.
- It is off under `--strict-parity`.

**Tests.**
1. Two coalescing slow-recursion fake DNS servers through the test-hooks `dns_servers` (`REQUEST_TIMEOUT_DNS=0.2`, 0.35 s recursion). The row resolves by default and is lost under `--strict-parity`.
2. A server that never answers gives `Timeout` after exactly 2 resolutions, within 2 × lifetime plus a small allowance.
3. A cancel during the retry gives `Cancelled` within 100 ms.
4. The first resolution is tagged against a resolver that then goes Down, and the retry answers. The row is final and is not re-queued.
5. The retry fails against a Down resolver. The row is re-queued once, as today.
6. The golden, scenario, `dns_health` and outage-budget suites pass unchanged under strict parity.

**Verification.**
```
cargo test --all-features --test dns_health --test golden_scan
cargo test --lib scanner
```

**Risks.**
- Results deviate from upstream in the port's favour (rows that upstream misses on a cold cache).
- No SSRF effect: `guard_proxy.rs` and `net.rs` resolve targets on their own path.

### Task 4b (with Task 4 only): Run MX alongside A and AAAA once NS answered

**Files.** `src/scanner/mod.rs` (`Lanes`, `Scanner::worker`, `Scanner::process`, `lookup_a_aaaa`).

**Change.**
- Upstream asks for MX if and only if `nxdomain is False and dns_ns is True` (dnstwist.py:1066), and both are known after the NS step.
- Add an `mx` lane. When `dns_ns` is true, run A, AAAA and MX in one `thread::scope`.
- Fill the fields in the order a, aaaa, mx. Debug lines are emitted only in `fill()` on the worker thread, so their order is unchanged.
- Keep the sequential fallback for when a thread cannot be spawned.
- Document it under the spec's "Scan speed, identical output" bullet (~L1159), not as a numbered deviation, and reword that bullet's MX sentence.

**Tests.**
- No MX query when NS gives NXDOMAIN or fails.
- Fields and debug lines match the goldens byte for byte.
- A thread-spawn failure falls back to sequential lookups.
- Check every test that pins the main lane's seeded shuffle sequence: MX now draws from its own lane.

**Verification.** `cargo test --all-features`

**Effect.** In the simulation, a lame row costs 17.7 s with MX in parallel against 24.9 s for the warm retry alone, the same as today's 15.4 s plus about 2 s.

## Task 5: Dispatch non-homoglyph rows first

**Root cause (measured, `gaps/live-runtime/`).**
- Rows are dispatched in generation order, which is grouped by fuzzer. Homoglyph rows are 85-95% of candidates, and only 0.31% of them resolve.
- So the queue ends with a block of expensive, high-yield rows, served by one or two workers. For example, dfirreport.com is row 905 of 909 and adds a lone 5.8-8.6 s tail.
- Upstream queues from a hash-randomised set (dnstwist.py L1461).

**Files.**
- `src/scanner/mod.rs` (`Scanner::scan`, `Ctx::next_job`, and the module doc ~L26, which wrongly says upstream uses row order).
- `src/scanner/health.rs` (`Health::new`, `next_job` ~L328).
- The spec (a deviation note).

**Change.**
- Build `order: Arc<[usize]>` once, by stable partition: rows with `fuzzer != "homoglyph"` first, so `*original` stays at 0.
- `Ctx::next_job` returns `order[n]`. `Health::next_job` maps `st.next` through the same order, passed to it in `Health::new`.
- Retry, pending, snapshot, finals, written and not_scanned all stay keyed by real indices.
- The output is sorted by `run.rs::sort_permutations`, so it is unchanged.
- Note in the spec that after a cancel or a budget stop, partial results now hold non-homoglyph rows first.

**Tests.**
- `stub_scanner(threads=1)` with a query recorder: rows [homoglyph a, addition b, homoglyph c, various d] are queried in the order b, d, a, c, and the returned rows stay in the caller's order.
- The same test with the health layer on: a re-queued row keeps its index and is retried.
- The outage-budget and health tests still pass.
- The offline goldens stay byte-identical.

**Verification.** `cargo test --all-features --test dns_health --test run_api && cargo test --lib`

## Task 6: Kill, do not gracefully close, the probe, reference and end-of-scan browsers

**Root cause (measured, `gaps/live-runtime/closebench.txt`).**
- `Browser.close` on a Chrome less than 1 s old takes about 0.8 s, against 10 ms for SIGKILL.
- The probe and the reference browser are both that young. Together they cost 1.1-2.2 s before the scan starts.
- At the end of the scan, idle workers sometimes hit `CLOSE_WAIT` (2 s).
- `Drop` already runs killpg, reap and `remove_profile`, which is exactly the cancel path.

**Files.** `src/scanner/page.rs` (`probe_browser_with`, `phash_reference_with`, `WorkerBrowser::finish`, module doc L32), `src/run.rs` (doc comment).

**Change.**
- Drop the browser instead of calling `close` / `close_unless` in the three places above.
- In `WorkerBrowser::finish`, set `browser = None` and remove the unused `cancel` parameter from it and its callers.
- Keep the public `Browser::close` and the `close_is_graceful` test.
- Do not add a detached `remove_profile` reaper: the CLI exits right after the scan, and a detached reaper could be cut off and leave `/tmp/dnstwist-chrome-*` behind.

**Tests (behavioural, Chrome-gated).**
- After the probe, and after `WorkerBrowser::finish`: `registry.live()==0`, `assert_group_gone`, and the profile directory is removed.
- At most a loose timing bound: elapsed time under 1.5 s, against `CLOSE_WAIT` = 2 s.

**Verification.**
```
DNSTWIST_RUST_CHROME_TESTS=1 cargo test --all-features --test browser --test scan_page --test guard_proxy
```

**Risks.**
- No effect on results.
- The guard still outlives every browser, because `PageRun` is dropped after the workers.

**Validation before quoting numbers.**
- On dfir.report: one interleaved round with Task 5 only, and one with Task 6 only.
- One base-vs-fix round on worknest.com.
- Quote the structural savings (about 1.5-2 s of fixed pre-scan time, and up to one render tail), not a percentage against upstream.

## Task 7: Offline generation: batched, parallel IDNA encode and FQDN check

**Root cause (measured, `gaps/offline-speed/`).**
- Homoglyph accounts for 74-76 ms of a roughly 75 ms `generate` on internationalbusinessmachines.com, all of it serial.
- Inside that, the per-label IDNA encode takes about 30 ms and `valid_fqdn` 6.4 ms.

**Files.** `src/fuzzer/mod.rs` (new `Collector::add_labels`; `Fuzzer::generate` L288-345).

**Change.**
- `add_labels(fuzzer, sub, labels, tld)`:
  - Encode the subdomain and suffix once through the cache. If either fails, return early, which gives the same result as today.
  - Per label, as a pure function: `too_long_for_alabel`, then `idna::encode`, then join the parts with `.` skipping empty ones, then `valid_fqdn`.
  - Batches of 4096 labels or more are split into contiguous chunks on `std::thread::scope` workers (`available_parallelism().min(8)`) and concatenated in order.
  - The first-wins `seen.insert` and the `Permutation` push stay sequential, in label order.
- Add a `#[cfg(test)]` worker-count override.
- Document on `Fuzzer::generate` that it may briefly use up to `min(8, available_parallelism)` threads.

**Tests.**
- `domains()` sequences for 1, 2, 3 and N workers equal the serial per-label `add_with` loop. Cover internationalbusinessmachines.com and the dict+tld case (english.dict, common_tlds.dict).
- Edge cases: an empty label with a subdomain; a subdomain or suffix that fails to encode; labels over 63 octets; batches of 4095 and 4096 labels.
- golden_generate and golden_cli unchanged.

**Verification.**
```
cargo test --release --test golden_generate -- --include-ignored    # generation_speed_target: HEAD 75.8 ms
for d in internationalbusinessmachines.com x.y.example.com xn--caf-dma.example.com github.com; do
  cmp <(target/release/dnstwist-rust -f list $d) <(<upstream python> dnstwist.py -f list $d); done
/usr/bin/time -l target/release/dnstwist-rust -f list $(python3 -c "print('wilo'*15+'wil')").com >/dev/null   # RSS within 1.2x HEAD (66 MB)
```

**Risks.** Short-lived threads inside library `generate`. Results and order are unchanged, as measured.

## Task 8: Display sort with rank and borrowed keys

**Files.** `src/fuzzer/permutation.rs` (`sort_permutations`, new `pub(crate) display_order`), `src/format.rs` (`Format::list`), `src/fuzzer/mod.rs` (re-export).

**Change.**
- The first key is the fuzzer's rank among the sorted distinct names.
- The second key is a `Cow`: the borrowed `domain` for unregistered rows, and `sort_key().1` for registered ones.
- Sort with `sort_unstable_by((rank, second, index))`, which is equivalent to the stable sort.
- `sort_permutations` applies the permutation by following cycles.
- `Format::list` writes into a `String` with exact capacity.
- Remove `owned_sort_key`.

**Tests.**
- Port `gaps/offline-speed/opt/examples/sort_eq.rs` into `tests/permutation.rs`: random row sets including registered rows, empty `dns_a`, duplicate keys and odd fuzzer names, checked against the cached-key stable sort for `sort_permutations` and `Format::list`.
- golden_format unchanged.

**Verification.** `cargo test --test permutation --test golden_format --test golden_cli`

## Task 9: ASCII fast path in `valid_fqdn`

**Files.** `src/url.rs` (`valid_fqdn`, new `valid_fqdn_ascii`; `is_label_char` ~L525).

**Change.** When `s.is_ascii()`, check the bytes:
- strip one trailing `\n`;
- require a length of 4..=253 and no other `\n`;
- split at the last dot;
- every earlier label is 1..=63 bytes of alphanumerics or `-`, with no leading or trailing `-`;
- the last label is 2..=63 bytes of alphanumerics or `-`.

Non-ASCII input keeps the char path (ſ, K, İ, ı).

**Tests.**
- Port `gaps/offline-speed/opt/examples/fqdn_eq.rs` as a property test against the char reference.
- Keep the upstream regex cases.

**Verification.** `cargo test --lib url && cargo test --test golden_url --test golden_input`

**Risk.** `valid_fqdn` also checks user input syntax (url.rs:432). The two paths were equal on 3M random cases. No effect on the SSRF guard.

## Task 10: Docs: chromedriver error behaviour, script-redirect wording, DNS and speed notes

**Files.** The spec, `README.md`, and code docs not already fixed in Tasks 1-3.

**Changes.**
- **Deviation 23 (L1062-1092).** State chromedriver 158's measured rule: `get()` raises only for net codes -100..-199, and any other code renders. List the errors the port renders, and the BLOCKED_BY_CLIENT refusal-log gate. TUNNEL_CONNECTION_FAILED raises. Give the re-measurement procedure: `gaps/chrome-errors/upstream_matrix.py`, re-run whenever the pinned chromedriver changes; copy it into `tools/` if the user wants it kept. Record that the guarded runs' TIMED_OUT and SSL_UNRECOGNIZED rows are a nondeterministic difference on the upgrade path. EMPTY_RESPONSE stays a documented gap (see the deferred list).
- **Deviation 23, "Script redirects" (L947-967).** "Followed until its document commits; chromedriver 158 is racy here." Cite the measurements: neat.com 0/5 waited for the load; loopback 5/10 for a 0 ms timer and 3/8 for meta refresh 0; 2 of 16 with a slow subresource on B.
- **Deviation 21 (L795-800).** A refusal of a hostname on port 80 reaches Chrome as BLOCKED_BY_CLIENT through HTTPS-Upgrades, and the refusal log keeps it failing.
- **Deviation 20.** Lookups lost to timeouts follow run order and cache state, not the tool (worknet.com / micreosoft.com evidence). With Task 4, cross-reference deviation 25.
- **Speed section (~L1150-1159).**
  - With Tasks 7-9, `-f list internationalbusinessmachines.com` takes about 65 ms median (HEAD about 104 ms; about 93 ms on 1 CPU), and the output is byte-identical to upstream.
  - Measured and not worth doing: LTO fat with codegen-units 1 (noise), stdout buffering (already one 28 µs `write_all`), a precompiled PSL (at most 2 ms), `mem::forget` of rows (1.5-2 ms).
  - The parallel homoglyph second pass was deferred for its memory cost: +125 MB peak on 63-character labels, for no time gain.
  - Single-pair wall-time comparisons are not meaningful, because resolver variance is about 2x.
- **Scratchpad, outside the repo.** Update `parity/PARITY-REPORT.md` and `parity/feature-review.md`:
  - Reclassify the "rows lost only in the port" (worknet.com, micreosoft.com) as a run-order and cold-cache artifact. Evidence: the `rs.json`/`up.json` timestamps, up1 losing worknet.com, and the dig probe (4845 ms cold, 75 ms warm, timeout on the other resolver).
  - Say the harness should alternate which tool runs first, or run a DNS warm-up pass.
  - Replace the single-pair wall-time column with interleaved repeats, or add a note on the variance.

**Verification.** `cargo test --doc`; read the changed spec sections once.

## Task 11: Docs: pHash on fading pages (U2, microsoft.com) is a race in both tools

**Change, default if D2 is declined.** Add to deviation 23 and the README pHash notes:
- pHash on pages with load-time CSS fades is a Chrome frame-timing race in both tools.
- Upstream's own run-to-run mean |diff| on the microsoft.com en-gb rows is 33.2; port vs port is 30.9, and upstream vs port is 45.4.
- The capture point equals chromedriver's: load + 9 ms vs + 10 ms median, and 36-52 ms on a clock page in both.
- The port's higher late-mode rate under `-t 8` (60-71% low against 23-34%) is still unexplained. Ruled out: the guard, focus, activateTarget and the chromedriver domains.
- Evidence: `gaps/screenshot-timing/NOTES.md`.

**Optional, behind D2: animation-settle wait.**
- In `Browser::screenshot`:
  - Before capturing, run one `Runtime.evaluate` with `awaitPromise` in an isolated world (`Page.createIsolatedWorld`).
  - It waits for running finite animations with endTime ≤ 1.5 s, then two rAF callbacks.
  - It is capped by a 1 s page timer and a 1.5 s CDP deadline, and errors are ignored.
- Make it a new item in deviation 23.
- Tests:
  - a 300 ms fade shows its end state;
  - an infinite animation returns within about 2 frames;
  - a page that overrides `getAnimations` or `Promise`, or never resolves, is still captured within 1.5 s;
  - a static page is delayed by 50 ms or less.
- Cost: about 30 ms per page, and about 280 ms per fading page.

**Verification.** Docs only, unless D2 is approved.

## Task 12: Document the remaining unrecorded differences (PARITY-REPORT section 2 and U3)

**Files.** The spec (Intentional deviations section, plus the Public API section ~L199-271) and `README.md`. Add them as numbered deviations after 24, or 25 if Task 4 is done, or as notes beside the named deviations where stated.

1. **Progress line (G7, `src/cli/scan.rs:72-84`).** The port counts finished rows; upstream counts rows taken from the queue. The format is the same, but percent, eta and speed move differently. Terminal only.
2. **Library format check (I3, `src/run.rs:479` `validate_pre_output`).** The library `run()` rejects an unknown format; upstream's library mode skips the check. Add it to the numbered deviations and the README, not only the Public API section.
3. **Library surface and `Permutation` shape (I7, I8).**
   - There is no public raw-WHOIS-text call and no public browser handle; only `probe_browser` and `phash_reference` are public.
   - `Permutation` is a fixed struct with upstream's fields plus `dns_status`, not an open dict.
4. **Binary name vs `--version` (K5).** The binary is `dnstwist-rust`, but `--version` and the help header print `dnstwist 20250130`. This is intentional, for output parity.
5. **TLS fingerprint on page fetches (U3), next to deviation 22.**
   - The request bytes are identical, but the TLS stack differs (rustls vs OpenSSL), so a server can treat the two differently.
   - Example: gitxub.com redirects to wordpress.com, which gives upstream's urllib 403 every time and gives the port 200. The port gets `ssdeep` 0; upstream has none.
6. **mxcheck multi-line greeting, next to deviation 11.**
   - The port reads the complete multi-line reply with a 5 s timeout per read (`src/scanner/banner.rs:174-199`, spec L486-489); upstream accepts the first chunk.
   - On a greeting whose last line arrives after 5 s (github.com's MX: 5.57 s), the port times out, so `mx_spy` differs.
7. Also record the two unnumbered minor choices:
   - the default thread count uses `available_parallelism` instead of `os.cpu_count`;
   - the default GeoIP path is beside the executable.

**Verification.** `cargo test --doc`; confirm each of the 6 items appears in the spec and the README.

## Task 13: Verification gate and live re-check

**macOS.**
```
cd /Users/sudesh/Documents/remote/olares/projects/dnstwist-rust
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo clippy --all-targets --all-features -- -D warnings
cargo test
cargo test --all-features
DNSTWIST_RUST_CHROME_TESTS=1 cargo test --all-features
cargo test --release --test golden_generate -- --include-ignored
cargo build --release
```

**Linux.** Run the gated all-features suite on the Olares CachyOS box (192.168.0.146; credentials per the project memory; repo at `~/dnstwist-test/repo`). Sync the branch there, then:
```
cargo fmt --all -- --check && cargo clippy --all-targets --all-features -- -D warnings
DNSTWIST_RUST_CHROME_TESTS=1 cargo test --all-features
```

**Live re-check (affected rows only).** Use the authorised domains, `-t 4`, alternating which tool runs first, and save under `scratchpad/gaps/recheck/`.
1. **U1 (Task 1).** Direct phash on lforensics.org, rnlcrosoft.com and x.y.examplez.com: 0 in both tools. One `--phash` scan of dforensics.org per tool: every BLOCKED row now has a pHash equal to upstream's (57 or 0 per the reference).
2. **Task 2.** `--phash-url http://pentestp.eople.com/` on pentestpeople.com completes.
3. **Task 3.** worknest.com `--phash` from a fresh browser: workneat.com scores 95, 3 of 3.
4. **Task 4, if done.** worknest.com DNS-only, port first on a cold cache: worknet.com is present. With `--strict-parity` the row can be lost, as it is upstream.
5. **Tasks 5-6.** dfir.report with `-t 8 -b -m -w --lsh --phash`, interleaved 3x against HEAD: same rows and fields (banner_smtp and dfirreport.com banner_http are environment noise), and a shorter pre-scan and tail. One base-vs-fix round on worknest.com.
6. **Tasks 7-9.** `cmp` against upstream `-f list` for the 4 offline domains plus the dict+tld case; byte-identical.

**Done when.** Every command above is green on both machines, the live rows match the expectations above, and the evidence is saved.

---

## Rejected or deferred proposals

| Proposal | Status | Why |
|---|---|---|
| Add BLOCKED_BY_CLIENT to the allow-list with no guard signal | Rejected | A guard refusal of a private name on :80 surfaces as exactly this code (measured), so the row would render. |
| Count-bounded FIFO RefusalLog; record refusals only at completion | Amended (Task 1) | Chrome's background traffic can evict entries, and the 5 s upgrade timer can beat a slow refusal; both fail open. Replaced by a time-bounded log with in-flight entries and a saturated flag. |
| ERR_TIMED_OUT in group (b) | Rejected | Never measured to render; predicted only from the -100..-199 rule. |
| `--disable-features=HttpsUpgrades` | Rejected | The port would fetch and score the :80 page while upstream scores a blank page, which breaks parity. |
| `Ok(Rendered::ErrorPage)` return variant (Task 2) | Rejected | Ripples through every caller; a field on Browser does the same job. |
| Render a genuine ERR_EMPTY_RESPONSE through a positive "closed clean" mark | Deferred | Parity-only gain, with the same host-key and concurrency caveats as Task 1. Revisit after Task 1 has settled. |
| Settle check after a commit-ended follow (Task 3 prototype) | Amended | It delayed the capture on heavy pages and lost parity; Task 3 returns at once. |
| Animation-settle wait ("option B") | Needs user decision (D2) | A deliberate departure from chromedriver's capture point, justified by one site. |
| Page.bringToFront per session ("option C") | Optional, not scheduled | Closes a real `document.hasFocus()` gap, but had no measured effect on U2. Add it with a hasFocus test if wanted. |
| Oldest-first nameserver order for the warm retry | Deferred | Not needed for correctness (an unordered simulation recovered 4/4); adds API and changes seeded-shuffle draws. |
| Overlap the lazy Chrome launch with MX and banner work | Rejected | Low value after Task 5; adds a thread holding a registry entry outside the row's cancel flow. |
| Detached `remove_profile` reaper | Rejected | The CLI exits right after the scan, so a reaper could leave profiles behind; a joined one saves nothing. |
| Parallel homoglyph second pass | Rejected for now | +8 ms gain on internationalbusinessmachines.com, but peak RSS goes from about 72 to about 197 MB on 63-character labels for 0-20 ms. Rework with bounded memory (gate: within 1.2x of HEAD's RSS) before reconsidering. |
| FxHash in the PSL trie | Optional, not scheduled | About 0.3 ms; edits an MPL-licensed file. |
| LTO fat or codegen-units 1, stdout buffering, precompiled PSL, `mem::forget` of rows | Rejected | Measured as noise or under 2 ms; recorded in Task 10. |
