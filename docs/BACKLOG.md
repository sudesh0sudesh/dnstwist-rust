# Backlog

Open review notes from Plans 3 and 4, triaged on 2026-12-01. They used to exist only in temporary files.

- The id in brackets is the original note: `P4.1` is Plan 4, task P4, note 1. `L-P23` is item P23 in the Plan 3 ledger.
- Line numbers in the original notes are out of date. Check that an item is still open before working on it.
- When you fix an item, delete it in the same commit.

## 1. Fix now

### Can change results or leave resources behind
- [ ] **Wildcard probes affect resolver health** (A4.2). With `--wildcard-check`, the result of a probe is discarded, but its timeouts still count towards resolver health. A parent zone that does not answer can therefore get a working resolver marked Down and pause the scan. Wildcard probes must not feed the health layer.
- [ ] **A refused host can render when the guard is full** (P1.2). While the guard proxy is at its connection cap, new connections wait unread and are not in the refusal log. If Chrome's HTTPS upgrade times out first, `net::ERR_BLOCKED_BY_CLIENT` renders a blank page and gets a score. Nothing is fetched from the private host, so this is not an SSRF hole, but the result is wrong. Treat a full guard, or an accepted connection that has not been parsed yet, as saturated, so the check fails closed.
- [ ] **Chrome's temporary directories leak on Linux when `TMPDIR` is long** (follow-ups review). When the base temporary directory is longer than about 25 bytes, Chrome falls back to the system temporary directory and leaves `org.chromium.Chromium.*` behind. `killed_chrome_leaves_nothing_in_the_temp_dir` also fails in that setup.
- [ ] **`tld-typo` can generate a name under a wildcard-only TLD** (A2.3), such as `.ck` or `.er`. That name is itself a public suffix, not a domain anyone can register.
- [ ] **IPv6 tunnels count as IPv6 connectivity** (P5.2). A host whose only IPv6 address is 6to4 or Teredo still gets the public IPv6 resolvers.
- [ ] **The resolver check does not limit its threads** (A4.4). It starts two threads per configured nameserver.
- [ ] **The reference debug line is printed too early** (P2.3). "Scores compare against it" appears even when decoding the PNG then fails.

### Tests that pass even if the feature is removed
- [ ] `cancel_during_warm_retry` (P4.1) does not check that the scan was still running when the cancel fired.
- [ ] `wildcard_probe_without_an_answer_leaves_the_field_out` (A4.1) does not test the `WILDCARD_TRIES` limit.
- [ ] No test covers forwarding the reference's debug line to `on_debug` (P2.2).
- [ ] `chain_after_load_is_captured` (P3.2) also passes on the code from before the fix.
- [ ] `ERR_UNSAFE_PORT` (P1.6) and an unguarded `ERR_BLOCKED_BY_CLIENT` (P2.1) have no tests.

### Wrong documentation
- [ ] README and the `cc_slds.dict` header:
  - the list of left-out wildcard parents omits `ph` (A1.1);
  - the 36 % yield was measured on the 32-suffix list, not the 28 suffixes shipped (A1.2);
  - the TLD-swap hits came from `common_tlds.dict`, not from all three files (A1.3).
- [ ] README, scanning library: the warm DNS retry (deviation 26) also differs from upstream's defaults (P5.4).
- [ ] The module doc in `health.rs` suggests the outage budget counts only paused time. It is wall-clock time from the moment every resolver is Down (Plan 4 final fix report).
- [ ] `on_row` and `on_progress` now see non-homoglyph rows first, and `--strict-parity` does not change that (P6.2, P6.3).

### Test hygiene
- [ ] `tests/proxy.rs` uses `unsafe { set_var }`. Run that test in a child process instead (L-P4).
- [ ] Some small fixtures are still read directly rather than through `support::golden` (R30).

## 2. Later

### Behaviour
- **Screenshot timing:**
  - a redirect chain that starts after load can be captured earlier than chromedriver would capture it (P3.3);
  - the settle check ends on any scheduled navigation, including one at least 1 s away (L-P30);
  - a new loader is followed without proof that it came after this navigation; this is only reachable if `Page.stopLoading` times out (L-P23);
  - after `ERR_ABORTED`, the screenshot can catch a page that is changing (Plan 3 final review).
- **Guard proxy at its connection cap:** the 1 s idle limit also applies while waiting for a slow target's first byte, and a slow `CONNECT` refusal closes without its 502 (Plan 3 final review).
- **Guard proxy, other:** the request body is sent in full before an early response is read (Plan 3 task 6).
- **Wildcard probes:** workers with rows under the same slow parent wait for each other (A4.3).
- **Warm DNS retry:** it could be skipped when no resolver that was tried is healthy; today a real outage costs one extra lookup lifetime (P4.3).
- **`--strict-parity` in help:** it is detected by scanning the raw arguments, so it also matches another option's value (A3.3). Port options are recognised by their `abbrev` setting; an explicit flag would be clearer (A3.4).
- **`--phash-settle` without `--phash`** silently does nothing (A5.4).
- **Non-Rust hosts:** writing to a dead Chrome relies on `SIGPIPE` being ignored (L-P19).

### Library and release
- **Start a CHANGELOG before the first release.** It should include these breaking changes:
  - `ScanOptions::nameservers` became `resolvers` (P5.6);
  - `Permutation::wildcard` and `ScanReport::resolver_warnings` are new (A4.5);
  - `PHash::is_blank` returns `Option<bool>`.
- **Opt-in fuzzers** are listed only in the README (A2.5).
- **Debug output** of the test-only `TestHooks::proxies` prints raw proxy URLs (L-P18).

### Tests and tooling
- Ctrl-C during the LSH reference fetch has no process-level test (L-P26).
- `brand-tld` has no tests for empty or IDN suffixes (A2.4).
- `host_has_ipv6_route` has no smoke test (P5.3).
- The display-order property test never reaches the unregistered branch (P7.1).
- `golden.py` needs macOS for a full run, and its docstring should say so (L-P9).

## 3. Not planned

- Matching CPython's exact wording or numeric limits in more error paths. Error text is informational (Plan 3 ruling R23).
- Screenshot filename collisions for a repeated domain: candidate lists contain no duplicates (L-P25).
- Wording, line wrapping, and places where a task differed from its plan's text but the difference was reviewed and accepted.
