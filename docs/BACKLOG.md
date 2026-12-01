# Backlog

Open review notes from Plans 3 and 4, triaged on 2026-12-01. They used to exist only in temporary files.

- The id in brackets is the original note: `P4.1` is Plan 4, task P4, note 1. `L-P23` is item P23 in the Plan 3 ledger.
- Line numbers in the original notes are out of date. Check that an item is still open before working on it.
- When you fix an item, delete it in the same commit.

## 1. Fix now

### Can change results or leave resources behind
- [ ] **A refused host can render when the guard is full** (P1.2). While the guard proxy is at its connection cap, new connections wait unread and are not in the refusal log. If Chrome's HTTPS upgrade times out first, `net::ERR_BLOCKED_BY_CLIENT` renders a blank page and gets a score. Nothing is fetched from the private host, so this is not an SSRF hole, but the result is wrong. Treating a full guard, or an accepted connection that has not been parsed yet, as saturated would fail closed, but it would also fail pages that render today, so it was not done. Measured on 2026-12-01: a loopback scan of 96 rows with 16 workers and real Chrome, where 32 rows end in a failed HTTPS upgrade and all 32 are scored today. With 10 images per page, the guard was full at 95, 87 and 55 of the 96 checks (caps of 32, 128 and 256 connections), and an unparsed connection was open at 89, 96 and 96. Chrome fills the cap and keeps connections open without sending a request. A fix needs to know whether a connection made before the check is still unread, not just that the guard is full.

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
- **Large TXT answers on networks that block DNS over TCP** (`--extra-dns`, measured 2026-12-01). The SPF of big originals such as microsoft.com and github.com needs a TCP retry, because the TXT answer is truncated over UDP. On the test network, TCP/53 queries to Cloudflare, Google and the ISP resolver all time out (the connect succeeds), and DoH to Cloudflare is blocked; `dig` fails the same way. `dns_spf` is then absent for the original, though lookalikes (small TXT sets) are barely affected. Upstream would hit the same. Possible later: a debug or warning line when a TXT lookup fails after truncation.

### Ideas (from measurements)
- **Ownership signal for lookalikes** (follows `--extra-dns`; the user deferred labels on 2026-12-01). On the reference scans (467 registered lookalikes, 2026-12-01), exact matches with the original's records were almost never useful: of microsoft.com's lookalikes, 72 have CAA naming `caarecordaware@microsoft.com` and 71 send DMARC reports to `dmarc.microsoft`, yet none is identical to microsoft.com's own records. A future check should look for records that mention the owner's domains (DMARC `rua`/`ruf`, CAA `iodef`/`contactemail`, SPF `include`/`redirect`, shared name servers), not identical text. Other counts: SPF 229 (79 are `v=spf1 -all`), DMARC 121 (90 `p=reject`), CAA 103.

### Library and release
- **Start a CHANGELOG before the first release.** It should include these breaking changes:
  - `ScanOptions::nameservers` became `resolvers` (P5.6);
  - `Permutation::wildcard` and `ScanReport::resolver_warnings` are new (A4.5);
  - `PHash::is_blank` returns `Option<bool>`;
  - `Permutation::dns_spf`, `dns_dmarc` and `dns_caa` and `ScanOptions::extra_dns` are new (deviation 36).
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
