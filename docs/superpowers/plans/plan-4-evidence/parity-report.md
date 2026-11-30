# dnstwist-rust parity report

Port: `dnstwist-rust` at 5f3e2dd (branch dnstwist-expanded-offline), release build. Upstream: dnstwist 20250130 (rev 341395377f), Chrome 158 for both tools. The repo was not modified. Gortex was inactive (repo not tracked), so native tools were used. GeoIP (`-g`) was checked only by reading code and tests, because no GeoLite2 database is available.

## 1. Verdict

The port has every upstream dnstwist feature except four deliberate omissions: the legacy GeoIP C library, Selenium Manager's Chrome download, Windows, and the webapp/Dockerfile. Each is a recorded deviation or a spec non-goal. Offline, it is byte-identical to upstream on 391 of 392 `-f list` runs and 40 of 41 help/error cases once the recorded deviations are allowed for. It is about 20x faster at generating candidates.

Live, on 8 reference domains, the registered-domain sets agree 100% whenever DNS did not time out. The only misses were 2 rows lost to timeouts, and the port warned about those. DNS records, WHOIS registrar and created date, HTTP and SMTP banners and LSH also agree, apart from server-side noise and recorded deviations.

The parity gap is in pHash. Chrome's navigation returns `net::ERR_BLOCKED_BY_CLIENT`. chromedriver ignores this and screenshots a blank page; the port fails the row. This affects about 230 rows across all 8 domains. The behaviour comes from an undocumented branch in `src/scanner/browser.rs:1111`, and it counts as a port bug under the parity rule.

A second, smaller pHash difference is that the port captures a screenshot at a different point in a page's load or animation. It is reproducible but not diagnosed.

The port does better than upstream in several places:
- RDAP before WHOIS: the port returned registrar data for `.report` domains where upstream returned nothing.
- `mx_spy` requires an accepted RCPT, which removed about 30 false "spy" rows that upstream reported live.
- DNS health warnings and rescans.
- An SSRF guard.
- RFC 4180 CSV output.
- Deterministic ordering.
- Hard time and size limits.
- A library API.

## 2. Feature table summary (128 features)

| Status | Count |
|---|---|
| Matches upstream | 84 |
| Better (same results plus a fix or hardening) | 9 |
| Different, recorded deviation | 20 |
| Different, not recorded | 5 |
| Missing | 4 |
| Not applicable to a full install | 6 |

Full table: `/private/tmp/claude-501/-Users-sudesh-Documents-remote-olares-projects-dnstwist-rust/6906772a-9c2b-4097-b0a2-2e635462489e/scratchpad/parity/feature-review.md`

**Missing (4), all intentional:**
- K1: the legacy GeoIP C library fallback; only `.mmdb` files work (deviation 3).
- K2: Selenium Manager's automatic Chrome download. The port only finds an installed Chrome or uses `--chrome PATH` (deviation 23).
- K3: Windows (spec non-goal).
- K4: `webapp/` and `Dockerfile` (spec non-goals; not in `dnstwist.py`).

**Different, not recorded (5). None of these changes scan results.** Plan 4 Task D1 recorded all five: G7 is deviation 32, I3 33, I7 and I8 34, K5 35 (spec and README), and the two minor choices below are now stated in the README too.
1. **G7, progress line** (`src/cli/scan.rs:72-84`): the port counts finished rows, while upstream counts rows taken from the queue. Same format, but the percent, eta and speed move differently. Terminal only. The code comment says so; the spec does not.
2. **I3, library format check** (`src/run.rs:479` `validate_pre_output`): the library `run()` rejects an unknown format, but upstream's library mode skips that check. The spec's Public API section mentions it; the numbered deviations and the README do not.
3. **I7, library surface:** there is no public raw-WHOIS-text call and no public browser handle. Only `probe_browser` and `phash_reference` are exposed.
4. **I8, `Permutation`:** a fixed struct with the upstream fields plus `dns_status`, not an open dict.
5. **K5, binary name:** the binary is `dnstwist-rust`, but `--version` and the help header say `dnstwist 20250130`.

Two minor choices are mentioned in the spec but not numbered:
- The default thread count uses `available_parallelism` instead of `os.cpu_count` (both give 16 here).
- The default GeoIP database path is beside the executable.

The live runs added two more unrecorded differences, both in pHash rendering. They are covered in section 4.

## 3. Offline results

Inputs were 14 domains (the 8 reference domains plus americanexpress.com, internationalbusinessmachines.com, foo.github.io, example.co.uk, café.de and xn--caf-dma.test). Upstream ran with `PYTHONHASHSEED=0`.

- **`-f list` matrix, 14 domains x 28 cases = 392 runs:** 378 byte-identical (stdout, stderr and exit code).
  - The 14 differing runs are all the `fz-all` case (all 17 fuzzers named in `--fuzzers`). Each has the same domain set, line count, stderr and exit code. Only the label on domains produced by several fuzzers differs, which changes the sort order.
  - This is deviation 8: upstream iterates `set(...)`, so its label order depends on the hash seed.
  - Proof that the port's output is one upstream can produce: upstream patched to apply its own default fuzzer order (`scripts/ordered_upstream.py`) matched the port on all 42 re-runs (14 domains x 3 overlapping-fuzzer cases).
  - So after allowing for deviation 8, 392 of 392 match.
- **Separate feature-check runs, 18 inputs** (including americanexpress.com at 14,773 rows, private and multi-level suffixes, a bare `co.uk`, IDN and punycode, a full URL, and a 63-character label): byte-identical.
  - All 3 upstream dictionaries and both upstream TLD files match.
  - The spec's 15,079-row anchor case matches.
  - The port's two extra opt-in files (`phishing.dict`, `abused_tlds_2026.dict`) give identical output from both tools.
- **Help, version and usage errors, 41 cases:** 40 identical. The one difference is `--nameservers ::1`: the port accepts it, upstream exits 2. This is deviation 13.
  - About 30 further error and edge cases in the feature check also match, including the `-s` and `--ssdeep-url` warnings and `-g` with a broken database.
- **Output formats** (`json`, `csv`, `cli`), tested against an unreachable resolver: byte-identical output. The port adds a stderr warning and exits 1 (deviation 20).
- **Speed:** internationalbusinessmachines.com, `-f list`, Apple M2 Pro, 10 runs after 2 warm-ups:

  | Run | Rust (mean / min) | Python (mean / min) | Speedup |
  |---|---|---|---|
  | default | 105.2 / 103.5 ms | 2153 / 2123 ms | 20.5x |
  | `-d` + `--tld` | 105.4 / 102.3 ms | 2140 / 2087 ms | 20.3x |

  The spec's target is under 100 ms (spec L1158-1159). `/usr/bin/time` gives 0.09-0.10 s real, so the port is at the target or about 5% over, depending on how it is measured.

## 4. Live results per domain

Settings for every run: system resolvers (the ISP resolver filters some names), `-t 8`, `-f json -o`. Full runs used `-b -m -w --lsh --phash --screenshots`. `--lsh` with no value means ssdeep, so TLSH was only exercised where noted. "DNS-only" is a second pass of each tool, used as the noise baseline.

| Domain | Candidates (each side) | Registered rs / up (full) | Agreement, full | DNS-only rs / up | Wall time, full rs / up | Wall time, DNS-only rs / up |
|---|---|---|---|---|---|---|
| dforensics.org ¹ | 6038 | 8 / 8 | 100% | 8 / 8 | 97.5 / 81.2 s | 43.2 / 35.7 s |
| dfir.report | 909 | 4 / 4 | 100% | 4 / 4 | 37 / 29 s | 5 / 6 s |
| pentestpeople.com | 7644 | 4 / 4 | 100% | 4 / 4 | 73 / 62 s | 35 / 40 s |
| worknest.com | 3744 | 27 / 28 | 96.4% ² | 28 / 28 | 75 / 64 s | 21 / 20 s |
| github.com | 2482 | 160 / 160 | 100% | 160 / 160 | 116 / 128 s | 18 / 26 s |
| microsoft.com | 4353 | 287 / 288 | 99.65% ² | 288 / 288 | 151.9 / 165.9 s | 23.8 / 31.3 s |
| x.y.example.com ¹ | 1980 | 63 / 63 | 100% | 63 / 63 | 48.7 / 54.3 s | 10.8 / 24.9 s |
| xn--caf-dma.example.com ¹ | 1978 | 63 / 63 | 100% | 63 / 63 | 57.7 / 59.5 s | 14.3 / 20.0 s |

¹ The run as specified failed the same way in both tools, with the same message and exit 1:
- dforensics.org: the reference page returns 404.
- x.y.example.com and xn--caf-dma.example.com: the reference host does not resolve.

These matching failures are themselves parity. The data above comes from re-runs with `--lsh-url` and `--phash-url` pointing at a working page (dforensics.org robots.txt, and example.com).

² The one missing row is DNS noise. The port's full run printed `warning: N of M domains had DNS timeouts` (deviation 20), and its DNS-only re-run found the row with upstream's records. The rows are worknet.com and micreosoft.com.

  **Reclassified (Plan 4, fix-plan Task 10): a run-order and cold-cache artifact, not a port difference.** The port always ran first (`rs.json` predates `up.json` in all 8 domain directories); in a run where upstream went first (up1), upstream lost worknet.com. A `dig` probe of worknet.com took 4845 ms on a cold cache and 75 ms warm, and timed out on the other resolver: the first tool to ask pays the lame delegation's recursion, the second finds it cached. The port's warm retry (deviation 26) now recovers rows like worknet.com by default; micreosoft.com-type SERVFAILs after 5.2-19.3 s are not recovered. Harness rule for later comparisons: alternate which tool runs first, or run a DNS warm-up pass first.

Every run of both tools exited 0. In every domain the candidate sets and fuzzer labels were identical.

On stderr, the port printed DNS-timeout warnings on dforensics.org (2), worknest.com (2), github.com (4), microsoft.com (7), x.y.example.com (3) and xn--caf-dma.example.com (3). Upstream printed only a Pillow DeprecationWarning.

Wall time is mixed. The port is faster on github.com, microsoft.com and the DNS-only passes of the larger runs. It is 10-20% slower on the full runs for dforensics.org, dfir.report, pentestpeople.com and worknest.com. Those runs are dominated by network timeouts and Chrome, so this is not a meaningful benchmark. **Note (Plan 4):** single-pair wall times are not comparable at all; resolver variance alone is about 2x between runs. Later comparisons use interleaved repeats (for example 3 rounds alternating which tool runs first) and quote medians.

**Fields on the registered rows both full runs share.** These agree apart from the items below:
- DNS A, AAAA, NS and MX, compared as sets. Differences are only rotating IPs and NS answers. The same values also change between each tool's own runs.
- WHOIS registrar and created date: 157/157 (github.com), 276/276 (microsoft.com), 63/63 (x.y and xn--caf-dma), 27/27 (worknest.com), 8/8 (dforensics.org), 4/4 (pentestpeople.com).
- TLSH: 6/6 on dforensics.org, the only domain where it was run.
- ssdeep and HTTP banners agree apart from transient losses on parking hosts.

**Noise baseline.** Each tool was compared with its own re-runs:
- The registered set changed by at most 1 row in either tool.
- pHash is noisy within each tool. On microsoft.com, upstream vs upstream had 42 of 240 rows differing by more than 10, and Rust vs Rust had 34 of 120.
- SMTP greetings change on every connection (session IDs, timestamps). Shared or throttling MX pools flip `banner_smtp` and `mx_spy` in both tools.

### Differences, triaged across domains

Explained by recorded deviations or noise. These are not defects.

| Difference | Where | Class | Evidence |
|---|---|---|---|
| `mx_spy` true upstream only | github 12 rows, microsoft 14, worknest 1 | Deviation 11 (port better) | Probed RCPT replies were 550, 554 or 421, or there was no reply. worknesti.com gets `554 5.7.1 Relay access denied`. |
| github**com** `mx_spy` | github | Deviation 11 (side effect; recorded as "Slow multi-line greetings" in Plan 4) | The greeting's final line arrives after 5.57 s. The port reads complete multi-line replies with a 5 s timeout per read (`src/scanner/banner.rs:174-199`), as the spec says (spec L486-489). Upstream accepts the first chunk. |
| WHOIS present only in port | dfir.report: 3 `.report` rows | Deviation 6 (port better) | `whois.iana.org` has an empty `refer:` for `.report`, and `whois.nic.report` says "TLD is not supported". The port's values come from RDAP. |
| Row order within a fuzzer group | dfir.report, x.y, DNS-only files | Deviation 8 | Upstream's sort is not a total order. |
| Registered row missing in port full run | worknet.com, micreosoft.com | Run order and cold cache (deviation 20 warned; Plan 4 deviation 26 retries) | Found by the port's DNS-only re-run; upstream lost worknet.com when it ran first. See footnote ². |
| `banner_smtp` text differs or is one-sided | all domains | Environment noise | Per-connection IDs and timestamps; MX pools that are slow or return an empty greeting (direct probes: 2 of 6 empty, latency up to 3.2 s). |
| `banner_http` and `ssdeep` one-sided on parking hosts (103.224.x.x, Cloudflare 429) | github 9, microsoft 10, x.y, xn | Environment noise | Later runs of both tools time out, and `curl` times out too. Port re-runs recover the banner. |
| d-forensics.org `ssdeep` | dforensics | Environment noise | 3 re-runs of each tool gave 0 on both sides. |
| pHash 39 vs 50, workfest 0 vs 6, x.y.exampl.com 0 vs 46 | several | Environment noise | The same tool flips between its own runs. |

**UNEXPLAINED differences.** Each was reproduced in at least 2 runs per tool.

**U1. pHash missing in the port where Chrome reports `net::ERR_BLOCKED_BY_CLIENT`. Port bug (undocumented parity gap). About 230 rows across all 8 domains.**

| Domain | Rows |
|---|---|
| dforensics.org | 2 |
| dfir.report | 1 |
| pentestpeople.com | 1 |
| worknest.com | 1 |
| github.com | 52 |
| microsoft.com | 107, plus microsogt.com |
| x.y.example.com | 32 |
| xn--caf-dma.example.com | 32 |

- **What upstream does:** Chrome 158 upgrades `http://` to `https://`. Where HTTPS fails, the load ends with `ERR_BLOCKED_BY_CLIENT` in both tools. This was confirmed under chromedriver with `execute_cdp_cmd` and with a Selenium navigation log. No managed Chrome policy is set, and the SSRF guard is not involved: the result is the same with `--allow-private-targets`. chromedriver's `get()` does not raise. Upstream screenshots the blank document (`<html><head></head><body></body></html>`) and scores it (0, 46 or 57, depending on the reference).
- **What the port does** (verified in the code): `Browser::get` handles `Page.navigate`'s `errorText` at `src/scanner/browser.rs:1102-1112`. Only `ERR_HTTP_RESPONSE_CODE_FAILURE` and `ERR_INVALID_HTTP_RESPONSE` (waited for as a page) and `ERR_ABORTED` (returns Ok) are rendered. Every other errorText reaches `Some(text) => return Err(error(text))` at line 1111. The row gets no pHash and no screenshot.
- **Why it is not covered by a deviation:** deviation 23 (spec L1064-1092) and the doc comment at `browser.rs:1039-1051` list the measured errorTexts. `ERR_BLOCKED_BY_CLIENT` is not among them, and the string appears nowhere in `src/`, the spec or the README.
- **Consequence beyond rows:** when the reference itself hits this error (`--phash-url http://pentestp.eople.com/`), the port stops the whole run with `net::ERR_BLOCKED_BY_CLIENT`. Upstream renders the blank page and completes. Either way, upstream's score is for a blank page, not the site.
- **Related, not yet measured:** `ERR_SSL_UNRECOGNIZED_NAME_ALERT` (x.y.examplez.com, 1 row) takes the same path. Whether chromedriver renders it is unknown.

**U2. pHash captured at a different point in the page's load or animation. Undiagnosed. Class: port difference, not confirmed as a bug.**
- **microsoft.com:** on the Kestrel redirect domains that land on www.microsoft.com, 38 rows score 75 or more upstream and 53 or less in the port. For example, mmicrosoft.com is 95 upstream and 3 or 0 in the port; microsioft.com is 100 upstream and 27 in the port. This gap is well above the within-tool noise. The port's screenshot shows the hero image still fading in.
- **worknest.com:** workneat.com is 95 upstream and 53 in the port, 3 of 3 runs each. Here upstream caught the page early and the port caught it fully rendered.
- **github.com:** g8thub.com and gith7b.com are 17 upstream and 0 in the port. gituub.com and gjithub.com are 0 upstream and 6 in the port.
- The direction is not consistent, so this is not simply "the port shoots too early". The port waits for `load`, then a `setTimeout(0)` settle check, then calls `Page.captureScreenshot` (`browser.rs:1120-1131`, `1257+`). chromedriver's `get` plus `get_screenshot_as_png` adds its own pending-navigation and readyState waits and the WebDriver HTTP round-trips. The likely cause is a timing difference on animated or JavaScript-driven pages, but this was not tested, and no deviation documents it.

**U3. github.com: gitxub.com `ssdeep` is 0 in the port and absent upstream. Environment, arguably upstream-side.** Recorded under deviation 22 ("TLS fingerprint") in Plan 4.
- The page redirects to wordpress.com, which returns 403 to upstream's urllib fetcher on every try (reproduced by hand), while curl and the port get 200.
- Deviation 22 makes the request bytes identical, so the TLS stack (rustls vs OpenSSL) is the likely trigger. This is a server-side fingerprinting effect that is not documented.

**U4. microsoft.com: microsogft.com and microslft.com have no pHash in the port's full run, where upstream has 95 and 27. Probably noise.** The port's DEBUG re-run scored both (27 and 23). microsogt.com is part of U1.

Nothing else was unexplained. No difference was found in the candidate generation, DNS, WHOIS, LSH or banner logic that needs a code fix.

GeoIP was not exercised live.

## 5. Recommended fixes, ranked

1. **Render `net::ERR_BLOCKED_BY_CLIENT` as chromedriver does (U1).**
   - Change: in `src/scanner/browser.rs:1102-1112`, add it next to `HTTP_RESPONSE_CODE_FAILURE` and `INVALID_HTTP_RESPONSE`. Then wait for the committed document; the dforensics navigation log shows Chrome commits a `text/html` document.
   - Before choosing between that and an `ABORTED`-style immediate return, measure under chromedriver whether a `loaderId` and `load` follow.
   - Guard check: the guard proxy's refusals surface only as `ERR_EMPTY_RESPONSE` and `ERR_TUNNEL_CONNECTION_FAILED` (`src/scanner/guard_proxy.rs:45`, spec L797-799), so this would not weaken it. Confirm that with a test.
   - Update the constants block (`browser.rs:220-230`), the doc comment (`browser.rs:1039-1051`) and deviation 23 (spec L1064-1092).
   - Add a golden test that reproduces the HTTPS-upgrade block, for example a host that serves HTTP only.
   - Alternative: if failing the row is preferred, because upstream's score is for a blank page, record that as part of deviation 23 and in the README. Keep in mind that it also makes such a `--phash-url` reference fatal.
2. **Measure the remaining errorTexts chromedriver 158 renders**, starting with `ERR_SSL_UNRECOGNIZED_NAME_ALERT` and the other TLS errors, then extend the same match at `browser.rs:1102-1112` or document each one.
3. **Diagnose the screenshot timing difference (U2).**
   - On mmicrosoft.com and workneat.com, compare when the port captures (`browser.rs:1120-1131` settle loop, `browser.rs:1257` `screenshot`) with chromedriver's `get` and screenshot sequence.
   - Possible remedies: match chromedriver's `document.readyState` and pending-navigation wait before the capture, or document the difference as part of deviation 23.
4. **Document the unrecorded differences:**
   - progress-line counting (`src/cli/scan.rs:72-84`)
   - library format check (`src/run.rs:479`)
   - the library surface and `Permutation` shape
   - the binary name versus the `--version` text
   - the TLS-fingerprint effect on page fetches (U3), next to deviation 22
   - the mxcheck complete-reply side effect on slow multi-line greetings (`src/scanner/banner.rs:174-199`), next to deviation 11
5. **Low priority:** `-f list` on internationalbusinessmachines.com takes 102-105 ms against the spec's under-100 ms target (spec L1158-1159). This is not a correctness issue.

## Evidence files

All in `/private/tmp/claude-501/-Users-sudesh-Documents-remote-olares-projects-dnstwist-rust/6906772a-9c2b-4097-b0a2-2e635462489e/scratchpad/parity/`:
- `feature-review.md`
- `feature-check/`
- `offline/results.json`
- `offline/timing.txt`
- `scripts/`
- `live/<domain>/`: scan JSON from both tools, `compare.py` and its output, debug stderr, screenshots
- `live/github.com/report.md`
