# dnstwist-rust Plan 4: Parity Fixes and Algorithm Improvements

**Goal:** close the gaps found by the live parity comparison against upstream dnstwist, and add the measured algorithm improvements the user approved. Default output stays like dnstwist, except where the user decided otherwise (deviation 25 below).

**Evidence (binding details live here):**
- `plan-4-evidence/fix-plan.md`: parity-fix tasks 1-13 with tests, line references and rejected options.
- `plan-4-evidence/algo-review.md`: algorithm review with measured yields (section 3 table, section 5 order).
- `plan-4-evidence/parity-report.md`, `plan-4-evidence/feature-review.md`: live and offline comparison.

**Spec:** `docs/superpowers/specs/2026-11-29-pure-port-rebuild-design.md`. The parity rule: results matter, error text is informational. Every new behaviour that differs from upstream gets a numbered deviation and a strict-parity story.

## User decisions (2026-11-30)

- **U-D1. Default resolvers.** Cloudflare and Google: `1.1.1.1`, `1.0.0.1`, `8.8.8.8`, `8.8.4.4`, plus their IPv6 addresses when the host has IPv6. This replaces upstream's system resolvers and becomes **deviation 25**.
  - It is overridable by `--nameservers LIST` (unchanged), by the new keyword `--nameservers system`, and by a library option (`ScanOptions::resolvers`).
  - `--strict-parity` does **not** switch back to the system resolvers implicitly; the user picks.
  - Rationale: the user's ISP resolver filters 12-23 % of rows.
- **U-D2. Warm DNS retry** (fix-plan Task 4): yes. It becomes **deviation 26**, is off with `--strict-parity`, and includes Task 4b.
- **U-D3. Animation settle wait:** opt-in, off by default, with a bounded wait (2 s or less).
  - Exposed as the library option `ScanOptions::phash_settle_animations` and a hidden CLI flag `--phash-settle`.
  - fix-plan Task 11's documentation is still written.
- **U-D4. Homoglyph mode:** `normal` (default, identical to upstream) or `fast`.
  - `fast` keeps second-pass results with at most one non-ASCII character.
  - Exposed as CLI `--homoglyph-mode {normal,fast}` and a library option. The help text says fast mode can miss registered domains.
- **U-D5. HTTP fetches** of lookalike pages are authorised to build a labelled clone set for evaluating similarity (Task S1). Limits:
  - only the reference domains' lookalikes;
  - at most 4 pages fetched at a time;
  - GET only, no forms;
  - the corpus stays outside the repo except for the small labelled index.
- **U-D6. Approved opt-in additions:**
  - the `tld-typo` and `brand-tld` fuzzers, not in the default set;
  - `dictionaries/cc_slds.dict`;
  - `www`/`ww`/`w` lines in `phishing.dict`;
  - a wildcard probe (`--wildcard-check`);
  - a filtered-resolver warning;
  - README notes.

## Global constraints

- Default `-f list` output stays byte-identical to upstream for every case in the golden suite. A new golden test asserts this for each new option when it is off.
- Default scan behaviour differs from upstream only by recorded deviations; deviation 25 is new.
- Use existing crates where they exist; no new hand-written infrastructure without a reason recorded in the task report.
- Network in tests: 127.0.0.1 fakes only. Live checks are limited to the authorised reference domains and, for Task S1, to HTTP.
  - Never scan any other domain.
  - Never pass `-r`, `-b`, `-m`, `-w`, `--lsh` or `--phash`, or run a scan without `-f list`, on a domain outside: dforensics.org, dfir.report, pentestpeople.com, worknest.com, github.com, microsoft.com, x.y.example.com, xn--caf-dma.example.com.
- Every task ends with the gate:
  - `cargo fmt --check`;
  - `cargo clippy --locked --all-targets -- -D warnings`, with and without `--all-features`;
  - `cargo test --locked`, with and without `--all-features`;
  - the same with `DNSTWIST_RUST_CHROME_TESTS=1` when browser code changed.
- Commits end with `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`. Never push.

## Tasks (sequential; one writer)

| # | Task | Source |
|---|---|---|
| P1 | Render the Chrome error documents chromedriver renders, with the guard-refusal log | fix-plan Task 1 |
| P2 | A reference hitting a rendered error page continues | fix-plan Task 2 |
| P3 | A navigation announced after load ends at its commit | fix-plan Task 3 |
| P4 | Warm DNS retry plus MX alongside A/AAAA (deviation 26) | fix-plan Tasks 4, 4b; U-D2 |
| P5 | Default public resolvers, `--nameservers system`, `ScanOptions::resolvers` (deviation 25) | U-D1 |
| P6 | Dispatch non-homoglyph rows first; kill instead of closing the probe, reference and end-of-scan browsers | fix-plan Tasks 5, 6 |
| P7 | Offline speed: batched parallel IDNA, rank sort, ASCII `valid_fqdn` | fix-plan Tasks 7-9 |
| A1 | Data and docs: `cc_slds.dict`, www/ww/w in `phishing.dict`, README notes (unfiltered resolver, TLD vs combo dictionaries, defensive registrations) | algo-review section 5 step 1 |
| A2 | `tld-typo` and `brand-tld` fuzzers (opt-in), with an ICANN-TLD membership helper | algo-review items 1, 4 |
| A3 | Homoglyph `fast` mode | U-D4; algo-review item 7 |
| A4 | Wildcard probe (`--wildcard-check`, rule: the random sibling resolves) and run-level filtered-resolver warning | algo-review items 5, 6 |
| A5 | Opt-in animation settle wait | U-D3; fix-plan Task 11 |
| S1 | Build the labelled clone corpus over HTTP. Evaluate aHash, dHash, DCT pHash, the strict LSH normaliser and text mode, with same-template pages counted as positives. Pick winners with calibrated thresholds | algo-review items 9-11; U-D5 |
| S2 | Implement the S1 winners as opt-in options (`--phash-algo`, `--lsh-normalize`) plus the library field `reference_self_score` | algo-review items 9-11 |
| D1 | Docs | fix-plan Tasks 10-12; deviations 25, 26 and the new options |
| V1 | Verification on macOS and the Olares Linux box, plus the live re-check | fix-plan Task 13 |
