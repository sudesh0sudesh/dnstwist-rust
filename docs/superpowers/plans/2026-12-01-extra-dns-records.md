# Extra DNS Records (SPF, DMARC, CAA) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Opt-in `--extra-dns` / `ScanOptions::extra_dns` adds raw `dns_spf`, `dns_dmarc` and `dns_caa` records to registered rows, with default output unchanged.

**Architecture:** A new module `src/scanner/extra_dns.rs` holds the record selection and text rendering (pure functions) and the pipeline step. `Scanner::process` (`src/scanner/pipeline.rs`) calls the step once a row is known to be registered, running the three lookups at once on the worker's three lanes, unobserved by resolver health. The fields live on `Permutation`; `Format` prints them when present.

**Tech Stack:** Rust 2024, `hickory-proto` 0.26.4 (`RData::TXT`, `RData::CAA`, already parsed by the wire decoder), existing fake DNS server in `tests/support/fakes.rs`.

**Spec:** `docs/superpowers/specs/2026-12-01-extra-dns-records-design.md` (approved 2026-12-01), on top of `docs/superpowers/specs/2026-11-29-pure-port-rebuild-design.md` (this becomes its deviation 36).

## Global Constraints

- Option off (the default): every golden fixture and every byte of output unchanged, and **no extra DNS query sent** (check the fake's query log).
- Only registered rows are queried: a row where NS, A, AAAA or MX answered (the same condition as the wildcard verdict in `process`). Not NXDOMAIN, NoData, Timeout, ServFail-only or NotScanned rows.
- The extra lookups never change `dns_status`, never call `outcome.note`, never feed resolver health (`DnsLane::resolve_unobserved`), and never count for `Permutation::is_registered`.
- Field values: `Option<Vec<String>>`, sorted, absent when the option is off, on any lookup error (NXDOMAIN, NoAnswer, timeout, `NoNameservers`) or when no record of the right kind exists. No `!ServFail` marker.
- `--all` truncation in `select_rows` (`src/fuzzer/permutation.rs`) does not touch them; `health::not_scanned` clears them.
- SPF: TXT at `<domain>`, text starts with `v=spf1` (ASCII case-insensitive), followed by a space or the end (RFC 7208 4.5).
- DMARC: TXT at `_dmarc.<domain>`; RFC 7489 grammar: `v`/`V`, `*WSP`, `=`, `*WSP`, `DMARC1` (exact case), then end, or `*WSP` `;`. (WSP = space or tab.)
- CAA: `<flags> <tag> "<value>"`, e.g. `0 issue "letsencrypt.org"`; flags from `CAA::flags()`.
- Text escaping: TXT strings of one record are concatenated with no separator; bytes outside 0x20..=0x7E become `\ddd` (3-digit decimal). In the CAA value, `"` and `\` are also backslash-escaped; in TXT they are not.
- CSV and `cli` join several records of these three fields with ` | `; JSON lists them as arrays. `cli` escapes control characters (existing `escape_ctrl`).
- CLI: `--extra-dns`, a `port(...)` option listed in `--help` with help text `Look up SPF, DMARC and CAA records of registered domains`, not in upstream's help, works with `--strict-parity`.
- Tests use 127.0.0.1 fakes only. No real-domain scans.
- Commits end with `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`.

## Review Focus

1. A row the health layer turns into NotScanned after the extras ran must not keep `dns_spf`/`dns_dmarc`/`dns_caa` → `not_scanned` clears them (Task 2 test).
2. `_dmarc.` NXDOMAIN and TXT timeouts must not make a resolver suspect or cause rescans → lookups are unobserved (Task 2 test against `dns_health` probe count / health log).
3. Odd record bytes: non-ASCII, quotes, backslashes, empty character-strings, several strings, a CAA with an empty value → escaped text, no panic (Task 1 tests).
4. `-u`, `-r` and `--all`: extras don't make a row registered and are never truncated (Task 2 test).
5. Ctrl-C during the extra lookups ends the row with `Cancelled` promptly (Task 2 test with a fake that never answers TXT).

---

### Task 1: Record selection and rendering (pure functions) + fake DNS TXT/CAA

**Files:**
- Create: `src/scanner/extra_dns.rs` (declare `mod extra_dns;` in `src/scanner/mod.rs`)
- Modify: `tests/support/fakes.rs` (`RrData`, `Rr::parse`, `type_code`, and the rdata encoder)
- Test: unit tests in `src/scanner/extra_dns.rs` (`#[cfg(test)] mod tests`), `tests/dns_wire.rs` for the fake round-trip

**Interfaces:**
- Produces (crate-private, used by Task 2):
  - `pub(crate) fn spf_records(a: &Answer) -> Vec<String>`
  - `pub(crate) fn dmarc_records(a: &Answer) -> Vec<String>`
  - `pub(crate) fn caa_records(a: &Answer) -> Vec<String>`
  - each returns the matching records rendered as text, sorted; empty when none match.
  - helpers (private): `fn txt_text(t: &TXT) -> String`, `fn caa_text(c: &CAA) -> String`, `fn escape(bytes: &[u8], quote: bool) -> String`, `fn is_spf(s: &str) -> bool`, `fn is_dmarc(s: &str) -> bool`.
- Fake DNS: `RrData::Txt(Vec<Vec<u8>>)` and `RrData::Caa(u8, String, Vec<u8>)`; scenario text `x.test 60 IN TXT "v=spf1 " "-all"` (one or more double-quoted strings, `\"` and `\\` and `\ddd` escapes) and `x.test 60 IN CAA 0 issue "letsencrypt.org"`. Type codes 16 and 257.

- [ ] **Step 1: Write the failing unit tests** in `src/scanner/extra_dns.rs`, building `Answer`s from hickory `TXT::from_bytes` / `CAA` values (see how `resolver.rs` tests build an `Answer`):

```rust
#[test] fn spf_keeps_only_spf_and_joins_strings() {
    // records: ["v=spf1 ", "include:x.test -all"], ["google-site-verification=abc"], ["V=SPF1"], ["v=spf10 -all"]
    assert_eq!(spf_records(&answer), vec!["V=SPF1", "v=spf1 include:x.test -all"]);
}
#[test] fn dmarc_follows_the_rfc_grammar() {
    // kept:    "v=DMARC1; p=reject", "V = DMARC1 ;p=none", "v=DMARC1"
    // dropped: "v=dmarc1; p=none", " v=DMARC1", "v=DMARC10", "p=reject; v=DMARC1"
}
#[test] fn txt_escapes_non_printable_bytes_only() {
    // bytes b"v=spf1 \"a\\b\" \xc3\xa9\x00" -> r#"v=spf1 "a\b" \195\169\000"#
}
#[test] fn txt_with_empty_strings_concatenates() { /* ["", "v=spf1", "", " -all"] -> "v=spf1 -all" */ }
#[test] fn caa_presentation_form() {
    // 0 issue letsencrypt.org -> r#"0 issue "letsencrypt.org""#
    // 128 iodef mailto:x@x.test -> r#"128 iodef "mailto:x@x.test""#
    // value with " and \ and 0x01 -> r#"0 issue "a\"b\\c\001""#
    // empty value -> r#"0 issue """#
}
#[test] fn non_txt_and_non_caa_rdata_are_ignored() { /* an A record in the answer yields [] */ }
```

- [ ] **Step 2: Run them to see them fail**

Run: `cargo test --lib scanner::extra_dns`
Expected: compile error / FAIL (functions missing).

- [ ] **Step 3: Implement the functions in `src/scanner/extra_dns.rs`**

Read the raw bytes (`TXT::txt_data`, `CAA::value`) rather than hickory's `Display`, which is lossy. Module doc: deviation 36, what is queried and why it is unobserved.

- [ ] **Step 4: Run them to see them pass**

Run: `cargo test --lib scanner::extra_dns`
Expected: PASS.

- [ ] **Step 5: Fake DNS support + round-trip test**

Add the two `RrData` variants, parsing and wire encoding (TXT: each string as length byte + bytes; CAA: flags, tag length, tag, value). Test in `tests/dns_wire.rs`: `fake_txt_and_caa_round_trip` — encode a reply from a `DnsTable` with one TXT (two strings) and one CAA, parse it with `dnstwist::testing` (or hickory `Message::from_vec`) and assert the RDATA equals the input bytes.

Run: `cargo test --test dns_wire`
Expected: PASS.

- [ ] **Step 6: Gate and commit**

Run: `cargo fmt --check && cargo clippy --all-targets --all-features -- -D warnings && cargo test --locked`
Expected: all green, no golden changes.

```bash
git add src/scanner/extra_dns.rs src/scanner/mod.rs tests/support/fakes.rs tests/dns_wire.rs
git commit -m "feat(dns): SPF, DMARC and CAA record selection and rendering (deviation 36)"
```

---

### Task 2: Scan step, fields and library option

**Files:**
- Modify: `src/fuzzer/permutation.rs` (fields after `dns_mx`; docs), `src/scanner/options.rs` (`extra_dns`), `src/scanner/extra_dns.rs` (step), `src/scanner/pipeline.rs` (call it), `src/scanner/health.rs` (`not_scanned`)
- Test: create `tests/scan_extra_dns.rs` (pattern: `tests/scan_trust.rs`)

**Interfaces:**
- Consumes: Task 1's `spf_records`, `dmarc_records`, `caa_records`; `Lanes { main, aaaa, mx }`; `DnsLane::resolve_unobserved(&self, qname, rdtype, cancel) -> Result<Answer, ResolveError>`.
- Produces:
  - `Permutation::dns_spf`, `dns_dmarc`, `dns_caa: Option<Vec<String>>`, each with `#[cfg_attr(feature = "serde", serde(skip_serializing_if = "Option::is_none"))]`, placed after `dns_mx`.
  - `ScanOptions::extra_dns: bool` (default `false`), documented with deviation 36.
  - `pub(super) fn lookup_extra(lanes: &Lanes, row: &mut Permutation, cancel: &CancelToken, on_debug: Debug<'_>) -> Result<(), Cancelled>` in `extra_dns.rs`.

- [ ] **Step 1: Write the failing integration tests** in `tests/scan_extra_dns.rs`, with a `FakeDns` table where `reg.test` has NS + A, TXT (`"v=spf1 -all"` and an unrelated TXT), CAA `0 issue "letsencrypt.org"`, and `_dmarc.reg.test` TXT `"v=DMARC1; p=reject"`:

```rust
#[test] fn extra_dns_fills_the_three_fields_on_registered_rows() {
    // o.extra_dns = true; row reg.test:
    // dns_spf == Some(vec!["v=spf1 -all"]), dns_dmarc == Some(vec!["v=DMARC1; p=reject"]),
    // dns_caa == Some(vec![r#"0 issue "letsencrypt.org""#]); dns_status == Some(Resolved)
}
#[test] fn extra_dns_off_sends_no_extra_queries() {
    // default options: no TXT/CAA query and no `_dmarc.` name in fake.queries(); fields None
}
#[test] fn unregistered_rows_get_no_extra_queries() {
    // NXDOMAIN row and NoData row with extra_dns = true: no TXT/CAA queries for them
}
#[test] fn missing_or_failing_records_leave_fields_out() {
    // _dmarc NXDOMAIN, TXT with no SPF, CAA SERVFAIL -> all three None, dns_status unchanged (Resolved)
}
#[test] fn extra_lookups_do_not_feed_resolver_health() {
    // _dmarc.* and TXT time out on the only resolver: no probe queries
    // (fake.probe_queries() == 0) and no row becomes NotScanned
    // (template: wildcard_probe_timeouts_do_not_feed_resolver_health)
}
#[test] fn extras_do_not_make_rows_registered_and_are_never_truncated() {
    // row with two SPF records: kept both after select_rows without --all;
    // a row with only extras set (built by hand) -> !is_registered()
}
#[test] fn not_scanned_clears_the_extra_fields() { /* health::not_scanned via dnstwist::testing, or a unit test in health/tests.rs */ }
#[test] fn cancel_during_extra_lookups_returns_promptly() {
    // TXT never answered; cancel after 200 ms; scan returns within 2 s
}
#[test] fn extra_dns_works_with_strict_parity() {}
```

- [ ] **Step 2: Run them to see them fail**

Run: `cargo test --test scan_extra_dns`
Expected: compile errors (fields/option missing).

- [ ] **Step 3: Implement**

- Fields, option, `not_scanned` clearing.
- `lookup_extra`: SPF (`TXT` at the domain) on `lanes.main`, DMARC (`TXT` at `_dmarc.<domain>`) on `lanes.aaaa`, CAA on `lanes.mx`, at once in `thread::scope`, with the same "no helper thread → run here" fallback as `lookup_after_ns`. `Err(ResolveError::Cancelled)` → `Err(Cancelled)`; other errors → field `None` plus `debug(on_debug, || format!("{qname} {rdtype}: {e}"))`, as `fill` does. An empty selection → `None`.
- In `process`, right after the wildcard block: `if self.options.extra_dns && (dns_ns || dns_a || dns_aaaa || dns_mx) { extra_dns::lookup_extra(lanes, row, cancel, on_debug)?; }`.
- Do not change `is_registered` or `select_rows` (the test pins it).

- [ ] **Step 4: Run them to see them pass**

Run: `cargo test --test scan_extra_dns`
Expected: PASS.

- [ ] **Step 5: Gate and commit**

Run: `cargo fmt --check && cargo clippy --all-targets --all-features -- -D warnings && cargo test --locked && cargo test --locked --all-features`
Expected: all green; `git diff --stat -- tests/golden` empty.

```bash
git add src/fuzzer/permutation.rs src/scanner tests/scan_extra_dns.rs
git commit -m "feat(scanner): opt-in SPF, DMARC and CAA lookups on registered rows (deviation 36)"
```

---

### Task 3: Output formats, CLI flag, docs

**Files:**
- Modify: `src/format.rs` (`fields`, `csv`, `cli`), `src/cli/args.rs` (`Dest::ExtraDns`, `Args::extra_dns`, `OPTS`, `take_action`), `src/cli/mod.rs` (`options_from_args`), help snapshot tests wherever `--phash-algo`'s help line is pinned
- Modify docs: `docs/superpowers/specs/2026-11-29-pure-port-rebuild-design.md` (deviation 36 after 35, plus the library-options list near line 249), `README.md` (opt-in options section near line 742 and the library section near line 287), `docs/BACKLOG.md` (CHANGELOG bullet: `Permutation::dns_spf`/`dns_dmarc`/`dns_caa` and `ScanOptions::extra_dns` are new)
- Test: `src/format.rs` unit tests; a CLI test next to `cli_wildcard_check_adds_the_field_to_json_and_csv_only` in `tests/scan_trust.rs` (or in `tests/scan_extra_dns.rs`)

**Interfaces:**
- Consumes: Task 2's fields and `ScanOptions::extra_dns`.
- Produces: `--extra-dns` → `scan.extra_dns = true`.

- [ ] **Step 1: Write the failing tests**

```rust
// src/format.rs tests
#[test] fn json_lists_extra_records_in_sorted_key_order() {
    // row with dns_a, dns_caa, dns_dmarc, dns_mx, dns_spf: keys in order
    // dns_a, dns_caa, dns_dmarc, dns_mx, dns_spf (fields() sorts); values are JSON arrays
}
#[test] fn csv_adds_columns_only_when_present_and_joins_with_pipe() {
    // no row has them -> header unchanged; two DMARC records -> "v=DMARC1; p=none | v=DMARC1; p=reject" (quoted per RFC 4180)
}
#[test] fn cli_shows_extras_after_mx_escaped() {
    // order: ... MX:..., SPF:..., DMARC:..., CAA:..., then HTTP:/SMTP:; a \x1b in a record is escaped
}
// CLI
#[test] fn cli_extra_dns_flag_fills_fields_in_json() { /* --extra-dns -f json against the fake */ }
#[test] fn help_lists_extra_dns_but_upstream_help_does_not() {}
```

- [ ] **Step 2: Run them to see them fail**

Run: `cargo test --lib format && cargo test --test scan_extra_dns`
Expected: FAIL.

- [ ] **Step 3: Implement**

`fields()`: `list("dns_caa", ..)`, `list("dns_dmarc", ..)`, `list("dns_spf", ..)` (always when present; no `Format::with_*` switch, since the fields only exist when asked for). `csv`/`cli`: these three keys join with ` | `; other lists keep `;`. `cli`: after the MX entry push `kv("SPF:", ..)`, `kv("DMARC:", ..)`, `kv("CAA:", ..)` with `escape_ctrl`. CLI option: `port(Dest::ExtraDns, "--extra-dns", Kind::Flag, None, Some("Look up SPF, DMARC and CAA records of registered domains"))`, placed after `--phash-algo`.

Deviation 36 text: summarise the design doc (what, opt-in, registered rows only, unobserved by health, never changes `dns_status`, ` | ` joining, escaping), and link the design doc.

- [ ] **Step 4: Run them to see them pass, then the full gate**

Run: `cargo fmt --check && cargo clippy --all-targets -- -D warnings && cargo clippy --all-targets --all-features -- -D warnings && cargo test --locked && cargo test --locked --all-features`
Expected: all green; `git diff --stat main -- tests/golden` empty; `tests/docs.rs` passes (doc links).

- [ ] **Step 5: Commit**

```bash
git add src/format.rs src/cli docs README.md tests
git commit -m "feat(cli): --extra-dns, output formats and deviation 36 docs"
```

---

### Final check (after Task 3)

- Linux (Olares, `~/dnstwist-test/repo`, synced by git bundle): `cargo test --locked --all-features` with `DNSTWIST_RUST_CHROME_TESTS=1`, twice.
- `./target/release/dnstwist-rust --help` shows `--extra-dns`; `--strict-parity --help` doesn't.
- No real-domain scans.
