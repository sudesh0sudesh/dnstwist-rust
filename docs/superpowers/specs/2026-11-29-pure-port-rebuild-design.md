# dnstwist-rust: pure-port rebuild

Date: 2026-11-29
Status: approved by the user 2026-11-29

## Intent

`dnstwist-rust` is meant to be a **pure Rust port of dnstwist**. It will be
embedded in other client monitoring tools. The current codebase drifted into
two products in one: a "native" lookalike-review tool with its own profiles,
evidence model and subcommands, and an opt-in `--python-compatible` layer that
imitates dnstwist on top of it. The result is about 13k lines, ~49
compatibility branches in `cli.rs` alone, divergent behaviour between modes
(suffix rules, DNS query order, resolvers, output), and hard caps that make
ordinary inputs fail (for example `americanexpress.com` aborts with
"candidate work limit exceeded" in the default compatible path).

The rebuild replaces this with **one code path whose default behaviour is
dnstwist's behaviour**, delivered as a Rust library with a thin CLI on top.

Reference: dnstwist revision `341395377f40761fe4152f43fd18eea757b6069a`
(`dnstwist.py` sha256 `18829fce…ee6ad`, `__version__ = '20250130'`). A pinned
checkout exists locally at `~/dnstwist`; `tools/reference.py` already
verifies that checksum.

### Reference environment (decided: builder-check follow-up)

Decided by the user: **the target is a full install**
(`pip install dnstwist[full]` from a fresh clone of the pinned revision).
Upstream `main` is still at the pinned revision as of 2026-11-29. A full
install resolved on 2026-11-29 to the versions below, and these pins
define "dnstwist's behaviour" for parity:

| Package | Version | Why it matters |
| --- | --- | --- |
| Python | 3.12.16 (`unicodedata` 15.0.0) | argparse help/usage text; IDNA validity and lowercasing |
| tld | 0.13.2 | domain splitting; bundled PSL `2026-03-06_02-20-37_UTC`, commit `a7621207f3…`, ICANN **and private** sections |
| idna | 3.20 (Unicode 18.0.0) | candidate validity and encoding |
| dnspython | 2.9.2 | resolver semantics |
| py-tlsh | 5.0.0 | TLSH digests and scores |
| ppdeep | 20260221 | ssdeep (not the C binding) |
| geoip2 / maxminddb | 5.4.0 / 3.3.0 | GeoIP lookups |
| Pillow, selenium + Chrome | not part of `[full]` (commented out upstream) | pinned by the builder when the pHash harness is set up |

The harness setup script installs exactly these pins (full `pip freeze`
recorded alongside the harness). The previous reference venv
(`idna` 3.7, `dnspython` 2.7.0, no `tld`) is retired.

Consequences:

- The existing `src/name/idna2008.rs` tables are Unicode 15.1 (idna 3.7)
  and must be regenerated from idna 3.20 (Unicode 18.0.0) when salvaged.
- The Debian-based upstream Docker image installs distro packages
  (`python3-tld`, legacy `python3-geoip`) whose versions differ; it is not
  the parity target.

### Upstream TLD and dictionary handling (reviewed 2026-11-29)

- **Domain splitting** is `domain_tld()`. With `tld` installed it calls
  `parse_tld(domain, fix_protocol=True)` against the PSL bundled in the
  `tld` package, private entries included. It never updates the list at
  runtime. When the PSL has no match it falls back to `rsplit('.', 2)`.
  The 12-entry `ctld` heuristic only runs when `tld` is missing, so it is
  **not** ported.
- Measured impact of full vs bare install on candidate sets (with
  `--tld common_tlds.dict -d english.dict`): `foo.github.io` 753 vs 2,792
  candidates with almost no overlap; `example.blogspot.com` 2,283 vs 3,058;
  `example.k12.ca.us` 2,283 vs 386; `americanexpress.com` identical, at
  15,079 candidates. That last count confirms the current Rust
  work-limit failure is a regression.
- **The bundled `.dict` files are inputs, not lookup tables.**
  `common_tlds.dict` (101 lines) and `abused_tlds.dict` (24) are only read
  when passed to `--tld` for the tld-swap fuzzer. `english`, `french` and
  `polish.dict` are only read when passed to `-d`. Nothing loads them
  implicitly.
- **Reading the files:** `set(f.read().lower().splitlines())`, UTF-8,
  filtered by regex. Dictionary words use
  `^(?:(?:xn--)[a-z0-9-]{3,59}|[a-z0-9-]{1,63})$`. TLD entries use
  `^[a-z0-9-]{2,63}(?:\.[a-z0-9-]{2,63})?$`. There is no size or entry
  limit. A decode error or open error is a `parser.error` (exit 2) that
  names the file. `--dictionary` without the `dictionary` fuzzer, or
  `--tld` without `tld-swap`, is a `parser.error` when `--fuzzers` is
  given.
- **`_dictionary`:** for each word, unless the domain both starts *and*
  ends with it, it adds `d-w`, `dw`, `w-d` and `wd`. Hyphenated domains
  also get the last part replaced with the word, and the first part
  replaced with the word.
- **`_tld`:** the TLD dictionary minus the target's own suffix. The
  suffix may be two labels, such as `co.uk`.
- **Built-in TLD tables:** `glyphs_idn_by_tld` selects per-suffix
  homoglyph sets. `Whois.WHOIS_TLD` maps 16 TLDs to WHOIS servers, with
  IANA referral for the rest. WHOIS is queried for
  `'.'.join(domain_tld(d)[1:])`, which is the registrable domain under
  the PSL split.

## Goals

1. **Behavioural parity by default.** Same CLI flags, same 16 fuzzers, same
   candidate set and order, same scanner fields, same output in `cli`, `csv`,
   `json` and `list` formats, same exit statuses. Given the same network
   answers, output matches `dnstwist.py` byte for byte (excluding the
   intentional deviations listed below).
2. **Library first.** A public Rust API modelled on dnstwist's module API
   (`UrlParser`, `Fuzzer`, `Permutation`, `Scanner`, `Format`, `run`), so
   monitoring tools can link it directly. The CLI is a thin wrapper.
3. **Better at running, not different in results.**
   - No arbitrary caps beyond what dnstwist itself enforces (no work budget,
     no 512-word dictionary cap, no 128-entry TLD cap, no 4,096-candidate
     scan cap).
   - A failure while scanning one domain never aborts the run; that domain's
     field is left empty, as dnstwist does.
   - Upstream's per-operation timeouts are applied exactly as Python
     applies them, plus a wall-clock ceiling per network operation so a
     server dripping bytes cannot hold a worker forever (deviation 4).
   - Broken pipe on stdout exits quietly.
   - Faster than Python (native threads, no interpreter start-up).
4. **One structure.** No profiles, no "native vs compatible" switch, no
   per-mode resolver or suffix rules.

## Non-goals

- Monitoring features: scheduling, history, evidence joining, timestamped
  observations, saved-report import. Those belong in the client monitoring
  tools that consume this library.
- Features dnstwist does not have. Removed outright:
  `offline-edits-v1`/`v2` profiles, native output mode, `inspect`,
  `--evidence`, `--upstream-report`, `--records`, `scope lookup`,
  `scope snapshot`, standalone `render` and `compare`, `--scheduled-dns`,
  `--dns-policy`, `--state-dir`, `--registration`/`scan --registration`
  as separate flags (registration data is served by `-w`), Docker renderer,
  subcommands in general.
- Upstream's web app (`webapp/`) and its HTTP API.
- Windows support (macOS and Linux only, as today).

## Anti-goals (would be a failure even if it "works")

- Reintroducing a second mode or profile, even "temporarily".
- Silently differing from dnstwist without the difference being in the
  deviations list.
- Rows or fields disappearing because of an internal limit.
- One hostile or slow candidate taking down a whole scan.

## Constraints

- Rust 1.89+, macOS and Linux, `cargo build --locked`.
- Licence: Apache-2.0, keep `UPSTREAM-NOTICE.md` attributions (dnstwist,
  ppdeep, Python idna data, Pillow resampling) for whatever is carried over.
- The existing uncommitted work on branch `dnstwist-expanded-offline` must
  not be disturbed. The rebuild happens on a new branch in a separate git
  worktree; salvage reads files from the current working tree (which contains
  the latest uncommitted DNS fixes).
- Python is a test-time dependency only (reference harness), never runtime.

## Approaches considered

1. **Rebuild with selective salvage (chosen).** New crate layout mirroring
   dnstwist.py; copy over only components the code review found sound,
   re-checking each as it moves; write the rest fresh against `dnstwist.py`.
   Most work up front, but nothing of the two-mode structure survives.
2. **Refactor in place.** Delete extras and the native mode, keep the
   compatible path. Faster to a green build, but the compatible path sits on
   the native abstractions (bounded collectors, work budgets, evidence model)
   that caused most review findings, including the work-limit failure.
3. **Rewrite from scratch, no salvage.** Cleanest, but discards DNS wire and
   IDNA2008 code that review found correct and that is the riskiest to redo.

Chosen by the user: **1**. Consumption model chosen by the user: **library
first, CLI on top** (both).

## Design

### Module layout

Mirrors dnstwist.py so each Rust module has an obvious upstream counterpart.

```
src/
  lib.rs           public API re-exports, run()
  url.rs           UrlParser            (dnstwist.py: UrlParser, domain_tld)
  tld.rs           port of tld 0.13.2 matching + embedded PSL file
  idna/            port of Python idna 3.20 encode/decode + generated tables
  fuzzer/
    mod.rs         Fuzzer, Permutation  (dnstwist.py: Fuzzer, Permutation)
    tables.rs      keyboards, glyphs, cyrillic, built-in TLD lists
  scanner/
    mod.rs         Scanner worker pool  (dnstwist.py: Scanner)
    dns.rs         resolver (dnspython semantics, UDP/TCP/DoH)
    registration.rs RDAP client + port-43 WHOIS fallback (dnstwist.py: Whois)
    geoip.rs       MaxMind country lookup
    banner.rs      HTTP HEAD and SMTP greeting banners, mxcheck
    http.rs        page fetch (dnstwist.py: UrlOpener)
    lsh.rs         ssdeep and TLSH
    phash.rs       headless Chrome render + pHash (dnstwist.py: HeadlessBrowser, pHash)
  format.rs        Format: cli, csv, json, list
  config.rs        environment-variable tunables
  main.rs          argparse-equivalent CLI, thin
```

### Public API (shape, exact signatures left to the builder)

- `UrlParser::parse(&str) -> Result<Url>`: domain or URL input, as upstream.
- `Fuzzer::new(domain, dictionary, tld_dictionary)`, `.generate(fuzzers)`,
  `.permutations(registered, unregistered, dns_all, unicode) -> Vec<Permutation>`.
- `Permutation`: `fuzzer`, `domain`, and the optional scanner fields with
  upstream names (`dns_a`, `dns_aaaa`, `dns_ns`, `dns_mx`, `geoip`,
  `banner_http`, `banner_smtp`, `mx_spy`, `ssdeep`, `tlsh`, `phash`,
  `whois_registrar`, `whois_created`), serialisable with serde exactly as
  upstream JSON.
- `Scanner` builder with the same options as upstream (`extdns`/nameservers,
  `geoip`, `lsh` + reference, `phash` + reference + screenshot dir,
  `banners`, `mxcheck`, `useragent`, thread count), running over a set of
  permutations and filling fields in place. Progress is observable (callback
  or channel) so the CLI can print dnstwist's progress line and library users
  can ignore it.
- `Format::{cli,csv,json,list}` rendering a slice of permutations.
- Lower-level pieces, which upstream also exposes as module members:
  - `domain_tld(&str) -> (String, String, String)`;
  - registration lookup (RDAP, then WHOIS);
  - `UrlOpener`-equivalent page fetch;
  - pHash computation.
- `run(Options) -> Result<Vec<Permutation>>`: the equivalent of upstream
  `run(**kwargs)`, and the one-call entry point for monitoring tools.
  - Unlike upstream's library mode, it never prints. Printing belongs to
    the CLI.
  - It validates `format` like the CLI does (deviation 33).
  - It always returns rows in the defined sort order, including for the
    `list` format. Upstream returns an unsorted set there.
- Errors are a typed enum, not strings. Option-validation errors carry
  upstream's `parser.error` message text. `Error` (non-exhaustive):
  `Usage` (a `parser.error`; the CLI exits 2; the `--phash` browser
  probe's failure is one), `Input` (an unreadable list or suffix file),
  `Scan` (the scan cannot start), `Fetch(FetchError)` (the LSH reference
  could not be fetched; the CLI prints it and exits 1), `Browser(BrowserError)`
  (the pHash reference could not be rendered; exit 1), `Cancelled`, and
  `Unsupported`, kept for compatibility but no longer returned.
  `FetchError::kind()` gives a stable `FetchErrorKind` (`Timeout`,
  `Connect`, `Tls`, `HttpStatus(code)`, `Protocol`, `Decode`, `TooLarge`,
  `Cancelled`) so callers need not parse error text.
- Not ported as module members (deviation 34): upstream's `Whois`
  class with its raw reply `text` (registration lookup fills the two
  fields only) and `HeadlessBrowser` (only `probe_browser` and
  `phash_reference` drive Chrome). `Permutation` is a fixed struct, not
  an open dict.
- Plan 4 additions, each off or upstream's by default:
  `ScanOptions::resolvers` (`Resolvers::{Public, System, Custom}`,
  deviation 25; it replaces `ScanOptions::nameservers`); the opt-in
  fuzzer names in `OPT_IN_FUZZERS` (deviation 27);
  `Options::homoglyph_mode` and `Fuzzer::set_homoglyph_mode`
  (`HomoglyphMode`, deviation 28); `ScanOptions::wildcard_check`,
  `Permutation::wildcard` and `Format::with_wildcard` (deviation 29);
  `ScanOptions::resolver_check`, `Scanner::check_resolvers` and
  `ScanReport::resolver_warnings` (deviation 30);
  `ScanOptions::phash_settle_animations` and `phash_reference_debug`
  (deviation 23); `ScanOptions::phash_algorithm` (`PhashAlgorithm`),
  `ScanOptions::phash_reference_self_score`, `phash_reference_checked`
  (`PhashReference`), `PageReferences::reference_self_score`,
  `RunOutput::reference_self_score`, `PHash::from_png_with`,
  `PHash::is_blank` and `PHash::score_checked` (deviation 31);
  `ScanOptions::extra_dns` and `Permutation::dns_spf`, `dns_dmarc` and
  `dns_caa` (deviation 36). The warm
  DNS retry (deviation 26) has no option of its own: it follows
  `ScanOptions::strict_parity`.

The API is versioned with semver from the first release; anything not
re-exported from `lib.rs` is private.

Deferred to Plan 2: serde Serialize for Permutation (optional feature,
Format::json stays authoritative for byte parity) and moving CLI option
validation into the library so run(Options) can share it.

Runtime shape (my call, builder-check follow-up; consuming tools are not
yet known in detail, so the API must suit both sync and async callers):

- Blocking API that owns its own worker threads and **never starts or
  requires an async runtime** (no tokio inside; use blocking HTTP/DoH
  crates). Async consumers call it from `spawn_blocking`.
- Cancellable: `Scanner::scan` and `run` take a `CancelToken`;
  cancelling stops the workers within about 100 ms (ruling R16).
  `Scanner::scan` then returns normally, with the rows finished before
  the cancel filled in and the others left as they were. `run` returns
  `Err(Error::Cancelled)`, with no partial result; the rows finished
  before the cancel have already been delivered through the `on_row`
  streaming callback.
- Re-entrant: several runs may execute concurrently in one process; no
  global mutable state (WHOIS server cache is per run; Chrome instances
  are per run).
- Tunables live in an options struct (ruling R18). The library's
  defaults (`Options::new`, `ScanOptions::default()`) are upstream's
  explicit defaults and do **not** read `REQUEST_TIMEOUT_DNS`,
  `REQUEST_RETRIES_DNS`, `REQUEST_TIMEOUT_HTTP` or
  `REQUEST_TIMEOUT_SMTP`, so a host process's environment cannot change
  a library scan behind its back. `ScanOptions::from_env()` (or
  `Tunables::from_env()`) is the explicit opt-in. The CLI reads the
  variables, with upstream's fallback on bad values, as upstream does.

### CLI

Single command, upstream's flags and defaults:

`dnstwist-rust [OPTION]... DOMAIN` with `-a/--all`, `-b/--banners`,
`-d/--dictionary`, `-f/--format`, `--fuzzers`, `-g/--geoip`, `--lsh [ssdeep|tlsh]`,
`--lsh-url`, `-m/--mxcheck`, `-o/--output`, `-r/--registered`,
`-u/--unregistered`, `-p/--phash`, `--phash-url`, `--screenshots`,
hidden `-s/--ssdeep` and `--ssdeep-url`, `-t/--threads`, `-w/--whois`,
`--tld`, `--nameservers`, `--useragent`, `--version`, `-h/--help`.

The port's own options are matched exactly (no abbreviation) and change
nothing unless given:

- hidden from `--help`: `--psl-file FILE` (deviation 14),
  `--strict-parity`, `--dns-status` and `--dns-outage-budget SECONDS`
  (deviation 20), `--allow-private-targets` (deviation 21), `--chrome
  PATH` and `--phash-settle` (deviation 23), `--wildcard-check`
  (deviation 29) and `--resolver-check` (deviation 30);
- listed in `--help` (the only three help deviations; upstream's help
  with `--strict-parity`): `--homoglyph-mode {normal,fast}` (deviation
  28), `--phash-algo {ahash,dct}` (deviation 31) and `--extra-dns`
  (deviation 36);
- `--nameservers system`, a keyword for upstream's `/etc/resolv.conf`
  resolvers (deviation 25);
- `--fuzzers` also takes the opt-in names `tld-typo` and `brand-tld`
  (deviation 27).

Argument handling reproduces upstream's argparse behaviour (L1255-1464):

- **Help.** Running with no arguments, or with `-h`/`--help` anywhere in
  argv, prints the bold header line followed by argparse-formatted help,
  and exits 0. The help text is reproduced byte for byte, including the
  machine-dependent default User-Agent (`(<platform> <bits>-bit)`) and
  thread count, except for three added entries, `--homoglyph-mode`
  (deviation 28), `--phash-algo` (deviation 31) and `--extra-dns`
  (deviation 36); with
  `--strict-parity` in argv it is upstream's byte for byte.
- **Unique long-option prefixes are accepted,** as with argparse
  `allow_abbrev`, for example `--reg --form list`.
- **`--lsh`** takes an optional value with choices `ssdeep`/`tlsh`,
  defaulting to `ssdeep`. As upstream, `--lsh example.com` fails with
  "invalid choice".
- **Errors.** Usage errors print `usage: …` and then
  `<prog>: error: <msg>` to stderr, and exit 2. `<prog>` is `argv[0]`.
- **Validation order and messages** follow L1327-1464 exactly. That
  covers mutually exclusive `-r`/`-u`, the deprecated `-s` and
  `--ssdeep-url` warnings on stderr, `--lsh-url` requiring `--lsh`,
  `--phash-url` and `--screenshots` requiring `--phash`, the format
  check, threads ≥ 1, the `--fuzzers` subset check, the
  `--dictionary`/`--tld` versus `--fuzzers` checks, and nameserver
  validation.
- **`-o FILE`** opens the file with exclusive create *before* the later
  checks. An existing file gives "unable to open F (file exists)" and
  exit 2. `os.devnull` is opened for writing. An empty file is left
  behind if a later check fails, as upstream.
- **Banner and progress output go to stdout,** not stderr. That covers
  the ASCII banner, "fetching content from", "rendering web page",
  "started N scanner threads", the progress line, the WHOIS progress and
  the proxy notice. They are printed only when `format == cli` and
  stdout is a TTY. Only warnings and errors go to stderr.
- **Colours.** ANSI colour codes are used only when the output stream is
  a TTY. The banner colour is random (`time() % 8`), as upstream.
- **SIGINT/SIGTERM** print `\nstopping threads... ` to stderr, stop the
  workers, print no results, and exit as upstream does on
  KeyboardInterrupt.
- **`-f list`** prints the generated domains, sorted, with no scanning.
  It ignores `-r`, `-u`, `-a`, `-w`, `-g`, `-b`, `-m`, `--lsh` and
  `--phash`.
- **Zero rows after filtering** print nothing at all, in every format.

### Behaviour, component by component

Each component is ported from `dnstwist.py`; this section only records
decisions where the Rust side needs a choice.

- **Domain splitting.** Port `domain_tld()` together with the matching
  algorithm of `tld` 0.13.2: `MozillaTLDSourceParser` file parsing,
  `Trie.add`, `process_url`, `get_tld` and `parse_tld`. Embed the exact
  file `tld/res/effective_tld_names.dat.txt` from that version with
  `include_str!`, and do not fetch the PSL at runtime. Updating the list is
  a deliberate, versioned change to the embedded file.
  - **Why not the `publicsuffix` crate?** It was chosen earlier, but
    measured behaviour of `tld` shows it implements its own,
    non-standard algorithm. A standards-correct crate would split
    differently in these cases, all confirmed against the installed
    package:
    - IDN suffixes are matched only on the raw labels. The PSL stores
      them in Unicode, so punycode input under an ASCII TLD never
      matches them: `example.xn--55qx5d.cn` →
      `('example', 'xn--55qx5d', 'cn')`.
    - The parser adds the punycode token from every `// xn--…` comment
      line (167 lines) as a real rule. So punycode TLDs such as
      `xn--fiqs8s` *do* match: `example.xn--fiqs8s` →
      `('', 'example', 'xn--fiqs8s')`.
    - Each trie node keeps only one `!exception`, so a later exception
      overwrites an earlier one. Adding an exception rule also marks the
      parent node as a leaf.
    - A bare suffix returns itself as both domain and suffix:
      `co.uk` → `('', 'co.uk', 'co.uk')`.
    - No match falls back to `rsplit('.', 2)`.
  - The splitter is about 100 lines and is tested against a table of
    Python outputs.
- **Fuzzers.** All 16, upstream semantics and ordering, upstream default
  selection. Dictionary and TLD files are read as Python reads them
  (`set(f.read().lower().splitlines())`, UTF-8, same regex filters), with
  no entry or size cap.
  - **Dedup and labels.** Candidates are deduplicated by domain, and the
    first fuzzer to produce a domain keeps the label. In the default run
    that order is upstream's fixed list (L834-850), then `tld-swap`, then
    `various`.
  - **`--fuzzers` (deterministic rule, my call).** Upstream iterates a
    Python `set`, so which label wins depends on the hash seed. The port
    always applies the selected fuzzers in upstream's default order,
    whatever order the user typed them in. The output is then identical
    to one of Python's possible outputs, and stable between runs.
    Duplicate names collapse, as in upstream's `set`.
  - **Punycode and validity.** After generation, candidates are
    punycoded. Failures are dropped, and so are names that do not match
    `VALID_FQDN_REGEX` (L98). That regex uses lookarounds; port it as a
    hand-written validator with identical acceptance, tested against the
    regex.
  - **Bare-suffix input** follows `tld`. For example, `-f list co.uk`
    prints `co.uk.co.uk` first.
- **IDNA.** Port Python `idna` 3.20's `encode` and `decode` exactly as
  upstream calls them (defaults: `uts46=False`, `std3_rules=False`,
  `transitional=False`). Port `check_label`, `check_nfc`,
  `check_hyphen_ok`, `check_initial_combiner`, `valid_contextj`,
  `valid_contexto`, `check_bidi`, `alabel`, `ulabel`, and the label and
  string length checks.
  - **Behaviour to match, confirmed:** `ab--cd` is rejected,
    `straße.de` → `xn--strae-oqa.de`, and `ẞ.de` is rejected.
  - **Validity also depends on Python's own `unicodedata`,** which is
    version 15.0.0 in Python 3.12.16. idna uses it for bidi classes,
    combining classes and general categories. Code points that are
    PVALID in idna 3.20 but unassigned in 15.0 (22,132 of them) are
    therefore rejected, and the port must reproduce that. Python's
    `str.lower()` also uses 15.0 case data; the port uses a generated
    table, not Rust's newer `to_lowercase`.
  - **Splitting and case.** Labels split on `.`, U+3002, U+FF0E and
    U+FF61 (non-strict mode). ASCII labels keep their case on encode.
  - **Tables.** A script in `tools/` generates them from
    `idna/idnadata.py` in the pinned venv (Unicode 18.0.0): codepoint
    classes, scripts, joining types and virama combining classes.
  - **Punycode.** A Rust port of CPython 3.12's
    `Lib/encodings/punycode.py` codec (`src/idna/punycode.rs`), not the
    `idna` crate (ruling R7: that crate pulls in about 20 ICU4X crates;
    exactness is checked against the golden fixtures).
  - **What is not salvaged.** The existing Rust UTS46-based path and
    `src/name/idna2008.rs` (Unicode 15.1) are not reused. They serve as a
    reference only.
- **DNS.** Upstream's `Scanner` resolver setup (L1000-1040), on dnspython
  2.9.2 semantics.
  - **Resolvers.** Upstream, without `--nameservers`, reads
    `/etc/resolv.conf` with `search=[]`; the port queries the public
    resolvers instead (deviation 25), and reads `/etc/resolv.conf` with
    `--nameservers system`. With a list, use `Resolver(configure=False)`
    and the given servers. `rotate=True`, so the starting server is random per query,
    as upstream.
  - **Timing.** `timeout = REQUEST_TIMEOUT_DNS` (2.5 s) per try, and
    `lifetime = REQUEST_TIMEOUT_DNS * REQUEST_RETRIES_DNS` (5 s), set
    explicitly. `RETRIES` is a multiplier, not a retry count.
  - **EDNS.** Payload 1232, flags 0.
  - **Accepted `--nameservers` values.** IPv4 addresses matching
    upstream's regex, DoH URLs matching
    `^https://[a-z0-9.-]{4,253}/dns-query$`, and IPv6 addresses
    (deviation 13). Anything else is "invalid nameserver: X", exit 2.
  - **Query order and markers.** NS first, then A and AAAA, and MX only
    when NS returned records. NXDOMAIN short-circuits, and the
    `!ServFail` marker is set as upstream.
  - **Answer lists** follow `_answer_to_list`: string sort, MX preference
    dropped, trailing dot stripped. A null MX becomes `['']`. Every
    `[0]` pick uses this order.
  - **Truncation.** A truncated UDP reply falls back to TCP. Check the TC
    bit on the raw header before the full parse.
  - **Salvage.** Reuse the wire code from `src/lookup/dns.rs` after
    re-review.
- **Connection addresses.** Exactly as upstream (my call, builder-check
  follow-up): `_banner_http` connects to `dns_a[0]`; SMTP banner and
  mxcheck connect by MX hostname through the system resolver, IPv4 only;
  page fetch and Chrome use the system resolver. `--nameservers` affects
  only the DNS fields, as upstream. The default public resolvers
  (deviation 25) also affect only the DNS fields; nothing else is
  hard-wired to Cloudflare or Google DNS.
- **Registration data (`-w/--whois`): RDAP first, WHOIS fallback**
  (decided by the user, who considers RDAP more accurate; intentional
  deviation 6).
  - **RDAP.** Use the IANA RDAP bootstrap (`dns.json`) to find the
    registry's RDAP service for the registrable domain
    (`'.'.join(domain_tld(d)[1:])`, as upstream).
    - `whois_registrar` is the `fn` of the entity whose role is
      `registrar`.
    - `whois_created` is the `registration` event date, formatted as
      `%Y-%m-%d`.
  - **WHOIS fallback.** If the TLD has no RDAP service, or the RDAP
    request fails or returns neither field, fall back to a literal port of
    upstream's `Whois` class: port 43, the built-in server table, IANA
    referral, a 2 s timeout, and the same registrar and creation-date
    regexes and date formats.
    - The regexes need a preceding `\r\n`, so the first line never
      matches.
    - Dates use Python `strptime` semantics: lenient digit counts, C
      locale `%a`/`%b`, and case-insensitive month names.
    - A connect timeout or a resolution failure yields an empty response.
      Other errors skip that domain.
    - Referral recursion stops after 8 hops, and the server cache is per
      run (deviation 7).
  - **Output.** Field names and formats are unchanged, so consumers see
    the same columns as upstream.
  - **Lookup scope.** As upstream: only registered rows are looked up,
    after the scan and after the `-r`/`-u` filter and `-a` cut. Lookups
    may run concurrently, with the bootstrap file fetched once per run.
    Output is unaffected.
  - **Salvage.** The existing bounded RDAP client in `src/lookup.rs`
    (`rdap_response`, `fetch_registration`, bootstrap handling) after
    re-review.
- **GeoIP.** MaxMind `.mmdb` via the `maxminddb` crate, looking up the
  English country name for `dns_a[0]` as upstream does.
  - **Database path.** `$GEOLITE2_MMDB`; otherwise
    `GeoLite2-Country.mmdb` next to the executable (my call, mirroring
    upstream's `dirname(__file__)`).
  - **No size cap.** The file is loaded once per run (read into
    memory, not memory-mapped, so a database replaced on disk during a
    run cannot fault the process).
  - **Missing database or library** gives the L1448 error message,
    exit 2.
  - The legacy `GeoIP` C library fallback is not ported (deviation 3).
- **Banners and mxcheck.** Port L921-985 literally. Do not salvage
  `banner.rs`: it parses complete multi-line replies and connects by IP,
  which would change results.
  - **Transport.** A single `recv(1024)` with a 2.0 s timeout.
    `REQUEST_TIMEOUT_SMTP` applies only to mxcheck.
  - **`_banner_http`** connects to `dns_a[0]`:80 and sends
    `HEAD / HTTP/1.1`. It returns the first `server: ` header value,
    unstripped.
  - **`_banner_smtp`** connects by MX hostname over IPv4. It returns the
    first line when it starts with `220`, from position 4 onwards,
    stripped.
  - **`_mxcheck`** runs the same exchange as upstream (EHLO, MAIL FROM,
    RCPT TO), but reads each reply as a complete SMTP response. It sets
    `mx_spy` only when RCPT gets a 2xx reply. Upstream returns True
    without reading the RCPT reply (deviation 11).
  - **MX host.** `dns_mx[0]` in `_answer_to_list` order.
- **Page fetch / LSH.** Port `UrlOpener` (L274-316) and the LSH steps.
  - **Redirects and timeout.** Redirects are followed as urllib does,
    with timeout `REQUEST_TIMEOUT_HTTP`.
  - **Gzip** is detected by its magic bytes, not by header.
  - **Meta-refresh** is followed when the body is 65-1023 bytes
    (`64 < len < 1024`). The recursion is capped at 8 refreshes, so at
    most 9 fetches; the 9th page is returned even when it refreshes
    again (deviation 7).
  - **Normalisation.** Port the regexes byte for byte, including their
    bugs: `url(.+)` is a regex group, and `(action|src|href)=".+"` is
    greedy.
  - **TLS.** Candidates use `verify=False` and the reference
    `verify=True`. A non-2xx response gives no score.
  - **Candidate URL.** Always `url.full_uri(candidate)`, so the input
    URL's path and query are used, never those of `--lsh-url` or
    `--phash-url`.
  - **Skip rule.** A candidate is skipped when its final URL without the
    query equals the reference's final URL without the query.
  - **Reference digest.** If it is None, `''`, `TNULL` or `3::`, LSH is
    silently disabled. A reference fetch error prints `str(e)` to stderr
    and exits 1.
  - **Proxies** come from the environment (`*_proxy`), and on macOS from
    the system proxy settings too, as `urllib.getproxies()` does.
  - **Hashing.** Salvage ssdeep (`similarity/ssdeep.rs`). TLSH uses the
    `fast-tlsh` crate; verify it against py-tlsh 5.0.0 for the T1
    prefix, the length-inclusive diff, the `TNULL` threshold and the
    score formula.
- **pHash.** Drive a local headless Chrome/Chromium over the DevTools
  protocol with upstream's Selenium options: window size, page-load
  timeout `WEBDRIVER_PAGELOAD_TIMEOUT`, user agent and proxy.
  - **Score.** Computed as upstream, with Pillow-equivalent grayscale and
    Lanczos resampling. Salvage the existing implementation.
  - **Browsers.** One browser per worker thread, as upstream.
  - **Startup probe.** A probe launch at validation turns any failure
    into `parser.error(str(e))`, exit 2.
  - **Screenshots.** `--screenshots DIR` requires write and execute
    access. Files are named `'{:08x}_{domain}.png'` from a random per-run
    id, as upstream.
- **Config.** The CLI honours upstream's environment variables (the
  library only on request: see "Runtime shape", ruling R18), with the
  same fallback-on-bad-value behaviour: `REQUEST_TIMEOUT_DNS`,
  `REQUEST_RETRIES_DNS`, `REQUEST_TIMEOUT_HTTP`, `REQUEST_TIMEOUT_SMTP`,
  `WEBDRIVER_PAGELOAD_TIMEOUT`, `GEOLITE2_MMDB` and `DEBUG` (debug
  messages to stderr).
  - Upstream's global socket default timeout of 12 s applies to any
    socket without its own timeout.
- **Output.** `Format` ports L1169-1235 exactly.
  - **JSON:** `indent=4`, `sort_keys=True`, `ensure_ascii=True`.
  - **CSV is hand-built, not Python's `csv` module:**
    - columns are `fuzzer`, `domain`, then the union of the other keys,
      sorted;
    - a string is wrapped in `"…"` if it contains `,`, as upstream does.
      In addition, a string containing `"` is quoted with inner quotes
      doubled (RFC 4180). Upstream emits broken rows in that case
      (deviation 12);
    - lists are joined with `;`;
    - `bool` prints `True` or `False`;
    - other non-string, non-list, non-int values are skipped;
    - lines end in `\n`.
  - **CLI table:**
    - domains are decoded to Unicode when the output encoding is UTF-8,
      which is always true for the port's stdout and files (my call);
    - column widths, the `-` placeholder, the
      `SPYING-MX:`/`MX:`/`NS:`/`HTTP:`/`SMTP:`/`REGISTRAR:`/`CREATED:`
      labels and GeoIP with spaces removed match upstream;
    - `ssdeep`, `tlsh` and `phash` are shown only when > 0, while JSON
      and CSV still include zeros.
  - **`list`:** domains in sort order.
  - **Sort order (deterministic rule, my call).** Upstream's
    `Permutation.__lt__` is not a total order once registered and
    unregistered rows share a fuzzer, so Python's output order varies
    between runs. The port sorts by the key
    `(fuzzer, dns_a[0] + domain if the row has scanner fields else domain)`,
    where a missing `dns_a` counts as `''`. This matches Python whenever
    Python's order is well defined: all rows registered, or none.
- **Threads.** The default is `min(32, logical CPUs + 4)`, as upstream.
  `std::thread::available_parallelism` stands in for `os.cpu_count()`;
  they can differ under CPU quotas.

### Intentional deviations from upstream

**How parity is judged** (Plan 3 ruling R23). Parity is judged on bytes
hashed, final URL, success/failure and error class, row outcome, and exit
code. Error text and request formatting are informational: a change needs
a reason but is not a defect. A difference is recorded as a deviation only
if a user can observe it in results, CLI output, resource use or
security. The text of the reference-fetch error the CLI prints before
exiting 1 is still checked exactly (`tests/golden/run_cli`).

Kept short and listed in the README:

1. Per-domain errors never abort the run (upstream mostly already behaves
   this way; Rust guarantees it).
2. Broken pipe exits quietly instead of a traceback.
3. Legacy `GeoIP` C library fallback is not supported; `.mmdb` only.
4. Each network operation (connect + exchange) has a wall-clock ceiling of
   4× its upstream timeout (my call; e.g. 10 s for a 2.5 s DNS try, 20 s
   for HTTP). Upstream has none, so a byte-dripping server can stall it
   indefinitely; only such pathological servers see a different result.
   A page fetch (`fetch_page`: every redirect and meta refresh of one
   `UrlOpener` call) also ends at 12× `REQUEST_TIMEOUT_HTTP` in all (60 s
   at the default 5 s, Plan 3 ruling R10); past it the current hop fails as a
   socket timeout would at that point (`<urlopen error timed out>` while
   connecting, `timed out` after) and the error goes to the caller.
   Upstream also has no size caps; the port adds them: a WHOIS reply is
   read up to 1 MiB (the first 1 MiB is parsed, the rest dropped), an
   RDAP body up to 512 KiB (a larger one falls back to WHOIS), the RDAP
   bootstrap file up to 4 MiB and a DoH response up to 65535 bytes. A PNG
   is decoded for its pHash only up to 8192x8192 pixels and a 256 MiB
   decode allocation (the `png` decoder's internal buffers have a
   separate budget of their own, also 256 MiB); Pillow refuses an image only above 178,956,970
   pixels (`DecompressionBombError`). Every screenshot, the
   `--phash-url` reference's included, is the viewport of upstream's
   1366x768 window (`--window-size`): 1366x681 in headless Chrome 158,
   the same size chromedriver 158 gives upstream (Task 8 measured it), so
   the limits only guard against a misbehaving browser; a PNG over them
   gets no pHash. At
   most 4 port-43 WHOIS lookups run at once (`MAX_WHOIS_AT_ONCE`, ruling
   R13), however many threads there are, and each GeoIP database is
   loaded into memory once per run (ruling R12).
5. Any upstream bug found during porting is fixed only if the fix cannot
   change a correct result; each such fix is added to this list.
6. `-w/--whois` queries RDAP first and uses port-43 WHOIS only as the
   fallback, so registrar text can differ in punctuation from upstream's
   WHOIS regex output (for example "MarkMonitor Inc." versus
   "MarkMonitor, Inc.").
7. Loops that upstream leaves unbounded are capped at 8 iterations
   (WHOIS referral and meta-refresh). Upstream recurses until Python's
   recursion limit.
8. Upstream behaviour that changes between runs is made deterministic:
   the label precedence for `--fuzzers` and the row sort order, as
   described above. The result is always one of the outputs Python can
   produce.
9. ANSI colours are emitted only when the actual output stream is a TTY.
   Upstream decides from the real stdout at import, so `-o FILE` run from
   a terminal writes escape codes into the file.
10. The library `run()` never prints and always returns sorted rows.
11. `mx_spy` requires a 2xx reply to RCPT TO. Upstream does not read
    that reply, so servers that reject the recipient are reported as
    spying.
    - **Slow multi-line greetings** (Plan 4 fix-plan Task 12; parity
      report, github.com). The port reads each reply whole, multi-line
      replies included, with `REQUEST_TIMEOUT_SMTP` (5 s) per read
      (`src/scanner/banner.rs` `read_reply`); upstream's
      `recv` takes whatever the first chunk holds. A greeting whose last
      line arrives after 5 s (measured: github.com's MX, 5.57 s) times
      the port's mxcheck out, so `mx_spy` is absent where upstream can
      report it.
12. CSV values containing `"`, CR or LF are quoted, with inner quotes
    doubled (RFC 4180). Upstream leaves them unquoted or unescaped,
    which corrupts those rows. `;`-joined list values are quoted under
    the same rule, and also when they contain `,` (wrapped in quotes,
    as upstream does for other values with `,`); upstream never quotes
    list values. Values starting with `=`, `+`, `-` or
    `@` are **not** altered: that would change legitimate data.
    Spreadsheet formula-injection protection is left to consumers that
    open CSV in spreadsheet software, and the README says so.
15. In the `cli` table format, C0 and C1 control characters (U+0000 to
    U+001F, U+007F, U+0080 to U+009F) in server-supplied fields are
    shown as `\xNN` escapes. Those fields are `banner_http`,
    `banner_smtp`, `whois_registrar`, `whois_created` and `geoip`.
    Upstream prints them raw, so a hostile banner could inject terminal
    escape sequences. JSON already escapes them, and CSV keeps the raw
    value (quoted per deviation 12).
13. `--nameservers` also accepts IPv6 addresses. Upstream rejects them
    with "invalid nameserver".
14. `--psl-file FILE` (opt-in) replaces the embedded suffix list for the
    run: the fuzzers, the WHOIS registrable names and the DNS health
    recursion check's suffix. Without it, behaviour is unchanged.
16. DoH nameservers work as in dnspython 2.9.2 *with* its `doh` extra
    (`httpx2`, `h2`) installed: POST `application/dns-message` carrying
    the attempt's random query ID (dnspython sets a fresh ID before every
    attempt and its HTTP/1.1 and HTTP/2 path never resets it to 0). Error
    mapping follows `_Resolution.query_result`: `FormError`, `EOFError`,
    `OSError` and `NotImplementedError` remove the server, while other
    errors keep it; in particular a non-2xx HTTP status (which raises
    `ValueError`) keeps the server. The pinned full install lacks
    `httpx2`/`h2`, so upstream DoH never answers.
    - Any status outside 200-299 is an HTTP error, as `https()` checks.
    - Connect, TLS and protocol failures and timeouts keep the server too:
      httpx2 raises them as its own exceptions, not as `OSError`.
    - A reply that does not parse or does not answer the query is a
      `FormError` (dnspython's `BadResponse`), which removes the server.
    - `timeout` applies per connect, read and write, as httpx2 applies it;
      the whole request is capped at 4× `timeout` (deviation 4).
    - Redirects and proxy environment variables are ignored, as httpx2
      ignores them under dnspython's own transport.
    - The port's HTTP client (ureq) differs from httpx2 in request shape:
      HTTP/1.1 only (no h2); its own User-Agent; no Accept-Encoding; the
      DoH URL's host is resolved by the system resolver (getaddrinfo)
      rather than a fresh dnspython `Resolver`; and the response body is
      capped at 65535 bytes (a larger body is a `FormError`).
17. When `dns_mx[0]` is `''` (null MX `0 .`), the SMTP banner and mxcheck
    are skipped. Upstream's `connect(('', 25))` reaches the *local* host
    and reports the local mail server as the candidate's.
18. When no nameservers are configured (`--nameservers system` or
    `Resolvers::System` with an empty or missing `/etc/resolv.conf`, or
    an empty `Resolvers::Custom` list), the scan fails with an
    error. Upstream workers die with `NoResolverConfiguration` and the
    main loop spins forever.
19. `DEBUG` output text differs. Upstream prints `<file>:<line> <msg>`;
    the port prints `dnstwist-rust: <msg>`. Non-finite or negative
    timeout tunables fall back to the defaults instead of crashing later.
20. **DNS health handling**, on by default; `--strict-parity` and
    `ScanOptions::strict_parity` turn it off. Upstream reads a timeout as
    "unregistered", so a dying resolver silently empties the results.
    - **Suspect, then probe.** 3 consecutive attempt timeouts make a
      resolver *suspect*; it stays in use and one probe starts for it
      (never more than one per resolver). The probe goes only to that
      resolver, with `dns_timeout`, and each question is asked twice
      before it counts as failed: a liveness check, `. NS` (any
      parseable reply passes), then a recursion check,
      `<16 random hex>.<origin tld> A` (NOERROR or NXDOMAIN passes; a
      timeout, SERVFAIL, REFUSED or any other rcode, and for DoH a status
      outside 2xx, fail). The name cannot be cached and only reaches
      registry servers the scan already queries. Only a failed probe marks
      a resolver down; a pass makes it healthy again.
    - **SERVFAIL outages.** 5 consecutive rows whose lookups all ended in
      `!ServFail` trigger the recursion check on every resolver not down;
      a failure counts like a failed probe. Only that check, or a recursion
      check answered with refusals, reports a SERVFAIL outage; a probe
      failing on timeouts is a plain outage.
    - **Down resolvers and outages.** Down resolvers are left out when a
      resolution starts, never from one in flight, so this layer never
      creates `NoNameservers` (`!ServFail`); with none down the list and
      the shuffle draws are upstream's. They are re-probed after 1, 2, 4,
      8, 16, then every 30 s. If all are down, workers pause (cancellable)
      and progress reports it. A row whose timeout or `!ServFail` came from
      a resolver whose probe then failed is scanned again from scratch,
      once; a second failure makes it `NotScanned`. Every other row keeps
      upstream's result.
    - **Budget.** The time during which every resolver was down is summed
      over the scan (so flapping cannot reset it); past the outage budget
      (default 60 s; hidden flag `--dns-outage-budget SECONDS`) the scan
      stops and unfinished rows become `NotScanned`, with DNS fields
      cleared.
    - **Per-row status.** Each scanned row gets a `DnsStatus`: `Resolved`
      (some `dns_*` field holds an answer), `NxDomain`, `NoData` (only
      NoAnswer or YXDOMAIN), `Timeout`, `ServFail`, or `NotScanned`; when
      record types disagree the first in that order wins. JSON (key
      `dns_status`, snake_case values, omitted when unset) and CSV (a
      column in sorted key order, always present, empty when unset)
      include it only with
      `--dns-status` (`Format::with_dns_status`); otherwise output is
      upstream's.
    - **CLI.** After the output, stderr gets up to three warnings (none
      with `--strict-parity`), each only when `ScanReport` says so:
      `warning: N of TOTAL domains had DNS timeouts; results may be
      incomplete`; `warning: DNS resolvers unreachable; N of TOTAL domains
      not scanned` (budget exceeded or some rows `NotScanned`); and
      `warning: DNS resolvers answer SERVFAIL to every query; results may
      be incomplete`. The exit status is 1 when the outage budget was
      exceeded or a SERVFAIL outage persisted, else 0 (timeouts alone do
      not change it). `-u/--unregistered` leaves out `NotScanned` rows
      (never looked up, so not known to be unregistered). Hidden flags:
      `--strict-parity` (health handling off); `--dns-status` (print
      `dns_status`; `json` and `csv` only, the other formats ignore it;
      refused with `--strict-parity` as a usage error, exit 2);
      `--dns-outage-budget SECONDS` (finite, not negative; default 60).
    - **Parity.** With healthy DNS, rows and output are byte-identical to
      upstream, including bursts of dead candidate domains, which stay
      `Timeout` exactly as upstream leaves them. `strict_parity` sends no
      probes and changes nothing; its report counts only timeouts. The
      warm DNS retry (deviation 26) belongs to this layer: it retries
      only timeouts, so healthy, fast DNS is unaffected, and it is off
      with `strict_parity` too.
    - **Cancel.** Rows that had finished but still awaited a verdict are
      kept and reported with what they found.
    - **Lost lookups follow run order and cache state, not the tool**
      (Plan 4 fix-plan Task 10). In the Plan 4 parity campaign two
      registered rows were missing only from the port's full runs
      (worknet.com, micreosoft.com). The port always ran first (its
      `rs.json` predates `up.json` in all 8 domain directories); when
      upstream ran first, upstream lost worknet.com. A `dig` probe of
      worknet.com took 4845 ms on a cold cache and 75 ms warm, and timed
      out on the other resolver: whichever tool asks first pays the
      recursion. The warm retry (deviation 26) now recovers such rows by
      default. Comparisons should alternate which tool runs first, or
      run a DNS warm-up pass, and wall times need interleaved repeats:
      resolver variance alone is about 2x between runs.

21. **SSRF guard.** Like deviation 17, it also stops the scanner
    reporting its own host's services as the candidate's.
    - **Why.** A candidate's A and MX records are attacker-controlled and
      can point at loopback, private or metadata addresses. So are WHOIS
      replies, whose `refer:` lines name the next server to ask.
    - **What it covers.** The HTTP banner, SMTP banner and mxcheck
      connections, and every WHOIS connection, including the referral
      servers named by `refer:` lines (ruling R11); in Plan 3, the
      candidates' page fetches and Chrome's candidate renders too. The
      target address is checked after resolution and before connecting.
    - **Page fetches.** Every hop of a candidate's fetch (each redirect and
      each meta refresh) resolves the host through the system resolver
      and drops non-public addresses. It then connects only to a remaining
      address, trying them in getaddrinfo order as
      `socket.create_connection` does. When none remain, the hop fails like
      a refused connection (`<urlopen error [Errno 61] Connection
      refused>`, with the platform's errno text).
    - **Chrome.** Unless `allow_private_targets` is set, Chrome renders
      candidates through the in-process guard proxy. It is launched with
      `--proxy-server=http://127.0.0.1:<port>`,
      `--proxy-bypass-list=<-loopback>` and
      `--force-webrtc-ip-handling-policy=disable_non_proxied_udp`, and the
      guard applies the same check to every connection. Test hooks
      (`connect_map`, `resolve_map`) are honoured by the guard, so tests
      always go through it.
      - **Requests.** It handles `CONNECT host:port` (a tunnel) and
        absolute-form requests (`GET http://host/path`), each request on a
        kept-alive client connection parsed, routed and checked on its
        own. Absolute-form requests are forwarded in origin form, with the
        `Proxy-*` and hop-by-hop headers dropped, `Host` taken from the
        URL and `Connection: close` towards the target.
      - **Routing.** When the user's proxy settings have an entry for the
        scheme (`https` for `CONNECT`, `http` for absolute-form), the
        request is chained to that proxy (`CONNECT` through it, or
        absolute-form to it). The proxy URL's credentials are never sent
        (Plan 3 ruling R11; deviation 23). Upstream's `--proxy-server` gives
        Chrome no bypass list, so the guard applies none. Only `http` proxies (or a
        proxy URL without a scheme) chain, and the guard refuses a request
        whose entry has another scheme (`https://`, `socks5://`). A
        `socks` entry, which Chromium uses as the fallback for every
        scheme, or any entry (the `no` bypass list aside) whose proxy URL
        has a scheme other than `http`, means the guard is not used at all
        for that scan (Plan 3 rulings R7, R7b: Chrome gets upstream's
        `--proxy-server` string unchanged). An entry the guard cannot
        parse keeps the guard, which refuses it: those renders fail
        closed. Otherwise the host
        is resolved, non-public addresses are dropped, and the rest are
        tried in order.
      - **Refusals.** `CONNECT` is answered with `502` (Chrome:
        `net::ERR_TUNNEL_CONNECTION_FAILED`); an absolute-form request
        gets its client connection closed with no response (Chrome: a
        navigation error such as `net::ERR_EMPTY_RESPONSE`). Neither
        renders a page, so the row gets no `phash`.
      - **Refusals behind an HTTPS upgrade** (Plan 4 fix-plan Tasks 1
        and 10). Chrome 158's HTTPS-Upgrades turns `http://name/` into
        `https://name/` and first sends `CONNECT name:443`. When the
        guard refuses that (a private address, a name that does not
        resolve), Chrome ends the navigation with
        `net::ERR_BLOCKED_BY_CLIENT`, commits a blank error document and
        never tries the `http` fallback, exactly as when a public
        target's HTTPS fails, which chromedriver renders. No reply shape
        of the guard changes this (measured: close, RST, 400, 403, 407,
        502 and 503). So the guard says why: it records each `CONNECT`
        and absolute-form request in a refusal log on arrival (the host
        normalised by `host_key`, shared with the browser: WHATWG/UTS46
        parsing, lower case, one trailing dot, brackets, port and
        userinfo dropped) and marks it refused or cleared before it
        answers. A request is cleared once resolution and the
        private-address check pass (a later connect failure is the
        target's own); an authority that does not parse, or one with no
        route, is refused as `*` (any host). The browser renders
        `ERR_BLOCKED_BY_CLIENT` only when the log shows, since the
        navigation started, no refusal and no `*` for the URL's host
        and for the host of the URL the error document shows (the last
        redirect hop); a request still undecided is waited for up to the
        page-load deadline and fails then. The log is bounded by time
        (entries older than the oldest active navigation minus the
        page-load timeout are pruned) with a hard cap of 4096: at the
        cap it is marked saturated and every check fails until it
        drains, so nothing is evicted silently. Any doubt fails closed,
        which is the earlier behaviour (deviation 23).
      - **Replies that are not HTTP** (follow-up 2). A reply in which
        Chrome would find no status line (no `http`, in any case,
        starting in its first 5 bytes, once 8 bytes are in or the target
        has closed) is relayed verbatim up to the target's close, and the
        client connection is then closed: Chrome reads it as without the
        guard (see deviation 23). A target that closes without a byte is
        refused as before. A reply that has `http` there but no status
        line the guard parses (`HTTP/1.x DDD` exactly, at the start) is
        also closed without a response, where Chrome reads some of those
        leniently (leading junk, lower-case `http/1.1`, a missing code):
        such a target fails in the port and may render under upstream.
      - **Bounds.** At most `min(256, max(16, soft RLIMIT_NOFILE / 8))`
        concurrent client connections (more wait; 32 under macOS's
        default limit of 256, 128 under Linux's 1024). Each holds two
        descriptors (client and target socket, never duplicated), so with
        a soft limit of 128 or more the guard uses at most a quarter of
        it (below 128 the floor of 16 connections, 32 descriptors, is
        more). It reads the limit at start and never changes it (it is
        process-wide). The cap is per guard: each scan call that renders
        starts its own, so concurrent scans in one process add up. A request head of at most 64 KiB (a response head: 256 KiB, as
        Chrome's own limit), a connect timeout of
        `WEBDRIVER_PAGELOAD_TIMEOUT` (Chrome would wait that long), and
        idle connections closed after 60 s, or after 1 s while the cap is
        reached (final review M2: Chrome pools idle kept-alive and tunnel
        connections, so a new one would wait past the page-load timeout;
        a target silent for over 1 s at the cap loses its connection
        too). Each scan call owns its guard;
        it stops, closing every connection, when the call ends.
    - **Refused IPv4.** Unspecified and "this network" 0/8, loopback
      127/8, RFC 1918 (10/8, 172.16/12, 192.168/16), CGNAT 100.64/10,
      link-local 169.254/16 (including 169.254.169.254), IETF protocol
      assignments 192.0.0/24, documentation (192.0.2/24, 198.51.100/24,
      203.0.113/24), 6to4 relay anycast 192.88.99/24, benchmarking
      198.18/15, multicast 224/4, reserved 240/4 and broadcast.
    - **Refused IPv6.** `::`, `::1`, link-local fe80::/10, site-local
      fec0::/10, unique-local fc00::/7, multicast ff00::/8, discard-only
      100::/64, Teredo 2001::/32, documentation 2001:db8::/32, and the
      IPv4-mapped, IPv4-compatible, NAT64 (64:ff9b::/96) and 6to4
      (2002::/16) forms of a refused IPv4 address.
    - **Outcome.** A refused connection behaves like an unreachable host:
      the banner or `mx_spy` field is left absent, and a WHOIS lookup
      fails as on a connection error (the error goes to `on_debug`).
    - **Opt-out.** `ScanOptions::allow_private_targets` (hidden CLI flag
      `--allow-private-targets`) lifts it for banners, mxcheck, WHOIS,
      page fetches and Chrome (which then gets upstream's
      `--proxy-server`, if any, and no guard). It is independent of
      `--strict-parity`, which does not re-enable private targets.
    - **Not covered.**
      - DNS resolvers, which are user-configured.
      - The reference pages (`url`, `--lsh-url`, `--phash-url`), their
        redirects and their subresources: internal sites must keep
        working.
      - Requests sent through a user-configured proxy (`*_proxy` or the
        macOS system setting), which that proxy resolves. The proxy's own
        address is not checked either.
    - **Known limitation.** While a pHash scan runs, the guard is an
      unauthenticated proxy on 127.0.0.1 that other local users could use.
      With no upstream proxy it reaches only public addresses, never
      private ones. With one, it reaches whatever that proxy reaches,
      private networks included, but unauthenticated: it never sends the
      user's proxy credentials (Plan 3 ruling R11).
    - **Addresses tried.** Banner, SMTP and WHOIS connections follow
      upstream's `AF_INET` `connect`: only the first IPv4 address the
      system resolver returns is tried. Page fetches follow
      `create_connection`: every address (IPv4 and IPv6), in order.
    - **Tests.** `TestHooks::resolve_map` stands in for the system
      resolver and the guard still applies to its addresses;
      `TestHooks::connect_map` entries bypass the guard, as in Plan 2.
      Both route page fetches and the guard proxy, so they cover Chrome
      too.

22. **Page fetch differences** (Plan 3: LSH's `UrlOpener`).
    - **TLS:** TLS 1.2+ only (rustls). The reference (`verify=True`) is
      checked against the Mozilla roots (`webpki-roots`); candidates skip
      verification, as `_create_unverified_context` does (the handshake
      signatures are still checked, as OpenSSL checks them). TLS error
      text is rustls's, inside urllib's `<urlopen error ...>` wrapper
      (`<urlopen error invalid peer certificate: UnknownIssuer>` where
      Python says `[SSL: CERTIFICATE_VERIFY_FAILED] ...`); a TLS handshake
      that times out says `timed out`.
    - **Size caps** (deviation 4): the body is capped at 16 MiB as read
      and at 16 MiB after gzip decompression. Over either cap the fetch
      fails with `response too large`.
    - **Absurd numbers saturate:** a `Content-Length`, chunk size or port
      too large for a 64-bit (chunk sizes: 128-bit) integer is clamped
      instead of raising Python's `OverflowError` or `MemoryError`, so
      such a response fails on the size cap or as `IncompleteRead(...)`
      with the clamped count.
    - **Time ceiling:** each hop has a wall-clock ceiling of 4 ×
      `http_timeout` (deviation 4), connect, TLS and body included; past it
      the hop fails with `timed out` (`<urlopen error timed out>` while
      connecting). Each socket operation still has `http_timeout`, as
      Python's socket timeout.
    - **Non-ASCII hosts** in a redirect or meta refresh fail with
      `<urlopen error non-ASCII host not supported>`. Upstream resolves
      them with the stdlib's IDNA 2003 codec and sends `Host` as latin-1.
      Candidate URLs are always ASCII (punycode), so only third-party
      redirects are affected.
    - **Proxies:** one proxy per hop, the one `ProxyHandler` picks for the
      URL. An `http` URL whose proxy URL is `https://` goes to that proxy
      over TLS, as upstream; upstream's handler would then also look up
      an `https` proxy for the proxy itself, which the port does not.
    - **Proxy credentials stay with the proxy** (Plan 3 ruling R9). CPython's
      `ProxyHandler` adds `Proxy-authorization` to the request itself, so
      `HTTPRedirectHandler` copies it to the redirected request, which
      sends it even when that request bypasses the proxy (`no_proxy`): a
      candidate's server could redirect to a bypassed host and collect the
      user's proxy credentials. The port does not copy it; each hop that
      goes through a proxy gets it from its own proxy step. Only that
      header differs, never page content.
    - **Proxy credentials never reach a text** (Plan 3 ruling R13). The
      `ValueError` for a proxy URL with no authority shows the URL with
      its credentials hidden (`proxy URL with no authority:
      'http:/proxy'` as upstream, but `'***'` for a value with an `@` in
      it), and the library's `Debug` output hides them the same way:
      from the start of the authority as `_parse_proxy` finds it to the
      last `@` after it.
    - **`ftp:`** redirects fail with `<urlopen error ftp not supported>`.
      Upstream's `FTPHandler` (or an `ftp` proxy) would fetch them. Meta
      refreshes are `http(s)` only, by upstream's pattern.
    - **Gzip errors** are zlib's (flate2 on its zlib-rs backend, a port of
      zlib): `Error -3 while decompressing data: <zlib's message>`, and
      `gzip.decompress`'s own `EOFError` and `BadGzipFile` texts. Python
      on macOS links Apple's libz, whose fast inflate path reports an
      invalid literal/length or distance code as `invalid
      literal/length/distance code`; stock zlib, and the port, name the
      one that failed (`invalid literal/length code`, `invalid distance
      code`). Past the 16 MiB output cap the fetch fails with `response
      too large` even where Python would go on to a gzip error.
    - **TLS fingerprint** (Plan 4 fix-plan Task 12; parity report U3).
      The request bytes are urllib's, but the TLS handshake is rustls's,
      not OpenSSL's, so a server that fingerprints TLS clients can answer
      the two differently. Measured: gitxub.com redirects to
      wordpress.com, which answered upstream's urllib 403 on every try
      and the port (and curl) 200, so the port has `ssdeep` 0 where
      upstream has none.
    - Everything else matches urllib byte for byte: request bytes,
      header casing and order, `Connection: close`, `Host`, proxy
      absolute-form and `CONNECT`, the server's own reason phrase in
      `HTTP Error <code>: <reason>`, `HTTPRedirectHandler` (301, 302,
      303, 307 and 308; `Location` before `URI`; the redirect URL
      quoted and joined as CPython does; `max_repeats` 4 and
      `max_redirections` 10 with its infinite-loop text; the
      not-allowed-scheme text; the redirect body read before following,
      an error's body never read; the proxy URL parsed before the bypass
      check), and raw `http.client` errors
      (`Remote end closed connection without response`, `timed out`,
      `IncompleteRead(...)`, a bad status line, `InvalidURL` texts).
      `[Errno N] <strerror>` and getaddrinfo text come from the platform's
      `strerror`/`gai_strerror`, as Python's do.

23. **Browser differences** (Plan 3: pHash's `HeadlessBrowser`; Tasks
    7-9).
    - **Script redirects** (Plan 3 ruling R18, extended to navigations
      started right after load). `get` follows script and meta-refresh
      redirects like chromedriver's `normal` strategy:
      - a new document committed in the navigated frame after
        `Page.navigate` (its lifecycle `init` with a new loader id)
        becomes the loader whose `load` is awaited;
      - after that load, a settle check lets one round of the page's task
        queue run (`setTimeout(0)` awaited, at most 1 s); a navigation of
        the frame announced by then (a 0 ms timer redirect, or a meta
        refresh after 0 s, which Chrome may start only after the load)
        is waited for up to its commit, and `get` returns there with the
        new document still loading, with no further settle check (Plan 4
        fix-plan Task 3); one that never commits (a 204) ends when its
        loading stops;
      - at most 8 navigations are followed; after that the last
        document's load ends the wait, within the page-load timeout.

      Events of other loaders (iframes, or a previous navigation's late
      events) never end the wait. A redirect scheduled for later (a meta
      refresh after 1 s, a 300 ms timer) is not followed; neither does
      chromedriver 158 follow those (measured with it: 1 s and 3 s
      refreshes and a 300 ms timer not followed). A navigation started
      synchronously in `onload` is announced before the `load` lifecycle
      event, so it is a redirect during load and its document's load is
      awaited, as under chromedriver (measured on loopback, page B held by
      a 500 ms image: `complete` 6 of 6 for `location.href` and
      `location.replace`). One announced after the load ends at its
      commit, as chromedriver 158's `get` returns there (measured: B
      `interactive` 6 of 6 for a 0 ms timer, 5 of 6 for a 0 s meta
      refresh; 14 of 16 in the review's busy-`onload` timer run); the
      earlier "followed" measurement held only for B pages without slow
      subresources. Where B itself redirects from its head, chromedriver
      waits for that third document's load, while the port returns at
      B's commit and the screenshot follows the navigation through R19's
      retry. chromedriver 158 itself is racy here, so the port's rule
      (followed until the new document commits) is its most frequent
      outcome, not a fixed one: in the Plan 4 campaign
      (`gaps/screenshot-timing/NOTES.md`) chromedriver waited for B's
      load in 0 of 5 runs on www.neat.com (a script navigation 14 ms
      after the 404 page's load; upstream scores workneat.com 95), in 5
      of 10 for a 0 ms timer and 3 of 8 for a 0 s meta refresh on
      loopback, and in 2 of 16 with a slow subresource on B. HTTP
      redirects are the same
      navigation and are followed. A screenshot whose capture is lost to
      a navigation (Chrome never answers it) is sent again within
      R19's 2 s bound.
    - **Protocol.** Chrome is driven over the DevTools protocol through a
      pipe (`--remote-debugging-pipe`, fds 3 and 4), not through
      chromedriver. It gets:
      - upstream's `WEBDRIVER_ARGUMENTS`, in upstream's order;
      - the switches chromedriver adds, recorded from the pinned selenium
        (4.54.0, chromedriver 158) by `tools/reference/chrome_switches.py`
        into `tests/golden/phash/chromedriver_command_line.json`, without
        `enable-automation` (upstream's `excludeSwitches`),
        `remote-debugging-port` and chromedriver's `user-data-dir`. They
        follow upstream's arguments; chromedriver's merged
        `--disable-features=IgnoreDuplicateNavs,Prewarm,TranslateUI` comes
        after upstream's `--disable-features=TranslateUI`, and Chrome uses
        the last;
      - its own profile directory (mode 0700, a random name under the
        temporary directory, removed when the browser ends), whose
        preferences keep downloads in it (below), and whose `tmp` is
        Chrome's temporary directory (`TMPDIR`, `TMP`, `TEMP`,
        `MAC_CHROMIUM_TMPDIR`): the process-singleton directory a killed
        Chrome leaves (`com.google.Chrome.*`, `org.chromium.Chromium.*`)
        goes with the profile instead of piling up in the system
        temporary directory. On Linux Chrome exits at startup when its
        singleton socket path (`<tmp>/org.chromium.Chromium.XXXXXX/SingletonSocket`)
        exceeds a Unix socket path's 107 bytes, so with a temporary
        directory longer than 25 bytes (the profile path being
        longer) Chrome's temporary directory is instead a second private
        directory, `/tmp/dnstwist-chrome-<16 random hex>` (made with
        `mkdir` and mode 0700, removed with the profile). It is used only
        when no other user could replace it: `/tmp` belongs to root or
        the user, and is sticky or writable by its owner alone. Otherwise
        Chrome keeps the system temporary directory and leaves its
        singleton directory there. Chrome on macOS binds longer paths and
        never needs it;
      - no automation extension (upstream's `useAutomationExtension:
        False`);
      - the user agent override (L478-480) and the page-load timeout.

      The page is the tab Chrome opens for `about:blank`: with
      `--incognito` it is in the off-the-record context, as chromedriver's
      tab is (a `Target.createTarget` tab would not be). chromedriver
      starts that tab at `data:,`, the port at `about:blank`: both are
      blank and every screenshot follows a navigation, so this has no
      effect on the pHash. Chrome's own
      command-line report (`Browser.getBrowserCommandLine`) needs
      `--enable-automation`, so the recording and the tests read
      `chrome://version` instead.
    - **Downloads stay in the profile** (follow-up 1). A candidate page
      can start a download (an attachment: `ERR_ABORTED`, rendered as
      below). Headless Chrome 158 cancels it, but first writes the bytes
      it has received into a temporary file
      (`.com.google.Chrome.XXXXXX`, `.org.chromium.Chromium.XXXXXX`) in
      the download directory, the user's `~/Downloads` by default; under
      upstream that file lands there too. The port's profile carries a
      `Default/Preferences` setting `download.default_directory` (and
      `savefile.default_directory`) to `<profile>/Downloads`, and
      `download_restrictions` to 3 (block all downloads); the
      off-the-record context shares it, so whatever a page downloads
      stays in the profile and is removed with it. DevTools'
      `setDownloadBehavior` was measured and rejected (Chrome 158, macOS
      and Linux): `Browser.setDownloadBehavior` without a
      `browserContextId` sets only the default context (the tab's download
      still receives its bytes), and the off-the-record context is unknown
      to it by id (`Failed to find browser context`); the page-level
      `Page.setDownloadBehavior {behavior: "deny"}` does cover the tab, but
      Chrome then creates the temporary file in `~/Downloads` whatever the
      preference says and can write bytes to it before the denial lands.
      The row is rendered as before: `get` returns at once and the
      screenshot is of the page shown (`tests/browser.rs`
      `downloads_stay_in_the_profile`, which watches `~/Downloads` during
      the download and fails without the preference).
    - **Discovery.** Chrome is found at `ScanOptions::chrome_path` (hidden
      CLI flag `--chrome PATH`; a path that is not an executable file is an
      error, `Chrome not found at <path> (not an executable file)`), else
      at the standard install locations
      (`Google Chrome.app`, then `Chromium.app`, under `/Applications` and
      `~/Applications` on macOS; `google-chrome`, `google-chrome-stable`,
      `chromium`, `chromium-browser` on `PATH` elsewhere, skipping empty
      and relative `PATH` entries). It is never
      downloaded. Upstream's Selenium Manager would download Chrome for
      Testing.
    - **Process.** Each Chrome runs in its own process group with null
      stdio. Ending a browser kills the whole group and reaps it; a
      cancelled scan kills its browsers at once instead of closing them.
    - **Lazy launch.** Each worker launches its browser the first time a
      row needs it, not when the worker starts. The output is the same and
      no browser sits idle.
    - **Failures.**
      - A failed launch, or a browser that crashed, is retried on the next
        row.
      - After 3 failed launches the worker scans its remaining rows
        without pHash.
      - Upstream's worker thread dies instead, leaving its rows to the
        others.
      - A browser whose row panicked is thrown away, and so is one whose
        page target or session went away (detached or destroyed).
      - A renderer crash reported before a navigation starts belongs to
        the earlier page: the navigation runs in a new renderer and the
        row is rendered (final review M4).
    - **Navigation errors that still render** (final review M1; Plan 4
      fix-plan Tasks 1 and 10). chromedriver 158's `get()` raises only
      for net error codes -100 to -199 (connection and SSL errors, such
      as `ERR_CONNECTION_REFUSED`, `ERR_CONNECTION_RESET`,
      `ERR_TUNNEL_CONNECTION_FAILED`; 23 codes measured) and renders
      every other code: Chrome's error document, or a blank one, is
      screenshotted and scored. Measured with upstream's `HeadlessBrowser`
      on 127.0.0.1 pages (`gaps/chrome-errors/upstream_matrix.py` in the
      Plan 4 campaign scratch; re-run it whenever the pinned chromedriver
      changes, and copy it into `tools/` if it is to be kept). The port
      matches `errorText` by name against three lists; any other text,
      known or new, fails the row (closed), so a Chrome that changes its
      codes loses rows rather than rendering refusals:
      - **Rendered like a page:** `ERR_HTTP_RESPONSE_CODE_FAILURE` (an
        error status with an empty body), `ERR_INVALID_HTTP_RESPONSE`
        (follow-up 2), `ERR_TOO_MANY_REDIRECTS`, `ERR_UNSAFE_REDIRECT`
        (a redirect to `chrome://`), `ERR_INVALID_REDIRECT` (a
        `Location` that does not parse),
        `ERR_RESPONSE_HEADERS_MULTIPLE_LOCATION`,
        `ERR_RESPONSE_HEADERS_MULTIPLE_CONTENT_LENGTH` and
        `ERR_UNSAFE_PORT`. Each needs response bytes from a target the
        guard let through, or comes from inside Chrome, so no guard
        refusal can cause one. The error document's load is awaited as
        any page's, then the screenshot is taken; `tools/phash_compare.py`
        checks the HTTP-class pages give upstream's hashes. The guard
        relays a reply
        that is not HTTP verbatim (below), so Chrome classifies it as it
        would without the guard: `ERR_INVALID_HTTP_RESPONSE` on a port
        other than the scheme's default, an HTTP/0.9 body (rendered, no
        `errorText`) on port 80, both as under upstream. A guard refusal
        never produces `ERR_INVALID_HTTP_RESPONSE`: it sends no byte
        (absolute form) or a well-formed `502` (`CONNECT`);
      - **`ERR_BLOCKED_BY_CLIENT`** (Chrome's HTTPS upgrade of an `http`
        URL failed; a blank error document is committed, upstream scores
        it: 0, or the constant blank-against-reference score such as 46
        or 57). Rendered like a page by an unguarded browser (the
        reference, the probe, `allow_private_targets`), as under
        chromedriver. Through the guard a refused upgrade ends the same
        way, so it renders only when the guard's refusal log clears the
        URL's host and the shown URL's host (deviation 21, "Refusals
        behind an HTTPS upgrade"); otherwise the row fails as before.
        `ERR_TIMED_OUT` is not in this list: it was never measured to
        render.
      - `ERR_ABORTED`: no document is committed, so `get` returns at
        once (no load to wait for) and the screenshot is of what is
        shown, as under upstream, whose per-thread browser keeps the
        previous row's page;
      - a rendered error document is recorded
        (`Browser::last_error_page`); a pHash reference that renders one
        continues, as upstream does, with the debug line `reference
        rendered Chrome's error page: <errorText>; scores compare against
        it` (fix-plan Task 2);
      - `ERR_TUNNEL_CONNECTION_FAILED` raises under chromedriver (an
        earlier version of this text said it rendered; it does not) and
        fails in the port, as does every -1xx code.
        `ERR_EMPTY_RESPONSE` is how the guard's refusals of plain `http`
        reach Chrome, so it still fails, and stays a documented gap: a
        target that really sends an empty response gets no `phash` in
        the port, where upstream scores Chrome's error page (rendering
        it through a positive "closed clean" mark from the guard is
        deferred). `tools/phash_compare.py`'s `/empty` page shows this
        difference; its other pages (`/nonhttp` and the HTTP-class pages
        included) match upstream.
      - **Nondeterministic rows on the upgrade path.** In the port's
        guarded live runs 3 rows ended in `ERR_TIMED_OUT` and 2 in
        `ERR_SSL_UNRECOGNIZED_NAME_ALERT` (both fail) where upstream
        rendered `ERR_BLOCKED_BY_CLIENT`'s blank page. Neither could be
        reproduced: on re-runs both tools give `ERR_BLOCKED_BY_CLIENT`
        for them. Such rows remain a nondeterministic difference.
    - **Error text** is the DevTools error (`net::ERR_CONNECTION_REFUSED`,
      `page load timed out after 12.0 s`), not selenium's `Message: ...`
      with a stack trace.
    - **Screenshots of rows that end `NotScanned`** (deviation 20) are
      deleted.
    - **Screenshot after a process swap.** Right after a navigation that
      moved the page into another renderer process (one after Chrome's
      error page, say), `Page.captureScreenshot` can answer `Not attached
      to an active page` for a moment although the page's `load` fired.
      The screenshot is then retried every 50 ms for up to 2 s.
    - **Debug lines.** A row's failures reach `on_debug` as
      `<domain> pHash: <error>` (a failed launch: `<domain> pHash: unable
      to start Chrome: <error>`), `<domain> screenshot: <path>: <error>`
      and `<domain> LSH: <error>`; upstream's `_debug(e)` prints the
      exception alone.
    - **Proxy credentials.** Through the guard proxy (deviation 21), a
      proxy URL's userinfo (`http://user:pass@proxy`) is never sent: the
      guard is an unauthenticated local listener and must not lend the
      user's proxy identity to other local users (Plan 3 ruling R11). A proxy
      that requires authentication answers `407`: relayed for plain
      `http`, a `502` for a `CONNECT` tunnel. Either way the page does not
      render and the row gets no `phash`. Upstream's Chrome does not use
      `--proxy-server` userinfo either.
    - **Ctrl-C during the browser probe.** Upstream installs its
      SIGINT/SIGTERM handler after validation, so a Ctrl-C during the
      `--phash` browser probe ends it with a Python traceback (what
      becomes of chromedriver's Chrome then is up to selenium's cleanup;
      not measured). The CLI installs its handler before
      the probe when `--phash` is given: it prints `KeyboardInterrupt`,
      kills the probe's Chrome and dies by SIGINT, as it does later in
      the run.
    - **pHash on fading pages is a race in both tools** (Plan 4 fix-plan
      Task 11; parity report U2). A page that fades in at load (CSS
      `opacity` transitions or animations) is captured at whatever point
      of the fade Chrome's frame timing gives, by upstream as by the
      port: the capture point is the same (`Page.captureScreenshot` at
      load + 9 ms under chromedriver, + 10 ms in the port, medians of 60
      rows each; the captured frame at load + 36-52 ms in both on a local
      clock page, alone and with 8 browsers). On the microsoft.com en-gb
      rows (about 90 web components with 300 ms transitions) the mean
      absolute pHash difference between two runs is 33.2 for upstream
      against upstream, 30.9 for the port against the port and 45.4 for
      upstream against the port. The port lands in the late mode (the
      fades not yet ended, scores 0-27) more often under `-t 8`: 60-71 %
      of rows low against upstream's 23-34 %. That excess is unexplained;
      ruled out: the guard proxy, page focus, `Target.activateTarget` and
      chromedriver's Runtime, Log and autoAttach domains. Evidence:
      `gaps/screenshot-timing/NOTES.md` (Plan 4 campaign scratch).
    - **Animation settle wait** (opt-in; Plan 4 Task A5, user decision
      U-D3; `ScanOptions::phash_settle_animations`, hidden CLI flag
      `--phash-settle`, exact match). Off by default: the capture point
      stays chromedriver's. With it, every pHash render (the reference's
      and each row's) calls `Browser::settle_animations` between `get`
      and the screenshot:
      - one `Page.createIsolatedWorld` for the main frame and one
        `Runtime.evaluate` (`awaitPromise`) in it, so the page's own
        `getAnimations`, `Promise`, timers and `requestAnimationFrame`
        are not used;
      - the script, within a 1.5 s page timer, waits while a running
        animation (CSS animation or transition, Web Animation) with a
        finite end can end before that timer, until the last such end,
        and looks again; then two animation frames. Infinite animations
        and ones ending later are not waited for;
      - both commands share a 2 s DevTools deadline. A page that does not
        answer (a busy main thread), a script error or a navigation of
        the page ends the wait without an error and the screenshot is
        taken; a cancel ends it at once (`cancelled`), and a crashed or
        detached page fails it as for `get`.

      Cost (Chrome 158, macOS, loopback): about 30 ms on a static page or
      one with only infinite animations, the fade's length plus about
      40 ms on a fading page, at most 2 s on a busy page. A fade the race
      above samples at a random point is then captured at its end, so
      two runs give the same pHash; the score can differ from upstream's,
      which samples the race. `--strict-parity` does not change it (the
      user picks). Tests: `tests/browser.rs`
      `settle_animations_waits_for_a_fade` (static, 300 ms fade,
      infinite, 10 s, hostile page-world overrides, busy main thread) and
      `settle_animations_cancels_within_200ms`; `tests/scan_page.rs`
      `phash_settle_reference_is_the_end_state` and
      `phash_settle_rows_score_the_end_state` (a 1 s crossfade: settled
      twice, the end state's pHash; without the option, a mid-fade one).

24. **`using proxy:` line** (Plan 3, Task 10). Upstream prints
    `' '.join(set(proxies.values()))`, whose order changes between runs
    (string hashing is randomised). The port prints the distinct values
    in first-seen order (`getproxies()` order).

25. **Default public resolvers** (Plan 4, Task P5; user decision U-D1).
    Without `--nameservers`, the scan queries Cloudflare and Google:
    `1.1.1.1`, `1.0.0.1`, `8.8.8.8`, `8.8.4.4`, then
    `2606:4700:4700::1111`, `2606:4700:4700::1001`,
    `2001:4860:4860::8888` and `2001:4860:4860::8844` when the host has a
    usable IPv6 route. Upstream reads `/etc/resolv.conf`.
    - **Why.** The resolver the Plan 4 parity campaign ran on (an ISP
      resolver with a "WebSafe" filter) answered 12-23 % of the
      registered rows with a block page in place of the real records, so
      their DNS fields, banners, mxcheck, pHash and LSH described the
      filter, not the lookalike.
    - **IPv6 rule.** Once per scanner (`Scanner::new`), a UDP socket bound
      to `[::]:0` is `connect`ed to `[2606:4700:4700::1111]:53`. That sends
      nothing; the kernel only picks a route and a source address. The
      IPv6 addresses are added when it succeeds and the source is global
      unicast: not unspecified, loopback, link-local, site-local,
      unique-local (`fc00::/7`), IPv4-mapped, documentation or multicast,
      nor a tunnel address (6to4 `2002::/16` or Teredo `2001::/32`).
      A route that exists but drops packets is not caught here; the
      health layer (deviation 20) then sees timeouts, probes those four
      resolvers, marks them down and leaves them out. Until then a lookup
      that draws one of them loses a 2.5 s attempt, and one that draws
      two in a row times out; its row is scanned again once, as for any
      resolver whose probe failed.
    - **Overrides.** `--nameservers LIST` and `Resolvers::Custom` as
      before; `--nameservers system` and `Resolvers::System` read
      `/etc/resolv.conf` as upstream does (deviation 18 then applies).
      `system` is a keyword only on its own: in a list, or in another
      case, it is an invalid nameserver (exit 2), as is any other name.
      `--nameservers ''` is "not given", as upstream treats it, so it
      means the public resolvers. The library field is
      `ScanOptions::resolvers` (`Resolvers::{Public, System, Custom}`,
      non-exhaustive; default `Public`); it replaces the earlier
      `ScanOptions::nameservers`.
    - **`--strict-parity`** does not switch back to the system resolvers
      (user decision); pass `--nameservers system` for upstream's.
      `tools/live_compare.py` does so for the Rust run when no
      `--nameservers` is given.
    - **Health layer and warm retry.** Deviations 20 and 26 work on the
      public list as on any other: probes go to each of the 4 or 8
      resolvers, "all down" needs all of them down, and the recursion
      check's random name reaches the registry servers through them. The
      warm retry (deviation 26) draws a fresh rotate shuffle, so it may
      ask a different provider than the first resolution did, whose cache
      is cold; it still helps when that provider's own recursion
      finishes in time.
    - **Not changed.** Only the DNS fields come from these resolvers.
      Banners, mxcheck, WHOIS, page fetches, Chrome and DoH URL hosts
      resolve through the system resolver, as before. `-f list` sends no
      DNS and is unchanged.
    - **Parity.** On an unfiltered system resolver, results match
      upstream's up to resolver differences (caches, anycast site,
      EDNS client subnet). On a filtering one, the port reports the real
      records where upstream reports the filter's. Strict comparison:
      `--strict-parity --nameservers system`.

26. **Warm DNS retry** (Plan 4, Task P4; user decision U-D2). Part of the
    health layer (deviation 20): on by default, off with
    `--strict-parity` and `ScanOptions::strict_parity`.
    - **Why.** A lame-delegated lookalike (measured: worknet.com) makes a
      recursive resolver work for about 4.8-4.9 s. dnspython gives up
      after 2.5 s per attempt and 5 s per resolution, across resolvers
      with separate caches, so whichever tool asks first loses the row,
      and the tool that asks second finds the answer cached. In the
      Plan 4 parity campaign the port always ran first; when upstream
      ran first, upstream lost worknet.com instead.
    - **Rule.** A resolution that ends in `LifetimeTimeout` is followed
      by exactly one more for the same name and type, unless the scan
      was cancelled. It goes through the same seam as the first: it
      waits while every resolver is down, leaves out down resolvers, and
      draws the normal rotate shuffle. If the retry gets any other
      result (an answer, NXDOMAIN, NoAnswer and so on), that result
      stands and the first resolution's verdict tags are dropped, so the
      row is final. If it ends in `LifetimeTimeout` or `NoNameservers`
      too, the row keeps the tags of both resolutions (a re-queue for a
      resolver that went down is never lost). Only lookups that failed
      twice count towards `ScanReport::timeouts` and the "had DNS
      timeouts" warning.
    - **Limits.** It is resolver-dependent: it helps only when the
      recursion finishes within about 7.5 s of the first attempt. Names
      that end in SERVFAIL after 5.2-19.3 s (measured: micreosoft.com)
      are not recovered. A candidate that never answers costs two
      lifetimes per lookup instead of one (its row is unchanged). At the
      start of a real resolver outage, lookups in flight cost 10 s
      instead of 5 s before the health layer marks the resolvers down;
      after that, a retry waits out the pause like any resolution, so a
      row caught by a short outage can end final instead of re-queued.
    - **Parity.** Results differ from upstream only in the port's
      favour: rows that upstream loses on a cold resolver cache. With
      `--strict-parity` there is no retry, and a row can be lost exactly
      as upstream loses it. No SSRF effect: the guard and the banner and
      page fetches resolve their targets on their own path.
27. **Opt-in fuzzers `tld-typo` and `brand-tld`** (Plan 4, Task A2; user
    decision U-D6; algorithm review items 1 and 4). Two fuzzer names
    upstream lacks, accepted by `--fuzzers` and `Fuzzer::generate`, listed
    in `OPT_IN_FUZZERS`.
    - **Default.** They run only when named. No `--fuzzers` (an empty
      selection) still runs exactly upstream's fuzzers, so default output
      is unchanged (tests/golden_optin_fuzzers.rs compares `-f list` for
      every reference domain with upstream's recorded output). The
      `--fuzzers` error text still lists only upstream's names, as
      upstream prints it; `ALL_FUZZERS` keeps upstream's list.
    - **`tld-typo`.** Edits the last suffix label with the existing edit
      functions (omission, transposition, keyboard replacement,
      bitsquatting, vowel swap, repetition, keyboard insertion: the set the
      review measured) and keeps an edit only when it is an ICANN TLD of
      the suffix list (single-label suffix) or makes an ICANN public suffix
      (multi-label suffix: `com.au` gives `com.ai`). An edit that makes
      the registrable name itself an ICANN public suffix is dropped:
      under a wildcard rule such as `*.er` nobody can register
      `example.er` (an exception, such as `!www.ck`, keeps its name).
      Membership comes from
      the PSL's ICANN section (`SuffixList::is_icann_tld`,
      `SuffixList::is_icann_suffix`, and `tld::is_icann_tld`/
      `is_icann_suffix` on the embedded list); a `--psl-file` without the
      section markers gives no rows. `.com` brands get `.bom`, `.cam`,
      `.cm`, `.co`, `.om`; `.org` and `.report` get none.
    - **`brand-tld`.** `label-suffix.{com,net,org}` and
      `labelsuffix.{net,org}`, with the suffix's dots turned into `-` or
      dropped, under the original subdomain. Kept separate from `various`
      so upstream's `various` rows do not change.
    - **Order.** Both run after `various`; a name another selected fuzzer
      also makes keeps that fuzzer's label (first wins, as everywhere).
    - **Parity.** None to keep: upstream rejects the names. With
      `--strict-parity` they still run when named. The golden rows come
      from `tools/reference/optin_fuzzers.py`, an oracle built on
      upstream's own edit methods.
28. **Homoglyph fast mode** (Plan 4, Task A3; user decision U-D4;
    algorithm review item 7). `--homoglyph-mode {normal,fast}`, the
    library's `HomoglyphMode` (`Options::homoglyph_mode`,
    `Fuzzer::set_homoglyph_mode`).
    - **Default.** `normal`: upstream's `_homoglyph`, unchanged. Default
      `-f list` output is upstream's byte for byte
      (tests/golden_homoglyph_fast.rs checks it with no flag and with
      `--homoglyph-mode normal`).
    - **`fast`.** Upstream substitutes glyphs over the label (first pass),
      then over every first-pass result (second pass). Fast keeps every
      first-pass result and a second-pass result only when it has at most
      one non-ASCII character. Glyph keys are all ASCII, so a substitution
      never removes a non-ASCII character; a first-pass result with two
      already is not expanded. About 76 % fewer homoglyph rows on the
      reference domains (github.com 2,293 to 531, microsoft.com 4,094 to
      812, dforensics.org 5,755 to 1,146).
    - **Cost.** It can miss registered domains: on the algorithm review's
      data, 7 of 489 registered rows, all microsoft lookalikes with two or
      more diacritics. The ASCII-only cut (lose 13) was rejected, as was a
      new fuzzer name (it would change the fuzzer column).
    - **CLI.** Matched exactly (no abbreviation), like the other port
      options. A bad value gets argparse's choices error: `argument
      --homoglyph-mode: invalid choice: 'x' (choose from normal, fast)`.
    - **Help deviation.** Unlike the other port options, it is listed in
      `--help`, last, as argparse would render `choices`:
      `--homoglyph-mode {normal,fast}` / `Homoglyph mode (default:
      normal); fast is quicker but can miss registered domains` (U-D4,
      algorithm review item 7). The entry is longer than the action
      column, so it sits on its own line and the help column does not
      move: removing the entry gives upstream's help byte for byte at
      every width (tests/golden_homoglyph_fast.rs). Strict parity: with
      `--strict-parity` anywhere in argv (exact match, as for every port
      option), `--help` prints upstream's help byte for byte. The golden
      help fixtures (`tests/golden/cli/help*.json`, `h*.json`) are
      compared against that upstream text. The warning is also in the
      README and the `HomoglyphMode::Fast` docs.
    - **Parity.** `--strict-parity` does not change it; the user picks.
      Rows are pinned against `tools/reference/homoglyph_fast.py`, upstream's
      `_homoglyph` with the cut, run through upstream's `generate`
      (count and SHA-256 per reference domain, for `--fuzzers homoglyph`
      and all fuzzers, in both modes).
29. **Wildcard probe** (Plan 4, Task A4; user decision U-D6; algorithm
    review item 5). Opt-in: `--wildcard-check` (hidden, exact match),
    `ScanOptions::wildcard_check`. Off by default; `--strict-parity` does
    not change it (the user picks).
    - **Rule.** A row is probed when its DNS answered (an NS, A, AAAA or
      MX answer; not `!ServFail`). Its parent is the domain without its
      first label (`com` for `githubg.com`, `eople.com` for
      `pentestp.eople.com`, `ph` for `github.ph`). The probe resolves
      `<16 random hex>.<parent> A` on the row's worker lane. It waits out
      a pause, leaves out down resolvers and gets the warm retry like any
      lookup, but the health layer never sees its attempts: a parent zone
      that does not answer must not make a working resolver Suspect or
      Down, nor its answers clear a streak. NOERROR (an answer, or
      NODATA: the name exists) gives `wildcard: true`; NXDOMAIN gives
      `false`; anything else leaves the field out (with a `DEBUG` line)
      and the parent is probed again for the next row under it, at most
      twice. The review's rule "the random sibling resolves" was chosen
      over exact A-set equality (it flaps on rotating parking pools) and
      NS checks (wildcard parents answer NS too).
    - **Cache.** One verdict per parent per scan call; rows under a parent
      wait for its first probe. A `.com`-only scan sends one probe.
    - **Rows.** Marked, never dropped or reordered; `wildcard` does not
      count for `is_registered`. The probe's verdict tags and timeouts are
      not the row's.
    - **Output.** `Permutation::wildcard: Option<bool>`, set only with the
      option. `Format::with_wildcard(true)` (the CLI with the flag) adds
      the JSON key `wildcard` (when set) and an always-present CSV column
      in sorted key order (`True`, `False` or empty); `cli` and `list`
      never show it. Without the flag the output is upstream's.
    - **Tests.** tests/scan_trust.rs against loopback fakes with wildcard
      zones (`*.<parent> TYPE` table keys).
30. **Resolver check** (Plan 4, Task A4; user decision U-D6; algorithm
    review item 6). Opt-in: `--resolver-check` (hidden, exact match),
    `ScanOptions::resolver_check` (the report gets
    `ScanReport::resolver_warnings`), and `Scanner::check_resolvers` for
    library callers.
    - **Rule.** Each configured resolver, on its own (a copy of the scan's
      resolver limited to it, upstream's timeout and lifetime), is asked
      `<16 random hex>.<origin suffix> A`, which must be NXDOMAIN, and
      `<TLD> NS` (the last label of the origin's suffix), which must
      answer. NOERROR for the random name is
      `ResolverProblem::AnswersMissingName` (with its A records: the
      block page), any other failure `MissingNameFailed`, and no NS answer
      `NoNs`. Up to 16 questions run at once, two per resolver, so the
      check takes at most one lifetime for the default resolvers and one
      more for every further eight.
    - **CLI.** Before the scan (after the banner on a terminal), one
      `warning: DNS resolver <ns>: <finding>` line per finding on stderr,
      then `warning: the DNS resolvers may filter or rewrite answers, so
      results may describe their block pages; use --nameservers with an
      unfiltered resolver`. Exit status and output are unchanged; `-f
      list` sends nothing.
    - **Limits.** It catches resolvers that rewrite NXDOMAIN (the 86-row
      filter of the Plan 4 campaign answered random names with its block
      page). A filter that answers only listed names, or answers NXDOMAIN
      or `0.0.0.0` for blocked ones, passes; no per-row rule is added
      (the measured "A TTL 0 and NS NODATA" rule fits only one ISP).
31. **DCT pHash and reference self-score** (Plan 4, Task S2; algorithm
    review items 9-11; evidence: `plan-4-evidence/s1-similarity-eval.md`).
    Opt-in; with neither option pHash is upstream's, bit for bit.
    - **`--phash-algo {ahash,dct}`** (exact match; listed in `--help`, as
      `--homoglyph-mode` is; upstream's help under `--strict-parity`),
      library `ScanOptions::phash_algorithm` (`PhashAlgorithm::Ahash` by
      default). `dct` is Python imagehash 4.3.2's `phash(image, 8)`:
      Pillow's `convert('L')` and LANCZOS 32x32 (the same port as the
      aHash), scipy's unnormalised DCT-II down the columns then along the
      rows, the top-left 8x8, a bit per coefficient above their median.
      The port sums the DCT directly (no FFT); on 1,209 non-blank scanner
      captures and S1 renders it equals imagehash bit for bit, and the
      golden test (`tests/golden/phash/dct.json`,
      `tools/reference/phash_dct.py`) pins 207 synthetic images.
      The score is upstream's `__sub__` formula on the 64 bits. The
      reference is hashed with the option, each row with the reference's
      algorithm.
    - **Blank guard.** Every hash records whether its image is blank:
      the 32x32 LANCZOS greyscale image's population standard deviation
      is below 3 (`PHash::is_blank`; integer arithmetic). On all 2,226
      captures and renders this agrees with S1's measure (128x64
      bilinear). A blank image's DCT coefficients are floating-point
      noise (S1: 401 of 401 blank captures differ between
      implementations), so `PHash::score_checked` gives no score when
      either DCT hash is blank: the row has no `phash`, with the debug
      line `<domain> pHash: blank page, no DCT score`; a blank reference
      gives `reference is blank; DCT scores are off` once and no row a
      score. A synthetic image whose DCT has a coefficient exactly on the
      median (a 9x9 checkerboard) has implementation-dependent bits too;
      no screenshot was seen to have one, so it is not guarded, and the
      golden file records no bits for those 8 images. Upstream's hash is
      never guarded.
    - **Calibration** (S1, on upstream's scale): `dct` 28 for no false
      positive in any set (TPR 0.86 pooled), 21 for about 1 % (TPR 0.87);
      upstream's aHash 54 for 1 % (TPR 0.52). Neither detects other
      pages of the same site.
    - **Reference self-score** (library only):
      `ScanOptions::phash_reference_self_score` loads the reference page a
      second time in the reference browser (same settle wait) and scores
      the second capture against the first with `score_checked`:
      `PhashReference::self_score` from `phash_reference_checked`,
      `PageReferences::reference_self_score` and
      `RunOutput::reference_self_score`, plus the debug line
      `reference self-score: <n>`. The row scores keep using the first
      capture. A failed second load leaves it `None` with a debug line; a
      cancel fails the reference. Below 80, or with a blank reference,
      the row scores are unreliable (S1: microsoft.com's countdown banner
      gives 75 under `dct`). Off by default: the second load costs time
      and one more request to the reference site.
    - **Not shipped** (S1 evidence): dHash (needs the same blank guard
      and still ranks below DCT), the strict and text-only LSH
      normalisers (`--lsh-normalize`): both scored below upstream's
      normaliser on live data (TLSH AUC 0.919 and 0.865 against 0.974).
      `docs/GUIDE.md` recommends `--lsh tlsh` with S1's thresholds instead.
32. **Progress line** (Plan 4 fix-plan Task 12; parity review G7). The
    terminal progress line has upstream's format and arithmetic
    (`permutations: x% of N | found | eta | speed qps`, every 0.2 s), but
    its count is the rows *finished*, where upstream counts the rows
    *taken from the queue* (`src/cli/scan.rs`, the ticker). While rows
    are in flight the percent, eta and speed therefore move differently.
    Terminal only (`cli` format on a TTY); no output file or result
    changes. Library callers get `Progress::completed` the same way.
33. **Library format check** (Plan 4 fix-plan Task 12; parity review
    I3). Upstream's library mode (`run(**kwargs)`) skips the format
    check (`if not kwargs and …`), so any `format` string is accepted
    there. The port's `run`, `validate_pre_output` included, rejects an
    unknown `Options::format` with the CLI's `Error::Usage("invalid
    output format (choose from cli, csv, json, list)")`. Since `run`
    never prints (deviation 10), the format is only checked, not used.
34. **Library surface** (Plan 4 fix-plan Task 12; parity review I7, I8).
    The API shape differs from upstream's module members; no output
    does.
    - No public call returns a raw WHOIS reply (upstream's
      `Whois().query(...)['text']`): `Registration` and
      `fill_registration` fill `whois_registrar` and `whois_created`
      only; the extractors are in the hidden `testing` module.
    - No public browser handle (upstream's `HeadlessBrowser`):
      `probe_browser` and `phash_reference` (with `_debug` and `_checked`
      variants) are the public entry points; `Scanner` drives the
      per-worker browsers.
    - `Permutation` is a fixed struct with upstream's 15 fields plus
      `dns_status` and `wildcard` (both printed only on request) and
      `dns_spf`, `dns_dmarc` and `dns_caa` (set only on request,
      deviation 36), not an open dict that accepts any key.
35. **Binary name** (Plan 4 fix-plan Task 12; parity review K5). The
    binary is `dnstwist-rust`, not `dnstwist` (`python -m dnstwist`).
    `--version`, the help header and the TTY banner still print
    `dnstwist 20250130`, and the default User-Agent carries
    `dnstwist/20250130`, on purpose, for output parity (see "Version
    string" below). The `usage:` line shows `argv[0]`, as upstream's does.
36. **Extra DNS records** (opt-in; user decision 2026-12-01; design
    `docs/superpowers/specs/2026-12-01-extra-dns-records-design.md`).
    `--extra-dns` (library: `ScanOptions::extra_dns`, off by default;
    listed in `--help` as `--homoglyph-mode` is, not under
    `--strict-parity`, but it works with `--strict-parity`) adds the raw
    records `dns_spf`, `dns_dmarc` and `dns_caa` (`Option<Vec<String>>`,
    sorted) to registered rows.
    - **Which rows.** Only rows where NS, A, AAAA or MX answered (the
      wildcard probe's rule, deviation 29). Unregistered, NXDOMAIN,
      NoData, timed-out, ServFail-only and NotScanned rows get no extra
      query; with the option off no extra query is sent at all.
    - **Queries.** TXT at `<domain>`, kept when the text starts with
      `v=spf1` (ASCII case-insensitive) followed by a space or the end
      (RFC 7208 4.5); TXT at `_dmarc.<domain>`, kept when it matches RFC
      7489's `v` `*WSP` `=` `*WSP` `DMARC1` then the end or `*WSP` `;`;
      CAA at `<domain>`, shown as `<flags> <tag> "<value>"`, for example
      `0 issue "letsencrypt.org"`. The three run at once on the worker's
      three lanes once the row is known to be registered. No SPF
      `include:` expansion, DMARC organisational-domain fallback or CAA
      tree climbing.
    - **Text.** The character-strings of one TXT record are joined with
      no separator; bytes outside 0x20-0x7E become `\ddd` (decimal, as
      dnspython). In a CAA value `"` and `\` are also backslash-escaped;
      in TXT text they are not.
    - **Status and health.** The lookups never change `dns_status`, never
      add a `!ServFail` marker and never make a row registered
      (`Permutation::is_registered`, `-r`, `-u`). Like the wildcard
      probes they do not feed resolver health (`_dmarc.` NXDOMAIN and TXT
      timeouts are common and must not make a resolver suspect or cause
      rescans). A lookup error (NXDOMAIN, no answer, timeout, failure) or
      no matching record leaves the field out. A row the health layer
      turns into NotScanned loses the three fields with the other `dns_*`
      fields. `--all` truncation does not apply to them.
    - **Output.** JSON and serde include the fields only when present.
      CSV gets a column for each field some row has (none with the option
      off). The `cli` format shows `SPF:`, `DMARC:` and `CAA:` after the
      MX entry, with control characters escaped (deviation 15). In CSV
      and `cli`, several records of one field are joined with ` | `, not
      upstream's `;`, because DMARC records contain `;`. `-f list` does
      no DNS and is unchanged.

**Minor choices, not numbered** (Plan 4 fix-plan Task 12). The default
thread count uses `available_parallelism` where upstream uses
`os.cpu_count()` (they can differ under CPU quotas or affinity masks;
see "Threads"), and the default GeoIP database is
`GeoLite2-Country.mmdb` next to the executable, where upstream looks
beside `dnstwist.py` (see "GeoIP").

**Plan 3 status (LSH and pHash): complete.** `--lsh` (ssdeep, TLSH),
`--lsh-url`, `-p/--phash`, `--phash-url` and `--screenshots` work in the
CLI and in `run(Options)`. The CLI prints upstream's `using proxy:`,
`fetching content from:`, `> <url> [<n> KB]` and `rendering web page:`
lines on a terminal; a reference fetch or render that fails prints
`str(e)` on stderr and exits 1 (`Error::Fetch`, `Error::Browser` in the
library; `Error::Unsupported` is kept but no longer returned). The
`--phash` browser probe runs during validation, for `-f list` too, and a
probe failure is a usage error (exit 2). All deviations, 1-24, are
observable. One `BrowserRegistry` per CLI run holds the probe's, the
reference's and the scan's browsers, so the signal handler kills them
all before the process dies; the proxy settings are read once per run.

### Improvements beyond upstream (agreed 2026-11-29)

Three rules. Speed work must not change output. Bug fixes change output
only where upstream's output is plainly wrong (deviations 11 and 12).
Features and data are off unless requested.

- **Generation speed, identical output.**
  - IDNA-encode only the label that changed.
  - Encode the subdomain and suffix once per run.
  - Take an ASCII fast path in `alabel`. It must be equivalent to the
    full check for ASCII input; property-test it against the full path.
  - Drop duplicates while generating, including in the homoglyph second
    pass, so the same variant is never expanded twice.
  - Target: `internationalbusinessmachines.com` (65,779 candidates;
    Python takes 2.1 s) in under 100 ms in a release build.
  - Plan 4 (Task P7; fix-plan Tasks 7-9): batched IDNA encoding and
    FQDN checks, split over up to `min(8, available_parallelism)` scoped
    threads for batches of 4096 labels or more (`Fuzzer::generate` may
    briefly use them; results do not depend on the count); a display
    sort on the fuzzer's rank and borrowed keys; a byte path for ASCII
    input in `valid_fqdn`. Measured (Apple M2 Pro, release, interleaved
    n = 30): `-f list internationalbusinessmachines.com` 52.7 ms median,
    from 89 ms (about 2.1 s for upstream); the same with `english.dict`
    and `common_tlds.dict` 53.0 ms; `Fuzzer::generate` alone 33 ms.
    Output stays byte-identical to upstream (`cmp` on the 8 reference
    domains and the dictionary case). Peak RSS on a 63-character label
    rose from 65.6 to 72.7 MB.
  - Measured and not worth doing: fat LTO with one codegen unit
    (noise), stdout buffering (already one `write_all` of about 28 µs),
    a precompiled suffix list (2 ms at most) and leaking the rows with
    `mem::forget` (1.5-2 ms).
  - Deferred: a parallel homoglyph second pass. It saved about 8 ms but
    raised peak RSS from about 72 to about 197 MB on 63-character labels,
    for no gain there; it needs bounded memory (within 1.2x of today's
    peak) first.
  - Single-pair wall-time comparisons of live scans are not meaningful:
    resolver variance alone is about 2x between runs. Compare
    interleaved repeats.
- **Scan speed, identical output.**
  - Within one domain, once NS has answered, query A, AAAA and MX
    concurrently. Upstream sends MX after A and AAAA, and only when NS
    returned records; both are known once NS has answered, so MX is
    still sent only then (never after NXDOMAIN or a failed NS lookup).
    Each lookup has its own resolver lane, the fields and debug lines
    are filled in upstream's order (A, AAAA, MX), and without a spare
    thread the lookups run one after the other.
  - Dispatch the rows whose fuzzer is not `homoglyph` first (Plan 4,
    Task P6; fix-plan Task 5), each group in row order, so `*original`
    stays first. Upstream queues from a set in hash order (L1461), so
    its dispatch order is arbitrary anyway. Homoglyph rows are 85-95 %
    of the candidates and about 0.3 % of them resolve; taken last, they
    no longer leave the high-yield rows as a tail served by one worker.
    Results are kept by row index and the output is sorted, so it is
    unchanged. Two visible differences, with `--strict-parity` too:
    `on_row` and `on_progress` mostly see the non-homoglyph rows first,
    and after a cancel or an outage budget stop, the rows already
    scanned are mostly non-homoglyph rows (the `NotScanned` rows mostly
    homoglyph rows).
  - Kill, do not gracefully close, the `--phash` validation probe, the
    reference browser and the workers' browsers when the scan ends
    (Plan 4, Task P6; fix-plan Task 6). `Browser.close` on a Chrome
    under 1 s old takes about 0.8 s, against 10 ms for SIGKILL of its
    process group; the drop path (kill, reap, remove the profile) is
    the one a cancel always used. No effect on results.
  - Reuse HTTP connections per worker.
  - Fetch the RDAP bootstrap file once per run.
  - Load the GeoIP database once per run.
- **Streaming results (library).** `Scanner` and `run` accept an
  optional per-row callback or channel. It fires as soon as each domain
  is fully scanned, so monitoring tools can act before the run ends. The
  returned `Vec` is unchanged.
- **Data, opt-in.** These files are only read when passed with `-d` or
  `--tld`. Upstream's own `.dict` files stay byte-identical.
  - `dictionaries/phishing.dict`: common phishing combo words, for
    example `login`, `secure`, `account`, `verify`, `support`,
    `billing`, `auth`, `signin`, `update`, `wallet`, `pay`, `help` and
    `service`. About 50 words, filtered by upstream's dictionary regex.
  - `dictionaries/abused_tlds_2026.dict`: a refreshed abused-TLD list
    taken from a named public report (for example Spamhaus TLD
    reputation or Interisle's phishing landscape). A leading `#` comment
    line, which upstream's regex ignores, records the source and date.
- **`--psl-file FILE`** and **IPv6 nameservers**, as in deviations 13
  and 14.
- **Deferred to a later version:** extra record types (TXT/SPF, DMARC,
  CAA) and Unicode confusables (UTS #39) as a homoglyph source.

Version string (my call): the port reports upstream's version,
`20250130`, wherever upstream prints or sends it (`--version`, help
header, TTY banner, default User-Agent), so output and HTTP behaviour
match byte for byte. The crate's own semver version lives in `Cargo.toml`
and the library API only.

### What is salvaged, what is dropped

Salvaged (moved, re-reviewed, re-tested):
`src/engine/tables.rs`, the RDAP client from `src/lookup.rs`, DNS wire encode/decode and UDP/TCP/DoH transport from
`src/lookup/dns.rs`, `src/similarity/ssdeep.rs`, pHash scoring from
`src/similarity.rs` (TLSH stays on the `fast-tlsh` crate, re-verified),
and the bundled `dictionaries/` (verified byte-identical to upstream).
`src/lookup/banner.rs` is **not** salvaged.

Dropped: everything else, including `evidence.rs`, `output/python.rs`
(rewritten as `format.rs`), `lookup/scan/scheduled*`, `render*`, the
v1/v2 engine and work budget, `scope` commands, `tools/benchmark.py`
as it stands. Old code remains in git history.

### Testing

- **Parity harness (primary).** A Python-driven harness using the pinned
  `~/dnstwist` checkout generates golden outputs, Rust must match:
  - offline: candidate sets and full `cli`/`csv`/`json`/`list` output for
    `tests/fixtures/reference-domains.txt`, plus long-label, IDN,
    subdomain, dictionary and TLD-file cases. Must include ≥15-char
    labels such as `americanexpress.com` (15,079 candidates), private-PSL
    suffixes (`foo.github.io`, `example.blogspot.com`), multi-level
    suffixes (`example.k12.ca.us`, `shop.example.com.au`) and the bundled
    `.dict` files;
  - scanner formatting: upstream `Format` fed recorded permutation dicts
    with every field populated, compared with Rust `Format` on the same data;
  - the harness runs upstream with a fixed `PYTHONHASHSEED`. For
    `--fuzzers` cases, it checks that Rust's output equals the Python
    output when the fuzzers are given in upstream's default order;
  - edge tables that pin the port's behaviour to Python:
    - `domain_tld` on IDN suffixes, bare suffixes, wildcards and
      exceptions;
    - `idna.encode`/`decode` on hyphen, bidi, CONTEXTJ/O and NFC cases;
    - `VALID_FQDN_REGEX` acceptance;
    - the WHOIS date formats;
    - the LSH normalisation regexes;
    - CLI argument errors, help output and abbreviated options.
- **Scanner behaviour.** Local fake servers (DNS over UDP/TCP/DoH, WHOIS,
  HTTP, SMTP) driving both implementations where practical, otherwise Rust
  unit tests asserting upstream-derived expectations.
- **Robustness.** One failing domain does not abort; deadlines hold;
  broken pipe; huge dictionary/TLD files.
- `cargo fmt --check`, `cargo clippy --all-targets -D warnings`,
  `cargo test --locked`.

## Left to the builder

- Exact Rust signatures, error enum shape, crate choices (CLI parser, CDP
  client, HTTP client) as long as behaviour matches.
- Ordering of the port and how to split it into plan steps.
- How the parity harness is wired (script vs cargo test with
  `DNSTWIST_REFERENCE_PYTHON`, as the current repo does).
- Whether the crate/binary keeps the name `dnstwist-rust`.
