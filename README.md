# dnstwist-rust

A Rust port of [dnstwist](https://github.com/elceef/dnstwist) (revision
`341395377f40761fe4152f43fd18eea757b6069a`, version 20250130) as a library
and a command line tool. There is one code path and no profiles or modes. The
goal is output that matches upstream byte for byte, apart from the small,
listed deviations below.

## Current state

- **Plan 1 (this release): offline core.** Domain splitting, IDNA, all
  permutation generators, the dictionary readers, and the `json`, `csv`,
  `list` and `cli` formatters, plus an argparse-compatible command line.
  `-f list` prints the generated domain names. The other formats need
  scan results, so they print `error: scanning is not available yet`.
  Plan 1 does not yet run the dependency and probe checks behind `-g`,
  `-p`, `--screenshots` and `--lsh` (GeoIP database, headless browser,
  screenshot directory access, ssdeep/tlsh availability). These options
  are accepted, so for example `-f list -p x.com` succeeds where upstream
  may exit with status 2 if its optional modules are missing.
- **Plan 2: scanner.** DNS, GeoIP, WHOIS, banners and `mx_spy`, plus the
  one-call library `run(Options)`.
- **Plan 3: LSH and pHash.** `--lsh` (ssdeep, tlsh) and `--phash`
  (local Chrome).

## Build

Requires Rust 1.89 or later.

```sh
cargo build --release --locked
```

## Usage

The command line is the same as dnstwist's:

```sh
target/release/dnstwist-rust --help
target/release/dnstwist-rust -f list example.com
target/release/dnstwist-rust -f list --fuzzers omission,homoglyph example.com
target/release/dnstwist-rust -f list -d dictionaries/english.dict --tld dictionaries/common_tlds.dict example.com
```

`DOMAIN` may be a hostname or a URL.

`--psl-file FILE` works today with `-f list`: it replaces the embedded public
suffix list for the run (deviation 14). It is hidden from `--help`.

### Bundled dictionaries

The first five files are unmodified copies of upstream's. They are checked
by sha256 in the test suite.

- `dictionaries/english.dict`, `french.dict`, `polish.dict`: word lists for
  `--dictionary`.
- `dictionaries/common_tlds.dict`, `abused_tlds.dict`: TLD lists for `--tld`.

Two files are added here and are opt-in only (nothing reads them unless you
pass them):

- `dictionaries/phishing.dict`: curated combosquatting keywords
  (`login`, `secure`, `verify`, ...) for `--dictionary`.
- `dictionaries/abused_tlds_2026.dict`: TLDs from the Interisle "Phishing
  Landscape 2025" ranking by phishing domain score, for `--tld`. The first
  line of each file records its source.

## Library

```rust
use dnstwist::{Format, Fuzzer, Url, parse_dictionary};

let url = Url::parse("https://Example.com/login").unwrap();
let words = parse_dictionary(b"login\nsecure\n").unwrap();
// `Fuzzer` takes a bare host, such as `Url::domain`.
let mut fuzzer = Fuzzer::new(&url.domain, &words, &[]).unwrap();
fuzzer.generate(&[]); // empty list: all fuzzers
let rows = fuzzer.permutations(false, false, false, false);
let list = Format::new(&rows).list();
print!("{list}");
```

`Format` also has `json()`, `csv()` and `cli(&CliStyle)`. Unknown fuzzer
names passed to `generate` are ignored, as upstream does; validate
user-supplied names against `ALL_FUZZERS`. The public API is what
`dnstwist` re-exports at the crate root (the `dnstwist::cli` module backs
the binary and is not covered by semver). The one-call `run(Options)`
arrives with the scanner in Plan 2.

## Deviations from upstream

1. Per-domain errors never abort the run (upstream mostly already behaves
   this way; Rust guarantees it).
2. Broken pipe exits quietly instead of a traceback.
3. Legacy `GeoIP` C library fallback is not supported; `.mmdb` only.
4. Each network operation (connect + exchange) has a wall-clock ceiling of
   4x its upstream timeout (for example 10 s for a 2.5 s DNS try, 20 s for
   HTTP). Upstream has none, so a byte-dripping server can stall it
   indefinitely; only such pathological servers see a different result.
5. Any upstream bug found during porting is fixed only if the fix cannot
   change a correct result; each such fix is added to this list.
6. `-w/--whois` queries RDAP first and uses port-43 WHOIS only as the
   fallback, so registrar text can differ in punctuation from upstream's
   WHOIS regex output (for example "MarkMonitor Inc." versus
   "MarkMonitor, Inc.").
7. Loops that upstream leaves unbounded are capped at 8 iterations
   (WHOIS referral and meta-refresh). Upstream recurses until Python's
   recursion limit.
8. Upstream behaviour that changes between runs is made deterministic: the
   label precedence for `--fuzzers` and the row sort order. The result is
   always one of the outputs Python can produce.
9. ANSI colours are emitted only when the actual output stream is a TTY.
   Upstream decides from the real stdout at import, so `-o FILE` run from a
   terminal writes escape codes into the file.
10. The library `run()` never prints and always returns sorted rows.
11. `mx_spy` requires a 2xx reply to RCPT TO. Upstream does not read that
    reply, so servers that reject the recipient are reported as spying.
12. CSV values containing `"`, CR or LF are quoted, with inner quotes
    doubled (RFC 4180). Upstream leaves them unquoted or unescaped, which
    corrupts those rows. The `;`-joined values of list fields (`dns_a`,
    `dns_aaaa`, `dns_ns`, `dns_mx`) are quoted under the same rule, and
    also when they contain `,` (wrapped in quotes, as upstream does for
    other values with `,`); upstream never quotes list values. Values
    starting with `=`, `+`, `-` or `@` are
    **not** altered: that would change legitimate data. Spreadsheet
    formula-injection protection is the consumer's responsibility when
    opening CSV in spreadsheet software.
13. `--nameservers` also accepts IPv6 addresses. Upstream rejects them with
    "invalid nameserver".
14. `--psl-file FILE` (opt-in) replaces the embedded suffix list for the
    run. Without it, behaviour is unchanged.
15. In the `cli` table format, C0 and C1 control characters (U+0000 to
    U+001F, U+007F, U+0080 to U+009F) in server-supplied fields are shown
    as `\xNN` escapes. Those fields are `banner_http`, `banner_smtp`,
    `whois_registrar`, `whois_created` and `geoip`. Upstream prints them
    raw, so a hostile banner could inject terminal escape sequences. JSON
    already escapes them, and CSV keeps the raw value (quoted per
    deviation 12).

In Plan 1, deviations 2, 5, 8, 13 and 14 are in effect (13 at option
validation; the nameservers themselves are used from Plan 2). The rest are
not observable yet:

- 1, 3, 4, 6, 10 and 11 need the scanner or the library `run()`, which
  arrive in Plan 2. The meta-refresh cap in 7 comes with LSH page fetching
  in Plan 3; the WHOIS referral cap with Plan 2.
- 9 applies to the `cli` format only, which the command line prints from
  Plan 2.
- 12 and 15 already apply in the library's `Format::csv` and
  `Format::cli`; the command line prints those formats from Plan 2.

## Reference harness

The golden fixtures in `tests/golden/` come from the pinned upstream. To
rebuild the reference environment and regenerate them (this needs network
access for the clone and pip, and Python 3.12.16):

```sh
tools/reference/setup.sh /path/to/ref
/path/to/ref/venv/bin/python tools/reference/golden.py \
  --upstream /path/to/ref --out tests/golden
```

Upstream is only run for generation and formatting, never in scanning mode.

## Tests

```sh
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
cargo test --release -- --ignored   # timing test
```

## Licence

Apache-2.0, see `LICENSE`, with two exceptions:

- `src/tld.rs` is a port of the Python `tld` package and is licensed under
  the Mozilla Public License 1.1 (one of `tld`'s license options); its
  header carries the MPL-1.1 notice.
- `src/tld/effective_tld_names.dat.txt`, the embedded Public Suffix List,
  is under the Mozilla Public License 2.0.

Third-party notices, including the Python Software Foundation License for
the CPython-derived code and the Unicode License for the Unicode-derived
tables, are in `UPSTREAM-NOTICE.md`.
