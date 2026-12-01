# dnstwist-rust

A Rust port of [dnstwist](https://github.com/elceef/dnstwist) (revision
`341395377f40761fe4152f43fd18eea757b6069a`, version 20250130) as a library
and a command line tool. There is one code path and no profiles or modes. The
goal is output that matches upstream byte for byte, apart from the small,
listed deviations below.

## Current state

Everything is live: domain splitting, IDNA, all permutation generators and
dictionary readers, the scanner (DNS with dnspython's resolver semantics
including DoH, GeoIP, HTTP and SMTP banners, `mx_spy`, RDAP and WHOIS,
LSH web page similarity with ssdeep or TLSH, and pHash screenshot
similarity through a local Chrome), the `json`, `csv`, `list` and `cli`
formatters, the argparse-compatible command line, and the library's
one-call `run(Options)`.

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
target/release/dnstwist-rust -r -f json example.com   # scans: sends DNS queries
target/release/dnstwist-rust -f list --fuzzers omission,homoglyph example.com
target/release/dnstwist-rust -f list -d dictionaries/english.dict --tld dictionaries/common_tlds.dict example.com
```

`DOMAIN` may be a hostname or a URL.

DNS lookups go to Cloudflare and Google (`1.1.1.1`, `1.0.0.1`, `8.8.8.8`,
`8.8.4.4`, plus their IPv6 addresses when the host has a global IPv6
route), not to the system's resolvers as in upstream (deviation 25):
filtering ISP resolvers answer many lookalikes with a block page.
`--nameservers system` uses `/etc/resolv.conf` as upstream does, and
`--nameservers LIST` any servers you choose; whichever you pick should not
filter (see "Use an unfiltered resolver" below). `--strict-parity` does not
change the resolvers.

Scanning sends real DNS queries (and with `-b`, `-m`, `-w` HTTP, SMTP and
WHOIS/RDAP traffic) for every candidate: use it only on domains you are
authorised to test. `--psl-file FILE` replaces the embedded public suffix
list for the run (deviation 14). It is hidden from `--help`, as are
`--strict-parity`, `--dns-status`, `--dns-outage-budget SECONDS` (deviation
20), `--allow-private-targets` (deviation 21), `--chrome PATH`
(deviation 23), `--phash-settle` (deviation 23, see "LSH and pHash"),
`--wildcard-check` (deviation 29) and `--resolver-check` (deviation 30).

Two opt-in checks say how far the scan's rows can be trusted. Neither
changes which rows you get:

- `--wildcard-check` probes, once per distinct parent of a registered
  candidate (the name without its first label: `com` for `githubg.com`,
  `eople.com` for `pentestp.eople.com`), a random 16-character sibling. If
  the sibling resolves, the parent answers any name, so the row may only
  echo a wildcard: `-f json` and `-f csv` then carry `"wildcard": true`
  (`false` when the sibling is NXDOMAIN; no value when the probe got
  neither). Rows are marked, never dropped; the other formats are
  unchanged, and without the flag the field never appears.
- `--resolver-check` asks each resolver, before the scan, for a random
  name under the origin's suffix (it must be NXDOMAIN) and for the NS
  records of the TLD (they must answer). A resolver that fails either gets
  a `warning: DNS resolver ...` line on stderr, followed by advice to use
  `--nameservers` with an unfiltered resolver. Warning only.

`--homoglyph-mode fast` (deviation 28, listed in `--help` with that
warning) cuts the
homoglyph fuzzer's second pass to results with at most one non-ASCII
character: about 4 to 5 times fewer homoglyph rows (github.com: 531
instead of 2,293). **Fast mode can miss registered domains**: on the
algorithm review's data it lost 7 of 489 registered lookalikes, all with
two or more diacritics. Use it for triage and large batches, not to monitor
a high-value brand. `--homoglyph-mode normal`, the default, is upstream's
output.

### LSH and pHash

`--lsh [ssdeep|tlsh]` fetches the reference page (`--lsh-url URL`, else
the domain) and then every candidate's page, and gives each row an
`ssdeep` or `tlsh` similarity (0-100). `-p/--phash` renders the reference
page (`--phash-url URL`, else the domain) and every candidate's page in
headless Chrome and gives each row a `phash` similarity; `--screenshots
DIR` also saves each candidate's screenshot there.

```sh
target/release/dnstwist-rust --lsh tlsh -r -f json example.com
target/release/dnstwist-rust -p --screenshots /tmp/shots -r -f json example.com
```

- **Chrome is required for `-p`.** It is never downloaded (upstream's
  Selenium Manager would fetch Chrome for Testing). The port looks for
  `google-chrome`, `google-chrome-stable`, `chromium` and
  `chromium-browser` on `PATH` (on macOS: `Google Chrome.app` and
  `Chromium.app` in `/Applications` and `~/Applications`). The hidden flag
  `--chrome PATH` names the binary instead; a path that is not an
  executable file is an error, never a silent fallback. Without a usable
  Chrome, `-p` is a usage error at startup (exit 2, with the reason), as
  upstream's browser probe is, for `-f list` too.
- **Docker.** Install Chrome or Chromium in the image (for example
  Debian's `chromium` package, which puts `chromium` on `PATH`), or pass
  `--chrome`. Ubuntu's `chromium-browser` apt package is only a stub that
  installs the snap, which does not run in a container. Upstream's
  browser flags, which the port uses unchanged, already include
  `--headless`, `--no-sandbox` and `--disable-dev-shm-usage`, so Chrome
  runs as root and with a small `/dev/shm`. Run the container with
  `docker run --init` (or make `tini` or `dumb-init` the image's
  `ENTRYPOINT`) so that dnstwist-rust is not PID 1: Chrome's child
  processes left by a cancel, a crash or Ctrl-C are reparented to PID 1,
  and only a real init reaps them; without one they stay as zombies.
  As PID 1 a signal cannot kill dnstwist-rust, so after Ctrl-C or
  `docker stop` it exits 130 instead of dying by SIGINT.
- **Proxies** are read once per run, as `urllib.request.getproxies()`
  does: from the `*_proxy` environment variables (`http_proxy`,
  `https_proxy`, `no_proxy`, any case) on Linux; on macOS from the
  environment, then from the system proxy settings (`scutil --proxy`) when
  the environment has none. When `--lsh` or `-p` is given and proxies are
  set, a terminal shows `using proxy: <values>` (deviation 24). The
  reference fetch and render and the candidates' fetches use them; Chrome
  gets them through the SSRF guard (deviation 21).
- A reference page that cannot be fetched or rendered ends the run with
  upstream's message on stderr and exit 1 (for example `HTTP Error 404:
  Not Found`). A blank or nearly empty reference page silently turns LSH
  off (no row gets `ssdeep`/`tlsh`), as upstream does. A pHash reference
  that ends on Chrome's own error page (a redirect loop, an error status
  with an empty body, a failed HTTPS upgrade: the errors chromedriver
  renders) does not end the run: as upstream, the blank or error page is
  the reference, so every `phash` score is a comparison against it.
  With the `DEBUG` environment variable set, the CLI prints
  `reference rendered Chrome's error page: <error>;
  scores compare against it` (library: `phash_reference_debug`, or
  `run`'s `on_debug`).
- **Chrome error pages.** chromedriver renders (and upstream scores) every
  navigation error except net codes -100 to -199 (connection and SSL
  errors, which raise and give no `phash`). The port renders the ones
  measured to render: an error status with an empty body, a reply that is
  not HTTP, a redirect loop, an unsafe, invalid or doubled redirect, two
  `Content-Length`s, a blocked port, `ERR_ABORTED` (a 204 or a download)
  and `ERR_BLOCKED_BY_CLIENT`, the blank page Chrome shows when its HTTPS
  upgrade of an `http://` lookalike fails. Through the SSRF guard
  (deviation 21) a refused private target ends the same way, so
  `ERR_BLOCKED_BY_CLIENT` renders only when the guard's refusal log shows
  no refusal for the page's hosts; any doubt fails the row, as before. Any
  other error, `ERR_EMPTY_RESPONSE` included, fails (deviation 23).
- **Fading pages give unstable scores, under upstream too.** A page that
  fades its content in at load (CSS `opacity` transitions or animations)
  is captured at whatever point of the fade Chrome's frame timing gives.
  The port captures at the same point as chromedriver (load + about 10
  ms), and both tools are in this race: on the microsoft.com en-gb rows
  the mean pHash difference between two upstream runs is 33.2 (port vs
  port 30.9, upstream vs port 45.4). Under `-t 8` the port catches the
  fades unfinished more often (60-71 % of those rows low, against
  upstream's 23-34 %); that excess is not explained. The hidden flag
  `--phash-settle` (library: `ScanOptions::phash_settle_animations`)
  waits before each screenshot, the reference's too, until running
  finite animations that can end within 1.5 s have ended, then two
  frames; never more than 2 s. Fading pages then score the same every
  run, at the cost of about 30 ms per page plus the fade's length. It
  captures later than upstream, so it is off by default.
- **`--phash-algo dct`** (deviation 31, listed in `--help`) scores with
  Python imagehash's DCT perceptual hash instead of upstream's average
  hash (`--phash-algo ahash`, the default). On the Plan 4 S1 corpus
  (304 clone and same-page captures, 1,093 others; see
  `docs/superpowers/plans/plan-4-evidence/s1-similarity-eval.md`) it
  separates them better (AUC 0.961 against 0.922), and its threshold is
  stable: a `phash` of **28 or more** had no false positive in any set
  (TPR 0.86); 21 allows about 1 % false positives (TPR 0.87). Upstream's
  hash needs 54 for 1 % (TPR 0.52). Scores stay on upstream's 0-100
  scale. A blank page (its 32x32 greyscale image has a standard
  deviation below 3) has no meaningful DCT hash, so with `dct` a blank
  candidate gets no `phash`, and a blank reference turns the scores off
  (with `DEBUG` set, the CLI prints `reference is blank; DCT scores are
  off`). Neither hash
  recognises "another page of the same site" (AUC 0.74-0.82): that is
  LSH's job.
- **LSH: prefer `--lsh tlsh`.** On the same corpus TLSH over upstream's
  normalised content had the best AUC (0.974 against ssdeep's 0.949);
  calibrated thresholds: `tlsh` 40 for about 1 % false positives (TPR
  0.88) or 82 for none (TPR 0.60); `ssdeep` 56 (TPR 0.86) or 63 for none.
  As upstream, LSH skips candidates that redirect to the reference's own
  URL (68 of the 70 brand-serving lookalikes measured), so only `phash`
  sees those. The stricter or text-only normalisers that were evaluated
  scored worse and are not offered.
- Ctrl-C at any point kills every Chrome the run started and removes its
  profile directory before the process dies (in Docker, use `--init` so
  that Chrome's child processes are reaped too; see above). On Linux, when
  `TMPDIR` is longer than 25 bytes, Chrome's own temporary files go to a
  second private directory in `/tmp` (Chrome cannot start with a longer
  path), which is removed with the profile.

### Bundled dictionaries

The first five files are unmodified copies of upstream's. They are checked
by sha256 in the test suite.

- `dictionaries/english.dict`, `french.dict`, `polish.dict`: word lists for
  `--dictionary`.
- `dictionaries/common_tlds.dict`, `abused_tlds.dict`: TLD lists for `--tld`.

Three files are added here and are opt-in only (nothing reads them unless
you pass them). The first line of each file records its source.

- `dictionaries/phishing.dict`: curated combosquatting keywords
  (`login`, `secure`, `verify`, ...) for `--dictionary`. It also holds
  `www`, `ww` and `w`, so the dictionary fuzzer makes the www-prefix
  squats (`wwwexample.com`, `www-example.com`, `wexample.com`,
  `examplewww.com`) that no default fuzzer generates.
- `dictionaries/abused_tlds_2026.dict`: TLDs from the Interisle "Phishing
  Landscape 2025" ranking by phishing domain score, for `--tld`.
- `dictionaries/cc_slds.dict`: second-level suffixes such as `co.uk`,
  `com.au`, `us.com` and `co.za`, for `--tld`. On six reference brands 36 %
  of the candidates of a first list of 32 suffixes were registered; the
  file ships 28, whose own yield was not measured. `co.com`, `de.com`,
  `eu.com`, `com.ph` and `ph` are left out on purpose: they answer any
  label (a wildcard), so every candidate under them would look
  registered. The header gives the date of that check.

### Choosing dictionaries

- **Small brands: prefer TLD lists to word lists.** In a measured run
  (2026-11-30) the combo dictionaries (`--dictionary`) found nothing for
  two small brands and cost about 200 extra lookups each, while TLD swaps
  from `--tld common_tlds.dict` found three or four registered lookalikes
  each (`abused_tlds_2026.dict` and `cc_slds.dict` are further lists for
  `--tld`). Combo lists pay off mainly for famous brands.
- **Many TLD-swap hits are defensive registrations.** Large brands register
  their own name under many TLDs and second-level suffixes (26 % of one
  brand's registered rows sat on brand-protection registrars). The tool
  does not label these: check `dns_ns`, `whois_registrar` or the page
  before treating a hit as hostile.
- **Use an unfiltered resolver.** A resolver that rewrites answers (ISP
  "safe browsing" filters, corporate DNS firewalls) makes blocked
  lookalikes look registered and points their banners, mxcheck and
  screenshots at the block page; one ISP resolver did this for 12-23 % of
  registered rows. The default public resolvers (Cloudflare and Google,
  above) do not filter. If you pass `--nameservers system` or your own
  `--nameservers LIST`, make sure those servers do not filter either;
  `--resolver-check` warns about one that answers names that do not exist.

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
user-supplied names against `ALL_FUZZERS` and `OPT_IN_FUZZERS` (the
opt-in `tld-typo` and `brand-tld`, deviation 27, which an empty list
leaves out). `Fuzzer::set_homoglyph_mode(HomoglyphMode::Fast)` and
`Options::homoglyph_mode` select the homoglyph fast mode (deviation 28),
which can miss registered domains. The public API is what
`dnstwist` re-exports at the crate root (the `dnstwist::cli` module backs
the binary and is not covered by semver). Unlike upstream's module there
is no raw WHOIS text call and no browser handle, and `Permutation` is a
fixed struct (deviation 34).

### Scanning

`run(&Options, &CancelToken, ScanCallbacks) -> Result<RunOutput, Error>` is
upstream's `run()` without printing (deviation 10); unlike upstream's
library mode it rejects an unknown `format` (deviation 33). `Options::new(domain)`
gives upstream's defaults, except the resolvers (deviation 25) and the
DNS health handling with its warm retry (deviations 20 and 26), which
`ScanOptions::strict_parity` turns off; `Options::scan`
(`ScanOptions`) holds the threads, resolvers (`ScanOptions::resolvers`:
`Resolvers::Public` by default, `Resolvers::System` or
`Resolvers::Custom(list)`), GeoIP database, banners, mxcheck, timeouts, DNS health
settings and the opt-in `wildcard_check`, `resolver_check` and
`extra_dns` (deviation 36). `RunOutput`
has the sorted `rows` and a `report` (`ScanReport`: `timeouts`,
`not_scanned`, `outage_exceeded`, `servfail_outage`, `resolver_warnings`).

- **Timeouts and the environment.** `Options::new` and
  `ScanOptions::default()` use upstream's default timeouts and never read
  `REQUEST_TIMEOUT_DNS`, `REQUEST_RETRIES_DNS`, `REQUEST_TIMEOUT_HTTP` or
  `REQUEST_TIMEOUT_SMTP`. To honour them as the CLI does, start from
  `ScanOptions::from_env()` (or set `tunables` to `Tunables::from_env()`).
- `Scanner::new(ScanOptions, &Url)` scans rows you generated yourself with
  `Scanner::scan(&mut rows, &cancel, callbacks) -> ScanReport`; with
  `--psl-file`'s list, use `Scanner::with_suffix_list`. After validation,
  `Validated::scanner(ScanOptions)` builds it from the parsed domain, the
  GeoIP database validation already opened and the run's suffix list.
- `ScanCallbacks` has three optional hooks, set with
  `ScanCallbacks::new().on_row(&mut f).on_progress(&mut g).on_debug(&h)`.
  `on_row` streams every row as soon as it is final, in completion order
  (rows of other fuzzers are scanned before `homoglyph` rows, with
  `strict_parity` too, so `on_row` and `on_progress` mostly see them
  first) and **before** any `registered`/`unregistered` filter or `all` cut (and
  without WHOIS data, which `run` adds afterwards). `on_progress` gets
  `Progress` (`total`, `completed`, `found`, `paused`). Both run on the
  calling thread, so they need not be `Send`; a panic in either stops the
  scan and propagates. `on_debug` gets the text of each error upstream
  would pass to `_debug`, from the worker threads (`Sync`).
- `CancelToken` is cloneable; `cancel()` from any thread stops a scan or
  registration lookup within about 100 ms. `Scanner::scan` returns with
  the rows finished so far; `run` returns `Error::Cancelled` (rows
  finished earlier have already reached `on_row`).
- Validation is two-phase, as upstream's is around opening `-o`:
  `validate_pre_output` (option checks, dictionaries) and then
  `validate_post_output` (the `--lsh-url` parse; with `phash`, the browser
  probe, which launches Chrome once, the `screenshots` access check and
  the `phash_url` parse; the GeoIP database; the domain parse) give a
  `Validated` whose `generate()` returns the candidates. `run` does both
  for you.
- **LSH and pHash.** Set `Options::lsh` (`"ssdeep"` or `"tlsh"`),
  `lsh_url`, `phash`, `phash_url` and `screenshots`, and
  `ScanOptions::chrome_path` if Chrome is not in a standard location.
  `run` fetches and renders the references before the scan; a failure is
  `Error::Fetch(FetchError)` or `Error::Browser(BrowserError)`.
  `FetchError::kind()` gives a stable `FetchErrorKind` (`Timeout`,
  `Connect`, `Tls`, `HttpStatus(code)`, `Protocol`, `Decode`, `TooLarge`,
  `Cancelled`), so callers need not parse the text. For your own scans:
  `lsh_reference` and `phash_reference` (or `phash_reference_debug`) compute the references,
  `Scanner::with_page_references(PageReferences)` adds the per-row steps,
  and `probe_browser` checks Chrome. `Error::Unsupported` is no longer
  returned. `ScanOptions::phash_algorithm` (`PhashAlgorithm::Ahash`, the
  default, or `Dct`) picks the pHash; `PHash::from_png_with`,
  `PHash::is_blank` (`None` for upstream's hash, which does not measure
  blankness) and `PHash::score_checked` (no score for a blank DCT image)
  are the hash itself.
- **Reference self-score** (library only, deviation 31). With
  `ScanOptions::phash_reference_self_score`, the pHash reference page is
  loaded twice in its browser (the second load a warm reload, with the
  first one's cache and cookies) and the two captures are scored against
  each other: `RunOutput::reference_self_score`, or
  `phash_reference_checked(...)` → `PhashReference { hash, self_score }`
  for your own scans. Below 80, or with a blank reference
  (`hash.is_blank() == Some(true)`, measured for DCT hashes only), the
  row scores are unreliable: the reference changes between renders (an
  animation, a rotating banner, a slow load) or shows nothing. Off by default: it costs a second load of the
  reference page.
- `Registration::new(&Tunables, &SuffixList)` (or `new_shared` with an
  `Arc<SuffixList>`) and `fill_registration` add RDAP/WHOIS data to rows
  you scanned yourself.
- The `serde` feature derives `serde::Serialize` for `Permutation`, with
  upstream's JSON field names. `dns_status` (snake_case, as
  `DnsStatus::as_str`) is included only when set, so rows from a
  `strict_parity` scan have upstream's keys.

This example is `examples/scan.rs`, which `cargo test` builds. Running it
sends real DNS queries: use domains you are authorised to test.

```rust
use dnstwist::{CancelToken, Error, Format, Options, Progress, ScanCallbacks};
use dnstwist::{validate_post_output, validate_pre_output};

fn main() -> Result<(), Error> {
    let domain = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "example.com".into());

    // 1. One call: validate, generate, scan, filter, sort.
    let mut options = Options::new(domain.clone());
    options.fuzzers = Some("omission,homoglyph".into());
    options.registered = true;
    options.scan.threads = 8;

    let cancel = CancelToken::new(); // `cancel.cancel()` from any thread stops the run
    let mut on_row = |row: &dnstwist::Permutation| {
        // Every scanned row, in completion order, before the filter.
        if row.is_registered() {
            eprintln!("found {}", row.domain);
        }
    };
    let mut on_progress = |p: Progress| eprintln!("{}/{}", p.completed, p.total);
    let on_debug = |msg: &str| eprintln!("debug: {msg}");
    let callbacks = ScanCallbacks::new()
        .on_row(&mut on_row)
        .on_progress(&mut on_progress)
        .on_debug(&on_debug);
    let output = dnstwist::run(&options, &cancel, callbacks)?;
    println!("{}", Format::new(&output.rows).json());
    if output.report.outage_exceeded || output.report.servfail_outage {
        eprintln!("DNS was unhealthy: {:?}", output.report);
    }

    // 2. The same in steps, as the CLI does: validation in two phases
    // (before and after opening any output file), then a `Scanner`.
    let prepared = validate_pre_output(&options)?; // option checks, dictionaries
    // ... the caller opens its output file here ...
    let validated = validate_post_output(&options, prepared)?; // opens GeoIP, parses the domain
    let mut rows = validated.generate()?;
    // Reuses the parsed domain, the open GeoIP database and the suffix list.
    let scanner = validated.scanner(options.scan.clone())?;
    let report = scanner.scan(&mut rows, &cancel, ScanCallbacks::new());
    println!("{} rows, {} timeouts", rows.len(), report.timeouts);
    Ok(())
}
```

`Options`, `ScanOptions`, `ScanCallbacks` and `Progress` are
`#[non_exhaustive]`: start from `new()` or `default()` and set fields (or
use the `ScanCallbacks` methods).


## Deviations from upstream

1. Per-domain errors never abort the run (upstream mostly already behaves
   this way; Rust guarantees it).
2. Broken pipe exits quietly instead of a traceback.
3. Legacy `GeoIP` C library fallback is not supported; `.mmdb` only.
4. Each network operation (connect + exchange) has a wall-clock ceiling of
   4x its upstream timeout (for example 10 s for a 2.5 s DNS try, 20 s for
   HTTP). Upstream has none, so a byte-dripping server can stall it
   indefinitely; only such pathological servers see a different result.
   Upstream also has no size caps; the port adds them: a WHOIS reply is
   read up to 1 MiB (the first 1 MiB is parsed, the rest dropped), an
   RDAP body up to 512 KiB (a larger one falls back to WHOIS), the RDAP
   bootstrap file up to 4 MiB and a DoH response up to 65535 bytes. A page
   fetch (LSH) has the same 4x ceiling per hop and 12x
   `REQUEST_TIMEOUT_HTTP` in all (60 s at the default 5 s) over its
   redirects and meta refreshes, and its body is capped at 16 MiB as read
   and 16 MiB after gzip (`response too large`). A screenshot PNG is
   decoded for its pHash only up to 8192x8192 pixels and a 256 MiB decode
   allocation (the `png` decoder's internal buffers have a separate
   256 MiB budget of their own); Pillow refuses only above 178,956,970
   pixels. At most 4 port-43 WHOIS lookups run at once (ruling R13),
   however many threads there are, and each GeoIP database is loaded
   into memory once per run (ruling R12).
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
    - **Slow multi-line greetings.** The port reads each reply whole,
      multi-line ones included, with a 5 s timeout per read; upstream takes
      the first chunk. A greeting whose last line comes after 5 s (github.com's
      MX: 5.57 s) times mxcheck out, so `mx_spy` is absent where upstream
      may report it.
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
    run: the fuzzers, the WHOIS registrable names and the DNS health
    recursion check's suffix. Without it, behaviour is unchanged.
15. In the `cli` table format, C0 and C1 control characters (U+0000 to
    U+001F, U+007F, U+0080 to U+009F) in server-supplied fields are shown
    as `\xNN` escapes. Those fields are `banner_http`, `banner_smtp`,
    `whois_registrar`, `whois_created` and `geoip`. Upstream prints them
    raw, so a hostile banner could inject terminal escape sequences. JSON
    already escapes them, and CSV keeps the raw value (quoted per
    deviation 12).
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
18. When no nameservers are configured (`--nameservers system` with an
    empty or missing `/etc/resolv.conf`, or an empty `Resolvers::Custom`
    list), the scan fails with an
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
      probes and changes nothing; its report counts only timeouts.
    - **Cancel.** Rows that had finished but still awaited a verdict are
      kept and reported with what they found.
    - **Lost lookups follow run order.** A lookalike whose recursion takes
      about 5 s is lost by whichever tool asks first on a cold resolver
      cache (measured: worknet.com, micreosoft.com); the second finds it
      cached. The warm retry (deviation 26) recovers most of these. When
      comparing with upstream, alternate which tool runs first and repeat
      runs: resolver variance alone is about 2x in wall time.
21. **SSRF guard.** Like deviation 17, it also stops the scanner
    reporting its own host's services as the candidate's.
    - **Why.** A candidate's A and MX records are attacker-controlled and
      can point at loopback, private or metadata addresses. So are WHOIS
      replies, whose `refer:` lines name the next server to ask, and the
      redirects and subresources of a candidate's web page.
    - **What it covers.** The HTTP banner, SMTP banner and mxcheck
      connections; every WHOIS connection, including the referral servers
      named by `refer:` lines (ruling R11); every hop of a candidate's LSH
      page fetch (each redirect and meta refresh); and Chrome's candidate
      renders. The target address is checked after resolution and before
      connecting; a refused page fetch fails like a refused connection.
    - **Chrome.** Chrome renders candidates through an in-process guard
      proxy on 127.0.0.1 (`--proxy-server`, with WebRTC kept on the
      proxy), which applies the same check to every connection: a refused
      target gives a navigation error, so the row gets no `phash`. The
      guard chains to the user's `http` proxies but never sends their
      credentials; with a `socks` proxy, or one whose URL scheme is not
      `http`, the guard is not used and Chrome gets upstream's
      `--proxy-server` unchanged. A refused `http://` target usually
      reaches Chrome as `ERR_BLOCKED_BY_CLIENT`, because Chrome's HTTPS
      upgrade first asks for port 443 and gives up when that is refused;
      a public site whose HTTPS fails ends the same way and must render
      (upstream scores the blank page). So the guard keeps a refusal
      log, keyed by normalised host and time, and the browser renders
      that error only when the log shows no refusal, no unparsable
      request and no undecided request for the page's hosts since the
      navigation started (a full log fails every check). It serves at most
      `min(256, max(16, soft RLIMIT_NOFILE / 8))` connections at once,
      two descriptors each; the cap is per guard (each scan call that
      renders starts its own), so concurrent scans in one process add up.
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
      the banner, `mx_spy`, `ssdeep`/`tlsh` or `phash` field is left
      absent, and a WHOIS lookup fails as on a connection error (the
      error goes to `on_debug`).
    - **Opt-out.** `ScanOptions::allow_private_targets` (hidden CLI flag
      `--allow-private-targets`) lifts it for banners, mxcheck, WHOIS,
      page fetches and Chrome. It is independent of `--strict-parity`,
      which does not re-enable private targets.
    - **Not covered.** DNS resolvers, which are user-configured; the
      reference pages (the domain, `--lsh-url`, `--phash-url`), their
      redirects and subresources, so internal sites keep working; and
      requests sent through a user-configured proxy, which that proxy
      resolves.
    - **Known limitation.** While a pHash scan runs, the guard is an
      unauthenticated proxy on 127.0.0.1 that other local users could use:
      with no upstream proxy it reaches only public addresses; with one,
      whatever that proxy reaches, without the user's credentials. In a
      container with no other users this does not arise.
    - **Addresses tried.** Banner, SMTP and WHOIS connections follow
      upstream's `AF_INET` `connect`: only the first IPv4 address the
      system resolver returns is tried. Page fetches follow
      `create_connection`: every address (IPv4 and IPv6), in order.
22. **Page fetches (LSH).** TLS 1.2 and later only (rustls); the reference
    page is verified against the Mozilla roots, candidates are not
    verified, as upstream's `verify=False`. TLS error text is rustls's
    inside urllib's `<urlopen error ...>`. An `ftp:` redirect or meta
    refresh, and a redirect to a non-ASCII host, fail
    (`<urlopen error ftp not supported>`, `... non-ASCII host not
    supported>`). Proxy credentials are never carried to a redirect's next
    hop and never appear in error text. Everything else (requests,
    headers, redirect handling, error text) follows urllib.
    - **TLS fingerprint.** The request bytes are urllib's but the TLS
      handshake is rustls's, so a server that fingerprints TLS clients can
      answer differently: gitxub.com's redirect to wordpress.com gave
      upstream 403 every time and the port 200 (`ssdeep` 0 where upstream
      has none).
23. **Browser (pHash).** Chrome is driven over the DevTools protocol
    through a pipe, not through chromedriver, with upstream's
    `WEBDRIVER_ARGUMENTS` and the switches chromedriver adds. Each scan
    worker launches its browser when a row first needs it; after three
    failed launches it scans its remaining rows without pHash, and a
    crashed browser is relaunched on the next row. Script and
    meta-refresh redirects that commit during load are followed (up to 8),
    like chromedriver's `normal` page-load strategy; one announced just
    after the load ends at its commit, where chromedriver 158 most often
    returns too (it is racy there: measured 0 of 5 to 5 of 10 runs waiting
    for the new page's load). Navigation errors render as under
    chromedriver 158, which raises only for codes -100 to -199: see
    "Chrome error pages" above; `ERR_EMPTY_RESPONSE` (which chromedriver
    renders) still fails, because it is how the guard's refusals of plain
    `http` reach Chrome, and `ERR_TUNNEL_CONNECTION_FAILED` fails as under
    chromedriver. A pHash reference that ends on a rendered error page
    continues, as upstream's does. Error text is the
    DevTools error (`net::ERR_CONNECTION_REFUSED`, `page load timed out
    after 12.0 s`), not selenium's. Screenshots of rows that end
    `NotScanned` (deviation 20) are deleted. A download a candidate page
    starts goes to the browser's own profile, removed when it ends, not to
    `~/Downloads`. A Ctrl-C during the startup
    browser probe prints `KeyboardInterrupt` and kills Chrome (upstream
    dies there with a traceback). pHash on pages with load-time CSS
    fades is a Chrome frame-timing race in both tools (see "LSH and
    pHash"); the opt-in `--phash-settle`
    (`ScanOptions::phash_settle_animations`) waits for those fades to
    end, at most 2 s, and so captures later than chromedriver.
24. **`using proxy:` line.** Upstream joins `set(proxies.values())`, whose
    order changes between runs; the port prints the distinct values in
    first-seen order.
25. **Default public resolvers.** Without `--nameservers` the DNS fields
    come from Cloudflare and Google (`1.1.1.1`, `1.0.0.1`, `8.8.8.8`,
    `8.8.4.4`), plus `2606:4700:4700::1111`, `2606:4700:4700::1001`,
    `2001:4860:4860::8888` and `2001:4860:4860::8844` when the host has a
    usable IPv6 route: a UDP `connect` towards `2606:4700:4700::1111`
    (which sends nothing) picks a global unicast source address that is
    not a 6to4 or Teredo tunnel's. Upstream
    reads `/etc/resolv.conf`; the port does that with `--nameservers
    system` (library: `Resolvers::System`). `system` is a keyword only on
    its own; in a list it is an invalid nameserver. `--strict-parity`
    keeps the public resolvers: for upstream's behaviour pass
    `--strict-parity --nameservers system`. Banners, mxcheck, WHOIS, page
    fetches and Chrome still resolve through the system resolver. An IPv6
    route that drops packets is handled by the DNS health layer
    (deviation 20), which marks those resolvers down.
26. **Warm DNS retry**, on by default; `--strict-parity` and
    `ScanOptions::strict_parity` turn it off. A lookup that ends in a
    lifetime timeout (5 s at the defaults) is tried once more, unless the
    scan was cancelled; down resolvers are left out as for any lookup. A
    lame-delegated lookalike can keep a recursive resolver busy for about
    5 s, so the first tool to ask loses the row while the cache warms; the
    retry finds it (measured: worknet.com). If the retry answers, the row
    is final; if it times out too, it counts as a timeout as before. It
    helps only when the recursion ends within about 7.5 s of the first
    attempt (micreosoft.com-type SERVFAILs after 5-19 s are not
    recovered); a candidate that never answers costs two lifetimes per
    lookup instead of one, and at the start of a real resolver outage
    lookups in flight cost 10 s instead of 5 s. Results differ from
    upstream only by rows upstream loses on a cold cache.
27. **Opt-in fuzzers.** `--fuzzers` (and `Fuzzer::generate`) also take
    `tld-typo` (typos of the last suffix label that are real ICANN TLDs:
    `github.co`, `github.cm`, `github.om`, `github.cam`, `github.bom`;
    never a name that is itself a public suffix, such as `example.er`
    under `*.er`) and
    `brand-tld` (`github-com.{com,net,org}`, `githubcom.{net,org}`). They
    run only when named, so default output is upstream's; the `--fuzzers`
    error message still lists only upstream's names. `OPT_IN_FUZZERS`
    lists them.
28. **Homoglyph fast mode** (opt-in). `--homoglyph-mode fast` (library:
    `HomoglyphMode::Fast`) keeps a homoglyph second-pass result only when
    it has at most one non-ASCII character; first-pass results are all
    kept. It can miss registered domains. The default, `normal`, is
    upstream's output. Unlike the other port options it is listed in
    `--help` (with `--phash-algo`, deviation 31, and `--extra-dns`,
    deviation 36, the only help deviations), with the warning that fast
    mode
    can miss registered domains; with `--strict-parity` on the command
    line, `--help` prints upstream's help byte for byte.
29. **Wildcard probe** (opt-in). `--wildcard-check` (library:
    `ScanOptions::wildcard_check`) marks each registered row with
    `wildcard`: whether `<16 random hex>.<parent> A` gets NOERROR, probed
    once per parent per scan (a second time if the first probe got
    neither NOERROR nor NXDOMAIN). Probes do not affect the DNS health
    handling (deviation 20). The field is printed in `-f json` and
    `-f csv` only with the flag (`Format::with_wildcard`); rows are never
    dropped.
30. **Resolver check** (opt-in). `--resolver-check` (library:
    `ScanOptions::resolver_check`, `Scanner::check_resolvers`,
    `ScanReport::resolver_warnings`) warns on stderr, before the scan,
    about each resolver that answers a random name under the origin's
    suffix or gives no NS answer for its TLD. Warning only.
31. **DCT pHash and reference self-score** (opt-in). `--phash-algo dct`
    (library: `ScanOptions::phash_algorithm`) scores with imagehash's DCT
    hash; a blank page then gets no `phash`. It is listed in `--help`
    (as `--homoglyph-mode` is). `ScanOptions::phash_reference_self_score`
    (library only) renders the pHash reference twice and reports their
    score. With `--phash-algo ahash` (the default) and without the
    self-score, pHash is upstream's.
32. **Progress line.** The terminal progress line has upstream's format,
    but counts the rows finished where upstream counts the rows taken from
    the queue, so its percent, eta and speed move differently while rows
    are in flight. Terminal only.
33. **Library format check.** The library `run()` rejects an unknown
    `format` with the CLI's "invalid output format" usage error; upstream's
    library mode skips that check.
34. **Library surface.** No public call returns a raw WHOIS reply (the
    library fills `whois_registrar` and `whois_created` only), there is no
    public browser handle (`probe_browser` and `phash_reference` only), and
    `Permutation` is a fixed struct with upstream's fields plus
    `dns_status`, `wildcard` and the opt-in `dns_spf`, `dns_dmarc` and
    `dns_caa` (deviation 36), not an open dict.
35. **Binary name.** The binary is `dnstwist-rust`, but `--version`, the
    help header and the TTY banner say `dnstwist 20250130` (the default
    User-Agent `dnstwist/20250130`), on purpose, for output parity.
36. **Extra DNS records** (opt-in). `--extra-dns` (library:
    `ScanOptions::extra_dns`; listed in `--help`, works with
    `--strict-parity`) adds the raw SPF (TXT at the domain, `v=spf1`),
    DMARC (TXT at `_dmarc.<domain>`, `v=DMARC1`) and CAA records, as
    `dns_spf`, `dns_dmarc` and `dns_caa`, to rows where NS, A, AAAA or MX
    answered; other rows get no extra query. CAA reads
    `0 issue "letsencrypt.org"`; bytes outside printable ASCII become
    `\ddd`. The lookups never change `dns_status`, never make a row
    registered and do not feed the DNS health handling (deviation 20);
    a failed lookup or no matching record leaves the field out. JSON
    lists them as arrays; CSV adds their columns only when a row has
    them; `cli` shows `SPF:`, `DMARC:` and `CAA:` after MX. In CSV and
    `cli` several records are joined with ` | ` (DMARC records contain
    `;`). Without the flag, output is unchanged and no extra query is
    sent.

Two minor choices are not numbered: the default thread count uses
`available_parallelism` where upstream uses `os.cpu_count()` (they can
differ under CPU quotas), and the default GeoIP database is
`GeoLite2-Country.mmdb` next to the executable, where upstream looks
beside `dnstwist.py`.

The full text of each deviation is in the design spec
(`docs/superpowers/specs/2026-11-29-pure-port-rebuild-design.md`).

## Reference harness

The golden fixtures in `tests/golden/` come from the pinned upstream. To
rebuild the reference environment and regenerate them (this needs network
access for the clone and pip, and Python 3.12.16):

```sh
tools/reference/setup.sh /path/to/ref
/path/to/ref/venv/bin/python tools/reference/golden.py \
  --upstream /path/to/ref --out tests/golden
```

Partial regeneration: `--scan-only` (only `tests/golden/scan/`, optionally
`--scenario NAME`), `--cli-only` (only `tests/golden/cli/`),
`--run-cli-only` (only `tests/golden/run_cli/`: upstream's real `run()`
for `--lsh` and the `--phash` checks), `--page-only`, `--lsh-only`,
`--phash-only` (under the `venv-phash` the setup script builds),
`--proxy-only` (macOS only) and `--signals-only` (only
`tests/golden/signals.json`).

A JSON fixture over 200 KiB is written gzip-compressed (`<name>.json.gz`,
level 9, with a fixed header: mtime 0, no file name, OS byte 255) and the
others plain; the tests read either form
(`tests/support/golden.rs`), and `tests/golden_fixtures.rs` checks the rule.
`tools/reference/gzip_cases.py` stores `gzip_cases.json` the same way. The
100,000-line dictionary input of `dict_read.json` is not stored: the fixture
records how to make it and its SHA-256, and the test makes it again.

The scan fixtures are produced without any real network traffic: each
scenario in `tools/reference/scenarios/*.json` runs upstream's `Scanner`
and `run()` against scripted fake servers (DNS, HTTP, SMTP, WHOIS, RDAP) on
127.0.0.1, with every socket operation confined to them. The Rust tests
replay the same scenarios against fake servers of their own and compare the
rows, the JSON and the CSV byte for byte.

## Testing

```sh
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo clippy --locked --all-targets --all-features -- -D warnings
cargo test --locked
cargo test --locked --all-features
cargo test --release -- --ignored   # timing test
RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --all-features
```

### The `test-hooks` feature

> **WARNING: release and distribution builds must NOT enable `test-hooks`
> (nor `--all-features`).** With it, the binary reads the environment
> variable `DNSTWIST_RUST_TEST_HOOKS` and lets it redirect every DNS query
> and TCP connection (banners, SMTP, WHOIS) to other addresses and bypass
> the private-target guard (deviation 21). It exists only for the
> process-level tests, which run the real binary against the fake servers.
> A binary built with it prints `dnstwist-rust: warning: test hooks active`
> on stderr whenever the variable is set. Without the feature the variable
> is ignored.

### Live comparison (opt-in)

`tools/live_compare.py` runs upstream and the Rust binary side by side on
real domains and compares their JSON. It is never run by `cargo test` or CI
and it sends real network traffic: every candidate permutation of every
domain you give it is a third-party domain. It refuses to run without
`--i-am-authorized`, which is your statement that you are authorised to
test those domains. By default only DNS lookups happen; `--with-banners`,
`--with-mxcheck` and `--with-whois` each add their own traffic.

```sh
tools/live_compare.py --upstream /path/to/ref --binary target/release/dnstwist-rust \
    --i-am-authorized --dry-run example.com   # print the command lines, run nothing
tools/live_compare.py --upstream /path/to/ref --binary target/release/dnstwist-rust \
    --i-am-authorized [--nameservers LIST] [--threads N] example.com
```

Fields that differ by design (`whois_*`, `mx_spy`, `dns_status`) are
ignored in the comparison.

### pHash parity check (opt-in)

`tools/phash_compare.py` serves a few local pages on 127.0.0.1 and prints
upstream's `HeadlessBrowser` pHash next to the one from `examples/phash.rs`,
with their `__sub__` score. It needs Chrome and the `venv-phash` python built
by `tools/reference/setup.sh`, and Selenium Manager may download chromedriver
from Google's Chrome for Testing site. It is never run by `cargo test` or CI.

```sh
cargo build --example phash
/path/to/ref/venv-phash/bin/python tools/phash_compare.py --upstream /path/to/ref \
    --example target/debug/examples/phash [--pages DIR]
```

## Licence

The `license` field in `Cargo.toml` is:

    Apache-2.0 AND MPL-1.1 AND MPL-2.0 AND BSD-3-Clause AND PSF-2.0 AND Unicode-3.0 AND ISC AND MIT-CMU

Apache-2.0 (see `LICENSE`) covers this project's own code and what derives
from dnstwist and ppdeep, with these exceptions:

- `src/tld.rs` is a port of the Python `tld` package and is licensed under
  the Mozilla Public License 1.1 (one of `tld`'s license options); its
  header carries the MPL-1.1 notice.
- `src/tld/effective_tld_names.dat.txt`, the embedded Public Suffix List,
  is under the Mozilla Public License 2.0.
- `src/idna/` ports Python `idna` (BSD-3-Clause).
- The CPython ports (`urllib.request` proxies, `http.client`, `gzip`,
  `urllib.parse`, `_strptime`, `str` and `re` behaviour) are under the
  Python Software Foundation License 2.0.
- The Unicode-derived tables are under the Unicode License v3.
- The dnspython ports (the resolver, RRset merging and rendering) are under
  the ISC License.
- The Pillow ports in `src/scanner/phash.rs` are under the MIT-CMU License.

Third-party notices, including the Python Software Foundation License for
the CPython-derived code and the Unicode License for the Unicode-derived
tables, are in `UPSTREAM-NOTICE.md`.
