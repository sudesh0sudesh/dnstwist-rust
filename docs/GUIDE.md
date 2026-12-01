# dnstwist-rust guide

The detail behind the [README](../README.md): usage, LSH and pHash, the
bundled dictionaries, the library and notes on some deviations. Deviation
numbers refer to the README's
[list](../README.md#deviations-from-upstream); the full text of each is in
the [design spec](superpowers/specs/2026-11-29-pure-port-rebuild-design.md#intentional-deviations-from-upstream).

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
filter (see "Use an unfiltered resolver" under [Choosing dictionaries](#choosing-dictionaries) below).
`--strict-parity` does not change the resolvers.

Scanning sends real DNS queries (and with `-b`, `-m`, `-w` HTTP, SMTP and
WHOIS/RDAP traffic) for every candidate: use it only on domains you are
authorised to test. `--psl-file FILE` replaces the embedded public suffix
list for the run (deviation 14). It is hidden from `--help`, as are
`--strict-parity`, `--dns-status`, `--dns-outage-budget SECONDS` (deviation
20), `--allow-private-targets` (deviation 21), `--chrome PATH`
(deviation 23), `--phash-settle` (deviation 23, see
[LSH and pHash](#lsh-and-phash)), `--wildcard-check` (deviation 29) and
`--resolver-check` (deviation 30).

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
warning) cuts the homoglyph fuzzer's second pass to results with at most
one non-ASCII character: about 4 to 5 times fewer homoglyph rows
(github.com: 531 instead of 2,293). **Fast mode can miss registered
domains**: on the algorithm review's data it lost 7 of 489 registered
lookalikes, all with two or more diacritics. Use it for triage and large
batches, not to monitor a high-value brand. `--homoglyph-mode normal`, the
default, is upstream's output.

## LSH and pHash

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
  off`). Neither hash recognises "another page of the same site" (AUC
  0.74-0.82): that is LSH's job.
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

## Bundled dictionaries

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

## Choosing dictionaries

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

This example is [`examples/scan.rs`](../examples/scan.rs), which `cargo
test` builds. Running it sends real DNS queries: use domains you are
authorised to test.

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

## Deviation notes

The README lists each deviation in one line and the design spec has the
full text. These notes are the README's former detail that the spec does
not state in the same words.

- **Deviation 21 (SSRF guard), known limitation.** While a pHash scan
  runs, the guard is an unauthenticated proxy on 127.0.0.1 that other
  local users could use. In a container with no other users this does not
  arise.
- **Deviation 21, outcome.** A refused connection behaves like an
  unreachable host: the banner, `mx_spy`, `ssdeep`/`tlsh` or `phash` field
  is left absent, and a WHOIS lookup fails as on a connection error (the
  error goes to `on_debug`).
- **Deviation 28 (homoglyph fast mode), help.** `--homoglyph-mode`,
  `--phash-algo` (deviation 31) and `--extra-dns` (deviation 36) are the
  only port options listed in `--help`; with `--strict-parity` on the
  command line, `--help` prints upstream's help byte for byte.
