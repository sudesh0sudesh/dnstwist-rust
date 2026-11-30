# dnstwist-rust vs dnstwist 20250130: feature-by-feature parity review

- Port: `/Users/sudesh/Documents/remote/olares/projects/dnstwist-rust`, branch `dnstwist-expanded-offline`, HEAD 5f3e2dd, release binary `target/release/dnstwist-rust`.
- Upstream: `dnstwist.py` at rev 341395377f (version 20250130), run with the `venv-phash` interpreter (tld 0.13.2, idna 3.20, dnspython 2.9.2), `PYTHONHASHSEED=0`.
- Method: read upstream `dnstwist.py` end to end and the matching port code. Ran both tools side by side offline (`-f list`, `--help`, `--version`, error paths). A few runs used a dead local resolver (`--nameservers 127.0.0.1`) so the `cli`, `csv` and `json` output paths and the TTY banner and progress could be compared without internet traffic. Comparison script: `scratchpad/parity/feature-check/cmp.sh`, outputs in `scratchpad/parity/feature-check/out/`.
- **Plan 4 update (Task D1, fix-plan Tasks 10 and 12).** The five differences this review found unrecorded are now numbered deviations in the spec and the README: G7 is deviation 32, I3 33, I7 and I8 34, K5 35. Two side effects it noted are recorded beside their deviations: the mxcheck slow multi-line greeting (deviation 11) and the TLS fingerprint on page fetches (deviation 22, parity report U3). Rows that Plan 4 changed say so (D1: default resolvers, deviation 25; D2: warm retry, deviation 26, and MX alongside A/AAAA); the "Beyond upstream" table lists the Plan 4 options. The rest of the table describes HEAD 5f3e2dd as reviewed.
- Status key:
  - **MATCH**: same behaviour.
  - **BETTER**: same results, plus a fix or hardening, named.
  - **DIFF(n)**: a difference recorded as spec/README deviation n.
  - **DIFF(unrec)**: an observable difference that is not in the numbered deviation list.
  - **MISSING**: an upstream capability the port does not have.
  - **N/A**: an upstream code path that does not apply to the parity target (the "full install").

## 0. Live offline comparison results (both tools, same inputs)

| Case | Result |
| --- | --- |
| `-f list` on 18 reference inputs: google.com, americanexpress.com (14,773), paypal.com, foo.github.io, example.blogspot.com, example.k12.ca.us, shop.example.com.au, bbc.co.uk, bare `co.uk`, xn--caf-dma.de, münchen.de, www.amazon.co.jp, example.xn--fiqs8s, a full URL with userinfo, port, path, query and fragment, a.b.example.notarealtld.cs (7,244), sub.domain.example.org, ab.pl, xn--80ak6aa92e.com | stdout, stderr and exit code byte-identical in all 18 |
| `-d english/french/polish.dict`, `--tld common_tlds/abused_tlds.dict`, `-d english --tld common_tlds americanexpress.com` (15,079 rows, the spec's anchor) | byte-identical |
| The port's opt-in `phishing.dict` and `abused_tlds_2026.dict` read by both tools | byte-identical (the `#` header line is filtered by upstream's regex) |
| `--fuzzers` subsets (homoglyph,cyrillic / 'various, tld-swap' / '*original,bitsquatting' / ' OMISSION ' / '' / cyrillic giving only the original) | byte-identical |
| `--fuzzers` with 11 overlapping fuzzers on `google-maps.com` | Same domain set, but labels differ (deviation 8). The port's output was checked to equal upstream `Fuzzer.generate()` called with the fuzzers in upstream's default order. No `PYTHONHASHSEED` from 0 to 30 reproduced it by chance. |
| `--help`, `-h` anywhere, no arguments | byte-identical apart from argv[0] in the `usage:` line |
| `--version`, `--vers` (abbreviated) | byte-identical |
| 30 error and edge paths: bad format, `-t 0`, `-t -1`, `-t 1e3`, `-t x`, `-r -u`, `--lsh-url` without `--lsh`, `--phash-url` or `--screenshots` without `-p`, `--lsh example.com`, bad nameserver (`1.2.3.400`, `01.1.1.1`, a trailing comma), bad domain, `ftp://` scheme, IP literal, `ab--cd.com`, empty domain, bare `com`, two domains, unknown option, missing dictionary, non-UTF-8 dictionary, `--tld` without tld-swap, `--fuzzers nope`, `-d` without the dictionary fuzzer, `-o` to an existing file or a directory, `-o /dev/null`, `-o FILE` | stdout, stderr and exit status byte-identical |
| `-s` and `--ssdeep-url` deprecation warnings | byte-identical |
| `-g` with `GEOLITE2_MMDB` set to the test DB, or to a non-DB file | byte-identical (accepted, or the same `parser.error`) |
| Bad `REQUEST_TIMEOUT_DNS=abc` | Ignored by both (falls back to the default) |
| `--nameservers 2001:4860:4860::8888` | upstream exit 2 "invalid nameserver", port accepts (deviation 13) |
| `--nameservers https://dns.google/dns-query` | Both accept |
| `-f json`, `-f csv`, `-f cli` scans against a dead local resolver | stdout byte-identical. The port adds a stderr warning and exits 1 (deviation 20). |
| TTY run (`script`): banner, `started N scanner threads`, progress line format, trailing blank lines | Identical apart from the random colour digit and timing. The progress counts move differently (see G7). |

## A. Command-line options (argparse, L1255-1286)

| # | Upstream feature | Port status | Evidence (port) |
| --- | --- | --- | --- |
| A1 | `domain` positional (hostname or URL) | MATCH | `src/url.rs:442` `Url::parse`, `src/url.rs:496` `full_uri`; URL/IDN/invalid inputs tested |
| A2 | `-a/--all` | MATCH | `src/fuzzer/permutation.rs:206-241` (`dns_all` truncation), `src/run.rs` `select_rows` |
| A3 | `-b/--banners` | BETTER (dev 17 null-MX skip, dev 21 SSRF guard, dev 4 ceiling) | `src/scanner/banner.rs:138` `banner_http`, `:157` `banner_smtp`; `src/scanner/mod.rs:1062-1077` |
| A4 | `-d/--dictionary FILE` (UTF-8, `set(lower().splitlines())`, regex filter, errors exit 2) | MATCH | `src/fuzzer/input.rs:108` `dictionary_entry`, `:138` `read_dictionary`; `src/fuzzer/mod.rs:197` `dictionary()` |
| A5 | `-f/--format` cli/csv/json/list, "invalid output format" | MATCH | `src/run.rs:47` `FORMATS`, `src/run.rs` `validate_pre_output`; `src/cli/scan.rs:353-366` |
| A6 | `--fuzzers LIST` (strip, lower, set, subset check, message lists all names) | DIFF(8) (deterministic label precedence) | `src/run.rs:517-541`; `src/fuzzer/mod.rs:22` `DEFAULT_FUZZERS`, `:40` `ALL_FUZZERS`, `:288` `generate` |
| A7 | `-g/--geoip` | DIFF(3) (`.mmdb` only, no legacy GeoIP C); otherwise MATCH | `src/scanner/geoip.rs:32` path, `:52` open, `:61` lookup; `src/scanner/mod.rs:1041-1059` (`split(',')[0]`) |
| A8 | `--lsh [ssdeep\|tlsh]` (nargs `?`, const ssdeep, choices) | MATCH | `src/cli/args.rs:188`; `src/run.rs:31` `LSH_CHOICES`; `src/scanner/page.rs:326-347` |
| A9 | `--lsh-url URL` (requires `--lsh`, parsed by UrlParser) | MATCH | `src/run.rs` `validate_pre_output` / `validate_post_output_with` |
| A10 | `-m/--mxcheck` | BETTER (dev 11 needs RCPT 2xx, dev 17, dev 21) | `src/scanner/banner.rs:211` `mxcheck`; `src/scanner/mod.rs:1029-1039` (`domain != origin`) |
| A11 | `-o/--output FILE` (`x` mode, `/dev/null` `w`, opened between validation phases, leaves empty file) | MATCH (colours: dev 9) | `src/cli/mod.rs:416-430` |
| A12 | `-r/--registered` | MATCH | `src/fuzzer/permutation.rs:153` `is_registered`, `:206` |
| A13 | `-u/--unregistered` | DIFF(20) (rows left `NotScanned` are dropped unless `--strict-parity`) | `src/run.rs` `select_rows` |
| A14 | `-r` with `-u` mutually exclusive | MATCH | `src/run.rs` `validate_pre_output` |
| A15 | `-p/--phash` (render reference, pHash score per row, probe at validation, probe also with `-f list`) | DIFF(23) (CDP over a pipe instead of selenium/chromedriver; score identical) | `src/scanner/browser.rs:90` `WEBDRIVER_ARGUMENTS`, `:295` `chrome_arguments`; `src/scanner/page.rs:180-201` probe, `:350-415` render; `src/run.rs` probe in `validate_post_output_with` |
| A16 | `--phash-url URL` | MATCH | `src/run.rs` `validate_post_output_with` |
| A17 | `--screenshots DIR` (W+X access check, `{id:08x}_{domain}.png`) | MATCH (+ dev 23: screenshots of `NotScanned` rows deleted) | `src/scanner/page.rs:400-401`; `src/run.rs` (`nix::unistd::access`) |
| A18 | hidden `-s/--ssdeep` (deprecated, warns, sets lsh) | MATCH | `src/cli/args.rs:206`; `src/cli/mod.rs:397-404`; tested |
| A19 | hidden `--ssdeep-url` (deprecated, warns) | MATCH | `src/cli/args.rs:207`; `src/cli/mod.rs:405-411`; tested |
| A20 | `-t/--threads NUM` (int, default `min(32, cpu+4)`, at least 1) | MATCH (spec and README minor choice, unnumbered: `available_parallelism` stands in for `os.cpu_count`, which can differ under CPU quotas; equal here, 16) | `src/cli/args.rs:73` `default_threads`; `src/run.rs` threads check |
| A21 | `-w/--whois` | DIFF(6) RDAP first, WHOIS fallback; DIFF(7) referral cap 8; dev 4 (at most 4 port-43 lookups at once) | `src/scanner/registration.rs:169`, `:513` `rdap_fields`, `:586`; `src/scanner/registration/whois.rs:59-70` (IANA + 16-TLD table), `:63` `MAX_REFERRALS` |
| A22 | `--tld FILE` | MATCH | `src/fuzzer/input.rs:113` `tld_entry`, `:143`; `src/fuzzer/mod.rs:288-293` (`list.remove` once) |
| A23 | `--nameservers LIST` (IPv4 regex, DoH URL regex, "invalid nameserver") | BETTER (dev 13 IPv6; dev 16 DoH actually answers; Plan 4: the keyword `system`, dev 25) | `src/run.rs` `valid_nameserver` (also honours `$` matching before a trailing `\n`) |
| A24 | `--useragent STRING` (default `Mozilla/5.0 (<platform> <bits>-bit) dnstwist/20250130`) | MATCH | `src/cli/args.rs:67` `default_useragent`; used by the banner, page fetch and Chrome |
| A25 | `--version` (hidden, `dnstwist 20250130`) | MATCH | `src/cli/args.rs:218`, `:854` `version_text`; tested |
| A26 | `-h/--help` anywhere / no args: bold header + argparse help, `max_help_position=30`, `COLUMNS` wrapping | MATCH | `src/cli/mod.rs:352-371`, `:199` `columns`; `src/cli/args.rs:863` `help_text`; tested byte-identical |
| A27 | argparse mechanics: unique-prefix abbreviations, `--opt=value`, bundled short flags (`-rb`, `-t5`), `--`, usage + `prog: error:` + exit 2 | MATCH | `src/cli/args.rs:321-450`; `src/cli/mod.rs:329-333`; tested |
| A28 | Validation order and messages (L1327-1464) | MATCH | `src/run.rs:479-585` (`validate_pre_output`), `validate_post_output_with`; ~30 error paths tested byte-identical |
| A29 | "selected fuzzing algorithms do not generate any permutations" | MATCH | `src/run.rs` `Validated::generate` |
| A30 | `-f list` short-circuit (no scan; ignores -r/-u/-a/-w/-g/-b/-m/--lsh) | MATCH | `src/cli/mod.rs:458-463` |

## B. Fuzzers (Fuzzer, L503-897)

| # | Upstream feature | Port status | Evidence |
| --- | --- | --- | --- |
| B1 | `*original` | MATCH | `src/fuzzer/mod.rs:303-305` |
| B2 | `addition` (incl. per-hyphen-part insertion) | MATCH | `src/fuzzer/edits.rs:144` |
| B3 | `bitsquatting` | MATCH | `src/fuzzer/edits.rs:26` |
| B4 | `cyrillic` (all-or-nothing transliteration) | MATCH | `src/fuzzer/edits.rs:41` |
| B5 | `homoglyph` (ASCII + per-TLD IDN glyph tables, 2-pass mix, pair windows) | MATCH (BETTER speed: dedup during the 2nd pass) | `src/fuzzer/homoglyph.rs:22` `for_tld`, `:72` `mix`, `:129`; `src/fuzzer/tables.rs` |
| B6 | `hyphenation` | MATCH | `src/fuzzer/edits.rs:57` |
| B7 | `insertion` (qwerty/qwertz/azerty) | MATCH | `src/fuzzer/edits.rs:61`; keyboards in `src/fuzzer/tables.rs` |
| B8 | `omission` | MATCH | `src/fuzzer/edits.rs:75` |
| B9 | `plural` | MATCH | `src/fuzzer/edits.rs:131` |
| B10 | `repetition` | MATCH | `src/fuzzer/edits.rs:79` |
| B11 | `replacement` | MATCH | `src/fuzzer/edits.rs:86` |
| B12 | `subdomain` | MATCH | `src/fuzzer/edits.rs:98` |
| B13 | `transposition` | MATCH | `src/fuzzer/edits.rs:108` |
| B14 | `vowel-swap` | MATCH | `src/fuzzer/edits.rs:118` |
| B15 | `dictionary` (4 combos, skip if starts *and* ends with word, hyphen-part swaps) | MATCH | `src/fuzzer/mod.rs:197` |
| B16 | `tld-swap` (TLD file minus own suffix, may be 2 labels) | MATCH | `src/fuzzer/mod.rs:290-293`, `:314-318` |
| B17 | `various` (incl. the subdomain joins without `filter(None)`) | MATCH | `src/fuzzer/mod.rs:319-342` |
| B18 | Default selection and order; first fuzzer keeps the label on duplicates | MATCH (default); DIFF(8) for `--fuzzers` | `src/fuzzer/mod.rs:22-40`, `:288-347` |
| B19 | Post-generation punycode, dropping failures, then `VALID_FQDN_REGEX` | MATCH | `src/fuzzer/mod.rs:104-182` (`encode_into`, `keep`, `too_long_for_alabel`); `src/url.rs:536` `valid_fqdn` |
| B20 | `Fuzzer.permutations(registered, unregistered, dns_all, unicode)` | MATCH (the `unicode` decode keeps the name on a decode error where upstream raises; never reached from `run`) | `src/fuzzer/permutation.rs:206-241` |
| B21 | `Permutation.__lt__` sort | DIFF(8) (total order; equal to Python whenever Python's order is defined) | `src/fuzzer/permutation.rs:172-203` |

## C. Domain, TLD and IDN handling

| # | Upstream feature | Port status | Evidence |
| --- | --- | --- | --- |
| C1 | `domain_tld()` through `tld` 0.13.2 `parse_tld` + bundled PSL (private section, `// xn--` comment quirk, one exception per node, bare suffix, `rsplit` fallback) | MATCH | `src/tld.rs:63` embedded PSL, `:70` parse, `:109` `parse_tld`, `:161` `domain_tld`; tested via foo.github.io, k12.ca.us, co.uk, xn--fiqs8s |
| C2 | `ctld` 12-entry heuristic (only without `tld`) | N/A (not the parity target, per spec) | — |
| C3 | `idna.encode`/`decode` (idna 3.20 tables, Python 3.12 `unicodedata` 15.0, CONTEXTJ/O, bidi, NFC, `str.lower`) | MATCH | `src/idna/mod.rs:107` encode, `:143` decode, `:269` `check_label`, `:401` `check_bidi`, `:476` `py_lower`; `src/idna/punycode.rs` |
| C4 | stdlib `encodings.idna` fallback when `idna` is missing | N/A | — |
| C5 | `UrlParser` (scheme http/https only, `//` prefix, userinfo/port/path/query/fragment, hostname lowercasing, validation) | MATCH | `src/url.rs:170` `urlsplit`, `:430` `validate_domain`, `:442`, `:496` |
| C6 | IDN shown as Unicode in `cli` format when stdout is UTF-8 | MATCH (port always decodes; Python 3.12 on macOS/Linux is UTF-8 unless `PYTHONIOENCODING` says otherwise) | `src/format.rs:265` |

## D. Scanner (Scanner.run, L995-1166) and fields

| # | Upstream feature / field | Port status | Evidence |
| --- | --- | --- | --- |
| D1 | Resolver: `/etc/resolv.conf` with `search=[]`, or `configure=False` with `--nameservers`; `timeout=REQUEST_TIMEOUT_DNS`, `lifetime=timeout*retries`, EDNS 1232 flags 0, `rotate=True` | DIFF(25) since Plan 4: without `--nameservers` the port queries Cloudflare and Google; `--nameservers system` reads `/etc/resolv.conf` as upstream. Timing, EDNS and rotate MATCH | `src/scanner/dns/resolver.rs:47` `EDNS_PAYLOAD`, `:56`, `:172-215` |
| D2 | `dns_ns` / `dns_a` / `dns_aaaa` / `dns_mx`; NS first; NXDOMAIN short-circuit; MX only if NS answered; `!ServFail` on NoNameservers | MATCH (BETTER speed: A and AAAA, and since Plan 4 MX, run concurrently once NS answered; Plan 4 dev 26: a lifetime timeout is retried once, off with `--strict-parity`) | `src/scanner/mod.rs:997-1027`; `src/scanner/dns/resolver.rs:784` `answer_to_list` |
| D3 | `_answer_to_list` (string sort, MX preference dropped, trailing dot stripped, null MX gives `''`) | MATCH | `src/scanner/dns/resolver.rs:784` |
| D4 | UDP→TCP on truncation | MATCH | `src/scanner/dns/transport.rs:1-12` |
| D5 | DoH nameservers | BETTER (dev 16: works; the pinned upstream lacks `httpx`/`h2`, so its DoH never answers) | `src/scanner/dns/transport.rs` |
| D6 | getaddrinfo path when dnspython is missing | N/A | — |
| D7 | `geoip` (`dns_a[0]`, `.country.name`, `split(',')[0]`, exceptions to `_debug`) | MATCH (DIFF(3) legacy C lib) | `src/scanner/mod.rs:1041-1059`; `src/scanner/geoip.rs:61` (incl. the City-DB `TypeError` text) |
| D8 | `banner_http` (HEAD to `dns_a[0]`:80, 2.0 s, single `recv(1024)`, first `server: `) | BETTER (dev 21 guard, dev 4 ceiling) | `src/scanner/banner.rs:112` `send_recv_tcp`, `:138` |
| D9 | `banner_smtp` (MX hostname, IPv4, first line `220`, `[4:].strip()`) | BETTER (dev 17, dev 21) | `src/scanner/banner.rs:157` |
| D10 | `mx_spy` (`_mxcheck` EHLO/MAIL/RCPT, `REQUEST_TIMEOUT_SMTP`) | BETTER (dev 11: requires RCPT 2xx and reads whole multi-line replies; a greeting slower than 5 s per read times out, recorded under dev 11 since Plan 4) | `src/scanner/banner.rs:174` `read_reply`, `:203`, `:211` |
| D11 | `ssdeep` (ppdeep hash/compare, `3::` skip) | MATCH | `src/scanner/lsh.rs:43` `ssdeep_hash`, `:220` `ssdeep_compare`; `src/scanner/page.rs:337-339` |
| D12 | `tlsh` (py-tlsh hash, `TNULL` skip, `int(100 - min(diff,300)/3)`) | MATCH | `src/scanner/lsh.rs:264`, `:296`, `:301` |
| D13 | LSH skip rule (candidate final URL without query equals the reference's) | MATCH | `src/scanner/page.rs:218` `cut_query`, `:333` |
| D14 | LSH reference digest None/''/TNULL/3:: disables LSH silently; fetch error prints `str(e)`, exit 1 | MATCH | `src/scanner/lsh.rs:308` `lsh_disabled`; `src/cli/mod.rs:78` (`Error::Fetch` gives exit 1) |
| D15 | `UrlOpener`: headers (accept, gzip-or-identity, accept-language, UA), gzip by magic, meta refresh when 64<len<1024, `_normalize` regexes with their bugs, `verify` True/False | MATCH; DIFF(7) refresh cap 8; DIFF(22) rustls TLS 1.2+ (and its TLS fingerprint, recorded since Plan 4), 16 MiB caps, ceilings, no ftp, non-ASCII redirect hosts | `src/scanner/http.rs:155` `fetch_page`, `:166-177`, `:200` `opener_headers`, `:392` `normalize`, `:461` `meta_refresh_url` |
| D16 | Proxies from `urllib.getproxies()` (env + macOS system settings) | MATCH (BETTER: credentials never copied across redirects, dev 22 R9) | `src/scanner/proxy.rs` |
| D17 | `phash` (8x8 Lanczos grayscale, `int((1+e^((bc-ham)/bc)-e)*100)`, floor 0) | MATCH (PNG size limits: dev 4) | `src/scanner/phash.rs:33-36`, `:238` `lanczos`, `:255` |
| D18 | `HeadlessBrowser`: `WEBDRIVER_ARGUMENTS` in order, proxy-server string, excludeSwitches, no automation extension, page-load timeout, UA override with `Headless` removed | MATCH via CDP (DIFF(23) driver, discovery, error text; since Plan 4 the navigation errors chromedriver renders, `ERR_BLOCKED_BY_CLIENT` behind the refusal log, render in the port too) | `src/scanner/browser.rs:90`, `:279`, `:295`, `:317` `find_chrome` |
| D19 | One browser per worker thread | MATCH (BETTER: lazy launch, relaunch up to 3 times, process-group kill, temporary profile cleaned up, downloads contained) | `src/scanner/page.rs:350-390`; `src/scanner/browser.rs:463-532` |
| D20 | Rows rendered only when `dns_a or dns_aaaa` | MATCH | `src/scanner/page.rs:318-320`; `src/scanner/mod.rs:1080-1088` |
| D21 | `whois_registrar` / `whois_created` (`%Y-%m-%d`) | DIFF(6) (RDAP source); WHOIS fallback MATCH (regexes, the 9 strptime formats, IANA referral, 2 s) | `src/scanner/registration.rs:513`, `:551`; `src/scanner/registration/whois.rs:127`, `:259`; `src/scanner/registration/strptime.rs` |
| D22 | WHOIS on registered rows only, after the filter and the `-a` cut, for `'.'.join(domain_tld(d)[1:])` | MATCH (concurrent, output unaffected) | `src/cli/scan.rs:308-348`; `src/run.rs` `run` |
| D23 | A failure in one domain does not kill the scan (upstream: an exception inside `Scanner.run` kills that thread) | BETTER (dev 1, plus panic isolation) | `src/scanner/mod.rs:901-956`, test `one_domain_failure_does_not_abort` `:1222` |

## E. Output formats (Format, L1169-1235)

| # | Upstream feature | Port status | Evidence |
| --- | --- | --- | --- |
| E1 | `json` (indent 4, `sort_keys`, `ensure_ascii`) | MATCH | `src/format.rs:97` `json_str`, `:168`; dead-resolver run byte-identical |
| E2 | `csv` (fuzzer, domain, then sorted union; `,` gets quoted; lists joined by `;`; bool printed as `True`) | DIFF(12) (RFC 4180 quoting of `"`, CR and LF, and of list values); otherwise MATCH | `src/format.rs:120` `csv_str`, `:214-249` |
| E3 | `list` (domains in sort order) | MATCH | `src/format.rs:251`; 18 domains byte-identical |
| E4 | `cli` table: widths, `-` placeholder, `NS:`/`MX:`/`SPYING-MX:`/`HTTP:`/`SMTP:`/`REGISTRAR:`/`CREATED:`, `/geoip` with spaces removed, `SSDEEP/TLSH/PHASH` only when > 0 | MATCH; DIFF(15) control chars escaped; DIFF(9) colours only when the real output is a TTY | `src/format.rs:131` `escape_ctrl`, `:265-330` |
| E5 | Zero rows prints nothing | MATCH | `src/cli/scan.rs:353` |
| E6 | Row ordering | DIFF(8) | `src/fuzzer/permutation.rs:197` |

## F. Environment variables and tunables

| # | Upstream feature | Port status | Evidence |
| --- | --- | --- | --- |
| F1 | `REQUEST_TIMEOUT_DNS` (float, default 2.5, falls back on a bad value) | MATCH in the CLI; library opt-in (`ScanOptions::from_env`, ruling R18); DIFF(19) non-finite or negative falls back | `src/scanner/options.rs:59-75`, `:204` |
| F2 | `REQUEST_RETRIES_DNS` (int, 2; a multiplier) | MATCH (as F1) | `src/scanner/options.rs:69`; `src/scanner/dns/resolver.rs:218` |
| F3 | `REQUEST_TIMEOUT_HTTP` (5) | MATCH (as F1) | `src/scanner/options.rs:72` |
| F4 | `REQUEST_TIMEOUT_SMTP` (5, mxcheck only) | MATCH (as F1) | `src/scanner/options.rs:73` |
| F5 | `WEBDRIVER_PAGELOAD_TIMEOUT` (12.0) | MATCH (as F1) | `src/scanner/options.rs:74` |
| F6 | `GEOLITE2_MMDB` (default `GeoLite2-Country.mmdb` beside `__file__`) | MATCH (the default is beside the executable: a spec and README minor choice, unnumbered) | `src/scanner/geoip.rs:24-41`; `src/cli/mod.rs:254-259` |
| F7 | `DEBUG` (any value turns on `_debug` to stderr) | DIFF(19) (text `dnstwist-rust: <msg>` instead of `<file>:<line> <msg>`) | `src/cli/mod.rs:467`; `src/cli/scan.rs:378-381` |
| F8 | `socket.setdefaulttimeout(12.0)` | MATCH by construction (every port socket has an explicit timeout plus the dev-4 ceiling) | `src/scanner/banner.rs:65`, `src/scanner/net.rs` |
| F9 | `*_proxy` / `no_proxy` (urllib and Chrome) | MATCH | `src/scanner/proxy.rs:198` `environment` |
| F10 | `COLUMNS` (help wrapping, through argparse) | MATCH | `src/cli/mod.rs:199` |
| F11 | `PYTHONHASHSEED`-dependent output | DIFF(8) (made deterministic) | — |

## G. Terminal output, banners and progress

| # | Upstream feature | Port status | Evidence |
| --- | --- | --- | --- |
| G1 | Bold help header `dnstwist 20250130 by <marcin@ulikowski.pl>` (bold only on a TTY) | MATCH | `src/cli/mod.rs:354-369` |
| G2 | ASCII banner in a random colour (`time()%8+1`), cli format and TTY only, on stdout | MATCH (TTY run identical apart from the colour digit) | `src/cli/scan.rs:29-60`, `:231-233` |
| G3 | `using proxy: …` | DIFF(24) (first-seen order instead of set order) | `src/cli/scan.rs:241` |
| G4 | `fetching content from: URL ` + `> URL [n.n KB]` | MATCH | `src/cli/scan.rs:242-245`, `:63` |
| G5 | `rendering web page: URL` | MATCH | `src/cli/scan.rs:246` |
| G6 | `started N scanner threads` | MATCH | `src/cli/scan.rs:258-263` |
| G7 | Progress line every 0.2 s (`permutations: x% of N \| found \| eta \| speed qps`) | DIFF(32): same format and arithmetic, but `comp` counts *finished* rows where upstream counts rows *taken from the queue*. Percent, eta and qps therefore move differently while rows are in flight (seen in the TTY run). Cosmetic, TTY only. | `src/cli/scan.rs:72-84` (the comment admits it), `:95-134` |
| G8 | `WHOIS: domain (x%)` progress | MATCH in format. Lookups run concurrently, so lines appear in start order, not row order. | `src/cli/scan.rs:86-92`, `:332-336` |
| G9 | `WARNING: DNS features are limited…` (no dnspython) | N/A | — |
| G10 | `parser.error` for missing optional libraries (ssdeep, py-tlsh, PIL, Selenium, DNSPython, "DoH requires DNSPython 2.x") | N/A (all built in) | — |
| G11 | Colour codes decided from the real stdout at import | DIFF(9) | `src/cli/scan.rs:358-362`; `src/format.rs:8-21` |

## H. Signals and process exit

| # | Upstream feature | Port status | Evidence |
| --- | --- | --- | --- |
| H1 | SIGINT/SIGTERM handler after validation: `\nstopping threads... ` (only once workers exist), queue cleared, `KeyboardInterrupt` with `tracebacklimit=0`, no results | MATCH (dies by SIGINT, exit 130 as PID 1) | `src/cli/signals.rs:56-86`, `:93-107`; `src/cli/mod.rs:437-448` |
| H2 | Handler installed only after validation | BETTER/DIFF(23) (installed before the pHash probe and kills Chrome; upstream leaves a traceback there) | `src/cli/mod.rs:432-448` |
| H3 | `cleaner` decorator restores default handlers and `sys.argv` after `run()` | N/A for the CLI; BETTER for the library (the library installs no handlers at all) | `src/run.rs` `run` (no signal code) |
| H4 | `BrokenPipeError` caught in `__main__` | DIFF(2) (quiet exit 0) | `src/cli/mod.rs:56-63`, `:328` |
| H5 | Exit statuses: 0, 2 (`parser.error`), 1 (reference fetch or render failure) | MATCH; DIFF(20) adds exit 1 on a DNS outage or a SERVFAIL outage | `src/cli/mod.rs:326-337`; `src/cli/scan.rs:385-411` |

## I. Library `run(**kwargs)` and module API

| # | Upstream feature | Port status | Evidence |
| --- | --- | --- | --- |
| I1 | `run(**kwargs)` builds argv from kwargs, `parser.error` raises `Exception(msg)`, returns `list(map(dict, domains))` | DIFF(10): typed `run(&Options, &CancelToken, ScanCallbacks) -> Result<RunOutput, Error>`; never prints; always sorted (`list` included, where upstream returns an unsorted set) | `src/run.rs:56-122` `Options`, `:129-150` `Error`, `:682` `run` |
| I2 | Library mode still prints results to stdout (and prints the `list`) | DIFF(10) (never prints) | `src/run.rs:682-725` |
| I3 | Library mode skips the format check (`if not kwargs and …`), so any format string is accepted | DIFF(33): the port validates `format` in the library too ("invalid output format"). Recorded as deviation 33 (Plan 4 D1) in the spec and the README. | `src/run.rs` `validate_pre_output` (`FORMATS` check) |
| I4 | kwargs `output=FILE` writes the formatted output to a file | DIFF(10) (no `output` in `Options`; callers use `Format`) | `src/run.rs:56-96` |
| I5 | kwargs mode re-raises reference fetch/render exceptions | MATCH in spirit (`Error::Fetch` / `Error::Browser`); BETTER with `FetchErrorKind` | `src/run.rs:129-150`; `src/scanner/http.rs` |
| I6 | Module members `UrlParser`, `Fuzzer`, `Permutation`, `Format`, `Scanner`, `domain_tld`, `UrlOpener`, `pHash` | MATCH as Rust equivalents (`Url`, `Fuzzer`, `Permutation`, `Format`, `Scanner`, `domain_tld`, `fetch_page`, `PHash`) | `src/lib.rs:17-35` |
| I7 | Module members `Whois` (raw `text` + fields) and `HeadlessBrowser` | DIFF(34), API shape only. `Registration`/`fill_registration` fill the fields but expose no raw WHOIS text publicly (the extractors sit in `#[doc(hidden)] testing`). No public browser handle: `probe_browser` and `phash_reference` only. The spec leaves signatures to the builder. | `src/lib.rs:27-33`, `:40-66` |
| I8 | `Permutation` is an open dict (any key) | DIFF(34, API shape): a fixed struct with the 15 upstream fields plus `dns_status` (and, since Plan 4, `wildcard`). No observable output difference. | `src/fuzzer/permutation.rs:74-110` |

## J. Data files

| # | Upstream feature | Port status | Evidence |
| --- | --- | --- | --- |
| J1 | `dictionaries/english.dict`, `french.dict`, `polish.dict`, `common_tlds.dict`, `abused_tlds.dict` | MATCH (all 5 byte-identical, checked with `cmp`) | `dictionaries/` |
| J2 | Built-in tables: keyboards, glyphs, `glyphs_idn_by_tld`, `latin_to_cyrillic`, `WHOIS_TLD` | MATCH | `src/fuzzer/tables.rs`; `src/scanner/registration/whois.rs:70` |

## K. Platform, packaging, out-of-scope

| # | Upstream feature | Port status | Notes |
| --- | --- | --- | --- |
| K1 | Legacy `GeoIP` C library fallback | MISSING (recorded, dev 3) | `.mmdb` only |
| K2 | Selenium Manager auto-downloading Chrome for Testing | MISSING (recorded, dev 23) | the port only finds an installed Chrome or `--chrome PATH` |
| K3 | Windows support (`sys.platform == 'win32'` branches) | MISSING (spec non-goal) | macOS and Linux only |
| K4 | `webapp/` (Flask web UI/API) and `Dockerfile` in the upstream repo | MISSING (spec non-goal) | not part of `dnstwist.py` |
| K5 | Binary/entry point named `dnstwist` (`python -m dnstwist`) | DIFF(35, cosmetic): the binary is `dnstwist-rust` | `--version` and the help header still say `dnstwist 20250130`; usage shows argv[0] like upstream |

## Status counts (128 rows in sections A-K, each counted once by its primary status)

| Status | Count |
| --- | --- |
| MATCH (some rows also carry a minor recorded deviation or a BETTER note) | 83 |
| BETTER | 9 (A3, A10, A23, D5, D8, D9, D10, D23, H2) |
| DIFF (recorded deviation) | 26 (A6, A7, A13, A15, A21, B21, D1, D15, D18, D21, E2, E4, E6, F7, F11, G3, G7, G11, H4, I1, I2, I3, I4, I7, I8, K5) |
| DIFF (unrecorded) | 0 (G7, I3, I7, I8 and K5 were recorded as deviations 32-35 in Plan 4) |
| MISSING | 4 (K1 and K2 are recorded deviations; K3 and K4 are spec non-goals) |
| N/A | 6 (C2, C4, D6, G9, G10, H3) |

No upstream CLI option, fuzzer, output format, scanner field or environment variable is missing. Every behaviour difference that affects results is a recorded deviation (1-24 at review time; 1-35 after Plan 4). The five differences first found unrecorded are cosmetic (G7, K5) or affect only the shape of the library API (I3, I7, I8); Plan 4 recorded them as deviations 32-35. D1 moved from MATCH to DIFF(25) with the Plan 4 default resolvers.

## Beyond upstream

| Feature | One line |
| --- | --- |
| RDAP registration (dev 6) | `-w` asks the registry's RDAP service (IANA bootstrap, fetched once per run) before port-43 WHOIS. |
| DNS health handling (dev 20) | Suspect, probe and down states per resolver, a SERVFAIL-outage check, a single rescan of affected rows, an outage budget. A dying resolver no longer turns into "unregistered". |
| `DnsStatus` per row + `--dns-status` (dev 20) | Each row is Resolved, NxDomain, NoData, Timeout, ServFail or NotScanned, available in JSON and CSV on request. |
| `ScanReport` + stderr warnings + exit 1 (dev 20) | Timeouts, rows not scanned, outage and SERVFAIL outage are reported to the caller and to the shell. |
| `--strict-parity` / `--dns-outage-budget` (dev 20) | Hidden switches: health handling off, or a tunable outage budget. |
| SSRF guard (dev 21) | Banners, mxcheck, WHOIS (referrals included), page fetches and Chrome refuse loopback, private, link-local, metadata and other reserved targets. Chrome goes through an in-process guard proxy. `--allow-private-targets` opts out. |
| Null-MX safety (dev 17) | No connection to the local mail server for `MX 0 .`. |
| Correct `mx_spy` (dev 11) | Requires a 2xx reply to RCPT TO and reads whole multi-line replies. |
| RFC 4180 CSV (dev 12) and terminal-escape-safe `cli` output (dev 15) | Rows with `"`, CR or LF stay intact; hostile banners cannot inject ANSI sequences. |
| IPv6 nameservers (dev 13) and working DoH (dev 16) | `--nameservers` accepts IPv6. DoH works without the missing `httpx`/`h2` extra. |
| `--psl-file FILE` (dev 14) | Replaces the embedded public suffix list for a run. |
| `--chrome PATH` (dev 23) | An explicit browser path; Chrome is never downloaded. |
| Streaming callbacks | `ScanCallbacks::on_row` / `on_progress` / `on_debug`: rows reach the caller as each one finishes. |
| Cancellation | A cloneable `CancelToken` stops scans and registration lookups within about 100 ms; `Error::Cancelled`. |
| Typed errors | The `Error` enum (`Usage`, `Input`, `Scan`, `Fetch`, `Browser`, `Cancelled`) and the stable `FetchErrorKind` (Timeout, Connect, Tls, HttpStatus, Protocol, Decode, TooLarge, Cancelled). |
| Re-entrant library, env isolation | No global state; the WHOIS cache and Chrome are per run. Timeouts come from the environment only through `ScanOptions::from_env()`. |
| Two-phase validation API + building blocks | `validate_pre_output`, `validate_post_output`, `Validated::generate`/`scanner`, `Scanner::scan` on your own rows, `fill_registration`, `lsh_reference`, `phash_reference`, `probe_browser`, `fetch_page`. |
| `serde` feature | `Serialize` for `Permutation` with upstream's JSON names. |
| Resource bounds (dev 4, dev 7) | Wall-clock ceilings per network operation and per page fetch; size caps on WHOIS, RDAP, DoH, pages and PNG; WHOIS referral and meta-refresh loops capped at 8; at most 4 port-43 WHOIS lookups at once. |
| Deterministic output (dev 8) | Label precedence and sort order no longer depend on the hash seed. |
| No-resolver error (dev 18) | Fails cleanly where upstream spins forever. |
| Failure isolation (dev 1) | A failing or panicking row or callback never takes down the scan; Chrome launch retries, crash recovery, process-group kill, profile and downloads cleaned up (dev 23). |
| Signal handling around pHash (dev 23) | Ctrl-C during the browser probe kills Chrome cleanly. |
| Opt-in dictionaries | `dictionaries/phishing.dict` (48 combosquatting words) and `abused_tlds_2026.dict` (20 TLDs, Interisle 2025, source in the header line). |
| Performance | Changed-label-only IDNA encoding, an ASCII fast path, deduplication while generating, concurrent A/AAAA lookups, HTTP connection reuse, GeoIP DB loaded once, native threads. |
| `test-hooks` feature | Fake DNS, connect and resolve maps, injected candidates and proxies for hermetic tests (never in release builds). |
| Default public resolvers (dev 25, Plan 4) | Cloudflare and Google (IPv6 too with a global IPv6 route) instead of the system resolver; `--nameservers system`, `ScanOptions::resolvers`. |
| Warm DNS retry (dev 26, Plan 4) | One more resolution after a lifetime timeout; off with `--strict-parity`. |
| `tld-typo`, `brand-tld` (dev 27, Plan 4) | Opt-in fuzzers: ICANN-TLD typos of the suffix, and `brand-com.com`-style names. |
| `--homoglyph-mode fast` (dev 28, Plan 4) | About 76 % fewer homoglyph rows; can miss registered domains. |
| `--wildcard-check` (dev 29, Plan 4) | Marks rows whose parent answers a random sibling (`wildcard` in JSON and CSV). |
| `--resolver-check` (dev 30, Plan 4) | Warns about resolvers that answer names that do not exist. |
| `--phash-settle` (dev 23, Plan 4) | Waits up to 2 s for finite animations before each pHash screenshot. |
| `--phash-algo dct`, reference self-score (dev 31, Plan 4) | imagehash DCT pHash with a blank guard; `ScanOptions::phash_reference_self_score`. |
| `cc_slds.dict`, www/ww/w in `phishing.dict` (Plan 4) | Opt-in data for `--tld` and `--dictionary`. |
