# dnstwist-rust

A Rust port of [dnstwist](https://github.com/elceef/dnstwist) (revision
`341395377f40761fe4152f43fd18eea757b6069a`, version 20250130): the library
crate `dnstwist` and the command line tool `dnstwist-rust`. There is one
code path and no profiles or modes. The goal is output that matches
upstream byte for byte, apart from the small, listed deviations below.
Everything is live: domain splitting, IDNA, all permutation generators and
dictionary readers, the scanner (DNS with dnspython's resolver semantics
including DoH, GeoIP, HTTP and SMTP banners, `mx_spy`, RDAP and WHOIS, LSH
with ssdeep or TLSH, and pHash through a local Chrome), the `json`, `csv`,
`list` and `cli` formats, the argparse-compatible command line, and the
library's one-call `run(Options)`.

## Build

Requires Rust 1.89 or later.

```sh
cargo build --release --locked
```

## Quick start

The command line is the same as dnstwist's; the binary is
`target/release/dnstwist-rust`. Scanning sends real traffic to every
candidate: use it only on domains you are authorised to test.

```sh
dnstwist-rust -f list example.com                  # candidates only, no network
dnstwist-rust -r -f json example.com               # scan, registered rows as JSON
dnstwist-rust -r --lsh tlsh -f json example.com    # add page similarity (LSH)
dnstwist-rust -r -p --phash-algo dct --screenshots /tmp/shots example.com   # pHash; needs Chrome
dnstwist-rust -r --extra-dns -f json example.com   # add SPF, DMARC and CAA records
dnstwist-rust -f list -d dictionaries/phishing.dict --tld dictionaries/common_tlds.dict example.com
```

DNS goes to Cloudflare and Google by default, not the system resolvers
(deviation 25). [docs/GUIDE.md](docs/GUIDE.md) has the usage detail, LSH
and pHash (Chrome, Docker, proxies, thresholds) and how to choose
dictionaries.

## Port options

Options upstream does not have. Only `--homoglyph-mode`, `--phash-algo`
and `--extra-dns` are listed in `--help`; the rest are hidden.

| Option | What it does | Deviation |
| --- | --- | --- |
| `--nameservers system` | Use `/etc/resolv.conf`, as upstream does, instead of the public resolvers | 25 |
| `--strict-parity` | Turn off the DNS health handling and warm retry; `--help` prints upstream's help | 20, 26 |
| `--dns-status` | Add `dns_status` to `json` and `csv` output | 20 |
| `--dns-outage-budget SECONDS` | Stop the scan after this long with every resolver down (default 60) | 20 |
| `--psl-file FILE` | Replace the embedded public suffix list for the run | 14 |
| `--allow-private-targets` | Lift the SSRF guard on private and loopback addresses | 21 |
| `--chrome PATH` | The Chrome binary for `-p` | 23 |
| `--phash-settle` | Wait for load-time fades to end before each screenshot | 23 |
| `--homoglyph-mode {normal,fast}` | `fast` gives far fewer homoglyph rows but can miss registered domains | 28 |
| `--wildcard-check` | Mark rows whose parent answers any name (`wildcard` in JSON and CSV) | 29 |
| `--resolver-check` | Warn before the scan about resolvers that filter or rewrite answers | 30 |
| `--phash-algo {ahash,dct}` | `dct` separates clones better; blank pages get no score | 31 |
| `--extra-dns` | Look up SPF, DMARC and CAA records of registered domains | 36 |

## Library

```rust
use dnstwist::{CancelToken, Error, Format, Options, ScanCallbacks};

fn main() -> Result<(), Error> {
    let mut options = Options::new("example.com".to_string());
    options.registered = true;
    let output = dnstwist::run(&options, &CancelToken::new(), ScanCallbacks::new())?;
    println!("{}", Format::new(&output.rows).json());
    Ok(())
}
```

`Fuzzer` and `Scanner` give the steps one by one. The API reference is in
rustdoc (`cargo doc --open`); [docs/GUIDE.md](docs/GUIDE.md#library) covers
callbacks, cancelling, validation and LSH and pHash, and
[`examples/scan.rs`](examples/scan.rs) is a full example.

## Deviations from upstream

1. **Errors.** Per-domain errors never abort the run.
2. **Broken pipe.** Exits quietly instead of a traceback.
3. **GeoIP.** `.mmdb` only; no legacy `GeoIP` C library fallback.
4. **Ceilings and caps.** Each network operation has a 4x-timeout wall-clock ceiling; WHOIS, RDAP, DoH, page and PNG sizes are capped.
5. **Upstream bugs.** Fixed only when the fix cannot change a correct result; each fix is listed here.
6. **RDAP first.** `-w` uses RDAP, then port-43 WHOIS, so registrar punctuation can differ.
7. **Loops.** WHOIS referrals and meta refreshes stop after 8.
8. **Determinism.** `--fuzzers` label precedence and the row order are always one of Python's outputs.
9. **Colours.** ANSI colours only when the output stream is a TTY (not `-o FILE`).
10. **Library `run()`.** Never prints; always returns sorted rows.
11. **`mx_spy`.** Needs a 2xx reply to RCPT TO; **Slow multi-line greetings** over 5 s time mxcheck out.
12. **CSV quoting.** RFC 4180 quoting; formula-injection protection is left to the consumer.
13. **IPv6 nameservers.** `--nameservers` accepts IPv6 addresses.
14. **`--psl-file`.** Opt-in replacement of the embedded suffix list.
15. **Control characters.** Escaped as `\xNN` in the `cli` format.
16. **DoH.** Works as dnspython 2.9.2 with its `doh` extra, over HTTP/1.1.
17. **Null MX.** No SMTP banner or mxcheck for `0 .`.
18. **No nameservers.** An empty resolver configuration is an error, not a hang.
19. **`DEBUG` text.** `dnstwist-rust: <msg>`; bad timeout tunables fall back to the defaults.
20. **DNS health handling.** Resolver probes, outage budget, rescans, per-row `dns_status` and stderr warnings (off with `--strict-parity`).
21. **SSRF guard.** Banners, mxcheck, WHOIS, candidate page fetches and Chrome never reach private or loopback addresses.
22. **Page fetches (LSH).** rustls TLS 1.2+; no `ftp:` or non-ASCII redirect hosts; **TLS fingerprint** differs from OpenSSL's.
23. **Browser (pHash).** DevTools instead of chromedriver; errors outside -100 to -199 render, and `ERR_BLOCKED_BY_CLIENT` only when the guard's refusal log is clear.
24. **`using proxy:` line.** Values in first-seen order.
25. **Default public resolvers.** Cloudflare and Google unless `--nameservers` is given.
26. **Warm DNS retry.** A lookup that times out is tried once more (off with `--strict-parity`).
27. **Opt-in fuzzers.** `tld-typo` and `brand-tld`, run only when named.
28. **Homoglyph fast mode.** `--homoglyph-mode fast`, which can miss registered domains.
29. **Wildcard probe.** `--wildcard-check` marks rows under wildcard parents.
30. **Resolver check.** `--resolver-check` warns about filtering resolvers.
31. **DCT pHash and reference self-score.** `--phash-algo dct` and the library's self-score.
32. **Progress line.** Counts finished rows, not rows taken from the queue.
33. **Library format check.** `run()` rejects an unknown `format`.
34. **Library surface.** No raw WHOIS text or browser handle; `Permutation` is a fixed struct.
35. **Binary name.** `dnstwist-rust`, but it still says `dnstwist 20250130`.
36. **Extra DNS records.** `--extra-dns` adds `dns_spf`, `dns_dmarc` and `dns_caa`.

Two minor choices are not numbered: the default thread count uses
`available_parallelism` where upstream uses `os.cpu_count()`, and the
default GeoIP database is `GeoLite2-Country.mmdb` next to the executable.

The full text of each deviation is in the design spec's
[Intentional deviations from upstream](docs/superpowers/specs/2026-11-29-pure-port-rebuild-design.md#intentional-deviations-from-upstream);
[docs/GUIDE.md](docs/GUIDE.md#deviation-notes) has a few further notes.

## Bundled dictionaries

The first five are unmodified copies of upstream's (checked by sha256 in
the tests); the last three are added here and opt-in only.

- `english.dict`, `french.dict`, `polish.dict`: word lists for `--dictionary`.
- `common_tlds.dict`, `abused_tlds.dict`: TLD lists for `--tld`.
- `phishing.dict`: combosquatting keywords and `www` prefixes for `--dictionary`.
- `abused_tlds_2026.dict`: TLDs from Interisle's "Phishing Landscape 2025" ranking, for `--tld`.
- `cc_slds.dict`: second-level suffixes such as `co.uk` and `com.au`, for `--tld`.

All are in `dictionaries/`. [docs/GUIDE.md](docs/GUIDE.md#choosing-dictionaries)
says which to choose.

## Testing

```sh
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
```

The golden fixtures come from the pinned upstream run against fake
servers. [docs/TESTING.md](docs/TESTING.md) has the full command list,
the reference harness, the `test-hooks` feature (never in release builds)
and the opt-in live comparisons.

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
