# Testing dnstwist-rust

How the port is tested against upstream dnstwist: the commands, the
reference harness that records the golden fixtures, the `test-hooks`
feature and the two opt-in comparisons against a live upstream.

## Commands

```sh
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo clippy --locked --all-targets --all-features -- -D warnings
cargo test --locked
cargo test --locked --all-features
cargo test --release -- --ignored   # timing test
RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --all-features
```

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

## The `test-hooks` feature

> **WARNING: release and distribution builds must NOT enable `test-hooks`
> (nor `--all-features`).** With it, the binary reads the environment
> variable `DNSTWIST_RUST_TEST_HOOKS` and lets it redirect every DNS query
> and TCP connection (banners, SMTP, WHOIS) to other addresses and bypass
> the private-target guard (deviation 21). It exists only for the
> process-level tests, which run the real binary against the fake servers.
> A binary built with it prints `dnstwist-rust: warning: test hooks active`
> on stderr whenever the variable is set. Without the feature the variable
> is ignored.

## Live comparison (opt-in)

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

## pHash parity check (opt-in)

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
