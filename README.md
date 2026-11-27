# dnstwist-rust

Standalone Rust CLI for offline lookalike review of domains you control. It
provides a bounded offline profile compatible with selected dnstwist edits,
plus local registration and Certificate Transparency (CT) evidence inspection.

## Build and run

Requires macOS or Linux and Rust 1.89 or later.

```sh
cargo build --release --locked
```

Set `DOMAIN` to a registrable domain you control. Start enrollment, create the
TXT record printed by the tool, and verify it before expiry:

```sh
target/release/dnstwist-rust scope begin "$DOMAIN"
target/release/dnstwist-rust scope verify "$DOMAIN"
target/release/dnstwist-rust generate "$DOMAIN" --format json
target/release/dnstwist-rust inspect "$DOMAIN" --evidence observations.json
```

`scope begin` prints the TXT owner, token, and expiration (Unix seconds).
The challenge lasts 15 minutes. `scope verify` requests only that TXT owner
at the fixed Google DNS-over-HTTPS endpoint. The receipt is valid locally for
30 days and records control observed at verification time.

The default state directory is `~/.dnstwist-rust`; `--state-dir` selects another
private directory. The directory and state files must be owner-only, with no
extended ACL. Treat the state-writing OS account and its host as trusted.
Generation and inspection use no network or external programs. A verified
scope confers no authorization over any result.

## Offline profile

`offline-edits-v1` supports omission, repetition, transposition, hyphenation,
addition, plural, vowel-swap, subdomain, and dictionary edits. Provide an
optional UTF-8 file of labels with `--dictionary FILE` (64 KiB and 512
nonempty lines maximum). The tool canonicalizes results to DNS A-labels,
filters them to the same public or private PSL suffix, deduplicates candidate
names, and keeps all matching supported edit reasons. It ranks by the
earliest mode in the profile, then by canonical name.

The batch cap is 200, with an explicit truncation indicator in JSON and a
warning on stderr. A hard work-limit error produces no batch. Compatibility
is measured per mode on reserved fixtures before the cap. Scope verification,
deterministic ordering, the cap, and output schemas are intentional
differences from upstream. The profile does not include upstream modes outside
the nine listed above or active candidate network checks.

`--format list` prints names only. JSON includes version, scope, profile,
truncation, candidates, and (for `inspect`) evidence arrays. CSV includes the
candidate and reasons, plus one row per matching observation, or a blank
observation when none matches. CSV prefixes text cells that start with a
formula marker, including full-width forms.
Usage errors return 2, runtime and validation errors return 1, and success
returns 0.

## Local evidence input

`inspect` reads a regular JSON file with up to 10,000 records and 1 MiB.
Supply a `version` of `1` and a `rows` array:

```json
{
  "version": 1,
  "rows": [
    {
      "domain": "candidate.test",
      "kind": "registration",
      "status": "registered",
      "source": "local sample",
      "observed_at": 1700000000
    }
  ]
}
```

Registration statuses are `registered`, `not_found`, and `unknown`.
CT statuses are `observed`, `not_observed`, and `unknown`. Domain comparisons
use canonical names. The file and each row must be JSON objects. `source` is
nonblank, has at most 128 characters, and contains no control characters.
`observed_at` is UTC Unix seconds. Equal observations are deduplicated; conflicting ones
retain their original times and sources. An empty evidence array means no
supplied observation matched. Neither evidence type establishes deployment
or abuse.

## Verification

```sh
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked --release
```

On macOS, `python3.12 tools/benchmark.py` also drives the verified-scope
fixture through the shipping binary with networking denied. To benchmark
against upstream, add `--upstream /path/to/pinned/dnstwist.py`. The script
verifies the upstream file checksum and requires matching fixture signatures.
For regenerating Python reference signatures, use Python 3.12 with
`idna` 3.7. Python is not required to run the Rust CLI.

See [upstream attribution](UPSTREAM-NOTICE.md) and [license](LICENSE).
