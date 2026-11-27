# dnstwist-rust

Standalone Rust CLI for offline lookalike review of domains you control. It
provides bounded dnstwist-compatible candidate generation and joins local
registration and Certificate Transparency (CT) observations.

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

## Offline profiles

- **`offline-edits-v1` (default):** omission, repetition, transposition,
  hyphenation, addition, plural, vowel-swap, subdomain, and dictionary.
- **`offline-edits-v2` (opt-in):** adds bitsquatting, cyrillic, homoglyph,
  insertion, replacement, tld-swap, and various, in that order. Both
  `generate` and `inspect` accept `--profile offline-edits-v2`. Add
  `--modes MODE[,MODE...]` to select unique modes by their names above.
  Omit `--modes` to enable all 16.

Both profiles accept `--dictionary FILE`, a UTF-8 label list limited to 64 KiB
and 512 entries. The bundled English, French, and Polish lists are opt-in.
V2 also accepts `--tld-dictionary FILE` when `tld-swap` or `various` is enabled.
The file is limited to 16 KiB and 128 entries. Both list types ignore blank
lines and `//` comments.

```sh
target/release/dnstwist-rust generate "$DOMAIN" \
  --profile offline-edits-v2 --modes omission,dictionary,tld-swap \
  --dictionary dictionaries/english.dict \
  --tld-dictionary dictionaries/common_tlds.dict --format json
```

Candidates must have a registrable ancestor and an effective suffix under
the pinned Public Suffix List (PSL). The enrolled public or private suffix
is allowed by default. Only `tld-swap` and `various` can emit results under
an alternate suffix, and only from the selected suffix dictionary. Unknown,
private, and malformed entries reject the entire file. The bundled common
suffix list omits upstream's `za`, which has no exact ICANN match in the
pinned PSL. The bundled abused suffix list is unchanged.

The tool canonicalizes names, excludes the source, and deduplicates
candidates while keeping every matching reason. It ranks by earliest
profile mode, then canonical name. Both profiles return every eligible
candidate from a completed run. V2 has a shared limit of 65,536 attempted
expansions, including intermediate work and duplicate proposals.
A work-limit error returns no batch.

Compatibility is tested on reserved Python reference fixtures.
Scope verification, PSL filtering, ordering, work limits, and output schemas
can change the final results compared with upstream. Upstream's active
candidate checks are outside these offline profiles.

`--format list` prints names only. JSON includes version, scope, profile,
candidates, and (for `inspect`) evidence arrays. It retains `truncated: false`
for compatibility with existing readers. CSV includes the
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

On macOS, `python3.12 tools/benchmark.py` also runs the verified-scope
fixture through the shipping binary with networking denied. To benchmark
shared v1 modes against upstream, add `--upstream /path/to/pinned/dnstwist.py`.
The script verifies the upstream checksum and requires matching fixture
signatures. To regenerate the 16-mode reference signatures, run
`python3.12 tools/reference.py /path/to/pinned/dnstwist.py --expanded` with
`idna` 3.7. Python is only needed for the reference and benchmark tools.

See [upstream attribution](UPSTREAM-NOTICE.md) and [license](LICENSE).
