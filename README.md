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

`generate` and `inspect` accept a DNS hostname or HTTP(S) URL. They use
the URL's hostname and look up the verification receipt for its registrable
domain. Candidate rules retain the hostname's subdomain, and the v2
`various` mode also generates the upstream forms that merge it into the
edited label. JSON includes a `target` field when the hostname differs
from the verified `scope`.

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

`--fuzzers` is an alias for `--modes`, and `--tld` is an alias for
`--tld-dictionary`. Add `--include-original` to include the original
hostname in either profile, or explicitly select `*original` in v2.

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

The tool canonicalizes names and deduplicates candidates while keeping
every matching reason. An explicitly included original appears first.
Candidates follow in order of earliest profile mode, then canonical name.
Both profiles return every eligible
candidate from a completed run. V2 has a shared limit of 65,536 attempted
expansions, including intermediate work and duplicate proposals.
A work-limit error returns no batch.

Compatibility is tested on reserved Python reference fixtures, including
nested hostnames and IDNs.

`--format list` prints names only. `--format cli` prints Unicode hostnames,
reasons, and any evidence summary in tab-separated columns. JSON includes
version, scope, profile, candidates, and evidence arrays when supplied.
It retains `truncated: false`
for compatibility with existing readers. CSV includes the
candidate and reasons, plus one row per matching observation, or a blank
observation when none matches. CSV prefixes text cells that start with a
formula marker, including full-width forms. Use `-o FILE` or `--output FILE`
to write a new report file instead of stdout. Existing files are preserved.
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

`inspect -r` (`--registered`) and `inspect -u` (`--unregistered`) use
registration observations from `--evidence`. They select candidates whose
latest registration observations agree on `registered` or `not_found`,
respectively. Conflicting or unknown observations at that timestamp and
missing registration observations are excluded from both filters. The report
retains the full matched observation history for selected candidates.

### Saved Python reports

`inspect --upstream-report FILE` joins an existing dnstwist JSON report by
canonical candidate hostname. The import is limited to 1 MiB and 10,000 rows.
Imported text values are limited to 1,024 bytes each.
It preserves the DNS records present in the file, GeoIP, WHOIS fields,
HTTP and SMTP banners, MX check indicators, and ssdeep, TLSH, and pHash
scores. You can supply `--evidence` alongside the report when you also
have timestamped observations. Imported scanner fields appear in an
`upstream` object in JSON and in an `upstream` column on the first CSV row
for each matching candidate. `--format cli` shows them in the final column.

```sh
target/release/dnstwist-rust inspect "$DOMAIN" \
  --profile offline-edits-v2 \
  --upstream-report saved-python-scan.json \
  --evidence observations.json --registered -o report.json
```

## Python feature comparison

The table compares the port with the [pinned Python implementation](https://github.com/elceef/dnstwist/blob/341395377f40761fe4152f43fd18eea757b6069a/dnstwist.py).

| Feature | Rust support |
| --- | --- |
| All 16 candidate modes | V2 implements every mode. V1 remains the nine-mode default. |
| Host and URL inputs, subdomains, original row | Both profiles accept hosts and HTTP(S) URLs under a verified scope. V2 adds the upstream subdomain combinations. The original row is opt-in. |
| Dictionary and suffix inputs | Bounded Unicode wordlists and PSL-validated suffixes. Python handles literal Punycode dictionary entries differently. |
| Candidate validity, deduplication and order | Rust canonicalizes names, applies PSL and work limits, and preserves all matching reasons in profile order. Python's IDNA encoder and suffix parsing can yield different candidates. |
| List, terminal, JSON, CSV and file output | All four format types and exclusive file export are available. Terminal columns and machine-readable schemas are Rust-specific. |
| Registration filters | Rust uses explicit timestamped local observations. Python uses the presence of scanner results. |
| DNS A, AAAA, NS, MX and record selection | Rust imports the records present in a saved report. Live DNS scanning and custom scanner resolvers are Python features. |
| WHOIS, GeoIP, HTTP and SMTP banners, and MX check | Rust imports saved fields. Live lookup, banner collection and SMTP probing are Python features. |
| ssdeep, TLSH, visual similarity and screenshots | Rust imports saved scores. Page fetching, screenshot capture, and similarity calculation are Python features. |
| Programmatic API and live scanner controls | Python exposes a module API and scanner options. Rust ships a standalone CLI. |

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
