# dnstwist-rust

Standalone Rust CLI for domain lookalike review. It provides
bounded dnstwist-compatible candidate generation, joins local registration
and Certificate Transparency (CT) observations, and offers an opt-in live
candidate scan.

## Build and run

Requires macOS or Linux and Rust 1.89 or later.

```sh
cargo build --release --locked
```

Set `DOMAIN` to a registrable domain to review:

```sh
target/release/dnstwist-rust generate "$DOMAIN" --format json
target/release/dnstwist-rust inspect "$DOMAIN" --evidence observations.json
target/release/dnstwist-rust scan "$DOMAIN" --modes omission,repetition --format json
```

`generate`, `inspect`, and `scan` accept a DNS hostname or HTTP(S) URL.
Candidate rules retain the hostname's subdomain. The v2 `various` mode
also generates the upstream forms that merge it into the edited label.
JSON reports the edited label and suffix as `scope` and includes `target`
when the full hostname differs. Generation, inspection, and snapshot comparison
run offline. `scan`, `scope lookup`, and `scope snapshot` make live requests.
The former `--state-dir` option is accepted for CLI compatibility but has no
effect. DNS TXT verification is no longer required.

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

Offline generation, DNS-only scans, and Python-compatible lists use the
pinned Python reference's default suffix split and suffix dictionary syntax.
They include valid DNS names emitted by the rules, including the built-in
suffix changes in `various`. Scans with live enrichment use the
Public Suffix List (PSL) to locate the label to edit. Their suffix dictionary
selects exact ICANN entries, and candidates need a registrable ancestor under
the allowed effective suffix. Unknown single-label entries such as `za`
in the common list do not add a suffix to these scans.

The tool canonicalizes names and deduplicates candidates while keeping
every matching reason. An explicitly included original appears first.
Candidates follow in order of earliest profile mode, then canonical name.
Both profiles return every eligible
candidate from a completed run. V2 has a shared limit of 65,536 attempted
expansions, including intermediate work and duplicate proposals.
A work-limit error returns no batch.

### Python-compatible reports

Add `--python-compatible` to `generate` or `inspect` for Python-style
reports. It defaults to v2 and terminal output. The default mode selection
includes the original row. Explicitly selected modes can report a candidate
equal to the original under the mode that produces it.
With explicit modes, `--dictionary` requires `dictionary` and
`--tld-dictionary` requires `tld-swap`. Generation with no candidates returns
usage status 2 in compatibility mode.

```sh
target/release/dnstwist-rust generate "$DOMAIN" --python-compatible --format json
target/release/dnstwist-rust inspect "$DOMAIN" --python-compatible \
  --upstream-report saved-python-scan.json --format csv --all
```

Compatible JSON and CSV export one `fuzzer` and `domain` per row plus
the saved scanner fields. If you select `--modes`, the first matching ordinary
mode in your list supplies the fuzzer label. `tld-swap` and `various` follow
ordinary modes in that order. The Python CLI can choose different labels
for overlapping candidates across runs because it uses an unordered set of
explicitly selected modes. Without `--modes`, Python's default mode
precedence applies. Rows are ordered by fuzzer and hostname. A fully
enriched group with the same fuzzer uses the first DNS A address plus
hostname as the secondary key. Compatible output shows the first DNS record
of each type by default. `--all` includes every supplied record.
`--registered` and `--unregistered` use timestamped local evidence when
provided, or the RDAP result in a native `--records` file. When importing
a saved Python report in compatibility mode, they can also use Python's
scanner-field filter for names in that report. Missing names match neither
filter. Native JSON and CSV export the timestamped
observations.
Compatible dictionary input preserves literal ASCII Punycode labels. The
work limits apply in both modes.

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

Add `--geoip-db FILE` to enrich these rows with the English country name
for their first IPv4 record, using a local GeoIP2 or GeoLite2 MMDB under
64 MiB.

```sh
target/release/dnstwist-rust inspect "$DOMAIN" \
  --profile offline-edits-v2 \
  --upstream-report saved-python-scan.json \
  --evidence observations.json --registered -o report.json
```

## Candidate-wide scan

`scan` is an opt-in live check of generated candidates. It defaults to the
16-mode profile and native JSON, with observations under each candidate's
`scan` field. In native mode, use `--include-original` to include the target.
It queries A, AAAA, NS, and MX records. DNS-only scans use the same
candidate set as offline generation and use the system resolvers from
`/etc/resolv.conf` by default. If the file has no usable resolvers or
cannot be read, specify them with `--nameservers`. This option accepts up
to four DNS or DoH resolvers. For a link-local IPv6 resolver, include its
interface name or index, for example `fe80::1%en0`. Use `--threads` for
1–32 workers (default 8). Scans with
live enrichment have a 4,096-candidate limit.
Native scans query A first. Python-compatible scans query NS first and
query MX only when NS returns records. Both follow aliases in DNS replies
and stop early only when the first query returns NXDOMAIN for the candidate
itself. Resolver failover retries individual record types and preserves
usable answers. A DNS referral does not count as a completed lookup.
The CLI exits with an error if it receives no DNS responses and writes a
warning to stderr if some lookups remain incomplete.
With custom resolvers, DNS-only scans send candidate queries only to those
resolvers. HTTP banner and page checks still use Google Public DNS for
public connection addresses.

To print only variants with at least one DNS record, including NS-only names:

```sh
target/release/dnstwist-rust scan "$DOMAIN" --registered --format list \
  --dictionary dictionaries/english.dict --tld dictionaries/common_tlds.dict
```

```sh
target/release/dnstwist-rust scan "$DOMAIN" \
  --modes omission,repetition,transposition \
  --banners --mxcheck --registration --format json -o scan.json
target/release/dnstwist-rust scan "$DOMAIN" \
  --modes omission,repetition --lsh ssdeep --format csv
```

`--banners` reads an HTTP `Server` header from the candidate's public address
and an SMTP greeting from the MX host with the lowest preference number.
`--mxcheck` makes an SMTP
`EHLO`/`MAIL FROM`/`RCPT TO` exchange with that MX host; it sends no message.
An `mx_spy` value means the exchange accepted the test recipient, which does
not establish that a mailbox exists or that the domain is being abused.
`--registration` (alias `--whois`) reads registrar and creation data from
registry RDAP when available. `--geoip-db FILE` adds a country for the first
IPv4 address. In native output, `--registered` keeps candidates with
positive DNS records and `--unregistered` requires a definite NXDOMAIN
for the candidate itself. In Python-compatible JSON, CSV, and terminal
output, `--registered` keeps rows with scanner fields, including DNS
failure markers, and `--unregistered` keeps rows without scanner fields.
Python-compatible `--format list` prints the generated names without
running a scan or applying the registration filters. Use the native list
format to print only DNS-active variations.

`--lsh ssdeep|tlsh` compares fetched candidate HTML to the original page.
`--lsh-url URL` overrides the reference page. `--phash` renders saved HTML
in the offline Docker renderer and compares screenshots; `--phash-url URL`
overrides its reference. `--screenshots DIR` writes candidate PNGs to an
existing directory when `--phash` is enabled. Candidate pages use `/`
without a query. The reference URL keeps its path and query.
`--useragent` sets the User-Agent. Web
requests pin to public DNS addresses, use only HTTP(S) standard ports,
and do not follow redirects. The offline renderer does not load remote
assets or execute page scripts, so visual scores can differ from a live
browser. The Docker renderer image described below is required for pHash.

The candidate scan is a set of signals for review. DNS records, banners,
SMTP replies, page similarity, and registration data do not by themselves
establish malicious use. `--python-compatible`
exports Python-style fields and ordering for the available observations.

## Local similarity and public records

Compare saved snapshots with `compare --algorithm ssdeep|tlsh|phash
REFERENCE CANDIDATE`. Use HTML files for ssdeep and TLSH and PNG
screenshots for pHash. Output is a JSON score from 0 to 100. A null score
means a digest could not be calculated, for example for a low-entropy
TLSH input. Each HTML file is limited to 4 MiB. Each PNG file is limited
to 16 MiB with a 64 MiB decode allocation limit.

```sh
target/release/dnstwist-rust compare --algorithm tlsh reference.html snapshot.html
target/release/dnstwist-rust compare --algorithm phash reference.png snapshot.png
target/release/dnstwist-rust scope lookup "$DOMAIN" \
  --registration --mx-check --banners > scope-records.json
target/release/dnstwist-rust inspect "$DOMAIN" --include-original --records scope-records.json
target/release/dnstwist-rust scope snapshot "$DOMAIN" --path / --output snapshot.html
docker build -t dnstwist-renderer:1 - < Dockerfile.renderer
target/release/dnstwist-rust render snapshot.html --output screenshot.png
target/release/dnstwist-rust render saved-page.html --scripts --output rendered.png
target/release/dnstwist-rust scope snapshot "$DOMAIN" --screenshot --output current.png
target/release/dnstwist-rust scope snapshot "$DOMAIN" --screenshot --scripts \
  --asset /assets/main.css --asset '/assets/main.js?v=2' --output bundled.png
target/release/dnstwist-rust scope snapshot "$DOMAIN" --screenshot \
  --asset /assets/main.css --follow-css-imports --output styled.png
```

`scope lookup` queries Google Public DNS for A, AAAA, NS and MX records
of one registrable domain. `--registration` additionally
reads registrar and creation-time data from the HTTPS registry RDAP service
listed by IANA. The JSON response includes the DNS response codes and
observation time. DNS results include records owned by the queried name.
An RDAP `not_found` response means the registry has no matching domain
object. A private-suffix tenant can exist without a registry record.

Native reports preserve the structured RDAP data. Compatible reports
export the registrar and creation date under the upstream field names.
DNS-only rows have unknown registration status. An RDAP `not_found`
result for a private-suffix tenant also has unknown registration status.

`--nameservers` takes up to four comma-separated resolver IPs or
HTTPS URLs with a `/dns-query` path. The tool tries the resolvers in
order and keeps one resolver's record sets together. Standard DNS tries
TCP if a UDP reply is truncated. Connection routing retains the fixed Google
resolver. For routing, the tool can use a public
address at the end of a CNAME chain in the DNS answer. HTTPS still validates
the certificate against the requested hostname.

`--mx-check` reports whether MX records are advertised, absent, or
explicitly disabled through null MX, and flags malformed null MX sets.
`--http-banner` reads the HTTPS status and `Server` header at the
requested hostname. `--smtp-banner` reads the first greeting on port 25
at the requested hostname's own public address. HTTPS uses certificate
validation and direct connections. SMTP checks stop after reading the
greeting and report its source IP. An SMTP greeting is unauthenticated
and can identify a shared server. The MX check works from DNS and does
not contact the exchanges. `--banners` (`-b`) enables both banner checks.

`scope snapshot` saves an HTML response over HTTPS from the requested
hostname. Use `--path` to set the path and query, and `--useragent` to
set the request header. The command pins its connection to a public IP
returned by Google DNS, validates TLS for the scope, and limits the
decoded HTML to 4 MiB. It rejects redirects and writes a new file.

`render` converts a saved UTF-8 HTML file into a 1366×768 PNG. Add
`--screenshot` to `scope snapshot` to capture and render the requested
page in one step. Both commands use the renderer image through the local
Docker socket. Chromium renders in a container with networking disabled
and no host mounts. The screenshot includes static markup, inline styles,
and stylesheets, images, fonts and media packaged as data URLs. Add
`--scripts` to run inline scripts and scripts in data URLs in the isolated
page. This flag also works with `scope snapshot --screenshot`.

Repeat `--asset PATH` with `scope snapshot --screenshot` to capture up to
eight assets of 512 KiB each from the requested HTTPS hostname, using the
same pinned address and certificate checks as the page. Supply paths
and optional queries exactly as the HTML references them. Rust packages
matching UTF-8 stylesheets and scripts, and PNG, JPEG, WebP or GIF image
sources as data URLs before rendering. Each supplied asset must match a
supported HTML reference. Add `--follow-css-imports` to bundle leading
`@import` rules from listed stylesheets. Rust resolves relative imports
against their stylesheet URL and fetches up to eight on the same
HTTPS origin, with at most four levels of nesting. Imported stylesheets
must be UTF-8 and pass the same TLS, size and redirect checks as
other assets. Cross-origin imports stay outside the bundle. The browser
loads embedded assets only. Page scripts run without network access.

Repeat `inspect --records FILE` to join up to 64 native `scope lookup`
reports in one offline inspection. Reports apply to exact candidate
matches. The latest lookup wins for each domain. Conflicting reports at
the latest timestamp are rejected. Use `--include-original` to include
the requested domain itself. Native output keeps the lookup time, DNS
response codes and check results under `records`. Python-compatible
output exports the available DNS, registration and banner fields.
`--geoip-db` works with either report source.

## Python feature comparison

The table compares the port with the [pinned Python implementation](https://github.com/elceef/dnstwist/blob/341395377f40761fe4152f43fd18eea757b6069a/dnstwist.py).

| Feature | Rust support |
| --- | --- |
| All 16 candidate modes | V2 implements every mode. V1 remains the nine-mode default. |
| Host and URL inputs, subdomains, original row | Both profiles accept hosts and HTTP(S) URLs. V2 adds the upstream subdomain combinations. |
| Dictionary and suffix inputs | Bounded wordlists and Python-style offline suffix input. Compatibility mode uses the Python CLI's literal Punycode wordlist behavior. |
| Candidate validity, deduplication and order | Rust canonicalizes names, applies work limits, and preserves all matching reasons in profile order. The tools can use different IDNA encoders and input suffix parsing. |
| List, terminal, JSON, CSV and file output | All four formats and exclusive file export are available. Python-compatible reports are opt-in. |
| Registration filters | Rust uses timestamped local observations, or Python's scanner-field filter in compatibility mode with a saved report. |
| DNS A, AAAA, NS, MX and record selection | `scan` queries candidates; `scope lookup` targets one domain. `--all` works in compatible reports. |
| Registration data and GeoIP | `scan --registration` uses registry RDAP for candidates and accepts a local GeoIP database. Python uses WHOIS. |
| HTTP and SMTP banners and MX check | `scan` reads candidate HTTP and MX SMTP banners and tests recipient acceptance. The scope lookup retains its HTTPS banner and DNS-only MX check. |
| ssdeep, TLSH, visual similarity and screenshots | `scan` scores fetched candidate HTML and can render static offline screenshots. Python's live browser can load remote assets and run page scripts. |
| Programmatic API | Rust exposes candidate generation, evidence import, report serialization, similarity, and GeoIP in its library. Python exposes its own module API. |

## Verification

```sh
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked --release
```

On macOS, `python3.12 tools/benchmark.py` also runs an offline CLI
fixture through the shipping binary with networking denied. To benchmark
shared v1 modes against upstream, add `--upstream /path/to/pinned/dnstwist.py`.
The script verifies the upstream checksum and requires matching fixture
signatures. To regenerate the 16-mode reference signatures, run
`python3.12 tools/reference.py /path/to/pinned/dnstwist.py --expanded` with
`idna` 3.7. Python is only needed for the reference and benchmark tools.

The installed-reference test compares candidate names and the entire ordered
Python-style report without network access. It uses the inputs in
[`reference-domains.txt`](tests/fixtures/reference-domains.txt), including
`github.com` and `microsoft.com`. Set `DNSTWIST_REFERENCE_DOMAINS` to a
space-separated list to run a different set. Use a Python environment with
the pinned dnstwist revision and `idna==3.7`.

```sh
DNSTWIST_REFERENCE_PYTHON=/path/to/venv/bin/python \
  cargo test --locked --lib compare_installed_python_on_requested_domains -- --ignored --nocapture
```

See [upstream attribution](UPSTREAM-NOTICE.md) and [license](LICENSE).
