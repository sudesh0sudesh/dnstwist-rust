# Extra DNS records: SPF, DMARC and CAA (short design)

Status: draft for approval, 2026-12-01. Small change on top of the pure-port
spec (`2026-11-29-pure-port-rebuild-design.md`); it becomes deviation 36.

## Why

The user's monitoring tools want more evidence about what a registered
lookalike is set up to do:

- **SPF / DMARC present** means the domain is prepared to send mail. A null
  SPF (`v=spf1 -all`) means the opposite (parked or defensive).
- **Later** (not now), the records can be compared with the original domain's:
  records that name the client's own domain (e.g. a DMARC `rua=` address at
  the original) suggest the client owns the lookalike; different ones suggest
  a phishing setup.

User decisions (2026-12-01):

- Collect the **raw records** for all three (SPF, DMARC, CAA), opt-in.
- **No labels or ownership verdicts now.** Comparison with the original is a
  possible future step, to be designed from measured data.

## Goals, non-goals, anti-goals

- Goal: opt-in raw `dns_spf`, `dns_dmarc`, `dns_caa` fields on registered
  rows, from the CLI and the library.
- Non-goals: labels, scores, comparison with the original, SPF `include:`
  expansion, DMARC organisational-domain fallback, CAA tree climbing,
  DNSSEC.
- Anti-goal: any change to default output. With the option off, every golden
  fixture and every byte of output stays as it is today, and no extra query
  is sent.

## Approaches considered

1. **Raw records, opt-in (chosen by the user).** Smallest, useful today,
   no thresholds to guess.
2. Raw records plus per-record match labels against the original. Deferred:
   needs data to calibrate (shared providers make "identical" weak evidence).
3. Measure on reference domains first. Not chosen; can still be done later
   with the option this change adds.

## Design

- **Switch:** CLI `--extra-dns`; library `ScanOptions::extra_dns: bool`
  (default `false`). Shown in `--help` with the other port options, not in
  upstream's help (same rule as the other opt-ins, deviations 27-28).
- **Which rows:** only rows that are registered after the upstream lookups
  (any `dns_*` answer). Unregistered, NXDOMAIN, timed-out and NotScanned
  rows get no extra queries.
- **Queries**, through the same resolvers, lanes, cancellation and health
  layer as MX:
  - `dns_spf`: TXT at `<domain>`; keep only records whose text starts with
    `v=spf1` (case-insensitive, followed by a space or end, RFC 7208 4.5).
  - `dns_dmarc`: TXT at `_dmarc.<domain>`; keep only records starting with
    `v=DMARC1` (RFC 7489 6.6.3).
  - `dns_caa`: CAA at `<domain>`, presentation form `flags tag "value"`,
    e.g. `0 issue "letsencrypt.org"`.
  - TXT character-strings in one record are joined with no separator
    (RFC 7208 3.3). Bytes outside printable ASCII (0x20-0x7E) become
    `\ddd` (decimal, dnspython's escape); `"` and `\` stay as they are in
    TXT text. In the CAA value, `"` and `\` are also backslash-escaped, as
    in dnspython's presentation form.
  - DMARC match follows RFC 7489's grammar: `v` (any case), optional
    spaces or tabs, `=`, optional spaces or tabs, `DMARC1` (exact case),
    then the end or optional spaces or tabs and `;`.
- **Values:** `Option<Vec<String>>` like the other `dns_*` fields. Absent
  when the option is off, on NXDOMAIN/NoAnswer, on timeout or failure, or
  when no record of the right kind exists. Sorted like the other `dns_*`
  lists.
- **Status and health:** the extra lookups never change `dns_status`
  (it keeps describing upstream's lookups), and they never make an
  unregistered row registered. (Changed while planning, see below.) They
  do **not** feed resolver health, like the wildcard probes (deviation 29):
  `_dmarc.` names very often get NXDOMAIN, and broken authoritative
  servers time out on TXT more than on A, so counting them could mark a
  healthy resolver as suspect and trigger rescans of rows that were fine.
  Rows that become NotScanned lose the three fields with the other `dns_*`
  fields. `--all` truncation does not apply to them (all records are kept).
- **Output:** JSON and the library's serde include the three fields only
  when present. CSV gets a column for each of the three fields that some
  row has, like every `dns_*` column upstream (so none with the option
  off, and fewer than three when no row has a field).
  The terminal (`cli`) format shows them after MX, in the same style.
  In CSV and the terminal format, several records in one field are joined
  with ` | ` (not upstream's `;`), because DMARC records contain `;`.
  `list` is unaffected (it does no DNS).
- **Cost:** up to three more queries per registered row, run in parallel
  with each other once the row is known to be registered.

## Left to the builder (plan)

Exact placement in `pipeline.rs` (a separate stage after
`lookup_after_ns`), lane/thread reuse, CSV column order, the terminal
format's exact wording, and the tests: fakes on 127.0.0.1 only, covering
SPF filtering, multi-string TXT, DMARC at `_dmarc.`, CAA presentation,
option-off output unchanged (goldens), and rows that are not registered
sending no extra queries.
