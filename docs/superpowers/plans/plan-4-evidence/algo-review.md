# dnstwist-rust: review of the algorithms

Repo HEAD 5f3e2dd, reviewed 2026-11-30. The review covered three areas: candidate generation, scanning (DNS, MX and registration) and similarity (screenshot hash and LSH). One reviewer proposed changes in each area, and a second reviewer challenged every proposal.

What was allowed: DNS lookups only, for lookalikes of dforensics.org, dfir.report, pentestpeople.com, worknest.com, github.com and microsoft.com, through the system resolver with at most 8 queries in flight. There was no HTTP, SMTP or WHOIS, so favicons, mx_spy behaviour and RDAP status could not be measured.

Binding rule used throughout: the default output must stay byte-identical to upstream. Anything that changes results has to be opt-in.

Evidence is under `/private/tmp/claude-501/-Users-sudesh-Documents-remote-olares-projects-dnstwist-rust/6906772a-9c2b-4097-b0a2-2e635462489e/scratchpad/algo/`, in the `generation/`, `scanning/` and `similarity/` folders (NOTES.md, yield.txt, results.jsonl, probe_*.out, *_stats.md).

**Caveat on every DNS number below.** The system resolver is an ISP resolver (194.168.4.100) with a WebSafe filter. It returns a block page at 81.99.162.48 with TTL 0 in place of the real records. It did this for 86 of the 484 registered rows: 23 % of microsoft's and 12 % of github's. Those rows count as "registered" for both tools, so parity is unaffected. They do inflate a few of the yields below, and I note where.

---

## 1. Verdict on the algorithms as they stand

**Generation. Correct, fast, and the volume is skewed.**
- I read all 17 fuzzers against upstream's `Fuzzer` and found no divergences. A `-f list` diff against upstream on 7 awkward domains (hyphens, digits, IDN, co.uk, com.br, subdomains, IDN-table TLDs) gave 0 differing lines.
- Generation is about 20x faster than upstream: 11 to 18 ms per reference domain, and 113 ms against 2.56 s for a label that yields 64k candidates. DNS takes minutes, so generation speed no longer matters.
- Weakness 1: homoglyph makes 94 % of the default rows (23,718 of 25,170). Most of those come from its second pass, which applies two diacritic or IDN substitutions, and they are almost never registered.
- Weakness 2: some classic squat shapes are never generated:
  - typo TLDs: .cm, .om, .cam;
  - www-prefix forms: wwwbrand.com;
  - the brand-com form for .com brands: `various` only makes brandcom.com when the TLD is .com, so microsoft-com.com, which is registered, never appears.

**Scanning. Correct and already lean.**
- The pipeline matches upstream: NS first, stop on NXDOMAIN, then A and AAAA (run in parallel in the port), then MX only if NS answered.
- It sends 1.00 to 1.18 queries per candidate, so there is nothing worth saving without changing output.
- No bugs found. The weaknesses are about how much each row can be trusted:
  - Resolver-fabricated answers: the 86 filtered rows above. Their banner, mxcheck, pHash and LSH values describe the ISP's block page, not the lookalike.
  - Parent-zone wildcards: 3 of 8 registered dotted candidates are wildcard-explained under a strict rule, 6 of 8 under a loose one.
  - A wildcard TLD: `.ph` answers any label.
  - Parking: 15 % of registered rows sit on parking or for-sale nameservers.
  - Defensive registrations: 26 % of microsoft's registered rows are on brand-protection registrars.

**Similarity. A faithful port of weak upstream algorithms.** These are upstream behaviours, not port bugs, and they stay as they are by default:
- **The "pHash" is really an 8x8 average hash (aHash).** On the live microsoft.com captures, 43 of the 59 genuine brand renders in rs.json scored below 50. The median was 27, which equals the highest score any negative got (AUC 0.904). A cookie bar alone cuts aHash recall to 14 %.
- **The reference is captured once, and timing decides the result.** microsoft.com scored 14 against itself in one upstream run because its reference was caught mid-fade. dforensics.org scored 0 against itself in every run.
- **The LSH normaliser is broken by greedy regexes.** `normalize()` first joins all whitespace, then applies `(action|src|href)=".+"` and `url(.+)` greedily. Each match runs to the end of the document, so ssdeep and TLSH only ever see the `<head>` preamble: a median of 442 of 6,782 bytes. A clone that only adds `<base href>` scores lower (ssdeep 79) than a different page of the same site (ssdeep 90).
- **ssdeep fails at both ends of the size range.** On inputs under 128 B, positives and negatives overlap. On 4 to 8 KB pages, 10 to 45 % of lightly edited copies score 0.

---

## 2. Improvements that keep the output identical

There is little to do here, and that is itself a finding. Generation and DNS are already near their floor.

1. **Document that the scan needs an unfiltered resolver** (cost: zero).
   - Say in the README and deployment notes to run with `--nameservers`, pointing at the deployment's own resolver or a non-filtering public one.
   - This removes the 12 to 23 % data corruption measured above. It uses an existing upstream flag, so parity holds.
   - Re-querying the filtered names through 1.1.1.1 returned the real data: workneste.com, githubg.com and pentestp.eople.com all came back with their actual records.
2. **Limit concurrent SMTP sessions per MX host to 1 or 2** (small cost; unmeasured).
   - The mx_spy verdict flips between rows that share one MX host: 3 hosts in rs and 4 in up, h-email.net among them. That pattern fits per-client throttling.
   - A per-host semaphore keeps upstream's check per candidate domain (RCPT to `<random>@<candidate>`) and should make the rs/up results more stable.
   - It needs an SMTP-authorised measurement before anyone relies on it.
3. **Recommend TLD dictionaries over combo dictionaries for small brands** (docs only).
   - Combo lists produced 0 hits for dforensics and pentestpeople and about 200 extra lookups per run.
   - TLD swaps produced 4 and 3 hits respectively.

Rejected in this category: faster generation (already 20x upstream), and running the MX lookup concurrently with A/AAAA (saves almost nothing, since MX only runs after NS answers).

---

## 3. Opt-in detection improvements, ranked

The ranking weighs confirmed yield against noise and cost, and gives most weight to how each idea does for the small brands, since those look most like the client's.

| # | Improvement | Switch | Crate | Measured yield | Per-domain notes | Verdict |
|---|---|---|---|---|---|---|
| 1 | **TLD-typo fuzzer**: apply omission, transposition, replacement and bitflip edits to the last suffix label, keeping only real ICANN single-label TLDs | new fuzzer name `tld-typo` (not in the default set) | none: embedded PSL plus a new membership helper in `src/tld.rs` | 20 candidates; 6 confirmed registered (30 %) plus 2 sinkholed by the resolver (github.cm, github.om) | .com brands only: github.cam/.co, microsoft.cam/.cm/.co, worknest.co. .org and .report brands get 0 (no edit is a real TLD). 3 to 5 of the hits go beyond `--tld common_tlds.dict`, which already has .co | **do** |
| 2 | **cc-SLD dictionary** `dictionaries/cc_slds.dict` (co.uk, com.au, us.com, co.za ...) | existing `--tld` | none (data file) | 192 candidates; 70 registered (36 %), after removing wildcard parents | github 25, microsoft 26, worknest 9, dfir 8, dforensics 1, pentestpeople 1 out of 32 each. Most github and microsoft hits are the brands' own (nsone, azure-dns). The worknest and dfir hits are third-party holders | **do**. Leave out co.com, de.com, eu.com, com.ph and ph (wildcards) and say why in a dated header |
| 3 | **www / ww / w** lines in `phishing.dict` | existing `-d` | none | 47 candidates; 7 registered (15 %), about 6 of them hostile (wwwmicrosoft.com is on azure-dns) | Only github and microsoft hit; the small brands got 0. None of these forms is generated today | **do**. Check that the single-letter `w` passes `parse_dictionary` (tests/golden_input.rs:156-168) |
| 4 | **brand-tld fuzzer**: brand-com.{com,net,org} plus the no-dash forms brandcom.{net,org} | new fuzzer name, off by default; must not be folded into `various` | none | 34 candidates; 3 registered (9 %). A spot check found 2 more no-dash hits (microsoftcom.org, githubcom.org) | Only microsoft (dash form) and github (no-dash) hit. Costs about 6 names per run. Drop .online and .site (0 hits) | **do** |
| 5 | **Wildcard probe**: per distinct parent of a registered candidate, resolve a random 16-character label; mark the row `wildcard`, never drop it | `--wildcard-check` / `ScanOptions` | none (reuses the random label from the health check and the suffix logic in tld.rs) | dotted candidates: 3 of 8 by exact A-set match, 6 of 8 by "the sibling resolves"; pentestpeople 2 of 3. Also catches `.ph` | Use the rule "the random sibling resolves". Exact A-set equality flaps on rotating parking pools. NS is no tie-breaker, because wildcard parents also answer NS. Leave the field out entirely unless the flag is on | **maybe** (cheap, modest value) |
| 6 | **Filtered-resolver check at run level**: at startup, confirm a random label gets NXDOMAIN and that a known apex answers NS; warn and suggest `--nameservers` if not | opt-in flag, warning only | none | Catches the 86-row filter. A per-row rule "A TTL 0 and NS NODATA" scored 86 TP / 0 FP / 0 FN, but it only fits this ISP's filter | Most filtering resolvers answer NXDOMAIN or 0.0.0.0, which no per-row rule can see. Item 1 in section 2 (`--nameservers`) is the real fix | **maybe**. The per-row `dns_filtered` field is optional on top |
| 7 | **Homoglyph fast mode**: in the second pass, keep only results with at most one non-ASCII character | library option / flag such as `--homoglyph-depth 1`; **not** a new fuzzer name | none (about 15 lines in `src/fuzzer/homoglyph.rs`) | Drops 19,235 of 25,170 candidates (76 %, roughly 4x less scan work). Loses 7 of 489 registered rows, all microsoft, all with two or more diacritics | The ASCII-only cut drops 91 % but loses 13 rows, among them recent njalla and Cloudflare registrations (rnıcrosoft.com, 2026-09-30), so it is rejected. The help text must say plainly that this mode loses results. It suits triage and large batches, not monitoring a high-value brand | **maybe** |
| 8 | **Leet fuzzer**: g→9, t→7, s→5, b→8, a→4, plus a deterministic full-leet form | new fuzzer name | none | 16 candidates; 4 registered (9ithub on Cloudflare, gi7hub on AWS, m1cr050ft, micro5oft) | Only famous brands hit; small brands 0 of 13. Phonetic rules: 3 of 6, ad hoc, and they drift into real words. Ship a trimmed phonetic set with leet or not at all | **maybe** |
| 9 | **Strict LSH normaliser**: non-greedy attribute and `url()` stripping, matching the regex in eval_lsh.py `norm_fixed` | `--lsh-normalize strict` | `regex` | On 1,250 local HTML pairs, AUC goes from ssdeep 0.832 / TLSH 0.888 to 0.982 / 1.000. A base-href clone scores 100 | Drop the synthetic base-href pair and upstream already scores 0.996 / 0.983. Strict mode drops "another page of the same site" from 90 to 0, and a phishing kit cloning the login page is exactly that case. The githob.com "ssdeep 100" was most likely a meta-refresh to github.com, not the normaliser. Re-evaluate with same-template pages counted as positives before shipping. Make TLSH the recommended hash in this mode | **maybe** |
| 10 | **Visible-text mode**: strip tags, scripts and styles, then feed the text to the existing ssdeep/TLSH | third value `--lsh-normalize text` | `scraper` or `lol_html` for extraction; `fast-tlsh` is already a dependency; no MinHash needed | Jaccard AUC 1.000, TPR 0.996 at zero FPR, on a documentation-heavy corpus | Adds nothing over item 9 on the clones that were tested. Needs a minimum text length, because SPA shells and empty pages all match each other | **maybe**, only after item 9 |
| 11 | **Better visual hash plus a reference sanity check** | `--phash-algo {dhash,dct}`; a `reference_self_score` field in the library only | `image_hasher` (unverified against image 0.25 offline) or about 20 lines by hand | aHash pooled AUC 0.940. dHash8 0.996 overall, 1.000 with the blank dforensics reference excluded. DCT pHash 0.9997 | **The two reviewers disagree.** dHash separates best once blank references are excluded, but on upstream's score scale it gives 130 false positives at a score of 50 or more (95 blank pages, plus non-blank pages against the dark github.com reference). DCT pHash gives 0 false positives on that scale at 95 % TPR, but `image_hasher`'s Mean+DCT collapses (AUC 0.65); it needs a median threshold and 4x resize, pinned by a golden test against Python imagehash. The real data contains no third-party clones with a different layout. The self-score is free and catches both blank and mid-animation references | **maybe**. Build the evaluation set first. Ship the self-score signal plus one hash, calibrated to its own threshold, then a 0 to 80 px shift search on top |
| 12 | **Parking label**: NS/MX on a label boundary against a provider list, emitting the provider name (for example `parking: "afternic"`) | `--parking FILE` | none (a data file) | 71 of 484 registered rows (15 %); small brands 4 of 39 | Leave out IP prefixes: those are shared AWS anycast addresses. The consumer could do this in about 20 lines from fields already in the output | **maybe**, ideally in the consumer |

---

## 4. Considered and rejected

- **ASCII-only second pass for homoglyph**: loses 13 recent registered microsoft squats, while the cut at one non-ASCII character (item 7) loses 7.
- **`homoglyph-lite` as a fuzzer name**: a new name would show in the fuzzer column and in `--fuzzers`, unlike upstream; a flag or library option avoids that.
- **Double edits**: 76k candidates. The yield follows brand size, so a length gate keeps the zero-hit long labels. Hits are mostly words or parked domains (bathub, workmet). About 890 hits extrapolated, not 1,440.
- **UTS #39 mixed-script confusables** (`unicode-security`, `confusables`): 0 of 70 registered, because registries reject mixed-script labels.
- **Extra keyboard layouts (Dvorak, Colemak)**: rejected without testing. Few users type on these layouts, so few typos to catch.
- **Dot-insertion, hyphen-drop and TLD bitsquat as separate fuzzers**: covered by existing fuzzers, or folded into item 1.
- **Embedding the dictionaries into the binary**: adds CLI surface that upstream lacks. A library caller can `include_str!` them.
- **Defensive-registration hint**: the same-registrar rule gives false positives (workbest.com via Cloudflare). Calling a row defensive is a policy choice that belongs in the consumer.
- **RDAP status and expiry fields**: hold and pendingDelete domains get NXDOMAIN, so the scan never looks them up. Recency is already available from `whois_created`.
- **Per-host MX verdict cache**: the RCPT verdict depends on the domain, and under throttling the cached answer would be a race winner. A per-host session cap is the right fix (section 2).
- **Certificate Transparency (crt.sh)**: outside DNS-permutation scope; not measured.
- **Best-of-N reference captures as a standalone feature**: the 48.6 % → 98.3 % gain pooled references from separate runs, and taking the max over N inflates negatives. A settled-capture wait is the better form, bundled with item 11.
- **Consent-overlay dismissal**: none of the 94 live captures has a darkening modal, and the bars that do appear are already handled by a better hash. If it is ever revisited: CSS-only, driven by `adblock-rust`, applied the same way to the reference and the candidates.
- **Favicon mmh3 and logo matching**: unmeasured, because they need HTTP. Revisit the favicon hash once clone reuse has been measured, with a test vector for signed `mmh3.hash` over `base64.encodebytes`. Drop logo matching.
- **Grid hashing, crop-resistant hashing, colour histograms, SSIM, pixel MAE**: no gain over dHash or pHash on the measured data.
- **A combined pHash16 + header-dHash score**: AUC 1.000, but tuned on the same data it was scored on.
- **IP-prefix parking rules**: the prefixes are shared anycast addresses and cannot be checked without HTTP.

---

## 5. Suggested order of work

1. **Data and docs only. No code; parity cannot break.**
   - Add `dictionaries/cc_slds.dict`, with a dated header that explains the wildcard exclusions.
   - Add the www, ww and w lines to `phishing.dict`.
   - In the README, say the scan needs an unfiltered resolver (`--nameservers`), recommend TLD dictionaries over combo dictionaries for small brands, and note that many TLD-swap hits are the brand's own defensive registrations.
2. **Two small opt-in fuzzers: `tld-typo` and `brand-tld`.**
   - Add a PSL membership helper restricted to ICANN TLDs.
   - Add a golden test showing the default `-f list` output is unchanged.
3. **Homoglyph fast mode** with the one-non-ASCII cut and help text that says it loses results.
4. **Scan-trust options:**
   - the wildcard probe (cache per parent; rule "the random sibling resolves");
   - the run-level filtered-resolver warning;
   - a per-host SMTP session cap, once an SMTP-authorised measurement shows it helps.
5. **Similarity, built on evidence before any code:**
   - Build a labelled set with real third-party clones. This needs HTTP to be authorised.
   - Expose `reference_self_score` in the library.
   - Choose dHash or DCT pHash with a threshold calibrated for it, then add the shift search and a settled-capture wait.
   - Re-evaluate the strict LSH normaliser with same-template pages counted as positives. Add text mode only if it then shows a gain.
6. **Last, and only if a client brand turns out to be famous enough to attract them:** the leet fuzzer and the parking label (preferably in the consumer).

Measurements still missing, which need permission beyond DNS:
- favicon reuse by clones (HTTP);
- SMTP behaviour of shared MX hosts;
- live HTML for the LSH modes;
- WHOIS, to split defensive registrations from hostile ones.
