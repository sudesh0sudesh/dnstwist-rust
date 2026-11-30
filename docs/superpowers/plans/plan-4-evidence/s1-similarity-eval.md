# Plan 4 Task S1: similarity evaluation on a labelled live corpus

Date 2026-11-30, branch plan4. Authorised by U-D5. No product code changed.

The labelled index is `s1-corpus-index.csv` (ref, kind, page, label, reason). The corpus itself (HTML, renders, rendered DOM, proxy log), the scripts and the raw results stay outside the repo, under `scratchpad/plan4/corpus` and `scratchpad/plan4/s1`; `results.json` holds every scored pair.

## 1. How the corpus was built

**Traffic policy.**
- Every HTTP and Chrome request went through a local allowlisting proxy (`s1/guard_proxy.py`). It contacts only hosts that are a reference domain, a lookalike listed in `parity/live/*/{rs,up}.json`, or a subdomain of one; everything else gets 403 without being resolved.
- The proxy allows GET and CONNECT only. Inside Chrome, a CDP `Fetch` interceptor fails every non-GET request: 386 OPTIONS and 69 POST were blocked.
- Chrome's own resolver maps every name to NOTFOUND, so nothing can bypass the proxy.
- At most 4 fetches or renders (pages) ran at once, each render in a fresh Chrome profile. That bounds pages, not requests: each Chrome render fetched its subresources in parallel, so more than 4 requests were in flight through the proxy at times. No Chrome processes or profile directories were left behind.
- Names resolve through 1.1.1.1. The system resolver is the filtering ISP resolver: on a first direct pass, 80 lookalikes resolved to its block page, which redirects to the off-list `websafe.virginmedia.com`.
- Consequence: third-party subresources are refused. The proxy log shows 9,036 refused CONNECTs, for example `github.githubassets.com` and `c.s-microsoft.com`. Fresh GitHub renders are therefore unstyled; microsoft.com and worknest.com render almost completely. The visual set B below, made of scanner captures from the earlier parity runs with full rendering, covers the styled case.

**Pages.**

| part | count | source |
|---|---|---|
| reference homepages | 6 | 3 renders each, for self-scores |
| same-site pages | 48 positive, 6 excluded | up to 12 links from each reference homepage, plus GitHub product pages. Excluded: answered non-200, or resolved to the reference page itself |
| lookalikes | 417 | every row in rs/up.json with a pHash/ssdeep/TLSH value |
| other reference sites' pages | used as negatives | pentestpeople.com and worknest.com are one family, because pentestpeople.com redirects to worknest.com/secure/pentest-people, so they are never negatives for each other |

x.y.example.com and xn--caf-dma.example.com have empty rs/up.json and contribute nothing. One lookalike body (dfirreport.com) was quarantined by the host's antivirus and could not be read.

**Labels** (`s1/label.py`):
- **pos**: the HTTP or rendered final host is the brand (68 HTTP redirects, 2 script redirects), or the page is another page of the same site.
- **neg**: everything else, with the reason recorded: parked or placeholder, off-list redirect (a sale or parking network), error page, or unrelated content.
- Every brand-like title was checked by eye. worknestt.com is an unrelated Turkish shop and microsoftx.com an independent docs-diff tool; github0.com is a third-party "Sign in with GitHub" app and is the one manual override.
- **There are no third-party visual clones in the live data.** The positives are brand redirects, captured at different times and states, and same-template pages.

## 2. Measures

Every measure is scored on upstream's 0-100 scale, so thresholds compare directly with today's output. All three visual hashes give 64 bits and use `int((1+e^((64-ham)/64)-e)*100)`.

- **aHash8**: upstream's "pHash", verified bit for bit against `dnstwist.pHash`.
- **dHash8**: equal to `imagehash.dhash(8)` on all 896 scanner captures.
- **DCT pHash8 with a median threshold**: equal to `imagehash.phash(8)` on all 490 non-blank captures. On blank images the AC coefficients are floating-point noise, so the bits depend on the implementation (401 of 401 blank captures differ). S2 must treat blank input as a special case and must not use a blank image as a golden vector.
- **LSH**: ppdeep (ssdeep) and py-tlsh. TLSH scores `100 - min(diff,300)/3`. A missing hash scores 0, because upstream omits the field. The normalisers are:
  - `upstream`: the greedy regexes;
  - `strict`: non-greedy `(action|src|href)="[^"]*"` and `url\([^)]*\)`;
  - `text`: visible text, with script, style, noscript and comments removed.

Metrics: AUC with a 95 % bootstrap CI; the lowest integer threshold `t` with FPR ≤ 1 % (`t@1%`) and the TPR there; the same at FPR 0 (`t@0%`).

## 3. Visual results

| set | measure | AUC [95 % CI] | t@1% → TPR | t@0% → TPR |
|---|---|---|---|---|
| **VA** fresh renders (115 pos / 386 neg) | aHash8 | 0.911 [0.868, 0.948] | 37 → 0.78 | 40 → 0.76 |
| | dHash8 | 0.884 [0.838, 0.923] | 61 → 0.66 | 96 → 0.36 |
| | pHash8 | 0.899 [0.863, 0.939] | 28 → 0.70 | 28 → 0.70 |
| VA, redirect positives only (67) | aHash8 | 0.974 | 37 → 0.90 | 40 → 0.90 |
| | dHash8 | 0.988 | 61 → 0.97 | 96 → 0.48 |
| | pHash8 | 0.981 | 28 → 0.97 | 28 → 0.97 |
| VA, same-site positives only (48) | aHash8 | 0.821 | 37 → 0.63 | 40 → 0.56 |
| | dHash8 | 0.739 | 61 → 0.23 | 96 → 0.19 |
| | pHash8 | 0.784 | 28 → 0.31 | 28 → 0.31 |
| **VB** scanner captures (189 / 707) | aHash8 | 0.940 [0.918, 0.955] | 58 → 0.46 | 96 → 0.19 |
| | dHash8 | 0.996 [0.991, 1.000] | 72 → 1.00 | 101 → 0.00 |
| | pHash8 | 0.999 [0.998, 1.000] | 21 → 0.95 | 28 → 0.95 |
| **Pooled VA+VB** (304 / 1093) | aHash8 | 0.922 [0.903, 0.937] | 54 → 0.52 | 96 → 0.27 |
| | dHash8 | 0.950 [0.932, 0.965] | 69 → 0.87 | 101 → 0.00 |
| | **pHash8** | **0.961 [0.943, 0.974]** | **21 → 0.87** | **28 → 0.86** |

**Reading the table.**
- On the same page (redirects, scanner captures), dHash and pHash beat aHash clearly; aHash loses half its recall to timing and animation in VB.
- **None of the 8x8 global hashes detects "another page of the same site"** (AUC 0.74-0.82). That is a job for the LSH, below. aHash is slightly better there only because it rewards the shared header and background brightness.
- dHash has a long negative tail. Its FPR-0 threshold is 96-101, because a blank or near-blank reference matches every blank page. The dforensics.org reference is an expired Squarespace page that renders blank, with grey std 0.0. Its 95 against the blank dcforensics.org is the top dHash negative.
- pHash's negatives top out at 27, so `t@0%` equals `t@1%` or is close to it in every set. **Its calibrated threshold is stable across sets (21-28).** The other two move: dHash 47-72, aHash 37-58.

**Reference self-scores** (three independent renders, each in a fresh profile, plus a capture 2.5 s after load; the shipped `phash_reference_self_score` is instead a warm reload in the same browser):
- 100 under every hash for five references.
- microsoft.com gave aHash 95, dHash 95, pHash 75, because a Black Friday countdown banner changes between captures.
- The algo review's scanner runs saw 14 and 0, from mid-fade and blank references.

## 4. LSH results (HTTP bodies, as upstream fetches them)

Upstream skips LSH when the candidate's effective URL equals the reference's, so **68 of the 70 brand-serving lookalikes get no LSH value at all**. Visual similarity is the only signal that sees them. The rows below cover the 2 remaining redirects and the 48 same-site pages (50 positives) against 379 negatives.

| normaliser / hash | AUC [95 % CI] | t@1% → TPR | t@0% → TPR | no hash (pos/neg) |
|---|---|---|---|---|
| upstream / ssdeep | 0.949 [0.899, 0.989] | 56 → 0.86 | 63 → 0.86 | 0 / 0 |
| **upstream / TLSH** | **0.974 [0.948, 0.994]** | **40 → 0.88** | 82 → 0.60 | 0 / 2 |
| strict / ssdeep | 0.890 [0.830, 0.940] | 1 → 0.78 | 1 → 0.78 | 0 / 0 |
| strict / TLSH | 0.919 [0.860, 0.968] | 44 → 0.66 | 58 → 0.62 | 0 / 2 |
| text / ssdeep | 0.760 [0.690, 0.830] | 1 → 0.52 | 1 → 0.52 | 0 / 48 |
| text / TLSH | 0.865 [0.794, 0.919] | 50 → 0.50 | 54 → 0.50 | 1 / 111 |
| text of the rendered DOM / TLSH, same-site positives only | 0.923 | 50 → 0.58 | 53 → 0.56 | 0 / 125 |

The 2 redirect positives in this set are gkthub.com and microsovt.com. Both are script-redirect stubs, so the HTTP body holds no brand content, and every measure scores them 8 or lower. The fair LSH comparison is therefore the same-site-only one: upstream/TLSH reaches 0.989 there and strict/TLSH 0.941.

- The upstream normaliser keeps only the `<head>` preamble: 230-793 bytes per reference. That is exactly a template fingerprint, so it wins on same-template positives.
- The strict normaliser keeps 130-518 KB. Different pages of one site then diverge, which confirms the algo-review challenger's warning. Strict mode's only measured advantage remains the synthetic base-href clone from the algo review (local corpus, not live).
- Text mode is the weakest. Many negatives are too short to hash (TLSH TNULL for 111 of 379), and text that is shared across a site's pages is a small fraction of each page.

## 5. Recommendations for S2

1. **Visual: ship DCT pHash8 with a median threshold as `--phash-algo dct`.**
   - It has the best pooled AUC (0.961) and the most stable threshold.
   - Calibrated threshold on upstream's scale: **28**. FPR was 0 in every set at TPR 0.86 pooled: 0.97 on fresh redirects and 0.95 on scanner captures. Use 21 to allow about 1 % FPR, at TPR 0.87.
   - Keep the hash definition exactly as imagehash: greyscale, LANCZOS 32x32, unnormalised 2-D DCT-II, top-left 8x8, bit = coefficient > median of the 64.
   - Add a **blank guard**: grey std < 3 on either image means no score, or a flag, because the bits are noise.
   - Pin a golden test against imagehash on non-blank images only.
   - dHash is the runner-up (pooled 0.950, VB 0.996). Do not ship it without a blank guard: without one, its FPR-0 threshold is 96 or higher.
2. **`reference_self_score`: ship it, with a grey-std check beside it.** It costs one more load of the reference and catches animated references (microsoft.com, pHash 75). It does not catch a blank reference: dforensics.org renders blank every time, so its captures match and it is among the five that self-scored 100. The grey-std check (std below 3) is what flags it. Suggested warning when the self-score is below 80, or the reference's grey std is below 3.
3. **LSH: keep the upstream normaliser and recommend TLSH.** TLSH has the higher AUC in every normaliser (0.974 against 0.949 on the upstream normaliser). Calibrated thresholds on upstream's scale:
   - TLSH 40 (FPR 0.8 %, TPR 0.88), or 82 for FPR 0 (TPR 0.60);
   - ssdeep 56 (FPR 0.8 %, TPR 0.86), or 63 for FPR 0 (TPR 0.86).
4. **`--lsh-normalize strict`: not a winner on live data.** It loses 0.05 AUC on TLSH and 22 points of TPR at 1 % FPR. If S2 adds it anyway, for verbatim-clone recall on the synthetic evidence, the help text should say it misses other pages of the same site, and TLSH should be the paired hash (threshold 44 at 1 % FPR).
5. **`--lsh-normalize text`: do not ship.** It is the worst measure on both the HTTP bodies and the rendered DOM.

## 6. Limits

- There are no third-party clones with a different layout in the live data, so "clone" recall is measured on brand redirects and same-template pages only.
- Positives are dominated by microsoft.com (62 of 70 redirects).
- Fresh GitHub renders are unstyled, because of the first-party-only traffic policy.
- The small brands contribute 28 same-site positives and few lookalikes.
- Thresholds are calibrated on the same data they are reported on; the bootstrap CIs show how far they can be trusted.
