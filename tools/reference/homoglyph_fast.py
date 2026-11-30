#!/usr/bin/env python3
"""Write tests/golden/homoglyph_fast.json: the expected `-f list` rows of
the homoglyph fuzzer in the port's `fast` mode (Plan 4 Task A3, user
decision U-D4), which upstream lacks, and in upstream's own (`normal`)
mode for comparison.

Usage (from the repository root, with the venv built by setup.sh):

    DEST/venv/bin/python -I tools/reference/homoglyph_fast.py --upstream DEST \
        --out tests/golden/homoglyph_fast.json

The oracle is upstream's `Fuzzer._homoglyph` with one change: a
second-pass result is kept only when it has at most one non-ASCII
character. First-pass results are all kept. Everything else (IDNA
encoding, the FQDN check, deduplication) is upstream's `generate`.

Each case records, for `--fuzzers homoglyph` and for all fuzzers, the row
count and the SHA-256 of the sorted encoded domains joined with "\\n".
"""
import argparse
import hashlib
import json
import os
import sys

DOMAINS = [
    "dforensics.org", "dfir.report", "pentestpeople.com", "worknest.com",
    "github.com", "microsoft.com", "x.y.example.com",
    "xn--caf-dma.example.com",
]


def fast_homoglyph(self):
    md = lambda a, b: {k: set(a.get(k, [])) | set(b.get(k, [])) for k in set(a.keys()) | set(b.keys())}
    glyphs = md(self.glyphs_ascii, self.glyphs_idn_by_tld.get(self.tld, self.glyphs_unicode))

    def mix(domain):
        for i, c in enumerate(domain):
            for g in glyphs.get(c, []):
                yield domain[:i] + g + domain[i+1:]
        for i in range(len(domain)-1):
            win = domain[i:i+2]
            for c in {win[0], win[1], win}:
                for g in glyphs.get(c, []):
                    yield domain[:i] + win.replace(c, g) + domain[i+2:]

    def light(s):
        return sum(not c.isascii() for c in s) <= 1

    result1 = set(mix(self.domain))
    result2 = set()
    for r in result1:
        result2.update(x for x in mix(r) if light(x))
    return result1 | result2


def summary(domains):
    rows = sorted(domains)
    return {"count": len(rows),
            "sha256": hashlib.sha256("\n".join(rows).encode()).hexdigest()}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--upstream", required=True)
    ap.add_argument("--out", required=True)
    a = ap.parse_args()
    sys.path.insert(0, os.path.join(a.upstream, "dnstwist"))
    import dnstwist
    upstream = dnstwist.Fuzzer._homoglyph

    def rows(domain, fuzzers):
        f = dnstwist.Fuzzer(domain)
        f.generate(fuzzers=fuzzers)
        return {p["domain"] for p in f.domains}

    cases = []
    for d in DOMAINS:
        case = {"domain": d}
        for mode, impl in (("normal", upstream), ("fast", fast_homoglyph)):
            dnstwist.Fuzzer._homoglyph = impl
            case[mode] = {"homoglyph": summary(rows(d, ["homoglyph"])),
                          "all": summary(rows(d, []))}
        dnstwist.Fuzzer._homoglyph = upstream
        cases.append(case)
    with open(a.out, "w", encoding="utf-8") as fh:
        json.dump(cases, fh, indent=1, ensure_ascii=False)
        fh.write("\n")


if __name__ == "__main__":
    main()
