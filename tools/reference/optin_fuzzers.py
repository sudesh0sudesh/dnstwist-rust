#!/usr/bin/env python3
"""Write tests/golden/optin_fuzzers.json: the expected rows of the opt-in
`tld-typo` and `brand-tld` fuzzers (Plan 4 Task A2), which upstream lacks.

Usage (from the repository root, with the venv built by setup.sh):

    DEST/venv/bin/python -I tools/reference/optin_fuzzers.py --upstream DEST \
        --out tests/golden/optin_fuzzers.json

The oracle is independent of the Rust code:

- the domain is split with upstream's `domain_tld`;
- `tld-typo` edits the last suffix label with upstream's own `Fuzzer`
  methods (omission, transposition, replacement, bitsquatting, vowel-swap,
  repetition, insertion: the edit set the algorithm review measured), and
  keeps an edit only when it is a TLD of the ICANN section of the embedded
  Public Suffix List (single-label suffix), or when the edited suffix is an
  ICANN public suffix (multi-label suffix, e.g. com.au -> com.ai); an edit
  whose registrable name would itself be an ICANN public suffix is dropped
  (`*.er` makes `example.er` one, so nobody can register it; `!www.ck`
  keeps `www.ck`);
- `brand-tld` writes `label-suffix.{com,net,org}` and
  `labelsuffix.{net,org}`, with the suffix's dots turned into `-` or
  dropped, under the original subdomain.
"""
import argparse
import json
import os
import sys

DOMAINS = [
    "dforensics.org", "dfir.report", "pentestpeople.com", "worknest.com",
    "github.com", "microsoft.com", "x.y.example.com",
    "xn--caf-dma.example.com", "www.a.co.uk", "shop.example.com.au",
    "example.xn--fiqs8s", "foo.example.ck", "foo.www.ck",
    "example.ee", "shop.example.cl", "www.cl",
]
EDITS = ("_omission", "_transposition", "_replacement", "_bitsquatting",
         "_vowel_swap", "_repetition", "_insertion")


def icann_section(psl):
    import idna
    rules, wild, exc, tlds = set(), set(), set(), set()
    inside = False
    for line in open(psl, encoding="utf-8"):
        s = line.strip()
        if "===BEGIN ICANN DOMAINS===" in s:
            inside = True
            continue
        if "===END ICANN DOMAINS===" in s:
            break
        if not inside or not s or s.startswith("//"):
            continue
        bang = s.startswith("!")
        r = ".".join(p if p.isascii() else idna.encode(p).decode()
                     for p in s.lstrip("!").split("."))
        if bang:
            # The exception's parent is a suffix (the PSL algorithm; the
            # tld package's trie marks it as a rule).
            exc.add(r)
            rules.add(r.partition(".")[2])
            continue
        tlds.add(r.split(".")[-1])
        if r.startswith("*."):
            wild.add(r[2:])
        else:
            rules.add(r)
    return rules, wild, exc, tlds


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--upstream", required=True)
    ap.add_argument("--out", required=True)
    a = ap.parse_args()
    sys.path.insert(0, os.path.join(a.upstream, "dnstwist"))
    import dnstwist
    root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    rules, wild, exc, tlds = icann_section(
        os.path.join(root, "src/tld/effective_tld_names.dat.txt"))

    def is_suffix(sfx):
        return sfx in rules or (sfx.partition(".")[2] in wild and sfx not in exc)

    def tld_typo(sub, dom, tld):
        last = tld.split(".")[-1]
        head = tld[: -len(last)]
        f = dnstwist.Fuzzer(last + ".com")
        edits = set()
        for m in EDITS:
            edits |= set(getattr(f, m)())
        edits.discard(last)
        keep = sorted(e for e in edits
                      if (is_suffix(head + e) if head else e in tlds)
                      and not is_suffix(f"{dom}.{head}{e}"))
        return [".".join(p for p in (sub, dom, head + e) if p) for e in keep]

    def brand_tld(sub, dom, tld):
        out = [f"{dom}-{tld.replace('.', '-')}.{t}" for t in ("com", "net", "org")]
        out += [f"{dom}{tld.replace('.', '')}.{t}" for t in ("net", "org")]
        return [".".join(p for p in (sub, o) if p) for o in out]

    cases = []
    for d in DOMAINS:
        sub, dom, tld = dnstwist.domain_tld(d)
        cases.append({"domain": d, "tld-typo": tld_typo(sub, dom, tld),
                      "brand-tld": brand_tld(sub, dom, tld)})
    with open(a.out, "w", encoding="utf-8") as fh:
        json.dump(cases, fh, indent=1, ensure_ascii=False)
        fh.write("\n")


if __name__ == "__main__":
    main()
