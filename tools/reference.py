"""Fixture-only offline reference for the pinned upstream candidate rules."""

import argparse
import hashlib
import importlib.util
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
SOURCE_SHA256 = "18829fce703a79339ab858bb5c7d8042233c78466f724b4ab6eb6776784ee6ad"
MODES = (
    "omission", "repetition", "transposition", "hyphenation", "addition",
    "plural", "vowel-swap", "subdomain", "dictionary",
)
DOMAINS = (ROOT / "tests/fixtures/domains.txt").read_text().splitlines()
WORDS = ["a", "guide"]
REPEATS = 100
EXPANDED_MODES = MODES + (
    "bitsquatting", "cyrillic", "homoglyph", "insertion", "replacement", "tld-swap", "various",
)
EXPANDED_DOMAINS = (
    "example.com", "example.net", "aab-c.test", "aa.test",
    "xn--caf-dma.test", "xn--strae-oqa.test", "aab.example.test",
    "x.y.example.com", "www.a.test",
)
SUFFIXES = ["com", "net", "org", "co.uk"]


def upstream(path):
    if hashlib.sha256(path.read_bytes()).hexdigest() != SOURCE_SHA256:
        raise SystemExit("upstream source checksum does not match the pin")
    spec = importlib.util.spec_from_file_location("pinned_dnstwist", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def fixtures(module):
    for domain in DOMAINS:
        if domain not in {"example.com", "example.net", "example.org"} and not domain.endswith(".test"):
            raise SystemExit("reference only permits reserved fixtures")
        generator = module.Fuzzer(domain, dictionary=WORDS)
        for mode in MODES:
            generator.generate(fuzzers=[mode])
            names = {row["domain"] for row in generator.permutations()} - {domain}
            yield signature(domain, mode, names)


def expanded_fixtures(module):
    if module.idna.__version__ != "3.7":
        raise SystemExit("expanded reference requires idna==3.7")
    for domain in EXPANDED_DOMAINS:
        union = set()
        for mode in EXPANDED_MODES:
            generator = module.Fuzzer(domain, dictionary=WORDS, tld_dictionary=SUFFIXES)
            if domain == "aab.example.test":
                # Use a reserved composite suffix to exercise the multi-label branches.
                generator.subdomain, generator.domain, generator.tld = "", "aab", "example.test"
            generator.generate(fuzzers=[mode])
            names = {row["domain"] for row in generator.permutations()} - {domain}
            union.update(names)
            yield signature(domain, mode, names)
        yield signature(domain, "*union", union)


def signature(domain, mode, names):
    digest = hashlib.sha256("".join(f"{name}\n" for name in sorted(names)).encode()).hexdigest()
    return f"{domain}\t{mode}\t{len(names)}\t{digest}"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path, help="pinned upstream dnstwist.py")
    action = parser.add_mutually_exclusive_group()
    action.add_argument("--bench", action="store_true")
    action.add_argument("--expanded", action="store_true")
    args = parser.parse_args()
    module = upstream(args.source)
    if args.bench:
        expected = (ROOT / "tests/fixtures/parity.tsv").read_text().splitlines()
        sent = 0
        for _ in range(REPEATS):
            rows = list(fixtures(module))
            if rows != expected:
                raise SystemExit("Non-comparable: timed candidate identities differ")
            sent += sum(int(row.split("\t")[2]) for row in rows)
        print(sent)
    elif args.expanded:
        print(*expanded_fixtures(module), sep="\n")
    else:
        print(*fixtures(module), sep="\n")


if __name__ == "__main__":
    main()
