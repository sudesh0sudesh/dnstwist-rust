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
            names = sorted({row["domain"] for row in generator.permutations()} - {domain})
            digest = hashlib.sha256("".join(f"{name}\n" for name in names).encode()).hexdigest()
            yield f"{domain}\t{mode}\t{len(names)}\t{digest}"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path, help="pinned upstream dnstwist.py")
    parser.add_argument("--bench", action="store_true")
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
    else:
        print(*fixtures(module), sep="\n")


if __name__ == "__main__":
    main()
