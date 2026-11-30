#!/usr/bin/env python3
"""Opt-in live comparison of upstream dnstwist and the Rust binary.

    tools/live_compare.py --upstream DEST --binary PATH --i-am-authorized \
        [--nameservers LIST] [--threads N] [--with-banners] [--with-mxcheck] \
        [--with-whois] [--dry-run] DOMAIN [DOMAIN...]

This tool is never run by `cargo test` or CI. It sends real network traffic.
Every candidate permutation of every DOMAIN is a third-party domain: only run
it on domains you are authorised to test. By default only DNS lookups happen;
banners, mxcheck and whois each need their own flag.

DEST is the directory built by tools/reference/setup.sh. Argument validation
finishes before any subprocess starts. --dry-run prints the command lines and
stops.
"""

import argparse
import json
import os
import re
import shlex
import subprocess
import sys
from pathlib import Path

MAX_THREADS = 4
RUN_TIMEOUT = 3600
# fields that differ by design: whois_* (deviation 6), mx_spy (11), dns_status (20)
IGNORED_EXACT = {"mx_spy", "dns_status"}
IGNORED_PREFIX = ("whois_",)
BAD_ARG = re.compile(r"^(-f|-o)|^--(format|output)(=|$)")
BAD_CHARS = re.compile(r"[\s\x00-\x1f\x7f]")


def usage_error(msg):
    sys.stderr.write("live_compare.py: error: %s\n" % msg)
    sys.exit(2)


def build_parser():
    p = argparse.ArgumentParser(
        prog="live_compare.py",
        allow_abbrev=False,
        description=(
            "Run upstream dnstwist and the Rust binary side by side on live "
            "domains and compare the JSON results. EVERY CANDIDATE is a "
            "third-party domain: only use domains you are authorised to test. "
            "By default only DNS lookups happen. -f and -o are fixed by the "
            "tool; --lsh and -p are not offered."
        ),
    )
    p.add_argument("--upstream", required=True, metavar="DEST",
                   help="reference environment built by tools/reference/setup.sh")
    p.add_argument("--binary", required=True, metavar="PATH", help="the dnstwist-rust binary")
    p.add_argument("--i-am-authorized", action="store_true",
                   help="required: you are authorised to scan the given domains "
                        "and every candidate permutation of them is a third-party domain")
    p.add_argument("--nameservers", metavar="LIST",
                   help="DNS or DoH servers for both tools (default: the system resolvers)")
    p.add_argument("--threads", type=int, default=MAX_THREADS, metavar="N",
                   help="threads per run, 1..%d (default: %d)" % (MAX_THREADS, MAX_THREADS))
    p.add_argument("--with-banners", action="store_true",
                   help="send HTTP and SMTP connects to candidates' servers (-b)")
    p.add_argument("--with-mxcheck", action="store_true",
                   help="send SMTP envelopes to strangers' mail servers (-m)")
    p.add_argument("--with-whois", action="store_true",
                   help="send registry queries, which are rate-limited (-w)")
    p.add_argument("--dry-run", action="store_true",
                   help="print the command lines and exit without running anything")
    p.add_argument("domains", nargs="+", metavar="DOMAIN")
    return p


def validate(args):
    if not args.i_am_authorized:
        usage_error("refusing to run without --i-am-authorized (every candidate is a third-party domain)")
    if not 1 <= args.threads <= MAX_THREADS:
        usage_error("--threads must be between 1 and %d" % MAX_THREADS)
    for d in args.domains:
        if not d or d.startswith("-") or BAD_CHARS.search(d):
            usage_error("invalid domain %r" % d)
    if args.nameservers is not None and (
            not args.nameservers or args.nameservers.startswith("-")
            or BAD_CHARS.search(args.nameservers)):
        usage_error("invalid --nameservers %r" % args.nameservers)
    upstream = Path(args.upstream)
    py = upstream / "venv" / "bin" / "python"
    script = upstream / "dnstwist" / "dnstwist.py"
    binary = Path(args.binary)
    if not args.dry_run:
        for p in (py, script):
            if not p.is_file():
                usage_error("not found: %r (run tools/reference/setup.sh first)" % str(p))
        if not (binary.is_file() and os.access(binary, os.X_OK)):
            usage_error("not an executable file: %r" % str(binary))
    return py, script, binary


# Same exec wrapper as tools/reference/golden.py: argv0 is "dnstwist".
WRAPPER = (
    "import sys,json; "
    "sys.argv=['dnstwist']+json.loads(sys.argv[1]); "
    "p=%r; "
    "exec(compile(open(p,encoding='utf-8').read(), p, 'exec'), {'__name__':'__main__','__file__':p})"
)

UP_ENV = {"PYTHONHASHSEED": "0", "PYTHONIOENCODING": "utf-8"}


def common_args(args, domain):
    a = ["-f", "json", "-t", str(args.threads)]
    if args.nameservers:
        a += ["--nameservers", args.nameservers]
    if args.with_banners:
        a.append("-b")
    if args.with_mxcheck:
        a.append("-m")
    if args.with_whois:
        a.append("-w")
    a.append(domain)
    return a


def commands(args, py, script, binary, domain):
    """Command lines for upstream and for the Rust binary."""
    a = common_args(args, domain)
    up = [str(py), "-c", WRAPPER % str(script), json.dumps(a)]
    # no --allow-private-targets: deviation 21 applies to the Rust run
    rs = [str(binary), "--strict-parity"] + a
    if not args.nameservers:
        # Deviation 25: the Rust binary defaults to public resolvers;
        # upstream reads /etc/resolv.conf, so ask for that explicitly.
        rs[2:2] = ["--nameservers", "system"]
    return up, rs


def run_one(argv, env_extra):
    env = dict(os.environ, **env_extra)
    try:
        proc = subprocess.run(argv, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, timeout=RUN_TIMEOUT)
    except subprocess.TimeoutExpired:
        return None, "timeout"
    if proc.returncode != 0:
        return None, "exit %d: %r" % (proc.returncode, proc.stderr.decode("utf-8", "replace")[:300])
    try:
        rows = json.loads(proc.stdout.decode("utf-8"))
        if not isinstance(rows, list):
            raise ValueError("not a list")
        return {r["domain"]: r for r in rows}, None
    except (ValueError, KeyError, TypeError) as e:
        return None, "unparseable output: %r" % str(e)


def ignored(field):
    return field in IGNORED_EXACT or field.startswith(IGNORED_PREFIX)


def as_list(v):
    return sorted(v, key=repr) if isinstance(v, list) else v


def as_set(v):
    if isinstance(v, list):
        return {json.dumps(x, sort_keys=True) for x in v}
    return v


def same(field, a, b):
    """(equal as sorted lists, equal as sets) for DNS fields; plain equality otherwise."""
    if field.startswith("dns_"):
        return as_list(a) == as_list(b), as_set(a) == as_set(b)
    return a == b, a == b


def compare_domain(ups, rss):
    """ups, rss: the two runs' row maps of each tool. Returns (mismatches, unstable)."""
    mism, unst = [], []
    names = set()
    for run in (*ups, *rss):
        names |= set(run)
    for dom in sorted(names):
        u1, u2, r1, r2 = [r.get(dom) for r in (*ups, *rss)]
        if (u1 is None) != (u2 is None) or (r1 is None) != (r2 is None):
            unst.append("%r: row present in only one of two runs of the same tool" % dom)
            continue
        if u1 is None and r1 is None:
            continue
        if u1 is None or r1 is None:
            mism.append("%r: row only in %s" % (dom, "rust" if u1 is None else "upstream"))
            continue
        for f in sorted(set(u1) | set(r1) | set(u2) | set(r2)):
            if ignored(f):
                continue
            v = [x.get(f) for x in (u1, u2, r1, r2)]
            if not all(same(f, v[0], v[1])) or not all(same(f, v[2], v[3])):
                unst.append("%r %r: differs between two runs of the same tool" % (dom, f))
                continue
            lst, st = same(f, v[0], v[2])
            if not lst or not st:
                kind = "set" if not st else "sorted-list only (duplicates)"
                mism.append("%r %r [%s]: upstream=%r rust=%r" % (dom, f, kind, v[0], v[2]))
    return mism, unst


def main(argv):
    for tok in argv:
        if BAD_ARG.match(tok):
            usage_error("-f/-o (--format/--output) are fixed by the tool and cannot be passed: %r" % tok)
    args = build_parser().parse_args(argv)
    py, script, binary = validate(args)

    plan = []
    for i, dom in enumerate(args.domains):
        up, rs = commands(args, py, script, binary, dom)
        pair = [("upstream", up, UP_ENV), ("rust", rs, {})]
        # alternate the order per domain; the second pair is reversed
        first = pair if i % 2 == 0 else pair[::-1]
        plan.append((dom, first + first[::-1]))

    if args.dry_run:
        for dom, runs in plan:
            print("domain %r" % dom)
            for n, (who, cmd, env) in enumerate(runs, 1):
                prefix = " ".join("%s=%s" % kv for kv in env.items())
                print("  run %d %s: %s%s" % (n, who, prefix + " " if prefix else "",
                                            " ".join(shlex.quote(c) for c in cmd)))
        print("dry run: nothing was executed")
        return 0

    total_m, total_u, failed = 0, 0, False
    for dom, runs in plan:
        out = {"upstream": [], "rust": []}
        for who, cmd, env in runs:
            rows, err = run_one(cmd, env)
            if err:
                print("%r: %s run failed: %s" % (dom, who, err))
                failed = True
                break
            out[who].append(rows)
        else:
            mism, unst = compare_domain(out["upstream"], out["rust"])
            total_m += len(mism)
            total_u += len(unst)
            print("%r: %d mismatches, %d unstable" % (dom, len(mism), len(unst)))
            for line in mism:
                print("  MISMATCH %s" % line)
            for line in unst:
                print("  unstable %s" % line)
    if args.with_banners or args.with_mxcheck:
        print("note: with the private-address guard (deviation 21) banner/mx fields can be "
              "absent in the Rust run when candidates resolve to non-public addresses")
    print("total: %d mismatches, %d unstable" % (total_m, total_u))
    return 3 if failed else (1 if total_m else 0)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
