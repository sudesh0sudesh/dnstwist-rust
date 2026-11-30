#!/usr/bin/env python3
"""Write the golden fixtures from the pinned upstream dnstwist.

Usage (from the repository root, with the venv built by setup.sh):

    DEST/venv/bin/python tools/reference/golden.py --upstream DEST --out tests/golden

Everything runs with PYTHONHASHSEED=0 and PYTHONIOENCODING=utf-8; the script
re-executes itself to guarantee that. Without the latter, Format.cli() skips
its Unicode decode.

    ... golden.py --upstream DEST --out tests/golden --scan-only [--scenario NAME]

rewrites only tests/golden/scan/ from tools/reference/scenarios/*.json: each
scenario runs upstream's Scanner and run() steps against the scripted fakes
in fakes.py, with every socket operation confined to them on 127.0.0.1.

    ... golden.py --upstream DEST --out tests/golden --page-only [--scenario NAME]

rewrites only tests/golden/page/ from tools/reference/scenarios/page_*.json:
upstream's UrlOpener fetching each scenario's URL from the same fakes, with
the raw request bytes every fake received (see gen_page).

    ... golden.py --upstream DEST --out tests/golden --run-cli-only

rewrites only tests/golden/run_cli/: upstream's real run(), from its command
line, for --lsh/--lsh-url and the --phash checks after the browser probe,
against the scan scenarios' fakes (see capture_run_cli).

    ... golden.py --upstream DEST --out tests/golden --signals-only

rewrites only tests/golden/signals.json: upstream's CLI interrupted by
SIGINT and SIGTERM mid-scan, its DNS on a silent loopback socket.

    ... golden.py --upstream DEST --out tests/golden --lsh-only

rewrites only tests/golden/lsh/ (ppdeep 20260221, py-tlsh 5.0.0 and
UrlOpener's page normalisation and meta-refresh pattern, on inputs from a
seeded random.Random, stored once in inputs.json) and src/scanner/py_word.rs
(Python's `re` `\\w` and case-insensitive letter tables for that pattern).
py_word.rs is source, not a fixture: it is always written to this
repository's src/scanner/, whatever --out names (the full run writes it too).

    ... golden.py --upstream DEST --out tests/golden --phash-only

rewrites only tests/golden/phash/: a seeded corpus of PNGs written with
Pillow (and a raw PNG writer for layouts Pillow cannot write), upstream's
pHash of each (Pillow's convert('L') and LANCZOS resize) and pHash.__sub__
for every Hamming distance. Pillow 13.0.0 and selenium 4.54.0 are installed
only in DEST/venv-phash (setup.sh builds it), so this step re-executes
itself under that venv's Python; the full run runs it as a child process.

    ... golden.py --upstream DEST --out tests/golden --proxy-only

rewrites only tests/golden/proxy.json: CPython 3.12.16's urllib.request
getproxies_environment()/proxy_bypass_environment() under replaced
os.environ values, _proxy_bypass_macosx_sysconf() on settings dicts, and the
darwin getproxies()/proxy_bypass() with _scproxy stubbed from sample
`scutil --proxy` outputs (dicts written by hand; the JSON says how). It must
run on macOS.
"""

import argparse
import base64
import copy
import gzip
import hashlib
import importlib.util
import io
import json
import os
import queue
import random
import re
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

import fakes

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
SOURCE_SHA256 = "18829fce703a79339ab858bb5c7d8042233c78466f724b4ab6eb6776784ee6ad"
PINNED_PYTHON = "3.12.16"

FUZZER_NAMES = [
    "*original", "addition", "bitsquatting", "cyrillic", "homoglyph",
    "hyphenation", "insertion", "omission", "plural", "repetition",
    "replacement", "subdomain", "transposition", "vowel-swap", "dictionary",
    "tld-swap", "various",
]
# upstream's default fuzzer order (the list inside Fuzzer.generate)
DEFAULT_ORDER = [
    "addition", "bitsquatting", "cyrillic", "homoglyph", "hyphenation",
    "insertion", "omission", "plural", "repetition", "replacement",
    "subdomain", "transposition", "vowel-swap", "dictionary",
]


def reexec():
    want = {"PYTHONHASHSEED": "0", "PYTHONIOENCODING": "utf-8"}
    if all(os.environ.get(k) == v for k, v in want.items()):
        return
    env = dict(os.environ, **want)
    os.execve(sys.executable, [sys.executable, os.path.abspath(__file__)] + sys.argv[1:], env)


def load_upstream(dest):
    path = Path(dest) / "dnstwist" / "dnstwist.py"
    if hashlib.sha256(path.read_bytes()).hexdigest() != SOURCE_SHA256:
        raise SystemExit("upstream dnstwist.py checksum does not match the pin")
    if sys.version.split()[0] != PINNED_PYTHON:
        raise SystemExit("need Python %s, got %s" % (PINNED_PYTHON, sys.version.split()[0]))
    spec = importlib.util.spec_from_file_location("pinned_dnstwist", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module, path


# ---------------------------------------------------------------- writers

def jline(obj):
    return json.dumps(obj, ensure_ascii=False)


# A JSON fixture larger than this is stored gzip-compressed as <name>.json.gz
# (the Rust tests read either; tests/support/golden.rs).
GZ_THRESHOLD = 200 * 1024


def gzip_fixture(data):
    """`data` gzip-compressed with a fixed header: level 9, mtime 0, no file
    name, OS byte 255 (GzipFile's; gzip.compress with mtime 0 takes zlib's
    platform OS byte instead)."""
    buf = io.BytesIO()
    with gzip.GzipFile(filename="", mode="wb", fileobj=buf, compresslevel=9, mtime=0) as f:
        f.write(data)
    return buf.getvalue()


def write_bytes_fixture(path, data):
    """Write `data` to `path`, or, for a JSON file over GZ_THRESHOLD, to
    `path`.gz (gzip_fixture), so the same contents give the same bytes.
    The other form is removed."""
    path.parent.mkdir(parents=True, exist_ok=True)
    gz = path.with_name(path.name + ".gz")
    if path.suffix == ".json" and len(data) > GZ_THRESHOLD:
        gz.write_bytes(gzip_fixture(data))
        path.unlink(missing_ok=True)
    else:
        path.write_bytes(data)
        gz.unlink(missing_ok=True)


def write_text(path, text):
    write_bytes_fixture(path, text.encode("utf-8"))


def write_list(path, items):
    """A JSON array with one element per line (diff-friendly)."""
    write_text(path, "[\n" + ",\n".join(jline(x) for x in items) + "\n]\n")


def dedupe(seq):
    seen = set()
    out = []
    for x in seq:
        if x not in seen:
            seen.add(x)
            out.append(x)
    return out


# ---------------------------------------------------------------- corpora

def psl_lines(psl_path):
    for line in psl_path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line and not line.startswith("//"):
            yield line


def domain_tld_inputs(psl_path):
    base = [
        "example.com", "example.co.uk", "foo.github.io", "www.bbc.co.uk",
        "shop.example.com.au", "example.gov.pl", "example.blogspot.com",
        "example.k12.ca.us", "example.amazonaws.com", "x.y.example.com",
        "example.ne.jp", "example.co", "localhost", "co.uk", "github.io",
        "example.com.", "a.example.ck", "www.ck", "foo.bar.ck",
        "city.kawasaki.jp", "foo.city.kawasaki.jp", "example.xn--55qx5d.cn",
        "example.xn--fiqs8s", "xn--caf-dma.com", "example.Com",
        "example.notarealtld", "a.b.example.notarealtld",
        "foo..co.uk", ".com", "a..com", "a...com", "..co.uk", "x..www.ck",
    ]
    extra = []
    for line in psl_lines(psl_path):
        if "!" not in line and "*" not in line:
            continue
        rule = line.lstrip("!")
        forms = {rule.replace("*.", "", 1) if rule.startswith("*.") else rule,
                 rule.replace("*", "wild")}
        for form in sorted(forms):
            for prefix in ("test.", "a.b."):
                extra.append(prefix + form)
    return dedupe(base + extra)


def homoglyph_codepoints(F):
    chars = set()
    tables = [F.glyphs_unicode, F.latin_to_cyrillic]
    tables.extend(F.glyphs_idn_by_tld.values())
    for table in tables:
        for key, val in table.items():
            for s in ([val] if isinstance(val, str) else list(val)):
                chars.update(s)
    return sorted(c for c in chars if ord(c) > 127)


def idna_inputs(F):
    a63 = "a" * 63
    names253 = ".".join(["a" * 63, "b" * 63, "c" * 63, "d" * 61])
    names254 = ".".join(["a" * 63, "b" * 63, "c" * 63, "d" * 62])
    base = [
        "ab--cd.com", "xn--a.com", "straße.de", "ẞ.de",
        "café.com", "CAFÉ.com", "ﬁ.com", "a‍b.com",
        "ا1.com", "שלום.com", "l·l.cat",
        "a·b.cat", "٣۴.com", "日本・.jp",
        "́a.com", "é.com",
        a63 + ".com", "a" * 64 + ".com", names253, names254,
        "a..com",
        "a。b.com", "a．b.com", "a｡b.com",
        "Example.COM",
        "x\U0001E5D0y.com", "x\U0002EBF0y.com", "x׈y.com",
    ]
    homo = ["x%sy.com" % c for c in homoglyph_codepoints(F)]
    return dedupe(base + homo)


def url_inputs():
    return dedupe([
        "example.com", "Example.COM", "https://u:p@Example.com:8080/a/b?c=1#d",
        "http://x.com:99999", "http://x.com:abc", "ftp://x.com", "//x.com",
        "x.com/path", "café.com", "http://[::1]/", "127.0.0.1", "a_b.com",
        "-a.com", "a-.com", "x.co", "x.c", "", "http://x.com/a;b?c#d",
        "exa\tmple.com", "exa\nmple.com", "http://x.com:0/",
        "example。com", "a:b@c.com", "HTTP://X.COM", "x.com\n",
        "Ƛ.com",
    ])


# ---------------------------------------------------------------- fixtures

def gen_domain_tld(M, out, psl_path):
    rows = []
    for s in domain_tld_inputs(psl_path):
        try:
            res = [None if p is None else str(p) for p in M.domain_tld(s)]
        except Exception:
            res = None
        rows.append({"input": s, "output": res})
    write_list(out / "domain_tld.json", rows)
    return len(rows)


def py_encode(M, s):
    try:
        return M.idna.encode(s).decode()
    except Exception:
        return None


def py_decode(M, s):
    try:
        return M.idna.decode(s)
    except Exception:
        return None


def gen_idna(M, out):
    inputs = idna_inputs(M.Fuzzer)
    rows = []
    for s in inputs:
        rows.append({"input": s, "encode": py_encode(M, s), "decode": py_decode(M, s)})
    # decode of each successful encode
    known = {r["input"] for r in rows}
    for r in list(rows):
        enc = r["encode"]
        if enc is not None and enc not in known:
            known.add(enc)
            rows.append({"input": enc, "encode": py_encode(M, enc), "decode": py_decode(M, enc)})
    write_list(out / "idna.json", rows)
    return rows


def parse_url(M, s):
    try:
        u = M.UrlParser(s)
        return {
            "scheme": u.scheme, "domain": u.domain, "username": u.username,
            "password": u.password, "port": u.port, "path": u.path,
            "query": u.query, "fragment": u.fragment,
            "full_uri": u.full_uri(), "full_uri_x": u.full_uri("x.test"),
        }
    except Exception:
        return None


def gen_url(M, out):
    rows = []
    for s in url_inputs():
        rows.append({"input": s, "lower": s.lower(), "ok": parse_url(M, s)})
    write_list(out / "url.json", rows)
    return rows


def gen_fqdn(M, out, idna_rows, url_rows):
    inputs = []
    for r in idna_rows:
        inputs.append(r["input"])
        if r["encode"] is not None:
            inputs.append(r["encode"])
    for r in url_rows:
        inputs.append(r["input"])
        if r["ok"]:
            inputs.append(r["ok"]["domain"])
    inputs += ["abc", "a.b", "a.bc", "-a.com", "a-.com", "a.-com", "a.com-", "1.22"]
    inputs += [".".join(["a" * 63, "b" * 63, "c" * 63, "d" * n]) for n in (61, 62)]
    inputs += ["a" * 251 + ".bc", "a" * 252 + ".bc", "a" * 64 + ".com"]
    rows = [{"input": s, "valid": bool(M.VALID_FQDN_REGEX.match(s))} for s in dedupe(inputs)]
    write_list(out / "fqdn.json", rows)
    return len(rows)


RE_SUBD = re.compile(r"^(?:(?:xn--)[a-z0-9-]{3,59}|[a-z0-9-]{1,63})$")
RE_TLD = re.compile(r"^[a-z0-9-]{2,63}(?:\.[a-z0-9-]{2,63})?$")


def read_entries(data, kind):
    """Mirror the --dictionary / --tld reading code in upstream run()."""
    regex = RE_SUBD if kind == "dictionary" else RE_TLD
    with tempfile.TemporaryDirectory() as td:
        path = os.path.join(td, "input")
        with open(path, "wb") as f:
            f.write(data)
        try:
            with open(path, encoding="utf-8") as f:
                entries = sorted(x for x in set(f.read().lower().splitlines()) if regex.match(x))
        except UnicodeDecodeError:
            return None, "UTF-8 decode error when reading: {path}"
    return entries, None


# Inputs too large to store: the fixture keeps how to make them (`line` with
# %d replaced by 0 to count-1, joined) and their SHA-256, and the test makes
# them again (tests/golden_input.rs).
DICT_READ_GENERATED = {"100k-lines": {"line": "w%d\n", "count": 100000}}


def generated_input(spec):
    return b"".join((spec["line"] % i).encode() for i in range(spec["count"]))


def dict_read_inputs():
    items = [
        ("crlf", b"foo\r\nbar\r\nbaz\r\n"),
        ("lone-cr", b"foo\rbar\r"),
        ("bom", b"\xef\xbb\xbffoo\nbar\n"),
        ("uppercase", b"FOO\nBar\nBAZ-1\n"),
        ("duplicates", b"foo\nfoo\nbar\nFOO\nbar\n"),
        ("xn-3", b"xn--" + b"a" * 3 + b"\n"),
        ("xn-59", b"xn--" + b"a" * 59 + b"\n"),
        ("xn-60", b"xn--" + b"a" * 60 + b"\n"),
        ("xn-mixed", b"xn--" + b"a" * 3 + b"\nxn--" + b"b" * 59 + b"\nxn--" + b"c" * 60 + b"\nxn--ab\n"),
        ("invalid-utf8", b"ab\xffcd\n"),
        ("two-label-tlds", b"co.uk\ncom.au\nk12.ca.us\nnet\na.b.c\n"),
        ("comments", b"# comment\nfoo\n#bar\nbaz # trailing\n"),
        ("blank-and-space", b"\n\nfoo\n \nbar baz\n\t\n"),
        ("label-length", b"a" * 63 + b"\n" + b"a" * 64 + b"\n"),
        ("unicode", "café\nstraße\n日本\n".encode("utf-8")),
        ("no-trailing-newline", b"foo\nbar"),
        ("empty", b""),
        ("100k-lines", generated_input(DICT_READ_GENERATED["100k-lines"])),
    ]
    for p in sorted((REPO / "dictionaries").glob("*.dict")):
        items.append(("bundled-" + p.name, p.read_bytes()))
    return items


def gen_dict_read(out):
    rows = []
    for name, data in dict_read_inputs():
        for kind in ("dictionary", "tld"):
            entries, error = read_entries(data, kind)
            row = {"name": name}
            if name in DICT_READ_GENERATED:
                row["generated"] = DICT_READ_GENERATED[name]
                row["bytes_sha256"] = hashlib.sha256(data).hexdigest()
            else:
                row["bytes_b64"] = base64.b64encode(data).decode()
            row.update({"kind": kind, "entries": entries, "error": error})
            rows.append(row)
    write_list(out / "dict_read.json", rows)
    return len(rows)


def slug(domain):
    s = []
    for ch in domain:
        if ch.isascii() and (ch.isalnum() or ch in ".-"):
            s.append(ch.lower())
        else:
            s.append("_%x_" % ord(ch))
    r = "".join(s)
    if domain != domain.lower():
        r += ".cs"  # case-sensitive variant, avoids collisions on macOS
    return r


def generate_domains():
    ref = [l.strip() for l in (HERE / "reference-domains.txt").read_text().splitlines() if l.strip()]
    extra = [
        "americanexpress.com", "internationalbusinessmachines.com",
        "foo.github.io", "example.blogspot.com", "example.k12.ca.us",
        "shop.example.com.au", "www.a.test", "www.a.co.uk",
        "example.xn--fiqs8s", "A.B.Example.NotARealTld", "co.uk",
        ("a" * 63) + ".com",
        "xn--caf-dma.test", "café.de", "example.be",
    ]
    return dedupe(ref + extra)


def load_word_file(path, kind):
    entries, err = read_entries(path.read_bytes(), kind)
    assert err is None
    return entries


def run_generate(M, domain, dictionary, tld, fuzzers):
    f = M.Fuzzer(domain, dictionary=dictionary, tld_dictionary=tld)
    f.generate(fuzzers=fuzzers or [])
    return [{"fuzzer": r["fuzzer"], "domain": r["domain"]} for r in f.permutations()]


def write_generate(out, name, domain, dictionary, tld, fuzzers, rows):
    head = '{"domain":%s,"dictionary":%s,"tld":%s,"fuzzers":%s,"rows":[\n' % (
        jline(domain), jline(dictionary), jline(tld), jline(fuzzers))
    body = ",\n".join(jline(r) for r in rows)
    write_text(out / "generate" / (name + ".json"), head + body + "\n]}\n")


def gen_generate(M, out):
    words = load_word_file(REPO / "dictionaries/english.dict", "dictionary")
    tlds = load_word_file(REPO / "dictionaries/common_tlds.dict", "tld")
    count = 0
    names = set()

    def emit(name, domain, dictionary, tld, fuzzers):
        nonlocal count
        assert name not in names, name
        names.add(name)
        rows = run_generate(M, domain, dictionary, tld, fuzzers)
        write_generate(out, name, domain, dictionary, tld, fuzzers, rows)
        count += 1

    domains = generate_domains()
    for d in domains:
        emit(slug(d) + ".plain", d, [], [], None)
        emit(slug(d) + ".dict", d, words, tlds, None)
    for fz in FUZZER_NAMES:
        for d in ("example.com", "aab-c.test", "x.y.example.com"):
            fz_slug = fz.replace("*", "star-")
            emit("fuzzer-%s.%s" % (fz_slug, slug(d)), d, words, tlds, [fz])
    # a multi-fuzzer selection in upstream default order
    emit("fuzzers-default-order.example.com", "example.com", words, tlds, list(DEFAULT_ORDER))
    return count, domains


def gen_format(M, out):
    rows = [
        {
            "fuzzer": "addition", "domain": "example.com",
            "dns_a": ["93.184.216.34", "93.184.216.35"],
            "dns_aaaa": ["2606:2800:220:1:248:1893:25c8:1946"],
            "dns_ns": ["a.iana-servers.net", "b.iana-servers.net"],
            "dns_mx": ["mail.example.com", "mail2.example.com"],
            "mx_spy": True,
            "geoip": "United States",
            "banner_http": "nginx/1.18.0, \"Ubuntu\"",
            "banner_smtp": "220 mail.example.com ESMTP",
            "whois_created": "2001-02-03",
            "whois_registrar": "Registrar\x7f Étienne, Inc.",
            "ssdeep": 0, "tlsh": 45, "phash": 100,
        },
        {
            "fuzzer": "homoglyph", "domain": "xn--caf-dma.com",
            "dns_a": ["192.0.2.1"], "dns_ns": ["ns1.example.net"],
            "geoip": "United Kingdom", "ssdeep": 87,
        },
        {"fuzzer": "omission", "domain": "exmple.com"},
        {
            "fuzzer": "plural", "domain": "examples.com",
            "dns_ns": ["!ServFail"], "dns_a": ["!ServFail"],
            "dns_aaaa": ["!ServFail"], "dns_mx": ["!ServFail"],
        },
        {
            "fuzzer": "repetition", "domain": "eexample.com",
            "dns_a": ["198.51.100.7", "198.51.100.8", "198.51.100.9"],
            "dns_ns": ["ns1.example.org", "ns2.example.org"],
            "dns_mx": ["mx.example.org"],
        },
        {"fuzzer": "*original", "domain": "example.com"},
    ]
    write_list(out / "format" / "rows.json", rows)

    def fresh():
        return [M.Permutation(**copy.deepcopy(r)) for r in rows]

    consts = ["FG_RND", "FG_YEL", "FG_CYA", "FG_BLU", "FG_RST", "ST_BRI", "ST_CLR", "ST_RST"]
    tty = {"FG_RND": "\x1b[31m", "FG_YEL": "\x1b[33m", "FG_CYA": "\x1b[36m",
           "FG_BLU": "\x1b[34m", "FG_RST": "\x1b[39m", "ST_BRI": "\x1b[1m",
           "ST_CLR": "\x1b[1K", "ST_RST": "\x1b[0m"}
    saved = {c: getattr(M, c) for c in consts}
    try:
        for c in consts:
            setattr(M, c, "")
        plain = M.Format(fresh()).cli()
        for c in consts:
            setattr(M, c, tty[c])
        coloured = M.Format(fresh()).cli()
    finally:
        for c, v in saved.items():
            setattr(M, c, v)

    def fresh_escaped():
        rs = fresh()
        for r in rs:
            for k in ("banner_http", "banner_smtp", "whois_registrar",
                      "whois_created", "geoip"):
                if k in r:
                    r[k] = escape_ctrl(r[k])
        return rs

    for c in consts:
        setattr(M, c, "")
    try:
        plain_esc = M.Format(fresh_escaped()).cli()
        for c in consts:
            setattr(M, c, tty[c])
        tty_esc = M.Format(fresh_escaped()).cli()
    finally:
        for c, v in saved.items():
            setattr(M, c, v)

    fmt = out / "format"
    write_text(fmt / "out.cli.plain.expected_rust", plain_esc)
    write_text(fmt / "out.cli.tty.expected_rust", tty_esc)
    write_text(fmt / "out.json", M.Format(fresh()).json())
    upstream_csv = M.Format(fresh()).csv()
    write_text(fmt / "out.csv", upstream_csv)
    write_text(fmt / "out.csv.expected_rust", rfc4180_csv(fresh()))
    write_text(fmt / "out.list", M.Format(fresh()).list())
    write_text(fmt / "out.cli.plain", plain)
    write_text(fmt / "out.cli.tty", coloured)
    return len(rows)


def csv_quote(val):
    if '"' in val or "\r" in val or "\n" in val:
        return '"%s"' % val.replace('"', '""')
    if "," in val:
        return '"%s"' % val
    return val


def escape_ctrl(val):
    """Deviation 15: C0/C1 controls and DEL rendered as \\xNN in cli info."""
    return "".join(
        "\\x%02x" % ord(ch) if ord(ch) < 0x20 or 0x7F <= ord(ch) <= 0x9F else ch
        for ch in val
    )


def rfc4180_csv(domains):
    """Upstream's CSV, except strings (and joined lists) containing '"', CR or
    LF are RFC 4180 quoted with inner '"' doubled (deviation 12, R11)."""
    cols = ["fuzzer", "domain"]
    for d in domains:
        for k in d.keys() - cols:
            cols.append(k)
    cols = cols[:2] + sorted(cols[2:])
    lines = [",".join(cols)]
    for d in domains:
        row = []
        for val in [d.get(c, "") for c in cols]:
            if isinstance(val, str):
                row.append(csv_quote(val))
            elif isinstance(val, list):
                row.append(csv_quote(";".join(val)))
            elif isinstance(val, int):
                row.append(str(val))
        lines.append(",".join(row))
    return "\n".join(lines)


# ---------------------------------------------------------------- CLI

# runpy.run_path() would overwrite sys.argv[0] with the script path, so the
# script is executed directly to keep argv[0] == "dnstwist".
WRAPPER = (
    "import sys,json; "
    "sys.argv=['dnstwist']+json.loads(sys.argv[1]); "
    "p=%r; "
    "exec(compile(open(p,encoding='utf-8').read(), p, 'exec'), {'__name__':'__main__','__file__':p})"
)


def cli_cases(domains):
    c = []

    def add(name, args, **env):
        c.append((name, args, env))

    add("noargs", [])
    add("h", ["-h"])
    add("help", ["--help"])
    add("x-h", ["x.com", "-h"])
    for w in ("60", "120"):
        add("h-cols%s" % w, ["-h"], COLUMNS=w)
        add("help-cols%s" % w, ["--help"], COLUMNS=w)
        add("noargs-cols%s" % w, [], COLUMNS=w)
    add("r-u", ["-r", "-u", "x.com"])
    add("fuzzers-nope", ["--fuzzers", "nope", "x.com"])
    add("fuzzers-addition-dictionary", ["--fuzzers", "addition", "--dictionary", "{DICT}", "x.com"])
    add("fuzzers-addition-tld", ["--fuzzers", "addition", "--tld", "{TLDS}", "x.com"])
    add("fuzzers-dictionary-ok", ["--fuzzers", "dictionary", "--dictionary", "{DICT}", "-f", "list", "x.com"])
    add("fuzzers-tld-swap-ok", ["--fuzzers", "tld-swap", "--tld", "{TLDS}", "-f", "list", "x.com"])
    add("format-xml", ["-f", "xml", "x.com"])
    add("threads-0", ["-t", "0", "x.com"])
    add("threads-abc", ["-t", "abc", "x.com"])
    add("lsh-url-without-lsh", ["--lsh-url", "http://a.com", "x.com"])
    add("phash-url-without-phash", ["--phash-url", "http://a.com", "x.com"])
    add("screenshots-without-phash", ["--screenshots", "/tmp", "x.com"])
    add("lsh-example-com", ["--lsh", "example.com"])
    add("nameservers-bad", ["--nameservers", "1.2.3.4,bad", "x.com"])
    add("nameservers-doh-list", ["--nameservers", "https://dns.google/dns-query", "x.com", "-f", "list"])
    add("output-existing", ["-o", "{EXISTING}", "x.com"])
    add("output-devnull-list", ["-o", "/dev/null", "-f", "list", "x.com"])
    add("dictionary-missing", ["-d", "{MISSING}", "x.com"])
    add("dictionary-invalid-utf8", ["-d", "{INVALIDUTF8}", "x.com"])
    add("tld-missing", ["--tld", "{MISSING}", "--fuzzers", "tld-swap", "x.com"])
    add("tld-invalid-utf8", ["--tld", "{INVALIDUTF8}", "--fuzzers", "tld-swap", "x.com"])
    add("invalid-double-dot", ["invalid..com"])
    add("ftp-scheme", ["ftp://x.com"])
    add("port-99999", ["http://x.com:99999"])
    add("reg-form-abbrev", ["--reg", "--form", "list", "x.com"])
    add("ssdeep-deprecated", ["-s", "-f", "list", "x.com"])
    add("list-co-uk", ["-f", "list", "co.uk"])
    add("list-github-io", ["-f", "list", "github.io"])
    add("list-localhost", ["-f", "list", "localhost"])
    add("list-ipv4", ["-f", "list", "127.0.0.1"])
    add("version", ["--version"])
    add("list-no-domain", ["-f", "list"])
    add("lsh-url-bad", ["--lsh", "--lsh-url", "bad..url", "-f", "list", "x.com"])
    add("list-ideographic-dot", ["-f", "list", "example。com"])
    add("list-uppercase", ["-f", "list", "Example.COM"])
    add("fuzzers-names-stripped", ["--fuzzers", "Addition, omission", "-f", "list", "x.com"])
    add("geoip-missing-db", ["-g", "-f", "list", "x.com"], GEOLITE2_MMDB="{MISSING}")
    add("geoip-test-db", ["-g", "-f", "list", "x.com"], GEOLITE2_MMDB="{GEOIP_COUNTRY}")
    add("nameservers-doh-bad-host", ["--nameservers", "https://bad/dns-query", "-f", "list", "x.com"])
    for d in domains:
        add("list-" + slug(d), ["-f", "list", d])
    return c


def gen_cli(M, script, out):
    threads = min(32, os.cpu_count() + 4)
    machine = {"platform": sys.platform, "threads": threads}
    count = 0
    with tempfile.TemporaryDirectory() as td:
        td = Path(td).resolve()
        files = {
            "{EXISTING}": (td / "existing", b""),
            "{MISSING}": (td / "missing", None),
            "{INVALIDUTF8}": (td / "invalid-utf8", b"ab\xffcd\n"),
            "{DICT}": (td / "dict", b"foo\nbar\n"),
            "{TLDS}": (td / "tlds", b"net\norg\n"),
            "{GEOIP_COUNTRY}": (REPO / "tests" / "data" / "GeoIP2-Country-Test.mmdb", None),
        }
        for _, (p, data) in files.items():
            if data is not None:
                p.write_bytes(data)
        cwd = td / "cwd"
        cwd.mkdir()
        names = set()
        for name, args, env_extra in cli_cases(generate_domains()):
            assert name not in names, name
            names.add(name)
            real = []
            for a in args:
                for tok, (p, _) in files.items():
                    a = a.replace(tok, str(p))
                real.append(a)
            env = {
                "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                "PYTHONHASHSEED": "0", "PYTHONIOENCODING": "utf-8", "COLUMNS": "80",
            }
            env.update(env_extra)
            for k, v in env.items():
                for tok, (p, _) in files.items():
                    v = v.replace(tok, str(p))
                env[k] = v
            # -I would make Python ignore the PYTHON* variables above, so run
            # from an empty directory instead of isolating the interpreter.
            proc = subprocess.run(
                [sys.executable, "-c", WRAPPER % str(script), json.dumps(real)],
                env=env, cwd=cwd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=300,
            )

            def back(b):
                s = b.decode("utf-8")
                for tok, (p, _) in files.items():
                    s = s.replace(str(p), tok)
                return s

            record = {
                "argv0": "dnstwist", "args": args,
                "env": dict({"COLUMNS": env["COLUMNS"]}, **env_extra),
                "stdout": back(proc.stdout), "stderr": back(proc.stderr),
                "exit": proc.returncode, "machine": machine,
            }
            write_text(out / "cli" / (name + ".json"), json.dumps(record, ensure_ascii=False, indent=1) + "\n")
            count += 1
    return count


# ---------------------------------------------------------------- scan

SCENARIOS = HERE / "scenarios"
PAGE_PREFIX = "page_"  # page scenarios share the directory (gen_page)
# Fixture tunables (upstream's environment-variable names); HTTP is unused
# without LSH and stays at its default.
SCAN_TUNABLES = {
    "REQUEST_TIMEOUT_DNS": 0.3,
    "REQUEST_RETRIES_DNS": 2,
    "REQUEST_TIMEOUT_HTTP": 5.0,
    "REQUEST_TIMEOUT_SMTP": 0.5,
}
# LSH scenarios (options ``lsh``) fetch pages: a shorter HTTP timeout, so a
# stalled candidate times out quickly.
LSH_TUNABLES = dict(SCAN_TUNABLES, REQUEST_TIMEOUT_HTTP=1.0)
SCAN_OPTIONS = ("banners", "mxcheck", "whois", "geoip", "registered", "unregistered", "all")
LSH_ALGORITHMS = ("ssdeep", "tlsh")
GEOIP_DBS = {"country": "GeoIP2-Country-Test.mmdb", "city": "GeoIP2-City-Test.mmdb"}
COLOUR_CONSTS = ["FG_RND", "FG_YEL", "FG_CYA", "FG_BLU", "FG_RST", "ST_BRI", "ST_CLR", "ST_RST"]
_UNSET = object()


def load_scenario(path):
    sc = json.loads(path.read_text(encoding="utf-8"))
    keys = {"name", "origin", "rows", "dns_servers", "whois", "connect", "geoip_db", "options"}
    assert set(sc) == keys, "%s: keys %s" % (path.name, sorted(sc))
    assert sc["name"] == path.stem, path.name
    # ``lsh`` (optional): "ssdeep" or "tlsh", upstream's --lsh with the
    # origin as the reference page.
    assert set(sc["options"]) - {"lsh"} == set(SCAN_OPTIONS) | {"format"}, path.name
    assert sc["options"].get("lsh", "ssdeep") in LSH_ALGORITHMS, path.name
    assert sc["options"]["format"] in ("json", "csv", "cli"), path.name
    assert sc["geoip_db"] in (None, "country", "city"), path.name
    assert sc["options"]["geoip"] == (sc["geoip_db"] is not None), path.name
    assert sc["dns_servers"], "%s: no DNS servers" % path.name
    for r in sc["rows"]:
        assert set(r) == {"fuzzer", "domain"}, path.name
    return sc


def use_geoip(M, kind, errors):
    """Point upstream's GeoIP at a vendored MaxMind test database
    (tests/data, see UPSTREAM-NOTICE.md) and rebuild its ``geoip`` class as
    L95-99 defines it. On the City database geoip2's ``Reader.country()``
    raises TypeError, so no row gets a country.

    Every exception ``country_by_addr`` raises (each one reaches upstream's
    ``_debug``) is appended to ``errors`` as ``[ip, exception class]``; a
    lookup that returns no name raises nothing and is skipped silently."""
    path = REPO / "tests" / "data" / GEOIP_DBS[kind]
    if not path.exists():
        raise SystemExit("GeoIP scenario needs %s" % path)
    import geoip2.database
    M.GEOLITE2_MMDB = str(path)

    class geoip:
        def __init__(self):
            self.reader = geoip2.database.Reader(M.GEOLITE2_MMDB)

        def country_by_addr(self, ipaddr):
            try:
                return self.reader.country(ipaddr).country.name
            except Exception as e:
                errors.append([ipaddr, type(e).__name__])
                raise

    M.geoip = geoip
    M.MODULE_GEOIP = True


def fake_resolver(base, ports):
    """dnstwist's ``Resolver`` replaced so that ``Resolver()`` (the branch
    taken without --nameservers) only knows the fake servers."""
    import dns.nameserver

    class FakeResolver(base):
        def __init__(self, *args, **kwargs):
            base.__init__(self, configure=False)
            if len(ports) == 1:
                self.nameserver_ports = {fakes.LOOPBACK: ports[0]}
                self.nameservers = [fakes.LOOPBACK]
            else:
                # one address cannot carry two ports in nameserver_ports
                self.nameservers = [dns.nameserver.Do53Nameserver(fakes.LOOPBACK, p) for p in ports]

    return FakeResolver


def spec_sort_key(row):
    """The port's deterministic sort rule (spec, Output)."""
    if len(row) > 2:
        return (row["fuzzer"], row.get("dns_a", [""])[0] + row["domain"])
    return (row["fuzzer"], row["domain"])


def scan_tunables(sc):
    return LSH_TUNABLES if sc["options"].get("lsh") else SCAN_TUNABLES


def lsh_reference(M, url, algorithm):
    """Upstream run() L1486-1514: the reference page fetched with
    ``verify=True`` and hashed; ``option_lsh`` is cleared when the digest is
    blank. Returns the worker settings and what the fixture records."""
    r = M.UrlOpener(url.full_uri(), timeout=M.REQUEST_TIMEOUT_HTTP,
                    headers={"User-Agent": M.USER_AGENT_STRING}, verify=True)
    if algorithm == "ssdeep":
        lsh_init = M.ssdeep.hash(r.normalized_content)
    else:
        lsh_init = M.tlsh.hash(r.normalized_content)
    lsh_effective_url = r.url.split("?")[0]
    option = algorithm
    if lsh_init in (None, "", "TNULL", "3::"):
        option = None
    record = {"algorithm": algorithm, "url": lsh_effective_url,
              "content_len": len(r.content), "digest": lsh_init if option else None}
    return option, lsh_init, lsh_effective_url, record


def run_scan(M, sc):
    """Upstream run() L1486-1604 (the LSH reference, scan, permutations,
    WHOIS, Format) with threads=1, without the progress output. Returns the
    rows, the output and the LSH reference record (or None)."""
    opts = sc["options"]
    url = M.UrlParser(sc["origin"])
    lsh_record = None
    if opts.get("lsh"):
        option_lsh, lsh_init, lsh_effective_url, lsh_record = lsh_reference(M, url, opts["lsh"])
    fuzz = M.Fuzzer.__new__(M.Fuzzer)
    fuzz.domains = set(M.Permutation(fuzzer=r["fuzzer"], domain=r["domain"]) for r in sc["rows"])
    assert len(fuzz.domains) == len(sc["rows"]), "duplicate domains in rows"
    domains = fuzz.domains

    jobs = queue.Queue()
    for task in domains:
        jobs.put(task)
    threads = []
    worker = M.Scanner(jobs)
    worker.id = 0
    worker.url = url
    worker.option_extdns = M.MODULE_DNSPYTHON
    if opts["geoip"]:
        worker.option_geoip = True
    if opts["banners"]:
        worker.option_banners = True
    if opts["mxcheck"]:
        worker.option_mxcheck = True
    if lsh_record and option_lsh and lsh_init:
        worker.option_lsh = option_lsh
        worker.lsh_init = lsh_init
        worker.lsh_effective_url = lsh_effective_url
    worker.useragent = M.USER_AGENT_STRING
    worker.start()
    threads.append(worker)
    while True:
        time.sleep(0.02)
        if jobs.empty():
            break
        if sum([1 for x in threads if x.is_alive()]) == 0:
            break
    for w in threads:
        w.stop()
    for w in threads:
        w.join()
    # a worker that died mid-task would leave rows half scanned
    assert jobs.unfinished_tasks == 0, "scanner thread failed"

    domains = fuzz.permutations(registered=opts["registered"],
                                unregistered=opts["unregistered"], dns_all=opts["all"])

    if opts["whois"]:
        whois = M.Whois()
        for domain in [x for x in domains if x.is_registered()]:
            try:
                wreply = whois.whois(".".join(M.domain_tld(domain["domain"])[1:]))
            except Exception as e:
                M._debug(e)
            else:
                if wreply.get("creation_date"):
                    domain["whois_created"] = wreply.get("creation_date").strftime("%Y-%m-%d")
                if wreply.get("registrar"):
                    domain["whois_registrar"] = wreply.get("registrar")

    rows = [dict(copy.deepcopy(d)) for d in domains]
    assert [spec_sort_key(r) for r in rows] == sorted(spec_sort_key(r) for r in rows), \
        "upstream order differs from the port's sort rule; keep a fuzzer's rows all registered or all not"
    return rows, upstream_format(M, rows, opts["format"]), lsh_record


def upstream_format(M, rows, fmt):
    if not rows:
        return ""  # upstream prints nothing
    perms = [M.Permutation(**copy.deepcopy(r)) for r in rows]
    if fmt == "cli":
        assert sys.stdout.encoding.lower() == "utf-8"
    return getattr(M.Format(perms), fmt)()


def rust_mx_spy(sc, row):
    """Deviation 11: mx_spy needs a 2xx reply to RCPT TO."""
    ep = sc["connect"].get("%s:25" % row["dns_mx"][0])
    if ep is None or ep["kind"] != "smtp":
        return False
    replies, stall = ep["replies"], ep["stall_after"]
    answered = len(replies) >= 3 and (stall is None or stall >= 3)
    return answered and replies[2][:1] == "2"


def rust_rows(sc, rows):
    """Upstream rows as the port must produce them (deviations 11, 17)."""
    out = []
    for r in rows:
        r = dict(r)
        if r.get("dns_mx", [None])[0] == "":
            r.pop("banner_smtp", None)  # deviation 17
            r.pop("mx_spy", None)
        elif r.get("mx_spy") and not rust_mx_spy(sc, r):
            del r["mx_spy"]  # deviation 11
        out.append(r)
    return out


def rust_format(M, rows, fmt):
    """Format output as the port writes it (deviations 12 and 15)."""
    if not rows:
        return ""
    if fmt == "csv":
        return rfc4180_csv([M.Permutation(**copy.deepcopy(r)) for r in rows])
    if fmt == "cli":
        rows = copy.deepcopy(rows)
        for r in rows:
            for k in ("banner_http", "banner_smtp", "whois_registrar", "whois_created", "geoip"):
                if k in r:
                    r[k] = escape_ctrl(r[k])
    return upstream_format(M, rows, fmt)


class ScanPatches:
    """Module-level state replaced for one scenario and restored after."""

    def __init__(self, M, sc, dns_ports, pristine_whois):
        self.M = M
        self.values = dict(scan_tunables(sc))
        self.values.update({c: "" for c in COLOUR_CONSTS})
        self.values["Resolver"] = fake_resolver(M.Resolver, dns_ports)
        self.sc = sc
        self.pristine_whois = pristine_whois
        self.saved = {}
        self.geoip_errors = []

    def __enter__(self):
        M = self.M
        for name in list(self.values) + ["GEOLITE2_MMDB", "MODULE_GEOIP", "geoip"]:
            self.saved[name] = getattr(M, name, _UNSET)
        for name, val in self.values.items():
            setattr(M, name, val)
        self.saved_whois = M.Whois.WHOIS_TLD
        M.Whois.WHOIS_TLD = dict(self.pristine_whois)
        if self.sc["geoip_db"]:
            use_geoip(M, self.sc["geoip_db"], self.geoip_errors)
        return self

    def __exit__(self, *exc):
        for name, val in self.saved.items():
            if val is _UNSET:
                if hasattr(self.M, name):
                    delattr(self.M, name)
            else:
                setattr(self.M, name, val)
        self.M.Whois.WHOIS_TLD = self.saved_whois
        return False


def capture_scan(M, sc, pristine_whois):
    import urllib.request as ur
    errors = []
    saved_hook = threading.excepthook
    threading.excepthook = lambda a: errors.append(a)
    # LSH page fetches: no proxies, whatever the machine's settings
    saved_proxies = (ur.getproxies, ur.proxy_bypass)
    ur.getproxies = lambda: {}
    ur.proxy_bypass = lambda host: False
    try:
        with fakes.FakeNet(sc) as net:
            guard = fakes.NetworkGuard(net)
            with ScanPatches(M, sc, net.dns_ports, pristine_whois) as patches, guard:
                rows, output, lsh_record = run_scan(M, sc)
            guard.check(net)
    finally:
        threading.excepthook = saved_hook
        ur.getproxies, ur.proxy_bypass = saved_proxies
    assert not errors, "thread raised: %r" % [(e.exc_type, e.exc_value) for e in errors]
    print("  %-24s rows %-2d connects %-3d denied %s" % (
        sc["name"], len(rows), len(guard.connected),
        ",".join("%s:%d" % d for d in sorted(set(guard.denied))) or "-"), file=sys.stderr)

    fixture = {"scenario": sc["name"], "tunables": scan_tunables(sc), "rows": rows,
               "output": output}
    if lsh_record is not None:
        fixture["lsh"] = lsh_record
    if sc["geoip_db"]:
        # the lookups that raised (upstream _debug); a falsy name is silent
        fixture["geoip_errors"] = sorted(patches.geoip_errors)
    expected = rust_rows(sc, rows)
    expected_output = rust_format(M, expected, sc["options"]["format"])
    if expected != rows or expected_output != output:
        fixture["rows_expected_rust"] = expected
        fixture["output_expected_rust"] = expected_output
    return fixture


# scenarios whose port result must differ from upstream (deviations 11, 17)
EXPECT_RUST_DIFF = {"null_mx_banners", "mxcheck_reject_rcpt"}


def gen_scan(M, out, only=None):
    pristine_whois = dict(M.Whois.WHOIS_TLD)
    paths = sorted(p for p in SCENARIOS.glob("*.json") if not p.name.startswith(PAGE_PREFIX))
    assert paths, "no scenarios"
    count = 0
    for path in paths:
        sc = load_scenario(path)
        if only and sc["name"] not in only:
            continue
        fixture = capture_scan(M, sc, pristine_whois)
        assert ("rows_expected_rust" in fixture) == (sc["name"] in EXPECT_RUST_DIFF), sc["name"]
        write_text(out / "scan" / (sc["name"] + ".json"),
                   json.dumps(fixture, ensure_ascii=False, indent=1) + "\n")
        count += 1
    return count


# ---------------------------------------------------------------- run_cli

RUN_CLI_404 = {"kind": "http", "response":
               "HTTP/1.1 404 Gone Fishing\r\nContent-Type: text/html\r\n"
               "Content-Length: 9\r\nConnection: close\r\n\r\nnot here\n"}
RUN_CLI_BLANK = {"kind": "http", "response":
                 "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n"
                 "Content-Length: 0\r\nConnection: close\r\n\r\n"}
# (name, scan scenario, connect entries replaced, arguments after the
# origin). {NOSUCHDIR} is a path that does not exist (os.access fails, for
# root too).
RUN_CLI_CASES = [
    ("lsh_ssdeep_json", "lsh_ssdeep", {}, ["--lsh", "-f", "json"]),
    ("lsh_ssdeep_csv", "lsh_ssdeep", {}, ["--lsh", "ssdeep", "-f", "csv"]),
    ("lsh_tlsh_json", "lsh_tlsh", {}, ["--lsh", "tlsh", "-f", "json"]),
    ("lsh_tlsh_csv", "lsh_tlsh", {}, ["--lsh", "tlsh", "-f", "csv"]),
    ("lsh_url_other", "lsh_ssdeep", {}, ["--lsh", "--lsh-url", "http://other.test/", "-f", "json"]),
    ("lsh_reference_404", "lsh_ssdeep", {"ref.test:80": RUN_CLI_404}, ["--lsh", "-f", "json"]),
    ("lsh_reference_blank", "lsh_ssdeep", {"ref.test:80": RUN_CLI_BLANK}, ["--lsh", "-f", "json"]),
    ("lsh_url_invalid", "lsh_ssdeep", {}, ["--lsh", "--lsh-url", "bad..url", "-f", "json"]),
    ("phash_screenshots_no_access", "lsh_ssdeep", {},
     ["--phash", "--screenshots", "{NOSUCHDIR}", "-f", "json"]),
    ("phash_url_invalid", "lsh_ssdeep", {}, ["--phash", "--phash-url", "bad..url", "-f", "json"]),
]


def capture_run_cli(M, name, base, connect, extra, nosuchdir, pristine_whois):
    """Upstream's real run(), from its command line, against the scenario's
    fakes under NetworkGuard: the Fuzzer gives the scenario's rows,
    getproxies/proxy_bypass are stubbed (no proxies), and for the pHash
    cases HeadlessBrowser is a no-op class (the checks after the probe)."""
    import contextlib
    import io
    import signal
    import urllib.request as ur
    sc = copy.deepcopy(load_scenario(SCENARIOS / (base + ".json")))
    sc["connect"].update(copy.deepcopy(connect))
    rows = sc["rows"]

    class FixedFuzzer(M.Fuzzer):
        def generate(self, fuzzers=[]):
            self.domains = set(M.Permutation(fuzzer=r["fuzzer"], domain=r["domain"]) for r in rows)

    class NoBrowser:
        def __init__(self, *args, **kwargs):
            pass

    args = [sc["origin"], "-t", "2"] + extra
    real = [a.replace("{NOSUCHDIR}", nosuchdir) for a in args]
    saved = {k: getattr(M, k) for k in ("Fuzzer", "HeadlessBrowser", "MODULE_PIL", "MODULE_SELENIUM")}
    saved_proxies = (ur.getproxies, ur.proxy_bypass)
    saved_signals = {s: signal.getsignal(s) for s in (signal.SIGINT, signal.SIGTERM)}
    saved_argv, saved_cols = sys.argv, os.environ.get("COLUMNS")
    out, err = io.StringIO(), io.StringIO()
    code = 0
    try:
        M.Fuzzer = FixedFuzzer
        M.HeadlessBrowser = NoBrowser
        M.MODULE_PIL = M.MODULE_SELENIUM = True
        ur.getproxies = lambda: {}
        ur.proxy_bypass = lambda host: False
        sys.argv = ["dnstwist"] + real
        os.environ["COLUMNS"] = "80"
        with fakes.FakeNet(sc) as net:
            guard = fakes.NetworkGuard(net)
            with ScanPatches(M, sc, net.dns_ports, pristine_whois), guard, \
                    contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                try:
                    M.run()
                except SystemExit as e:
                    code = e.code if isinstance(e.code, int) else 1
            guard.check(net)
    finally:
        for k, v in saved.items():
            setattr(M, k, v)
        ur.getproxies, ur.proxy_bypass = saved_proxies
        for s, h in saved_signals.items():
            signal.signal(s, h)
        sys.argv = saved_argv
        if saved_cols is None:
            os.environ.pop("COLUMNS", None)
        else:
            os.environ["COLUMNS"] = saved_cols
    print("  %-28s exit %d connects %d" % (name, code, len(guard.connected)), file=sys.stderr)
    return {"name": name, "scenario": base, "connect": connect, "args": args,
            "tunables": scan_tunables(sc), "stdout": out.getvalue().replace(nosuchdir, "{NOSUCHDIR}"),
            "stderr": err.getvalue().replace(nosuchdir, "{NOSUCHDIR}"), "exit": code}


def gen_run_cli(M, out):
    """tests/golden/run_cli/: the CLI's LSH and pHash paths through
    upstream's real run() (see capture_run_cli)."""
    pristine_whois = dict(M.Whois.WHOIS_TLD)
    with tempfile.TemporaryDirectory() as td:
        nosuchdir = str(Path(td).resolve() / "no-such-dir")
        for name, base, connect, extra in RUN_CLI_CASES:
            record = capture_run_cli(M, name, base, connect, extra, nosuchdir, pristine_whois)
            write_text(out / "run_cli" / (name + ".json"),
                       json.dumps(record, ensure_ascii=False, indent=1) + "\n")
    return len(RUN_CLI_CASES)


# ---------------------------------------------------------------- lsh

# Upstream's meta-refresh pattern (UrlOpener, L297), checked against the
# pinned source in gen_lsh.
META_PATTERN = r'<meta[^>]*?url=(https?://[\w.,?!:;/*#@$&+=[\]()%~-]*?)"'
# The pattern's non-\w class members and its literal letters.
META_CLASS_EXTRA = ".,?!:;/*#@$&+=[]()%~-"
META_LETTERS = "aehlmprstu"
PY_WORD_RS = REPO / "src" / "scanner" / "py_word.rs"
LSH_WORDS = [
    "the", "login", "account", "secure", "bank", "verify", "password",
    "update", "click", "here", "welcome", "to", "your", "online", "service",
    "<div>", "</div>", "<p>", "</p>", "<a href=\"/x\">", "</a>", "&nbsp;",
    "2026", "contact", "support", "privacy", "terms", "help", "home",
]


def b64(data):
    return base64.b64encode(data).decode("ascii")


def write_sections(path, sections):
    """A JSON object of named arrays, one array element per line."""
    body = ",\n".join(
        "%s: [\n%s\n]" % (jline(name), ",\n".join(jline(x) for x in items))
        for name, items in sections)
    write_text(path, "{\n" + body + "\n}\n")


def lsh_text(rnd, n):
    """n bytes of seeded HTML-like text."""
    parts, size = [], 0
    while size < n:
        w = rnd.choice(LSH_WORDS)
        if rnd.random() < 0.1:
            w = '<span class="c%d">%s</span>' % (rnd.randrange(1000), w)
        parts.append(w)
        size += len(w) + 1
    return " ".join(parts).encode()[:n]


def lsh_inputs(rnd):
    out = [b""]
    out += [rnd.randbytes(n) for n in range(1, 131)]
    out += [rnd.randbytes(n) for n in (4095, 4096, 4097, 8191, 8192)]
    # low entropy, runs longer than 3, and all-zero data (rolling hash 0)
    out += [b"a" * n for n in (3, 4, 7, 49, 50, 51, 64, 100, 200, 1000, 5000)]
    out += [b"\x00" * n for n in (1, 6, 7, 64, 100, 4096, 10000)]
    out += [b"ab" * 100, b"abc" * 50, b"aaaab" * 300, b"\xff" * 192 + b"x",
            b"abcd" * 25, b"0123456789" * 30]
    # data ending in 6 and 7 zero bytes: the rolling hash is 0 only after 7
    out += [rnd.randbytes(500) + b"\x00" * k for k in (6, 7, 8)]
    out += [rnd.randbytes(5000) + b"\x00" * k for k in (6, 7)]
    html = b'<html><head><title>t</title></head><body><a href="/x">hello</a></body></html>\n'
    out += [html * k for k in (1, 2, 5, 20, 100, 400)]
    # TLSH length boundaries with high variance
    out += [rnd.randbytes(n) for n in (49, 50, 51)]
    out += [lsh_text(rnd, n) for n in (49, 50, 51)]
    for n in (64, 100, 191, 192, 193, 300, 383, 384, 385, 500, 767, 768, 769,
              1000, 1536, 2000, 3000, 3072, 5000, 6144, 10000, 12288, 20000,
              24576, 30000, 49152, 100000):
        out.append(lsh_text(rnd, n))
    for n in (192, 193, 384, 385, 768, 1536, 3072, 6144, 12288, 24576, 49152,
              65535, 65536, 65537, 262144):
        out.append(rnd.randbytes(n))
    return out


def lsh_edit(rnd, data, kind, k):
    b = bytearray(data)
    for _ in range(k):
        i = rnd.randrange(len(b) + (kind == "insert"))
        if kind == "replace":
            b[i] = rnd.randrange(256)
        elif kind == "insert":
            b[i:i] = rnd.randbytes(rnd.randrange(1, 8))
        elif kind == "delete":
            del b[i:i + rnd.randrange(1, 8)]
    return bytes(b)


def lsh_data_pairs(rnd):
    pairs = []
    sizes = (300, 600, 1000, 2000, 4000, 8000, 16000, 50000)
    for n in sizes:  # near-duplicates by small edits
        base = lsh_text(rnd, n)
        for kind in ("replace", "insert", "delete"):
            for k in (1, 3, 10, 40):
                pairs.append((base, lsh_edit(rnd, base, kind, k)))
        pairs.append((base, base + lsh_text(rnd, n // 10)))
        pairs.append((base, base[: n - n // 10]))
        pairs.append((base, base[n // 3:]))
    for n in sizes:  # unrelated
        pairs.append((lsh_text(rnd, n), lsh_text(rnd, n)))
        pairs.append((rnd.randbytes(n), rnd.randbytes(n)))
    for n in (100, 1000, 10000):  # equal
        d = lsh_text(rnd, n)
        pairs.append((d, d))
    for n in (150, 400, 1000, 3000, 9000):  # block sizes 1x, 2x, 4x apart
        base = lsh_text(rnd, n)
        pairs.append((base, base + base))
        pairs.append((base + base, base))
        pairs.append((base, base * 4))
        pairs.append((base, base + lsh_text(rnd, n // 2)))
        pairs.append((base, base[: n // 2]))
    # low entropy (ssdeep 3:: or TLSH TNULL) against real data
    pairs.append((b"", lsh_text(rnd, 1000)))
    pairs.append((b"a" * 1000, lsh_text(rnd, 1000)))
    pairs.append((lsh_text(rnd, 1000), b"a" * 1000))
    pairs.append((b"a" * 1000, b"a" * 1000))
    pairs.append((b"", b""))
    pairs.append((lsh_text(rnd, 49), lsh_text(rnd, 49)))
    return pairs


def lsh_synthetic_ssdeep():
    """Hand-made digests: block sizes 3 apart and 2x apart, long runs."""
    a = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdef"
    b = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdeX"
    return [
        ("3::", "3::"), ("3::", "6::"), ("3:" + a + ":" + b, "6:" + a + ":" + b),
        ("6:" + a + ":" + b, "3:" + b + ":" + a), ("3:" + a + ":x", "9:" + a + ":x"),
        ("6:" + a + ":x", "9:" + a + ":x"), ("12:" + a + ":" + a, "3:" + a + ":" + a),
        ("3:" + a + ":" + a, "3:" + b + ":" + b), ("3:AAAAAAAAAAAA:BBBB", "3:AAAAAA:BBBB"),
        ("3:AAAAAAAAAAAAxyzwvuts:B", "3:AAAxyzwvuts:C"), ("3:ABCDEF:x", "3:ABCDEFG:y"),
        ("3:ABCDEFGH:x", "3:ABCDEFGI:y"), ("96:" + a + ":" + a, "48:" + a + ":" + a + "Z"),
        ("3:abcdefghij:", "3:abcdefghik:"), ("6:" + a * 2 + ":" + a, "6:" + b * 2 + ":" + b),
    ]


def py_tlsh_diff(tlsh, a, b):
    try:
        return tlsh.diff(a, b)
    except ValueError:
        return "ValueError"


def lsh_tlsh_edges(rnd, valid):
    """Digest spellings for py-tlsh's parser: (digest, partner)."""
    h = valid
    bodies = ["T1" + "".join(rnd.choice("0123456789ABCDEF") for _ in range(70)) for _ in range(8)]
    out = [(h, x) for x in bodies] + list(zip(bodies, bodies[1:]))
    for x in (h.lower(), "t1" + h[2:], h[2:], h + "0", h + "Z", h + " ", h[:-1],
              "T1" + h, "", "TNULL", "T2" + h[2:], " " + h, h[:2] + h[2:].lower(),
              h + "\x00", h[:10] + "\x00" + h[11:], h[2:] + "G", "T1" + h[2:-1] + "g"):
        out.append((h, x))
        out.append((x, h))
    return out


def py_word_ranges():
    word = re.compile(r"\w")
    ranges = []
    for cp in range(0x110000):
        if word.fullmatch(chr(cp)):
            if ranges and ranges[-1][1] == cp - 1:
                ranges[-1][1] = cp
            else:
                ranges.append([cp, cp])
    return ranges


def py_word_check(ranges):
    """The table must be exactly what the pinned pattern sees."""
    in_word = set()
    for s, e in ranges:
        in_word.update(range(s, e + 1))
    cls = re.compile(r"[\w.,?!:;/*#@$&+=[\]()%~-]", re.IGNORECASE)
    neg = re.compile(r"[^>]", re.IGNORECASE)
    for cp in range(0x110000):
        c = chr(cp)
        want = cp in in_word or c in META_CLASS_EXTRA
        assert bool(cls.fullmatch(c)) == want, hex(cp)
        assert bool(neg.fullmatch(c)) == (c != ">"), hex(cp)
        for lit in '<=:/"':
            assert bool(re.fullmatch("(?i)" + re.escape(lit), c)) == (c == lit), (lit, hex(cp))


def py_word_caseless():
    out = []
    for letter in META_LETTERS:
        pat = re.compile("(?i)" + letter)
        out.append((letter, [cp for cp in range(0x110000) if pat.fullmatch(chr(cp))]))
    return out


def write_py_word(path):
    ranges = py_word_ranges()
    py_word_check(ranges)
    caseless = py_word_caseless()
    lines = [
        "// GENERATED by tools/reference/golden.py (gen_py_word) from Python %s `re`; do not edit"
        % PINNED_PYTHON,
        "",
        "//! Python's `re` on a `str`, as upstream's meta-refresh pattern (L297) sees it:",
        "//! `\\w` and the case-insensitive equivalents of the pattern's literal letters.",
        "",
        "/// Code points where `re.fullmatch(r'\\w', c)` holds, as sorted inclusive",
        "/// ranges. With `re.IGNORECASE` the pattern's class matches exactly these",
        "/// plus `.,?!:;/*#@$&+=[]()%~-` (checked by the generator).",
        "#[rustfmt::skip]",
        "static WORD: &[(u32, u32)] = &[",
    ]
    row = []
    for s, e in ranges:
        row.append("(0x%x, 0x%x)," % (s, e))
        if len(row) == 6:
            lines.append("    " + " ".join(row))
            row = []
    if row:
        lines.append("    " + " ".join(row))
    lines += [
        "];",
        "",
        "/// For each ASCII letter in the pattern's literals, every code point that",
        "/// `re.fullmatch('(?i)' + letter, c)` accepts.",
        "#[rustfmt::skip]",
        "static CASELESS: &[(u8, &[char])] = &[",
    ]
    for letter, cps in caseless:
        chars = ", ".join("'\\u{%x}'" % cp for cp in cps)
        lines.append("    (b'%s', &[%s])," % (letter, chars))
    lines += [
        "];",
        "",
        "/// `re.fullmatch(r'\\w', c)`.",
        "pub(crate) fn is_word(c: char) -> bool {",
        "    let cp = u32::from(c);",
        "    WORD.binary_search_by(|&(s, e)| {",
        "        if e < cp {",
        "            std::cmp::Ordering::Less",
        "        } else if s > cp {",
        "            std::cmp::Ordering::Greater",
        "        } else {",
        "            std::cmp::Ordering::Equal",
        "        }",
        "    })",
        "    .is_ok()",
        "}",
        "",
        "/// `re.fullmatch('(?i)' + letter, c)` for an ASCII letter of the pattern.",
        "pub(crate) fn caseless_eq(letter: u8, c: char) -> bool {",
        "    CASELESS",
        "        .iter()",
        "        .find(|&&(l, _)| l == letter)",
        "        .is_some_and(|(_, set)| set.contains(&c))",
        "}",
        "",
    ]
    write_text(path, "\n".join(lines))
    return len(ranges)


def py_meta(content):
    # upstream L295-299: strict UTF-8, any exception means no refresh
    try:
        m = re.search(META_PATTERN, content.decode(), re.IGNORECASE)
    except Exception:
        return None
    return m.group(1) if m else None


def normalize_inputs():
    out = [b"", b" ", b"a", b"\r\n\r\n", b"  a  b  ", b"a\t\n\x0b\x0c\r b"]
    for ws in b"\t\n\x0b\x0c\r \x1c\x1d\x1e\x1f\x85\xa0\x00":
        out.append(b"x" + bytes([ws]) + b"y" + bytes([ws]) * 3 + b"z")
    out += [
        b'<a href="x">t</a>', b'<a HREF="x">t</a>', b'<img Src="a.png">',
        b'<form ACTION="/post">', b'<a hReF="x">', b'aCtIoN="z"',
        b'<a href="">t</a>', b'<a href=""">t', b'<a href="a" title="t" src="b">text</a>',
        b'<a href="a">x</a> <img src="b"> <form action="c">',
        b'<a href="a=b">', b'<a href="k=v&x=y">z</a>', b'<img data-src="x">',
        b'<a xhref="x">', b'<a href = "x">', b"<a href='x'>", b'<a href="x',
        b'<a href=x">', b'<a href="a\nb">', b'<a href="a\x0bb" >',
        b'<a\nhref="x"\n>y</a>', b'src="\xff"', b'<a href="\x80\x81">\xc3',
        b'\xff\xfe<a href="x">\xfd', b'background:url(a.png) b', b'BODY{background:URL(x)}',
        b'url', b'url(', b'xurl', b'a url', b'url(\n)', b'url\n(x)', b'curly braces',
        b'<a href="x" style="background:url(y)">z</a>', b'url(x) <a href="y">',
        b'style="a:url(b)"', b'Url(inside)', b'uRl', b'urL x',
        b' A\x0b\tHREF="a" src="b" Z Url(inside) \xff \r\n', b'href="\xff"',
        b'<html>\n  <head>\n    <link href="/s.css" rel="stylesheet">\n  </head>\n'
        b'  <body style="background: url(/bg.png)">\n    <p>hi</p>\n  </body>\n</html>\n',
        b'src="a"src="b"', b'srcsrc="x"', b'acti\non="x"', b'href="x"\x00"y"',
    ]
    return dedupe(out)


def meta_inputs():
    tag = '<meta http-equiv="refresh" content="0; %s">'
    s = [
        tag % 'url=http://example.com/',
        '<meta http-equiv="refresh" content="0;url=http://x.com/>',
        tag % 'URL=HTTPS://X.COM/A',
        '<META HTTP-EQUIV="REFRESH" CONTENT="0; URL=http://x.com/">',
        "<meta http-equiv='refresh' content='0; url=http://x.com/'>",
        tag % 'url=http://x.com/a b', tag % 'url=http://x.com/<', tag % "url=http://x.com/'",
        tag % 'url=http://x.com/{', tag % 'url=http://x.com/^', tag % 'url=http://x.com/|',
        tag % 'url=http://x.com/\\', tag % 'url=http://x.com/`',
        tag % 'url=http://bücher.de/', tag % 'url=httpſ://x.com/', tag % 'url=HTTPſ://x.com/',
        tag % 'urL=http://x.com/', tag % 'urK=http://x.com/', tag % 'url=http://K.com/',
        '<meta content="url=ftp://a url=http://b.com/">',
        '<meta content="url=ftp://a"> url=http://b.com/"',
        '<meta name="x"><meta http-equiv="refresh" content="0;url=http://b.com/">',
        '<metaurl=http://x"', tag % 'url=http://', tag % 'url=https://x',
        tag % 'url=httpss://x', tag % 'url= http://x', tag % 'url=http:/x',
        '<meta\nhttp-equiv="refresh"\ncontent="0;\nurl=http://x/">',
        tag % 'url=http://a.com/?q=1&b=[2](3)%20~-!*#@$+,;:',
        tag % 'url=http://a_b.com/٣²½Ⅷ', tag % 'url=http://\U0001d49c.com/',
        tag % 'url=http://\U0001f600.com/', tag % 'url=http://a b/',
        tag % 'url=http://a·b/', tag % 'url=http://é.com/',
        '<meta url=http://a.com/"> <meta url=http://b.com/">',
        '<META URL=HTTP://X"', '<meta http-equiv="refresh">',
        'x' * 70 + tag % 'url=http://x.com/', '<ΜETA url=http://x"',
        '<MEТA url=http://x"', '<meta url=http://x.com/', 'url=http://x.com/"',
        '<meta >url=http://x.com/"', '<meta url=url=http://x.com/"',
        '<meta url=http://x.com/" url=http://y.com/"', '﻿' + tag % 'url=http://x.com/',
    ]
    out = [x.encode() for x in s]
    out += [
        (tag % 'url=http://x.com/').encode() + b"\xff",
        b"\xc0\xaf" + (tag % 'url=http://x.com/').encode(),
        b"\xed\xa0\x80" + (tag % 'url=http://x.com/').encode(),
        (tag % 'url=http://x.com/\xe9').encode("latin-1"),
        b"",
    ]
    return dedupe(out)


def gen_lsh(M, out):
    import inspect

    import ppdeep
    import tlsh
    assert ppdeep.__version__ == "20260221", ppdeep.__version__
    assert tlsh.__version__ == "5.0.0", tlsh.__version__
    assert ("r'%s'" % META_PATTERN) in inspect.getsource(M.UrlOpener.__init__), "meta pattern drifted"
    literals = META_PATTERN.replace("[^>]", "").replace(r"[\w.,?!:;/*#@$&+=[\]()%~-]", "")
    assert sorted(set(re.sub("[^a-z]", "", literals))) == list(META_LETTERS), literals
    rnd = random.Random(20261129)
    d = out / "lsh"

    inputs = lsh_inputs(rnd)
    # stored once; ssdeep.json and tlsh.json refer to them by index
    write_list(d / "inputs.json", [{"data_b64": b64(x)} for x in inputs])
    data_pairs = lsh_data_pairs(rnd)
    ss_pairs = [(ppdeep.hash(a), ppdeep.hash(b)) for a, b in data_pairs] + lsh_synthetic_ssdeep()
    write_sections(d / "ssdeep.json", [
        ("inputs", [{"input": i, "hash": ppdeep.hash(x)} for i, x in enumerate(inputs)]),
        ("pairs", [{"a": a, "b": b, "compare": ppdeep.compare(a, b)} for a, b in ss_pairs]),
    ])

    valid = tlsh.hash(lsh_text(rnd, 2000))
    tl_pairs = [(tlsh.hash(a), tlsh.hash(b)) for a, b in data_pairs] + lsh_tlsh_edges(rnd, valid)
    rows = []
    for a, b in tl_pairs:
        diff = py_tlsh_diff(tlsh, a, b)
        score = None if diff == "ValueError" else int(100 - (min(diff, 300) / 3))
        rows.append({"a": a, "b": b, "diff": diff, "score": score})
    for x in (0, 1, 2, 3, 4, 150, 298, 299, 300, 301, 1000):
        rows.append({"a": None, "b": None, "diff": x, "score": int(100 - (min(x, 300) / 3))})
    write_sections(d / "tlsh.json", [
        ("inputs", [{"input": i, "hash": tlsh.hash(x)} for i, x in enumerate(inputs)]),
        ("pairs", rows),
    ])

    opener = object.__new__(M.UrlOpener)
    norm = []
    for x in normalize_inputs():
        opener.content = x
        norm.append({"content_b64": b64(x), "normalized_b64": b64(opener._normalize())})
    write_list(d / "normalize.json", norm)

    write_list(d / "meta.json", [
        {"content_b64": b64(x), "url": py_meta(x)} for x in meta_inputs()
    ])
    word_ranges = write_py_word(PY_WORD_RS)
    return len(inputs) + len(ss_pairs) + len(tl_pairs) + len(norm) + word_ranges


# ---------------------------------------------------------------- phash

# Pillow 13.0.0 and selenium 4.54.0 live only in DEST/venv-phash (main lock
# plus requirements-phash.lock); the main venv stays without them so that the
# other goldens keep their pinned environment.
PHASH_SIZES = [(1, 1), (7, 7), (8, 8), (9, 9), (64, 64), (1366, 768), (1367, 769)]
PHASH_MODES = ["1", "L", "LA", "P", "PT", "RGB", "RGBA", "I16", "RGB16"]
PHASH_PATTERNS = ["flat", "gradient", "checker", "noise", "page"]
# Other PNG layouts a screenshot never has but a PNG decoder must still get
# right (written by png_raw: Pillow cannot write them), at 9x9 and 64x64.
PHASH_EXTRAS = ["L16T", "LA16", "RGBA16", "LT", "L2", "L4", "P4", "RGBT"]


def phash_venv(dest):
    return Path(dest).resolve() / "venv-phash"


def png_filter(kind, row, prev, bpp):
    """PNG filter `kind` (0-4) applied to one scanline."""
    out = bytearray(len(row))
    for i, x in enumerate(row):
        a = row[i - bpp] if i >= bpp else 0
        b = prev[i]
        c = prev[i - bpp] if i >= bpp else 0
        if kind == 0:
            pred = 0
        elif kind == 1:
            pred = a
        elif kind == 2:
            pred = b
        elif kind == 3:
            pred = (a + b) // 2
        else:
            p = a + b - c
            pa, pb, pc = abs(p - a), abs(p - b), abs(p - c)
            pred = a if pa <= pb and pa <= pc else (b if pb <= pc else c)
        out[i] = (x - pred) & 0xFF
    return bytes(out)


def png_raw(path, w, h, color_type, depth, rows, chunks=()):
    """A PNG from packed scanlines (bytes each). Large images use the Up
    filter (compact gradients); small ones cycle through all five."""
    import struct
    import zlib

    def chunk(kind, data):
        body = kind + data
        return struct.pack(">I", len(data)) + body + struct.pack(">I", zlib.crc32(body))

    ihdr = struct.pack(">IIBBBBB", w, h, depth, color_type, 0, 0, 0)
    channels = {0: 1, 2: 3, 3: 1, 4: 2, 6: 4}[color_type]
    bpp = max(channels * depth // 8, 1)
    prev = bytes(len(rows[0]))
    raw = b""
    for y, r in enumerate(rows):
        kind = 2 if w >= 100 else y % 5
        raw += bytes([kind]) + png_filter(kind, r, prev, bpp)
        prev = r
    out = b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr)
    for kind, data in chunks:
        out += chunk(kind, data)
    out += chunk(b"IDAT", zlib.compress(raw, 9)) + chunk(b"IEND", b"")
    path.write_bytes(out)


def pack_bits(values, depth):
    """Pack sample values of `depth` < 8 bits, MSB first, padded per row."""
    per = 8 // depth
    out = bytearray()
    for i in range(0, len(values), per):
        byte = 0
        group = values[i:i + per]
        for j in range(per):
            byte = (byte << depth) | (group[j] if j < len(group) else 0)
        out.append(byte)
    return bytes(out)


def phash_base(Image, ImageDraw, rnd, w, h, pattern):
    """The RGB picture a test image is made from."""
    if pattern == "flat":
        return Image.new("RGB", (w, h), tuple(rnd.randrange(256) for _ in range(3)))
    im = Image.new("RGB", (w, h))
    if pattern == "gradient":
        dx, dy, dd = max(w - 1, 1), max(h - 1, 1), max(w + h - 2, 1)
        im.putdata([(x * 255 // dx, y * 255 // dy, (x + y) * 255 // dd)
                    for y in range(h) for x in range(w)])
    elif pattern == "checker":
        cell = 3 if w < 100 else 37
        a = tuple(rnd.randrange(256) for _ in range(3))
        b = tuple(rnd.randrange(256) for _ in range(3))
        im.putdata([a if (x // cell + y // cell) % 2 else b for y in range(h) for x in range(w)])
    elif pattern == "noise":
        # per pixel when small; in 12-pixel cells when large, to keep the
        # corpus small (Lanczos still sees sharp, irregular edges)
        cell = 1 if w < 100 else 12
        cw, ch = -(-w // cell), -(-h // cell)
        cells = [tuple(rnd.randrange(256) for _ in range(3)) for _ in range(cw * ch)]
        im.putdata([cells[(y // cell) * cw + x // cell] for y in range(h) for x in range(w)])
    elif pattern == "page":
        # a header bar, a side column, lines of "text" and a few boxes
        im.paste((255, 255, 255), (0, 0, w, h))
        draw = ImageDraw.Draw(im)

        def box(x0, y0, x1, y1, fill):
            x1, y1 = min(x1, w - 1), min(y1, h - 1)
            if x0 <= x1 and y0 <= y1:
                draw.rectangle((x0, y0, x1, y1), fill=fill)

        bar = max(h // 10, 1)
        box(0, 0, w - 1, bar - 1, (24, 48, 96))
        box(0, bar, w // 6 - 1, h - 1, (236, 238, 242))
        line = max(h // 40, 1)
        x0 = w // 6 + max(w // 30, 1)
        y = bar + line
        while y + line <= h:
            length = rnd.randrange(max(w // 4, 1), max(w * 3 // 4, 2))
            box(x0, y, x0 + length, y + max(line // 2, 1) - 1, (40, 40, 40))
            y += line + rnd.randrange(1, line + 2)
        for _ in range(3):
            bx, by = rnd.randrange(w), rnd.randrange(h)
            box(bx, by, bx + w // 8, by + h // 8, tuple(rnd.randrange(256) for _ in range(3)))
    else:
        raise ValueError(pattern)
    return im


def phash_write(Image, rnd, base, mode, path):
    """Write `base` as a PNG of `mode` (see PHASH_MODES)."""
    import struct
    w, h = base.size
    if mode == "1":
        # thresholded, not dithered: a dithered large image is megabytes
        base.convert("1", dither=Image.Dither.NONE).save(path, compress_level=9)
    elif mode in ("L", "RGB"):
        base.convert(mode).save(path, compress_level=9)
    elif mode in ("LA", "RGBA"):
        # alpha with zeros in it: Pillow's convert('L') ignores it
        im = base.convert(mode)
        im.putalpha(base.getchannel("B"))
        im.save(path, compress_level=9)
    elif mode in ("P", "PT"):
        im = base.quantize(colors=48)
        if mode == "PT":
            alpha = bytes(rnd.choice((0, 0, 64, 128, 255)) for _ in range(len(im.getpalette()) // 3))
            im.save(path, transparency=alpha, compress_level=9)
        else:
            im.save(path, compress_level=9)
    elif mode == "I16":
        # 0..765: Pillow clamps I;16 to 255 in convert('L')
        values = [v * 3 for v in base.convert("L").get_flattened_data()]
        Image.frombytes("I;16", (w, h), struct.pack("<%dH" % len(values), *values)).save(
            path, compress_level=9)
    elif mode == "RGB16":
        # Pillow keeps the high byte. The low byte is seeded noise when
        # small and equal to the high byte when large (compressible); either
        # way an implementation that rounds instead would differ.
        data = base.get_flattened_data()
        rows = []
        for y in range(h):
            row = []
            for x in range(w):
                for c in data[y * w + x]:
                    row.append((c << 8) | (rnd.randrange(256) if w < 100 else c))
            rows.append(struct.pack(">%dH" % len(row), *row))
        png_raw(path, w, h, 2, 16, rows)
    else:
        raise ValueError(mode)


def phash_extra(rnd, w, h, kind, path):
    """Write one of PHASH_EXTRAS: seeded noise in that PNG layout."""
    import struct

    def u16(values):
        return struct.pack(">%dH" % len(values), *values)

    if kind == "L16T":  # 16-bit gray + tRNS: Pillow opens it as I;16
        rows = [u16([rnd.randrange(600) for _ in range(w)]) for _ in range(h)]
        png_raw(path, w, h, 0, 16, rows, [(b"tRNS", struct.pack(">H", 100))])
    elif kind == "LA16":
        rows = [u16([rnd.randrange(65536) for _ in range(2 * w)]) for _ in range(h)]
        png_raw(path, w, h, 4, 16, rows)
    elif kind == "RGBA16":
        rows = [u16([rnd.randrange(65536) for _ in range(4 * w)]) for _ in range(h)]
        png_raw(path, w, h, 6, 16, rows)
    elif kind == "LT":
        rows = [bytes(rnd.randrange(256) for _ in range(w)) for _ in range(h)]
        png_raw(path, w, h, 0, 8, rows, [(b"tRNS", struct.pack(">H", 7))])
    elif kind in ("L2", "L4"):
        depth = int(kind[1])
        rows = [pack_bits([rnd.randrange(1 << depth) for _ in range(w)], depth) for _ in range(h)]
        png_raw(path, w, h, 0, depth, rows)
    elif kind == "P4":
        palette = bytes(rnd.randrange(256) for _ in range(16 * 3))
        trns = bytes(rnd.randrange(256) for _ in range(5))
        rows = [pack_bits([rnd.randrange(16) for _ in range(w)], 4) for _ in range(h)]
        png_raw(path, w, h, 3, 4, rows, [(b"PLTE", palette), (b"tRNS", trns)])
    elif kind == "RGBT":
        rows = [bytes(rnd.randrange(256) for _ in range(3 * w)) for _ in range(h)]
        png_raw(path, w, h, 2, 8, rows, [(b"tRNS", struct.pack(">HHH", 1, 2, 3))])
    else:
        raise ValueError(kind)


def gen_phash(M, out):
    """Upstream's pHash (Pillow's convert('L') and LANCZOS resize to 8x8)
    over a corpus of PNGs written here, and pHash.__sub__ for every Hamming
    distance. Runs only under venv-phash."""
    import PIL
    import selenium
    from PIL import Image, ImageDraw
    assert PIL.__version__ == "13.0.0", PIL.__version__
    assert selenium.__version__ == "4.54.0", selenium.__version__
    assert M.MODULE_PIL
    import warnings
    # convert('L') of a palette image with tRNS bytes warns that it should
    # go through RGBA; the result is what upstream gets either way.
    warnings.filterwarnings("ignore", message="Palette images with Transparency",
                            category=UserWarning)
    rnd = random.Random(20261130)
    d = out / "phash"
    images = d / "images"
    images.mkdir(parents=True, exist_ok=True)
    for old in images.glob("*.png"):
        old.unlink()

    names = []
    for w, h in PHASH_SIZES:
        for pattern in PHASH_PATTERNS:
            base = phash_base(Image, ImageDraw, rnd, w, h, pattern)
            for mode in PHASH_MODES:
                name = "%dx%d_%s_%s.png" % (w, h, mode, pattern)
                phash_write(Image, rnd, base, mode, images / name)
                names.append(name)
    for mode in ("1", "L", "P", "RGB", "I16"):
        # flat only: a 4000x3000 PNG of anything else is megabytes
        base = phash_base(Image, ImageDraw, rnd, 4000, 3000, "flat")
        name = "4000x3000_%s_flat.png" % mode
        phash_write(Image, rnd, base, mode, images / name)
        names.append(name)
    for w, h in ((9, 9), (64, 64)):
        for kind in PHASH_EXTRAS:
            name = "%dx%d_%s_noise.png" % (w, h, kind)
            phash_extra(rnd, w, h, kind, images / name)
            names.append(name)

    rows = []
    for name in names:
        with Image.open(images / name) as im:
            mode = im.mode
        ph = M.pHash(str(images / name))
        rows.append({"file": name, "mode": mode, "hex": str(ph), "bits": ph.hash})
    write_list(d / "phash.json", rows)

    subs = []
    for distance in range(65):
        a, b = object.__new__(M.pHash), object.__new__(M.pHash)
        a.hash = "0" * 64
        b.hash = "1" * distance + "0" * (64 - distance)
        subs.append({"distance": distance, "sub": a - b})
    write_list(d / "sub.json", subs)
    size = sum(p.stat().st_size for p in images.glob("*.png"))
    assert size < 3 * 1024 * 1024, "phash images are %d bytes" % size
    print("  phash images: %d files, %d bytes" % (len(names), size), file=sys.stderr)
    return len(rows) + len(subs)


def run_phash(a):
    """gen_phash in a child process under venv-phash (from the full run)."""
    py = phash_venv(a.upstream) / "bin" / "python"
    res = subprocess.run(
        [str(py), os.path.abspath(__file__), "--upstream", a.upstream, "--out", a.out,
         "--phash-only"], check=True, stdout=subprocess.PIPE, text=True)
    return int(res.stdout.split()[-1])


# ---------------------------------------------------------------- proxy

# CPython 3.12.16's urllib.request proxy settings: getproxies_environment()
# and proxy_bypass_environment() under replaced os.environ values,
# _proxy_bypass_macosx_sysconf() on settings dicts, and the darwin
# getproxies()/proxy_bypass() dispatch with _scproxy stubbed from sample
# `scutil --proxy` outputs. All of it is plain Python except _scproxy, whose
# dicts are written by hand below (see PROXY_SCPROXY_NOTE).

PROXY_HOST = "http://proxy.test:3128"
PROXY_NO = [
    "example.com", ".example.com", "..Example.COM", "*", " * ", "*.example.com",
    "example.com:8080", "localhost,127.0.0.1", " localhost , .internal.corp ,,",
    "[::1]", "::1", "[::1]:8080", "com", ",,  ,", "", "10.0.0.1", "xn--bcher-kva.example",
    "B\u00fccher.example", "example.com\u3000", "\u1680localhost\x1c",
]
PROXY_ENVS = [
    [],
    [("http_proxy", PROXY_HOST)],
    [("HTTP_PROXY", PROXY_HOST)],
    [("HTTP_PROXY", "http://upper:1"), ("http_proxy", "http://lower:2")],
    [("http_proxy", "http://lower:2"), ("HTTP_PROXY", "http://upper:1")],
    [("http_proxy", ""), ("HTTP_PROXY", "http://upper:1")],
    [("HTTP_PROXY", "http://upper:1"), ("http_proxy", "")],
    [("HTTP_PROXY", ""), ("http_proxy", "http://lower:2")],
    [("REQUEST_METHOD", "GET"), ("HTTP_PROXY", "http://upper:1"), ("HTTPS_PROXY", "http://s:1")],
    [("REQUEST_METHOD", ""), ("http_proxy", "http://lower:2")],
    [("HTTP_PROXY", "http://a:1"), ("HTTPS_PROXY", "http://b:2"), ("REQUEST_METHOD", "POST"),
     ("http_proxy", "http://c:3")],
    [("HTTPS_PROXY", "http://a:1"), ("http_proxy", "http://b:2"), ("Http_Proxy", "http://c:3")],
    [("Http_Proxy", "http://mixed:1"), ("hTTPS_pROXY", "http://mixed:2"), ("FTP_proxy", "ftp://f:21")],
    [("all_proxy", "socks5://s:1080"), ("ALL_PROXY", "socks5://S:1080"), ("socks_proxy", "socks://x:1")],
    [("_proxy", "http://empty-name:1"), ("proxy", "http://x:1"), ("HTTPPROXY", "http://x:1"),
     ("http_proxyx", "http://x:1"), ("a-b_proxy", "http://ab:1"), ("x_PROXY", "http://x:2")],
    [("\u00c4\u00d6_proxy", "http://umlaut:1"), ("\u0130_PROXY", "http://dotted:1"),
     ("\u03a3\u03a3_proxy", "http://sigma:1")],
    [("https_proxy", "http://s:1"), ("no_proxy", "example.com"), ("http_proxy", "http://h:1")],
    [("NO_PROXY", "*"), ("HTTP_PROXY", PROXY_HOST)],
    [("no_proxy", ""), ("NO_PROXY", "example.com")],
    [("no_proxy", "example.com")],
    [("PATH", "/usr/bin"), ("HOME", "/home/x"), ("REQUEST_METHOD", "GET")],
] + [[("http_proxy", PROXY_HOST), ("no_proxy", no)] for no in PROXY_NO]
PROXY_ENV_HOSTS = [
    "example.com", "EXAMPLE.com", "www.example.com", "www.Example.COM:443", "example.com:8080",
    "example.com:", "example.com:80:", "notexample.com", "example.com.evil", "com",
    "localhost", "localhost:80", "LOCALHOST", "127.0.0.1", "127.0.0.1:8080", "10.0.0.1",
    "[::1]", "[::1]:8080", "::1", "a.internal.corp", "internal.corp", "xn--bcher-kva.example",
    "b\u00fccher.example", "B\u00dcCHER.EXAMPLE", "", ":", ":8080", "example.com:8x",
]
# _proxy_bypass_macosx_sysconf(host, settings); a missing "exceptions" key
# is the absent ExceptionsList.
PROXY_SYSCONF = [
    {"exclude_simple": False},
    {"exclude_simple": True},
    {"exclude_simple": True, "exceptions": ["*.local", "169.254/16"]},
    {"exclude_simple": False, "exceptions": ["10", "127.0.0.1", "192.168.1.0/24"]},
    {"exclude_simple": False, "exceptions": ["10.1", "10.0/16", "0/0x"]},
    {"exclude_simple": False, "exceptions": ["0/0"]},
    {"exclude_simple": False, "exceptions": ["1.2.3.4/32", "1.2.3.4/33", "1.2.3/-1"]},
    {"exclude_simple": False, "exceptions": ["999.1.1.1", "4294967296", "0.0.0.4294967296/0",
                                             "99999999999999999999999.1/8", "10/99999999999999999999"]},
    {"exclude_simple": False, "exceptions": ["1.2.3.4.5", "1.2.3.4.5/8", "10.0.0.1foo", "01.2.3.4"]},
    {"exclude_simple": False, "exceptions": ["\u0661\u0660/8", "\uff11\uff10.\uff10/16"]},
    {"exclude_simple": False, "exceptions": ["*"]},
    {"exclude_simple": False, "exceptions": ["*.example.com", "example.com", "EXAMPLE.COM"]},
    {"exclude_simple": False, "exceptions": ["[a-c]*", "host-?", "x[[]y]z"]},
    {"exclude_simple": False, "exceptions": ["[!a-c]*.com", "[z-a]*", "[]a]*", "[!]*"]},
    {"exclude_simple": False, "exceptions": ["[a-]*", "[!-]*", "[--z]x", "[a-c-e]?", "[\\]*"]},
    {"exclude_simple": False, "exceptions": ["[&~|]*", "[^a]*", "[!^]*", "[[]*", "[b-a-z]*"]},
    {"exclude_simple": False, "exceptions": ["", "localhost:8080", "*:8080", "10.0.0.1:80"]},
    {"exclude_simple": True, "exceptions": ["*.EXAMPLE.com", "?", "[0-9]*.[0-9]*.[0-9]*.[0-9]*"]},
    {"exclude_simple": False, "exceptions": ["*a*b*c", "**", "*[!.]"]},
    {"exclude_simple": False, "exceptions": ["host\u00e9", "*\u00e9*"]},
]
# Each glob alone too, so that one set's reading cannot hide another's.
PROXY_GLOBS = [
    "[a-c]*", "[!a-c]*", "[z-a]*", "[az-a]x", "[b-a-z]*", "[a--c]*", "[a-b--c]*", "[x---y]*",
    "[]a]*", "[!]a]*", "[!]*", "[a-]*", "[!-]*", "[--z]x", "[a-c-e]?", "[\\]*", "[\\-a]*",
    "[&~|]*", "[^a]*", "[!^]*", "[[]*", "[!!]*", "[]-a]*", "[a-z", "a[", "*.[!.]*", "?*?",
    "[!b-a]x", "[b-a]x", "[!--x]*",
]
PROXY_SYSCONF += [{"exclude_simple": False, "exceptions": [g]} for g in PROXY_GLOBS]
PROXY_SYSCONF_HOSTS = [
    "localhost", "localhost:8080", "example.com", "www.example.com", "WWW.EXAMPLE.COM",
    "foo.local", "printer.local:631", "169.254.1.1", "169.254.1.1:80", "10.0.0.1", "10.0.0.1:80",
    "10.1.2.3", "10.2.0.1", "11.0.0.1", "127.0.0.1", "192.168.1.10", "192.168.2.10", "1.2.3.4",
    "1.2.3.5", "01.2.3.4", "256.1.1.1", "1.2.3", "[::1]", "::1", "", "abc.com", "bcd.com",
    "zzz.com", "host-a", "host-ab", "x[y]z", "xyz", "]a", "-x", "ax", "&b", "^a", "[x", "\\x",
    "a1b2c", "ab", "host\u00e9", "\u00e9", "a.b.c.", "\u0661\u0660.0.0.1",
    "a", "b", "c", "d", "z", "ax", "az", "zx", "-", "-a", "!x", "|x", "a[", "a[x", "[a-z", "\\",
]

PROXY_SCPROXY_NOTE = (
    "scproxy_get_proxies and scproxy_get_proxy_settings are written by hand from the sample "
    "`scutil --proxy` text, following Modules/_scproxy.c: for http, https, ftp and gopher (in "
    "that order), when <P>Enable is a non-zero number and <P>Proxy is present, the entry is "
    "'http://<P>Proxy:<P>Port', or 'http://<P>Proxy' without <P>Port; exclude_simple is "
    "ExcludeSimpleHostnames as a bool (False when absent); exceptions is ExceptionsList's "
    "strings in order, and the key is absent without the list. getproxies and bypass come from "
    "CPython's darwin getproxies() and proxy_bypass() with an empty os.environ and "
    "_scproxy._get_proxies/_get_proxy_settings returning those dicts.")
PROXY_SCUTIL = [
    {
        "name": "default",
        "text": "<dictionary> {\n  ExceptionsList : <array> {\n    0 : *.local\n"
                "    1 : 169.254/16\n  }\n  FTPPassive : 1\n}\n",
        "proxies": [],
        "settings": {"exclude_simple": False, "exceptions": ["*.local", "169.254/16"]},
    },
    {
        "name": "http_https_scoped",
        "text": "<dictionary> {\n"
                "  ExceptionsList : <array> {\n    0 : *.local\n    1 : 169.254/16\n"
                "    2 : 10.0/16\n    3 : *.corp.example\n    4 : intranet\n  }\n"
                "  ExcludeSimpleHostnames : 1\n  FTPPassive : 1\n"
                "  HTTPEnable : 1\n  HTTPPort : 3128\n  HTTPProxy : proxy.corp.example\n"
                "  HTTPSEnable : 1\n  HTTPSPort : 3129\n  HTTPSProxy : secure-proxy.corp.example\n"
                "  ProxyAutoConfigEnable : 0\n  SOCKSEnable : 0\n"
                "  __SCOPED__ : <dictionary> {\n    en0 : <dictionary> {\n"
                "      ExceptionsList : <array> {\n        0 : *.local\n      }\n"
                "      HTTPEnable : 0\n      HTTPProxy : scoped.example\n    }\n  }\n}\n",
        "proxies": [("http", "http://proxy.corp.example:3128"),
                    ("https", "http://secure-proxy.corp.example:3129")],
        "settings": {"exclude_simple": True,
                     "exceptions": ["*.local", "169.254/16", "10.0/16", "*.corp.example", "intranet"]},
    },
    {
        "name": "all_four_no_port",
        "text": "<dictionary> {\n"
                "  ExceptionsList : <array> {\n    0 : \n    1 : 192.168.1.0/24\n"
                "    2 : [a-c]*.test\n    3 : host-?\n  }\n"
                "  ExcludeSimpleHostnames : 0\n"
                "  FTPEnable : 1\n  FTPPassive : 1\n  FTPPort : 2121\n  FTPProxy : ftp-proxy.example\n"
                "  GopherEnable : 1\n  GopherPort : 70\n  GopherProxy : gopher.example\n"
                "  HTTPEnable : 1\n  HTTPProxy : 10.0.0.8\n"
                "  HTTPSEnable : 0\n  HTTPSPort : 443\n  HTTPSProxy : unused.example\n}\n",
        "proxies": [("http", "http://10.0.0.8"), ("ftp", "http://ftp-proxy.example:2121"),
                    ("gopher", "http://gopher.example:70")],
        "settings": {"exclude_simple": False,
                     "exceptions": ["", "192.168.1.0/24", "[a-c]*.test", "host-?"]},
    },
    {
        "name": "enabled_without_host",
        "text": "<dictionary> {\n"
                "  GopherEnable : 1\n  GopherPort : 7070\n  GopherProxy : gopher-proxy.example\n"
                "  HTTPEnable : 1\n  HTTPPort : 3128\n"
                "  HTTPSEnable : 1\n  HTTPSProxy : https-proxy.example\n}\n",
        "proxies": [("https", "http://https-proxy.example"),
                    ("gopher", "http://gopher-proxy.example:7070")],
        "settings": {"exclude_simple": False},
    },
]
PROXY_SCUTIL_HOSTS = [
    "localhost", "intranet", "intranet:80", "www.example.com", "foo.local", "169.254.3.4",
    "10.0.9.9", "10.1.0.1", "a.corp.example", "corp.example", "192.168.1.200", "192.168.2.1",
    "abc.test", "dog.test", "host-1", "host-12", "",
]
# (environment, scutil sample): the environment wins when getproxies_environment()
# gives anything, even only a "no" entry.
PROXY_DISPATCH = [
    ([], "http_https_scoped"),
    ([("no_proxy", "example.com")], "http_https_scoped"),
    ([("http_proxy", PROXY_HOST), ("no_proxy", "localhost")], "http_https_scoped"),
    ([("HTTP_PROXY", ""), ("PATH", "/bin")], "all_four_no_port"),
    ([("REQUEST_METHOD", "GET"), ("HTTP_PROXY", PROXY_HOST)], "all_four_no_port"),
]


def proxy_items(d):
    return [[k, v] for k, v in d.items()]


def gen_proxy(out):
    import urllib.request as ur
    assert sys.platform == "darwin", "the darwin getproxies/proxy_bypass are recorded"
    assert sys.version.split()[0] == PINNED_PYTHON
    saved = (os.environ, ur._get_proxies, ur._get_proxy_settings)
    samples = {s["name"]: s for s in PROXY_SCUTIL}

    def use(env, sample=None):
        assert len({k for k, _ in env}) == len(env), env
        os.environ = dict(env)
        s = samples[sample] if sample else {"proxies": [], "settings": {"exclude_simple": False}}
        ur._get_proxies = lambda: dict(s["proxies"])
        ur._get_proxy_settings = lambda: copy.deepcopy(s["settings"])

    def darwin(hosts):
        return proxy_items(ur.getproxies()), [[h, ur.proxy_bypass(h)] for h in hosts]

    try:
        environment = []
        for env in PROXY_ENVS:
            use(env)
            proxies = ur.getproxies_environment()
            environment.append({
                "env": [list(x) for x in env], "getproxies": proxy_items(proxies),
                "bypass": [[h, ur.proxy_bypass_environment(h, proxies)] for h in PROXY_ENV_HOSTS],
            })
        sysconf = [
            {"settings": s, "bypass": [[h, ur._proxy_bypass_macosx_sysconf(h, s)]
                                       for h in PROXY_SYSCONF_HOSTS]}
            for s in PROXY_SYSCONF
        ]
        scutil = []
        for s in PROXY_SCUTIL:
            use([], s["name"])
            got, bypass = darwin(PROXY_SCUTIL_HOSTS)
            scutil.append({
                "name": s["name"], "text": s["text"],
                "scproxy_get_proxies": [list(x) for x in s["proxies"]],
                "scproxy_get_proxy_settings": s["settings"],
                "getproxies": got, "bypass": bypass,
            })
        dispatch = []
        for env, name in PROXY_DISPATCH:
            use(env, name)
            got, bypass = darwin(PROXY_SCUTIL_HOSTS + PROXY_ENV_HOSTS)
            dispatch.append({"env": [list(x) for x in env], "scutil": name,
                             "getproxies": got, "bypass": bypass})
    finally:
        os.environ, ur._get_proxies, ur._get_proxy_settings = saved
    write_sections(out / "proxy.json", [
        ("about", [{"python": PINNED_PYTHON, "scproxy": PROXY_SCPROXY_NOTE}]),
        ("environment", environment),
        ("sysconf", sysconf),
        ("scutil", scutil),
        ("dispatch", dispatch),
    ])
    return len(environment) + len(sysconf) + len(scutil) + len(dispatch)


# ---------------------------------------------------------------- page

# Upstream's UrlOpener (L274-316) on CPython 3.12.16's urllib, against the
# fakes of tools/reference/scenarios/page_*.json under NetworkGuard(page=True).
# Each run passes upstream's arguments: timeout PAGE_TIMEOUT (the scanner
# passes REQUEST_TIMEOUT_HTTP), headers {'user-agent': <useragent>} and the
# scenario's verify. urllib.request.getproxies() returns the scenario's
# ``proxies`` (default {}) and proxy_bypass(host) is
# proxy_bypass_environment(host, proxies), so the machine's proxy settings
# never leak in.
#
# Upstream follows a meta refresh by calling self.__init__ again, without
# limit. UrlOpener.__init__ is wrapped with a call counter: calls 1 to
# PAGE_META_LIMIT + 1 (the fetch and PAGE_META_LIMIT refreshes) run
# upstream's code; a further call returns at once without fetching and is
# recorded as ``meta_cut`` (the URL it was given). The object then keeps the
# state of the last page fetched, and every enclosing __init__ frame
# re-normalises that page's content, as an unwound recursion would.
# ``meta_hops`` is the number of refreshes fetched.
#
# A deviation-7 scenario (a refresh chain longer than the port's cap) is run
# a second time with the cut after PORT_META_CAP refreshes; that run's
# result (no requests) is stored as ``port_cap_8``: exactly what the port
# must return, computed by upstream's own code.

PAGE_TIMEOUT = 1.0
PAGE_META_LIMIT = 9
PORT_META_CAP = 8
PORT_CAP_FIELDS = ("url", "code", "reason", "content_b64", "normalized_b64", "error",
                   "error_type", "meta_hops", "meta_cut")
PAGE_KEYS = ({"name", "url", "verify", "useragent", "connect"},
             {"proxies", "deviation", "note"})


def load_page_scenario(path):
    sc = json.loads(path.read_text(encoding="utf-8"))
    fakes.check_fields(path.name, sc, PAGE_KEYS)
    assert sc["name"] == path.stem, path.name
    assert sc["verify"] in (True, False), path.name
    assert sc.get("deviation") in (None, 7, 22), path.name
    for k, v in sc.get("proxies", {}).items():
        assert isinstance(k, str) and isinstance(v, str), path.name
    return sc


def capture_page(M, sc, limit=PAGE_META_LIMIT):
    import urllib.request as ur
    proxies = dict(sc.get("proxies", {}))
    calls = {"n": 0, "cut": None}
    orig_init = M.UrlOpener.__init__

    def init(self, url, *args, **kwargs):
        calls["n"] += 1
        if calls["n"] > limit + 1:
            calls["cut"] = url
            return
        orig_init(self, url, *args, **kwargs)

    errors = []
    saved = (ur.getproxies, ur.proxy_bypass, threading.excepthook)
    threading.excepthook = lambda a: errors.append(a)
    ur.getproxies = lambda: dict(proxies)
    ur.proxy_bypass = lambda host: ur.proxy_bypass_environment(host, dict(proxies))
    M.UrlOpener.__init__ = init
    try:
        with fakes.FakeNet(sc) as net:
            guard = fakes.NetworkGuard(net, page=True)
            with guard:
                try:
                    r = M.UrlOpener(sc["url"], timeout=PAGE_TIMEOUT,
                                    headers={"user-agent": sc["useragent"]}, verify=sc["verify"])
                except Exception as e:
                    result = {"error": str(e), "error_type": type(e).__name__}
                else:
                    result = {"url": r.url, "code": r.code, "reason": r.reason,
                              "content_b64": b64(r.content),
                              "normalized_b64": b64(r.normalized_content)}
        guard.check(net)
    finally:
        ur.getproxies, ur.proxy_bypass, threading.excepthook = saved
        M.UrlOpener.__init__ = orig_init
    assert not errors, "thread raised: %r" % [(e.exc_type, e.exc_value) for e in errors]

    fixture = {"scenario": sc["name"], "timeout": PAGE_TIMEOUT, "meta_limit": limit}
    fixture.update(result)
    fixture["meta_hops"] = min(calls["n"], limit + 1) - 1
    if calls["cut"] is not None:
        fixture["meta_cut"] = calls["cut"]
    fixture["requests"] = {k: [b64(x) for x in v] for k, v in sorted(net.requests().items())}
    if guard.unresolved:
        fixture["unresolved"] = [list(x) for x in guard.unresolved]
    if guard.denied:
        fixture["denied"] = [list(x) for x in guard.denied]
    print("  %-28s %s" % (sc["name"], result.get("error_type") or result["code"]), file=sys.stderr)
    return fixture


def gen_page(M, out, only=None):
    paths = sorted(SCENARIOS.glob(PAGE_PREFIX + "*.json"))
    assert paths, "no page scenarios"
    count = 0
    for path in paths:
        sc = load_page_scenario(path)
        if only and sc["name"] not in only:
            continue
        fixture = capture_page(M, sc)
        if sc.get("deviation") == 7:
            capped = capture_page(M, sc, PORT_META_CAP)
            fixture["port_cap_8"] = {k: capped[k] for k in PORT_CAP_FIELDS if k in capped}
        write_text(out / "page" / (sc["name"] + ".json"),
                   json.dumps(fixture, ensure_ascii=False, indent=1) + "\n")
        count += 1
    return count


# ---------------------------------------------------------------- signals

# Upstream's CLI as a script (``__main__``, so an uncaught KeyboardInterrupt
# ends the process the way it ends ``dnstwist``), with its Resolver pointed
# at a loopback UDP socket that never answers and every other socket
# operation denied by fakes.NetworkGuard.
SIGNAL_WRAPPER = r"""
import importlib.util, json, socket, sys
sys.path.insert(0, %(here)r)
import fakes
drop = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
drop.bind((fakes.LOOPBACK, 0))
port = drop.getsockname()[1]
class Net:
    connect_map = {}
    dns_ports = [port]
fakes.NetworkGuard(Net()).__enter__()
spec = importlib.util.spec_from_file_location('pinned_dnstwist', %(script)r)
M = importlib.util.module_from_spec(spec)
spec.loader.exec_module(M)
base = M.Resolver
class FakeResolver(base):
    def __init__(self, *args, **kwargs):
        base.__init__(self, configure=False)
        self.nameserver_ports = {fakes.LOOPBACK: port}
        self.nameservers = [fakes.LOOPBACK]
M.Resolver = FakeResolver
sys.argv = ['dnstwist'] + json.loads(sys.argv[1])
try:
    M.run()
except BrokenPipeError:
    pass
"""

# (name, signal, seconds after start): the workers are running by then,
# every DNS query is waiting on the silent socket.
SIGNAL_CASES = [("sigint", "SIGINT", 2.0), ("sigterm", "SIGTERM", 2.0)]
SIGNAL_ARGS = ["--fuzzers", "addition", "-t", "4", "-f", "json", "example.test"]


def gen_signals(script, out):
    """Record how upstream ends on SIGINT and SIGTERM mid-scan: its
    streams, its wait status (a negative ``returncode`` is the signal that
    killed it) and how long it took to die."""
    import signal
    cases = []
    with tempfile.TemporaryDirectory() as td:
        for name, sig, after in SIGNAL_CASES:
            env = {
                "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                "PYTHONHASHSEED": "0", "PYTHONIOENCODING": "utf-8",
                "REQUEST_TIMEOUT_DNS": "30",
            }
            proc = subprocess.Popen(
                [sys.executable, "-c", SIGNAL_WRAPPER % {"here": str(HERE), "script": str(script)},
                 json.dumps(SIGNAL_ARGS)],
                env=env, cwd=td, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            )
            time.sleep(after)
            assert proc.poll() is None, "upstream ended before the signal"
            sent = time.monotonic()
            proc.send_signal(getattr(signal, sig))
            stdout, stderr = proc.communicate(timeout=30)
            died = time.monotonic() - sent
            cases.append({
                "name": name, "signal": sig, "args": SIGNAL_ARGS,
                "stdout": stdout.decode("utf-8"), "stderr": stderr.decode("utf-8"),
                "returncode": proc.returncode, "died_within_1s": died < 1.0,
            })
            print("  %-8s returncode %d after %.2fs" % (name, proc.returncode, died), file=sys.stderr)
    write_text(out / "signals.json", json.dumps({"cases": cases}, ensure_ascii=False, indent=1) + "\n")
    return len(cases)


def main():
    reexec()
    ap = argparse.ArgumentParser()
    ap.add_argument("--upstream", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--cli-only", action="store_true")
    ap.add_argument("--scan-only", action="store_true", help="only write tests/golden/scan")
    ap.add_argument("--scenario", action="append",
                    help="with --scan-only or --page-only: just these scenarios")
    ap.add_argument("--page-only", action="store_true", help="only write tests/golden/page")
    ap.add_argument("--signals-only", action="store_true", help="only write tests/golden/signals.json")
    ap.add_argument("--lsh-only", action="store_true",
                    help="only write tests/golden/lsh and (always in this repository) "
                         "src/scanner/py_word.rs")
    ap.add_argument("--phash-only", action="store_true",
                    help="only write tests/golden/phash (runs under DEST/venv-phash)")
    ap.add_argument("--proxy-only", action="store_true", help="only write tests/golden/proxy.json")
    ap.add_argument("--run-cli-only", action="store_true", help="only write tests/golden/run_cli")
    a = ap.parse_args()
    out = Path(a.out)
    if a.phash_only:
        venv = phash_venv(a.upstream)
        if Path(sys.prefix).resolve() != venv:
            py = venv / "bin" / "python"
            os.execve(str(py), [str(py), os.path.abspath(__file__)] + sys.argv[1:], dict(os.environ))
    M, script = load_upstream(a.upstream)
    if a.cli_only:
        print("%-12s %d" % ("cli", gen_cli(M, script, out)))
        return
    if a.scan_only:
        print("%-12s %d" % ("scan", gen_scan(M, out, a.scenario)))
        return
    if a.page_only:
        print("%-12s %d" % ("page", gen_page(M, out, a.scenario)))
        return
    if a.signals_only:
        print("%-12s %d" % ("signals", gen_signals(script, out)))
        return
    if a.lsh_only:
        print("%-12s %d" % ("lsh", gen_lsh(M, out)))
        return
    if a.phash_only:
        print("%-12s %d" % ("phash", gen_phash(M, out)))
        return
    if a.proxy_only:
        print("%-12s %d" % ("proxy", gen_proxy(out)))
        return
    if a.run_cli_only:
        print("%-12s %d" % ("run_cli", gen_run_cli(M, out)))
        return
    import tld
    psl_path = Path(tld.__file__).parent / "res" / "effective_tld_names.dat.txt"

    counts = {}
    counts["domain_tld"] = gen_domain_tld(M, out, psl_path)
    idna_rows = gen_idna(M, out)
    counts["idna"] = len(idna_rows)
    url_rows = gen_url(M, out)
    counts["url"] = len(url_rows)
    counts["fqdn"] = gen_fqdn(M, out, idna_rows, url_rows)
    counts["dict_read"] = gen_dict_read(out)
    counts["generate"], _ = gen_generate(M, out)
    counts["format rows"] = gen_format(M, out)
    counts["cli"] = gen_cli(M, script, out)
    counts["scan"] = gen_scan(M, out)
    counts["run_cli"] = gen_run_cli(M, out)
    counts["page"] = gen_page(M, out)
    counts["signals"] = gen_signals(script, out)
    counts["lsh"] = gen_lsh(M, out)
    counts["phash"] = run_phash(a)
    counts["proxy"] = gen_proxy(out)
    for k, v in counts.items():
        print("%-12s %d" % (k, v))


if __name__ == "__main__":
    main()
