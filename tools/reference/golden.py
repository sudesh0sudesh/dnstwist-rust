#!/usr/bin/env python3
"""Write the golden fixtures from the pinned upstream dnstwist.

Usage (from the repository root, with the venv built by setup.sh):

    DEST/venv/bin/python tools/reference/golden.py --upstream DEST --out tests/golden

Everything runs with PYTHONHASHSEED=0 and PYTHONIOENCODING=utf-8; the script
re-executes itself to guarantee that. Without the latter, Format.cli() skips
its Unicode decode.
"""

import argparse
import base64
import copy
import hashlib
import importlib.util
import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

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


def write_text(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(text.encode("utf-8"))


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
        ("100k-lines", b"".join(b"w%d\n" % i for i in range(100000))),
    ]
    for p in sorted((REPO / "dictionaries").glob("*.dict")):
        items.append(("bundled-" + p.name, p.read_bytes()))
    return items


def gen_dict_read(out):
    rows = []
    for name, data in dict_read_inputs():
        for kind in ("dictionary", "tld"):
            entries, error = read_entries(data, kind)
            rows.append({
                "name": name, "bytes_b64": base64.b64encode(data).decode(),
                "kind": kind, "entries": entries, "error": error,
            })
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
                "env": {"COLUMNS": env["COLUMNS"]},
                "stdout": back(proc.stdout), "stderr": back(proc.stderr),
                "exit": proc.returncode, "machine": machine,
            }
            write_text(out / "cli" / (name + ".json"), json.dumps(record, ensure_ascii=False, indent=1) + "\n")
            count += 1
    return count


def main():
    reexec()
    ap = argparse.ArgumentParser()
    ap.add_argument("--upstream", required=True)
    ap.add_argument("--out", required=True)
    a = ap.parse_args()
    out = Path(a.out)
    M, script = load_upstream(a.upstream)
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
    for k, v in counts.items():
        print("%-12s %d" % (k, v))


if __name__ == "__main__":
    main()
