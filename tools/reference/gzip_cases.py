#!/usr/bin/env python3
"""Write tests/golden/gzip_cases.json: CPython 3.12.16 `gzip.decompress` on
valid, truncated and corrupted gzip data, for the port's gzip step
(`UrlOpener` L293-294).

Usage (from the repository root, with the venv built by setup.sh):

    DEST/venv/bin/python tools/reference/gzip_cases.py tests/golden/gzip_cases.json

Over 200 KiB, the JSON is stored gzip-compressed as PATH.gz (level 9, mtime
0, no file name, OS byte 255), as golden.py stores its large fixtures; the tests read either.

Deterministic (seeded). Each case is {"in": base64, "out": base64} or
{"in": base64, "error": str(e), "error_type": type(e).__name__}. The members
are made with zlib at fixed levels and mtime 0, so the file is stable for a
given zlib; the recorded results are what matter, not the generator.
"""

import base64
import gzip
import io
import json
import os
import random
import struct
import sys
import zlib


def member(data, level=6, flags=0, extra=b"", name=b"", comment=b"", strategy=zlib.Z_DEFAULT_STRATEGY):
    """One gzip member with the given header flags (FTEXT 1, FHCRC 2,
    FEXTRA 4, FNAME 8, FCOMMENT 16)."""
    head = b"\x1f\x8b\x08" + bytes([flags]) + struct.pack("<I", 0) + b"\x00\xff"
    if flags & 4:
        head += struct.pack("<H", len(extra)) + extra
    if flags & 8:
        head += name + b"\x00"
    if flags & 16:
        head += comment + b"\x00"
    if flags & 2:
        head += struct.pack("<H", zlib.crc32(head) & 0xFFFF)
    c = zlib.compressobj(level, zlib.DEFLATED, -15, 9, strategy)
    body = c.compress(data) + c.flush()
    return head + body + struct.pack("<II", zlib.crc32(data), len(data) & 0xFFFFFFFF)


ORDER = [16, 17, 18, 0, 8, 7, 9, 10, 11, 12, 13, 14, 15, 1, 2, 3, 4, 5, 6]


class Bits:
    """An LSB-first deflate bit writer."""

    def __init__(self):
        self.bits = []

    def put(self, value, n):
        self.bits.extend((value >> i) & 1 for i in range(n))

    def code(self, code, n):
        """A Huffman code, most significant bit first."""
        self.bits.extend((code >> i) & 1 for i in range(n - 1, -1, -1))

    def bytes(self):
        b = self.bits + [0] * (-len(self.bits) % 8)
        return bytes(sum(b[i + j] << j for j in range(8)) for i in range(0, len(b), 8))


def canonical(lens):
    counts = [0] * 16
    for n in lens:
        if n:
            counts[n] += 1
    code, first = 0, [0] * 16
    for n in range(1, 16):
        code = (code + counts[n - 1]) << 1
        first[n] = code
    out = {}
    for sym, n in enumerate(lens):
        if n:
            out[sym] = (first[n], n)
            first[n] += 1
    return out


def dynamic(litlens, distlens, symbols, cl=None):
    """A final dynamic block with these code lengths (written with a
    code-length code of 4 bits for 0-15, unless `cl` is given), then
    `symbols`: ("lit", sym) or ("raw", value, nbits)."""
    w = Bits()
    w.put(1, 1)
    w.put(2, 2)
    w.put(len(litlens) - 257, 5)
    w.put(len(distlens) - 1, 5)
    if cl is None:
        cl = [4] * 16 + [0] * 3
    w.put(19 - 4, 4)
    for i in range(19):
        w.put(cl[ORDER[i]], 3)
    clc = canonical(cl)
    for n in litlens + distlens:
        w.code(*clc[n])
    lc = canonical(litlens)
    for s in symbols:
        if s[0] == "lit":
            w.code(*lc[s[1]])
        else:
            w.put(s[1], s[2])
    return w.bytes()


def dynamic_cases():
    """Hand-built blocks for the table-building errors random data rarely
    reaches."""
    one = [0] * 257
    one[65], one[256] = 1, 1
    three = [0] * 258
    three[65], three[256], three[257] = 1, 2, 2
    incomplete = [0] * 257
    incomplete[65], incomplete[256] = 1, 2
    cl_single = [0] * 19
    cl_single[1] = 1
    return [
        dynamic([8] * 286, [1], []),  # over-subscribed literal/lengths
        dynamic(incomplete, [1], []),  # incomplete literal/lengths
        dynamic(one, [2], []),  # incomplete distances
        dynamic(one, [1, 1, 1], []),  # over-subscribed distances
        dynamic(one, [1], [("lit", 65), ("lit", 256)]),
        dynamic(three, [1], [("lit", 65), ("lit", 257), ("raw", 1, 1)]),  # the unused distance code
        dynamic(three, [1], [("lit", 65), ("lit", 257), ("raw", 0, 1), ("lit", 256)]),
        dynamic(three, [0], [("lit", 65), ("lit", 257), ("raw", 0, 1)]),  # no distance codes
        dynamic(three, [0], [("lit", 65), ("lit", 256)]),
        dynamic([1, 1] + [0] * 255, [1], []),  # no end-of-block code
        dynamic([1] * 257, [1], [], cl=cl_single),  # incomplete code-length code
        bytes.fromhex("058c66b8a1b6"),  # a repeat with nothing to repeat
        bytes.fromhex("049e98"),  # too many length or distance symbols
    ]


def record(data):
    try:
        out = gzip.decompress(data)
    except Exception as e:  # noqa: BLE001 - the text is what is recorded
        return {"in": b64(data), "error": str(e), "error_type": type(e).__name__}
    return {"in": b64(data), "out": b64(out)}


def b64(b):
    return base64.b64encode(b).decode("ascii")


def main():
    rng = random.Random(20261129)
    text = b"<html><head><title>gzip</title></head><body>" + b"lorem ipsum dolor " * 40 + b"</body></html>"
    noise = bytes(rng.randrange(256) for _ in range(600))
    cases = []
    bases = [
        member(text),
        member(text, level=0),  # stored blocks
        member(text, level=1),
        member(text, strategy=zlib.Z_FIXED),  # fixed Huffman
        member(noise, level=9),
        member(b""),
        member(b"a"),
        member(text, flags=4 | 8 | 16 | 2, extra=b"xy", name=b"file.html", comment=b"c"),
        member(text, flags=1),
    ]
    for b in bases:
        cases.append(record(b))
    # multi-member, NUL padding, trailing data
    cases.append(record(bases[0] + bases[2]))
    cases.append(record(bases[0] + b"\x00" * 7 + bases[6]))
    cases.append(record(bases[0] + b"\x00" * 3))
    cases.append(record(bases[0] + b"garbage"))
    cases.append(record(bases[0] + b"\x1f"))
    cases.append(record(bases[0] + b"\x1f\x8b"))
    cases.append(record(bases[0] + b"\x1f\x8b\x07" + b"\x00" * 7))
    cases.append(record(bases[0] + b"\x1f\x8b\x08\x00"))
    cases.append(record(bases[0] + b"\x00\x1f\x8b"))
    # header problems
    h = bases[7]
    for cut in (3, 9, 10, 11, 12, 14, 20, 26, 28):
        cases.append(record(h[:cut]))
    cases.append(record(b"\x1f\x8b\x08\x04" + b"\x00" * 6 + b"\xff\xff" + b"x" * 10))
    cases.append(record(b"\x1f\x8b\x08\x08" + b"\x00" * 6 + b"no-terminator"))
    # trailer problems
    for b in (bases[0], bases[5]):
        cases.append(record(b[:-8] + struct.pack("<II", 0xDEADBEEF, 0)))
        crc = struct.unpack("<I", b[-8:-4])[0]
        cases.append(record(b[:-8] + struct.pack("<II", crc, 12345)))
        cases.append(record(b[:-4]))
        cases.append(record(b[:-8]))
    # hand-made raw deflate streams after a plain header
    head = b"\x1f\x8b\x08\x00" + b"\x00" * 6
    raw = [
        b"\x07",  # final, type 3
        b"\x06",  # type 3
        b"\x01\x05\x00\xfa\xfe",  # stored, bad NLEN
        b"\x01\x05\x00\xfa\xff" + b"hello",  # stored, good (no trailer)
        b"\x01\x05\x00\xfa\xff" + b"hel",  # stored, short
        b"\x00",  # stored, not final, no LEN
        b"\x03\x00",  # fixed, empty, final
        b"\x05\xff\xff\xff\xff",  # dynamic, HLIT/HDIST too many
        b"\x05\x00\x00\x00\x00",  # dynamic, all zero code length codes
        b"\x05\xe0\x00\x00\x00\x00\x00",
        b"\x05\x00\xf8\xff\xff\xff\xff",
        b"\x63\x00\x02\x00",  # fixed, distance too far back
        b"\x73\x00\x01\x00",
        b"\x02\x08\x20\x80\x00\x00",
    ]
    for r in raw + dynamic_cases():
        cases.append(record(head + r))
        cases.append(record(head + r + b"\x00" * 8))
    # truncations and corruptions of each base
    for b in bases:
        for cut in sorted(set(rng.randrange(10, len(b)) for _ in range(12))):
            cases.append(record(b[:cut]))
        for _ in range(40):
            data = bytearray(b)
            for _ in range(rng.choice((1, 1, 2, 3))):
                pos = rng.randrange(10, len(data))
                data[pos] ^= 1 << rng.randrange(8)
            cases.append(record(bytes(data)))
        for _ in range(10):
            data = bytearray(b)
            pos = rng.randrange(10, len(data))
            data[pos] = rng.randrange(256)
            cases.append(record(bytes(data)))
    # random deflate payloads after a header (mostly invalid)
    for _ in range(300):
        n = rng.randrange(1, 40)
        cases.append(record(head + bytes(rng.randrange(256) for _ in range(n))))
    text = json.dumps({"python": sys.version.split()[0], "zlib": zlib.ZLIB_RUNTIME_VERSION, "cases": cases}, indent=0)
    write_fixture(sys.argv[1], (text + "\n").encode())
    kinds = {}
    for c in cases:
        k = c.get("error", "ok")
        kinds[k] = kinds.get(k, 0) + 1
    for k, v in sorted(kinds.items(), key=lambda kv: -kv[1]):
        print(f"{v:5} {k}")


def write_fixture(path, data):
    """`data` to `path`, or gzip-compressed to `path`.gz when over 200 KiB
    (golden.py's write_bytes_fixture); the other form is removed."""
    gz = path + ".gz"
    if len(data) > 200 * 1024:
        buf = io.BytesIO()
        # golden.py's gzip_fixture: fixed header (mtime 0, no name, OS 255).
        with gzip.GzipFile(filename="", mode="wb", fileobj=buf, compresslevel=9, mtime=0) as f:
            f.write(data)
        with open(gz, "wb") as f:
            f.write(buf.getvalue())
        if os.path.exists(path):
            os.remove(path)
    else:
        with open(path, "wb") as f:
            f.write(data)
        if os.path.exists(gz):
            os.remove(gz)


if __name__ == "__main__":
    main()
