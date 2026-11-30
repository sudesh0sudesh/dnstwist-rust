#!/usr/bin/env python3
"""Write tests/golden/phash/dct.json: the DCT perceptual hash of every
image in tests/golden/phash/images, as Python imagehash computes it, for
the port's opt-in `--phash-algo dct` (Plan 4 Task S2; evidence in
docs/superpowers/plans/plan-4-evidence/s1-similarity-eval.md).

Usage (from the repository root):

    PY -I tools/reference/phash_dct.py --out tests/golden/phash/dct.json

PY is any Python with imagehash 4.3.2, numpy and scipy (the recorded file
was written with Homebrew's python3.14: imagehash 4.3.2, scipy 1.16.3,
numpy 2.3.5, Pillow 12.0.0). Upstream's aHash goldens (phash.json, written
under Pillow 13.0.0) are re-checked first, so a Pillow whose convert('L')
or LANCZOS resize differs is refused.

Per image:
  - `std`: the population standard deviation of the 32x32 greyscale image
    the DCT hash is computed from (convert('L'), LANCZOS 32x32);
  - `blank`: std < 3. On a blank image the DCT's AC coefficients are
    floating-point noise, so the bits depend on the implementation; the
    port gives no score for it and this file records no bits for it;
  - `tie`: a coefficient of the 8x8 block equals the block's median (to
    1e-9 of the largest coefficient): which side of the median it falls
    on is floating-point noise too (scipy's FFT against the port's direct
    sums). Symmetric synthetic patterns only (a 9x9 checkerboard); no
    bits are recorded;
  - `bits`, `hex` (neither blank nor tie): imagehash.phash(image, 8), its
    64 bits row-major (first bit most significant) and its str().
"""
import argparse
import json
import math
import os
import sys
import warnings

BLANK_STD = 3.0
# No image may sit this close to the blank threshold: the port's float
# arithmetic must not decide a golden case.
MARGIN = 0.01


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True)
    a = ap.parse_args()

    import imagehash
    import numpy
    import scipy
    import scipy.fftpack
    from PIL import Image
    assert imagehash.__version__ == "4.3.2", imagehash.__version__
    warnings.filterwarnings("ignore", message="Palette images with Transparency",
                            category=UserWarning)

    golden = os.path.dirname(os.path.abspath(a.out))
    images = os.path.join(golden, "images")
    with open(os.path.join(golden, "phash.json")) as f:
        upstream = json.load(f)

    rows = []
    for case in upstream:
        name = case["file"]
        with Image.open(os.path.join(images, name)) as im:
            grey = im.convert("L")
        # upstream's aHash, to pin this Pillow to the recorded one
        px8 = list(grey.resize((8, 8), Image.LANCZOS).tobytes())
        mean = sum(px8) / 64
        assert "".join("1" if p > mean else "0" for p in px8) == case["bits"], name

        px = list(grey.resize((32, 32), Image.LANCZOS).tobytes())
        m = sum(px) / len(px)
        std = math.sqrt(sum((p - m) ** 2 for p in px) / len(px))
        assert abs(std - BLANK_STD) > MARGIN, (name, std)
        row = {"file": name, "std": round(std, 6), "blank": std < BLANK_STD}
        if not row["blank"]:
            # imagehash.phash's own steps, to see how close to the median
            # the coefficients are
            pixels = numpy.asarray(grey.resize((32, 32), Image.LANCZOS))
            dct = scipy.fftpack.dct(scipy.fftpack.dct(pixels, axis=0), axis=1)[:8, :8]
            gap = numpy.min(numpy.abs(dct - numpy.median(dct)))
            row["tie"] = bool(gap < 1e-9 * numpy.max(numpy.abs(dct)))
            with Image.open(os.path.join(images, name)) as im:
                h = imagehash.phash(im, hash_size=8)
            flat = h.hash.flatten()
            assert numpy.array_equal(flat, (dct > numpy.median(dct)).flatten()), name
            if not row["tie"]:
                row["bits"] = "".join("1" if b else "0" for b in flat)
                row["hex"] = str(h)
        rows.append(row)

    with open(a.out, "w") as f:
        f.write("[\n" + ",\n".join(json.dumps(r, sort_keys=True) for r in rows) + "\n]\n")
    blank = sum(r["blank"] for r in rows)
    ties = sum(r.get("tie", False) for r in rows)
    print("dct: %d images, %d blank, %d ties, %d hashed (numpy %s, scipy %s)"
          % (len(rows), blank, ties, len(rows) - blank - ties, numpy.__version__,
             scipy.__version__), file=sys.stderr)


if __name__ == "__main__":
    main()
