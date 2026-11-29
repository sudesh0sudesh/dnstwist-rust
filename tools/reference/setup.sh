#!/bin/sh
# Build the pinned upstream dnstwist reference environment in DEST.
# Usage: tools/reference/setup.sh DEST
set -eu

DEST="${1:?usage: setup.sh DEST}"
REV=341395377f40761fe4152f43fd18eea757b6069a
SHA=18829fce703a79339ab858bb5c7d8042233c78466f724b4ab6eb6776784ee6ad
HERE="$(cd "$(dirname "$0")" && pwd)"

mkdir -p "$DEST"
DEST="$(cd "$DEST" && pwd)"

if [ ! -d "$DEST/dnstwist/.git" ]; then
    git clone https://github.com/elceef/dnstwist.git "$DEST/dnstwist"
fi
git -C "$DEST/dnstwist" checkout --quiet "$REV"

ACTUAL="$(python3 -c 'import hashlib,sys;print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' "$DEST/dnstwist/dnstwist.py")"
if [ "$ACTUAL" != "$SHA" ]; then
    echo "dnstwist.py sha256 mismatch: $ACTUAL" >&2
    exit 1
fi

python3.12 -m venv "$DEST/venv"
PYV="$("$DEST/venv/bin/python" -c 'import sys;print(sys.version.split()[0])')"
if [ "$PYV" != "3.12.16" ]; then
    echo "need Python 3.12.16, got $PYV" >&2
    exit 1
fi

"$DEST/venv/bin/python" -m pip install --no-deps -r "$HERE/requirements.lock"
"$DEST/venv/bin/python" -m pip install --no-deps "$DEST/dnstwist"

# venv-phash: the main lock plus Pillow, selenium and selenium's
# dependencies, for golden.py --phash-only. Kept apart so that the main venv
# stays without them (the other goldens were generated without Pillow).
python3.12 -m venv "$DEST/venv-phash"
PYV="$("$DEST/venv-phash/bin/python" -c 'import sys;print(sys.version.split()[0])')"
if [ "$PYV" != "3.12.16" ]; then
    echo "need Python 3.12.16, got $PYV" >&2
    exit 1
fi
"$DEST/venv-phash/bin/python" -m pip install --no-deps \
    -r "$HERE/requirements.lock" -r "$HERE/requirements-phash.lock"
"$DEST/venv-phash/bin/python" -m pip install --no-deps "$DEST/dnstwist"
"$DEST/venv-phash/bin/python" -m pip check
echo "reference environment ready in $DEST"
