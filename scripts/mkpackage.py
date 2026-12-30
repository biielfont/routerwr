#!/usr/bin/env python3
"""Build a RouterWR .rw update package.

A .rw package is a small container: an ASCII header (magic RWRW1 plus
key=value lines), a blank line, and the raw architecture binary as payload.
The package hash is published in the signed SHA256SUMS manifest; the header
also records the payload SHA-256 so the router can verify the extracted
binary independently.

Usage:
    python3 scripts/mkpackage.py --version 0.28.0 --arch x86_64 \
        --binary out/routerwr-x86_64 --out out/routerwr-x86_64.rw
"""
import argparse
import hashlib
import os
import re
import sys
import tempfile

MAGIC = "RWRW1"
TOKEN = re.compile(r"^[A-Za-z0-9._-]{1,31}$")


def build_package(binary, asset, version, arch):
    if not TOKEN.match(version):
        raise ValueError("invalid version")
    if not TOKEN.match(arch):
        raise ValueError("invalid arch")
    if not asset.endswith(".rw") or "/" in asset or "\\" in asset:
        raise ValueError("asset name must be a plain .rw filename")
    if len(asset) > 63:
        raise ValueError("asset name is too long")
    payload = binary
    digest = hashlib.sha256(payload).hexdigest()
    header = (
        MAGIC + "\n"
        "asset=" + asset + "\n"
        "version=" + version + "\n"
        "arch=" + arch + "\n"
        "size=" + str(len(payload)) + "\n"
        "sha256=" + digest + "\n"
        "\n"
    ).encode("ascii")
    return header + payload


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--version", required=True)
    p.add_argument("--arch", required=True)
    p.add_argument("--binary", required=True)
    p.add_argument("--out", required=True,
                   help="output .rw path (its basename becomes the asset name)")
    a = p.parse_args()
    asset = os.path.basename(a.out)
    with open(a.binary, "rb") as f:
        binary = f.read()
    if not binary:
        print("empty binary: %s" % a.binary, file=sys.stderr)
        return 1
    try:
        data = build_package(binary, asset, a.version, a.arch)
    except ValueError as e:
        print("error: %s" % e, file=sys.stderr)
        return 1
    outdir = os.path.dirname(os.path.abspath(a.out))
    os.makedirs(outdir, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".rw-", dir=outdir)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
        os.replace(tmp, a.out)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    print("%s (%d bytes, payload sha256 %s)" %
          (a.out, len(data), hashlib.sha256(binary).hexdigest()))
    return 0


if __name__ == "__main__":
    sys.exit(main())
