#!/usr/bin/env python3
"""fetch_benign.py - the public half of the benign corpus, with provenance.

A rule that matches an ordinary file is the definition this project measures, so
the benign set has to be big enough to fit a threshold and hold a split out, and
every file in it has to be traceable to where it came from. This script downloads
six public source releases, checks each archive against the sha256 pinned here,
extracts them, and writes a per-file provenance record: project, version, URL,
archive hash, and the file's own sha256.

The archives are pinned by hash rather than by "latest" so the corpus is the same
one the published numbers were measured on.

Usage:
    python3 fetch_benign.py                 # into corpus/public
    python3 fetch_benign.py --dir /tmp/x    # somewhere else
"""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
import sys
import tarfile
import urllib.request
import zipfile

ROOT = os.path.dirname(os.path.abspath(__file__))

# url, sha256 of the archive, project, version, licence
SOURCES = [
    ("https://nginx.org/download/nginx-1.25.4.tar.gz",
     "760729901acbaa517996e681ee6ea259032985e37c2768beef80df3a877deed9",
     "nginx", "1.25.4", "BSD-2-Clause"),
    ("https://curl.se/download/curl-8.7.1.tar.gz",
     "f91249c87f68ea00cf27c44fdfa5a78423e41e71b7d408e5901a9896d905c495",
     "curl", "8.7.1", "curl"),
    ("https://www.openssl.org/source/openssl-3.2.1.tar.gz",
     "83c7329fe52c850677d75e5d0b0ca245309b97e8ecbcfdc1dfdc4ab9fac35b39",
     "openssl", "3.2.1", "Apache-2.0"),
    ("https://github.com/redis/redis/archive/refs/tags/7.2.4.tar.gz",
     "0a62b9ae89b4be4e8d40c0035c83a72cb6776f4b62fe53553981a57f0f4ff73d",
     "redis", "7.2.4", "BSD-3-Clause"),
    ("https://sqlite.org/2024/sqlite-src-3450000.zip",
     "14dc2db487e8563ce286a38949042cb1e87ca66d872d5ea43c76391004941fe2",
     "sqlite", "3.45.0", "public domain"),
    ("https://zlib.net/fossils/zlib-1.3.1.tar.gz",
     "9a93b2b7dfdac77ceba5a558a580e74667dd6fede4585b91eefb60f03b72df23",
     "zlib", "1.3.1", "zlib"),
]


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def fetch(url: str, expected: str) -> bytes:
    with urllib.request.urlopen(url, timeout=120) as response:
        data = response.read()
    got = sha256_bytes(data)
    if got != expected:
        raise SystemExit("fetch_benign: %s hashes to %s, not the pinned %s" % (url, got, expected))
    return data


def extract(name: str, data: bytes, dest: str, project: str, version: str, url: str,
            licence: str) -> list[dict]:
    records = []
    if name.endswith(".zip"):
        with zipfile.ZipFile(io.BytesIO(data)) as zf:
            for info in zf.infolist():
                if info.is_dir():
                    continue
                path = os.path.join(dest, info.filename)
                os.makedirs(os.path.dirname(path), exist_ok=True)
                blob = zf.read(info)
                with open(path, "wb") as fh:
                    fh.write(blob)
                records.append(_record(path, project, version, url, licence, blob))
    else:
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as tf:
            for member in tf.getmembers():
                if not member.isfile():
                    continue
                blob = tf.extractfile(member).read()
                path = os.path.join(dest, member.name)
                os.makedirs(os.path.dirname(path), exist_ok=True)
                with open(path, "wb") as fh:
                    fh.write(blob)
                records.append(_record(path, project, version, url, licence, blob))
    return records


def _record(path: str, project: str, version: str, url: str, licence: str, blob: bytes) -> dict:
    return {
        "path": os.path.relpath(path, os.path.dirname(path)),
        "project": project,
        "version": version,
        "url": url,
        "licence": licence,
        "bytes": len(blob),
        "sha256": sha256_bytes(blob),
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--dir", default=os.path.join(ROOT, "corpus", "public"))
    args = ap.parse_args(argv)
    os.makedirs(args.dir, exist_ok=True)
    records = []
    for url, digest, project, version, licence in SOURCES:
        print("fetching %s %s" % (project, version), file=sys.stderr)
        data = fetch(url, digest)
        records.extend(extract(os.path.basename(url), data, args.dir, project, version, url, licence))
    with open(os.path.join(args.dir, "provenance.json"), "w") as fh:
        json.dump({"sources": [{"project": p, "version": v, "url": u, "sha256": d, "licence": l}
                               for u, d, p, v, l in SOURCES],
                   "files": len(records)}, fh, indent=1)
        fh.write("\n")
    print("wrote %d files with provenance to %s" % (len(records), args.dir))
    return 0


if __name__ == "__main__":
    sys.exit(main())
