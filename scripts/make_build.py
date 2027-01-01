#!/usr/bin/env python3
"""Write build.json: the content hash of every file the page loads, so a served
page can say which build it is.

The problem this solves, in one line: a checker fetches a page and cannot tell
whether it is looking at the build it just saw committed or one two deploys old.
GitHub Pages serves HTML with a ten-minute max-age, so "I looked at the live page"
is not evidence of anything.

build.json lists, by sha256, the page itself and every local file it loads. A
checker fetches <site>/build.json next to the page and compares the hashes with
the repository at the commit it thinks is live: equal means the served build is
that commit, and a mismatch names exactly which file is stale.

    python3 scripts/make_build.py           # rewrite build.json
    python3 scripts/make_build.py --check   # fail if build.json is not the page

--check runs in the guard set, so a page edit that forgets build.json is a
failing build rather than a build nobody can identify.
"""

from __future__ import annotations

import argparse
import hashlib

import file_bytes
import html
import json
import datetime
import os
import re
import subprocess
import sys
import atomic_io

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PAGE = "index.html"
BUILD = os.path.join(ROOT, "build.json")


def sha256(path: str) -> str:
    # Content, not the checkout's line endings: a Windows checkout holds CRLF where the
    # blob holds LF, and hashing the bytes made every text file look changed there.
    return file_bytes.sha256(path)


def local_assets() -> list[str]:
    """Every local file the page loads, from its own markup, never a hand list."""
    with open(os.path.join(ROOT, PAGE), encoding="utf-8") as fh:
        text = fh.read()
    found: list[str] = []
    for match in re.finditer(r'(?:href|src|srcset)="([^"]+)"', text):
        url = html.unescape(match.group(1)).split("?")[0].split("#")[0]
        if not url or url.startswith(("http://", "https://", "mailto:", "//", "data:")):
            continue
        if url.endswith("/") or url.endswith(".html"):
            continue
        # A link to a document a reader may open is not an asset the page loads to
        # render; only things the browser fetches to paint the page belong here.
        if url.endswith((".md", ".txt", ".json", ".xml")):
            continue
        if os.path.exists(os.path.join(ROOT, url)):
            found.append(url)
    return sorted(set(found))


def head_commit() -> str:
    """The full sha of the commit whose tree these files are."""
    out = subprocess.run(["git", "-C", ROOT, "rev-parse", "HEAD"], capture_output=True, text=True)
    return out.stdout.strip() if out.returncode == 0 else ""


def utc_now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def commit_exists(sha: str) -> bool:
    if not re.fullmatch(r"[0-9a-f]{40}", sha or ""):
        return False
    out = subprocess.run(["git", "-C", ROOT, "cat-file", "-e", sha + "^{commit}"],
                         capture_output=True, text=True)
    return out.returncode == 0


def compute() -> dict:
    # Every page at the root, not only index.html: a build identity that covers one
    # page of three lets console.html change without the served build saying so.
    pages = sorted(p for p in os.listdir(ROOT) if p.endswith(".html"))
    files = {name: sha256(os.path.join(ROOT, name)) for name in pages}
    for path in local_assets():
        if path in files:
            continue
        files[path] = sha256(os.path.join(ROOT, path))
    digest = hashlib.sha256()
    for path in sorted(files):
        digest.update(("%s %s\n" % (path, files[path])).encode())
    # commit and generated are the standard's two required facts beyond the files: a reader
    # asking "which build is this" gets a sha and a time, not a hash of a page they cannot
    # look up. The commit is the one whose tree these files are, which is why the record is
    # written after the commit it describes, never before.
    return {"schema": 1, "commit": head_commit(), "generated": utc_now(),
            "page_hash": digest.hexdigest(), "files": files}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true")
    args = ap.parse_args()
    want = compute()
    if args.check:
        if not os.path.exists(BUILD):
            print("BUILD: build.json is missing, so a served page cannot name its build - "
                  "this is not a pass", file=sys.stderr)
            return 1
        with open(BUILD, encoding="utf-8") as fh:
            have = json.load(fh)
        # Compare every entry, not only the digest over them. page_hash is stored in the file,
        # so a tampered or stale per-file hash leaves the stored digest intact and the check
        # passed: measured on 2026-12-31 by planting a wrong hash for 404.html, which the guard
        # called a match. The digest answers "did the page change", and the entries are what a
        # reader compares their own bytes against, so both are checked here.
        changed = [p for p in want["files"]
                   if have.get("files", {}).get(p) != want["files"][p]]
        extra = [p for p in (have.get("files") or {}) if p not in want["files"]]
        problems = []
        if not commit_exists(str(have.get("commit", ""))):
            problems.append("build.json names commit %r, which is not a 40-hex commit in this "
                            "repository" % (have.get("commit"),))
        generated = str(have.get("generated", ""))
        if not re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z", generated):
            problems.append("build.json's generated is %r, which is not a UTC ISO-8601 time"
                            % (generated,))
        if problems:
            for problem in problems:
                print("BUILD: " + problem, file=sys.stderr)
            return 1
        if changed or extra or have.get("page_hash") != want["page_hash"]:
            print("BUILD: build.json describes %d file(s) that no longer match the page%s: %s"
                  % (len(changed), " and %d it does not describe" % len(extra) if extra else "",
                     ", ".join((changed + extra)[:6]) or "the file list itself"),
                  file=sys.stderr)
            return 1
        print("build.json: commit %s, generated %s, %d file(s) hashed, page_hash %s matches the "
              "page at HEAD" % (str(have.get("commit"))[:12], have.get("generated"),
                                len(want["files"]), want["page_hash"][:12]))
        return 0
    atomic_io.write_text(BUILD, json.dumps(want, indent=2, sort_keys=True) + "\n")
    print("build.json written: %d file(s), page_hash %s"
          % (len(want["files"]), want["page_hash"][:12]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
