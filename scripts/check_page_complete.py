#!/usr/bin/env python3
"""Every generated page on disk is a whole page, not a prefix of one.

`open(path, "w")` truncates first and fills after, so a run killed between the two leaves a
prefix of the new page: not an empty file, but one that still draws its header and has lost
its footer and its console script. That is plausible-but-wrong rather than obviously broken,
so it ships. Measured elsewhere on this box: 5 of 5 interrupted in-place writes left a
prefix, and 5 of 5 writes through a temp file and os.replace were intact.

So the pages are checked for being pages, and the scripts that write them are checked for
writing them atomically:

  - an HTML page ends with </html> and is at least MIN_BYTES long;
  - README.md ends with a newline and is at least MIN_BYTES long;
  - the committed JSON a page reads parses, and still holds what the page needs from it;
  - every writer below goes through scripts/atomic_io.py.

    python3 scripts/check_page_complete.py

What this does not cover, said rather than assumed: a page truncated in the middle that still
ends with </html> passes, because the size floor is a floor and not a shape. And the writer
list is written out by hand, so a new writer nobody adds to it is not checked - which is why
the list is short and printed on every run.
"""

from __future__ import annotations

import glob
import json
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))



MIN_BYTES = 512

# A write-mode open: the thing that truncates a page before filling it. Matches
# open(path, "w"), Path(...).open("w") and open(path, mode="w"); a version that required a
# comma missed .open("w"), which was found by planting a writer rather than by reading it.
WRITE_OPEN = re.compile(r"open\([^)]*[\"']w")
# The declaration that makes a write site an exception rather than an oversight, with its
# reason on the same line. A marker without a reason is not an exemption.
EXEMPT = re.compile(r"atomic-io-exempt:\s*(\S.{10,})")

# Every script the gate runs that writes a tracked page or a JSON a page reads. The two
# that write temporary copies inside a probe (check_all.py, check_guards_can_fail.py) are
# not here: their subject is a throwaway file, not a page anyone reads.
WRITERS = [
    "scripts/attribute_benign.py",
    "scripts/check_screenshots.py",
    "scripts/classify_invalid.py",
    "scripts/dead_strings.py",
    "scripts/make_banner.py",
    "scripts/make_build.py",
    "scripts/make_chart.py",
    "scripts/make_header.py",
    "scripts/predictive_lift.py",
    "scripts/render_figures.py",
    "scripts/stamp_assets.py",
]

# A JSON a page reads, and the key that proves the write finished.
JSON_PAGES = {
    "build.json": "page_hash",
    "results/measurement.json": "stages",
    "results/figures.json": "figures",
    "results/landing-sample.json": "sha256",
    "results/dead-strings.json": "rules",
    "results/invalid-classes.json": "classes",
    "results/predictive-lift.json": "base_rate",
    "results/yara-warnings.json": "files",
    "results/benign-strings.json": "method",
    "docs/img/screenshots.json": "images",
}


# A file whose honest answer is "none" is small on purpose. The floor is a truncation
# detector, not a style rule, so a file that is legitimately tiny gets its own floor rather
# than a lower floor for everything.
JSON_MIN = {"results/dead-strings.json": 60}


def pages(root: str = ROOT) -> list:
    found = sorted(glob.glob(os.path.join(root, "*.html")))
    readme = os.path.join(root, "README.md")
    if os.path.exists(readme):
        found.append(readme)
    for name in JSON_PAGES:
        path = os.path.join(root, name)
        if os.path.exists(path):
            found.append(path)
    return found


def problems(root: str = ROOT) -> list:
    found = []
    for path in pages(root):
        rel = os.path.relpath(path, root)
        size = os.path.getsize(path)
        floor = JSON_MIN.get(rel, MIN_BYTES)
        if size < floor:
            found.append("%s is %d bytes: a page that small is a truncated write, not a page. "
                         "Regenerate it rather than editing it." % (rel, size))
            continue
        if path.endswith(".html"):
            with open(path, encoding="utf-8", errors="replace") as handle:
                tail = handle.read()[-200:].rstrip()
            if not tail.endswith("</html>"):
                found.append("%s does not end with </html>: it was written as a prefix. "
                             "Regenerate it rather than editing it." % rel)
        elif path.endswith(".json"):
            try:
                with open(path, encoding="utf-8") as handle:
                    data = json.load(handle)
            except ValueError as exc:
                found.append("%s does not parse: %s" % (rel, exc))
                continue
            key = JSON_PAGES.get(rel)
            if key and not data.get(key):
                found.append("%s parses but holds no %r, so it is a partial write" % (rel, key))
        else:
            with open(path, "rb") as handle:
                if not handle.read().endswith(b"\n"):
                    found.append("%s does not end with a newline: the tail of it is missing" % rel)
    # The list above is typed by hand, so on its own it knows nothing about a writer added
    # tomorrow. This is the derived half: every script that opens a file for writing has to be
    # either routed through atomic_io or carrying an exemption with its reason at the site.
    # A write-mode open in neither is the failure, whether or not anyone remembered the list.
    for path in sorted(glob.glob(os.path.join(root, "scripts", "*.py"))):
        rel = os.path.relpath(path, root)
        if rel == os.path.join("scripts", "atomic_io.py"):
            continue
        with open(path, encoding="utf-8", errors="replace") as handle:
            source = handle.read()
        if not WRITE_OPEN.search(source):
            continue
        if "atomic_io.write_text" in source:
            continue
        if EXEMPT.search(source):
            continue
        found.append("%s opens a file for writing and neither routes it through "
                     "atomic_io.write_text nor declares an exemption with its reason "
                     "(# atomic-io-exempt: ...)" % rel)
    for name in WRITERS:
        path = os.path.join(root, name)
        if not os.path.exists(path):
            found.append("%s is named as a page writer and is not there" % name)
            continue
        with open(path, encoding="utf-8") as handle:
            source = handle.read()
        if "atomic_io.write_text" not in source:
            found.append("%s writes a tracked page without atomic_io.write_text, so a kill "
                         "mid-write leaves a prefix of the new page" % name)
    return found


def main() -> int:
    found = problems()
    if found:
        for line in found:
            print("FAIL %s" % line, file=sys.stderr)
        return 1
    print("ok   %d page(s) complete, %d writer(s) go through atomic_io"
          % (len(pages()), len(WRITERS)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
