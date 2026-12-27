#!/usr/bin/env python3
"""Every page a visitor can land on is in the sitemap, and every sitemap entry exists.

sitemap.xml is hand-written, so it goes stale in two ways: a page added and not listed,
or a page renamed and left listed. Neither fails anything else in this repository.

Two pages are deliberately absent: 404.html, which should not be indexed, and
banner.html, which is the source of banner.png and is not a page anyone reads.

Usage:
    python3 scripts/check_sitemap.py
"""

from __future__ import annotations

import glob
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SITEMAP = os.path.join(ROOT, "sitemap.xml")
BASE = "https://samrudh2006.github.io/overmatch/"
SKIP = {"404.html", "banner.html"}


def main() -> int:
    if not os.path.exists(SITEMAP):
        print("sitemap: %s is missing" % SITEMAP, file=sys.stderr)
        return 1
    with open(SITEMAP, encoding="utf-8") as fh:
        xml = fh.read()
    listed = set()
    for loc in re.findall(r"<loc>([^<]+)</loc>", xml):
        if not loc.startswith(BASE):
            print("sitemap: %r is not under %s" % (loc, BASE), file=sys.stderr)
            return 1
        listed.add(loc[len(BASE):] or "index.html")

    pages = {os.path.basename(p) for p in glob.glob(os.path.join(ROOT, "*.html"))} - SKIP
    problems = []
    for page in sorted(pages - listed):
        problems.append("%s is a page and is not in the sitemap" % page)
    for page in sorted(listed - pages):
        problems.append("the sitemap lists %s, which is not a page here" % page)
    if problems:
        for problem in problems:
            print("sitemap: " + problem, file=sys.stderr)
        return 1
    print("the sitemap lists all %d pages and nothing else" % len(pages))
    return 0


if __name__ == "__main__":
    sys.exit(main())
