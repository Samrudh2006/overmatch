#!/usr/bin/env python3
"""The page's figures must be the ones the committed measurement produces.

Overmatch's page is hand-written and results/measurement.json is machine-written,
so a figure can drift from the file it reports. This check compares every number
the page states with the measurement, and fails when the page carries a rule
count, a compile count or a benign-match count that the file does not produce.

Usage:
    python scripts/check_page.py
"""

from __future__ import annotations

import json
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PAGE = os.path.join(ROOT, "index.html")
RESULTS = os.path.join(ROOT, "results", "measurement.json")


def main() -> int:
    with open(PAGE, encoding="utf-8") as fh:
        page = fh.read()
    with open(RESULTS) as fh:
        m = json.load(fh)

    totals = m["totals"]
    benign = m["benign"]
    literal = m["literal_check"]

    wanted = [
        ("rules linted", "{:,}".format(totals["rules"])),
        ("rule files compiled", "{:,} of {:,}".format(totals["files_compiled"], totals["rule_files"])),
        ("rules flagged", "%.1f%%" % m["summary"]["flagged_pct"]),
    ]
    problems = []
    for name, rendered in wanted:
        if rendered not in page:
            problems.append("%s: the measurement produces %r and the page does not show it" % (name, rendered))

    # Any benign-match figure the page states must be the measured one. The page is
    # markup, so it is flattened first: "27<small> of 18,537</small>" hid a stale
    # count behind a tag until this guard read the text instead of the source.
    flat = re.sub(r"<[^>]+>", " ", page)
    flat = re.sub(r"\s+", " ", flat)
    for match in re.finditer(r"(\d+) of ([\d,]+)", flat):
        count, total = int(match.group(1)), int(match.group(2).replace(",", ""))
        if total == totals["rules"] and count not in (benign["rules_matching_any"], totals["files_compiled"]):
            problems.append("the page states %d of %s rules; the measurement says %d"
                            % (count, match.group(2), benign["rules_matching_any"]))

    # The benign corpus size the page states must be the one the scan recorded.
    for match in re.finditer(r"fired on ([\d,]+) benign files", flat):
        stated = int(match.group(1).replace(",", ""))
        if stated != benign["files"]:
            problems.append("the page states %s benign files; the measurement scanned %d"
                            % (match.group(1), benign["files"]))

    if problems:
        for problem in problems:
            print("page check: " + problem, file=sys.stderr)
        return 1
    print("page numbers match the committed measurement (%d checks)" % (len(wanted) + 1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
