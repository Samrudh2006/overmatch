#!/usr/bin/env python3
"""The console's committed slice must still be what the linter produces.

console.html fetches slice/rules.json, re-lints every rule in it in the browser and
shows a "match" or "differs" verdict against the `published` score and finding ids in
that file. If the published values are stale, a visitor is the one who finds out - the
page says "differs" and the reader has to decide which side is wrong. This check runs
the same comparison here, against overmatch.py, so a stale slice fails the build.

Usage:
    python3 scripts/check_slice.py
"""

from __future__ import annotations

import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
import overmatch  # noqa: E402

SLICE = os.path.join(ROOT, "slice", "rules.json")


def main() -> int:
    with open(SLICE, encoding="utf-8") as fh:
        data = json.load(fh)
    rules = data.get("slice") or []
    if not rules:
        print("slice: no rules in %s" % SLICE, file=sys.stderr)
        return 1
    problems = []
    for entry in rules:
        source = "rule %s : %s\n{\n%s\n}\n" % (entry["rule"], entry.get("tags") or "", entry["body"])
        linted = overmatch.lint_text(source)
        if not linted:
            problems.append("%s: the linter found no rule in the slice body" % entry["rule"])
            continue
        got = linted[0]
        published = entry.get("published") or {}
        if got["score"] != published.get("score"):
            problems.append("%s: linter says %s, the slice says %s"
                            % (entry["rule"], got["score"], published.get("score")))
        if got["band"] != published.get("band"):
            problems.append("%s: linter says band %s, the slice says %s"
                            % (entry["rule"], got["band"], published.get("band")))
        got_ids = sorted(f["id"] for f in got["findings"])
        published_ids = sorted(published.get("findings") or [])
        if got_ids != published_ids:
            problems.append("%s: linter says %s, the slice says %s"
                            % (entry["rule"], ",".join(got_ids), ",".join(published_ids)))
    if problems:
        for problem in problems:
            print("slice: " + problem, file=sys.stderr)
        return 1
    print("the console's %d slice rules match the linter (score, band, findings)" % len(rules))
    return 0


if __name__ == "__main__":
    sys.exit(main())
