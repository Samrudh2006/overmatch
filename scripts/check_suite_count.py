#!/usr/bin/env python3
"""The number of tests is a recorded number, and it only moves with a reason.

A suite that loses tests does not go red: the remaining ones pass, the runner counts what
it ran, and both agree with the tree because the tree is self-consistent. ioctrace lost
thirteen tests to a `cat >` onto an existing path and the only thing that noticed was a
person reading a report twenty minutes later.

So the count lives in tests/suite-count.json next to the reason it last changed, and this
compares three things: the tests this tree discovers, the count recorded here, and the
count recorded at HEAD. Any difference is red until the record is updated in the same
commit - which puts the number in the diff, where a reader sees it - and the pass line
prints both counts, so a movement is visible even when it is explained.

The count is what unittest discovers, not what runs: a skipped test is still a test.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RECORD = os.path.join("tests", "suite-count.json")
MIN_REASON = 30


def discovered() -> int:
    suite = unittest.TestLoader().discover(os.path.join(ROOT, "tests"))
    return suite.countTestCases()


def at_head() -> dict | None:
    try:
        out = subprocess.run(["git", "-C", ROOT, "show", "HEAD:" + RECORD],
                             capture_output=True, text=True)
    except OSError:
        return None
    if out.returncode != 0:
        return None
    try:
        return json.loads(out.stdout)
    except ValueError:
        return None


def main() -> int:
    count = discovered()
    if count == 0:
        print("CANNOT DECIDE: no test was discovered, so a count of zero is not a pass",
              file=sys.stderr)
        return 3

    try:
        with open(os.path.join(ROOT, RECORD), encoding="utf-8") as fh:
            record = json.load(fh)
    except (OSError, ValueError):
        print("SUITE: %s is missing or unreadable; record the count with the reason it last "
              "changed: {\"count\": %d, \"reason\": \"...\"}" % (RECORD, count), file=sys.stderr)
        return 1

    recorded = record.get("count")
    reason = str(record.get("reason", "")).strip()
    previous = (at_head() or {}).get("count")
    movement = "" if previous in (None, count) else ", HEAD records %s" % previous

    problems = []
    if recorded != count:
        problems.append("%d test(s) discovered and %s records %s: a count that moved needs the "
                        "record updated in the same commit, with the reason" % (count, RECORD, recorded))
    if len(reason) < MIN_REASON:
        problems.append("%s states no reason of %d characters or more, so a movement cannot be "
                        "read from the diff" % (RECORD, MIN_REASON))
    if problems:
        for problem in problems:
            print("SUITE: " + problem, file=sys.stderr)
        return 1

    print("%d test(s) discovered, %s records %d%s, and the reason for the last change is stated"
          % (count, RECORD, recorded, movement))
    return 0


if __name__ == "__main__":
    sys.exit(main())
