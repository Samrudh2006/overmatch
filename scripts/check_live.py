#!/usr/bin/env python3
"""What GitHub Pages is serving, compared with what this checkout says.

Every other guard here reads a file from disk. That proves the repository is
self-consistent and says nothing about the page a visitor gets: a deploy that did
not happen, or happened from an older commit, leaves stale numbers on the live page
while every guard stays green.

So this fetches the served pages and compares the figures cell by cell with the
committed ones. It only claims a comparison when it can name the commit Pages built
from, and it exits 3 - cannot decide - when it cannot:

  * the deployment is not this checkout - normal for a minute or two after a push,
    and a guard that goes red every time you change the page is a guard people learn
    to ignore
  * the fetch failed - no network is not a matching page

    python3 scripts/check_live.py
    python3 scripts/check_live.py --deployed-commit 0000000   # exercise "unverified"

Exit codes follow the fleet standard: 0 verified, 1 the served page is wrong and the
difference is named, 3 cannot decide - the deployment is not this checkout, or the fetch
failed. It used to answer 0 for those, which made "I could not look" indistinguishable from
"I looked and it is right" to every caller. It is still not a case in
scripts/check_guards_can_fail.py: that harness requires a named fault, and this guard's
third answer is an absence, not a fault.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import time
import urllib.error
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BASE = "https://samrudh2006.github.io/overmatch/"
PAGES_BUILDS = "https://api.github.com/repos/Samrudh2006/overmatch/pages/builds/latest"
ACTIONS_RUNS = "https://api.github.com/repos/Samrudh2006/overmatch/actions/runs?per_page=10&branch=main"
TIMEOUT = 15


def fetch(url: str):
    """(text, error). A missing network is an error, not a mismatch."""
    request = urllib.request.Request(url, headers={"User-Agent": "overmatch-check-live"})
    try:
        with urllib.request.urlopen(request, timeout=TIMEOUT) as response:
            return response.read().decode("utf-8", "replace"), None
    except (urllib.error.URLError, OSError, ValueError) as exc:
        return None, str(exc)


def deployed_commit():
    """Which commit Pages built from.

    Two routes, because a repository can publish from a branch or from a workflow:
    the pages build API answers the first, and this repository publishes with the
    "pages build and deployment" workflow, which only the actions API knows about.
    """
    body, error = fetch(PAGES_BUILDS)
    if not error:
        try:
            commit = (json.loads(body).get("commit") or "")[:7]
            if commit:
                return commit, None
        except ValueError:
            pass
    # A cache-buster: GitHub's API is cached, and a stale answer here would name the
    # previous deployment as the current one and turn a match into "unverified".
    body, error = fetch(ACTIONS_RUNS + "&_=%d" % int(time.time()))
    if error:
        return None, error
    try:
        runs = json.loads(body).get("workflow_runs") or []
    except ValueError as exc:
        return None, "could not read the workflow runs: %s" % exc
    for run in runs:
        if "pages build" in (run.get("name") or "") and run.get("status") == "completed" \
                and run.get("conclusion") == "success":
            return (run.get("head_sha") or "")[:7], None
    return None, None


def head_commit() -> str:
    out = subprocess.run(["git", "-C", ROOT, "rev-parse", "HEAD"], capture_output=True, text=True)
    return out.stdout.strip()[:7]


def strip_cells(page: str):
    """The three measured cells, as (headline, note) pairs."""
    cells = re.findall(r"<div><b>([^<]+)<small>([^<]*)</small></b><i>([^<]*)</i>", page)
    return [(headline, note) for headline, _small, note in cells]


def facts(page: str) -> dict:
    """The sentences on the page that state a figure, keyed by what they are."""
    out = {"strip": strip_cells(page)}
    for name, pattern in (
        ("parity", r"runs both over[^<.]*"),
        ("attribution", r"Re-run on the [^.]*\."),
        ("unnamed", r"\d+ distinct literals[^.]*\."),
        ("meta", r'name="description" content="([^"]*)"'),
    ):
        match = re.search(pattern, page)
        out[name] = match.group(1) if (match and match.groups()) else (match.group(0) if match else None)
    return out


def compare(local: str, served: str):
    left, right = facts(local), facts(served)
    problems = []
    for key in left:
        if left[key] != right[key]:
            problems.append("%s: this checkout says %r, the served page says %r"
                            % (key, left[key], right[key]))
    return problems


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="compare the served page with this checkout")
    ap.add_argument("--deployed-commit", default=None,
                    help="pretend Pages built this commit (for testing the unverified path)")
    args = ap.parse_args(argv)

    mine = head_commit()
    deployed, error = (args.deployed_commit, None) if args.deployed_commit else deployed_commit()
    if error:
        print("unverified: could not ask which commit Pages deployed (%s)" % error)
        return 3
    if not deployed:
        print("unverified: GitHub Pages reports no deployment")
        return 3
    if deployed != mine:
        print("unverified: GitHub Pages last deployed %s and this checkout is %s" % (deployed, mine))
        return 3

    failures = 0
    unverified = 0
    for page in ("index.html", "console.html"):
        with open(os.path.join(ROOT, page), encoding="utf-8") as fh:
            local = fh.read()
        served, error = fetch(BASE + page + "?check=%s" % mine)
        if error:
            print("unverified: could not fetch %s (%s)" % (page, error))
            unverified += 1
            continue
        problems = compare(local, served)
        if problems:
            failures += 1
            for problem in problems:
                print("live: %s %s" % (page, problem), file=sys.stderr)
        else:
            print("ok   %s is serving the committed figures" % page)

    if failures:
        print("live: %d page(s) differ from this checkout" % failures, file=sys.stderr)
        return 1
    if unverified:
        # some pages could not be fetched: the ones that could matched, and that is not the
        # same as having compared every page
        print("unverified: %d page(s) could not be fetched, so the comparison is partial"
              % unverified)
        return 3
    print("the served pages match commit %s" % mine)
    return 0


if __name__ == "__main__":
    sys.exit(main())
