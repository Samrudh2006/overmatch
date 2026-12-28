#!/usr/bin/env python3
"""The JSON contract README states has to be the JSON the tool writes.

The machine-readable output is what a consumer codes against, and nothing here
checked it: `--min-band` filtering `rules[]` while `summary` counts every rule is
exactly the kind of asymmetry a reader gets wrong, and it was undocumented until
this script existed.

    python3 scripts/check_json_docs.py
"""
from __future__ import annotations

import json
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
README = os.path.join(ROOT, "README.md")
CLI = os.path.join(ROOT, "overmatch.py")
FIXTURES = os.path.join(ROOT, "tests", "fixtures")


def run(*args):
    proc = subprocess.run([sys.executable, CLI, FIXTURES] + list(args),
                          capture_output=True, text=True)
    if proc.returncode != 0:
        raise SystemExit("check_json_docs: the CLI exited %d: %s" % (proc.returncode, proc.stderr[:200]))
    return json.loads(proc.stdout)


def main() -> int:
    with open(README, encoding="utf-8") as fh:
        readme = fh.read()
    # Only the contract section counts: a key named somewhere else in the README is
    # not documentation of the JSON, and searching the whole file let a removed key
    # pass because it appeared in a table further down.
    start = readme.find("## The JSON it writes")
    if start < 0:
        print("json docs: README has no 'The JSON it writes' section", file=sys.stderr)
        return 1
    end = readme.find("\n## ", start + 1)
    section = readme[start:end if end > 0 else len(readme)]
    payload = run("--json")
    import tempfile
    with tempfile.TemporaryDirectory() as tmp:
        baseline = os.path.join(tmp, "baseline.json")
        subprocess.run([sys.executable, CLI, FIXTURES, "--write-baseline", baseline],
                       capture_output=True, text=True, check=True)
        with_baseline = run("--json", "--baseline", baseline)

    problems = []
    for key in ("tool", "version", "summary", "rules"):
        if key not in payload:
            problems.append("the CLI no longer writes %r" % key)
        if "`%s`" % key not in section:
            problems.append("README does not document the top-level key %r" % key)
    for key in payload["summary"]:
        if "`%s`" % key not in section:
            problems.append("README does not document summary.%s" % key)
    if payload["rules"]:
        for key in payload["rules"][0]:
            if "`%s`" % key not in section:
                problems.append("README does not document the per-rule key %r" % key)
        finding = payload["rules"][0]["findings"][0]
        for key in finding:
            if "`%s`" % key not in section:
                problems.append("README does not document the finding key %r" % key)
    # --min-band filters rules[] and must leave summary alone. A consumer that
    # computes a rate from the filtered list would report a different number.
    filtered = run("--json", "--min-band", "high")
    if filtered["summary"]["rules"] != payload["summary"]["rules"]:
        problems.append("--min-band changed summary.rules; the summary must count every rule")
    if len(filtered["rules"]) > len(payload["rules"]):
        problems.append("--min-band returned more rules than the unfiltered run")
    if "baseline" not in with_baseline:
        problems.append("--baseline no longer adds a baseline block")

    if problems:
        for problem in problems:
            print("json docs: " + problem, file=sys.stderr)
        return 1
    print("json docs: every key the CLI writes is documented, and --min-band leaves the summary alone")
    return 0


if __name__ == "__main__":
    sys.exit(main())
