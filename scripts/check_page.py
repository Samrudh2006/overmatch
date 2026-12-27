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
from datetime import datetime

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
        ("benign files scanned", "%d ordinary files scanned" % benign["files"]),
        # The count, not only the percentage: 10,142 and 10,134 both round to
        # 54.7%, so the percentage alone cannot catch a stale count.
        ("rules flagged count", "{:,}".format(m["summary"]["flagged"])),
    ]
    problems = []
    # Every stage carries its own run date. A file with one undated number in it
    # cannot say which run a number came from, and the lint stage is the one
    # that moves whenever the linter does.
    stages = m.get("stages") or {}
    for stage in ("lint", "compile", "scan", "literal_check"):
        run = (stages.get(stage) or {}).get("run")
        if not run:
            problems.append("stage %s has no run date" % stage)
            continue
        try:
            datetime.strptime(run, "%Y-%m-%dT%H:%M:%SZ")
        except ValueError:
            problems.append("stage %s run date %r is not an ISO timestamp" % (stage, run))
    if (stages.get("lint") or {}).get("run") and (stages.get("scan") or {}).get("run"):
        if stages["lint"]["run"] < stages["scan"]["run"]:
            problems.append("the lint stage is older than the scan it is reported with")
    for name, rendered in wanted:
        if rendered not in page:
            problems.append("%s: the measurement produces %r and the page does not show it" % (name, rendered))

    # The fixture and rule counts the page states under the tool must be the
    # ones tests/expected.json holds: a suite that grew from 6 rules to 15 while
    # the page still said 6 is a number nobody would check by hand.
    # The parity size is stated in three hand-written files. One guard for all
    # three, because the sentence went stale in two of them at once.
    parity_path = os.path.join(ROOT, "tests", "expected.json")
    if os.path.exists(parity_path):
        with open(parity_path, encoding="utf-8") as fh:
            parity = json.load(fh)
        nfix, nrules = len(parity), sum(len(v) for v in parity.values())
        wanted_sentences = [
            ("index.html", "runs both over %d fixtures and %d rules" % (nfix, nrules)),
            ("README.md", "reports %d fixtures, %d rules, 0 mismatches" % (nfix, nrules)),
            ("FACTS.md", "## 8. Browser and CLI agree: %d fixtures, %d rules, 0 mismatches"
             % (nfix, nrules)),
        ]
        for name, sentence in wanted_sentences:
            path = os.path.join(ROOT, name)
            if not os.path.exists(path):
                continue
            with open(path, encoding="utf-8") as fh:
                body = fh.read()
            if sentence not in body:
                problems.append("%s does not state the current parity size (%r)"
                                % (name, sentence))

    # The attribution figures on the page and in FACTS come from
    # results/benign-strings.json, which is written by the scan itself.
    attribution_path = os.path.join(ROOT, "results", "benign-strings.json")
    if os.path.exists(attribution_path):
        with open(attribution_path, encoding="utf-8") as fh:
            attribution = json.load(fh)
        fired = attribution["rules_fired"]
        attributed = attribution["rules_attributed"]
        flagged = attribution["rules_matched_a_flagged_string"]
        verified = attribution["benign_verified"]
        manifest = attribution["benign_manifest"]
        page_sentence = ("%d of %d benign files still present and hash-checked: %d of the %d rules"
                         % (verified, manifest, attributed, fired))
        if page_sentence not in page:
            problems.append("the page does not state the current attribution run (%r)"
                            % page_sentence)
        if "%d of those matched a string the linter already flags" % flagged not in page:
            problems.append("the page does not state how many matched a flagged string (%d)"
                            % flagged)
        facts_path = os.path.join(ROOT, "FACTS.md")
        if os.path.exists(facts_path):
            with open(facts_path, encoding="utf-8") as fh:
                facts = fh.read()
            for label, value in (
                ("Rules attributed to a string", attributed),
                ("Attributed rules whose matched string the linter already flags", flagged),
                ("Still present and hash-checked", verified),
            ):
                if "| %s | %d |" % (label, value) not in facts:
                    problems.append("FACTS.md does not state %r as %d" % (label, value))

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
    print("page numbers match the committed measurement (%d checks)" % (len(wanted) + 11))
    return 0


if __name__ == "__main__":
    sys.exit(main())
