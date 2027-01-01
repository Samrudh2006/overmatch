#!/usr/bin/env python3
"""Every figure docs/COMPARISON.md states comes from results/comparison.json.

The document compares overmatch with YARA's own opinion of the same corpus, and it was written from
results/comparison.json - but nothing read the two together, so a number could be restated, mistyped,
or invented and no guard would notice. That is the same fault as a record whose note contradicts the
threshold its value was computed at: a document stating a number that nothing verifies.

Two failures, and the second is the one that slips through:

  1. a figure the document states and the JSON holds a different value for;
  2. a figure the document states that the JSON does not hold at all - a number with no source.

Numbers below 100 are not checked: section numbers, years, version parts and ordinals are not
figures, and a sweep that cries wolf is a sweep that gets ignored.

    python3 scripts/check_comparison_doc.py
    python3 scripts/check_comparison_doc.py --list    # what the document states, and where each
                                                      # number was found in the JSON, or not
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DOC = os.path.join(ROOT, "docs", "COMPARISON.md")
RESULT = os.path.join(ROOT, "results", "comparison.json")
# The document quotes figures from more than one committed result file - the corpus sizes from the
# measurement, the benign-file count from the benign run - so the guard reads the files the document
# draws on and requires every stated figure to exist in at least one of them. The list is the
# argument: a figure that is in none of these has no source.
SOURCES = ["results/comparison.json", "results/figures.json", "results/measurement.json",
           "results/benign-strings.json", "results/yara-warnings.json"]

# The cells whose wording ties a number to a field, checked one by one so a disagreement is named
# rather than inferred from a set. Each entry: the phrase in the document, the JSON path it must
# equal, and how to render the JSON value the way the document writes it.
CELLS = [
    (r"([\d,]+) of ([\d,]+); ([\d,]+) rejected", ("compile.files_compiled", "rule_files",
                                                  "compile.files_invalid")),
    (r"\| ([\d,]+) rules \| flags ([\d,]+) of those ([\d,]+), \*\*and ([\d,]+) more\*\*",
     ("slow_string_warnings.rules_yara_warns_about",
      "slow_string_warnings.rules_overmatch_also_flags",
      "slow_string_warnings.rules_yara_warns_about",
      "slow_string_warnings.rules_only_overmatch_flags_on_a_literal")),
    (r"([\d,]+) rules flagged in total", ("overmatch.rules_flagged",)),
]


def value_at(document, path):
    node = document
    for part in path.split("."):
        if not isinstance(node, dict) or part not in node:
            return None
        node = node[part]
    return node


def numbers_in(document):
    """Every number the JSON holds, plus the sums a document is allowed to state."""
    found = set()

    def walk(node):
        if isinstance(node, dict):
            for item in node.values():
                walk(item)
        elif isinstance(node, list):
            found.add(len(node))
            for item in node:
                walk(item)
        elif isinstance(node, int):
            found.add(node)
        elif isinstance(node, float) and node.is_integer():
            found.add(int(node))

    walk(document)
    compiled = value_at(document, "compile.files_compiled")
    invalid = value_at(document, "compile.files_invalid")
    if isinstance(compiled, int) and isinstance(invalid, int):
        found.add(compiled + invalid)
    return found


def stated_numbers(text):
    """Every figure the document states, with the line it is on, below 100 excluded."""
    seen = []
    for match in re.finditer(r"(?<![\w.])(\d[\d,]*)", text):
        raw = match.group(1)
        number = int(raw.replace(",", ""))
        if number < 100 or 1990 <= number <= 2100:
            # small numbers are section numbers and ordinals; four-digit numbers in the calendar
            # range are dates, not figures
            continue
        seen.append((raw, number, text.count("\n", 0, match.start()) + 1))
    return seen


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--list", action="store_true")
    args = parser.parse_args()

    text = open(DOC, encoding="utf-8").read()
    document = json.load(open(RESULT, encoding="utf-8"))
    held = set()
    for relative in SOURCES:
        path = os.path.join(ROOT, relative)
        if os.path.exists(path):
            held |= numbers_in(json.load(open(path, encoding="utf-8")))
    problems = []

    for phrase, paths in CELLS:
        match = re.search(phrase, text)
        if not match:
            problems.append("the document no longer states %r, so this guard cannot check it: "
                            "update the guard with the document" % phrase[:40])
            continue
        for stated, path in zip(match.groups(), paths):
            want = value_at(document, path)
            if want is None:
                problems.append("%s is not in results/comparison.json" % path)
                continue
            if int(stated.replace(",", "")) != int(want):
                problems.append("%r states %s where %s holds %s"
                                % (path.split(".")[-1], stated, path, want))

    unbacked = []
    for raw, number, line in stated_numbers(text):
        if number not in held:
            unbacked.append((raw, line))
    for raw, line in unbacked:
        problems.append("line %d states %s and none of the result files this guard reads holds it: a "
                        "figure with no source" % (line, raw))

    if args.list:
        for raw, number, line in stated_numbers(text):
            print("line %d: %s -> %s" % (line, raw, "in the JSON" if number in held else "NOT in the JSON"))
    if problems:
        for problem in problems:
            print("FAIL " + problem, file=sys.stderr)
        return 1
    print("comparison doc: %d figure(s) stated, every one of them in the result files this guard "
          "reads (%d file(s)), and %d cell(s) matched field by field"
          % (len(stated_numbers(text)), len([p for p in SOURCES if os.path.exists(os.path.join(ROOT, p))]), len(CELLS)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
