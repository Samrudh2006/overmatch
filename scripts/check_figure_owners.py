#!/usr/bin/env python3
"""Every file that states a measured figure must have a guard that reads it.

This project has been bitten by the same thing four times: console.html's corpus
count, docs/img/overmatch-header.svg, FACTS sections 3 and 4 and banner.png were
each stale while `check_all` was green, because the guards read index.html and the
other files were never swept. A number that no guard reads is a number that can be
wrong indefinitely.

The registry below says which guard owns which file. The check fails when a tracked
text file states a distinctive measured figure and no guard owns it, so a new file
cannot quietly become a place where figures live.

    python3 scripts/check_figure_owners.py
    python3 scripts/check_figure_owners.py --list   # what each file states
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MEASUREMENT = os.path.join(ROOT, "results", "measurement.json")

# Figures distinctive enough that a hit means the file states a measurement result.
# Short numbers like 87 or 699 are left out: they collide with line numbers, sizes
# and years, and a sweep that cries wolf is a sweep that gets ignored.
DISTINCTIVE = ("18,825", "10,121", "1,251", "1,322", "8,704", "9,285", "53.8%", "21.3",
               "699 ordinary files", "87 of 18,825", "9 of 150", "179 distinct literals")

# file -> the guard that reads it. A file listed here is expected to state figures.
OWNERS = {
    "index.html": ["check_page.py", "check_screenshots.py"],
    "console.html": ["check_page.py", "check_live.py", "check_slice.py"],
    "README.md": ["check_page.py"],
    "FACTS.md": ["check_page.py"],
    "banner.html": ["make_banner.py", "check_screenshots.py"],
    "docs/img/overmatch-header.template.svg": ["make_header.py"],
    "docs/img/overmatch-header.svg": ["make_header.py", "check_screenshots.py", "check_header_svg.py"],
    "docs/img/screenshots.json": ["check_screenshots.py"],
    "results/measurement.json": ["the measurement itself: this is the source"],
    "results/benign-strings.json": ["check_page.py", "attribute_benign.py"],
    "results/dead-strings.json": ["check_page.py", "dead_strings.py"],
    "results/invalid-classes.json": ["check_page.py", "classify_invalid.py"],
    "slice/rules.json": ["check_slice.py"],
    "measure.py": ["the measurement script: the figures in its comments are examples"],
    "overmatch.py": ["the lint itself: the 1,322 in its cache docstring is the corpus it was measured on"],
    "tests/test_overmatch.py": ["the test suite"],
    "scripts/check_page.py": ["the guard itself: its comments quote the stale numbers it caught"],
    "scripts/predictive_lift.py": ["check_page.py", "its docstring states the base rate it computes"],
    "results/predictive-lift.json": ["check_page.py"],
    "scripts/check_all.py": ["the guard runner"],
    "results/figures.json": ["render_figures.py", "check_page.py"],
    "scripts/make_chart.py": ["make_chart.py --check: the funnel it draws is computed from "
                              "results/figures.json, so the guard and the writer are one file"],
    "docs/svg-claims.json": ["check_svg_claims.py"],
    "scripts/check_header_svg.py": ["the header guard itself: its table names the labels and the "
                                    "figures.json entries they draw"],
    "scripts/check_guards_can_fail.py": ["the meta-guard: the numbers in it are the mutations"],
    "scripts/render_figures.py": ["render_figures.py", "it is the generator, and it checks itself"],
}

TEXT_SUFFIXES = (".html", ".md", ".json", ".py", ".svg", ".mjs", ".js", ".txt", ".yml", ".yaml")

# This file states the figures on purpose: it is the pattern list, not a claim about
# the corpus. Exempting it by path is the one self-reference here, and it is why the
# sweep must also see files that are not committed yet: an exemption is only safe if
# the next new page still gets swept before anyone can read it.
SELF = "scripts/check_figure_owners.py"


def swept_files():
    """Committed files plus new ones not yet added: a page states its figure the
    moment it is written, and this repository's stale figures were each found by hand
    because the file was outside the sweep."""
    out = subprocess.run(["git", "-C", ROOT, "ls-files", "--cached", "--others", "--exclude-standard"],
                         capture_output=True, text=True, check=True)
    files = [line for line in out.stdout.splitlines() if line.endswith(TEXT_SUFFIXES)]
    return sorted(set(files) - {SELF})


def figures_in(path):
    try:
        with open(os.path.join(ROOT, path), encoding="utf-8", errors="replace") as fh:
            text = fh.read()
    except OSError:
        return []
    return [figure for figure in DISTINCTIVE if figure in text]


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="does every stated figure have a guard?")
    ap.add_argument("--list", action="store_true", help="print the figure each file states")
    args = ap.parse_args(argv)

    with open(MEASUREMENT, encoding="utf-8") as fh:
        measurement = json.load(fh)
    if "{:,}".format(measurement["totals"]["rules"]) not in DISTINCTIVE:
        print("figure owners: the sweep's figure list no longer matches the measurement "
              "(rules are %s); update DISTINCTIVE" % measurement["totals"]["rules"], file=sys.stderr)
        return 1

    problems = []
    stated = {}
    for path in swept_files():
        found = figures_in(path)
        if found:
            stated[path] = found
            if path not in OWNERS:
                problems.append("%s states %s and no guard owns it" % (path, ", ".join(found)))
    for path, guards in OWNERS.items():
        if not os.path.exists(os.path.join(ROOT, path)):
            problems.append("the registry names %s, which is not in the repository" % path)
            continue
        for guard in guards:
            if guard.endswith(".py") and not os.path.exists(os.path.join(ROOT, "scripts", guard)):
                problems.append("%s is owned by %s, which does not exist" % (path, guard))

    if args.list:
        for path in sorted(stated):
            print("%-46s %s" % (path, ", ".join(stated[path])))
    if problems:
        for problem in problems:
            print("figure owners: " + problem, file=sys.stderr)
        return 1
    print("figure owners: %d file(s) state a measured figure and each has a guard" % len(stated))
    return 0


if __name__ == "__main__":
    sys.exit(main())
