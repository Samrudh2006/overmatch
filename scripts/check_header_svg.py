#!/usr/bin/env python3
"""The figures drawn into the README header must be the figures results/figures.json publishes.

docs/img/overmatch-header.svg is the first thing anyone sees on the repository page
and on every page that embeds the README. Its numbers are drawn as text, so no page
guard reads them and no token sweep sees them: the header could say 10,121 flagged
while the measurement said something else, and nothing would fail.

This reads the figures out of the SVG's own text nodes and matches each to the label
drawn with it, then compares the value against results/figures.json - the file that
owns every published figure. A number drawn into the header that this table does not
name fails the check, so a new figure cannot be added to the image and go unowned.
The README alt text carries the same figures for a reader who cannot see the image,
so it is checked too.

Adapted from chainfish 8e18946, where the header shipped saying "210 of 29 case
packs verify" while its results file said 29 of 29.

    python3 scripts/check_header_svg.py
"""
from __future__ import annotations

import json
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SVG = os.path.join(ROOT, "docs", "img", "overmatch-header.svg")
README = os.path.join(ROOT, "README.md")
FIGURES = os.path.join(ROOT, "results", "figures.json")

# (the label exactly as the header draws it, the figures.json entry it belongs to,
# where the number is). "above" means the text node immediately before the label;
# "inside" means the number is part of the label node itself, as in
# "FROM 1,322 FILES".
LABELS = (
    ("RULES LINTED", "Rules linted", "above"),
    ("FROM 1,322 FILES", "Rule files linted", "inside"),
    ("FLAGGED", "Rules flagged", "above"),
    ("53.8% OF THE CORPUS", "Flagged share of the corpus", "inside"),
    ("FIRED ON 699 BENIGN FILES", "Rules matching an ordinary file", "above"),
    ("FIRED ON 699 BENIGN FILES", "Ordinary files scanned", "inside"),
)

NUMBER = re.compile(r"\d[\d,]*(?:\.\d+)?%?")
FIGURE = re.compile(r"^\s*\d[\d,]*(?:\.\d+)?%?\s*$")


def main() -> int:
    with open(FIGURES, encoding="utf-8") as handle:
        published = {figure["name"]: figure["value"] for figure in json.load(handle)["figures"]}
    with open(SVG, encoding="utf-8") as handle:
        svg = handle.read()
    with open(README, encoding="utf-8") as handle:
        readme = handle.read()

    texts = [text.strip() for text in re.findall(r">([^<>]{1,120})<", svg) if text.strip()]
    problems = []
    claimed = set()
    drawn_values = []

    for label, figure_name, where in LABELS:
        if label not in texts:
            problems.append("the header no longer draws the label %r, so its figure cannot be checked"
                            % label)
            continue
        at = texts.index(label)
        if figure_name not in published:
            problems.append("results/figures.json has no entry called %r, which %r draws"
                            % (figure_name, label))
            continue
        want = published[figure_name]
        if where == "above":
            if at == 0:
                problems.append("%r is the first text node, so it has no figure above it" % label)
                continue
            drawn = texts[at - 1]
            claimed.add(at - 1)
        else:
            found = NUMBER.search(label)
            drawn = found.group(0) if found else ""
            claimed.add(at)
        drawn_values.append(drawn)
        if drawn != want:
            problems.append("the header draws %r for %r; results/figures.json publishes %r (%s)"
                            % (drawn, label, want, figure_name))
        if want not in readme:
            problems.append("README alt text does not state %r, the figure the header draws for %r"
                            % (want, label))

    # Any other number drawn into the header is a figure nobody owns.
    for index, text in enumerate(texts):
        if index in claimed or not FIGURE.match(text):
            continue
        problems.append("the header draws %r, which this check cannot derive from results/figures.json"
                        % text.strip())

    if problems:
        for problem in problems:
            print("header: " + problem, file=sys.stderr)
        return 1
    print("header: %d drawn figures match results/figures.json, and the README alt text states them"
          % len(drawn_values))
    return 0


if __name__ == "__main__":
    sys.exit(main())
