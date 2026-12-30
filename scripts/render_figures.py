#!/usr/bin/env python3
"""Publish every figure this tool stands behind as a file a reader can open at HEAD.

A figure used to be cited by the commit that produced it. A commit is provenance:
it says where a number came from, and it stops being a useful gate the moment a
history is rewritten or a clone is shallow, because then a correct number looks
untraceable. This file is the gate instead. Each figure names the file it lives in
and the key inside it, so anyone - a person, a hub page, a guard - can read the
value at HEAD and compare.

    python3 scripts/render_figures.py            # write results/figures.json
    python3 scripts/render_figures.py --check    # fail when a value disagrees

A figure that is not derivable from a file (a superseded number kept in prose so
the correction stays visible) carries "derivable": false and must still appear in
the file it names, so it cannot quietly disappear either.

A figure that looks bare on a citing page is a pin question before it is a missing record.
A page that reads this file at a commit pinned before the file existed cannot see it, and
nothing published here changes that: check the pin first, then the record. The last pin this
repository saw was 2026-12-28, one day before results/figures.json was added.
"""

from __future__ import annotations

import json
import os
import sys
import atomic_io

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = os.path.join(ROOT, "results", "figures.json")

# (name, value, file, keys, note[, hub_name]). keys are resolved in order and
# joined for the reader; the first one is the figure itself. hub_name is the label
# a citing page uses when it is not this file's own name, so a reader can match
# the two without guessing: "Rules that fail to compile" counts rule files, and
# the label here says so.
FIGURES = [
    ("Rules linted", "18,825", "results/measurement.json", ["totals.rules"], "two pinned public corpora"),
    ("Rules flagged", "10,121", "results/measurement.json", ["summary.flagged"],
     "at least one overmatching property: 53.8% of the corpus"),
    ("Flagged share of the corpus", "53.8%", "results/measurement.json", ["summary.flagged_pct"],
     "share of the 18,825 rules with at least one finding", None, "percent"),
    ("Ordinary files scanned", "699", "results/measurement.json", ["benign.files"],
     "the pinned benign set: 200 ELF binaries, 99 Windows PE files, 200 standard-library sources"),
    ("Rule files linted", "1,322", "results/measurement.json",
     ["corpora.yara-rules.rule_files", "corpora.signature-base.rule_files"],
     "566 from Yara-Rules, 756 from signature-base"),
    ("Rule files that fail to compile", "71", "results/measurement.json", ["totals.files_invalid"],
     "files, not rules: 1,251 of 1,322 compile with libyara", "Rules that fail to compile"),
    ("Rules matching an ordinary file", "87", "results/measurement.json", ["benign.rules_matching_any"],
     "of 18,825 rules, over 699 ordinary files; an existence proof, not a rate"),
    ("High-or-severe rules matching an ordinary file", "9", "results/measurement.json",
     ["benign.high_matching"], "of 836 high-or-severe rules"),
    ("Flagged generic literals found in ordinary files", "24", "results/measurement.json",
     ["literal_check.flagged_present"], "of 38 flagged literals, 63.2%"),
    ("Control literals found in ordinary files", "9", "results/measurement.json",
     ["literal_check.control_present"], "of 150 control literals, 6.0%"),
]

# Kept in prose because the correction is the point: the number moved, and why.
SUPERSEDED = [
    ("Rules matching an ordinary file, before the skipped chunk was restored", "27", "index.html",
     "superseded: an earlier scan skipped rule files whose includes would not compile; running every "
     "chunk took the count from 27 to 87"),
]


def read_json(rel: str) -> dict:
    with open(os.path.join(ROOT, rel), encoding="utf-8") as handle:
        return json.load(handle)


def resolve(document: dict, key: str):
    node = document
    for part in key.split("."):
        node = node[part]
    return node


def build() -> dict:
    measurement = read_json("results/measurement.json")
    figures = []
    for name, value, rel, keys, note, *rest in FIGURES:
        hub_name = rest[0] if rest else None
        fmt = rest[1] if len(rest) > 1 else "comma"
        document = read_json(rel)
        computed = [resolve(document, key) for key in keys]
        figures.append({
            "name": name,
            "value": value,
            "file": rel,
            "keys": keys,
            "computed": computed[0] if len(computed) == 1 else sum(computed),
            "format": fmt,
            "note": note,
            "derivable": True,
            **({"hub_name": hub_name} if hub_name else {}),
        })
    for name, value, rel, note in SUPERSEDED:
        figures.append({
            "name": name,
            "value": value,
            "file": rel,
            "keys": [],
            "computed": None,
            "note": note,
            "derivable": False,
        })
    return {
        "_comment": "Every figure this tool publishes, with the file it lives in and the key inside it. "
                    "A citation reads this file at HEAD; a commit is provenance, not the gate.",
        "tool": "overmatch",
        "version": measurement.get("tool", {}).get("version") if isinstance(measurement.get("tool"), dict) else None,
        "measurement_generated": measurement.get("generated"),
        "figures": figures,
    }


def formatted(number, fmt: str = "comma") -> str:
    if fmt == "percent":
        return "%s%%" % number
    return "{:,}".format(int(number))


def check() -> int:
    if not os.path.exists(OUT):
        print("results/figures.json is missing (run python3 scripts/render_figures.py)", file=sys.stderr)
        return 1
    with open(OUT, encoding="utf-8") as handle:
        published = json.load(handle)
    wanted = build()
    problems = []
    for figure in wanted["figures"]:
        match = next((f for f in published["figures"] if f["name"] == figure["name"]), None)
        if not match:
            problems.append("%r is not published in results/figures.json" % figure["name"])
            continue
        if match["value"] != figure["value"]:
            problems.append("%r publishes %s; %s says %s"
                            % (figure["name"], match["value"], figure["file"], figure["value"]))
        if figure["derivable"]:
            text = formatted(figure["computed"], figure.get("format", "comma"))
            if text != figure["value"]:
                problems.append("%r publishes %s; %s now computes %s"
                                % (figure["name"], figure["value"], figure["file"], text))
        else:
            with open(os.path.join(ROOT, figure["file"]), encoding="utf-8") as handle:
                body = handle.read()
            if figure["value"] not in body:
                problems.append("%r is superseded prose in %s, and %s is no longer in it"
                                % (figure["name"], figure["file"], figure["value"]))
    if problems:
        for problem in problems:
            print("figures: " + problem, file=sys.stderr)
        return 1
    print("figures: %d published, every derivable value matches its file at HEAD" % len(published["figures"]))
    return 0


def main() -> int:
    if "--check" in sys.argv[1:]:
        return check()
    atomic_io.write_text(OUT, json.dumps(build(), indent=1) + "\n")
    print("wrote results/figures.json")
    return 0


if __name__ == "__main__":
    sys.exit(main())
