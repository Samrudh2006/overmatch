#!/usr/bin/env python3
"""docs/img/overmatch-header.svg is drawn from the measurement, not typed.

The header in the README carried 18,537 rules and 10,142 flagged for two
measurements after both numbers had moved: it is a drawn image, so no guard that
reads prose could see it. The numbers are now placeholders in
docs/img/overmatch-header.template.svg and this fills them from
results/measurement.json.

    python3 scripts/make_header.py --fill    # rewrite docs/img/overmatch-header.svg
    python3 scripts/make_header.py --check   # fail if the committed image is stale
"""

from __future__ import annotations

import argparse
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TEMPLATE = os.path.join(ROOT, "docs", "img", "overmatch-header.template.svg")
OUTPUT = os.path.join(ROOT, "docs", "img", "overmatch-header.svg")
MEASUREMENT = os.path.join(ROOT, "results", "measurement.json")


def values() -> dict:
    with open(MEASUREMENT, encoding="utf-8") as fh:
        m = json.load(fh)
    return {
        "{{rules}}": "{:,}".format(m["totals"]["rules"]),
        "{{rule_files}}": "{:,}".format(m["totals"]["rule_files"]),
        "{{flagged}}": "{:,}".format(m["summary"]["flagged"]),
        "{{flagged_pct}}": "%.1f" % m["summary"]["flagged_pct"],
        "{{benign_rules}}": str(m["benign"]["rules_matching_any"]),
        "{{benign_files}}": "{:,}".format(m["benign"]["files"]),
    }


def render() -> str:
    with open(TEMPLATE, encoding="utf-8") as fh:
        text = fh.read()
    for name, value in values().items():
        text = text.replace(name, value)
    return text


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="fill or check the README header image")
    ap.add_argument("--fill", action="store_true", help="write the SVG from the measurement")
    ap.add_argument("--check", action="store_true", help="fail if the SVG does not match")
    args = ap.parse_args(argv)

    wanted = render()
    if args.fill:
        with open(OUTPUT, "w", encoding="utf-8") as fh:
            fh.write(wanted)
        print("wrote %s from the measurement" % os.path.relpath(OUTPUT, ROOT))
        return 0
    with open(OUTPUT, encoding="utf-8") as fh:
        current = fh.read()
    if current != wanted:
        print("header: docs/img/overmatch-header.svg does not match the measurement "
              "(run python3 scripts/make_header.py --fill)", file=sys.stderr)
        return 1
    print("header: the README image states the measured figures")
    return 0


if __name__ == "__main__":
    sys.exit(main())
