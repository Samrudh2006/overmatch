#!/usr/bin/env python3
"""banner.html is a template: the fixture count comes from the parity data, not a pen.

The stamp in the banner's corner said "7 fixtures" for three commits after the suite had
grown to 9, because the number was hand-typed next to a figure that was not. So the source
carries {{fixtures}} and this fills it from tests/expected.json.

    python3 scripts/make_banner.py --fill /tmp/banner.html   # write the filled page
    python3 scripts/make_banner.py --check                   # the source must be a template

Rendering the PNG stays a manual step, because it needs a browser:
    python3 scripts/make_banner.py --fill /tmp/banner.html
    google-chrome --headless=new --hide-scrollbars --force-device-scale-factor=2 \\
        --window-size=1280,320 --screenshot=banner.png file:///tmp/banner.html
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import atomic_io

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SOURCE = os.path.join(ROOT, "banner.html")
PARITY = os.path.join(ROOT, "tests", "expected.json")
PLACEHOLDER = "{{fixtures}}"
MEASUREMENT = os.path.join(ROOT, "results", "measurement.json")


def values() -> dict:
    """Every number the banner states, from the file that owns it."""
    with open(PARITY, encoding="utf-8") as fh:
        fixtures = len(json.load(fh))
    with open(MEASUREMENT, encoding="utf-8") as fh:
        m = json.load(fh)
    bands = m["summary"]["bands"]
    return {
        "{{fixtures}}": str(fixtures),
        "{{rules}}": "{:,}".format(m["totals"]["rules"]),
        "{{high_or_severe}}": "{:,}".format(bands["high"] + bands["severe"]),
        "{{benign_rules}}": str(m["benign"]["rules_matching_any"]),
    }


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="fill or check the banner template")
    # argparse owns exit code 2, so the "neither flag" case is refused by it rather than
    # returning 2 from here: a caller that tests rc == 2 must mean "I invoked it wrong".
    mode = ap.add_mutually_exclusive_group(required=True)
    mode.add_argument("--fill", metavar="PATH", help="write the filled page here")
    mode.add_argument("--check", action="store_true", help="fail if the source hard-codes a count")
    args = ap.parse_args(argv)

    with open(SOURCE, encoding="utf-8") as fh:
        template = fh.read()
    numbers = values()

    if args.check:
        problems = []
        for name in values():
            if name not in template:
                problems.append("banner.html does not use %s" % name)
        hardcoded = re.findall(r"\b\d[\d,]*\s+(?:fixtures|public rules|rules fired)\b", template)
        if hardcoded:
            problems.append("banner.html hard-codes %r; every number it states comes from a run"
                            % hardcoded[0])
        if problems:
            for problem in problems:
                print("banner: " + problem, file=sys.stderr)
            return 1
        print("the banner takes every number it states from the runs (%s)"
              % ", ".join("%s=%s" % (k.strip("{}"), v) for k, v in sorted(numbers.items())))
        return 0

    if args.fill:
        filled = template
        for name, value in numbers.items():
            filled = filled.replace(name, value)
        atomic_io.write_text(args.fill, filled)
        print("wrote %s with %s" % (args.fill, ", ".join("%s=%s" % (k.strip("{}"), v)
                                                          for k, v in sorted(numbers.items()))))
        return 0

    # unreachable: argparse refuses an invocation with neither flag
    print("nothing to do: pass --fill PATH or --check", file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())
