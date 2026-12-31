#!/usr/bin/env python3
"""Every "use now" control on the landing page must land on a computed result.

A reader who clicks the primary control is asking the tool to do something. If
that control is an anchor to a section, the click scrolls, the page does not
change, and the reader is left to work out which of several controls actually
runs the linter. That was this page's state: "use now" was href="#tool".

There are two ways to land on a result here, and the page has to say which one
it is showing:

  * the console, which lints its bundled example on arrival when the link
    carries ?run=1 (the shape the other projects use), and
  * the box on the landing page, which lints the same example as the page
    loads - so its score is computed on arrival, not by a press.

This guard holds that wiring in place:

  1. every control on index.html whose text is a use-now control points at
     console.html?run=1,
  2. console.html reads the run parameter and lints an example before any click,
  3. console.html takes a second example through the same parameter, so an
     arrival that printed a canned score could be told apart from a run,
  4. index.html says, in its own words, that the landing box computed on
     arrival, and
  5. app.js still lints the bundled example inside initTool(), which is what
     makes (4) true.

    python3 scripts/check_entry_points.py

Exits non-zero on any of the five, and prints the number of controls it checked
so a page whose controls were renamed shows up as a smaller number rather than
as a pass.
"""

from __future__ import annotations

import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

ENTRY = "console.html?run=1"
ANCHOR = re.compile(r"<a\b[^>]*?href=\"(?P<href>[^\"]*)\"[^>]*>(?P<text>.*?)</a>", re.S | re.I)
USE_NOW = re.compile(r"^\s*use\s*now\s*$", re.I)
TAGS = re.compile(r"<[^>]+>")


def read(rel: str) -> str:
    with open(os.path.join(ROOT, rel), encoding="utf-8") as fh:
        return fh.read()


def visible(markup: str) -> str:
    return TAGS.sub("", markup)


def use_now_controls(page: str):
    """Every anchor that reads as a use-now control, by its own text."""
    found = []
    for match in ANCHOR.finditer(page):
        text = visible(match.group("text"))
        if USE_NOW.match(text):
            found.append((match.group("href"), " ".join(text.split())))
    return found


def main() -> int:
    problems = []
    index = read("index.html")
    console = read("console.html")
    app = read("app.js")

    controls = use_now_controls(index)
    # The primary call to action is a use-now control even when it is worded as
    # an instruction, so it is checked by its class rather than by its text.
    primary = re.findall(r'<a\b[^>]*class="btn-primary"[^>]*href="([^"]*)"', index)
    primary += re.findall(r'<a\b[^>]*href="([^"]*)"[^>]*class="btn-primary"', index)

    if not controls:
        problems.append("index.html has no control whose text is \"use now\"; the guard is checking nothing")
    if not primary:
        problems.append("index.html has no btn-primary call to action; the guard is checking nothing")

    for href, text in controls:
        if href.lstrip("./") != ENTRY:
            problems.append("the \"%s\" control points at %r, not %r" % (text, href, ENTRY))
    for href in primary:
        if href.lstrip("./") != ENTRY:
            problems.append("the primary call to action points at %r, not %r" % (href, ENTRY))

    if 'params.get("run")' not in console:
        problems.append("console.html does not read the run parameter, so ?run=1 lands on an empty box")
    if not re.search(r'params\.get\("example"\)', console):
        problems.append("console.html takes no second example, so two inputs cannot be run through one entry point")
    if "linted on arrival from the link" not in console:
        problems.append("console.html does not say that the result was computed on arrival")

    if "computed on arrival" not in index:
        problems.append("index.html does not say its box computed on arrival, so a reader cannot tell a press from a load")

    init = re.search(r"function initTool\(\)\s*\{(?P<body>.*?)\n  \}", app, re.S)
    if not init:
        problems.append("app.js has no initTool(); the landing box's arrival behaviour cannot be checked")
    else:
        body = init.group("body")
        if "els.input.value = SAMPLE" not in body or "run();" not in body:
            problems.append("initTool() no longer lints the bundled example at load, so the landing score is not computed on arrival")

    if problems:
        for problem in problems:
            print("FAIL " + problem, file=sys.stderr)
        return 1
    print(
        "entry points land on a run: %d use-now control(s), %d primary call(s) to action, "
        "console runs on arrival, two examples through one parameter, landing box labelled"
        % (len(controls), len(primary))
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
