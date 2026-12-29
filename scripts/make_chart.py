#!/usr/bin/env python3
"""Draw the corpus funnel as an SVG, from the figures the page already publishes.

results/figures.json is where every number this page states lives, each one with
the file and the keys it was computed from. The funnel shows three of them in a
line, because the drop between them is the whole argument: 18,825 rules linted,
10,121 flagged, and 87 that actually fire on an ordinary file.

Nothing here invents a value. The numbers are read from figures.json by name and
the script refuses to draw if any of them is missing.

    python3 scripts/make_chart.py           # rewrite the block in index.html
    python3 scripts/make_chart.py --check   # fail if the page and the figures disagree
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PAGE = os.path.join(ROOT, "index.html")
FIGURES = os.path.join(ROOT, "results", "figures.json")
START = "<!-- chart:corpus-funnel:start -->"
END = "<!-- chart:corpus-funnel:end -->"
TEXT_START = "<!-- chart:corpus-funnel-text:start -->"
TEXT_END = "<!-- chart:corpus-funnel-text:end -->"

WANT = [
    ("Rules linted", "two pinned public corpora"),
    ("Rules flagged", "one overmatching property"),
    ("Rules matching an ordinary file", "fired on 699 non-malware files"),
]


def numbers() -> list[tuple[str, int, str]]:
    with open(FIGURES, encoding="utf-8") as fh:
        data = json.load(fh)
    figures = {f["name"]: f for f in data["figures"]}
    out = []
    for name, note in WANT:
        if name not in figures:
            raise SystemExit("make_chart: results/figures.json has no figure named %r" % name)
        fig = figures[name]
        value = fig.get("computed")
        if not isinstance(value, int):
            raise SystemExit("make_chart: figure %r has no integer 'computed' value" % name)
        out.append((name, value, note))
    return out


def svg() -> str:
    rows = numbers()
    top = max(v for _, v, _ in rows) or 1
    row_h, gap, bar_x, bar_max = 34, 10, 296, 246
    height = len(rows) * (row_h + gap) + 10
    parts = [
        '<svg class="funnelchart" viewBox="0 0 640 %d" width="100%%" style="height:auto" '
        'role="img" aria-label="%s">'
        % (height, "; ".join("%s %s" % (n, format(v, ",")) for n, v, _ in rows)),
    ]
    for i, (name, value, note) in enumerate(rows):
        y = 6 + i * (row_h + gap)
        # 87 out of 18,825 is 0.46% of the bar: at a true scale it is invisible, and an
        # invisible bar reads as "no data" rather than "this few". Six pixels is the
        # smallest mark that still reads as a bar, and the value beside it carries the rest.
        width = max(round(bar_max * value / top, 1), 6)
        parts.append('<text x="0" y="%d" class="funnelchart-label">%s</text>' % (y + 14, name))
        parts.append('<text x="0" y="%d" class="funnelchart-note">%s</text>' % (y + 28, note))
        parts.append('<rect x="%d" y="%d" width="%d" height="%d" rx="2" fill="#1b2029"/>'
                     % (bar_x, y, bar_max, row_h))
        parts.append('<rect x="%d" y="%d" width="%s" height="%d" rx="2" fill="#9c3315"/>'
                     % (bar_x, y, width, row_h))
        parts.append('<text x="%d" y="%d" class="funnelchart-value">%s</text>'
                     % (bar_x + bar_max + 14, y + 22, format(value, ",")))
    parts.append("</svg>")
    return "\n".join(parts)


def text_fallback() -> str:
    """The same counts as lines of text, for a phone.

    At 390 the drawing renders about 263px from a 640-unit viewBox, so its 14px
    labels paint at about 5.7px: right numbers, unreadable. These lines carry the
    same values at the size the page uses for text.
    """
    rows = "".join(
        '<li><span class="chart-text-label">%s</span><span class="chart-text-value">%s</span></li>'
        % (name, format(value, ",")) for name, value, _ in numbers()
    )
    return '<ul class="chart-text" aria-label="The corpus funnel">%s</ul>' % rows


def norm(text: str) -> str:
    return "\n".join(line.strip() for line in text.strip().splitlines())


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true")
    args = ap.parse_args()
    want = svg()
    with open(PAGE, encoding="utf-8") as fh:
        page = fh.read()
    text_want = text_fallback()
    bars = len(re.findall(r'class="funnelchart-value">', want))
    lines = len(re.findall(r"<li>", text_want))
    if bars != lines:
        print("CHART: the drawing has %d bar(s) and the text fallback has %d line(s); they "
              "describe different data" % (bars, lines), file=sys.stderr)
        return 1
    match_text = re.search(re.escape(TEXT_START) + r"(.*?)" + re.escape(TEXT_END), page, re.S)
    if not match_text:
        print("CHART: index.html has no %s block, so a phone has no readable fallback - "
              "this is not a pass" % TEXT_START, file=sys.stderr)
        return 1
    match = re.search(re.escape(START) + r"(.*?)" + re.escape(END), page, re.S)
    if not match:
        print("CHART: index.html has no %s block, so the funnel is not on the page - "
              "this is not a pass" % START, file=sys.stderr)
        return 1
    have = match.group(1)
    if args.check:
        if norm(have) != norm(want):
            got = re.findall(r'class="funnelchart-value">([^<]+)<', have)
            exp = re.findall(r'class="funnelchart-value">([^<]+)<', want)
            print("CHART: the page draws %s but results/figures.json says %s"
                  % (got or "no values", exp or "no values"), file=sys.stderr)
            return 1
        if norm(match_text.group(1)) != norm(text_want):
            got = re.findall(r'class="chart-text-value">([^<]+)<', match_text.group(1))
            exp = re.findall(r'class="chart-text-value">([^<]+)<', text_want)
            print("CHART: the text fallback shows %s but results/figures.json says %s"
                  % (got or "nothing", exp), file=sys.stderr)
            return 1
        print("corpus funnel: %d bar(s), %d line(s) of text fallback, %d number(s) checked "
              "against results/figures.json, 0 stale" % (bars, lines, len(WANT)))
        return 0
    out = page[:match.start(1)] + "\n" + want + "\n" + page[match.end(1):]
    out = re.sub(re.escape(TEXT_START) + r".*?" + re.escape(TEXT_END),
                 lambda _: TEXT_START + "\n" + text_want + "\n" + TEXT_END, out, flags=re.S)
    if out == page:
        print("funnel already current")
        return 0
    with open(PAGE, "w", encoding="utf-8") as fh:
        fh.write(out)
    print("funnel rewritten from results/figures.json")
    return 0


if __name__ == "__main__":
    sys.exit(main())
