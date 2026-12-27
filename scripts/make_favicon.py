#!/usr/bin/env python3
"""Generate favicon.ico from favicon.svg, in the standard library, byte for byte.

The ico was a hand-made file nobody could reproduce, which is why it was the last
artefact here with no owning check. This reads the svg and rasterises the shapes it
contains - the rounded rectangle and the two stroked paths - at four samples per
pixel, then writes a 32x32 32-bit ico. Same input, same bytes, on any machine with
Python 3.8, which is what lets check_assets.py re-run it and compare.

Only the subset of svg this file uses is supported: rect with rx, and path data of
the form "M x y L x y ..." or "M x y h n" with stroke, stroke-width, linecap round.
Anything else is a hard error rather than a silently wrong icon.

    python3 scripts/make_favicon.py            # rewrite favicon.ico
    python3 scripts/make_favicon.py --check    # exit 1 if the file on disk differs
"""

from __future__ import annotations

import argparse
import math
import os
import re
import struct
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SVG = os.path.join(ROOT, "favicon.svg")
ICO = os.path.join(ROOT, "favicon.ico")
SIZE = 32
SAMPLES = 4


def parse(svg: str):
    view = re.search(r'viewBox="0 0 (\d+) (\d+)"', svg)
    if not view or (int(view.group(1)), int(view.group(2))) != (SIZE, SIZE):
        raise ValueError("the svg viewBox is not %dx%d" % (SIZE, SIZE))
    rect = re.search(r'<rect[^>]*>', svg)
    if not rect:
        raise ValueError("no rect in the svg")
    attrs = dict(re.findall(r'(\w+)="([^"]*)"', rect.group(0)))
    if attrs.get("width") != str(SIZE) or attrs.get("height") != str(SIZE):
        raise ValueError("the rect is not the whole icon")
    fill = attrs.get("fill", "#000000")
    radius = float(attrs.get("rx", 0))

    group = re.search(r"<g([^>]*)>(.*?)</g>", svg, re.S)
    if not group:
        raise ValueError("no stroked group in the svg")
    gattrs = dict(re.findall(r'([\w-]+)="([^"]*)"', group.group(1)))
    stroke = gattrs.get("stroke", "#000000")
    width = float(gattrs.get("stroke-width", 1))
    if gattrs.get("stroke-linecap") != "round":
        raise ValueError("only round linecaps are supported")

    segments = []
    for d in re.findall(r'<path[^>]*d="([^"]*)"', group.group(2)):
        tokens = re.findall(r"[MLh]|-?\d+(?:\.\d+)?", d)
        points, i, cursor = [], 0, (0.0, 0.0)
        while i < len(tokens):
            command = tokens[i]
            if command == "M":
                cursor = (float(tokens[i + 1]), float(tokens[i + 2]))
                points.append(cursor)
                i += 3
            elif command == "L":
                cursor = (float(tokens[i + 1]), float(tokens[i + 2]))
                points.append(cursor)
                i += 3
            elif command == "h":
                cursor = (cursor[0] + float(tokens[i + 1]), cursor[1])
                points.append(cursor)
                i += 2
            else:
                raise ValueError("unsupported path command %r" % command)
        for a, b in zip(points, points[1:]):
            segments.append((a, b))
    if not segments:
        raise ValueError("no line segments in the svg")
    return fill, radius, stroke, width, segments


def hex_rgb(value: str):
    value = value.lstrip("#")
    return tuple(int(value[i:i + 2], 16) for i in (0, 2, 4))


def rounded_rect_distance(x, y, radius):
    """Signed distance from (x, y) to a rounded square covering 0..SIZE."""
    half = SIZE / 2.0
    dx = abs(x - half) - (half - radius)
    dy = abs(y - half) - (half - radius)
    outside = math.hypot(max(dx, 0.0), max(dy, 0.0))
    inside = min(max(dx, dy), 0.0)
    return outside + inside - radius


def segment_distance(x, y, a, b):
    (ax, ay), (bx, by) = a, b
    vx, vy = bx - ax, by - ay
    length2 = vx * vx + vy * vy
    t = 0.0 if length2 == 0 else max(0.0, min(1.0, ((x - ax) * vx + (y - ay) * vy) / length2))
    return math.hypot(x - (ax + t * vx), y - (ay + t * vy))


def rasterise(fill, radius, stroke, width, segments):
    fill_rgb, stroke_rgb = hex_rgb(fill), hex_rgb(stroke)
    half_stroke = width / 2.0
    pixels = []
    for py in range(SIZE):
        row = []
        for px in range(SIZE):
            r = g = b = a = 0.0
            for sy in range(SAMPLES):
                for sx in range(SAMPLES):
                    x = px + (sx + 0.5) / SAMPLES
                    y = py + (sy + 0.5) / SAMPLES
                    if rounded_rect_distance(x, y, radius) > 0:
                        continue
                    rgb = fill_rgb
                    if min(segment_distance(x, y, a, b) for a, b in segments) <= half_stroke:
                        rgb = stroke_rgb
                    r += rgb[0]
                    g += rgb[1]
                    b += rgb[2]
                    a += 1.0
            n = float(SAMPLES * SAMPLES)
            if a == 0:
                row.append((0, 0, 0, 0))
            else:
                row.append((int(round(r / a)), int(round(g / a)), int(round(b / a)),
                            int(round(255 * a / n))))
        pixels.append(row)
    return pixels


def write_ico(pixels) -> bytes:
    """A 32x32 32-bit ico: header, one directory entry, a BMP with the height doubled."""
    header = struct.pack("<HHH", 0, 1, 1)
    entry = struct.pack("<BBBBHHII", SIZE, SIZE, 0, 0, 1, 32, 0, 22)
    bitmap = struct.pack("<IiiHHIIiiII", 40, SIZE, SIZE * 2, 1, 32, 0, 0, 0, 0, 0, 0)
    body = bytearray()
    for y in range(SIZE - 1, -1, -1):
        for x in range(SIZE):
            r, g, b, a = pixels[y][x]
            body += bytes((b, g, r, a))
    mask = bytearray()
    for y in range(SIZE - 1, -1, -1):
        row = 0
        for x in range(SIZE):
            if pixels[y][x][3] == 0:
                row |= 1 << (7 - (x % 8))
            if x % 8 == 7:
                mask.append(row)
                row = 0
        if SIZE % 8:
            mask.append(row)
    return header + entry + bitmap + bytes(body) + bytes(mask)


def build() -> bytes:
    with open(SVG, encoding="utf-8") as fh:
        fill, radius, stroke, width, segments = parse(fh.read())
    return write_ico(rasterise(fill, radius, stroke, width, segments))


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="generate favicon.ico from favicon.svg")
    ap.add_argument("--check", action="store_true", help="do not write; fail if the file differs")
    args = ap.parse_args(argv)
    data = build()
    if args.check:
        if not os.path.exists(ICO):
            print("favicon: %s is missing" % ICO, file=sys.stderr)
            return 1
        with open(ICO, "rb") as fh:
            if fh.read() != data:
                print("favicon: favicon.ico is not what favicon.svg generates "
                      "(run python3 scripts/make_favicon.py)", file=sys.stderr)
                return 1
        print("favicon.ico is exactly what favicon.svg generates (%d bytes)" % len(data))
        return 0
    with open(ICO, "wb") as fh:
        fh.write(data)
    print("wrote %s (%d bytes)" % (ICO, len(data)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
