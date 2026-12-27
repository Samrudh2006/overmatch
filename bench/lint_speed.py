#!/usr/bin/env python3
"""How long a lint takes, so a speed claim can be regenerated.

    python3 bench/lint_speed.py corpus/yara-rules corpus/signature-base/yara
    python3 bench/lint_speed.py --json corpus/yara-rules

Prints files, rules, wall seconds and milliseconds per rule. Warm-up runs first
so import and first-call costs are not counted as lint time.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import overmatch  # noqa: E402


def collect(paths):
    found = []
    for path in paths:
        if os.path.isfile(path):
            found.append(path)
            continue
        for root, _dirs, files in os.walk(path):
            for name in sorted(files):
                if name.endswith((".yar", ".yara")):
                    found.append(os.path.join(root, name))
    return found


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="time a lint over rule files")
    ap.add_argument("paths", nargs="+", help="rule files or directories")
    ap.add_argument("--json", action="store_true", help="print the measurement as JSON")
    args = ap.parse_args(argv)

    files = collect(args.paths)
    if not files:
        print("lint_speed: no .yar or .yara files under %s" % ", ".join(args.paths), file=sys.stderr)
        return 2
    texts = []
    for path in files:
        with open(path, encoding="utf-8", errors="replace") as fh:
            texts.append(fh.read())
    for text in texts[:20]:
        overmatch.lint_text(text)

    started = time.perf_counter()
    rules = 0
    for text in texts:
        rules += len(overmatch.lint_text(text))
    seconds = time.perf_counter() - started

    out = {
        "files": len(files),
        "rules": rules,
        "seconds": round(seconds, 2),
        "ms_per_rule": round(1000 * seconds / rules, 3) if rules else None,
    }
    if args.json:
        print(json.dumps(out))
    else:
        print("%d files, %d rules, %.2fs, %.3f ms/rule"
              % (out["files"], out["rules"], out["seconds"], out["ms_per_rule"]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
