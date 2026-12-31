#!/usr/bin/env python3
"""Why the corpus files that do not compile do not compile.

FACTS section 5 used to explain the rejected files as "mostly because they include
sibling files by relative path". Re-running the same compile call showed that was
wrong: most of them name a module field or an external identifier this libyara
build does not have, and the count itself moves with the build's module set. This
script produces the breakdown that section states, and records the module set it
was produced with, because a compile count without it is not reproducible.

    python3 scripts/classify_invalid.py
    python3 scripts/classify_invalid.py --json
    python3 scripts/classify_invalid.py --write results/invalid-classes.json
"""

from __future__ import annotations

import argparse
import collections
import json
import os
import re
import sys
import atomic_io

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CORPORA = (
    os.path.join(ROOT, "corpus", "yara-rules"),
    os.path.join(ROOT, "corpus", "signature-base", "yara"),
)

CLASSES = (
    ("include", "a relative include a standalone compile cannot resolve",
     lambda msg: "can not be opened" in msg or "include" in msg.lower()),
    ("module field", "a module field this libyara build does not have",
     lambda msg: "invalid field name" in msg),
    ("identifier", "an identifier that must be supplied as an external variable",
     lambda msg: "undefined identifier" in msg),
    ("other", "anything else", lambda msg: True),
)


def rule_files():
    found = []
    for path in CORPORA:
        for root, _dirs, names in os.walk(path):
            for name in sorted(names):
                if name.endswith((".yar", ".yara")):
                    found.append(os.path.join(root, name))
    return found


def classify(message: str):
    for key, _why, test in CLASSES:
        if test(message):
            return key
    return "other"


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="classify the rule files libyara rejects")
    ap.add_argument("--json", action="store_true", help="print the breakdown as JSON")
    ap.add_argument("--write", metavar="PATH", help="write the breakdown to a file")
    args = ap.parse_args(argv)

    try:
        import yara  # type: ignore
    except ImportError:
        # cannot decide, not a usage error: the invocation was right and the library is absent
        print("classify_invalid: yara-python is not installed here, so nothing can be "
              "classified", file=sys.stderr)
        return 3

    files = rule_files()
    counts = collections.Counter()
    details = collections.defaultdict(list)
    rejected = 0
    for path in files:
        try:
            yara.compile(filepath=path)
        except Exception as exc:  # yara.Error and friends
            rejected += 1
            message = str(exc).splitlines()[0]
            key = classify(message)
            counts[key] += 1
            if len(details[key]) < 5:
                details[key].append({"file": os.path.relpath(path, ROOT), "error": message[:160]})

    out = {
        "yara": getattr(yara, "YARA_VERSION", "unknown"),
        "modules": list(getattr(yara, "modules", [])),
        "files": len(files),
        "rejected": rejected,
        "classes": [
            {"class": key, "why": why, "count": counts[key], "examples": details[key]}
            for key, why, _test in CLASSES
        ],
    }

    if args.write:
        atomic_io.write_text(args.write, json.dumps(out, indent=1, sort_keys=True) + "\n")
    if args.json:
        print(json.dumps(out))
        return 0
    print("libyara %s, modules: %s" % (out["yara"], ", ".join(out["modules"]) or "none"))
    print("%d files, %d rejected" % (out["files"], out["rejected"]))
    for row in out["classes"]:
        print("  %3d  %s" % (row["count"], row["why"]))
        for example in row["examples"][:2]:
            print("       %s | %s" % (example["file"], example["error"]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
