#!/usr/bin/env python3
"""Count the strings a rule defines and its condition never references.

OM113 reports them one rule at a time. This counts them over the corpus, so the
figure the docs state can be regenerated instead of remembered.

    python3 scripts/dead_strings.py
    python3 scripts/dead_strings.py --write results/dead-strings.json
"""

from __future__ import annotations

import argparse
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import overmatch  # noqa: E402

CORPORA = (
    os.path.join(ROOT, "corpus", "yara-rules"),
    os.path.join(ROOT, "corpus", "signature-base", "yara"),
)


def rule_files():
    found = []
    for path in CORPORA:
        for root, _dirs, names in os.walk(path):
            for name in sorted(names):
                if name.endswith((".yar", ".yara")):
                    found.append(os.path.join(root, name))
    return found


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="count strings a condition never references")
    ap.add_argument("--write", metavar="PATH", help="write the counts to a file")
    args = ap.parse_args(argv)

    rules = 0
    with_dead = 0
    dead = 0
    examples = []
    for path in rule_files():
        with open(path, encoding="utf-8", errors="replace") as fh:
            text = fh.read()
        for row in overmatch.lint_text(text):
            rules += 1
            hits = [f for f in row["findings"] if f["id"] == "OM113"]
            if not hits:
                continue
            with_dead += 1
            dead += len(hits)
            if len(examples) < 5:
                examples.append({
                    "file": os.path.relpath(path, ROOT),
                    "rule": row["rule"],
                    "strings": [f["detail"].split(" ")[0] for f in hits],
                })

    out = {"rules": rules, "rules_with_a_dead_string": with_dead, "dead_strings": dead,
           "examples": examples}
    if args.write:
        with open(args.write, "w", encoding="utf-8") as fh:
            json.dump(out, fh, indent=1, sort_keys=True)
            fh.write("\n")
    print("%d rules, %d carry a string the condition never references, %d strings"
          % (rules, with_dead, dead))
    for example in examples:
        print("  %s %s: %s" % (example["file"], example["rule"], ", ".join(example["strings"])))
    return 0


if __name__ == "__main__":
    sys.exit(main())
