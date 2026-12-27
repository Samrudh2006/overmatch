#!/usr/bin/env python3
"""attribute_benign.py - which string did an ordinary file actually hit?

The benign scan in overmatch.py answers "does this rule fire on a file that is
not malware". That is enough to call a rule broad, and not enough to fix it: the
author still needs to know which of the rule's strings the file matched, and
where. libyara reports that per string identifier, so this script re-runs the
benign scan for exactly the rules that fired and records the attribution.

Input: results/measurement.json (the benign manifest, the rules that fired) and
the two pinned corpora. Output: results/benign-strings.json.

Every file is hash-checked against the manifest before it is scanned, and the
count that failed the check is written to the output, so a number taken here
cannot quietly come from a different file than the one that was measured.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
import overmatch  # noqa: E402

try:
    import yara  # type: ignore
except ImportError:  # pragma: no cover
    sys.stderr.write("attribute_benign.py needs yara-python: python3 -m pip install yara-python\n")
    raise SystemExit(2)

CORPORA = [
    os.path.join(ROOT, "corpus", "yara-rules"),
    os.path.join(ROOT, "corpus", "signature-base", "yara"),
]


def sha256(path):
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def verified_files(manifest):
    """The manifest entries that are still here and still have the same bytes."""
    present, missing, changed = [], 0, 0
    for entry in manifest:
        path = entry["path"]
        if not os.path.exists(path):
            missing += 1
            continue
        if sha256(path) != entry["sha256"]:
            changed += 1
            continue
        present.append(path)
    return present, missing, changed


def rule_sources(names):
    """Map rule name -> the file that defines it, from the two corpora."""
    wanted = set(names)
    found = {}
    for base in CORPORA:
        for root, _dirs, files in os.walk(base):
            for fn in sorted(files):
                if not fn.endswith((".yar", ".yara")):
                    continue
                path = os.path.join(root, fn)
                try:
                    for rule in overmatch.lint_file(path):
                        if rule["rule"] in wanted and rule["rule"] not in found:
                            found[rule["rule"]] = path
                except OSError:
                    continue
    return found


flagged_identifiers = overmatch.named_identifiers


def main(argv=None):
    ap = argparse.ArgumentParser(description="attribute benign matches to the string that matched")
    ap.add_argument("--measurement", default=os.path.join(ROOT, "results", "measurement.json"))
    ap.add_argument("--out", default=os.path.join(ROOT, "results", "benign-strings.json"))
    ap.add_argument("--chunk", type=int, default=150)
    ap.add_argument("--timeout", type=int, default=30)
    args = ap.parse_args(argv)

    with open(args.measurement, encoding="utf-8") as fh:
        measurement = json.load(fh)
    fired = measurement["scan_matches"]
    present, missing, changed = verified_files(measurement["manifest"])
    sys.stderr.write(
        "attribute: %d of %d benign files verified, %d missing, %d changed\n"
        % (len(present), len(measurement["manifest"]), missing, changed))

    sources = rule_sources(fired)
    sys.stderr.write("attribute: %d of %d fired rules located in the corpora\n"
                     % (len(sources), len(fired)))

    by_file = {}
    for name, path in sources.items():
        by_file.setdefault(path, []).append(name)

    attributed = {}
    files = sorted(by_file)
    for start in range(0, len(files), args.chunk):
        batch = files[start:start + args.chunk]
        src = {}
        for idx, path in enumerate(batch):
            with open(path, "r", encoding="utf-8", errors="replace") as fh:
                src["ns%d" % (start + idx)] = fh.read()
        try:
            compiled = yara.compile(sources=src)
        except Exception as exc:  # a file that does not compile is not scanned
            sys.stderr.write("attribute: chunk at %d did not compile: %s\n" % (start, exc))
            continue
        for path in present:
            try:
                hits = compiled.match(path, timeout=args.timeout)
            except Exception:
                continue
            for name, rec in overmatch.attribute_hits(hits, path).items():
                if name not in sources:
                    continue
                into = attributed.setdefault(name, {"files": [], "strings": {}})
                into["files"].extend(rec["files"])
                for ident, entry in rec["strings"].items():
                    slot = into["strings"].setdefault(ident, {"files": [], "example": None})
                    slot["files"].extend(entry["files"])
                    if slot["example"] is None:
                        slot["example"] = entry["example"]

    rules = {}
    flagged_rules = 0
    for name in sorted(attributed):
        rec = attributed[name]
        linted = overmatch.lint_file(sources[name])
        this = next((r for r in linted if r["rule"] == name), {})
        flags = flagged_identifiers(this)
        strings = []
        for ident, entry in sorted(rec["strings"].items(),
                                   key=lambda kv: (-len(set(kv[1]["files"])), kv[0])):
            strings.append({
                "identifier": ident,
                "files": len(set(entry["files"])),
                "example": entry["example"],
                "flagged_by": flags.get(ident),
            })
        hit_flagged = [s for s in strings if s["flagged_by"]]
        if hit_flagged:
            flagged_rules += 1
        rules[name] = {
            "file": os.path.relpath(sources[name], ROOT),
            "score": this.get("score"),
            "band": this.get("band"),
            "benign_files": len(set(rec["files"])),
            "strings": strings,
            "matched_a_flagged_string": [s["identifier"] for s in hit_flagged],
        }

    # The literals the score never names, with how many rules each one fired
    # through: this is the list an author and a future check both want.
    unnamed = {}
    for name, rec in rules.items():
        for entry in rec["strings"]:
            if entry["flagged_by"]:
                continue
            key = (entry["example"] or {}).get("bytes", "")
            slot = unnamed.setdefault(key, {"literal": key, "rules": [], "files": set()})
            slot["rules"].append(name)
            example_file = (entry["example"] or {}).get("file")
            if example_file:
                slot["files"].add(example_file)

    out = {
        "generated": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "tool": overmatch.VERSION,
        "libyara": getattr(yara, "__version__", None),
        "method": (
            "The benign scan from overmatch.py re-run for the rules that fired, "
            "recording libyara's per-string report: identifier, file, offset and "
            "the bytes matched. flagged_by is the finding whose detail names that "
            "identifier, so it says the linter had already pointed at the string "
            "the file matched, not that the match was predicted."),
        "benign_manifest": len(measurement["manifest"]),
        "benign_verified": len(present),
        "benign_missing": missing,
        "benign_changed": changed,
        "rules_fired": len(fired),
        "rules_located": len(sources),
        "rules_attributed": len(rules),
        "rules_matched_a_flagged_string": flagged_rules,
        "unnamed_literals": [
            {"literal": slot["literal"], "rules": sorted(slot["rules"]),
             "rule_count": len(set(slot["rules"])), "files": len(slot["files"])}
            for slot in sorted(unnamed.values(),
                               key=lambda v: (-len(set(v["rules"])), v["literal"]))
        ],
        "rules": rules,
    }
    with open(args.out, "w", encoding="utf-8") as fh:
        json.dump(out, fh, indent=1)
        fh.write("\n")
    sys.stderr.write(
        "attribute: wrote %s - %d rules attributed, %d of them through a string the "
        "linter already flagged\n" % (args.out, len(rules), flagged_rules))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
