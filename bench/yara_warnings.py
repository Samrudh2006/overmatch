#!/usr/bin/env python3
"""What yara itself says about these rules, next to what overmatch says.

yara -w suppresses compile-time warnings about rules that are slow to run. This
collects those warnings for a corpus and joins each rule to the band overmatch
gave it, so the two opinions sit in one table instead of being argued about.

    python3 bench/yara_warnings.py --corpus corpus/yara-rules --out results/yara-warnings.json

Each file is compiled in its own subprocess because libyara writes its warnings
to stderr, and a warning has to be attributable to the file that produced it.

WHAT THIS DOES NOT GET, measured on 2026-12-26: yara-python does not surface
libyara's warnings at all. A rule written to provoke one - a `.*` regex chain, a
two-byte `nocase` string and a long hex jump in one rule - compiles through this
harness with an empty stderr, and 566 files of Yara-Rules produced zero warning
lines. A zero from an instrument that cannot report a one is not a measurement,
so the warning column stays empty until the `yara` CLI itself is on the machine
(the CLI has -w, which means it prints them). What this file does measure, and
records per file, is whether the rule compiles and what overmatch scored it.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
COMPILE = (
    "import sys, yara\n"
    "try:\n"
    "    yara.compile(filepath=sys.argv[1])\n"
    "    print('COMPILED')\n"
    "except Exception as exc:\n"
    "    print('FAILED ' + str(exc).splitlines()[0][:200])\n"
)
RULE_NAME = re.compile(r'rule\s+"([^"]+)"')


def compile_file(path: str) -> dict:
    p = subprocess.run([sys.executable, "-c", COMPILE, path], capture_output=True, text=True)
    out = (p.stdout or "").strip()
    warn = [l.strip() for l in (p.stderr or "").splitlines() if l.strip()]
    names = sorted({m.group(1) for w in warn for m in [RULE_NAME.search(w)] if m})
    return {
        "file": os.path.relpath(path, HERE),
        "compiled": out.startswith("COMPILED"),
        "error": out[len("FAILED "):] if out.startswith("FAILED ") else None,
        "warnings": warn,
        "warning_rules": names,
    }


def _tally(bands: dict) -> dict:
    """Bands over the whole corpus, as counts. The per-rule map is 12,787 entries
    and would make this file unreadable in a diff; the tally is the claim."""
    out: dict = {}
    for v in bands.values():
        out[v["band"]] = out.get(v["band"], 0) + 1
    return dict(sorted(out.items()))


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--corpus", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--jobs", type=int, default=8)
    args = ap.parse_args()

    files = [os.path.join(dp, f) for dp, _d, fs in os.walk(args.corpus) for f in fs
             if f.endswith((".yar", ".yara"))]
    with ThreadPoolExecutor(max_workers=args.jobs) as pool:
        rows = list(pool.map(compile_file, sorted(files)))

    p = subprocess.run([sys.executable, os.path.join(HERE, "overmatch.py"), args.corpus, "--json"],
                       capture_output=True, text=True)
    bands = {}
    if p.returncode == 0:
        for r in json.loads(p.stdout)["rules"]:
            bands[r["rule"]] = {"score": r["score"], "band": r["band"],
                                "findings": [f["id"] for f in r.get("findings", [])]}
    else:
        sys.stderr.write(f"overmatch could not lint the corpus: {p.stderr.strip()[-300:]}\n")

    warned = [r for r in rows if r["warnings"]]
    warned_rules = sorted({n for r in warned for n in r["warning_rules"]})
    out = {
        "corpus": args.corpus,
        "files": len(rows),
        "compiled": sum(1 for r in rows if r["compiled"]),
        "failed": sum(1 for r in rows if not r["compiled"]),
        "files_with_warnings": len(warned),
        "rules_with_warnings": len(warned_rules),
        "overmatch_band_tally": _tally(bands),
        "warned_rules": [{"rule": n, **bands.get(n, {})} for n in warned_rules],
        "rows": rows,
    }
    os.makedirs(os.path.dirname(os.path.abspath(args.out)), exist_ok=True)
    json.dump(out, open(args.out, "w"), indent=1, sort_keys=True)

    print(f"files {out['files']}, compiled {out['compiled']}, failed {out['failed']}")
    print(f"files with warnings {out['files_with_warnings']}, rules named in a warning {out['rules_with_warnings']}")
    if warned_rules:
        tally = {}
        for n in warned_rules:
            b = (bands.get(n) or {}).get("band", "unscored")
            tally[b] = tally.get(b, 0) + 1
        print("bands of warned rules:", dict(sorted(tally.items())))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
