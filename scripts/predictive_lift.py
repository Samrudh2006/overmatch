#!/usr/bin/env python3
"""Does carrying a finding predict that the rule fires on an ordinary file?

Every weight in the score is a claim: this property makes a rule match things that
are not malware. The benign scan is the one place that claim can be tested, because
it runs every rule that compiles against 699 files that are not malware. So for each
finding code there is a 2x2 table:

    carrying the code, matched a benign file      a
    carrying the code, matched nothing            b
    not carrying it, matched a benign file        c
    not carrying it, matched nothing              d

The base rate is (a+c)/(a+b+c+d) = 87/18,825 = 0.46%. A code whose carriers match at
that rate tells you nothing about overmatching; a code whose carriers match several
times more often is evidence for its weight. This script reports the risk ratio with
a Wilson interval on each rate and an exact two-sided Fisher test, because with 87
matches the counts are small and a bare percentage invites over-reading.

    python3 scripts/predictive_lift.py            # print the table
    python3 scripts/predictive_lift.py --write    # results/predictive-lift.json
"""
from __future__ import annotations

import argparse
import json
import math
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MEASUREMENT = os.path.join(ROOT, "results", "measurement.json")
OUT = os.path.join(ROOT, "results", "predictive-lift.json")


def wilson(k: int, n: int, z: float = 1.96) -> tuple[float, float]:
    if n == 0:
        return (0.0, 0.0)
    p = k / n
    d = 1 + z * z / n
    centre = (p + z * z / (2 * n)) / d
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return (max(0.0, centre - half), min(1.0, centre + half))


def log_hypergeom(a: int, b: int, c: int, d: int) -> float:
    """log P(table) for the 2x2 with fixed margins."""
    n = a + b + c + d
    return (math.lgamma(a + b + 1) + math.lgamma(c + d + 1)
            + math.lgamma(a + c + 1) + math.lgamma(b + d + 1)
            - math.lgamma(n + 1) - math.lgamma(a + 1) - math.lgamma(b + 1)
            - math.lgamma(c + 1) - math.lgamma(d + 1))


def fisher_two_sided(a: int, b: int, c: int, d: int) -> float:
    """Exact two-sided p: the sum of every table at least as unlikely as this one."""
    r1, c1, n = a + b, a + c, a + b + c + d
    observed = log_hypergeom(a, b, c, d)
    total = 0.0
    for x in range(max(0, c1 - (n - r1)), min(r1, c1) + 1):
        p = log_hypergeom(x, r1 - x, c1 - x, n - r1 - c1 + x)
        if p <= observed + 1e-9:
            total += math.exp(p)
    return min(1.0, total)


def table(measurement: dict) -> list[dict]:
    rows = []
    for code, f in measurement["by_finding_benign"].items():
        a = f["matched_with"]
        b = f["rules_with"] - a
        c = f["matched_without"]
        d = f["rules_without"] - c
        n_with, n_without = a + b, c + d
        if n_with == 0 or n_without == 0:
            # a code no rule carries cannot be tested; saying so beats a division
            rows.append({"code": code, "title": f["title"], "severity": f["severity"],
                         "rules_with": n_with, "matched_with": a, "pct_with": None,
                         "rules_without": n_without, "matched_without": c, "pct_without": None,
                         "risk_ratio": None, "ci_with": None, "ci_without": None,
                         "fisher_p": None, "untestable": True})
            continue
        p_with, p_without = a / n_with, c / n_without
        lo_w, hi_w = wilson(a, n_with)
        lo_o, hi_o = wilson(c, n_without)
        rows.append({
            "code": code,
            "title": f["title"],
            "severity": f["severity"],
            "rules_with": f["rules_with"],
            "matched_with": a,
            "pct_with": round(100 * p_with, 1),
            "rules_without": f["rules_without"],
            "matched_without": c,
            "pct_without": round(100 * p_without, 1),
            "risk_ratio": round(p_with / p_without, 2) if p_without else None,
            "ci_with": [round(100 * lo_w, 1), round(100 * hi_w, 1)],
            "ci_without": [round(100 * lo_o, 1), round(100 * hi_o, 1)],
            "fisher_p": round(fisher_two_sided(a, b, c, d), 4),
        })
    rows.sort(key=lambda r: (-(r["risk_ratio"] or 0), r["code"]))
    return rows


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="does a finding predict a benign match?")
    ap.add_argument("--write", action="store_true", help="write results/predictive-lift.json")
    ap.add_argument("--markdown", action="store_true", help="print the FACTS.md table rows")
    args = ap.parse_args(argv)

    with open(MEASUREMENT, encoding="utf-8") as fh:
        measurement = json.load(fh)
    rows = table(measurement)
    fired = measurement["benign"]["rules_matching_any"]
    rules = measurement["totals"]["rules"]

    print("base rate: %d of %d rules fired on an ordinary file (%.2f%%)"
          % (fired, rules, 100 * fired / rules))
    print("%-6s %-42s %5s %5s %6s %6s %6s %s"
          % ("code", "property", "with", "match", "pct", "pct-", "lift", "fisher p"))
    for r in rows:
        print("%-6s %-42s %5d %5d %6s %6s %5s %s"
              % (r["code"], r["title"][:42], r["rules_with"], r["matched_with"],
                 ("%.1f%%" % r["pct_with"]) if r["pct_with"] is not None else "-",
                 ("%.1f%%" % r["pct_without"]) if r["pct_without"] is not None else "-",
                 ("%.2f" % r["risk_ratio"]) if r["risk_ratio"] is not None else "-",
                 ("%.4f" % r["fisher_p"]) if r["fisher_p"] is not None else "-"))

    if args.markdown:
        for r in rows:
            if r.get("untestable"):
                print("| %s | %s | 0 | - | - | - | - | - |" % (r["code"], r["title"]))
            else:
                print("| %s | %s | %s | %d | %.1f%% | %.1f%% | %.2fx | %s |"
                      % (r["code"], r["title"], "{:,}".format(r["rules_with"]), r["matched_with"],
                         r["pct_with"], r["pct_without"], r["risk_ratio"],
                         "<0.0001" if r["fisher_p"] < 0.0001 else "%.4f" % r["fisher_p"]))

    weak = [r["code"] for r in rows if r["risk_ratio"] is not None and r["risk_ratio"] <= 1.0]
    print("\n%d of %d codes do not predict: %s" % (len(weak), len(rows), ", ".join(weak) or "none"))

    if args.write:
        payload = {
            "generated": measurement["generated"],
            "tool": measurement["tool"],
            "method": "2x2 per finding code against the benign scan; Wilson 95% interval; exact two-sided Fisher",
            "base_rate": {"fired": fired, "rules": rules, "pct": round(100 * fired / rules, 2)},
            "rows": rows,
            "codes_that_do_not_predict": weak,
        }
        with open(OUT, "w", encoding="utf-8") as fh:
            json.dump(payload, fh, indent=1, sort_keys=False)
            fh.write("\n")
        print("wrote results/predictive-lift.json")
    return 0


if __name__ == "__main__":
    sys.exit(main())
