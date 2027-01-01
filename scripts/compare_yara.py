#!/usr/bin/env python3
"""Compare overmatch against YARA's own compiler, on the same rules, in two columns.

overmatch's page claims it reads rules the way a reviewer does and flags what makes a rule
fire too easily. YARA itself already has two opinions about a rule: whether it compiles
(`yarac`), and whether a string "may slow down scanning" (a compile-time warning). This runs
both on the same corpus and records where they agree, where overmatch is alone, and where
YARA is alone - because a linter that only reports its own findings is a brochure.

    python3 scripts/compare_yara.py corpus/yara-rules corpus/signature-base/yara
    python3 scripts/compare_yara.py --yara /tmp/yara-4.5.4/yara --yarac /tmp/yara-4.5.4/yarac ...

Writes results/comparison.json.
"""
import argparse, glob, json, os, re, subprocess, sys, tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import atomic_io  # noqa: E402  - one writer for the files a reader can see

import yara

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = os.path.join(ROOT, "results", "comparison.json")
CACHE = os.path.join(ROOT, "results", "comparison-cache.json")

WARN_RULE = re.compile(r'rule "([^"]+)"')
SLOW = re.compile(r"may slow down scanning", re.I)


def rule_files(roots):
    files = []
    for root in roots:
        files.extend(sorted(glob.glob(os.path.join(root, "**", "*.yar"), recursive=True)))
        files.extend(sorted(glob.glob(os.path.join(root, "**", "*.yara"), recursive=True)))
    return sorted(set(files))


RULE_LINE = re.compile(r"^\s*(?:private\s+|global\s+)*rule\s+([A-Za-z_][A-Za-z0-9_]*)", re.M)


_rule_lines = {}


def rule_at(path, line_no):
    """The rule a warning's line belongs to: the last rule declared at or before it.
    Parsed once per file: a file with a hundred warnings should be read once, not a hundred
    times, or the comparison takes longer than the scan it describes."""
    if path not in _rule_lines:
        try:
            src = open(path, encoding="utf-8", errors="replace").read()
        except OSError:
            _rule_lines[path] = []
            return ""
        _rule_lines[path] = [(src.count("\n", 0, m.start()) + 1, m.group(1))
                             for m in RULE_LINE.finditer(src)]
    best = ""
    for line, name in _rule_lines[path]:
        if line <= line_no:
            best = name
        else:
            break
    return best


def compile_with_yara_python(path):
    """What the shipped install gives you: does it compile, and what does it warn about.
    This is the baseline a reader can reproduce with `pip install yara-python`."""
    try:
        rules = yara.compile(filepath=path)
    except yara.SyntaxError as exc:
        return False, str(exc)[:200], [], []
    slow, other = [], []
    for w in getattr(rules, "warnings", None) or []:
        m = re.match(r"^(.*?)\((\d+)\): (.*)$", w)
        line_no = int(m.group(2)) if m else 0
        name = rule_at(path, line_no) if m else ""
        text = m.group(3) if m else w
        if SLOW.search(text):
            slow.append(name)
        else:
            other.append({"rule": name, "warning": text[:160]})
    return True, "", sorted(set(n for n in slow if n)), other





def overmatch(roots, tmpdir):
    r = subprocess.run([sys.executable, os.path.join(ROOT, "overmatch.py")] + roots + ["--json"],
                       capture_output=True, text=True)
    if r.returncode not in (0, 1):
        raise SystemExit("overmatch failed: " + (r.stderr or "")[:400])
    return json.loads(r.stdout)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("roots", nargs="+")
    args = ap.parse_args()

    files = rule_files(args.roots)
    print("%d rule files" % len(files), file=sys.stderr)
    cache = json.load(open(CACHE)) if os.path.exists(CACHE) else {}
    with tempfile.TemporaryDirectory() as tmpdir:
        dummy = os.path.join(tmpdir, "dummy.txt")
        # atomic-io-exempt: a temporary directory made by tempfile and removed after the run
        open(dummy, "w").write("overmatch comparison corpus\n")
        compile_state, slow_by_file, other_warnings = {}, {}, []
        for i, path in enumerate(files):
            if path in cache:
                c = cache[path]
                compile_state[path] = {"compiles": c["compiles"], "error": c["error"]}
                if c["slow"]:
                    slow_by_file[path] = c["slow"]
                other_warnings.extend(dict(w, file=path) for w in c["other"])
                continue
            ok, err, slow, other = compile_with_yara_python(path)
            cache[path] = {"compiles": ok, "error": err, "slow": slow, "other": other}
            compile_state[path] = {"compiles": ok, "error": err}
            if slow:
                slow_by_file[path] = slow
            other_warnings.extend(dict(w, file=path) for w in other)
            if (i + 1) % 100 == 0:
                atomic_io.write_text(CACHE, json.dumps(cache))
                print("  %d/%d" % (i + 1, len(files)), file=sys.stderr)
        atomic_io.write_text(CACHE, json.dumps(cache))
        lint = overmatch(args.roots, tmpdir)

    # overmatch's output shape: keep this tolerant, it is the repo's own tool.
    rules = lint.get("rules") or []
    flagged = {r["rule"]: r for r in rules if (r.get("score") or 0) >= 20}
    codes_by_rule, file_of = {}, {}
    for r in rules:
        codes_by_rule[r["rule"]] = {f["id"] for f in r.get("findings", [])}
        file_of[r["rule"]] = r.get("file", "")

    literal_codes = {"OM101", "OM105", "OM106", "OM107"}
    slow_rules = {n for names in slow_by_file.values() for n in names}
    both = sorted(slow_rules & set(flagged))
    yara_only = sorted(slow_rules - set(flagged))
    overmatch_only = sorted(n for n, codes in codes_by_rule.items()
                            if codes & literal_codes and n not in slow_rules)
    invalid = {p: v for p, v in compile_state.items() if not v["compiles"]}
    invalid_flagged = sorted(r for r in flagged if file_of.get(r) in invalid)
    invalid_files_flagged = sorted({file_of[r] for r in flagged if file_of.get(r) in invalid})

    doc = {
        "corpora": args.roots,
        "rule_files": len(files),
        "yara_version": "yara-python %s" % yara.__version__,
        "compile": {
            "files_compiled": sum(1 for v in compile_state.values() if v["compiles"]),
            "files_invalid": len(invalid),
            "invalid_files": sorted(os.path.relpath(p) for p in invalid),
            "invalid_files_overmatch_flags_any_rule_in": len(invalid_files_flagged),
            "invalid_files_overmatch_is_silent_about": len(invalid) - len(invalid_files_flagged),
        },
        "slow_string_warnings": {
            "rules_yara_warns_about": len(slow_rules),
            "rules_overmatch_also_flags": len(both),
            "rules_only_yara_warns_about": len(yara_only),
            "rules_only_overmatch_flags_on_a_literal": len(overmatch_only),
            "examples_only_yara": yara_only[:10],
            "examples_only_overmatch": overmatch_only[:10],
        },
        "overmatch": {
            "rules_flagged": len(flagged),
            "flagged_in_files_that_compile": sum(1 for r in flagged if compile_state.get(file_of.get(r), {}).get("compiles")),
            "codes": sorted({c for codes in codes_by_rule.values() for c in codes}),
        },
        "other_warnings": other_warnings[:50],
        "other_warning_count": len(other_warnings),
    }
    atomic_io.write_text(OUT, json.dumps(doc, indent=1, sort_keys=True))
    print(json.dumps(doc["compile"], indent=1))
    print(json.dumps(doc["slow_string_warnings"], indent=1)[:900])
    print(json.dumps(doc["overmatch"], indent=1))
    print("wrote " + OUT)


if __name__ == "__main__":
    main()
