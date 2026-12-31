#!/usr/bin/env python3
"""Fail when CI runs a check that nothing local runs.

The bug this exists for: scripts/check_all.py enumerated guards by filename -
every check_*.py, every render_*.py that answers --check - while the workflows
also ran build_console.py --check, build_docs.py --check, build_coverage.py
--check, build_readme_assets.py --check, build_reports.py --check and
sync_figures.py --check. Six checks CI ran were never enumerated locally, so a
local run printed "all guards pass" and meant twenty-one of twenty-seven. That is
worse than a skip: a skip appears in the output, a check that was never enumerated
does not.

What counts as coverage, and why each rule is here:

* the runner itself runs it - a check_*.py, or a builder the runner names;
* a check_*.py guard runs it with --check, because the runner runs the guards;
* a test runs it with --check, because the runner runs the suite. Loghawk's lane
  found six of ten reported gaps covered exactly this way, every one invisible to
  a scan that only read filenames and globs;
* a script naming its own --check flag in its own argparse is not evidence of
  anything, so a file never counts as evidence for itself.

Anything left is either declared in scripts/check_all.json under
ci_parity_exceptions with a reason, or it fails. A declaration that goes stale -
because the check now runs locally - fails too. And a check that is only ever
invoked with a different flag (`--check-local` is not `--check`) is reported as
UNPROVEN rather than decided either way: the guard asks the lane which it is and
what would settle it, because guessing on the lane's behalf is how a waiver
becomes permanent.

    python3 scripts/check_ci_parity.py            # fail on anything unaccounted
    python3 scripts/check_ci_parity.py --json     # the same, as data
"""

from __future__ import annotations

import argparse
import glob
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import check_all  # noqa: E402  - the runner is the thing being compared

ROOT = check_all.ROOT
CONFIG = os.path.join(ROOT, "scripts", "check_all.json")
EXECUTABLE = ("tests", "scripts")
INVOCATION = re.compile(r"python3?\s+(scripts/([A-Za-z0-9_]+)\.py)([^\n\"']*)")
# Node harnesses count too. Before this, a workflow line `node tests/entry_run.mjs`
# was invisible to this guard, which is how that harness sat in the repository with
# nothing running it while the guard reported full parity.
NODE_INVOCATION = re.compile(r"\bnode\s+(tests/([A-Za-z0-9_-]+)\.mjs)")
NODE_MENTION = re.compile(r"(tests/([A-Za-z0-9_-]+)\.mjs)")
MENTION = re.compile(r"([A-Za-z0-9_]+)\.py\"?\s*,?\s*([^\n]*)")
EXEC_HINT = re.compile(r"subprocess|sys\.executable|Popen|check_output|\"python|'python")
# A file that breaks an artefact on purpose proves a check can fail; it does not
# prove the committed artefact is current. It counts as a mention, not coverage.
SUSPECT = re.compile(r"can_fail|self_test|mutation|break_")


def ci_checks() -> dict:
    """Every check the workflows run, mapped to the workflows that run it."""
    found: dict = {}
    for path in sorted(glob.glob(os.path.join(ROOT, ".github", "workflows", "*.y*ml"))):
        with open(path, encoding="utf-8", errors="replace") as handle:
            for line in handle:
                for match in INVOCATION.finditer(line):
                    name, rest = match.group(2), match.group(3)
                    if "--check" in rest or name.startswith("check_"):
                        found.setdefault(name, set()).add(os.path.basename(path))
                for match in NODE_INVOCATION.finditer(line):
                    found.setdefault(match.group(1), set()).add(os.path.basename(path))
    return {name: sorted(where) for name, where in found.items()}


def local_checks() -> set:
    """Guards the runner executes itself, and the node harnesses it runs."""
    names = {os.path.basename(path)[:-3] for path, _ in check_all.guards()}
    names |= set(runner_harnesses())
    return names


def mentions() -> dict:
    """Which scripts the tests and guards run, with which flag, and where."""
    seen: dict = {}
    for folder in EXECUTABLE:
        base = os.path.join(ROOT, folder)
        if not os.path.isdir(base):
            continue
        for dirpath, _dirs, names in os.walk(base):
            for name in names:
                if not name.endswith(".py") or name.startswith("check_all"):
                    continue
                path = os.path.join(dirpath, name)
                rel = os.path.relpath(path, ROOT)
                if rel == os.path.join("scripts", "check_ci_parity.py"):
                    continue      # its own patterns read as invocations of everything
                try:
                    with open(path, encoding="utf-8", errors="replace") as handle:
                        lines = handle.read().splitlines()
                except OSError:
                    continue
                for number, line in enumerate(lines, 1):
                    # A docstring that says "the same file drives tests/parity.mjs" is a
                    # mention, not an execution: require the line to run node.
                    for match in NODE_INVOCATION.finditer(line):
                        harness = match.group(1)
                        if rel == harness:
                            continue      # a harness is not evidence for itself
                        seen.setdefault(harness, []).append({
                            "where": "%s:%d" % (rel, number),
                            "flags": ["node"],
                            "executes": True,
                            "suspect": bool(SUSPECT.search(rel)),
                        })
                    for match in MENTION.finditer(line):
                        script, rest = match.group(1), match.group(2)
                        if rel == os.path.join("scripts", script + ".py"):
                            continue      # a script is not evidence for itself
                        flags = re.findall(r"--check[A-Za-z-]*", rest)
                        if not flags:
                            continue
                        seen.setdefault(script, []).append({
                            "where": "%s:%d" % (rel, number),
                            "flags": sorted(set(flags)),
                            "executes": bool(EXEC_HINT.search(line)),
                            "suspect": bool(SUSPECT.search(rel)),
                        })
    return seen


def exceptions() -> dict:
    try:
        with open(CONFIG, encoding="utf-8") as handle:
            return json.load(handle).get("ci_parity_exceptions") or {}
    except (OSError, ValueError):
        return {}


def runner_harnesses() -> dict:
    """Node harnesses scripts/check_all.py runs, and where it names each one."""
    found: dict = {}
    runner = os.path.join(ROOT, "scripts", "check_all.py")
    try:
        with open(runner, encoding="utf-8", errors="replace") as handle:
            for number, line in enumerate(handle, 1):
                for match in NODE_MENTION.finditer(line):
                    found.setdefault(match.group(1), "scripts/check_all.py:%d" % number)
    except OSError:
        pass
    return found


def classify(ci: dict, local: set, declared: dict, seen: dict) -> dict:
    covered_by_guard, covered_by_test, unproven = [], [], []
    for name in sorted(ci):
        if name in local or name in declared:
            continue
        if name.endswith(".mjs"):
            uses = [u for u in seen.get(name, []) if not u["suspect"]]
            if any(u["where"].startswith("scripts/") for u in uses):
                covered_by_guard.append(name)
            elif uses:
                covered_by_test.append(name)
            continue
        uses = [u for u in seen.get(name, []) if u["executes"] and not u["suspect"]]
        plain = [u for u in uses if "--check" in u["flags"]]
        if plain:
            where = plain[0]["where"]
            if where.startswith("scripts/"):
                covered_by_guard.append(name)
            else:
                covered_by_test.append(name)
        elif seen.get(name):
            unproven.append(name)
    unaccounted = sorted(name for name in ci
                         if name not in local and name not in declared
                         and name not in covered_by_guard and name not in covered_by_test
                         and name not in unproven)
    return {"covered_by_guard": covered_by_guard, "covered_by_test": covered_by_test,
            "unproven": unproven, "unaccounted": unaccounted}


def main(argv=None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)

    ci = ci_checks()
    # A workflow that invokes the runner covers everything the runner runs: that is the
    # point of one command in CI. The runner is not a guard, so it is removed from the
    # comparison rather than reported as one CI runs and nothing runs locally.
    runs_the_runner = "check_all" in ci
    ci.pop("check_all", None)
    local = local_checks()
    declared = exceptions()
    seen = mentions()
    states = classify(ci, local, declared, seen)

    harnesses = runner_harnesses()
    # A runner invocation covers its own harnesses as well; only a workflow that runs the
    # guards one by one has to name them.
    not_in_ci = [] if runs_the_runner else sorted(name for name in harnesses if name not in ci)

    stale = sorted(name for name in declared
                   if name in local or name in states["covered_by_guard"]
                   or name in states["covered_by_test"])
    thin = sorted(name for name, why in declared.items() if len(str(why).strip()) < 20)

    report = {
        "ci_checks": len(ci),
        "run_by_the_runner": len([n for n in ci if n in local]),
        "covered_by_a_guard": states["covered_by_guard"],
        "covered_by_a_test": states["covered_by_test"],
        "unproven": states["unproven"],
        "declared": sorted(n for n in declared if n not in stale),
        "unaccounted": states["unaccounted"],
        "stale_declarations": stale,
        "declarations_without_a_reason": thin,
        "harnesses_the_runner_runs": sorted(harnesses),
        "harnesses_not_in_ci": not_in_ci,
    }
    if args.json:
        print(json.dumps(report, indent=1))
    else:
        print("CI runs %d check(s); the runner runs %d itself, %d through a guard, %d through a "
              "test; %d declared; %d unproven"
              % (report["ci_checks"], report["run_by_the_runner"],
                 len(report["covered_by_a_guard"]), len(report["covered_by_a_test"]),
                 len(report["declared"]), len(report["unproven"])))
        if runs_the_runner:
            print("CI invokes scripts/check_all.py itself, which runs all %d of the %d guards "
                  "this runner defines" % (len(local), len(local)))
        for name in report["covered_by_a_guard"] + report["covered_by_a_test"]:
            if not name.endswith(".mjs"):
                continue
            print("ok-by-node %s  run from %s" % (name, seen[name][0]["where"]))
        for name in report["covered_by_a_test"]:
            if name.endswith(".mjs"):
                continue
            print("ok-by-test %s  run with --check from %s" % (name, seen[name][0]["where"]))
        for name in states["unproven"]:
            where = seen[name][0]
            print("UNPROVEN %s  invoked at %s with %s, not the --check CI runs; say whether it "
                  "is wired, or waived with the reason and what would settle it"
                  % (name, where["where"], ", ".join(where["flags"])), file=sys.stderr)
        for name in states["unaccounted"]:
            print("UNACCOUNTED %s  run by %s, not by scripts/check_all.py and not declared"
                  % (name, ", ".join(ci[name])), file=sys.stderr)
        for name in stale:
            print("STALE %s  is declared as unable to run locally, but something local runs it now"
                  % name, file=sys.stderr)
        for name in not_in_ci:
            print("NOT-IN-CI %s  the runner runs it (%s) and no workflow does, so a pull "
                  "request can break it and stay green" % (name, harnesses[name]), file=sys.stderr)
        for name in thin:
            print("THIN %s  is declared without a reason; a declaration that does not say what "
                  "is missing is the same as none" % name, file=sys.stderr)
    return 1 if (states["unaccounted"] or states["unproven"] or stale or thin
                 or not_in_ci) else 0


if __name__ == "__main__":
    raise SystemExit(main())
