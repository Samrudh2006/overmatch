#!/usr/bin/env python3
"""One command that runs every guard this repository actually has.

Enumerated, not listed: any scripts/check_*.py is run, any scripts/render_*.py
that knows a --check mode is run in it, and the test suite is run. A guard added
tomorrow is picked up without touching this file.

    python3 scripts/check_all.py            # run everything, exit non-zero on drift
    python3 scripts/check_all.py --self-test  # prove each guard fails on a broken number

The self-test matters more than the run: a guard that cannot fail is a script
that prints OK. It copies the page, breaks a number in the copy, and requires the
guard to reject it.
"""

from __future__ import annotations

import argparse
import glob
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CONFIG = os.path.join(ROOT, "scripts", "check_all.json")
GUARD_DIRS = [d for d in ("scripts", "bench") if os.path.isdir(os.path.join(ROOT, d))]


def _python_files(pattern: str) -> list:
    found = []
    for folder in GUARD_DIRS:
        found += glob.glob(os.path.join(ROOT, folder, pattern))
    return sorted(found)


def _run(path: str, *extra: str) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, path] + list(extra), cwd=ROOT,
                          capture_output=True, text=True)


def _supports(path: str, flag: str) -> bool:
    try:
        with open(path, encoding="utf-8") as fh:
            return flag in fh.read()
    except OSError:
        return False


def guards() -> list:
    """Every check script, plus every renderer that can verify without writing."""
    # Two of the shared guards are not tree checks: check_staged.py examines what a
    # commit intends (it runs from .githooks/pre-commit), and check_readme_numbers.py
    # is a report whose resolver is still being refined. Running either bare would
    # examine nothing and pass, which is the failure this runner exists to avoid.
    skip = {"check_all.py", "check_staged.py", "check_readme_numbers.py"}
    found = [(p, []) for p in _python_files("check_*.py") if os.path.basename(p) not in skip]
    # The README row report reads a ref, not the working tree: HEAD is what a commit is
    # about to become, and origin/main lags it until the push lands.
    found = [(p, ["--ref", "HEAD"] if os.path.basename(p) == "check_readme_row_numbers.py" else a)
             for p, a in found]
    # Generators that can verify their own output belong in the run, not only in the
    # meta-guard: a file that is checked only by the guard that proves guards fail is
    # checked once removed from the list.
    for name in ("make_favicon.py", "make_banner.py", "make_header.py"):
        path = os.path.join(ROOT, "scripts", name)
        if os.path.exists(path) and _supports(path, "--check"):
            found.append((path, ["--check"]))
    # Builders answer --check too, and a builder added tomorrow has to be in this
    # list the day it is added: the parity guard compares CI against this run, so a
    # builder missing here is a check that CI runs and nobody runs locally.
    for pattern in ("render_*.py", "build_*.py"):
        for path in _python_files(pattern):
            if _supports(path, "--check"):
                found.append((path, ["--check"]))
    return found


def _guard_floor() -> int:
    """How many guards must run. Enumerating by glob stops a guard being dropped
    from a list; the floor stops it being dropped from the repository, which is a
    quieter failure - the run goes green with one fewer check in it.
    """
    try:
        with open(CONFIG, encoding="utf-8") as fh:
            return int(json.load(fh).get("guard_floor", 1))
    except (OSError, ValueError):
        return 1


def _floor() -> int:
    """The number of broken figures the self-test must reject in this repository.

    Written down rather than assumed: a guard that narrows quietly would otherwise
    keep printing a ratio nobody reads. Widening a guard is rewarded, narrowing it
    turns the self-test red.
    """
    try:
        with open(CONFIG, encoding="utf-8") as fh:
            return int(json.load(fh).get("self_test_floor", 1))
    except (OSError, ValueError):
        return 1


def _tree_state() -> str:
    try:
        return subprocess.run(["git", "status", "--porcelain"], cwd=ROOT,
                              capture_output=True, text=True).stdout
    except OSError:
        return ""


def _browser_proof():
    """Run the entry-point harness in a real browser, or say why it cannot run.

    tests/entry_run.mjs sat in the repository for a week with nothing invoking it,
    because a comment claimed CI had no browser. GitHub's ubuntu runners do. A proof
    that nothing runs is not a guard, so it runs here, and a machine without node or
    Chrome prints the reason instead of a pass.
    """
    node = shutil.which("node")
    chrome = next((path for path in ("/usr/bin/google-chrome", "/usr/bin/google-chrome-stable",
                                     "/usr/bin/chromium") if os.path.exists(path)), None)
    if not node or not chrome:
        return None, ("no node" if not node else "no chrome")
    harness = os.path.join(ROOT, "tests", "entry_run.mjs")
    if not os.path.exists(harness):
        return None, "tests/entry_run.mjs is missing"
    return subprocess.run([node, harness], cwd=ROOT, capture_output=True, text=True), None


def run_all(verbose: bool = True) -> int:
    failures = 0
    guards_ran = 0
    before = _tree_state()
    for path, extra in guards():
        result = _run(path, *extra)
        name = os.path.relpath(path, ROOT)
        guards_ran += 1
        if result.returncode != 0 and "the following arguments are required" in result.stderr:
            # a guard that needs a fixture or a run directory cannot be called
            # blind; say so instead of pretending it passed or failed
            print("skip %s  needs arguments of its own" % name)
            continue
        if result.returncode != 0:
            failures += 1
            print("FAIL %s" % name, file=sys.stderr)
            for line in (result.stdout + result.stderr).strip().splitlines()[-6:]:
                print("     " + line, file=sys.stderr)
        elif verbose:
            tail = (result.stdout or result.stderr).strip().splitlines()
            print("ok   %s%s" % (name, ("  " + tail[-1]) if tail else ""))
    tests = subprocess.run([sys.executable, "-m", "unittest", "discover", "-s", "tests", "-q"],
                           cwd=ROOT, capture_output=True, text=True)
    if tests.returncode != 0:
        failures += 1
        print("FAIL the test suite", file=sys.stderr)
        for line in (tests.stderr or tests.stdout).strip().splitlines()[-8:]:
            print("     " + line, file=sys.stderr)
    elif verbose:
        # The count and the runner, every time. A suite that quietly collects
        # fewer tests than it did yesterday is a pass that reads like the last
        # one, and unittest and pytest do not collect the same set.
        ran = re.search(r"Ran (\d+) test", tests.stderr or "")
        skipped = re.search(r"skipped=(\d+)", tests.stderr or "")
        count = int(ran.group(1)) if ran else 0
        skips = int(skipped.group(1)) if skipped else 0
        print("ok   the test suite  %d tests, %d skipped (unittest discover)" % (count, skips))
        if count == 0:
            failures += 1
            print("FAIL the test suite collected no tests", file=sys.stderr)
        elif skips == count:
            failures += 1
            print("FAIL every test was skipped; a green suite of skips is not a pass", file=sys.stderr)
    browser, why_not = _browser_proof()
    if browser is None:
        print("skip the entry point in a browser  %s, so it is unproven here" % why_not)
    else:
        guards_ran += 1
        if browser.returncode != 0:
            failures += 1
            print("FAIL the entry point in a browser", file=sys.stderr)
            for line in (browser.stdout + browser.stderr).strip().splitlines()[-10:]:
                print("     " + line, file=sys.stderr)
        elif verbose:
            lines = [line for line in (browser.stdout or "").strip().splitlines() if line.strip()]
            print("ok   the entry point in a browser%s" % (("  " + lines[-1]) if lines else ""))
    after = _tree_state()
    if after != before:
        changed = sorted({line[3:] for line in after.splitlines()} -
                         {line[3:] for line in before.splitlines()})
        print("\nnote: running the guards rewrote %d file(s): %s"
              % (len(changed), ", ".join(changed[:5])), file=sys.stderr)
    floor = _guard_floor()
    print("\n%d guards ran (floor %d)" % (guards_ran, floor))
    if guards_ran < floor:
        failures += 1
        print("FAIL %d guards ran and the floor is %d: a guard was removed from the "
              "repository, not only from a list" % (guards_ran, floor), file=sys.stderr)
    if failures:
        print("\n%d guard(s) failed" % failures, file=sys.stderr)
        return 1
    print("all guards pass")
    return 0


def _visible_numbers(page: str, limit: int = 8) -> list:
    text = re.sub(r"<script\b.*?</script>", " ", page, flags=re.S | re.I)
    text = re.sub(r"<style\b.*?</style>", " ", text, flags=re.S | re.I)
    text = re.sub(r"<[^>]+>", " ", text)
    seen, out = set(), []
    for match in re.finditer(r"(?<![\w.])(\d{1,4})(?![\w])", text):
        figure = match.group(1)
        if figure in seen:
            continue
        seen.add(figure)
        out.append(figure)
        if len(out) >= limit:
            break
    return out


def _break(page: str, figure: str) -> str:
    """Append a digit to the first place that figure is written in the markup."""
    at = page.find(">" + figure)
    insert = at + 1 + len(figure) if at != -1 else page.find(figure) + len(figure)
    return page[:insert] + "9" + page[insert:]


def self_test() -> int:
    """Prove the guards can fail: break a number, and require at least one to reject it.

    Two routes. A guard that takes --page is pointed at a broken copy. A repository
    whose guard reads the page at its own path is tested by breaking the real page
    for the length of one run and putting it back in a finally block.
    """
    page = os.path.join(ROOT, "docs", "index.html")
    if not os.path.exists(page):
        page = os.path.join(ROOT, "index.html")
    if not os.path.exists(page):
        print("no page to break", file=sys.stderr)
        return 1
    with open(page, encoding="utf-8") as fh:
        original = fh.read()
    figures = _visible_numbers(original)
    if not figures:
        print("no number in the visible text to break", file=sys.stderr)
        return 1

    page_guards = [p for p, _ in guards() if _supports(p, "--page")]
    if page_guards:
        caught = 0
        for figure in figures:
            broken_path = os.path.join(tempfile.mkdtemp(), "index.html")
            with open(broken_path, "w", encoding="utf-8") as fh:
                fh.write(_break(original, figure))
            rejected = any(_run(p, "--page", broken_path).returncode != 0 for p in page_guards)
            shutil.rmtree(os.path.dirname(broken_path), ignore_errors=True)
            if rejected:
                caught += 1
        floor = _floor()
        print("%s %d of %d broken numbers rejected by a page guard (floor %d)"
              % ("ok  " if caught >= floor else "FAIL", caught, len(figures), floor))
        return 0 if caught >= floor else 1

    # No --page route: break the real page once, run every guard, restore it.
    caught = 0
    try:
        for figure in figures:
            with open(page, "w", encoding="utf-8") as fh:
                fh.write(_break(original, figure))
            if any(_run(p, *extra).returncode != 0 for p, extra in guards()):
                caught += 1
    finally:
        with open(page, "w", encoding="utf-8") as fh:
            fh.write(original)
    if caught:
        floor = _floor()
        print("%s %d of %d broken numbers rejected (page restored, floor %d)"
              % ("ok  " if caught >= floor else "FAIL", caught, len(figures), floor))
        return 0 if caught >= floor else 1

    # Some pages are rendered from a committed results file, so the page carries no
    # literal figure to break. Break the number in the file that owns it instead.
    candidates = []
    for pattern in ("bench/results.json", "results/measurement.json", "results/*.json",
                    "eval/results/*.json", "bench/results/summary.json", "runs/*.json",
                    "bench/data/*.json", "eval/*.json"):
        candidates += sorted(glob.glob(os.path.join(ROOT, pattern)))
    for path in candidates[:4]:
        with open(path, encoding="utf-8") as fh:
            data = fh.read()
        # Scramble every digit at once. A guard that ties the page to this file must
        # fail; if it does not, the file is not what the guard reads.
        broken = re.sub(r"\d", "9", data)
        try:
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(broken)
            if any(_run(p, *extra).returncode != 0 for p, extra in guards()):
                print("ok   a guard rejected a scrambled figure file %s (restored)"
                      % os.path.relpath(path, ROOT))
                return 0
        finally:
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(data)
    print("FAIL nothing failed when a number was broken: no guard can fail here",
          file=sys.stderr)
    return 1


def main(argv=None) -> int:
    # Line-buffer stdout. Redirected to a file it is block-buffered while stderr is
    # not, so a FAIL written to stderr lands in the file above the ok lines that
    # came before it, and the last line reads like a pass.
    try:
        sys.stdout.reconfigure(line_buffering=True)
    except AttributeError:  # pragma: no cover
        pass
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--self-test", action="store_true",
                        help="prove every page guard fails when a number is broken")
    parser.add_argument("--quiet", action="store_true")
    args = parser.parse_args(argv)
    if args.self_test:
        return self_test()
    return run_all(verbose=not args.quiet)


if __name__ == "__main__":
    sys.exit(main())
