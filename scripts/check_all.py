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


def _run(path: str, *extra: str, cwd: str | None = None) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, path] + list(extra), cwd=cwd or ROOT,
                          capture_output=True, text=True)


def _scratch_tree(prefix: str) -> str:
    """A copy of the tree for a probe to write in, so the checkout is never written.

    A probe that breaks the real page and restores it in a finally survives an exception
    and not a kill: SIGKILL between the two leaves a broken number in the tree, and the
    next run reads it. Measured here at 40ms, index.html left modified. A copy has no
    restore to get wrong and no window to lose.
    """
    tree = tempfile.mkdtemp(prefix=prefix)
    shutil.copytree(ROOT, tree, dirs_exist_ok=True, symlinks=True)
    return tree


def _in_tree(tree: str, path: str) -> str:
    """The same file inside a scratch copy of the tree."""
    return os.path.join(tree, os.path.relpath(path, ROOT))


def _supports(path: str, flag: str) -> bool:
    try:
        with open(path, encoding="utf-8") as fh:
            return flag in fh.read()
    except OSError:
        return False


# A check script on disk that runs in no path looks like coverage because the file exists.
# Each name here says where it does run instead; check_guard_register.py fails on a guard in
# neither this map nor the run, and on a name here that is not a guard at all.
SKIP = {
    "check_all.py": {
        "reason": "the runner itself; a runner cannot run itself",
        "runs_by": "every other guard in this file runs from it, and CI runs it directly",
        "owner": "this lane",
    },
    "check_staged.py": {
        "reason": "it reads what a commit intends, and there is no intent until a commit exists",
        "runs_by": ".githooks/pre-commit and commit.py; check_worktree_matches_index.py covers "
                   "the half that runs without a commit",
        "owner": "this lane",
    },
}


def guards() -> list:
    """Every check script, plus every renderer that can verify without writing."""
    # Two of the shared guards are not tree checks: check_staged.py examines what a
    # commit intends (it runs from .githooks/pre-commit), and check_readme_numbers.py
    # is a report whose resolver is still being refined. Running either bare would
    # examine nothing and pass, which is the failure this runner exists to avoid.
    skip = set(SKIP)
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


CHROME_PROFILE_PREFIX = "instinct-chrome-"


def sweep_chrome_groups(verbose=True):
    """Kill browser process groups a hard-killed harness left behind.

    A harness reaps its own browser group on every path it can see, including an
    exception. SIGKILL to the harness runs no code at all, so the browser survives as an
    orphaned group; this finds those by the profile directory in their command line and
    kills the group.
    """
    try:
        listing = subprocess.run(["ps", "-eo", "pgid=,args="], capture_output=True,
                                 text=True).stdout
    except OSError:
        return 0
    groups = set()
    for line in listing.splitlines():
        if CHROME_PROFILE_PREFIX not in line:
            continue
        parts = line.split(None, 1)
        if parts:
            groups.add(parts[0])
    killed = 0
    for group in groups:
        try:
            os.killpg(int(group), 9)
            killed += 1
        except (OSError, ValueError):
            continue
    if killed and verbose:
        print("swept %d browser group(s) left behind by an earlier run" % killed)
    return killed


def _node_harnesses():
    """The node harnesses the runner executes, and why it cannot if it cannot.

    tests/parity.mjs is the browser build pinned to the same expected answers as the
    Python one; tests/entry_run.mjs drives a real browser to prove "use now" lands on a
    run. Both used to live outside this runner: entry_run.mjs because a comment claimed
    CI had no browser, and parity.mjs because CI ran it and nothing local did. A check
    that only one side runs is a check that goes stale on the other.
    """
    node = shutil.which("node")
    if not node:
        return None, "no node"
    harnesses = [(os.path.join(ROOT, "tests", "parity.mjs"), False),
                 (os.path.join(ROOT, "tests", "entry_run.mjs"), True)]
    missing = [path for path, _ in harnesses if not os.path.exists(path)]
    if missing:
        return None, "missing " + ", ".join(os.path.relpath(p, ROOT) for p in missing)
    if any(needs_chrome for _, needs_chrome in harnesses):
        chrome = next((path for path in ("/usr/bin/google-chrome", "/usr/bin/google-chrome-stable",
                                         "/usr/bin/chromium") if os.path.exists(path)), None)
        if not chrome:
            return None, "no chrome"
    return (node, harnesses), None


def _ci_exclusions() -> dict:
    """The guards this repository's CI profile leaves out, each with its reason and route.

    CI ran seven checks in two jobs while the runner defined thirty. The gap is not a
    missing step; it is that nobody could say which guards CI covered, because the
    workflow listed them by hand. The profile makes the answer one number: the runner runs
    everything except what is named here, and every name has to say why it cannot run in
    the build and what runs it instead.
    """
    try:
        with open(CONFIG, encoding="utf-8") as handle:
            return json.load(handle).get("ci_exclusions") or {}
    except (OSError, ValueError):
        return {}


def _check_exclusions(excluded: dict) -> list:
    """Every exclusion must name a guard that exists, a reason, and a route."""
    known = {os.path.basename(path)[:-3] for path, _ in guards()}
    problems = []
    for name, why in sorted(excluded.items()):
        if name not in known:
            problems.append("the ci profile excludes %r, which is not a guard here" % name)
            continue
        if not isinstance(why, dict):
            problems.append("%s: an exclusion has to be an object with why and runs_by" % name)
            continue
        if len(str(why.get("why", "")).strip()) < 20:
            problems.append("%s: the exclusion does not say why it cannot run in the build" % name)
        if len(str(why.get("runs_by", "")).strip()) < 10:
            problems.append("%s: the exclusion does not name what runs it instead" % name)
    return problems


def run_all(verbose: bool = True, profile: str | None = None) -> int:
    failures = 0
    cannot_decide = 0
    guards_ran = 0
    excluded = {}
    if profile == "ci":
        excluded = _ci_exclusions()
        problems = _check_exclusions(excluded)
        for problem in problems:
            print("FAIL ci profile: " + problem, file=sys.stderr)
        failures += len(problems)
    before = _tree_state()
    for path, extra in guards():
        name = os.path.basename(path)[:-3]
        if name in excluded:
            why = excluded[name] if isinstance(excluded[name], dict) else {}
            print("skip %s  excluded from the ci profile: %s; runs by %s"
                  % (os.path.relpath(path, ROOT), why.get("why", "no reason given"),
                     why.get("runs_by", "nothing named")))
            continue
        result = _run(path, *extra)
        name = os.path.relpath(path, ROOT)
        guards_ran += 1
        if result.returncode != 0 and "the following arguments are required" in result.stderr:
            # a guard that needs a fixture or a run directory cannot be called
            # blind; say so instead of pretending it passed or failed
            print("skip %s  needs arguments of its own" % name)
            continue
        if result.returncode == 3:
            # cannot decide: the question could not be asked or answered. Not a pass, and not
            # the same fault as a wrong answer - the reader has to be able to tell them apart.
            cannot_decide += 1
            print("CANNOT DECIDE %s" % name, file=sys.stderr)
            for line in (result.stdout + result.stderr).strip().splitlines()[-4:]:
                print("     " + line, file=sys.stderr)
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
    node_harnesses, why_not = _node_harnesses()
    if node_harnesses is None:
        print("skip the node harnesses  %s, so they are unproven here" % why_not)
    else:
        node, harnesses = node_harnesses
        for path, _needs_chrome in harnesses:
            name = os.path.relpath(path, ROOT)
            run = subprocess.run([node, path], cwd=ROOT, capture_output=True, text=True)
            guards_ran += 1
            if run.returncode != 0:
                failures += 1
                print("FAIL %s" % name, file=sys.stderr)
                for line in (run.stdout + run.stderr).strip().splitlines()[-10:]:
                    print("     " + line, file=sys.stderr)
            elif verbose:
                lines = [line for line in (run.stdout or "").strip().splitlines() if line.strip()]
                print("ok   %s%s" % (name, ("  " + lines[-1]) if lines else ""))
            sweep_chrome_groups()
    after = _tree_state()
    if after != before:
        changed = sorted({line[3:] for line in after.splitlines()} -
                         {line[3:] for line in before.splitlines()})
        print("\nnote: running the guards rewrote %d file(s): %s"
              % (len(changed), ", ".join(changed[:5])), file=sys.stderr)
    floor = _guard_floor()
    if profile == "ci":
        print("\n%d guards ran, %d excluded by the ci profile (floor %d)"
              % (guards_ran, len(excluded), floor))
    else:
        print("\n%d guards ran (floor %d)" % (guards_ran, floor))
    if guards_ran < floor:
        failures += 1
        print("FAIL %d guards ran and the floor is %d: a guard was removed from the "
              "repository, not only from a list" % (guards_ran, floor), file=sys.stderr)
    # An aggregate inherits the codes of what it aggregates. Flattening "cannot decide" into
    # "failed" makes a full local gate red for the minute after every push, and a gate that is
    # red for a known reason on every push teaches people to ignore red. So:
    #   1 - something is wrong, and it is named; a known fault outranks an unknown
    #   3 - nothing failed, but something could not be decided
    #   0 - every check decided and agreed
    if failures:
        print("\n%d guard(s) failed" % failures, file=sys.stderr)
        if cannot_decide:
            print("%d guard(s) could not decide as well" % cannot_decide, file=sys.stderr)
        return 1
    if cannot_decide:
        print("\n%d guard(s) could not decide: their subject was absent, not wrong. This is "
              "not a pass - it is a question that was not answered." % cannot_decide,
              file=sys.stderr)
        return 3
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

    Two routes. A guard that takes --page is pointed at a broken copy. Otherwise the page
    is broken inside a scratch copy of the whole tree and every guard is run against that
    copy, because a probe that writes this checkout has to survive a kill to be safe, and
    a copy is the only version of that with nothing to survive.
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
            # atomic-io-exempt: a broken copy in a temp dir, the subject of a probe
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

    # A failure below proves the planted number caused it only if nothing else was wrong with
    # the tree: a dirty checkout fails check_worktree_matches_index.py for its own reason, so
    # "caught" would be satisfied by dirt rather than by the mutation - a case that cannot fail,
    # one level up. Dirty is a question, not a verdict.
    if _tree_state().strip():
        print("CANNOT DECIDE: this checkout differs from HEAD, so a guard failing here could be "
              "the checkout rather than the planted number", file=sys.stderr)
        return 3

    # No --page route: break the page in a copy of the tree and run every guard against
    # that copy. Nothing in this checkout is opened for writing.
    tree = _scratch_tree("self-test-page-")
    try:
        page_copy = _in_tree(tree, page)
        caught = 0
        for figure in figures:
            # atomic-io-exempt: a page inside a scratch copy of the tree, never this checkout
            with open(page_copy, "w", encoding="utf-8") as fh:
                fh.write(_break(original, figure))
            if any(_run(_in_tree(tree, p), *extra, cwd=tree).returncode != 0
                   for p, extra in guards()):
                caught += 1
    finally:
        shutil.rmtree(tree, ignore_errors=True)
    if caught:
        floor = _floor()
        print("%s %d of %d broken numbers rejected (in a scratch copy of the tree, "
              "this checkout not written, floor %d)"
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
        tree = _scratch_tree("self-test-file-")
        try:
            # atomic-io-exempt: the file inside a scratch copy of the tree, never this checkout
            with open(_in_tree(tree, path), "w", encoding="utf-8") as fh:
                fh.write(broken)
            if any(_run(_in_tree(tree, p), *extra, cwd=tree).returncode != 0
                   for p, extra in guards()):
                print("ok   a guard rejected a scrambled figure file %s (in a scratch copy of "
                      "the tree)" % os.path.relpath(path, ROOT))
                return 0
        finally:
            shutil.rmtree(tree, ignore_errors=True)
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
    parser.add_argument("--profile", choices=["ci"], default=None,
                        help="run the profile CI uses: every guard except the declared ones")
    args = parser.parse_args(argv)
    if args.self_test:
        return self_test()
    return run_all(verbose=not args.quiet, profile=args.profile)


if __name__ == "__main__":
    sys.exit(main())
