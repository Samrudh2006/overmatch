#!/usr/bin/env python3
"""Prove the guards can fail: break one number in each artefact, require its check to reject it.

A guard that passes on everything is a script that prints OK. Every check in this
repository exists to notice drift between a generated artefact and the thing that owns
it, and nothing so far tested that the noticing works. This does: for each artefact,
change one figure on disk, run the check that owns it, require a non-zero exit, then put
the file back and verify by hash that the restore is exact.

The mutation lands on disk in a scratch copy of the whole tree, never in this checkout. A
check that rebuilds the artefact in memory and validates that - instead of reading the
committed file - passes on a broken copy and is the hole this guard exists to find, so the
broken artefact has to be a real file the check really reads. A copy of the tree gives both:
the check runs against a file on disk whose figure has changed, and the tree under
measurement is never opened for writing, so there is no restore to get wrong and no window
where a kill leaves a broken number behind for the next run to read.

Usage:
    python3 scripts/check_guards_can_fail.py
    python3 scripts/check_guards_can_fail.py --list
"""

from __future__ import annotations

import argparse
import hashlib
import importlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PY = sys.executable


class MutationNotFound(Exception):
    pass


def _bump_digits(text: str, pattern: str, group: int = 1, delta: int = 1, commas: bool = False):
    """Add delta to the number captured by `pattern`, keeping the rest of the file."""
    match = re.search(pattern, text)
    if not match:
        raise MutationNotFound(pattern)
    raw = match.group(group)
    value = int(raw.replace(",", "")) + delta
    new = "{:,}".format(value) if commas else str(value)
    start, end = match.span(group)
    return text[:start] + new + text[end:], "%s -> %s" % (raw, new)


def bump_comma_number(text: str):
    """The headline figure in the measured strip: the first cell's <b> number."""
    return _bump_digits(text, r"<div><b>(\d{1,3}(?:,\d{3})+)<small>", 1, 1, True)



def _flip_hex(text: str, pattern: str):
    """Change one hex character of a hash: a hash is not a number, so it is not bumped."""
    match = re.search(pattern, text)
    if not match:
        raise MutationNotFound(pattern)
    start, end = match.span(2)
    old = text[start:end]
    new = "0" if old != "0" else "1"
    return text[:start] + new + text[end:], "%s -> %s" % (old, new)

def bump(pattern: str, group: int = 1):
    return lambda text: _bump_digits(text, pattern, group)


def flip_stamp(text: str):
    """Change one character of an asset stamp: the page then points at bytes it does not have."""
    match = re.search(r"(app\.js\?v=)([0-9a-f]{8})", text)
    if not match:
        raise MutationNotFound("app.js?v=")
    stamp = match.group(2)
    new = ("1" if stamp[0] != "1" else "2") + stamp[1:]
    start, end = match.span(2)
    return text[:start] + new + text[end:], "stamp %s -> %s" % (stamp, new)


def bump_date(text: str):
    """Change the day of a stage run date in the measurement."""
    match = re.search(r'"run": "(\d{4})-(\d{2})-(\d{2})', text)
    if not match:
        raise MutationNotFound('"run": date')
    day = int(match.group(3))
    new_day = "%02d" % (day - 1 if day > 1 else day + 1)
    start, end = match.span(3)
    return text[:start] + new_day + text[end:], "day %s -> %s" % (match.group(3), new_day)


def rename_listed_page(text: str):
    """List a page under a name that is not there: the sitemap then points at nothing."""
    match = re.search(r"<loc>([^<]*?)(console\.html)</loc>", text)
    if not match:
        raise MutationNotFound("console.html in the sitemap")
    start, end = match.span(2)
    return text[:start] + "console2.html" + text[end:], "console.html -> console2.html"


# (label, file, mutation, the command that must reject it)
CASES = [
    # The index holding a blob that is not the bytes on disk: the fault the worktree guard exists
    # for. It used to skip whatever git status reported, which is exactly this path.
    ("scripts/check_worktree_matches_index.py: an index blob that is not the bytes on disk",
     "README.md", "index_stale", [PY, "scripts/check_worktree_matches_index.py"], False,
     ("drift:",)),
    ("index.html: the corpus rule count in the strip", "index.html", bump_comma_number,
     [PY, "scripts/check_page.py"]),
    ("index.html: the date under the strip", "index.html", bump(r"Scan run (\d{1,2}) "),
     [PY, "scripts/check_page.py"]),
    ("index.html: an asset stamp", "index.html", flip_stamp,
     [PY, "scripts/check_asset_stamps.py"]),
    ("README.md: the parity size", "README.md", bump(r"reports (\d+) fixtures"),
     [PY, "scripts/check_page.py"]),
    ("FACTS.md: the attribution table", "FACTS.md", bump(r"\| Rules attributed to a string \| (\d+) \|"),
     [PY, "scripts/check_page.py"]),
    ("results/benign-strings.json: rules attributed", "results/benign-strings.json",
     bump(r'"rules_attributed": (\d+)'), [PY, "scripts/check_page.py"]),
    ("results/measurement.json: rules flagged", "results/measurement.json",
     bump(r'"flagged": (\d+)'), [PY, "scripts/check_page.py"]),
    ("results/measurement.json: a stage run date", "results/measurement.json", bump_date,
     [PY, "scripts/check_page.py"]),
    ("tests/expected.json: a pinned score", "tests/expected.json",
     bump(r'("Constants",\s*)(\d+)', 2), ["node", "tests/parity.mjs"]),
    ("results/figures.json: a published figure", "results/figures.json",
     bump(r'("value": "18,)(\d{3})"', 2), [PY, "scripts/render_figures.py", "--check"]),
    ("slice/rules.json: a published score", "slice/rules.json",
     bump(r'("published":\s*\{\s*"score":\s*)(\d+)', 2), [PY, "scripts/check_slice.py"]),
    ("sitemap.xml: a listed page", "sitemap.xml", rename_listed_page,
     [PY, "scripts/check_sitemap.py"]),
    ("favicon.svg: the colour it generates", "favicon.svg",
     lambda text: (text.replace('#ff5c26', '#ff5c27', 1), "fill #ff5c26 -> #ff5c27")
     if '#ff5c26' in text else (_ for _ in ()).throw(MutationNotFound('fill')),
     [PY, "scripts/make_favicon.py", "--check"]),
    ("docs/img/overmatch-header.svg: a drawn figure", "docs/img/overmatch-header.svg",
     lambda text: (text.replace(">10,121<", ">10,122<", 1), "10,121 -> 10,122")
     if ">10,121<" in text else (_ for _ in ()).throw(MutationNotFound("10,121")),
     [PY, "scripts/check_header_svg.py"]),
    ("index.html: the use-now control's entry parameter", "index.html",
     lambda text: (text.replace('href="./console.html?run=1"', 'href="./console.html"', 1),
                   "the first use-now link loses ?run=1")
     if 'href="./console.html?run=1"' in text else (_ for _ in ()).throw(MutationNotFound("run=1")),
     [PY, "scripts/check_entry_points.py"]),
    ("build.json: the page hash", "build.json",
     lambda text: _flip_hex(text, r'("page_hash": ")([0-9a-f])'), [PY, "scripts/check_build.py"]),
    ("results/cli-run.txt: a printed number", "results/cli-run.txt",
     bump(r'(\b\d{2})(/100)'), [PY, "scripts/check_cli_transcript.py"]),
    # The guard reads README.md at a git ref, so this mutation has to be committed to be seen.
    # 71 -> 7 is the shape that slipped through: a one-digit figure was dropped before the
    # comparison, so a row stating 7 where the file says 71 was accepted ("6 number(s)
    # checked") while the same row stating 77 was caught ("7 number(s) checked").
    ("README.md: a one-digit figure in a sourced row", "README.md",
     lambda text: (re.sub(r"(\| Rule files that fail to compile \| )[\d,]+( \|)", r"\g<1>7\g<2>",
                          text, count=1), "71 -> 7")
     if "| Rule files that fail to compile |" in text
     else (_ for _ in ()).throw(MutationNotFound("the row")),
     [PY, "scripts/check_readme_row_numbers.py", "--repo", ".", "--ref", "HEAD"], True,
     ("STALE", "states 7", "does not carry it"),
     ("check_readme_row_numbers", "results/measurement.json", "totals.files_invalid")),
    # The row resolves to one computed scalar, so moving it by one cannot collide with the
    # source by construction and cannot go stale as the data grows - no sentinel to prove
    # absent, and no absence to stop being true. 71 is totals.files_invalid at this commit.
    ("README.md: a sourced row moved by one against its own scalar", "README.md",
     lambda text: (re.sub(r"(\| Rule files that fail to compile \| )[\d,]+( \|)", r"\g<1>70\g<2>",
                          text, count=1), "71 -> 70")
     if "| Rule files that fail to compile |" in text
     else (_ for _ in ()).throw(MutationNotFound("the row")),
     [PY, "scripts/check_readme_row_numbers.py", "--repo", ".", "--ref", "HEAD"], True,
     ("STALE", "states 70", "does not carry it"),
     ("check_readme_row_numbers", "results/measurement.json", "totals.files_invalid")),
    # The checkout-bytes guard reads the tree, not a ref: appending a CRLF to a tracked
    # text file is the shape it exists for, and it must be rejected rather than normalised.
    # A suite that loses a test does not go red: this guard is what turns the count into
    # something a diff can show, so its own case moves the record without the suite.
    ("tests/suite-count.json: the recorded test count", "tests/suite-count.json",
     lambda text: (re.sub(r'("count":\s*)(\d+)', lambda m: m.group(1) + str(int(m.group(2)) - 1),
                          text, count=1), "the recorded count moved by one")
     if '"count"' in text else (_ for _ in ()).throw(MutationNotFound("the count")),
     [PY, "scripts/check_suite_count.py"], False,
     ("SUITE", "test(s) discovered")),
    ("README.md: a CRLF in a tracked text file", "README.md",
     lambda text: (text + "probe\r\n", "a CRLF appended"),
     [PY, "scripts/check_checkout_bytes.py"], False,
     ("carry a CRLF", "README.md")),
    ("docs/img/screenshots.json: the figures an image shows", "docs/img/screenshots.json",
     bump(r'("page_fingerprint": "[^"]*?)(\d)', 2), [PY, "scripts/check_screenshots.py"]),
]

# Generated or published artefacts this repository has no check for. Listed so the
# coverage of this guard is a number rather than an impression.
UNGUARDED = []


def _sha(path: str) -> str:
    with open(path, "rb") as fh:
        return hashlib.sha256(fh.read()).hexdigest()


def _git_status(root: str):
    """Changes in the checkout, or None when git cannot answer."""
    try:
        result = subprocess.run(["git", "status", "--porcelain"], cwd=root,
                                capture_output=True, text=True)
    except OSError:
        return None
    if result.returncode != 0:
        return None
    return [line for line in result.stdout.splitlines() if line.strip()]


def _scratch_command(scratch: str, command):
    """The owning check's command, with its script paths pointed at the scratch tree."""
    out = [command[0]]
    for part in command[1:]:
        if not part.startswith("-") and os.path.exists(os.path.join(scratch, part)):
            out.append(os.path.join(scratch, part))
        else:
            out.append(part)
    return out


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="prove each guard rejects a broken artefact")
    ap.add_argument("--list", action="store_true", help="print the cases and exit")
    args = ap.parse_args(argv)

    if args.list:
        for case in CASES:
            label, path, _mutate, check = case[:4]
            print("%-55s %-30s %s%s" % (label, path, " ".join(check[1:]),
                                        "  (mutation committed)" if len(case) > 4 and case[4] else ""))
        return 0

    dirty = _git_status(ROOT)
    if dirty is None:
        print("CANNOT DECIDE: git status could not be read here, so this harness cannot tell "
              "a clean tree from one somebody is editing", file=sys.stderr)
        return 3
    if dirty:
        print("REFUSED: this checkout already differs from HEAD (%d path(s)). The mutations "
              "run against a copy of it, and a copy carrying somebody else's edit answers a "
              "question nobody asked. Commit, stash or discard first:\n%s"
              % (len(dirty), "\n".join(dirty[:5])), file=sys.stderr)
        return 3

    scratch = tempfile.mkdtemp(prefix="guards-can-fail-")
    try:
        return _run(scratch)
    finally:
        shutil.rmtree(scratch, ignore_errors=True)


def _run(scratch: str) -> int:
    shutil.copytree(ROOT, scratch, dirs_exist_ok=True, symlinks=True)

    checked = 0
    failures = 0
    undecided = 0
    absent_elsewhere = 0
    extras: list[str] = []
    try:
        return _cases(scratch, extras, checked, failures, undecided, absent_elsewhere)
    finally:
        for extra in extras:
            shutil.rmtree(extra, ignore_errors=True)


def _cases(scratch: str, extras: list[str], checked: int, failures: int, undecided: int,
           absent_elsewhere: int = 0) -> int:
    for case in CASES:
        label, rel, mutate, check = case[:4]
        # A check that reads a git ref cannot see a mutation sitting in the working tree, so
        # its case commits the broken file in a tree of its own: the commit is what the check
        # reads, and a tree nobody else shares keeps that commit out of the other cases.
        commit = bool(case[4]) if len(case) > 4 else False
        expect = case[5] if len(case) > 5 else ()
        tree = scratch
        if commit:
            tree = tempfile.mkdtemp(prefix="guards-can-fail-commit-")
            extras.append(tree)
            shutil.copytree(ROOT, tree, dirs_exist_ok=True, symlinks=True)
        real = os.path.join(ROOT, rel)
        copy = os.path.join(tree, rel)
        if not os.path.exists(real):
            print("skip %s  (%s is not here)" % (label, rel))
            continue
        with open(real, encoding="utf-8") as fh:
            original = fh.read()
        if mutate == "index_stale":
            # The fault the worktree guard exists for: the index holds a blob that is not the bytes
            # on disk, so what a commit would carry is not what the worktree shows. The file on disk
            # is untouched, which is the point; the fault is planted with hash-object and
            # update-index, not `git add` (git add consults the stat cache per path).
            empty = subprocess.run(["git", "-C", tree, "hash-object", "-t", "blob", "--stdin"],
                                   input=b"", capture_output=True)
            sha = empty.stdout.decode().strip()
            planted = subprocess.run(["git", "-C", tree, "update-index", "--cacheinfo",
                                      "100644,%s,%s" % (sha, rel)], capture_output=True, text=True)
            listed = subprocess.run(["git", "-C", tree, "ls-files", "-s", "--", rel],
                                    capture_output=True, text=True).stdout.split()
            if planted.returncode != 0 or not listed or listed[1] != sha:
                failures += 1
                print("FAIL %s  the index does not name the stale blob after update-index"
                      % label, file=sys.stderr)
                continue
            command = _scratch_command(tree, check)
            result = subprocess.run(command, cwd=tree, capture_output=True, text=True)
            good = subprocess.run(["git", "-C", tree, "rev-parse", "HEAD:%s" % rel],
                                  capture_output=True, text=True).stdout.strip()
            subprocess.run(["git", "-C", tree, "update-index", "--cacheinfo",
                            "100644,%s,%s" % (good, rel)], capture_output=True, text=True)
            if result.returncode == 1 and "drift:" in result.stdout + result.stderr:
                checked += 1
                print("ok   %s  %s rejected it  (%s)" % (label, " ".join(check[1:]),
                                                         "index blob that is not the bytes on disk"))
            else:
                failures += 1
                print("FAIL %s  %s exited %d on an index blob that is not the bytes on disk"
                      % (label, " ".join(check[1:]), result.returncode), file=sys.stderr)
            continue
        try:
            broken, note = mutate(original)
        except MutationNotFound as exc:
            failures += 1
            print("FAIL %s  could not find what to break (%s)" % (label, exc), file=sys.stderr)
            continue
        if broken == original:
            failures += 1
            print("FAIL %s  the mutation changed nothing" % label, file=sys.stderr)
            continue
        # A sentinel is safe only once you have looked, and looking at the tree is the wrong
        # place: the same number can be a CSS length somewhere else and still be absent from
        # what this guard compares against. So the case names the guard that resolves the
        # source and the pointer inside it, the harness imports that guard's own resolver -
        # a second implementation could disagree with the first - and prints the resolved set
        # before planting. A case with no resolver falls back to a whole-tree search, labelled
        # as the weaker answer it is.
        token = note.split("->")[-1].strip().strip('"')
        resolver = case[6] if len(case) > 6 else None
        absent = None
        if resolver:
            module_name, source_path, pointer = resolver
            sys.path.insert(0, os.path.join(tree, "scripts"))
            try:
                module = importlib.import_module(module_name)
                numbers = module.source_numbers(tree, "", source_path, pointer, {})
            finally:
                sys.path.pop(0)
            absent = numbers is not None and token not in numbers
            print("     sentinel %s carried by this row's source %s? %s"
                  % (token, "{" + ", ".join(sorted(numbers)) + "}" if numbers else "unresolved",
                     "no" if absent else "yes"))
        elif re.fullmatch(r"[\d.,]+", token or ""):
            found = subprocess.run(["git", "grep", "-l", "--fixed-strings", token],
                                   cwd=tree, capture_output=True, text=True)
            absent = found.returncode != 0
            print("     the tree carries %s before the mutation? %s (weaker: a whole-tree search)"
                  % (token, "no" if absent else "yes: " + found.stdout.strip().splitlines()[0]))
        if absent:
            absent_elsewhere += 1
        # atomic-io-exempt: a scratch copy of the tree; the checkout under measurement is never opened for writing
        with open(copy, "w", encoding="utf-8") as fh:
            fh.write(broken)
        if commit:
            added = subprocess.run(["git", "add", "-A"], cwd=tree, capture_output=True, text=True)
            made = subprocess.run(["git", "-c", "user.name=probe", "-c",
                                   "user.email=probe@example.invalid", "commit", "-qm",
                                   "probe: " + label], cwd=tree, capture_output=True, text=True)
            if added.returncode != 0 or made.returncode != 0:
                failures += 1
                print("FAIL %s  could not commit the mutation in the scratch tree: %s"
                      % (label, (added.stderr + made.stderr).strip()[:120]), file=sys.stderr)
                continue
        command = _scratch_command(tree, check)
        try:
            result = subprocess.run(command, cwd=tree, capture_output=True, text=True)
        except OSError as exc:
            failures += 1
            print("FAIL %s  could not run %s: %s" % (label, " ".join(check[1:]), exc),
                  file=sys.stderr)
            continue
        # atomic-io-exempt: the same scratch copy, put back so the next case starts from the committed text
        with open(copy, "w", encoding="utf-8") as fh:
            fh.write(original)
        if result.returncode == 0:
            failures += 1
            print("FAIL %s  %s PASSED on a broken artefact (%s)"
                  % (label, " ".join(check[1:]), note), file=sys.stderr)
        elif result.returncode == 1:
            # "The guard said nothing" has three causes: it cannot see the fault, the value it
            # was shown is valid, or the source did not resolve. A rejection only proves the
            # first when the output names the value it rejected and says the source was read,
            # so a case may require that. Without it a case can pass for the wrong reason.
            output = result.stdout + result.stderr
            missing = [want for want in expect if want not in output]
            if missing:
                failures += 1
                print("FAIL %s  %s rejected the artefact, but its output does not mention %s, "
                      "so it may have failed for another reason (%s)"
                      % (label, " ".join(check[1:]), ", ".join(repr(m) for m in missing), note),
                      file=sys.stderr)
            else:
                checked += 1
                first = output.strip().splitlines()
                print("ok   %s  %s rejected it  (%s%s)"
                      % (label, " ".join(check[1:]), note, (": " + first[0][:70]) if first else ""))
        elif result.returncode == 3:
            undecided += 1
            first = (result.stdout + result.stderr).strip().splitlines()
            print("CANNOT DECIDE %s  %s exited 3 on a broken artefact, so it has not shown it "
                  "rejects one (%s)" % (label, " ".join(check[1:]),
                                        first[0][:90] if first else note), file=sys.stderr)
        else:
            failures += 1
            print("FAIL %s  %s exited %d on a broken artefact, which is neither a verdict nor "
                  "a refusal (%s)" % (label, " ".join(check[1:]), result.returncode, note),
                  file=sys.stderr)

    wrote = _git_status(ROOT)
    if wrote is None:
        print("CANNOT DECIDE: git status could not be read after the run", file=sys.stderr)
        return 3
    if wrote:
        print("FAIL this harness wrote to the checkout it measures; a mutation belongs in the "
              "scratch copy only:\n%s" % "\n".join(wrote[:5]), file=sys.stderr)
        return 1

    if failures:
        print("\n%d guard(s) do not reject a broken artefact" % failures, file=sys.stderr)
        return 1
    if undecided:
        print("\n%d case(s) could not decide on a broken artefact - not a pass, a question "
              "that was not answered" % undecided, file=sys.stderr)
        return 3
    # One line, because check_all prints the last line of every guard as its summary
    # and the coverage belongs in that sentence rather than under it.
    tail = ""
    if UNGUARDED:
        tail = "; %d artefact(s) with no owning check: %s" % (
            len(UNGUARDED), ", ".join(name for name, _why in UNGUARDED))
    print("every guard rejects a broken artefact: %d of %d checked, %d of those show the "
          "mutated value absent from the source the guard reads (or from the whole tree where "
          "no resolver is named; the rest were not established absent), and the checkout was "
          "not written (git status empty before and after)%s"
          % (checked, len(CASES), absent_elsewhere, tail))
    # Coverage, printed every run and ratcheted. The cases above are a list somebody typed;
    # a guard added tomorrow sits outside it and this run stays green while a growing share
    # of the suite has never been proved able to fail. The floor makes the gap a number in
    # the pass line rather than an absence nobody reads.
    covered = set()
    for case in CASES:
        for part in case[3]:
            if isinstance(part, str) and part.startswith("scripts/") and part.endswith(".py"):
                covered.add(os.path.basename(part)[:-3])
    import check_all
    guards = {os.path.basename(path)[:-3] for path, _ in check_all.guards()}
    have = len(guards & covered)
    floor = _failure_floor()
    print("failure cases: %d of %d guards have one (floor %d)%s"
          % (have, len(guards), floor, "" if have >= floor else
             " - a case was removed, and a guard with no failure case is a guard nobody has proved can fail"))
    return 0 if have >= floor else 1


def _failure_floor() -> int:
    try:
        with open(os.path.join(ROOT, "scripts", "check_all.json"), encoding="utf-8") as handle:
            return int(json.load(handle).get("failure_case_floor", 0))
    except (OSError, ValueError):
        return 0


if __name__ == "__main__":
    sys.exit(main())
