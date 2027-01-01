#!/usr/bin/env python3
"""Every check script on disk runs somewhere, and every skip names one that exists.

A guard in no list is checked by nothing, and it looks like coverage because the file is
there: pramana found five check_*.py in neither its run nor an exclusion, each kept alive
by a hook or a CI step that nobody had compared against the directory. The next guard
anyone adds would have run in no path at all.

So both directions, because a register that only grows decays: a check script on disk has
to be in the runner's list or in its SKIP map with a reason and a route, and a name in
SKIP has to be a guard that exists. The runner's own list is read from the runner, not
copied here, so the two cannot disagree.
"""

from __future__ import annotations

import glob
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "scripts"))

import check_all as runner  # the runner: its list is the list, read rather than restated

MIN_REASON = 20


def in_the_run() -> set[str]:
    """The guards the runner runs, read from its own list.

    Two shapes exist here and in the sibling repositories: a runner that pairs a path with
    extra arguments, and one that carries the whole command line. Both are read, because a
    register that understands only one shape reports every guard in the other as missing -
    which is what happened the first time this ran against the other shape.
    """
    names = set()
    for path, command in runner.guards():
        if isinstance(path, str) and path.endswith(".py"):
            names.add(os.path.basename(path)[:-3])
        for part in command or []:
            if isinstance(part, str) and part.endswith(".py"):
                names.add(os.path.basename(part)[:-3])
    return names


def skip_floor():
    try:
        with open(os.path.join(ROOT, "scripts", "check_all.json"), encoding="utf-8") as fh:
            value = json.load(fh).get("skip_floor")
        return int(value) if value is not None else None
    except (OSError, ValueError):
        return None


def on_disk() -> set[str]:
    return {os.path.basename(path)[:-3]
            for path in glob.glob(os.path.join(ROOT, "scripts", "check_*.py"))}


def main() -> int:
    run = in_the_run()
    disk = on_disk()
    skip = getattr(runner, "SKIP", {}) or {}
    if not disk:
        print("CANNOT DECIDE: no check script found on disk", file=sys.stderr)
        return 3

    skip_names = {name[:-3] if name.endswith(".py") else name for name in skip}
    problems = []
    for name in sorted(disk - run - skip_names):
        problems.append("%s.py is on disk and in neither the run nor SKIP, so nothing runs it"
                        % name)
    for name in sorted(skip_names - disk):
        problems.append("SKIP names %s.py, which is not a check script on disk" % name)
    for name, record in sorted(skip.items()):
        if isinstance(record, str):
            problems.append("SKIP's entry for %s is a bare reason; it needs a reason, where it "
                            "runs instead, and who owns closing it" % name)
            continue
        for field, least in (("reason", MIN_REASON), ("runs_by", 10), ("owner", 3)):
            if len(str(record.get(field, "")).strip()) < least:
                problems.append("SKIP's %s for %s does not say %s" % (field, name, field))

    # The skipped count is ratcheted, because it is the one number here that can only go wrong
    # quietly: a guard added to SKIP with a plausible sentence stops running and every summary
    # still reads green. It may fall freely; it may rise only with the floor raised in the same
    # commit, which puts the decision in the diff.
    floor = skip_floor()
    if floor is None:
        problems.append("no skip_floor in the runner's config, so a rise in skipped guards has "
                        "nothing to be measured against")
    elif len(skip) > floor:
        problems.append("%d guard(s) are skipped and the recorded floor is %d: a rise needs the "
                        "floor raised in the same commit, with the entry naming what closes it"
                        % (len(skip), floor))

    if problems:
        for problem in problems:
            print("REGISTER: " + problem, file=sys.stderr)
        return 1
    note = "" if floor is None or len(skip) >= floor else \
        " (the floor may be lowered to %d in this commit)" % len(skip)
    print("%d check script(s) on disk, %d in the run, %d skipped with a reason, a route and an "
          "owner (floor %s), none in neither%s"
          % (len(disk), len(disk & run), len(skip_names), floor, note))
    return 0


if __name__ == "__main__":
    sys.exit(main())
