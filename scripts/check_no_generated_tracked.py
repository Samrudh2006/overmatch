#!/usr/bin/env python3
"""No generated file may be tracked.

Build output and install metadata are written by `pip install` and by the build, and a
tracked copy is a copy that disagrees with itself: the clone holds one version, CI's
install writes another, and whichever guard reads the tree sees whichever one is on disk.
That is how build/lib/overmatch.py failed only on the runner, and how overmatch.egg-info
sat here waiting for the next push that changed the metadata.

The list below is paths and suffixes, not filenames, because the fault is the class: any
directory an install or a build writes into is the same bug wearing different names.

    python3 scripts/check_no_generated_tracked.py
"""
from __future__ import annotations

import subprocess
import sys

import os

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# Directories and suffixes that a build, an install or a test run writes into the tree.
GENERATED_DIRS = ("build/", "dist/", ".eggs/", ".venv/", "venv/", "node_modules/",
                  "__pycache__/", ".pytest_cache/", ".mypy_cache/", "htmlcov/")
GENERATED_SUFFIXES = (".pyc", ".pyo", ".so", ".whl", ".egg-info/PKG-INFO", ".coverage")


def tracked():
    out = subprocess.run(["git", "-C", ROOT, "ls-files"], capture_output=True, text=True)
    if out.returncode != 0:
        print("cannot read the index: " + out.stderr.strip(), file=sys.stderr)
        return None
    return [line for line in out.stdout.splitlines() if line]


def main() -> int:
    files = tracked()
    if files is None:
        return 1
    problems = []
    for path in files:
        if path.startswith(GENERATED_DIRS) or "/.egg-info/" in path or path.endswith(GENERATED_SUFFIXES):
            problems.append(path)
    if problems:
        for path in problems:
            print("generated: %s is tracked and is written by a build or an install" % path,
                  file=sys.stderr)
        print("\n%d tracked file(s) are generated. Untrack them, ignore them, and let the "
              "build write them." % len(problems), file=sys.stderr)
        return 1
    print("generated files: %d tracked file(s) examined, 0 are build or install output"
          % len(files))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
