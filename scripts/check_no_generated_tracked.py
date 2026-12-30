#!/usr/bin/env python3
"""No generated file may be tracked.

Build output and install metadata are written by `pip install` and by the build, and a
tracked copy is a copy that disagrees with itself: the clone holds one version, CI's
install writes another, and whichever guard reads the tree sees whichever one is on disk.
That is how build/lib/overmatch.py failed only on the runner, and how overmatch.egg-info
sat here waiting for the next push that changed the metadata.

The list below is paths and suffixes, not filenames, because the fault is the class: any
directory an install or a build writes into is the same bug wearing different names.

Two things this guard refuses to do quietly. It will not pass on an empty index - a sweep
that examined nothing has lost its subject, and "0 examined, ok" is the failure this
repository has been bitten by before. And where it can tell what writes a path, it names
that step, so the message is a thing to run rather than a rule to obey.

    python3 scripts/check_no_generated_tracked.py
    python3 scripts/check_no_generated_tracked.py --root /tmp/empty-repo   # prove it refuses
"""
from __future__ import annotations

import argparse
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# (path prefix or suffix, what writes it). The writer is named only where the repository
# can tell: pip is the installer when the project has a pyproject.toml or a setup.py.
GENERATED = (
    ("build/", "the build"),
    ("dist/", "the build"),
    (".eggs/", "pip install"),
    (".venv/", "python -m venv"),
    ("venv/", "python -m venv"),
    ("node_modules/", "npm install"),
    ("__pycache__/", "python importing a module"),
    (".pytest_cache/", "pytest"),
    (".mypy_cache/", "mypy"),
    ("htmlcov/", "coverage"),
)
GENERATED_SUFFIXES = (
    (".pyc", "python importing a module"),
    (".pyo", "python importing a module"),
    (".so", "a build"),
    (".whl", "the build"),
    (".coverage", "coverage"),
)


def writer_for(path: str, has_installer: bool) -> str:
    # <name>.egg-info/ sits at the top level, so a prefix test misses it: the marker is
    # the directory name itself, wherever it appears.
    if ".egg-info/" in path:
        return "pip install ." if has_installer else "pip install"
    for prefix, writer in GENERATED:
        if path.startswith(prefix):
            return writer
    for suffix, writer in GENERATED_SUFFIXES:
        if path.endswith(suffix):
            return writer
    return ""


def tracked(root: str):
    out = subprocess.run(["git", "-C", root, "ls-files"], capture_output=True, text=True)
    if out.returncode != 0:
        print("cannot read the index: " + out.stderr.strip(), file=sys.stderr)
        return None
    return [line for line in out.stdout.splitlines() if line]


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--root", default=ROOT, help="repository to read the index of")
    args = ap.parse_args(argv)

    files = tracked(args.root)
    if files is None:
        return 1
    if not files:
        print("generated files: the index holds no files at all, so this guard examined "
              "nothing and cannot pass", file=sys.stderr)
        return 1

    has_installer = any(os.path.exists(os.path.join(args.root, name))
                        for name in ("pyproject.toml", "setup.py", "setup.cfg"))
    problems = []
    for path in files:
        writer = writer_for(path, has_installer)
        if writer:
            problems.append((path, writer))
    if problems:
        for path, writer in problems:
            print("generated: %s is tracked, and %s writes it" % (path, writer), file=sys.stderr)
        print("\n%d tracked file(s) are generated. Untrack them, ignore them, and let the "
              "writer produce them." % len(problems), file=sys.stderr)
        return 1
    print("generated files: %d tracked file(s) examined, 0 are build or install output"
          % len(files))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
