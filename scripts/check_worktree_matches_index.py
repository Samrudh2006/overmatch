#!/usr/bin/env python3
"""Every tracked file on disk must be the file git says it holds.

Git decides a file is unchanged from its stat cache: size, mtime, ctime. If those match
what the index recorded, git does not read the file at all. So a file edited in a way
that preserves them - written by a tool that restores mtimes, or written and then
touched back - can be committed as "unmodified" while the working tree holds something
else. The commit message describes a change the commit does not contain, and the working
tree is the one place it cannot be seen, because there the file is correct.

This hashes every tracked file and compares it with the blob the index holds, so the
comparison does not go through the stat cache at all.

    python3 scripts/check_worktree_matches_index.py
    python3 scripts/check_worktree_matches_index.py --quiet   # only failures
"""

from __future__ import annotations

import argparse
import hashlib
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def git_blob_sha(path: str) -> str:
    """The sha1 git would give this content: sha1("blob <len>\\0" + bytes)."""
    digest = hashlib.sha1()
    size = os.path.getsize(path)
    digest.update(b"blob %d\0" % size)
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def index_entries():
    out = subprocess.run(["git", "-C", ROOT, "ls-files", "-s"], capture_output=True, text=True)
    if out.returncode != 0:
        return []
    entries = []
    for line in out.stdout.splitlines():
        parts = line.split("\t", 1)
        if len(parts) != 2:
            continue
        meta, path = parts
        fields = meta.split()
        if len(fields) < 3:
            continue
        entries.append((fields[1], path))
    return entries


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="does the worktree hold what the index says?")
    ap.add_argument("--quiet", action="store_true")
    args = ap.parse_args(argv)

    entries = index_entries()
    if not entries:
        print("worktree: git ls-files returned nothing", file=sys.stderr)
        return 1
    # Files git already reports as changed are normal work in progress, not a lie
    # from the stat cache. Only a file git calls clean while its content differs is a
    # problem - that is the one that gets committed as "unmodified".
    dirty = set()
    status = subprocess.run(["git", "-C", ROOT, "status", "--porcelain", "--untracked-files=no"],
                            capture_output=True, text=True)
    for line in status.stdout.splitlines():
        if len(line) > 3:
            dirty.add(line[3:].strip().strip('"'))

    problems = []
    for blob, path in entries:
        full = os.path.join(ROOT, path)
        if not os.path.exists(full):
            problems.append("%s is in the index and not on disk" % path)
            continue
        if git_blob_sha(full) != blob and path not in dirty:
            problems.append("%s differs from the blob the index holds (%s) and git calls it clean"
                            % (path, blob[:12]))
    if problems:
        for problem in problems:
            print("worktree: " + problem, file=sys.stderr)
        print("worktree: %d of %d tracked files are not what the index holds - "
              "a commit now would record the index, not this file" % (len(problems), len(entries)),
              file=sys.stderr)
        return 1
    if not args.quiet:
        print("all %d tracked files are exactly the blobs the index holds" % len(entries))
    return 0


if __name__ == "__main__":
    sys.exit(main())
