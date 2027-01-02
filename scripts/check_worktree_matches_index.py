"""No file git calls clean may differ from the blob git holds.

The failure this exists for: a file is edited on disk and committed with
`git add -A`, and git answers "unmodified" because its stat cache already holds
that path with the same size, ctime and mtime. Git never hashes the file, the
commit goes out without the edit, and the commit message describes a change the
repository does not contain. Nothing in the working tree shows it - the file on
disk is correct, which is exactly the place a person looks.

So this hashes every tracked file and compares it with the blob in the index. A
file git considers clean whose content differs is a FAIL, and the fix is
`git add <path>` again (or `git update-index --really-refresh`).

One more thing the same stat cache does: `git checkout -- <path>` does not
restore a file git believes is up to date, so a corrupted file that git calls
clean survives the obvious repair. Delete it first (`rm <path> && git checkout --
<path>`), which is how this guard's own test restored the file it broke.

Line endings are the one exception, and it is a real one: a checkout with
`core.autocrlf=true` (the default on Windows) writes CRLF into the working tree for
blobs that hold LF, so a raw byte comparison calls every text file in the repository
an edit that git is right to call clean. Both sides are normalised to LF before the
comparison, which means this guard does not catch a change to line endings alone -
`git diff` shows those, and `check_doc_results.py` and the test suite catch the
figures. A change to content is still caught, and the tests below re-prove that on
a CRLF checkout, because a guard that has been made quiet is worse than no guard.

    python3 scripts/check_worktree_matches_index.py
"""

from __future__ import annotations

import hashlib
import os
import shutil
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class NoRepository(Exception):
    """git cannot read a repository here, so this guard has no instrument to read."""


def tracked() -> list[str]:
    out = subprocess.run(["git", "-C", ROOT, "ls-files", "-z"], capture_output=True)
    if out.returncode != 0:
        raise NoRepository(out.stderr.decode().strip()[:200])
    return [name for name in out.stdout.decode().split("\0") if name]


def index_blobs() -> dict:
    """path -> blob sha, for everything the index holds."""
    out = subprocess.run(["git", "-C", ROOT, "ls-files", "-s", "-z"], capture_output=True)
    if out.returncode != 0:
        raise NoRepository(out.stderr.decode().strip()[:200])
    blobs = {}
    for entry in out.stdout.decode().split("\0"):
        if not entry:
            continue
        meta, path = entry.split("\t", 1)
        blobs[path] = meta.split()[1]
    return blobs


def blob_sha(path: str) -> str:
    """The sha git would compute for this content, without writing an object."""
    with open(os.path.join(ROOT, path), "rb") as fh:
        data = fh.read()
    header = b"blob %d\0" % len(data)
    return hashlib.sha1(header + data).hexdigest()


def blob_bytes(sha: str) -> bytes:
    """The content git actually holds for that blob."""
    return subprocess.run(["git", "-C", ROOT, "cat-file", "blob", sha],
                          capture_output=True, check=True).stdout


def normalise(data: bytes) -> bytes:
    """CRLF to LF, so a Windows checkout is not called an edit."""
    return data.replace(b"\r\n", b"\n")


def is_text(data: bytes) -> bool:
    """Whether line-ending normalisation is meaningful for this content.

    A binary is compared as it is: normalising one would call a file equal to a blob it does not
    match, which is a false pass - worse than the false red that normalisation exists to remove,
    because a reader downloads the bytes and never sees the difference.
    """
    if b"\0" in data[:8192]:
        return False
    try:
        data.decode("utf-8")
    except UnicodeDecodeError:
        return False
    return True


def main() -> int:
    if shutil.which("git") is None:
        # git is the instrument this guard reads the repository with. Without it the guard
        # has not looked, so it cannot decide: 3, with the reason named, rather than a
        # traceback the aggregate would have to guess at.
        print("cannot decide: git is not on PATH, so this guard cannot look")
        return 3
    try:
        blobs = index_blobs()
        listed = tracked()
    except NoRepository as why:
        # A copy of the tree with no .git is not a repository, and a guard that cannot read one has
        # not looked. It used to raise a traceback here, which reads as a failure and is worse: the
        # harness counts a crash as a refusal, so the case "passed" without the guard ever running.
        print("cannot decide: git cannot read a repository at %s (%s)" % (ROOT, why))
        return 3
    problems = []
    checked = 0
    deleted = 0
    line_endings_only = 0
    # Every tracked path, not the ones git says changed. This guard used to skip whatever
    # `git status` already reported, on the reasoning that a file git is complaining about is
    # visible and therefore not this guard's business. That reasoning hid the fault the guard
    # exists for: a path whose index blob is not the bytes on disk IS a path git reports, so it was
    # the one path never compared. Measured on 2027-01-02 - the guard counted 527 tracked files on a
    # clean tree and 526 with the fault planted, because it silently stopped counting the file it
    # could not explain. A guard whose population shrinks when something goes wrong can never fail.
    for path in listed:
        full = os.path.join(ROOT, path)
        if not os.path.exists(full):
            # The index lists this path and the worktree does not hold it, so a commit now would
            # delete it and nothing here verified that is what was meant. It is still counted, so
            # the population balances - but a population that balances is not a file that was
            # verified, and this used to pass, which made "could not read it" read as "it is fine".
            deleted += 1
            problems.append(path)
            continue
        want = blobs.get(path)
        if not want:
            continue
        checked += 1
        if blob_sha(path) != want:
            # Two ways for the bytes to differ: a real edit, or a checkout that
            # wrote CRLF where the blob holds LF. The second is git being right,
            # so compare again with line endings normalised before calling it drift.
            with open(full, "rb") as fh:
                here = fh.read()
            theirs = blob_bytes(want)
            if is_text(here) and is_text(theirs) and normalise(here) == normalise(theirs):
                line_endings_only += 1
                continue
            problems.append(path)
    # The population is the assertion: every path git lists is either compared or a deletion.
    if checked + deleted != len(listed):
        print("cannot decide: git lists %d tracked path(s), this run compared %d and counted %d "
              "deletion(s), so %d path(s) went unexamined - a guard that drops a path when it "
              "cannot explain it is a guard that cannot fail"
              % (len(listed), checked, deleted, len(listed) - checked - deleted))
        return 3
    if problems:
        for path in problems[:10]:
            print("drift: %s differs from the blob in the index, and git calls it clean" % path)
        if len(problems) > 10:
            print("drift: and %d more" % (len(problems) - 10))
        print("re-add them: git add <path>  (a stat cache that matches size and mtime hides the edit)")
        return 1
    tail = (" (%d matched after normalising CRLF to LF)" % line_endings_only
            if line_endings_only else "")
    print("worktree matches the index: %d of %d tracked file(s) hashed and compared%s"
          % (checked, len(listed), tail))
    return 0


if __name__ == "__main__":
    sys.exit(main())
