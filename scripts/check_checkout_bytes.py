#!/usr/bin/env python3
"""The checkout is the bytes, on every platform, and this keeps it that way.

`.gitattributes` carries `* -text`, so git never rewrites line endings on checkout and
every comparison of a file on disk against a hash, a blob or a served copy is a content
comparison everywhere - no guard has to normalise, and the next guard somebody writes
cannot forget to. Measured before the rule: a Windows-shaped checkout made check_build,
check_asset_stamps and check_screenshots red on files that were identical in content.

Two ways to fail, because the rule needs both halves: `.gitattributes` stops saying
`* -text`, or a tracked text file carries a CRLF anyway (an editor that ignores the
attribute, a file committed with CRLF).

A file with a NUL byte in its first 8 KB, or one that is not valid UTF-8, is not text and
is not examined: its bytes are its content and a CRLF in it is not a line ending.

git answers when there is a repository here and the tree is walked when there is not, so
this reads the same thing in a checkout, in an export, and in a copy of the tree made by
a harness that leaves .git behind.
"""

from __future__ import annotations

import os
import re
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build"}
BINARY_PROBE = 8192
RULE = re.compile(r"^\*\s+-text\s*$", re.MULTILINE)


def tracked_files() -> list[str] | None:
    try:
        out = subprocess.run(["git", "-C", ROOT, "ls-files"], capture_output=True, text=True)
    except OSError:
        return None
    if out.returncode != 0:
        return None
    files = [line for line in out.stdout.splitlines() if line.strip()]
    return files or None


def walked_files() -> list[str]:
    found = []
    for base, dirs, names in os.walk(ROOT):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        for name in names:
            found.append(os.path.relpath(os.path.join(base, name), ROOT))
    return found


def is_text(data: bytes) -> bool:
    if b"\0" in data[:BINARY_PROBE]:
        return False
    try:
        data.decode("utf-8")
    except UnicodeDecodeError:
        return False
    return True


def main() -> int:
    problems = []

    attributes = os.path.join(ROOT, ".gitattributes")
    try:
        with open(attributes, encoding="utf-8") as fh:
            rules = fh.read()
    except OSError:
        rules = ""
    if not RULE.search(rules):
        problems.append(".gitattributes does not carry `* -text`, so git rewrites line "
                        "endings on checkout and every byte comparison in this repository "
                        "compares a checkout's convention instead of its content")

    files = tracked_files()
    source = "git ls-files"
    if files is None:
        files = walked_files()
        source = "the tree walk"
    if not files:
        print("CANNOT DECIDE: no files to examine", file=sys.stderr)
        return 3

    text = 0
    crlf = []
    for rel in files:
        path = os.path.join(ROOT, rel)
        try:
            with open(path, "rb") as fh:
                data = fh.read()
        except OSError:
            continue
        if not is_text(data):
            continue
        text += 1
        if b"\r\n" in data:
            crlf.append(rel)
    if crlf:
        problems.append("%d tracked text file(s) carry a CRLF: %s"
                        % (len(crlf), ", ".join(sorted(crlf)[:5])))

    if problems:
        for problem in problems:
            print("CHECKOUT: " + problem, file=sys.stderr)
        return 1
    if text == 0:
        print("CANNOT DECIDE: no tracked text file was examined, so this run is not a pass",
              file=sys.stderr)
        return 3
    print("%d tracked text file(s) examined through %s, none carries a CRLF, and "
          ".gitattributes pins the bytes with `* -text`" % (text, source))
    return 0


if __name__ == "__main__":
    sys.exit(main())
