#!/usr/bin/env python3
"""Every local file a shipped page asks for must be in the repo.

A page that requests a stylesheet, script or image the repository does not
contain loads fine and fails in the console: the reader sees fallback type or a
dead control, and the only trace is a 404 in devtools. Three sites shipped that
way - loghawk asked for a system.js that never existed, ioctrace linked a
privacy, terms and sitemap page it did not have, and soc-suite linked a
fonts/fonts.css that was not there - so the check is mechanical now.

    python3 scripts/check_assets.py

Configuration, if the repository needs it, lives in scripts/check_assets.json:

    {"publish_root": "beaconhunter/web",
     "exclude": ["samples/**", "docs/logos/**"]}

publish_root is the directory GitHub Pages serves as the site root (default: the
repository root). exclude is a list of paths relative to the repository root
whose pages are fixtures or design mocks rather than published pages.

A root-absolute href ("/overmatch/") is resolved against the publish root, and a
leading "/<repository-name>/" is stripped first, because on Pages the repository
name is the site root and the file is not in a directory of that name.

Exits non-zero if any local reference cannot be resolved, and prints its own
coverage, so a page that stops being scanned shows up as a number.
"""

from __future__ import annotations

import fnmatch
import glob
import json
import os
import re
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CONFIG = os.path.join(ROOT, "scripts", "check_assets.json")
REF = re.compile(r'(?:src|href)\s*=\s*"([^"]+)"')
SKIP = ("http://", "https://", "//", "mailto:", "data:", "#", "javascript:", "file:")


def _tracked() -> set:
    """The files that ship: what git tracks, not what happens to be on disk.

    A working tree can hold a gitignored node_modules, a build directory or an
    editor backup, and every one of them used to be scanned as if it were part of
    the site. The tracked set is the set that ships, so it is the set this checks.
    """
    try:
        out = subprocess.run(["git", "ls-files"], cwd=ROOT, capture_output=True, text=True)
    except OSError:
        return set()
    if out.returncode != 0:
        return set()
    return {line.strip() for line in out.stdout.splitlines() if line.strip()}


def load_config() -> tuple[str, list[str]]:
    if not os.path.exists(CONFIG):
        return ROOT, []
    try:
        cfg = json.load(open(CONFIG, encoding="utf-8"))
    except Exception as exc:
        print("cannot read %s: %s" % (os.path.relpath(CONFIG, ROOT), exc))
        sys.exit(1)
    publish = os.path.normpath(os.path.join(ROOT, cfg.get("publish_root", ".")))
    return publish, list(cfg.get("exclude", []))


def pages(publish: str, exclude: list[str]) -> list[str]:
    out = []
    tracked = _tracked()
    for path in glob.glob(os.path.join(publish, "**", "*.html"), recursive=True):
        rel = os.path.relpath(path, ROOT)
        if tracked and rel.replace(os.sep, "/") not in tracked:
            continue
        if any(fnmatch.fnmatch(rel, pat) or fnmatch.fnmatch(rel, pat.rstrip("/") + "/*")
               for pat in exclude):
            continue
        out.append(path)
    return sorted(out)


def _repo_name() -> str:
    """The repository's name, from git, not from the directory it happens to sit in.

    It was os.path.basename(ROOT), which is the same string only in a clone named
    after the repository. A clone into /tmp/verify-clone resolved nothing: the guard
    passed in the working tree and failed in the fresh clone used to verify the push.
    """
    out = subprocess.run(["git", "-C", ROOT, "remote", "get-url", "origin"],
                         capture_output=True, text=True)
    url = (out.stdout or "").strip()
    if url:
        name = url.rstrip("/").split("/")[-1]
        if name.endswith(".git"):
            name = name[:-4]
        if name:
            return name
    return os.path.basename(ROOT)


def main() -> int:
    publish, exclude = load_config()
    scanned = pages(publish, exclude)
    if not scanned:
        print("no pages found under %s: the check would pass on nothing"
              % os.path.relpath(publish, ROOT))
        return 1
    repo_name = _repo_name()
    missing: list[str] = []
    refs = 0
    for path in scanned:
        base = os.path.dirname(path)
        html = open(path, encoding="utf-8", errors="replace").read()
        for ref in REF.findall(html):
            ref = ref.strip()
            if not ref or ref.startswith(SKIP):
                continue
            target = ref.split("#", 1)[0].split("?", 1)[0]
            if not target:
                continue
            refs += 1
            if target.startswith("/"):
                rel = target.lstrip("/")
                if rel == repo_name or rel.startswith(repo_name + "/"):
                    rel = rel[len(repo_name):].lstrip("/")
                resolved = os.path.normpath(os.path.join(publish, rel))
            else:
                resolved = os.path.normpath(os.path.join(base, target))
            if not os.path.exists(resolved):
                missing.append("%s -> %s" % (os.path.relpath(path, ROOT), ref))
    for m in missing:
        print("MISSING %s" % m)
    print("%d pages scanned under %s, %d local references, %d missing"
          % (len(scanned), os.path.relpath(publish, ROOT), refs, len(missing)))
    return 1 if missing else 0


if __name__ == "__main__":
    sys.exit(main())
