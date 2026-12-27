#!/usr/bin/env python3
"""A screenshot of the page is only true until the page's figures change.

docs/img/*.png and banner.png are pictures of this project, and nothing else here
notices when the page they show moves on. That is the stale-artefact family's quietest
member: every guard stays green, the page is right, and the image a reader sees in the
README shows last week's numbers.

Two things are checked, both without a browser:

  * the figures the page states today against the figures recorded when the images were
    captured. When they differ, every screenshot that shows them is stale.
  * banner.png against banner.html, by hash: the banner is rendered from that file, so a
    change to the source without a new render is a stale image.

    python3 scripts/check_screenshots.py
    python3 scripts/check_screenshots.py --record    # after re-rendering the images
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MANIFEST = os.path.join(ROOT, "docs", "img", "screenshots.json")
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import make_banner  # noqa: E402  the numbers the banner is filled from


def page_fingerprint(page: str) -> str:
    """The figures a screenshot of the page would show, in one comparable string."""
    cells = re.findall(r"<div><b>([^<]+)<small>[^<]*</small></b><i>([^<]*)</i>", page)
    parts = ["%s / %s" % (headline, note) for headline, note in cells]
    for pattern in (r"runs both over[^<.]*", r"Re-run on the [^.]*\.", r"\d+ distinct literals[^.]*\."):
        match = re.search(pattern, page)
        parts.append(match.group(0) if match else "")
    return " | ".join(re.sub(r"\s+", " ", part).strip() for part in parts)


def sha256_file(path: str) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def load_manifest() -> dict:
    with open(MANIFEST, encoding="utf-8") as fh:
        return json.load(fh)


def images_referenced() -> set:
    """Every image the docs point at, as repository-relative paths."""
    found = set()
    for name in ("README.md", "FACTS.md", "index.html"):
        path = os.path.join(ROOT, name)
        if not os.path.exists(path):
            continue
        with open(path, encoding="utf-8") as fh:
            body = fh.read()
        for match in re.finditer(r"docs/img/[A-Za-z0-9._-]+", body):
            found.add(match.group(0))
    return found


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="are the pictures of this project still true?")
    ap.add_argument("--record", action="store_true",
                    help="write the current fingerprint and banner hash into the manifest")
    args = ap.parse_args(argv)

    with open(os.path.join(ROOT, "index.html"), encoding="utf-8") as fh:
        page = fh.read()
    fingerprint = page_fingerprint(page)
    banner_source = os.path.join(ROOT, "banner.html")
    banner_hash = sha256_file(banner_source) if os.path.exists(banner_source) else ""
    # banner.html can be unchanged while the numbers poured into it move: the
    # committed banner.png said "10 fixtures" for a run after the suite had 11.
    # The figures are recorded with the render, so the picture is tied to them.
    banner_figures = " ".join("%s=%s" % (k.strip("{}"), v)
                              for k, v in sorted(make_banner.values().items()))

    if args.record:
        manifest = load_manifest() if os.path.exists(MANIFEST) else {"images": {}}
        manifest["page_fingerprint"] = fingerprint
        manifest.setdefault("banner", {})
        manifest["banner"].update({"source": "banner.html", "source_sha256": banner_hash,
                                   "figures": banner_figures})
        with open(MANIFEST, "w", encoding="utf-8") as fh:
            json.dump(manifest, fh, indent=1, sort_keys=True)
            fh.write("\n")
        print("recorded the figures the images show now")
        return 0

    if not os.path.exists(MANIFEST):
        print("screenshots: %s is missing (run with --record after rendering)" % MANIFEST,
              file=sys.stderr)
        return 1
    manifest = load_manifest()
    problems = []

    recorded = manifest.get("page_fingerprint")
    if not recorded:
        problems.append("the manifest records no page fingerprint")
    elif recorded != fingerprint:
        stale = sorted(manifest.get("images") or {})
        problems.append(
            "the page's figures changed since the images were captured, so %s show numbers "
            "the page no longer states. Re-render and run --record.\n    recorded: %s\n    now:      %s"
            % (", ".join(stale) or "the screenshots", recorded, fingerprint))

    banner = manifest.get("banner") or {}
    if banner.get("source_sha256") and banner.get("source_sha256") != banner_hash:
        problems.append("banner.html changed since banner.png was rendered; render it again")
    if banner.get("figures") and banner.get("figures") != banner_figures:
        problems.append(
            "the banner's numbers changed since banner.png was rendered; render it again\n"
            "    recorded: %s\n    now:      %s" % (banner.get("figures"), banner_figures))

    referenced = images_referenced() - set(manifest.get("static") or [])
    listed = set((manifest.get("images") or {}).keys())
    for image in sorted(referenced - listed):
        problems.append("%s is referenced by the docs and is not in the manifest" % image)
    for image in sorted(listed):
        if not os.path.exists(os.path.join(ROOT, image)):
            problems.append("the manifest lists %s, which is not in the repository" % image)

    if problems:
        for problem in problems:
            print("screenshots: " + problem, file=sys.stderr)
        return 1
    print("the screenshots were captured from the figures the page states today (%d images)"
          % len(listed))
    return 0


if __name__ == "__main__":
    sys.exit(main())
