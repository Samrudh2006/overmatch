#!/usr/bin/env python3
"""Put a content hash on every local asset a shipped page asks for.

GitHub Pages serves a static file with `cache-control: max-age=600`, so a page
edited at 23:00 can keep serving the previous app.js to a reader who loaded it
at 22:55, and a fix that is deployed is invisible for ten minutes. A query
string derived from the file's own bytes makes the URL change when the file
does, so the reader gets the new one on the next load.

    python3 scripts/stamp_assets.py          # write the stamps
    python3 scripts/stamp_assets.py --check  # exit non-zero if any is stale

Only local, versionable assets are stamped: the stylesheet, the two scripts and
the favicon. A URL that already carries ?v= is rewritten in place, so running
this twice is the same as running it once.
"""

from __future__ import annotations

import hashlib

import file_bytes
import os
import re
import sys
import atomic_io

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ASSETS = ("style.css", "app.js", "lint.mjs", "favicon.svg", "fonts/fonts.css",
          "docs/img/om-console-1000.png", "docs/img/om-console-390.png")
STAMP = re.compile(r'(?P<pre>(?:href|src)=")(?P<path>[^"?#]+)(?:\?v=[0-9a-f]+)?(?P<post>")')
# A <source srcset> is an asset URL too, and a phone-only capture with no version token
# is exactly the file a cache would serve stale. The descriptor is optional here.
STAMP_SRCSET = re.compile(r'(?P<pre>srcset=")(?P<path>[^"?#\s]+)(?:\?v=[0-9a-f]+)?(?P<post>")')
IMPORT = re.compile(r'(?P<pre>from\s+"\./)(?P<path>[^"?#]+)(?:\?v=[0-9a-f]+)?(?P<post>")')


def digest(rel: str) -> str:
    # Content, not the checkout's line endings: see scripts/file_bytes.py. A CRLF checkout
    # made every stamp look stale.
    return file_bytes.sha256(os.path.join(ROOT, rel))[:10]


def stamp_text(text: str) -> str:
    def replace(match):
        rel = match.group("path").lstrip("./")
        if rel not in ASSETS:
            return match.group(0)
        return "%s%s?v=%s%s" % (match.group("pre"), match.group("path"), digest(rel), match.group("post"))

    text = STAMP.sub(replace, text)
    text = STAMP_SRCSET.sub(replace, text)
    return IMPORT.sub(replace, text)


def main() -> int:
    check = "--check" in sys.argv[1:]
    pages = [p for p in sorted(os.listdir(ROOT)) if p.endswith(".html")]
    stale = []
    for page in pages:
        path = os.path.join(ROOT, page)
        with open(path, encoding="utf-8") as fh:
            before = fh.read()
        after = stamp_text(before)
        if after != before:
            stale.append(page)
            if not check:
                atomic_io.write_text(path, after)
    if check:
        if stale:
            print("stale asset stamps in: %s (run python3 scripts/stamp_assets.py)" % ", ".join(stale),
                  file=sys.stderr)
            return 1
        print("asset stamps match the files (%d pages)" % len(pages))
        return 0
    print("stamped %d of %d pages" % (len(stale), len(pages)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
