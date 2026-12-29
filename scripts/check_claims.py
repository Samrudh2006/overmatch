#!/usr/bin/env python3
"""Assert, against the page a visitor gets, the things a commit message claimed.

The failure this exists for: an edit script matches a string, replaces it with
something identical or fails on whitespace, the shell chain carries on, the commit
lands, and the message says the section now carries a chart. The script exited 0,
the commit exists, and the page never changed. Three lanes hit it in one morning.

So this asks the artifact, not the process: is the drawing inside the section the
message named, is the block there, does the phone source exist. The claims live in
claims.json next to this file, one per line of the commit message that could be a
lie.

    python3 scripts/check_claims.py            # against the served page
    python3 scripts/check_claims.py --local    # against the checkout, no network

It falls back to the checkout when the fetch fails, and says which it read, so a
sandbox without network still checks something rather than reporting a pass it did
not earn.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import urllib.error
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CLAIMS = os.path.join(ROOT, "scripts", "claims.json")
BASE = "https://samrudh2006.github.io/%s/"
TIMEOUT = 15


def fetch(url: str):
    request = urllib.request.Request(url, headers={"User-Agent": "check-claims"})
    try:
        with urllib.request.urlopen(request, timeout=TIMEOUT) as response:
            return response.read().decode("utf-8", "replace"), None
    except (urllib.error.URLError, OSError, ValueError) as exc:
        return None, str(exc)


def section(html: str, ident: str) -> str | None:
    """The element with this id, from its opening tag to its closing tag.

    Not a parser: the pages here are generated, their sections are not nested
    inside one another, and a claim that needs more than this is a claim that
    should be checked in a browser instead.
    """
    start = re.search(r'<[a-z]+[^>]*id="%s"' % re.escape(ident), html)
    if not start:
        return None
    tag = re.match(r"<([a-z]+)", html[start.start():]).group(1)
    end = html.find("</%s>" % tag, start.end())
    return html[start.start():end] if end != -1 else html[start.start():]


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--local", action="store_true", help="check the checkout, not the served page")
    args = ap.parse_args()

    with open(CLAIMS, encoding="utf-8") as fh:
        config = json.load(fh)
    repo = config["repo"]
    claims = config["claims"]

    cache: dict[str, tuple[str, str]] = {}
    failures = 0
    checked = 0
    source_note = "the checkout" if args.local else "the served page"
    for claim in claims:
        page = claim["page"]
        if page not in cache:
            if args.local:
                with open(os.path.join(ROOT, page), encoding="utf-8") as fh:
                    cache[page] = (fh.read(), "local")
            else:
                text, error = fetch((BASE % repo) + page + "?claims=1")
                if error:
                    with open(os.path.join(ROOT, page), encoding="utf-8") as fh:
                        cache[page] = (fh.read(), "local (fetch failed: %s)" % error[:60])
                        source_note = "the checkout (network unavailable)"
                else:
                    cache[page] = (text, "served")
        html, where = cache[page]
        scope = html
        if claim.get("section"):
            scope = section(html, claim["section"])
            if scope is None:
                print("CLAIMS: %s - the page has no section id=%r, so the claim cannot hold"
                      % (claim["name"], claim["section"]), file=sys.stderr)
                failures += 1
                continue
        checked += 1
        missing = [needle for needle in claim.get("contains", []) if needle not in scope]
        absent = [needle for needle in claim.get("absent", []) if needle in scope]
        if missing:
            print("CLAIMS: %s - missing %s" % (claim["name"], ", ".join(repr(m) for m in missing)),
                  file=sys.stderr)
            failures += 1
        elif absent:
            print("CLAIMS: %s - still carries %s" % (claim["name"], ", ".join(repr(a) for a in absent)),
                  file=sys.stderr)
            failures += 1

    if failures:
        print("CLAIMS: %d of %d claim(s) do not hold on %s" % (failures, checked, source_note),
              file=sys.stderr)
        return 1
    print("claims: %d claim(s) hold on %s" % (checked, source_note))
    return 0


if __name__ == "__main__":
    sys.exit(main())
