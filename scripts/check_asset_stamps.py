#!/usr/bin/env python3
"""Every local asset reference must carry the hash of the file it points at.

GitHub Pages serves a static file with a ten-minute cache, so an asset whose URL
does not change when its bytes change is a fix that is deployed and invisible.
scripts/stamp_assets.py writes the stamps; this refuses a commit where one is
stale, which is the same thing as a page asking for an app.js that no longer
exists.

    python3 scripts/check_asset_stamps.py
"""

from __future__ import annotations

import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def main() -> int:
    result = subprocess.run(
        [sys.executable, os.path.join(ROOT, "scripts", "stamp_assets.py"), "--check"],
        cwd=ROOT, capture_output=True, text=True,
    )
    sys.stdout.write(result.stdout)
    sys.stderr.write(result.stderr)
    return result.returncode


if __name__ == "__main__":
    sys.exit(main())
