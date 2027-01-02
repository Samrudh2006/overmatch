#!/usr/bin/env python3
"""The landing example's score must still be the one recorded on disk.

index.html lints a bundled weak rule as the page loads, so the score a reader
sees is computed in their tab. results/landing-sample.json is the same linter on
the same rule, written by scripts/measure_landing_sample.mjs. This refuses a
commit where the two disagree - which happens the moment the linter's weights
move or one copy of the example is edited and the other is not.

    python3 scripts/check_landing_sample.py
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def main() -> int:
    node = shutil.which("node")
    if not node:
        # The example's score was not measured, so this is cannot-decide: a 0 would report an
        # unmeasured page as a checked one.
        print("cannot decide: node is not installed, so the landing example's score is unproven "
              "here", file=sys.stderr)
        return 3
    result = subprocess.run(
        [node, os.path.join(ROOT, "scripts", "measure_landing_sample.mjs"), "--check"],
        cwd=ROOT, capture_output=True, text=True,
    )
    sys.stdout.write(result.stdout)
    sys.stderr.write(result.stderr)
    return result.returncode


if __name__ == "__main__":
    sys.exit(main())
