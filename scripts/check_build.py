#!/usr/bin/env python3
"""Fail when build.json does not describe the page at HEAD.

The writer is scripts/make_build.py; this is the runner's entry point, because
check_all.py enumerates scripts/check_*.py and render_*.py and would not see a
writer by name. Run make_build.py to regenerate after a page edit.
"""

from __future__ import annotations

import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.exit(subprocess.call([sys.executable, os.path.join(ROOT, "scripts", "make_build.py"), "--check"]))
