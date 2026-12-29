#!/usr/bin/env python3
"""Fail when the funnel drawn on the page does not match results/figures.json.

The writer is scripts/make_chart.py; this is the runner's entry point, because
check_all.py enumerates scripts/check_*.py and render_*.py and would not see a
writer by name. Run make_chart.py to regenerate after a figure changes.
"""

from __future__ import annotations

import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.exit(subprocess.call([sys.executable, os.path.join(ROOT, "scripts", "make_chart.py"), "--check"]))
