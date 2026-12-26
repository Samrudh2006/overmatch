#!/usr/bin/env python3
"""The console script has to work, not only the module.

`pip install .` puts an `overmatch` command on PATH; this test finds it and runs
it on the shipped fixtures, so a packaging mistake fails here instead of in a
demo. It skips (loudly) when the package is not installed.
"""
import json
import os
import shutil
import subprocess
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
def _find(name):
    """The command next to this interpreter first, then PATH: a venv's own script
    is the one just installed, and a test should not depend on PATH order."""
    beside = os.path.join(os.path.dirname(sys.executable), name)
    if os.path.exists(beside):
        return beside
    return shutil.which(name)

CMD = _find("overmatch")
FIXTURES = os.path.join(HERE, "fixtures")


class TestConsoleScript(unittest.TestCase):
    def setUp(self):
        if not CMD:
            self.skipTest("overmatch is not installed; run `pip install .` first")

    def test_version_comes_from_the_package(self):
        p = subprocess.run([CMD, "--version"], capture_output=True, text=True)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertIn("overmatch 1.0.0", p.stdout)

    def test_lints_a_fixture_as_json(self):
        p = subprocess.run([CMD, os.path.join(FIXTURES, "good.yar"), "--json"],
                           capture_output=True, text=True)
        self.assertEqual(p.returncode, 0, p.stderr)
        data = json.loads(p.stdout)
        self.assertEqual(data["tool"], "overmatch")
        self.assertGreaterEqual(data["summary"]["rules"], 1)
        self.assertIn("band", data["rules"][0])

    def test_fail_on_returns_one(self):
        p = subprocess.run([CMD, FIXTURES, "--fail-on", "low"],
                           capture_output=True, text=True)
        self.assertEqual(p.returncode, 1, p.stdout + p.stderr)

    def test_a_missing_path_is_an_error_not_a_pass(self):
        p = subprocess.run([CMD, os.path.join(FIXTURES, "no-such.yar")],
                           capture_output=True, text=True)
        self.assertEqual(p.returncode, 2)
        self.assertIn("overmatch:", p.stderr)


if __name__ == "__main__":
    unittest.main(verbosity=2)
