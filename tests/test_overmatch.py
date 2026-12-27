#!/usr/bin/env python3
"""Fixture tests for overmatch.py.

Every fixture has an expected score, band and finding set in expected.json.
The same file drives tests/parity.mjs, so the Python build and the browser
build are pinned to one set of answers.

    python3 tests/test_overmatch.py
"""
import json
import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

import overmatch  # noqa: E402


class FixtureTests(unittest.TestCase):
    def setUp(self):
        with open(os.path.join(HERE, "expected.json"), encoding="utf-8") as fh:
            self.expected = json.load(fh)

    def test_every_fixture_matches_expected(self):
        for name, want in sorted(self.expected.items()):
            got = overmatch.lint_file(os.path.join(HERE, "fixtures", name))
            got_rows = [[r["rule"], r["score"], r["band"], [f["id"] for f in r["findings"]]] for r in got]
            self.assertEqual(got_rows, want, f"{name} changed")

    def test_clean_rule_scores_zero(self):
        got = overmatch.lint_file(os.path.join(HERE, "fixtures", "good.yar"))
        self.assertEqual(got[0]["score"], 0)
        self.assertEqual(got[0]["findings"], [])

    def test_score_is_capped(self):
        text = """
rule Everything : t
{
    strings:
        $a = "MZ"
        $b = "cmd.exe" nocase
    condition:
        any of them
}
"""
        res = overmatch.lint_text(text)
        self.assertLessEqual(res[0]["score"], 100)


class ScanIntegrityTests(unittest.TestCase):
    """A scan that compiled nothing must not look like a clean measurement.

    One run reported 0 of 18,537 rules matching because a larger chunk of rule
    files failed to compile as a set and the scan skipped it. These tests pin
    the guard that refuses to publish that shape of result.
    """

    def setUp(self):
        try:
            import yara  # noqa: F401
        except ImportError:
            self.skipTest("measure.py needs yara-python: python3 -m pip install '.[match]'")
        import importlib.util
        import os
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        spec = importlib.util.spec_from_file_location("measure_mod", os.path.join(root, "measure.py"))
        self.measure = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.measure)

    def test_zero_compiled_is_refused(self):
        problems = self.measure.scan_integrity(0, [], None)
        self.assertTrue(problems)
        self.assertIn("compiled 0 rule files", problems[0])

    def test_a_failed_chunk_is_refused(self):
        problems = self.measure.scan_integrity(1251, ["chunk 500: invalid syntax"], None)
        self.assertTrue(problems)
        self.assertIn("failed to compile", problems[0])

    def test_a_drop_against_the_previous_run_is_refused(self):
        problems = self.measure.scan_integrity(900, [], 1251)
        self.assertTrue(problems)
        self.assertIn("fewer than the previous run", problems[0])

    def test_a_clean_run_passes(self):
        self.assertEqual(self.measure.scan_integrity(1251, [], 1251), [])
        self.assertEqual(self.measure.scan_integrity(1251, [], None), [])


class PageNumberTests(unittest.TestCase):
    """The page's figures must be the ones the committed measurement produces."""

    def test_the_page_numbers_match_the_measurement(self):
        import subprocess
        import sys
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        result = subprocess.run([sys.executable, os.path.join(root, "scripts", "check_page.py")],
                                cwd=root, capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)


if __name__ == "__main__":
    # Last line of the file on purpose: unittest.main() discovers the classes
    # defined above it, so a guard in the middle of the file silently skipped
    # every test defined below it - which is what the CI step was running.
    unittest.main(verbosity=2)
