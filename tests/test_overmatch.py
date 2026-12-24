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


if __name__ == "__main__":
    unittest.main(verbosity=2)
