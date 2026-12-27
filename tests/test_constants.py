"""A published constant is named, and naming it moves no score.

Every implementation of an algorithm contains its constants, so a rule built on one
matches libraries unrelated to the target. The check says which constant it is; it
carries weight 0, like OM111, because it is a different kind of statement from the
scored properties.
"""

import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import overmatch  # noqa: E402


class Constants(unittest.TestCase):
    def test_a_hex_string_without_wildcards_decodes(self):
        self.assertEqual(overmatch.hex_bytes("{ 01 23 45 67 }"), b"\x01\x23\x45\x67")

    def test_a_hex_string_with_a_wildcard_is_not_a_constant(self):
        self.assertIsNone(overmatch.hex_bytes("{ 01 23 ?? 67 }"))
        self.assertIsNone(overmatch.hex_bytes("{ 01 23 [2-4] 67 }"))

    def test_the_md5_iv_is_named(self):
        self.assertEqual(overmatch.constant_for(bytes.fromhex("01234567")),
                         "the MD5 initialisation vector, word 1")

    def test_a_unique_literal_is_not_a_constant(self):
        self.assertIsNone(overmatch.constant_for(b"family_only_marker_9f3a"))

    def test_the_finding_names_the_constant_and_carries_no_weight(self):
        rule = overmatch.lint_text(
            'rule R : t\n{\n    meta:\n        description = "d"\n'
            '    strings:\n        $iv = { 01 23 45 67 }\n'
            '        $u = "family_only_marker_9f3a"\n'
            '    condition:\n        all of them\n}\n')[0]
        named = [f for f in rule["findings"] if f["id"] == "OM112"]
        self.assertEqual(len(named), 1)
        self.assertIn("MD5 initialisation vector, word 1", named[0]["detail"])
        self.assertEqual(named[0]["weight"], 0)
        self.assertEqual(overmatch.FINDINGS["OM112"]["weight"], 0)

    def test_the_two_builds_carry_the_same_table(self):
        # The browser build is a hand-written copy; a constant added to one and not
        # the other is a page that disagrees with the CLI about the same rule.
        import re
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        with open(os.path.join(root, "lint.mjs"), encoding="utf-8") as fh:
            js = fh.read()
        for name, _value in overmatch.CONSTANTS:
            self.assertIn(name, js, "lint.mjs is missing %r" % name)


if __name__ == "__main__":
    unittest.main()
