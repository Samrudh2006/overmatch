"""The benign scan names the string that matched, not only the file.

A finding tells a rule author their rule is broad. The fact that makes it
fixable is which string an ordinary file actually hit, so scan_benign records
libyara's per-string report. These tests exercise the grouping with plain
objects, so they run without yara-python installed.
"""

import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import overmatch  # noqa: E402


class Instance:
    def __init__(self, offset, data):
        self.offset = offset
        self.matched_data = data


class StringMatch:
    def __init__(self, identifier, instances):
        self.identifier = identifier
        self.instances = instances


class Hit:
    def __init__(self, rule, strings):
        self.rule = rule
        self.strings = strings


class AttributeHits(unittest.TestCase):
    def test_records_identifier_offset_and_bytes(self):
        hits = [Hit("R", [StringMatch("$a", [Instance(64, b"MZ")])])]
        out = overmatch.attribute_hits(hits, "/b/one.bin")
        self.assertEqual(out["R"]["files"], ["/b/one.bin"])
        entry = out["R"]["strings"]["$a"]
        self.assertEqual(entry["files"], ["/b/one.bin"])
        self.assertEqual(entry["example"], {"file": "/b/one.bin", "offset": 64, "bytes": "MZ"})

    def test_a_file_counted_once_per_string_and_per_file(self):
        hits = [
            Hit("R", [StringMatch("$a", [Instance(1, b"ab")])]),
            Hit("R", [StringMatch("$a", [Instance(9, b"cd")])]),
        ]
        out = overmatch.attribute_hits(hits, "/b/one.bin")
        self.assertEqual(out["R"]["files"], ["/b/one.bin"])
        self.assertEqual(len(out["R"]["strings"]["$a"]["files"]), 1)
        # the first offset is kept as the example
        self.assertEqual(out["R"]["strings"]["$a"]["example"]["offset"], 1)

    def test_a_rule_with_no_string_report_still_records_the_file(self):
        out = overmatch.attribute_hits([Hit("R", [])], "/b/x")
        self.assertEqual(out["R"]["files"], ["/b/x"])
        self.assertEqual(out["R"]["strings"], {})

    def test_printable_escapes_bytes_that_are_not_text(self):
        self.assertEqual(overmatch.printable(b"MZ"), "MZ")
        self.assertEqual(overmatch.printable(b"\x00\xff"), "\\x00\\xff")
        self.assertTrue(overmatch.printable(b"A" * 80).endswith("..."))


if __name__ == "__main__":
    unittest.main()
