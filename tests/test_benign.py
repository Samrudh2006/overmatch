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


class BenignFindings(unittest.TestCase):
    """A rule that fires on a benign file through an unnamed literal gets OM111."""

    def rule(self):
        return overmatch.lint_text(
            'rule R : t\n{\n    meta:\n        description = "d"\n'
            '    strings:\n        $a = "From:"\n        $b = "To:"\n'
            '    condition:\n        any of them\n}\n')[0]

    def strings(self):
        return [
            {"identifier": "$a", "files": ["/b/x.py"],
             "example": {"file": "/b/x.py", "offset": 740, "bytes": "From:"}},
            {"identifier": "$b", "files": ["/b/x.py"],
             "example": {"file": "/b/x.py", "offset": 735, "bytes": "To:"}},
        ]

    def test_names_the_string_the_file_matched(self):
        found = overmatch.benign_findings(self.rule(), self.strings())
        details = [f["detail"] for f in found]
        self.assertEqual(len(found), 1, details)
        self.assertIn("$a matched x.py at offset 740", details[0])
        self.assertEqual(found[0]["evidence"], "From:")

    def test_a_string_a_finding_already_names_is_not_repeated(self):
        # $b is 3 bytes, so OM101 already names it; only $a is unnamed here.
        found = overmatch.benign_findings(self.rule(), self.strings())
        self.assertEqual([f["detail"].split()[0] for f in found], ["$a"])

    def test_it_carries_no_weight_so_no_published_score_moves(self):
        rule = self.rule()
        before = rule["score"]
        for finding in overmatch.benign_findings(rule, self.strings()):
            rule["findings"].append(finding)
        self.assertEqual(rule["score"], before)
        self.assertEqual(overmatch.FINDINGS["OM111"]["weight"], 0)
