import unittest
from pathlib import Path
from unittest.mock import patch

from yara_lint import CHECKS, Rule, _scan_benign, lint_rule, parse_rules


class YaraLintTests(unittest.TestCase):
    def test_exactly_ten_weighted_checks_have_fix_guidance(self):
        self.assertEqual(len(CHECKS), 10)
        self.assertTrue(all(check.weight > 0 and check.fix for check in CHECKS))

    def test_parses_multiple_rules_and_ignores_braces_in_comments_and_literals(self):
        source = r'''
// rule ignored { }
rule First {
    strings:
        $a = "}"
        $b = "safe"
    condition:
        filesize < 10KB and all of them
}
rule Second {
    condition:
        true
}
'''
        rules = parse_rules(source)
        self.assertEqual([rule.name for rule in rules], ["First", "Second"])
        self.assertEqual(rules[0].line, 3)

    def test_flags_weak_indicators_with_weighted_fixable_findings(self):
        rule = Rule(
            "TooBroad",
            '''
meta:
    description = "test"
    author = "tester"
    reference = "example"
strings:
    $a = "MZ"
    $b = /foo.*/
condition:
    any of them
''',
            1,
        )
        findings = {finding.check_id: finding for finding in lint_rule(rule)}
        self.assertEqual(
            set(findings),
            {"short-literal", "common-literal", "broad-regex", "weak-condition", "no-size-guard"},
        )
        self.assertTrue(all(finding.weight > 0 and finding.fix for finding in findings.values()))

    def test_reports_missing_sections_and_metadata(self):
        findings = {finding.check_id for finding in lint_rule(Rule("Empty", "", 1))}
        self.assertEqual(
            findings,
            {"missing-meta", "missing-strings", "few-strings", "missing-condition"},
        )

    def test_ignores_commented_metadata_and_string_declarations(self):
        rule = Rule(
            "Commented",
            '''
meta:
    // author = "not really"
    description = "test"
    reference = "example"
strings:
    // $a = "commented"
    $b = "indicator"
condition:
    filesize < 10KB and $b
''',
            1,
        )
        findings = {finding.check_id for finding in lint_rule(rule)}
        self.assertIn("incomplete-meta", findings)
        self.assertIn("few-strings", findings)

    def test_benign_scan_returns_matching_rule_and_file(self):
        result = unittest.mock.Mock(returncode=0, stdout="Example /samples/clean.bin\n", stderr="")
        with patch("yara_lint.shutil.which", return_value="/usr/bin/yara"), patch(
            "yara_lint.subprocess.run", return_value=result
        ) as run:
            hits, errors = _scan_benign(
                [Path("/rules/test.yar")],
                [Path("/samples")],
            )
        self.assertEqual(errors, [])
        self.assertEqual(hits[0]["rule"], "Example")
        self.assertEqual(hits[0]["file"], "/samples/clean.bin")
        self.assertEqual(run.call_args.args[0], ["/usr/bin/yara", "-r", "/rules/test.yar", "/samples"])


if __name__ == "__main__":
    unittest.main()
