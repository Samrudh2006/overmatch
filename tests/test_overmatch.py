#!/usr/bin/env python3
"""Fixture tests for overmatch.py.

Every fixture has an expected score, band and finding set in expected.json.
The same file drives tests/parity.mjs, so the Python build and the browser
build are pinned to one set of answers.

    python3 tests/test_overmatch.py
"""
import json
import os
import subprocess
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

    def test_structure_checks_match_the_shared_expectation(self):
        """Both builds must report the same "would not compile" subset."""
        with open(os.path.join(HERE, "expected-structure.json"), encoding="utf-8") as fh:
            want = json.load(fh)
        for name, rows in sorted(want.items()):
            got = [[r["rule"], [i["code"] for i in r["structure"]]]
                   for r in overmatch.lint_file(os.path.join(HERE, "fixtures", name))]
            self.assertEqual(got, rows, f"{name} structure changed")

    def test_every_structural_code_is_a_rule_libyara_rejects(self):
        """A code means "this would not compile", so libyara must reject it.

        The other direction is not claimed: a rule with no code can still be
        rejected, which is why the console calls this a subset. Two false
        positives shipped here before this test existed - a wildcard reference
        read as a plain identifier, and several anonymous strings read as a
        duplicate - and each one told the reader a compiling rule was broken.
        """
        try:
            import yara
        except ImportError:
            self.skipTest("yara-python is not installed here")
        for name in sorted(self.expected):
            text = open(os.path.join(HERE, "fixtures", name), encoding="utf-8").read()
            for rule_name, tags, start, end, _line, _body_line in overmatch.find_rules(text):
                body = text[start:end]
                codes = [i["code"] for i in overmatch.lint_rule(rule_name, tags, body)["structure"]]
                if not codes:
                    continue
                try:
                    yara.compile(source=body.strip())
                except yara.Error:
                    continue
                self.fail("%s: %s is reported as %s and libyara compiles it"
                          % (name, rule_name, ", ".join(codes)))

    def test_an_index_file_says_where_its_rules_are(self):
        """An include-only file is not empty, and "no rules found" alone reads like one.

        Every index file in both corpora lints to zero rules, because the rules it
        names are linted as their own files. The message has to say that instead of
        leaving a reader to conclude the file is blank.
        """
        import subprocess
        import tempfile

        # --benign checks for yara-python before it reads the directory, so on a
        # machine without it every one of these exits 0 with the dependency
        # message and this test would report a defect that is a missing module.
        # The other yara tests skip the same way; CI installs ".[match]" and runs
        # this for real.
        try:
            import yara  # noqa: F401
        except ImportError:
            self.skipTest("yara-python is not installed here: python3 -m pip install '.[match]'")

        with tempfile.TemporaryDirectory() as tmp:
            index = os.path.join(tmp, "index.yar")
            with open(index, "w", encoding="utf-8") as fh:
                fh.write('include "one.yar"\ninclude "two.yar"\n')
            proc = subprocess.run(
                [sys.executable, os.path.join(ROOT, "overmatch.py"), index],
                capture_output=True, text=True)
        self.assertEqual(proc.returncode, 2, proc.stderr)
        self.assertIn("no rules found", proc.stderr)
        self.assertIn("includes 2 file(s)", proc.stderr)
        self.assertIn("one.yar", proc.stderr)
        self.assertIn("does not follow include directives", proc.stderr)

    def test_a_baseline_lets_a_repo_adopt_the_gate(self):
        """A rule that is already bad should not block adoption of the CI gate.

        `--fail-on` on its own fails a repository the first time it runs, because
        every rule it already has counts. A baseline records those scores, and with
        `--baseline` the run fails only on a rule that is new or got worse.
        """
        import subprocess
        import tempfile

        clean = ('rule Adoptable : test\n{\n    meta:\n        description = "one string"\n'
                 '    strings:\n        $a = "a long enough marker"\n    condition:\n'
                 '        $a and filesize < 1MB and uint16(0) == 0x5a4d\n}\n')
        worse = clean.replace('"a long enough marker"', '"MZ"')

        with tempfile.TemporaryDirectory() as tmp:
            rule = os.path.join(tmp, "r.yar")
            base = os.path.join(tmp, "b.json")

            def run(*args):
                return subprocess.run([sys.executable, os.path.join(ROOT, "overmatch.py"), tmp] + list(args),
                                      capture_output=True, text=True)

            with open(rule, "w", encoding="utf-8") as fh:
                fh.write(clean)
            self.assertEqual(run("--fail-on", "moderate").returncode, 0)
            with open(rule, "w", encoding="utf-8") as fh:
                fh.write(worse)
            self.assertEqual(run("--fail-on", "moderate").returncode, 1,
                             "a moderate rule fails the gate without a baseline")
            # Adoption: the baseline records the bad rule, so it does not fail.
            self.assertEqual(run("--write-baseline", base).returncode, 0)
            self.assertEqual(run("--baseline", base, "--fail-on", "moderate").returncode, 0,
                             "a rule the baseline already records must not fail the run")

            # A regression: baseline the clean version, then make the rule worse.
            clean_base = os.path.join(tmp, "clean.json")
            with open(rule, "w", encoding="utf-8") as fh:
                fh.write(clean)
            self.assertEqual(run("--write-baseline", clean_base).returncode, 0)
            with open(rule, "w", encoding="utf-8") as fh:
                fh.write(worse)
            proc = run("--baseline", clean_base, "--fail-on", "moderate")
            self.assertEqual(proc.returncode, 1, "a rule that got worse must fail the run")
            self.assertIn("worse", proc.stdout)
            self.assertIn("Adoptable", proc.stdout)

    def test_a_bad_baseline_is_a_usage_error_not_a_traceback(self):
        """The flag a CI script passes must fail cleanly when it points at nothing.

        Passing a path that is not a baseline (a README, a truncated file) used to
        raise a NameError and print a stack trace; a reader cannot act on that, and
        exit code 2 is what the tool documents for a usage or read error.
        """
        import subprocess
        import tempfile

        with tempfile.TemporaryDirectory() as tmp:
            rule = os.path.join(tmp, "r.yar")
            with open(rule, "w", encoding="utf-8") as fh:
                fh.write('rule R : t\n{\n    meta:\n        description = "x"\n'
                         '    strings:\n        $a = "a long enough marker"\n'
                         '    condition:\n        $a and filesize < 1MB\n}\n')
            not_a_baseline = os.path.join(tmp, "notes.txt")
            with open(not_a_baseline, "w", encoding="utf-8") as fh:
                fh.write("this is not json\n")
            for path in (not_a_baseline, os.path.join(tmp, "missing.json")):
                proc = subprocess.run(
                    [sys.executable, os.path.join(ROOT, "overmatch.py"), rule, "--baseline", path],
                    capture_output=True, text=True)
                self.assertEqual(proc.returncode, 2, proc.stdout + proc.stderr)
                self.assertIn("cannot use the baseline", proc.stderr)
                self.assertNotIn("Traceback", proc.stderr)

    def test_benign_scan_refuses_a_set_it_could_not_read(self):
        """`--benign` must not answer "0 rules fired" over nothing.

        A mistyped path, a file instead of a directory, an empty directory and a
        file with no read permission all used to exit 0 with "0 rules fired", which
        reads like a clean result. Each one is a usage error now.
        """
        import subprocess
        import tempfile

        with tempfile.TemporaryDirectory() as tmp:
            empty = os.path.join(tmp, "empty")
            os.makedirs(empty)
            one_file = os.path.join(tmp, "a.txt")
            with open(one_file, "w", encoding="utf-8") as fh:
                fh.write("harmless\n")
            missing = os.path.join(tmp, "nope")

            def run(target):
                return subprocess.run(
                    [sys.executable, os.path.join(ROOT, "overmatch.py"),
                     os.path.join(HERE, "fixtures", "good.yar"), "--benign", target],
                    capture_output=True, text=True)

            for target in (missing, one_file, empty):
                proc = run(target)
                self.assertEqual(proc.returncode, 2, "%s: %s" % (target, proc.stderr))
                self.assertNotIn("Traceback", proc.stderr)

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

    def test_a_lint_only_refresh_takes_one_benign_set(self):
        entries = [
            {"benign": "aaa", "files": ["r1", "r2"], "matches": {"R": ["b1"]}},
            {"benign": "bbb", "files": ["r1", "r2"], "matches": {"R": ["b1", "b2"]}},
        ]
        matches, key, problems = self.measure.matches_from_cache(["r1", "r2"], entries)
        self.assertEqual(problems, [])
        self.assertIn(key, ("aaa", "bbb"))
        self.assertEqual(len(matches["R"]), 1, "two scans must not be averaged into one count")

    def test_a_cache_that_misses_a_compiled_file_is_refused(self):
        entries = [{"benign": "aaa", "files": ["r1"], "matches": {}}]
        matches, key, problems = self.measure.matches_from_cache(["r1", "r2"], entries)
        self.assertTrue(problems)
        self.assertIn("cached scan covers", problems[0])

    def test_a_file_in_two_chunks_of_one_set_is_refused(self):
        entries = [
            {"benign": "aaa", "files": ["r1"], "matches": {}},
            {"benign": "aaa", "files": ["r1"], "matches": {}},
        ]
        matches, key, problems = self.measure.matches_from_cache(["r1"], entries)
        self.assertTrue(problems)
        self.assertIn("more than one cached chunk", problems[0])


class PageNumberTests(unittest.TestCase):
    """The page's figures must be the ones the committed measurement produces."""

    def test_the_page_numbers_match_the_measurement(self):
        import subprocess
        import sys
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        result = subprocess.run([sys.executable, os.path.join(root, "scripts", "check_page.py")],
                                cwd=root, capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)




class BracesInStrings(unittest.TestCase):
    """A literal containing a brace used to swallow the rest of the file.

    find_rules matched braces in the raw text, so `$a = "type={"` opened a brace that
    never closed, the body scan ran to the end of the file and the rule was dropped:
    15 corpus files parsed as zero rules and 46 more lost rules, which is 288 rules
    the published count never included.
    """

    def test_a_rule_with_braces_in_its_literals_is_found(self):
        with open(os.path.join("tests", "fixtures", "braces_in_strings.yar"), encoding="utf-8") as fh:
            text = fh.read()
        rules = overmatch.find_rules(text)
        self.assertEqual([r[0] for r in rules], ["Braces_In_Strings"])

    def test_the_rule_still_gets_its_findings(self):
        with open(os.path.join("tests", "fixtures", "braces_in_strings.yar"), encoding="utf-8") as fh:
            linted = overmatch.lint_text(fh.read())
        self.assertEqual(len(linted), 1)
        self.assertTrue(linted[0]["findings"])

    def test_a_brace_in_a_string_does_not_end_the_rule_early(self):
        text = 'rule A : t\n{\n    strings:\n        $a = "}"\n    condition:\n        $a\n}\nrule B : t\n{\n    strings:\n        $b = "x"\n    condition:\n        $b\n}\n'
        self.assertEqual([r[0] for r in overmatch.find_rules(text)], ["A", "B"])


class ChangedMode(unittest.TestCase):
    """--changed lints what a git ref differs from, and says so when the answer is none.

    It exists so a repository can gate rule changes without a workflow file. The three
    behaviours that matter are pinned: nothing changed exits 0 rather than failing on an
    empty list, a new rule file is found even though git does not track it yet, and a
    ref git does not know exits 2 instead of linting nothing and reporting success.
    """

    def setUp(self):
        import tempfile
        self.tmp = tempfile.TemporaryDirectory()
        self.repo = self.tmp.name
        self.git("init", "-q", ".")
        self.git("config", "user.email", "t@example.invalid")
        self.git("config", "user.name", "t")
        with open(os.path.join(HERE, "fixtures", "good.yar"), encoding="utf-8") as fh:
            good = fh.read()
        with open(os.path.join(self.repo, "good.yar"), "w", encoding="utf-8") as fh:
            fh.write(good)
        self.git("add", ".")
        self.git("commit", "-qm", "base")

    def tearDown(self):
        self.tmp.cleanup()

    def git(self, *args):
        subprocess.run(["git"] + list(args), cwd=self.repo, check=True,
                       capture_output=True, text=True)

    def run_cli(self, *args):
        return subprocess.run([sys.executable, os.path.join(ROOT, "overmatch.py")] + list(args),
                              cwd=self.repo, capture_output=True, text=True)

    def write_bad_rule(self, name="new.yar"):
        with open(os.path.join(self.repo, name), "w", encoding="utf-8") as fh:
            fh.write('rule New_Bad\n{\n    strings:\n        $a = "MZ"\n    condition:\n        $a\n}\n')

    def test_nothing_changed_exits_zero(self):
        proc = self.run_cli("--changed", "HEAD", "--fail-on", "high")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("nothing to lint", proc.stderr)

    def test_an_untracked_rule_file_is_linted_and_can_fail_the_gate(self):
        self.write_bad_rule()
        proc = self.run_cli("--changed", "HEAD", "--fail-on", "high")
        self.assertEqual(proc.returncode, 1, proc.stderr)
        self.assertIn("New_Bad", proc.stdout)

    def test_the_machine_formats_stay_parseable(self):
        self.write_bad_rule()
        for flag in ("--json", "--sarif"):
            proc = self.run_cli("--changed", "HEAD", flag)
            json.loads(proc.stdout)  # the "linting N file(s)" line must not land here

    def test_an_unknown_ref_is_a_usage_error(self):
        proc = self.run_cli("--changed", "no-such-ref")
        self.assertEqual(proc.returncode, 2)
        self.assertIn("cannot diff against", proc.stderr)

    def test_paths_and_changed_together_are_refused(self):
        proc = self.run_cli("good.yar", "--changed", "HEAD")
        self.assertEqual(proc.returncode, 2)


class LineNumbers(unittest.TestCase):
    """A finding has to say where in the file its rule lives.

    The line comes from find_rules, which matches the `rule NAME` line in the masked
    text, so it is read rather than estimated. bad.yar holds two rules and the second
    starts on line 10; both numbers are pinned here because a code-scanning alert with
    the wrong line is worse than one with no line - it sends the reviewer elsewhere.
    """

    def test_rules_report_the_line_they_start_on(self):
        with open(os.path.join(HERE, "fixtures", "bad.yar"), encoding="utf-8") as fh:
            text = fh.read()
        rows = overmatch.lint_text(text)
        self.assertEqual([(r["rule"], r["line"]) for r in rows],
                         [("Bad_Generic_MZ", 1), ("Bad_Hex_Wild", 10)])

    def test_a_string_finding_lands_on_its_own_string(self):
        with open(os.path.join(HERE, "fixtures", "bad.yar"), encoding="utf-8") as fh:
            text = fh.read()
        lines = text.splitlines()
        rows = overmatch.lint_text(text)
        placed = [(f["id"], f["line"]) for f in rows[0]["findings"] if "line" in f]
        self.assertEqual(placed, [("OM101", 4), ("OM105", 5)])
        self.assertIn('$a = "MZ"', lines[3])
        self.assertIn("$b =", lines[4])

    def test_the_text_output_shows_the_finding_line(self):
        import contextlib
        import io as _io
        with open(os.path.join(HERE, "fixtures", "bad.yar"), encoding="utf-8") as fh:
            rows = overmatch.lint_text(fh.read())
        # render_text's stream defaults to sys.stdout, bound at definition time, so a
        # redirect would capture nothing: the buffer is passed in instead.
        buf = _io.StringIO()
        overmatch.render_text(rows, buf)
        out = buf.getvalue()
        self.assertIn("line 4", out)
        self.assertIn("line 5", out)
        # a rule-level finding must not invent one
        for line in out.splitlines():
            if "OM103" in line or "OM109" in line or "OM110" in line:
                self.assertNotIn("line ", line, line)

    def test_a_rule_level_finding_carries_no_line_of_its_own(self):
        with open(os.path.join(HERE, "fixtures", "bad.yar"), encoding="utf-8") as fh:
            rows = overmatch.lint_text(fh.read())
        rule_level = [f for f in rows[0]["findings"] if f["id"] in ("OM103", "OM109", "OM110")]
        self.assertTrue(rule_level)
        for finding in rule_level:
            self.assertNotIn("line", finding)

    def test_the_line_is_the_rule_line_not_the_brace(self):
        text = "// comment\n\nrule Spaced\n{\n    condition:\n        true\n}\n"
        self.assertEqual(overmatch.lint_text(text)[0]["line"], 3)


class SarifOutput(unittest.TestCase):
    """--sarif has to be a document a code-scanning upload accepts.

    The point of the format is that something else reads it, so the test checks the
    things that reader relies on: the version and schema, that every result names a
    rule the driver declares, that the level is one of SARIF's three, and that every
    result carries a location. A result pointing at a rule id the driver never
    declared is rejected by GitHub's upload with no useful message, which is why it
    is checked here rather than discovered there.
    """

    def sarif(self, *extra):
        proc = subprocess.run([sys.executable, os.path.join(ROOT, "overmatch.py"),
                               os.path.join(HERE, "fixtures"), "--sarif"] + list(extra),
                              capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        return json.loads(proc.stdout)

    def test_the_document_declares_itself(self):
        doc = self.sarif()
        self.assertEqual(doc["version"], "2.1.0")
        self.assertIn("sarif", doc["$schema"])
        self.assertEqual(doc["runs"][0]["tool"]["driver"]["name"], "overmatch")

    def test_every_result_names_a_declared_rule(self):
        run = self.sarif()["runs"][0]
        declared = {r["id"] for r in run["tool"]["driver"]["rules"]}
        self.assertTrue(run["results"], "the fixtures produce no findings at all")
        for result in run["results"]:
            self.assertIn(result["ruleId"], declared)
            self.assertEqual(run["tool"]["driver"]["rules"][result["ruleIndex"]]["id"],
                             result["ruleId"])
            self.assertIn(result["level"], ("error", "warning", "note"))
            uri = result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
            self.assertTrue(uri.endswith((".yar", ".yara")), uri)

    def test_one_result_per_finding_not_per_rule(self):
        run = self.sarif()["runs"][0]
        proc = subprocess.run([sys.executable, os.path.join(ROOT, "overmatch.py"),
                               os.path.join(HERE, "fixtures"), "--json"],
                              capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        rules = json.loads(proc.stdout)["rules"]
        self.assertEqual(len(run["results"]), sum(len(r["findings"]) for r in rules))

    def test_json_and_sarif_cannot_both_be_asked_for(self):
        proc = subprocess.run([sys.executable, os.path.join(ROOT, "overmatch.py"),
                               os.path.join(HERE, "fixtures"), "--json", "--sarif"],
                              capture_output=True, text=True)
        self.assertEqual(proc.returncode, 2)
        self.assertIn("not allowed with", proc.stderr)


if __name__ == "__main__":
    # The last thing in the file, so unittest discovers every class above it. This
    # runner used to sit above BracesInStrings and silently skipped the three tests
    # that guard the 288-rule parser fix: 17 tests ran out of 20 in this file.
    unittest.main(verbosity=2)
