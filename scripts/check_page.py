#!/usr/bin/env python3
"""The page's figures must be the ones the committed measurement produces.

Overmatch's page is hand-written and results/measurement.json is machine-written,
so a figure can drift from the file it reports. This check compares every number
the page states with the measurement, and fails when the page carries a rule
count, a compile count or a benign-match count that the file does not produce.

Usage:
    python scripts/check_page.py
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
from datetime import datetime

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PAGE = os.path.join(ROOT, "index.html")
RESULTS = os.path.join(ROOT, "results", "measurement.json")


def _day(iso: str) -> str:
    """A stage's run date as it is written on the page: 27 Dec."""
    when = datetime.strptime(iso[:10], "%Y-%m-%d")
    return "%d %s" % (when.day, when.strftime("%b"))


def main() -> int:
    with open(PAGE, encoding="utf-8") as fh:
        page = fh.read()
    with open(RESULTS) as fh:
        m = json.load(fh)

    totals = m["totals"]
    benign = m["benign"]
    literal = m["literal_check"]

    wanted = [
        ("rules linted", "{:,}".format(totals["rules"])),
        # The same count is written in the meta description, where a search result
        # carries it; the strip check does not reach it.
        ("meta description", "Measured on {:,} public rules".format(totals["rules"])),
        # The tagline is hidden below 700px, so the sentence has to survive where it
        # is not decoration: a search result and a shared link.
        ("the tagline in a meta tag", "a linter for YARA rules that fire too easily"),
        ("rule files compiled", "{:,} of {:,}".format(totals["files_compiled"], totals["rule_files"])),
        ("rules flagged", "%.1f%%" % m["summary"]["flagged_pct"]),
        ("benign files scanned", "%d ordinary files scanned" % benign["files"]),
        # The strip pairs figures from two runs. Each figure says which run it
        # came from, so a reader is never left to assume they are one measurement.
        ("strip: lint date", "Linted %s, compiled %s"
         % (_day(m["stages"]["lint"]["run"]), _day(m["stages"]["compile"]["run"]))),
        ("strip: flagged date", "lint re-run %s" % _day(m["stages"]["lint"]["run"])),
        ("strip: scan date", "Scan run %s" % _day(m["stages"]["scan"]["run"])),
        # The dates raise "are these comparable"; the page has to answer it. When
        # every stage ran on one day there is nothing to explain, and the page says
        # that instead - the sentence about the stages that kept an older date would
        # be a false statement about the run.
        ("why the dates differ",
         ("Every stage here carries %s" % _day(m["stages"]["lint"]["run"]))
         if len({_day(m["stages"][k]["run"]) for k in ("lint", "compile", "scan", "literal_check")}) == 1
         else ("those two keep their %s date" % _day(m["stages"]["compile"]["run"]))),
        # The count, not only the percentage: 10,142 and 10,134 both round to
        # 54.7%, so the percentage alone cannot catch a stale count.
        ("rules flagged count", "{:,}".format(m["summary"]["flagged"])),
    ]
    problems = []
    # Every stage carries its own run date. A file with one undated number in it
    # cannot say which run a number came from, and the lint stage is the one
    # that moves whenever the linter does.
    stages = m.get("stages") or {}
    for stage in ("lint", "compile", "scan", "literal_check"):
        run = (stages.get(stage) or {}).get("run")
        if not run:
            problems.append("stage %s has no run date" % stage)
            continue
        try:
            datetime.strptime(run, "%Y-%m-%dT%H:%M:%SZ")
        except ValueError:
            problems.append("stage %s run date %r is not an ISO timestamp" % (stage, run))
    if (stages.get("lint") or {}).get("run") and (stages.get("scan") or {}).get("run"):
        if stages["lint"]["run"] < stages["scan"]["run"]:
            problems.append("the lint stage is older than the scan it is reported with")
    # The strip, cell by cell. A presence check is not enough: 18,537 is written
    # twice on the page, so breaking the headline figure left the check green while
    # the strip said 18,538 and the sentence below it still said 18,537.
    cells = re.findall(r"<div><b>([^<]+)<small>([^<]*)</small></b><i>([^<]*)</i>", page)
    if len(cells) != 3:
        problems.append("the measured strip has %d cells, not 3" % len(cells))
    else:
        expect = [
            ("{:,}".format(totals["rules"]),
             ["{:,} compiled".format(totals["files_compiled"]),
              "{:,}".format(totals["rule_files"])]),
            ("{:,}".format(m["summary"]["flagged"]),
             ["%.1f%%" % m["summary"]["flagged_pct"]]),
            ("%d" % benign["rules_matching_any"], ["%d benign files" % benign["files"]]),
        ]
        for index, (headline, notes) in enumerate(expect):
            got_headline, _small, got_note = cells[index]
            if got_headline != headline:
                problems.append("strip cell %d says %r; the measurement produces %r"
                                % (index + 1, got_headline, headline))
            for note in notes:
                if note not in got_note:
                    problems.append("strip cell %d does not carry %r" % (index + 1, note))

    for name, rendered in wanted:
        if rendered not in page:
            problems.append("%s: the measurement produces %r and the page does not show it" % (name, rendered))

    # The fixture and rule counts the page states under the tool must be the
    # ones tests/expected.json holds: a suite that grew from 6 rules to 15 while
    # the page still said 6 is a number nobody would check by hand.
    # The parity size is stated in three hand-written files. One guard for all
    # three, because the sentence went stale in two of them at once.
    parity_path = os.path.join(ROOT, "tests", "expected.json")
    if os.path.exists(parity_path):
        with open(parity_path, encoding="utf-8") as fh:
            parity = json.load(fh)
        nfix, nrules = len(parity), sum(len(v) for v in parity.values())
        wanted_sentences = [
            ("index.html", "runs both over %d fixtures and %d rules" % (nfix, nrules)),
            ("README.md", "reports %d fixtures, %d rules, 0 mismatches" % (nfix, nrules)),
            ("FACTS.md", "## 8. Browser and CLI agree: %d fixtures, %d rules, 0 mismatches"
             % (nfix, nrules)),
            # The banner's count is a placeholder filled from the parity data, so what
            # is checked here is that it stayed a template rather than a typed number.
            ("banner.html", "{{fixtures}} fixtures &middot; 0 mismatches"),
        ]
        for name, sentence in wanted_sentences:
            path = os.path.join(ROOT, name)
            if not os.path.exists(path):
                continue
            with open(path, encoding="utf-8") as fh:
                body = fh.read()
            if sentence not in body:
                problems.append("%s does not state the current parity size (%r)"
                                % (name, sentence))

    # The attribution figures on the page and in FACTS come from
    # results/benign-strings.json, which is written by the scan itself.
    attribution_path = os.path.join(ROOT, "results", "benign-strings.json")
    if os.path.exists(attribution_path):
        with open(attribution_path, encoding="utf-8") as fh:
            attribution = json.load(fh)
        fired = attribution["rules_fired"]
        attributed = attribution["rules_attributed"]
        flagged = attribution["rules_matched_a_flagged_string"]
        verified = attribution["benign_verified"]
        manifest = attribution["benign_manifest"]
        page_sentence = ("%d of %d benign files still present and hash-checked: %d of the %d rules"
                         % (verified, manifest, attributed, fired))
        if page_sentence not in page:
            problems.append("the page does not state the current attribution run (%r)"
                            % page_sentence)
        if "%d of those matched a string the linter already flags" % flagged not in page:
            problems.append("the page does not state how many matched a flagged string (%d)"
                            % flagged)
        # The page states the same count and the same top literal.
        if "%d distinct literals fired on an ordinary file" % len(attribution.get("unnamed_literals") or []) not in page:
            problems.append("the page does not state the unnamed-literal count")
        # The unnamed-literal table in FACTS is the measurement's own list.
        top = (attribution.get("unnamed_literals") or [{}])[0]
        if top:
            row = "| `%s` | %d |" % (top["literal"].replace("|", "\\|"), top["rule_count"])
            facts_path = os.path.join(ROOT, "FACTS.md")
            if os.path.exists(facts_path):
                with open(facts_path, encoding="utf-8") as fh:
                    if row not in fh.read():
                        problems.append("FACTS.md does not list the top unnamed literal (%r)" % row)

        facts_path = os.path.join(ROOT, "FACTS.md")
        if os.path.exists(facts_path):
            with open(facts_path, encoding="utf-8") as fh:
                facts = fh.read()
            for label, value in (
                ("Rules attributed to a string", attributed),
                ("Attributed rules whose matched string the linter already flags", flagged),
                ("Still present and hash-checked", verified),
            ):
                if "| %s | %d |" % (label, value) not in facts:
                    problems.append("FACTS.md does not state %r as %d" % (label, value))

    # The README's checks table states a severity and a weight for every finding.
    # Both live in overmatch.FINDINGS, so a weight that changes in code and not in
    # the table is a documented number that is wrong.
    sys.path.insert(0, ROOT)
    try:
        import overmatch  # noqa: E402
    except Exception as exc:  # pragma: no cover
        problems.append("could not import overmatch to check the findings table: %s" % exc)
        overmatch = None
    if overmatch is not None:
        readme_path = os.path.join(ROOT, "README.md")
        if os.path.exists(readme_path):
            with open(readme_path, encoding="utf-8") as fh:
                readme = fh.read()
            rows = re.findall(r"^\| (OM\d{3}) \|.*\| (low|medium|high|severe) \| (\d+) \|", readme, re.M)
            if not rows:
                problems.append("README.md has no findings table rows to check")
            seen = set()
            for fid, severity, weight in rows:
                seen.add(fid)
                meta = overmatch.FINDINGS.get(fid)
                if not meta:
                    problems.append("README.md documents %s, which overmatch.py does not define" % fid)
                    continue
                if meta["severity"] != severity:
                    problems.append("README.md says %s is %s; overmatch.py says %s"
                                    % (fid, severity, meta["severity"]))
                if meta["weight"] != int(weight):
                    problems.append("README.md says %s weighs %s; overmatch.py says %d"
                                    % (fid, weight, meta["weight"]))
            for fid in overmatch.FINDINGS:
                if fid not in seen:
                    problems.append("overmatch.py defines %s, which README.md does not document" % fid)
        # A finding the page names has to exist, and the file-backed one may never
        # carry weight: it would make the same rule score differently per caller.
        for fid in set(re.findall(r"\bOM\d{3}\b", page)):
            if fid not in overmatch.FINDINGS:
                problems.append("the page names %s, which overmatch.py does not define" % fid)
        for fid in ("OM111", "OM112"):
            if fid in page and overmatch.FINDINGS.get(fid, {}).get("weight") != 0:
                problems.append("%s is named on the page and must carry weight 0" % fid)

    # Any benign-match figure the page states must be the measured one. The page is
    # markup, so it is flattened first: "27<small> of 18,537</small>" hid a stale
    # count behind a tag until this guard read the text instead of the source.
    flat = re.sub(r"<[^>]+>", " ", page)
    flat = re.sub(r"\s+", " ", flat)
    for match in re.finditer(r"(\d+) of ([\d,]+)", flat):
        count, total = int(match.group(1)), int(match.group(2).replace(",", ""))
        if total == totals["rules"] and count not in (benign["rules_matching_any"], totals["files_compiled"]):
            problems.append("the page states %d of %s rules; the measurement says %d"
                            % (count, match.group(2), benign["rules_matching_any"]))

    # The benign corpus size the page states must be the one the scan recorded.
    for match in re.finditer(r"fired on ([\d,]+) benign files", flat):
        stated = int(match.group(1).replace(",", ""))
        if stated != benign["files"]:
            problems.append("the page states %s benign files; the measurement scanned %d"
                            % (match.group(1), benign["files"]))

    # The dead-string counts are stated in FACTS 8b and in README, and both come
    # from results/dead-strings.json. A count that drifts from the file it names
    # is the same failure the rest of this script exists to catch.
    dead_path = os.path.join(ROOT, "results", "dead-strings.json")
    if os.path.exists(dead_path):
        with open(dead_path, encoding="utf-8") as fh:
            dead = json.load(fh)
        heading = "## 8b. Strings a condition never references: %d across %d rules" % (
            dead["dead_strings"], dead["rules_with_a_dead_string"])
        with open(os.path.join(ROOT, "FACTS.md"), encoding="utf-8") as fh:
            if heading not in fh.read():
                problems.append("FACTS.md does not state the dead-string count (%r)" % heading)
        with open(os.path.join(ROOT, "README.md"), encoding="utf-8") as fh:
            phrase = "%d strings across %d of the %s rules" % (
                dead["dead_strings"], dead["rules_with_a_dead_string"],
                "{:,}".format(dead["rules"]))
            if phrase not in fh.read():
                problems.append("README.md does not state the dead-string count (%r)" % phrase)

    # FACTS section 5 explains the rejected files with a breakdown that comes from
    # results/invalid-classes.json. The explanation was wrong for four runs ("mostly
    # because they include sibling files", when no rejection was an include), so the
    # counts are guarded and the prose cannot part company with the file again.
    classes_path = os.path.join(ROOT, "results", "invalid-classes.json")
    if os.path.exists(classes_path):
        with open(classes_path, encoding="utf-8") as fh:
            classes = {row["class"]: row["count"] for row in json.load(fh)["classes"]}
        with open(os.path.join(ROOT, "FACTS.md"), encoding="utf-8") as fh:
            facts = fh.read()
        for label, key in (("A module field this libyara build does not have", "module field"),
                           ("An identifier supplied as an external variable", "identifier"),
                           ("A module this build does not load", "other"),
                           ("A relative include that does not resolve", "include")):
            row = "| %s | %d |" % (label, classes.get(key, 0))
            if row not in facts:
                problems.append("FACTS.md does not state the rejected-file breakdown row %r" % row)

    # Figures README and FACTS state that nothing compared with the files they
    # come from. The ownership sweep found them by naming files; this is what
    # makes the ownership true - four mutations of these numbers went uncaught
    # before this block existed (9 of 150, 179 distinct literals, a band count,
    # and 87 of 18,825).
    ratio = "%.1fx" % (literal["flagged_pct"] / literal["control_pct"]) if literal.get("control_pct") else ""
    shared = [
        ("README.md", "%d of %d" % (literal["control_present"], literal["control_literals"])),
        ("README.md", "%.1f%%" % literal["control_pct"]),
        ("README.md", "%d of %s" % (benign["rules_matching_any"], "{:,}".format(totals["rules"]))),
        ("FACTS.md", "%d of %d" % (literal["control_present"], literal["control_literals"])),
        ("FACTS.md", "%.1f%%" % literal["control_pct"]),
        ("FACTS.md", ratio),
    ]
    unnamed_path = os.path.join(ROOT, "results", "benign-strings.json")
    if os.path.exists(unnamed_path):
        with open(unnamed_path, encoding="utf-8") as fh:
            unnamed = json.load(fh).get("unnamed_literals") or []
        if unnamed:
            shared.append(("FACTS.md", "%d distinct literals" % len(unnamed)))
            shared.append(("FACTS.md", "%d rule-literals" % sum(r["rule_count"] for r in unnamed)))
    for name, needle in shared:
        path = os.path.join(ROOT, name)
        if not os.path.exists(path):
            continue
        with open(path, encoding="utf-8") as fh:
            body = fh.read()
        if needle not in body:
            problems.append("%s does not state %r, which the results files produce" % (name, needle))
    for band, label in (("low", "low (0-19)"), ("moderate", "moderate (20-44)"),
                        ("high", "high (45-69)"), ("severe", "severe (70-100)")):
        row = "| %s | %s |" % (label, "{:,}".format(m["summary"]["bands"][band]))
        with open(os.path.join(ROOT, "FACTS.md"), encoding="utf-8") as fh:
            if row not in fh.read():
                problems.append("FACTS.md does not state the band row %r" % row)

    # console.html states the corpus size in its own sentence, and nothing read
    # that file: it said "nine of the 18,537 rules" for a full measurement after
    # the parser fix had moved the corpus to 18,825.
    console_path = os.path.join(ROOT, "console.html")
    if os.path.exists(console_path):
        with open(console_path, encoding="utf-8") as fh:
            console = fh.read()
        sentence = "nine of the %s rules" % "{:,}".format(totals["rules"])
        if sentence not in console:
            problems.append("console.html does not state the corpus size as %r" % sentence)

    # A benign-corpus size stated anywhere in prose must be the scanned size. The
    # limits sentence in README.md said 499 files for several runs after the set
    # grew to 700, because the only guard read one page phrasing.
    for name in ("index.html", "README.md", "FACTS.md"):
        path = os.path.join(ROOT, name)
        if not os.path.exists(path):
            continue
        with open(path, encoding="utf-8") as fh:
            body = re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", fh.read()))
        for match in re.finditer(r"([\d,]+) (?:ordinary|benign) files", body):
            stated = int(match.group(1).replace(",", ""))
            if stated != benign["files"]:
                problems.append("%s states %s ordinary files; the measurement scanned %d"
                                % (name, match.group(1), benign["files"]))

    # Section 14 tests every weight against the benign scan. Its table is generated by
    # scripts/predictive_lift.py, so the guard rebuilds each row from the JSON and
    # requires FACTS to carry it exactly: a rate that moves cannot stay where it was.
    lift_path = os.path.join(ROOT, "results", "predictive-lift.json")
    if os.path.exists(lift_path):
        with open(lift_path, encoding="utf-8") as fh:
            lift = json.load(fh)
        with open(os.path.join(ROOT, "FACTS.md"), encoding="utf-8") as fh:
            facts_text = fh.read()
        for r in lift["rows"]:
            if r.get("untestable"):
                want = "| %s | %s | 0 | - | - | - | - | - |" % (r["code"], r["title"])
            else:
                p_value = "<0.0001" if r["fisher_p"] < 0.0001 else "%.4f" % r["fisher_p"]
                want = ("| %s | %s | %s | %d | %.1f%% | %.1f%% | %.2fx | %s |"
                        % (r["code"], r["title"], "{:,}".format(r["rules_with"]),
                           r["matched_with"], r["pct_with"], r["pct_without"],
                           r["risk_ratio"], p_value))
            if want not in facts_text:
                problems.append("FACTS section 14 does not carry the row %r" % want)
        tested = {r["code"] for r in lift["rows"]}
        for code in m["by_finding_benign"]:
            if code not in tested:
                problems.append("%s is not in results/predictive-lift.json" % code)

    # Two guards that belong with the page's claims run here rather than only in
    # check_all.py, because CI runs this script and the deploy token cannot update
    # a workflow file. A guard that runs only on a laptop is a guard that is off.
    for guard in ("check_entry_points.py", "check_landing_sample.py"):
        result = subprocess.run(
            [sys.executable, os.path.join(ROOT, "scripts", guard)],
            cwd=ROOT, capture_output=True, text=True,
        )
        if result.returncode != 0:
            detail = (result.stdout + result.stderr).strip().splitlines()
            problems.append("%s: %s" % (guard, detail[-1] if detail else "exited %d" % result.returncode))

    if problems:
        for problem in problems:
            print("page check: " + problem, file=sys.stderr)
        return 1
    print("page numbers match the committed measurement (%d checks)" % (len(wanted) + 13))
    return 0


if __name__ == "__main__":
    sys.exit(main())
