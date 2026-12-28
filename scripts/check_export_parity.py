#!/usr/bin/env python3
"""The report the page downloads has to carry what `overmatch --json` carries.

console.html says so in its own status line ("same shape as overmatch --json") and
nothing checked it: the two are written in different languages, in different files,
by hand. This compares the three key sets that matter - the report object, a rule
row, and a finding - and allows exactly the differences the README documents:
the page adds a `source` block and has no `file` for a rule, because a paste has no
path.

    python3 scripts/check_export_parity.py
"""
from __future__ import annotations

import json
import os
import re
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CLI = os.path.join(ROOT, "overmatch.py")
FIXTURES = os.path.join(ROOT, "tests", "fixtures")
CONSOLE = os.path.join(ROOT, "console.html")

# The documented differences, and nothing else.
PAGE_ONLY_REPORT_KEYS = {"source"}
PAGE_MISSING_RULE_KEYS = {"file", "line"}
# A finding carries a line only when the linter knows the file: a paste has none.
PAGE_MISSING_FINDING_KEYS = {"line"}

NODE = r'''
import fs from "node:fs";
import vm from "node:vm";
const src = fs.readFileSync(process.argv[1], "utf8");
const ctx = { window: null, document: { readyState: "loading", addEventListener() {}, getElementById() { return null; } }, TextEncoder, console };
ctx.window = ctx; vm.createContext(ctx); vm.runInContext(src, ctx, { filename: "app.js" });
const text = fs.readFileSync(process.argv[2], "utf8");
const rows = ctx.window.overmatch.lintText(text);
const out = { rule: Object.keys(rows[0]).sort(), finding: Object.keys(rows[0].findings[0]).sort() };
process.stdout.write(JSON.stringify(out));
'''


def report_keys():
    """The top-level keys of the object console.html's buildReport returns.

    The object literal is found by brace matching, not by cutting at the first
    line that starts with "}": the report contains a nested `source` object, so
    the naive cut stopped at its closing brace and saw only the first key.
    """
    with open(CONSOLE, encoding="utf-8") as fh:
        source = fh.read()
    start = source.find("async function buildReport")
    if start < 0:
        raise SystemExit("export parity: console.html has no buildReport")
    ret = source.find("return {", start)
    if ret < 0:
        raise SystemExit("export parity: buildReport does not return an object literal")
    body = source[ret + len("return {"):]
    depth = 1  # inside the object the function returns
    keys = []
    for line in body.splitlines():
        stripped = line.strip()
        match = re.match(r"([A-Za-z_][A-Za-z0-9_]*)\s*:", stripped)
        if match and depth == 1:
            keys.append(match.group(1))
        depth += stripped.count("{") + stripped.count("[") - stripped.count("}") - stripped.count("]")
        if depth == 0:
            break
    return keys


def main() -> int:
    cli = subprocess.run([sys.executable, CLI, FIXTURES, "--json"], capture_output=True, text=True)
    if cli.returncode != 0:
        print("export parity: the CLI exited %d" % cli.returncode, file=sys.stderr)
        return 1
    payload = json.loads(cli.stdout)

    node = subprocess.run(["node", "--input-type=module", "-e", NODE,
                           os.path.join(ROOT, "app.js"), os.path.join(FIXTURES, "bad.yar")],
                          capture_output=True, text=True)
    if node.returncode != 0:
        print("export parity: the browser build could not be read: %s" % node.stderr[:200], file=sys.stderr)
        return 1
    browser = json.loads(node.stdout)

    problems = []
    page = set(report_keys())
    expected_page = (set(payload) - {"baseline"}) | PAGE_ONLY_REPORT_KEYS
    if page != expected_page:
        missing = sorted(expected_page - page)
        extra = sorted(page - expected_page)
        if missing:
            problems.append("console.html's report is missing %s" % ", ".join(missing))
        if extra:
            problems.append("console.html's report adds %s, which the CLI does not write and the README does not document"
                            % ", ".join(extra))

    cli_rule = set(payload["rules"][0])
    page_rule = set(browser["rule"])
    if page_rule != cli_rule - PAGE_MISSING_RULE_KEYS:
        missing = sorted(cli_rule - PAGE_MISSING_RULE_KEYS - page_rule)
        extra = sorted(page_rule - cli_rule)
        if missing:
            problems.append("a rule row from the page is missing %s" % ", ".join(missing))
        if extra:
            problems.append("a rule row from the page adds %s" % ", ".join(extra))

    cli_finding = set(payload["rules"][0]["findings"][0])
    page_finding = set(browser["finding"])
    if page_finding != cli_finding - PAGE_MISSING_FINDING_KEYS:
        problems.append("a finding from the page and one from the CLI differ: page %s, CLI %s"
                        % (sorted(page_finding), sorted(cli_finding)))

    if problems:
        for problem in problems:
            print("export parity: " + problem, file=sys.stderr)
        return 1
    print("export parity: the page's report matches --json (report %d keys, rule %d, finding %d)"
          % (len(page), len(page_rule), len(page_finding)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
