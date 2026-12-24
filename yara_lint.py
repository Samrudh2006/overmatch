#!/usr/bin/env python3
"""Heuristic YARA rule linter and optional benign-file scanner."""

from __future__ import annotations

import argparse
import json
import re
import shutil
import subprocess
import sys
from dataclasses import asdict, dataclass
from pathlib import Path


@dataclass(frozen=True)
class Check:
    check_id: str
    weight: int
    description: str
    fix: str


CHECKS = (
    Check("missing-meta", 4, "rule has no metadata section", "Add useful metadata such as description, author, and reference."),
    Check("incomplete-meta", 2, "metadata is missing description, author, or reference", "Add description, author, and a trustworthy reference in the meta section."),
    Check("missing-strings", 6, "rule has no strings section", "Add stable, distinctive indicators; avoid relying on a broad condition alone."),
    Check("few-strings", 3, "rule has fewer than two string indicators", "Add another independent indicator to reduce accidental matches."),
    Check("short-literal", 5, "rule contains a literal shorter than four characters", "Use a longer, more distinctive literal or constrain it with other indicators."),
    Check("common-literal", 5, "rule contains a broadly common literal", "Replace the common literal with a more specific indicator or require corroborating conditions."),
    Check("broad-regex", 4, "rule contains a regex with an unbounded wildcard", "Bound the wildcard or add specific context around the expression."),
    Check("weak-condition", 5, "condition matches any string or is always true", "Require a combination of specific indicators instead of any-of-them or true."),
    Check("no-size-guard", 2, "condition has no file-size constraint", "Consider a suitable filesize bound to avoid scanning unrelated files."),
    Check("missing-condition", 10, "rule has no condition section", "Add a condition that requires the rule's intended indicators."),
)

_RULE_START = re.compile(r"\brule\s+([A-Za-z_]\w*)\b[^{]*\{", re.S)
_SECTION = re.compile(r"(?m)^\s*(meta|strings|condition)\s*:")
_STRING_ASSIGNMENT = re.compile(r'(?m)^\s*\$[A-Za-z_]\w*\s*=\s*(.*)$')
_QUOTED_LITERAL = re.compile(r'"((?:\\.|[^"\\])*)"')
_COMMON_LITERALS = ("http", "mz", "cmd.exe", "powershell", "password")
_BROAD_REGEX = re.compile(r"/(?:[^/\\]|\\.)*(?:\.\*|\.\+|\.\{(?:\d+,\d*|,\d*)\})(?:[^/\\]|\\.)*/")
_WEAK_CONDITION = re.compile(r"\b(?:true|any\s+of\s+them|1\s+of\s+them)\b", re.I)


@dataclass(frozen=True)
class Finding:
    rule: str
    check_id: str
    weight: int
    message: str
    fix: str


@dataclass(frozen=True)
class Rule:
    name: str
    body: str
    line: int


def _mask_comments_and_literals(text: str) -> str:
    """Mask comments and literals while preserving offsets and line breaks."""
    chars = list(text)
    i = 0
    state = "code"
    previous_code_char = ""
    while i < len(text):
        if state == "code":
            if text.startswith("//", i):
                state = "line-comment"
                chars[i] = chars[i + 1] = " "
                i += 2
                continue
            if text.startswith("/*", i):
                state = "block-comment"
                chars[i] = chars[i + 1] = " "
                i += 2
                continue
            if text[i] == '"':
                state = "string"
                chars[i] = " "
            elif text[i] == "/" and previous_code_char == "=":
                state = "regex"
                chars[i] = " "
            elif not text[i].isspace():
                previous_code_char = text[i]
            i += 1
            continue
        if state == "line-comment":
            if text[i] == "\n":
                state = "code"
            else:
                chars[i] = " "
            i += 1
            continue
        if state == "block-comment":
            if text.startswith("*/", i):
                chars[i] = chars[i + 1] = " "
                i += 2
                state = "code"
            else:
                if text[i] != "\n":
                    chars[i] = " "
                i += 1
            continue
        if state in ("string", "regex"):
            delimiter = '"' if state == "string" else "/"
            if text[i] == "\\" and i + 1 < len(text):
                if text[i] != "\n":
                    chars[i] = " "
                if text[i + 1] != "\n":
                    chars[i + 1] = " "
                i += 2
            elif text[i] == delimiter:
                chars[i] = " "
                previous_code_char = delimiter
                state = "code"
                i += 1
            else:
                if text[i] != "\n":
                    chars[i] = " "
                i += 1
    return "".join(chars)


def parse_rules(text: str) -> list[Rule]:
    masked = _mask_comments_and_literals(text)
    rules = []
    search_from = 0
    while match := _RULE_START.search(masked, search_from):
        opening = match.end() - 1
        depth = 1
        end = opening + 1
        while end < len(masked) and depth:
            if masked[end] == "{":
                depth += 1
            elif masked[end] == "}":
                depth -= 1
            end += 1
        if depth:
            search_from = match.end()
            continue
        rules.append(
            Rule(
                name=match.group(1),
                body=text[opening + 1 : end - 1],
                line=text.count("\n", 0, match.start()) + 1,
            )
        )
        search_from = end
    return rules


def _sections(body: str) -> tuple[dict[str, str], dict[str, str]]:
    masked = _mask_comments_and_literals(body)
    matches = list(_SECTION.finditer(masked))
    sections = {}
    masked_sections = {}
    for index, match in enumerate(matches):
        end = matches[index + 1].start() if index + 1 < len(matches) else len(body)
        sections[match.group(1)] = body[match.end() : end]
        masked_sections[match.group(1)] = masked[match.end() : end]
    return sections, masked_sections


def lint_rule(rule: Rule) -> list[Finding]:
    sections, code_sections = _sections(rule.body)
    metadata = sections.get("meta")
    strings = sections.get("strings", "")
    code_condition = code_sections.get("condition", "")
    code_metadata = code_sections.get("meta", "")
    code_strings = code_sections.get("strings", "")
    code_string_lines = code_strings.splitlines()
    string_lines = strings.splitlines()
    assignments = []
    for line_number, line in enumerate(code_string_lines):
        if line_number < len(string_lines) and _STRING_ASSIGNMENT.match(line):
            original_match = _STRING_ASSIGNMENT.match(string_lines[line_number])
            if original_match:
                assignments.append(original_match.group(1))
    findings = []

    def add(check_id: str) -> None:
        check = next(check for check in CHECKS if check.check_id == check_id)
        findings.append(Finding(rule.name, check.check_id, check.weight, check.description, check.fix))

    if metadata is None:
        add("missing-meta")
    else:
        keys = set(re.findall(r"(?m)^\s*([A-Za-z_]\w*)\s*=", code_metadata))
        if not {"description", "author", "reference"} <= keys:
            add("incomplete-meta")
    if "strings" not in sections:
        add("missing-strings")
    if len(assignments) < 2:
        add("few-strings")
    literals = []
    for assignment in assignments:
        literal_match = _QUOTED_LITERAL.search(assignment)
        if literal_match:
            literal = re.sub(r"\\.", "x", literal_match.group(1))
            literals.append(literal)
    if any(len(literal) < 4 for literal in literals):
        add("short-literal")
    if any(common in literal.lower() for literal in literals for common in _COMMON_LITERALS):
        add("common-literal")
    if _BROAD_REGEX.search(strings):
        add("broad-regex")
    if _WEAK_CONDITION.search(code_condition):
        add("weak-condition")
    if code_condition and not re.search(r"\bfilesize\b", code_condition, re.I):
        add("no-size-guard")
    if "condition" not in sections:
        add("missing-condition")
    return findings


def _rule_files(paths: list[Path]) -> list[Path]:
    files = set()
    for path in paths:
        if path.is_file() and path.suffix.lower() in {".yar", ".yara"}:
            files.add(path.resolve())
        elif path.is_dir():
            files.update(p.resolve() for p in path.rglob("*") if p.is_file() and p.suffix.lower() in {".yar", ".yara"})
    return sorted(files)


def _scan_benign(rule_files: list[Path], benign_paths: list[Path]) -> tuple[list[dict[str, str]], list[str]]:
    yara = shutil.which("yara")
    if not yara:
        raise RuntimeError("benign scanning requires the YARA CLI (`yara`) on PATH")
    hits = []
    errors = []
    for rule_file in rule_files:
        for target in benign_paths:
            result = subprocess.run(
                [yara, "-r", str(rule_file), str(target)],
                capture_output=True,
                text=True,
                check=False,
            )
            if result.returncode != 0:
                errors.append(f"{rule_file}: {result.stderr.strip() or 'YARA scan failed'}")
            for line in result.stdout.splitlines():
                rule_name, _, file_path = line.partition(" ")
                if file_path:
                    hits.append({"rule": rule_name, "file": file_path, "rule_file": str(rule_file)})
    return hits, errors


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("paths", nargs="*", type=Path, default=[Path(".")], help="rule files or directories")
    parser.add_argument("--fail-on-score", type=int, help="exit 1 if any rule's weighted score reaches this value")
    parser.add_argument("--benign", action="append", type=Path, default=[], help="file or directory to scan with YARA (repeatable)")
    parser.add_argument("--json", action="store_true", help="print a machine-readable report")
    args = parser.parse_args(argv)

    rule_files = _rule_files(args.paths)
    findings_by_file = []
    total_rules = 0
    for path in rule_files:
        rules = parse_rules(path.read_text(encoding="utf-8", errors="replace"))
        total_rules += len(rules)
        for rule in rules:
            findings_by_file.append({"file": str(path), "line": rule.line, "finding": [asdict(item) for item in lint_rule(rule)]})
    hits, scan_errors = _scan_benign(rule_files, args.benign) if args.benign else ([], [])
    report = {
        "rule_files": len(rule_files),
        "rules_checked": total_rules,
        "findings": [entry for entry in findings_by_file if entry["finding"]],
        "benign_hits": hits,
        "scan_errors": scan_errors,
    }
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(f"Checked {total_rules} rules in {len(rule_files)} files.")
        for entry in findings_by_file:
            for finding in entry["finding"]:
                print(f"{entry['file']}:{entry['line']}: {finding['rule']} [{finding['check_id']} +{finding['weight']}] {finding['message']}. Fix: {finding['fix']}")
        for hit in hits:
            print(f"BENIGN MATCH: {hit['rule']} matched {hit['file']} ({hit['rule_file']})")
        for error in scan_errors:
            print(f"SCAN ERROR: {error}", file=sys.stderr)
        if args.benign and not hits and not scan_errors:
            print("No rule matches found in the benign paths.")
    if scan_errors:
        return 2
    if args.fail_on_score is not None and any(
        sum(item["weight"] for item in entry["finding"]) >= args.fail_on_score
        for entry in findings_by_file
    ):
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
