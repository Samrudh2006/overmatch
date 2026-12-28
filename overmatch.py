#!/usr/bin/env python3
"""overmatch - a linter for YARA rules that fire too easily.

overmatch reads YARA rule source and reports the properties that make a rule
match files it was never meant to match: one- and two-byte literals, generic
strings that appear in ordinary software, wildcard-heavy hex patterns,
unbounded regexes, missing size or file-type guards, and conditions that rest
on a single weak string.

It does not compile rules. It reads them the way a reviewer does, so it can run
on a rule you have not tested yet, on a corpus of thousands, and in CI.

    python3 overmatch.py rule.yar
    python3 overmatch.py rules/ --json --fail-on high

Exit codes: 0 clean (or below --fail-on), 1 findings at or above --fail-on,
2 usage or read error.
"""

from __future__ import annotations

import argparse
import functools
import json
import os
import re
import subprocess
import sys
import time

VERSION = "1.0.0"
__version__ = VERSION  # single source: packaging reads this

# --------------------------------------------------------------------------
# Findings. Weight is added to the rule's score, capped at 100.
#
# A weight is a claim that the property makes a rule match files that are not
# malware, and it is testable: results/predictive-lift.json holds the risk ratio
# for every code against the 699-file benign scan, with intervals and exact Fisher
# p-values (scripts/predictive_lift.py, written up in FACTS.md section 14). Three
# codes come out below 1.0 - OM104 0.85x, OM108 0.43x, OM109 0.25x - meaning that
# on that set they predict the absence of a match. The weights are deliberately
# unchanged: moving them re-scores every rule and every published number, which is
# a decision for the project's owner, not a side effect of a measurement.
# --------------------------------------------------------------------------

FINDINGS = {
    "OM101": {
        "title": "String shorter than 4 bytes",
        "severity": "high",
        "weight": 25,
        "why": (
            "A 1-3 byte literal occurs by chance in ordinary files. Four bytes is "
            "the usual floor for a content string that is meant to be evidence."
        ),
        "fix": "Lengthen the literal, or anchor it (at/offset) or pair it with a file-type guard.",
    },
    "OM102": {
        "title": "any of them with fewer than three strings",
        "severity": "high",
        "weight": 25,
        "why": (
            "'any of them' over one or two strings is the same test as 'this string, "
            "or this other one'. The rule fires on the weakest string it has."
        ),
        "fix": "Require a count ('2 of them') or add strings so the alternatives are real.",
    },
    "OM103": {
        "title": "No file-size or file-type guard",
        "severity": "medium",
        "weight": 12,
        "why": (
            "Without filesize, uint16(0)/uint32(0) magic or an equivalent test, the "
            "string is looked for in every file of every type the scanner sees."
        ),
        "fix": "Add 'filesize < N' and a magic-byte test that matches the format you hunt.",
    },
    "OM104": {
        "title": "Wildcard-heavy hex pattern",
        "severity": "high",
        "weight": 25,
        "why": (
            "A hex pattern that is half wildcards, or that jumps 64 bytes or more, "
            "matches far more than the bytes you pinned down."
        ),
        "fix": "Pin more bytes, or cut the jump to the smallest span that still covers the code.",
    },
    "OM105": {
        "title": "Generic literal",
        "severity": "high",
        "weight": 20,
        "why": (
            "This literal appears in ordinary software and documents. On its own it "
            "is not evidence of anything."
        ),
        "fix": "Combine it with a string unique to the family, or drop it.",
    },
    "OM106": {
        "title": "Case-insensitive match on a short string",
        "severity": "medium",
        "weight": 10,
        "why": (
            "'nocase' multiplies the ways a short string can appear: each letter can "
            "flip case, so a five-letter word has 32 spellings."
        ),
        "fix": "Drop nocase for short strings, or lengthen the string.",
    },
    "OM107": {
        "title": "Unbounded regex",
        "severity": "high",
        "weight": 20,
        "why": (
            "A regex that starts with .* or ends with an open repeat matches across "
            "any distance, which is the same as matching almost anything nearby."
        ),
        "fix": "Anchor the pattern and bound the gaps: replace .* with a bounded class.",
    },
    "OM108": {
        "title": "Rule rests on a single string",
        "severity": "medium",
        "weight": 15,
        "why": (
            "One string is one piece of evidence. Rules built on one string are the "
            "ones that turn up in unrelated files."
        ),
        "fix": "Add a second, independent string or a structural test.",
    },
    "OM109": {
        "title": "No meta description",
        "severity": "low",
        "weight": 3,
        "why": "A rule with no description cannot be reviewed or triaged quickly.",
        "fix": "Add meta: description, author and reference.",
    },
    "OM110": {
        "title": "No tags",
        "severity": "low",
        "weight": 2,
        "why": "Tags are how a rule is scoped and excluded later.",
        "fix": "Add tags such as the family, the platform and the ATT&CK technique.",
    },
    "OM112": {
        "title": "Literal is a well-known algorithm or format constant",
        "severity": "medium",
        "weight": 0,
        "why": (
            "This literal is a published constant - an initialisation vector, a table "
            "opening, a container magic - so every implementation of that algorithm or "
            "format contains it. A rule built on it matches libraries that have nothing "
            "to do with the thing you are hunting."
        ),
        "fix": (
            "Keep the constant only if it is paired with a string unique to the family, "
            "and anchor it to a structural test such as the header the constant lives in."
        ),
    },
    "OM113": {
        "title": "String is defined but the condition never references it",
        "severity": "low",
        "weight": 5,
        "why": (
            "The rule carries a string its condition never tests, so that literal is "
            "not part of the decision the rule makes. It is usually a copy-paste left "
            "over from a longer rule, and it hides what the rule really depends on. "
            "The weight is small because the property says nothing about overmatching: "
            "no rule in the measured corpus carries it any more, so the benign scan has "
            "nothing to test, and the finding only describes the rule in front of you."
        ),
        "fix": (
            "Reference the string in the condition, or delete it so the rule says what "
            "it actually tests."
        ),
    },
    "OM111": {
        "title": "Fires on a benign file through a literal the generic list does not name",
        "severity": "high",
        "weight": 0,
        "why": (
            "The rule matched a file you said is benign, on a string no finding here "
            "names. The score called the rule broad; this says which string made it "
            "match, so the fix is that literal rather than a guess. It carries no "
            "weight because it needs files to be observed at all, and the score is "
            "computed from rule text alone."
        ),
        "fix": (
            "Lengthen or anchor that literal, or require it next to a second string "
            "that is not present in ordinary files."
        ),
    },
}

# A curated list, deliberately short: constants whose presence in ordinary software is
# structural rather than accidental. A long list of hex strings would be the generic
# literal check again, and would say nothing an author could act on.
CONSTANTS = [
    ("the MD5 initialisation vector, word 1", bytes.fromhex("01234567")),
    ("the MD5 initialisation vector, word 2", bytes.fromhex("89abcdef")),
    ("the MD5 initialisation vector, word 3", bytes.fromhex("fedcba98")),
    ("the MD5 initialisation vector, word 4", bytes.fromhex("76543210")),
    ("the SHA-1 initialisation vector, word 1", bytes.fromhex("67452301")),
    ("the SHA-1 initialisation vector, word 2", bytes.fromhex("efcdab89")),
    ("the SHA-256 initialisation vector, word 1", bytes.fromhex("6a09e667")),
    ("the MD5/SHA-1 round constant", bytes.fromhex("d76aa478")),
    ("the AES S-box opening", bytes.fromhex("637c777b")),
    ("the base64 alphabet", b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"),
    ("the ZIP local-file header", b"PK\x03\x04"),
    ("the gzip header", bytes.fromhex("1f8b08")),
    ("the ELF header", bytes.fromhex("7f454c46")),
    ("the PNG signature", bytes.fromhex("89504e47")),
]


def hex_bytes(value: str):
    """Decode a hex string with no wildcards or jumps to bytes, else None."""
    body = value.strip()
    if body.startswith("{"):
        body = body[1:]
    if body.endswith("}"):
        body = body[:-1]
    tokens = body.split()
    out = bytearray()
    for token in tokens:
        if len(token) != 2 or any(c not in "0123456789abcdefABCDEF" for c in token):
            return None
        out.append(int(token, 16))
    return bytes(out) if out else None


def constant_for(raw: bytes):
    """The curated constant a literal is, or None."""
    for name, value in CONSTANTS:
        if raw == value:
            return name
    return None


BANDS = [
    (70, "severe"),
    (45, "high"),
    (20, "moderate"),
    (0, "low"),
]
BAND_ORDER = {"low": 0, "moderate": 1, "high": 2, "severe": 3}

# Literals that appear in ordinary software. Lower-case comparison.
GENERIC_LITERALS = {
    "http://", "https://", "www.", ".com", ".exe", ".dll", ".sys", ".txt",
    "microsoft", "windows", "this program", "this file", "cannot be run",
    "powershell", "cmd.exe", "kernel32", "advapi32", "user32.dll", "ntdll",
    "<?xml", "<html", "<script", "</script>", "<body", "<head", "javascript",
    "content-type", "user-agent", "mozilla", "select ", "insert into",
    "\\x00", "%s%s", "%d%d", "password", "admin", "root", "error", "warning",
    "software\\", "currentversion", "temp", "appdata", "system32",
}

HEX_BYTE = re.compile(r"^[0-9a-fA-F?]{2}$")
STRING_DEF = re.compile(r"\$[A-Za-z0-9_]*\s*=")


def band_for(score: int) -> str:
    for floor, name in BANDS:
        if score >= floor:
            return name
    return "low"


# --------------------------------------------------------------------------
# Reading YARA source: a small state machine, enough to find rule bodies,
# string definitions and the condition without a compiler.
# --------------------------------------------------------------------------


def _scan_states(text: str):
    """Yield (index, char, state) with state in normal/dq/regex/line/block."""
    i = 0
    n = len(text)
    state = "normal"
    prev_significant = ""
    while i < n:
        ch = text[i]
        if state == "line":
            yield i, ch, state
            if ch == "\n":
                state = "normal"
            i += 1
            continue
        if state == "block":
            yield i, ch, state
            if ch == "*" and i + 1 < n and text[i + 1] == "/":
                yield i + 1, "/", state
                i += 2
                state = "normal"
                continue
            i += 1
            continue
        if state == "dq":
            yield i, ch, state
            if ch == "\\" and i + 1 < n:
                yield i + 1, text[i + 1], state
                i += 2
                continue
            if ch == '"':
                state = "normal"
                prev_significant = '"'
            i += 1
            continue
        if state == "regex":
            yield i, ch, state
            if ch == "\\" and i + 1 < n:
                yield i + 1, text[i + 1], state
                i += 2
                continue
            if ch == "/":
                state = "normal"
                prev_significant = "/"
            i += 1
            continue

        # normal
        if ch == "/" and i + 1 < n and text[i + 1] == "/":
            state = "line"
            yield i, ch, state
            i += 1
            continue
        if ch == "/" and i + 1 < n and text[i + 1] == "*":
            state = "block"
            yield i, ch, state
            i += 1
            continue
        if ch == '"':
            yield i, ch, state
            state = "dq"
            i += 1
            continue
        if ch == "/" and prev_significant == "=":
            yield i, ch, state
            state = "regex"
            i += 1
            continue
        yield i, ch, state
        if not ch.isspace():
            prev_significant = ch
        i += 1


def clean(text: str) -> str:
    """Replace comments with spaces, keeping offsets.

    String bodies are left alone: the linter reads them, so a literal has to
    survive. Use mask() where a literal would be mistaken for syntax.
    """
    return mask(text, ("line", "block"))


def mask(text: str, states=("line", "block", "dq", "regex")) -> str:
    """Blank the given lexical states, keeping every offset.

    The scan is one Python loop over every character, and one rule asks for the
    same text three times: lint_rule cleans the body, structure_issues cleans it
    again, and the section split masks it. The cache is keyed on the text and
    the states, so repeated calls cost a dict lookup; over the 1,322-file corpus
    it took the lint from 0.839 to 0.533 ms per rule (15.8s -> 10.0s).
    """
    return _mask_cached(text, tuple(states))


@functools.lru_cache(maxsize=4096)
def _mask_cached(text: str, states: tuple) -> str:
    out = list(text)
    for i, ch, state in _scan_states(text):
        if state in states and ch != "\n":
            out[i] = " "
    return "".join(out)


def find_rules(text: str):
    """Return [(name, tags, body_start, body_end, line, body_line)] for each rule.

    Braces are matched in mask(), which blanks string and regex bodies as well as
    comments. Matching them in the text itself lost whole rules: a string such as
    "type={" opens a brace that never closes, the body scan runs to the end of the
    file, and the rule is dropped - 15 corpus files parsed as zero rules that way,
    and 132 had fewer rules than they contain.
    """
    stripped = mask(text)
    rules = []
    for m in re.finditer(r"(?m)^[ \t]*(?:private\s+|global\s+)*rule\s+([A-Za-z_][A-Za-z0-9_]*)", stripped):
        name = m.group(1)
        brace = stripped.find("{", m.end())
        if brace < 0:
            continue
        depth = 0
        end = -1
        for i in range(brace, len(stripped)):
            if stripped[i] == "{":
                depth += 1
            elif stripped[i] == "}":
                depth -= 1
                if depth == 0:
                    end = i
                    break
        if end < 0:
            continue
        tags = ""
        header = stripped[m.end():brace]
        if ":" in header:
            tags = header.split(":", 1)[1].strip()
        rules.append((name, tags, brace + 1, end,
                      stripped.count("\n", 0, m.start()) + 1,
                      stripped.count("\n", 0, brace) + 1))
    return rules


SECTION_KEYWORD = re.compile(r"(?:^|[\s{}])(meta|strings|condition)\s*:")


def masked_sections_view(body: str) -> str:
    """The body with comments and string bodies blanked, every offset kept.

    Section keywords are looked for in this view so a literal that happens to
    contain "condition:" cannot open a section. This is mask() with its default
    states, which is how it was written twice before the cache made the
    duplicate cost real time.
    """
    return mask(body)


def split_sections(body: str, with_offsets: bool = False):
    """Split a rule body into meta / strings / condition text.

    The keywords are found wherever they sit, not only at the start of a line.
    A rule written on one line - `rule X { strings: $a = "abcdef" condition: $a }`
    - is valid YARA, and a line-anchored split read that whole body as meta,
    found no strings and no condition, and reported a rule with a two-byte
    literal as nearly clean.
    """
    masked = masked_sections_view(body)
    marks = []
    seen = set()
    for m in SECTION_KEYWORD.finditer(masked):
        name = m.group(1)
        if name in seen:
            continue
        seen.add(name)
        marks.append((name, m.start(1), m.end()))
    sections = {"meta": "", "strings": "", "condition": ""}
    starts = {"meta": None, "strings": None, "condition": None}
    for pos, (name, _start, end) in enumerate(marks):
        stop = marks[pos + 1][1] if pos + 1 < len(marks) else len(body)
        if starts[name] is None:
            starts[name] = end
        sections[name] += body[end:stop]
    return (sections, starts) if with_offsets else sections


def parse_strings(text: str):
    """Parse string definitions from a strings: section."""
    strings = []
    i = 0
    n = len(text)
    while i < n:
        m = STRING_DEF.search(text, i)
        if not m:
            break
        ident = m.group(0).split("=")[0].strip()
        j = m.end()
        # whitespace between the "=" and the value includes newlines: a hex
        # pattern that opens its brace on the next line is valid YARA
        while j < n and text[j] in " \t\r\n":
            j += 1
        if j >= n:
            break
        ch = text[j]
        entry = {"id": ident, "kind": None, "raw": "", "value": "", "modifiers": "",
                 "at": m.start()}
        if ch == '"':
            k = j + 1
            buf = []
            while k < n:
                if text[k] == "\\" and k + 1 < n:
                    esc = text[k:k + 2]
                    if esc[:2] == "\\x" and k + 3 < n:
                        buf.append(text[k:k + 4])
                        k += 4
                        continue
                    buf.append(esc)
                    k += 2
                    continue
                if text[k] == '"':
                    break
                buf.append(text[k])
                k += 1
            entry["kind"] = "text"
            entry["raw"] = text[j:k + 1]
            entry["value"] = "".join(buf)
            end = k + 1
        elif ch == "{":
            depth = 0
            k = j
            while k < n:
                if text[k] == "{":
                    depth += 1
                elif text[k] == "}":
                    depth -= 1
                    if depth == 0:
                        k += 1
                        break
                k += 1
            entry["kind"] = "hex"
            entry["raw"] = text[j:k]
            entry["value"] = text[j:k]
            end = k
        elif ch == "/":
            k = j + 1
            while k < n:
                if text[k] == "\\" and k + 1 < n:
                    k += 2
                    continue
                if text[k] == "/":
                    k += 1
                    break
                k += 1
            entry["kind"] = "regex"
            entry["raw"] = text[j:k]
            entry["value"] = text[j:k]
            end = k
        else:
            i = m.end()
            continue
        # modifiers run to the next string definition, not to the end of the
        # line: a rule written on one line has every string on that one line,
        # and stopping at the newline read only the first of them.
        nxt = STRING_DEF.search(text, end)
        stop = nxt.start() if nxt else n
        entry["modifiers"] = text[end:stop].strip()
        strings.append(entry)
        i = end
    return strings


def literal_bytes(value: str) -> bytes:
    """Decode a YARA text literal to bytes, best effort."""
    out = bytearray()
    i = 0
    while i < len(value):
        ch = value[i]
        if ch == "\\" and i + 1 < len(value):
            nxt = value[i + 1]
            if nxt == "x" and i + 3 < len(value):
                try:
                    out.append(int(value[i + 2:i + 4], 16))
                    i += 4
                    continue
                except ValueError:
                    pass
            mapping = {"n": 10, "t": 9, "r": 13, "\\": 92, '"': 34}
            if nxt in mapping:
                out.append(mapping[nxt])
                i += 2
                continue
            out.extend(nxt.encode("utf-8", "ignore"))
            i += 2
            continue
        out.extend(ch.encode("utf-8", "ignore"))
        i += 1
    return bytes(out)


def hex_stats(value: str):
    """Return (total bytes, wildcard bytes, largest jump) for a hex pattern."""
    inner = value.strip()
    if inner.startswith("{"):
        inner = inner[1:]
    if inner.endswith("}"):
        inner = inner[:-1]
    inner = re.sub(r"//[^\n]*", " ", inner)
    tokens = inner.split()
    total = 0
    wild = 0
    jump = 0
    for tok in tokens:
        if HEX_BYTE.match(tok):
            total += 1
            if "?" in tok:
                wild += 1
        elif tok.startswith("[") and tok.endswith("]"):
            span = tok[1:-1]
            hi = span.split("-")[-1]
            try:
                jump = max(jump, int(hi))
            except ValueError:
                pass
            total += 1
        elif tok in ("(", ")"):
            continue
    return total, wild, jump


# --------------------------------------------------------------------------
# The checks
# --------------------------------------------------------------------------


def structure_issues(body: str):
    """Definite YARA syntax problems, never style.

    This is a subset of what libyara rejects, not a compile check: a rule that
    passes here can still fail to compile. It exists so a reader who pastes a
    broken rule is told which part is broken instead of being given findings
    about a rule that would never run.
    """
    issues = []
    cleaned = clean(body)
    sections = split_sections(cleaned)
    strings = parse_strings(sections["strings"])
    condition = sections["condition"].strip()
    if not condition:
        issues.append({"code": "Y001", "detail": "no condition section"})
    if "strings:" in masked_sections_view(cleaned) and not strings:
        issues.append({"code": "Y002", "detail": "strings section defines no string"})
    ids = [s["id"] for s in strings]
    # "$" is an anonymous string. libyara compiles a rule with several of them
    # (verified against yara-python 4.5.4), so repeating it is not a duplicate;
    # counting it as one reported 1,185 corpus rules as uncompilable.
    duplicate = sorted({i for i in ids if i != "$" and ids.count(i) > 1})
    if duplicate:
        issues.append({"code": "Y003", "detail": "duplicate string identifier " + ", ".join(duplicate)})
    defined = set(ids)
    if condition:
        # A wildcard reference ($b*) matches every defined identifier with that
        # prefix, so it is only undefined when no string carries the prefix.
        # Reading "$b*" as "$b" reported 1,557 corpus rules as using an
        # undefined string when libyara compiles them. @id, #id and !id name a
        # string too - offset, count and length - so they count as references.
        missing = []
        for token in re.findall(r"\$[A-Za-z0-9_]+\*?|\$\*", condition):
            if token.endswith("*"):
                prefix = "$" + token[1:-1]
                if not any(i.startswith(prefix) for i in ids):
                    missing.append(token)
            elif token not in defined:
                missing.append(token)
        for ident in re.findall(r"[@#!]([A-Za-z0-9_]+)", condition):
            if "$" + ident not in defined:
                missing.append("$" + ident)
        missing = sorted(set(missing))
        if missing:
            issues.append({"code": "Y004",
                           "detail": "condition uses " + ", ".join(missing) + ", which is not defined"})
    return issues


def lint_rule(name: str, tags: str, body: str, body_line: int | None = None) -> dict:
    # Comments are blanked before anything is read, keeping every offset: a
    # string definition commented out is not a string the rule carries, a
    # "filesize" in a comment is not a guard, and a "description" in a comment
    # is not a meta description.
    body = clean(body)
    sections, starts = split_sections(body, with_offsets=True)
    strings = parse_strings(sections["strings"])
    strings_at = starts["strings"]

    def line_of(at):
        """The file line a string definition sits on, when the caller knows where the
        body started. None rather than a guess when it does not."""
        if body_line is None or strings_at is None or at is None:
            return None
        return body_line + body.count("\n", 0, strings_at + at)
    condition = re.sub(r"\s+", " ", sections["condition"]).strip()
    cond_l = condition.lower()
    findings = []

    def add(fid, detail, evidence="", at=None):
        meta = FINDINGS[fid]
        finding = {
            "id": fid,
            "title": meta["title"],
            "severity": meta["severity"],
            "weight": meta["weight"],
            "why": meta["why"],
            "fix": meta["fix"],
            "detail": detail,
            "evidence": evidence,
        }
        line = line_of(at)
        if line is not None:
            finding["line"] = line
        findings.append(finding)

    for s in strings:
        raw_for_constant = None
        if s["kind"] == "text":
            raw_for_constant = literal_bytes(s["value"])
        elif s["kind"] == "hex":
            raw_for_constant = hex_bytes(s["value"])
        if raw_for_constant:
            constant = constant_for(raw_for_constant)
            if constant:
                add("OM112", f"{s['id']} is {constant}", s["raw"], at=s["at"])
        if s["kind"] == "text":
            raw = literal_bytes(s["value"])
            mods = s["modifiers"].lower()
            if 0 < len(raw) < 4:
                add("OM101", f"{s['id']} is {len(raw)} byte(s)", s["raw"], at=s["at"])
            if "nocase" in mods and len(raw) <= 5:
                add("OM106", f"{s['id']} is {len(raw)} bytes with nocase", s["raw"], at=s["at"])
            low = raw.decode("latin-1").lower()
            if low in GENERIC_LITERALS:
                add("OM105", f"{s['id']} is a generic literal", s["raw"], at=s["at"])
        elif s["kind"] == "hex":
            total, wild, jump = hex_stats(s["value"])
            if total >= 4 and wild / total >= 0.5:
                add(
                    "OM104",
                    f"{s['id']} is {wild}/{total} wildcard bytes",
                    " ".join(s["raw"].split()),
                    at=s["at"],
                )
            elif jump >= 64:
                add("OM104", f"{s['id']} jumps up to {jump} bytes",
                    " ".join(s["raw"].split()), at=s["at"])
        elif s["kind"] == "regex":
            body_rx = s["value"]
            if re.search(r"^\s*/\.\*", body_rx) or re.search(r"\.\*\s*/", body_rx) or "{0,}" in body_rx:
                add("OM107", f"{s['id']} is unbounded", s["raw"], at=s["at"])

    if re.search(r"\bany\s+of\s+them\b", cond_l) and len(strings) < 3:
        add("OM102", f"any of them over {len(strings)} string(s)", condition[:120])

    guarded = (
        "filesize" in cond_l
        or re.search(r"\b(?:u?int(?:8|16|32)(?:be)?)\s*\(\s*0\s*\)", cond_l)
        or re.search(r"\b(?:u?int(?:8|16|32)(?:be)?)\s*\(\s*0\s*\)\s*==", cond_l)
    )
    if strings and not guarded:
        add("OM103", "condition has no filesize or magic-byte test", condition[:120])

    if len(strings) == 1:
        add("OM108", f"rule has a single string ({strings[0]['id']})", strings[0]["raw"])

    # A string the condition never names is dead weight: the rule is not testing
    # what its author wrote. "any of them", "N of them" and "$*" cover every
    # string, and a wildcard covers the family it names, so those rules are
    # exempt; anything else that goes unreferenced is reported.
    if strings and cond_l:
        covers_all = bool(re.search(r"\b(?:all|any|\d+)\s+of\s+them\b", cond_l)) or "$*" in condition
        if not covers_all:
            named = set(re.findall(r"\$[A-Za-z0-9_]+", condition))
            # A string is referenced by $id, and also by the offset (@id), count
            # (#id) and length (!id) operators. Reading only $id reported a rule
            # that tests @vfs_header as carrying a string it never references.
            named |= {"$" + ident for ident in re.findall(r"[@#!]([A-Za-z0-9_]+)", condition)}
            wild = re.findall(r"\$[A-Za-z0-9_]*\*", condition)
            for s in strings:
                ident = s["id"]
                if ident == "$" or ident in named:
                    continue
                if any(ident.startswith(w[:-1]) for w in wild):
                    continue
                add("OM113", f"{ident} is defined but the condition never references it",
                    s["raw"], at=s["at"])

    meta = sections["meta"].lower()
    if "description" not in meta:
        add("OM109", "no meta description", "")
    if not tags:
        add("OM110", "no tags", "")

    score = min(100, sum(f["weight"] for f in findings))
    return {
        "rule": name,
        "tags": [t for t in tags.split() if t],
        "strings": len(strings),
        "score": score,
        "band": band_for(score),
        "findings": findings,
        "structure": structure_issues(body),
    }


def lint_text(text: str) -> list:
    results = []
    for name, tags, start, end, line, body_line in find_rules(text):
        rule = lint_rule(name, tags, text[start:end], body_line)
        # The line the rule starts on. A code-scanning reader needs a place to put the
        # alert; without one the result lands on the file and nothing more specific.
        rule["line"] = line
        results.append(rule)
    return results


INCLUDE_LINE = re.compile(r'(?m)^[ \t]*include[ \t]+"([^"]+)"')


def includes_in(path: str):
    """The files a rule file pulls in with include "...", in order.

    overmatch reads rule source; it does not follow includes, because the included
    file is linted on its own when the corpus is walked. That is right, but it left
    a confusing output: every index file in both corpora lints to "no rules found",
    which reads like an empty file rather than a file whose rules live elsewhere.
    """
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            text = fh.read()
    except OSError:
        return []
    return INCLUDE_LINE.findall(text)


def baseline_rows(results: list) -> dict:
    """The per-rule scores a baseline file records, keyed by rule name.

    A rule name is what a reviewer recognises and what survives a file being moved,
    so the name is the key. Two rules can share a name across files - 2,004 do in the
    two public corpora - and a baseline cannot tell them apart; the higher score is
    kept, which means a duplicate can only make the baseline stricter.
    """
    rows = {}
    for r in results:
        row = {"score": r["score"], "band": r["band"],
               "findings": sorted({f["id"] for f in r["findings"]})}
        if r["rule"] not in rows or row["score"] > rows[r["rule"]]["score"]:
            rows[r["rule"]] = row
    return rows


def write_baseline(path: str, results: list) -> int:
    payload = {
        "tool": "overmatch",
        "version": VERSION,
        "generated": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "rules": baseline_rows(results),
    }
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(payload, fh, indent=1, sort_keys=True)
        fh.write("\n")
    return len(payload["rules"])


def compare_baseline(path: str, results: list) -> dict:
    """Which rules are new, worse, unchanged or better than a baseline records.

    This exists so a repository can adopt the linter without fixing every rule it
    already has: `--fail-on high --baseline` then fails only on a rule that got worse
    or arrived since the baseline was written.
    """
    with open(path, encoding="utf-8") as fh:
        payload = json.load(fh)
    if not isinstance(payload, dict) or not isinstance(payload.get("rules"), dict):
        raise ValueError("no \"rules\" object in it: a baseline comes from --write-baseline")
    recorded = payload["rules"]
    report = {"baseline": path, "new": [], "worse": [], "same": 0, "better": [], "absent": 0}
    seen = set()
    for r in results:
        seen.add(r["rule"])
        old = recorded.get(r["rule"])
        if old is None:
            report["new"].append({"rule": r["rule"], "score": r["score"], "band": r["band"]})
            continue
        old_score = int(old.get("score", 0))
        if r["score"] > old_score:
            report["worse"].append({"rule": r["rule"], "was": old_score, "now": r["score"],
                                    "band": r["band"]})
        elif r["score"] < old_score:
            report["better"].append({"rule": r["rule"], "was": old_score, "now": r["score"]})
        else:
            report["same"] += 1
    # Rules the baseline records that this run never saw. Comparing two different
    # rule packs is legitimate, but it makes shared names look like regressions, and
    # this count is what tells a reader they are comparing two packs.
    report["absent"] = len(set(recorded) - seen)
    return report


def lint_path(path: str) -> list:
    results = []
    if os.path.isdir(path):
        for root, _dirs, files in os.walk(path):
            for fn in sorted(files):
                if fn.endswith((".yar", ".yara")):
                    full = os.path.join(root, fn)
                    results.extend(lint_file(full))
    else:
        results.extend(lint_file(path))
    return results


def lint_file(path: str) -> list:
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        text = fh.read()
    out = lint_text(text)
    for r in out:
        r["file"] = path
    return out


# --------------------------------------------------------------------------
# Optional: prove it. Scan a directory of files you consider benign and record
# which rules fire. Needs yara-python; the linter itself does not.
# --------------------------------------------------------------------------


def printable(data, limit=40):
    """A short, safe rendering of the bytes a string matched, for a terminal."""
    if not data:
        return ""
    out = []
    for byte in data[:limit]:
        ch = chr(byte)
        out.append(ch if 32 <= byte < 127 else "\\x%02x" % byte)
    text = "".join(out)
    if len(data) > limit:
        text += "..."
    return text


def attribute_hits(hits, path):
    """Group yara match objects into {rule: {files, strings}}.

    A finding tells you a rule is broad; the thing you need in order to fix it is
    which of its strings an ordinary file actually hit, and where. libyara reports
    that per string identifier, so it is recorded here rather than thrown away.

    Pure: takes objects with .rule and .strings, so it can be tested without
    yara-python installed.
    """
    out = {}
    for hit in hits:
        rec = out.setdefault(hit.rule, {"files": [], "strings": {}})
        rec["files"].append(path)
        for match in getattr(hit, "strings", None) or []:
            ident = getattr(match, "identifier", "$?") or "$?"
            entry = rec["strings"].setdefault(ident, {"files": [], "example": None})
            entry["files"].append(path)
            instances = getattr(match, "instances", None) or []
            if entry["example"] is None and instances:
                first = instances[0]
                entry["example"] = {
                    "file": path,
                    "offset": getattr(first, "offset", 0),
                    "bytes": printable(getattr(first, "matched_data", b"") or b""),
                }
    for rec in out.values():
        rec["files"] = sorted(set(rec["files"]))
        rec["strings"] = {
            ident: {"files": sorted(set(v["files"])), "example": v["example"]}
            for ident, v in rec["strings"].items()
        }
    return out


def named_identifiers(rule):
    """Identifiers that a finding on this rule already names, with the finding id.

    The finding detail names the string ("$a is 2 byte(s)", "$b is a generic
    literal"), so the link from a matched string to the finding about it is read
    from the finding rather than re-derived from the literal.
    """
    out = {}
    for finding in rule.get("findings", []):
        for token in (finding.get("detail") or "").split():
            if token.startswith("$") and len(token) > 1:
                out.setdefault(token.strip(",.;:"), finding["id"])
    return out


def benign_findings(rule, strings):
    """OM111 for each benign match the rule's own findings do not already name.

    Pure: takes a linted rule and the attribution from scan_benign, so it is
    testable without yara-python. The score is not touched - OM111 carries weight
    0 - because a finding that needs files cannot be part of a score computed
    from rule text.
    """
    named = named_identifiers(rule)
    out = []
    for entry in strings or []:
        ident = entry.get("identifier")
        if not ident or ident in named:
            continue
        example = entry.get("example") or {}
        files = entry.get("files") or []
        where = os.path.basename(example.get("file") or (files[0] if files else ""))
        detail = (
            "%s matched %s at offset %s in %d benign file(s); no finding here names it"
            % (ident, where, example.get("offset", 0), len(files)))
        out.append({
            "id": "OM111",
            "title": FINDINGS["OM111"]["title"],
            "severity": FINDINGS["OM111"]["severity"],
            "weight": FINDINGS["OM111"]["weight"],
            "why": FINDINGS["OM111"]["why"],
            "fix": FINDINGS["OM111"]["fix"],
            "detail": detail,
            "evidence": example.get("bytes", ""),
        })
    return out


def scan_benign(rule_files, benign_dir, chunk=150, timeout=30):
    """Return (matches, note).

    matches maps rule name -> {"files": [benign paths], "strings": {identifier:
    {"files": [...], "example": {file, offset, bytes}}}}.
    """
    try:
        import yara  # type: ignore
    except ImportError:
        return {}, "yara-python is not installed: python3 -m pip install yara-python"

    benign = []
    for root, _dirs, files in os.walk(benign_dir):
        for fn in sorted(files):
            benign.append(os.path.join(root, fn))
    if not benign:
        # An empty directory is the same failure as a mistyped path: the scan reads
        # nothing and "0 rules fired" would be a reassuring answer to no question.
        return {}, f"no files under {benign_dir} (nothing was scanned)"

    matches = {}
    unreadable = 0
    for start in range(0, len(rule_files), chunk):
        batch = rule_files[start:start + chunk]
        sources = {}
        for idx, path in enumerate(batch):
            try:
                with open(path, "r", encoding="utf-8", errors="replace") as fh:
                    sources[f"ns{start + idx}"] = fh.read()
            except OSError:
                continue
        if not sources:
            continue
        try:
            rules = yara.compile(sources=sources)
        except Exception:
            continue
        for path in benign:
            try:
                hits = rules.match(path, timeout=timeout)
            except Exception:
                # A file the scan cannot read is not a file that matched nothing.
                # Counting it as scanned is how a run reports a clean result over
                # an empty set, so it is counted and reported instead.
                unreadable += 1
                continue
            for rule_name, rec in attribute_hits(hits, path).items():
                merged = matches.setdefault(rule_name, {"files": [], "strings": {}})
                merged["files"].extend(rec["files"])
                for ident, entry in rec["strings"].items():
                    into = merged["strings"].setdefault(ident, {"files": [], "example": None})
                    into["files"].extend(entry["files"])
                    if into["example"] is None:
                        into["example"] = entry["example"]
    for rec in matches.values():
        rec["files"] = sorted(set(rec["files"]))
        for entry in rec["strings"].values():
            entry["files"] = sorted(set(entry["files"]))
    note = f"{len(benign)} benign files"
    if unreadable:
        note += f", {unreadable} could not be read"
    if unreadable and unreadable >= len(benign):
        note += " (nothing was scanned)"
    return matches, note


# --------------------------------------------------------------------------
# Reporting
# --------------------------------------------------------------------------


def summarise(results: list) -> dict:
    by_finding = {fid: 0 for fid in FINDINGS}
    bands = {"low": 0, "moderate": 0, "high": 0, "severe": 0}
    for r in results:
        bands[r["band"]] += 1
        for f in r["findings"]:
            by_finding[f["id"]] += 1
    flagged = len(results) - bands["low"]
    return {
        "rules": len(results),
        "flagged": flagged,
        "flagged_pct": round(100.0 * flagged / len(results), 1) if results else 0.0,
        "bands": bands,
        "by_finding": by_finding,
        "mean_score": round(sum(r["score"] for r in results) / len(results), 1) if results else 0.0,
    }


def render_text(results: list, stream=sys.stdout) -> None:
    for r in results:
        if not r["findings"]:
            continue
        where = r.get("file", "")
        if where and r.get("line"):
            where = "%s:%d" % (where, r["line"])
        stream.write(f"\n{r['rule']}  [{r['band']} {r['score']}/100]  {where}\n")
        for issue in r.get("structure") or []:
            stream.write(f"  {issue['code']}  WOULD NOT COMPILE  {issue['detail']}\n")
        for f in r["findings"]:
            # The finding's own line when there is one: a reviewer with the file open
            # wants the place, and the rule header's line is the top of a rule that may
            # run for fifty lines.
            here = ("  line %d" % f["line"]) if f.get("line") else ""
            stream.write(f"  {f['id']}  {f['severity']:<6} {f['title']} - {f['detail']}{here}\n")
            if f["evidence"]:
                stream.write(f"          {f['evidence'][:100]}\n")
        if r.get("benign_hits"):
            hits = r["benign_hits"]
            more = "" if len(hits) <= 5 else f" (+{len(hits) - 5} more)"
            stream.write(
                f"  FIRED ON BENIGN: {', '.join(os.path.basename(p) for p in hits[:5])}{more}\n")
            for entry in (r.get("benign_strings") or [])[:3]:
                example = entry.get("example") or {}
                stream.write(
                    f"    on {entry['identifier']} in {len(entry['files'])} of {len(hits)} files"
                    f", e.g. {os.path.basename(example.get('file', ''))}"
                    f" offset {example.get('offset', 0)} bytes {example.get('bytes', '')!r}\n")
    s = summarise(results)
    stream.write(
        f"\n{s['rules']} rules, {s['flagged']} flagged ({s['flagged_pct']}%), "
        f"mean score {s['mean_score']}\n"
        f"  low {s['bands']['low']}  moderate {s['bands']['moderate']}  "
        f"high {s['bands']['high']}  severe {s['bands']['severe']}\n"
    )


SARIF_LEVEL = {"high": "error", "medium": "warning", "low": "note"}

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"


def sarif_payload(shown):
    """SARIF 2.1.0 for a code-scanning upload.

    One result per finding, not per rule: the finding is the thing with a fix, and a
    rule that carries three properties should show as three entries a reviewer can
    close one at a time. The rule's score and band ride along in properties, because
    a code-scanning UI has nowhere else to show them.

    The region is the line the finding is about when the linter knows it - the string
    definition for a string finding - and the line the rule starts on otherwise. Both
    are read from the source, not estimated.
    """
    by_code = {}
    for r in shown:
        for f in r["findings"]:
            by_code.setdefault(f["id"], f)

    driver_rules = []
    index = {}
    for code in sorted(by_code):
        f = by_code[code]
        index[code] = len(driver_rules)
        driver_rules.append({
            "id": code,
            "name": f["title"],
            "shortDescription": {"text": f["title"]},
            "fullDescription": {"text": f["why"]},
            "help": {"text": f["fix"]},
            "defaultConfiguration": {"level": SARIF_LEVEL.get(f["severity"], "note")},
            "properties": {"severity": f["severity"], "weight": f["weight"]},
        })

    results = []
    for r in shown:
        for f in r["findings"]:
            detail = (" (%s)" % f["detail"]) if f.get("detail") else ""
            results.append({
                "ruleId": f["id"],
                "ruleIndex": index[f["id"]],
                "level": SARIF_LEVEL.get(f["severity"], "note"),
                "message": {"text": "%s scores %d/100 (%s): %s%s"
                                    % (r["rule"], r["score"], r["band"], f["title"], detail)},
                "locations": [{"physicalLocation": {
                    "artifactLocation": {"uri": r.get("file", "")},
                    "region": {"startLine": f.get("line") or r.get("line") or 1}}}],
                "properties": {
                    "rule": r["rule"],
                    "score": r["score"],
                    "band": r["band"],
                    "weight": f["weight"],
                    "evidence": f.get("evidence", ""),
                },
            })

    return {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "overmatch",
                "version": VERSION,
                "informationUri": "https://samrudh2006.github.io/overmatch/",
                "rules": driver_rules,
            }},
            "results": results,
            "properties": {"summary": summarise(shown)},
        }],
    }


RULE_SUFFIXES = ("*.yar", "*.yara")


def changed_rule_files(ref: str):
    """The rule files that differ from a git ref, plus the ones git does not track yet.

    This is the CI gate without a workflow file: a rule file that arrives in a change is
    the one nobody has linted, and the whole corpus is too slow and too noisy to lint on
    every commit. Returns None when the question cannot be answered (not a repository, or
    a ref git does not know), so the caller can exit 2 with a message rather than lint
    nothing and report success.
    """
    def git(*args):
        return subprocess.run(["git"] + list(args), capture_output=True, text=True)

    inside = git("rev-parse", "--is-inside-work-tree")
    if inside.returncode != 0:
        sys.stderr.write("overmatch: --changed needs a git repository; %s is not inside one\n"
                         % os.getcwd())
        return None
    tracked = git("diff", "--name-only", "--diff-filter=d", ref, "--", *RULE_SUFFIXES)
    if tracked.returncode != 0:
        detail = (tracked.stderr or "").strip().splitlines()
        sys.stderr.write("overmatch: cannot diff against %r: %s\n"
                         % (ref, detail[-1] if detail else "git refused the ref"))
        return None
    untracked = git("ls-files", "--others", "--exclude-standard", "--", *RULE_SUFFIXES)
    names = set(tracked.stdout.splitlines()) | set(untracked.stdout.splitlines())
    return sorted(name for name in names if os.path.isfile(name))


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(
        prog="overmatch",
        description="Lint YARA rules for properties that make them match benign files.",
    )
    ap.add_argument("paths", nargs="*", help="rule file or directory of .yar/.yara files")
    ap.add_argument("--changed", default=None, metavar="REF",
                    help="lint only the .yar/.yara files that differ from REF, "
                         "e.g. origin/main; exits 0 when none do")
    out = ap.add_mutually_exclusive_group()
    out.add_argument("--json", action="store_true", help="machine-readable output")
    out.add_argument("--sarif", action="store_true",
                     help="SARIF 2.1.0, one result per finding, for a code-scanning upload")
    ap.add_argument("--min-band", default="low", choices=list(BAND_ORDER), help="only report at or above this band")
    ap.add_argument("--fail-on", default=None, choices=list(BAND_ORDER), help="exit 1 if any rule is at or above this band")
    ap.add_argument("--benign", default=None, help="directory of files you consider benign; record which rules fire on them")
    ap.add_argument("--write-baseline", default=None, metavar="PATH",
                    help="record every rule's score in PATH, for --baseline on a later run")
    ap.add_argument("--baseline", default=None, metavar="PATH",
                    help="compare against a file from --write-baseline; with --fail-on, only new or worse rules fail")
    ap.add_argument("--version", action="version", version=f"overmatch {VERSION}")
    args = ap.parse_args(argv)

    if args.changed:
        if args.paths:
            ap.error("give paths or --changed, not both")
        picked = changed_rule_files(args.changed)
        if picked is None:
            return 2
        if not picked:
            sys.stderr.write("no .yar or .yara file differs from %s: nothing to lint\n" % args.changed)
            return 0
        # stderr, because this line would otherwise sit in front of --json or --sarif
        # and break every consumer of them.
        sys.stderr.write("linting %d rule file(s) that differ from %s\n"
                         % (len(picked), args.changed))
        args.paths = picked
    elif not args.paths:
        ap.error("give a path to lint, or --changed REF to lint what a change touches")

    results = []
    for path in args.paths:
        try:
            results.extend(lint_path(path))
        except OSError as exc:
            sys.stderr.write(f"overmatch: {exc}\n")
            return 2

    if not results:
        sys.stderr.write("overmatch: no rules found\n")
        for path in args.paths:
            if not os.path.isfile(path):
                continue
            includes = includes_in(path)
            if includes:
                shown = ", ".join(includes[:4]) + (", ..." if len(includes) > 4 else "")
                sys.stderr.write(
                    "  %s includes %d file(s) and defines no rule of its own: %s\n"
                    "  overmatch does not follow include directives; lint the included files "
                    "directly, or point it at the directory.\n" % (path, len(includes), shown))
                continue
            # A truncated paste is the other way to get zero rules: the text says
            # "rule" but no block closes, so the reader needs the likely cause
            # rather than "no rules found".
            try:
                with open(path, "r", encoding="utf-8", errors="replace") as fh:
                    text = fh.read()
            except OSError:
                continue
            if re.search(r"\brule\s+[A-Za-z_]", text):
                sys.stderr.write(
                    "  %s mentions a rule but no complete rule block was found: a missing "
                    "closing brace or an unterminated string are the usual causes\n" % path)
        return 2

    if args.benign:
        rule_files = []
        for path in args.paths:
            if os.path.isdir(path):
                for root, _dirs, files in os.walk(path):
                    for fn in sorted(files):
                        if fn.endswith((".yar", ".yara")):
                            rule_files.append(os.path.join(root, fn))
            else:
                rule_files.append(path)
        if not os.path.isdir(args.benign):
            sys.stderr.write(
                "overmatch: --benign needs a directory of files you trust; %s is not one\n"
                % args.benign)
            return 2
        matches, note = scan_benign(rule_files, args.benign)
        if "nothing was scanned" in note:
            sys.stderr.write("overmatch: benign scan - %s\n" % note)
            sys.stderr.write("overmatch: no benign file could be read, so \"0 rules fired\" would "
                             "mean nothing\n")
            return 2
        for r in results:
            rec = matches.get(r["rule"]) or {"files": [], "strings": {}}
            r["benign_hits"] = list(rec["files"])
            r["benign_strings"] = [
                {"identifier": ident, "files": entry["files"], "example": entry["example"]}
                for ident, entry in sorted(
                    rec["strings"].items(),
                    key=lambda kv: (-len(kv[1]["files"]), kv[0]))
            ]
            for finding in benign_findings(r, r["benign_strings"]):
                if not any(f["id"] == "OM111" and f["detail"] == finding["detail"]
                           for f in r["findings"]):
                    r["findings"].append(finding)
        sys.stderr.write(f"overmatch: benign scan - {note}, {len(matches)} rules fired\n")

    if args.write_baseline:
        written = write_baseline(args.write_baseline, results)
        sys.stderr.write("overmatch: baseline written for %d rules to %s\n"
                         % (written, args.write_baseline))

    if args.baseline:
        try:
            report = compare_baseline(args.baseline, results)
        except (OSError, ValueError) as exc:
            # A wrong path or a file that is not a baseline is a usage error, not a
            # traceback: this is the flag a CI script passes, so the message has to
            # say what to do instead of showing a stack.
            sys.stderr.write("overmatch: cannot use the baseline %s: %s\n" % (args.baseline, exc))
            return 2
    else:
        report = None

    floor = BAND_ORDER[args.min_band]
    shown = [r for r in results if BAND_ORDER[r["band"]] >= floor]

    if args.sarif:
        json.dump(sarif_payload(shown), sys.stdout, indent=2)
        sys.stdout.write("\n")
    elif args.json:
        payload = {
            "tool": "overmatch",
            "version": VERSION,
            "summary": summarise(results),
            "rules": shown,
        }
        if report is not None:
            payload["baseline"] = report
        json.dump(payload, sys.stdout, indent=2)
        sys.stdout.write("\n")
    else:
        render_text(shown)
        if report is not None:
            sys.stdout.write(
                "\nbaseline %s: %d new, %d worse, %d unchanged, %d better, "
                "%d in the baseline not in this run\n"
                % (report["baseline"], len(report["new"]), len(report["worse"]),
                   report["same"], len(report["better"]), report["absent"]))
            for row in report["new"][:10]:
                sys.stdout.write("  new    %s (%d, %s)\n" % (row["rule"], row["score"], row["band"]))
            for row in report["worse"][:10]:
                sys.stdout.write("  worse  %s (%d -> %d, %s)\n"
                                 % (row["rule"], row["was"], row["now"], row["band"]))

    if args.fail_on:
        limit = BAND_ORDER[args.fail_on]
        if report is None:
            if any(BAND_ORDER[r["band"]] >= limit for r in results):
                return 1
        else:
            # With a baseline, the question is not "is anything bad" - that is what
            # adoption fails on - but "did anything get worse or arrive". A rule the
            # baseline already records at that band does not fail the run.
            flagged = {row["rule"] for row in report["new"]} | {row["rule"] for row in report["worse"]}
            if any(BAND_ORDER[r["band"]] >= limit and r["rule"] in flagged for r in results):
                return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
