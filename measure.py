#!/usr/bin/env python3
"""measure.py - what overmatch's score is worth, measured.

Three things are measured here, and every one of them is reproducible:

1. Corpus lint.  Every rule in two pinned public YARA corpora is linted and the
   band distribution is counted.
2. Compile check.  Every rule file is compiled with libyara (yara-python) so the
   report separates "rule is invalid" from "rule is valid and still overmatches".
3. Benign match test.  Every rule that compiles is run against a fixed, hashed
   corpus of ordinary files: system binaries and Python standard-library source.
   A rule that matches one of those files fires on something that is not malware.

Output: results/measurement.json plus a short markdown summary on stdout.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import random
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import overmatch  # noqa: E402

try:
    import yara  # type: ignore
except ImportError:  # pragma: no cover
    sys.stderr.write("measure.py needs yara-python: python3 -m pip install yara-python\n")
    raise SystemExit(2)

ROOT = os.path.dirname(os.path.abspath(__file__))
CORPORA = {
    "yara-rules": os.path.join(ROOT, "corpus", "yara-rules"),
    "signature-base": os.path.join(ROOT, "corpus", "signature-base", "yara"),
}
BINARY_DIRS = ["/usr/bin", "/usr/lib/x86_64-linux-gnu"]
TEXT_DIR = "/usr/lib/python3.10"
PE_DIR = "/tmp/pew"
PUBLIC_DIR = os.path.join(ROOT, "corpus", "public")
PUBLIC_LIMIT = 300  # the public slice of the 700-file benign set in results/measurement.json
MAX_SECONDS = int(os.environ.get("OVERMATCH_MAX_SECONDS", "0"))  # 0 = no budget
CHUNK = 150


def collect_rule_files():
    files = []
    for label, path in CORPORA.items():
        for root, _dirs, names in os.walk(path):
            for fn in sorted(names):
                if fn.endswith((".yar", ".yara")):
                    files.append((label, os.path.join(root, fn)))
    return files


def sample_files(dirs, step, limit, predicate, recursive=False):
    picked = []
    for d in dirs:
        if not os.path.isdir(d):
            continue
        if recursive:
            names = []
            for root, _dirs, fns in os.walk(d):
                for fn in sorted(fns):
                    names.append(os.path.join(root, fn))
            names.sort()
        else:
            names = [os.path.join(d, fn) for fn in sorted(os.listdir(d))]
        candidates = []
        for full in names:
            if not os.path.isfile(full) or os.path.islink(full):
                continue
            try:
                if not predicate(full):
                    continue
            except OSError:
                continue
            candidates.append(full)
        for i in range(0, len(candidates), step):
            picked.append(candidates[i])
            if len(picked) >= limit:
                return picked
    return picked


def is_elf(path):
    with open(path, "rb") as fh:
        return fh.read(4) == b"\x7fELF"


def is_python(path):
    return path.endswith(".py")


def is_pe(path):
    with open(path, "rb") as fh:
        return fh.read(2) == b"MZ"


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for block in iter(lambda: fh.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def compile_one(path):
    try:
        rules = yara.compile(filepath=path)
        return rules, None
    except Exception as exc:  # yara.Error and friends
        return None, str(exc).splitlines()[0][:200]



def pin_benign(manifest):
    """The previous run's benign set, if every file in it is here and unchanged.

    Returns (list of (path, kind), note) when the set can be pinned, or (None, why
    not) when it cannot and the caller has to sample. Paths in an older manifest may
    carry the machine prefix they were written with, so each one is resolved by its
    repository-relative tail first and by its absolute path second.
    """
    if not manifest:
        return None, "no previous manifest"
    pinned = []
    for row in manifest:
        path = row["path"]
        # The corpus's own record of where its files came from is not a file under
        # test: it is metadata, its content changes when the tree is re-fetched, and
        # keeping it in the set made the whole set unpinnable for that one row.
        if os.path.basename(path) == "provenance.json":
            continue
        candidate = path
        if not os.path.exists(candidate):
            for marker in (os.sep + "corpus" + os.sep, os.sep + "pew" + os.sep):
                if marker in path:
                    candidate = ROOT + marker + path.split(marker, 1)[1]
                    break
        if not os.path.exists(candidate):
            return None, "%s is not on this machine" % path
        if sha256(candidate) != row.get("sha256"):
            return None, "%s does not hash to what was recorded" % path
        pinned.append((candidate, row["kind"]))
    return pinned, "pinned"


def previous_result():
    """The measurement this run is about to replace, or None."""
    path = os.path.join(ROOT, "results", "measurement.json")
    if not os.path.exists(path):
        return None
    try:
        with open(path) as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return None


def stage_run(previous, stage):
    """The run date recorded for one stage by the previous measurement."""
    if not previous:
        return None
    recorded = (previous.get("stages") or {}).get(stage) or {}
    return recorded.get("run") or previous.get("generated")


def matches_from_cache(compiled_paths, entries):
    """Rebuild rule -> benign files from the committed chunk cache.

    A lint-only refresh must not need the benign files, and the scan it is
    reusing wrote one cache entry per chunk. Three things are checked before
    the rebuild is trusted: every compiled rule file appears in exactly one
    cached chunk (the integrity rule the scan itself applies), the chunks that
    are used were scanned against one benign set (two sets would be two scans
    averaged together), and every cached path is still a compiled path.
    """
    if not entries:
        return None, None, ["the scan cache is empty"]
    # One benign set: chunks scanned against different benign sets are different
    # scans, and mixing them would average two runs into one number. The key
    # that covers every compiled rule file wins; if none does, this refuses.
    by_key = {}
    for entry in entries:
        by_key.setdefault(entry.get("benign"), []).append(entry)
    chosen, best_missing = None, None
    for key, group in by_key.items():
        covered = set()
        for entry in group:
            covered.update(entry.get("files", []))
        missing = [p for p in compiled_paths if p not in covered]
        if not missing:
            if chosen is None or len(group) > len(by_key[chosen]):
                chosen = key
        elif best_missing is None or len(missing) < len(best_missing):
            best_missing = missing
    if chosen is None:
        return None, None, [
            "no cached scan covers every compiled rule file (%d missing at best)" % len(best_missing or [])
        ]
    covered = {}
    for entry in by_key[chosen]:
        for path in entry.get("files", []):
            covered[path] = covered.get(path, 0) + 1
    problems = []
    twice = [p for p, n in covered.items() if n > 1]
    if twice:
        problems.append("%d rule files are in more than one cached chunk" % len(twice))
    if problems:
        return None, None, problems
    matches = {}
    for entry in by_key[chosen]:
        for rule, hits in (entry.get("matches") or {}).items():
            matches.setdefault(rule, set()).update(hits)
    return {rule: sorted(files) for rule, files in matches.items()}, chosen, []


def git_head():
    commit = os.popen("git -C %s rev-parse HEAD" % ROOT).read().strip() or None
    dirty = bool(os.popen("git -C %s status --porcelain" % ROOT).read().strip())
    return {"commit": commit, "dirty_worktree": dirty}


def scan_integrity(compiled_ok: int, chunks_failed: list, previous_ok: int | None) -> list:
    """Reasons the benign scan cannot be trusted as a measurement.

    A chunk of rule files that fails to compile as a set is skipped by the scan,
    and a skipped chunk produces a smaller, cleaner-looking count - one run
    reported 0 of 18,537 rules matching because a whole chunk was dropped, and it
    looked like a result. The scan refuses to publish when it compiled nothing,
    when any chunk failed, or when it compiled fewer files than the previous run.
    """
    problems = []
    if compiled_ok == 0:
        problems.append("compiled 0 rule files: the scan would report an empty result")
    if chunks_failed:
        problems.append("%d rule chunk(s) failed to compile as a set and were skipped: %s"
                        % (len(chunks_failed), "; ".join(chunks_failed[:3])))
    if previous_ok is not None and compiled_ok < previous_ok:
        problems.append("compiled %d rule files, fewer than the previous run's %d"
                        % (compiled_ok, previous_ok))
    return problems


def main():
    parser = argparse.ArgumentParser(
        description="Measure what overmatch's score is worth, or refresh the lint stage only."
    )
    parser.add_argument(
        "--lint-only",
        action="store_true",
        help="re-lint the corpora with this build and reuse the committed benign scan, "
             "keeping each stage's own run date in the results file",
    )
    args = parser.parse_args()

    started = time.time()
    previous = previous_result()
    if args.lint_only and not previous:
        raise SystemExit("measure.py --lint-only needs an existing results/measurement.json to carry the scan from")
    files = collect_rule_files()
    print(f"rule files: {len(files)}", file=sys.stderr)

    # 1. lint
    linted = []
    per_file = {}
    for label, path in files:
        try:
            res = overmatch.lint_file(path)
        except OSError as exc:
            print(f"skip {path}: {exc}", file=sys.stderr)
            continue
        per_file[path] = res
        for r in res:
            r["corpus"] = label
            r["rel"] = os.path.relpath(path, os.path.join(ROOT, "corpus"))
            linted.append(r)

    # Every stage carries the date it was run. The full path fills these in as it
    # goes; the lint-only path replaces the whole dict with the dates it carried
    # over. Without this the full run crashed at the end with "local variable
    # 'stages' referenced before assignment", so the documented
    # `python3 measure.py` could not run at all.
    stages = {
        "lint": {"run": None},
        "compile": {"run": None},
        "scan": {"run": None},
        "literal_check": {"run": None},
    }

    if args.lint_only:
        # The compile check, the benign sampling and the scan do not depend on
        # the linter: they run libyara over rule files and files. They are
        # carried over with the date they were run, and the rule -> file map is
        # rebuilt from the committed chunk cache so the cross-stage tables can
        # be recomputed against the new lint.
        cache_dir = os.path.join(ROOT, "results", "scan-cache")
        cache_entries = []
        for name in sorted(os.listdir(cache_dir)):
            if not name.endswith(".json"):
                continue
            with open(os.path.join(cache_dir, name)) as fh:
                cache_entries.append(json.load(fh))
        compiled = sorted({p for entry in cache_entries for p in entry.get("files", [])})
        invalid = {}
        matches, benign_key, cache_problems = matches_from_cache(compiled, cache_entries)
        if cache_problems:
            raise SystemExit("measure.py --lint-only: " + "; ".join(cache_problems))
        # The compiled list is the chosen scan's own chunk files, so the count
        # written below is the number of files that scan compiled, not the sum
        # of every chunk ever cached.
        compiled = sorted({p for entry in cache_entries if entry.get("benign") == benign_key
                           for p in entry.get("files", [])})
        benign = []
        binaries = texts = pe = []
        manifest = previous.get("manifest") or []
        scan_errors = previous.get("totals", {}).get("scan_errors", 0)
        flagged_lits, control_lits = [], []
        control_sample = []
        flagged_found = control_found = set()
        stages = {
            "lint": {"run": None},
            "compile": {"run": stage_run(previous, "compile")},
            "scan": {"run": stage_run(previous, "scan"), "rebuilt_from_cache": True},
            "literal_check": {"run": stage_run(previous, "literal_check")},
        }
        chunks_failed = []
        carried_totals = previous.get("totals", {})
        carried_benign = previous.get("benign", {})
        carried_literal = previous.get("literal_check", {})
        carried_invalid = previous.get("invalid_examples", [])

    if not args.lint_only:
        # 2. compile check
        compiled = []
        invalid = {}
        for label, path in files:
            rules, err = compile_one(path)
            del rules
            if err is None:
                compiled.append(path)
            else:
                invalid[path] = err
        stages["compile"] = {"run": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
        print(f"compiled ok: {len(compiled)}  invalid: {len(invalid)}", file=sys.stderr)

    if not args.lint_only:
        # 3 and 4 run libyara over the corpora and over benign files. They do
        # not depend on the linter, so a --lint-only refresh carries them over
        # instead of re-running them.
        # 3. benign corpora
        # The set is pinned by the previous run's manifest when every file in it is
        # present and still hashes to what was recorded. Sampling instead makes the
        # set a function of whatever tree is on disk: the public source sample is
        # step 3 over corpus/public, so re-extracting that tree changed the benign
        # set from 700 files to 799 and would have moved every benign figure with
        # nothing in the output saying why. A pinned set also means a re-measure
        # reproduces the published numbers rather than replacing them.
        benign, pinned_note = pin_benign(previous.get("manifest") or [])
        if benign is None:
            binaries = sample_files(BINARY_DIRS, step=9, limit=200, predicate=is_elf)
            texts = sample_files([TEXT_DIR], step=1, limit=200, predicate=is_python, recursive=True)
            pe = sample_files([PE_DIR], step=1, limit=200, predicate=is_pe, recursive=True)
            # The public source corpus is the part of the benign set anyone can
            # re-derive: corpus/public holds a deterministic sample of six pinned
            # releases, and provenance.json carries the archive URL and the file's
            # own sha256 for every one of them.
            public = ([p for p in sample_files([PUBLIC_DIR], step=3, limit=PUBLIC_LIMIT,
                                               predicate=lambda p: True, recursive=True)
                       if os.path.basename(p) != "provenance.json"]
                      if PUBLIC_LIMIT else [])
            benign = (
                [(p, "binary") for p in binaries]
                + [(p, "text") for p in texts]
                + [(p, "pe") for p in pe]
                + [(p, "public") for p in public]
            )
            print("benign set: sampled fresh (%s)" % pinned_note, file=sys.stderr)
        else:
            print("benign set: pinned to the previous manifest, %d files" % len(benign),
                  file=sys.stderr)
        manifest = [{"path": p, "kind": k, "sha256": sha256(p)} for p, k in benign]
        print(f"benign files: {len(benign)} (public source: {sum(1 for _p, k in benign if k == 'public')})",
              file=sys.stderr)

        # 4. scan: chunks of valid rule files, one namespace per file
        matches = {}  # rule name -> list of benign paths
        scan_errors = 0
        chunks_failed: list[str] = []
        valid_paths = list(compiled)
        cache_dir = os.path.join(ROOT, "results", "scan-cache")
        os.makedirs(cache_dir, exist_ok=True)
        deadline = (time.time() + MAX_SECONDS) if MAX_SECONDS else None
        benign_key = hashlib.sha256("\n".join(sorted(p for p, _k in benign)).encode()).hexdigest()[:12]
        for start in range(0, len(valid_paths), CHUNK):
            chunk = valid_paths[start:start + CHUNK]
            # The cache key covers the rule files' own bytes, not just their paths:
            # a chunk cached before a rule edit would otherwise be reused and the
            # corrected count would be wrong in a way nothing downstream could see.
            chunk_digest = hashlib.sha256()
            for path in chunk:
                chunk_digest.update(path.encode())
                with open(path, "rb") as fh:
                    chunk_digest.update(hashlib.sha256(fh.read()).digest())
            cache_key = hashlib.sha256(("%s|%s" % (benign_key, chunk_digest.hexdigest())).encode()).hexdigest()[:16]
            cache_path = os.path.join(cache_dir, cache_key + ".json")
            if os.path.exists(cache_path):
                with open(cache_path) as fh:
                    cached = json.load(fh)
                for rule, hits in cached.get("matches", {}).items():
                    matches.setdefault(rule, []).extend(hits)
                scan_errors += cached.get("scan_errors", 0)
                continue
            if deadline and time.time() > deadline:
                print("time budget reached; %d of %d chunks cached - run again to continue"
                      % (sum(1 for _f in os.listdir(cache_dir) if _f.endswith(".json")),
                         (len(valid_paths) + CHUNK - 1) // CHUNK), file=sys.stderr)
                raise SystemExit(3)
            # Compile from file paths, not from source text: yara resolves an
            # `include "sibling.yar"` relative to the including file only when it is
            # given the file's path. Compiling the same text from memory resolved
            # those includes against the process working directory, which silently
            # dropped the first 150 rule files from every scan.
            sources = {f"ns{start + idx}": path for idx, path in enumerate(chunk)}
            try:
                rules = yara.compile(filepaths=sources)
            except Exception as exc:
                chunks_failed.append("chunk %d: %s" % (start, str(exc).splitlines()[0][:120]))
                print(f"chunk {start} failed to compile as a set: {exc}", file=sys.stderr)
                continue
            for path, kind in benign:
                try:
                    hits = rules.match(path, timeout=30)
                except yara.TimeoutError:
                    scan_errors += 1
                    continue
                except Exception:
                    scan_errors += 1
                    continue
                for hit in hits:
                    matches.setdefault(hit.rule, []).append(os.path.basename(path))
            with open(cache_path, "w") as fh:
                json.dump({"files": chunk, "benign": benign_key,
                           "matches": {r: sorted(set(v)) for r, v in matches.items()},
                           "scan_errors": scan_errors}, fh)
            print("cached chunk %d/%d" % (start // CHUNK + 1, (len(valid_paths) + CHUNK - 1) // CHUNK),
                  file=sys.stderr)

        stages["scan"] = {"run": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                          "rebuilt_from_cache": False}

        # 4b. does the generic-literal check hold on these files? take the literals
        # the check flags and the literals from rules it does not flag, and look for
        # each one, verbatim, in the benign set.
        def collect_literals():
            flagged, control = set(), set()
            for label, path in files:
                try:
                    text = open(path, "r", encoding="utf-8", errors="replace").read()
                except OSError:
                    continue
                for name, tags, start, end, _line, _body_line in overmatch.find_rules(text):
                    body = text[start:end]
                    sections = overmatch.split_sections(body)
                    strings = overmatch.parse_strings(sections["strings"])
                    has_generic = False
                    for st in strings:
                        if st["kind"] != "text":
                            continue
                        raw = overmatch.literal_bytes(st["value"])
                        if len(raw) < 3:
                            continue
                        low = raw.decode("latin-1").lower()
                        if low in overmatch.GENERIC_LITERALS:
                            flagged.add(raw)
                            has_generic = True
                    if not has_generic:
                        for st in strings:
                            if st["kind"] == "text":
                                raw = overmatch.literal_bytes(st["value"])
                                if 4 <= len(raw) <= 40:
                                    control.add(raw)
            return flagged, control

        flagged_lits, control_lits = collect_literals()
        control_sample = sorted(control_lits)[::max(1, len(control_lits) // 150)][:150]

        def present(literals):
            found = set()
            targets = list(literals)
            for path, _kind in benign:
                try:
                    data = open(path, "rb").read()
                except OSError:
                    continue
                for lit in targets:
                    if lit in found:
                        continue
                    if lit in data:
                        found.add(lit)
            return found

        flagged_found = present(flagged_lits)
        control_found = present(control_sample)
        stages["literal_check"] = {"run": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}

    previous_ok = None
    previous_path = os.path.join(ROOT, "results", "measurement.json")
    if os.path.exists(previous_path):
        try:
            with open(previous_path) as fh:
                previous_ok = json.load(fh).get("totals", {}).get("files_compiled")
        except (OSError, ValueError):
            previous_ok = None
    # The scan is complete only when every compiled rule file is in exactly one
    # cached chunk. This is the integrity rule applied across commands: a run
    # that stopped early leaves the total unwritten rather than short.
    covered = set()
    for name in os.listdir(cache_dir):
        if not name.endswith(".json"):
            continue
        with open(os.path.join(cache_dir, name)) as fh:
            covered.update(json.load(fh).get("files", []))
    missing = [p for p in compiled if p not in covered]
    if missing:
        print("scan integrity: %d of %d rule files are not in any cached chunk"
              % (len(missing), len(compiled)), file=sys.stderr)
        raise SystemExit("measure.py: refusing to write a total the manifest does not cover")

    problems = scan_integrity(len(compiled), chunks_failed, previous_ok)
    if problems:
        for problem in problems:
            print("scan integrity: " + problem, file=sys.stderr)
        raise SystemExit("measure.py: refusing to write a result it cannot trust")

    # 5. aggregate by band
    def band_rows(band):
        return [r for r in linted if r["band"] == band]

    bands = {}
    for band in ("low", "moderate", "high", "severe"):
        rows = band_rows(band)
        hit = [r for r in rows if matches.get(r["rule"])]
        bands[band] = {
            "rules": len(rows),
            "matched_benign": len(hit),
            "pct": round(100.0 * len(hit) / len(rows), 1) if rows else 0.0,
        }

    high_rows = band_rows("high") + band_rows("severe")
    high_hit = [r for r in high_rows if matches.get(r["rule"])]
    low_rows = band_rows("low")
    low_hit = [r for r in low_rows if matches.get(r["rule"])]

    all_hit = [r for r in linted if matches.get(r["rule"])]

    by_finding = {}
    for fid in overmatch.FINDINGS:
        with_f = [r for r in linted if any(f["id"] == fid for f in r["findings"])]
        without_f = [r for r in linted if not any(f["id"] == fid for f in r["findings"])]
        hit_w = sum(1 for r in with_f if matches.get(r["rule"]))
        hit_o = sum(1 for r in without_f if matches.get(r["rule"]))
        by_finding[fid] = {
            "title": overmatch.FINDINGS[fid]["title"],
            "severity": overmatch.FINDINGS[fid]["severity"],
            "rules_with": len(with_f),
            "matched_with": hit_w,
            "pct_with": round(100.0 * hit_w / len(with_f), 1) if with_f else 0.0,
            "rules_without": len(without_f),
            "matched_without": hit_o,
            "pct_without": round(100.0 * hit_o / len(without_f), 1) if without_f else 0.0,
        }

    # top offenders: high or severe, sorted by number of benign files matched
    top = sorted(
        (
            {
                "rule": r["rule"],
                "corpus": r["corpus"],
                "rel": r["rel"],
                "score": r["score"],
                "band": r["band"],
                "findings": [f["id"] for f in r["findings"]],
                "benign_matches": len(matches.get(r["rule"], [])),
                "examples": sorted(set(matches.get(r["rule"], [])))[:5],
            }
            for r in high_rows
            if matches.get(r["rule"])
        ),
        key=lambda x: (-x["benign_matches"], -x["score"]),
    )[:40]

    stages["lint"] = {
        "run": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "mode": "lint-only" if args.lint_only else "full",
        "linter": {"name": "overmatch", "version": overmatch.VERSION},
        "linter_source": git_head(),
        "rule_files": len(files),
        "rules": len(linted),
    }

    out = {
        "generated": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "tool": {"name": "overmatch", "version": overmatch.VERSION},
        "libyara": getattr(yara, "__version__", "unknown"),
        "stages": stages,
        "corpora": {
            label: {
                "path": os.path.relpath(path, ROOT),
                "commit": os.popen(f"git -C {path} rev-parse HEAD").read().strip(),
                "rule_files": sum(1 for lbl, _p in files if lbl == label),
            }
            for label, path in CORPORA.items()
        },
        "totals": {
            "rule_files": len(files),
            "rules": len(linted),
            "files_compiled": len(compiled),
            "files_invalid": len(invalid) if not args.lint_only else carried_totals.get("files_invalid"),
            "scan_errors": scan_errors,
        },
        "bands": bands,
        "summary": overmatch.summarise(linted),
        "benign": {
            "files": len(benign) if not args.lint_only else carried_benign.get("files"),
            "binaries": (sum(1 for _p, k in benign if k == "binary")
                         if not args.lint_only else carried_benign.get("binaries")),
            "texts": (sum(1 for _p, k in benign if k == "text")
                      if not args.lint_only else carried_benign.get("texts")),
            "pe": (sum(1 for _p, k in benign if k == "pe")
                   if not args.lint_only else carried_benign.get("pe")),
            "rules_matching_any": len(all_hit),
            "pct_rules_matching_any": round(100.0 * len(all_hit) / len(linted), 1),
            "high_matching": len(high_hit),
            "high_total": len(high_rows),
            "high_pct": round(100.0 * len(high_hit) / len(high_rows), 1) if high_rows else 0.0,
            "low_matching": len(low_hit),
            "low_total": len(low_rows),
            "low_pct": round(100.0 * len(low_hit) / len(low_rows), 1) if low_rows else 0.0,
        },
        "by_finding_benign": by_finding,
        "literal_check": {
            "flagged_literals": len(flagged_lits) if not args.lint_only else carried_literal.get("flagged_literals"),
            "flagged_present": len(flagged_found) if not args.lint_only else carried_literal.get("flagged_present"),
            "flagged_pct": (round(100.0 * len(flagged_found) / len(flagged_lits), 1) if flagged_lits else 0.0)
            if not args.lint_only else carried_literal.get("flagged_pct"),
            "control_literals": len(control_sample) if not args.lint_only else carried_literal.get("control_literals"),
            "control_present": len(control_found) if not args.lint_only else carried_literal.get("control_present"),
            "control_pct": (round(100.0 * len(control_found) / len(control_sample), 1) if control_sample else 0.0)
            if not args.lint_only else carried_literal.get("control_pct"),
        },
        "top_offenders": top,
        "scan_matches": {rule: files for rule, files in sorted(matches.items())},
        "manifest": manifest,
        "invalid_examples": [
            {"file": os.path.relpath(p, ROOT), "error": e} for p, e in list(invalid.items())[:10]
        ] if not args.lint_only else carried_invalid,
    }

    os.makedirs(os.path.join(ROOT, "results"), exist_ok=True)
    with open(os.path.join(ROOT, "results", "measurement.json"), "w", encoding="utf-8") as fh:
        json.dump(out, fh, indent=2)

    b = out["benign"]
    print(f"\nrules linted: {out['totals']['rules']}  files: {out['totals']['rule_files']}")
    print(f"compile: {out['totals']['files_compiled']} ok, {out['totals']['files_invalid']} invalid")
    print(f"flagged (>= moderate): {out['summary']['flagged']} ({out['summary']['flagged_pct']}%)")
    print(f"bands: {out['summary']['bands']}")
    print(
        f"benign match: {b['rules_matching_any']}/{out['totals']['rules']} rules "
        f"({b['pct_rules_matching_any']}%) matched at least one of {b['files']} benign files"
    )
    print(f"  high+severe: {b['high_matching']}/{b['high_total']} ({b['high_pct']}%)")
    print(f"  low:         {b['low_matching']}/{b['low_total']} ({b['low_pct']}%)")
    lc = out["literal_check"]
    print(
        f"literal check: {lc['flagged_present']}/{lc['flagged_literals']} flagged generic literals "
        f"({lc['flagged_pct']}%) appear in benign files; control {lc['control_present']}/"
        f"{lc['control_literals']} ({lc['control_pct']}%)"
    )
    print(f"elapsed {time.time() - started:.0f}s")
    print("stages:")
    for name in ("lint", "compile", "scan", "literal_check"):
        stage = stages.get(name) or {}
        print(f"  {name:14s} {stage.get('run') or 'not recorded'}")


if __name__ == "__main__":
    main()
