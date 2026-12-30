<p align="center"><img src="https://raw.githubusercontent.com/Samrudh2006/overmatch/main/docs/img/overmatch-header.svg" alt="overmatch: 18,825 rules linted from 1,322 files, 10,121 flagged, 87 of 18,825 fired on 699 ordinary files" width="940"></p>

# overmatch

**[Live page: samrudh2006.github.io/overmatch](https://samrudh2006.github.io/overmatch/)** &nbsp;·&nbsp; runs in the browser, no install, no account, no key

Measured: **18,825 rules** linted from two public corpora, pinned at their upstream commits.


A linter for YARA rules that fire too easily.

**Use it now in the browser: https://samrudh2006.github.io/overmatch/** — paste a rule, get the score, the findings and a fix for each one. The page runs the same checks and weights as `overmatch.py`; `node tests/parity.mjs` reports 12 fixtures, 27 rules, 0 mismatches.

Install: `pip install git+https://github.com/Samrudh2006/overmatch.git` - then `overmatch rules/`

Most YARA rules are written against one sample. Nothing tests them against ordinary
software, so a rule with a two-byte string and `any of them` ships, and the alert queue
fills with files that were never malware. `yara` itself will warn you about a rule that
is slow to run. It will not tell you a rule is broad.

overmatch reads a rule the way a reviewer does and reports the properties that make it
match files it was not written for. It reads rule source, so it works on a rule you have
not compiled yet, on one rule or on eighteen thousand.

### Try it now

**<https://samrudh2006.github.io/overmatch/>** - paste a rule and get the score, the findings and a fix for each one. The page runs the same checks and weights as `overmatch.py`; `node tests/parity.mjs` reports 8 fixtures, 15 rules, 0 mismatches. No install, no account, no key.

### Screenshots

| The page, with the measured strip | The six mechanisms, and what each one catches |
| --- | --- |
| <img src="https://raw.githubusercontent.com/Samrudh2006/overmatch/main/docs/img/om-hero-1440.png" alt="overmatch landing page at 1440" width="640"> | <img src="https://raw.githubusercontent.com/Samrudh2006/overmatch/main/docs/img/om-mech-1440.png" alt="The six checks and the property each one reports" width="640"> |
| What a visitor sees: the claim, and the numbers behind it - 18,825 rules, 53.8% carrying an overmatch property, and 87 rules that fired on ordinary files. | The six mechanisms, each doing one thing, with the property it reports. Captured from <https://samrudh2006.github.io/overmatch/>, not from a local build. |

### Why the live page can look broken

Three things make a fresh deploy look like a broken one, and all three have been
seen here:

- **Pages rebuild lag.** A push is not a deploy. Measured on 27 December: a
  committed change to `index.html` was still served as the previous version 36
  seconds after the push and appeared about two minutes after it. Check again
  before concluding the change did not work.
- **Static files are cached for 10 minutes.** GitHub Pages serves `max-age=600`,
  so a browser that has the old file keeps using it. Every asset URL carries a
  hash of the file's own bytes (`scripts/stamp_assets.py`), which makes a changed
  file a changed URL, and a `?v=` on the page URL forces a fresh read of the HTML.
- **The page can be newer than the script it runs.** The markup carries
  `data-markup`; if the script loads against markup it does not recognise it says
  so and asks for a reload instead of half-working.

### Architecture

```mermaid
flowchart LR
  A[.yar / .yara files] --> B[parse<br/>rule, strings, condition]
  B --> C[six checks<br/>size guard · type guard · generic literal<br/>short literal · wildcard · condition cost]
  C --> D[score and band]
  D --> E[findings with a fix each]
  C --> F[699 ordinary files<br/>which rules fire on them]
  F --> G[results/measurement.json]
```

| Piece | What it does | Where |
| --- | --- | --- |
| `overmatch.py` | the linter: parse, six checks, score, fix | `overmatch.py` |
| `lint.mjs` | the same checks in the page, kept honest by a parity test | `lint.mjs` |
| `mech.js` | the mechanism walkthrough the page draws | `mech.js` |
| `measure.py` | the corpus measurement behind every number below | `measure.py` |
| `fetch_benign.py` | fetches and pins the ordinary files the rules are run against | `fetch_benign.py` |
| `results/` | the committed measurement, per corpus | `results/measurement.json` |

## What it checks

| ID | Property | Severity | Weight | Fix |
| --- | --- | --- | --- | --- |
| OM101 | String shorter than 4 bytes | high | 25 | Lengthen it, or anchor it and add a file-type guard |
| OM102 | `any of them` with fewer than three strings | high | 25 | Require a count (`2 of them`) or add real alternatives |
| OM103 | No file-size or file-type guard | medium | 12 | Add `filesize < N` and a magic-byte test |
| OM104 | Wildcard-heavy hex, or a jump of 64 bytes or more | high | 25 | Pin more bytes, cut the jump |
| OM105 | Generic literal (`MZ`, `http://`, `cmd.exe`, ...) | high | 20 | Pair it with a family-unique string |
| OM106 | `nocase` on a string of five bytes or less | medium | 10 | Drop `nocase`, or lengthen the string |
| OM107 | Unbounded regex (`/.*.../`, `{0,}`) | high | 20 | Anchor it and bound the gaps |
| OM108 | Rule rests on a single string | medium | 15 | Add a second, independent string |
| OM109 | No meta description | low | 3 | Add `description`, `author`, `reference` |
| OM110 | No tags | low | 2 | Add family, platform and technique tags |
| OM111 | Fires on a benign file through a literal the generic list does not name | high | 0 | Lengthen or anchor that literal, or pair it with a string ordinary files do not carry |
| OM112 | Literal is a well-known algorithm or format constant | medium | 0 | Pair it with a family-unique string and a structural test |
| OM113 | String is defined but the condition never references it | low | 5 | Reference the string, or delete it |

Every finding carries the reason it matters and the fix, not just the ID. Two findings were unscored while their behaviour was unmeasured, and both have since been measured. `OM111` still carries weight 0, because it needs files to appear at all and only shows up with `--benign`, naming the string, the file and the offset where an ordinary file matched. `OM113` now carries 5: it names a string the condition never references, and the first version of it was wrong - it reported 289 strings across 98 of the 18,825 rules, and all 98 were false positives, because a string can be read through `@id` (offset), `#id` (count) and `!id` (length) as well as `$id`. With those counted, **no rule in either corpus carries an unreferenced string** (0 strings across 0 of the 18,825 rules; regenerable with `python3 scripts/dead_strings.py`). It stays a finding because a rule you paste can still have one, and the fixture proves the case: a dead string is reported, a string read only through `@` is not.

## Quick start

```bash
pip install git+https://github.com/Samrudh2006/overmatch.git

# one rule, or a directory of .yar/.yara files
overmatch suspicious.yar
overmatch rules/

# machine-readable, and a CI gate that fails the build
overmatch rules/ --json > lint.json
overmatch rules/ --fail-on high

# prove it on files you trust: which of your rules fire on ordinary files?
overmatch rules/ --benign /path/to/clean/files

# adopt the gate without fixing everything first: record today, fail only on
# what is new or worse tomorrow
overmatch rules/ --write-baseline lint-baseline.json
overmatch rules/ --baseline lint-baseline.json --fail-on high

# lint only what a change touches: the rule files that differ from a git ref,
# plus the ones git does not track yet. Nothing changed exits 0.
overmatch --changed origin/main --fail-on high
```

`--changed` is the gate without a workflow file: it asks git which rule files differ
from the ref you name, lints those, and passes when the answer is none. It needs a git
repository and a ref git knows; anything else exits 2 with the reason.

The linter is standard-library Python 3.10+. It runs on Windows, Linux and Termux.
`--benign` needs `yara-python`, and nothing else does.

Browser build: open the [live page](https://samrudh2006.github.io/overmatch/) and paste
a rule. It runs in the page, nothing is uploaded. `node tests/parity.mjs` checks that the
browser build and the CLI report the same findings on the same fixtures.

## The JSON it writes

`--json` writes one object. This is the contract a consumer codes against, and
`scripts/check_json_docs.py` fails if this section and the output drift apart.

| Key | What it holds |
| --- | --- |
| `tool`, `version` | `"overmatch"` and the version string |
| `summary` | `rules`, `flagged`, `flagged_pct`, `bands` (low/moderate/high/severe), `by_finding` (one count per finding id), `mean_score` |
| `rules` | one object per rule at or above `--min-band` |
| `baseline` | only with `--baseline`: `new`, `worse`, `same`, `better`, `absent` |

`summary` counts **every rule linted**, not only the ones `--min-band` shows: a
percentage computed from `rules[]` after filtering would be the percentage of what
you asked to see, not of the rule set. Each row in `rules` carries `rule`, `tags`,
`strings` (a count), `score`, `band`, `findings`, `structure`, `line` (the line the
rule starts on) and `file` (the CLI knows the path; a paste has none). Each finding carries `id`, `title`,
`severity`, `weight`, `why`, `fix`, `detail` and `evidence`, plus `line` when the
finding is about a string and the linter knows the file - the line that string is
defined on. `structure` is a list of `{code, detail}` for the four "would not compile"
codes.

The report the page downloads is the same object plus a `source` block (input
sha256, length, lint time, when), and without `file`. The test in
`tests/parity.mjs` checks the numbers; this section is what a consumer reads.

### The SARIF it writes

`--sarif` writes SARIF 2.1.0 for a code-scanning upload, one result per finding
rather than per rule, because the finding is the thing with a fix:

```
python3 overmatch.py rules/ --sarif > overmatch.sarif
```

Each result carries `ruleId` (the OM code), a `level` of `error`, `warning` or
`note` from the finding's severity, a message naming the rule, its score and its
band, and a location at the rule file with `region.startLine` set to the line the
finding is about - the string definition for a string finding - and to the line the
rule starts on when the finding is about the rule as a whole. Both are read from the
source. The rule's score, band, weight and the evidence string ride in `properties`.
`--json` and `--sarif` cannot be asked for together.

Point it at the rules you changed, not at a whole corpus: one result per finding
means a public corpus produces tens of thousands of results and tens of megabytes,
past the upload limit code-scanning services enforce.

## What no other tool does

- **A score with a published formula.** Every property has a weight, the weights sum to a
  0-100 score, and the bands are `low < 20`, `moderate 20-44`, `high 45-69`, `severe 70+`.
  You can disagree with a weight and change it in one line.
- **A fix per finding.** The output is a review note, not a verdict.
- **`--benign`: measure your own rule set.** Point it at a directory of files you trust.
  Any rule that fires there is a rule that will fire on something that is not malware.
- **`--fail-on` for CI.** A rule that scores high can be stopped before it is merged.
- **`--baseline` for adopting it.** `--fail-on` on its own fails a repository the first
  time it runs, because every rule it already has counts. `--write-baseline` records today's
  scores and `--baseline` makes the gate fail only on a rule that is new or got worse.
  Measured on the pinned corpus: 12,911 rules baselined, re-run clean (0 new, 0 worse, exit
  0); the same run without the baseline exits 1.

## Measured

From `results/measurement.json`, produced by `measure.py` (method and reproduction in
[FACTS.md](FACTS.md)):

- **18,825 rules** linted from two public corpora, pinned at
  `Yara-Rules/rules@0f93570` and `Neo23x0/signature-base@a64d708`.
- **53.8%** carry at least one overmatch property. **836** score high or severe.
- The most common property is a missing file-size or file-type guard: **12,811 rules**.
- **1,251 of 1,322** rule files compile with libyara. The other 71 are reported as invalid
  rather than as clean.

| Figure | Value | Read from |
| --- | --- | --- |
| Rules linted | 18,825 | `results/measurement.json` -> `totals.rules` |
| Rules flagged | 10,121 | `results/measurement.json` -> `summary.flagged` |
| Flagged share of the corpus | 53.8% | `results/measurement.json` -> `summary.flagged_pct` |
| Rule files that compile | 1,251 | `results/measurement.json` -> `totals.files_compiled` |
| Rule files that fail to compile | 71 | `results/measurement.json` -> `totals.files_invalid` |
| Ordinary files scanned | 699 | `results/measurement.json` -> `benign.files` |
| Rules that fired on an ordinary file | 87 | `results/measurement.json` -> `benign.rules_matching_any` |
Every row names the file and the node its figure comes from, so the number can be checked
without asking anyone; `python3 scripts/check_readme_row_numbers.py --repo . --ref HEAD`
reads this table and reports a row whose number its own source does not carry.

Every rule that compiles was run against **699 ordinary files** - 200 system binaries, 200 Python sources, 99 Windows PE files from seven public wheels, and 200 files from six pinned public source releases with per-file provenance. The set is pinned to the manifest by path and sha256, so a re-run measures the same files rather than re-sampling whatever tree is on disk. **87** fired on files that are not malware. That is the whole positive class, which is why it is reported as a count and not as a rate.
- The generic-literal check holds on this set: **24 of 38** literals it flags (63.2%)
  appear verbatim in those ordinary files, against **9 of 150** control literals (6.0%).
- **`yara -w` was not run, and the page says so.** YARA's own compiler warnings are the nearest
  thing to this check, and there is no yara binary in the environment these numbers were measured
  in, no root to install one, and `yara-python` 4.5.4 compiles a deliberately slow rule without
  surfacing the warning the CLI prints. The comparison the committed files do support: the nine
  rules in `slice/` carry between 1 and 62 strings and between 4 and 526 bytes of literal (796 bytes
  of text and 34 of hex, **830 in total**), against a corpus mean score of **21.4**. A band
  says how much a rule matches; a warning says how expensive it is to run.

## How the score works

```
score = min(100, sum of the weights of the findings a rule has)
```

Bands: `low` below 20, `moderate` 20-44, `high` 45-69, `severe` 70 and above. The score is
a review priority, not a probability: it says how much of a rule is guesswork, and a rule
that scores low can still be wrong for reasons no linter sees.

## Limits

- It reads rule source with a small state machine. It is not a YARA parser and it does not
  compile rules, so a rule that libyara rejects can still be linted. It does not follow
  `include` directives either: an index file lints to no rules, and the CLI says which files
  it includes so that is not mistaken for an empty file. Four structural errors are
  named separately because they are definite: no condition section (`Y001`), a strings section
  that defines no string (`Y002`), a duplicate string identifier (`Y003`), and a condition that
  uses a string that is not defined (`Y004`). That is a subset of what libyara rejects, not a
  compile check, and the console labels it that way: a rule that passes all four can still fail
  to compile.
- The checks are heuristics with stated reasons. `OM103` will fire on rules that are
  deliberately format-agnostic.
- The benign corpus in the shipped measurement is small: 699 ordinary files, most of them
  from one Linux build image plus 300 files sampled from six pinned public source releases.
  It can show that a rule overmatches. It cannot estimate a false-positive rate. That is
  what `--benign` is for.

## Tests

```bash
python3 -m unittest discover -s tests -p 'test_*.py'   # every test, one runner
python3 scripts/check_all.py                          # every guard, plus that suite
node tests/parity.mjs                                 # browser build matches the CLI
```

Run the suite with discovery, not by naming a file. `python3 tests/test_overmatch.py`
collects only the classes in that file: when CI ran two files by name it collected 15
of the 16 tests and `tests/test_cited_sources.py` never ran at all. Any new test file
added to `tests/` is collected by discovery and invisible to a file-by-file run, so a
second test file is exactly how that gap comes back. `scripts/check_all.py` prints the
count and the runner every time and fails when the suite collects nothing or when every
test was skipped.

A guard that passes on everything is a script that prints OK, so `check_all.py` also runs
`scripts/check_guards_can_fail.py`: it breaks one figure in each generated artefact on
disk, runs the check that owns it, requires a non-zero exit, and restores the file,
verifying the restore by hash. It reads the committed file rather than a copy, because a
check that rebuilds the artefact in memory and validates that passes on a broken export.

```bash
python3 scripts/check_guards_can_fail.py    # every guard rejects a broken artefact
python3 scripts/check_live.py               # what Pages serves, against this checkout
```

`check_live.py` is the one guard that looks outside the repository. Every other check
reads a file from disk, which proves the repo is self-consistent and says nothing about
the page a visitor gets; a deploy that did not happen leaves stale numbers on the live
page with every guard green. It fetches the served pages, asks GitHub which commit Pages
built from, and compares the figures cell by cell. When the deployment is not this
checkout - normal for a minute or two after a push - it prints `unverified: GitHub Pages
last deployed X and this checkout is Y` and passes, because a guard that goes red every
time you change the page is one people learn to ignore. A fetch that fails prints
`unverified: could not fetch` for the same reason.

Read the result by exit code, not by the last line. `python3 scripts/check_all.py 2>&1 |
tail -3` takes its status from `tail`, which is always 0, and through a pipe stdout is
block-buffered while stderr is not, so a FAIL is flushed first and is the first thing a
tail cuts away. Both were seen here: with the page deliberately broken the pipeline
printed three `ok` lines and exited 0 while the run had exited 1.

```bash
python3 scripts/check_all.py > /tmp/check.log 2>&1; echo $?   # or: set -o pipefail
```

`check_all.py` prints how many guards ran and the floor it enforces (`9 guards ran (floor
9)`). Enumerating guards by glob stops one being dropped from a list; the floor stops one
being dropped from the repository, which is the quieter failure - the run goes green with
one fewer check in it.

### Running a guard against a deliberate fault

Every guard here has been watched failing before it was trusted, and the procedure
matters as much as the proof:

    git add -A                     # stage the change you are about to prove
    cp <file> /tmp/keep            # keep the file the probe will touch
    # ... make the fault, run the guard, read the exit code ...
    git reset --soft HEAD~1        # --soft, never --hard
    diff /tmp/keep <file>          # confirm the reset did not eat the edit

`git reset --hard HEAD~1` also discards uncommitted work, which during a probe is
usually the very edit being proved: it once deleted the identity readback it was
there to test, and the check had to be written again from scratch.

#### Git in this sandbox

Object corruption here has one shape: a write in flight when the environment pauses
the sandbox mid-command. Stash and rebase are two ways to have a write in flight, so
do not `git stash`; `cp file /tmp/keep` before touching the index costs nothing and
cannot corrupt an object. After a corruption, re-fetch origin so the object is
rewritten, then require `git fsck --connectivity-only` to exit 0 with no missing or
corrupt object in its output - dangling commits and blobs are normal after an amend or
a reset, and a prune to tidy them is irreversible. Before believing the next command
failed on its own merits, look for leftover state: a clean tree, "your branch and
origin/main have diverged", and no "rebase in progress" line means a stale
`.git/rebase-merge` directory, not a conflict.


#### Which sha to quote

Three identities answer three different questions, and none of them answers another:

- **what was committed** - the sha `scripts/commit.py` prints once the guards have
  passed. It is local. A rebase or an amend rewrites it, and the rewritten one never
  leaves the machine.
- **what was pushed** - the sha the `git push` output prints
  (`4e97add..a974b0e  main -> main`). Quote this one in a report: it names a commit that
  exists on the remote.
- **what a visitor loads** - `build.json` on the live site, whose `page_hash` is compared
  with the repository's `build.json` at HEAD. Not a commit at all: it is the deployed
  artefact.

A report quoting the local sha reads as verified when nothing was verified, which is
worse than a report with no sha in it.

#### What enforces what

The hook is not the enforcement point. This sandbox runs every git command with
`core.hooksPath=/dev/null`, so `.githooks/pre-commit` does not run unless a command
re-enables it. Every rule it carries is enforced on a path that does run:

- the commit identity, by `scripts/commit.py`, which sets both halves in the environment and
  reads them back before committing;
- the staged-commit rule, by `scripts/commit.py` before every commit
  (`check_staged.py --intends-all`), and in CI by `scripts/check_worktree_matches_index.py`,
  which hashes every tracked file and compares it with the blob the index holds - the form of
  the rule that can run without a commit to inspect;
- every other guard, by the gate (`scripts/check_all.py`, and `scripts/check_all.py --profile ci` in CI), which runs on every push.


## Licence

MIT, see [LICENSE](LICENSE).

Built by [Samrudh Dwivedula](https://github.com/Samrudh2006).


## Before you commit

Every commit in this repository must be authored and committed by
Venkata Satya Samrudh Dwivedula <samrudhdwivedula12@gmail.com>, with no agent, bot or
tool name in either field. A fresh clone resolves whatever identity the environment
gives it, so set it once per clone:

    git config user.name "Venkata Satya Samrudh Dwivedula"
    git config user.email "samrudhdwivedula12@gmail.com"

`scripts/check_commit_identity.py` reads the last fifty commits, the identity the next
commit would use, and the pre-commit hook, and fails on anything that is not his. CI
runs it on every push.
