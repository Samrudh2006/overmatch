# Facts

Every number on the page and in the README, where it comes from, and how to reproduce it.
If a number is not on this page, it is not a claim.

Run date: 2026-12-24. Machine: Linux x86_64 container, Python 3.10.12, yara-python 4.5.4
(libyara 4.5.4).

## 1. The corpus

| Corpus | Commit | Rule files |
| --- | --- | --- |
| [Yara-Rules/rules](https://github.com/Yara-Rules/rules) | `0f93570194a80d2f2032869055808b0ddcdfb360` | 566 |
| [Neo23x0/signature-base](https://github.com/Neo23x0/signature-base) (yara/ only) | `a64d7083c60480dac8771b5b8ed3f156c193d93c` | 756 |

Reproduce:

```bash
git clone --depth 1 https://github.com/Yara-Rules/rules.git corpus/yara-rules
git clone --depth 1 --filter=blob:none --sparse https://github.com/Neo23x0/signature-base.git corpus/signature-base
git -C corpus/signature-base sparse-checkout set yara
```

These are two of the most widely used public YARA corpora. They are a sample of community
practice, not a random sample of all rules in existence.

## 2. Rules linted: 18,825 in 1,322 files

Counted by `overmatch.find_rules` over every `.yar`/`.yara` file in both corpora.
1,322 files contain 18,825 rule blocks.

## 3. Flagged: 10,121 rules (53.8%)

A rule is "flagged" when its score reaches the `moderate` band or above (20+).

| Band | Rules |
| --- | --- |
| severe (70-100) | 65 |
| high (45-69) | 771 |
| moderate (20-44) | 9,285 |
| low (0-19) | 8,704 |

Mean score across all rules: 21.3.

## 4. Findings by property

| ID | Property | Rules carrying it |
| --- | --- | --- |
| OM103 | No file-size or file-type guard | 12,970 |
| OM110 | No tags | 10,386 |
| OM109 | No meta description | 9,889 |
| OM108 | Rule rests on a single string | 9,672 |
| OM104 | Wildcard-heavy hex pattern | 851 |
| OM102 | any of them with fewer than three strings | 727 |
| OM113 | String is defined but the condition never references it | 289 |
| OM101 | String shorter than 4 bytes | 256 |
| OM106 | Case-insensitive match on a short string | 183 |
| OM105 | Generic literal | 143 |
| OM112 | Literal is a well-known algorithm or format constant | 14 |
| OM107 | Unbounded regex | 1 |
| OM111 | Fires on a benign file through a literal the generic list does not name | 0 |

A rule can carry several properties, so these counts do not sum to the number of rules.

## 5. Compile check: 1,251 of 1,322 files compile

Every rule file was compiled on its own with libyara, by the same call the rest of this
file was measured with (`yara.compile(filepath=path)`, yara-python 4.5.4, modules:
tests, pe, elf, math, time, console, string, dotnet, hash). 71 of the 1,322 do not compile. They are counted as invalid,
not as clean. Rules inside the 1,251 compiling files are what the benign scan used.

**Corrected on 2026-12-28.** This section used to say the rejected files fail "mostly
because they `include` sibling files by relative path". That is not what they fail on:
with the call above, relative includes resolve, and none of the 71 is an include
error. The real breakdown, from `results/invalid-classes.json`, written by
`python3 scripts/classify_invalid.py --write results/invalid-classes.json`:

| Reason | Files | What it means |
| --- | --- | --- |
| A module field this libyara build does not have | 50 | `cuckoo.sync`, `androguard.certificate`, `package_name`, `service`, `url`, `activity`, `receiver`, `app_name`, `permission` |
| An identifier supplied as an external variable | 20 | `is__elf`, `filepath`, `filename`: the rule expects `-d name=value` at scan time |
| A module this build does not load | 1 | `cuckoo` |
| A relative include that does not resolve | 0 | none, with the call above |

None of these is a property the linter scores, which is why the four structural codes
(Y001-Y004) do not name them: two of the three classes depend on the libyara build and on
the variables a caller passes, not on the rule text. The count moves with the build's
module set, so it is reproducible only with the module list above.

## 6. Benign scan: 87 rules fired on ordinary files

**Corrected on 2026-12-25.** The earlier count of 27 was measured with the first
150 rule files silently skipped - their `include` directives are relative and
`yara.compile(sources=...)` resolved them against the working directory, so the
chunk never compiled and the scan carried on without it. The scan now compiles from
file paths, refuses to write a result when any chunk is skipped, and caches each
chunk under a key that covers the rule files' own bytes. With every chunk in, the
count is **87**, not 27.

The benign set is 699 files, all hashed in `results/measurement.json`. It is pinned by that
manifest - path and sha256 - rather than re-sampled, so a re-run measures the same files:

| Kind | Count | Where from |
| --- | --- | --- |
| ELF binaries | 200 | `/usr/bin` and `/usr/lib/x86_64-linux-gnu`, every 9th file |
| Python sources | 200 | `/usr/lib/python3.10`, first 200 files in walk order |
| Windows PE files | 99 | unpacked from public PyPI wheels (`pywin32`, `pyinstaller`, `cryptography`, `pillow`, `numpy`, `lxml`, `cffi`), win_amd64 |
| Public source files | 200 | every third file (sorted) of `corpus/public`, which `fetch_benign.py` builds from six pinned releases: nginx 1.25.4, curl 8.7.1, openssl 3.2.1, redis 7.2.4, sqlite 3.45.0, zlib 1.3.1. `fetch_benign.py` writes the archive URL, licence, size and sha256 of every file into `corpus/public/provenance.json` (the files themselves stay out of git; the six archives are pinned by sha256 in that script). `provenance.json` is excluded from the set: it is the corpus's own record, not a file under test, and five control literals in section 7 were matching it |

Reproduce the PE part:

```bash
python3 -m pip download --only-binary :all: --no-deps --platform win_amd64 \
  --python-version 3.11 pywin32 pyinstaller cryptography pillow numpy lxml cffi -d /tmp/pew
cd /tmp/pew && for w in *.whl; do unzip -q "$w" -d "x_${w%.whl}"; done
```

The public part is in the repository already; `python3 fetch_benign.py` re-derives it
from the six pinned archives and rewrites the provenance file.

Result: **87 of 18,825 rules (0.5%) matched at least one benign file**. Nine of them score
high:

| Rule | Corpus | Score | Benign files it matched |
| --- | --- | --- | --- |
| `Misc_Suspicious_Strings` | Yara-Rules/rules | 54 (high) | 20, including `bash`, `libarchive.so.13.6.0`, `_imagingft.cp311-win_amd64.pyd`, `_header_value_parser.py` |
| `Qemu_Detection` | Yara-Rules/rules | 62 (high) | 1, `libflite_cmu_us_slt.so.2.2` |

What this does and does not show: a rule that fires on a system binary has matched
something that is not malware. The correction is the useful part of the number: the
150 rule files that were being skipped held the worst offenders in the corpora -
`ldpreload` matches 8 of the 699 ordinary files, `DebuggerException__SetConsoleCtrl`
6, `without_images` 3, `DebuggerException__ConsoleCtrl` 2 - so a scan that dropped
them reported 27 where the truth was 87, a third of the real figure. Nine of the 836
high-or-severe rules fire on ordinary files, and 45 of the 8,689 low-band rules do.
The per-rule counts here are distinct files. An earlier version of this table counted
the same file once per rule chunk, which inflated a rule defined in several files:
`ldpreload` was published as 24.

The set is still underpowered for a threshold: 87 positives out of 18,825 rules is
enough to list and not enough to fit a cutoff on and hold a split out, which is why
this page reports a count with its denominator and never a rate. Most rules in these
corpora target Windows malware, so a low count is expected rather than reassuring,
and the other 18,450 rules are not called safe by this measurement.

## 7. The generic-literal check, tested against the benign set

Premise of OM105: the literals it flags appear in ordinary software. Tested directly,
literal by literal, against the same 699 ordinary files.

| Set | Literals | Found verbatim in a benign file |
| --- | --- | --- |
| Literals OM105 flags (`MZ`, `cmd.exe`, `http://`, ...) | 38 distinct | 24 (63.2%) |
| Control: literals from rules OM105 does not flag, 4-40 bytes, sampled | 150 | 9 (6.0%) |

A flagged literal is 10.5x more likely to appear in an ordinary file than a control literal.
The sample is small (38), and this measures the premise of one check, not the accuracy of
the score.

## 8. Browser and CLI agree: 12 fixtures, 27 rules, 0 mismatches

`tests/expected.json` pins the score, band and finding IDs for every fixture. Both builds
are tested against it.

```bash
python3 -m unittest discover -s tests -p 'test_*.py'   # the runner check_all and CI both use
node tests/parity.mjs                                  # 12 fixtures, 27 rules, 0 mismatches
```

## 8b. Strings a condition never references: 0 across 0 rules

OM113 reports a string the rule defines and its condition never tests.
`results/dead-strings.json` (written by `python3 scripts/dead_strings.py --write
results/dead-strings.json`) counts **0 of 18,825 rules** carrying one, and
**0 dead string definitions**.

**Corrected on 2026-12-28, and this is the correction that matters.** The first version of
this check reported 289 strings across 98 rules, and every one of those 98 was a false
positive: it looked only for `$id` references, and a YARA condition can read a string
through `@id` (offset), `#id` (count) and `!id` (length) as well. `apt_ProjectSauron_
encrypted_container` tests `@vfs_header < 0x4000`, which is a reference, and was reported
as carrying a string it never tests. The same gap was in `Y004`, which could not see a
condition reading the offset of a string the rule never defines; both are fixed, and both
have a fixture: a string read only through `@` or `#` is not reported, and `@missing` is
reported as undefined.

The finding was found by trying to build a `--fix` for it: deleting the "dead" strings
from a copy of all 98 rules and compiling the result with libyara. Every rewritten file
failed to compile - `undefined string "$vfs_header"` - which is what a false positive
looks like when a machine acts on it. Nothing in the corpus carries an unreferenced
string now, so the finding is priced at zero rules and kept for what a reader pastes:
`Dead_String` in `tests/fixtures/unused_strings.yar` still scores 5 and still reports it.

## 9. Weights and bands

| Property | Weight |
| --- | --- |
| OM101 short string | 25 |
| OM102 `any of them` over fewer than three | 25 |
| OM104 wildcard-heavy hex or big jump | 25 |
| OM105 generic literal | 20 |
| OM107 unbounded regex | 20 |
| OM108 single string | 15 |
| OM103 no size or type guard | 12 |
| OM106 `nocase` on a short string | 10 |
| OM109 no description | 3 |
| OM110 no tags | 2 |
| OM113 string the condition never references | 5 |

`score = min(100, sum of weights)`. Bands: low 0-19, moderate 20-44, high 45-69,
severe 70-100. The weights are a judgement about review effort, chosen so that two
independent high findings reach the `high` band and one does not. They are in one dict at
the top of `overmatch.py` and `app.js` if you want to argue with them.

## Reproduce the whole thing

```bash
python3 -m pip install yara-python
python3 measure.py          # writes results/measurement.json, prints the summary
```

The script re-clones nothing: it reads `corpus/` as it stands, so check the commits in
section 1 first. Every benign file is listed with its SHA-256 in `results/measurement.json`.

## 10. Which string an ordinary file actually hit

The benign scan says a rule fired. `scripts/attribute_benign.py` re-runs it for the
rules that fired and records libyara's per-string report - identifier, file, offset and
the bytes matched - so a finding points at the string a real file hit rather than only
at the rule.

`results/benign-strings.json`, run 2026-12-28T03:12:51Z:

| Fact | Count |
| --- | --- |
| Benign files in the manifest | 699 |
| Still present and hash-checked | 699 |
| Rules that fired on the manifest | 87 |
| Rules located in the corpora | 87 |
| Rules attributed to a string | 87 |
| Attributed rules whose matched string the linter already flags | 12 |

**Corrected on 2026-12-28.** Until this run the attribution covered 400 of the 700
files, because the 300 Windows PE samples were not in the environment. They were
restored from the seven public wheels the manifest names (all 99 hash-match), so the
attribution now covers the whole set: all 87 rules that fired were
attributed, not 37. Of those 87, 12 matched a string the
linter names (OM101, OM105) and the rest matched literals it scores but never names - `From:` in `openssl` and in
`email/base64mime.py`, for the four email-header rules. That is a gap in the generic
list, and it is stated as one.

The CLI reports that case as `OM111`, so the author is not left with "your rule is broad":

```
$ python3 overmatch.py corpus/yara-rules/email/image.yar --benign <dir of files you trust>
without_images  [high 67/100]  corpus/yara-rules/email/image.yar
  OM101  high   String shorter than 4 bytes - $eml_02 is 3 byte(s)
  OM111  high   Fires on a benign file through a literal the generic list does not name
                - $eml_01 matched base64mime.py at offset 740 in 2 benign file(s); no finding here names it
                From:
  OM111  high   ... $eml_03 matched base64mime.py at offset 776 in 2 benign file(s) ...
                Subject:
```

### The literals the score never names

`results/benign-strings.json` also lists every literal that fired on an ordinary file
without a finding naming it - 179 distinct literals across 211 rule-literals. The top of
that list is the argument for reading it:

| Literal | Rules that fired through it | Rules |
| --- | --- | --- |
| `ADVAPI32.dll` | 5 | Advapi_Hash_API, create_service, escalate_priv, win_registry, win_token |
| `From:` | 4 | with_urls, without_attachments, without_images, without_urls |
| `Subject:` | 4 | with_urls, without_attachments, without_images, without_urls |
| `WS2_32.dll` | 4 | Str_Win32_Winsock2_Library, network_dns, network_tcp_listen, network_tcp_socket |
| `\x01#Eg` | 3 | MD5_Constants, RIPEMD160_Constants, SHA1_Constants |
| `\x89\xab\xcd\xef` | 3 | MD5_Constants, RIPEMD160_Constants, SHA1_Constants |

`From:` and `Subject:` are email-header tokens that appear in `openssl` and in the
Python standard library; the MD5 and SHA constants are the hash tables inside any crypto
library. None of them is a short literal, so `OM101` does not name them, and none is on
the generic list, so `OM105` does not either. They are the literals to lengthen or pair.

`OM112` names the constant instead: a curated table of published values - the MD5, SHA-1
and SHA-256 initialisation vectors, the MD5/SHA-1 round constant, the AES S-box opening,
the base64 alphabet, ZIP, gzip, ELF and PNG magics - and a rule whose string is one of
them is told which one, and that every implementation of that algorithm contains it. It
is rule text only, so the browser runs it too, and `tests/test_constants.py` checks that
`lint.mjs` carries the same table: a constant added to one build and not the other is a
page that disagrees with the CLI about the same rule.

`OM111` carries weight 0. It is only observable with files, and the score is computed
from rule text alone, so letting it weigh anything would make two runs of the same rule
disagree depending on which files the caller happened to pass. The same rule scores
67/100 with and without `--benign`; only the findings list grows.

## 11. The guards are tested against broken artefacts

`scripts/check_guards_can_fail.py`, run by `check_all.py`, takes each generated artefact,
changes one figure on disk, runs the check that owns it, requires a non-zero exit, and
restores the file - verifying by hash that the restore is exact. 11 of 11 today:

| Artefact | Broken by | Rejected by |
| --- | --- | --- |
| `index.html` | the headline rule count, the strip's date, an asset stamp | `check_page.py`, `check_asset_stamps.py` |
| `README.md`, `FACTS.md` | the parity size, the attribution table | `check_page.py` |
| `results/benign-strings.json` | rules attributed | `check_page.py` |
| `results/measurement.json` | rules flagged, a stage run date | `check_page.py` |
| `tests/expected.json` | a pinned score | `tests/parity.mjs` |
| `slice/rules.json` | a published score | `check_slice.py` |
| `sitemap.xml` | a listed page renamed | `check_sitemap.py` |

It found three holes on its first runs:

1. **The headline figure was not guarded.** `check_page.py` asked whether `18,825`
   appeared on the page. It appears twice - the strip and the sentence below it - so
   changing the strip to `18,538` left the check green. The strip is now read cell by
   cell and each cell's own number compared, and the meta description's copy of the
   count has its own check.
2. **Nothing verified the console's slice.** `console.html` re-lints `slice/rules.json`
   in the browser and shows "match" or "differs" against the `published` values in that
   file, so a stale `published` score was found by a visitor rather than by CI.
   `check_slice.py` now runs the same comparison against `overmatch.py`.
3. **Nothing verified the sitemap.** A page added and not listed, or a page renamed and
   left listed, failed nothing. `check_sitemap.py` now compares the sitemap to the pages
   that exist.

The README screenshots are covered by a different kind of check, `scripts/check_screenshots.py`:
it records the figures the page stated when each image was captured and fails when the page
states different ones, so a README screenshot cannot quietly show last week's numbers.
`banner.png` is compared with `banner.html` by hash for the same reason.

`favicon.ico` is generated from `favicon.svg` by `scripts/make_favicon.py` - a standard-library
rasteriser for the two shapes the icon is made of - so the check re-runs the generator and
compares bytes rather than trusting the committed file. That closes the last artefact with
no owning check: the meta-guard now reports 13 of 13 broken artefacts rejected and nothing
unguarded.

## 12. The working tree is not evidence

`scripts/check_worktree_matches_index.py` hashes every tracked file and compares it with the
blob the index holds. Git decides a file is unchanged from its stat cache - size, mtime,
ctime - and does not read it, so a file written by something that restores mtimes can be
committed as "unmodified" while the working tree holds different content. The commit message
then describes a change the commit does not contain, and the working tree cannot show it
because there the file is correct.

Only a file git calls clean while its content differs is a failure; ordinary uncommitted work
is reported by `git status` and is not this guard's business. Proven by marking a file
`git update-index --assume-unchanged`, editing it, watching `git status` call the tree clean,
and watching the guard reject it: "scripts/check_assets.py differs from the blob the index
holds (d18d168dd097) and git calls it clean".

The other half of the practice is verifying a push from a fresh clone rather than from the
working tree. That found a real bug the first time it was used here: `check_assets.py` derived
the repository name from `os.path.basename(ROOT)`, so `/overmatch/` in `404.html` resolved in a
checkout named `overmatch` and did not resolve in a clone named anything else. It now reads the
name from `git remote get-url origin`.

## 13. The parser was dropping 288 rules, so the corpus count was wrong

`find_rules` matched braces in the raw text. A literal containing a brace - `$a = "type={"`,
or a regex with a `{2,4}` quantifier - opened a brace that never closed, the body scan ran
to the end of the file, and the rule was dropped. Consequences, measured over the two
pinned corpora:

| | before | after |
| --- | --- | --- |
| rules found | 18,537 | 18,825 |
| files that parsed as zero rules | 15 | 0 |
| files with fewer rules than they contain | 46 | 0 |
| flagged | 10,134 (54.7%) | 10,121 (53.8%) |
| bands low / moderate / high / severe | 8,403 / 9,300 / 773 / 61 | 8,704 / 9,285 / 771 / 65 |

The fix is `mask()`: braces are matched in a view where comments, string bodies and regex
bodies are blanked, with every offset kept, so the body slice is still taken from the real
text. `clean()` keeps its narrower job - blanking comments only - because the linter reads
string bodies and a literal has to survive.

Every published figure came from the smaller set, so the lint stage was re-run on 27 Dec and again on 28 Dec, when OM113 was added to the lint.
On 28 Dec the rest of the measurement was re-run too: the 99 Windows PE samples were restored from the
public wheels the manifest names, the benign set was pinned to the manifest by path and sha256
instead of being re-sampled, and all four stages now carry the same date. The benign count is
unchanged at 87; the generic-literal control moved from 14 of 150 to 9 of 150 because five control
literals had been matching `corpus/public/provenance.json`, the corpus's own record, which was
counted as an ordinary file. A test fixture with braces in its literals pins the behaviour in both builds, and
`tests/expected.json` now has 12 fixtures and 27 rules.

## 14. Which findings predict a benign match

Every weight in the score is a claim: this property makes a rule match files that are
not malware. The benign scan is the one place that claim can be tested, because it runs
every rule that compiles against 699 files that are not malware, and 87 rules fired. So
for each finding code there is a 2x2 table - carries the code or not, fired on a benign
file or not - and `scripts/predictive_lift.py` reports the two rates, a Wilson 95%
interval on each, the risk ratio between them, and an exact two-sided Fisher test. The
base rate is 87 of 18,825 rules, 0.46%.

| code | property | rules carrying | fired | % with | % without | lift | Fisher p |
| --- | --- | --- | --- | --- | --- | --- | --- |
| OM106 | Case-insensitive match on a short string | 88 | 6 | 6.8% | 0.4% | 15.77x | <0.0001 |
| OM112 | Literal is a well-known algorithm or format constant | 14 | 1 | 7.1% | 0.5% | 15.62x | 0.0628 |
| OM105 | Generic literal | 105 | 5 | 4.8% | 0.4% | 10.87x | 0.0001 |
| OM101 | String shorter than 4 bytes | 137 | 4 | 2.9% | 0.4% | 6.57x | 0.0037 |
| OM103 | No file-size or file-type guard | 12,970 | 76 | 0.6% | 0.2% | 3.12x | 0.0001 |
| OM102 | any of them with fewer than three strings | 727 | 7 | 1.0% | 0.4% | 2.18x | 0.0510 |
| OM110 | No tags | 10,386 | 60 | 0.6% | 0.3% | 1.81x | 0.0094 |
| OM104 | Wildcard-heavy hex pattern | 763 | 3 | 0.4% | 0.5% | 0.85x | 1.0000 |
| OM108 | Rule rests on a single string | 9,672 | 27 | 0.3% | 0.7% | 0.43x | 0.0001 |
| OM109 | No meta description | 9,889 | 19 | 0.2% | 0.8% | 0.25x | <0.0001 |
| OM107 | Unbounded regex | 1 | 0 | 0.0% | 0.5% | 0.00x | 1.0000 |
| OM111 | Fires on a benign file through a literal the generic list does not name | 0 | - | - | - | - | - |
| OM113 | String is defined but the condition never references it | 0 | - | - | - | - | - |

Read the lift, not the percentage: with 87 matches in the whole corpus the counts are
small and a bare percentage invites over-reading. OM106's 15.8x rests
on 6 rules out of 88, and its interval is
3.2% to 14.1%.

Three codes come out below 1.0, which is the opposite of what a weight assumes. OM109
(no meta description, weight 3) is carried by 9,889 rules and
19 of them fired, 0.2%, against
0.8% of rules without it: p below 0.0001. OM108 (a rule resting on
a single string, weight 15) is carried by 9,672 rules and
27 fired, 0.3% against 0.7%
without it, p 0.0001. OM104 (wildcard-heavy hex, weight 25) is carried by
763 rules and 3 fired, 0.4%
against 0.5%, which is not a significant difference at these counts
(p 1.0000). On this set those three properties predict that a rule does
*not* fire on an ordinary file.

The weights are unchanged by this section. What it establishes is narrower than it
looks: firing on these 699 files is one consequence of overmatching, not the thing
itself, and a rule that fires on none of them can still be far too broad - the set is an
existence proof, not a rate, the same caveat section 6 carries. OM102 (fewer than three
strings) is at 2.18x with p 0.051, so it is not
established either way at this sample size. OM107 is carried by one rule and fired on
none; OM111 and OM113 are carried by no rule in the corpus, so this set says nothing
about them at all.
