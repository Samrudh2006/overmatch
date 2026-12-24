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

## 2. Rules linted: 18,537 in 1,322 files

Counted by `overmatch.find_rules` over every `.yar`/`.yara` file in both corpora.
1,322 files contain 18,537 rule blocks.

## 3. Flagged: 10,142 rules (54.7%)

A rule is "flagged" when its score reaches the `moderate` band or above (20+).

| Band | Rules |
| --- | --- |
| severe (70-100) | 63 |
| high (45-69) | 770 |
| moderate (20-44) | 9,309 |
| low (0-19) | 8,395 |

Mean score across all rules: 21.5.

## 4. Findings by property

| ID | Property | Rules carrying it |
| --- | --- | --- |
| OM103 | No file-size or file-type guard | 12,810 |
| OM110 | No tags | 10,120 |
| OM109 | No meta description | 9,885 |
| OM108 | Rule rests on a single string | 9,664 |
| OM104 | Wildcard-heavy hex, or a jump of 64+ bytes | 852 |
| OM102 | `any of them` with fewer than three strings | 720 |
| OM101 | String shorter than 4 bytes | 281 |
| OM106 | `nocase` on a string of five bytes or less | 175 |
| OM105 | Generic literal | 140 |
| OM107 | Unbounded regex | 1 |

A rule can carry several properties, so these counts do not sum to the number of rules.

## 5. Compile check: 1,251 of 1,322 files compile

Every rule file was compiled on its own with libyara. 71 do not compile, mostly because
they `include` sibling files by relative path, which a standalone compile cannot resolve.
They are counted as invalid, not as clean. Rules inside the 1,251 compiling files are what
the benign scan used.

## 6. Benign scan: 27 rules fired on ordinary files

**Provisional, and being re-derived: the scan used to skip a whole chunk of rule
files.** The scan compiled rule files in chunks and skipped a chunk that failed to
compile as a set. Chunk 0 always failed, because its files `include` siblings by
relative path and `yara.compile(sources=...)` resolved those against the working
directory, so the first 150 of the 1,251 compiling rule files were never scanned.
The fix is in - the scan now compiles from file paths, which makes yara resolve an
include relative to the including file, and that chunk compiles in 3.8 seconds - but
the honest full scan now takes longer than the two-minute window this environment
allows a single run, so the corrected count is not in this file yet. `measure.py`
refuses to write a result while a chunk is skipped, so the number below cannot be
mistaken for the corrected one. Read it as a floor from 1,101 rule files.

The benign set is 799 files, all hashed in `results/measurement.json`:

| Kind | Count | Where from |
| --- | --- | --- |
| ELF binaries | 200 | `/usr/bin` and `/usr/lib/x86_64-linux-gnu`, every 9th file |
| Python sources | 200 | `/usr/lib/python3.10`, first 200 files in walk order |
| Windows PE files | 99 | unpacked from public PyPI wheels (`pywin32`, `pyinstaller`, `cryptography`, `pillow`, `numpy`, `lxml`, `cffi`), win_amd64 |
| Public source files | 300 | every second file (sorted) of a 600-file sample from six pinned releases: nginx 1.25.4, curl 8.7.1, openssl 3.2.1, redis 7.2.4, sqlite 3.45.0, zlib 1.3.1. `fetch_benign.py` writes the archive URL, licence, size and sha256 of every file into `corpus/public/provenance.json` (the 4.3 MB of files themselves stay out of git; the six archives are pinned by sha256 in that script) |

Reproduce the PE part:

```bash
python3 -m pip download --only-binary :all: --no-deps --platform win_amd64 \
  --python-version 3.11 pywin32 pyinstaller cryptography pillow numpy lxml cffi -d /tmp/pew
cd /tmp/pew && for w in *.whl; do unzip -q "$w" -d "x_${w%.whl}"; done
```

The public part is in the repository already; `python3 fetch_benign.py` re-derives it
from the six pinned archives and rewrites the provenance file.

Result: **27 of 18,537 rules (0.1%) matched at least one benign file**. Two of them score
high:

| Rule | Corpus | Score | Benign files it matched |
| --- | --- | --- | --- |
| `Misc_Suspicious_Strings` | Yara-Rules/rules | 54 (high) | 20, including `bash`, `libarchive.so.13.6.0`, `_imagingft.cp311-win_amd64.pyd`, `_header_value_parser.py` |
| `Qemu_Detection` | Yara-Rules/rules | 62 (high) | 1, `libflite_cmu_us_slt.so.2.2` |

What this does and does not show: a rule that fires on a system binary has matched
something that is not malware. But the set is still underpowered, and the growth is the
evidence: going from 499 to 799 ordinary files - a 60% increase, 300 of them public source
files with provenance - added **one** matching rule, 26 to 27. The positive class is 27
rules out of 18,537, which is not enough to fit a threshold on and not enough to hold a
split out, so no rule-level score is calibrated from it. What the set is good for is the
existence proof: these 27 rules fire on files that are not malware, and a scanner that
ships them unflagged is wrong about them. Most rules in these corpora target Windows
malware, so a low count is expected rather than reassuring, and the other 18,510 rules are
not called safe by this measurement.

## 7. The generic-literal check, tested against the benign set

Premise of OM105: the literals it flags appear in ordinary software. Tested directly,
literal by literal, against the same 499 files.

| Set | Literals | Found verbatim in a benign file |
| --- | --- | --- |
| Literals OM105 flags (`MZ`, `cmd.exe`, `http://`, ...) | 38 distinct | 24 (63.2%) |
| Control: literals from rules OM105 does not flag, 4-40 bytes, sampled | 150 | 14 (9.3%) |

A flagged literal is 6.8x more likely to appear in an ordinary file than a control literal.
The sample is small (38), and this measures the premise of one check, not the accuracy of
the score.

## 8. Browser and CLI agree: 5 fixtures, 6 rules, 0 mismatches

`tests/expected.json` pins the score, band and finding IDs for every fixture. Both builds
are tested against it.

```bash
python3 tests/test_overmatch.py   # 3 tests, all pass
node tests/parity.mjs             # 5 fixtures, 6 rules, 0 mismatches
```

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
