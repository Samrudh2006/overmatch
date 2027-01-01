# overmatch against YARA's own opinion of a rule

overmatch lints YARA rules for the properties that make them fire too easily. YARA itself
already has two opinions about a rule: whether it compiles, and whether one of its strings
"may slow down scanning". This is the same corpus through both, with the number beside each.

Run 1 January 2027. Machine: Linux x86_64 container, Python 3.10.12, `yara-python` 4.5.4 -
the wheel anyone gets from `pip install yara-python`, so every figure below is reproducible
without building anything.

## The corpus

| Corpus | Commit | Rule files |
| --- | --- | --- |
| [Yara-Rules/rules](https://github.com/Yara-Rules/rules) | `0f93570194a80d2f2032869055808b0ddcdfb360` | 566 |
| [Neo23x0/signature-base](https://github.com/Neo23x0/signature-base) (`yara/` only) | `a64d7083c60480dac8771b5b8ed3f156c193d93c` | 756 |

1,322 files. These are the corpora FACTS.md already measures, at the same commits.

A rule counts as **flagged** by overmatch at its moderate band (score 20 or above), the same
definition FACTS.md section 3 uses. YARA's warning is read from `Rules.warnings` on the
shipped wheel, and each warning's line is mapped back to the rule that contains it.

## The two columns

| question | YARA 4.5.4 (`yara-python`) | overmatch 1.0.0 |
| --- | --- | --- |
| does the file compile? | 1,251 of 1,322; 71 rejected with a syntax error | does not compile, by design: it reads source the way a reviewer does |
| does it warn about a string that "may slow down scanning"? | 121 rules | flags 104 of those 121, **and 214 more** rules on literals YARA says nothing about |
| does it flag a rule for a weak, short, wildcard-heavy or unbounded literal? | only through that one warning | 9,737 rules flagged in total, each with a code, a weight and a fix |
| does it say why a rule will fire on ordinary files? | no | yes: 11 finding codes, each with a measured risk ratio against a 699-file benign scan (`results/predictive-lift.json`) |
| does it tell you what to change? | no | yes, a fix per finding |
| what does it cost to run? | one compile per file | one read per file, no compile |

## Where the baseline wins, and it does

- **17 rules YARA warns about are not flagged by overmatch at that band**: `ASPack_v104b`,
  `FE_LEGALSTRIKE_MACRO`, `FE_LEGALSTRIKE_MACRO_2`, `MEW_11_SE_12`, `MIME_MSO_ActiveMime_base64`
  and 12 more. YARA's heuristic looks at the atom structure of a string; overmatch looks at
  the literal as written. A rule can be slow to scan without any of the properties overmatch
  scores, and this is the evidence.
- **56 of the 71 files that do not compile get no finding from overmatch at all.** A linter
  that never compiles cannot see a syntax error, a duplicated identifier or an undefined
  string. It flagged at least one rule in 15 of those 71 files, which is luck rather than
  coverage: the fault that matters in those files is the one that stops the file loading.

That first number is the worst one for overmatch if a reader checks it, so it is on the page
beside the rest. A linter that misses what the compiler already knows is worth less than it
looks.

## Where overmatch is alone

214 rules carry a literal overmatch flags and YARA does not warn about - short literals,
generic strings, wildcard-heavy hex, unbounded regexes. YARA's warning is about scan cost;
overmatch's finding is about false positives, which is a different question and the one the
page is about. Examples: `ACE_Containing_EXE`, `APT1_WARP`, `APT1_WEBC2_RAVE`, `APT1_aspnetreport`,
`APT1_dbg_mess`.

## Reproduce

```bash
git clone --depth 1 https://github.com/Yara-Rules/rules.git /tmp/yara-rules
git -C /tmp/yara-rules checkout 0f93570194a80d2f2032869055808b0ddcdfb360
git clone --filter=blob:none --sparse https://github.com/Neo23x0/signature-base /tmp/sigbase
git -C /tmp/sigbase sparse-checkout set yara
git -C /tmp/sigbase checkout a64d7083c60480dac8771b5b8ed3f156c193d93c
pip install yara-python==4.5.4
python3 scripts/compare_yara.py /tmp/yara-rules /tmp/sigbase/yara
```

`results/comparison.json` holds every figure above, written by that command. The comparison
itself is 31 seconds on this machine.

## What this does not claim

- It does not claim overmatch replaces YARA's compiler or its warnings. It claims they answer
  different questions, and that on the one question they share - is this string going to cost
  me - YARA catches 17 rules overmatch misses.
- It does not claim overmatch's 9,737 flagged rules are all real problems. The flags are
  weighted and banded for that reason, and `results/predictive-lift.json` carries the risk
  ratio behind each code, including the ones that came out below 1.0.
- It does not claim the corpus is a random sample of YARA rules in the wild. It is two widely
  used public corpora at named commits.
