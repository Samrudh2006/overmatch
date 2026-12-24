# overmatch

## YARA rule linter

Run the dependency-free heuristic linter against one or more rule files or
directories:

```sh
python yara_lint.py path/to/rules
python yara_lint.py --json path/to/rules
```

The linter reports ten weighted checks with a suggested fix for each finding.
The CI workflow fails when any rule reaches a score of 10 or more; adjust the
threshold with `--fail-on-score`. The checks are heuristic review signals, not
a substitute for compiling or validating rules against representative samples.

To find rules that also match files believed to be benign, install the YARA
command-line tool and pass benign files or directories:

```sh
python yara_lint.py path/to/rules --benign path/to/benign-corpus
```

The JSON report includes the number of rules checked and any benign matches.
Run it over the 18,537-rule public corpus to reproduce that corpus-scale
measurement; this repository does not include that corpus or a benchmark
result. Treat matches as candidates for manual investigation, since benign
matches can also reflect an incorrect or incomplete benign dataset.

Run the unit tests with `python -m unittest discover -s tests -v`.