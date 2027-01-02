# Guards

This file is the home for what this repository's gate checks and how to read its result. It starts with
the fleet reference, because the rules that decide what a green means are the same in every repository here.

FLEET-GATE-REFERENCE: docs/check-all-timings.md - the fleet reference for what a gate costs, what a green is worth, and the three outcomes (red, cannot-decide, green). Canonical copy: https://github.com/Samrudh2006/soc-suite/blob/main/docs/check-all-timings.md. This repository carries a pointer, not a copy.

What that reference settles, in one line each: run the full gate as a background job writing its own log
and claim "the gate ran, rc and log here"; the matrix at the pushed sha is the verdict; a guard whose
instrument is missing is cannot-decide (3), not red; and a repository with no fault cases has guards whose
green is a claim about a run, not about a guard.
