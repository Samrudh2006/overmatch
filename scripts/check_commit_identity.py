"""Every commit on this repository carries his identity and nothing else.

The rule is his: author *and* committer are Venkata Satya Samrudh Dwivedula
<samrudhdwivedula12@gmail.com>, with no agent, bot or tool name in either field.
It was broken twice by accident - once by a clone with no identity configured,
once by a co-author trailer - and both times it was caught by reading the commit
back rather than by anything in the repository.

So this script reads commits back. It cannot prevent one, and in the sandbox this
was written in nothing can: the environment sets GIT_CONFIG_PARAMETERS with
core.hookspath=/dev/null on every git call, so no hook in this repository runs
there at all. A hook exists at .githooks/pre-commit for a real clone that installs
it with `git config core.hooksPath .githooks`; here it is a file that cannot fire,
and the read-back below is the only check there is.

It runs in three places, and every one of them reads history rather than blocking
a commit:

  * `python -m unittest` - tests/test_commit_identity.py, so the suite covers it
  * CI - .github/workflows/ci.yml, on every push
  * scripts/check_all.py - enumerated like every other scripts/check_*.py

    python scripts/check_commit_identity.py                  # the whole history
    python scripts/check_commit_identity.py --limit 500      # a longer history
    python scripts/check_commit_identity.py --staged-identity # what a commit would use now
"""
from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys
from typing import List, Tuple

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

NAME = "Venkata Satya Samrudh Dwivedula"
EMAIL = "samrudhdwivedula12@gmail.com"

# Other names that are still him, each valid only with EMAIL below - the name check
# is separate from the email check, and the email check is unconditional, so a
# commit that uses one of these with any other address still fails.
#   Samrudh2006  the GitHub handle, which the web editor writes as the author name
#   Samrudh      his first name alone; seven commits on 25 Dec between 01:27 and
#                02:08 used it as the committer, in the same hours the sandbox was
#                committing under an identity nobody had set. It is his name and his
#                address, so it passes; it is here rather than widened further,
#                because the next variant after a first name is somebody else.
ALSO_HIS_NAMES = ("Samrudh2006", "Samrudh")

# GitHub's own web-flow identity, which is the committer on every pull-request
# merge made in the browser. It is the forge recording a merge, not a person or
# a tool taking credit for the work, and rewriting merge history to remove it
# would be a worse change than allowing it. Allowed as a committer only: an
# author line with this identity is still refused.
MERGE_COMMITTER = ("GitHub", "noreply@github.com")

# Names that mean something other than him wrote the commit. A word-boundary
# match, so "agent" in a subject line is fine and "Instinct Agent" is not.
FORBIDDEN_NAME = re.compile(r"\b(instinct|agent|claude|copilot|openai|anthropic|bot|gpt|llm)\b", re.I)


def identity_problems(name: str, email: str, role: str, ref: str = "") -> List[str]:
    """Everything wrong with one identity, as sentences a person can act on."""
    problems = []
    where = (" (%s)" % ref) if ref else ""
    if role == "committer" and (name.strip(), email.strip().lower()) == MERGE_COMMITTER:
        return problems
    subject = "every identity here" if role == "tagger" else "every commit on this repository"
    if email.strip().lower() != EMAIL:
        problems.append(
            "%s email%s is %r, and %s must be %s" % (role, where, email, subject, EMAIL)
        )
    if FORBIDDEN_NAME.search(name or ""):
        problems.append(
            "%s name%s is %r, which names an agent or a bot; it must be %r"
            % (role, where, name, NAME)
        )
    if (name or "").strip() not in (NAME,) + ALSO_HIS_NAMES and not FORBIDDEN_NAME.search(name or ""):
        problems.append(
            "%s name%s is %r, and %s must be %r or %s"
            % (role, where, name, subject, NAME, " or ".join(repr(n) for n in ALSO_HIS_NAMES))
        )
    return problems


def history(limit: int = None) -> List[Tuple[str, str, str, str, str]]:
    """(ref, author name, author email, committer name, committer email) per commit.

    The whole history by default. A window means the commits that matter most in a
    long session - the ones at the far end of it - are exactly the ones not read, and
    two other repositories found commits outside a 30- and a 50-commit window that
    had been checked only by hand.
    """
    args = ["git", "-C", ROOT, "log", "--format=%h%x00%an%x00%ae%x00%cn%x00%ce"]
    if limit:
        args[3:3] = ["-n", str(limit)]
    out = subprocess.run(args, capture_output=True, text=True)
    if out.returncode != 0:
        return []
    commits = []
    for line in out.stdout.splitlines():
        parts = line.split("\x00")
        if len(parts) == 5:
            commits.append(tuple(parts))
    return commits


def check_history(limit: int = None) -> List[str]:
    problems: List[str] = []
    commits = history(limit)
    if not commits:
        return problems
    for ref, an, ae, cn, ce in commits:
        problems += identity_problems(an, ae, "author", ref)
        problems += identity_problems(cn, ce, "committer", ref)
    return problems


def coauthor_problems() -> List[str]:
    """A Co-Authored-By trailer names a second author, and no commit here has one.

    It does not add a contributor on the forge, but anyone reading `git log` sees it, and
    the rule is that the commit is his alone. sakshi carried twenty-two of them.
    """
    out = subprocess.run(["git", "-C", ROOT, "log", "--format=%H%x00%B%x00END"],
                         capture_output=True, text=True)
    if out.returncode != 0:
        return []
    problems = []
    for chunk in out.stdout.split("\x00END\x00"):
        if not chunk.strip():
            continue
        sha, _, body = chunk.partition("\x00")
        for line in body.splitlines():
            if line.strip().lower().startswith("co-authored-by:"):
                problems.append("commit %s carries a co-author trailer (%s); every commit here is "
                                "his alone" % (sha[:10], line.strip()[:60]))
                break
    return problems


def tag_problems() -> List[str]:
    """An annotated tag has its own tagger, and the commit check does not cover it.

    sakshi's v0.1.0 was created by an agent identity while the commit it pointed at was
    clean, so a tag is checked here rather than assumed to inherit its commit's identity.
    """
    out = subprocess.run(["git", "-C", ROOT, "for-each-ref", "refs/tags",
                          "--format=%(refname:short)%00%(taggername)%00%(taggeremail)"],
                         capture_output=True, text=True)
    if out.returncode != 0:
        return []
    problems = []
    for line in out.stdout.splitlines():
        if not line.strip():
            continue
        name, _, rest = line.partition("\x00")
        tagger_name, _, tagger_email = rest.partition("\x00")
        if not tagger_email.strip():
            continue  # a lightweight tag has no tagger of its own
        problems += identity_problems(tagger_name, tagger_email.strip("<> "), "tagger", "tag " + name)
    return problems


def taggers() -> str:
    out = subprocess.run(["git", "-C", ROOT, "for-each-ref", "refs/tags",
                          "--format=%(refname:short) by %(taggername) <%(taggeremail)>"],
                         capture_output=True, text=True)
    lines = [line for line in out.stdout.splitlines() if line.strip()]
    return ", ".join(lines)


def merge_committers() -> int:
    out = subprocess.run(["git", "-C", ROOT, "log", "--format=%cn%x00%ce"],
                         capture_output=True, text=True)
    count = 0
    for line in out.stdout.splitlines():
        name, _, email = line.partition("\x00")
        if (name.strip(), email.strip().lower()) == MERGE_COMMITTER:
            count += 1
    return count


def staged_identity() -> List[str]:
    """What the next commit would record, before it is made.

    A clone where git cannot resolve an identity at all is the case that produced
    the first bad commit, so it is a problem rather than a reason to skip: git
    falls back to whatever the environment offers, and that fallback is what put
    a tool name on the author line. CI therefore sets the identity before it runs
    this, instead of this passing because nothing could be read.
    """
    problems = []
    for role, var in (("author", "GIT_AUTHOR_IDENT"), ("committer", "GIT_COMMITTER_IDENT")):
        out = subprocess.run(["git", "-C", ROOT, "var", var], capture_output=True, text=True)
        if out.returncode != 0:
            problems.append(
                "%s identity: git cannot resolve one in this clone, so a commit here would "
                "record whatever the environment falls back to. Set user.name and user.email "
                "to %s <%s>." % (role, NAME, EMAIL))
            continue
        # "Name <email> 1700000000 +0000"
        text = out.stdout.strip()
        match = re.match(r"^(.*?)\s*<([^>]*)>", text)
        if not match:
            continue
        problems += identity_problems(match.group(1), match.group(2), role, "about to be committed")
    return problems


def hook_problems() -> List[str]:
    """The pre-commit hook the docstring promises has to exist, and have to be runnable.

    It cannot fire in this sandbox - the environment disables hooks - but a file
    that is promised and missing is a reader being told a check exists when it does
    not, which is the failure this whole script is about.
    """
    path = os.path.join(ROOT, ".githooks", "pre-commit")
    if not os.path.exists(path):
        return [".githooks/pre-commit is missing; the docstring offers it for real clones"]
    problems = []
    if not os.access(path, os.X_OK):
        problems.append(".githooks/pre-commit is not executable, so git would ignore it")
    with open(path, encoding="utf-8") as fh:
        body = fh.read()
    if "--staged-identity" not in body:
        problems.append(".githooks/pre-commit does not run this guard with --staged-identity")
    if "core.hookspath=/dev/null" not in body.lower() and "hooks" not in body.lower():
        problems.append(".githooks/pre-commit does not say that hooks can be disabled")
    return problems


def shallow_clone(root: str = ROOT) -> bool:
    """True when this clone cannot see its own history.

    A shallow clone answers with the commits it has and reads green while seeing one: a true
    number and a false claim. Measured across the fleet on 2026-12-31, four repositories did
    exactly that in a --depth 1 checkout. Refusing is the third answer, and it is exit 3 so a
    harness can tell "cannot decide" from "the code is wrong".
    """
    out = subprocess.run(["git", "-C", root, "rev-parse", "--is-shallow-repository"],
                         capture_output=True, text=True)
    return out.stdout.strip() == "true"


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="fail when a commit is not his")
    parser.add_argument("--limit", type=int, default=None,
                        help="only the last N commits; default is the whole history")
    parser.add_argument("--staged-identity", action="store_true")
    args = parser.parse_args(argv)
    if not getattr(args, "staged_identity", False) and shallow_clone():
        # The scope is named, not formatted from a flag: a refusal with a number in it can print
        # a wrong one, and this branch is only reached by a reader in a fresh shallow clone.
        print("REFUSED: this clone is shallow, so the commits in this clone are not the history "
              "this check reads. A shallow clone answers with the commits it has and reads green "
              "while seeing one. Fetch the full history - actions/checkout with fetch-depth: 0, "
              "or git fetch --unshallow - and run again.", file=sys.stderr)
        return 3

    problems = staged_identity() if args.staged_identity else check_history(args.limit)
    problems += hook_problems()
    if not args.staged_identity:
        problems += coauthor_problems()
        problems += tag_problems()
    if problems:
        for problem in problems:
            print("FAIL: %s" % problem, file=sys.stderr)
        if args.staged_identity:
            print("\nSet it before committing:\n  git config user.name \"%s\"\n  git config user.email %s"
                  % (NAME, EMAIL), file=sys.stderr)
        return 1
    if args.staged_identity:
        print("identity ok: %s <%s>" % (NAME, EMAIL))
    else:
        commits = history(args.limit)
        where = ("all %d commits" % len(commits)) if not args.limit else ("the last %d commits" % len(commits))
        webflow = merge_committers()
        extra = (" (%d of them are pull-request merges whose committer is GitHub's web-flow, "
                 "which is allowed as a committer and never as an author)" % webflow) if webflow else ""
        tags = taggers()
        print("every one of %s is %s <%s> as author, and as committer except GitHub's web-flow%s; "
              "no co-author trailer; %s" % (where, NAME, EMAIL, extra,
                                            ("tag identity: " + tags) if tags else "no tag to check"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
