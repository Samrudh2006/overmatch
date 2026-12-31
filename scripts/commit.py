#!/usr/bin/env python3
"""Commit with the guards' own output in the message, and his identity pinned.

Why this exists: three commit messages in this repository quoted a file count
from an earlier run instead of the run that produced the commit, so each one
states a number that was already wrong when it was written. The count is not
worth remembering - it is worth reading at the moment it is written.

This script runs the staging guard once, keeps its stdout, and appends that
stdout verbatim to the message you pass. It then commits with the author and
committer pinned on the command line rather than inherited from the box's
/etc/gitconfig, and reads the identity back so a wrong one is loud.

    python3 scripts/commit.py --message-file /tmp/msg.txt
    python3 scripts/commit.py --message-file /tmp/msg.txt --amend

--amend still runs the guards. It is refused when the tree matches HEAD, which
is the guard doing its job; pass --allow-empty-tree only when you have read the
guard's message and know the amend changes nothing but the message.
"""

from __future__ import annotations

import argparse
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
NAME = "Venkata Satya Samrudh Dwivedula"
EMAIL = "samrudhdwivedula12@gmail.com"


def run(args: list[str], capture: bool = True) -> subprocess.CompletedProcess:
    return subprocess.run(args, cwd=ROOT, text=True,
                          capture_output=capture)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--message-file", required=False)
    ap.add_argument("--verify-head", action="store_true",
                    help="read both identities off HEAD and exit; proves the readback on its own")
    ap.add_argument("--amend", action="store_true")
    ap.add_argument("--allow-empty-tree", action="store_true",
                    help="let the staging guard's 'nothing to commit' through, for a "
                         "message-only amend you have read")
    args = ap.parse_args()
    if args.verify_head:
        return verify_head()
    if not args.message_file:
        ap.error("--message-file is required unless you are only verifying HEAD")

    # The gate runs here, as a subprocess, and a non-zero return refuses the commit.
    # Not in the shell line: a gate piped through tail reports the pipe's status, so a
    # red gate can look green. Inside the script the exit code cannot be lost.
    gate = os.path.join(ROOT, "scripts", "check_all.py")
    if not os.path.exists(gate):
        gate = os.path.join(ROOT, "scripts", "check.py")
    if not os.path.exists(gate):
        print("commit: no gate script found, refusing to commit without one", file=sys.stderr)
        return 1
    # the profile CI uses: a guard that cannot decide here (the deployed page, before its
    # deploy exists) is excluded there with its reason and its route, and a commit gate that
    # ran something CI does not would refuse commits CI would accept
    gate_args = [sys.executable, gate]
    if os.path.basename(gate) == "check_all.py":
        gate_args.append("--profile")
        gate_args.append("ci")
    gate_run = run(gate_args)
    # atomic-io-exempt: a log in /tmp for the reader of a failed commit, never a page
    with open("/tmp/commit-gate.log", "w", encoding="utf-8") as fh:
        fh.write(gate_run.stdout + gate_run.stderr)
    gate_line = ""
    for line in reversed(gate_run.stdout.strip().splitlines()):
        if line.strip():
            gate_line = line.strip()
            break
    if gate_run.returncode == 3:
        tail = "\n".join((gate_run.stdout + gate_run.stderr).strip().splitlines()[-15:])
        print(tail, file=sys.stderr)
        print("commit: the gate could not decide about something, so nothing was staged or "
              "committed. That is not the same as a failure: run the gate yourself and read "
              "the CANNOT DECIDE lines.", file=sys.stderr)
        return 1
    if gate_run.returncode != 0:
        tail = "\n".join((gate_run.stdout + gate_run.stderr).strip().splitlines()[-15:])
        print(tail, file=sys.stderr)
        print("commit: %s failed with exit %d, so nothing was staged or committed. "
              "Full log in /tmp/commit-gate.log"
              % (os.path.basename(gate), gate_run.returncode), file=sys.stderr)
        return 1

    # The exit code above came from the process object, not from a shell pipeline, so
    # this line is the gate's own status even when the commit command was piped.
    print("gate: %s exit %d" % (os.path.basename(gate), gate_run.returncode))

    guard = run([sys.executable, os.path.join(ROOT, "scripts", "check_staged.py"),
                 "--intends-all"])
    guard_line = guard.stdout.strip().splitlines()[-1] if guard.stdout.strip() else ""
    if guard.returncode != 0:
        if not (args.amend and args.allow_empty_tree):
            print(guard.stdout, file=sys.stderr)
            print(guard.stderr, file=sys.stderr)
            print("commit: the staging guard failed, so this commit would ship something "
                  "other than what is on disk. Nothing was committed.", file=sys.stderr)
            return 1
        guard_line = "staging guard: the tree matches HEAD (message-only amend)"

    with open(args.message_file, encoding="utf-8") as fh:
        message = fh.read().rstrip("\n")
    message += ("\n\nGuards, read from the run that produced this commit:\n"
                "  %s   exit %d   %s\n  scripts/check_staged.py   %s\n"
                % (os.path.basename(gate), gate_run.returncode, gate_line, guard_line))

    # atomic-io-exempt: git reads this immediately, and a truncated one fails the commit
    with open("/tmp/commit-message.txt", "w", encoding="utf-8") as fh:
        fh.write(message)

    cmd = ["git", "-c", "user.name=" + NAME, "-c", "user.email=" + EMAIL,
           "commit", "-F", "/tmp/commit-message.txt"]
    if args.amend:
        cmd.append("--amend")
    # Both halves of the identity, in the environment as well as on the command line:
    # this box's /etc/gitconfig sets a different name, and an inherited GIT_AUTHOR_NAME
    # would beat both. Set here, there is no place left to type it.
    env = {k: v for k, v in os.environ.items()
           if k not in ("GIT_CONFIG_PARAMETERS", "GIT_AUTHOR_NAME", "GIT_AUTHOR_EMAIL",
                        "GIT_COMMITTER_NAME", "GIT_COMMITTER_EMAIL")}
    env["GIT_AUTHOR_NAME"] = env["GIT_COMMITTER_NAME"] = NAME
    env["GIT_AUTHOR_EMAIL"] = env["GIT_COMMITTER_EMAIL"] = EMAIL
    result = subprocess.run(cmd, cwd=ROOT, env=env, text=True)
    if result.returncode != 0:
        return result.returncode

    return verify_head()


def verify_head() -> int:
    """Read both identities off the commit object, not off what we meant to set.

    Setting the four variables proves what the commit was asked to be; reading them
    back proves what it is. Only the second is about the repository, and it catches
    anything downstream that rewrote the identity.
    """
    out = run(["git", "log", "-1", "--format=%an%n%ae%n%cn%n%ce"]).stdout.strip().splitlines()
    if len(out) != 4:
        print("commit: could not read the identities off HEAD", file=sys.stderr)
        return 1
    author_name, author_email, committer_name, committer_email = out
    head = run(["git", "rev-parse", "--short", "HEAD"]).stdout.strip()
    print("committed as: %s <%s> / %s <%s>"
          % (author_name, author_email, committer_name, committer_email))
    # The sha printed here is local. A rebase or an amend rewrites it, and a report
    # quoting a sha that never left the machine reads as verified when nothing was.
    print("local sha %s - quote the sha the push prints, not this one" % head)
    problems = []
    if author_name != NAME:
        problems.append("author name is %r, not %r" % (author_name, NAME))
    if author_email != EMAIL:
        problems.append("author email is %r, not %r" % (author_email, EMAIL))
    if committer_name != NAME:
        problems.append("committer name is %r, not %r" % (committer_name, NAME))
    if committer_email != EMAIL:
        problems.append("committer email is %r, not %r" % (committer_email, EMAIL))
    if problems:
        for problem in problems:
            print("commit: " + problem, file=sys.stderr)
        print("commit: HEAD is not his commit. Fix it before pushing.", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
