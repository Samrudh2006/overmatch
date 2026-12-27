"""The commit-identity guard runs in the suite, not only in CI.

The guard reads commits back, which is the only protection that exists where hooks
are disabled - and this sandbox disables them for every git call, so the read-back
is the whole of it. A guard that runs only in CI is a guard a local commit skips.
"""

import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "scripts"))
import check_commit_identity as guard  # noqa: E402


class Identity(unittest.TestCase):
    def test_every_recent_commit_is_his(self):
        problems = guard.check_history(50)
        self.assertEqual(problems, [], "\n".join(problems))

    def test_the_next_commit_would_be_his(self):
        # Set the identity in the environment rather than relying on the clone's
        # config: CI checks out with no identity configured, and a test that reads
        # whatever the clone happens to have is a test that passes here and fails
        # there - which is exactly what it did on the first CI run.
        env = {
            "GIT_AUTHOR_NAME": guard.NAME, "GIT_AUTHOR_EMAIL": guard.EMAIL,
            "GIT_COMMITTER_NAME": guard.NAME, "GIT_COMMITTER_EMAIL": guard.EMAIL,
        }
        with mock.patch.dict(os.environ, env):
            problems = guard.staged_identity()
        self.assertEqual(problems, [], "\n".join(problems))

    def test_an_agent_identity_in_the_environment_is_refused(self):
        env = {
            "GIT_AUTHOR_NAME": "Instinct Agent", "GIT_AUTHOR_EMAIL": "agent@instinct.com",
            "GIT_COMMITTER_NAME": "Instinct Agent", "GIT_COMMITTER_EMAIL": "agent@instinct.com",
        }
        with mock.patch.dict(os.environ, env):
            problems = guard.staged_identity()
        self.assertTrue(problems)
        self.assertTrue(any("agent or a bot" in p or "must be" in p for p in problems))

    def test_an_agent_identity_is_refused(self):
        problems = guard.identity_problems("Instinct Agent", "agent@instinct.com", "author", "abc1234")
        self.assertTrue(problems)
        self.assertTrue(any("agent or a bot" in p for p in problems))

    def test_a_wrong_email_with_his_name_is_refused(self):
        problems = guard.identity_problems(guard.NAME, "someone@example.com", "committer")
        self.assertTrue(problems)
        self.assertTrue(any("must be" in p and guard.EMAIL in p for p in problems))
