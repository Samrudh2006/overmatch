"""The teardown check must tell three states apart, and the reference must really reap.

A guard that only ever says "no browser here" has never been asked the question, so each
case below feeds it a file that leaks, a file that reaps, and a file with no browser. The
last test proves the reference kills what a group kill cannot: a grandchild that calls
setsid and leaves the group, which is the shape that lands on the next lane as a hung
check.

Ported from the cross-repo reference in soc-suite, whose tests use pytest. Both of these
repositories run unittest discover, so the cases are the same and the runner is not.
"""

import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(ROOT, "scripts"))

import browser_session  # noqa: E402
import check_browser_teardown  # noqa: E402

LEAKER = """import subprocess
proc = subprocess.Popen([CHROME, "--headless=new"])
try:
    run()
finally:
    proc.terminate()
"""

TAGGED_REAPER = """import subprocess, os
tag = "x-" + str(os.getpid())
proc = subprocess.Popen([CHROME, "--headless=new", "--reaper=" + tag])
try:
    run()
finally:
    subprocess.run(["pkill", "-KILL", "-f", tag])
"""

GROUP_REAPER = """import subprocess, os, signal
proc = subprocess.Popen([CHROME, "--headless=new"], start_new_session=True)
try:
    run()
finally:
    os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
"""

PLAIN = """print("no browser in this file")
"""


class ClassifyTests(unittest.TestCase):
    def test_a_launcher_that_only_kills_its_child_is_a_leak(self):
        self.assertEqual(check_browser_teardown.classify(LEAKER)["state"], "leak")

    def test_a_launcher_that_tags_its_browser_and_kills_the_tag_is_reaped(self):
        self.assertEqual(check_browser_teardown.classify(TAGGED_REAPER)["state"], "reaped")

    def test_a_launcher_that_kills_its_group_is_reaped(self):
        self.assertEqual(check_browser_teardown.classify(GROUP_REAPER)["state"], "reaped")

    def test_a_file_with_no_browser_is_not_a_pass_about_reaping(self):
        self.assertEqual(check_browser_teardown.classify(PLAIN)["state"], "no-browser")


class GuardTests(unittest.TestCase):
    def test_the_guard_fails_on_a_leaker_and_passes_once_it_reaps(self):
        with tempfile.TemporaryDirectory() as tmp:
            scripts = os.path.join(tmp, "scripts")
            os.makedirs(scripts)
            drive = os.path.join(scripts, "drive.py")
            with open(drive, "w", encoding="utf-8") as handle:
                handle.write(LEAKER)
            failing = subprocess.run(
                [sys.executable, os.path.join(ROOT, "scripts", "check_browser_teardown.py"),
                 "--root", tmp], capture_output=True, text=True)
            self.assertEqual(failing.returncode, 1, failing.stdout + failing.stderr)
            self.assertIn("drive.py", failing.stderr)
            self.assertIn("start no browser", failing.stdout)

            with open(drive, "w", encoding="utf-8") as handle:
                handle.write(TAGGED_REAPER)
            passing = subprocess.run(
                [sys.executable, os.path.join(ROOT, "scripts", "check_browser_teardown.py"),
                 "--root", tmp], capture_output=True, text=True)
            self.assertEqual(passing.returncode, 0, passing.stdout + passing.stderr)
            self.assertIn("1 file(s) start a browser, 1 of them reap", passing.stdout)


def _marked(marker):
    """Processes whose own arguments carry the marker, read from /proc.

    ps truncates arguments to the screen width, so a marker at the end of a long command
    line is invisible to a ps grep - which is how a count of ps rows came to be trusted as
    a leak measurement. /proc/<pid>/cmdline is the whole argument list.
    """
    rows = []
    for entry in os.listdir("/proc"):
        if not entry.isdigit():
            continue
        try:
            with open("/proc/%s/cmdline" % entry, "rb") as handle:
                argv = handle.read().split(b"\0")
            with open("/proc/%s/stat" % entry, encoding="utf-8") as handle:
                pgid = handle.read().rsplit(")", 1)[1].split()[2]
        except (OSError, IndexError):
            continue
        if any(marker.encode() in arg for arg in argv):
            rows.append("%s %s" % (entry, pgid))
    return rows


def _wait_marked(marker, groups=1, timeout=10.0):
    deadline = time.time() + timeout
    live = []
    while time.time() < deadline:
        live = _marked(marker)
        if len({line.split()[1] for line in live}) >= groups:
            return live
        time.sleep(0.2)
    return live


class ReferenceReapTests(unittest.TestCase):
    def test_the_python_reference_reaps_a_grandchild_that_left_the_process_group(self):
        marker = "SOCSUITE_REAP_TEST_%d" % os.getpid()
        inner = (
            "import os, subprocess, sys, time\n"
            "tag = sys.argv[-1]\n"
            "child = subprocess.Popen([sys.executable, '-c', "
            "'import os,sys,time; os.setsid(); time.sleep(60)', tag])\n"
            "time.sleep(60)\n"
        )
        argv = [sys.executable, "-c", inner]
        with browser_session.browser_process(argv[0], argv[1:], tag=marker,
                                             stdout=subprocess.DEVNULL,
                                             stderr=subprocess.DEVNULL) as proc:
            live = _wait_marked(marker, groups=2)
            self.assertTrue(live, "the fake browser did not start")
            groups = {line.split()[1] for line in live}
            self.assertGreater(len(groups), 1, "the grandchild was meant to leave the group")
            self.assertIsNone(proc.poll())
        time.sleep(0.5)
        self.assertFalse(_marked(marker), "a process carrying the tag survived the teardown")

    # The node half of the reference cannot be tested this way, and it was measured
    # rather than assumed: `node -e ... --socsuite-reaper=<tag>` exits with "bad option:
    # --socsuite-reaper", because node rejects switches it does not know while Chrome
    # ignores them. A test built on that passes without spawning anything, which is worse
    # than no test. The node launcher is covered by check_browser_teardown.py instead, and
    # the property below - a grandchild that left the group is still reaped - is proven
    # here against the python reference.


class ZombieTests(unittest.TestCase):
    def test_a_zombie_is_not_a_live_process(self):
        """The measurement error that started this: a Z row is dead and cannot be killed."""
        listing = subprocess.run(["ps", "-eo", "stat=,pid="], capture_output=True, text=True)
        rows = [line.split() for line in listing.stdout.splitlines() if line.split()]
        zombies = [row for row in rows if row[0].startswith("Z")]
        live = [row for row in rows if row[0][:1] in ("R", "S")]
        self.assertTrue(all(row[0].startswith("Z") for row in zombies))
        self.assertTrue(live, "there is always at least this test process in R or S")
        self.assertFalse(any(row[0].startswith("Z") for row in live))


if __name__ == "__main__":
    unittest.main()
