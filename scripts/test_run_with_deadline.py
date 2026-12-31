#!/usr/bin/env python3
"""Exercise real child execution and descendant cleanup without external timeout tools."""
import os
from pathlib import Path
import re
import signal
import subprocess
import sys
import unittest

RUNNER = Path(__file__).with_name("run_with_deadline.py")


class DeadlineTest(unittest.TestCase):
    def run_child(self, seconds, code):
        try:
            return subprocess.run(
                [sys.executable, str(RUNNER), str(seconds), sys.executable, "-c", code],
                env={**os.environ, "PATH": ""}, capture_output=True, timeout=5,
            )
        except subprocess.TimeoutExpired as error:
            for pid in re.findall(rb"CHILD_GROUP=(\d+)", error.stdout or b""):
                try:
                    os.killpg(int(pid), signal.SIGKILL)
                except ProcessLookupError:
                    pass
            raise

    def test_stdout_and_stderr_survive_success_without_external_tools(self):
        result = self.run_child(2, "import sys; print('out'); print('err', file=sys.stderr)")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(b"out", result.stdout)
        self.assertIn(b"err", result.stdout)

    def test_child_failure_is_preserved(self):
        result = self.run_child(2, "raise SystemExit(42)")
        self.assertEqual(result.returncode, 42, result.stderr)

    def test_deadline_kills_descendants_that_keep_output_open(self):
        code = (
            "import os, subprocess, sys, time; "
            "print('CHILD_GROUP=' + str(os.getpid()), flush=True); "
            "subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(30)']); "
            "time.sleep(30)"
        )
        result = self.run_child(0.5, code)
        self.assertEqual(result.returncode, 124, result.stderr)
        self.assertIn(b"command deadline exceeded", result.stderr)
        self.assertIn(b"CHILD_GROUP=", result.stdout)


if __name__ == "__main__":
    unittest.main()
