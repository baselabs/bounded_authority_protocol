#!/usr/bin/env python3
"""Run one command under a portable POSIX deadline, terminating its process group."""
import math
import os
import signal
import subprocess
import sys


def terminate_group(child):
    try:
        os.killpg(child.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass


def interrupted(signum, _frame):
    raise SystemExit(128 + signum)


def main():
    if len(sys.argv) < 3:
        print("usage: run_with_deadline.py SECONDS COMMAND [ARG ...]", file=sys.stderr)
        return 2
    try:
        seconds = float(sys.argv[1])
    except ValueError:
        seconds = 0
    if not math.isfinite(seconds) or seconds <= 0:
        print("deadline must be a finite positive number", file=sys.stderr)
        return 2
    signal.signal(signal.SIGTERM, interrupted)
    child = subprocess.Popen(
        sys.argv[2:], stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
        start_new_session=True,
    )
    try:
        try:
            output, _ = child.communicate(timeout=seconds)
        except subprocess.TimeoutExpired:
            terminate_group(child)
            output, _ = child.communicate()
            sys.stdout.buffer.write(output)
            print("command deadline exceeded", file=sys.stderr)
            return 124
        sys.stdout.buffer.write(output)
        return child.returncode if child.returncode >= 0 else 128 - child.returncode
    except BaseException:
        terminate_group(child)
        child.wait()
        raise


if __name__ == "__main__":
    raise SystemExit(main())
