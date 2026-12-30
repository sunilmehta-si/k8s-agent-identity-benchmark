"""Every test module in a process of its own, as many at a time as there are processors: `python -m tests [MODULE...]`.

Most tests wait for something, a token to end or a script to give up, so one after another they mostly wait. Whatever is asked
of Python itself (-W, for one) is asked of each process too. Tests that ran are counted against tests there are.
"""
from __future__ import annotations

import os
import re
import subprocess
import sys
import time
import unittest
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

HERE = Path(__file__).resolve().parent


def modules() -> list[str]:
    """The largest first, for the last one to end is what everybody waits for."""
    return [path.stem for path in sorted(HERE.glob("test_*.py"), key=lambda path: -path.stat().st_size)]


def run(name: str) -> tuple[int, int, str]:
    """How many tests ran, the exit code, and everything that was said."""
    options = [f"-W{option}" for option in sys.warnoptions]
    done = subprocess.run([sys.executable, *options, "-m", "unittest", "-v", f"tests.{name}"], cwd=HERE.parent, stdout=subprocess.PIPE,
                          stderr=subprocess.STDOUT, text=True)
    ran = re.findall(r"^Ran (\d+) tests? in", done.stdout, re.M)
    return int(ran[-1]) if ran else 0, done.returncode, done.stdout


def main(asked: list[str]) -> int:
    names, begin, ran, failed = asked or modules(), time.monotonic(), 0, []
    expected = unittest.defaultTestLoader.loadTestsFromNames([f"tests.{name}" for name in names]).countTestCases()
    with ThreadPoolExecutor(os.cpu_count() or 1) as pool:
        for one in as_completed(running := {pool.submit(run, name): name for name in names}):
            count, code, said = one.result()
            ran += count
            print(f"=== {running[one]}: {count} tests, {'ok' if not code else 'FAILED'}\n{said}", flush=True)
            if code:
                failed.append(running[one])
    print(f"{ran} of {expected} tests ran in {time.monotonic() - begin:.0f} s; " + (f"failed: {', '.join(sorted(failed))}" if failed else "all ok"))
    return 0 if not failed and ran == expected else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
