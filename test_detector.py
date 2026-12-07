"""One-command project check.

    python test_detector.py

Runs every unit test, then prints the proposal's sample-URL report.  Exit
status is non-zero if anything fails, so it also works in CI.
"""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))

from tests.test_urls import run_samples  # noqa: E402


def main() -> int:
    print("=" * 68)
    print("DFA unit tests")
    print("=" * 68)
    suite = unittest.defaultTestLoader.discover(
        str(ROOT / "tests"), pattern="test_*.py", top_level_dir=str(ROOT)
    )
    result = unittest.TextTestRunner(verbosity=2).run(suite)

    print()
    print("=" * 68)
    print("Proposal sample URLs")
    print("=" * 68)
    samples_ok = run_samples()

    print()
    print("=" * 68)
    print(
        f"Unit tests: {result.testsRun} run, "
        f"{len(result.failures)} failures, {len(result.errors)} errors"
    )
    print(f"Samples:    {'OK' if samples_ok else 'MISMATCH'}")
    print("=" * 68)

    return 0 if result.wasSuccessful() and samples_ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
