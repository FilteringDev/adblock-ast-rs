"""Command-line entry tests for the reference verification utility."""

from __future__ import annotations

import os
from pathlib import Path
import subprocess
import sys
import unittest


PROJECT_ROOT = Path(__file__).resolve().parents[2]


class ReferenceCheckCommandTests(unittest.TestCase):
    """Run the script as CI does instead of importing its functions."""

    def run_script(self, *arguments: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [
                sys.executable,
                os.fspath(PROJECT_ROOT / "tools" / "reference_check.py"),
                *arguments,
            ],
            cwd=PROJECT_ROOT,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            check=False,
        )

    def test_script_reports_a_passing_check(self) -> None:
        result = self.run_script("check-workflow")

        self.assertEqual(result.returncode, 0, msg=result.stderr)
        self.assertIn("workflow references: verified", result.stdout)

    def test_script_fails_when_a_check_fails(self) -> None:
        result = self.run_script("check-workflow", "--workflow", "missing.yml")

        self.assertEqual(result.returncode, 1)
        self.assertIn("reference workflow does not exist", result.stderr)


if __name__ == "__main__":
    unittest.main()
