from __future__ import annotations

import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


PROJECT_DIR = Path(__file__).resolve().parents[1]
CLI = PROJECT_DIR / "forensic_suite_cli.py"


class CliSafetyTests(unittest.TestCase):
    def run_cli(self, *arguments):
        with tempfile.TemporaryDirectory(
            prefix="forensic-cli-test-"
        ) as temporary:
            base = Path(temporary)
            environment = os.environ.copy()
            environment["FORENSIC_BASE_DIR"] = str(base)
            environment["FORENSIC_STARTUP_HOUSEKEEPING"] = "0"
            environment["PYTHONPATH"] = str(PROJECT_DIR)

            result = subprocess.run(
                [
                    sys.executable,
                    str(CLI),
                    *arguments,
                ],
                cwd=PROJECT_DIR,
                env=environment,
                text=True,
                capture_output=True,
                check=False,
            )

            database_exists = (
                base
                / "projects"
                / "jobs.sqlite3"
            ).exists()

            return result, database_exists

    def test_help_does_not_start_job(self):
        result, database_exists = self.run_cli("--help")

        self.assertEqual(result.returncode, 0)
        self.assertIn("--dry-run", result.stdout)
        self.assertIn("--benchmark", result.stdout)
        self.assertIn("--limit", result.stdout)
        self.assertFalse(database_exists)

    def test_version_does_not_start_job(self):
        result, database_exists = self.run_cli("--version")

        self.assertEqual(result.returncode, 0)
        self.assertIn("2.9-dev", result.stdout)
        self.assertFalse(database_exists)

    def test_invalid_limit_is_rejected_without_job(self):
        result, database_exists = self.run_cli(
            "--limit",
            "0",
        )

        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(database_exists)


if __name__ == "__main__":
    unittest.main()
