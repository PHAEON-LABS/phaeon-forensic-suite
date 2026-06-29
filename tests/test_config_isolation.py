from __future__ import annotations

import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


PROJECT_DIR = Path(__file__).resolve().parents[1]


class ConfigIsolationTests(unittest.TestCase):
    def test_base_dir_environment_override(self):
        with tempfile.TemporaryDirectory(
            prefix="forensic-config-test-"
        ) as temporary:
            expected = Path(temporary).resolve()
            environment = os.environ.copy()
            environment["FORENSIC_BASE_DIR"] = str(expected)
            environment["FORENSIC_STARTUP_HOUSEKEEPING"] = "0"
            environment["PYTHONPATH"] = str(PROJECT_DIR)

            result = subprocess.run(
                [
                    sys.executable,
                    "-c",
                    (
                        "from forensic_suite.config "
                        "import BASE_DIR; print(BASE_DIR)"
                    ),
                ],
                cwd=PROJECT_DIR,
                env=environment,
                text=True,
                capture_output=True,
                check=True,
            )

            self.assertEqual(
                Path(result.stdout.strip()),
                expected,
            )


if __name__ == "__main__":
    unittest.main()
