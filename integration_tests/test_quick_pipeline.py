from __future__ import annotations

from contextlib import closing
import json
import os
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

import cv2
import numpy as np

from integration_tests.runtime_diagnostics import (
    report_recoverability_runtime,
)


PROJECT_DIR = Path(__file__).resolve().parents[1]
CLI = PROJECT_DIR / "forensic_suite_cli.py"


class QuickPipelineIntegrationTests(unittest.TestCase):
    def create_document(self, target: Path) -> None:
        image = np.full((900, 700, 3), 245, dtype=np.uint8)

        cv2.rectangle(
            image,
            (70, 80),
            (630, 820),
            (205, 205, 205),
            3,
        )
        cv2.putText(
            image,
            "FORENSIC SUITE",
            (110, 210),
            cv2.FONT_HERSHEY_SIMPLEX,
            1.15,
            (25, 25, 25),
            3,
            cv2.LINE_AA,
        )
        cv2.putText(
            image,
            "QUICK PIPELINE TEST",
            (110, 325),
            cv2.FONT_HERSHEY_SIMPLEX,
            0.78,
            (45, 45, 45),
            2,
            cv2.LINE_AA,
        )
        cv2.rectangle(
            image,
            (115, 420),
            (585, 515),
            (20, 20, 20),
            -1,
        )
        cv2.putText(
            image,
            "LOCAL SYNTHETIC DOCUMENT",
            (120, 625),
            cv2.FONT_HERSHEY_SIMPLEX,
            0.72,
            (55, 55, 55),
            2,
            cv2.LINE_AA,
        )

        if not cv2.imwrite(str(target), image):
            raise RuntimeError(
                "Synthetisches Testdokument konnte nicht erzeugt werden."
            )

    def read_latest_result(self, database: Path) -> dict:
        with closing(
            sqlite3.connect(database)
        ) as connection:
            row = connection.execute(
                """
                SELECT result_json
                FROM job_items
                WHERE status = 'done'
                ORDER BY id DESC
                LIMIT 1
                """
            ).fetchone()

        self.assertIsNotNone(
            row,
            "Kein abgeschlossenes Job-Ergebnis gefunden.",
        )

        return json.loads(row[0])

    def test_quick_pipeline_end_to_end(self):
        with tempfile.TemporaryDirectory(
            prefix="forensic-integration-"
        ) as temporary:
            base = Path(temporary)
            input_dir = base / "input"
            input_dir.mkdir(parents=True)

            source = input_dir / "integration-smoke.png"
            self.create_document(source)

            environment = os.environ.copy()
            environment["FORENSIC_BASE_DIR"] = str(base)
            environment["FORENSIC_STARTUP_HOUSEKEEPING"] = "0"
            environment["PYTHONPATH"] = str(PROJECT_DIR)

            started = time.monotonic()

            result = subprocess.run(
                [
                    sys.executable,
                    str(CLI),
                    "--preset",
                    "quick",
                    "--profile",
                    "eco",
                    "--input",
                    "integration-smoke",
                    "--limit",
                    "1",
                    "--no-report",
                ],
                cwd=PROJECT_DIR,
                env=environment,
                text=True,
                capture_output=True,
                timeout=180,
                check=False,
            )

            duration = time.monotonic() - started

            self.assertEqual(
                result.returncode,
                0,
                msg=(
                    "CLI-Fehler:\n"
                    f"STDOUT:\n{result.stdout}\n"
                    f"STDERR:\n{result.stderr}"
                ),
            )

            database = base / "projects" / "jobs.sqlite3"
            self.assertTrue(database.is_file())

            payload = self.read_latest_result(database)

            self.assertEqual(
                payload.get("analysis_preset"),
                "quick",
            )
            self.assertEqual(
                len(payload.get("filters", [])),
                9,
            )
            recoverability = payload.get("image_recoverability", {})
            self.assertEqual(
                recoverability.get("adaptive_selection", {}).get(
                    "selected_count"
                ),
                0,
            )
            self.assertEqual(recoverability.get("pipelines"), [])
            report_recoverability_runtime(
                test_name="quick_pipeline_end_to_end",
                preset="quick",
                recoverability=recoverability,
            )

            produced_files = [
                path
                for path in (base / "output").rglob("*")
                if path.is_file()
            ]

            self.assertGreaterEqual(
                len(produced_files),
                9,
            )
            self.assertFalse(
                (base / "reports" / "report.html").exists()
            )
            self.assertLess(
                duration,
                180,
            )


if __name__ == "__main__":
    unittest.main()
