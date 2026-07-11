from __future__ import annotations

import json
import os
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from contextlib import closing
from pathlib import Path

from PIL import Image, ImageDraw

from integration_tests.runtime_diagnostics import (
    report_recoverability_runtime,
)


PROJECT_ROOT = Path(__file__).resolve().parents[1]


class MultipageTiffIntegrationTests(unittest.TestCase):
    def test_multipage_tiff_end_to_end(self):
        with tempfile.TemporaryDirectory(
            prefix="forensic-multipage-tiff-"
        ) as temporary:
            base = Path(temporary)
            input_dir = base / "input"
            input_dir.mkdir(parents=True)

            first = Image.new(
                "RGB",
                (900, 1200),
                "white",
            )
            second = Image.new(
                "RGB",
                (900, 1200),
                "white",
            )
            first_draw = ImageDraw.Draw(first)
            second_draw = ImageDraw.Draw(second)

            first_draw.text(
                (100, 120),
                "SYNTHETISCHE TIFF SEITE 1",
                fill="black",
            )
            first_draw.rectangle(
                (100, 400, 800, 540),
                fill="black",
            )
            second_draw.text(
                (100, 120),
                "SYNTHETISCHE TIFF SEITE 2",
                fill="black",
            )

            source = input_dir / "multipage-tiff.tiff"
            first.save(
                source,
                "TIFF",
                save_all=True,
                append_images=[second],
                compression="tiff_deflate",
            )

            environment = os.environ.copy()
            environment["FORENSIC_BASE_DIR"] = str(base)
            environment["FORENSIC_STARTUP_HOUSEKEEPING"] = "0"
            environment["PYTHONPATH"] = str(PROJECT_ROOT)

            completed = subprocess.run(
                [
                    sys.executable,
                    str(
                        PROJECT_ROOT
                        / "forensic_suite_cli.py"
                    ),
                    "--preset",
                    "quick",
                    "--profile",
                    "eco",
                    "--input",
                    "multipage-tiff",
                    "--no-report",
                ],
                cwd=PROJECT_ROOT,
                env=environment,
                text=True,
                capture_output=True,
                timeout=240,
                check=False,
            )

            self.assertEqual(
                completed.returncode,
                0,
                msg=(
                    completed.stdout
                    + "\n"
                    + completed.stderr
                ),
            )

            database = (
                base
                / "projects"
                / "jobs.sqlite3"
            )

            with closing(
                sqlite3.connect(
                    f"file:{database}?mode=ro",
                    uri=True,
                    timeout=5,
                )
            ) as connection:
                rows = connection.execute(
                    """
                    SELECT
                        ordinal,
                        item_name,
                        page_number,
                        status,
                        result_json
                    FROM job_items
                    ORDER BY ordinal
                    """
                ).fetchall()

            self.assertEqual(len(rows), 2)
            self.assertEqual(
                [row[1] for row in rows],
                [
                    "multipage-tiff_page_1",
                    "multipage-tiff_page_2",
                ],
            )
            self.assertEqual(
                [row[2] for row in rows],
                [1, 2],
            )
            self.assertEqual(
                [row[3] for row in rows],
                ["done", "done"],
            )

            first_payload = json.loads(rows[0][4])
            report_recoverability_runtime(
                test_name="multipage_tiff_end_to_end",
                preset="quick",
                recoverability=first_payload.get("image_recoverability"),
            )

            result_names = [
                json.loads(row[4])["name"]
                for row in rows
            ]
            self.assertEqual(
                result_names,
                [
                    "multipage-tiff_page_1",
                    "multipage-tiff_page_2",
                ],
            )

            work_root = (
                base
                / "output"
                / "work"
            )
            self.assertTrue(
                (
                    work_root
                    / "multipage-tiff_page_1"
                    / "00_original.png"
                ).is_file()
            )
            self.assertTrue(
                (
                    work_root
                    / "multipage-tiff_page_2"
                    / "00_original.png"
                ).is_file()
            )

            document_files = list(
                (
                    base
                    / "reports"
                    / "document_results"
                ).glob("*.json")
            )
            self.assertEqual(
                len(document_files),
                1,
            )

            document_payload = json.loads(
                document_files[0].read_text(
                    encoding="utf-8"
                )
            )

            self.assertEqual(
                document_payload["source_name"],
                "multipage-tiff.tiff",
            )
            self.assertEqual(
                document_payload["total_pages"],
                2,
            )
            self.assertEqual(
                [
                    page["page_number"]
                    for page in document_payload["pages"]
                ],
                [1, 2],
            )
            self.assertEqual(
                document_payload["missing_pages"],
                [],
            )


if __name__ == "__main__":
    unittest.main()
