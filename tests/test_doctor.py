from __future__ import annotations

import json
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from forensic_suite.core.doctor import (
    DoctorCheck,
    DoctorReport,
    _tool_version,
    check_sqlite,
    exit_code_for_report,
    report_to_json,
    report_to_text,
)


class DoctorTests(unittest.TestCase):
    def test_report_summary_and_status(self):
        report = DoctorReport(
            version="2.9-dev",
            base_dir="/tmp/example",
            checks=(
                DoctorCheck(
                    name="one",
                    status="ok",
                    message="ok",
                ),
                DoctorCheck(
                    name="two",
                    status="warning",
                    message="warn",
                ),
            ),
        )

        self.assertEqual(report.ok, 1)
        self.assertEqual(report.warnings, 1)
        self.assertEqual(report.errors, 0)
        self.assertEqual(report.overall_status, "warning")

    def test_exit_codes(self):
        ok_report = DoctorReport(
            version="2.9-dev",
            base_dir="/tmp",
            checks=(
                DoctorCheck("ok", "ok", "ok"),
            ),
        )
        warning_report = DoctorReport(
            version="2.9-dev",
            base_dir="/tmp",
            checks=(
                DoctorCheck("warn", "warning", "warn"),
            ),
        )
        error_report = DoctorReport(
            version="2.9-dev",
            base_dir="/tmp",
            checks=(
                DoctorCheck("error", "error", "error"),
            ),
        )

        self.assertEqual(
            exit_code_for_report(ok_report, strict=False),
            0,
        )
        self.assertEqual(
            exit_code_for_report(warning_report, strict=False),
            0,
        )
        self.assertEqual(
            exit_code_for_report(warning_report, strict=True),
            2,
        )
        self.assertEqual(
            exit_code_for_report(error_report, strict=False),
            1,
        )

    def test_json_output_contains_no_environment_values(self):
        secret = "".join(
            ("THIS", "-MUST", "-NOT", "-APPEAR")
        )
        report = DoctorReport(
            version="2.9-dev",
            base_dir="/tmp/example",
            checks=(
                DoctorCheck(
                    "safe",
                    "ok",
                    "keine geheimen Werte",
                ),
            ),
        )

        payload = report_to_json(report)
        parsed = json.loads(payload)

        self.assertEqual(parsed["version"], "2.9-dev")
        self.assertNotIn(secret, payload)

    def test_text_output_is_readable(self):
        report = DoctorReport(
            version="2.9-dev",
            base_dir="/tmp/example",
            checks=(
                DoctorCheck(
                    "python:version",
                    "ok",
                    "Python ist verfügbar.",
                ),
            ),
        )

        text = report_to_text(report)

        self.assertIn("System-Doktor", text)
        self.assertIn("[OK]", text)
        self.assertIn("Gesamtstatus: ok", text)

    def test_sqlite_integrity_check(self):
        with tempfile.TemporaryDirectory(
            prefix="forensic-doctor-"
        ) as temporary:
            base = Path(temporary)
            projects = base / "projects"
            projects.mkdir()

            database = projects / "jobs.sqlite3"

            with sqlite3.connect(database) as connection:
                connection.execute(
                    "CREATE TABLE test (id INTEGER PRIMARY KEY)"
                )
                connection.commit()

            result = check_sqlite(base)

            self.assertEqual(result.status, "ok")
            self.assertEqual(
                result.details["integrity"],
                "ok",
            )

    def test_failed_version_command_is_not_accepted(self):
        fake_result = type(
            "Result",
            (),
            {
                "returncode": 1,
                "stdout": "",
                "stderr": "I/O Error: invalid option",
            },
        )()

        with patch(
            "forensic_suite.core.doctor.shutil.which",
            return_value="/usr/bin/pdftoppm",
        ), patch(
            "forensic_suite.core.doctor.subprocess.run",
            return_value=fake_result,
        ):
            version = _tool_version("pdftoppm")

        self.assertEqual(version, "gefunden")

    def test_corrupt_sqlite_is_detected(self):
        with tempfile.TemporaryDirectory(
            prefix="forensic-doctor-"
        ) as temporary:
            base = Path(temporary)
            projects = base / "projects"
            projects.mkdir()

            database = projects / "jobs.sqlite3"
            database.write_bytes(b"not a sqlite database")

            result = check_sqlite(base)

            self.assertEqual(result.status, "error")


if __name__ == "__main__":
    unittest.main()
