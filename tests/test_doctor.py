from __future__ import annotations

import ast
from contextlib import closing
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

            with closing(
                sqlite3.connect(database)
            ) as connection:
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

    def test_no_plain_sqlite_context_manager_usage(self):
        project_root = Path(__file__).resolve().parents[1]
        offenders = []

        class SQLiteContextVisitor(ast.NodeVisitor):
            def __init__(self, relative_path):
                self.relative_path = relative_path

            def visit_With(self, node):
                for item in node.items:
                    expression = item.context_expr

                    if not isinstance(expression, ast.Call):
                        continue

                    function = expression.func

                    if not isinstance(function, ast.Attribute):
                        continue

                    if function.attr != "connect":
                        continue

                    owner = function.value

                    if (
                        isinstance(owner, ast.Name)
                        and owner.id == "sqlite3"
                    ):
                        offenders.append(
                            f"{self.relative_path}:{node.lineno}"
                        )

                self.generic_visit(node)

        for relative_root in (
            "forensic_suite",
            "tests",
            "integration_tests",
        ):
            root = project_root / relative_root

            for candidate in root.rglob("*.py"):
                relative = candidate.relative_to(
                    project_root
                ).as_posix()
                source = candidate.read_text(
                    encoding="utf-8"
                )
                tree = ast.parse(
                    source,
                    filename=relative,
                )
                SQLiteContextVisitor(
                    relative
                ).visit(tree)

        self.assertEqual(
            offenders,
            [],
            msg=(
                "sqlite3.Connection als Kontextmanager "
                "schließt die Verbindung nicht: "
                + ", ".join(offenders)
            ),
        )

    def test_sqlite_connection_is_closed(self):
        class FakeCursor:
            def __init__(self, value):
                self.value = value

            def fetchone(self):
                return self.value

        class FakeConnection:
            def __init__(self):
                self.closed = False

            def execute(self, query):
                if "integrity_check" in query:
                    return FakeCursor(("ok",))
                if "journal_mode" in query:
                    return FakeCursor(("wal",))
                raise AssertionError(query)

            def close(self):
                self.closed = True

        with tempfile.TemporaryDirectory(
            prefix="forensic-doctor-"
        ) as temporary:
            base = Path(temporary)
            projects = base / "projects"
            projects.mkdir()

            database = projects / "jobs.sqlite3"
            database.write_bytes(b"placeholder")

            connection = FakeConnection()

            with patch(
                "forensic_suite.core.doctor.sqlite3.connect",
                return_value=connection,
            ):
                result = check_sqlite(base)

            self.assertEqual(result.status, "ok")
            self.assertTrue(connection.closed)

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
