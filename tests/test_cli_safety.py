from __future__ import annotations

import os
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
from unittest.mock import patch

import forensic_suite_cli
from forensic_suite.core.document_aggregation import (
    AnalysisRunResults,
)
from forensic_suite.core.document_results import (
    DocumentAnalysisResult,
    PageAnalysisResult,
)

PROJECT_DIR = Path(__file__).resolve().parents[1]
CLI = PROJECT_DIR / "forensic_suite_cli.py"
SECRET_TEXT = "SENSITIVE CLI RECOVERED TEXT"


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
        self.assertIn("--forensic-mode", result.stdout)
        self.assertIn("--benchmark", result.stdout)
        self.assertIn("--limit", result.stdout)
        self.assertIn("--export-image-recoverability", result.stdout)
        self.assertFalse(database_exists)

    def test_version_does_not_start_job(self):
        result, database_exists = self.run_cli("--version")

        self.assertEqual(result.returncode, 0)
        self.assertIn("2.15-dev", result.stdout)
        self.assertFalse(database_exists)

    def test_invalid_limit_is_rejected_without_job(self):
        result, database_exists = self.run_cli(
            "--limit",
            "0",
        )

        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(database_exists)

    def test_export_recovered_text_requires_path(self):
        result, database_exists = self.run_cli(
            "--export-recovered-text",
        )

        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(database_exists)

    def test_image_region_export_requires_destination(self):
        result, database_exists = self.run_cli(
            "--export-image-regions",
        )

        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(database_exists)

    def test_image_export_top_n_is_bounded_before_analysis(self):
        result, database_exists = self.run_cli(
            "--export-image-recoverability",
            "export",
            "--export-top-image-pipelines",
            "9",
        )

        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(database_exists)

    def _analysis_results(self, source_path):
        page = PageAnalysisResult(
            page_number=1,
            source_kind="pdf",
            metadata={
                "status": "done",
                "pdf_recoverability": {
                    "schema": "pdf_recoverability_page_v1",
                    "page_number": 1,
                    "status": "recoverable_text_confirmed",
                    "fragment_count": 1,
                    "character_count": len(SECRET_TEXT),
                    "sample_count": 1,
                    "samples": [
                        {
                            "text_sha256": "c" * 64,
                            "masked_preview": "SE***********************",
                            "character_count": len(SECRET_TEXT),
                            "confidence": "high",
                            "reason": "escaped <reason>",
                            "raw_text": SECRET_TEXT,
                        }
                    ],
                    "reason": "Textoperatoren bleiben vorhanden.",
                    "notice": "privacy-safe notice",
                },
            },
        )
        document = DocumentAnalysisResult.build(
            source_name="<script>document.pdf",
            pages=(page,),
            expected_pages=1,
            metadata={
                "source_kind": "pdf",
                "source_path": source_path,
            },
        )
        return AnalysisRunResults(
            [],
            documents=(document,),
            document_paths=(),
        )

    def test_cli_without_export_does_not_leak_recovered_text(self):
        with tempfile.TemporaryDirectory(
            prefix="forensic-cli-recovery-"
        ) as temporary:
            source_path = (
                Path(temporary)
                / "private"
                / "case"
                / "document.pdf"
            )
            results = self._analysis_results(str(source_path))
            stdout = StringIO()

            with patch(
                "forensic_suite.core.pipeline.analyze_all",
                return_value=results,
            ), patch(
                "forensic_suite.core.pdf_recoverability.write_recovered_pdf_texts"
            ) as export:
                with redirect_stdout(stdout):
                    code = forensic_suite_cli.main(
                        ["--no-report"]
                    )

        self.assertEqual(code, 0)
        self.assertNotIn(SECRET_TEXT, stdout.getvalue())
        self.assertNotIn(str(source_path.parent), stdout.getvalue())
        export.assert_not_called()

    def test_cli_does_not_export_images_without_explicit_option(self):
        with tempfile.TemporaryDirectory(
            prefix="forensic-cli-image-export-"
        ) as temporary:
            results = self._analysis_results(
                str(Path(temporary) / "private" / "case" / "document.pdf")
            )
            with patch(
                "forensic_suite.core.pipeline.analyze_all",
                return_value=results,
            ), patch(
                "forensic_suite.core.image_recoverability_export.export_image_recoverability"
            ) as export:
                code = forensic_suite_cli.main(["--no-report"])

        self.assertEqual(code, 0)
        export.assert_not_called()

    def test_cli_explicit_image_export_uses_bounded_options(self):
        with tempfile.TemporaryDirectory(
            prefix="forensic-cli-image-export-"
        ) as temporary:
            root = Path(temporary)
            destination = root / "chosen-export"
            results = self._analysis_results(
                str(root / "private" / "case" / "document.pdf")
            )
            with patch(
                "forensic_suite.core.pipeline.analyze_all",
                return_value=results,
            ), patch(
                "forensic_suite.core.image_recoverability_export.export_image_recoverability",
                return_value=destination,
            ) as export:
                code = forensic_suite_cli.main(
                    [
                        "--no-report",
                        "--export-image-recoverability",
                        str(destination),
                        "--export-top-image-pipelines",
                        "2",
                        "--export-image-regions",
                    ]
                )

        self.assertEqual(code, 0)
        export.assert_called_once_with(
            results,
            destination,
            top_n=2,
            include_regions=True,
        )

    def test_cli_forensic_mode_is_explicit_and_privacy_safe(self):
        with tempfile.TemporaryDirectory(
            prefix="forensic-cli-recovery-"
        ) as temporary:
            source_path = (
                Path(temporary)
                / "private"
                / "case"
                / "document.pdf"
            )
            results = self._analysis_results(str(source_path))
            stdout = StringIO()

            with patch(
                "forensic_suite.core.pipeline.analyze_all",
                return_value=results,
            ) as analyze, patch(
                "forensic_suite.core.pdf_recoverability.write_recovered_pdf_texts"
            ) as export:
                with redirect_stdout(stdout):
                    code = forensic_suite_cli.main(
                        [
                            "--no-report",
                            "--forensic-mode",
                        ]
                    )

        self.assertEqual(code, 0)
        self.assertNotIn(SECRET_TEXT, stdout.getvalue())
        self.assertNotIn(str(source_path.parent), stdout.getvalue())
        export.assert_not_called()
        self.assertTrue(
            analyze.call_args.kwargs["forensic_mode"]
        )

    def test_cli_explicit_export_writes_recovered_text(self):
        with tempfile.TemporaryDirectory(
            prefix="forensic-cli-recovery-"
        ) as temporary:
            root = Path(temporary)
            source_path = root / "private" / "case" / "document.pdf"
            export_path = root / "exports" / "recovered.txt"
            results = self._analysis_results(str(source_path))
            stdout = StringIO()

            def write_export(source_paths, target_path):
                target = Path(target_path)
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text(
                    "Forensic Suite PDF recoverability export\n"
                    "Recovered text is only shown where text data is "
                    "still technically present in the source PDF. "
                    "This is not proof that every redaction is "
                    "reversible.\n"
                    f"recovered_text_1: {SECRET_TEXT}\n",
                    encoding="utf-8",
                )
                return target

            with patch(
                "forensic_suite.core.pipeline.analyze_all",
                return_value=results,
            ), patch(
                "forensic_suite.core.pdf_recoverability.write_recovered_pdf_texts",
                side_effect=write_export,
            ) as export:
                with redirect_stdout(stdout):
                    code = forensic_suite_cli.main(
                        [
                            "--no-report",
                            "--export-recovered-text",
                            str(export_path),
                        ]
                    )

            self.assertEqual(code, 0)
            self.assertTrue(export_path.is_file())
            self.assertIn(
                SECRET_TEXT,
                export_path.read_text(encoding="utf-8"),
            )
            self.assertNotIn(SECRET_TEXT, stdout.getvalue())
            export.assert_called_once()


if __name__ == "__main__":
    unittest.main()
