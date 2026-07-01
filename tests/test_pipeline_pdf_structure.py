from __future__ import annotations

import unittest
from unittest.mock import patch

from forensic_suite.core.pipeline import (
    collect_pdf_structure_results,
)


def record(
    *,
    source_path: str,
    page_number: int | None,
) -> dict:
    return {
        "source_path": source_path,
        "page_number": page_number,
    }


class PipelinePdfStructureTests(unittest.TestCase):
    def test_pdf_structure_runs_once_per_pdf_source(self):
        with patch(
            "forensic_suite.core.pipeline.analyze_pdf_structure",
            return_value={
                "schema_version": 1,
                "pages": [],
            },
        ) as analyze:
            results, errors = collect_pdf_structure_results(
                [
                    record(
                        source_path="/input/document.pdf",
                        page_number=1,
                    ),
                    record(
                        source_path="/input/document.pdf",
                        page_number=2,
                    ),
                ]
            )

        self.assertEqual(analyze.call_count, 1)
        self.assertIn(
            "/input/document.pdf",
            results,
        )
        self.assertEqual(errors, {})

    def test_pdf_structure_deduplicates_path_aliases(self):
        with patch(
            "forensic_suite.core.pipeline.analyze_pdf_structure",
            return_value={
                "schema_version": 1,
                "pages": [],
            },
        ) as analyze:
            results, errors = collect_pdf_structure_results(
                [
                    record(
                        source_path="/tmp/example/document.pdf",
                        page_number=1,
                    ),
                    record(
                        source_path=(
                            "/tmp/example/../example/"
                            "document.pdf"
                        ),
                        page_number=2,
                    ),
                ]
            )

        self.assertEqual(analyze.call_count, 1)
        self.assertIn(
            "/tmp/example/document.pdf",
            results,
        )
        self.assertIn(
            "/tmp/example/../example/document.pdf",
            results,
        )
        self.assertEqual(errors, {})

    def test_non_pdf_does_not_run_pdf_structure(self):
        with patch(
            "forensic_suite.core.pipeline.analyze_pdf_structure",
        ) as analyze:
            results, errors = collect_pdf_structure_results(
                [
                    record(
                        source_path="/input/photo.png",
                        page_number=None,
                    ),
                ]
            )

        analyze.assert_not_called()
        self.assertEqual(results, {})
        self.assertEqual(errors, {})

    def test_pdf_structure_error_is_collected(self):
        with patch(
            "forensic_suite.core.pipeline.analyze_pdf_structure",
            side_effect=RuntimeError(
                "SENSITIVE TEST VALUE"
            ),
        ) as analyze:
            results, errors = collect_pdf_structure_results(
                [
                    record(
                        source_path="/input/document.pdf",
                        page_number=1,
                    ),
                ]
            )

        self.assertEqual(analyze.call_count, 1)
        self.assertEqual(results, {})
        self.assertEqual(
            errors,
            {
                "/input/document.pdf": "RuntimeError",
            },
        )


if __name__ == "__main__":
    unittest.main()
