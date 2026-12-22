from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from forensic_suite.core.pdf_validation_corpus import (
    CORPUS_CASES,
    DEFAULT_CORPUS_DIR,
    PDF_TEXT_MARKER,
    expected_case_metadata,
    generate_corpus,
    run_validation_corpus,
)
from forensic_suite.engines.pdf_structure import (
    analyze_pdf_structure,
)


EXPECTED_CASES = {
    "black_overlay_redaction",
    "white_overlay_redaction",
    "rectangle_before_text",
    "rectangle_after_text",
    "transparent_rectangle",
    "alpha_blending",
    "form_xobject_overlay",
    "form_xobject_background",
    "square_annotation",
    "multi_page_repeated_overlay",
    "rotated_text_overlay",
    "clipping_path_marker",
    "clipping_hidden_overlay",
    "polygon_overlay_redaction",
    "attached_source_document",
    "external_attachment_reference",
    "object_stream_overlay",
    "damaged_xref_overlay",
    "soft_mask_image_mask_marker",
    "optional_content_group_marker",
    "embedded_file_marker",
    "document_javascript_action_marker",
    "metadata_timestamp_inconsistency",
}


class PdfValidationCorpusTests(unittest.TestCase):
    def test_expected_cases_exist(self):
        self.assertEqual(
            {case.name for case in CORPUS_CASES},
            EXPECTED_CASES,
        )
        metadata = expected_case_metadata()

        self.assertEqual(
            {item["name"] for item in metadata},
            EXPECTED_CASES,
        )

        for item in metadata:
            self.assertIn(
                "minimum_summary",
                item,
            )
            self.assertIn(
                "expected_summary",
                item,
            )
            self.assertIn(
                "expected_recoverability",
                item,
            )
            self.assertIn(
                "expected_document_history",
                item,
            )

    def test_default_location_is_safe_generated_fixture_path(self):
        self.assertEqual(
            DEFAULT_CORPUS_DIR.parts[-3:],
            (
                "fixtures",
                "generated",
                "pdf_validation_corpus",
            ),
        )

    def test_generation_is_deterministic(self):
        with tempfile.TemporaryDirectory(
            prefix="forensic-pdf-corpus-a-"
        ) as first, tempfile.TemporaryDirectory(
            prefix="forensic-pdf-corpus-b-"
        ) as second:
            first_generated = generate_corpus(
                Path(first)
                / "fixtures"
                / "generated"
                / "pdf_validation_corpus"
            )
            second_generated = generate_corpus(
                Path(second)
                / "fixtures"
                / "generated"
                / "pdf_validation_corpus"
            )

        first_hashes = {
            item["name"]: item["sha256"]
            for item in first_generated
        }
        second_hashes = {
            item["name"]: item["sha256"]
            for item in second_generated
        }

        self.assertEqual(first_hashes, second_hashes)

    def test_runner_reports_expected_analyzer_signals(self):
        with tempfile.TemporaryDirectory(
            prefix="forensic-pdf-corpus-"
        ) as temporary:
            root = Path(temporary)
            payload = run_validation_corpus(
                corpus_dir=(
                    root
                    / "fixtures"
                    / "generated"
                    / "pdf_validation_corpus"
                ),
                text_report=(
                    root
                    / "reports"
                    / "v29-pdf-validation-corpus.txt"
                ),
                json_report=(
                    root
                    / "reports"
                    / "v29-pdf-validation-corpus.json"
                ),
            )

        self.assertTrue(payload["ok"])
        by_name = {
            item["name"]: item
            for item in payload["cases"]
        }

        self.assertGreaterEqual(
            by_name["black_overlay_redaction"][
                "observed_summary"
            ]["text_overlay_overlaps"],
            1,
        )
        self.assertEqual(
            by_name["black_overlay_redaction"][
                "observed_recoverability"
            ]["status"],
            "recoverable_text_confirmed",
        )
        self.assertGreaterEqual(
            by_name["white_overlay_redaction"][
                "observed_summary"
            ]["text_overlay_overlaps"],
            1,
        )
        self.assertEqual(
            by_name["white_overlay_redaction"][
                "observed_recoverability"
            ]["status"],
            "recoverable_text_confirmed",
        )
        self.assertEqual(
            by_name["rectangle_before_text"][
                "observed_summary"
            ]["text_overlay_overlaps"],
            0,
        )
        self.assertEqual(
            by_name["rectangle_before_text"][
                "observed_recoverability"
            ]["status"],
            "no_recoverable_content_detected",
        )
        self.assertEqual(
            by_name["transparent_rectangle"][
                "observed_summary"
            ]["overlay_candidates"],
            0,
        )
        self.assertEqual(
            by_name["transparent_rectangle"][
                "observed_recoverability"
            ]["status"],
            "possible_recoverable_text",
        )
        self.assertGreaterEqual(
            by_name["alpha_blending"]["observed_summary"][
                "transparency_states"
            ],
            1,
        )
        self.assertGreaterEqual(
            by_name["form_xobject_overlay"][
                "observed_summary"
            ]["form_xobjects"],
            1,
        )
        self.assertGreaterEqual(
            by_name["square_annotation"][
                "observed_summary"
            ]["annotations"],
            1,
        )
        self.assertEqual(
            by_name["multi_page_repeated_overlay"][
                "observed_pages"
            ],
            3,
        )
        self.assertEqual(
            by_name["multi_page_repeated_overlay"][
                "observed_recoverability"
            ],
            {
                "status": "recoverable_text_confirmed",
                "fragment_count": 3,
            },
        )
        self.assertGreaterEqual(
            by_name["rotated_text_overlay"][
                "observed_summary"
            ]["text_overlay_overlaps"],
            1,
        )
        self.assertGreaterEqual(
            by_name["embedded_file_marker"][
                "observed_document_history"
            ]["embedded_file_count"],
            1,
        )
        self.assertEqual(
            by_name["document_javascript_action_marker"][
                "observed_document_history"
            ]["document_javascript_action_count"],
            1,
        )
        self.assertEqual(
            by_name["metadata_timestamp_inconsistency"][
                "observed_document_history"
            ]["timestamp_inconsistency_count"],
            1,
        )

    def test_reports_are_created_and_privacy_safe(self):
        with tempfile.TemporaryDirectory(
            prefix="forensic-pdf-corpus-"
        ) as temporary:
            root = Path(temporary)
            text_report = (
                root
                / "reports"
                / "v29-pdf-validation-corpus.txt"
            )
            json_report = (
                root
                / "reports"
                / "v29-pdf-validation-corpus.json"
            )
            payload = run_validation_corpus(
                corpus_dir=(
                    root
                    / "fixtures"
                    / "generated"
                    / "pdf_validation_corpus"
                ),
                text_report=text_report,
                json_report=json_report,
            )
            text_content = text_report.read_text(
                encoding="utf-8"
            )
            json_content = json_report.read_text(
                encoding="utf-8"
            )
            parsed = json.loads(json_content)
            self.assertTrue(text_report.is_file())
            self.assertTrue(json_report.is_file())

        self.assertEqual(parsed, payload)
        self.assertNotIn(PDF_TEXT_MARKER, text_content)
        self.assertNotIn(PDF_TEXT_MARKER, json_content)
        self.assertNotIn("synthetic attachment content", text_content)
        self.assertNotIn("synthetic attachment content", json_content)
        self.assertNotIn("app.alert", text_content)
        self.assertNotIn("app.alert", json_content)
        self.assertNotIn("D:20300101000000Z", text_content)
        self.assertNotIn("D:20300101000000Z", json_content)
        self.assertNotIn(str(root), text_content)
        self.assertNotIn(str(root), json_content)
        self.assertIn(
            "fixtures/generated/pdf_validation_corpus",
            json_content,
        )

    def test_overlay_cases_include_safe_trace_metadata(self):
        with tempfile.TemporaryDirectory(
            prefix="forensic-pdf-corpus-traces-"
        ) as temporary:
            root = Path(temporary)
            corpus_dir = (
                root
                / "fixtures"
                / "generated"
                / "pdf_validation_corpus"
            )
            generate_corpus(corpus_dir)

            black = analyze_pdf_structure(
                corpus_dir / "black_overlay_redaction.pdf"
            )
            white = analyze_pdf_structure(
                corpus_dir / "white_overlay_redaction.pdf"
            )
            before = analyze_pdf_structure(
                corpus_dir / "rectangle_before_text.pdf"
            )

        for result in (black, white):
            recoverability = result["pages"][0][
                "pdf_recoverability"
            ]
            self.assertEqual(
                recoverability["status"],
                "recoverable_text_confirmed",
            )
            self.assertEqual(recoverability["trace_count"], 1)
            self.assertEqual(
                recoverability["traces"][0]["reason_code"],
                "text_operator_under_later_overlay",
            )
            self.assertGreater(
                recoverability["traces"][0]["page_width"],
                0.0,
            )
            self.assertGreater(
                recoverability["traces"][0]["page_height"],
                0.0,
            )

        self.assertEqual(
            before["pages"][0]["pdf_recoverability"]["status"],
            "no_recoverable_content_detected",
        )
        self.assertEqual(
            before["pages"][0]["pdf_recoverability"]["traces"],
            [],
        )


if __name__ == "__main__":
    unittest.main()
