from __future__ import annotations

import json
import importlib.util
import tempfile
import unittest
from pathlib import Path

from forensic_suite.core.document_aggregation import (
    AnalysisRunResults,
)
from forensic_suite.core.document_results import (
    AnalysisVerdict,
    CrossPageFinding,
    DocumentAnalysisResult,
    EvidenceLevel,
    Finding,
    FindingSeverity,
    PageAnalysisResult,
)
from forensic_suite.core.result_presentation import (
    document_presentation,
    format_documents_presentation,
)
from forensic_suite.reports import html_report
from forensic_suite.server.dashboard import DASHBOARD_HTML


LEAK_SENTINEL = "SYNTHETIC_SENTINEL_MUST_NOT_LEAK"


def make_pdf_document(
    *,
    complete=True,
    source_name="/private/input/<script>document.pdf",
    pages_reversed=False,
):
    finding = CrossPageFinding(
        code="pdf_repeated_text_overlay_candidates",
        title="<script>PDF-Kandidaten</script>",
        message=(
            "Technische Text-/Overlay-Kandidaten; "
            "keine bestätigte Wiederherstellung."
        ),
        pages=(2, 4),
        severity=FindingSeverity.INFO,
        evidence=EvidenceLevel.POSSIBLE,
        source="pdf_structure",
    )
    page_finding = Finding(
        code="pdf_text_overlay_candidates",
        title="PDF-Text-/Overlay-Kandidaten",
        message="Technischer Kandidat.",
        severity=FindingSeverity.LOW,
        evidence=EvidenceLevel.POSSIBLE,
        source="pdf_structure",
        metadata={
            "unknown_secret": LEAK_SENTINEL,
        },
    )
    summary = {
        "schema": "pdf_structure_document_summary_v1",
        "expected_page_count": 4,
        "selected_page_count": 2,
        "selected_pages": [2, 4],
        "pages_with_inventory_count": 2 if complete else 1,
        "pages_with_inventory": [2, 4] if complete else [2],
        "missing_inventory_page_count": 0 if complete else 1,
        "missing_inventory_pages": [] if complete else [4],
        "overlay_candidate_page_count": 1,
        "overlay_candidate_pages": [2],
        "text_overlay_candidate_page_count": 2,
        "text_overlay_candidate_pages": [2, 4],
        "annotation_page_count": 1,
        "annotation_pages": [4],
        "transparency_state_page_count": 0,
        "transparency_state_pages": [],
        "form_xobject_page_count": 1,
        "form_xobject_pages": [2],
        "skipped_or_unavailable_page_count": 0,
        "skipped_or_unavailable_pages": [],
        "coverage_incomplete_page_count": 0 if complete else 1,
        "coverage_incomplete_pages": [] if complete else [4],
        "coverage_complete": complete,
        "page_reference_limit": 200,
        "page_references_truncated": False,
        "unknown_secret": LEAK_SENTINEL,
    }
    pages = (
        PageAnalysisResult(
            page_number=2,
            findings=(page_finding,),
            warnings=("synthetische Warnung",),
            source_kind="pdf",
            metadata={
                "status": "done",
                "source_path": "/private/input/document.pdf",
                "raw_result": {
                    "text": LEAK_SENTINEL,
                },
                "pdf_structure": {
                    "schema": "pdf_structure_page_v1",
                    "page_number": 2,
                    "analysis_skipped": False,
                    "decoded_content_bytes": 100,
                    "text_fragment_count": 1,
                    "text_character_count": 10,
                    "filled_rectangle_count": 1,
                    "overlay_candidate_count": 1,
                    "text_overlay_overlap_count": 1,
                    "annotation_count": 0,
                    "image_xobject_count": 0,
                    "form_xobject_count": 1,
                    "transparency_state_count": 0,
                    "warning_count": 0,
                    "extracted_text": LEAK_SENTINEL,
                },
                "pdf_structure_risk": {
                    "schema": "pdf_structure_risk_v1",
                    "score": 70,
                    "level": "suspicious",
                    "level_label_de": (
                        "Auffällige PDF-Struktursignale"
                    ),
                    "reasons": [
                        (
                            "Text-/Overlay-Überschneidungen "
                            "sind ein strukturelles Signal."
                        )
                    ],
                    "signals": {
                        "text_overlay_overlaps": 1,
                        "overlay_candidates": 1,
                    },
                    "certainty_notice": (
                        "not proof of manipulation"
                    ),
                },
            },
        ),
        PageAnalysisResult(
            page_number=4,
            errors=("Renderfehler",),
            source_kind="pdf",
            metadata={
                "status": "failed",
                "pdf_structure": {
                    "schema": "pdf_structure_page_v1",
                    "page_number": 4,
                    "analysis_skipped": not complete,
                    "decoded_content_bytes": 80,
                    "text_fragment_count": 1,
                    "text_character_count": 10,
                    "filled_rectangle_count": 0,
                    "overlay_candidate_count": 0,
                    "text_overlay_overlap_count": 1,
                    "annotation_count": 1,
                    "image_xobject_count": 0,
                    "form_xobject_count": 0,
                    "transparency_state_count": 0,
                    "warning_count": 0,
                },
            },
        ),
    )

    if pages_reversed:
        pages = tuple(reversed(pages))

    return DocumentAnalysisResult(
        source_name=source_name,
        pages=pages,
        expected_pages=4,
        cross_page_findings=(finding,),
        metadata={
            "source_kind": "pdf",
            "source_path": "/private/input/document.pdf",
            "pdf_structure_document_summary": summary,
            "pdf_structure_risk": {
                "schema": "pdf_structure_risk_v1",
                "score": 95,
                "level": "unsafe",
                "level_label_de": "Hohes PDF-Strukturrisiko",
                "reasons": [
                    (
                        "Wiederkehrende Text-/Overlay-Signale "
                        "erfordern Prüfung."
                    )
                ],
                "signals": {
                    "text_overlay_pages": 2,
                    "overlay_candidate_pages": 1,
                    "page_suspicious_count": 1,
                },
                "certainty_notice": (
                    "not proof of manipulation"
                ),
                "pages": [
                    {
                        "page_number": 2,
                        "score": 70,
                        "level": "suspicious",
                    }
                ],
            },
            "unknown_secret": LEAK_SENTINEL,
        },
    )


class ResultPresentationTests(unittest.TestCase):
    def test_model_contains_document_and_page_levels(self):
        presentation = document_presentation(
            make_pdf_document()
        )

        self.assertEqual(
            presentation["document_name"],
            "<script>document.pdf",
        )
        self.assertEqual(
            presentation["verdict"],
            AnalysisVerdict.INCONCLUSIVE.value,
        )
        self.assertEqual(
            presentation["expected_page_count"],
            4,
        )
        self.assertEqual(
            presentation["selected_page_count"],
            2,
        )
        self.assertEqual(
            [page["page_number"] for page in presentation["pages"]],
            [2, 4],
        )
        self.assertEqual(
            presentation["cross_page_findings"][0]["pages"],
            [2, 4],
        )
        self.assertEqual(
            presentation["pdf_structure_risk"]["level"],
            "unsafe",
        )
        self.assertEqual(
            presentation["pages"][0]["pdf_structure_risk"][
                "level"
            ],
            "suspicious",
        )

    def test_pdf_coverage_complete_and_incomplete_are_visible(self):
        complete = document_presentation(
            make_pdf_document(complete=True)
        )
        incomplete = document_presentation(
            make_pdf_document(complete=False)
        )

        self.assertTrue(
            complete["pdf_structure"]["coverage_complete"]
        )
        self.assertFalse(
            incomplete["pdf_structure"]["coverage_complete"]
        )
        self.assertEqual(
            incomplete["pdf_structure"][
                "coverage_incomplete_pages"
            ],
            [4],
        )

    def test_non_pdf_document_has_no_pdf_section(self):
        document = DocumentAnalysisResult.build(
            source_name="/private/photo.png",
            pages=(
                PageAnalysisResult(
                    page_number=1,
                    source_kind="image",
                ),
            ),
            metadata={
                "source_kind": "image",
            },
        )

        presentation = document_presentation(document)

        self.assertIsNone(presentation["pdf_structure"])
        self.assertIsNone(
            presentation["pdf_candidate_notice"]
        )

    def test_secret_and_full_paths_are_not_presented(self):
        presentation = document_presentation(
            make_pdf_document()
        )
        serialized = json.dumps(
            presentation,
            ensure_ascii=False,
            sort_keys=True,
        )

        self.assertNotIn(LEAK_SENTINEL, serialized)
        self.assertNotIn("/private/input", serialized)
        self.assertNotIn('"extracted_text":', serialized)
        self.assertNotIn("raw_result", serialized)

    def test_pdf_candidate_wording_is_not_confirmatory(self):
        text = format_documents_presentation(
            (make_pdf_document(),)
        )
        lowered = text.lower()

        self.assertIn("technische hinweise", lowered)
        self.assertIn("pdf-strukturrisiko", lowered)
        self.assertNotIn("bestaetigter datenabfluss", lowered)
        self.assertNotIn("bestaetigte wiederherstellung", lowered)

    def test_reversed_pages_produce_same_sorted_presentation(self):
        ordered = document_presentation(
            make_pdf_document(pages_reversed=False)
        )
        reversed_pages = document_presentation(
            make_pdf_document(pages_reversed=True)
        )

        self.assertEqual(ordered, reversed_pages)

    def test_report_document_section_is_escaped(self):
        document = make_pdf_document()

        with tempfile.TemporaryDirectory(
            prefix="forensic-report-presentation-"
        ) as temporary:
            original_report_dir = html_report.REPORT_DIR
            html_report.REPORT_DIR = Path(temporary)

            try:
                results = AnalysisRunResults(
                    [
                        {
                            "name": "synthetic-page",
                            "filters": [],
                            "ocr": [
                                {
                                    "text": LEAK_SENTINEL,
                                }
                            ],
                            "regions": [],
                            "best": {
                                "filter": "00_original",
                                "psm": 6,
                                "score": 10,
                                "text": LEAK_SENTINEL,
                            },
                        }
                    ],
                    documents=(document,),
                    document_paths=(),
                )
                report_path = html_report.make_report(results)
                content = report_path.read_text(
                    encoding="utf-8"
                )
            finally:
                html_report.REPORT_DIR = original_report_dir

        self.assertNotIn("<script>", content)
        self.assertIn("&lt;script&gt;document.pdf", content)
        self.assertNotIn(LEAK_SENTINEL, content)
        self.assertNotIn("/private/input", content)

    def test_server_document_results_api_uses_presentation_model(self):
        if importlib.util.find_spec("fastapi") is None:
            self.skipTest(
                "FastAPI ist in dieser Testumgebung nicht installiert."
            )

        from forensic_suite.server import api as server_api

        document = make_pdf_document()

        with tempfile.TemporaryDirectory(
            prefix="forensic-server-presentation-"
        ) as temporary:
            result_dir = (
                Path(temporary)
                / "document_results"
            )
            result_dir.mkdir()
            document.write_json(
                result_dir / "document.json"
            )

            original_report_dir = server_api.REPORT_DIR
            server_api.REPORT_DIR = Path(temporary)

            try:
                payload = server_api.document_results(
                    _=True
                )
            finally:
                server_api.REPORT_DIR = original_report_dir

        serialized = json.dumps(
            payload,
            ensure_ascii=False,
            sort_keys=True,
        )

        self.assertEqual(payload["count"], 1)
        self.assertNotIn(LEAK_SENTINEL, serialized)
        self.assertNotIn("/private/input", serialized)
        self.assertEqual(
            payload["documents"][0]["pages"][0]["page_number"],
            2,
        )

    def test_dashboard_document_renderer_escapes_values(self):
        self.assertIn("refreshDocumentResults", DASHBOARD_HTML)
        self.assertIn(
            "escapeHtml(documentResult.document_name)",
            DASHBOARD_HTML,
        )
        self.assertIn(
            "escapeHtml(finding.title)",
            DASHBOARD_HTML,
        )
        self.assertIn("renderPdfRisk", DASHBOARD_HTML)
        self.assertIn(
            "escapeHtml(risk.certainty_notice)",
            DASHBOARD_HTML,
        )


if __name__ == "__main__":
    unittest.main()
