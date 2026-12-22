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
from forensic_suite.core.forensic_mode import (
    forensic_mode_policy,
)
from forensic_suite.core.forensic_workspace import (
    build_forensic_workspace_metadata,
)
from forensic_suite.core.result_presentation import (
    document_presentation,
    format_documents_presentation,
)
from forensic_suite.reports import html_report
from forensic_suite.server.dashboard import DASHBOARD_HTML


LEAK_SENTINEL = "SYNTHETIC_SENTINEL_MUST_NOT_LEAK"
PRIVATE_PATH_SENTINELS = (
    "/private/input",
    "C:\\Users\\CaseWorker\\Evidence",
)
RAW_TEXT_SENTINELS = (
    LEAK_SENTINEL,
    "RAW_OCR_TEXT_MUST_NOT_LEAK",
    "EXTRACTED_PDF_TEXT_MUST_NOT_LEAK",
)
UNKNOWN_METADATA_KEYS = (
    "unknown_secret",
    "raw_result",
    "source_path",
    "extracted_text",
    "ocr_text",
    "raw_text",
)


def assert_public_payload_is_sanitized(testcase, payload):
    serialized = json.dumps(
        payload,
        ensure_ascii=False,
        sort_keys=True,
    )

    for sentinel in (
        *RAW_TEXT_SENTINELS,
        *PRIVATE_PATH_SENTINELS,
    ):
        testcase.assertNotIn(sentinel, serialized)

    def walk(value):
        if isinstance(value, dict):
            for key, item in value.items():
                testcase.assertNotIn(
                    key,
                    UNKNOWN_METADATA_KEYS,
                )
                walk(item)
        elif isinstance(value, list):
            for item in value:
                walk(item)

    walk(payload)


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
            "ocr_text": RAW_TEXT_SENTINELS[1],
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
        "clipping_path_page_count": 0,
        "clipping_path_pages": [],
        "soft_mask_page_count": 0,
        "soft_mask_pages": [],
        "image_mask_page_count": 0,
        "image_mask_pages": [],
        "nested_form_xobject_page_count": 0,
        "nested_form_xobject_pages": [],
        "optional_content_page_count": 0,
        "optional_content_pages": [],
        "incremental_update_page_count": 0,
        "incremental_update_pages": [],
        "object_stream_page_count": 0,
        "object_stream_pages": [],
        "xref_anomaly_page_count": 0,
        "xref_anomaly_pages": [],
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
                    "text": RAW_TEXT_SENTINELS[1],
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
                    "file_attachment_annotation_count": 0,
                    "page_action_count": 0,
                    "page_javascript_action_count": 0,
                    "image_xobject_count": 0,
                    "form_xobject_count": 1,
                    "transparency_state_count": 0,
                    "warning_count": 0,
                    "extracted_text": RAW_TEXT_SENTINELS[2],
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
                "pdf_recoverability": {
                    "schema": "pdf_recoverability_page_v1",
                    "page_number": 2,
                    "status": "recoverable_text_confirmed",
                    "fragment_count": 1,
                    "character_count": 27,
                    "sample_count": 1,
                    "samples": [
                        {
                            "text_sha256": "b" * 64,
                            "masked_preview": "SY*************************",
                            "character_count": 27,
                            "confidence": "high",
                            "reason": (
                                "Textfragment überschneidet "
                                "späteres deckendes "
                                "Rechteck-Overlay."
                            ),
                            "raw_text": RAW_TEXT_SENTINELS[2],
                        }
                    ],
                    "trace_count": 1,
                    "traces": [
                        {
                            "page_number": 2,
                            "fragment_id": 1,
                            "overlay_id": 1,
                            "text_bbox": [100.0, 697.0, 240.4, 712.0],
                            "overlay_bbox": [95.0, 688.0, 275.0, 716.0],
                            "page_width": 612.0,
                            "page_height": 792.0,
                            "overlap_ratio": 1.0,
                            "overlap_area": 2106.0,
                            "reason_code": (
                                "text_operator_under_later_overlay"
                            ),
                            "confidence": "high",
                        }
                    ],
                    "reason": (
                        "Textoperatoren bleiben vorhanden."
                    ),
                    "notice": (
                        "PDF-Recoverability bewertet nur "
                        "technisch vorhandene PDF-Textobjekte."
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
                    "file_attachment_annotation_count": 0,
                    "page_action_count": 0,
                    "page_javascript_action_count": 0,
                    "image_xobject_count": 0,
                    "form_xobject_count": 0,
                    "transparency_state_count": 0,
                    "warning_count": 0,
                },
                "pdf_recoverability": {
                    "schema": "pdf_recoverability_page_v1",
                    "page_number": 4,
                    "status": (
                        "no_recoverable_content_detected"
                    ),
                    "fragment_count": 0,
                    "character_count": 0,
                    "sample_count": 0,
                    "samples": [],
                    "trace_count": 0,
                    "traces": [],
                    "reason": "Keine Überdeckung erkannt.",
                    "notice": (
                        "PDF-Recoverability bewertet nur "
                        "technisch vorhandene PDF-Textobjekte."
                    ),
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
            "windows_source_path": (
                "C:\\Users\\CaseWorker\\Evidence\\document.pdf"
            ),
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
            "pdf_recoverability": {
                "schema": "pdf_recoverability_document_v1",
                "status": "recoverable_text_confirmed",
                "page_count": 2,
                "recoverable_page_count": 1,
                "possible_page_count": 0,
                "recoverable_pages": [2],
                "possible_pages": [],
                "fragment_count": 1,
                "character_count": 27,
                "trace_count": 1,
                "pages": [
                    {
                        "page_number": 2,
                        "status": "recoverable_text_confirmed",
                        "fragment_count": 1,
                        "character_count": 27,
                        "trace_count": 1,
                    },
                    {
                        "page_number": 4,
                        "status": (
                            "no_recoverable_content_detected"
                        ),
                        "fragment_count": 0,
                        "character_count": 0,
                        "trace_count": 0,
                    },
                ],
                "traces": [
                    {
                        "page_number": 2,
                        "fragment_id": 1,
                        "overlay_id": 1,
                        "text_bbox": [100.0, 697.0, 240.4, 712.0],
                        "overlay_bbox": [95.0, 688.0, 275.0, 716.0],
                        "page_width": 612.0,
                        "page_height": 792.0,
                        "overlap_ratio": 1.0,
                        "overlap_area": 2106.0,
                        "reason_code": (
                            "text_operator_under_later_overlay"
                        ),
                        "confidence": "high",
                    }
                ],
                "notice": (
                    "PDF-Recoverability bewertet nur technisch "
                    "vorhandene PDF-Textobjekte."
                ),
            },
            "unknown_secret": LEAK_SENTINEL,
        },
    )


class ResultPresentationTests(unittest.TestCase):
    def test_document_payload_schema_snapshot_is_stable(self):
        presentation = document_presentation(
            make_pdf_document()
        )

        expected = {
            "document_name": "<script>document.pdf",
            "verdict": "inconclusive",
            "verdict_label_de": "Nicht ausreichend beurteilbar",
            "expected_page_count": 4,
            "selected_page_count": 2,
            "present_pages": [2, 4],
            "missing_pages": [1, 3],
            "error_pages": [4],
            "pdf_candidate_notice": (
                "PDF-Strukturkandidaten sind technische "
                "Hinweise; sie bestaetigen keine "
                "Wiederherstellung und keinen Datenabfluss."
            ),
        }

        for key, value in expected.items():
            self.assertEqual(
                presentation[key],
                value,
            )

        self.assertEqual(
            set(presentation),
            {
                "document_name",
                "verdict",
                "verdict_label_de",
                "expected_page_count",
                "selected_page_count",
                "present_pages",
                "missing_pages",
                "error_pages",
                "pdf_structure",
                "pdf_recoverability",
                "image_recoverability",
                "image_manipulation",
                "document_history",
                "attachment_inventory",
                "scan_redaction",
                "obscured_text",
                "pdf_structure_risk",
                "forensic_workspace",
                "evidence_graph",
                "forensic_explanations",
                "forensic_correlations",
                "forensic_confidence",
                "investigation_plan",
                "pdf_candidate_notice",
                "cross_page_findings",
                "pages",
            },
        )
        self.assertIsNone(
            presentation["forensic_workspace"]
        )
        self.assertIsNone(
            presentation["document_history"]
        )
        self.assertIsNone(
            presentation["evidence_graph"]
        )
        self.assertIsNone(
            presentation["image_recoverability"]
        )
        self.assertIsNone(
            presentation["image_manipulation"]
        )

    def test_forensic_workspace_presentation_is_privacy_safe(self):
        document = make_pdf_document()
        document.metadata["forensic_workspace"] = (
            build_forensic_workspace_metadata(
                source_kind="pdf",
                selected_pages=[2, 4],
                mode_policy=forensic_mode_policy(
                    forensic_mode=True
                ),
            )
        )
        document.metadata["forensic_workspace"]["raw_text"] = (
            LEAK_SENTINEL
        )
        document.metadata["forensic_workspace"]["source_path"] = (
            PRIVATE_PATH_SENTINELS[0]
        )

        presentation = document_presentation(document)
        workspace = presentation["forensic_workspace"]

        self.assertEqual(workspace["mode"], "forensic")
        self.assertTrue(workspace["forensic_mode_enabled"])
        self.assertFalse(workspace["raw_content_enabled"])
        self.assertFalse(
            workspace["presentation_policy"][
                "raw_content_default_visible"
            ]
        )
        assert_public_payload_is_sanitized(self, presentation)

    def test_document_history_presentation_is_privacy_safe(self):
        document = make_pdf_document()
        document.metadata["document_history"] = {
            "schema": "pdf_document_history_v1",
            "status": "document_history_signals_detected",
            "signal_count": 2,
            "embedded_file_count": 1,
            "document_action_count": 1,
            "document_javascript_action_count": 1,
            "raw_javascript": "app.alert('secret')",
            "metadata_value": "D:20300101000000Z",
            "source_path": PRIVATE_PATH_SENTINELS[0],
        }

        presentation = document_presentation(document)
        history = presentation["document_history"]

        self.assertEqual(
            history["status"],
            "document_history_signals_detected",
        )
        self.assertEqual(history["embedded_file_count"], 1)
        self.assertEqual(
            history["document_javascript_action_count"],
            1,
        )
        serialized = json.dumps(
            presentation,
            ensure_ascii=False,
            sort_keys=True,
        )
        self.assertNotIn("app.alert", serialized)
        self.assertNotIn("D:20300101000000Z", serialized)
        assert_public_payload_is_sanitized(self, presentation)

    def test_pdf_structure_summary_schema_snapshot_is_stable(self):
        presentation = document_presentation(
            make_pdf_document()
        )

        self.assertEqual(
            presentation["pdf_structure"],
            {
                "schema": "pdf_structure_document_summary_v1",
                "coverage_complete": True,
                "page_references_truncated": False,
                "expected_page_count": 4,
                "selected_page_count": 2,
                "pages_with_inventory_count": 2,
                "missing_inventory_page_count": 0,
                "overlay_candidate_page_count": 1,
                "text_overlay_candidate_page_count": 2,
                "annotation_page_count": 1,
                "transparency_state_page_count": 0,
                "form_xobject_page_count": 1,
                "clipping_path_page_count": 0,
                "soft_mask_page_count": 0,
                "image_mask_page_count": 0,
                "nested_form_xobject_page_count": 0,
                "optional_content_page_count": 0,
                "incremental_update_page_count": 0,
                "object_stream_page_count": 0,
                "xref_anomaly_page_count": 0,
                "skipped_or_unavailable_page_count": 0,
                "coverage_incomplete_page_count": 0,
                "page_reference_limit": 200,
                "selected_pages": [2, 4],
                "pages_with_inventory": [2, 4],
                "missing_inventory_pages": [],
                "overlay_candidate_pages": [2],
                "text_overlay_candidate_pages": [2, 4],
                "annotation_pages": [4],
                "transparency_state_pages": [],
                "form_xobject_pages": [2],
                "clipping_path_pages": [],
                "soft_mask_pages": [],
                "image_mask_pages": [],
                "nested_form_xobject_pages": [],
                "optional_content_pages": [],
                "incremental_update_pages": [],
                "object_stream_pages": [],
                "xref_anomaly_pages": [],
                "skipped_or_unavailable_pages": [],
                "coverage_incomplete_pages": [],
            },
        )

    def test_page_payload_schema_snapshot_is_stable(self):
        presentation = document_presentation(
            make_pdf_document()
        )

        self.assertEqual(
            presentation["pages"][0],
            {
                "page_number": 2,
                "verdict": "secure",
                "verdict_label_de": (
                    "Keine auffälligen Restspuren"
                ),
                "status": "done",
                "source_kind": "pdf",
                "finding_codes": [
                    "pdf_text_overlay_candidates"
                ],
                "warning_count": 1,
                "error_count": 0,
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
                    "file_attachment_annotation_count": 0,
                    "page_action_count": 0,
                    "page_javascript_action_count": 0,
                    "image_xobject_count": 0,
                    "form_xobject_count": 1,
                    "transparency_state_count": 0,
                    "clipping_path_count": 0,
                    "soft_mask_count": 0,
                    "image_mask_count": 0,
                    "nested_form_xobject_count": 0,
                    "optional_content_group_count": 0,
                    "optional_content_marked_content_count": 0,
                    "incremental_update_count": 0,
                    "object_stream_count": 0,
                    "xref_anomaly_count": 0,
                    "warning_count": 0,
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
                    "pages": [],
                },
                "pdf_recoverability": {
                    "schema": "pdf_recoverability_page_v1",
                    "status": "recoverable_text_confirmed",
                    "page_number": 2,
                    "page_count": 0,
                    "recoverable_page_count": 0,
                    "possible_page_count": 0,
                    "recoverable_pages": [],
                    "possible_pages": [],
                    "fragment_count": 1,
                    "character_count": 27,
                    "sample_count": 1,
                    "samples": [
                        {
                            "text_sha256": "b" * 64,
                            "masked_preview": (
                                "SY*************************"
                            ),
                            "character_count": 27,
                            "confidence": "high",
                            "reason": (
                                "Textfragment überschneidet "
                                "späteres deckendes "
                                "Rechteck-Overlay."
                            ),
                        }
                    ],
                    "trace_count": 1,
                    "traces": [
                        {
                            "page_number": 2,
                            "fragment_id": 1,
                            "overlay_id": 1,
                            "reason_code": (
                                "text_operator_under_later_overlay"
                            ),
                            "confidence": "high",
                            "overlap_ratio": 1.0,
                            "overlap_area": 2106.0,
                            "text_bbox": [
                                100.0,
                                697.0,
                                240.4,
                                712.0,
                            ],
                            "overlay_bbox": [
                                95.0,
                                688.0,
                                275.0,
                                716.0,
                            ],
                            "page_width": 612.0,
                            "page_height": 792.0,
                        }
                    ],
                    "structure_context": {
                        "signal_count": 0,
                        "signals": [],
                    },
                    "visual_trace_count": 1,
                    "visual_traces": [
                        {
                            "trace_number": 1,
                            "page_number": 2,
                            "fragment_id": 1,
                            "overlay_id": 1,
                            "reason_code": (
                                "text_operator_under_later_overlay"
                            ),
                            "confidence": "high",
                            "page_box": {
                                "width": 1000.0,
                                "height": 1294.118,
                            },
                            "text_rect": {
                                "x": 163.399,
                                "y": 130.719,
                                "width": 229.412,
                                "height": 24.51,
                            },
                            "overlay_rect": {
                                "x": 155.229,
                                "y": 124.183,
                                "width": 294.118,
                                "height": 45.752,
                            },
                        }
                    ],
                    "reason": (
                        "Textoperatoren bleiben vorhanden."
                    ),
                    "notice": (
                        "PDF-Recoverability bewertet nur "
                        "technisch vorhandene PDF-Textobjekte."
                    ),
                    "pages": [],
                },
                "image_forensics": None,
                "image_recoverability": None,
                "image_manipulation": None,
                "scan_redaction": None,
                "obscured_text": None,
            },
        )

        self.assertEqual(
            presentation["pages"][1],
            {
                "page_number": 4,
                "verdict": "error",
                "verdict_label_de": "Analysefehler",
                "status": "failed",
                "source_kind": "pdf",
                "finding_codes": [],
                "warning_count": 0,
                "error_count": 1,
                "pdf_structure": {
                    "schema": "pdf_structure_page_v1",
                    "page_number": 4,
                    "analysis_skipped": False,
                    "decoded_content_bytes": 80,
                    "text_fragment_count": 1,
                    "text_character_count": 10,
                    "filled_rectangle_count": 0,
                    "overlay_candidate_count": 0,
                    "text_overlay_overlap_count": 1,
                    "annotation_count": 1,
                    "file_attachment_annotation_count": 0,
                    "page_action_count": 0,
                    "page_javascript_action_count": 0,
                    "image_xobject_count": 0,
                    "form_xobject_count": 0,
                    "transparency_state_count": 0,
                    "clipping_path_count": 0,
                    "soft_mask_count": 0,
                    "image_mask_count": 0,
                    "nested_form_xobject_count": 0,
                    "optional_content_group_count": 0,
                    "optional_content_marked_content_count": 0,
                    "incremental_update_count": 0,
                    "object_stream_count": 0,
                    "xref_anomaly_count": 0,
                    "warning_count": 0,
                },
                "pdf_structure_risk": None,
                "pdf_recoverability": {
                    "schema": "pdf_recoverability_page_v1",
                    "status": (
                        "no_recoverable_content_detected"
                    ),
                    "page_number": 4,
                    "page_count": 0,
                    "recoverable_page_count": 0,
                    "possible_page_count": 0,
                    "recoverable_pages": [],
                    "possible_pages": [],
                    "fragment_count": 0,
                    "character_count": 0,
                    "sample_count": 0,
                    "samples": [],
                    "trace_count": 0,
                    "traces": [],
                    "structure_context": {
                        "signal_count": 0,
                        "signals": [],
                    },
                    "visual_trace_count": 0,
                    "visual_traces": [],
                    "reason": "Keine Überdeckung erkannt.",
                    "notice": (
                        "PDF-Recoverability bewertet nur "
                        "technisch vorhandene PDF-Textobjekte."
                    ),
                    "pages": [],
                },
                "image_forensics": None,
                "image_recoverability": None,
                "image_manipulation": None,
                "scan_redaction": None,
                "obscured_text": None,
            },
        )

    def test_pdf_recoverability_schema_snapshot_is_stable(self):
        presentation = document_presentation(
            make_pdf_document()
        )

        self.assertEqual(
            presentation["pdf_recoverability"],
            {
                "schema": "pdf_recoverability_document_v1",
                "status": "recoverable_text_confirmed",
                "page_number": 0,
                "page_count": 2,
                "recoverable_page_count": 1,
                "possible_page_count": 0,
                "recoverable_pages": [2],
                "possible_pages": [],
                "fragment_count": 1,
                "character_count": 27,
                "trace_count": 1,
                "sample_count": 0,
                "samples": [],
                "reason": "",
                "notice": (
                    "PDF-Recoverability bewertet nur technisch "
                    "vorhandene PDF-Textobjekte."
                ),
                "pages": [
                    {
                        "page_number": 2,
                        "status": "recoverable_text_confirmed",
                        "fragment_count": 1,
                        "character_count": 27,
                        "trace_count": 1,
                    },
                    {
                        "page_number": 4,
                        "status": (
                            "no_recoverable_content_detected"
                        ),
                        "fragment_count": 0,
                        "character_count": 0,
                        "trace_count": 0,
                    },
                ],
                "traces": [
                    {
                        "page_number": 2,
                        "fragment_id": 1,
                        "overlay_id": 1,
                        "reason_code": (
                            "text_operator_under_later_overlay"
                        ),
                        "confidence": "high",
                        "overlap_ratio": 1.0,
                        "overlap_area": 2106.0,
                        "text_bbox": [
                            100.0,
                            697.0,
                            240.4,
                            712.0,
                        ],
                        "overlay_bbox": [
                            95.0,
                            688.0,
                            275.0,
                            716.0,
                        ],
                        "page_width": 612.0,
                        "page_height": 792.0,
                    }
                ],
                "structure_context": {
                    "signal_count": 0,
                    "signals": [],
                },
                "visual_trace_count": 1,
                "visual_traces": [
                    {
                        "trace_number": 1,
                        "page_number": 2,
                        "fragment_id": 1,
                        "overlay_id": 1,
                        "reason_code": (
                            "text_operator_under_later_overlay"
                        ),
                        "confidence": "high",
                        "page_box": {
                            "width": 1000.0,
                            "height": 1294.118,
                        },
                        "text_rect": {
                            "x": 163.399,
                            "y": 130.719,
                            "width": 229.412,
                            "height": 24.51,
                        },
                        "overlay_rect": {
                            "x": 155.229,
                            "y": 124.183,
                            "width": 294.118,
                            "height": 45.752,
                        },
                    }
                ],
            },
        )

    def test_trace_geometry_is_sanitized(self):
        document = make_pdf_document()
        page = document.pages[0]
        page.metadata["pdf_recoverability"]["traces"] = [
            {
                "page_number": 2,
                "fragment_id": 1,
                "overlay_id": 1,
                "text_bbox": [
                    1,
                    "bad",
                    3,
                    4,
                ],
                "overlay_bbox": [
                    95,
                    688,
                    275,
                    716,
                ],
                "page_width": 612,
                "page_height": 792,
                "overlap_ratio": "nan",
                "overlap_area": 2106,
                "reason_code": "text_operator_under_later_overlay",
                "confidence": "high",
            }
        ]

        presentation = document_presentation(document)
        trace = presentation["pages"][0]["pdf_recoverability"][
            "traces"
        ][0]

        self.assertNotIn("text_bbox", trace)
        self.assertEqual(
            trace["overlay_bbox"],
            [
                95.0,
                688.0,
                275.0,
                716.0,
            ],
        )
        self.assertEqual(trace["overlap_ratio"], 0.0)
        self.assertEqual(
            presentation["pages"][0]["pdf_recoverability"][
                "visual_traces"
            ],
            [],
        )

    def test_visual_recoverability_traces_are_capped(self):
        document = make_pdf_document()
        trace = document.metadata["pdf_recoverability"][
            "traces"
        ][0]
        document.metadata["pdf_recoverability"]["traces"] = [
            {
                **trace,
                "fragment_id": index + 1,
                "overlay_id": index + 1,
            }
            for index in range(7)
        ]
        document.metadata["pdf_recoverability"]["trace_count"] = 7

        presentation = document_presentation(document)
        recoverability = presentation["pdf_recoverability"]

        self.assertEqual(recoverability["trace_count"], 7)
        self.assertEqual(len(recoverability["traces"]), 7)
        self.assertEqual(recoverability["visual_trace_count"], 5)
        self.assertEqual(
            [
                trace["trace_number"]
                for trace in recoverability["visual_traces"]
            ],
            [1, 2, 3, 4, 5],
        )

    def test_pdf_risk_and_cross_page_schema_snapshots_are_stable(self):
        presentation = document_presentation(
            make_pdf_document()
        )

        self.assertEqual(
            presentation["pdf_structure_risk"],
            {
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
        )
        self.assertEqual(
            presentation["cross_page_findings"],
            [
                {
                    "code": (
                        "pdf_repeated_text_overlay_candidates"
                    ),
                    "title": (
                        "<script>PDF-Kandidaten</script>"
                    ),
                    "description": (
                        "Technische Text-/Overlay-Kandidaten; "
                        "keine bestätigte Wiederherstellung."
                    ),
                    "pages": [2, 4],
                    "page_count": 2,
                    "pages_truncated": False,
                    "severity": "info",
                    "evidence": "possible",
                }
            ],
        )

    def test_safe_presentation_payload_drops_private_metadata(self):
        presentation = document_presentation(
            make_pdf_document()
        )

        assert_public_payload_is_sanitized(self, presentation)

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

        assert_public_payload_is_sanitized(self, presentation)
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
        self.assertNotIn("confirmed manipulation", lowered)
        self.assertNotIn("confirmed reconstruction", lowered)
        self.assertNotIn("bewiesene manipulation", lowered)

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
        document.metadata["forensic_workspace"] = (
            build_forensic_workspace_metadata(
                source_kind="pdf",
                selected_pages=[2, 4],
                mode_policy=forensic_mode_policy(
                    forensic_mode=True
                ),
            )
        )
        document.metadata["pdf_recoverability"][
            "structure_context"
        ] = {
            "signals": [
                {
                    "id": "soft_mask",
                    "count": 1,
                    "status": "review",
                    "reason_code": "soft_mask",
                }
            ]
        }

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
        self.assertIn("PDF-Recoverability", content)
        self.assertIn("Hash " + ("b" * 64), content)
        self.assertIn(
            "Textfragment überschneidet",
            content,
        )
        self.assertIn("text_operator_under_later_overlay", content)
        self.assertIn("Text-BBox", content)
        self.assertIn("trace-svg", content)
        self.assertIn("trace-page", content)
        self.assertIn("trace-text", content)
        self.assertIn("trace-overlay", content)
        self.assertIn("viewBox='0 0 1000.0 1294.118'", content)
        self.assertIn("Forensic Workspace", content)
        self.assertIn("Modus: forensic", content)
        self.assertIn("pdf_recoverability", content)
        self.assertIn("Clipping-Pfade", content)
        self.assertIn("Layer/OCG", content)
        self.assertIn("Struktursignal", content)
        for sentinel in (
            *RAW_TEXT_SENTINELS,
            *PRIVATE_PATH_SENTINELS,
        ):
            self.assertNotIn(sentinel, content)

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
        assert_public_payload_is_sanitized(self, payload)
        self.assertNotIn("raw_text", serialized)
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
        self.assertIn("renderForensicWorkspace", DASHBOARD_HTML)
        self.assertIn(
            "escapeHtml(workspace.mode",
            DASHBOARD_HTML,
        )
        self.assertIn(
            "escapeHtml(workspace.notice)",
            DASHBOARD_HTML,
        )
        self.assertIn(
            "escapeHtml(pageList(summary.clipping_path_pages))",
            DASHBOARD_HTML,
        )
        self.assertIn(
            "escapeHtml(pageList(summary.optional_content_pages))",
            DASHBOARD_HTML,
        )
        self.assertIn("renderPdfRecoverability", DASHBOARD_HTML)
        self.assertIn("renderImageManipulation", DASHBOARD_HTML)
        self.assertIn("renderDocumentHistory", DASHBOARD_HTML)
        self.assertIn("renderEvidenceGraph", DASHBOARD_HTML)
        self.assertIn(
            "escapeHtml(graph.mode",
            DASHBOARD_HTML,
        )
        self.assertIn(
            "escapeHtml(categories[key])",
            DASHBOARD_HTML,
        )
        self.assertIn(
            "escapeHtml(pageList(group.signal_ids))",
            DASHBOARD_HTML,
        )
        self.assertIn(
            "const imageForensics = page.image_forensics",
            DASHBOARD_HTML,
        )
        self.assertIn(
            "escapeHtml(imageForensicsText)",
            DASHBOARD_HTML,
        )
        self.assertIn(
            "escapeHtml(imageManipulationText)",
            DASHBOARD_HTML,
        )
        self.assertIn(
            "escapeHtml(region.reason_code)",
            DASHBOARD_HTML,
        )
        self.assertIn(
            "escapeHtml(history.status)",
            DASHBOARD_HTML,
        )
        self.assertIn(
            "escapeHtml(signal.reason_code)",
            DASHBOARD_HTML,
        )
        self.assertIn(
            "escapeHtml(recoverability.status)",
            DASHBOARD_HTML,
        )
        self.assertIn(
            "escapeHtml(sample.masked_preview)",
            DASHBOARD_HTML,
        )
        self.assertIn(
            "escapeHtml(sample.text_sha256)",
            DASHBOARD_HTML,
        )
        self.assertIn(
            "escapeHtml(sample.reason)",
            DASHBOARD_HTML,
        )
        self.assertIn(
            "escapeHtml(signal.reason_code)",
            DASHBOARD_HTML,
        )
        self.assertIn(
            "escapeHtml(page.status)",
            DASHBOARD_HTML,
        )
        self.assertIn(
            "escapeHtml(trace.reason_code",
            DASHBOARD_HTML,
        )
        self.assertIn(
            "escapeHtml(pageList(trace.text_bbox",
            DASHBOARD_HTML,
        )
        self.assertIn(
            "escapeHtml(trace.overlap_ratio)",
            DASHBOARD_HTML,
        )
        self.assertIn("trace-svg", DASHBOARD_HTML)
        self.assertIn(
            "escapeHtml(trace.reason_code)",
            DASHBOARD_HTML,
        )
        self.assertIn(
            "escapeHtml(textRect.x",
            DASHBOARD_HTML,
        )
        self.assertIn(
            "escapeHtml(overlayRect.width",
            DASHBOARD_HTML,
        )


if __name__ == "__main__":
    unittest.main()
