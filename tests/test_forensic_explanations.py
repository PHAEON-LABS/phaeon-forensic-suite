from __future__ import annotations

import json
import unittest

from forensic_suite.core.document_results import DocumentAnalysisResult, PageAnalysisResult
from forensic_suite.core.evidence_graph import build_evidence_graph
from forensic_suite.core.forensic_explanations import (
    MAX_EXPLANATIONS_PER_DOCUMENT,
    MAX_EXPLANATIONS_PER_PAGE,
    generate_forensic_explanations,
)
from forensic_suite.core.forensic_mode import forensic_mode_policy
from forensic_suite.core.result_presentation import document_presentation
from forensic_suite.server.dashboard import DASHBOARD_HTML


def document(*pages: PageAnalysisResult, metadata=None, expected_pages=None):
    return DocumentAnalysisResult.build(
        source_name="safe.pdf", pages=pages,
        expected_pages=expected_pages or len(pages), metadata=metadata or {},
    )


def confirmed_page(number: int) -> PageAnalysisResult:
    return PageAnalysisResult(page_number=number, metadata={
        "pdf_recoverability": {
            "status": "recoverable_text_confirmed", "fragment_count": 1,
            "trace_count": 1, "traces": [{"fragment_id": 1, "overlay_id": 2}],
        },
        "pdf_structure": {"text_overlay_overlap_count": 1, "overlay_candidate_count": 1},
    })


class ForensicExplanationTests(unittest.TestCase):
    def test_confirmed_pdf_is_deterministic_and_stable(self):
        item = document(confirmed_page(1), metadata={
            "pdf_recoverability": {"status": "recoverable_text_confirmed", "recoverable_pages": [1], "trace_count": 1, "fragment_count": 1}
        })
        policy = forensic_mode_policy(forensic_mode=True)
        first = generate_forensic_explanations(item, mode_policy=policy)
        second = generate_forensic_explanations(item, mode_policy=policy)
        self.assertEqual(first, second)
        by_category = {value["category"]: value for value in first["explanations"]}
        self.assertIn("recoverable_pdf_text", by_category)
        self.assertIn("possible_visual_redaction", by_category)
        self.assertEqual(by_category["recoverable_pdf_text"]["summary"], "The source PDF still contains text data behind a later visual overlay.")
        self.assertEqual(by_category["possible_visual_redaction"]["summary"], "This supports possible visual redaction.")
        self.assertTrue(by_category["recoverable_pdf_text"]["id"].startswith("explanation:"))

    def test_rectangle_before_text_is_not_confirmed_recoverability(self):
        item = document(PageAnalysisResult(page_number=1, metadata={
            "pdf_recoverability": {"status": "no_recoverable_content_detected"},
            "pdf_structure": {"overlay_candidate_count": 1},
        }))
        payload = generate_forensic_explanations(item)
        self.assertNotIn("recoverable_pdf_text", {value["category"] for value in payload["explanations"]})

    def test_multi_page_overlay_creates_cross_page_explanation_and_graph_edges(self):
        item = document(confirmed_page(1), confirmed_page(2), metadata={
            "pdf_recoverability": {"status": "recoverable_text_confirmed", "recoverable_pages": [1, 2], "trace_count": 2, "fragment_count": 2}
        })
        item.metadata["forensic_explanations"] = generate_forensic_explanations(item, mode_policy=forensic_mode_policy(forensic_mode=True))
        item.metadata["evidence_graph"] = build_evidence_graph(item, mode_policy=forensic_mode_policy(forensic_mode=True))
        explanations = item.metadata["forensic_explanations"]["explanations"]
        self.assertIn("cross_page_pattern", {value["category"] for value in explanations})
        graph = item.metadata["evidence_graph"]
        self.assertTrue(any(node["category"] == "explanation" for node in graph["nodes"]))
        self.assertTrue(any(edge["relation"] == "supports" and edge["target"].startswith("explanation:") for edge in graph["edges"]))

    def test_history_creates_revision_and_active_content_explanations(self):
        item = document(PageAnalysisResult(page_number=1), metadata={"document_history": {
            "incremental_revision_count": 2, "timestamp_inconsistency_count": 1,
            "embedded_file_count": 1, "document_javascript_action_count": 1,
        }})
        categories = {value["category"] for value in generate_forensic_explanations(item)["explanations"]}
        self.assertIn("document_history_revision", categories)
        self.assertIn("embedded_or_active_content", categories)

    def test_cross_family_ocr_is_candidate_not_confirmed(self):
        page = PageAnalysisResult(page_number=1, metadata={"image_recoverability": {
            "status": "multi_pipeline_support", "candidate_count": 2,
            "candidate_groups": {"groups": [{"group_id": "pcg_safe", "family_count": 3, "state": "cross_family_support"}]},
        }})
        explanation = generate_forensic_explanations(document(page), mode_policy=forensic_mode_policy(forensic_mode=True))["explanations"][0]
        self.assertEqual(explanation["category"], "image_recoverability_candidate")
        self.assertEqual(explanation["summary"], "OCR consensus is a review candidate, not confirmed recovery.")
        self.assertNotIn("confirmed recovery", explanation["inferred_interpretation"].lower())

    def test_independent_manipulation_families_rank_above_weak_signal(self):
        weak = PageAnalysisResult(page_number=1, metadata={"image_manipulation": {
            "status": "weak_review_signal", "review_signal_count": 1, "region_count": 0,
            "noise": {"state": "review_required"},
        }})
        strong = PageAnalysisResult(page_number=2, metadata={"image_manipulation": {
            "status": "multiple_inconsistency_signals", "review_signal_count": 3, "region_count": 2,
            "noise": {"state": "review_required"}, "sharpness": {"state": "review_required"}, "resampling": {"state": "review_required"},
        }})
        items = [value for value in generate_forensic_explanations(document(weak, strong), mode_policy=forensic_mode_policy(forensic_mode=True))["explanations"] if value["category"] == "image_manipulation_review"]
        self.assertEqual(items[0]["related_pages"], [2])
        self.assertGreater(items[0]["rank_score"], items[1]["rank_score"])
        self.assertIn("This is not proof of manipulation.", items[0]["inferred_interpretation"])

    def test_alternatives_limitations_privacy_and_bounds(self):
        private = "/home/private/client/raw-secret.pdf"
        page = PageAnalysisResult(page_number=1, metadata={"image_recoverability": {
            "status": "multi_pipeline_support", "raw_ocr_text": "TOP SECRET", "private_path": private,
            "candidate_groups": {"groups": [{"group_id": "safe", "family_count": 2, "state": "cross_family_support"}]},
        }})
        item = document(page)
        item.metadata["forensic_explanations"] = generate_forensic_explanations(item)
        presentation = document_presentation(item)
        serialized = json.dumps(presentation)
        self.assertNotIn("TOP SECRET", serialized)
        self.assertNotIn(private, serialized)
        for explanation in presentation["forensic_explanations"]["explanations"]:
            self.assertTrue(explanation["alternative_explanations"])
            self.assertTrue(explanation["limitations"])
            self.assertEqual(explanation["supporting_evidence_node_ids"], [])
        self.assertLessEqual(item.metadata["forensic_explanations"]["count"], MAX_EXPLANATIONS_PER_DOCUMENT)
        counts = {}
        for explanation in item.metadata["forensic_explanations"]["explanations"]:
            for page_number in explanation["related_pages"]:
                counts[page_number] = counts.get(page_number, 0) + 1
        self.assertTrue(all(value <= MAX_EXPLANATIONS_PER_PAGE for value in counts.values()))

    def test_forensic_mode_only_adds_safe_technical_detail(self):
        item = document(confirmed_page(1), metadata={"pdf_recoverability": {"status": "recoverable_text_confirmed", "recoverable_pages": [1], "trace_count": 1}})
        item.metadata["forensic_explanations"] = generate_forensic_explanations(item, mode_policy=forensic_mode_policy(forensic_mode=True))
        presentation = document_presentation(item)["forensic_explanations"]
        self.assertTrue(presentation["explanations"][0]["supporting_evidence_node_ids"])
        self.assertIn("reason_codes", presentation["explanations"][0])

    def test_dashboard_uses_escape_for_every_explanation_value(self):
        self.assertIn("function renderForensicExplanations", DASHBOARD_HTML)
        function = DASHBOARD_HTML.split("function renderForensicExplanations", 1)[1].split("function renderFindings", 1)[0]
        for field in ("title", "category", "confidence", "summary", "observed", "inferred_interpretation", "alternatives", "limitations", "recommended_review_action", "pages", "evidence"):
            self.assertIn("escapeHtml", function, field)


if __name__ == "__main__":
    unittest.main()
