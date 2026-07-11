from __future__ import annotations

import json
import unittest

from forensic_suite.core.document_results import DocumentAnalysisResult, PageAnalysisResult
from forensic_suite.core.evidence_graph import build_evidence_graph
from forensic_suite.core.forensic_confidence import generate_forensic_confidence
from forensic_suite.core.forensic_correlation import generate_forensic_correlations
from forensic_suite.core.forensic_explanations import generate_forensic_explanations
from forensic_suite.core.forensic_mode import forensic_mode_policy
from forensic_suite.core.investigation_engine import MAX_INVESTIGATION_ITEMS, generate_investigation_plan
from forensic_suite.core.result_presentation import document_presentation
from forensic_suite.server.dashboard import DASHBOARD_HTML


def build(*pages, metadata=None, expected_pages=None, forensic=False):
    document = DocumentAnalysisResult.build(
        source_name="safe.pdf", pages=pages,
        expected_pages=expected_pages or len(pages), metadata=metadata or {},
    )
    policy = forensic_mode_policy(forensic_mode=forensic)
    document.metadata["forensic_explanations"] = generate_forensic_explanations(document, mode_policy=policy)
    document.metadata["forensic_correlations"] = generate_forensic_correlations(document, mode_policy=policy)
    document.metadata["forensic_confidence"] = generate_forensic_confidence(document, mode_policy=policy)
    return document, policy


def pdf_page(number=1):
    return PageAnalysisResult(page_number=number, metadata={
        "pdf_structure": {"text_overlay_overlap_count": 1, "overlay_candidate_count": 1},
        "pdf_recoverability": {"status": "recoverable_text_confirmed", "trace_count": 1, "fragment_count": 1},
        "pdf_structure_risk": {"level": "suspicious", "score": 60},
    })


def item(plan, category):
    return next(value for value in plan["items"] if value["category"] == category)


class InvestigationEngineTests(unittest.TestCase):
    def test_plan_is_deterministic_ranked_and_ids_stable(self):
        document, policy = build(pdf_page(), metadata={"pdf_recoverability": {"status": "recoverable_text_confirmed", "recoverable_pages": [1], "trace_count": 1}}, forensic=True)
        first = generate_investigation_plan(document, mode_policy=policy)
        second = generate_investigation_plan(document, mode_policy=policy)
        self.assertEqual(first, second)
        self.assertEqual([value["rank"] for value in first["items"]], list(range(1, first["item_count"] + 1)))
        self.assertTrue(all(value["id"].startswith("investigation:") for value in first["items"]))

    def test_duplicate_support_does_not_create_duplicate_items_or_inflate_priority(self):
        document, policy = build(pdf_page(), metadata={"pdf_recoverability": {"status": "recoverable_text_confirmed", "recoverable_pages": [1], "trace_count": 1}}, forensic=True)
        baseline = generate_investigation_plan(document, mode_policy=policy)
        original = list(document.metadata["forensic_correlations"]["correlations"])
        document.metadata["forensic_correlations"]["correlations"] = original * 10
        duplicated = generate_investigation_plan(document, mode_policy=policy)
        first = item(baseline, "inspect_recoverable_pdf_text")
        second = item(duplicated, "inspect_recoverable_pdf_text")
        self.assertEqual(first["priority_score"], second["priority_score"])
        self.assertEqual(len([value for value in duplicated["items"] if value["category"] == "inspect_recoverable_pdf_text"]), 1)

    def test_pdf_recoverability_creates_high_priority_trace_review(self):
        document, policy = build(pdf_page(), metadata={"pdf_recoverability": {"status": "recoverable_text_confirmed", "recoverable_pages": [1], "trace_count": 2}}, forensic=True)
        review = item(generate_investigation_plan(document, mode_policy=policy), "inspect_recoverable_pdf_text")
        self.assertIn(review["priority_level"], {"high", "urgent_review"})
        self.assertEqual(review["review_target_type"], "pdf_object_or_trace")
        self.assertIn("Trace manually reviewed.", review["completion_criteria"])

    def test_rectangle_before_text_has_no_confirmed_recovery_item_or_wording(self):
        page = PageAnalysisResult(page_number=1, metadata={"pdf_structure": {"overlay_candidate_count": 1}, "pdf_recoverability": {"status": "no_recoverable_content_detected"}})
        document, policy = build(page, forensic=True)
        plan = generate_investigation_plan(document, mode_policy=policy)
        self.assertNotIn("inspect_recoverable_pdf_text", {value["category"] for value in plan["items"]})
        self.assertNotIn("confirmed recovery", json.dumps(plan).lower())

    def test_cross_page_and_history_create_grouped_review_items(self):
        document, policy = build(pdf_page(1), pdf_page(2), metadata={
            "pdf_recoverability": {"status": "recoverable_text_confirmed", "recoverable_pages": [1, 2], "trace_count": 2},
            "document_history": {"incremental_revision_count": 2, "timestamp_inconsistency_count": 1},
        }, forensic=True)
        plan = generate_investigation_plan(document, mode_policy=policy)
        cross = item(plan, "inspect_cross_page_pattern")
        history = item(plan, "review_document_revision_history")
        self.assertEqual(cross["related_pages"], [1, 2])
        self.assertGreaterEqual(history["priority_score"], 40)
        self.assertIn("different document revisions", json.dumps(document.metadata["forensic_correlations"]))

    def test_cross_family_ocr_is_review_item_not_confirmed_recovery(self):
        page = PageAnalysisResult(page_number=1, metadata={"image_recoverability": {
            "status": "multi_pipeline_support", "regional_candidates": [{"region_id": "r1", "bbox": [1, 1, 10, 10]}],
            "candidate_groups": {"groups": [{"group_id": "g1", "family_count": 3, "state": "cross_family_support"}]},
            "candidates": [{"mean_confidence": 70, "confidence_improvement": 10}],
        }})
        document, policy = build(page, forensic=True)
        review = item(generate_investigation_plan(document, mode_policy=policy), "review_image_recoverability_candidate")
        self.assertEqual(review["review_target_type"], "pipeline_candidate_group")
        self.assertIn("not confirmed recovery", review["recommended_review_action"])

    def test_multiple_manipulation_families_create_high_cautious_review(self):
        page = PageAnalysisResult(page_number=1, metadata={"image_manipulation": {
            "status": "multiple_inconsistency_signals", "region_count": 2,
            "regions": [{"region_id": "r1", "bbox": [1, 1, 10, 10]}, {"region_id": "r2", "bbox": [20, 20, 10, 10]}],
            "ela": {"state": "review_required"}, "noise": {"state": "review_required"}, "sharpness": {"state": "review_required"}, "resampling": {"state": "review_required"},
        }})
        document, policy = build(page, forensic=True)
        review = item(generate_investigation_plan(document, mode_policy=policy), "review_image_manipulation_region")
        self.assertIn(review["priority_level"], {"high", "urgent_review"})
        combined = json.dumps(review).lower()
        self.assertNotIn("confirmed manipulation", combined)
        self.assertIn("do not establish manipulation", combined)

    def test_incomplete_scope_creates_high_value_completion_item_with_low_evidence(self):
        page = PageAnalysisResult(page_number=1, errors=("safe error",), metadata={"image_manipulation": {"status": "unsupported"}})
        document, policy = build(page, expected_pages=2, forensic=True)
        completion = item(generate_investigation_plan(document, mode_policy=policy), "complete_missing_analysis")
        overall = document.metadata["forensic_confidence"]["overall"]
        self.assertIn(completion["priority_level"], {"medium", "high", "urgent_review"})
        self.assertLess(overall["evidence_strength"], completion["priority_score"])
        self.assertIn("Missing page analyzed.", completion["completion_criteria"])

    def test_contradictions_create_validation_item(self):
        page = PageAnalysisResult(page_number=1, metadata={"image_recoverability": {
            "status": "multi_pipeline_support", "candidate_groups": {"groups": [{"group_id": "g", "family_count": 2, "state": "cross_family_support"}]},
            "candidates": [{"mean_confidence": 40, "confidence_improvement": -5}],
        }})
        document, policy = build(page, forensic=True)
        validation = item(generate_investigation_plan(document, mode_policy=policy), "validate_conflicting_evidence")
        self.assertIn("Contradiction resolved or documented as unresolved.", validation["completion_criteria"])

    def test_urgent_review_means_inspect_first_not_truth(self):
        document, policy = build(pdf_page(1), pdf_page(2), metadata={"pdf_recoverability": {"status": "recoverable_text_confirmed", "recoverable_pages": [1, 2], "trace_count": 10}}, forensic=True)
        plan = generate_investigation_plan(document, mode_policy=policy)
        self.assertIn("Urgent review means inspect first, not most likely true.", plan["certainty_notice"])
        for forbidden in ("proven", "guilty", "malicious", "confirmed manipulation", "guaranteed recovery", "legally established"):
            self.assertNotIn(forbidden, json.dumps(plan).lower())

    def test_privacy_modes_graph_bounds_summary_and_dashboard_escape(self):
        private = "/home/private/client/raw.pdf"
        page = PageAnalysisResult(page_number=1, metadata={"image_recoverability": {
            "status": "multi_pipeline_support", "raw_ocr_text": "RAW SECRET", "private_path": private,
            "candidate_groups": {"groups": [{"group_id": "safe", "family_count": 2, "state": "cross_family_support"}]},
        }})
        document, policy = build(page)
        document.metadata["investigation_plan"] = generate_investigation_plan(document, mode_policy=policy)
        presentation = document_presentation(document)
        serialized = json.dumps(presentation)
        self.assertNotIn("RAW SECRET", serialized)
        self.assertNotIn(private, serialized)
        for value in presentation["investigation_plan"]["items"]:
            self.assertEqual(value["supporting_evidence_node_ids"], [])
            self.assertNotIn("priority_metrics", value)
        self.assertLessEqual(presentation["investigation_plan"]["item_count"], MAX_INVESTIGATION_ITEMS)

        forensic, forensic_policy = build(page, forensic=True)
        forensic.metadata["investigation_plan"] = generate_investigation_plan(forensic, mode_policy=forensic_policy)
        safe = document_presentation(forensic)["investigation_plan"]
        self.assertTrue(any(value["supporting_confidence_ids"] for value in safe["items"]))
        self.assertTrue(all(not reference.startswith("/") for value in safe["items"] for reference in value["supporting_evidence_node_ids"]))
        forensic.metadata["evidence_graph"] = build_evidence_graph(forensic, mode_policy=forensic_policy)
        graph = forensic.metadata["evidence_graph"]
        self.assertTrue(any(node["category"] == "investigation_item" for node in graph["nodes"]))
        self.assertLessEqual(len([node for node in graph["nodes"] if node["category"] == "investigation_item"]), MAX_INVESTIGATION_ITEMS)
        self.assertTrue(any(edge["source"].startswith("investigation:") for edge in graph["edges"]))

        self.assertIn("function renderInvestigationPlan", DASHBOARD_HTML)
        function = DASHBOARD_HTML.split("function renderInvestigationPlan", 1)[1].split("function renderFindings", 1)[0]
        for field in ("total_items", "counts_by_priority", "top_pages", "estimated_review_workload_minutes", "rank", "title", "priority_level", "priority_score", "category", "review_target_type", "pages", "reason_for_priority", "confidence", "correlations", "recommended_review_action", "limitations", "completion"):
            self.assertIn("escapeHtml", function, field)


if __name__ == "__main__":
    unittest.main()
