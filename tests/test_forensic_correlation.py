from __future__ import annotations

import json
import unittest

from forensic_suite.core.document_results import DocumentAnalysisResult, PageAnalysisResult
from forensic_suite.core.evidence_graph import build_evidence_graph
from forensic_suite.core.forensic_correlation import (
    MAX_CORRELATIONS_PER_DOCUMENT,
    MAX_CORRELATIONS_PER_PAGE,
    generate_forensic_correlations,
)
from forensic_suite.core.forensic_explanations import generate_forensic_explanations
from forensic_suite.core.forensic_mode import forensic_mode_policy
from forensic_suite.core.result_presentation import document_presentation
from forensic_suite.server.dashboard import DASHBOARD_HTML


def make_document(*pages: PageAnalysisResult, metadata=None, expected_pages=None, forensic=False):
    item = DocumentAnalysisResult.build(
        source_name="safe.pdf", pages=pages,
        expected_pages=expected_pages or len(pages), metadata=metadata or {},
    )
    policy = forensic_mode_policy(forensic_mode=forensic)
    item.metadata["forensic_explanations"] = generate_forensic_explanations(item, mode_policy=policy)
    return item, policy


def pdf_page(number: int) -> PageAnalysisResult:
    return PageAnalysisResult(page_number=number, metadata={
        "pdf_structure": {"text_overlay_overlap_count": 1, "overlay_candidate_count": 1},
        "pdf_recoverability": {"status": "recoverable_text_confirmed", "fragment_count": 1, "trace_count": 1},
        "pdf_structure_risk": {"level": "suspicious", "score": 60},
    })


class ForensicCorrelationTests(unittest.TestCase):
    def test_pdf_visual_correlation_is_deterministic_and_stable(self):
        item, policy = make_document(pdf_page(1), metadata={
            "pdf_recoverability": {"status": "recoverable_text_confirmed", "recoverable_pages": [1], "trace_count": 1, "fragment_count": 1},
            "pdf_structure_risk": {"level": "suspicious", "score": 60},
        }, forensic=True)
        first = generate_forensic_correlations(item, mode_policy=policy)
        second = generate_forensic_correlations(item, mode_policy=policy)
        self.assertEqual(first, second)
        visual = next(value for value in first["correlations"] if value["category"] == "visual_redaction_correlation")
        self.assertTrue(visual["id"].startswith("correlation:"))
        self.assertGreaterEqual(visual["independent_module_count"], 3)

    def test_rectangle_before_text_does_not_create_visual_correlation(self):
        item, policy = make_document(PageAnalysisResult(page_number=1, metadata={
            "pdf_structure": {"overlay_candidate_count": 1},
            "pdf_recoverability": {"status": "no_recoverable_content_detected"},
        }))
        categories = {value["category"] for value in generate_forensic_correlations(item, mode_policy=policy)["correlations"]}
        self.assertNotIn("visual_redaction_correlation", categories)

    def test_history_and_multi_page_correlations_are_cautious(self):
        item, policy = make_document(pdf_page(1), pdf_page(2), metadata={
            "pdf_recoverability": {"status": "recoverable_text_confirmed", "recoverable_pages": [1, 2], "trace_count": 2},
            "document_history": {"incremental_revision_count": 2, "timestamp_inconsistency_count": 1},
        }, forensic=True)
        values = {value["category"]: value for value in generate_forensic_correlations(item, mode_policy=policy)["correlations"]}
        self.assertIn("recoverability_history_correlation", values)
        self.assertEqual(values["recoverability_history_correlation"]["interpretation"], "The overlay and document-history signals may relate to different document revisions.")
        self.assertIn("cross_page_overlay_pattern", values)

    def test_duplicate_pipeline_nodes_do_not_inflate_independence(self):
        def correlated(group_count):
            groups = [{"group_id": f"same_{index}", "family_count": 2, "state": "cross_family_support"} for index in range(group_count)]
            page = PageAnalysisResult(page_number=1, metadata={"image_recoverability": {
                "status": "multi_pipeline_support", "candidate_groups": {"groups": groups},
            }})
            item, policy = make_document(page, forensic=True)
            return next(value for value in generate_forensic_correlations(item, mode_policy=policy)["correlations"] if value["category"] == "image_recoverability_consensus")
        one = correlated(1)
        duplicates = correlated(10)
        self.assertEqual(one["independence_score"], duplicates["independence_score"])
        self.assertEqual(one["independent_family_count"], duplicates["independent_family_count"])

    def test_cross_family_ocr_and_isolated_pipeline_states(self):
        strong_page = PageAnalysisResult(page_number=1, metadata={"image_recoverability": {
            "status": "multi_pipeline_support", "candidate_groups": {"groups": [{"group_id": "cross", "family_count": 3, "state": "cross_family_support"}]},
        }})
        weak_page = PageAnalysisResult(page_number=2, metadata={"image_recoverability": {
            "status": "weak_candidate", "candidate_groups": {"groups": [{"group_id": "isolated", "family_count": 1, "state": "isolated_candidate"}]},
        }})
        item, policy = make_document(strong_page, weak_page, forensic=True)
        values = [value for value in generate_forensic_correlations(item, mode_policy=policy)["correlations"] if value["category"] == "image_recoverability_consensus"]
        strong = next(value for value in values if value["related_pages"] == [1])
        weak = next(value for value in values if value["related_pages"] == [2])
        self.assertGreater(strong["score"], weak["score"])
        self.assertEqual(weak["state"], "isolated_signal")
        self.assertIn("not confirmed recovery", strong["interpretation"])

    def test_multiple_manipulation_families_outrank_one(self):
        weak = PageAnalysisResult(page_number=1, metadata={"image_manipulation": {
            "status": "weak_review_signal", "noise": {"state": "review_required"}, "review_signal_count": 1, "regions": [],
        }})
        strong = PageAnalysisResult(page_number=2, metadata={"image_manipulation": {
            "status": "multiple_inconsistency_signals", "noise": {"state": "review_required"},
            "sharpness": {"state": "review_required"}, "resampling": {"state": "review_required"},
            "review_signal_count": 3, "regions": [],
        }})
        item, policy = make_document(weak, strong, forensic=True)
        values = [value for value in generate_forensic_correlations(item, mode_policy=policy)["correlations"] if value["category"] == "image_manipulation_multi_signal"]
        self.assertGreater(values[0]["score"], values[1]["score"])
        self.assertIn("not proof of manipulation", values[0]["interpretation"])

    def test_shared_region_overlap_creates_review_priority_only(self):
        page = PageAnalysisResult(page_number=1, metadata={
            "image_recoverability": {"status": "possible_recovery", "candidate_groups": {"groups": []}, "regional_candidates": [{"region_id": "rec-1", "bbox": [10, 10, 40, 30]}]},
            "image_manipulation": {"status": "review_required", "noise": {"state": "review_required"}, "regions": [{"region_id": "man-1", "bbox": [20, 15, 30, 25]}], "region_count": 1},
        })
        item, policy = make_document(page, forensic=True)
        overlap = next(value for value in generate_forensic_correlations(item, mode_policy=policy)["correlations"] if value["category"] == "recoverability_manipulation_overlap")
        self.assertTrue(overlap["related_regions_or_objects"])
        self.assertIn("review-priority correlation only", overlap["interpretation"])

    def test_active_content_and_incomplete_scope_correlations(self):
        page = PageAnalysisResult(page_number=1, errors=("safe processing failure",), metadata={"image_manipulation": {"status": "unsupported"}})
        item, policy = make_document(page, metadata={"document_history": {
            "incremental_revision_count": 1, "embedded_file_count": 1, "document_javascript_action_count": 1,
        }}, expected_pages=2)
        categories = {value["category"] for value in generate_forensic_correlations(item, mode_policy=policy)["correlations"]}
        self.assertIn("active_content_history_correlation", categories)
        self.assertIn("incomplete_scope_correlation", categories)

    def test_graph_links_correlations_evidence_explanations_and_risk(self):
        item, policy = make_document(pdf_page(1), metadata={
            "pdf_recoverability": {"status": "recoverable_text_confirmed", "recoverable_pages": [1], "trace_count": 1},
            "pdf_structure_risk": {"level": "suspicious", "score": 60},
        }, forensic=True)
        item.metadata["forensic_correlations"] = generate_forensic_correlations(item, mode_policy=policy)
        graph = build_evidence_graph(item, mode_policy=policy)
        self.assertTrue(any(node["category"] == "correlation" for node in graph["nodes"]))
        self.assertTrue(any(edge["source"].startswith("correlation:") and edge["relation"] in {"supports", "correlates_with"} for edge in graph["edges"]))
        self.assertTrue(any(edge["source"] == "document:risk:pdf_structure" and edge["target"].startswith("correlation:") for edge in graph["edges"]))

    def test_privacy_modes_bounds_and_wording(self):
        private = "/home/private/client/secret.pdf"
        page = PageAnalysisResult(page_number=1, metadata={"image_recoverability": {
            "status": "multi_pipeline_support", "raw_ocr_text": "RAW SECRET", "private_path": private,
            "candidate_groups": {"groups": [{"group_id": "safe", "family_count": 2, "state": "cross_family_support"}]},
        }})
        item, policy = make_document(page)
        item.metadata["forensic_correlations"] = generate_forensic_correlations(item, mode_policy=policy)
        presentation = document_presentation(item)
        serialized = json.dumps(presentation)
        self.assertNotIn("RAW SECRET", serialized)
        self.assertNotIn(private, serialized)
        for value in presentation["forensic_correlations"]["correlations"]:
            self.assertEqual(value["supporting_evidence_node_ids"], [])
            combined = " ".join(map(str, value.values())).lower()
            for forbidden in ("confirmed manipulation", "confirmed intent", "guaranteed recovery", "legally proven"):
                self.assertNotIn(forbidden, combined)
        self.assertLessEqual(item.metadata["forensic_correlations"]["count"], MAX_CORRELATIONS_PER_DOCUMENT)
        page_counts = {}
        for value in item.metadata["forensic_correlations"]["correlations"]:
            for number in value["related_pages"]:
                page_counts[number] = page_counts.get(number, 0) + 1
        self.assertTrue(all(count <= MAX_CORRELATIONS_PER_PAGE for count in page_counts.values()))

    def test_forensic_mode_adds_only_safe_ids_and_dashboard_escapes(self):
        item, policy = make_document(pdf_page(1), metadata={"pdf_recoverability": {"status": "recoverable_text_confirmed", "recoverable_pages": [1], "trace_count": 1}}, forensic=True)
        item.metadata["forensic_correlations"] = generate_forensic_correlations(item, mode_policy=policy)
        value = document_presentation(item)["forensic_correlations"]["correlations"][0]
        self.assertTrue(value["supporting_evidence_node_ids"])
        self.assertTrue(all(not reference.startswith("/") for reference in value["supporting_evidence_node_ids"]))
        self.assertIn("function renderForensicCorrelations", DASHBOARD_HTML)
        function = DASHBOARD_HTML.split("function renderForensicCorrelations", 1)[1].split("function renderFindings", 1)[0]
        for field in ("category", "state", "score", "confidence", "independent_family_count", "independent_module_count", "pages", "observed", "interpretation", "alternatives", "limitations", "recommended_review_action"):
            self.assertIn("escapeHtml", function, field)


if __name__ == "__main__":
    unittest.main()
