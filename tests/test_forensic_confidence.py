from __future__ import annotations

import json
import unittest

from forensic_suite.core.document_results import DocumentAnalysisResult, PageAnalysisResult
from forensic_suite.core.evidence_graph import build_evidence_graph
from forensic_suite.core.forensic_confidence import (
    CONFIDENCE_DOMAINS,
    MAX_CONFIDENCE_SECTIONS,
    generate_forensic_confidence,
)
from forensic_suite.core.forensic_correlation import generate_forensic_correlations
from forensic_suite.core.forensic_explanations import generate_forensic_explanations
from forensic_suite.core.forensic_mode import forensic_mode_policy
from forensic_suite.core.result_presentation import document_presentation
from forensic_suite.server.dashboard import DASHBOARD_HTML


def build(*pages: PageAnalysisResult, metadata=None, expected_pages=None, forensic=False):
    document = DocumentAnalysisResult.build(
        source_name="safe.pdf", pages=pages,
        expected_pages=expected_pages or len(pages), metadata=metadata or {},
    )
    policy = forensic_mode_policy(forensic_mode=forensic)
    document.metadata["forensic_explanations"] = generate_forensic_explanations(document, mode_policy=policy)
    document.metadata["forensic_correlations"] = generate_forensic_correlations(document, mode_policy=policy)
    return document, policy


def pdf_page(number=1):
    return PageAnalysisResult(page_number=number, metadata={
        "pdf_structure": {"text_overlay_overlap_count": 1, "overlay_candidate_count": 1},
        "pdf_recoverability": {"status": "recoverable_text_confirmed", "trace_count": 1, "fragment_count": 1},
        "pdf_structure_risk": {"level": "suspicious", "score": 60},
    })


def section(payload, domain):
    return next(item for item in payload["sections"] if item["domain"] == domain)


class ForensicConfidenceTests(unittest.TestCase):
    def test_output_is_deterministic_multidimensional_and_ids_stable(self):
        document, policy = build(pdf_page(), metadata={
            "pdf_recoverability": {"status": "recoverable_text_confirmed", "recoverable_pages": [1], "trace_count": 1},
            "pdf_structure_risk": {"level": "suspicious", "score": 60},
        }, forensic=True)
        first = generate_forensic_confidence(document, mode_policy=policy)
        second = generate_forensic_confidence(document, mode_policy=policy)
        self.assertEqual(first, second)
        self.assertEqual(tuple(item["domain"] for item in first["sections"]), CONFIDENCE_DOMAINS)
        self.assertEqual(first["section_count"], MAX_CONFIDENCE_SECTIONS)
        for item in first["sections"]:
            self.assertTrue(item["id"].startswith("confidence:"))
            for key in ("evidence_strength", "evidence_independence", "traceability", "reproducibility", "analysis_coverage", "data_quality", "uncertainty", "contradiction_alternative_penalty", "unsupported_scope_penalty"):
                self.assertIn(key, item)
                self.assertGreaterEqual(item[key], 0)
                self.assertLessEqual(item[key], 100)

    def test_duplicate_correlations_do_not_inflate_confidence(self):
        document, policy = build(pdf_page(), metadata={"pdf_recoverability": {"status": "recoverable_text_confirmed", "recoverable_pages": [1], "trace_count": 1}}, forensic=True)
        baseline = generate_forensic_confidence(document, mode_policy=policy)
        original = list(document.metadata["forensic_correlations"]["correlations"])
        document.metadata["forensic_correlations"]["correlations"] = original * 10
        duplicated = generate_forensic_confidence(document, mode_policy=policy)
        self.assertEqual(section(baseline, "pdf_recoverability_confidence")["score"], section(duplicated, "pdf_recoverability_confidence")["score"])
        self.assertEqual(section(baseline, "pdf_recoverability_confidence")["evidence_independence"], section(duplicated, "pdf_recoverability_confidence")["evidence_independence"])

    def test_independent_domain_support_raises_overall_conservatively(self):
        pdf_only, policy = build(pdf_page(), metadata={"pdf_recoverability": {"status": "recoverable_text_confirmed", "recoverable_pages": [1], "trace_count": 1}}, forensic=True)
        base = generate_forensic_confidence(pdf_only, mode_policy=policy)["overall"]["score"]
        combined_page = pdf_page()
        combined_page.metadata["image_manipulation"] = {
            "status": "multiple_inconsistency_signals", "region_count": 2,
            "regions": [{"region_id": "r1", "bbox": [1, 1, 10, 10]}, {"region_id": "r2", "bbox": [20, 20, 10, 10]}],
            "noise": {"state": "review_required"}, "sharpness": {"state": "review_required"}, "resampling": {"state": "review_required"},
        }
        combined, policy = build(combined_page, metadata={"pdf_recoverability": {"status": "recoverable_text_confirmed", "recoverable_pages": [1], "trace_count": 1}}, forensic=True)
        result = generate_forensic_confidence(combined, mode_policy=policy)
        self.assertGreaterEqual(result["overall"]["score"], base)
        self.assertLessEqual(result["overall"]["score"], 100)

    def test_domain_separation_recoverability_does_not_imply_manipulation(self):
        document, policy = build(pdf_page(), metadata={"pdf_recoverability": {"status": "recoverable_text_confirmed", "recoverable_pages": [1], "trace_count": 1}}, forensic=True)
        result = generate_forensic_confidence(document, mode_policy=policy)
        recovery = section(result, "pdf_recoverability_confidence")
        manipulation = section(result, "image_manipulation_review_confidence")
        self.assertGreater(recovery["score"], manipulation["score"])
        self.assertEqual(manipulation["level"], "insufficient_evidence")

    def test_domain_separation_manipulation_does_not_imply_recovery(self):
        page = PageAnalysisResult(page_number=1, metadata={"image_manipulation": {
            "status": "multiple_inconsistency_signals", "region_count": 2,
            "regions": [{"region_id": "r1", "bbox": [1, 1, 10, 10]}],
            "ela": {"state": "review_required"}, "noise": {"state": "review_required"}, "sharpness": {"state": "review_required"},
        }})
        document, policy = build(page, forensic=True)
        result = generate_forensic_confidence(document, mode_policy=policy)
        self.assertGreater(section(result, "image_manipulation_review_confidence")["score"], 0)
        self.assertEqual(section(result, "pdf_recoverability_confidence")["level"], "insufficient_evidence")

    def test_incomplete_and_unsupported_scope_lower_confidence(self):
        complete, policy = build(pdf_page(), metadata={"pdf_recoverability": {"status": "recoverable_text_confirmed", "recoverable_pages": [1], "trace_count": 1}}, forensic=True)
        complete_score = generate_forensic_confidence(complete, mode_policy=policy)["overall"]["score"]
        base_page = pdf_page()
        incomplete_metadata = dict(base_page.metadata)
        incomplete_metadata["image_manipulation"] = {"status": "unsupported"}
        incomplete_page = PageAnalysisResult(
            page_number=1,
            errors=("safe error",),
            metadata=incomplete_metadata,
        )
        incomplete, policy = build(incomplete_page, metadata={
            "pdf_recoverability": {"status": "recoverable_text_confirmed", "recoverable_pages": [1], "trace_count": 1},
            "pdf_structure_document_summary": {"coverage_complete": False},
        }, expected_pages=2, forensic=True)
        result = generate_forensic_confidence(incomplete, mode_policy=policy)
        self.assertLess(result["overall"]["score"], complete_score)
        self.assertLess(result["overall"]["analysis_coverage"], 100)
        self.assertGreater(result["overall"]["unsupported_scope_penalty"], 0)

    def test_contradictory_ocr_and_ela_context_reduce_confidence(self):
        supported = PageAnalysisResult(page_number=1, metadata={"image_recoverability": {
            "status": "multi_pipeline_support", "regional_candidates": [{"region_id": "r", "bbox": [1, 1, 5, 5]}],
            "candidate_groups": {"groups": [{"group_id": "g", "family_count": 3, "state": "cross_family_support"}]},
            "candidates": [{"mean_confidence": 70, "confidence_improvement": 12}],
        }})
        contradicted = PageAnalysisResult(page_number=1, metadata={"image_recoverability": {
            "status": "multi_pipeline_support", "candidate_groups": {"groups": [{"group_id": "g", "family_count": 3, "state": "cross_family_support"}]},
            "candidates": [{"mean_confidence": 40, "confidence_improvement": -5}],
        }})
        first, policy = build(supported, forensic=True)
        second, policy2 = build(contradicted, forensic=True)
        good = section(generate_forensic_confidence(first, mode_policy=policy), "image_recoverability_confidence")
        weak = section(generate_forensic_confidence(second, mode_policy=policy2), "image_recoverability_confidence")
        self.assertGreater(good["score"], weak["score"])
        self.assertGreater(weak["contradiction_alternative_penalty"], good["contradiction_alternative_penalty"])

        ela_page = PageAnalysisResult(page_number=1, metadata={"image_manipulation": {
            "status": "review_required", "ela": {"state": "review_required"},
            "noise": {"state": "no_significant_signal"}, "sharpness": {"state": "no_significant_signal"},
        }})
        ela_doc, ela_policy = build(ela_page, forensic=True)
        ela = section(generate_forensic_confidence(ela_doc, mode_policy=ela_policy), "image_manipulation_review_confidence")
        self.assertIn("ela_signal_without_noise_or_sharpness_support", ela["negative_factors"])

    def test_rectangle_before_text_is_not_high_recoverability(self):
        page = PageAnalysisResult(page_number=1, metadata={
            "pdf_structure": {"overlay_candidate_count": 1},
            "pdf_recoverability": {"status": "no_recoverable_content_detected"},
        })
        document, policy = build(page, forensic=True)
        recovery = section(generate_forensic_confidence(document, mode_policy=policy), "pdf_recoverability_confidence")
        self.assertLess(recovery["score"], 40)
        self.assertNotEqual(recovery["level"], "high_review_priority")

    def test_cross_family_ocr_exceeds_isolated_ocr(self):
        def image(families, state, status):
            page = PageAnalysisResult(page_number=1, metadata={"image_recoverability": {
                "status": status, "candidate_groups": {"groups": [{"group_id": "g", "family_count": families, "state": state}]},
                "candidates": [{"mean_confidence": 60, "confidence_improvement": 5}],
            }})
            doc, policy = build(page, forensic=True)
            return section(generate_forensic_confidence(doc, mode_policy=policy), "image_recoverability_confidence")
        cross = image(3, "cross_family_support", "multi_pipeline_support")
        isolated = image(1, "isolated_candidate", "weak_candidate")
        self.assertGreater(cross["score"], isolated["score"])
        self.assertIn(isolated["level"], {"insufficient_evidence", "low", "moderate"})

    def test_history_and_manipulation_wording_remains_cautious(self):
        page = PageAnalysisResult(page_number=1, metadata={"image_manipulation": {
            "status": "multiple_inconsistency_signals", "noise": {"state": "review_required"}, "sharpness": {"state": "review_required"},
        }})
        document, policy = build(page, metadata={"document_history": {
            "incremental_revision_count": 1, "timestamp_inconsistency_count": 1,
        }}, forensic=True)
        result = generate_forensic_confidence(document, mode_policy=policy)
        history = section(result, "document_history_confidence")
        manipulation = section(result, "image_manipulation_review_confidence")
        self.assertGreater(manipulation["score"], 0)
        combined = json.dumps([history, manipulation]).lower()
        for forbidden in ("confirmed manipulation", "guaranteed recovery", "legally established", "proven intent"):
            self.assertNotIn(forbidden, combined)
        self.assertIn("does not establish truth, cause, actor, or intent", combined)

    def test_privacy_modes_graph_bounds_and_dashboard_escaping(self):
        private = "/home/private/client/raw.pdf"
        page = PageAnalysisResult(page_number=1, metadata={"image_recoverability": {
            "status": "multi_pipeline_support", "raw_ocr_text": "RAW SECRET", "private_path": private,
            "candidate_groups": {"groups": [{"group_id": "safe", "family_count": 2, "state": "cross_family_support"}]},
        }})
        document, policy = build(page)
        document.metadata["forensic_confidence"] = generate_forensic_confidence(document, mode_policy=policy)
        presentation = document_presentation(document)
        serialized = json.dumps(presentation)
        self.assertNotIn("RAW SECRET", serialized)
        self.assertNotIn(private, serialized)
        for item in presentation["forensic_confidence"]["sections"]:
            self.assertEqual(item["supporting_correlation_ids"], [])
            self.assertNotIn("diagnostic_metrics", item)

        forensic, forensic_policy = build(page, forensic=True)
        forensic.metadata["forensic_confidence"] = generate_forensic_confidence(forensic, mode_policy=forensic_policy)
        forensic_value = document_presentation(forensic)["forensic_confidence"]
        self.assertTrue(any(item["supporting_correlation_ids"] for item in forensic_value["sections"]))
        self.assertTrue(all(not reference.startswith("/") for item in forensic_value["sections"] for reference in item["supporting_correlation_ids"]))
        forensic.metadata["evidence_graph"] = build_evidence_graph(forensic, mode_policy=forensic_policy)
        graph = forensic.metadata["evidence_graph"]
        self.assertTrue(any(node["category"] == "confidence" for node in graph["nodes"]))
        self.assertLessEqual(len([node for node in graph["nodes"] if node["category"] == "confidence"]), MAX_CONFIDENCE_SECTIONS)
        self.assertTrue(any(edge["source"].startswith("confidence:") for edge in graph["edges"]))

        self.assertIn("function renderForensicConfidence", DASHBOARD_HTML)
        function = DASHBOARD_HTML.split("function renderForensicConfidence", 1)[1].split("function renderFindings", 1)[0]
        for field in ("domain", "score", "level", "evidence_strength", "evidence_independence", "traceability", "reproducibility", "analysis_coverage", "data_quality", "uncertainty", "positive", "negative", "limitations", "coverage_summary", "correlations", "explanations"):
            self.assertIn("escapeHtml", function, field)


if __name__ == "__main__":
    unittest.main()
