from __future__ import annotations

import json
import unittest

from forensic_suite.core.document_aggregation import (
    build_document_results,
)
from forensic_suite.core.forensic_mode import forensic_mode_policy
from forensic_suite.core.pipeline_competition import (
    STATE_CROSS_FAMILY,
    STATE_ISOLATED,
    STATE_STRONG_REVIEW,
    group_pipeline_candidates,
    normalize_candidate_text,
    should_group,
)
from forensic_suite.core.result_presentation import (
    document_presentation,
)
from forensic_suite.reports import html_report
from forensic_suite.server.dashboard import DASHBOARD_HTML
from tests.test_image_recoverability import (
    RAW_CANDIDATE_TEXT,
    PRIVATE_PATH,
    _metrics,
    _record,
)


def pipeline(
    pipeline_id: str,
    family: str,
    text: str,
    confidence: float,
) -> dict:
    metrics = _metrics(text, confidence)
    return {
        "pipeline_id": pipeline_id,
        "transformation_family": family,
        "status": "success",
        "text": text,
        "text_length": metrics["text_length"],
        "word_count": metrics["word_count"],
        "mean_confidence": metrics["mean_confidence"],
        "high_confidence_token_count": (
            metrics["high_confidence_token_count"]
        ),
        "text_sha256": metrics["text_sha256"],
        "masked_preview": metrics["masked_preview"],
    }


def recoverability_with_groups(pipelines: list[dict]) -> dict:
    competition = group_pipeline_candidates(
        pipelines,
        baseline_pipeline_ids=[
            "ir_00_original_gray",
            "ir_01_original_luminance",
        ],
    )
    return {
        "schema": "image_recoverability_page_v1",
        "status": "multi_pipeline_support",
        "width": 320,
        "height": 120,
        "pixel_count": 38400,
        "pipeline_count": 28,
        "baseline_pipeline_ids": [
            "ir_00_original_gray",
            "ir_01_original_luminance",
        ],
        "best_pipeline_id": "ir_02_contrast_stretch",
        "best_score": (
            competition["groups"][0]["ranking_score"]
            if competition["groups"]
            else 0
        ),
        "candidate_count": len(pipelines),
        "candidates": [
            {
                "pipeline_id": item["pipeline_id"],
                "group_id": competition["best_group_id"],
                "status": "multi_pipeline_support",
                "score": 10.0,
                "text_sha256": item["text_sha256"],
                "masked_preview": item["masked_preview"],
                "text_length": item["text_length"],
                "word_count": item["word_count"],
                "mean_confidence": item["mean_confidence"],
                "high_confidence_token_count": (
                    item["high_confidence_token_count"]
                ),
                "confidence_improvement": 80.0,
                "high_confidence_token_improvement": 2,
                "consistent_pipeline_count": len(pipelines),
                "reason_codes": [
                    "multi_pipeline_text_consistency"
                ],
            }
            for item in pipelines
        ],
        "candidate_groups": competition,
        "pipelines": [
            {
                key: value
                for key, value in item.items()
                if key != "text"
            }
            for item in pipelines
        ],
        "reason": (
            "Pipeline competition candidates require review; "
            "OCR consensus is not confirmed recovery."
        ),
        "notice": (
            "Image recoverability uses deterministic classical image "
            "enhancements and objective OCR comparison. OCR candidates "
            "require human validation and are not confirmed recovery."
        ),
    }


class PipelineCompetitionTests(unittest.TestCase):
    def test_normalization_is_conservative_and_deterministic(self):
        self.assertEqual(
            normalize_candidate_text("  Secret,\nCODE-123!! "),
            "secret code-123",
        )
        self.assertTrue(
            should_group(
                "Secret code 123 appears here",
                "secret code 123 appears here.",
            )
        )
        self.assertFalse(
            should_group("AB", "CD")
        )
        self.assertFalse(
            should_group("invoice total due", "patient name hidden")
        )

    def test_identical_candidates_group_with_stable_ids(self):
        payload = group_pipeline_candidates(
            [
                pipeline(
                    "ir_02_contrast_stretch",
                    "contrast",
                    RAW_CANDIDATE_TEXT,
                    88.0,
                ),
                pipeline(
                    "ir_04_clahe",
                    "contrast",
                    RAW_CANDIDATE_TEXT,
                    84.0,
                ),
            ],
            baseline_pipeline_ids=[],
        )
        second = group_pipeline_candidates(
            [
                pipeline(
                    "ir_04_clahe",
                    "contrast",
                    RAW_CANDIDATE_TEXT,
                    84.0,
                ),
                pipeline(
                    "ir_02_contrast_stretch",
                    "contrast",
                    RAW_CANDIDATE_TEXT,
                    88.0,
                ),
            ],
            baseline_pipeline_ids=[],
        )

        self.assertEqual(payload, second)
        self.assertEqual(payload["group_count"], 1)
        self.assertTrue(
            payload["groups"][0]["group_id"].startswith("pcg_")
        )
        self.assertEqual(payload["groups"][0]["pipeline_count"], 2)

    def test_cross_family_support_ranks_higher_than_same_family(self):
        payload = group_pipeline_candidates(
            [
                pipeline(
                    "ir_02_contrast_stretch",
                    "contrast",
                    "STABLE TOKEN SEQUENCE",
                    86.0,
                ),
                pipeline(
                    "ir_10_red_channel",
                    "color_channel",
                    "stable token sequence",
                    83.0,
                ),
                pipeline(
                    "ir_04_clahe",
                    "contrast",
                    "OTHER TOKEN SEQUENCE",
                    90.0,
                ),
                pipeline(
                    "ir_03_hist_equalization",
                    "contrast",
                    "OTHER TOKEN SEQUENCE",
                    89.0,
                ),
            ],
            baseline_pipeline_ids=[],
        )

        first = payload["groups"][0]
        self.assertIn(
            first["state"],
            {STATE_CROSS_FAMILY, STATE_STRONG_REVIEW},
        )
        self.assertGreaterEqual(
            first["transformation_family_count"],
            2,
        )

    def test_isolated_and_short_noisy_strings_are_penalized(self):
        isolated = group_pipeline_candidates(
            [
                pipeline(
                    "ir_04_clahe",
                    "contrast",
                    "X!",
                    91.0,
                )
            ],
            baseline_pipeline_ids=[],
        )

        group = isolated["groups"][0]
        self.assertEqual(group["state"], STATE_ISOLATED)
        self.assertIn(
            "very_short_isolated_text",
            group["penalty_reasons"],
        )
        self.assertLess(group["ranking_score"], 10)

    def test_negative_control_does_not_produce_strong_candidate(self):
        payload = group_pipeline_candidates(
            [
                pipeline(
                    "ir_04_clahe",
                    "contrast",
                    "",
                    0.0,
                )
            ],
            baseline_pipeline_ids=[],
        )

        self.assertEqual(payload["group_count"], 0)
        self.assertNotEqual(payload["best_state"], STATE_STRONG_REVIEW)

    def test_standard_payloads_do_not_leak_raw_text(self):
        recoverability = recoverability_with_groups(
            [
                pipeline(
                    "ir_02_contrast_stretch",
                    "contrast",
                    RAW_CANDIDATE_TEXT,
                    88.0,
                ),
                pipeline(
                    "ir_10_red_channel",
                    "color_channel",
                    RAW_CANDIDATE_TEXT,
                    84.0,
                ),
            ]
        )
        document = build_document_results(
            job_records=[_record(recoverability)],
            manifest_records=[_record(recoverability)],
            mode_policy=forensic_mode_policy(),
        )[0]
        presentation = document_presentation(document)
        serialized = json.dumps(
            presentation,
            ensure_ascii=False,
            sort_keys=True,
        )

        self.assertNotIn(RAW_CANDIDATE_TEXT, serialized)
        self.assertNotIn(PRIVATE_PATH, serialized)
        self.assertIn("candidate_groups", serialized)
        self.assertIn("pcg_", serialized)

    def test_evidence_graph_contains_group_nodes_and_support_edges(self):
        recoverability = recoverability_with_groups(
            [
                pipeline(
                    "ir_02_contrast_stretch",
                    "contrast",
                    "GRAPH GROUP CANDIDATE",
                    88.0,
                ),
                pipeline(
                    "ir_10_red_channel",
                    "color_channel",
                    "graph group candidate",
                    84.0,
                ),
            ]
        )
        document = build_document_results(
            job_records=[_record(recoverability)],
            manifest_records=[_record(recoverability)],
            mode_policy=forensic_mode_policy(forensic_mode=True),
        )[0]
        graph = document.metadata["evidence_graph"]

        self.assertIn(
            "pipeline_competition_group",
            graph["category_counts"],
        )
        self.assertLessEqual(
            graph["node_count"],
            graph["limits"]["max_nodes"],
        )
        self.assertLessEqual(
            graph["edge_count"],
            graph["limits"]["max_edges"],
        )
        self.assertTrue(
            any(
                edge["reason_code"]
                == "candidate_group_supports_image_recoverability"
                for edge in graph["edges"]
            )
        )

    def test_report_and_dashboard_values_are_escaped(self):
        recoverability = recoverability_with_groups(
            [
                pipeline(
                    "ir_02_contrast_stretch",
                    "contrast",
                    "<script>RAW</script>",
                    88.0,
                ),
                pipeline(
                    "ir_10_red_channel",
                    "color_channel",
                    "<script>RAW</script>",
                    84.0,
                ),
            ]
        )
        document = build_document_results(
            job_records=[_record(recoverability)],
            manifest_records=[_record(recoverability)],
            mode_policy=forensic_mode_policy(),
        )[0]
        presentation = document_presentation(document)
        rendered = html_report.make_report(
            [
                {
                    "name": "<script>doc</script>",
                    "filters": [],
                    "ocr": [],
                    "regions": [],
                }
            ]
        )
        serialized = json.dumps(
            presentation,
            ensure_ascii=False,
            sort_keys=True,
        )

        self.assertNotIn("<script>RAW</script>", serialized)
        self.assertIn("escapeHtml", DASHBOARD_HTML)
        self.assertTrue(rendered.name.endswith(".html"))

    def test_wording_avoids_unsupported_certainty(self):
        payload = group_pipeline_candidates(
            [
                pipeline(
                    "ir_02_contrast_stretch",
                    "contrast",
                    "CONSENSUS CANDIDATE",
                    88.0,
                ),
                pipeline(
                    "ir_10_red_channel",
                    "color_channel",
                    "consensus candidate",
                    84.0,
                ),
            ],
            baseline_pipeline_ids=[],
        )
        text = json.dumps(payload, sort_keys=True).casefold()

        self.assertIn("not confirmed recovery", text)
        self.assertNotIn("guaranteed", text)
        self.assertNotIn("confirmed_recovery", text)


if __name__ == "__main__":
    unittest.main()
