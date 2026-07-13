from __future__ import annotations

import json
import unittest

import cv2
import numpy as np

from forensic_suite.core.document_aggregation import (
    build_document_results,
)
from forensic_suite.core.forensic_mode import forensic_mode_policy
from forensic_suite.core.image_recoverability import (
    STATUS_MULTI_PIPELINE_SUPPORT,
    STATUS_NO_IMPROVEMENT,
    STATUS_POSSIBLE_RECOVERY,
    STATUS_WEAK_CANDIDATE,
    masked_preview,
    normalize_ocr_text,
    ocr_tokens,
    text_sha256,
)
from forensic_suite.core.result_presentation import (
    document_presentation,
)
from forensic_suite.engines.image_recoverability import (
    MAX_RECOVERABILITY_REGIONS,
    MAX_REGION_PIPELINES,
    PIPELINES,
    PRESET_PIPELINE_LIMITS,
    analyze_image_recoverability,
    pipeline_ids,
    select_adaptive_pipelines,
)


RAW_CANDIDATE_TEXT = "RAW_IMAGE_RECOVERABILITY_TEXT_MUST_NOT_LEAK"
RAW_PIXEL_SENTINEL = "RAW_PIXELS_MUST_NOT_LEAK"
PRIVATE_PATH = "/private/case/image-recovery.png"


def _text_image(
    *,
    background: int = 130,
    text_value: int = 122,
    color=(122, 122, 122),
) -> np.ndarray:
    image = np.full((140, 420, 3), background, dtype=np.uint8)
    cv2.putText(
        image,
        "RECOVER",
        (24, 84),
        cv2.FONT_HERSHEY_SIMPLEX,
        1.8,
        color,
        3,
        cv2.LINE_AA,
    )
    if text_value != color[0]:
        cv2.putText(
            image,
            "RECOVER",
            (24, 84),
            cv2.FONT_HERSHEY_SIMPLEX,
            1.8,
            (text_value, text_value, text_value),
            1,
            cv2.LINE_AA,
        )
    return image


def low_contrast_text_image() -> np.ndarray:
    return _text_image(
        background=130,
        color=(124, 124, 124),
    )


def red_channel_text_image() -> np.ndarray:
    image = np.full((140, 420, 3), 180, dtype=np.uint8)
    cv2.putText(
        image,
        "REDONLY",
        (22, 84),
        cv2.FONT_HERSHEY_SIMPLEX,
        1.7,
        (180, 180, 20),
        3,
        cv2.LINE_AA,
    )
    return image


def uneven_background_text_image() -> np.ndarray:
    gradient = np.tile(
        np.linspace(90, 170, 420, dtype=np.uint8),
        (140, 1),
    )
    image = cv2.merge([gradient, gradient, gradient])
    cv2.putText(
        image,
        "UNEVEN",
        (24, 84),
        cv2.FONT_HERSHEY_SIMPLEX,
        1.8,
        (40, 40, 40),
        3,
        cv2.LINE_AA,
    )
    return image


def light_on_dark_text_image() -> np.ndarray:
    image = np.full((140, 420, 3), 25, dtype=np.uint8)
    cv2.putText(
        image,
        "LIGHT",
        (24, 84),
        cv2.FONT_HERSHEY_SIMPLEX,
        1.8,
        (220, 220, 220),
        3,
        cv2.LINE_AA,
    )
    return image


def blurred_text_image() -> np.ndarray:
    return cv2.GaussianBlur(
        low_contrast_text_image(),
        (9, 9),
        0,
    )


def noisy_text_image() -> np.ndarray:
    image = low_contrast_text_image()
    rng = np.random.default_rng(20210)
    noise = rng.normal(0, 8, image.shape).astype(np.int16)
    return np.clip(
        image.astype(np.int16) + noise,
        0,
        255,
    ).astype(np.uint8)


def solid_no_text_image() -> np.ndarray:
    return np.full((140, 420, 3), 128, dtype=np.uint8)


def _metrics(text: str, confidence: float) -> dict:
    tokens = ocr_tokens(text)
    return {
        "text": text,
        "text_length": len(text),
        "word_count": len(tokens),
        "mean_confidence": confidence,
        "high_confidence_token_count": (
            len(tokens)
            if confidence >= 70.0
            else 0
        ),
        "text_sha256": text_sha256(text),
        "masked_preview": masked_preview(text),
        "normalized_text": normalize_ocr_text(text),
        "tokens": tokens,
    }


class ScriptedOcr:
    def __init__(self, responses: dict[str, tuple[str, float]]) -> None:
        self.responses = responses
        self.index = 0

    def __call__(self, image, *, max_width, timeout):
        pipeline_id = pipeline_ids()[self.index]
        self.index += 1
        text, confidence = self.responses.get(
            pipeline_id,
            ("", 0.0),
        )
        return _metrics(text, confidence)


def _record(recoverability: dict) -> dict:
    return {
        "ordinal": 1,
        "item_key": "image-recoverability-key",
        "item_name": "synthetic-image",
        "source_path": PRIVATE_PATH,
        "page_number": 1,
        "status": "done",
        "attempts": 1,
        "error_text": None,
        "result_decode_error": None,
        "result": {
            "name": "synthetic-image",
            "shape": [140, 420, 3],
            "filters": ["00_original"],
            "paths": {
                "00_original": PRIVATE_PATH,
            },
            "ocr": [
                {
                    "filter": "00_original",
                    "psm": 6,
                    "score": 10,
                    "text": RAW_PIXEL_SENTINEL,
                }
            ],
            "best": {
                "filter": "00_original",
                "psm": 6,
                "score": 10,
                "text": RAW_PIXEL_SENTINEL,
            },
            "regions": [],
            "image_recoverability": recoverability,
        },
    }


class ImageRecoverabilityTests(unittest.TestCase):
    def test_adaptive_selection_is_deterministic_and_preset_bounded(self):
        image = low_contrast_text_image()
        first, metadata = select_adaptive_pipelines(image, preset="standard")
        second, repeated = select_adaptive_pipelines(image, preset="standard")
        self.assertEqual([item.pipeline_id for item in first], [item.pipeline_id for item in second])
        self.assertEqual(metadata, repeated)
        self.assertLessEqual(len(first), PRESET_PIPELINE_LIMITS["standard"])
        self.assertIn("ir_02_contrast_stretch", metadata["selected_pipeline_ids"])

    def test_all_preset_pipeline_limits_are_enforced(self):
        expected_limits = {
            "quick": 2,
            "standard": 8,
            "deep": 16,
            "expert": 28,
        }
        self.assertEqual(PRESET_PIPELINE_LIMITS, expected_limits)
        for preset, limit in expected_limits.items():
            selected, metadata = select_adaptive_pipelines(red_channel_text_image(), preset=preset)
            self.assertLessEqual(len(selected), limit)
            self.assertEqual(metadata["limit"], limit)

    def test_regional_execution_limits_are_fixed(self):
        self.assertEqual(MAX_RECOVERABILITY_REGIONS, 4)
        self.assertEqual(MAX_REGION_PIPELINES, 3)

    def test_ocr_timeout_records_only_a_safe_reason(self):
        def runner(_image, *, max_width, timeout):
            raise RuntimeError(
                "Tesseract timeout at /private/case/secret.png"
            )

        result = analyze_image_recoverability(
            low_contrast_text_image(),
            preset="standard",
            ocr_runner=runner,
        )

        self.assertTrue(result["pipelines"])
        self.assertTrue(
            all(
                item["error_reason"] == "ocr_timeout"
                for item in result["pipelines"]
            )
        )
        serialized = json.dumps(result, sort_keys=True)
        self.assertNotIn("/private/case", serialized)
        self.assertNotIn("secret.png", serialized)

    def test_regional_candidates_have_stable_safe_geometry(self):
        def runner(_image, *, max_width, timeout):
            return _metrics("REGIONAL REVIEW TOKEN", 82.0)
        first = analyze_image_recoverability(low_contrast_text_image(), preset="standard", ocr_runner=runner)
        second = analyze_image_recoverability(low_contrast_text_image(), preset="standard", ocr_runner=runner)
        self.assertEqual(first["regional_candidates"], second["regional_candidates"])
        self.assertLessEqual(
            len(first["regional_candidates"]),
            MAX_RECOVERABILITY_REGIONS,
        )
        for region in first["regional_candidates"]:
            self.assertTrue(region["region_id"].startswith("irr_"))
            self.assertEqual(len(region["bbox"]), 4)
            self.assertNotIn("REGIONAL REVIEW TOKEN", json.dumps(region))
    def test_pipeline_ordering_and_count_are_deterministic(self):
        ids = pipeline_ids()

        self.assertEqual(ids, pipeline_ids())
        self.assertEqual(ids[0], "ir_00_original_gray")
        self.assertEqual(ids[1], "ir_01_original_luminance")
        self.assertIn("ir_02_contrast_stretch", ids)
        self.assertIn("ir_10_red_channel", ids)
        self.assertLessEqual(len(ids), 30)
        self.assertEqual(len(ids), len(set(ids)))
        self.assertEqual(
            ids,
            [pipeline.pipeline_id for pipeline in PIPELINES],
        )

    def test_synthetic_fixture_builders_are_deterministic(self):
        fixtures = [
            low_contrast_text_image(),
            red_channel_text_image(),
            uneven_background_text_image(),
            light_on_dark_text_image(),
            blurred_text_image(),
            noisy_text_image(),
            solid_no_text_image(),
        ]

        self.assertEqual(len(fixtures), 7)
        self.assertTrue(
            all(
                fixture.shape == (140, 420, 3)
                for fixture in fixtures
            )
        )
        self.assertEqual(
            int(np.sum(noisy_text_image())),
            int(np.sum(noisy_text_image())),
        )

    def test_low_contrast_fixture_improves_under_contrast_pipeline(self):
        result = analyze_image_recoverability(
            low_contrast_text_image(),
            ocr_runner=ScriptedOcr(
                {
                    "ir_02_contrast_stretch": (
                        RAW_CANDIDATE_TEXT,
                        88.0,
                    ),
                }
            ),
        )

        self.assertIn(
            result["status"],
            {STATUS_POSSIBLE_RECOVERY, STATUS_WEAK_CANDIDATE},
        )
        self.assertEqual(
            result["best_pipeline_id"],
            "ir_02_contrast_stretch",
        )
        self.assertGreater(result["best_score"], 0)

    def test_channel_specific_fixture_improves_in_expected_channel(self):
        result = analyze_image_recoverability(
            red_channel_text_image(),
            ocr_runner=ScriptedOcr(
                {
                    "ir_10_red_channel": (
                        "RED CHANNEL CANDIDATE",
                        91.0,
                    ),
                    "ir_12_blue_channel": ("", 0.0),
                }
            ),
        )

        self.assertEqual(
            result["best_pipeline_id"],
            "ir_10_red_channel",
        )
        self.assertGreater(result["candidate_count"], 0)

    def test_solid_negative_control_has_no_confirmed_recovery(self):
        result = analyze_image_recoverability(
            solid_no_text_image(),
            ocr_runner=ScriptedOcr({}),
        )

        self.assertEqual(result["status"], STATUS_NO_IMPROVEMENT)
        self.assertEqual(result["candidate_count"], 0)
        serialized = json.dumps(result, sort_keys=True)
        self.assertNotIn("confirmed_recovery", serialized)

    def test_repeated_single_character_ocr_is_not_a_candidate(self):
        repeated = analyze_image_recoverability(
            low_contrast_text_image(),
            preset="expert",
            ocr_runner=ScriptedOcr(
                {"ir_04_clahe": ("0 O 0 O", 46.0)}
            ),
        )
        short_identifier = analyze_image_recoverability(
            low_contrast_text_image(),
            preset="expert",
            ocr_runner=ScriptedOcr(
                {"ir_04_clahe": ("A7", 76.0)}
            ),
        )

        self.assertEqual(repeated["status"], STATUS_NO_IMPROVEMENT)
        self.assertEqual(repeated["candidate_count"], 0)
        self.assertGreater(short_identifier["candidate_count"], 0)
        candidate = short_identifier["candidates"][0]
        self.assertEqual(candidate["meaningful_token_count"], 1)
        self.assertEqual(candidate["alphanumeric_ratio"], 1.0)

    def test_symbol_dominance_penalty_preserves_identifiers_and_unicode(self):
        controls = {
            "punctuation": ("!!! ???", 82.0),
            "repeated": ("O O O O", 82.0),
            "mixed": ("O O A7 B8", 82.0),
            "identifier": ("X9Q", 82.0),
            "unicode": ("文書 例7", 82.0),
        }
        results = {
            name: analyze_image_recoverability(
                low_contrast_text_image(),
                preset="expert",
                ocr_runner=ScriptedOcr({"ir_04_clahe": response}),
            )
            for name, response in controls.items()
        }

        self.assertEqual(results["punctuation"]["candidate_count"], 0)
        self.assertEqual(results["repeated"]["candidate_count"], 0)
        self.assertGreater(results["mixed"]["candidate_count"], 0)
        self.assertGreater(results["identifier"]["candidate_count"], 0)
        self.assertGreater(results["unicode"]["candidate_count"], 0)
        mixed = results["mixed"]["candidates"][0]
        self.assertGreater(mixed["repetition_penalty"], 0.0)
        self.assertGreater(mixed["character_transition_diversity"], 0.0)

    def test_ranking_is_deterministic(self):
        responses = {
            "ir_02_contrast_stretch": ("ALPHA CANDIDATE", 82.0),
            "ir_04_clahe": ("BETA CANDIDATE EXTRA", 78.0),
        }
        first = analyze_image_recoverability(
            low_contrast_text_image(),
            ocr_runner=ScriptedOcr(responses),
        )
        second = analyze_image_recoverability(
            low_contrast_text_image(),
            ocr_runner=ScriptedOcr(responses),
        )

        self.assertEqual(first["candidates"], second["candidates"])
        self.assertEqual(
            [candidate["pipeline_id"] for candidate in first["candidates"]],
            [
                candidate["pipeline_id"]
                for candidate in second["candidates"]
            ],
        )

    def test_isolated_ocr_result_is_not_confirmed_or_multi_pipeline(self):
        result = analyze_image_recoverability(
            low_contrast_text_image(),
            ocr_runner=ScriptedOcr(
                {
                    "ir_04_clahe": ("ISOLATED OCR TOKEN", 84.0),
                }
            ),
        )

        self.assertNotEqual(
            result["status"],
            STATUS_MULTI_PIPELINE_SUPPORT,
        )
        self.assertNotIn(
            "confirmed_recovery",
            json.dumps(result, sort_keys=True),
        )

    def test_multiple_consistent_pipelines_increase_support(self):
        result = analyze_image_recoverability(
            low_contrast_text_image(),
            ocr_runner=ScriptedOcr(
                {
                    "ir_02_contrast_stretch": (
                        "CONSISTENT OCR CANDIDATE",
                        86.0,
                    ),
                    "ir_03_hist_equalization": (
                        "CONSISTENT OCR CANDIDATE",
                        83.0,
                    ),
                }
            ),
        )

        self.assertEqual(
            result["status"],
            STATUS_MULTI_PIPELINE_SUPPORT,
        )
        self.assertGreaterEqual(
            result["candidates"][0]["consistent_pipeline_count"],
            2,
        )

    def test_standard_presentation_does_not_leak_raw_candidate_text(self):
        recoverability = analyze_image_recoverability(
            low_contrast_text_image(),
            ocr_runner=ScriptedOcr(
                {
                    "ir_02_contrast_stretch": (
                        RAW_CANDIDATE_TEXT,
                        88.0,
                    ),
                }
            ),
        )
        recoverability["export_path"] = PRIVATE_PATH
        recoverability["exported_images"] = [
            f"{PRIVATE_PATH}/enhanced.png"
        ]
        record = _record(recoverability)
        document = build_document_results(
            job_records=[record],
            manifest_records=[record],
            mode_policy=forensic_mode_policy(),
        )[0]
        presentation = document_presentation(document)
        serialized = json.dumps(
            presentation,
            ensure_ascii=False,
            sort_keys=True,
        )

        self.assertNotIn(RAW_CANDIDATE_TEXT, serialized)
        self.assertNotIn(RAW_PIXEL_SENTINEL, serialized)
        self.assertNotIn(PRIVATE_PATH, serialized)
        self.assertNotIn("raw_pixels", serialized)
        self.assertNotIn("raw_text", serialized)
        self.assertNotIn("export_path", serialized)
        self.assertNotIn("exported_images", serialized)
        self.assertIn("image_recoverability", serialized)

    def test_forensic_mode_adds_only_allowed_safe_detail(self):
        recoverability = analyze_image_recoverability(
            low_contrast_text_image(),
            ocr_runner=ScriptedOcr(
                {
                    "ir_02_contrast_stretch": (
                        RAW_CANDIDATE_TEXT,
                        88.0,
                    ),
                }
            ),
        )
        record = _record(recoverability)
        document = build_document_results(
            job_records=[record],
            manifest_records=[record],
            mode_policy=forensic_mode_policy(
                forensic_mode=True
            ),
        )[0]
        serialized = json.dumps(
            document_presentation(document),
            ensure_ascii=False,
            sort_keys=True,
        )

        self.assertIn("masked_preview", serialized)
        self.assertIn("text_sha256", serialized)
        self.assertNotIn(RAW_CANDIDATE_TEXT, serialized)
        self.assertNotIn(PRIVATE_PATH, serialized)

    def test_evidence_graph_includes_image_recoverability_nodes(self):
        recoverability = analyze_image_recoverability(
            low_contrast_text_image(),
            ocr_runner=ScriptedOcr(
                {
                    "ir_02_contrast_stretch": (
                        "GRAPH OCR CANDIDATE",
                        88.0,
                    ),
                }
            ),
        )
        record = _record(recoverability)
        document = build_document_results(
            job_records=[record],
            manifest_records=[record],
            mode_policy=forensic_mode_policy(
                forensic_mode=True
            ),
        )[0]
        graph = document.metadata["evidence_graph"]
        node_ids = {
            node["id"]
            for node in graph["nodes"]
        }

        self.assertIn(
            "recoverability_signal",
            graph["category_counts"],
        )
        self.assertTrue(
            any(
                ":image_recoverability:" in node_id
                for node_id in node_ids
            )
        )
        self.assertTrue(
            any(
                edge["reason_code"]
                == "page_has_image_recoverability_signal"
                for edge in graph["edges"]
            )
        )

    def test_wording_avoids_guaranteed_recovery_claims(self):
        recoverability = analyze_image_recoverability(
            low_contrast_text_image(),
            ocr_runner=ScriptedOcr(
                {
                    "ir_02_contrast_stretch": (
                        RAW_CANDIDATE_TEXT,
                        88.0,
                    ),
                }
            ),
        )
        text = json.dumps(
            recoverability,
            ensure_ascii=False,
            sort_keys=True,
        ).casefold()

        self.assertIn("not confirmed recovery", text)
        self.assertNotIn("guaranteed", text)
        self.assertNotIn("confirmed_recovery", text)


if __name__ == "__main__":
    unittest.main()
