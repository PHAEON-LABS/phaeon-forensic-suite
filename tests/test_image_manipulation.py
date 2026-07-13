from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import cv2
import numpy as np
from PIL import Image

from forensic_suite.core.document_aggregation import (
    AnalysisRunResults,
    build_document_results,
)
from forensic_suite.core.forensic_mode import forensic_mode_policy
from forensic_suite.core.image_manipulation import (
    MAX_IMAGE_MANIPULATION_REGIONS,
    STATUS_MULTIPLE_INCONSISTENCY_SIGNALS,
    STATUS_NO_SIGNIFICANT_SIGNAL,
    STATUS_REVIEW_REQUIRED,
    STATUS_UNSUPPORTED,
    STATUS_WEAK_REVIEW_SIGNAL,
)
from forensic_suite.core.result_presentation import document_presentation
from forensic_suite.engines.image_manipulation import (
    analyze_image_manipulation,
)
from forensic_suite.reports import html_report
from forensic_suite.server.dashboard import DASHBOARD_HTML


RAW_PIXEL_SENTINEL = "RAW PIXELS SHOULD NOT LEAK"
PRIVATE_PATH = "/private/cases/synthetic-manipulation.png"


def _save_bgr_jpeg(image: np.ndarray, path: Path, *, quality: int = 90) -> None:
    Image.fromarray(cv2.cvtColor(image, cv2.COLOR_BGR2RGB)).save(
        path,
        quality=quality,
    )


def _clean_image() -> np.ndarray:
    return np.full((180, 180, 3), 128, dtype=np.uint8)


def _noise_patch_image() -> np.ndarray:
    image = _clean_image()
    rng = np.random.default_rng(12345)
    image[60:120, 60:120] = rng.integers(
        0,
        256,
        size=(60, 60, 3),
        dtype=np.uint8,
    )
    return image


def _sharp_patch_image() -> np.ndarray:
    image = cv2.GaussianBlur(_clean_image(), (11, 11), 0)
    patch = np.full((60, 60, 3), 128, dtype=np.uint8)
    patch[::4, :] = 255
    patch[:, ::4] = 0
    image[60:120, 60:120] = patch
    return image


def _alpha_boundary_image() -> np.ndarray:
    image = np.zeros((120, 120, 4), dtype=np.uint8)
    image[:, :, :3] = [40, 100, 180]
    image[:, :, 3] = 255
    image[30:90, 30:90, 3] = 80
    return image


def _copy_move_image() -> np.ndarray:
    rng = np.random.default_rng(20260710)
    image = rng.integers(0, 256, size=(192, 192, 3), dtype=np.uint8)
    image[128:160, 128:160] = image[32:64, 32:64]
    return image


def _brightness_copy_image() -> np.ndarray:
    rng = np.random.default_rng(20260713)
    image = rng.integers(0, 256, size=(192, 192, 3), dtype=np.uint8)
    patch = np.clip(
        image[28:48, 28:48].astype(np.int16) + 18,
        0,
        255,
    ).astype(np.uint8)
    image[140:160, 140:160] = patch
    return image


def _scaled_copy_image() -> np.ndarray:
    image = np.random.default_rng(44107).integers(
        0,
        256,
        (192, 192, 3),
        dtype=np.uint8,
    )
    patch = cv2.resize(
        image[36:56, 36:56].copy(),
        (22, 22),
        interpolation=cv2.INTER_LINEAR,
    )
    image[132:154, 140:162] = patch
    return image


def _whole_resized_image() -> np.ndarray:
    base = np.random.default_rng(55109).integers(
        0,
        256,
        (89, 103, 3),
        dtype=np.uint8,
    )
    return cv2.resize(base, (208, 184), interpolation=cv2.INTER_LANCZOS4)


def _resampled_image() -> np.ndarray:
    base = np.indices((80, 80)).sum(axis=0) % 2 * 255
    resized = cv2.resize(base.astype(np.uint8), (192, 192), interpolation=cv2.INTER_CUBIC)
    return cv2.cvtColor(resized, cv2.COLOR_GRAY2BGR)


def _localized_resampled_patch_image() -> np.ndarray:
    image = np.full((192, 192, 3), 128, np.uint8)
    checker = np.indices((24, 24)).sum(axis=0) % 2 * 255
    patch = cv2.resize(
        checker.astype(np.uint8),
        (64, 64),
        interpolation=cv2.INTER_CUBIC,
    )
    image[64:128, 64:128] = cv2.cvtColor(
        patch,
        cv2.COLOR_GRAY2BGR,
    )
    return image


def _ui_layout_image(*, copied_patch: bool) -> np.ndarray:
    image = np.full((192, 224, 3), 246, np.uint8)
    for y in (20, 54, 92, 132, 168):
        cv2.line(image, (8, y), (215, y), (194, 194, 194), 1)
    for x in (16, 56, 104, 152, 192):
        cv2.rectangle(image, (x, 66), (min(223, x + 20), 86), (70, 130, 190), -1)
    if copied_patch:
        patch = np.random.default_rng(91827).integers(
            0,
            256,
            (32, 32, 3),
            dtype=np.uint8,
        )
        image[16:48, 24:56] = patch
        image[144:176, 176:208] = patch
    return image


def _independent_motif_image() -> np.ndarray:
    image = np.full((192, 224, 3), 230, np.uint8)
    for index in range(15):
        center = (18 + (index % 5) * 44, 26 + (index // 5) * 62)
        cv2.ellipse(
            image,
            center,
            (6 + index % 4, 5 + (index * 2) % 5),
            index * 13,
            0,
            360,
            (35 + index * 9, 75 + index * 5, 125 + index * 3),
            -1,
            cv2.LINE_AA,
        )
    return image


def _record_with_manipulation(payload: dict) -> dict:
    return {
        "ordinal": 1,
        "item_key": "image-manipulation-key",
        "item_name": "synthetic",
        "source_path": PRIVATE_PATH,
        "page_number": 1,
        "status": "done",
        "attempts": 1,
        "error_text": None,
        "result_decode_error": None,
        "result": {
            "name": "synthetic",
            "shape": [payload["height"], payload["width"], 3],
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
            "image_manipulation": payload,
        },
    }


class ImageManipulationTests(unittest.TestCase):
    def test_copy_move_candidate_is_stable_separated_and_bounded(self):
        first = analyze_image_manipulation(_copy_move_image())
        second = analyze_image_manipulation(_copy_move_image())
        candidates = first["copy_move"]["candidates"]
        self.assertEqual(candidates, second["copy_move"]["candidates"])
        self.assertGreaterEqual(len(candidates), 1)
        self.assertLessEqual(len(candidates), 8)
        for candidate in candidates:
            self.assertTrue(candidate["candidate_id"].startswith("cmc_"))
            dx, dy = candidate["displacement"]
            self.assertGreaterEqual(dx * dx + dy * dy, 32 * 32)

    def test_global_resampling_is_informational_and_local_disagreement_reviews(self):
        result = analyze_image_manipulation(_resampled_image())["resampling"]
        self.assertTrue(result["supported"])
        self.assertEqual(result["state"], STATUS_NO_SIGNIFICANT_SIGNAL)
        self.assertTrue(result["global_periodicity_informational"])
        self.assertLessEqual(result["horizontal_score"], 1.0)
        localized = analyze_image_manipulation(
            _localized_resampled_patch_image()
        )
        self.assertIn(
            localized["status"],
            {STATUS_REVIEW_REQUIRED, STATUS_MULTIPLE_INCONSISTENCY_SIGNALS},
        )
        self.assertGreater(
            localized["resampling"]["localized_candidate_count"],
            0,
        )
        unsupported = analyze_image_manipulation(_clean_image())["resampling"]
        self.assertEqual(unsupported["state"], STATUS_UNSUPPORTED)

    def test_nearby_repetitions_are_not_copy_move_candidates(self):
        image = np.tile(np.arange(192, dtype=np.uint8), (192, 1))
        image = cv2.cvtColor(image, cv2.COLOR_GRAY2BGR)
        result = analyze_image_manipulation(image)["copy_move"]
        self.assertNotEqual(result["state"], STATUS_REVIEW_REQUIRED)

    def test_broad_repeating_patterns_are_not_independent_support(self):
        rng = np.random.default_rng(20260713)
        tile = rng.integers(0, 256, (24, 24), dtype=np.uint8)
        tiled = cv2.cvtColor(np.tile(tile, (8, 8)), cv2.COLOR_GRAY2BGR)
        screenshot = np.full((192, 192, 3), 245, np.uint8)
        for y in range(0, 192, 24):
            cv2.line(screenshot, (0, y), (191, y), (60, 60, 60), 1)
        for x in range(0, 192, 32):
            cv2.rectangle(
                screenshot,
                (x, 30),
                (min(191, x + 20), 52),
                (90, 140, 210),
                -1,
            )

        for image in (tiled, screenshot):
            result = analyze_image_manipulation(image)
            self.assertEqual(result["status"], STATUS_NO_SIGNIFICANT_SIGNAL)
            self.assertTrue(
                result["copy_move"]["repeated_pattern_context"]
            )
            self.assertEqual(result["copy_move"]["candidate_count"], 0)
            self.assertIn(
                result["resampling"]["state"],
                {STATUS_NO_SIGNIFICANT_SIGNAL},
            )
            self.assertIn(
                "repeated_pattern_dependent_signals",
                result["reason_codes"],
            )

        copied = analyze_image_manipulation(_copy_move_image())
        self.assertGreater(copied["copy_move"]["candidate_count"], 0)
        self.assertFalse(copied["copy_move"]["repeated_pattern_context"])

    def test_ui_context_suppresses_layout_repetition_but_keeps_copied_region(self):
        clean = analyze_image_manipulation(
            _ui_layout_image(copied_patch=False)
        )
        copied = analyze_image_manipulation(
            _ui_layout_image(copied_patch=True)
        )

        self.assertEqual(clean["status"], STATUS_NO_SIGNIFICANT_SIGNAL)
        self.assertTrue(clean["copy_move"]["repeated_pattern_context"])
        self.assertGreater(copied["copy_move"]["candidate_count"], 0)
        self.assertIn(
            copied["status"],
            {
                STATUS_WEAK_REVIEW_SIGNAL,
                STATUS_REVIEW_REQUIRED,
                STATUS_MULTIPLE_INCONSISTENCY_SIGNALS,
            },
        )

    def test_independent_motifs_do_not_replace_coherent_copy_support(self):
        motifs = analyze_image_manipulation(_independent_motif_image())
        copied = analyze_image_manipulation(_copy_move_image())

        self.assertEqual(motifs["status"], STATUS_NO_SIGNIFICANT_SIGNAL)
        self.assertEqual(motifs["copy_move"]["candidate_count"], 0)
        self.assertGreater(copied["copy_move"]["candidate_count"], 0)
        self.assertGreaterEqual(
            copied["copy_move"]["dominant_cluster_density"],
            0.6,
        )
        self.assertGreaterEqual(
            copied["copy_move"]["distinctive_neighborhood_support"],
            4,
        )

    def test_scaled_copy_is_reviewable_but_whole_resize_is_informational(self):
        scaled_copy = analyze_image_manipulation(_scaled_copy_image())
        whole_resize = analyze_image_manipulation(_whole_resized_image())

        self.assertGreater(
            scaled_copy["copy_move"]["scaled_cluster_support"],
            4,
        )
        self.assertEqual(scaled_copy["copy_move"]["scale_ratio"], 1.125)
        self.assertIn(
            scaled_copy["status"],
            {
                STATUS_WEAK_REVIEW_SIGNAL,
                STATUS_REVIEW_REQUIRED,
                STATUS_MULTIPLE_INCONSISTENCY_SIGNALS,
            },
        )
        self.assertEqual(whole_resize["status"], STATUS_NO_SIGNIFICANT_SIGNAL)
        self.assertTrue(whole_resize["resampling"]["supported"])
        self.assertEqual(
            whole_resize["resampling"]["state"],
            STATUS_NO_SIGNIFICANT_SIGNAL,
        )

    def test_compression_derivatives_count_as_one_family(self):
        review = {"state": STATUS_REVIEW_REQUIRED, "reason_code": "synthetic"}
        unsupported = {"state": STATUS_UNSUPPORTED, "supported": False}
        no_signal = {"state": STATUS_NO_SIGNIFICANT_SIGNAL}
        with patch(
            "forensic_suite.engines.image_manipulation._ela_signal",
            return_value=(review, []),
        ), patch(
            "forensic_suite.engines.image_manipulation._jpeg_signal",
            return_value=review,
        ), patch(
            "forensic_suite.engines.image_manipulation._noise_signal",
            return_value=(no_signal, []),
        ), patch(
            "forensic_suite.engines.image_manipulation._sharpness_signal",
            return_value=(no_signal, []),
        ), patch(
            "forensic_suite.engines.image_manipulation._alpha_signal",
            return_value=(no_signal, []),
        ), patch(
            "forensic_suite.engines.image_manipulation._resampling_signal",
            return_value=unsupported,
        ), patch(
            "forensic_suite.engines.image_manipulation._copy_move_signal",
            return_value=unsupported,
        ):
            result = analyze_image_manipulation(
                np.full((128, 128, 3), 127, np.uint8)
            )

        self.assertEqual(result["review_signal_count"], 1)
        self.assertEqual(result["status"], STATUS_REVIEW_REQUIRED)
        self.assertIn("compression_signals_correlated", result["reason_codes"])

    def test_low_detail_texture_periodicity_is_contextual(self):
        rng = np.random.default_rng(20260713)
        noise = rng.normal(128, 28, (192, 192)).astype(np.float32)
        texture = cv2.GaussianBlur(
            np.clip(noise, 0, 255).astype(np.uint8),
            (11, 11),
            0,
        )
        result = analyze_image_manipulation(
            cv2.cvtColor(texture, cv2.COLOR_GRAY2BGR)
        )

        self.assertEqual(result["status"], STATUS_NO_SIGNIFICANT_SIGNAL)
        self.assertEqual(
            result["resampling"]["reason_code"],
            "weak_periodicity_in_low_detail_texture",
        )
        brightness_copy = analyze_image_manipulation(
            _brightness_copy_image()
        )
        self.assertIn(
            brightness_copy["status"],
            {
                STATUS_WEAK_REVIEW_SIGNAL,
                STATUS_REVIEW_REQUIRED,
                STATUS_MULTIPLE_INCONSISTENCY_SIGNALS,
            },
        )
    def test_output_is_deterministic_and_bounded(self):
        with tempfile.TemporaryDirectory(
            prefix="forensic-image-manipulation-"
        ) as temporary:
            path = Path(temporary) / "noise.jpg"
            image = _noise_patch_image()
            _save_bgr_jpeg(image, path)

            first = analyze_image_manipulation(
                image,
                source_path=path,
            )
            second = analyze_image_manipulation(
                image,
                source_path=path,
            )

        self.assertEqual(first, second)
        self.assertLessEqual(
            first["region_count"],
            MAX_IMAGE_MANIPULATION_REGIONS,
        )
        self.assertLessEqual(
            len(first["regions"]),
            MAX_IMAGE_MANIPULATION_REGIONS,
        )
        self.assertEqual(first["schema"], "image_manipulation_page_v1")

    def test_clean_control_does_not_raise_strong_signal(self):
        with tempfile.TemporaryDirectory(
            prefix="forensic-image-manipulation-"
        ) as temporary:
            path = Path(temporary) / "clean.jpg"
            image = _clean_image()
            _save_bgr_jpeg(image, path)
            result = analyze_image_manipulation(
                image,
                source_path=path,
            )

        self.assertEqual(result["status"], STATUS_NO_SIGNIFICANT_SIGNAL)
        self.assertEqual(result["review_signal_count"], 0)
        self.assertFalse(
            result["jpeg"]["possible_double_compression_signal"]
        )

    def test_altered_regional_fixtures_raise_review_signals(self):
        with tempfile.TemporaryDirectory(
            prefix="forensic-image-manipulation-"
        ) as temporary:
            noise_path = Path(temporary) / "noise.jpg"
            sharp_path = Path(temporary) / "sharp.jpg"
            noise = _noise_patch_image()
            sharp = _sharp_patch_image()
            _save_bgr_jpeg(noise, noise_path)
            _save_bgr_jpeg(sharp, sharp_path)

            noise_result = analyze_image_manipulation(
                noise,
                source_path=noise_path,
            )
            sharp_result = analyze_image_manipulation(
                sharp,
                source_path=sharp_path,
            )

        self.assertIn(
            noise_result["status"],
            {
                STATUS_REVIEW_REQUIRED,
                STATUS_MULTIPLE_INCONSISTENCY_SIGNALS,
            },
        )
        self.assertGreater(
            noise_result["noise"]["regional_inconsistency_count"],
            0,
        )
        self.assertIn(
            sharp_result["status"],
            {
                STATUS_REVIEW_REQUIRED,
                STATUS_MULTIPLE_INCONSISTENCY_SIGNALS,
            },
        )
        self.assertGreater(
            sharp_result["sharpness"][
                "regional_inconsistency_count"
            ],
            0,
        )

    def test_non_jpeg_ela_and_jpeg_states_are_explicit(self):
        with tempfile.TemporaryDirectory(
            prefix="forensic-image-manipulation-"
        ) as temporary:
            path = Path(temporary) / "clean.png"
            image = _clean_image()
            Image.fromarray(
                cv2.cvtColor(image, cv2.COLOR_BGR2RGB)
            ).save(path)
            result = analyze_image_manipulation(
                image,
                source_path=path,
            )

        self.assertEqual(result["ela"]["state"], STATUS_UNSUPPORTED)
        self.assertEqual(result["jpeg"]["state"], STATUS_UNSUPPORTED)
        self.assertFalse(result["jpeg"]["jpeg_detected"])
        self.assertEqual(result["jpeg"]["source_format"], "png")

    def test_alpha_boundary_is_review_signal_not_proof(self):
        with tempfile.TemporaryDirectory(
            prefix="forensic-image-manipulation-"
        ) as temporary:
            path = Path(temporary) / "alpha.png"
            image = _alpha_boundary_image()
            Image.fromarray(
                cv2.cvtColor(image, cv2.COLOR_BGRA2RGBA)
            ).save(path)
            result = analyze_image_manipulation(
                image,
                source_path=path,
            )

        self.assertIn(
            result["status"],
            {
                STATUS_WEAK_REVIEW_SIGNAL,
                STATUS_REVIEW_REQUIRED,
                STATUS_MULTIPLE_INCONSISTENCY_SIGNALS,
            },
        )
        self.assertTrue(result["alpha"]["alpha_channel_present"])
        self.assertIn("not proof of manipulation", result["notice"])

    def test_region_ids_and_bboxes_are_stable_and_sanitized(self):
        with tempfile.TemporaryDirectory(
            prefix="forensic-image-manipulation-"
        ) as temporary:
            path = Path(temporary) / "noise.jpg"
            image = _noise_patch_image()
            _save_bgr_jpeg(image, path)
            result = analyze_image_manipulation(
                image,
                source_path=path,
            )

        regions = result["regions"]
        self.assertTrue(regions)

        for region in regions:
            self.assertTrue(region["region_id"].startswith("imr_"))
            self.assertEqual(len(region["bbox"]), 4)
            self.assertTrue(
                all(isinstance(value, int) for value in region["bbox"])
            )
            self.assertGreater(region["bbox"][2], 0)
            self.assertGreater(region["bbox"][3], 0)

    def test_presentation_api_and_graph_are_privacy_safe(self):
        with tempfile.TemporaryDirectory(
            prefix="forensic-image-manipulation-"
        ) as temporary:
            path = Path(temporary) / "noise.jpg"
            image = _noise_patch_image()
            _save_bgr_jpeg(image, path)
            result = analyze_image_manipulation(
                image,
                source_path=path,
            )

        record = _record_with_manipulation(result)
        documents = build_document_results(
            job_records=[record],
            manifest_records=[record],
            mode_policy=forensic_mode_policy(),
        )
        presentation = document_presentation(documents[0])
        serialized = json.dumps(
            presentation,
            ensure_ascii=False,
            sort_keys=True,
        )

        self.assertNotIn(RAW_PIXEL_SENTINEL, serialized)
        self.assertNotIn(PRIVATE_PATH, serialized)
        self.assertNotIn("raw_pixels", serialized)
        self.assertNotIn("ela_image", serialized)
        self.assertEqual(
            presentation["pages"][0]["image_manipulation"]["schema"],
            "image_manipulation_page_v1",
        )
        self.assertIn(
            "image_manipulation_signal",
            presentation["evidence_graph"]["category_counts"],
        )
        self.assertIn(
            "image_manipulation_review_signal",
            presentation["pages"][0]["finding_codes"],
        )

    def test_forensic_mode_adds_safe_numeric_detail_only(self):
        with tempfile.TemporaryDirectory(
            prefix="forensic-image-manipulation-"
        ) as temporary:
            path = Path(temporary) / "noise.jpg"
            image = _noise_patch_image()
            _save_bgr_jpeg(image, path)
            result = analyze_image_manipulation(
                image,
                source_path=path,
            )

        record = _record_with_manipulation(result)
        documents = build_document_results(
            job_records=[record],
            manifest_records=[record],
            mode_policy=forensic_mode_policy(forensic_mode=True),
        )
        serialized = json.dumps(
            documents[0].metadata["evidence_graph"],
            ensure_ascii=False,
            sort_keys=True,
        )

        self.assertIn("safe_references", serialized)
        self.assertIn("noise_inconsistency:", serialized)
        self.assertIn("bbox:", serialized)
        self.assertNotIn(RAW_PIXEL_SENTINEL, serialized)
        self.assertNotIn(PRIVATE_PATH, serialized)

    def test_report_and_dashboard_escape_manipulation_values(self):
        payload = analyze_image_manipulation(_noise_patch_image())
        payload["regions"][0]["reason_code"] = "<script>alert(1)</script>"
        record = _record_with_manipulation(payload)
        documents = build_document_results(
            job_records=[record],
            manifest_records=[record],
        )

        with tempfile.TemporaryDirectory(
            prefix="forensic-image-manipulation-report-"
        ) as temporary:
            original_report_dir = html_report.REPORT_DIR
            html_report.REPORT_DIR = Path(temporary)

            try:
                report_path = html_report.make_report(
                    AnalysisRunResults(
                        [],
                        documents=documents,
                    )
                )
                content = report_path.read_text(encoding="utf-8")
            finally:
                html_report.REPORT_DIR = original_report_dir

        self.assertIn("Image-Manipulation", content)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", content)
        self.assertNotIn("<script>alert(1)</script>", content)
        self.assertIn("renderImageManipulation", DASHBOARD_HTML)
        self.assertIn("escapeHtml(region.reason_code)", DASHBOARD_HTML)
        self.assertIn("escapeHtml(imageManipulationText)", DASHBOARD_HTML)

    def test_graph_and_payload_sizes_are_bounded(self):
        with tempfile.TemporaryDirectory(
            prefix="forensic-image-manipulation-"
        ) as temporary:
            path = Path(temporary) / "noise.jpg"
            image = _noise_patch_image()
            _save_bgr_jpeg(image, path)
            result = analyze_image_manipulation(
                image,
                source_path=path,
            )

        record = _record_with_manipulation(result)
        documents = build_document_results(
            job_records=[record],
            manifest_records=[record],
        )
        graph = documents[0].metadata["evidence_graph"]

        self.assertLessEqual(
            graph["node_count"],
            graph["limits"]["max_nodes"],
        )
        self.assertLessEqual(
            graph["edge_count"],
            graph["limits"]["max_edges"],
        )
        self.assertLessEqual(
            result["region_count"],
            MAX_IMAGE_MANIPULATION_REGIONS,
        )

    def test_wording_avoids_confirmed_manipulation_claims(self):
        result = analyze_image_manipulation(_noise_patch_image())
        serialized = json.dumps(
            result,
            ensure_ascii=False,
            sort_keys=True,
        ).casefold()

        self.assertIn("not proof of manipulation", serialized)
        self.assertNotIn("confirmed manipulation", serialized)
        self.assertNotIn("proven manipulation", serialized)
        self.assertNotIn("guaranteed", serialized)


if __name__ == "__main__":
    unittest.main()
