from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

import cv2
import numpy as np
from PIL import Image

from forensic_suite.core.document_aggregation import (
    build_document_results,
)
from forensic_suite.core.forensic_mode import forensic_mode_policy
from forensic_suite.core.result_presentation import document_presentation
from forensic_suite.engines.image_forensics import (
    analyze_image_forensics,
)


RAW_PIXEL_SENTINEL = "RAW PIXELS SHOULD NOT LEAK"
PRIVATE_PATH = "/private/input/synthetic.png"


def solid_image() -> np.ndarray:
    return np.full((64, 64, 3), 128, dtype=np.uint8)


def gradient_image() -> np.ndarray:
    gradient = np.tile(
        np.linspace(0, 255, 64, dtype=np.uint8),
        (64, 1),
    )
    return cv2.merge([gradient, gradient, gradient])


def noisy_image() -> np.ndarray:
    rng = np.random.default_rng(12345)
    return rng.integers(
        0,
        256,
        size=(64, 64, 3),
        dtype=np.uint8,
    )


def alpha_image(path: Path) -> np.ndarray:
    rgba = np.zeros((64, 64, 4), dtype=np.uint8)
    rgba[:, :, 0] = 20
    rgba[:, :, 1] = 120
    rgba[:, :, 2] = 220
    rgba[:, :, 3] = 90
    Image.fromarray(
        cv2.cvtColor(rgba, cv2.COLOR_BGRA2RGBA)
    ).save(path)
    return rgba


def stripe_image() -> np.ndarray:
    image = np.zeros((64, 64, 3), dtype=np.uint8)
    image[:, ::2] = 255
    return image


def low_contrast_image() -> np.ndarray:
    image = np.full((64, 64, 3), 122, dtype=np.uint8)
    image[:, 32:] = 124
    return image


def _record_with_forensics(
    image_forensics: dict,
    *,
    source_path: str = PRIVATE_PATH,
) -> dict:
    return {
        "ordinal": 1,
        "item_key": "image-key",
        "item_name": "synthetic",
        "source_path": source_path,
        "page_number": 1,
        "status": "done",
        "attempts": 1,
        "error_text": None,
        "result_decode_error": None,
        "result": {
            "name": "synthetic",
            "shape": [64, 64, 3],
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
            "image_forensics": image_forensics,
        },
    }


class ImageForensicsTests(unittest.TestCase):
    def test_image_forensics_is_deterministic(self):
        image = noisy_image()

        first = analyze_image_forensics(image)
        second = analyze_image_forensics(image)

        self.assertEqual(first, second)
        self.assertEqual(first["width"], 64)
        self.assertEqual(first["height"], 64)
        self.assertEqual(first["channel_count"], 3)
        self.assertEqual(len(first["histogram_bins"]), 16)

    def test_synthetic_statistics_are_plausible(self):
        solid = analyze_image_forensics(solid_image())
        gradient = analyze_image_forensics(gradient_image())
        noisy = analyze_image_forensics(noisy_image())
        stripes = analyze_image_forensics(stripe_image())
        low_contrast = analyze_image_forensics(
            low_contrast_image()
        )

        self.assertLess(solid["entropy"], gradient["entropy"])
        self.assertLess(gradient["entropy"], noisy["entropy"])
        self.assertGreater(
            stripes["contrast"]["std"],
            low_contrast["contrast"]["std"],
        )
        self.assertGreater(
            stripes["edge_density"],
            low_contrast["edge_density"],
        )
        self.assertIn(
            "very_low_entropy",
            {signal["id"] for signal in solid["signals"]},
        )
        self.assertIn(
            "low_contrast",
            {signal["id"] for signal in low_contrast["signals"]},
        )

    def test_alpha_channel_is_detected(self):
        with tempfile.TemporaryDirectory(
            prefix="forensic-image-alpha-"
        ) as temporary:
            path = Path(temporary) / "alpha.png"
            result = analyze_image_forensics(
                alpha_image(path),
                source_path=path,
            )

        self.assertTrue(result["alpha_channel_present"])
        self.assertIn(
            "alpha_channel_present",
            {signal["id"] for signal in result["signals"]},
        )

    def test_presentation_and_graph_are_privacy_safe(self):
        result = analyze_image_forensics(stripe_image())
        record = _record_with_forensics(result)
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
        self.assertEqual(
            presentation["pages"][0]["image_forensics"][
                "schema"
            ],
            "image_forensics_page_v1",
        )
        self.assertIn(
            "image_forensics_signal",
            presentation["evidence_graph"]["category_counts"],
        )

    def test_forensic_mode_adds_only_safe_numeric_references(self):
        result = analyze_image_forensics(stripe_image())
        record = _record_with_forensics(result)
        documents = build_document_results(
            job_records=[record],
            manifest_records=[record],
            mode_policy=forensic_mode_policy(
                forensic_mode=True
            ),
        )
        graph = documents[0].metadata["evidence_graph"]
        serialized = json.dumps(
            graph,
            ensure_ascii=False,
            sort_keys=True,
        )

        self.assertIn("safe_references", serialized)
        self.assertIn("edge_density:", serialized)
        self.assertNotIn(RAW_PIXEL_SENTINEL, serialized)
        self.assertNotIn(PRIVATE_PATH, serialized)


if __name__ == "__main__":
    unittest.main()
