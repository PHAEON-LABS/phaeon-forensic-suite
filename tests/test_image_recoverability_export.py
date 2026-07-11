from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import cv2
import numpy as np

from forensic_suite.core.image_recoverability_export import (
    EXPORT_NOTICE,
    MAX_EXPORT_FILES,
    export_image_recoverability,
)


PRIVATE_SOURCE_NAME = "private-client-document.png"
RAW_OCR_TEXT = "RAW OCR TEXT MUST NOT LEAK"


def recoverability_result(source: Path, *, candidate_count: int = 3) -> dict:
    pipeline_ids = [
        "ir_02_contrast_stretch",
        "ir_04_clahe",
        "ir_05_local_contrast",
    ][:candidate_count]
    candidates = [
        {
            "pipeline_id": pipeline_id,
            "status": "<script>review_required</script>" if index == 0 else "weak_candidate",
            "score": float(10 - index),
            "text_sha256": chr(97 + index) * 64,
            "masked_preview": "MA**************",
        }
        for index, pipeline_id in enumerate(pipeline_ids)
    ]
    pipelines = [
        {
            "pipeline_id": pipeline_id,
            "text_length": 18,
            "word_count": 3,
            "mean_confidence": 82.0 - index,
            "high_confidence_token_count": 2,
            "raw_text": RAW_OCR_TEXT,
        }
        for index, pipeline_id in enumerate(pipeline_ids)
    ]
    return {
        "name": PRIVATE_SOURCE_NAME,
        "paths": {"00_original": str(source)},
        "image_recoverability": {
            "status": "weak_candidate",
            "candidates": candidates,
            "pipelines": pipelines,
            "regional_candidates": [
                {
                    "region_id": "irr_safe_01",
                    "bbox": [10, 10, 100, 60],
                    "state": "review_required",
                    "supporting_pipeline_ids": pipeline_ids[:3],
                    "candidate_hash": "d" * 64,
                    "masked_preview": "RE***********",
                }
            ],
        },
    }


class ImageRecoverabilityExportTests(unittest.TestCase):
    def create_source(self, root: Path) -> Path:
        private = root / "private" / "case"
        private.mkdir(parents=True)
        source = private / PRIVATE_SOURCE_NAME
        image = np.full((180, 320, 3), 210, dtype=np.uint8)
        cv2.putText(
            image,
            "REVIEW",
            (30, 100),
            cv2.FONT_HERSHEY_SIMPLEX,
            1.2,
            (80, 80, 80),
            2,
            cv2.LINE_AA,
        )
        self.assertTrue(cv2.imwrite(str(source), image))
        return source

    def test_explicit_export_is_bounded_deterministic_and_private(self):
        with tempfile.TemporaryDirectory(prefix="recoverability-export-") as temporary:
            root = Path(temporary)
            source = self.create_source(root)
            before = source.read_bytes()
            first = root / "export-one"
            second = root / "export-two"
            result = recoverability_result(source)

            export_image_recoverability([result], first, top_n=2, include_regions=True)
            export_image_recoverability([result], second, top_n=2, include_regions=True)

            first_manifest = (first / "manifest.json").read_text(encoding="utf-8")
            second_manifest = (second / "manifest.json").read_text(encoding="utf-8")
            self.assertEqual(first_manifest, second_manifest)
            manifest = json.loads(first_manifest)
            self.assertEqual(len(manifest["pages"][0]["pipelines"]), 2)
            self.assertLessEqual(len(list(first.iterdir())), MAX_EXPORT_FILES)
            self.assertEqual(source.read_bytes(), before)
            comparison_html = (first / "index.html").read_text(encoding="utf-8")
            serialized = first_manifest + comparison_html
            self.assertNotIn(str(source.parent), serialized)
            self.assertNotIn(PRIVATE_SOURCE_NAME, serialized)
            self.assertNotIn(RAW_OCR_TEXT, serialized)
            self.assertNotIn("<script>review_required</script>", comparison_html)
            self.assertIn("&lt;script&gt;review_required&lt;/script&gt;", comparison_html)
            self.assertIn(EXPORT_NOTICE, first_manifest)
            self.assertNotIn("confirmed recovery", first_manifest.casefold())
            self.assertNotIn("guaranteed recovery", first_manifest.casefold())

    def test_top_n_and_region_options_are_enforced(self):
        with tempfile.TemporaryDirectory(prefix="recoverability-export-") as temporary:
            root = Path(temporary)
            source = self.create_source(root)
            target = root / "export"
            export_image_recoverability(
                [recoverability_result(source)],
                target,
                top_n=1,
                include_regions=False,
            )
            manifest = json.loads((target / "manifest.json").read_text(encoding="utf-8"))
            page = manifest["pages"][0]
            self.assertEqual(len(page["pipelines"]), 1)
            self.assertEqual(page["regions"], [])
            self.assertNotIn("region_overlay_artifact_id", page)

    def test_negative_case_creates_valid_empty_manifest(self):
        with tempfile.TemporaryDirectory(prefix="recoverability-export-") as temporary:
            target = Path(temporary) / "export"
            export_image_recoverability(
                [
                    {
                        "image_recoverability": {
                            "candidates": [],
                            "regional_candidates": [],
                        }
                    }
                    for _ in range(20)
                ],
                target,
            )
            manifest = json.loads((target / "manifest.json").read_text(encoding="utf-8"))
            self.assertEqual(manifest["pages"][0]["pipelines"], [])
            self.assertEqual(len(manifest["pages"]), 16)
            self.assertTrue(manifest["truncated"])
            self.assertEqual(manifest["artifact_count"], 3)
            self.assertTrue((target / "index.html").is_file())

    def test_existing_destination_is_rejected(self):
        with tempfile.TemporaryDirectory(prefix="recoverability-export-") as temporary:
            target = Path(temporary) / "existing"
            target.mkdir()
            marker = target / "keep.txt"
            marker.write_text("keep", encoding="utf-8")
            with self.assertRaises(FileExistsError):
                export_image_recoverability([], target)
            self.assertEqual(marker.read_text(encoding="utf-8"), "keep")

    def test_partial_output_is_cleaned_after_failure(self):
        with tempfile.TemporaryDirectory(prefix="recoverability-export-") as temporary:
            root = Path(temporary)
            source = self.create_source(root)
            target = root / "failed-export"
            with patch(
                "forensic_suite.core.image_recoverability_export._comparison_html",
                side_effect=RuntimeError("synthetic failure"),
            ):
                with self.assertRaises(RuntimeError):
                    export_image_recoverability(
                        [recoverability_result(source)],
                        target,
                    )
            self.assertFalse(target.exists())
            self.assertEqual(
                list(root.glob(f".{target.name}.tmp-*")),
                [],
            )


if __name__ == "__main__":
    unittest.main()
