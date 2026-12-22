from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

import cv2
import numpy as np

from forensic_suite.core.document_results import DocumentAnalysisResult, PageAnalysisResult
from forensic_suite.core.obscured_text import (
    OBSCURED_SCHEMA,
    STATUS_BLURRED,
    STATUS_NONE,
    STATUS_PIXELATED,
    analyze_obscured_text,
    format_obscured_line,
    good_match,
    load_candidates,
    obscured_document_summary,
    recover_obscured_text,
    sanitized_obscured_document,
    sanitized_obscured_text,
)
from forensic_suite.core.obscured_text_fixtures import (
    OBSCURED_FIXTURE_KINDS,
    OBSCURED_LINES,
    build_obscured_page,
    fixture_font,
)
from forensic_suite.core.plaintext_results import format_plaintext_document, load_all_plaintext, write_plaintext_results
from forensic_suite.core.test_page import candidate_lines
from forensic_suite.engines.pixelation import deblur_views, detect_obscured_regions, rank_candidates, search_text
from forensic_suite.reports.html_report import obscured_text_section

HAS_FONT = fixture_font() is not None
EXPECTED = {
    "pixelated_number_line": STATUS_PIXELATED,
    "pixelated_name_line": STATUS_PIXELATED,
    "blurred_name_line": STATUS_BLURRED,
    "plain_text_page": STATUS_NONE,
    "two_level_block_pattern": STATUS_NONE,
    "smooth_noise_texture": STATUS_NONE,
    "uniformly_soft_page": STATUS_NONE,
}


def region(image, kind):
    return next(item for item in detect_obscured_regions(image) if item["kind"] == kind)


@unittest.skipUnless(HAS_FONT, "keine TrueType-Schrift installiert")
class DetectionTests(unittest.TestCase):
    def test_fixtures_are_classified(self):
        self.assertEqual(set(EXPECTED), set(OBSCURED_FIXTURE_KINDS))

        for kind, expected in EXPECTED.items():
            for seed, block, sigma in ((3, 8, 2.0), (15, 12, 4.5)):
                with self.subTest(kind=kind, seed=seed, block=block):
                    payload = analyze_obscured_text(build_obscured_page(kind, seed=seed, block=block, sigma=sigma))
                    self.assertEqual(payload["status"], expected)

    def test_block_size_and_grid_are_measured(self):
        for block in (6, 10, 16):
            with self.subTest(block=block):
                found = region(build_obscured_page("pixelated_number_line", block=block), "pixelated")
                self.assertEqual(found["block_size"], block)
                self.assertGreaterEqual(found["grid_score"], 0.85)
                self.assertGreaterEqual(found["grey_levels"], 4)

    def test_payload_has_geometry_only(self):
        payload = analyze_obscured_text(build_obscured_page("pixelated_name_line"))

        self.assertEqual(payload["schema"], OBSCURED_SCHEMA)
        self.assertEqual(payload["pixelated_count"], 1)
        self.assertNotIn("Erika", json.dumps(payload))
        self.assertEqual(set(payload["regions"][0]), {"region_id", "kind", "bbox", "block_size", "grid_offset", "grid_score", "sharpness_ratio"})

    def test_broken_input_is_unsupported(self):
        self.assertEqual(analyze_obscured_text(None)["status"], "unsupported")


class SanitizerTests(unittest.TestCase):
    def test_page_sanitizer_bounds_and_drops(self):
        payload = sanitized_obscured_text(
            {
                "schema": OBSCURED_SCHEMA,
                "status": "evil",
                "text": "geheim",
                "regions": [
                    {"kind": "pixelated", "bbox": [-5, 2, 10**9], "block_size": 10**6, "region_id": "<b>", "text": "geheim"},
                    {"kind": "unknown", "bbox": [1, 2, 3, 4]},
                ],
            }
        )

        self.assertEqual(payload["status"], "unsupported")
        self.assertEqual(len(payload["regions"]), 1)
        self.assertEqual(payload["regions"][0]["bbox"], [0, 2, 100_000, 0])
        self.assertEqual(payload["regions"][0]["region_id"], "region_01")
        self.assertNotIn("geheim", json.dumps(payload))
        self.assertIsNone(sanitized_obscured_text({"schema": "other"}))

    def test_document_summary_and_line(self):
        pages = [
            (1, {"schema": OBSCURED_SCHEMA, "status": STATUS_PIXELATED, "regions": [{"kind": "pixelated", "bbox": [1, 2, 3, 4]}]}),
            (2, {"schema": OBSCURED_SCHEMA, "status": STATUS_NONE, "regions": []}),
        ]
        summary = sanitized_obscured_document(obscured_document_summary(pages))

        self.assertEqual(summary["pixelated_count"], 1)
        self.assertEqual(summary["pages_with_obscured_text"], [1])
        self.assertIn("verpixelt 1", format_obscured_line(summary))
        self.assertIsNone(obscured_document_summary([(1, None)]))

    def test_html_section_lists_regions(self):
        page = analyze_obscured_text(build_obscured_page("blurred_name_line")) if HAS_FONT else {
            "schema": OBSCURED_SCHEMA, "status": STATUS_BLURRED, "regions": [{"kind": "blurred", "bbox": [1, 2, 3, 4]}],
        }
        document = {
            "obscured_text": obscured_document_summary([(1, page)]),
            "pages": [{"page_number": "<b>1</b>", "obscured_text": page}],
        }

        html = obscured_text_section(document)

        self.assertIn("unscharf", html)
        self.assertIn("&lt;b&gt;1&lt;/b&gt;", html)
        self.assertEqual(obscured_text_section({"obscured_text": None}), "")

    def test_candidate_file_parsing(self):
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / "kandidaten.txt"
            path.write_text("# Kommentar\nErika Beispiel\n\nErika Beispiel\n" + "x" * 500 + "\n", encoding="utf-8")

            self.assertEqual(load_candidates(path), ["Erika Beispiel", "x" * 120])
            self.assertEqual(load_candidates(Path(root) / "fehlt.txt"), [])

    def test_match_quality_depends_on_kind(self):
        self.assertTrue(good_match({"score": 0.01}))
        self.assertFalse(good_match({"score": 0.025}))
        self.assertTrue(good_match({"score": 0.025, "sigma": 3.0}))


@unittest.skipUnless(HAS_FONT, "keine TrueType-Schrift installiert")
class RecoveryTests(unittest.TestCase):
    def test_candidates_are_ranked_for_coarse_blocks(self):
        candidates = [OBSCURED_LINES[1], "Kontonummer 4471 9902 3365", "Kontonummer 1234 5678 9012", OBSCURED_LINES[2]]

        for block in (8, 16):
            with self.subTest(block=block):
                image = build_obscured_page("pixelated_number_line", block=block)
                ranked = rank_candidates(image, region(image, "pixelated"), candidates)

                self.assertEqual(ranked[0]["text"], OBSCURED_LINES[1])
                self.assertTrue(good_match(ranked[0]))
                self.assertLess(ranked[0]["score"], ranked[1]["score"])

    def test_number_is_found_by_character_search(self):
        from forensic_suite.core.obscured_text_fixtures import _page, _pixelate

        page, boxes = _page(["Vertrag zwischen Alpha und Beta", "0711/4839-2271", "Gerichtsstand Neustadt"], seed=3, size=24)
        _pixelate(page, boxes[1], 8)
        image = cv2.cvtColor(np.clip(page, 0, 255).astype(np.uint8), cv2.COLOR_GRAY2BGR)

        found = search_text(image, region(image, "pixelated"))

        self.assertEqual(found[0]["text"], "0711/4839-2271")
        self.assertTrue(good_match(found[0]))

    def test_blurred_candidates_are_ranked(self):
        image = build_obscured_page("blurred_name_line", sigma=3.0)
        ranked = rank_candidates(image, region(image, "blurred"), [OBSCURED_LINES[2], "Ansprechpartner Hans Muster", OBSCURED_LINES[1]])

        self.assertEqual(ranked[0]["text"], OBSCURED_LINES[2])
        self.assertIn("sigma", ranked[0])

    def test_deblur_views(self):
        image = build_obscured_page("blurred_name_line")
        views = deblur_views(image, region(image, "blurred"))

        self.assertEqual(set(views), {"original", "wiener_1.5", "wiener_3", "wiener_5", "unsharp"})
        self.assertTrue(all(view.dtype == np.uint8 and view.size for view in views.values()))

    def test_search_skips_blurred_regions(self):
        image = build_obscured_page("blurred_name_line")
        self.assertEqual(search_text(image, region(image, "blurred")), [])


@unittest.skipUnless(HAS_FONT, "keine TrueType-Schrift installiert")
class KlartextTests(unittest.TestCase):
    def test_store_shows_matches_and_test_page_counts_good_ones(self):
        with tempfile.TemporaryDirectory() as root:
            root = Path(root)
            image = build_obscured_page("pixelated_name_line")
            path = root / "screenshot.png"
            cv2.imwrite(str(path), image)
            page = PageAnalysisResult(
                page_number=1,
                source_kind="image",
                metadata={"raw_result": {"paths": {"00_original": str(path)}}, "obscured_text": analyze_obscured_text(image)},
            )
            document = DocumentAnalysisResult(source_name="screenshot.png", pages=(page,), metadata={"source_kind": "image"})
            candidates = [OBSCURED_LINES[2], "Ansprechpartner Hans Muster"]

            store = root / "klartext"
            write_plaintext_results([document], store, candidates=candidates)
            stored = load_all_plaintext(store)[0]
            entry = stored["obscured_text"][0]

            self.assertEqual(entry["kind"], "pixelated")
            self.assertEqual(entry["candidates"][0]["text"], OBSCURED_LINES[2])
            self.assertTrue(entry["images"])
            self.assertIn("Kandidaten 1: " + OBSCURED_LINES[2], format_plaintext_document(stored))
            self.assertEqual(
                [line["text"] for line in candidate_lines([stored]) if line["source"] == "pixel_candidate"],
                [OBSCURED_LINES[2]],
            )

    def test_recovery_without_payload_is_empty(self):
        self.assertEqual(recover_obscured_text(np.zeros((10, 10, 3), np.uint8), None), [])


@unittest.skipUnless(HAS_FONT, "keine TrueType-Schrift installiert")
class WidgetTests(unittest.TestCase):
    def test_desktop_klartext_lists_matches(self):
        import importlib.util
        import os

        if importlib.util.find_spec("PySide6") is None:
            self.skipTest("PySide6 ist nicht installiert")

        os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
        from PySide6.QtWidgets import QApplication, QLabel, QPlainTextEdit

        from forensic_suite.gui.plaintext_view import build_plaintext_widget

        application = QApplication.instance() or QApplication([])
        documents = [
            {
                "document_name": "screenshot.png",
                "obscured_text": [
                    {
                        "page_number": 1,
                        "region_id": "region_01",
                        "kind": "pixelated",
                        "block_size": 10,
                        "candidates": [{"text": OBSCURED_LINES[2], "score": 0.003, "font": "x.ttf", "size": 28}],
                        "search": [],
                        "images": [],
                    }
                ],
            }
        ]

        widget = build_plaintext_widget(documents, Path(tempfile.gettempdir()))
        texts = [block.toPlainText() for block in widget.findChildren(QPlainTextEdit)]
        labels = [label.text() for label in widget.findChildren(QLabel)]

        self.assertTrue(any(OBSCURED_LINES[2] in text for text in texts))
        self.assertTrue(any("verpixelt, Blockgröße 10 px" in label for label in labels))
        self.assertIsNotNone(application)
