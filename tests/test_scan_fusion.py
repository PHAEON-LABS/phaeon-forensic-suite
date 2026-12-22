from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

import cv2
import numpy as np

from forensic_suite.core.document_results import DocumentAnalysisResult, PageAnalysisResult
from forensic_suite.core.plaintext_results import format_plaintext_document, load_all_plaintext, write_plaintext_results
from forensic_suite.core.scan_fusion import (
    SCAN_FUSION_SCHEMA,
    STATUS_FINDINGS,
    STATUS_NO_PAIRS,
    STATUS_PAIRS,
    STATUS_TOO_FEW,
    analyze_scan_fusion,
    format_scan_fusion_summary,
    load_scan_fusion_result,
    run_scan_fusion,
    sanitized_scan_fusion,
    write_scan_fusion_result,
)
from forensic_suite.core.scan_fusion_fixtures import FUSION_LINES, build_fusion_pair
from forensic_suite.core.test_page import candidate_lines
from forensic_suite.engines.scan_fusion import (
    find_hidden_text,
    fuse_pair,
    plausible_text,
    register,
    warp_onto,
)
from forensic_suite.engines.scan_redaction_ocr import ocr_available
from forensic_suite.reports.html_report import scan_fusion_section

COVERED = {FUSION_LINES[2], FUSION_LINES[4]}


def _similar(text: str, expected: str) -> bool:
    import difflib

    return difflib.SequenceMatcher(None, text.casefold(), expected.casefold()).ratio() >= 0.85


class RegistrationTests(unittest.TestCase):
    def test_photo_is_registered_onto_scan(self):
        front, photo = build_fusion_pair("opaque_box_backlit_pair", angle=-6.0)

        registration = register(front, photo)

        self.assertTrue(registration["registered"])
        self.assertFalse(registration["mirrored"])
        self.assertGreater(registration["inliers"], 200)
        warped, valid = warp_onto(front, photo, registration["matrix"])
        self.assertEqual(warped.shape, front.shape)
        self.assertGreater(float(valid.mean()), 0.5)

    def test_photo_from_the_back_is_registered_mirrored(self):
        front, photo = build_fusion_pair("opaque_box_backlit_pair")

        registration = register(front, cv2.flip(photo, 1))

        self.assertTrue(registration["registered"])
        self.assertTrue(registration["mirrored"])

    def test_different_pages_are_not_registered(self):
        front, photo = build_fusion_pair("unrelated_pages")

        self.assertFalse(fuse_pair(front, photo)["registered"])

    def test_plausible_text_rejects_noise_and_mirrored_reads(self):
        self.assertTrue(plausible_text("Durchwahl 0301 555 0199"))
        self.assertFalse(plausible_text("Il ,. ;"))
        self.assertFalse(plausible_text("abc de"))
        self.assertFalse(plausible_text("enieS owT"))


@unittest.skipUnless(ocr_available(), "Tesseract ist nicht installiert")
class FusionTests(unittest.TestCase):
    def test_text_under_light_cover_is_found_and_read(self):
        for seed, angle in ((5, 3.0), (13, -6.0)):
            with self.subTest(seed=seed, angle=angle):
                result = fuse_pair(*build_fusion_pair("light_cover_pair", seed=seed, angle=angle), keep_text=True)
                hidden = [region for region in result["hidden_regions"] if region["status"] == "hidden_text"]

                self.assertEqual(len(hidden), 2)
                self.assertTrue(all(region["cover_visible"] for region in hidden))
                for expected in COVERED:
                    self.assertTrue(any(_similar(region["text"], expected) for region in hidden), expected)

    def test_back_side_text_is_not_reported_as_hidden(self):
        result = fuse_pair(*build_fusion_pair("light_cover_back_side_only"), keep_text=True)

        self.assertEqual({region["status"] for region in result["hidden_regions"]} - {"back_side", "unreadable"}, set())
        self.assertTrue(any(region["status"] == "back_side" for region in result["hidden_regions"]))

    def test_opaque_box_is_revealed_by_backlit_photo(self):
        result = fuse_pair(*build_fusion_pair("opaque_box_backlit_pair"))

        self.assertEqual([(box["scan_status"], box["photo_status"]) for box in result["boxes"]], [("uniform", "structure_detected")])
        self.assertEqual({region["status"] for region in result["hidden_regions"]} - {"back_side", "unreadable"}, set())

    def test_payload_without_keep_text_has_no_text_or_pixels(self):
        result = fuse_pair(*build_fusion_pair("light_cover_pair"))

        for region in result["hidden_regions"]:
            self.assertNotIn("text", region)
            self.assertNotIn("crop", region)

        self.assertNotIn("_warped", result)

    def test_no_hidden_text_without_registration(self):
        front, _ = build_fusion_pair("light_cover_pair")
        empty = np.zeros(front.shape[:2], bool)

        self.assertEqual(find_hidden_text(front, front, empty), [])


class RunLevelFixture(unittest.TestCase):
    def setUp(self):
        self._temporary = tempfile.TemporaryDirectory(prefix="fusion-")
        self.root = Path(self._temporary.name)

    def tearDown(self):
        self._temporary.cleanup()

    def document(self, name: str, image: np.ndarray, source_kind: str = "image", **metadata) -> DocumentAnalysisResult:
        path = self.root / f"{name}.png"
        cv2.imwrite(str(path), image)
        page = PageAnalysisResult(
            page_number=1,
            source_kind=source_kind,
            metadata={"raw_result": {"paths": {"00_original": str(path)}}, **metadata},
        )
        return DocumentAnalysisResult(source_name=name, pages=(page,), metadata={"source_kind": source_kind})

    def pair(self, kind: str) -> list[DocumentAnalysisResult]:
        front, photo = build_fusion_pair(kind)
        return [self.document("scan", front), self.document("gegenlicht", photo)]


class RunLevelTests(RunLevelFixture):
    def test_single_capture_is_too_few(self):
        front, _ = build_fusion_pair("light_cover_pair")

        payload, findings = analyze_scan_fusion([self.document("scan", front)])

        self.assertEqual(payload["status"], STATUS_TOO_FEW)
        self.assertEqual(findings, [])
        self.assertEqual(format_scan_fusion_summary(payload), "")

    def test_unrelated_captures_form_no_pair(self):
        payload, _ = analyze_scan_fusion(self.pair("unrelated_pages"))

        self.assertEqual(payload["status"], STATUS_NO_PAIRS)
        self.assertEqual(payload["capture_count"], 2)

    def test_pdf_pages_with_text_layer_are_skipped(self):
        front, photo = build_fusion_pair("opaque_box_backlit_pair")
        documents = [
            self.document("scan", front, "pdf", pdf_structure={"text_fragment_count": 5}),
            self.document("foto", photo),
        ]

        self.assertEqual(analyze_scan_fusion(documents)[0]["status"], STATUS_TOO_FEW)

    def test_back_side_only_pair_has_no_findings(self):
        payload, _ = analyze_scan_fusion(self.pair("light_cover_back_side_only"))

        self.assertEqual(payload["status"], STATUS_PAIRS)
        self.assertGreater(payload["back_side_count"], 0)
        self.assertEqual(payload["hidden_text_count"], 0)

    def test_failure_is_contained(self):
        payload, findings = run_scan_fusion([object()])

        self.assertEqual(payload["schema"], SCAN_FUSION_SCHEMA)
        self.assertEqual(findings, [])

    def test_sanitizer_bounds_and_drops_unknown_fields(self):
        payload = sanitized_scan_fusion(
            {
                "schema": SCAN_FUSION_SCHEMA,
                "status": "evil",
                "hidden_text_count": -3,
                "text": "geheim",
                "pairs": [{"reference": {"document_name": "../a.png", "page_number": 2}, "text": "geheim", "inliers": 1e12}],
            }
        )
        serialized = json.dumps(payload)

        self.assertEqual(payload["status"], "analysis_failed")
        self.assertEqual(payload["hidden_text_count"], 0)
        self.assertNotIn("geheim", serialized)
        self.assertEqual(payload["pairs"][0]["inliers"], 1_000_000)
        self.assertIsNone(sanitized_scan_fusion({"schema": "other"}))

    def test_result_file_round_trip(self):
        payload, _ = analyze_scan_fusion(self.pair("opaque_box_backlit_pair"))
        target = write_scan_fusion_result(payload, self.root / "reports" / "scan_fusion.json")

        self.assertEqual(load_scan_fusion_result(target), sanitized_scan_fusion(payload))


@unittest.skipUnless(ocr_available(), "Tesseract ist nicht installiert")
class RunLevelOcrTests(RunLevelFixture):
    def test_light_cover_pair_reaches_payload_klartext_and_report(self):
        documents = self.pair("light_cover_pair")

        payload, findings = analyze_scan_fusion(documents, keep_text=True)

        self.assertEqual(payload["status"], STATUS_FINDINGS)
        self.assertEqual(payload["hidden_text_count"], 2)
        self.assertEqual(payload["pairs"][0]["reference"]["document_name"], "scan")
        serialized = json.dumps(sanitized_scan_fusion(payload))
        self.assertNotIn("Durchwahl", serialized)
        self.assertIn("Text unter heller Abdeckung 2", format_scan_fusion_summary(payload))
        self.assertIn("Aufnahmen kombinieren", scan_fusion_section(payload))

        store = self.root / "klartext"
        write_plaintext_results(documents, store, fusion_findings=findings)
        stored = {item["document_name"]: item for item in load_all_plaintext(store)}
        fusion = stored["scan"]["scan_fusion"]

        self.assertEqual({item["kind"] for item in fusion}, {"hidden_text"})
        self.assertTrue(all(item["images"] for item in fusion))
        lines = [line["text"] for line in candidate_lines(stored.values()) if line["source"] == "second_capture"]
        for expected in COVERED:
            self.assertTrue(any(_similar(line, expected) for line in lines), expected)
        self.assertIn("Text unter heller Abdeckung", format_plaintext_document(stored["scan"]))

    def test_opaque_box_is_read_from_backlit_photo(self):
        documents = self.pair("opaque_box_backlit_pair")

        payload, findings = analyze_scan_fusion(documents, keep_text=True)

        self.assertEqual(payload["revealed_box_count"], 1)
        self.assertEqual(findings[0]["kind"], "box")
        self.assertTrue(_similar(findings[0]["reading"]["text"], FUSION_LINES[1]))


@unittest.skipUnless(ocr_available(), "Tesseract ist nicht installiert")
class FusionWidgetTests(RunLevelFixture):
    def test_desktop_klartext_shows_fusion_entries(self):
        import importlib.util
        import os

        if importlib.util.find_spec("PySide6") is None:
            self.skipTest("PySide6 ist nicht installiert")

        os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
        from PySide6.QtWidgets import QApplication, QLabel, QPlainTextEdit

        from forensic_suite.gui.plaintext_view import build_plaintext_widget

        application = QApplication.instance() or QApplication([])
        documents = self.pair("light_cover_pair")
        _, findings = analyze_scan_fusion(documents, keep_text=True)
        store = self.root / "klartext"
        write_plaintext_results(documents, store, fusion_findings=findings)

        widget = build_plaintext_widget(load_all_plaintext(store), store)
        texts = [block.toPlainText() for block in widget.findChildren(QPlainTextEdit)]
        labels = [label.text() for label in widget.findChildren(QLabel)]

        self.assertTrue(any(_similar(text, FUSION_LINES[2]) for text in texts))
        self.assertTrue(any("Text unter heller Abdeckung" in label for label in labels))
        self.assertIsNotNone(application)
