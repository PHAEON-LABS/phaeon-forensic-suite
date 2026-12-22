import json
import tempfile
import unittest
from pathlib import Path

import cv2

from forensic_suite.core.scan_redaction import export_scan_redactions
from forensic_suite.core.scan_redaction_fixtures import build_scan_page
from forensic_suite.engines.scan_redaction import analyze_scan_redactions
from forensic_suite.engines.scan_redaction_ocr import (
    ocr_available,
    prepare_for_ocr,
    read_box_text,
)


EXPECTED = {
    "dye_marker_over_toner": ["Ansprechpartner Erika Beispiel", "Durchwahl 0301 555 0199"],
    "dye_marker_tilted": ["Ansprechpartner Erika Beispiel", "Durchwahl 0301 555 0199"],
    "dye_marker_multiline": ["Ansprechpartner Erika Beispiel\nDurchwahl 0301 555 0199"],
}


class PreparationTests(unittest.TestCase):
    def test_light_text_on_dark_is_inverted_and_padded(self):
        image = build_scan_page("dye_marker_over_toner")
        box = analyze_scan_redactions(image)["boxes"][0]
        from forensic_suite.engines.scan_redaction import enhanced_box_views

        prepared = prepare_for_ocr(enhanced_box_views(image, box)["original"])

        self.assertGreater(float((prepared == 255).mean()), 0.5)
        self.assertTrue((prepared[:5] == 255).all())
        self.assertGreaterEqual(prepared.shape[0], 80)

    def test_mirroring_flips_horizontally(self):
        view = build_scan_page("dye_marker_over_toner")[100:200, 100:400]

        self.assertTrue((prepare_for_ocr(view, mirrored=True) == cv2.flip(prepare_for_ocr(view), 1)).all())


@unittest.skipUnless(ocr_available(), "Tesseract ist nicht installiert")
class RecognitionTests(unittest.TestCase):
    def test_dye_marker_boxes_are_read(self):
        for kind, expected in EXPECTED.items():
            with self.subTest(kind=kind):
                image = build_scan_page(kind)
                boxes = analyze_scan_redactions(image)["boxes"]
                readings = [read_box_text(image, box) for box in boxes]

                self.assertEqual([reading["text"] for reading in readings], expected)
                self.assertTrue(all(reading["certain"] for reading in readings))

    def test_mirrored_photo_is_read_mirrored(self):
        image = cv2.flip(build_scan_page("dye_marker_over_toner"), 1)
        box = analyze_scan_redactions(image)["boxes"][0]

        reading = read_box_text(image, box)

        self.assertEqual(reading["text"], "Ansprechpartner Erika Beispiel")
        self.assertTrue(reading["mirrored"])

    def test_opaque_box_gives_no_reading(self):
        image = build_scan_page("opaque_marker")

        for box in analyze_scan_redactions(image)["boxes"]:
            self.assertIsNone(read_box_text(image, box))

    def test_export_writes_suggestions_file(self):
        with tempfile.TemporaryDirectory() as root:
            image = build_scan_page("dye_marker_over_toner")
            path = Path(root) / "edding.png"
            cv2.imwrite(str(path), image)
            result = {"name": "edding", "paths": {"00_original": str(path)}, "scan_redaction": analyze_scan_redactions(image)}

            target = export_scan_redactions([result], Path(root) / "export")
            text = (target / "texterkennung.txt").read_text(encoding="utf-8")
            manifest = json.loads((target / "manifest.json").read_text(encoding="utf-8"))

            self.assertIn("CAUTION", text)
            self.assertIn("Durchwahl 0301 555 0199", text)
            self.assertEqual(manifest["text_suggestion_count"], 2)
            self.assertNotIn("Erika", json.dumps(manifest))

            plain = export_scan_redactions([result], Path(root) / "plain", read_text=False)
            self.assertFalse((plain / "texterkennung.txt").exists())
