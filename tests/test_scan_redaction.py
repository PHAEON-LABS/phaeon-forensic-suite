from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

import cv2
import numpy as np

from forensic_suite.core.document_aggregation import _findings_from_result
from forensic_suite.core.scan_redaction import (
    MAX_SCAN_REDACTION_BOXES,
    SCAN_REDACTION_SCHEMA,
    export_scan_redactions,
    format_scan_redaction_line,
    sanitized_scan_redaction,
    sanitized_scan_redaction_document,
    scan_redaction_document_summary,
)
from forensic_suite.core.scan_redaction_fixtures import SCAN_FIXTURE_KINDS, build_scan_page
from forensic_suite.engines.scan_redaction import (
    analyze_scan_redactions,
    detect_redaction_boxes,
    enhanced_box_views,
)
from forensic_suite.reports.html_report import scan_redaction_section
from forensic_suite.server.dashboard import DASHBOARD_HTML

EXPECTED = {
    "dye_marker_over_toner": "structure_detected",
    "dye_marker_backlit": "structure_detected",
    "dye_marker_multiline": "structure_detected",
    "opaque_marker": "boxes_uniform",
    "opaque_uneven_light": "boxes_uniform",
    "opaque_heavy_jpeg": "boxes_uniform",
    "text_without_boxes": "no_redaction_boxes",
    "dark_photo_texture": "weak_structure",
    "inverted_heading_bar": "weak_structure",
    "dye_marker_tilted": "structure_detected",
    "opaque_tilted": "boxes_uniform",
}


class ScanRedactionAnalysisTests(unittest.TestCase):
    def test_fixture_kinds_are_classified(self):
        self.assertEqual(set(EXPECTED), set(SCAN_FIXTURE_KINDS))

        for kind, expected in EXPECTED.items():
            for seed in (1, 2, 3):
                with self.subTest(kind=kind, seed=seed):
                    self.assertEqual(analyze_scan_redactions(build_scan_page(kind, seed=seed))["status"], expected)

    def test_dye_marker_box_reports_channel_and_aligned_glyphs(self):
        payload = analyze_scan_redactions(build_scan_page("dye_marker_over_toner"))

        self.assertEqual(payload["schema"], SCAN_REDACTION_SCHEMA)
        self.assertEqual(payload["structure_box_count"], 2)
        box = payload["boxes"][0]
        self.assertGreaterEqual(box["aligned_component_count"], 4)
        self.assertIsNotNone(box["best_channel"])
        self.assertFalse(box["bright_content"])

    def test_tilted_boxes_are_straightened(self):
        for tilt in (-12, -5, 5, 12):
            with self.subTest(tilt=tilt):
                payload = analyze_scan_redactions(build_scan_page("dye_marker_tilted", tilt=tilt))

                self.assertEqual(payload["structure_box_count"], 2)
                self.assertAlmostEqual(payload["boxes"][0]["angle"], -tilt, delta=1.0)
                self.assertEqual(len(payload["boxes"][0]["rotated_rect"]), 4)

        image = build_scan_page("dye_marker_tilted")
        box = analyze_scan_redactions(image)["boxes"][0]
        views = enhanced_box_views(image, box)

        self.assertGreater(views["original"].shape[1], 4 * views["original"].shape[0])

    def test_axis_aligned_boxes_have_no_rotation(self):
        box = analyze_scan_redactions(build_scan_page("opaque_marker"))["boxes"][0]

        self.assertEqual(box["angle"], 0.0)
        self.assertIsNone(box["rotated_rect"])

    def test_text_strokes_are_not_detected_as_boxes(self):
        self.assertEqual(detect_redaction_boxes(build_scan_page("text_without_boxes")), [])

    def test_payload_holds_measurements_only(self):
        payload = analyze_scan_redactions(build_scan_page("dye_marker_over_toner"))
        text = json.dumps(payload)

        self.assertLess(len(text), 4000)
        self.assertEqual(
            set(payload["boxes"][0]),
            {
                "box_id", "bbox", "fill_ratio", "mean_luma", "status", "best_channel",
                "structured_channel_count", "bright_content", "aligned_component_count",
                "contrast_ratio", "angle", "rotated_rect",
            },
        )

    def test_box_count_is_bounded(self):
        image = np.full((1400, 1400, 3), 236, dtype=np.uint8)

        for row in range(10):
            for column in range(5):
                x, y = 40 + column * 270, 40 + row * 130
                image[y:y + 60, x:x + 200] = 25

        payload = analyze_scan_redactions(image)

        self.assertEqual(payload["box_count"], MAX_SCAN_REDACTION_BOXES)
        self.assertEqual(payload["detected_box_count"], 50)
        self.assertTrue(payload["boxes_truncated"])

    def test_grayscale_and_alpha_input_are_supported(self):
        image = build_scan_page("opaque_marker")

        self.assertEqual(analyze_scan_redactions(cv2.cvtColor(image, cv2.COLOR_BGR2GRAY))["status"], "boxes_uniform")
        self.assertEqual(analyze_scan_redactions(cv2.cvtColor(image, cv2.COLOR_BGR2BGRA))["status"], "boxes_uniform")
        self.assertEqual(analyze_scan_redactions(np.zeros((0, 0, 3), dtype=np.uint8))["status"], "unsupported")

    def test_small_boxes_are_reported_as_too_small(self):
        image = np.full((400, 400, 3), 236, dtype=np.uint8)
        image[100:110, 100:160] = 25

        payload = analyze_scan_redactions(image)

        self.assertEqual(payload["boxes"][0]["status"], "too_small")
        self.assertEqual(payload["status"], "boxes_uniform")

    def test_enhanced_views_cover_every_channel(self):
        image = build_scan_page("dye_marker_over_toner")
        box = analyze_scan_redactions(image)["boxes"][0]

        views = enhanced_box_views(image, box)

        self.assertIn("original", views)
        self.assertIn(box["best_channel"], views)
        self.assertIn(box["best_channel"] + "_clahe", views)


class ScanRedactionPayloadTests(unittest.TestCase):
    def test_sanitizer_drops_unknown_and_invalid_values(self):
        payload = {
            "schema": SCAN_REDACTION_SCHEMA,
            "status": "structure_detected",
            "page_size": [100, 100],
            "pixels": "MARKER_PIXELS",
            "boxes": [
                {"box_id": "box_01", "bbox": [1, 2, 3, 4], "status": "evil", "best_channel": "MARKER_CHANNEL", "text": "MARKER_TEXT", "contrast_ratio": -4},
                {"box_id": "../x", "bbox": [1, 2, 3, 4]},
                {"box_id": "box_02", "bbox": [1, 2]},
            ],
        }

        safe = sanitized_scan_redaction(payload)

        self.assertNotIn("MARKER_", json.dumps(safe))
        self.assertEqual(len(safe["boxes"]), 1)
        self.assertEqual(safe["boxes"][0]["status"], "uniform")
        self.assertIsNone(safe["boxes"][0]["best_channel"])
        self.assertEqual(safe["boxes"][0]["contrast_ratio"], 0.0)
        self.assertEqual(safe["status"], "boxes_uniform")
        self.assertIsNone(sanitized_scan_redaction({"schema": "other"}))

    def test_document_summary_ranks_pages(self):
        pages = [
            (1, analyze_scan_redactions(build_scan_page("opaque_marker"))),
            (2, analyze_scan_redactions(build_scan_page("dye_marker_over_toner"))),
            (3, None),
        ]

        summary = scan_redaction_document_summary(pages)

        self.assertEqual(summary["status"], "structure_detected")
        self.assertEqual(summary["page_count"], 2)
        self.assertEqual(summary["box_count"], 4)
        self.assertEqual(summary["structure_pages"], [2])
        self.assertEqual(sanitized_scan_redaction_document(summary), summary)
        self.assertIn("Seiten mit Struktur 2", format_scan_redaction_line(summary))
        self.assertIsNone(scan_redaction_document_summary([(1, None)]))

    def test_structure_creates_review_finding(self):
        structure = {"scan_redaction": analyze_scan_redactions(build_scan_page("dye_marker_over_toner"))}
        uniform = {"scan_redaction": analyze_scan_redactions(build_scan_page("opaque_marker"))}

        self.assertIn("scan_redaction_structure", [item.code for item in _findings_from_result(structure)])
        self.assertNotIn("scan_redaction_structure", [item.code for item in _findings_from_result(uniform)])


class ScanRedactionExportTests(unittest.TestCase):
    def setUp(self):
        self._temporary = tempfile.TemporaryDirectory(prefix="scan-redaction-")
        self.root = Path(self._temporary.name)

    def tearDown(self):
        self._temporary.cleanup()

    def result(self, kind: str, name: str) -> dict:
        image = build_scan_page(kind)
        path = self.root / f"{name}.png"
        cv2.imwrite(str(path), image)
        return {"name": name, "paths": {"00_original": str(path)}, "scan_redaction": analyze_scan_redactions(image)}

    def test_export_writes_structured_boxes_only_by_default(self):
        results = [self.result("opaque_marker", "deckend"), self.result("dye_marker_over_toner", "edding")]

        target = export_scan_redactions(results, self.root / "export")
        manifest = json.loads((target / "manifest.json").read_text(encoding="utf-8"))

        self.assertIn("CAUTION", manifest["notice"])
        self.assertEqual([page["page_id"] for page in manifest["pages"]], ["page_0002_edding"])
        files = sorted(item.name for item in target.iterdir())
        self.assertTrue(any(name.endswith("_mirrored.png") for name in files))
        self.assertTrue(any(name.endswith("_original.png") for name in files))
        self.assertEqual(manifest["artifact_count"], len([name for name in files if name.endswith(".png")]))

    def test_export_can_include_uniform_boxes_and_refuses_existing_target(self):
        results = [self.result("opaque_marker", "deckend")]

        target = export_scan_redactions(results, self.root / "all", include_uniform=True)

        self.assertEqual(len(json.loads((target / "manifest.json").read_text())["pages"]), 1)

        with self.assertRaises(FileExistsError):
            export_scan_redactions(results, target)


class ScanRedactionPresentationTests(unittest.TestCase):
    def test_html_section_escapes_and_lists_boxes(self):
        page_payload = analyze_scan_redactions(build_scan_page("dye_marker_over_toner"))
        document = {
            "scan_redaction": scan_redaction_document_summary([(1, page_payload)]),
            "pages": [{"page_number": "<b>1</b>", "scan_redaction": page_payload}],
        }

        html = scan_redaction_section(document)

        self.assertIn("Scan-Schwärzungen", html)
        self.assertIn("&lt;b&gt;1&lt;/b&gt;", html)
        self.assertEqual(scan_redaction_section({}), "")

    def test_dashboard_renders_section_with_escaping(self):
        self.assertIn("renderScanRedaction(\n                    documentResult.scan_redaction", DASHBOARD_HTML)
        function = DASHBOARD_HTML.split("function renderScanRedaction", 1)[1].split(
            "function renderImageRecoverability", 1
        )[0]

        for field in (
            "lookupLabel(SCAN_REDACTION_STATUS_LABELS, summary.status)",
            "summary.box_count",
            "page.page_number",
            "box.box_id",
            "box.status",
            "box.best_channel",
            "box.aligned_component_count",
            "box.contrast_ratio",
            "summary.notice",
        ):
            self.assertIn("escapeHtml(" + field, function, field)

    def test_cli_flags(self):
        import forensic_suite_cli

        parser = forensic_suite_cli.build_parser()

        self.assertIsNone(parser.parse_args([]).export_scan_redactions)
        self.assertFalse(parser.parse_args([]).export_all_scan_boxes)

        import contextlib
        import io

        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            forensic_suite_cli.main(["--export-all-scan-boxes"])


if __name__ == "__main__":
    unittest.main()
