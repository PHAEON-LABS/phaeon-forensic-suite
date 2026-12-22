from __future__ import annotations

import importlib.util
import json
import tempfile
import unittest

from forensic_suite.engines.scan_redaction_ocr import ocr_available
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

import cv2

from forensic_suite.core import analysis_settings, plaintext_results
from forensic_suite.core.cross_document import cross_document_disclosure_texts
from forensic_suite.core.document_results import DocumentAnalysisResult, PageAnalysisResult
from forensic_suite.core.pdf_validation_corpus import build_document_version_pdf
from forensic_suite.core.plaintext_results import (
    clear_plaintext_results,
    document_key,
    format_plaintext_document,
    load_all_plaintext,
    load_plaintext_document,
    plaintext_image_path,
    plaintext_mode_enabled,
    set_plaintext_mode,
    write_plaintext_results,
)
from forensic_suite.core.scan_redaction_fixtures import build_scan_page
from forensic_suite.engines.scan_redaction import analyze_scan_redactions
from forensic_suite.server.dashboard import DASHBOARD_HTML

LINES = (
    "Vereinbarung zwischen Auftraggeber und Auftragnehmer",
    "MARKER_REMOVED_NAME",
    "MARKER_COVERED_NUMBER 0301",
    "Vergütung pauschal nach Anlage",
)


class PlaintextFixture(unittest.TestCase):
    def setUp(self):
        self._temporary = tempfile.TemporaryDirectory(prefix="plaintext-")
        self.root = Path(self._temporary.name)
        self.settings_file = self.root / "settings.json"
        patcher = mock.patch.object(analysis_settings, "SETTINGS_FILE", self.settings_file)
        patcher.start()
        self.addCleanup(patcher.stop)

    def tearDown(self):
        self._temporary.cleanup()

    def pdf_document(self, name: str, **kwargs) -> DocumentAnalysisResult:
        path = self.root / name
        build_document_version_pdf(path, LINES, **kwargs)
        return DocumentAnalysisResult(
            source_name=name,
            pages=(PageAnalysisResult(page_number=1, source_kind="pdf"),),
            metadata={"source_kind": "pdf", "source_path": str(path)},
        )

    def scan_document(self, name: str, kind: str) -> DocumentAnalysisResult:
        image = build_scan_page(kind)
        image_path = self.root / f"{name}.png"
        cv2.imwrite(str(image_path), image)
        page = PageAnalysisResult(
            page_number=1,
            source_kind="image",
            metadata={
                "raw_result": {"paths": {"00_original": str(image_path)}},
                "scan_redaction": analyze_scan_redactions(image),
            },
        )
        return DocumentAnalysisResult(source_name=name, pages=(page,), metadata={"source_kind": "image"})


class PlaintextModeSettingTests(PlaintextFixture):
    def test_mode_is_off_by_default_and_persists(self):
        self.assertFalse(plaintext_mode_enabled())

        set_plaintext_mode(True)

        self.assertTrue(plaintext_mode_enabled())
        self.assertTrue(json.loads(self.settings_file.read_text())["plaintext_mode"])
        self.assertFalse(plaintext_mode_enabled(False))
        set_plaintext_mode(False)
        self.assertTrue(plaintext_mode_enabled(True))


class PlaintextStoreTests(PlaintextFixture):
    def test_store_holds_recovered_disclosed_and_scan_content(self):
        documents = [
            self.pdf_document("fassung-a.pdf", removed=(1,), covered=(2,)),
            self.pdf_document("fassung-b.pdf"),
            self.scan_document("scan", "dye_marker_over_toner"),
        ]
        target = self.root / "reports" / "klartext"

        index = write_plaintext_results(documents, target)
        stored = {item["document_name"]: item for item in load_all_plaintext(target)}

        self.assertEqual([item["document_name"] for item in index["documents"]], ["fassung-a.pdf", "fassung-b.pdf", "scan"])
        first = stored["fassung-a.pdf"]
        self.assertEqual(first["recovered_text"][0]["lines"], [LINES[2]])
        disclosed = [line for item in first["cross_document"] for line in item["lines"]]
        self.assertIn(LINES[1], disclosed)
        self.assertEqual(first["cross_document"][0]["other_document_name"], "fassung-b.pdf")
        self.assertFalse(stored["fassung-b.pdf"]["has_content"])
        boxes = stored["scan"]["scan_boxes"]
        self.assertEqual(len(boxes), 2)

        for image in boxes[0]["images"]:
            self.assertIsNotNone(plaintext_image_path(target, image["file"]))

        self.assertIn("mirrored", boxes[0]["images"][-1]["label"])

        if ocr_available():
            self.assertEqual(boxes[0]["ocr"]["lines"], ["Ansprechpartner Erika Beispiel"])
            self.assertIn("Texterkennung (Vorschlag", format_plaintext_document(stored["scan"]))

    def test_store_is_rebuilt_and_cleared(self):
        target = self.root / "klartext"
        write_plaintext_results([self.scan_document("scan", "dye_marker_over_toner")], target)
        write_plaintext_results([self.scan_document("plain", "opaque_marker")], target)

        self.assertEqual([item["document_name"] for item in load_all_plaintext(target)], ["plain"])
        self.assertEqual(len(list(target.glob("*.png"))), 0)

        clear_plaintext_results(target)

        self.assertFalse(target.exists())
        self.assertEqual(load_all_plaintext(target), [])

    def test_lookups_refuse_foreign_paths(self):
        target = self.root / "klartext"
        write_plaintext_results([self.scan_document("scan", "dye_marker_over_toner")], target)
        (self.root / "outside.png").write_bytes(b"x")

        for name in ("../outside.png", "outside.png", "index.json", "0000000000000000_x.png", "/etc/passwd"):
            self.assertIsNone(plaintext_image_path(target, name), name)

        self.assertIsNone(load_plaintext_document(target, "../index"))
        self.assertIsNotNone(load_plaintext_document(target, document_key("scan")))

    def test_disclosure_texts_name_source_paths(self):
        first = self.root / "a.pdf"
        second = self.root / "b.pdf"
        build_document_version_pdf(first, LINES, removed=(1,))
        build_document_version_pdf(second, LINES)

        items = cross_document_disclosure_texts([second, first])

        self.assertEqual(items[0]["source_path"], str(first.resolve()))
        self.assertEqual(items[0]["lines"], [LINES[1]])

    def test_text_rendering(self):
        document = {
            "document_name": "a.pdf",
            "recovered_text": [{"page_number": 2, "lines": ["unter Balken"]}],
            "cross_document": [{"page_number": 1, "other_document_name": "b.pdf", "other_page_number": 1, "lines": ["offen"]}],
            "scan_boxes": [{"page_number": 1}],
        }

        text = format_plaintext_document(document)

        self.assertIn("Seite 2: Text unter Abdeckung", text)
        self.assertIn("unter Balken", text)
        self.assertIn("lesbar in b.pdf", text)
        self.assertIn("Scan-Balken mit Ausschnitten: 1", text)
        self.assertIn("Kein freigelegter Inhalt.", format_plaintext_document({"document_name": "x"}))


class PlaintextServerTests(PlaintextFixture):
    def setUp(self):
        super().setUp()

        if importlib.util.find_spec("fastapi") is None:
            self.skipTest("FastAPI ist in dieser Testumgebung nicht installiert.")

        from forensic_suite.server import api

        self.api = api
        patcher = mock.patch.object(api, "REPORT_DIR", self.root / "reports")
        patcher.start()
        self.addCleanup(patcher.stop)
        write_plaintext_results(
            [self.scan_document("scan", "dye_marker_over_toner")],
            self.root / "reports" / plaintext_results.PLAINTEXT_DIR_NAME,
        )

    def test_endpoints_follow_mode(self):
        self.assertEqual(self.api.plaintext_results(_=True), {"enabled": False, "documents": []})

        with self.assertRaises(self.api.HTTPException):
            self.api.plaintext_image(f"{document_key('scan')}_p0001_box_01_original.png", _=True)

        self.assertEqual(self.api.plaintext_mode(self.api.PlaintextModeRequest(enabled=True), _=True), {"enabled": True})
        data = self.api.plaintext_results(_=True)
        file_name = data["documents"][0]["scan_boxes"][0]["images"][0]["file"]

        self.assertTrue(data["enabled"])
        self.assertTrue(str(self.api.plaintext_image(file_name, _=True).path).endswith(file_name))

        with self.assertRaises(self.api.HTTPException):
            self.api.plaintext_image("../settings.json", _=True)

    def test_network_access_needs_token(self):
        request = lambda host: SimpleNamespace(client=SimpleNamespace(host=host), headers={})

        self.assertTrue(self.api.require_plaintext_access(request("127.0.0.1"), _=True))

        with mock.patch.dict("os.environ", {"FORENSIC_API_TOKEN": ""}):
            with self.assertRaises(self.api.HTTPException) as context:
                self.api.require_plaintext_access(request("192.168.1.20"), _=True)

        self.assertEqual(context.exception.status_code, 403)

        with mock.patch.dict("os.environ", {"FORENSIC_API_TOKEN": "secret-token"}):
            self.assertTrue(self.api.require_plaintext_access(request("192.168.1.20"), _=True))

    def test_document_results_stay_privacy_safe(self):
        set_plaintext_mode(True)
        configuration = self.api.configuration(_=True)

        self.assertTrue(configuration["plaintext_mode"])
        self.assertNotIn("raw_text", json.dumps(self.api.cross_document(_=True)))


class PlaintextDashboardTests(unittest.TestCase):
    def test_dashboard_renders_plaintext_escaped(self):
        self.assertIn('id="plaintextMode"', DASHBOARD_HTML)
        self.assertIn("renderPlaintext(documentResult.document_name)", DASHBOARD_HTML)
        function = DASHBOARD_HTML.split("function renderPlaintext(documentName)", 1)[1].split(
            "async function loadPlaintextImages", 1
        )[0]

        for field in (
            "page.page_number",
            "item.other_document_name",
            "item.other_page_number",
            "box.box_id",
            "box.status",
            "image.file",
            "image.label",
        ):
            self.assertIn("escapeHtml(" + field, function, field)

        self.assertIn("map((line) => escapeHtml(line))", DASHBOARD_HTML)
        self.assertIn("/api/klartext/image/\" + encodeURIComponent(file)", DASHBOARD_HTML)


class PlaintextCliTests(PlaintextFixture):
    def test_cli_flags(self):
        import forensic_suite_cli

        parser = forensic_suite_cli.build_parser()

        self.assertFalse(parser.parse_args([]).klartext)
        self.assertTrue(parser.parse_args(["--klartext"]).klartext)
        self.assertEqual(parser.parse_args(["--klartext-modus", "an"]).klartext_modus, "an")


@unittest.skipIf(importlib.util.find_spec("PySide6") is None, "PySide6 nicht installiert")
class PlaintextDesktopTests(PlaintextFixture):
    def test_widget_shows_text_as_plain_text_and_images(self):
        import os

        os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
        from PySide6.QtWidgets import QApplication, QLabel, QPlainTextEdit

        from forensic_suite.gui.plaintext_view import build_plaintext_widget

        application = QApplication.instance() or QApplication([])
        target = self.root / "klartext"
        write_plaintext_results(
            [
                self.pdf_document("fassung-a.pdf", removed=(1,), covered=(2,)),
                self.pdf_document("fassung-b.pdf"),
                self.scan_document("<i>scan", "dye_marker_over_toner"),
            ],
            target,
        )

        widget = build_plaintext_widget(load_all_plaintext(target), target)
        texts = [block.toPlainText() for block in widget.findChildren(QPlainTextEdit)]
        labels = widget.findChildren(QLabel)

        self.assertIn(LINES[2], texts)
        self.assertTrue(any(LINES[1] in text for text in texts))
        self.assertTrue(any(label.text() == "<i>scan" and label.textFormat().name == "PlainText" for label in labels))
        self.assertTrue(any(label.pixmap() is not None and not label.pixmap().isNull() for label in labels))
        disabled = build_plaintext_widget([], target, enabled=False)
        self.assertIn("Klartext-Modus ist aus", disabled.findChildren(QLabel)[0].text())
        self.assertIsNotNone(application)


if __name__ == "__main__":
    unittest.main()
