from __future__ import annotations

import importlib.util
import json
import re
import tempfile
import unittest
from pathlib import Path

from forensic_suite.core import cross_document
from forensic_suite.core.cross_document import (
    CROSS_DOCUMENT_RESULT_NAME,
    CROSS_DOCUMENT_SCHEMA,
    analyze_cross_document_set,
    format_cross_document_summary,
    load_cross_document_result,
    sanitized_cross_document_payload,
    write_cross_document_disclosures,
    write_cross_document_result,
)
from forensic_suite.core.pdf_validation_corpus import build_document_version_pdf
from forensic_suite.engines.pdf_structure import extract_pdf_text_layers
from forensic_suite.reports.html_report import cross_document_section
from forensic_suite.server.dashboard import DASHBOARD_HTML


LINES = (
    "Vereinbarung zwischen Auftraggeber und Auftragnehmer",
    "MARKER_CONTACT_PERSON_NAME",
    "MARKER_DIRECT_DIAL_NUMBER 0301",
    "Vergütung pauschal nach Anlage",
)
OTHER_LINES = (
    "Protokoll der Sitzung des Gartenvereins",
    "Tagesordnung Wahl des Kassenwarts",
    "Termin naechste Sitzung im Herbst",
    "Anwesend sieben Mitglieder des Vorstands",
)
LINEAGE = b"0123456789abcdef"


def serialized(value) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True)


class CrossDocumentFixture(unittest.TestCase):
    def setUp(self):
        self._temporary = tempfile.TemporaryDirectory(prefix="cross-document-")
        self.root = Path(self._temporary.name)

    def tearDown(self):
        self._temporary.cleanup()

    def pdf(self, name, lines=LINES, **kwargs) -> Path:
        path = self.root / f"{name}.pdf"
        build_document_version_pdf(path, lines, **kwargs)
        return path


class TextLayerTests(CrossDocumentFixture):
    def test_text_layer_marks_covered_text_and_black_overlays(self):
        path = self.pdf("covered", removed=(1,), covered=(2,))
        page = extract_pdf_text_layers(path)["pages"][0]

        texts = {fragment["text"]: fragment["covered"] for fragment in page["fragments"]}
        self.assertNotIn(LINES[1], texts)
        self.assertTrue(texts[LINES[2]])
        self.assertFalse(texts[LINES[0]])
        self.assertEqual(len(page["overlays"]), 2)

    def test_trailer_identifier_is_read(self):
        layers = extract_pdf_text_layers(self.pdf("lineage", document_id=LINEAGE))
        self.assertEqual(layers["identifiers"]["trailer_id"], LINEAGE.hex())


class CrossDocumentAnalysisTests(CrossDocumentFixture):
    def test_related_version_discloses_removed_text(self):
        redacted = self.pdf("a-redacted", removed=(1, 2), document_id=LINEAGE)
        original = self.pdf("b-original", document_id=LINEAGE)

        payload = analyze_cross_document_set([original, redacted])

        self.assertEqual(payload["schema"], CROSS_DOCUMENT_SCHEMA)
        self.assertEqual(payload["status"], "disclosure_detected")
        self.assertEqual(payload["disclosed_region_count"], 2)
        pair = payload["pairs"][0]
        self.assertEqual((pair["source_id"], pair["other_id"]), ("doc-1", "doc-2"))
        self.assertEqual(pair["origin_state"], "same_lineage")
        self.assertIn("shared_document_identifier", pair["origin_evidence"])
        self.assertIn("text_overlap_high", pair["origin_evidence"])
        self.assertEqual(pair["disclosed_pages"], [1])
        self.assertEqual(payload["origin_groups"][0]["document_ids"], ["doc-1", "doc-2"])

    def test_payload_contains_no_text_identifiers_or_digests(self):
        redacted = self.pdf("a-redacted", removed=(1, 2), document_id=LINEAGE)
        original = self.pdf("b-original", document_id=LINEAGE)

        text = serialized(analyze_cross_document_set([redacted, original]))

        self.assertNotIn("MARKER_", text)
        self.assertNotIn("Vereinbarung", text)
        self.assertNotIn(LINEAGE.hex(), text)
        self.assertNotIn('"digest"', text)
        self.assertIsNone(re.search(r"[0-9a-f]{32}", text))

    def test_text_under_box_in_other_version_is_not_a_cross_document_disclosure(self):
        first = self.pdf("first", removed=(1, 2))
        second = self.pdf("second", removed=(1,), covered=(2,))

        payload = analyze_cross_document_set([first, second])

        self.assertEqual(payload["status"], "related_no_disclosure")
        self.assertEqual(payload["disclosed_region_count"], 0)

    def test_disclosure_marks_text_also_recoverable_in_redacted_version(self):
        covered = self.pdf("a-covered", covered=(2,))
        original = self.pdf("b-original")

        payload = analyze_cross_document_set([covered, original])

        self.assertEqual(payload["status"], "disclosure_detected")
        self.assertEqual(payload["pairs"][0]["also_recoverable_region_count"], 1)

    def test_unrelated_document_with_text_under_box_position_is_ignored(self):
        redacted = self.pdf("redacted", removed=(1, 2))
        unrelated = self.pdf("unrelated", lines=OTHER_LINES)

        payload = analyze_cross_document_set([redacted, unrelated])

        self.assertEqual(payload["status"], "no_related_documents")
        self.assertEqual(payload["pairs"], [])
        self.assertEqual(payload["origin_groups"], [])

    def test_fully_redacted_page_matches_only_with_shared_lineage(self):
        everything = tuple(range(len(LINES)))
        with_id = self.pdf("a-all", removed=everything, document_id=LINEAGE)
        original = self.pdf("b-original", document_id=LINEAGE)
        without_id = self.pdf("c-all", removed=everything)

        linked = analyze_cross_document_set([with_id, original])
        unlinked = analyze_cross_document_set([without_id, self.pdf("d-plain")])

        self.assertEqual(linked["disclosed_region_count"], len(LINES))
        self.assertEqual(unlinked["status"], "no_related_documents")

    def test_single_document_is_not_analyzed(self):
        payload = analyze_cross_document_set([self.pdf("only")])

        self.assertEqual(payload["status"], "single_document")
        self.assertEqual(payload["analyzed_document_count"], 0)
        self.assertEqual(payload["documents"][0]["status"], "skipped")

    def test_unreadable_document_is_reported_and_others_compared(self):
        broken = self.root / "broken.pdf"
        broken.write_bytes(b"not a pdf")
        redacted = self.pdf("redacted", removed=(1,))
        original = self.pdf("original")

        payload = analyze_cross_document_set([broken, redacted, original])

        statuses = {item["document_name"]: item["status"] for item in payload["documents"]}
        self.assertEqual(statuses["broken.pdf"], "unsupported")
        self.assertEqual(payload["analyzed_document_count"], 2)
        self.assertEqual(payload["status"], "disclosure_detected")

    def test_summary_names_documents_without_text(self):
        payload = analyze_cross_document_set([
            self.pdf("a-redacted", removed=(1,)),
            self.pdf("b-original"),
        ])

        summary = format_cross_document_summary(payload)

        self.assertIn("Offenlegung durch andere Fassung", summary)
        self.assertIn("a-redacted.pdf", summary)
        self.assertNotIn("MARKER_", summary)


class CrossDocumentExportTests(CrossDocumentFixture):
    def test_export_writes_disclosed_text_only_on_request(self):
        redacted = self.pdf("a-redacted", removed=(1, 2))
        original = self.pdf("b-original")
        target = self.root / "export" / "cross.txt"

        write_cross_document_disclosures([redacted, original], target)
        text = target.read_text(encoding="utf-8")

        self.assertIn("CAUTION", text)
        self.assertIn(LINES[1], text)
        self.assertIn(LINES[2], text)
        self.assertNotIn(LINES[0], text)
        self.assertIn("redacted_in: a-redacted.pdf", text)

    def test_export_without_disclosure_says_so(self):
        target = self.root / "cross.txt"
        write_cross_document_disclosures([self.pdf("a"), self.pdf("b")], target)
        self.assertIn("No disclosed regions were found.", target.read_text(encoding="utf-8"))


class CrossDocumentSanitizingTests(CrossDocumentFixture):
    def test_unknown_fields_and_invalid_values_are_dropped(self):
        payload = {
            "schema": CROSS_DOCUMENT_SCHEMA,
            "status": "disclosure_detected",
            "document_count": 2,
            "analyzed_document_count": 2,
            "raw_text": "MARKER_SHOULD_BE_DROPPED",
            "documents": [
                {"id": "doc-1", "document_name": "a.pdf", "sha256_prefix": "zz", "status": "evil", "text": "MARKER_X"},
                {"id": "../etc", "document_name": "b.pdf"},
            ],
            "pairs": [
                {
                    "source_id": "doc-1",
                    "other_id": "doc-2",
                    "origin_state": "made_up",
                    "origin_evidence": ["text_overlap_high", "MARKER_EVIDENCE"],
                    "text_overlap": 7,
                    "disclosed_pages": [1, -3, "x"],
                    "_fragments": [{"text": "MARKER_FRAGMENT"}],
                }
            ],
        }

        safe = sanitized_cross_document_payload(payload)

        self.assertNotIn("MARKER_", serialized(safe))
        self.assertEqual(len(safe["documents"]), 1)
        self.assertEqual(safe["documents"][0]["status"], "skipped")
        self.assertEqual(safe["documents"][0]["sha256_prefix"], "")
        self.assertEqual(safe["pairs"][0]["origin_state"], "unrelated")
        self.assertEqual(safe["pairs"][0]["origin_evidence"], ["text_overlap_high"])
        self.assertEqual(safe["pairs"][0]["text_overlap"], 1.0)
        self.assertEqual(safe["pairs"][0]["disclosed_pages"], [1])

    def test_wrong_schema_is_rejected(self):
        self.assertIsNone(sanitized_cross_document_payload({"schema": "other"}))
        self.assertIsNone(sanitized_cross_document_payload(["not", "a", "mapping"]))

    def test_result_file_round_trip(self):
        payload = analyze_cross_document_set([
            self.pdf("a-redacted", removed=(1,)),
            self.pdf("b-original"),
        ])
        target = self.root / CROSS_DOCUMENT_RESULT_NAME

        write_cross_document_result(payload, target)

        self.assertEqual(load_cross_document_result(target), sanitized_cross_document_payload(payload))
        self.assertIsNone(load_cross_document_result(self.root / "missing.json"))

    def test_keyed_digests_change_between_runs(self):
        self.assertNotEqual(
            cross_document._Keyer().digest("same"),
            cross_document._Keyer().digest("same"),
        )


class CrossDocumentPresentationTests(CrossDocumentFixture):
    def test_html_section_escapes_names_and_hides_single_runs(self):
        payload = analyze_cross_document_set([
            self.pdf("a-redacted", removed=(1,)),
            self.pdf("b-original"),
        ])
        payload["documents"][0]["document_name"] = "<script>x</script>.pdf"

        html = cross_document_section(payload)

        self.assertIn("Dokumentübergreifender Abgleich", html)
        self.assertNotIn("<script>", html)
        self.assertEqual(cross_document_section(analyze_cross_document_set([self.pdf("only")])), "")
        self.assertEqual(cross_document_section(None), "")

    def test_dashboard_renders_cross_document_card_with_escaping(self):
        self.assertIn("crossDocumentResults", DASHBOARD_HTML)
        self.assertIn("refreshCrossDocument()", DASHBOARD_HTML)
        function = DASHBOARD_HTML.split("function renderCrossDocument", 1)[1].split(
            "async function refreshCrossDocument", 1
        )[0]

        for field in (
            "lookupLabel(CROSS_DOCUMENT_STATUS_LABELS, result.status)",
            "result.analyzed_document_count",
            "nameOf(pair.source_id)",
            "nameOf(pair.other_id)",
            "lookupLabel(CROSS_DOCUMENT_ORIGIN_LABELS, pair.origin_state)",
            "evidence.join",
            "pair.disclosed_region_count",
            "result.notice",
        ):
            self.assertIn("escapeHtml(" + field, function, field)

    def test_api_returns_sanitized_result(self):
        if importlib.util.find_spec("fastapi") is None:
            self.skipTest("FastAPI ist in dieser Testumgebung nicht installiert.")

        from forensic_suite.server import api as server_api

        payload = analyze_cross_document_set([
            self.pdf("a-redacted", removed=(1,)),
            self.pdf("b-original"),
        ])
        original_report_dir = server_api.REPORT_DIR
        server_api.REPORT_DIR = self.root

        try:
            missing = server_api.cross_document(_=True)
            write_cross_document_result(payload, self.root / CROSS_DOCUMENT_RESULT_NAME)
            present = server_api.cross_document(_=True)
        finally:
            server_api.REPORT_DIR = original_report_dir

        self.assertEqual(missing, {"available": False})
        self.assertTrue(present["available"])
        self.assertEqual(present["result"]["status"], "disclosure_detected")
        self.assertNotIn("MARKER_", serialized(present))



class CrossDocumentCliTests(unittest.TestCase):
    def test_export_flag_is_opt_in(self):
        import forensic_suite_cli

        parser = forensic_suite_cli.build_parser()

        self.assertIsNone(parser.parse_args([]).export_cross_document_text)
        self.assertEqual(
            parser.parse_args(["--export-cross-document-text", "out.txt"]).export_cross_document_text,
            "out.txt",
        )


if __name__ == "__main__":
    unittest.main()
