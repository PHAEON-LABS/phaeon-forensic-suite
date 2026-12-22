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


class OverlayKindTests(CrossDocumentFixture):
    def test_white_box_over_removed_line_discloses(self):
        redacted = self.pdf("white", removed=(1,), box_kind="white", document_id=b"W" * 16)
        original = self.pdf("original", document_id=b"W" * 16)

        payload = analyze_cross_document_set([redacted, original])

        self.assertEqual(payload["status"], "disclosure_detected")
        self.assertEqual(payload["disclosed_region_count"], 1)
        kinds = payload["pairs"][0]["disclosed_region_kinds"]
        self.assertEqual(kinds, {"black": 0, "white": 1, "image": 0})

    def test_white_background_under_text_is_not_a_redaction(self):
        page = extract_pdf_text_layers(self.pdf("cells", background=(1, 2)))["pages"][0]

        self.assertEqual(page["overlays"], [])

        edited = self.pdf("edited", lines=(*LINES[:1], "Ganz anderer Inhalt hier", *LINES[2:]), background=(1,), document_id=b"E" * 16)
        original = self.pdf("original", background=(1,), document_id=b"E" * 16)
        payload = analyze_cross_document_set([edited, original])

        self.assertEqual(payload["disclosed_region_count"], 0)

    def test_dark_image_over_line_counts_as_overlay(self):
        covered = self.pdf("image", covered=(2,), box_kind="image", document_id=b"I" * 16)
        page = extract_pdf_text_layers(covered)["pages"][0]

        self.assertEqual(page["overlay_kinds"], ["image"])
        self.assertTrue(any(fragment["covered"] for fragment in page["fragments"]))

        removed = self.pdf("image-removed", removed=(1,), box_kind="image", document_id=b"I" * 16)
        original = self.pdf("original", document_id=b"I" * 16)
        payload = analyze_cross_document_set([removed, original])

        self.assertEqual(payload["pairs"][0]["disclosed_region_kinds"]["image"], 1)

    def test_image_overlay_is_flagged_in_single_document_recoverability(self):
        from forensic_suite.engines.pdf_structure import analyze_pdf_structure

        result = analyze_pdf_structure(self.pdf("image", covered=(2,), box_kind="image"))
        candidates = [
            item
            for page in result["pages"]
            for item in page["overlay_candidates"]
        ]

        self.assertTrue(any(item.get("source") == "image" for item in candidates))
        self.assertGreater(result["pages"][0]["text_overlay_overlap_count"], 0)

    def test_sanitizer_bounds_region_kinds(self):
        from forensic_suite.core.cross_document import sanitized_cross_document_payload

        payload = sanitized_cross_document_payload(
            {"schema": "cross_document_correlation_v1", "pairs": [{"source_id": "doc-1", "other_id": "doc-2", "disclosed_region_kinds": {"white": -4, "image": "x", "evil": 9}}]}
        )

        self.assertEqual(payload["pairs"][0]["disclosed_region_kinds"], {"black": 0, "white": 0, "image": 0})


class ShiftedLayoutTests(CrossDocumentFixture):
    def findings(self, first, second):
        from forensic_suite.core.cross_document import _analyze

        payload, findings = _analyze([first, second], keep_text=True)
        return payload, [
            (item["source"]["document_name"], item["alignment"], [fragment.get("text") for fragment in item["_fragments"]])
            for item in findings
        ]

    def test_inserted_header_line_is_followed_by_shift(self):
        redacted = self.pdf("a-redacted", removed=(1,), document_id=LINEAGE)
        other = self.pdf("b-other", header_lines=("Entwurfsfassung",), x_offset=15, document_id=LINEAGE)

        payload, findings = self.findings(redacted, other)

        self.assertEqual(findings, [("a-redacted.pdf", "shifted_geometry", [LINES[1]])])
        self.assertEqual(payload["pairs"][0]["shifted_layout_region_count"], 1)
        self.assertNotIn(LINES[1], serialized(payload))

    def test_changed_line_spacing_is_followed_through_the_text(self):
        redacted = self.pdf("a-redacted", removed=(1, 2), document_id=LINEAGE)
        other = self.pdf("b-other", line_spacing=29, document_id=LINEAGE)

        _, findings = self.findings(redacted, other)

        self.assertEqual(findings, [("a-redacted.pdf", "text_sequence", [LINES[1], LINES[2]])])

    def test_versions_redacting_different_lines_disclose_each_other(self):
        first = self.pdf("a-first", removed=(1,), document_id=LINEAGE)
        second = self.pdf("b-second", removed=(2,), line_spacing=29, document_id=LINEAGE)

        _, findings = self.findings(first, second)

        self.assertEqual(
            sorted(findings),
            [("a-first.pdf", "text_sequence", [LINES[1]]), ("b-second.pdf", "text_sequence", [LINES[2]])],
        )

    def test_shifted_versions_with_the_same_redaction_disclose_nothing(self):
        first = self.pdf("a-first", removed=(1,), document_id=LINEAGE)
        second = self.pdf("b-second", removed=(1,), header_lines=("Entwurfsfassung",), line_spacing=27, document_id=LINEAGE)

        payload, findings = self.findings(first, second)

        self.assertEqual(findings, [])
        self.assertEqual(payload["status"], "related_no_disclosure")

    def test_edited_text_next_to_a_box_is_not_attributed(self):
        edited = (LINES[0], "Abschnitt vollstaendig neu formuliert", *LINES[2:])
        first = self.pdf("a-first", lines=edited, removed=(2,), document_id=LINEAGE)
        second = self.pdf("b-second", line_spacing=29, document_id=LINEAGE)

        _, findings = self.findings(first, second)

        self.assertEqual(findings, [])

    def test_same_line_text_objects_keep_their_positions(self):
        from pypdf import PdfReader, PdfWriter

        from forensic_suite.core.pdf_validation_corpus import _add_basic_page, _write_pdf
        from forensic_suite.engines.pdf_structure import _pypdf_page_inventory

        path = self.root / "same-line.pdf"
        writer = PdfWriter()
        _add_basic_page(
            writer,
            b"BT /F1 12 Tf 100 700 Td (Eins) Tj ET\n0 g 150 696 40 18 re f\nBT /F1 12 Tf 200 700 Td (Zwei) Tj ET\n",
        )
        _write_pdf(writer, path)
        inventory = _pypdf_page_inventory(PdfReader(path).pages[0], page_number=1, collect_text_layer=True)

        boxes = {fragment["text"]: fragment["bbox"][0] for fragment in inventory["_text_layer"]["fragments"]}
        self.assertEqual(boxes, {"Eins": 100.0, "Zwei": 200.0})


class RegionDetailSummaryTests(CrossDocumentFixture):
    def test_summary_names_white_boxes_and_shifted_layout(self):
        from forensic_suite.core.cross_document import format_cross_document_summary

        redacted = self.pdf("a-redacted", removed=(1,), box_kind="white", document_id=LINEAGE)
        other = self.pdf("b-other", header_lines=("Entwurfsfassung",), document_id=LINEAGE)
        summary = format_cross_document_summary(analyze_cross_document_set([redacted, other]))

        self.assertIn("davon 1 weiße Balken, 1 über verschobenes Layout zugeordnet", summary)
