import json
import tempfile
import unittest
from pathlib import Path

from pypdf import PdfReader

from forensic_suite.core.test_page import (
    TEST_FIELDS,
    candidate_lines,
    evaluate,
    format_evaluation,
    load_answers,
    write_test_kit,
)


def documents_with(lines):
    return [{"document_name": "scan.jpg", "scan_boxes": [{"ocr": {"lines": list(lines)}}]}]


class TestKitTests(unittest.TestCase):
    def setUp(self):
        self._temporary = tempfile.TemporaryDirectory()
        self.root = Path(self._temporary.name)

    def tearDown(self):
        self._temporary.cleanup()

    def test_kit_contains_printable_page_and_answers(self):
        paths = write_test_kit(self.root / "kit")
        text = PdfReader(paths["page"]).pages[0].extract_text()

        for label, value, _ in TEST_FIELDS:
            self.assertIn(label, text)
            self.assertIn(value, text)

        answers = load_answers(paths["answers"])
        self.assertEqual([item["text"] for item in answers], [value for _, value, _ in TEST_FIELDS])

    def test_kit_refuses_non_empty_directory(self):
        (self.root / "voll").mkdir()
        (self.root / "voll" / "datei").write_text("x")

        with self.assertRaises(FileExistsError):
            write_test_kit(self.root / "voll")

    def test_foreign_answer_file_is_rejected(self):
        path = self.root / "fremd.json"
        path.write_text(json.dumps({"schema": "anders"}))

        with self.assertRaises(ValueError):
            load_answers(path)


class EvaluationTests(unittest.TestCase):
    def test_exact_partial_and_missing_fields(self):
        rows = evaluate(
            documents_with(
                [
                    "Ansprechpartnerin Henriette Kowalczyk",
                    "Telefon 0711 4839 2Z71",
                    "Akten 7 0 33",
                ]
            )
        )
        ratings = {row["label"]: row["rating"] for row in rows}

        self.assertEqual(ratings["Feld 1"], "erkannt")
        self.assertEqual(ratings["Feld 2"], "erkannt")
        self.assertEqual(ratings["Feld 3"], "teilweise")
        self.assertEqual(ratings["Feld 6"], "nicht erkannt")
        self.assertEqual(ratings["Feld 8"], "Kontrolle")

    def test_value_inside_longer_line_counts(self):
        rows = evaluate(documents_with(["Feld 4 Vertragsnummer KX-55821-B Stift"]))

        self.assertEqual(rows[3]["rating"], "erkannt")

    def test_output_hides_text_unless_requested(self):
        rows = evaluate(documents_with(["Kennwort Bernsteinfuchs", "Betrag 18.430,00 Euro"]))

        hidden = format_evaluation(rows)
        shown = format_evaluation(rows, show_text=True)

        self.assertNotIn("18.430", hidden)
        self.assertIn("18.430", shown)
        self.assertIn("Erkannt: 1 von 7 geschwärzten Feldern.", hidden)

    def test_candidate_lines_cover_all_sources(self):
        document = {
            "document_name": "a.pdf",
            "recovered_text": [{"lines": ["eins"]}],
            "cross_document": [{"lines": ["zwei"]}],
            "scan_boxes": [{"ocr": {"lines": ["drei"]}}, {"images": []}],
        }

        self.assertEqual(
            [(line["source"], line["text"]) for line in candidate_lines([document])],
            [("pdf_text", "eins"), ("other_version", "zwei"), ("scan_ocr", "drei")],
        )
