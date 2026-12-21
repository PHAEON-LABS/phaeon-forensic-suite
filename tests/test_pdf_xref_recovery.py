import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import pikepdf

from forensic_suite.core.pdf_recoverability import RECOVERY_CONFIRMED
from forensic_suite.core.pdf_validation_corpus import CORPUS_CASES
from forensic_suite.engines.pdf_structure import (
    PdfStructureError,
    analyze_pdf_structure,
)


BUILDERS = {case.name: case.builder for case in CORPUS_CASES}


def _build(name: str, directory: Path) -> Path:
    path = directory / f"{name}.pdf"
    BUILDERS[name](path)
    return path


class XrefRecoveryTests(unittest.TestCase):
    def test_shifted_xref_offsets_are_reconstructed_and_reported(self):
        with tempfile.TemporaryDirectory(prefix="forensic-xref-") as temporary:
            directory = Path(temporary)
            path = _build("damaged_xref_overlay", directory)
            before = path.read_bytes()
            result = analyze_pdf_structure(path)
            after = path.read_bytes()
            serialized = json.dumps(result, ensure_ascii=False)

        page = result["pages"][0]

        self.assertEqual(before, after)
        self.assertEqual(page["pdf_recoverability"]["status"], RECOVERY_CONFIRMED)
        self.assertGreaterEqual(result["summary"]["xref_anomalies"], 1)
        self.assertEqual(page["structure"]["xref_reconstructed_count"], 1)
        self.assertIn(
            "xref_reconstructed",
            {
                signal["id"]
                for signal in page["pdf_recoverability"]["structure_context"]["signals"]
            },
        )
        self.assertTrue(result["warnings"][0].startswith("Querverweistabelle beschädigt"))
        self.assertNotIn(temporary, serialized)

    def test_object_streams_are_analyzed_without_reconstruction(self):
        with tempfile.TemporaryDirectory(prefix="forensic-xref-") as temporary:
            result = analyze_pdf_structure(_build("object_stream_overlay", Path(temporary)))

        page = result["pages"][0]

        self.assertEqual(page["pdf_recoverability"]["status"], RECOVERY_CONFIRMED)
        self.assertGreaterEqual(result["summary"]["object_streams"], 1)
        self.assertEqual(page["structure"]["xref_reconstructed_count"], 0)

    def test_intact_file_is_opened_strictly(self):
        with tempfile.TemporaryDirectory(prefix="forensic-xref-") as temporary:
            result = analyze_pdf_structure(_build("black_overlay_redaction", Path(temporary)))

        self.assertEqual(result["pages"][0]["structure"]["xref_reconstructed_count"], 0)
        self.assertEqual(result["summary"]["xref_anomalies"], 0)
        self.assertEqual(result["warnings"], [])

    def test_unreconstructible_structure_raises_path_free_error(self):
        original_open = pikepdf.Pdf.open

        def failing_open(*args, **kwargs):
            raise pikepdf.PdfError(f"{args[0]}: unreadable")

        with tempfile.TemporaryDirectory(prefix="forensic-xref-") as temporary:
            path = _build("black_overlay_redaction", Path(temporary))

            with patch.object(pikepdf.Pdf, "open", side_effect=failing_open):
                with self.assertRaises(PdfStructureError) as context:
                    analyze_pdf_structure(path)

        self.assertIs(pikepdf.Pdf.open, original_open)
        self.assertNotIn(temporary, str(context.exception))


if __name__ == "__main__":
    unittest.main()
