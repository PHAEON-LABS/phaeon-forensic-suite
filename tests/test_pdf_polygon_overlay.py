import tempfile
import unittest
from pathlib import Path

from pypdf import PdfWriter
from pypdf.generic import (
    ArrayObject,
    DecodedStreamObject,
    DictionaryObject,
    FloatObject,
    NameObject,
)

from forensic_suite.core.pdf_recoverability import (
    RECOVERY_CONFIRMED,
    RECOVERY_NO_CONTENT,
)
from forensic_suite.core.pdf_validation_corpus import (
    PDF_TEXT_COMMAND,
    _add_basic_page,
    _write_pdf,
)
from forensic_suite.engines.pdf_structure import analyze_pdf_structure


BOX = [95.0, 688.0, 305.0, 716.0]
POLYGON = b"0 g 95 688 m 305 688 l 305 716 l 95 716 l h f\n"


def _analyze(content: bytes, resources: DictionaryObject | None = None) -> dict:
    with tempfile.TemporaryDirectory(prefix="forensic-polygon-") as temporary:
        path = Path(temporary) / "polygon.pdf"
        writer = PdfWriter()
        _add_basic_page(writer, content, resources=resources)
        _write_pdf(writer, path)
        return analyze_pdf_structure(path)["pages"][0]


def _status(page: dict) -> str:
    return page["pdf_recoverability"]["status"]


class PolygonOverlayTests(unittest.TestCase):
    def test_closed_rectangular_polygon_after_text_is_confirmed(self):
        page = _analyze(PDF_TEXT_COMMAND + POLYGON)

        self.assertEqual(page["overlay_candidates"][0]["bbox"], BOX)
        self.assertEqual(_status(page), RECOVERY_CONFIRMED)

    def test_open_polygon_is_closed_by_fill(self):
        page = _analyze(PDF_TEXT_COMMAND + b"0 g 95 688 m 305 688 l 305 716 l 95 716 l f\n")

        self.assertEqual(page["overlay_candidates"][0]["bbox"], BOX)
        self.assertEqual(_status(page), RECOVERY_CONFIRMED)

    def test_explicit_closing_point_is_accepted(self):
        page = _analyze(
            PDF_TEXT_COMMAND
            + b"0 g 95 688 m 305 688 l 305 716 l 95 716 l 95 688 l h f\n"
        )

        self.assertEqual(page["overlay_candidates"][0]["bbox"], BOX)

    def test_polygon_background_before_text_is_not_recoverable(self):
        page = _analyze(POLYGON + PDF_TEXT_COMMAND)

        self.assertEqual(page["overlay_candidate_count"], 1)
        self.assertEqual(page["text_overlay_overlap_count"], 0)
        self.assertEqual(_status(page), RECOVERY_NO_CONTENT)

    def test_stroked_polygon_is_not_an_overlay(self):
        page = _analyze(PDF_TEXT_COMMAND + b"0 G 95 688 m 305 688 l 305 716 l 95 716 l h S\n")

        self.assertEqual(page["filled_rectangle_count"], 0)
        self.assertEqual(_status(page), RECOVERY_NO_CONTENT)

    def test_non_rectangular_polygons_are_not_treated_as_boxes(self):
        for shape in (
            b"0 g 95 688 m 305 690 l 305 716 l 95 716 l h f\n",
            b"0 g 200 680 m 320 702 l 200 724 l 80 702 l h f\n",
            b"0 g 95 688 m 305 716 l 305 688 l 95 716 l h f\n",
            b"0 g 95 688 m 305 688 l 305 716 l h f\n",
        ):
            with self.subTest(shape=shape):
                page = _analyze(PDF_TEXT_COMMAND + shape)
                self.assertEqual(page["filled_rectangle_count"], 0)

    def test_curved_subpath_is_never_a_box(self):
        page = _analyze(
            PDF_TEXT_COMMAND
            + b"0 g 95 688 m 305 688 l 305 700 305 710 305 716 c 95 716 l h f\n"
        )

        self.assertEqual(page["filled_rectangle_count"], 0)

    def test_quarter_turn_transform_keeps_polygon_rectangular(self):
        page = _analyze(
            PDF_TEXT_COMMAND
            + b"q 0 1 -1 0 305 688 cm 0 g 0 0 m 28 0 l 28 210 l 0 210 l h f Q\n"
        )

        self.assertEqual(page["overlay_candidates"][0]["bbox"], BOX)
        self.assertEqual(_status(page), RECOVERY_CONFIRMED)

    def test_polygon_and_re_in_one_path_are_both_painted(self):
        page = _analyze(
            PDF_TEXT_COMMAND
            + b"0 g 95 688 m 155 688 l 155 716 l 95 716 l h 245 688 60 28 re f\n"
        )

        self.assertEqual(
            sorted(item["bbox"] for item in page["overlay_candidates"]),
            [[95.0, 688.0, 155.0, 716.0], [245.0, 688.0, 305.0, 716.0]],
        )

    def test_polygon_respects_active_clip(self):
        page = _analyze(PDF_TEXT_COMMAND + b"95 600 210 28 re W n\n" + POLYGON)

        self.assertEqual(page["filled_rectangle_count"], 0)
        self.assertEqual(_status(page), RECOVERY_NO_CONTENT)

    def test_polygon_inside_form_is_confirmed(self):
        form = DecodedStreamObject()
        form.set_data(b"0 g 0 0 m 210 0 l 210 28 l 0 28 l h f\n")
        form.update(
            {
                NameObject("/Type"): NameObject("/XObject"),
                NameObject("/Subtype"): NameObject("/Form"),
                NameObject("/BBox"): ArrayObject(
                    [FloatObject(value) for value in (0, 0, 210, 28)]
                ),
            }
        )

        with tempfile.TemporaryDirectory(prefix="forensic-polygon-") as temporary:
            path = Path(temporary) / "polygon-form.pdf"
            writer = PdfWriter()
            reference = writer._add_object(form)
            _add_basic_page(
                writer,
                PDF_TEXT_COMMAND + b"q 1 0 0 1 95 688 cm /Fm1 Do Q\n",
                resources=DictionaryObject(
                    {
                        NameObject("/XObject"): DictionaryObject(
                            {NameObject("/Fm1"): reference}
                        )
                    }
                ),
            )
            _write_pdf(writer, path)
            page = analyze_pdf_structure(path)["pages"][0]

        self.assertEqual(page["overlay_candidates"][0]["bbox"], BOX)
        self.assertEqual(page["overlay_candidates"][0]["form_depth"], 1)
        self.assertEqual(_status(page), RECOVERY_CONFIRMED)


if __name__ == "__main__":
    unittest.main()
