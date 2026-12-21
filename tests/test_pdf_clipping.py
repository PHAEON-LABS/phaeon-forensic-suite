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
    RECOVERY_POSSIBLE,
)
from forensic_suite.core.pdf_validation_corpus import (
    PDF_TEXT_COMMAND,
    _add_basic_page,
    _write_pdf,
)
from forensic_suite.engines.pdf_structure import (
    CLIP_UNRESOLVED_REASON,
    MAX_CLIP_BOXES,
    analyze_pdf_structure,
)


OVERLAY = b"0 g 95 688 210 28 re f\n"


def _analyze(content: bytes, resources: DictionaryObject | None = None) -> dict:
    with tempfile.TemporaryDirectory(prefix="forensic-clip-") as temporary:
        path = Path(temporary) / "clip.pdf"
        writer = PdfWriter()
        _add_basic_page(writer, content, resources=resources)
        _write_pdf(writer, path)
        return analyze_pdf_structure(path)["pages"][0]


def _status(page: dict) -> str:
    return page["pdf_recoverability"]["status"]


class ClippingPathTests(unittest.TestCase):
    def test_clip_outside_text_hides_later_overlay(self):
        page = _analyze(PDF_TEXT_COMMAND + b"95 600 210 28 re W n\n" + OVERLAY)

        self.assertEqual(page["filled_rectangle_count"], 0)
        self.assertEqual(page["clipping"]["clip_operations"], 1)
        self.assertEqual(_status(page), RECOVERY_NO_CONTENT)

    def test_clip_matching_overlay_keeps_confirmed_finding(self):
        page = _analyze(PDF_TEXT_COMMAND + b"95 688 210 28 re W n\n" + OVERLAY)

        self.assertEqual(page["overlay_candidates"][0]["bbox"], [95.0, 688.0, 305.0, 716.0])
        self.assertNotIn("clip_state", page["overlay_candidates"][0])
        self.assertEqual(_status(page), RECOVERY_CONFIRMED)

    def test_partial_clip_reduces_overlay_geometry(self):
        page = _analyze(PDF_TEXT_COMMAND + b"95 688 60 28 re W n\n" + OVERLAY)
        rectangle = page["overlay_candidates"][0]

        self.assertEqual(rectangle["bbox"], [95.0, 688.0, 155.0, 716.0])
        self.assertEqual(rectangle["clip_state"], "clipped")
        self.assertEqual(page["clipping"]["clipped_rectangle_count"], 1)
        self.assertEqual(_status(page), RECOVERY_CONFIRMED)

    def test_clip_is_restored_by_graphics_state_pop(self):
        page = _analyze(PDF_TEXT_COMMAND + b"q 95 600 210 28 re W n Q\n" + OVERLAY)

        self.assertEqual(page["filled_rectangle_count"], 1)
        self.assertEqual(_status(page), RECOVERY_CONFIRMED)

    def test_clip_takes_effect_after_the_painting_operator(self):
        page = _analyze(
            PDF_TEXT_COMMAND
            + b"0 g 95 688 210 28 re W f\n"
            + b"0 g 400 100 50 50 re f\n"
        )

        self.assertEqual(page["filled_rectangle_count"], 1)
        self.assertEqual(_status(page), RECOVERY_CONFIRMED)

    def test_successive_clips_intersect(self):
        page = _analyze(
            PDF_TEXT_COMMAND
            + b"95 688 210 28 re W n\n"
            + b"95 600 210 28 re W n\n"
            + OVERLAY
        )

        self.assertEqual(page["filled_rectangle_count"], 0)
        self.assertEqual(_status(page), RECOVERY_NO_CONTENT)

    def test_disjoint_rectangle_union_clip_keeps_both_pieces(self):
        page = _analyze(
            PDF_TEXT_COMMAND
            + b"95 688 60 28 re 245 688 60 28 re W n\n"
            + OVERLAY
        )

        self.assertEqual(
            sorted(item["bbox"] for item in page["overlay_candidates"]),
            [[95.0, 688.0, 155.0, 716.0], [245.0, 688.0, 305.0, 716.0]],
        )
        self.assertEqual(_status(page), RECOVERY_CONFIRMED)

    def test_curved_clip_is_unresolved_and_never_confirmed(self):
        page = _analyze(
            PDF_TEXT_COMMAND
            + b"95 688 m 305 688 l 305 716 l h W n\n"
            + OVERLAY
        )
        trace = page["pdf_recoverability"]["traces"][0]

        self.assertEqual(page["clipping"]["unresolved_clip_operations"], 1)
        self.assertEqual(page["overlay_candidate_count"], 0)
        self.assertEqual(_status(page), RECOVERY_POSSIBLE)
        self.assertEqual(trace["reason_code"], CLIP_UNRESOLVED_REASON)

    def test_rectangular_polygon_page_clip_is_exact(self):
        page = _analyze(
            b"0 0 m 612 0 l 612 792 l 0 792 l h W n\n"
            + PDF_TEXT_COMMAND
            + OVERLAY
        )

        self.assertEqual(page["clipping"]["unresolved_clip_operations"], 0)
        self.assertEqual(_status(page), RECOVERY_CONFIRMED)

    def test_rectangular_polygon_clip_can_hide_overlay(self):
        page = _analyze(
            PDF_TEXT_COMMAND
            + b"95 600 m 305 600 l 305 628 l 95 628 l h W n\n"
            + OVERLAY
        )

        self.assertEqual(page["filled_rectangle_count"], 0)
        self.assertEqual(_status(page), RECOVERY_NO_CONTENT)

    def test_crossed_four_point_polygon_is_not_a_rectangle(self):
        page = _analyze(
            PDF_TEXT_COMMAND
            + b"95 688 m 305 716 l 305 688 l 95 716 l h W n\n"
            + OVERLAY
        )

        self.assertEqual(page["clipping"]["unresolved_clip_operations"], 1)
        self.assertEqual(_status(page), RECOVERY_POSSIBLE)

    def test_rotated_clip_rectangle_is_unresolved(self):
        page = _analyze(
            PDF_TEXT_COMMAND
            + b"q 0.9962 0.0872 -0.0872 0.9962 0 0 cm 95 680 210 40 re W n\n"
            + b"1 0 0 1 0 0 cm " + OVERLAY + b"Q\n"
        )

        self.assertEqual(page["clipping"]["unresolved_clip_operations"], 1)
        self.assertEqual(_status(page), RECOVERY_POSSIBLE)

    def test_even_odd_clip_with_overlapping_rectangles_is_unresolved(self):
        page = _analyze(
            PDF_TEXT_COMMAND
            + b"95 688 210 28 re 120 690 40 20 re W* n\n"
            + OVERLAY
        )

        self.assertEqual(page["clipping"]["unresolved_clip_operations"], 1)
        self.assertEqual(_status(page), RECOVERY_POSSIBLE)

    def test_too_many_clip_boxes_become_unresolved(self):
        boxes = b"".join(
            f"{10 + index * 8} 100 4 4 re ".encode("ascii")
            for index in range(MAX_CLIP_BOXES + 1)
        )
        page = _analyze(PDF_TEXT_COMMAND + boxes + b"W n\n" + OVERLAY)

        self.assertEqual(page["clipping"]["unresolved_clip_operations"], 1)
        self.assertNotEqual(_status(page), RECOVERY_CONFIRMED)

    def test_caller_clip_applies_inside_form_and_is_restored(self):
        writer_form = DecodedStreamObject()
        writer_form.set_data(b"95 600 210 28 re W n\n")
        writer_form.update(
            {
                NameObject("/Type"): NameObject("/XObject"),
                NameObject("/Subtype"): NameObject("/Form"),
                NameObject("/BBox"): ArrayObject(
                    [FloatObject(value) for value in (0, 0, 612, 792)]
                ),
            }
        )

        with tempfile.TemporaryDirectory(prefix="forensic-clip-") as temporary:
            path = Path(temporary) / "clip-form.pdf"
            writer = PdfWriter()
            clip_form = writer._add_object(writer_form)
            overlay_form = DecodedStreamObject()
            overlay_form.set_data(OVERLAY)
            overlay_form.update(
                {
                    NameObject("/Type"): NameObject("/XObject"),
                    NameObject("/Subtype"): NameObject("/Form"),
                    NameObject("/BBox"): ArrayObject(
                        [FloatObject(value) for value in (0, 0, 612, 792)]
                    ),
                }
            )
            overlay_reference = writer._add_object(overlay_form)
            resources = DictionaryObject(
                {
                    NameObject("/XObject"): DictionaryObject(
                        {
                            NameObject("/Clip"): clip_form,
                            NameObject("/Ov"): overlay_reference,
                        }
                    )
                }
            )
            _add_basic_page(
                writer,
                PDF_TEXT_COMMAND
                # A clip set inside a form ends with the form.
                + b"/Clip Do " + OVERLAY
                # A caller clip reaches into a form.
                + b"q 95 600 210 28 re W n /Ov Do Q\n",
                resources=resources,
            )
            _write_pdf(writer, path)
            page = analyze_pdf_structure(path)["pages"][0]

        self.assertEqual(page["filled_rectangle_count"], 1)
        self.assertNotIn("form_depth", page["overlay_candidates"][0])
        self.assertEqual(_status(page), RECOVERY_CONFIRMED)


if __name__ == "__main__":
    unittest.main()
