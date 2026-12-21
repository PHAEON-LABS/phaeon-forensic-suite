import json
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
    NumberObject,
)

from forensic_suite.core.pdf_recoverability import (
    RECOVERY_CONFIRMED,
    RECOVERY_NO_CONTENT,
    RECOVERY_POSSIBLE,
    RECOVERY_UNSUPPORTED,
    page_recoverability_payload,
    sanitized_page_recoverability,
)
from forensic_suite.core.pdf_validation_corpus import (
    _content_stream,
    _font_reference,
    _write_pdf,
)
from forensic_suite.engines.pdf_structure import (
    FORM_TRAVERSAL_CYCLE,
    FORM_TRAVERSAL_DEPTH_LIMIT,
    FORM_TRAVERSAL_INVOCATION_LIMIT,
    FORM_TRAVERSAL_UNREADABLE,
    MAX_FORM_XOBJECT_DEPTH,
    MAX_FORM_XOBJECT_INVOCATIONS,
    analyze_pdf_structure,
)


MARKER = "FORM_MARKER_SHOULD_NOT_APPEAR"
TEXT = f"BT /F1 12 Tf 100 700 Td ({MARKER}) Tj ET\n".encode("ascii")
FONT = "__font__"


def _form(
    writer: PdfWriter,
    content: bytes,
    *,
    bbox=(0, 0, 210, 28),
    matrix=None,
    resources=None,
    raw_resources=None,
):
    stream = DecodedStreamObject()
    stream.set_data(content)
    stream.update(
        {
            NameObject("/Type"): NameObject("/XObject"),
            NameObject("/Subtype"): NameObject("/Form"),
            NameObject("/BBox"): ArrayObject(
                [FloatObject(value) for value in bbox]
            ),
        }
    )

    if matrix is not None:
        stream[NameObject("/Matrix")] = ArrayObject(
            [FloatObject(value) for value in matrix]
        )

    if raw_resources is not None:
        stream[NameObject("/Resources")] = raw_resources
    else:
        stream[NameObject("/Resources")] = _resources(writer, resources or {})

    return writer._add_object(stream)


def _resources(writer: PdfWriter, xobjects: dict) -> DictionaryObject:
    resources = DictionaryObject()
    entries = {
        name: value
        for name, value in xobjects.items()
        if name != FONT
    }

    if FONT in xobjects:
        resources[NameObject("/Font")] = DictionaryObject(
            {NameObject("/F1"): xobjects[FONT]}
        )

    if entries:
        resources[NameObject("/XObject")] = DictionaryObject(
            {
                NameObject(name): value
                for name, value in entries.items()
            }
        )

    return resources


def _page(writer: PdfWriter, content: bytes, xobjects: dict) -> None:
    page = writer.add_blank_page(width=612, height=792)
    resources = _resources(writer, xobjects)
    resources[NameObject("/Font")] = DictionaryObject(
        {NameObject("/F1"): _font_reference(writer)}
    )
    page[NameObject("/Resources")] = resources
    page[NameObject("/Contents")] = _content_stream(writer, content)


def _analyze(builder) -> dict:
    with tempfile.TemporaryDirectory(prefix="forensic-form-") as temporary:
        path = Path(temporary) / "form.pdf"
        writer = PdfWriter()
        builder(writer)
        _write_pdf(writer, path)
        source_before = path.read_bytes()
        result = analyze_pdf_structure(path)
        assert path.read_bytes() == source_before
        return result


def _page_result(result: dict) -> dict:
    return result["pages"][0]


class FormXObjectRecoverabilityTests(unittest.TestCase):
    def test_single_form_overlay_after_text_is_confirmed(self):
        def build(writer):
            form = _form(writer, b"0 g 0 0 210 28 re f\n")
            _page(writer, TEXT + b"q 1 0 0 1 95 688 cm /Fm1 Do Q\n", {"/Fm1": form})

        page = _page_result(_analyze(build))
        recoverability = page["pdf_recoverability"]

        self.assertEqual(recoverability["status"], RECOVERY_CONFIRMED)
        self.assertEqual(page["overlay_candidates"][0]["bbox"], [95.0, 688.0, 305.0, 716.0])
        self.assertEqual(recoverability["traces"][0]["overlay_form_depth"], 1)
        self.assertEqual(page["form_traversal"]["invocation_count"], 1)
        self.assertFalse(page["form_traversal"]["incomplete"])

    def test_three_level_nesting_composes_cm_and_form_matrices(self):
        def build(writer):
            inner = _form(
                writer,
                b"0 0 0 rg 0 0 105 14 re f\n",
                bbox=(0, 0, 105, 14),
                matrix=(2, 0, 0, 2, 0, 0),
            )
            middle = _form(
                writer,
                b"q 1 0 0 1 5 4 cm /In Do Q\n",
                bbox=(0, 0, 400, 400),
                resources={"/In": inner},
            )
            outer = _form(
                writer,
                b"/Mid Do\n",
                bbox=(0, 0, 400, 400),
                matrix=(1, 0, 0, 1, 40, 84),
                resources={"/Mid": middle},
            )
            _page(writer, TEXT + b"q 1 0 0 1 50 600 cm /Out Do Q\n", {"/Out": outer})

        page = _page_result(_analyze(build))

        # 50+40+5 = 95, 600+84+4 = 688; inner matrix doubles 105x14.
        self.assertEqual(page["overlay_candidates"][0]["bbox"], [95.0, 688.0, 305.0, 716.0])
        self.assertEqual(page["overlay_candidates"][0]["form_depth"], 3)
        self.assertEqual(page["pdf_recoverability"]["status"], RECOVERY_CONFIRMED)
        self.assertEqual(page["form_traversal"]["max_depth"], 3)

    def test_form_matrix_can_move_overlay_away_from_text(self):
        def build(writer):
            form = _form(
                writer,
                b"0 g 0 0 210 28 re f\n",
                matrix=(1, 0, 0, 1, 0, -300),
            )
            _page(writer, TEXT + b"q 1 0 0 1 95 688 cm /Fm1 Do Q\n", {"/Fm1": form})

        page = _page_result(_analyze(build))

        self.assertEqual(page["overlay_candidates"][0]["bbox"], [95.0, 388.0, 305.0, 416.0])
        self.assertEqual(page["pdf_recoverability"]["status"], RECOVERY_NO_CONTENT)

    def test_form_bbox_clips_paint_outside_the_form(self):
        def build(writer):
            # The rectangle would cover the text, but the BBox only admits
            # a thin strip far below the text line.
            form = _form(
                writer,
                b"0 g 0 0 210 28 re f\n",
                bbox=(0, -40, 210, -30),
            )
            _page(writer, TEXT + b"q 1 0 0 1 95 688 cm /Fm1 Do Q\n", {"/Fm1": form})

        page = _page_result(_analyze(build))

        self.assertEqual(page["filled_rectangle_count"], 0)
        self.assertEqual(page["pdf_recoverability"]["status"], RECOVERY_NO_CONTENT)

    def test_nested_background_form_before_text_is_not_recoverable(self):
        def build(writer):
            inner = _form(writer, b"0 g 0 0 210 28 re f\n")
            outer = _form(writer, b"/In Do\n", resources={"/In": inner})
            _page(writer, b"q 1 0 0 1 95 688 cm /Out Do Q\n" + TEXT, {"/Out": outer})

        page = _page_result(_analyze(build))

        self.assertEqual(page["overlay_candidate_count"], 1)
        self.assertEqual(page["text_overlay_overlap_count"], 0)
        self.assertEqual(page["pdf_recoverability"]["status"], RECOVERY_NO_CONTENT)

    def test_text_inside_form_uses_composed_geometry_without_duplicates(self):
        def build(writer):
            font = _font_reference(writer)
            text_form = _form(
                writer,
                f"BT /F1 12 Tf 5 12 Td ({MARKER}) Tj ET\n".encode("ascii"),
                bbox=(0, 0, 300, 40),
                resources={FONT: font},
            )
            _page(
                writer,
                b"q 1 0 0 1 95 688 cm /Tx Do Q\n0 g 95 688 210 28 re f\n",
                {"/Tx": text_form},
            )

        page = _page_result(_analyze(build))
        trace = page["pdf_recoverability"]["traces"][0]

        self.assertEqual(page["text_fragment_count"], 1)
        self.assertEqual(trace["text_form_depth"], 1)
        self.assertNotIn("overlay_form_depth", trace)
        self.assertAlmostEqual(trace["text_bbox"][0], 100.0, places=3)
        self.assertEqual(page["pdf_recoverability"]["status"], RECOVERY_CONFIRMED)

    def test_text_inside_form_applies_form_matrix_once(self):
        def build(writer):
            font = _font_reference(writer)
            text_form = _form(
                writer,
                f"BT /F1 12 Tf 5 12 Td ({MARKER}) Tj ET\n".encode("ascii"),
                bbox=(0, 0, 300, 40),
                matrix=(1, 0, 0, 1, 10, 0),
                resources={FONT: font},
            )
            _page(writer, b"q 1 0 0 1 95 688 cm /Tx Do Q\n", {"/Tx": text_form})

        result = _analyze(build)
        page = _page_result(result)

        self.assertEqual(page["text_fragment_count"], 1)
        self.assertEqual(page["pdf_recoverability"]["status"], RECOVERY_NO_CONTENT)

        with tempfile.TemporaryDirectory(prefix="forensic-form-") as temporary:
            path = Path(temporary) / "form.pdf"
            writer = PdfWriter()
            build(writer)
            writer.pages[0][NameObject("/Contents")] = _content_stream(
                writer,
                b"q 1 0 0 1 95 688 cm /Tx Do Q\n0 g 110 688 210 28 re f\n",
            )
            _write_pdf(writer, path)
            trace = analyze_pdf_structure(path)["pages"][0]["pdf_recoverability"]["traces"][0]

        # 95 (cm) + 10 (form matrix) + 5 (Td) = 110, applied exactly once.
        self.assertAlmostEqual(trace["text_bbox"][0], 110.0, places=3)

    def test_form_fill_state_does_not_leak_into_caller(self):
        def build(writer):
            form = _form(writer, b"0 g 0 0 1 1 re n\n")
            # The caller paints with mid gray; the form switches to black
            # internally. After the form returns, mid gray must be restored.
            _page(
                writer,
                TEXT + b"0.5 g /Fm1 Do 95 688 210 28 re f\n",
                {"/Fm1": form},
            )

        page = _page_result(_analyze(build))

        self.assertEqual(page["overlay_candidate_count"], 0)
        self.assertEqual(page["pdf_recoverability"]["status"], RECOVERY_POSSIBLE)

    def test_unbalanced_restore_inside_form_cannot_pop_caller_state(self):
        def build(writer):
            form = _form(writer, b"Q Q Q\n")
            _page(
                writer,
                TEXT + b"0.5 g q 0 g /Fm1 Do 95 688 210 28 re f Q\n",
                {"/Fm1": form},
            )

        page = _page_result(_analyze(build))

        self.assertEqual(page["overlay_candidate_count"], 1)
        self.assertEqual(page["pdf_recoverability"]["status"], RECOVERY_CONFIRMED)

    def test_self_referencing_form_is_bounded_and_reported(self):
        def build(writer):
            stream = DecodedStreamObject()
            stream.set_data(b"/Self Do\n")
            stream.update(
                {
                    NameObject("/Type"): NameObject("/XObject"),
                    NameObject("/Subtype"): NameObject("/Form"),
                    NameObject("/BBox"): ArrayObject(
                        [NumberObject(0), NumberObject(0), NumberObject(10), NumberObject(10)]
                    ),
                }
            )
            reference = writer._add_object(stream)
            stream[NameObject("/Resources")] = DictionaryObject(
                {
                    NameObject("/XObject"): DictionaryObject(
                        {NameObject("/Self"): reference}
                    )
                }
            )
            _page(writer, TEXT + b"/Self Do\n", {"/Self": reference})

        result = _analyze(build)
        page = _page_result(result)
        recoverability = page["pdf_recoverability"]

        self.assertTrue(page["form_traversal"]["incomplete"])
        self.assertEqual(page["form_traversal"]["incomplete_reasons"], {FORM_TRAVERSAL_CYCLE: 1})
        self.assertEqual(recoverability["status"], RECOVERY_UNSUPPORTED)
        self.assertIn(
            FORM_TRAVERSAL_CYCLE,
            {signal["id"] for signal in recoverability["structure_context"]["signals"]},
        )

    def test_depth_limit_is_explicit_and_not_a_negative_result(self):
        def build(writer):
            reference = _form(writer, b"0 g 0 0 210 28 re f\n")

            for index in range(MAX_FORM_XOBJECT_DEPTH):
                reference = _form(
                    writer,
                    f"/L{index} Do\n".encode("ascii"),
                    resources={f"/L{index}": reference},
                )

            _page(writer, TEXT + b"q 1 0 0 1 95 688 cm /Top Do Q\n", {"/Top": reference})

        page = _page_result(_analyze(build))

        self.assertEqual(page["form_traversal"]["max_depth"], MAX_FORM_XOBJECT_DEPTH)
        self.assertEqual(
            page["form_traversal"]["incomplete_reasons"],
            {FORM_TRAVERSAL_DEPTH_LIMIT: 1},
        )
        self.assertEqual(page["pdf_recoverability"]["status"], RECOVERY_UNSUPPORTED)

    def test_evidence_found_before_a_limit_is_still_reported(self):
        def build(writer):
            overlay = _form(writer, b"0 g 0 0 210 28 re f\n")
            stream = DecodedStreamObject()
            stream.set_data(b"/Loop Do\n")
            stream.update(
                {
                    NameObject("/Type"): NameObject("/XObject"),
                    NameObject("/Subtype"): NameObject("/Form"),
                    NameObject("/BBox"): ArrayObject(
                        [NumberObject(0), NumberObject(0), NumberObject(10), NumberObject(10)]
                    ),
                }
            )
            loop = writer._add_object(stream)
            stream[NameObject("/Resources")] = DictionaryObject(
                {NameObject("/XObject"): DictionaryObject({NameObject("/Loop"): loop})}
            )
            _page(
                writer,
                TEXT + b"q 1 0 0 1 95 688 cm /Ov Do Q /Loop Do\n",
                {"/Ov": overlay, "/Loop": loop},
            )

        page = _page_result(_analyze(build))

        self.assertTrue(page["form_traversal"]["incomplete"])
        self.assertEqual(page["pdf_recoverability"]["status"], RECOVERY_CONFIRMED)

    def test_invocation_limit_is_bounded(self):
        def build(writer):
            form = _form(writer, b"0 0 1 1 re n\n")
            calls = b"/Fm1 Do\n" * (MAX_FORM_XOBJECT_INVOCATIONS + 5)
            _page(writer, TEXT + calls, {"/Fm1": form})

        page = _page_result(_analyze(build))

        self.assertEqual(page["form_traversal"]["invocation_count"], MAX_FORM_XOBJECT_INVOCATIONS)
        self.assertEqual(
            page["form_traversal"]["incomplete_reasons"],
            {FORM_TRAVERSAL_INVOCATION_LIMIT: 5},
        )

    def test_invalid_form_matrix_is_unreadable_not_guessed(self):
        def build(writer):
            form = _form(writer, b"0 g 0 0 210 28 re f\n", matrix=(1, 0, 0, 1, 0))
            _page(writer, TEXT + b"q 1 0 0 1 95 688 cm /Fm1 Do Q\n", {"/Fm1": form})

        page = _page_result(_analyze(build))

        self.assertEqual(page["filled_rectangle_count"], 0)
        self.assertEqual(
            page["form_traversal"]["incomplete_reasons"],
            {FORM_TRAVERSAL_UNREADABLE: 1},
        )
        self.assertEqual(page["pdf_recoverability"]["status"], RECOVERY_UNSUPPORTED)

    def test_form_without_resources_inherits_caller_alpha_state(self):
        def build(writer):
            stream = DecodedStreamObject()
            stream.set_data(b"/Half gs 0 g 0 0 210 28 re f\n")
            stream.update(
                {
                    NameObject("/Type"): NameObject("/XObject"),
                    NameObject("/Subtype"): NameObject("/Form"),
                    NameObject("/BBox"): ArrayObject(
                        [NumberObject(0), NumberObject(0), NumberObject(210), NumberObject(28)]
                    ),
                }
            )
            form = writer._add_object(stream)
            page = writer.add_blank_page(width=612, height=792)
            page[NameObject("/Resources")] = DictionaryObject(
                {
                    NameObject("/Font"): DictionaryObject(
                        {NameObject("/F1"): _font_reference(writer)}
                    ),
                    NameObject("/XObject"): DictionaryObject({NameObject("/Fm1"): form}),
                    NameObject("/ExtGState"): DictionaryObject(
                        {
                            NameObject("/Half"): DictionaryObject(
                                {NameObject("/ca"): FloatObject(0.5)}
                            )
                        }
                    ),
                }
            )
            page[NameObject("/Contents")] = _content_stream(
                writer,
                TEXT + b"q 1 0 0 1 95 688 cm /Fm1 Do Q\n",
            )

        page = _page_result(_analyze(build))

        self.assertEqual(page["overlay_candidate_count"], 0)
        self.assertEqual(page["pdf_recoverability"]["status"], RECOVERY_POSSIBLE)

    def test_default_output_contains_no_form_text(self):
        def build(writer):
            font = _font_reference(writer)
            text_form = _form(
                writer,
                f"BT /F1 12 Tf 5 12 Td ({MARKER}) Tj ET\n".encode("ascii"),
                bbox=(0, 0, 300, 40),
                resources={FONT: font},
            )
            overlay = _form(writer, b"0 g 0 0 210 28 re f\n")
            _page(
                writer,
                b"q 1 0 0 1 95 688 cm /Tx Do Q q 1 0 0 1 95 688 cm /Ov Do Q\n",
                {"/Tx": text_form, "/Ov": overlay},
            )

        result = _analyze(build)
        serialized = json.dumps(result, ensure_ascii=False)

        self.assertEqual(_page_result(result)["pdf_recoverability"]["status"], RECOVERY_CONFIRMED)
        self.assertNotIn(MARKER, serialized)
        self.assertNotIn("raw_text", serialized)

    def test_recovered_text_export_mode_includes_form_text_only_on_opt_in(self):
        with tempfile.TemporaryDirectory(prefix="forensic-form-") as temporary:
            path = Path(temporary) / "form.pdf"
            writer = PdfWriter()
            font = _font_reference(writer)
            text_form = _form(
                writer,
                f"BT /F1 12 Tf 5 12 Td ({MARKER}) Tj ET\n".encode("ascii"),
                bbox=(0, 0, 300, 40),
                resources={FONT: font},
            )
            _page(
                writer,
                b"q 1 0 0 1 95 688 cm /Tx Do Q\n0 g 95 688 210 28 re f\n",
                {"/Tx": text_form},
            )
            _write_pdf(writer, path)
            result = analyze_pdf_structure(path, include_recovered_text=True)

        samples = result["pages"][0]["pdf_recoverability"]["samples"]

        self.assertEqual(samples[0]["raw_text"], MARKER)


class TraversalPayloadTests(unittest.TestCase):
    def test_incomplete_traversal_without_findings_is_unsupported(self):
        payload = page_recoverability_payload(
            page_number=1,
            analysis_skipped=False,
            text_fragment_count=2,
            traversal_incomplete_reasons=(FORM_TRAVERSAL_CYCLE,),
        )

        self.assertEqual(payload["status"], RECOVERY_UNSUPPORTED)

    def test_complete_traversal_without_findings_stays_negative(self):
        payload = page_recoverability_payload(
            page_number=1,
            analysis_skipped=False,
            text_fragment_count=2,
        )

        self.assertEqual(payload["status"], RECOVERY_NO_CONTENT)

    def test_form_depth_trace_fields_are_bounded_and_sanitized(self):
        payload = sanitized_page_recoverability(
            {
                "page_number": 1,
                "status": RECOVERY_CONFIRMED,
                "traces": [
                    {
                        "fragment_id": 1,
                        "overlay_id": 1,
                        "text_form_depth": 10_000,
                        "overlay_form_depth": "x",
                    }
                ],
            }
        )
        trace = payload["traces"][0]

        self.assertEqual(trace["text_form_depth"], 64)
        self.assertNotIn("overlay_form_depth", trace)


if __name__ == "__main__":
    unittest.main()
