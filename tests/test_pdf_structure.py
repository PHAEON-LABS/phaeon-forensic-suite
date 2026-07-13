from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from pypdf import PdfWriter
from pypdf.generic import (
    NumberObject,
    ArrayObject,
    DecodedStreamObject,
    DictionaryObject,
    NameObject,
)

from forensic_suite.engines.pdf_structure import (
    analyze_pdf_structure,
    write_pdf_structure_json,
)
from forensic_suite.core.pdf_validation_corpus import (
    generate_corpus,
)
from forensic_suite.core.pdf_recoverability import (
    RECOVERABILITY_EXPORT_CAUTION,
    write_recovered_pdf_text,
)


SECRET_TEXT = "SENSITIVE TEST VALUE"


def create_pdf(
    path: Path,
    *,
    overlay: bool,
    overlay_after_text: bool,
) -> None:
    writer = PdfWriter()
    page = writer.add_blank_page(
        width=612,
        height=792,
    )

    font = DictionaryObject(
        {
            NameObject("/Type"): NameObject("/Font"),
            NameObject("/Subtype"): NameObject("/Type1"),
            NameObject("/BaseFont"): NameObject(
                "/Helvetica"
            ),
        }
    )
    font_reference = writer._add_object(font)
    page[NameObject("/Resources")] = DictionaryObject(
        {
            NameObject("/Font"): DictionaryObject(
                {
                    NameObject("/F1"): font_reference,
                }
            )
        }
    )

    text_command = (
        b"BT /F1 12 Tf 100 700 Td "
        b"(SENSITIVE TEST VALUE) Tj ET\n"
    )
    overlay_command = (
        b"0 g 95 688 180 28 re f\n"
    )

    if not overlay:
        content = text_command
    elif overlay_after_text:
        content = text_command + overlay_command
    else:
        content = overlay_command + text_command

    stream = DecodedStreamObject()
    stream.set_data(content)
    page[NameObject("/Contents")] = writer._add_object(
        stream
    )

    with path.open("wb") as handle:
        writer.write(handle)


def create_custom_content_pdf(
    path: Path,
    content: bytes,
) -> None:
    writer = PdfWriter()
    page = writer.add_blank_page(
        width=612,
        height=792,
    )

    font = DictionaryObject(
        {
            NameObject("/Type"): NameObject("/Font"),
            NameObject("/Subtype"): NameObject("/Type1"),
            NameObject("/BaseFont"): NameObject(
                "/Helvetica"
            ),
        }
    )
    font_reference = writer._add_object(font)
    page[NameObject("/Resources")] = DictionaryObject(
        {
            NameObject("/Font"): DictionaryObject(
                {
                    NameObject("/F1"): font_reference,
                }
            )
        }
    )

    stream = DecodedStreamObject()
    stream.set_data(content)
    page[NameObject("/Contents")] = writer._add_object(
        stream
    )

    with path.open("wb") as handle:
        writer.write(handle)


def create_form_xobject_pdf(
    path: Path,
) -> None:
    writer = PdfWriter()
    page = writer.add_blank_page(
        width=612,
        height=792,
    )

    font = DictionaryObject(
        {
            NameObject("/Type"): NameObject("/Font"),
            NameObject("/Subtype"): NameObject("/Type1"),
            NameObject("/BaseFont"): NameObject(
                "/Helvetica"
            ),
        }
    )
    font_reference = writer._add_object(font)

    form = DecodedStreamObject()
    form.set_data(
        b"0 g 95 688 180 28 re f\n"
    )
    form.update(
        {
            NameObject("/Type"): NameObject("/XObject"),
            NameObject("/Subtype"): NameObject("/Form"),
            NameObject("/BBox"): ArrayObject(
                [
                    NumberObject(0),
                    NumberObject(0),
                    NumberObject(612),
                    NumberObject(792),
                ]
            ),
            NameObject("/Resources"): DictionaryObject(),
        }
    )
    form_reference = writer._add_object(form)

    page[NameObject("/Resources")] = DictionaryObject(
        {
            NameObject("/Font"): DictionaryObject(
                {
                    NameObject("/F1"): font_reference,
                }
            ),
            NameObject("/XObject"): DictionaryObject(
                {
                    NameObject("/Fm1"): form_reference,
                }
            ),
        }
    )

    stream = DecodedStreamObject()
    stream.set_data(
        b"BT /F1 12 Tf 100 700 Td "
        b"(SENSITIVE TEST VALUE) Tj ET\n"
        b"/Fm1 Do\n"
    )
    page[NameObject("/Contents")] = writer._add_object(
        stream
    )

    with path.open("wb") as handle:
        writer.write(handle)


class PdfStructureTests(unittest.TestCase):
    def test_overlay_after_text_is_detected_as_candidate(self):
        with tempfile.TemporaryDirectory(
            prefix="forensic-pdf-structure-"
        ) as temporary:
            source = Path(temporary) / "overlay.pdf"
            create_pdf(
                source,
                overlay=True,
                overlay_after_text=True,
            )

            result = analyze_pdf_structure(source)

            self.assertEqual(result["page_count"], 1)
            self.assertGreaterEqual(
                result["summary"]["overlay_candidates"],
                1,
            )
            self.assertGreaterEqual(
                result["summary"]["text_overlay_overlaps"],
                1,
            )
            self.assertEqual(
                result["pages"][0]["pdf_recoverability"]["status"],
                "recoverable_text_confirmed",
            )
            self.assertEqual(
                result["pages"][0]["pdf_recoverability"][
                    "fragment_count"
                ],
                1,
            )
            traces = result["pages"][0]["pdf_recoverability"][
                "traces"
            ]
            self.assertEqual(len(traces), 1)
            self.assertEqual(
                traces[0]["reason_code"],
                "text_operator_under_later_overlay",
            )
            self.assertEqual(traces[0]["confidence"], "high")
            self.assertEqual(traces[0]["fragment_id"], 1)
            self.assertEqual(traces[0]["overlay_id"], 1)
            self.assertIsInstance(
                traces[0]["overlap_ratio"],
                float,
            )
            self.assertEqual(
                len(traces[0]["text_bbox"]),
                4,
            )
            self.assertEqual(
                len(traces[0]["overlay_bbox"]),
                4,
            )
            self.assertIsInstance(
                traces[0]["page_width"],
                float,
            )
            self.assertIsInstance(
                traces[0]["page_height"],
                float,
            )
            self.assertGreater(traces[0]["page_width"], 0.0)
            self.assertGreater(traces[0]["page_height"], 0.0)

    def test_overlay_before_text_is_not_text_under_overlay(self):
        with tempfile.TemporaryDirectory(
            prefix="forensic-pdf-structure-"
        ) as temporary:
            source = Path(temporary) / "underlay.pdf"
            create_pdf(
                source,
                overlay=True,
                overlay_after_text=False,
            )

            result = analyze_pdf_structure(source)

            self.assertGreaterEqual(
                result["summary"]["overlay_candidates"],
                1,
            )
            self.assertEqual(
                result["summary"]["text_overlay_overlaps"],
                0,
            )
            self.assertEqual(
                result["pages"][0]["pdf_recoverability"]["status"],
                "no_recoverable_content_detected",
            )
            self.assertEqual(
                result["pages"][0]["pdf_recoverability"][
                    "trace_count"
                ],
                0,
            )
            self.assertEqual(
                result["pages"][0]["pdf_recoverability"]["traces"],
                [],
            )

    def test_text_without_overlay_has_no_candidate(self):
        with tempfile.TemporaryDirectory(
            prefix="forensic-pdf-structure-"
        ) as temporary:
            source = Path(temporary) / "plain.pdf"
            create_pdf(
                source,
                overlay=False,
                overlay_after_text=False,
            )

            result = analyze_pdf_structure(source)

            self.assertGreaterEqual(
                result["summary"]["text_fragments"],
                1,
            )
            self.assertEqual(
                result["summary"]["overlay_candidates"],
                0,
            )
            self.assertEqual(
                result["pages"][0]["pdf_recoverability"]["status"],
                "no_recoverable_content_detected",
            )

    def test_extracted_text_is_not_stored(self):
        with tempfile.TemporaryDirectory(
            prefix="forensic-pdf-structure-"
        ) as temporary:
            source = Path(temporary) / "privacy.pdf"
            create_pdf(
                source,
                overlay=True,
                overlay_after_text=True,
            )

            serialized = json.dumps(
                analyze_pdf_structure(source),
                ensure_ascii=False,
            )

            self.assertNotIn(
                SECRET_TEXT,
                serialized,
            )
            self.assertNotIn(
                "raw_text",
                serialized,
            )
            self.assertIn(
                '"extracted_text_stored": false',
                serialized,
            )
            self.assertIn(
                '"recovered_text_stored": false',
                serialized,
            )

    def test_opt_in_export_writes_recovered_text(self):
        with tempfile.TemporaryDirectory(
            prefix="forensic-pdf-recoverability-"
        ) as temporary:
            root = Path(temporary)
            source = root / "overlay.pdf"
            target = root / "reports" / "recovered.txt"
            create_pdf(
                source,
                overlay=True,
                overlay_after_text=True,
            )

            default_payload = json.dumps(
                analyze_pdf_structure(source),
                ensure_ascii=False,
            )
            written = write_recovered_pdf_text(
                source,
                target,
            )

            self.assertEqual(written, target.resolve())
            self.assertIn(
                SECRET_TEXT,
                written.read_text(encoding="utf-8"),
            )
            self.assertIn(
                RECOVERABILITY_EXPORT_CAUTION,
                written.read_text(encoding="utf-8"),
            )
            self.assertIn(
                "Document:",
                written.read_text(encoding="utf-8"),
            )
            self.assertIn(
                "Page 1:",
                written.read_text(encoding="utf-8"),
            )
            self.assertIn(
                "trace_1_reason_code: text_operator_under_later_overlay",
                written.read_text(encoding="utf-8"),
            )
            self.assertNotIn(
                SECRET_TEXT,
                default_payload,
            )

    def test_opt_in_export_is_deterministic_and_path_safe(self):
        with tempfile.TemporaryDirectory(
            prefix="forensic-pdf-recoverability-"
        ) as temporary:
            root = Path(temporary)
            private_root = (
                root
                / "private"
                / "case-worker"
                / "evidence"
            )
            private_root.mkdir(parents=True)
            source = private_root / "overlay.pdf"
            first_target = root / "reports" / "first.txt"
            second_target = root / "reports" / "second.txt"
            create_pdf(
                source,
                overlay=True,
                overlay_after_text=True,
            )

            first = write_recovered_pdf_text(
                source,
                first_target,
            ).read_text(encoding="utf-8")
            second = write_recovered_pdf_text(
                source,
                second_target,
            ).read_text(encoding="utf-8")

            self.assertEqual(first, second)
            self.assertIn(SECRET_TEXT, first)
            self.assertIn(RECOVERABILITY_EXPORT_CAUTION, first)
            self.assertIn("trace_1_fragment_id: 1", first)
            self.assertIn("trace_1_overlay_id: 1", first)
            self.assertNotIn(str(private_root), first)
            self.assertNotIn(str(root), first)
            lowered = first.lower()
            self.assertNotIn("guaranteed", lowered)
            self.assertNotIn("always", lowered)
            self.assertIn(
                "not proof that every redaction is reversible",
                lowered,
            )

    def test_explicit_raw_capture_is_opt_in(self):
        with tempfile.TemporaryDirectory(
            prefix="forensic-pdf-recoverability-"
        ) as temporary:
            source = Path(temporary) / "overlay.pdf"
            create_pdf(
                source,
                overlay=True,
                overlay_after_text=True,
            )

            result = analyze_pdf_structure(
                source,
                include_recovered_text=True,
            )

            serialized = json.dumps(
                result,
                ensure_ascii=False,
            )

            self.assertIn(SECRET_TEXT, serialized)
            self.assertIn('"raw_text"', serialized)
            self.assertIn(
                '"recovered_text_stored": true',
                serialized,
            )

    def test_trace_metadata_is_deterministic_and_capped(self):
        with tempfile.TemporaryDirectory(
            prefix="forensic-pdf-traces-"
        ) as temporary:
            source = Path(temporary) / "many.pdf"
            content = b""

            for index in range(12):
                y = 700 - index * 20
                content += (
                    b"BT /F1 12 Tf 100 "
                    + str(y).encode("ascii")
                    + b" Td (SENSITIVE TEST VALUE) Tj ET\n"
                    + b"0 g 95 "
                    + str(y - 12).encode("ascii")
                    + b" 180 28 re f\n"
                )

            create_custom_content_pdf(source, content)

            first = analyze_pdf_structure(source)
            second = analyze_pdf_structure(source)

            first_traces = first["pages"][0][
                "pdf_recoverability"
            ]["traces"]
            second_traces = second["pages"][0][
                "pdf_recoverability"
            ]["traces"]

            self.assertEqual(first_traces, second_traces)
            self.assertEqual(len(first_traces), 10)

            serialized = json.dumps(
                first_traces,
                ensure_ascii=False,
                sort_keys=True,
            )
            self.assertNotIn(SECRET_TEXT, serialized)

            for trace in first_traces:
                for box_key in ("text_bbox", "overlay_bbox"):
                    self.assertEqual(len(trace[box_key]), 4)

                    for value in trace[box_key]:
                        self.assertIsInstance(value, float)

    def test_atomic_json_output(self):
        with tempfile.TemporaryDirectory(
            prefix="forensic-pdf-structure-"
        ) as temporary:
            root = Path(temporary)
            source = root / "input.pdf"
            target = root / "result.json"
            create_pdf(
                source,
                overlay=True,
                overlay_after_text=True,
            )

            result = analyze_pdf_structure(source)
            written = write_pdf_structure_json(
                result,
                target,
            )

            self.assertEqual(written, target.resolve())
            self.assertTrue(target.is_file())
            self.assertFalse(
                target.with_suffix(
                    ".json.tmp"
                ).exists()
            )


    def test_rotated_text_geometry_detects_overlap(self):
        with tempfile.TemporaryDirectory(
            prefix="forensic-pdf-structure-"
        ) as temporary:
            source = Path(temporary) / "rotated.pdf"
            create_custom_content_pdf(
                source,
                (
                    b"BT /F1 12 Tf "
                    b"0 1 -1 0 200 600 Tm "
                    b"(SENSITIVE TEST VALUE) Tj ET\n"
                    b"0 g 180 595 32 165 re f\n"
                ),
            )

            result = analyze_pdf_structure(source)

            self.assertGreaterEqual(
                result["summary"][
                    "text_overlay_overlaps"
                ],
                1,
            )

    def test_small_partial_overlays_use_bounded_geometry_evidence(self):
        contents = (
            b"BT /F1 12 Tf 100 700 Td "
            b"(SENSITIVE TEST VALUE) Tj ET\n"
        )
        with tempfile.TemporaryDirectory(
            prefix="forensic-pdf-small-overlap-"
        ) as temporary:
            root = Path(temporary)
            partial = root / "partial.pdf"
            one_character = root / "one-character.pdf"
            underline = root / "underline.pdf"
            imperfect = root / "imperfect.pdf"
            create_custom_content_pdf(
                partial,
                contents + b"0 g 118 688 20 28 re f\n",
            )
            create_custom_content_pdf(
                one_character,
                contents + b"0 g 100 688 9 28 re f\n",
            )
            create_custom_content_pdf(
                underline,
                contents + b"0 g 100 697 120 2 re f\n",
            )
            create_custom_content_pdf(
                imperfect,
                contents + b"0 g 118 713 20 28 re f\n",
            )

            for source in (partial, one_character):
                result = analyze_pdf_structure(source)
                trace = result["pages"][0]["pdf_recoverability"][
                    "traces"
                ][0]
                self.assertEqual(
                    result["pages"][0]["pdf_recoverability"]["status"],
                    "recoverable_text_confirmed",
                )
                self.assertEqual(
                    trace["partial_overlap_reason_code"],
                    "small_partial_text_overlay",
                )
                self.assertGreater(trace["overlay_coverage_ratio"], 0.4)
                self.assertGreaterEqual(
                    trace["estimated_covered_character_count"], 0.75
                )
                self.assertGreater(trace["geometry_tolerance_used"], 0.0)

            negative = analyze_pdf_structure(underline)
            self.assertEqual(
                negative["summary"]["text_overlay_overlaps"], 0
            )
            possible = analyze_pdf_structure(imperfect)
            self.assertEqual(
                possible["summary"]["text_overlay_overlaps"], 0
            )
            self.assertEqual(
                possible["pages"][0]["pdf_recoverability"]["status"],
                "possible_recoverable_text",
            )
            self.assertEqual(
                possible["pages"][0]["pdf_recoverability"]["traces"][0][
                    "partial_overlap_reason_code"
                ],
                "imperfect_bbox_alignment_partial_overlap",
            )

    def test_direct_form_xobject_is_inventoried(self):
        with tempfile.TemporaryDirectory(
            prefix="forensic-pdf-structure-"
        ) as temporary:
            source = Path(temporary) / "form.pdf"
            create_form_xobject_pdf(source)

            result = analyze_pdf_structure(source)
            structure = result["pages"][0]["structure"]

            self.assertGreaterEqual(
                structure["form_xobject_count"],
                1,
            )
            self.assertIn(
                "/Fm1",
                structure["form_xobject_names"],
            )

    def test_recoverability_structure_signals_are_safe_context(self):
        with tempfile.TemporaryDirectory(
            prefix="forensic-pdf-structure-signals-"
        ) as temporary:
            root = Path(temporary)
            corpus_dir = root / "corpus"
            generate_corpus(corpus_dir)

            clipping = analyze_pdf_structure(
                corpus_dir / "clipping_path_marker.pdf"
            )
            mask = analyze_pdf_structure(
                corpus_dir / "soft_mask_image_mask_marker.pdf"
            )
            layer = analyze_pdf_structure(
                corpus_dir / "optional_content_group_marker.pdf"
            )

        self.assertGreaterEqual(
            clipping["summary"]["clipping_paths"],
            1,
        )
        self.assertGreaterEqual(
            mask["summary"]["soft_masks"],
            1,
        )
        self.assertGreaterEqual(
            mask["summary"]["image_masks"],
            1,
        )
        self.assertGreaterEqual(
            layer["summary"]["optional_content_groups"],
            1,
        )
        self.assertGreaterEqual(
            layer["summary"]["optional_content_marks"],
            1,
        )

        context = layer["pages"][0]["pdf_recoverability"][
            "structure_context"
        ]
        signal_ids = {
            item["id"]
            for item in context["signals"]
        }

        self.assertIn("optional_content_group", signal_ids)
        serialized = json.dumps(
            context,
            ensure_ascii=False,
            sort_keys=True,
        )
        self.assertNotIn(SECRET_TEXT, serialized)
        self.assertNotIn("stream", serialized.lower())




if __name__ == "__main__":
    unittest.main()
