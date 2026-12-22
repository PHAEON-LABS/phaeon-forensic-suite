from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Mapping

import pikepdf
from pypdf import PdfWriter
from pypdf.generic import (
    ArrayObject,
    BooleanObject,
    DecodedStreamObject,
    DictionaryObject,
    FloatObject,
    NameObject,
    NumberObject,
    TextStringObject,
)

from forensic_suite.config import REPORT_DIR
from forensic_suite.engines.pdf_structure import (
    analyze_pdf_structure,
)


PROJECT_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_CORPUS_DIR = (
    PROJECT_ROOT
    / "fixtures"
    / "generated"
    / "pdf_validation_corpus"
)
DEFAULT_TEXT_REPORT = (
    REPORT_DIR / "v29-pdf-validation-corpus.txt"
)
DEFAULT_JSON_REPORT = (
    REPORT_DIR / "v29-pdf-validation-corpus.json"
)

PDF_TEXT_MARKER = "CORPUS_MARKER_SHOULD_NOT_APPEAR"
PDF_TEXT_COMMAND = (
    b"BT /F1 12 Tf 100 700 Td "
    b"(CORPUS_MARKER_SHOULD_NOT_APPEAR) Tj ET\n"
)
OVERLAY_RECTANGLE = b"95 688 210 28 re f\n"


@dataclass(frozen=True)
class CorpusCase:
    name: str
    description: str
    builder: Callable[[Path], None]
    expected_summary: Mapping[str, int]
    minimum_summary: Mapping[str, int]
    expected_recoverability: Mapping[str, int | str]
    expected_document_history: Mapping[str, int | str] | None = None
    expected_pages: int = 1


def _number(value: float | int):
    if isinstance(value, int):
        return NumberObject(value)
    return FloatObject(value)


def _fixed_metadata(writer: PdfWriter) -> None:
    writer.add_metadata(
        {
            "/Producer": "Forensic Suite synthetic PDF corpus",
            "/Creator": "Forensic Suite synthetic PDF corpus",
            "/CreationDate": "D:20290101000000Z",
            "/ModDate": "D:20290101000000Z",
        }
    )


def _font_reference(writer: PdfWriter):
    font = DictionaryObject(
        {
            NameObject("/Type"): NameObject("/Font"),
            NameObject("/Subtype"): NameObject("/Type1"),
            NameObject("/BaseFont"): NameObject(
                "/Helvetica"
            ),
        }
    )
    return writer._add_object(font)


def _content_stream(writer: PdfWriter, content: bytes):
    stream = DecodedStreamObject()
    stream.set_data(content)
    return writer._add_object(stream)


def _add_basic_page(
    writer: PdfWriter,
    content: bytes,
    *,
    resources: DictionaryObject | None = None,
):
    page = writer.add_blank_page(
        width=612,
        height=792,
    )
    font_reference = _font_reference(writer)
    page_resources = DictionaryObject(
        {
            NameObject("/Font"): DictionaryObject(
                {
                    NameObject("/F1"): font_reference,
                }
            )
        }
    )

    if resources:
        page_resources.update(resources)

    page[NameObject("/Resources")] = page_resources
    page[NameObject("/Contents")] = _content_stream(
        writer,
        content,
    )
    return page


def _write_pdf(writer: PdfWriter, path: Path) -> None:
    _fixed_metadata(writer)
    path.parent.mkdir(
        parents=True,
        exist_ok=True,
    )

    with path.open("wb") as handle:
        writer.write(handle)


def _write_pdf_with_metadata(
    writer: PdfWriter,
    path: Path,
    metadata: Mapping[str, str],
) -> None:
    _fixed_metadata(writer)
    writer.add_metadata(dict(metadata))
    path.parent.mkdir(
        parents=True,
        exist_ok=True,
    )

    with path.open("wb") as handle:
        writer.write(handle)


def _extgstate_reference(
    writer: PdfWriter,
    *,
    alpha: float,
    blend_mode: str | None = None,
):
    state = DictionaryObject(
        {
            NameObject("/Type"): NameObject("/ExtGState"),
            NameObject("/ca"): FloatObject(alpha),
            NameObject("/CA"): FloatObject(alpha),
        }
    )

    if blend_mode:
        state[NameObject("/BM")] = NameObject(
            f"/{blend_mode}"
        )

    return writer._add_object(state)


def _overlay_pdf(
    path: Path,
    *,
    color: bytes,
    overlay_after_text: bool,
    alpha: float | None = None,
    blend_mode: str | None = None,
) -> None:
    writer = PdfWriter()
    resources = None
    prefix = b""

    if alpha is not None:
        state_reference = _extgstate_reference(
            writer,
            alpha=alpha,
            blend_mode=blend_mode,
        )
        resources = DictionaryObject(
            {
                NameObject("/ExtGState"): DictionaryObject(
                    {
                        NameObject("/GS1"): state_reference,
                    }
                )
            }
        )
        prefix = b"/GS1 gs\n"

    rectangle = prefix + color + OVERLAY_RECTANGLE
    content = (
        PDF_TEXT_COMMAND + rectangle
        if overlay_after_text
        else rectangle + PDF_TEXT_COMMAND
    )
    _add_basic_page(
        writer,
        content,
        resources=resources,
    )
    _write_pdf(writer, path)



def _pdf_literal(text: str) -> bytes:
    escaped = (
        text.replace("\\", "\\\\")
        .replace("(", "\\(")
        .replace(")", "\\)")
    )
    return escaped.encode("latin-1")


def build_document_version_pdf(
    path: Path,
    lines: list[str] | tuple[str, ...],
    *,
    removed: tuple[int, ...] = (),
    covered: tuple[int, ...] = (),
    document_id: bytes | None = None,
    box_kind: str = "black",
    background: tuple[int, ...] = (),
    header_lines: tuple[str, ...] = (),
    line_spacing: int = 24,
    x_offset: int = 0,
) -> None:
    """Synthetic single-page document version for cross-document tests.

    ``removed`` lines are replaced by a box without text (proper
    redaction), ``covered`` lines keep their text under a later box.
    ``box_kind`` is ``black``, ``white`` (white-out) or ``image`` (a dark
    image placed over the line). ``background`` lines get a white panel
    painted *before* their text, as a table cell would. ``header_lines``
    are inserted above the body and push it down; ``line_spacing`` and
    ``x_offset`` change the layout of an otherwise identical version.
    ``document_id`` sets the permanent part of the trailer /ID.
    """

    if box_kind not in {"black", "white", "image"}:
        raise ValueError(box_kind)

    writer = PdfWriter()
    parts = []
    boxes = []
    resources = None

    if box_kind == "image":
        image = DecodedStreamObject()
        image._data = bytes(64)
        image.update(
            {
                NameObject("/Type"): NameObject("/XObject"),
                NameObject("/Subtype"): NameObject("/Image"),
                NameObject("/Width"): NumberObject(8),
                NameObject("/Height"): NumberObject(8),
                NameObject("/ColorSpace"): NameObject("/DeviceGray"),
                NameObject("/BitsPerComponent"): NumberObject(8),
            }
        )
        resources = DictionaryObject(
            {
                NameObject("/XObject"): DictionaryObject(
                    {NameObject("/Im1"): writer._add_object(image)}
                )
            }
        )

    for index, line in enumerate(header_lines):
        parts.append(
            b"BT /F1 12 Tf 100 "
            + str(700 - line_spacing * index).encode()
            + b" Td ("
            + _pdf_literal(line)
            + b") Tj ET\n"
        )

    left = 100 + x_offset

    for index, line in enumerate(lines):
        baseline = 700 - line_spacing * (index + len(header_lines))
        width = len(line) * 12 * 0.52 + 10

        if index in background:
            parts.append(
                b"1 g " + str(left - 10).encode() + b" " + str(baseline - 8).encode() + b" 420 24 re f\n"
            )

        if index not in removed:
            parts.append(
                b"BT /F1 12 Tf " + str(left).encode() + b" "
                + str(baseline).encode()
                + b" Td ("
                + _pdf_literal(line)
                + b") Tj ET\n"
            )

        if index in removed or index in covered:
            if box_kind == "image":
                boxes.append(
                    b"q " + f"{width:.2f}".encode() + b" 0 0 20 " + str(left - 5).encode() + b" "
                    + str(baseline - 5).encode() + b" cm /Im1 Do Q\n"
                )
            else:
                boxes.append(
                    (b"0 g " if box_kind == "black" else b"1 g ") + str(left - 5).encode() + b" "
                    + str(baseline - 5).encode()
                    + b" "
                    + f"{width:.2f}".encode()
                    + b" 20 re f\n"
                )

    _add_basic_page(writer, b"".join(parts) + b"".join(boxes), resources=resources)

    if document_id is not None:
        from pypdf.generic import ByteStringObject

        writer._ID = ArrayObject(
            [
                ByteStringObject(document_id),
                ByteStringObject(hashlib.sha256(path.name.encode()).digest()[:16]),
            ]
        )

    _write_pdf(writer, path)


def _black_overlay(path: Path) -> None:
    _overlay_pdf(
        path,
        color=b"0 g ",
        overlay_after_text=True,
    )


def _polygon_overlay(path: Path) -> None:
    writer = PdfWriter()
    _add_basic_page(
        writer,
        PDF_TEXT_COMMAND
        + b"0 g 95 688 m 305 688 l 305 716 l 95 716 l h f\n",
    )
    _write_pdf(writer, path)


def _object_stream_overlay(path: Path) -> None:
    source = path.with_suffix(".source.pdf")

    try:
        _black_overlay(source)

        with pikepdf.open(source) as pdf:
            pdf.save(
                path,
                object_stream_mode=pikepdf.ObjectStreamMode.generate,
                deterministic_id=True,
            )
    finally:
        source.unlink(missing_ok=True)


def _damaged_xref_overlay(path: Path) -> None:
    _black_overlay(path)
    data = path.read_bytes()
    header_end = data.index(b"\n") + 1
    # A comment after the header shifts every byte offset, so the stored
    # cross-reference table no longer matches but stays reconstructible.
    path.write_bytes(
        data[:header_end]
        + b"% shifted cross-reference offsets\n"
        + data[header_end:]
    )


def _white_overlay(path: Path) -> None:
    _overlay_pdf(
        path,
        color=b"1 g ",
        overlay_after_text=True,
    )


def _rectangle_before_text(path: Path) -> None:
    _overlay_pdf(
        path,
        color=b"0 g ",
        overlay_after_text=False,
    )


def _rectangle_after_text(path: Path) -> None:
    _overlay_pdf(
        path,
        color=b"0 0 0 rg ",
        overlay_after_text=True,
    )


def _transparent_rectangle(path: Path) -> None:
    _overlay_pdf(
        path,
        color=b"0 g ",
        overlay_after_text=True,
        alpha=0.40,
    )


def _alpha_blending(path: Path) -> None:
    _overlay_pdf(
        path,
        color=b"0 g ",
        overlay_after_text=True,
        alpha=0.90,
        blend_mode="Multiply",
    )


def _black_form_xobject_reference(writer: PdfWriter):
    form = DecodedStreamObject()
    form.set_data(
        b"0 g 0 0 210 28 re f\n"
    )
    form.update(
        {
            NameObject("/Type"): NameObject("/XObject"),
            NameObject("/Subtype"): NameObject("/Form"),
            NameObject("/BBox"): ArrayObject(
                [
                    NumberObject(0),
                    NumberObject(0),
                    NumberObject(210),
                    NumberObject(28),
                ]
            ),
            NameObject("/Resources"): DictionaryObject(),
        }
    )
    return writer._add_object(form)


def _form_xobject_page(path: Path, content: bytes) -> None:
    writer = PdfWriter()
    resources = DictionaryObject(
        {
            NameObject("/XObject"): DictionaryObject(
                {
                    NameObject("/Fm1"): _black_form_xobject_reference(
                        writer
                    ),
                }
            )
        }
    )
    _add_basic_page(
        writer,
        content,
        resources=resources,
    )
    _write_pdf(writer, path)


def _form_xobject_overlay(path: Path) -> None:
    _form_xobject_page(
        path,
        PDF_TEXT_COMMAND + b"q 1 0 0 1 95 688 cm /Fm1 Do Q\n",
    )


def _form_xobject_background(path: Path) -> None:
    _form_xobject_page(
        path,
        b"q 1 0 0 1 95 688 cm /Fm1 Do Q\n" + PDF_TEXT_COMMAND,
    )


def _square_annotation(path: Path) -> None:
    writer = PdfWriter()
    page = _add_basic_page(
        writer,
        PDF_TEXT_COMMAND,
    )
    annotation = DictionaryObject(
        {
            NameObject("/Type"): NameObject("/Annot"),
            NameObject("/Subtype"): NameObject("/Square"),
            NameObject("/Rect"): ArrayObject(
                [
                    NumberObject(95),
                    NumberObject(688),
                    NumberObject(305),
                    NumberObject(716),
                ]
            ),
            NameObject("/C"): ArrayObject(
                [
                    NumberObject(0),
                    NumberObject(0),
                    NumberObject(0),
                ]
            ),
            NameObject("/F"): NumberObject(4),
        }
    )
    page[NameObject("/Annots")] = ArrayObject(
        [
            writer._add_object(annotation),
        ]
    )
    _write_pdf(writer, path)


def _multi_page_repeated_overlay(path: Path) -> None:
    writer = PdfWriter()

    for _ in range(3):
        _add_basic_page(
            writer,
            PDF_TEXT_COMMAND + b"0 g " + OVERLAY_RECTANGLE,
        )

    _write_pdf(writer, path)


def _rotated_text_overlay(path: Path) -> None:
    writer = PdfWriter()
    _add_basic_page(
        writer,
        (
            b"BT /F1 12 Tf "
            b"0 1 -1 0 200 600 Tm "
            b"(CORPUS_MARKER_SHOULD_NOT_APPEAR) Tj ET\n"
            b"0 g 180 595 32 210 re f\n"
        ),
    )
    _write_pdf(writer, path)


def _clipping_path_marker(path: Path) -> None:
    writer = PdfWriter()
    _add_basic_page(
        writer,
        (
            PDF_TEXT_COMMAND
            + b"95 688 210 28 re W n\n"
            + b"0 g 95 688 210 28 re f\n"
        ),
    )
    _write_pdf(writer, path)


def _clipping_hidden_overlay(path: Path) -> None:
    writer = PdfWriter()
    _add_basic_page(
        writer,
        (
            PDF_TEXT_COMMAND
            + b"q 95 600 210 28 re W n\n"
            + b"0 g 95 688 210 28 re f Q\n"
        ),
    )
    _write_pdf(writer, path)


def _soft_mask_image_mask_marker(path: Path) -> None:
    writer = PdfWriter()
    image = DecodedStreamObject()
    image.set_data(b"\xff")
    image.update(
        {
            NameObject("/Type"): NameObject("/XObject"),
            NameObject("/Subtype"): NameObject("/Image"),
            NameObject("/Width"): NumberObject(1),
            NameObject("/Height"): NumberObject(1),
            NameObject("/BitsPerComponent"): NumberObject(1),
            NameObject("/ImageMask"): BooleanObject(True),
        }
    )
    image_reference = writer._add_object(image)
    state_reference = _extgstate_reference(
        writer,
        alpha=1.0,
    )
    state_reference.get_object()[NameObject("/SMask")] = (
        DictionaryObject(
            {
                NameObject("/Type"): NameObject("/Mask"),
                NameObject("/S"): NameObject("/Alpha"),
            }
        )
    )
    resources = DictionaryObject(
        {
            NameObject("/ExtGState"): DictionaryObject(
                {
                    NameObject("/GS1"): state_reference,
                }
            ),
            NameObject("/XObject"): DictionaryObject(
                {
                    NameObject("/Im1"): image_reference,
                }
            ),
        }
    )
    _add_basic_page(
        writer,
        PDF_TEXT_COMMAND
        + b"/GS1 gs\nq 210 0 0 28 95 688 cm /Im1 Do Q\n",
        resources=resources,
    )
    _write_pdf(writer, path)


def _optional_content_group_marker(path: Path) -> None:
    writer = PdfWriter()
    ocg = DictionaryObject(
        {
            NameObject("/Type"): NameObject("/OCG"),
            NameObject("/Name"): NameObject("/Layer1"),
        }
    )
    ocg_reference = writer._add_object(ocg)
    resources = DictionaryObject(
        {
            NameObject("/Properties"): DictionaryObject(
                {
                    NameObject("/OC1"): ocg_reference,
                }
            )
        }
    )
    _add_basic_page(
        writer,
        PDF_TEXT_COMMAND
        + b"/OC /OC1 BDC\n0 g 95 688 210 28 re f\nEMC\n",
        resources=resources,
    )
    writer._root_object[NameObject("/OCProperties")] = (
        DictionaryObject(
            {
                NameObject("/OCGs"): ArrayObject(
                    [
                        ocg_reference,
                    ]
                )
            }
        )
    )
    _write_pdf(writer, path)


def _embedded_file_marker(path: Path) -> None:
    writer = PdfWriter()
    _add_basic_page(
        writer,
        PDF_TEXT_COMMAND,
    )
    writer.add_attachment(
        "synthetic-attachment.txt",
        b"synthetic attachment content",
    )
    _write_pdf(writer, path)


def _attached_source_document(
    path: Path,
    *,
    embedded: bool = True,
) -> None:
    writer = PdfWriter()
    _add_basic_page(writer, PDF_TEXT_COMMAND)
    filespec = DictionaryObject(
        {
            NameObject("/Type"): NameObject("/Filespec"),
            NameObject("/F"): TextStringObject("synthetic-source.pdf"),
        }
    )

    if embedded:
        stream = DecodedStreamObject()
        stream.set_data(b"%PDF-1.4\n% synthetic attached source\n")
        stream.update(
            {
                NameObject("/Type"): NameObject("/EmbeddedFile"),
                NameObject("/Subtype"): NameObject("/application#2Fpdf"),
                NameObject("/Params"): DictionaryObject(
                    {NameObject("/Size"): NumberObject(38)}
                ),
            }
        )
        filespec[NameObject("/EF")] = DictionaryObject(
            {NameObject("/F"): writer._add_object(stream)}
        )

    annotation = DictionaryObject(
        {
            NameObject("/Type"): NameObject("/Annot"),
            NameObject("/Subtype"): NameObject("/FileAttachment"),
            NameObject("/Rect"): ArrayObject(
                [NumberObject(value) for value in (540, 740, 560, 760)]
            ),
            NameObject("/FS"): writer._add_object(filespec),
            NameObject("/Name"): NameObject("/Paperclip"),
        }
    )
    writer.pages[0][NameObject("/Annots")] = ArrayObject(
        [writer._add_object(annotation)]
    )
    _write_pdf(writer, path)


def _external_attachment_reference(path: Path) -> None:
    _attached_source_document(path, embedded=False)


def _document_javascript_action_marker(path: Path) -> None:
    writer = PdfWriter()
    _add_basic_page(
        writer,
        PDF_TEXT_COMMAND,
    )
    action = DictionaryObject(
        {
            NameObject("/Type"): NameObject("/Action"),
            NameObject("/S"): NameObject("/JavaScript"),
            NameObject("/JS"): TextStringObject(
                "app.alert('synthetic')"
            ),
        }
    )
    writer._root_object[NameObject("/OpenAction")] = (
        writer._add_object(action)
    )
    _write_pdf(writer, path)


def _metadata_timestamp_inconsistency(path: Path) -> None:
    writer = PdfWriter()
    _add_basic_page(
        writer,
        PDF_TEXT_COMMAND,
    )
    _write_pdf_with_metadata(
        writer,
        path,
        {
            "/CreationDate": "D:20300101000000Z",
            "/ModDate": "D:20200101000000Z",
        },
    )


CORPUS_CASES: tuple[CorpusCase, ...] = (
    CorpusCase(
        name="black_overlay_redaction",
        description="Black rectangle painted after text.",
        builder=_black_overlay,
        expected_summary={},
        minimum_summary={
            "text_fragments": 1,
            "overlay_candidates": 1,
            "text_overlay_overlaps": 1,
            "recoverable_text_fragments": 1,
        },
        expected_recoverability={
            "status": "recoverable_text_confirmed",
            "fragment_count": 1,
        },
    ),
    CorpusCase(
        name="white_overlay_redaction",
        description="White rectangle painted after text.",
        builder=_white_overlay,
        expected_summary={},
        minimum_summary={
            "text_fragments": 1,
            "overlay_candidates": 1,
            "text_overlay_overlaps": 1,
            "recoverable_text_fragments": 1,
        },
        expected_recoverability={
            "status": "recoverable_text_confirmed",
            "fragment_count": 1,
        },
    ),
    CorpusCase(
        name="rectangle_before_text",
        description="Rectangle painted before text.",
        builder=_rectangle_before_text,
        expected_summary={
            "text_overlay_overlaps": 0,
        },
        minimum_summary={
            "text_fragments": 1,
            "overlay_candidates": 1,
        },
        expected_recoverability={
            "status": "no_recoverable_content_detected",
            "fragment_count": 0,
        },
    ),
    CorpusCase(
        name="rectangle_after_text",
        description="Rectangle painted after text.",
        builder=_rectangle_after_text,
        expected_summary={},
        minimum_summary={
            "text_fragments": 1,
            "overlay_candidates": 1,
            "text_overlay_overlaps": 1,
            "recoverable_text_fragments": 1,
        },
        expected_recoverability={
            "status": "recoverable_text_confirmed",
            "fragment_count": 1,
        },
    ),
    CorpusCase(
        name="transparent_rectangle",
        description="Transparent rectangle painted after text.",
        builder=_transparent_rectangle,
        expected_summary={
            "overlay_candidates": 0,
            "text_overlay_overlaps": 0,
        },
        minimum_summary={
            "text_fragments": 1,
            "transparency_states": 1,
            "possible_recoverable_text_fragments": 1,
        },
        expected_recoverability={
            "status": "possible_recoverable_text",
            "fragment_count": 1,
        },
    ),
    CorpusCase(
        name="alpha_blending",
        description="High-alpha rectangle with blend mode.",
        builder=_alpha_blending,
        expected_summary={},
        minimum_summary={
            "text_fragments": 1,
            "overlay_candidates": 1,
            "text_overlay_overlaps": 1,
            "transparency_states": 1,
            "recoverable_text_fragments": 1,
        },
        expected_recoverability={
            "status": "recoverable_text_confirmed",
            "fragment_count": 1,
        },
    ),
    CorpusCase(
        name="form_xobject_overlay",
        description=(
            "Opaque Form XObject painted over existing text; "
            "same geometry as the black rectangle overlay."
        ),
        builder=_form_xobject_overlay,
        expected_summary={},
        minimum_summary={
            "text_fragments": 1,
            "form_xobjects": 1,
            "text_overlay_overlaps": 1,
            "recoverable_text_fragments": 1,
        },
        expected_recoverability={
            "status": "recoverable_text_confirmed",
            "fragment_count": 1,
        },
    ),
    CorpusCase(
        name="form_xobject_background",
        description=(
            "Opaque Form XObject painted before the text "
            "(background, not a redaction overlay)."
        ),
        builder=_form_xobject_background,
        expected_summary={
            "text_overlay_overlaps": 0,
            "recoverable_text_fragments": 0,
        },
        minimum_summary={
            "text_fragments": 1,
            "form_xobjects": 1,
        },
        expected_recoverability={
            "status": "no_recoverable_content_detected",
            "fragment_count": 0,
        },
    ),
    CorpusCase(
        name="square_annotation",
        description="Square annotation over text region.",
        builder=_square_annotation,
        expected_summary={},
        minimum_summary={
            "text_fragments": 1,
            "annotations": 1,
        },
        expected_recoverability={
            "status": "no_recoverable_content_detected",
            "fragment_count": 0,
        },
    ),
    CorpusCase(
        name="multi_page_repeated_overlay",
        description="Three pages with repeated overlay pattern.",
        builder=_multi_page_repeated_overlay,
        expected_summary={},
        minimum_summary={
            "text_fragments": 3,
            "overlay_candidates": 3,
            "text_overlay_overlaps": 3,
            "recoverable_text_fragments": 3,
        },
        expected_recoverability={
            "status": "recoverable_text_confirmed",
            "fragment_count": 3,
        },
        expected_pages=3,
    ),
    CorpusCase(
        name="rotated_text_overlay",
        description="Rotated text covered by later rectangle.",
        builder=_rotated_text_overlay,
        expected_summary={},
        minimum_summary={
            "text_fragments": 1,
            "overlay_candidates": 1,
            "text_overlay_overlaps": 1,
            "recoverable_text_fragments": 1,
        },
        expected_recoverability={
            "status": "recoverable_text_confirmed",
            "fragment_count": 1,
        },
    ),
    CorpusCase(
        name="clipping_path_marker",
        description="Clipping path and later rectangle.",
        builder=_clipping_path_marker,
        expected_summary={},
        minimum_summary={
            "text_fragments": 1,
            "clipping_paths": 1,
            "overlay_candidates": 1,
            "text_overlay_overlaps": 1,
            "recoverable_text_fragments": 1,
        },
        expected_recoverability={
            "status": "recoverable_text_confirmed",
            "fragment_count": 1,
        },
    ),
    CorpusCase(
        name="polygon_overlay_redaction",
        description=(
            "Black four-corner polygon (m l l l h f) painted after text."
        ),
        builder=_polygon_overlay,
        expected_summary={},
        minimum_summary={
            "text_fragments": 1,
            "overlay_candidates": 1,
            "text_overlay_overlaps": 1,
            "recoverable_text_fragments": 1,
        },
        expected_recoverability={
            "status": "recoverable_text_confirmed",
            "fragment_count": 1,
        },
    ),
    CorpusCase(
        name="object_stream_overlay",
        description=(
            "Black overlay after text in a PDF whose objects are stored "
            "in compressed object streams."
        ),
        builder=_object_stream_overlay,
        expected_summary={},
        minimum_summary={
            "text_fragments": 1,
            "object_streams": 1,
            "text_overlay_overlaps": 1,
            "recoverable_text_fragments": 1,
        },
        expected_recoverability={
            "status": "recoverable_text_confirmed",
            "fragment_count": 1,
        },
    ),
    CorpusCase(
        name="damaged_xref_overlay",
        description=(
            "Black overlay after text with shifted, reconstructible "
            "cross-reference offsets."
        ),
        builder=_damaged_xref_overlay,
        expected_summary={},
        minimum_summary={
            "text_fragments": 1,
            "xref_anomalies": 1,
            "text_overlay_overlaps": 1,
            "recoverable_text_fragments": 1,
        },
        expected_recoverability={
            "status": "recoverable_text_confirmed",
            "fragment_count": 1,
        },
    ),
    CorpusCase(
        name="clipping_hidden_overlay",
        description=(
            "Opaque rectangle painted after the text but entirely "
            "outside the active clipping path."
        ),
        builder=_clipping_hidden_overlay,
        expected_summary={
            "overlay_candidates": 0,
            "text_overlay_overlaps": 0,
            "recoverable_text_fragments": 0,
        },
        minimum_summary={
            "text_fragments": 1,
            "clipping_paths": 1,
        },
        expected_recoverability={
            "status": "no_recoverable_content_detected",
            "fragment_count": 0,
        },
    ),
    CorpusCase(
        name="soft_mask_image_mask_marker",
        description="Soft mask and image mask resources.",
        builder=_soft_mask_image_mask_marker,
        expected_summary={},
        minimum_summary={
            "text_fragments": 1,
            "images": 1,
            "soft_masks": 1,
            "image_masks": 1,
        },
        expected_recoverability={
            "status": "no_recoverable_content_detected",
            "fragment_count": 0,
        },
    ),
    CorpusCase(
        name="optional_content_group_marker",
        description="Optional content group / layer marker.",
        builder=_optional_content_group_marker,
        expected_summary={},
        minimum_summary={
            "text_fragments": 1,
            "optional_content_groups": 1,
            "optional_content_marks": 1,
            "overlay_candidates": 1,
            "text_overlay_overlaps": 1,
            "recoverable_text_fragments": 1,
        },
        expected_recoverability={
            "status": "recoverable_text_confirmed",
            "fragment_count": 1,
        },
    ),
    CorpusCase(
        name="embedded_file_marker",
        description="Embedded file name tree marker.",
        builder=_embedded_file_marker,
        expected_summary={},
        minimum_summary={
            "text_fragments": 1,
            "embedded_files": 1,
        },
        expected_recoverability={
            "status": "no_recoverable_content_detected",
            "fragment_count": 0,
        },
        expected_document_history={
            "status": "document_history_signals_detected",
            "embedded_file_count": 1,
        },
    ),
    CorpusCase(
        name="attached_source_document",
        description=(
            "FileAttachment annotation embedding a PDF document "
            "(possible unredacted source)."
        ),
        builder=_attached_source_document,
        expected_summary={
            "text_overlay_overlaps": 0,
        },
        minimum_summary={"text_fragments": 1},
        expected_recoverability={
            "status": "no_recoverable_content_detected",
            "fragment_count": 0,
        },
        expected_document_history={
            "status": "document_history_signals_detected",
            "file_attachment_count": 1,
            "embedded_document_attachment_count": 1,
            "external_file_reference_count": 0,
        },
    ),
    CorpusCase(
        name="external_attachment_reference",
        description=(
            "FileAttachment annotation that only references an "
            "external file."
        ),
        builder=_external_attachment_reference,
        expected_summary={
            "text_overlay_overlaps": 0,
        },
        minimum_summary={"text_fragments": 1},
        expected_recoverability={
            "status": "no_recoverable_content_detected",
            "fragment_count": 0,
        },
        expected_document_history={
            "status": "document_history_signals_detected",
            "file_attachment_count": 1,
            "embedded_document_attachment_count": 0,
            "external_file_reference_count": 1,
        },
    ),
    CorpusCase(
        name="document_javascript_action_marker",
        description="Document-level JavaScript action marker.",
        builder=_document_javascript_action_marker,
        expected_summary={},
        minimum_summary={
            "text_fragments": 1,
            "document_actions": 1,
            "document_javascript_actions": 1,
        },
        expected_recoverability={
            "status": "no_recoverable_content_detected",
            "fragment_count": 0,
        },
        expected_document_history={
            "status": "document_history_signals_detected",
            "document_action_count": 1,
            "document_javascript_action_count": 1,
        },
    ),
    CorpusCase(
        name="metadata_timestamp_inconsistency",
        description="Metadata dates with modification before creation.",
        builder=_metadata_timestamp_inconsistency,
        expected_summary={},
        minimum_summary={
            "text_fragments": 1,
            "metadata_revision_markers": 1,
            "timestamp_inconsistencies": 1,
        },
        expected_recoverability={
            "status": "no_recoverable_content_detected",
            "fragment_count": 0,
        },
        expected_document_history={
            "status": "document_history_signals_detected",
            "timestamp_inconsistency_count": 1,
        },
    ),
)


def expected_case_metadata() -> list[dict[str, object]]:
    return [
        {
            "name": case.name,
            "description": case.description,
            "expected_pages": case.expected_pages,
            "expected_summary": dict(case.expected_summary),
            "minimum_summary": dict(case.minimum_summary),
            "expected_recoverability": dict(
                case.expected_recoverability
            ),
            "expected_document_history": dict(
                case.expected_document_history or {}
            ),
        }
        for case in CORPUS_CASES
    ]


def generate_corpus(
    target_dir: Path = DEFAULT_CORPUS_DIR,
) -> list[dict[str, object]]:
    output_dir = target_dir.expanduser().resolve()
    output_dir.mkdir(
        parents=True,
        exist_ok=True,
    )
    generated = []

    for case in CORPUS_CASES:
        path = output_dir / f"{case.name}.pdf"
        case.builder(path)
        generated.append(
            {
                "name": case.name,
                "file_name": path.name,
                "sha256": hashlib.sha256(
                    path.read_bytes()
                ).hexdigest(),
                "size_bytes": path.stat().st_size,
                "expected_pages": case.expected_pages,
                "expected_summary": dict(
                    case.expected_summary
                ),
                "minimum_summary": dict(
                    case.minimum_summary
                ),
                "expected_recoverability": dict(
                    case.expected_recoverability
                ),
                "expected_document_history": dict(
                    case.expected_document_history or {}
                ),
            }
        )

    return generated


def _check_result(
    *,
    expected_pages: int,
    summary: Mapping[str, int],
    expected_summary: Mapping[str, int],
    minimum_summary: Mapping[str, int],
    expected_recoverability: Mapping[str, int | str],
    observed_recoverability: Mapping[str, int | str],
    expected_document_history: Mapping[str, int | str],
    observed_document_history: Mapping[str, int | str],
    page_count: int,
) -> list[str]:
    failures = []

    if page_count != expected_pages:
        failures.append(
            f"page_count expected {expected_pages}, got {page_count}"
        )

    for key, expected in sorted(
        expected_summary.items()
    ):
        actual = int(summary.get(key, 0))

        if actual != expected:
            failures.append(
                f"{key} expected {expected}, got {actual}"
            )

    for key, minimum in sorted(
        minimum_summary.items()
    ):
        actual = int(summary.get(key, 0))

        if actual < minimum:
            failures.append(
                f"{key} expected >= {minimum}, got {actual}"
            )

    for key, expected in sorted(
        expected_recoverability.items()
    ):
        actual = observed_recoverability.get(key)

        if actual != expected:
            failures.append(
                f"recoverability {key} expected {expected}, got {actual}"
            )

    for key, expected in sorted(
        expected_document_history.items()
    ):
        actual = observed_document_history.get(key)

        if actual != expected:
            failures.append(
                f"document_history {key} expected {expected}, got {actual}"
            )

    return failures


def _case_recoverability(
    result: Mapping[str, object],
) -> dict[str, int | str]:
    pages = result.get("pages")

    if not isinstance(pages, list):
        return {
            "status": "recovery_not_attempted",
            "fragment_count": 0,
        }

    statuses = []
    fragment_count = 0

    for page in pages:
        if not isinstance(page, Mapping):
            continue

        recoverability = page.get("pdf_recoverability")

        if not isinstance(recoverability, Mapping):
            continue

        status = str(
            recoverability.get(
                "status",
                "recovery_unsupported",
            )
        )
        statuses.append(status)

        if status in {
            "recoverable_text_confirmed",
            "possible_recoverable_text",
        }:
            fragment_count += int(
                recoverability.get("fragment_count", 0)
            )

    if "recoverable_text_confirmed" in statuses:
        status = "recoverable_text_confirmed"
    elif "possible_recoverable_text" in statuses:
        status = "possible_recoverable_text"
    elif "recovery_not_attempted" in statuses:
        status = "recovery_not_attempted"
    elif "recovery_unsupported" in statuses:
        status = "recovery_unsupported"
    else:
        status = "no_recoverable_content_detected"

    return {
        "status": status,
        "fragment_count": fragment_count,
    }


def _case_document_history(
    result: Mapping[str, object],
) -> dict[str, int | str]:
    history = result.get("document_history")

    if not isinstance(history, Mapping):
        return {
            "status": "document_history_analysis_not_attempted",
            "signal_count": 0,
        }

    return {
        "status": str(history.get("status", "")),
        "signal_count": int(history.get("signal_count", 0)),
        "embedded_file_count": int(
            history.get("embedded_file_count", 0)
        ),
        "file_attachment_count": int(
            history.get("file_attachment_count", 0)
        ),
        "embedded_document_attachment_count": int(
            history.get("embedded_document_attachment_count", 0)
        ),
        "external_file_reference_count": int(
            history.get("external_file_reference_count", 0)
        ),
        "document_action_count": int(
            history.get("document_action_count", 0)
        ),
        "document_javascript_action_count": int(
            history.get("document_javascript_action_count", 0)
        ),
        "page_action_count": int(
            history.get("page_action_count", 0)
        ),
        "page_javascript_action_count": int(
            history.get("page_javascript_action_count", 0)
        ),
        "timestamp_inconsistency_count": int(
            history.get("timestamp_inconsistency_count", 0)
        ),
    }


def run_validation_corpus(
    *,
    corpus_dir: Path = DEFAULT_CORPUS_DIR,
    text_report: Path = DEFAULT_TEXT_REPORT,
    json_report: Path = DEFAULT_JSON_REPORT,
) -> dict[str, object]:
    generated = generate_corpus(corpus_dir)
    generated_by_name = {
        item["name"]: item
        for item in generated
    }
    cases = []

    for case in CORPUS_CASES:
        generated_case = generated_by_name[case.name]
        source = (
            corpus_dir.expanduser().resolve()
            / str(generated_case["file_name"])
        )
        result = analyze_pdf_structure(source)
        summary = {
            key: int(value)
            for key, value in result["summary"].items()
        }
        observed_recoverability = _case_recoverability(result)
        observed_document_history = _case_document_history(
            result
        )
        failures = _check_result(
            expected_pages=case.expected_pages,
            summary=summary,
            expected_summary=case.expected_summary,
            minimum_summary=case.minimum_summary,
            expected_recoverability=case.expected_recoverability,
            observed_recoverability=observed_recoverability,
            expected_document_history=(
                case.expected_document_history or {}
            ),
            observed_document_history=observed_document_history,
            page_count=int(result["page_count"]),
        )
        cases.append(
            {
                "name": case.name,
                "description": case.description,
                "file_name": generated_case["file_name"],
                "sha256": generated_case["sha256"],
                "size_bytes": generated_case["size_bytes"],
                "expected_pages": case.expected_pages,
                "observed_pages": result["page_count"],
                "expected_summary": dict(
                    case.expected_summary
                ),
                "minimum_summary": dict(
                    case.minimum_summary
                ),
                "expected_recoverability": dict(
                    case.expected_recoverability
                ),
                "expected_document_history": dict(
                    case.expected_document_history or {}
                ),
                "observed_summary": summary,
                "observed_recoverability": observed_recoverability,
                "observed_document_history": (
                    observed_document_history
                ),
                "status": "ok" if not failures else "fail",
                "failures": failures,
            }
        )

    payload = {
        "schema": "v29_pdf_validation_corpus_report_v1",
        "privacy": {
            "synthetic_only": True,
            "raw_text_included": False,
            "paths_included": "file_name_only",
        },
        "generated_fixture_location": (
            "fixtures/generated/pdf_validation_corpus"
        ),
        "case_count": len(cases),
        "ok": all(
            item["status"] == "ok"
            for item in cases
        ),
        "cases": cases,
    }
    _write_reports(
        payload=payload,
        text_report=text_report,
        json_report=json_report,
    )
    return payload


def _write_reports(
    *,
    payload: Mapping[str, object],
    text_report: Path,
    json_report: Path,
) -> None:
    json_report.parent.mkdir(
        parents=True,
        exist_ok=True,
    )
    text_report.parent.mkdir(
        parents=True,
        exist_ok=True,
    )

    json_text = (
        json.dumps(
            payload,
            ensure_ascii=False,
            indent=2,
            sort_keys=True,
        )
        + "\n"
    )
    _atomic_write_text(
        json_report,
        json_text,
    )
    _atomic_write_text(
        text_report,
        _format_text_report(payload),
    )


def _format_text_report(
    payload: Mapping[str, object],
) -> str:
    lines = [
        "Forensic Suite 2.9 PDF Validation Corpus",
        f"Schema: {payload['schema']}",
        (
            "Generated fixtures: "
            f"{payload['generated_fixture_location']}"
        ),
        f"Cases: {payload['case_count']}",
        f"Overall: {'ok' if payload['ok'] else 'fail'}",
        "",
        "Privacy: synthetic-only, no raw text, file names only.",
        "",
    ]

    for item in payload["cases"]:
        lines.extend(
            [
                f"Case: {item['name']}",
                f"Status: {item['status']}",
                f"File: {item['file_name']}",
                f"SHA256: {item['sha256']}",
                f"Pages: {item['observed_pages']}",
                (
                    "Observed summary: "
                    + json.dumps(
                        item["observed_summary"],
                        ensure_ascii=False,
                        sort_keys=True,
                    )
                ),
                (
                    "Expected exact: "
                    + json.dumps(
                        item["expected_summary"],
                        ensure_ascii=False,
                        sort_keys=True,
                    )
                ),
                (
                    "Expected minimum: "
                    + json.dumps(
                        item["minimum_summary"],
                        ensure_ascii=False,
                        sort_keys=True,
                    )
                ),
                (
                    "Observed recoverability: "
                    + json.dumps(
                        item["observed_recoverability"],
                        ensure_ascii=False,
                        sort_keys=True,
                    )
                ),
                (
                    "Expected recoverability: "
                    + json.dumps(
                        item["expected_recoverability"],
                        ensure_ascii=False,
                        sort_keys=True,
                    )
                ),
                (
                    "Observed document history: "
                    + json.dumps(
                        item["observed_document_history"],
                        ensure_ascii=False,
                        sort_keys=True,
                    )
                ),
                (
                    "Expected document history: "
                    + json.dumps(
                        item["expected_document_history"],
                        ensure_ascii=False,
                        sort_keys=True,
                    )
                ),
            ]
        )

        if item["failures"]:
            lines.append(
                "Failures: "
                + "; ".join(item["failures"])
            )

        lines.append("")

    return "\n".join(lines).rstrip() + "\n"


def _atomic_write_text(
    path: Path,
    text: str,
) -> None:
    output = path.expanduser().resolve()
    temporary = output.with_suffix(
        output.suffix + ".tmp"
    )

    try:
        temporary.write_text(
            text,
            encoding="utf-8",
        )
        temporary.replace(output)
    finally:
        temporary.unlink(missing_ok=True)
