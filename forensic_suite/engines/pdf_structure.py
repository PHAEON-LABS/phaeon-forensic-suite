from __future__ import annotations

import hashlib
import json
import math
from collections import Counter
from pathlib import Path
from typing import Any

import pikepdf
from pypdf import PdfReader

from forensic_suite.core.pdf_recoverability import (
    page_recoverability_payload,
)


MAX_PDF_FILE_BYTES = 256 * 1024 * 1024
MAX_PDF_PAGES = 1000
MAX_DECODED_CONTENT_BYTES = 32 * 1024 * 1024
MAX_TEXT_FRAGMENTS = 20_000
MAX_RECTANGLES = 10_000

_FILL_OPERATORS = {
    b"f",
    b"F",
    b"f*",
    b"B",
    b"B*",
    b"b",
    b"b*",
}
_PATH_END_OPERATORS = {
    b"n",
    b"S",
    b"s",
    *_FILL_OPERATORS,
}


class PdfStructureError(RuntimeError):
    pass


def _number(value: Any) -> float:
    if hasattr(value, "as_numeric"):
        return float(value.as_numeric())
    return float(value)


def _dereference(value: Any) -> Any:
    if hasattr(value, "get_object"):
        return value.get_object()
    return value


def _matrix_multiply(
    first: list[float] | tuple[float, ...],
    second: list[float] | tuple[float, ...],
) -> tuple[float, float, float, float, float, float]:
    a1, b1, c1, d1, e1, f1 = (
        float(value) for value in first
    )
    a2, b2, c2, d2, e2, f2 = (
        float(value) for value in second
    )

    return (
        a1 * a2 + b1 * c2,
        a1 * b2 + b1 * d2,
        c1 * a2 + d1 * c2,
        c1 * b2 + d1 * d2,
        e1 * a2 + f1 * c2 + e2,
        e1 * b2 + f1 * d2 + f2,
    )


def _transform_point(
    x: float,
    y: float,
    matrix: list[float] | tuple[float, ...],
) -> tuple[float, float]:
    a, b, c, d, e, f = (
        float(value) for value in matrix
    )
    return (
        x * a + y * c + e,
        x * b + y * d + f,
    )


def _transform_rectangle(
    x: float,
    y: float,
    width: float,
    height: float,
    matrix: list[float] | tuple[float, ...],
) -> tuple[float, float, float, float]:
    points = (
        _transform_point(x, y, matrix),
        _transform_point(x + width, y, matrix),
        _transform_point(x, y + height, matrix),
        _transform_point(
            x + width,
            y + height,
            matrix,
        ),
    )

    xs = [point[0] for point in points]
    ys = [point[1] for point in points]

    return (
        min(xs),
        min(ys),
        max(xs),
        max(ys),
    )


def _text_fragment_bbox(
    matrix: list[float] | tuple[float, ...],
    *,
    font_size: float,
    characters: int,
) -> tuple[
    tuple[float, float, float, float],
    float,
]:
    a, b, c, d, e, f = (
        float(value)
        for value in matrix
    )
    local_font_size = max(
        1.0,
        abs(float(font_size)),
    )
    local_width = max(
        local_font_size * 0.5,
        characters
        * local_font_size
        * 0.52,
    )
    descent = -local_font_size * 0.25
    ascent = local_font_size

    points = []

    for local_x, local_y in (
        (0.0, descent),
        (local_width, descent),
        (0.0, ascent),
        (local_width, ascent),
    ):
        points.append(
            (
                local_x * a + local_y * c + e,
                local_x * b + local_y * d + f,
            )
        )

    xs = [
        point[0]
        for point in points
    ]
    ys = [
        point[1]
        for point in points
    ]
    effective_font_size = local_font_size * max(
        0.01,
        math.hypot(a, b),
        math.hypot(c, d),
    )

    return (
        (
            min(xs),
            min(ys),
            max(xs),
            max(ys),
        ),
        effective_font_size,
    )


def _area(
    box: tuple[float, float, float, float],
) -> float:
    return max(0.0, box[2] - box[0]) * max(
        0.0,
        box[3] - box[1],
    )


def _intersection_area(
    first: tuple[float, float, float, float],
    second: tuple[float, float, float, float],
) -> float:
    left = max(first[0], second[0])
    bottom = max(first[1], second[1])
    right = min(first[2], second[2])
    top = min(first[3], second[3])

    if right <= left or top <= bottom:
        return 0.0

    return (right - left) * (top - bottom)


def _center_inside(
    inner: tuple[float, float, float, float],
    outer: tuple[float, float, float, float],
) -> bool:
    center_x = (inner[0] + inner[2]) / 2
    center_y = (inner[1] + inner[3]) / 2

    return (
        outer[0] <= center_x <= outer[2]
        and outer[1] <= center_y <= outer[3]
    )


def _color_class(
    color_space: str,
    values: tuple[float, ...],
) -> str | None:
    if color_space == "gray" and values:
        if values[0] <= 0.08:
            return "black"
        if values[0] >= 0.92:
            return "white"

    if color_space == "rgb" and len(values) == 3:
        if max(values) <= 0.08:
            return "black"
        if min(values) >= 0.92:
            return "white"

    if color_space == "cmyk" and len(values) == 4:
        c, m, y, k = values

        if k >= 0.90 and max(c, m, y) <= 0.15:
            return "black"

        if max(c, m, y, k) <= 0.08:
            return "white"

    return None


def _extgstate_alpha_map(page: Any) -> dict[str, float]:
    mapping: dict[str, float] = {}

    try:
        resources = _dereference(
            page.get("/Resources")
        )
    except Exception:
        return mapping

    if not resources:
        return mapping

    try:
        states = _dereference(
            resources.get("/ExtGState")
        )
    except Exception:
        return mapping

    if not states:
        return mapping

    for name, reference in states.items():
        try:
            state = _dereference(reference)
            alpha = state.get("/ca", 1)
            mapping[str(name)] = float(alpha)
        except Exception:
            continue

    return mapping


def _pypdf_page_inventory(
    page: Any,
    *,
    page_number: int,
    include_recovered_text: bool = False,
) -> dict[str, Any]:
    media_box = page.mediabox
    page_width = float(media_box.width)
    page_height = float(media_box.height)
    page_area = max(1.0, page_width * page_height)

    contents = page.get_contents()
    decoded_size = 0

    if contents is not None:
        decoded_size = len(contents.get_data())

    if decoded_size > MAX_DECODED_CONTENT_BYTES:
        return {
            "page_number": page_number,
            "page_size": [
                page_width,
                page_height,
            ],
            "decoded_content_bytes": decoded_size,
            "text_fragment_count": 0,
            "text_character_count": 0,
            "filled_rectangle_count": 0,
            "overlay_candidate_count": 0,
            "text_overlay_overlap_count": 0,
            "overlay_candidates": [],
            "text_overlay_overlaps": [],
            "pdf_recoverability": page_recoverability_payload(
                page_number=page_number,
                analysis_skipped=True,
                text_fragment_count=0,
            ),
            "warnings": [
                "Dekodierter Content-Stream überschreitet "
                "die Analysegrenze."
            ],
            "analysis_skipped": True,
        }

    operator_index = 0
    fill_color = ("gray", (0.0,))
    fill_alpha = 1.0
    graphics_stack: list[
        tuple[tuple[str, tuple[float, ...]], float]
    ] = []
    pending_rectangles: list[
        tuple[
            tuple[float, float, float, float],
            int,
        ]
    ] = []
    rectangles: list[dict[str, Any]] = []
    text_fragments: list[dict[str, Any]] = []
    warnings: list[str] = []
    alpha_map = _extgstate_alpha_map(page)

    def operand_before(op, args, cm, tm):
        nonlocal operator_index
        nonlocal fill_color
        nonlocal fill_alpha
        nonlocal pending_rectangles

        operator_index += 1

        if op == b"q":
            graphics_stack.append(
                (fill_color, fill_alpha)
            )
            return

        if op == b"Q":
            if graphics_stack:
                fill_color, fill_alpha = (
                    graphics_stack.pop()
                )
            pending_rectangles = []
            return

        if op == b"g" and args:
            fill_color = (
                "gray",
                (_number(args[0]),),
            )
            return

        if op == b"rg" and len(args) >= 3:
            fill_color = (
                "rgb",
                tuple(
                    _number(value)
                    for value in args[:3]
                ),
            )
            return

        if op == b"k" and len(args) >= 4:
            fill_color = (
                "cmyk",
                tuple(
                    _number(value)
                    for value in args[:4]
                ),
            )
            return

        if op == b"gs" and args:
            fill_alpha = alpha_map.get(
                str(args[0]),
                fill_alpha,
            )
            return

        if op == b"re" and len(args) >= 4:
            if len(pending_rectangles) >= MAX_RECTANGLES:
                return

            x, y, width, height = (
                _number(value)
                for value in args[:4]
            )
            pending_rectangles.append(
                (
                    _transform_rectangle(
                        x,
                        y,
                        width,
                        height,
                        cm,
                    ),
                    operator_index,
                )
            )
            return

        if op in _FILL_OPERATORS:
            color_class = _color_class(
                fill_color[0],
                fill_color[1],
            )

            for box, path_order in pending_rectangles:
                rectangle_area = _area(box)
                area_ratio = rectangle_area / page_area
                candidate = (
                    color_class is not None
                    and fill_alpha >= 0.85
                    and 0.0001 <= area_ratio <= 0.80
                )

                rectangles.append(
                    {
                        "bbox": [
                            round(value, 3)
                            for value in box
                        ],
                        "path_order": path_order,
                        "paint_order": operator_index,
                        "fill_color_class": color_class,
                        "fill_alpha": round(
                            fill_alpha,
                            4,
                        ),
                        "page_area_ratio": round(
                            area_ratio,
                            6,
                        ),
                        "overlay_candidate": candidate,
                    }
                )

            pending_rectangles = []
            return

        if op in _PATH_END_OPERATORS:
            pending_rectangles = []

    def visitor_text(
        text,
        cm,
        tm,
        font_dictionary,
        font_size,
    ):
        if len(text_fragments) >= MAX_TEXT_FRAGMENTS:
            return

        stripped = str(text).strip()

        if not stripped:
            return

        matrix = _matrix_multiply(tm, cm)
        box, effective_font_size = _text_fragment_bbox(
            matrix,
            font_size=float(font_size),
            characters=len(stripped),
        )

        font_name = None

        if font_dictionary is not None:
            try:
                font_name = str(
                    font_dictionary.get("/BaseFont")
                )
            except Exception:
                font_name = None

        text_fragments.append(
            {
                "bbox": [
                    round(value, 3)
                    for value in box
                ],
                "operator_order": operator_index,
                "characters": len(stripped),
                "font_size_estimate": round(
                    effective_font_size,
                    3,
                ),
                "font_name": font_name,
                "_text": stripped,
            }
        )

    try:
        page.extract_text(
            visitor_operand_before=operand_before,
            visitor_text=visitor_text,
        )
    except Exception as exc:
        warnings.append(
            f"pypdf-Visitoranalyse fehlgeschlagen: "
            f"{type(exc).__name__}: {exc}"
        )

    overlay_candidates = [
        rectangle
        for rectangle in rectangles
        if rectangle["overlay_candidate"]
    ]
    overlaps: list[dict[str, Any]] = []

    all_later_rectangle_overlaps: list[dict[str, Any]] = []
    confirmed_fragments_by_index: dict[int, dict[str, Any]] = {}
    possible_fragments_by_index: dict[int, dict[str, Any]] = {}
    confirmed_traces: list[dict[str, Any]] = []
    possible_traces: list[dict[str, Any]] = []

    for rectangle_index, rectangle in enumerate(
        rectangles,
        start=1,
    ):
        rectangle_box = tuple(
            float(value)
            for value in rectangle["bbox"]
        )

        for text_index, fragment in enumerate(
            text_fragments,
            start=1,
        ):
            if (
                rectangle["paint_order"]
                <= fragment["operator_order"]
            ):
                continue

            text_box = tuple(
                float(value)
                for value in fragment["bbox"]
            )
            text_area = max(1.0, _area(text_box))
            overlap_area = _intersection_area(
                text_box,
                rectangle_box,
            )
            overlap_ratio = overlap_area / text_area

            if (
                _center_inside(
                    text_box,
                    rectangle_box,
                )
                or overlap_ratio >= 0.35
            ):
                overlap = {
                    "rectangle_index": rectangle_index,
                    "text_fragment_index": text_index,
                    "overlap_ratio": round(
                        overlap_ratio,
                        4,
                    ),
                    "rectangle_painted_after_text": True,
                    "geometry_estimated": True,
                    "overlay_candidate": bool(
                        rectangle["overlay_candidate"]
                    ),
                    "fill_alpha": rectangle.get(
                        "fill_alpha",
                        1.0,
                    ),
                }
                all_later_rectangle_overlaps.append(overlap)
                trace = {
                    "page_number": page_number,
                    "fragment_id": text_index,
                    "overlay_id": rectangle_index,
                    "page_width": round(page_width, 3),
                    "page_height": round(page_height, 3),
                    "text_bbox": list(fragment["bbox"]),
                    "overlay_bbox": list(rectangle["bbox"]),
                    "overlap_ratio": round(
                        overlap_ratio,
                        4,
                    ),
                    "overlap_area": round(
                        overlap_area,
                        3,
                    ),
                    "reason_code": (
                        "text_operator_under_later_overlay"
                    ),
                    "confidence": (
                        "high"
                        if rectangle["overlay_candidate"]
                        else "medium"
                    ),
                }

                if rectangle["overlay_candidate"]:
                    confirmed_traces.append(trace)
                    overlaps.append(
                        {
                            key: value
                            for key, value in overlap.items()
                            if key
                            not in {
                                "overlay_candidate",
                                "fill_alpha",
                            }
                        }
                    )
                    confirmed_fragments_by_index.setdefault(
                        text_index,
                        {
                            "text": str(
                                fragment.get("_text", "")
                            ),
                            "character_count": int(
                                fragment.get("characters", 0)
                            ),
                            "confidence": "high",
                            "reason": (
                                "Textfragment überschneidet "
                                "späteres deckendes "
                                "Rechteck-Overlay."
                            ),
                        },
                    )
                else:
                    possible_traces.append(trace)
                    possible_fragments_by_index.setdefault(
                        text_index,
                        {
                            "text": str(
                                fragment.get("_text", "")
                            ),
                            "character_count": int(
                                fragment.get("characters", 0)
                            ),
                            "confidence": "medium",
                            "reason": (
                                "Textfragment überschneidet "
                                "ein späteres Rechteck, das "
                                "Phase 1 nicht als deckendes "
                                "Overlay bestätigt."
                            ),
                        },
                    )

    if confirmed_fragments_by_index:
        possible_fragments = []
        recoverability_traces = confirmed_traces
    else:
        possible_fragments = list(
            possible_fragments_by_index.values()
        )
        recoverability_traces = possible_traces

    if len(text_fragments) >= MAX_TEXT_FRAGMENTS:
        warnings.append(
            "Maximale Zahl an Textfragmenten erreicht."
        )

    if len(rectangles) >= MAX_RECTANGLES:
        warnings.append(
            "Maximale Zahl an Rechtecken erreicht."
        )

    recoverability = page_recoverability_payload(
        page_number=page_number,
        analysis_skipped=False,
        text_fragment_count=len(text_fragments),
        confirmed_fragments=list(
            confirmed_fragments_by_index.values()
        ),
        possible_fragments=possible_fragments,
        traces=recoverability_traces,
        include_raw_text=include_recovered_text,
    )

    for overlap in all_later_rectangle_overlaps:
        if not include_recovered_text:
            continue

        fragment_index = int(
            overlap.get("text_fragment_index", 0)
        )

        if 1 <= fragment_index <= len(text_fragments):
            overlap["text"] = str(
                text_fragments[fragment_index - 1].get(
                    "_text",
                    "",
                )
            )

    if include_recovered_text:
        recoverability["raw_overlap_debug"] = (
            all_later_rectangle_overlaps
        )

    return {
        "page_number": page_number,
        "page_size": [
            page_width,
            page_height,
        ],
        "decoded_content_bytes": decoded_size,
        "text_fragment_count": len(text_fragments),
        "text_character_count": sum(
            fragment["characters"]
            for fragment in text_fragments
        ),
        "filled_rectangle_count": len(rectangles),
        "overlay_candidate_count": len(
            overlay_candidates
        ),
        "text_overlay_overlap_count": len(overlaps),
        "overlay_candidates": overlay_candidates,
        "text_overlay_overlaps": overlaps,
        "pdf_recoverability": recoverability,
        "warnings": warnings,
        "analysis_skipped": False,
    }


def _direct_form_xobjects(
    page: pikepdf.Page,
) -> dict[str, Any]:
    forms: dict[str, Any] = {}

    try:
        xobjects = page.resources.get(
            "/XObject"
        )
    except Exception:
        return forms

    if xobjects is None:
        return forms

    for name, value in xobjects.items():
        try:
            subtype = str(
                value.get("/Subtype")
            )
        except Exception:
            continue

        if subtype == "/Form":
            forms[str(name)] = value

    return forms


def _pikepdf_page_inventory(
    page: pikepdf.Page,
    *,
    page_number: int,
) -> dict[str, Any]:
    warnings: list[str] = []
    operator_counts: Counter[str] = Counter()

    try:
        for _, operator in pikepdf.parse_content_stream(
            page
        ):
            operator_counts[str(operator)] += 1
    except Exception as exc:
        warnings.append(
            "pikepdf-Content-Stream konnte nicht "
            f"vollständig gelesen werden: "
            f"{type(exc).__name__}: {exc}"
        )

    annotation_subtypes: Counter[str] = Counter()

    try:
        annotations = page.obj.get("/Annots")

        if annotations is not None:
            for annotation in annotations:
                try:
                    subtype = annotation.get(
                        "/Subtype"
                    )
                    annotation_subtypes[
                        str(subtype or "unknown")
                    ] += 1
                except Exception:
                    annotation_subtypes[
                        "unreadable"
                    ] += 1
    except Exception as exc:
        warnings.append(
            f"Annotationen konnten nicht gelesen werden: "
            f"{type(exc).__name__}: {exc}"
        )

    image_count = 0
    direct_forms = _direct_form_xobjects(
        page
    )
    form_xobject_names = sorted(
        direct_forms
    )
    form_xobject_count = len(
        direct_forms
    )

    try:
        helper_count = len(
            page.form_xobjects()
        )

        if helper_count != form_xobject_count:
            warnings.append(
                "pikepdf.form_xobjects() und die direkte "
                "Ressourceninventur liefern unterschiedliche "
                f"Zählwerte: {helper_count} gegenüber "
                f"{form_xobject_count}."
            )
    except Exception as exc:
        warnings.append(
            f"pikepdf.form_xobjects() konnte nicht "
            f"ausgeführt werden: "
            f"{type(exc).__name__}: {exc}"
        )

    transparency_state_count = 0

    try:
        extgstate = page.resources.get(
            "/ExtGState"
        )

        if extgstate is not None:
            for state in extgstate.values():
                fill_alpha = state.get("/ca")
                stroke_alpha = state.get("/CA")

                if (
                    fill_alpha is not None
                    and float(fill_alpha) < 0.999
                ) or (
                    stroke_alpha is not None
                    and float(stroke_alpha) < 0.999
                ):
                    transparency_state_count += 1
    except Exception as exc:
        warnings.append(
            f"Transparenzzustände konnten nicht gelesen werden: "
            f"{type(exc).__name__}: {exc}"
        )

    return {
        "page_number": page_number,
        "content_operator_count": sum(
            operator_counts.values()
        ),
        "content_operator_counts": dict(
            sorted(operator_counts.items())
        ),
        "annotation_count": sum(
            annotation_subtypes.values()
        ),
        "annotation_subtypes": dict(
            sorted(annotation_subtypes.items())
        ),
        "image_xobject_count": image_count,
        "form_xobject_count": form_xobject_count,
        "form_xobject_names": form_xobject_names,
        "transparency_state_count": (
            transparency_state_count
        ),
        "warnings": warnings,
    }


def analyze_pdf_structure(
    path: Path,
    *,
    include_recovered_text: bool = False,
) -> dict[str, Any]:
    source = path.expanduser().resolve()

    if not source.is_file():
        raise FileNotFoundError(source)

    file_size = source.stat().st_size

    if file_size > MAX_PDF_FILE_BYTES:
        raise PdfStructureError(
            "PDF überschreitet die derzeitige "
            "Dateigrößengrenze."
        )

    if source.suffix.lower() != ".pdf":
        raise PdfStructureError(
            "Datei besitzt keine PDF-Endung."
        )

    reader = PdfReader(
        source,
        strict=False,
        root_object_recovery_limit=10_000,
    )

    try:
        if reader.is_encrypted:
            raise PdfStructureError(
                "Verschlüsselte PDF wird ohne Passwort "
                "nicht strukturell analysiert."
            )

        page_count = len(reader.pages)

        if page_count > MAX_PDF_PAGES:
            raise PdfStructureError(
                "PDF überschreitet die derzeitige "
                "Seitengrenze."
            )

        pypdf_pages = [
            _pypdf_page_inventory(
                page,
                page_number=index,
                include_recovered_text=include_recovered_text,
            )
            for index, page in enumerate(
                reader.pages,
                start=1,
            )
        ]
        pdf_header = reader.pdf_header
    finally:
        reader.close()

    pike_pages: list[dict[str, Any]] = []
    pike_warnings: list[str] = []

    with pikepdf.Pdf.open(
        source,
        attempt_recovery=False,
    ) as pdf:
        for index, page in enumerate(
            pdf.pages,
            start=1,
        ):
            pike_pages.append(
                _pikepdf_page_inventory(
                    page,
                    page_number=index,
                )
            )

        pike_warnings.extend(
            str(value)
            for value in pdf.get_warnings()
        )

    pike_by_page = {
        page["page_number"]: page
        for page in pike_pages
    }
    pages: list[dict[str, Any]] = []

    for page in pypdf_pages:
        pike = pike_by_page.get(
            page["page_number"],
            {},
        )
        pages.append(
            {
                **page,
                "structure": pike,
            }
        )

    return {
        "schema_version": 1,
        "source_name": source.name,
        "source_sha256": hashlib.sha256(
            source.read_bytes()
        ).hexdigest(),
        "file_size_bytes": file_size,
        "pdf_header": pdf_header,
        "page_count": page_count,
        "privacy": {
            "extracted_text_stored": False,
            "text_geometry_is_estimated": True,
            "recovered_text_stored": bool(
                include_recovered_text
            ),
        },
        "limits": {
            "max_file_bytes": MAX_PDF_FILE_BYTES,
            "max_pages": MAX_PDF_PAGES,
            "max_decoded_content_bytes_per_page": (
                MAX_DECODED_CONTENT_BYTES
            ),
        },
        "summary": {
            "text_fragments": sum(
                page["text_fragment_count"]
                for page in pages
            ),
            "overlay_candidates": sum(
                page["overlay_candidate_count"]
                for page in pages
            ),
            "text_overlay_overlaps": sum(
                page["text_overlay_overlap_count"]
                for page in pages
            ),
            "recoverable_text_fragments": sum(
                page.get(
                    "pdf_recoverability",
                    {},
                ).get(
                    "fragment_count",
                    0,
                )
                for page in pages
                if page.get(
                    "pdf_recoverability",
                    {},
                ).get("status")
                == "recoverable_text_confirmed"
            ),
            "possible_recoverable_text_fragments": sum(
                page.get(
                    "pdf_recoverability",
                    {},
                ).get(
                    "fragment_count",
                    0,
                )
                for page in pages
                if page.get(
                    "pdf_recoverability",
                    {},
                ).get("status")
                == "possible_recoverable_text"
            ),
            "annotations": sum(
                page.get(
                    "structure",
                    {},
                ).get(
                    "annotation_count",
                    0,
                )
                for page in pages
            ),
            "images": sum(
                page.get(
                    "structure",
                    {},
                ).get(
                    "image_xobject_count",
                    0,
                )
                for page in pages
            ),
            "form_xobjects": sum(
                page.get(
                    "structure",
                    {},
                ).get(
                    "form_xobject_count",
                    0,
                )
                for page in pages
            ),
            "transparency_states": sum(
                page.get(
                    "structure",
                    {},
                ).get(
                    "transparency_state_count",
                    0,
                )
                for page in pages
            ),
        },
        "pages": pages,
        "warnings": pike_warnings,
    }


def write_pdf_structure_json(
    result: dict[str, Any],
    target: Path,
) -> Path:
    output = target.expanduser().resolve()
    temporary = output.with_suffix(
        output.suffix + ".tmp"
    )
    output.parent.mkdir(
        parents=True,
        exist_ok=True,
    )

    try:
        temporary.write_text(
            json.dumps(
                result,
                ensure_ascii=False,
                indent=2,
                sort_keys=True,
            )
            + "\n",
            encoding="utf-8",
        )
        temporary.replace(output)
    finally:
        temporary.unlink(missing_ok=True)

    return output
