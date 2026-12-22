from __future__ import annotations

import hashlib
import json
import math
from collections import Counter
from pathlib import Path
from typing import Any, Mapping

import pikepdf
from pypdf import PdfReader

from forensic_suite.core.attachment_inventory import (
    build_attachment_inventory,
    empty_attachment_inventory,
)
from pypdf.generic import (
    ArrayObject,
    DecodedStreamObject,
    DictionaryObject,
    NameObject,
)

from forensic_suite.core.document_history import (
    document_history_payload,
)
from forensic_suite.core.pdf_recoverability import (
    page_recoverability_payload,
)


MAX_PDF_FILE_BYTES = 256 * 1024 * 1024
MAX_PDF_PAGES = 1000
MAX_DECODED_CONTENT_BYTES = 32 * 1024 * 1024
MAX_TEXT_FRAGMENTS = 20_000
MAX_RECTANGLES = 10_000
MAX_FORM_XOBJECT_DEPTH = 8
MAX_FORM_XOBJECT_INVOCATIONS = 256
FORM_TRAVERSAL_DEPTH_LIMIT = "form_xobject_depth_limit"
FORM_TRAVERSAL_CYCLE = "form_xobject_cycle"
FORM_TRAVERSAL_INVOCATION_LIMIT = "form_xobject_invocation_limit"
FORM_TRAVERSAL_CONTENT_BUDGET = "form_xobject_content_budget"
FORM_TRAVERSAL_UNREADABLE = "form_xobject_unreadable"
FORM_TRAVERSAL_REASON_CODES = (
    FORM_TRAVERSAL_CONTENT_BUDGET,
    FORM_TRAVERSAL_CYCLE,
    FORM_TRAVERSAL_DEPTH_LIMIT,
    FORM_TRAVERSAL_INVOCATION_LIMIT,
    FORM_TRAVERSAL_UNREADABLE,
)
_TEXT_SHOW_OPERATORS = frozenset({b"Tj", b"TJ", b"'", b'"'})
_IDENTITY_MATRIX = (1.0, 0.0, 0.0, 1.0, 0.0, 0.0)
MAX_CLIP_BOXES = 64
CLIP_UNRESOLVED_REASON = "overlay_clip_unresolved"
_PATH_CONSTRUCTION_OPERATORS = {
    b"m",
    b"l",
    b"c",
    b"v",
    b"y",
    b"h",
}
_TEXT_EXTRACTION_ORIENTATIONS = (0, 90, 180, 270)
PDF_STRUCTURE_SIGNAL_KEYS = (
    "clipping_path_count",
    "soft_mask_count",
    "image_mask_count",
    "nested_form_xobject_count",
    "optional_content_group_count",
    "incremental_update_count",
    "object_stream_count",
    "xref_anomaly_count",
    "xref_reconstructed_count",
)
PDF_HISTORY_FILE_MARKERS = (
    b"/EmbeddedFiles",
    b"/FileAttachment",
    b"/JavaScript",
    b"/OpenAction",
    b"/AA",
    b"/ModDate",
    b"/CreationDate",
)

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


def _expand_box(
    box: tuple[float, float, float, float],
    tolerance: float,
) -> tuple[float, float, float, float]:
    return (
        box[0] - tolerance,
        box[1] - tolerance,
        box[2] + tolerance,
        box[3] + tolerance,
    )


def _overlap_evidence(
    text_box: tuple[float, float, float, float],
    overlay_box: tuple[float, float, float, float],
    *,
    font_size: float,
    character_count: int,
) -> dict[str, Any]:
    text_area = max(1.0, _area(text_box))
    overlay_area = max(1.0, _area(overlay_box))
    intersection_area = _intersection_area(text_box, overlay_box)
    text_coverage = intersection_area / text_area
    overlay_coverage = intersection_area / overlay_area
    tolerance = min(2.5, max(0.5, font_size * 0.12))
    tolerant_area = _intersection_area(
        _expand_box(text_box, tolerance),
        overlay_box,
    )
    estimated_characters = min(
        max(0, character_count),
        max(0, character_count) * text_coverage,
    )
    overlay_thickness = min(
        max(0.0, overlay_box[2] - overlay_box[0]),
        max(0.0, overlay_box[3] - overlay_box[1]),
    )
    conventional = (
        intersection_area > 0.0
        and (
            _center_inside(text_box, overlay_box)
            or text_coverage >= 0.35
        )
    )
    partial = (
        intersection_area >= max(1.0, font_size * font_size * 0.40)
        and overlay_coverage >= 0.40
        and estimated_characters >= 0.75
        and overlay_thickness >= max(1.0, font_size * 0.45)
    )
    tolerance_only = (
        intersection_area == 0.0
        and tolerant_area >= max(1.0, font_size * tolerance * 0.50)
        and overlay_thickness >= max(1.0, font_size * 0.45)
    )

    return {
        "intersection_area": intersection_area,
        "text_coverage_ratio": text_coverage,
        "overlay_coverage_ratio": overlay_coverage,
        "estimated_covered_character_count": estimated_characters,
        "geometry_tolerance": tolerance,
        "conventional": conventional,
        "partial": partial,
        "tolerance_only": tolerance_only,
    }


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


MAX_IMAGE_OVERLAY_PIXELS = 4_000_000
IMAGE_DARK_LEVEL = 60
IMAGE_BRIGHT_LEVEL = 235
IMAGE_MIN_UNIFORM_FRACTION = 0.9


def _image_luma(image: Any) -> Any:
    """Decoded 8-bit luma of an image XObject, or None if unsupported."""

    import numpy as np

    width = int(image.get("/Width", 0) or 0)
    height = int(image.get("/Height", 0) or 0)

    if width <= 0 or height <= 0 or width * height > MAX_IMAGE_OVERLAY_PIXELS:
        return None

    if image.get("/ImageMask") or image.get("/SMask") is not None or image.get("/Mask") is not None:
        return None

    filters = _dereference(image.get("/Filter"))

    if filters is None:
        names = []
    elif isinstance(filters, (list, tuple)) or hasattr(filters, "__iter__") and not isinstance(filters, str):
        names = [str(item) for item in filters]
    else:
        names = [str(filters)]

    if names and names[-1] == "/DCTDecode":
        import cv2

        decoded = cv2.imdecode(np.frombuffer(image.get_data(), dtype=np.uint8), cv2.IMREAD_GRAYSCALE)
        return decoded

    if any(name in {"/JPXDecode", "/JBIG2Decode", "/CCITTFaxDecode"} for name in names):
        return None

    if int(image.get("/BitsPerComponent", 8) or 8) != 8:
        return None

    space = _dereference(image.get("/ColorSpace"))

    if isinstance(space, (list, tuple)) or (hasattr(space, "__getitem__") and not isinstance(space, str) and str(space).startswith("[")):
        try:
            family = str(space[0])
            components = int(_dereference(space[1]).get("/N", 0)) if family == "/ICCBased" else 0
        except Exception:
            return None
    else:
        family = str(space)
        components = {"/DeviceGray": 1, "/DeviceRGB": 3, "/DeviceCMYK": 4}.get(family, 0)

    if components not in {1, 3, 4}:
        return None

    data = np.frombuffer(image.get_data(), dtype=np.uint8)

    if data.size < width * height * components:
        return None

    pixels = data[: width * height * components].reshape(height, width, components).astype(np.float32)

    if components == 1:
        return pixels[:, :, 0].astype(np.uint8)

    if components == 3:
        luma = 0.299 * pixels[:, :, 0] + 0.587 * pixels[:, :, 1] + 0.114 * pixels[:, :, 2]
        return luma.astype(np.uint8)

    ink = pixels / 255.0
    rgb = (1.0 - np.minimum(1.0, ink[:, :, :3] + ink[:, :, 3:4])) * 255.0
    luma = 0.299 * rgb[:, :, 0] + 0.587 * rgb[:, :, 1] + 0.114 * rgb[:, :, 2]
    return luma.astype(np.uint8)


def _image_color_class(image: Any) -> str | None:
    """'black' or 'white' for an image that is one uniform dark or bright area."""

    try:
        luma = _image_luma(image)
    except Exception:
        return None

    if luma is None or luma.size == 0:
        return None

    if float((luma <= IMAGE_DARK_LEVEL).mean()) >= IMAGE_MIN_UNIFORM_FRACTION:
        return "black"

    if float((luma >= IMAGE_BRIGHT_LEVEL).mean()) >= IMAGE_MIN_UNIFORM_FRACTION:
        return "white"

    return None


def _extgstate_alpha_map(page: Any) -> dict[str, float]:
    try:
        resources = _dereference(
            page.get("/Resources")
        )
    except Exception:
        return {}

    return _alpha_map_from_resources(resources)


def _alpha_map_from_resources(resources: Any) -> dict[str, float]:
    mapping: dict[str, float] = {}

    if not resources or not _dict_like(resources):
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


def _non_negative_count(value: Any) -> int:
    try:
        number = int(value)
    except (TypeError, ValueError, OverflowError):
        return 0

    return max(0, number)


def _dict_like(value: Any) -> bool:
    return hasattr(value, "get") and hasattr(value, "items")


def _recoverability_structure_context(
    counts: Mapping[str, Any],
) -> dict[str, Any]:
    signals = []

    for key in PDF_STRUCTURE_SIGNAL_KEYS:
        count = _non_negative_count(counts.get(key))

        if count <= 0:
            continue

        signals.append(
            {
                "id": key.removesuffix("_count"),
                "count": count,
                "status": "review",
                "reason_code": key.removesuffix("_count"),
            }
        )

    return {
        "signals": signals,
    }


def _form_traversal_signals(
    traversal: Any,
) -> list[dict[str, Any]]:
    if not isinstance(traversal, Mapping):
        return []

    reasons = traversal.get("incomplete_reasons")

    if not isinstance(reasons, Mapping):
        return []

    signals = []

    for reason in FORM_TRAVERSAL_REASON_CODES:
        count = _non_negative_count(reasons.get(reason))

        if count <= 0:
            continue

        signals.append(
            {
                "id": reason,
                "count": count,
                "status": "review",
                "reason_code": reason,
            }
        )

    return signals


def _finite_matrix(value: Any) -> tuple[float, ...] | None:
    if value is None:
        return _IDENTITY_MATRIX

    try:
        items = [
            float(_number(_dereference(item)))
            for item in _dereference(value)
        ]
    except Exception:
        return None

    if len(items) != 6 or not all(
        math.isfinite(item)
        for item in items
    ):
        return None

    return tuple(items)


def _finite_box(value: Any) -> tuple[float, float, float, float] | None:
    try:
        items = [
            float(_number(_dereference(item)))
            for item in _dereference(value)
        ]
    except Exception:
        return None

    if len(items) != 4 or not all(
        math.isfinite(item)
        for item in items
    ):
        return None

    return (
        min(items[0], items[2]),
        min(items[1], items[3]),
        max(items[0], items[2]),
        max(items[1], items[3]),
    )


def _clip_box(
    box: tuple[float, float, float, float],
    clip: tuple[float, float, float, float] | None,
) -> tuple[float, float, float, float] | None:
    if clip is None:
        return box

    clipped = (
        max(box[0], clip[0]),
        max(box[1], clip[1]),
        min(box[2], clip[2]),
        min(box[3], clip[3]),
    )

    if clipped[2] <= clipped[0] or clipped[3] <= clipped[1]:
        return None

    return clipped


def _xobject_identity(value: Any) -> tuple[Any, ...]:
    reference = getattr(value, "indirect_reference", None)

    if reference is not None:
        try:
            return (
                "ref",
                int(reference.idnum),
                int(reference.generation),
            )
        except Exception:
            pass

    return ("object", id(_dereference(value)))


def _masked_xobject_resources(resources: Any) -> DictionaryObject:
    """Return resources whose XObjects pypdf must not recurse into.

    The structure analyzer traverses Form XObjects itself so that the
    composed matrix, clipping box, inherited state and paint order stay
    under bounded control. pypdf only sees inert image placeholders.
    """

    masked = DictionaryObject()

    if _dict_like(resources):
        for key, value in resources.items():
            masked[NameObject(str(key))] = value

    xobjects = None

    if _dict_like(resources):
        try:
            xobjects = _dereference(resources.get("/XObject"))
        except Exception:
            xobjects = None

    if _dict_like(xobjects):
        placeholders = DictionaryObject()

        for name in xobjects.keys():
            placeholders[NameObject(str(name))] = DictionaryObject(
                {
                    NameObject("/Subtype"): NameObject("/Image"),
                }
            )

        masked[NameObject("/XObject")] = placeholders

    if not masked:
        # pypdf skips streams without resources entirely; a neutral entry
        # keeps operator visiting active for drawing-only forms.
        masked[NameObject("/ProcSet")] = ArrayObject(
            [NameObject("/PDF")]
        )

    return masked


def _has_form_xobject(resources: Any) -> bool:
    if not _dict_like(resources):
        return False

    try:
        xobjects = _dereference(resources.get("/XObject"))
    except Exception:
        return False

    if not _dict_like(xobjects):
        return False

    for value in xobjects.values():
        try:
            if str(_dereference(value).get("/Subtype")) == "/Form":
                return True
        except Exception:
            continue

    return False


def _axis_aligned(matrix: tuple[float, ...] | list[float]) -> bool:
    return abs(float(matrix[1])) < 1e-9 and abs(float(matrix[2])) < 1e-9


def _rectangle_from_points(
    points: list[tuple[float, float]],
) -> tuple[float, float, float, float] | None:
    """Return the box of an axis-aligned rectangular polygon, else None."""

    corners = list(points)

    if len(corners) == 5 and corners[0] == corners[-1]:
        corners = corners[:-1]

    if len(corners) != 4:
        return None

    for index, (x1, y1) in enumerate(corners):
        x2, y2 = corners[(index + 1) % 4]
        if (abs(x1 - x2) < 1e-6) == (abs(y1 - y2) < 1e-6):
            # Each edge must change exactly one coordinate.
            return None

    xs = sorted({round(x, 6) for x, _ in corners})
    ys = sorted({round(y, 6) for _, y in corners})

    if len(xs) != 2 or len(ys) != 2:
        return None

    return (xs[0], ys[0], xs[1], ys[1])


def _boxes_overlap(boxes: list[tuple[float, float, float, float]]) -> bool:
    for index, first in enumerate(boxes):
        for second in boxes[index + 1:]:
            if _intersection_area(first, second) > 0.0:
                return True

    return False


def _intersect_clip(
    current: tuple[tuple[float, float, float, float], ...] | None,
    path_boxes: list[tuple[float, float, float, float]],
) -> tuple[tuple[float, float, float, float], ...] | None:
    """Intersect a union-of-boxes clip with the union of new path boxes.

    Returns None when the result would exceed the bounded representation.
    """

    if current is None:
        result = list(path_boxes)
    else:
        result = []

        for first in current:
            for second in path_boxes:
                clipped = _clip_box(first, second)

                if clipped is not None:
                    result.append(clipped)

    if len(result) > MAX_CLIP_BOXES:
        return None

    return tuple(result)


def _pypdf_page_inventory(
    page: Any,
    *,
    page_number: int,
    include_recovered_text: bool = False,
    collect_text_layer: bool = False,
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
    # Clip state: (union of page-space boxes or None for "no clip",
    # unresolved flag for clips that cannot be represented exactly).
    clip_boxes: tuple[tuple[float, float, float, float], ...] | None = None
    clip_unresolved = False
    graphics_stack: list[tuple[Any, ...]] = []
    pending_rectangles: list[
        tuple[
            tuple[float, float, float, float],
            int,
        ]
    ] = []
    pending_path_exact = True
    # Subpaths built from m/l: page-space points, construction order and
    # whether they contain a curve (curved subpaths are never rectangles).
    pending_subpaths: list[dict[str, Any]] = []
    pending_clip_rule: bytes | None = None
    clipping = {
        "clip_operations": 0,
        "unresolved_clip_operations": 0,
    }
    rectangles: list[dict[str, Any]] = []
    text_fragments: list[dict[str, Any]] = []
    warnings: list[str] = []

    try:
        page_resources = _dereference(
            page.get_inherited("/Resources", None)
        )
    except Exception:
        page_resources = None

    # One frame per content stream: the page itself is depth 0, every
    # Form XObject invocation pushes a frame with its composed matrix.
    frames: list[dict[str, Any]] = [
        {
            "depth": 0,
            "base": _IDENTITY_MATRIX,
            "clip": None,
            "resources": page_resources,
            "alpha_map": _extgstate_alpha_map(page),
            "stack_floor": 0,
            "identity": None,
        }
    ]
    traversal_reasons: Counter[str] = Counter()
    traversal = {
        "invocations": 0,
        "max_depth": 0,
        "content_bytes": 0,
    }

    def effective_matrix(
        local: list[float] | tuple[float, ...],
    ) -> tuple[float, float, float, float, float, float]:
        return _matrix_multiply(local, frames[-1]["base"])

    def reset_path() -> None:
        nonlocal pending_rectangles
        nonlocal pending_path_exact
        nonlocal pending_subpaths
        nonlocal pending_clip_rule

        pending_rectangles = []
        pending_path_exact = True
        pending_subpaths = []
        pending_clip_rule = None

    def apply_pending_clip() -> None:
        nonlocal clip_boxes
        nonlocal clip_unresolved

        if pending_clip_rule is None:
            return

        clipping["clip_operations"] += 1
        path_boxes = [box for box, _ in pending_rectangles]
        exact = pending_path_exact

        for subpath in pending_subpaths:
            polygon_box = (
                _rectangle_from_points(subpath["points"])
                if not subpath["curved"]
                else None
            )

            if polygon_box is None:
                exact = False
                break

            path_boxes.append(polygon_box)

        exact = (
            exact
            and bool(path_boxes)
            and not (
                pending_clip_rule == b"W*"
                and _boxes_overlap(path_boxes)
            )
        )

        if not exact:
            clip_unresolved = True
            clipping["unresolved_clip_operations"] += 1
            return

        intersected = _intersect_clip(clip_boxes, path_boxes)

        if intersected is None:
            clip_unresolved = True
            clipping["unresolved_clip_operations"] += 1
            return

        clip_boxes = intersected

    # pypdf reports a stale text matrix for text that continues a line in a
    # new text object; the text position is therefore tracked here and the
    # start of each flushed run is taken from the show operator itself.
    text_state = {
        "tm": list(_IDENTITY_MATRIX),
        "lm": list(_IDENTITY_MATRIX),
        "leading": 0.0,
        "pending": [],
        "in_show": False,
    }

    def track_text(op: bytes, args: Any, cm: Any) -> None:
        def move(tx: float, ty: float) -> None:
            text_state["lm"] = list(_matrix_multiply((1.0, 0.0, 0.0, 1.0, tx, ty), text_state["lm"]))
            text_state["tm"] = list(text_state["lm"])

        try:
            if op == b"BT":
                text_state["tm"] = list(_IDENTITY_MATRIX)
                text_state["lm"] = list(_IDENTITY_MATRIX)
            elif op in {b"Td", b"TD"} and len(args) >= 2:
                if op == b"TD":
                    text_state["leading"] = -_number(args[1])
                move(_number(args[0]), _number(args[1]))
            elif op == b"Tm" and len(args) >= 6:
                text_state["lm"] = [_number(value) for value in args[:6]]
                text_state["tm"] = list(text_state["lm"])
            elif op == b"TL" and args:
                text_state["leading"] = _number(args[0])
            elif op in {b"T*", b"'", b'"'}:
                move(0.0, -text_state["leading"])

            if op in _TEXT_SHOW_OPERATORS:
                text_state["pending"].append((list(text_state["tm"]), list(cm)))
                del text_state["pending"][:-64]
                text_state["in_show"] = True
        except Exception:
            text_state["pending"].clear()

    def text_start(tm: Any, cm: Any) -> tuple[Any, Any]:
        pending = text_state["pending"]

        if not pending:
            return tm, cm

        start = pending[0]

        if text_state["in_show"]:
            # Flushed while a new show operator is being processed: the
            # remaining run starts at that operator.
            del pending[:-1]
        else:
            pending.clear()

        return start

    def operand_before(op, args, cm, tm):
        nonlocal operator_index
        nonlocal fill_color
        nonlocal fill_alpha
        nonlocal pending_rectangles
        nonlocal pending_path_exact
        nonlocal pending_subpaths
        nonlocal pending_clip_rule
        nonlocal clip_boxes
        nonlocal clip_unresolved

        operator_index += 1
        frame = frames[-1]
        track_text(op, args, cm)

        if op == b"q":
            graphics_stack.append(
                (fill_color, fill_alpha, clip_boxes, clip_unresolved)
            )
            return

        if op == b"Q":
            if len(graphics_stack) > frame["stack_floor"]:
                (
                    fill_color,
                    fill_alpha,
                    clip_boxes,
                    clip_unresolved,
                ) = graphics_stack.pop()
            reset_path()
            return

        if op in {b"W", b"W*"}:
            pending_clip_rule = op
            return

        if op == b"m" and len(args) >= 2:
            if len(pending_subpaths) >= MAX_CLIP_BOXES:
                pending_path_exact = False
                return

            pending_subpaths.append(
                {
                    "points": [
                        _transform_point(
                            _number(args[0]),
                            _number(args[1]),
                            effective_matrix(cm),
                        )
                    ],
                    "order": operator_index,
                    "curved": False,
                }
            )
            return

        if op == b"l" and len(args) >= 2:
            if not pending_subpaths:
                pending_path_exact = False
                return

            if len(pending_subpaths[-1]["points"]) > 8:
                pending_subpaths[-1]["curved"] = True
                pending_path_exact = False
                return

            pending_subpaths[-1]["points"].append(
                _transform_point(
                    _number(args[0]),
                    _number(args[1]),
                    effective_matrix(cm),
                )
            )
            return

        if op == b"h":
            return

        if op in _PATH_CONSTRUCTION_OPERATORS:
            # Curves (c, v, y) cannot be represented as boxes.
            if pending_subpaths:
                pending_subpaths[-1]["curved"] = True
            pending_path_exact = False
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
            fill_alpha = frame["alpha_map"].get(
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
            matrix = effective_matrix(cm)

            if not _axis_aligned(matrix):
                # A rotated rectangle is only approximated by its bounding
                # box; that is fine for paint but not for an exact clip.
                pending_path_exact = False

            pending_rectangles.append(
                (
                    _transform_rectangle(
                        x,
                        y,
                        width,
                        height,
                        matrix,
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

            # Opaque boxes drawn as closed four-corner polygons
            # (m l l l h f) are painted exactly like "re f".
            polygon_rectangles = [
                (polygon_box, subpath["order"])
                for subpath in pending_subpaths
                if not subpath["curved"]
                for polygon_box in [
                    _rectangle_from_points(subpath["points"])
                ]
                if polygon_box is not None
            ]

            for raw_box, path_order in [
                *pending_rectangles,
                *polygon_rectangles,
            ]:
                box = _clip_box(raw_box, frame["clip"])

                if box is None:
                    continue

                if clip_unresolved:
                    pieces = [box]
                elif clip_boxes is None:
                    pieces = [box]
                else:
                    pieces = [
                        piece
                        for piece in (
                            _clip_box(box, clip)
                            for clip in clip_boxes
                        )
                        if piece is not None
                    ]

                for piece in pieces:
                    record_rectangle(
                        piece,
                        path_order,
                        color_class,
                        clipped=piece != box,
                    )

            apply_pending_clip()
            reset_path()
            return

        if op in _PATH_END_OPERATORS:
            apply_pending_clip()
            reset_path()

    def record_rectangle(
        box: tuple[float, float, float, float],
        path_order: int,
        color_class: str | None,
        *,
        clipped: bool,
        source: str = "path",
    ) -> None:
        frame = frames[-1]

        rectangle_area = _area(box)
        area_ratio = rectangle_area / page_area
        candidate = (
            color_class is not None
            and fill_alpha >= 0.85
            and 0.0001 <= area_ratio <= 0.80
            and not clip_unresolved
        )

        rectangle = {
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

        if frame["depth"]:
            rectangle["form_depth"] = frame["depth"]

        if source == "image":
            rectangle["source"] = "image"

        if clip_unresolved:
            rectangle["clip_state"] = "unresolved"
        elif clipped:
            rectangle["clip_state"] = "clipped"

        rectangles.append(rectangle)

    def operand_after(op, args, cm, tm):
        if op in _TEXT_SHOW_OPERATORS:
            text_state["in_show"] = False

        if op == b"Do" and args:
            invoke_form(args[0], cm)

    def visitor_text(
        text,
        cm,
        tm,
        font_dictionary,
        font_size,
    ):
        tm, cm = text_start(tm, cm)

        if len(text_fragments) >= MAX_TEXT_FRAGMENTS:
            return

        stripped = str(text).strip()

        if not stripped:
            return

        matrix = _matrix_multiply(
            _matrix_multiply(tm, cm),
            frames[-1]["base"],
        )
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

        fragment = {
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

        if frames[-1]["depth"]:
            fragment["form_depth"] = frames[-1]["depth"]

        text_fragments.append(fragment)

    image_classes: dict[Any, str | None] = {}

    def record_image(reference: Any, image: Any, local_cm: Any) -> None:
        if len(rectangles) >= MAX_RECTANGLES:
            return

        identity = _xobject_identity(reference)

        if identity not in image_classes:
            image_classes[identity] = _image_color_class(image)

        color_class = image_classes[identity]

        if color_class is None:
            return

        box = _clip_box(
            _transform_rectangle(0.0, 0.0, 1.0, 1.0, effective_matrix(local_cm)),
            frames[-1]["clip"],
        )

        if box is None:
            return

        if clip_unresolved or clip_boxes is None:
            pieces = [box]
        else:
            pieces = [
                piece
                for piece in (_clip_box(box, clip) for clip in clip_boxes)
                if piece is not None
            ]

        for piece in pieces:
            record_rectangle(
                piece,
                operator_index,
                color_class,
                clipped=piece != box,
                source="image",
            )

    def invoke_form(name: Any, local_cm: Any) -> None:
        nonlocal fill_color
        nonlocal fill_alpha
        nonlocal pending_rectangles
        nonlocal pending_path_exact
        nonlocal pending_subpaths
        nonlocal pending_clip_rule
        nonlocal clip_boxes
        nonlocal clip_unresolved

        frame = frames[-1]
        resources = frame["resources"]

        try:
            xobjects = _dereference(resources.get("/XObject"))
            reference = xobjects.get(str(name))
            form = _dereference(reference)
        except Exception:
            return

        if form is not None and _xobject_subtype(form) == "/Image":
            record_image(reference, form, local_cm)
            return

        if form is None or _xobject_subtype(form) != "/Form":
            return

        identity = _xobject_identity(reference)
        depth = frame["depth"] + 1

        if any(
            item["identity"] == identity
            for item in frames
        ):
            traversal_reasons[FORM_TRAVERSAL_CYCLE] += 1
            return

        if depth > MAX_FORM_XOBJECT_DEPTH:
            traversal_reasons[FORM_TRAVERSAL_DEPTH_LIMIT] += 1
            return

        if traversal["invocations"] >= MAX_FORM_XOBJECT_INVOCATIONS:
            traversal_reasons[FORM_TRAVERSAL_INVOCATION_LIMIT] += 1
            return

        form_matrix = _finite_matrix(form.get("/Matrix"))
        form_bbox = _finite_box(form.get("/BBox"))

        if form_matrix is None or form_bbox is None:
            traversal_reasons[FORM_TRAVERSAL_UNREADABLE] += 1
            return

        try:
            data = form.get_data()
        except Exception:
            traversal_reasons[FORM_TRAVERSAL_UNREADABLE] += 1
            return

        if (
            decoded_size
            + traversal["content_bytes"]
            + len(data)
            > MAX_DECODED_CONTENT_BYTES
        ):
            traversal_reasons[FORM_TRAVERSAL_CONTENT_BUDGET] += 1
            return

        traversal["invocations"] += 1
        traversal["content_bytes"] += len(data)
        traversal["max_depth"] = max(traversal["max_depth"], depth)

        base = _matrix_multiply(
            form_matrix,
            effective_matrix(local_cm),
        )
        bbox_in_page = _transform_rectangle(
            form_bbox[0],
            form_bbox[1],
            form_bbox[2] - form_bbox[0],
            form_bbox[3] - form_bbox[1],
            base,
        )
        clip = (
            bbox_in_page
            if frame["clip"] is None
            else _clip_box(bbox_in_page, frame["clip"])
        )

        try:
            own_resources = _dereference(form.get("/Resources"))
        except Exception:
            own_resources = None

        # PDF 1.1 forms without /Resources inherit those of the caller.
        form_resources = (
            own_resources
            if _dict_like(own_resources)
            else resources
        )

        proxy = DecodedStreamObject()
        proxy.set_data(data)

        for key, value in form.items():
            if str(key) in {
                "/Filter",
                "/DecodeParms",
                "/Length",
                "/Resources",
            }:
                continue

            proxy[NameObject(str(key))] = value

        proxy[NameObject("/Resources")] = _masked_xobject_resources(
            form_resources
        )

        saved_state = (fill_color, fill_alpha, clip_boxes, clip_unresolved)
        saved_pending = (
            pending_rectangles,
            pending_path_exact,
            pending_subpaths,
            pending_clip_rule,
        )
        pending_rectangles = []
        pending_path_exact = True
        pending_subpaths = []
        pending_clip_rule = None
        frames.append(
            {
                "depth": depth,
                "base": base,
                "clip": clip if clip is not None else (0.0, 0.0, 0.0, 0.0),
                "resources": form_resources,
                "alpha_map": (
                    _alpha_map_from_resources(own_resources)
                    if _dict_like(own_resources)
                    else frame["alpha_map"]
                ),
                "stack_floor": len(graphics_stack),
                "identity": identity,
            }
        )

        try:
            page.extract_xform_text(
                proxy,
                _TEXT_EXTRACTION_ORIENTATIONS,
                200.0,
                visitor_operand_before=operand_before,
                visitor_operand_after=operand_after,
                visitor_text=visitor_text,
            )
        except Exception:
            traversal_reasons[FORM_TRAVERSAL_UNREADABLE] += 1
        finally:
            del graphics_stack[frames[-1]["stack_floor"]:]
            frames.pop()
            fill_color, fill_alpha, clip_boxes, clip_unresolved = saved_state
            (
                pending_rectangles,
                pending_path_exact,
                pending_subpaths,
                pending_clip_rule,
            ) = saved_pending

    mask_page_xobjects = _has_form_xobject(page_resources)
    original_resources = page.get("/Resources")

    try:
        if mask_page_xobjects:
            page[NameObject("/Resources")] = _masked_xobject_resources(
                page_resources
            )

        page.extract_text(
            visitor_operand_before=operand_before,
            visitor_operand_after=operand_after,
            visitor_text=visitor_text,
        )
    except Exception as exc:
        warnings.append(
            f"pypdf-Visitoranalyse fehlgeschlagen: "
            f"{type(exc).__name__}: {exc}"
        )
    finally:
        if mask_page_xobjects:
            if original_resources is None:
                del page["/Resources"]
            else:
                page[NameObject("/Resources")] = original_resources

    traversal_incomplete = sorted(traversal_reasons)

    if traversal_incomplete:
        warnings.append(
            "Form-XObject-Traversierung unvollständig: "
            + ", ".join(traversal_incomplete)
            + "."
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
            evidence = _overlap_evidence(
                text_box,
                rectangle_box,
                font_size=max(
                    1.0,
                    float(fragment.get("font_size_estimate", 1.0)),
                ),
                character_count=int(fragment.get("characters", 0)),
            )
            overlap_area = float(evidence["intersection_area"])
            overlap_ratio = float(evidence["text_coverage_ratio"])

            if (
                evidence["conventional"]
                or evidence["partial"]
                or evidence["tolerance_only"]
            ):
                partial_reason = (
                    CLIP_UNRESOLVED_REASON
                    if rectangle.get("clip_state") == "unresolved"
                    else "imperfect_bbox_alignment_partial_overlap"
                    if evidence["tolerance_only"]
                    else "small_partial_text_overlay"
                    if evidence["partial"] and not evidence["conventional"]
                    else "text_operator_under_later_overlay"
                )
                overlap = {
                    "rectangle_index": rectangle_index,
                    "text_fragment_index": text_index,
                    "overlap_ratio": round(
                        overlap_ratio,
                        4,
                    ),
                    "rectangle_painted_after_text": True,
                    "geometry_estimated": True,
                    "text_coverage_ratio": round(
                        float(evidence["text_coverage_ratio"]), 4
                    ),
                    "overlay_coverage_ratio": round(
                        float(evidence["overlay_coverage_ratio"]), 4
                    ),
                    "intersection_area": round(overlap_area, 3),
                    "estimated_covered_character_count": round(
                        float(evidence["estimated_covered_character_count"]),
                        3,
                    ),
                    "geometry_tolerance_used": round(
                        float(evidence["geometry_tolerance"]), 3
                    ),
                    "partial_overlap_reason_code": partial_reason,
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
                    "text_coverage_ratio": round(overlap_ratio, 4),
                    "overlay_coverage_ratio": round(
                        float(evidence["overlay_coverage_ratio"]), 4
                    ),
                    "estimated_covered_character_count": round(
                        float(evidence["estimated_covered_character_count"]),
                        3,
                    ),
                    "geometry_tolerance_used": round(
                        float(evidence["geometry_tolerance"]), 3
                    ),
                    "partial_overlap_reason_code": partial_reason,
                    "reason_code": partial_reason,
                    "text_form_depth": int(
                        fragment.get("form_depth", 0)
                    ),
                    "overlay_form_depth": int(
                        rectangle.get("form_depth", 0)
                    ),
                    "confidence": (
                        "high"
                        if rectangle["overlay_candidate"]
                        and not evidence["tolerance_only"]
                        else "medium"
                    ),
                }

                if (
                    rectangle["overlay_candidate"]
                    and not evidence["tolerance_only"]
                ):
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
        traversal_incomplete_reasons=traversal_incomplete,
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

    text_layer = None

    if collect_text_layer:
        covered_indices = set(confirmed_fragments_by_index) | set(
            possible_fragments_by_index
        )
        text_layer = {
            "fragments": [
                {
                    "bbox": tuple(
                        float(value)
                        for value in fragment["bbox"]
                    ),
                    "order": int(fragment["operator_order"]),
                    "characters": int(fragment["characters"]),
                    "text": str(fragment.get("_text", "")),
                    "covered": index in covered_indices,
                }
                for index, fragment in enumerate(
                    text_fragments,
                    start=1,
                )
            ],
            "overlays": [],
            "overlay_kinds": [],
        }

        for rectangle in overlay_candidates:
            kind = _text_layer_overlay_kind(rectangle, text_fragments)

            if kind is None:
                continue

            text_layer["overlays"].append(
                tuple(float(value) for value in rectangle["bbox"])
            )
            text_layer["overlay_kinds"].append(kind)

    inventory = {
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
        "clipping": {
            "clip_operations": int(clipping["clip_operations"]),
            "unresolved_clip_operations": int(
                clipping["unresolved_clip_operations"]
            ),
            "clipped_rectangle_count": sum(
                rectangle.get("clip_state") == "clipped"
                for rectangle in rectangles
            ),
            "unresolved_clip_rectangle_count": sum(
                rectangle.get("clip_state") == "unresolved"
                for rectangle in rectangles
            ),
        },
        "form_traversal": {
            "invocation_count": int(traversal["invocations"]),
            "max_depth": int(traversal["max_depth"]),
            "incomplete": bool(traversal_incomplete),
            "incomplete_reasons": {
                reason: int(traversal_reasons[reason])
                for reason in traversal_incomplete
            },
        },
        "analysis_skipped": False,
    }

    if text_layer is not None:
        # Private, raw text: only for in-memory cross-document matching.
        inventory["_text_layer"] = text_layer

    return inventory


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


def _resource_dictionary(value: Any) -> Any:
    try:
        resources = value.get("/Resources")
    except Exception:
        return {}

    if not hasattr(resources, "get"):
        return {}

    return resources


def _xobject_dictionary(
    resources: Any,
) -> Any:
    try:
        xobjects = resources.get("/XObject")
    except Exception:
        return {}

    if not hasattr(xobjects, "items"):
        return {}

    return xobjects


def _text_layer_overlay_kind(
    rectangle: dict[str, Any],
    text_fragments: list[dict[str, Any]],
) -> str | None:
    """Overlay kind for cross-document matching, or None.

    Black boxes always count. A white box only counts as a redaction when
    no text is painted on top of it later; otherwise it is a background.
    """

    color = rectangle.get("fill_color_class")

    if color not in {"black", "white"}:
        return None

    bbox = tuple(float(value) for value in rectangle["bbox"])

    if color == "white":
        paint_order = int(rectangle.get("paint_order", 0))

        for fragment in text_fragments:
            if int(fragment["operator_order"]) <= paint_order:
                continue

            fragment_box = tuple(float(value) for value in fragment["bbox"])

            if _intersection_area(fragment_box, bbox) >= 0.5 * max(1e-6, _area(fragment_box)):
                return None

    if rectangle.get("source") == "image":
        return "image"

    return color


def _xobject_subtype(value: Any) -> str:
    try:
        return str(value.get("/Subtype"))
    except Exception:
        return ""


def _form_has_nested_form(
    form: Any,
    *,
    depth: int = 0,
) -> bool:
    if depth > 8:
        return False

    resources = _resource_dictionary(form)

    for nested in _xobject_dictionary(resources).values():
        if _xobject_subtype(nested) != "/Form":
            continue

        return True

    return False


def _nested_form_xobject_count(
    forms: Mapping[str, Any],
) -> int:
    count = 0

    for form in forms.values():
        if _form_has_nested_form(form):
            count += 1

    return count


def _image_xobject_counts(
    page: pikepdf.Page,
) -> tuple[int, int]:
    image_count = 0
    image_mask_count = 0

    for value in _xobject_dictionary(page.resources).values():
        if _xobject_subtype(value) != "/Image":
            continue

        image_count += 1

        try:
            image_mask = bool(value.get("/ImageMask", False))
        except Exception:
            image_mask = False

        if image_mask:
            image_mask_count += 1

    return image_count, image_mask_count


def _extgstate_signal_counts(
    page: pikepdf.Page,
) -> tuple[int, int]:
    transparency_state_count = 0
    soft_mask_count = 0

    try:
        extgstate = page.resources.get(
            "/ExtGState"
        )
    except Exception:
        return transparency_state_count, soft_mask_count

    if extgstate is None:
        return transparency_state_count, soft_mask_count

    for state in extgstate.values():
        try:
            fill_alpha = state.get("/ca")
            stroke_alpha = state.get("/CA")
            soft_mask = state.get("/SMask")

            if (
                fill_alpha is not None
                and float(fill_alpha) < 0.999
            ) or (
                stroke_alpha is not None
                and float(stroke_alpha) < 0.999
            ):
                transparency_state_count += 1

            if soft_mask is not None and str(soft_mask) != "/None":
                soft_mask_count += 1
        except Exception:
            continue

    return transparency_state_count, soft_mask_count


def _optional_content_resource_count(
    page: pikepdf.Page,
) -> int:
    try:
        properties = page.resources.get("/Properties")
    except Exception:
        return 0

    if not hasattr(properties, "items"):
        return 0

    count = 0

    for value in properties.values():
        try:
            if str(value.get("/Type")) in {
                "/OCG",
                "/OCMD",
            }:
                count += 1
        except Exception:
            continue

    return count


def _action_counts(value: Any) -> tuple[int, int]:
    if value is None:
        return 0, 0

    if (
        not isinstance(value, (str, bytes, bytearray))
        and isinstance(value, (list, tuple))
    ) or (
        not isinstance(value, (str, bytes, bytearray))
        and
        hasattr(value, "__iter__") and not _dict_like(value)
    ):
        action_count = 0
        javascript_count = 0

        try:
            iterator = iter(value)
        except TypeError:
            return 0, 0

        for item in iterator:
            nested_actions, nested_javascript = _action_counts(
                item
            )
            action_count += nested_actions
            javascript_count += nested_javascript

        return action_count, javascript_count

    if not _dict_like(value):
        return 0, 0

    action_count = 1
    javascript_count = 0

    try:
        if str(value.get("/S")) == "/JavaScript":
            javascript_count = 1
    except Exception:
        javascript_count = 0

    try:
        next_action = value.get("/Next")
    except Exception:
        next_action = None

    nested_actions, nested_javascript = _action_counts(
        next_action
    )
    return (
        action_count + nested_actions,
        javascript_count + nested_javascript,
    )


def _additional_action_counts(value: Any) -> tuple[int, int]:
    if not _dict_like(value):
        return 0, 0

    action_count = 0
    javascript_count = 0

    try:
        items = list(value.items())
    except Exception:
        return 0, 0

    for _name, action in items:
        nested_actions, nested_javascript = _action_counts(
            action
        )
        action_count += nested_actions
        javascript_count += nested_javascript

    return action_count, javascript_count


def _name_tree_leaf_count(value: Any) -> int:
    if not _dict_like(value):
        return 0

    count = 0

    try:
        names = value.get("/Names")
    except Exception:
        names = None

    if names is not None:
        try:
            count += len(names) // 2
        except Exception:
            count += 0

    try:
        kids = value.get("/Kids")
    except Exception:
        kids = None

    if kids is not None:
        try:
            for kid in kids:
                count += _name_tree_leaf_count(kid)
        except Exception:
            return count

    return count


def _document_name_tree_count(
    root: Any,
    name: str,
) -> int:
    try:
        names = root.get("/Names")
    except Exception:
        return 0

    if not _dict_like(names):
        return 0

    try:
        tree = names.get(name)
    except Exception:
        return 0

    return _name_tree_leaf_count(tree)


def _path_free_warning(message: str, source: Path) -> str:
    text = message.replace(str(source), source.name)
    return text.replace(str(source.parent), "")[:300]


def _file_structure_signals(
    data: bytes,
    *,
    pike_warning_count: int = 0,
    object_stream_count: int = 0,
    optional_content_group_count: int = 0,
    xref_reconstructed: bool = False,
) -> dict[str, int]:
    eof_count = data.count(b"%%EOF")
    startxref_count = data.count(b"startxref")
    anomaly_count = int(eof_count == 0 or startxref_count == 0)

    if eof_count and startxref_count and eof_count != startxref_count:
        anomaly_count += 1

    anomaly_count += max(0, int(pike_warning_count))
    anomaly_count += int(bool(xref_reconstructed))

    return {
        "incremental_update_count": max(0, eof_count - 1),
        "multiple_eof_marker_count": max(0, eof_count - 1),
        "previous_xref_pointer_count": data.count(b"/Prev"),
        "object_stream_count": max(0, int(object_stream_count)),
        "xref_anomaly_count": anomaly_count,
        "xref_reconstructed_count": int(bool(xref_reconstructed)),
        "optional_content_group_count": max(
            0,
            int(optional_content_group_count),
        ),
    }


def _pdf_document_object_signals(
    pdf: pikepdf.Pdf,
) -> dict[str, int]:
    object_stream_count = 0
    optional_content_group_count = 0
    embedded_file_object_count = 0

    try:
        for obj in pdf.objects:
            try:
                if str(obj.get("/Type")) == "/ObjStm":
                    object_stream_count += 1
                if str(obj.get("/Type")) == "/EmbeddedFile":
                    embedded_file_object_count += 1
            except Exception:
                continue
    except Exception:
        object_stream_count = 0

    try:
        root = pdf.Root
        oc_properties = root.get("/OCProperties")
        ocgs = (
            oc_properties.get("/OCGs")
            if hasattr(oc_properties, "get")
            else None
        )

        if ocgs is not None:
            optional_content_group_count = len(ocgs)
    except Exception:
        optional_content_group_count = 0

    return {
        "object_stream_count": object_stream_count,
        "optional_content_group_count": optional_content_group_count,
        "embedded_file_object_count": embedded_file_object_count,
    }


def _parse_pdf_date_tuple(value: Any) -> tuple[int, ...] | None:
    text = str(value or "")

    if text.startswith("D:"):
        text = text[2:]

    digits = "".join(character for character in text if character.isdigit())

    if len(digits) < 4:
        return None

    fields = [
        digits[0:4],
        digits[4:6] or "01",
        digits[6:8] or "01",
        digits[8:10] or "00",
        digits[10:12] or "00",
        digits[12:14] or "00",
    ]

    try:
        return tuple(int(field) for field in fields)
    except ValueError:
        return None


def _metadata_history_counts(reader: PdfReader) -> dict[str, int]:
    try:
        metadata = reader.metadata
    except Exception:
        metadata = None

    if not metadata:
        return {
            "metadata_revision_marker_count": 0,
            "timestamp_inconsistency_count": 0,
        }

    try:
        creation = _parse_pdf_date_tuple(
            metadata.get("/CreationDate")
        )
        modification = _parse_pdf_date_tuple(
            metadata.get("/ModDate")
        )
    except Exception:
        creation = None
        modification = None

    marker_count = int(
        bool(
            creation is not None
            and modification is not None
            and modification != creation
        )
    )

    return {
        "metadata_revision_marker_count": marker_count,
        "timestamp_inconsistency_count": int(
            bool(
                creation is not None
                and modification is not None
                and modification < creation
            )
        ),
    }


def _pdf_catalog_history_counts(
    root: Any,
) -> dict[str, int]:
    embedded_name_count = _document_name_tree_count(
        root,
        "/EmbeddedFiles",
    )
    javascript_name_count = _document_name_tree_count(
        root,
        "/JavaScript",
    )
    document_action_count = 0
    document_javascript_action_count = javascript_name_count

    try:
        open_action = root.get("/OpenAction")
    except Exception:
        open_action = None

    open_action_count, open_javascript_count = _action_counts(
        open_action
    )
    document_action_count += open_action_count
    document_javascript_action_count += open_javascript_count

    try:
        additional_actions = root.get("/AA")
    except Exception:
        additional_actions = None

    aa_count, aa_javascript_count = _additional_action_counts(
        additional_actions
    )
    document_action_count += aa_count
    document_javascript_action_count += aa_javascript_count

    return {
        "embedded_name_count": embedded_name_count,
        "document_action_count": document_action_count,
        "document_javascript_action_count": (
            document_javascript_action_count
        ),
    }


def _pdf_document_history_signals(
    *,
    catalog_history_counts: Mapping[str, int],
    file_signals: Mapping[str, int],
    document_object_signals: Mapping[str, int],
    page_structures: list[Mapping[str, Any]],
    metadata_counts: Mapping[str, int],
    attachment_inventory: Mapping[str, Any] | None = None,
) -> dict[str, int]:
    file_attachment_count = sum(
        _non_negative_count(
            page.get("file_attachment_annotation_count")
        )
        for page in page_structures
    )
    page_action_count = sum(
        _non_negative_count(page.get("page_action_count"))
        for page in page_structures
    )
    page_javascript_action_count = sum(
        _non_negative_count(
            page.get("page_javascript_action_count")
        )
        for page in page_structures
    )

    return {
        "incremental_revision_count": _non_negative_count(
            file_signals.get("incremental_update_count")
        ),
        "multiple_eof_marker_count": _non_negative_count(
            file_signals.get("multiple_eof_marker_count")
        ),
        "previous_xref_pointer_count": _non_negative_count(
            file_signals.get("previous_xref_pointer_count")
        ),
        "object_stream_count": _non_negative_count(
            file_signals.get("object_stream_count")
        ),
        "unused_object_count": 0,
        "embedded_file_count": max(
            _non_negative_count(
                catalog_history_counts.get("embedded_name_count")
            ),
            _non_negative_count(
                document_object_signals.get(
                    "embedded_file_object_count"
                )
            ),
        ),
        "file_attachment_count": file_attachment_count,
        "embedded_document_attachment_count": _non_negative_count(
            (attachment_inventory or {}).get("embedded_document_count")
        ),
        "external_file_reference_count": _non_negative_count(
            (attachment_inventory or {}).get("external_reference_count")
        ),
        "document_action_count": _non_negative_count(
            catalog_history_counts.get("document_action_count")
        ),
        "document_javascript_action_count": (
            _non_negative_count(
                catalog_history_counts.get(
                    "document_javascript_action_count"
                )
            )
        ),
        "page_action_count": page_action_count,
        "page_javascript_action_count": (
            page_javascript_action_count
        ),
        "metadata_revision_marker_count": _non_negative_count(
            metadata_counts.get("metadata_revision_marker_count")
        ),
        "timestamp_inconsistency_count": _non_negative_count(
            metadata_counts.get("timestamp_inconsistency_count")
        ),
    }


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
    file_attachment_annotation_count = 0
    page_action_count = 0
    page_javascript_action_count = 0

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
                    if str(subtype) == "/FileAttachment":
                        file_attachment_annotation_count += 1

                    action_count, javascript_count = _action_counts(
                        annotation.get("/A")
                    )
                    page_action_count += action_count
                    page_javascript_action_count += (
                        javascript_count
                    )
                    (
                        additional_action_count,
                        additional_javascript_count,
                    ) = _additional_action_counts(
                        annotation.get("/AA")
                    )
                    page_action_count += additional_action_count
                    page_javascript_action_count += (
                        additional_javascript_count
                    )
                except Exception:
                    annotation_subtypes[
                        "unreadable"
                    ] += 1
    except Exception as exc:
        warnings.append(
            f"Annotationen konnten nicht gelesen werden: "
            f"{type(exc).__name__}: {exc}"
        )

    try:
        (
            page_additional_action_count,
            page_additional_javascript_count,
        ) = _additional_action_counts(page.obj.get("/AA"))
        page_action_count += page_additional_action_count
        page_javascript_action_count += (
            page_additional_javascript_count
        )
    except Exception as exc:
        warnings.append(
            f"Page-Actions konnten nicht gelesen werden: "
            f"{type(exc).__name__}: {exc}"
        )

    image_count, image_mask_count = _image_xobject_counts(page)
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

    try:
        transparency_state_count, soft_mask_count = (
            _extgstate_signal_counts(page)
        )
    except Exception as exc:
        transparency_state_count = 0
        soft_mask_count = 0
        warnings.append(
            f"Transparenzzustände konnten nicht gelesen werden: "
            f"{type(exc).__name__}: {exc}"
        )
    clipping_path_count = (
        operator_counts.get("W", 0)
        + operator_counts.get("W*", 0)
    )
    optional_content_marked_content_count = (
        operator_counts.get("BDC", 0)
        + operator_counts.get("DP", 0)
    )
    optional_content_group_count = (
        _optional_content_resource_count(page)
    )
    nested_form_xobject_count = _nested_form_xobject_count(
        direct_forms
    )

    return {
        "page_number": page_number,
        "content_operator_count": sum(
            operator_counts.values()
        ),
        "annotation_count": sum(
            annotation_subtypes.values()
        ),
        "annotation_subtypes": dict(
            sorted(annotation_subtypes.items())
        ),
        "file_attachment_annotation_count": (
            file_attachment_annotation_count
        ),
        "page_action_count": page_action_count,
        "page_javascript_action_count": (
            page_javascript_action_count
        ),
        "image_xobject_count": image_count,
        "image_mask_count": image_mask_count,
        "form_xobject_count": form_xobject_count,
        "form_xobject_names": form_xobject_names,
        "nested_form_xobject_count": (
            nested_form_xobject_count
        ),
        "transparency_state_count": (
            transparency_state_count
        ),
        "soft_mask_count": soft_mask_count,
        "clipping_path_count": clipping_path_count,
        "optional_content_group_count": (
            optional_content_group_count
        ),
        "optional_content_marked_content_count": (
            optional_content_marked_content_count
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
    source_bytes = source.read_bytes()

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
        metadata_history_counts = _metadata_history_counts(
            reader
        )
    finally:
        reader.close()

    pike_pages: list[dict[str, Any]] = []
    pike_warnings: list[str] = []
    document_object_signals = {
        "object_stream_count": 0,
        "optional_content_group_count": 0,
        "embedded_file_object_count": 0,
    }
    catalog_history_counts = {
        "embedded_name_count": 0,
        "document_action_count": 0,
        "document_javascript_action_count": 0,
    }
    attachment_inventory = empty_attachment_inventory()

    xref_reconstructed = False

    try:
        pike_pdf = pikepdf.Pdf.open(
            source,
            attempt_recovery=False,
        )
    except pikepdf.PdfError:
        # pypdf already read the file in non-strict mode. A damaged but
        # reconstructible cross-reference table must not turn the whole
        # structure analysis into an error; it is reported as an anomaly.
        try:
            pike_pdf = pikepdf.Pdf.open(
                source,
                attempt_recovery=True,
            )
        except pikepdf.PdfError as exc:
            raise PdfStructureError(
                "PDF-Querverweisstruktur ist beschädigt und "
                "nicht rekonstruierbar."
            ) from exc

        xref_reconstructed = True

    with pike_pdf as pdf:
        document_object_signals = _pdf_document_object_signals(
            pdf
        )
        catalog_history_counts = _pdf_catalog_history_counts(
            pdf.Root
        )
        try:
            attachment_inventory = build_attachment_inventory(pdf)
        except Exception:
            pike_warnings.append(
                "Anhang-Inventar konnte nicht vollständig erstellt werden."
            )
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
            _path_free_warning(str(value), source)
            for value in pdf.get_warnings()
        )

    if xref_reconstructed:
        pike_warnings.insert(
            0,
            "Querverweistabelle beschädigt; Struktur wurde "
            "rekonstruiert.",
        )

    pike_by_page = {
        page["page_number"]: page
        for page in pike_pages
    }
    file_signals = _file_structure_signals(
        source_bytes,
        pike_warning_count=len(pike_warnings) - int(xref_reconstructed),
        xref_reconstructed=xref_reconstructed,
        object_stream_count=document_object_signals.get(
            "object_stream_count",
            0,
        ),
        optional_content_group_count=document_object_signals.get(
            "optional_content_group_count",
            0,
        ),
    )
    document_history_counts = _pdf_document_history_signals(
        catalog_history_counts=catalog_history_counts,
        file_signals=file_signals,
        document_object_signals=document_object_signals,
        page_structures=pike_pages,
        metadata_counts=metadata_history_counts,
        attachment_inventory=attachment_inventory,
    )
    pages: list[dict[str, Any]] = []

    for page in pypdf_pages:
        pike = pike_by_page.get(
            page["page_number"],
            {},
        )
        page_structure = {
            **pike,
            **file_signals,
        }
        merged_page = {
            **page,
            "structure": page_structure,
        }
        recoverability = merged_page.get("pdf_recoverability")

        if isinstance(recoverability, dict):
            structure_context = _recoverability_structure_context(
                {
                    **page_structure,
                    **file_signals,
                }
            )
            structure_context["signals"].extend(
                _form_traversal_signals(
                    merged_page.get("form_traversal")
                )
            )
            recoverability["structure_context"] = structure_context

        pages.append(merged_page)

    return {
        "schema_version": 1,
        "source_name": source.name,
        "source_sha256": hashlib.sha256(
            source_bytes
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
            "clipping_paths": sum(
                page.get(
                    "structure",
                    {},
                ).get(
                    "clipping_path_count",
                    0,
                )
                for page in pages
            ),
            "soft_masks": sum(
                page.get(
                    "structure",
                    {},
                ).get(
                    "soft_mask_count",
                    0,
                )
                for page in pages
            ),
            "image_masks": sum(
                page.get(
                    "structure",
                    {},
                ).get(
                    "image_mask_count",
                    0,
                )
                for page in pages
            ),
            "nested_form_xobjects": sum(
                page.get(
                    "structure",
                    {},
                ).get(
                    "nested_form_xobject_count",
                    0,
                )
                for page in pages
            ),
            "optional_content_groups": (
                file_signals.get(
                    "optional_content_group_count",
                    0,
                )
                + sum(
                    page.get(
                        "structure",
                        {},
                    ).get(
                        "optional_content_group_count",
                        0,
                    )
                    for page in pages
                )
            ),
            "optional_content_marks": sum(
                page.get(
                    "structure",
                    {},
                ).get(
                    "optional_content_marked_content_count",
                    0,
                )
                for page in pages
            ),
            "incremental_updates": file_signals.get(
                "incremental_update_count",
                0,
            ),
            "object_streams": file_signals.get(
                "object_stream_count",
                0,
            ),
            "xref_anomalies": file_signals.get(
                "xref_anomaly_count",
                0,
            ),
            "embedded_files": document_history_counts.get(
                "embedded_file_count",
                0,
            ),
            "file_attachments": document_history_counts.get(
                "file_attachment_count",
                0,
            ),
            "document_actions": document_history_counts.get(
                "document_action_count",
                0,
            ),
            "document_javascript_actions": (
                document_history_counts.get(
                    "document_javascript_action_count",
                    0,
                )
            ),
            "page_actions": document_history_counts.get(
                "page_action_count",
                0,
            ),
            "page_javascript_actions": document_history_counts.get(
                "page_javascript_action_count",
                0,
            ),
            "previous_xref_pointers": document_history_counts.get(
                "previous_xref_pointer_count",
                0,
            ),
            "metadata_revision_markers": (
                document_history_counts.get(
                    "metadata_revision_marker_count",
                    0,
                )
            ),
            "timestamp_inconsistencies": (
                document_history_counts.get(
                    "timestamp_inconsistency_count",
                    0,
                )
            ),
        },
        "document_history": document_history_payload(
            document_history_counts
        ),
        "attachment_inventory": attachment_inventory,
        "pages": pages,
        "warnings": pike_warnings,
    }



MAX_TEXT_LAYER_IMAGE_DIGESTS = 64
MIN_TEXT_LAYER_IMAGE_BYTES = 512
_XMP_IDENTIFIER_NAMES = ("DocumentID", "OriginalDocumentID")


def _identifier_text(value: Any) -> str | None:
    value = _dereference(value)

    if value is None:
        return None

    if isinstance(value, bytes):
        text = value.hex()
    else:
        try:
            original = getattr(value, "original_bytes", None)
            text = (
                original.hex()
                if isinstance(original, bytes)
                else str(value)
            )
        except Exception:
            return None

    text = text.strip()

    if not text or len(text) > 512:
        return None

    return text


def _origin_identifiers(reader: PdfReader) -> dict[str, Any]:
    identifiers: dict[str, Any] = {
        "trailer_id": None,
        "xmp_ids": [],
        "producer": None,
    }

    try:
        trailer_id = _dereference(reader.trailer.get("/ID"))

        if trailer_id is not None and len(trailer_id) >= 1:
            identifiers["trailer_id"] = _identifier_text(trailer_id[0])
    except Exception:
        pass

    try:
        xmp = reader.xmp_metadata
        raw = xmp.stream.get_data() if xmp is not None else b""
    except Exception:
        raw = b""

    if raw:
        import re

        text = raw[:1_000_000].decode("utf-8", errors="ignore")
        found: list[str] = []

        for name in _XMP_IDENTIFIER_NAMES:
            pattern = (
                r"(?:xmpMM:)?" + name + r"\s*=\s*[\"']([^\"']{1,256})[\"']"
                r"|<(?:xmpMM:)?" + name + r">\s*([^<]{1,256}?)\s*<"
            )

            for match in re.finditer(pattern, text):
                value = (match.group(1) or match.group(2) or "").strip()

                if value and value not in found:
                    found.append(value)

        identifiers["xmp_ids"] = found[:8]

    try:
        metadata = reader.metadata or {}
        producer = "|".join(
            str(metadata.get(key) or "")[:256]
            for key in ("/Producer", "/Creator")
        )
        identifiers["producer"] = producer if producer.strip("|") else None
    except Exception:
        pass

    return identifiers


def _image_stream_digests(reader: PdfReader) -> list[str]:
    digests: list[str] = []

    for page in reader.pages:
        try:
            resources = _dereference(
                page.get_inherited("/Resources", None)
            )
            xobjects = _dereference(_xobject_dictionary(resources))
        except Exception:
            continue

        if not xobjects:
            continue

        for key in list(xobjects.keys())[:256]:
            try:
                xobject = _dereference(xobjects[key])

                if _xobject_subtype(xobject) != "/Image":
                    continue

                data = getattr(xobject, "_data", None)

                if not isinstance(data, (bytes, bytearray)):
                    data = xobject.get_data()
            except Exception:
                continue

            if len(data) < MIN_TEXT_LAYER_IMAGE_BYTES:
                continue

            digest = hashlib.sha256(bytes(data)).hexdigest()

            if digest not in digests:
                digests.append(digest)

            if len(digests) >= MAX_TEXT_LAYER_IMAGE_DIGESTS:
                return digests

    return digests


def extract_pdf_text_layers(path: Path) -> dict[str, Any]:
    """Return page text fragments, black overlay boxes and origin identifiers.

    The result contains raw text and raw identifiers. It is meant only for
    in-memory comparison between documents and must never be serialized,
    logged or attached to a presentation payload.
    """

    source = path.expanduser().resolve()

    if not source.is_file():
        raise FileNotFoundError(source)

    if source.stat().st_size > MAX_PDF_FILE_BYTES:
        raise PdfStructureError(
            "PDF überschreitet die derzeitige Dateigrößengrenze."
        )

    if source.suffix.lower() != ".pdf":
        raise PdfStructureError("Datei besitzt keine PDF-Endung.")

    source_sha256 = hashlib.sha256(source.read_bytes()).hexdigest()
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
                "PDF überschreitet die derzeitige Seitengrenze."
            )

        pages = []

        for index, page in enumerate(reader.pages, start=1):
            inventory = _pypdf_page_inventory(
                page,
                page_number=index,
                collect_text_layer=True,
            )
            layer = inventory.get("_text_layer") or {
                "fragments": [],
                "overlays": [],
                "overlay_kinds": [],
            }
            pages.append(
                {
                    "page_number": index,
                    "page_size": tuple(
                        float(value)
                        for value in inventory["page_size"]
                    ),
                    "analysis_skipped": bool(
                        inventory.get("analysis_skipped")
                    ),
                    "fragments": layer["fragments"],
                    "overlays": layer["overlays"],
                    "overlay_kinds": layer.get("overlay_kinds", []),
                }
            )

        identifiers = _origin_identifiers(reader)
        image_digests = _image_stream_digests(reader)
    finally:
        reader.close()

    return {
        "source_sha256": source_sha256,
        "page_count": page_count,
        "pages": pages,
        "identifiers": identifiers,
        "image_digests": image_digests,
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
