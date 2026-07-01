from __future__ import annotations

import math
from typing import Any, Mapping

from forensic_suite.core.document_results import (
    EvidenceLevel,
    Finding,
    FindingSeverity,
)


MAX_SAMPLE_ITEMS = 5
MAX_ABSOLUTE_GEOMETRY_VALUE = 1_000_000_000.0


def _non_negative_int(value: Any) -> int:
    try:
        number = int(value)
    except (TypeError, ValueError, OverflowError):
        return 0

    return max(0, number)


def _finite_number(value: Any) -> float | None:
    try:
        number = float(value)
    except (TypeError, ValueError, OverflowError):
        return None

    if (
        not math.isfinite(number)
        or abs(number) > MAX_ABSOLUTE_GEOMETRY_VALUE
    ):
        return None

    return round(number, 3)


def _page_size(value: Any) -> list[float] | None:
    if not isinstance(value, list) or len(value) != 2:
        return None

    size = [
        _finite_number(item)
        for item in value
    ]

    if any(item is None or item <= 0 for item in size):
        return None

    return [
        float(item)
        for item in size
    ]


def _warning_count(value: Any) -> int:
    if not isinstance(value, list):
        return 0

    return len(value)


def _limited_boxes(
    values: Any,
    *,
    limit: int = MAX_SAMPLE_ITEMS,
) -> list[dict[str, Any]]:
    if not isinstance(values, list):
        return []

    boxes: list[dict[str, Any]] = []

    for item in values[:limit]:
        if not isinstance(item, Mapping):
            continue

        box = item.get("bbox")

        if not isinstance(box, list) or len(box) != 4:
            continue

        sanitized_box = [
            _finite_number(value)
            for value in box
        ]

        if any(value is None for value in sanitized_box):
            continue

        sanitized: dict[str, Any] = {
            "bbox": sanitized_box,
        }

        page_area_ratio = _finite_number(
            item.get("page_area_ratio")
        )
        fill_alpha = _finite_number(
            item.get("fill_alpha")
        )
        fill_color_class = item.get("fill_color_class")

        if page_area_ratio is not None:
            sanitized["page_area_ratio"] = page_area_ratio

        if fill_alpha is not None:
            sanitized["fill_alpha"] = fill_alpha

        if fill_color_class in {"black", "white"}:
            sanitized["fill_color_class"] = fill_color_class

        boxes.append(sanitized)

    return boxes


def _limited_overlaps(
    values: Any,
    *,
    limit: int = MAX_SAMPLE_ITEMS,
) -> list[dict[str, Any]]:
    if not isinstance(values, list):
        return []

    overlaps: list[dict[str, Any]] = []

    for item in values[:limit]:
        if not isinstance(item, Mapping):
            continue

        sanitized = {
            "rectangle_painted_after_text": bool(
                item.get("rectangle_painted_after_text")
            ),
            "geometry_estimated": bool(
                item.get("geometry_estimated")
            ),
        }
        overlap_ratio = _finite_number(
            item.get("overlap_ratio")
        )

        if overlap_ratio is not None:
            sanitized["overlap_ratio"] = overlap_ratio

        overlaps.append(sanitized)

    return overlaps


def sanitized_pdf_page_structure(
    page_structure: Mapping[str, Any] | None,
) -> dict[str, Any] | None:
    if not isinstance(page_structure, Mapping):
        return None

    structure = page_structure.get("structure", {})

    if not isinstance(structure, Mapping):
        structure = {}

    return {
        "schema": "pdf_structure_page_v1",
        "page_number": _non_negative_int(
            page_structure.get("page_number")
        ),
        "page_size": _page_size(
            page_structure.get("page_size")
        ),
        "analysis_skipped": bool(
            page_structure.get("analysis_skipped")
        ),
        "decoded_content_bytes": _non_negative_int(
            page_structure.get("decoded_content_bytes")
        ),
        "text_fragment_count": _non_negative_int(
            page_structure.get("text_fragment_count")
        ),
        "text_character_count": _non_negative_int(
            page_structure.get("text_character_count")
        ),
        "filled_rectangle_count": _non_negative_int(
            page_structure.get("filled_rectangle_count")
        ),
        "overlay_candidate_count": _non_negative_int(
            page_structure.get("overlay_candidate_count")
        ),
        "text_overlay_overlap_count": _non_negative_int(
            page_structure.get("text_overlay_overlap_count")
        ),
        "annotation_count": _non_negative_int(
            structure.get("annotation_count")
        ),
        "image_xobject_count": _non_negative_int(
            structure.get("image_xobject_count")
        ),
        "form_xobject_count": _non_negative_int(
            structure.get("form_xobject_count")
        ),
        "transparency_state_count": _non_negative_int(
            structure.get("transparency_state_count")
        ),
        "warning_count": (
            _warning_count(page_structure.get("warnings"))
            + _warning_count(structure.get("warnings"))
        ),
        "overlay_candidates_sample": _limited_boxes(
            page_structure.get("overlay_candidates")
        ),
        "text_overlay_overlaps_sample": _limited_overlaps(
            page_structure.get("text_overlay_overlaps")
        ),
    }


def pdf_structure_pages_by_number(
    structure_result: Mapping[str, Any] | None,
) -> dict[int, Mapping[str, Any]]:
    if not isinstance(structure_result, Mapping):
        return {}

    pages = structure_result.get("pages")

    if not isinstance(pages, list):
        return {}

    by_number: dict[int, Mapping[str, Any]] = {}

    for page in pages:
        if not isinstance(page, Mapping):
            continue

        page_number = _non_negative_int(
            page.get("page_number")
        )

        if page_number < 1:
            continue

        by_number.setdefault(page_number, page)

    return by_number


def sanitized_pdf_document_inventory(
    structure_result: Mapping[str, Any] | None,
) -> dict[str, Any] | None:
    if not isinstance(structure_result, Mapping):
        return None

    privacy = structure_result.get("privacy")
    summary = structure_result.get("summary")

    if not isinstance(privacy, Mapping):
        privacy = {}

    if not isinstance(summary, Mapping):
        summary = {}

    return {
        "schema_version": _non_negative_int(
            structure_result.get("schema_version")
        ),
        "page_count": _non_negative_int(
            structure_result.get("page_count")
        ),
        "privacy": {
            "extracted_text_stored": bool(
                privacy.get("extracted_text_stored")
            ),
            "text_geometry_is_estimated": bool(
                privacy.get("text_geometry_is_estimated")
            ),
        },
        "summary": {
            "text_fragments": _non_negative_int(
                summary.get("text_fragments")
            ),
            "overlay_candidates": _non_negative_int(
                summary.get("overlay_candidates")
            ),
            "text_overlay_overlaps": _non_negative_int(
                summary.get("text_overlay_overlaps")
            ),
            "annotations": _non_negative_int(
                summary.get("annotations")
            ),
            "images": _non_negative_int(
                summary.get("images")
            ),
            "form_xobjects": _non_negative_int(
                summary.get("form_xobjects")
            ),
            "transparency_states": _non_negative_int(
                summary.get("transparency_states")
            ),
        },
        "warning_count": _warning_count(
            structure_result.get("warnings")
        ),
    }


def pdf_structure_findings(
    summary: Mapping[str, Any] | None,
    *,
    error_type: str | None,
) -> tuple[Finding, ...]:
    if error_type:
        return (
            Finding(
                code="pdf_structure_analysis_unavailable",
                title="PDF-Strukturinventur nicht verfügbar",
                message=(
                    "Die PDF-Strukturinventur konnte für diese "
                    "Seite nicht abgeschlossen werden."
                ),
                severity=FindingSeverity.INFO,
                evidence=EvidenceLevel.CONFIRMED,
                source="pdf_structure",
                metadata={
                    "error_type": error_type,
                },
            ),
        )

    if not summary:
        return ()

    findings: list[Finding] = [
        Finding(
            code="pdf_structure_inventory",
            title="PDF-Strukturinventur vorhanden",
            message=(
                "Für diese PDF-Seite liegen datensparsame "
                "Strukturzählwerte vor."
            ),
            severity=FindingSeverity.INFO,
            evidence=EvidenceLevel.CONFIRMED,
            source="pdf_structure",
            metadata={
                "text_fragment_count": summary[
                    "text_fragment_count"
                ],
                "filled_rectangle_count": summary[
                    "filled_rectangle_count"
                ],
                "annotation_count": summary[
                    "annotation_count"
                ],
                "image_xobject_count": summary[
                    "image_xobject_count"
                ],
                "form_xobject_count": summary[
                    "form_xobject_count"
                ],
                "transparency_state_count": summary[
                    "transparency_state_count"
                ],
            },
        )
    ]

    if summary["text_overlay_overlap_count"]:
        findings.append(
            Finding(
                code="pdf_text_overlay_candidates",
                title="PDF-Text-/Overlay-Kandidaten",
                message=(
                    "Die PDF-Strukturinventur hat technische "
                    "Text-/Overlay-Überschneidungskandidaten "
                    "erkannt."
                ),
                severity=FindingSeverity.LOW,
                evidence=EvidenceLevel.POSSIBLE,
                source="pdf_structure",
                metadata={
                    "text_overlay_overlap_count": summary[
                        "text_overlay_overlap_count"
                    ],
                    "geometry_estimated": True,
                    "sample": summary[
                        "text_overlay_overlaps_sample"
                    ],
                },
            )
        )

    if summary["overlay_candidate_count"]:
        findings.append(
            Finding(
                code="pdf_overlay_candidates",
                title="PDF-Overlay-Kandidaten",
                message=(
                    "Die PDF-Strukturinventur hat technische "
                    "Überlagerungskandidaten erkannt."
                ),
                severity=FindingSeverity.LOW,
                evidence=EvidenceLevel.POSSIBLE,
                source="pdf_structure",
                metadata={
                    "overlay_candidate_count": summary[
                        "overlay_candidate_count"
                    ],
                    "sample": summary[
                        "overlay_candidates_sample"
                    ],
                },
            )
        )

    if summary["annotation_count"]:
        findings.append(
            Finding(
                code="pdf_annotations_present",
                title="PDF-Annotationen vorhanden",
                message=(
                    "Die PDF-Strukturinventur hat Annotationen "
                    "gezählt."
                ),
                severity=FindingSeverity.LOW,
                evidence=EvidenceLevel.POSSIBLE,
                source="pdf_structure",
                metadata={
                    "annotation_count": summary[
                        "annotation_count"
                    ],
                },
            )
        )

    if summary["transparency_state_count"]:
        findings.append(
            Finding(
                code="pdf_transparency_present",
                title="PDF-Transparenzzustände vorhanden",
                message=(
                    "Die PDF-Strukturinventur hat "
                    "Transparenzzustände gezählt."
                ),
                severity=FindingSeverity.LOW,
                evidence=EvidenceLevel.POSSIBLE,
                source="pdf_structure",
                metadata={
                    "transparency_state_count": summary[
                        "transparency_state_count"
                    ],
                },
            )
        )

    if summary["form_xobject_count"]:
        findings.append(
            Finding(
                code="pdf_form_xobjects_present",
                title="PDF-Form-XObjects vorhanden",
                message=(
                    "Die PDF-Strukturinventur hat Form-XObjects "
                    "gezählt."
                ),
                severity=FindingSeverity.LOW,
                evidence=EvidenceLevel.POSSIBLE,
                source="pdf_structure",
                metadata={
                    "form_xobject_count": summary[
                        "form_xobject_count"
                    ],
                },
            )
        )

    return tuple(findings)
