from __future__ import annotations

from dataclasses import dataclass
import math
from typing import Any, Mapping, Sequence

from forensic_suite.core.document_results import (
    CrossPageFinding,
    EvidenceLevel,
    Finding,
    FindingSeverity,
    PageAnalysisResult,
)
from forensic_suite.core.pdf_recoverability import (
    RECOVERY_CONFIRMED,
    RECOVERY_POSSIBLE,
    sanitized_page_recoverability,
)


MAX_SAMPLE_ITEMS = 5
MAX_ABSOLUTE_GEOMETRY_VALUE = 1_000_000_000.0
MAX_PAGE_REFERENCES = 200
PDF_STRUCTURE_REPEATED_FINDING_EXCLUSIONS = (
    "pdf_structure_inventory",
    "pdf_text_overlay_candidates",
    "pdf_overlay_candidates",
    "pdf_annotations_present",
    "pdf_transparency_present",
    "pdf_form_xobjects_present",
    "pdf_structure_analysis_unavailable",
)


@dataclass(frozen=True)
class _PdfStructurePageSets:
    selected_pages: frozenset[int]
    pages_with_inventory: frozenset[int]
    skipped_or_unavailable_pages: frozenset[int]
    overlay_candidate_pages: frozenset[int]
    text_overlay_candidate_pages: frozenset[int]
    annotation_pages: frozenset[int]
    transparency_state_pages: frozenset[int]
    form_xobject_pages: frozenset[int]
    clipping_path_pages: frozenset[int]
    soft_mask_pages: frozenset[int]
    image_mask_pages: frozenset[int]
    nested_form_xobject_pages: frozenset[int]
    optional_content_pages: frozenset[int]
    incremental_update_pages: frozenset[int]
    object_stream_pages: frozenset[int]
    xref_anomaly_pages: frozenset[int]

    @property
    def missing_inventory_pages(self) -> frozenset[int]:
        return frozenset(
            self.selected_pages - self.pages_with_inventory
        )

    @property
    def coverage_incomplete_pages(self) -> frozenset[int]:
        return frozenset(
            self.missing_inventory_pages
            | self.skipped_or_unavailable_pages
        )

    @property
    def coverage_complete(self) -> bool:
        return (
            bool(self.selected_pages)
            and not self.coverage_incomplete_pages
            and self.pages_with_inventory == self.selected_pages
        )

    @property
    def has_structure_data(self) -> bool:
        return bool(
            self.pages_with_inventory
            or self.skipped_or_unavailable_pages
        )


def _page_reference_list(
    values: set[int] | frozenset[int],
    *,
    limit: int = MAX_PAGE_REFERENCES,
) -> list[int]:
    return sorted(values)[:limit]


def _page_references_truncated(
    *values: Sequence[int] | set[int] | frozenset[int],
    limit: int = MAX_PAGE_REFERENCES,
) -> bool:
    return any(len(value) > limit for value in values)


def _limited_page_tuple(
    values: Sequence[int],
    *,
    limit: int = MAX_PAGE_REFERENCES,
) -> tuple[int, ...]:
    return tuple(sorted(set(values))[:limit])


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
        "file_attachment_annotation_count": (
            _non_negative_int(
                structure.get("file_attachment_annotation_count")
            )
        ),
        "page_action_count": _non_negative_int(
            structure.get("page_action_count")
        ),
        "page_javascript_action_count": _non_negative_int(
            structure.get("page_javascript_action_count")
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
        "clipping_path_count": _non_negative_int(
            structure.get("clipping_path_count")
        ),
        "soft_mask_count": _non_negative_int(
            structure.get("soft_mask_count")
        ),
        "image_mask_count": _non_negative_int(
            structure.get("image_mask_count")
        ),
        "nested_form_xobject_count": _non_negative_int(
            structure.get("nested_form_xobject_count")
        ),
        "optional_content_group_count": _non_negative_int(
            structure.get("optional_content_group_count")
        ),
        "optional_content_marked_content_count": (
            _non_negative_int(
                structure.get(
                    "optional_content_marked_content_count"
                )
            )
        ),
        "warning_count": (
            _warning_count(page_structure.get("warnings"))
            + _warning_count(structure.get("warnings"))
        ),
        "recoverability_status": str(
            (
                page_structure.get("pdf_recoverability")
                if isinstance(
                    page_structure.get("pdf_recoverability"),
                    Mapping,
                )
                else {}
            ).get("status", "")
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
            "clipping_paths": _non_negative_int(
                summary.get("clipping_paths")
            ),
            "soft_masks": _non_negative_int(
                summary.get("soft_masks")
            ),
            "image_masks": _non_negative_int(
                summary.get("image_masks")
            ),
            "nested_form_xobjects": _non_negative_int(
                summary.get("nested_form_xobjects")
            ),
            "optional_content_groups": _non_negative_int(
                summary.get("optional_content_groups")
            ),
            "optional_content_marks": _non_negative_int(
                summary.get("optional_content_marks")
            ),
            "incremental_updates": _non_negative_int(
                summary.get("incremental_updates")
            ),
            "object_streams": _non_negative_int(
                summary.get("object_streams")
            ),
            "xref_anomalies": _non_negative_int(
                summary.get("xref_anomalies")
            ),
            "embedded_files": _non_negative_int(
                summary.get("embedded_files")
            ),
            "file_attachments": _non_negative_int(
                summary.get("file_attachments")
            ),
            "document_actions": _non_negative_int(
                summary.get("document_actions")
            ),
            "document_javascript_actions": _non_negative_int(
                summary.get("document_javascript_actions")
            ),
            "page_actions": _non_negative_int(
                summary.get("page_actions")
            ),
            "page_javascript_actions": _non_negative_int(
                summary.get("page_javascript_actions")
            ),
            "previous_xref_pointers": _non_negative_int(
                summary.get("previous_xref_pointers")
            ),
            "metadata_revision_markers": _non_negative_int(
                summary.get("metadata_revision_markers")
            ),
            "timestamp_inconsistencies": _non_negative_int(
                summary.get("timestamp_inconsistencies")
            ),
        },
        "warning_count": _warning_count(
            structure_result.get("warnings")
        ),
    }


def _positive_page_numbers(
    pages: Sequence[PageAnalysisResult],
) -> set[int]:
    return {
        page.page_number
        for page in pages
        if page.page_number >= 1
    }


def _pdf_structure_page_sets(
    pages: Sequence[PageAnalysisResult],
) -> _PdfStructurePageSets:
    selected_pages = _positive_page_numbers(pages)
    pages_with_inventory: set[int] = set()
    skipped_or_unavailable: set[int] = set()
    overlay_pages: set[int] = set()
    text_overlay_pages: set[int] = set()
    annotation_pages: set[int] = set()
    transparency_pages: set[int] = set()
    form_xobject_pages: set[int] = set()
    clipping_path_pages: set[int] = set()
    soft_mask_pages: set[int] = set()
    image_mask_pages: set[int] = set()
    nested_form_xobject_pages: set[int] = set()
    optional_content_pages: set[int] = set()
    incremental_update_pages: set[int] = set()
    object_stream_pages: set[int] = set()
    xref_anomaly_pages: set[int] = set()

    for page in pages:
        summary = page.metadata.get("pdf_structure")

        if not isinstance(summary, Mapping):
            continue

        page_number = _non_negative_int(
            summary.get("page_number", page.page_number)
        )

        if page_number != page.page_number or page_number < 1:
            continue

        if summary.get("analysis_skipped"):
            skipped_or_unavailable.add(page.page_number)
            continue

        pages_with_inventory.add(page.page_number)

        if _non_negative_int(summary.get("overlay_candidate_count")):
            overlay_pages.add(page.page_number)

        if _non_negative_int(summary.get("text_overlay_overlap_count")):
            text_overlay_pages.add(page.page_number)

        if _non_negative_int(summary.get("annotation_count")):
            annotation_pages.add(page.page_number)

        if _non_negative_int(summary.get("transparency_state_count")):
            transparency_pages.add(page.page_number)

        if _non_negative_int(summary.get("form_xobject_count")):
            form_xobject_pages.add(page.page_number)

        if _non_negative_int(summary.get("clipping_path_count")):
            clipping_path_pages.add(page.page_number)

        if _non_negative_int(summary.get("soft_mask_count")):
            soft_mask_pages.add(page.page_number)

        if _non_negative_int(summary.get("image_mask_count")):
            image_mask_pages.add(page.page_number)

        if _non_negative_int(
            summary.get("nested_form_xobject_count")
        ):
            nested_form_xobject_pages.add(page.page_number)

        if (
            _non_negative_int(
                summary.get("optional_content_group_count")
            )
            or _non_negative_int(
                summary.get(
                    "optional_content_marked_content_count"
                )
            )
        ):
            optional_content_pages.add(page.page_number)

        if _non_negative_int(
            summary.get("incremental_update_count")
        ):
            incremental_update_pages.add(page.page_number)

        if _non_negative_int(summary.get("object_stream_count")):
            object_stream_pages.add(page.page_number)

        if _non_negative_int(summary.get("xref_anomaly_count")):
            xref_anomaly_pages.add(page.page_number)

    return _PdfStructurePageSets(
        selected_pages=frozenset(selected_pages),
        pages_with_inventory=frozenset(pages_with_inventory),
        skipped_or_unavailable_pages=frozenset(
            skipped_or_unavailable
        ),
        overlay_candidate_pages=frozenset(overlay_pages),
        text_overlay_candidate_pages=frozenset(text_overlay_pages),
        annotation_pages=frozenset(annotation_pages),
        transparency_state_pages=frozenset(transparency_pages),
        form_xobject_pages=frozenset(form_xobject_pages),
        clipping_path_pages=frozenset(clipping_path_pages),
        soft_mask_pages=frozenset(soft_mask_pages),
        image_mask_pages=frozenset(image_mask_pages),
        nested_form_xobject_pages=frozenset(
            nested_form_xobject_pages
        ),
        optional_content_pages=frozenset(optional_content_pages),
        incremental_update_pages=frozenset(
            incremental_update_pages
        ),
        object_stream_pages=frozenset(object_stream_pages),
        xref_anomaly_pages=frozenset(xref_anomaly_pages),
    )


def pdf_structure_document_summary(
    *,
    pages: Sequence[PageAnalysisResult],
    expected_pages: int | None,
) -> dict[str, Any] | None:
    page_sets = _pdf_structure_page_sets(pages)

    if not page_sets.selected_pages or not page_sets.has_structure_data:
        return None

    truncated = _page_references_truncated(
        page_sets.selected_pages,
        page_sets.pages_with_inventory,
        page_sets.missing_inventory_pages,
        page_sets.skipped_or_unavailable_pages,
        page_sets.overlay_candidate_pages,
        page_sets.text_overlay_candidate_pages,
        page_sets.annotation_pages,
        page_sets.transparency_state_pages,
        page_sets.form_xobject_pages,
        page_sets.clipping_path_pages,
        page_sets.soft_mask_pages,
        page_sets.image_mask_pages,
        page_sets.nested_form_xobject_pages,
        page_sets.optional_content_pages,
        page_sets.incremental_update_pages,
        page_sets.object_stream_pages,
        page_sets.xref_anomaly_pages,
        page_sets.coverage_incomplete_pages,
    )

    return {
        "schema": "pdf_structure_document_summary_v1",
        "expected_page_count": (
            _non_negative_int(expected_pages)
            if expected_pages is not None
            else len(page_sets.selected_pages)
        ),
        "selected_page_count": len(page_sets.selected_pages),
        "selected_pages": _page_reference_list(
            page_sets.selected_pages
        ),
        "pages_with_inventory_count": len(
            page_sets.pages_with_inventory
        ),
        "pages_with_inventory": _page_reference_list(
            page_sets.pages_with_inventory
        ),
        "missing_inventory_page_count": len(
            page_sets.missing_inventory_pages
        ),
        "missing_inventory_pages": _page_reference_list(
            page_sets.missing_inventory_pages
        ),
        "overlay_candidate_page_count": len(
            page_sets.overlay_candidate_pages
        ),
        "overlay_candidate_pages": _page_reference_list(
            page_sets.overlay_candidate_pages
        ),
        "text_overlay_candidate_page_count": len(
            page_sets.text_overlay_candidate_pages
        ),
        "text_overlay_candidate_pages": _page_reference_list(
            page_sets.text_overlay_candidate_pages
        ),
        "annotation_page_count": len(page_sets.annotation_pages),
        "annotation_pages": _page_reference_list(
            page_sets.annotation_pages
        ),
        "transparency_state_page_count": len(
            page_sets.transparency_state_pages
        ),
        "transparency_state_pages": _page_reference_list(
            page_sets.transparency_state_pages
        ),
        "form_xobject_page_count": len(
            page_sets.form_xobject_pages
        ),
        "form_xobject_pages": _page_reference_list(
            page_sets.form_xobject_pages
        ),
        "clipping_path_page_count": len(
            page_sets.clipping_path_pages
        ),
        "clipping_path_pages": _page_reference_list(
            page_sets.clipping_path_pages
        ),
        "soft_mask_page_count": len(page_sets.soft_mask_pages),
        "soft_mask_pages": _page_reference_list(
            page_sets.soft_mask_pages
        ),
        "image_mask_page_count": len(page_sets.image_mask_pages),
        "image_mask_pages": _page_reference_list(
            page_sets.image_mask_pages
        ),
        "nested_form_xobject_page_count": len(
            page_sets.nested_form_xobject_pages
        ),
        "nested_form_xobject_pages": _page_reference_list(
            page_sets.nested_form_xobject_pages
        ),
        "optional_content_page_count": len(
            page_sets.optional_content_pages
        ),
        "optional_content_pages": _page_reference_list(
            page_sets.optional_content_pages
        ),
        "incremental_update_page_count": len(
            page_sets.incremental_update_pages
        ),
        "incremental_update_pages": _page_reference_list(
            page_sets.incremental_update_pages
        ),
        "object_stream_page_count": len(
            page_sets.object_stream_pages
        ),
        "object_stream_pages": _page_reference_list(
            page_sets.object_stream_pages
        ),
        "xref_anomaly_page_count": len(
            page_sets.xref_anomaly_pages
        ),
        "xref_anomaly_pages": _page_reference_list(
            page_sets.xref_anomaly_pages
        ),
        "skipped_or_unavailable_page_count": len(
            page_sets.skipped_or_unavailable_pages
        ),
        "skipped_or_unavailable_pages": _page_reference_list(
            page_sets.skipped_or_unavailable_pages
        ),
        "coverage_incomplete_page_count": len(
            page_sets.coverage_incomplete_pages
        ),
        "coverage_incomplete_pages": _page_reference_list(
            page_sets.coverage_incomplete_pages
        ),
        "coverage_complete": page_sets.coverage_complete,
        "page_reference_limit": MAX_PAGE_REFERENCES,
        "page_references_truncated": truncated,
    }


def _summary_pages(
    summary: Mapping[str, Any],
    key: str,
) -> tuple[int, ...]:
    values = summary.get(key)

    if not isinstance(values, list):
        return ()

    pages = {
        _non_negative_int(value)
        for value in values
    }
    pages.discard(0)
    return tuple(sorted(pages))


def pdf_structure_cross_page_findings(
    summary: Mapping[str, Any] | None,
) -> tuple[CrossPageFinding, ...]:
    if not isinstance(summary, Mapping):
        return ()

    text_overlay_pages = _summary_pages(
        summary,
        "text_overlay_candidate_pages",
    )
    overlay_pages = _summary_pages(
        summary,
        "overlay_candidate_pages",
    )
    inventory_pages = set(
        _summary_pages(summary, "pages_with_inventory")
    )
    missing_pages = _summary_pages(
        summary,
        "coverage_incomplete_pages",
    )

    return _pdf_structure_cross_page_findings_from_pages(
        text_overlay_pages=text_overlay_pages,
        overlay_pages=overlay_pages,
        inventory_pages=tuple(sorted(inventory_pages)),
        missing_pages=missing_pages,
    )


def pdf_structure_cross_page_findings_for_pages(
    pages: Sequence[PageAnalysisResult],
) -> tuple[CrossPageFinding, ...]:
    page_sets = _pdf_structure_page_sets(pages)

    if not page_sets.selected_pages or not page_sets.has_structure_data:
        return ()

    return _pdf_structure_cross_page_findings_from_pages(
        text_overlay_pages=tuple(
            sorted(page_sets.text_overlay_candidate_pages)
        ),
        overlay_pages=tuple(
            sorted(page_sets.overlay_candidate_pages)
        ),
        inventory_pages=tuple(
            sorted(page_sets.pages_with_inventory)
        ),
        missing_pages=tuple(
            sorted(page_sets.coverage_incomplete_pages)
        ),
    )


def _pdf_structure_cross_page_findings_from_pages(
    *,
    text_overlay_pages: tuple[int, ...],
    overlay_pages: tuple[int, ...],
    inventory_pages: tuple[int, ...],
    missing_pages: tuple[int, ...],
) -> tuple[CrossPageFinding, ...]:
    findings: list[CrossPageFinding] = []
    inventory_page_set = set(inventory_pages)

    if len(text_overlay_pages) >= 2:
        limited_pages = _limited_page_tuple(text_overlay_pages)
        findings.append(
            CrossPageFinding(
                code="pdf_repeated_text_overlay_candidates",
                title=(
                    "Wiederkehrende PDF-Text-/Overlay-Kandidaten"
                ),
                message=(
                    "Technische Text-/Overlay-"
                    "Überschneidungskandidaten treten auf "
                    "mehreren PDF-Seiten auf. Dies ist ein "
                    "Strukturhinweis, kein bestätigter Datenabfluss."
                ),
                pages=limited_pages,
                severity=FindingSeverity.INFO,
                evidence=EvidenceLevel.POSSIBLE,
                source="pdf_structure",
                metadata={
                    "candidate_type": "text_overlay_overlap",
                    "page_count": len(text_overlay_pages),
                    "page_reference_limit": MAX_PAGE_REFERENCES,
                    "page_references_truncated": (
                        len(text_overlay_pages)
                        > MAX_PAGE_REFERENCES
                    ),
                },
            )
        )

    if overlay_pages and inventory_page_set - set(overlay_pages):
        without_overlay_pages = tuple(
            sorted(inventory_page_set - set(overlay_pages))
        )
        affected_pages = tuple(
            sorted(set(overlay_pages) | set(without_overlay_pages))
        )
        limited_affected_pages = _limited_page_tuple(
            affected_pages
        )

        findings.append(
            CrossPageFinding(
                code="pdf_mixed_overlay_candidate_pattern",
                title="Gemischtes PDF-Overlay-Muster",
                message=(
                    "PDF-Overlay-Kandidaten wurden nur auf einem "
                    "Teil der analysierten PDF-Seiten gezählt. "
                    "Daraus wird keine bestätigte Schwärzung oder "
                    "Entwarnung abgeleitet."
                ),
                pages=limited_affected_pages,
                severity=FindingSeverity.INFO,
                evidence=EvidenceLevel.POSSIBLE,
                source="pdf_structure",
                metadata={
                    "affected_page_count": len(affected_pages),
                    "pages_with_overlay_candidate_count": len(
                        overlay_pages
                    ),
                    "pages_with_overlay_candidates": list(
                        overlay_pages[:MAX_PAGE_REFERENCES]
                    ),
                    "pages_without_overlay_candidate_count": len(
                        without_overlay_pages
                    ),
                    "pages_without_overlay_candidates": list(
                        without_overlay_pages[:MAX_PAGE_REFERENCES]
                    ),
                    "page_reference_limit": MAX_PAGE_REFERENCES,
                    "page_references_truncated": (
                        len(affected_pages) > MAX_PAGE_REFERENCES
                        or
                        len(overlay_pages) > MAX_PAGE_REFERENCES
                        or len(without_overlay_pages)
                        > MAX_PAGE_REFERENCES
                    ),
                },
            )
        )

    if missing_pages:
        limited_pages = _limited_page_tuple(missing_pages)
        findings.append(
            CrossPageFinding(
                code="pdf_structure_coverage_incomplete",
                title="Unvollständige PDF-Strukturabdeckung",
                message=(
                    "Für mindestens eine ausgewählte PDF-Seite "
                    "liegt keine verwertbare Strukturinventur vor. "
                    "Die dokumentweite PDF-Strukturaussage ist "
                    "entsprechend begrenzt."
                ),
                pages=limited_pages,
                severity=FindingSeverity.INFO,
                evidence=EvidenceLevel.CONFIRMED,
                source="pdf_structure",
                metadata={
                    "coverage_complete": False,
                    "missing_or_unavailable_page_count": len(
                        missing_pages
                    ),
                    "page_reference_limit": MAX_PAGE_REFERENCES,
                    "page_references_truncated": (
                        len(missing_pages) > MAX_PAGE_REFERENCES
                    ),
                },
            )
        )

    return tuple(findings)


def pdf_structure_findings(
    summary: Mapping[str, Any] | None,
    *,
    error_type: str | None,
    recoverability: Mapping[str, Any] | None = None,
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

    if isinstance(recoverability, Mapping):
        status = str(recoverability.get("status", ""))

        if status == RECOVERY_CONFIRMED:
            findings.append(
                Finding(
                    code="pdf_recoverable_text_confirmed",
                    title="PDF-Text hinter Overlay technisch vorhanden",
                    message=(
                        "Die PDF-Strukturinventur hat Textoperatoren "
                        "erkannt, die von späteren deckenden "
                        "Rechteck-Overlays überlappt werden. Die "
                        "Anzeige bleibt standardmäßig maskiert."
                    ),
                    severity=FindingSeverity.LOW,
                    evidence=EvidenceLevel.CONFIRMED,
                    source="pdf_recoverability",
                    metadata={
                        "fragment_count": _non_negative_int(
                            recoverability.get("fragment_count")
                        ),
                        "character_count": _non_negative_int(
                            recoverability.get("character_count")
                        ),
                        "trace_count": _non_negative_int(
                            recoverability.get("trace_count")
                        ),
                    },
                )
            )
        elif status == RECOVERY_POSSIBLE:
            findings.append(
                Finding(
                    code="pdf_possible_recoverable_text",
                    title="Möglicherweise recoverbarer PDF-Text",
                    message=(
                        "Textoperatoren überschneiden spätere "
                        "visuelle PDF-Elemente, Phase 1 bestätigt "
                        "aber keine deckende Overlay-Wirkung."
                    ),
                    severity=FindingSeverity.LOW,
                    evidence=EvidenceLevel.POSSIBLE,
                    source="pdf_recoverability",
                    metadata={
                        "fragment_count": _non_negative_int(
                            recoverability.get("fragment_count")
                        ),
                        "character_count": _non_negative_int(
                            recoverability.get("character_count")
                        ),
                        "trace_count": _non_negative_int(
                            recoverability.get("trace_count")
                        ),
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
