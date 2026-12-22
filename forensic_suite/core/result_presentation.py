from __future__ import annotations

import math
from pathlib import Path
from typing import Any, Iterable, Mapping, Sequence

from forensic_suite.core.document_results import (
    CrossPageFinding,
    DocumentAnalysisResult,
    PageAnalysisResult,
)
from forensic_suite.core.forensic_workspace import (
    sanitized_forensic_workspace,
)
from forensic_suite.core.obscured_text import (
    format_obscured_line,
    sanitized_obscured_document,
    sanitized_obscured_text,
)
from forensic_suite.core.scan_redaction import (
    format_scan_redaction_line,
    sanitized_scan_redaction,
    sanitized_scan_redaction_document,
)
from forensic_suite.core.attachment_inventory import (
    sanitized_attachment_inventory,
)
from forensic_suite.core.document_history import (
    sanitized_document_history,
)
from forensic_suite.core.evidence_graph import (
    sanitized_evidence_graph,
)
from forensic_suite.core.image_forensics import (
    sanitized_image_forensics,
)
from forensic_suite.core.image_recoverability import (
    IMAGE_RECOVERABILITY_STATUSES,
    sanitized_image_recoverability,
)
from forensic_suite.core.image_manipulation import (
    sanitized_image_manipulation,
)
from forensic_suite.core.forensic_explanations import (
    sanitized_forensic_explanations,
)
from forensic_suite.core.forensic_correlation import (
    sanitized_forensic_correlations,
)
from forensic_suite.core.forensic_confidence import (
    sanitized_forensic_confidence,
)
from forensic_suite.core.investigation_engine import (
    sanitized_investigation_plan,
)


MAX_PRESENTATION_PAGE_REFERENCES = 200
MAX_PRESENTATION_GEOMETRY_VALUE = 1_000_000_000.0
MAX_RECOVERABILITY_VISUAL_TRACES = 5
VISUAL_PAGE_WIDTH = 1000.0
MIN_VISUAL_PAGE_HEIGHT = 200.0
MAX_VISUAL_PAGE_HEIGHT = 1800.0

PDF_SUMMARY_PAGE_LIST_FIELDS = (
    "selected_pages",
    "pages_with_inventory",
    "missing_inventory_pages",
    "overlay_candidate_pages",
    "text_overlay_candidate_pages",
    "annotation_pages",
    "transparency_state_pages",
    "form_xobject_pages",
    "clipping_path_pages",
    "soft_mask_pages",
    "image_mask_pages",
    "nested_form_xobject_pages",
    "optional_content_pages",
    "incremental_update_pages",
    "object_stream_pages",
    "xref_anomaly_pages",
    "skipped_or_unavailable_pages",
    "coverage_incomplete_pages",
)

PDF_SUMMARY_COUNT_FIELDS = (
    "expected_page_count",
    "selected_page_count",
    "pages_with_inventory_count",
    "missing_inventory_page_count",
    "overlay_candidate_page_count",
    "text_overlay_candidate_page_count",
    "annotation_page_count",
    "transparency_state_page_count",
    "form_xobject_page_count",
    "clipping_path_page_count",
    "soft_mask_page_count",
    "image_mask_page_count",
    "nested_form_xobject_page_count",
    "optional_content_page_count",
    "incremental_update_page_count",
    "object_stream_page_count",
    "xref_anomaly_page_count",
    "skipped_or_unavailable_page_count",
    "coverage_incomplete_page_count",
    "page_reference_limit",
)

PDF_PAGE_COUNT_FIELDS = (
    "decoded_content_bytes",
    "text_fragment_count",
    "text_character_count",
    "filled_rectangle_count",
    "overlay_candidate_count",
    "text_overlay_overlap_count",
    "annotation_count",
    "file_attachment_annotation_count",
    "page_action_count",
    "page_javascript_action_count",
    "image_xobject_count",
    "form_xobject_count",
    "transparency_state_count",
    "clipping_path_count",
    "soft_mask_count",
    "image_mask_count",
    "nested_form_xobject_count",
    "optional_content_group_count",
    "optional_content_marked_content_count",
    "incremental_update_count",
    "object_stream_count",
    "xref_anomaly_count",
    "warning_count",
)

PDF_CANDIDATE_NOTICE = (
    "PDF-Strukturkandidaten sind technische Hinweise; "
    "sie bestaetigen keine Wiederherstellung und keinen "
    "Datenabfluss."
)

PDF_RISK_FIELDS = (
    "page_count",
    "page_review_count",
    "page_suspicious_count",
    "page_unsafe_count",
    "text_overlay_pages",
    "overlay_candidate_pages",
    "transparency_pages",
    "annotation_pages",
    "form_xobject_pages",
    "clipping_path_pages",
    "soft_mask_pages",
    "image_mask_pages",
    "nested_form_xobject_pages",
    "optional_content_pages",
    "incremental_update_pages",
    "object_stream_pages",
    "xref_anomaly_pages",
    "coverage_incomplete_pages",
    "text_overlay_overlaps",
    "overlay_candidates",
    "transparency_states",
    "annotations",
    "form_xobjects",
    "clipping_paths",
    "soft_masks",
    "image_masks",
    "nested_form_xobjects",
    "optional_content_groups",
    "optional_content_marks",
    "incremental_updates",
    "object_streams",
    "xref_anomalies",
    "embedded_files",
    "file_attachments",
    "document_actions",
    "document_javascript_actions",
    "page_actions",
    "page_javascript_actions",
    "previous_xref_pointers",
    "metadata_revision_markers",
    "timestamp_inconsistencies",
    "warning_count",
    "analysis_skipped",
    "recoverable_text_fragments",
    "recoverable_text_pages",
    "possible_recoverable_text_pages",
    "document_history_signals",
    "embedded_files",
    "document_actions",
    "javascript_actions",
    "timestamp_inconsistencies",
    "previous_xref_pointers",
)

PDF_RECOVERABILITY_STATUSES = {
    "no_recoverable_content_detected",
    "possible_recoverable_text",
    "recoverable_text_confirmed",
    "recovery_not_attempted",
    "recovery_unsupported",
}

MAX_RECOVERABILITY_TRACES = 10
IMAGE_RECOVERABILITY_PAGE_STATUSES = IMAGE_RECOVERABILITY_STATUSES


def _bounded_float(
    value: Any,
    *,
    default: float = 0.0,
) -> float:
    try:
        number = float(value)
    except (TypeError, ValueError, OverflowError):
        return default

    if (
        not math.isfinite(number)
        or abs(number) > MAX_PRESENTATION_GEOMETRY_VALUE
    ):
        return default

    return round(number, 3)


def _trace_box(value: Any) -> list[float] | None:
    if not isinstance(value, list) or len(value) != 4:
        return None

    box = [
        _bounded_float(item)
        for item in value
    ]

    if box[2] <= box[0] or box[3] <= box[1]:
        return None

    return box


def _clamp(
    value: float,
    minimum: float,
    maximum: float,
) -> float:
    return min(max(value, minimum), maximum)


def _visual_rect(
    bbox: list[float],
    *,
    page_width: float,
    page_height: float,
    visual_height: float,
) -> dict[str, float] | None:
    left, bottom, right, top = bbox
    left = _clamp(left, 0.0, page_width)
    right = _clamp(right, 0.0, page_width)
    bottom = _clamp(bottom, 0.0, page_height)
    top = _clamp(top, 0.0, page_height)

    if right <= left or top <= bottom:
        return None

    x = left / page_width * VISUAL_PAGE_WIDTH
    y = (page_height - top) / page_height * visual_height
    width = (right - left) / page_width * VISUAL_PAGE_WIDTH
    height = (top - bottom) / page_height * visual_height

    if width <= 0 or height <= 0:
        return None

    return {
        "x": round(x, 3),
        "y": round(y, 3),
        "width": round(width, 3),
        "height": round(height, 3),
    }


def _visual_trace(
    trace: Mapping[str, Any],
    *,
    index: int,
) -> dict[str, Any] | None:
    text_bbox = _trace_box(trace.get("text_bbox"))
    overlay_bbox = _trace_box(trace.get("overlay_bbox"))

    if text_bbox is None or overlay_bbox is None:
        return None

    page_width = _bounded_float(trace.get("page_width"))
    page_height = _bounded_float(trace.get("page_height"))

    if page_width <= 0:
        page_width = max(text_bbox[2], overlay_bbox[2], 1.0)

    if page_height <= 0:
        page_height = max(text_bbox[3], overlay_bbox[3], 1.0)

    if page_width <= 0 or page_height <= 0:
        return None

    visual_height = _clamp(
        VISUAL_PAGE_WIDTH * page_height / page_width,
        MIN_VISUAL_PAGE_HEIGHT,
        MAX_VISUAL_PAGE_HEIGHT,
    )
    text_rect = _visual_rect(
        text_bbox,
        page_width=page_width,
        page_height=page_height,
        visual_height=visual_height,
    )
    overlay_rect = _visual_rect(
        overlay_bbox,
        page_width=page_width,
        page_height=page_height,
        visual_height=visual_height,
    )

    if text_rect is None or overlay_rect is None:
        return None

    return {
        "trace_number": index,
        "page_number": _non_negative_int(trace.get("page_number")),
        "fragment_id": _non_negative_int(trace.get("fragment_id")),
        "overlay_id": _non_negative_int(trace.get("overlay_id")),
        "reason_code": str(trace.get("reason_code", "")),
        "confidence": str(trace.get("confidence", "medium")),
        "page_box": {
            "width": round(VISUAL_PAGE_WIDTH, 3),
            "height": round(visual_height, 3),
        },
        "text_rect": text_rect,
        "overlay_rect": overlay_rect,
    }


def _safe_document_name(value: str) -> str:
    name = Path(str(value or "")).name.strip()
    return name or "unbekanntes-dokument"


def _positive_pages(
    values: Iterable[Any],
    *,
    limit: int = MAX_PRESENTATION_PAGE_REFERENCES,
) -> tuple[list[int], int, bool]:
    pages = set()

    for value in values:
        try:
            page_number = int(value)
        except (TypeError, ValueError, OverflowError):
            continue

        if page_number >= 1:
            pages.add(page_number)

    ordered = sorted(pages)
    return ordered[:limit], len(ordered), len(ordered) > limit


def _summary_pages(
    summary: Mapping[str, Any],
    key: str,
) -> list[int]:
    values = summary.get(key)

    if not isinstance(values, list):
        return []

    pages, _count, _truncated = _positive_pages(values)
    return pages


def _non_negative_int(value: Any) -> int:
    try:
        number = int(value)
    except (TypeError, ValueError, OverflowError):
        return 0

    return max(0, number)


def _finding_presentation(
    finding: CrossPageFinding,
) -> dict[str, Any]:
    pages, page_count, pages_truncated = _positive_pages(
        finding.pages
    )
    metadata = finding.metadata

    if isinstance(metadata, Mapping):
        page_count = _non_negative_int(
            metadata.get(
                "affected_page_count",
                metadata.get(
                    "page_count",
                    metadata.get(
                        "missing_or_unavailable_page_count",
                        page_count,
                    ),
                ),
            )
        )
        pages_truncated = bool(
            metadata.get(
                "page_references_truncated",
                pages_truncated,
            )
        )

    return {
        "code": str(finding.code),
        "title": str(finding.title),
        "description": str(finding.message),
        "pages": pages,
        "page_count": page_count,
        "pages_truncated": pages_truncated,
        "severity": finding.severity.value,
        "evidence": finding.evidence.value,
    }


def _pdf_structure_summary(
    document: DocumentAnalysisResult,
) -> dict[str, Any] | None:
    metadata = document.metadata
    source_kind = str(metadata.get("source_kind", ""))

    if source_kind != "pdf":
        return None

    raw_summary = metadata.get(
        "pdf_structure_document_summary"
    )

    if not isinstance(raw_summary, Mapping):
        return None

    summary: dict[str, Any] = {
        "schema": "pdf_structure_document_summary_v1",
        "coverage_complete": bool(
            raw_summary.get("coverage_complete")
        ),
        "page_references_truncated": bool(
            raw_summary.get("page_references_truncated")
        ),
    }

    for key in PDF_SUMMARY_COUNT_FIELDS:
        summary[key] = _non_negative_int(
            raw_summary.get(key)
        )

    for key in PDF_SUMMARY_PAGE_LIST_FIELDS:
        summary[key] = _summary_pages(
            raw_summary,
            key,
        )

    return summary


def _page_pdf_structure(
    page: PageAnalysisResult,
) -> dict[str, Any] | None:
    raw_structure = page.metadata.get("pdf_structure")

    if not isinstance(raw_structure, Mapping):
        return None

    page_number = _non_negative_int(
        raw_structure.get("page_number")
    )

    if page_number != page.page_number:
        return None

    structure: dict[str, Any] = {
        "schema": "pdf_structure_page_v1",
        "page_number": page_number,
        "analysis_skipped": bool(
            raw_structure.get("analysis_skipped")
        ),
    }

    for key in PDF_PAGE_COUNT_FIELDS:
        structure[key] = _non_negative_int(
            raw_structure.get(key)
        )

    return structure


def _pdf_recoverability_presentation(
    recoverability: Any,
) -> dict[str, Any] | None:
    if not isinstance(recoverability, Mapping):
        return None

    status = str(
        recoverability.get(
            "status",
            "recovery_unsupported",
        )
    )

    if status not in PDF_RECOVERABILITY_STATUSES:
        status = "recovery_unsupported"

    samples = recoverability.get("samples")

    if not isinstance(samples, list):
        samples = []

    safe_samples = []

    for sample in samples[:5]:
        if not isinstance(sample, Mapping):
            continue

        safe_samples.append(
            {
                "text_sha256": str(
                    sample.get("text_sha256", "")
                ),
                "masked_preview": str(
                    sample.get("masked_preview", "")
                ),
                "character_count": _non_negative_int(
                    sample.get("character_count")
                ),
                "confidence": str(
                    sample.get("confidence", "medium")
                ),
                "reason": str(sample.get("reason", "")),
            }
        )

    pages = recoverability.get("pages")
    presented_pages = []

    if isinstance(pages, list):
        for page in pages:
            if not isinstance(page, Mapping):
                continue

            page_status = str(page.get("status", ""))

            if page_status not in PDF_RECOVERABILITY_STATUSES:
                page_status = "recovery_unsupported"

            presented_pages.append(
                {
                    "page_number": _non_negative_int(
                        page.get("page_number")
                    ),
                    "status": page_status,
                    "fragment_count": _non_negative_int(
                        page.get("fragment_count")
                    ),
                    "character_count": _non_negative_int(
                        page.get("character_count")
                    ),
                    "trace_count": _non_negative_int(
                        page.get("trace_count")
                    ),
                }
            )

    traces = recoverability.get("traces")
    presented_traces = []

    if isinstance(traces, list):
        for trace in traces[:MAX_RECOVERABILITY_TRACES]:
            if not isinstance(trace, Mapping):
                continue

            presented: dict[str, Any] = {
                "page_number": _non_negative_int(
                    trace.get("page_number")
                ),
                "fragment_id": _non_negative_int(
                    trace.get("fragment_id")
                ),
                "overlay_id": _non_negative_int(
                    trace.get("overlay_id")
                ),
                "reason_code": str(
                    trace.get("reason_code", "")
                ),
                "confidence": str(
                    trace.get("confidence", "medium")
                ),
            }

            for key in ("overlap_ratio", "overlap_area"):
                presented[key] = _bounded_float(
                    trace.get(key, 0.0)
                )

            for key in ("page_width", "page_height"):
                value = _bounded_float(trace.get(key))

                if value > 0:
                    presented[key] = value

            for key in ("text_bbox", "overlay_bbox"):
                box = trace.get(key)

                if not isinstance(box, list) or len(box) != 4:
                    continue

                sanitized_box = []

                for value in box:
                    try:
                        number = float(value)
                    except (
                        TypeError,
                        ValueError,
                        OverflowError,
                    ):
                        sanitized_box = []
                        break

                    if (
                        not math.isfinite(number)
                        or abs(number)
                        > MAX_PRESENTATION_GEOMETRY_VALUE
                    ):
                        sanitized_box = []
                        break

                    sanitized_box.append(round(number, 3))

                if len(sanitized_box) == 4:
                    presented[key] = sanitized_box

            if presented["page_number"] >= 1:
                presented_traces.append(presented)

    raw_context = recoverability.get("structure_context")
    context_signals = []

    if isinstance(raw_context, Mapping):
        raw_signals = raw_context.get("signals")

        if isinstance(raw_signals, list):
            for signal in raw_signals[:16]:
                if not isinstance(signal, Mapping):
                    continue

                context_signals.append(
                    {
                        "id": str(signal.get("id", "")),
                        "count": _non_negative_int(
                            signal.get("count")
                        ),
                        "status": str(
                            signal.get("status", "review")
                        ),
                        "reason_code": str(
                            signal.get("reason_code", "")
                        ),
                    }
                )

    context_signals = sorted(
        [
            signal
            for signal in context_signals
            if signal["id"]
        ],
        key=lambda signal: signal["id"],
    )

    visual_traces = []

    for index, trace in enumerate(
        sorted(
            presented_traces,
            key=lambda item: (
                item["page_number"],
                item["fragment_id"],
                item["overlay_id"],
            ),
        )[:MAX_RECOVERABILITY_VISUAL_TRACES],
        start=1,
    ):
        visual = _visual_trace(trace, index=index)

        if visual is not None:
            visual_traces.append(visual)

    return {
        "schema": str(
            recoverability.get(
                "schema",
                "pdf_recoverability_page_v1",
            )
        ),
        "status": status,
        "page_number": _non_negative_int(
            recoverability.get("page_number")
        ),
        "page_count": _non_negative_int(
            recoverability.get("page_count")
        ),
        "recoverable_page_count": _non_negative_int(
            recoverability.get("recoverable_page_count")
        ),
        "possible_page_count": _non_negative_int(
            recoverability.get("possible_page_count")
        ),
        "recoverable_pages": _summary_pages(
            recoverability,
            "recoverable_pages",
        ),
        "possible_pages": _summary_pages(
            recoverability,
            "possible_pages",
        ),
        "fragment_count": _non_negative_int(
            recoverability.get("fragment_count")
        ),
        "character_count": _non_negative_int(
            recoverability.get("character_count")
        ),
        "sample_count": len(safe_samples),
        "samples": safe_samples,
        "trace_count": _non_negative_int(
            recoverability.get("trace_count")
        ),
        "traces": sorted(
            presented_traces,
            key=lambda trace: (
                trace["page_number"],
                trace["fragment_id"],
                trace["overlay_id"],
            ),
        ),
        "structure_context": {
            "signal_count": len(context_signals),
            "signals": context_signals,
        },
        "visual_trace_count": len(visual_traces),
        "visual_traces": visual_traces,
        "reason": str(recoverability.get("reason", "")),
        "notice": str(recoverability.get("notice", "")),
        "pages": sorted(
            [
                page
                for page in presented_pages
                if page["page_number"] >= 1
            ],
            key=lambda page: page["page_number"],
        ),
    }


def _pdf_risk_presentation(
    risk: Any,
) -> dict[str, Any] | None:
    if not isinstance(risk, Mapping):
        return None

    signals = risk.get("signals")

    if not isinstance(signals, Mapping):
        signals = {}

    reasons = risk.get("reasons")

    if not isinstance(reasons, list):
        reasons = []

    pages = risk.get("pages")
    presented_pages = []

    if isinstance(pages, list):
        for page in pages:
            if not isinstance(page, Mapping):
                continue

            presented_pages.append(
                {
                    "page_number": _non_negative_int(
                        page.get("page_number")
                    ),
                    "score": _non_negative_int(
                        page.get("score")
                    ),
                    "level": str(
                        page.get("level", "safe")
                    ),
                }
            )

    return {
        "schema": "pdf_structure_risk_v1",
        "score": _non_negative_int(
            risk.get("score")
        ),
        "level": str(
            risk.get("level", "safe")
        ),
        "level_label_de": str(
            risk.get("level_label_de", "")
        ),
        "reasons": [
            str(reason)
            for reason in reasons[:10]
        ],
        "signals": {
            key: _non_negative_int(signals.get(key))
            for key in PDF_RISK_FIELDS
            if key in signals
        },
        "certainty_notice": str(
            risk.get("certainty_notice", "")
        ),
        "pages": sorted(
            [
                page
                for page in presented_pages
                if page["page_number"] >= 1
            ],
            key=lambda page: page["page_number"],
        ),
    }


def _pdf_document_history_presentation(
    history: Any,
) -> dict[str, Any] | None:
    if not isinstance(history, Mapping):
        return None

    return sanitized_document_history(history)


def _evidence_graph_presentation(
    graph: Any,
) -> dict[str, Any] | None:
    if not isinstance(graph, Mapping):
        return None

    return sanitized_evidence_graph(graph)


def _image_forensics_presentation(
    value: Any,
) -> dict[str, Any] | None:
    if not isinstance(value, Mapping):
        return None

    return sanitized_image_forensics(value)


def _image_recoverability_presentation(
    value: Any,
) -> dict[str, Any] | None:
    if not isinstance(value, Mapping):
        return None

    recoverability = sanitized_image_recoverability(value)

    if recoverability is None:
        return None

    return {
        "schema": recoverability["schema"],
        "status": recoverability["status"],
        "width": recoverability["width"],
        "height": recoverability["height"],
        "pipeline_count": recoverability["pipeline_count"],
        "baseline_pipeline_ids": recoverability[
            "baseline_pipeline_ids"
        ],
        "best_pipeline_id": recoverability["best_pipeline_id"],
        "best_score": recoverability["best_score"],
        "candidate_count": recoverability["candidate_count"],
        "candidates": recoverability["candidates"],
        "candidate_groups": recoverability["candidate_groups"],
        "pipelines": recoverability["pipelines"],
        "adaptive_selection": recoverability["adaptive_selection"],
        "regional_candidates": recoverability["regional_candidates"],
        "reason": recoverability["reason"],
        "notice": recoverability["notice"],
    }


def _image_recoverability_document_presentation(
    value: Any,
) -> dict[str, Any] | None:
    if not isinstance(value, Mapping):
        return None

    pages = []
    raw_pages = value.get("pages")

    if isinstance(raw_pages, list):
        for page in raw_pages[:MAX_PRESENTATION_PAGE_REFERENCES]:
            if not isinstance(page, Mapping):
                continue

            pages.append(
                {
                    "page_number": _non_negative_int(
                        page.get("page_number")
                    ),
                    "status": str(
                        page.get("status", "no_improvement")
                    ),
                    "candidate_count": _non_negative_int(
                        page.get("candidate_count")
                    ),
                    "best_score": _bounded_float(
                        page.get("best_score")
                    ),
                    "best_pipeline_id": str(
                        page.get("best_pipeline_id", "")
                    ),
                    "best_group_id": str(
                        page.get("best_group_id", "")
                    ),
                    "best_group_state": str(
                        page.get("best_group_state", "")
                    ),
                    "candidate_group_count": _non_negative_int(
                        page.get("candidate_group_count")
                    ),
                }
            )

    return {
        "schema": "image_recoverability_document_summary_v1",
        "status": str(value.get("status", "no_improvement")),
        "page_count": _non_negative_int(value.get("page_count")),
        "candidate_page_count": _non_negative_int(
            value.get("candidate_page_count")
        ),
        "candidate_pages": _summary_pages(value, "candidate_pages"),
        "max_score": _bounded_float(value.get("max_score")),
        "pages": sorted(
            [
                page
                for page in pages
                if page["page_number"] >= 1
            ],
            key=lambda page: page["page_number"],
        ),
        "notice": str(value.get("notice", "")),
    }


def _image_manipulation_presentation(
    value: Any,
) -> dict[str, Any] | None:
    if not isinstance(value, Mapping):
        return None

    return sanitized_image_manipulation(value)


def _image_manipulation_document_presentation(
    value: Any,
) -> dict[str, Any] | None:
    if not isinstance(value, Mapping):
        return None

    pages = []
    raw_pages = value.get("pages")

    if isinstance(raw_pages, list):
        for page in raw_pages[:MAX_PRESENTATION_PAGE_REFERENCES]:
            if not isinstance(page, Mapping):
                continue

            pages.append(
                {
                    "page_number": _non_negative_int(
                        page.get("page_number")
                    ),
                    "status": str(
                        page.get("status", "no_significant_signal")
                    ),
                    "review_signal_count": _non_negative_int(
                        page.get("review_signal_count")
                    ),
                    "region_count": _non_negative_int(
                        page.get("region_count")
                    ),
                    "ela_mean_difference": _bounded_float(
                        page.get("ela_mean_difference")
                    ),
                    "noise_inconsistency_score": _bounded_float(
                        page.get("noise_inconsistency_score")
                    ),
                    "sharpness_inconsistency_score": _bounded_float(
                        page.get("sharpness_inconsistency_score")
                    ),
                    "resampling_score": _bounded_float(page.get("resampling_score")),
                    "jpeg_recompression_score": _bounded_float(page.get("jpeg_recompression_score")),
                    "copy_move_candidate_count": _non_negative_int(page.get("copy_move_candidate_count")),
                }
            )

    return {
        "schema": "image_manipulation_document_summary_v1",
        "status": str(
            value.get("status", "no_significant_signal")
        ),
        "page_count": _non_negative_int(value.get("page_count")),
        "review_page_count": _non_negative_int(
            value.get("review_page_count")
        ),
        "review_pages": _summary_pages(value, "review_pages"),
        "max_review_signal_count": _non_negative_int(
            value.get("max_review_signal_count")
        ),
        "max_region_count": _non_negative_int(
            value.get("max_region_count")
        ),
        "pages": sorted(
            [
                page
                for page in pages
                if page["page_number"] >= 1
            ],
            key=lambda page: page["page_number"],
        ),
        "notice": str(value.get("notice", "")),
    }


def _page_presentation(
    page: PageAnalysisResult,
) -> dict[str, Any]:
    return {
        "page_number": page.page_number,
        "verdict": page.verdict.value,
        "verdict_label_de": page.verdict.label_de,
        "status": str(
            page.metadata.get("status", "unknown")
        ),
        "source_kind": page.source_kind,
        "finding_codes": sorted(
            {
                str(finding.code)
                for finding in page.findings
            }
        ),
        "warning_count": len(page.warnings),
        "error_count": len(page.errors),
        "pdf_structure": _page_pdf_structure(page),
        "pdf_recoverability": _pdf_recoverability_presentation(
            page.metadata.get("pdf_recoverability")
        ),
        "pdf_structure_risk": _pdf_risk_presentation(
            page.metadata.get("pdf_structure_risk")
        ),
        "image_forensics": _image_forensics_presentation(
            page.metadata.get("image_forensics")
        ),
        "image_recoverability": _image_recoverability_presentation(
            page.metadata.get("image_recoverability")
        ),
        "image_manipulation": _image_manipulation_presentation(
            page.metadata.get("image_manipulation")
        ),
        "scan_redaction": sanitized_scan_redaction(
            page.metadata.get("scan_redaction")
        ),
        "obscured_text": sanitized_obscured_text(
            page.metadata.get("obscured_text")
        ),
    }


def document_presentation(
    document: DocumentAnalysisResult,
) -> dict[str, Any]:
    pdf_summary = _pdf_structure_summary(document)
    pages = sorted(
        document.pages,
        key=lambda page: page.page_number,
    )
    error_pages = [
        page.page_number
        for page in pages
        if page.errors
    ]

    return {
        "document_name": _safe_document_name(
            document.source_name
        ),
        "verdict": document.verdict.value,
        "verdict_label_de": document.verdict.label_de,
        "expected_page_count": document.total_pages,
        "selected_page_count": document.analyzed_pages,
        "present_pages": [
            page.page_number
            for page in pages
        ],
        "missing_pages": list(document.missing_pages),
        "error_pages": error_pages,
        "pdf_structure": pdf_summary,
        "pdf_recoverability": _pdf_recoverability_presentation(
            document.metadata.get("pdf_recoverability")
        ),
        "image_recoverability": (
            _image_recoverability_document_presentation(
                document.metadata.get("image_recoverability")
            )
        ),
        "image_manipulation": (
            _image_manipulation_document_presentation(
                document.metadata.get("image_manipulation")
            )
        ),
        "document_history": _pdf_document_history_presentation(
            document.metadata.get("document_history")
        ),
        "attachment_inventory": sanitized_attachment_inventory(
            document.metadata.get("attachment_inventory")
        ),
        "scan_redaction": sanitized_scan_redaction_document(
            document.metadata.get("scan_redaction")
        ),
        "obscured_text": sanitized_obscured_document(
            document.metadata.get("obscured_text")
        ),
        "pdf_structure_risk": _pdf_risk_presentation(
            document.metadata.get("pdf_structure_risk")
        ),
        "forensic_workspace": sanitized_forensic_workspace(
            document.metadata.get("forensic_workspace")
        ),
        "evidence_graph": _evidence_graph_presentation(
            document.metadata.get("evidence_graph")
        ),
        "forensic_explanations": sanitized_forensic_explanations(
            document.metadata.get("forensic_explanations")
        ),
        "forensic_correlations": sanitized_forensic_correlations(
            document.metadata.get("forensic_correlations")
        ),
        "forensic_confidence": sanitized_forensic_confidence(
            document.metadata.get("forensic_confidence")
        ),
        "investigation_plan": sanitized_investigation_plan(
            document.metadata.get("investigation_plan")
        ),
        "pdf_candidate_notice": (
            PDF_CANDIDATE_NOTICE
            if pdf_summary is not None
            else None
        ),
        "cross_page_findings": [
            _finding_presentation(finding)
            for finding in document.cross_page_findings
        ],
        "pages": [
            _page_presentation(page)
            for page in pages
        ],
    }


def documents_presentation(
    documents: Sequence[DocumentAnalysisResult],
) -> list[dict[str, Any]]:
    return [
        document_presentation(document)
        for document in sorted(
            documents,
            key=lambda item: item.source_name,
        )
    ]


def format_document_presentation(
    presentation: Mapping[str, Any],
) -> str:
    lines = [
        (
            f"Dokument: {presentation['document_name']} "
            f"({presentation['verdict_label_de']})"
        ),
        (
            "Seiten: "
            f"{presentation['selected_page_count']} ausgewaehlt, "
            f"{presentation['expected_page_count']} erwartet"
        ),
    ]

    missing_pages = presentation.get("missing_pages") or []
    error_pages = presentation.get("error_pages") or []

    if missing_pages:
        lines.append(
            "Fehlende Seiten: "
            + ", ".join(str(value) for value in missing_pages)
        )

    if error_pages:
        lines.append(
            "Seiten mit Fehlerstatus: "
            + ", ".join(str(value) for value in error_pages)
        )

    pdf_summary = presentation.get("pdf_structure")
    workspace = presentation.get("forensic_workspace")

    if isinstance(workspace, Mapping):
        mode_label = (
            "Forensic"
            if workspace.get("forensic_mode_enabled")
            else "Standard"
        )
        lines.append(
            "Forensic Workspace: "
            f"{mode_label}, Bereiche "
            f"{len(workspace.get('evidence_areas', []))}, "
            "Rohinhalte standardmaessig verborgen"
        )

    if isinstance(pdf_summary, Mapping):
        coverage = (
            "vollstaendig"
            if pdf_summary.get("coverage_complete")
            else "unvollstaendig"
        )
        lines.append(
            f"PDF-Strukturabdeckung: {coverage}"
        )
        lines.append(
            "PDF-Seiten mit Kandidaten: "
            f"Overlay {pdf_summary.get('overlay_candidate_pages', [])}, "
            "Text/Overlay "
            f"{pdf_summary.get('text_overlay_candidate_pages', [])}, "
            f"Annotationen {pdf_summary.get('annotation_pages', [])}, "
            "Transparenz "
            f"{pdf_summary.get('transparency_state_pages', [])}, "
            f"Form-XObjects {pdf_summary.get('form_xobject_pages', [])}"
        )

        if pdf_summary.get("page_references_truncated"):
            lines.append(
                "Seitenreferenzen wurden fuer die Anzeige gekuerzt."
            )

        notice = presentation.get("pdf_candidate_notice")

        if notice:
            lines.append(str(notice))

    pdf_risk = presentation.get("pdf_structure_risk")
    document_history = presentation.get("document_history")
    evidence_graph = presentation.get("evidence_graph")
    explanations = presentation.get("forensic_explanations")
    correlations = presentation.get("forensic_correlations")
    confidence = presentation.get("forensic_confidence")
    investigation = presentation.get("investigation_plan")

    if isinstance(investigation, Mapping):
        summary = investigation.get("summary", {})
        lines.append(
            "Investigation plan: "
            f"{investigation.get('item_count', 0)} items, "
            f"estimated workload {summary.get('estimated_review_workload_minutes', 0)} minutes"
        )
        for item in investigation.get("items", [])[:5]:
            if isinstance(item, Mapping):
                lines.append(
                    f"- Investigation #{item.get('rank')}: "
                    f"{item.get('priority_level')} {item.get('category')} "
                    f"score={item.get('priority_score')} pages={item.get('related_pages')}; "
                    f"{item.get('reason_for_priority')} Action: {item.get('recommended_review_action')}"
                )

    if isinstance(confidence, Mapping):
        overall_confidence = confidence.get("overall")
        if isinstance(overall_confidence, Mapping):
            lines.append(
                "Overall review confidence: "
                f"{overall_confidence.get('score')} "
                f"[{overall_confidence.get('level')}], "
                f"coverage {overall_confidence.get('analysis_coverage')}, "
                f"uncertainty {overall_confidence.get('uncertainty')}"
            )
            positives = overall_confidence.get("positive_factors", [])
            negatives = overall_confidence.get("negative_factors", [])
            if positives:
                lines.append("- Confidence positive: " + ", ".join(str(value) for value in positives[:3]))
            if negatives:
                lines.append("- Confidence negative: " + ", ".join(str(value) for value in negatives[:3]))
        domain_sections = [
            section for section in confidence.get("sections", [])
            if isinstance(section, Mapping)
            and section.get("domain") != "overall_document_review_confidence"
        ]
        for section in sorted(domain_sections, key=lambda item: (-int(item.get("score", 0)), str(item.get("domain"))))[:3]:
            lines.append(
                "- Domain confidence: "
                f"{section.get('domain')}={section.get('score')} "
                f"[{section.get('level')}]"
            )

    if isinstance(correlations, Mapping):
        lines.append(
            "Forensic correlations: "
            f"{correlations.get('count', 0)} bounded review groups"
        )
        for correlation in correlations.get("correlations", [])[:5]:
            if isinstance(correlation, Mapping):
                lines.append(
                    "- Correlation: "
                    f"{correlation.get('category')} "
                    f"[{correlation.get('state')}; score "
                    f"{correlation.get('score')}; pages "
                    f"{correlation.get('related_pages')}]: "
                    f"{correlation.get('interpretation')}"
                )

    if isinstance(explanations, Mapping):
        lines.append(
            "Forensic explanations: "
            f"{explanations.get('count', 0)} deterministic review findings"
        )
        for explanation in explanations.get("explanations", [])[:5]:
            if isinstance(explanation, Mapping):
                lines.append(
                    "- Explanation: "
                    f"{explanation.get('title')} "
                    f"[{explanation.get('category')}; "
                    f"confidence {explanation.get('confidence')}]: "
                    f"{explanation.get('summary')}"
                )

    if isinstance(evidence_graph, Mapping):
        lines.append(
            "Evidence Graph: "
            f"{evidence_graph.get('node_count', 0)} Nodes, "
            f"{evidence_graph.get('edge_count', 0)} Edges"
        )
        category_counts = evidence_graph.get("category_counts")

        if isinstance(category_counts, Mapping):
            lines.append(
                "Evidence Graph Kategorien: "
                + ", ".join(
                    f"{key}={category_counts.get(key)}"
                    for key in sorted(category_counts)[:8]
                )
            )

    attachment_inventory = presentation.get("attachment_inventory")

    if (
        isinstance(attachment_inventory, Mapping)
        and attachment_inventory.get("attachment_count")
    ):
        kinds = attachment_inventory.get("kinds") or {}
        lines.append(
            "PDF-Anhänge: "
            f"{attachment_inventory.get('attachment_count')} "
            f"(eingebettet {attachment_inventory.get('embedded_count', 0)}, "
            f"Dokumente {attachment_inventory.get('embedded_document_count', 0)}) "
            + ", ".join(
                f"{kind}={kinds.get(kind)}"
                for kind in sorted(kinds)
            )
        )

    if isinstance(document_history, Mapping):
        lines.append(
            "PDF-Dokumenthistorie: "
            f"{document_history.get('status')} "
            f"Signale {document_history.get('signal_count', 0)}"
        )
        signals = document_history.get("signals")

        if isinstance(signals, list) and signals:
            lines.append(
                "PDF-Dokumenthistorie-Signale: "
                + ", ".join(
                    f"{signal.get('id')}={signal.get('count')}"
                    for signal in signals[:8]
                    if isinstance(signal, Mapping)
                    and signal.get("status") == "review"
                )
            )

        notice = document_history.get("notice")

        if notice:
            lines.append(str(notice))

    if isinstance(pdf_risk, Mapping):
        lines.append(
            "PDF-Strukturrisiko: "
            f"{pdf_risk.get('level_label_de')} "
            f"(Score {pdf_risk.get('score')})"
        )

        for reason in pdf_risk.get("reasons", [])[:5]:
            lines.append(
                f"- Risiko-Hinweis: {reason}"
            )

        certainty_notice = pdf_risk.get("certainty_notice")

        if certainty_notice:
            lines.append(str(certainty_notice))

    pdf_recoverability = presentation.get("pdf_recoverability")

    if isinstance(pdf_recoverability, Mapping):
        lines.append(
            "PDF-Recoverability: "
            f"{pdf_recoverability.get('status')} "
            f"auf Seiten "
            f"{pdf_recoverability.get('recoverable_pages', [])}, "
            f"Traces {pdf_recoverability.get('trace_count', 0)}"
        )
        context = pdf_recoverability.get("structure_context")

        if isinstance(context, Mapping):
            signals = context.get("signals")

            if isinstance(signals, list) and signals:
                lines.append(
                    "PDF-Recoverability-Struktursignale: "
                    + ", ".join(
                        f"{signal.get('id')}={signal.get('count')}"
                        for signal in signals[:8]
                        if isinstance(signal, Mapping)
                    )
                )

        notice = pdf_recoverability.get("notice")

        if notice:
            lines.append(str(notice))

    image_recoverability = presentation.get("image_recoverability")

    if isinstance(image_recoverability, Mapping):
        lines.append(
            "Image-Recoverability: "
            f"{image_recoverability.get('status')} "
            f"auf Seiten "
            f"{image_recoverability.get('candidate_pages', [])}, "
            f"Max-Score {image_recoverability.get('max_score', 0)}"
        )
        pages = image_recoverability.get("pages")

        if isinstance(pages, list):
            group_total = sum(
                int(page.get("candidate_group_count", 0))
                for page in pages
                if isinstance(page, Mapping)
            )
            lines.append(
                "Image-Recoverability Pipeline Competition: "
                f"{group_total} Kandidatengruppen"
            )
        notice = image_recoverability.get("notice")

        if notice:
            lines.append(str(notice))

    image_manipulation = presentation.get("image_manipulation")

    if isinstance(image_manipulation, Mapping):
        lines.append(
            "Image-Manipulation: "
            f"{image_manipulation.get('status')} "
            f"auf Seiten "
            f"{image_manipulation.get('review_pages', [])}, "
            "Review-Signale "
            f"{image_manipulation.get('max_review_signal_count', 0)}, "
            f"Regionen {image_manipulation.get('max_region_count', 0)}"
        )
        notice = image_manipulation.get("notice")

        if notice:
            lines.append(str(notice))

    scan_redaction = presentation.get("scan_redaction")

    if isinstance(scan_redaction, Mapping) and scan_redaction.get("box_count"):
        lines.append(format_scan_redaction_line(scan_redaction))

    obscured = presentation.get("obscured_text")

    if isinstance(obscured, Mapping) and (obscured.get("pixelated_count") or obscured.get("blurred_count")):
        lines.append(format_obscured_line(obscured))

    findings = presentation.get("cross_page_findings") or []

    if findings:
        lines.append("Dokumentweite Befunde:")

        for finding in findings:
            pages = finding.get("pages", [])
            suffix = (
                " (gekuerzt)"
                if finding.get("pages_truncated")
                else ""
            )
            lines.append(
                "- "
                f"{finding.get('code')}: "
                f"{finding.get('title')} "
                f"[Seiten: {pages}{suffix}; "
                f"{finding.get('severity')}/"
                f"{finding.get('evidence')}]"
            )

    lines.append("Seitenuebersicht:")

    for page in presentation.get("pages", []):
        risk = page.get("pdf_structure_risk")
        risk_text = ""

        if isinstance(risk, Mapping):
            risk_text = (
                f", PDF-Risiko {risk.get('level')} "
                f"{risk.get('score')}"
            )

        recoverability = page.get("pdf_recoverability")
        recoverability_text = ""

        if isinstance(recoverability, Mapping):
            recoverability_text = (
                ", PDF-Recoverability "
                f"{recoverability.get('status')} "
                f"{recoverability.get('fragment_count')}, "
                f"Traces {recoverability.get('trace_count', 0)}"
            )

        image_forensics = page.get("image_forensics")
        image_forensics_text = ""

        if isinstance(image_forensics, Mapping):
            image_forensics_text = (
                ", Image-Forensics "
                f"{image_forensics.get('status')} "
                f"Signale {image_forensics.get('signal_count', 0)}"
            )

        image_recoverability = page.get("image_recoverability")
        image_recoverability_text = ""

        if isinstance(image_recoverability, Mapping):
            groups = image_recoverability.get("candidate_groups")
            group_count = (
                groups.get("group_count", 0)
                if isinstance(groups, Mapping)
                else 0
            )
            image_recoverability_text = (
                ", Image-Recoverability "
                f"{image_recoverability.get('status')} "
                f"Kandidaten "
                f"{image_recoverability.get('candidate_count', 0)}, "
                f"Gruppen {group_count}, "
                f"Score {image_recoverability.get('best_score', 0)}"
            )

        image_manipulation = page.get("image_manipulation")
        image_manipulation_text = ""

        if isinstance(image_manipulation, Mapping):
            image_manipulation_text = (
                ", Image-Manipulation "
                f"{image_manipulation.get('status')} "
                "Review-Signale "
                f"{image_manipulation.get('review_signal_count', 0)}, "
                f"Regionen {image_manipulation.get('region_count', 0)}"
            )

        scan_redaction = page.get("scan_redaction")

        if isinstance(scan_redaction, Mapping) and scan_redaction.get("box_count"):
            image_manipulation_text += (
                ", Scan-Schwärzungen "
                f"{scan_redaction.get('status')} "
                f"Balken {scan_redaction.get('box_count', 0)}, "
                f"mit Struktur {scan_redaction.get('structure_box_count', 0)}"
            )

        lines.append(
            "- Seite "
            f"{page.get('page_number')}: "
            f"{page.get('verdict_label_de')} "
            f"(Status {page.get('status')}, "
            f"Befunde {page.get('finding_codes')}, "
            f"Warnungen {page.get('warning_count')}, "
            f"Fehler {page.get('error_count')}"
            f"{risk_text}"
            f"{recoverability_text}"
            f"{image_forensics_text}"
            f"{image_recoverability_text}"
            f"{image_manipulation_text})"
        )

    return "\n".join(lines)


def format_documents_presentation(
    documents: Sequence[DocumentAnalysisResult],
) -> str:
    presentations = documents_presentation(documents)

    if not presentations:
        return "Keine Dokumentergebnisse vorhanden."

    return "\n\n".join(
        format_document_presentation(presentation)
        for presentation in presentations
    )
