from __future__ import annotations

from typing import Any, Mapping, Sequence

from forensic_suite.core.forensic_mode import (
    ForensicModePolicy,
    forensic_mode_policy,
    policy_from_mapping,
)


PDF_RECOVERABILITY = "pdf_recoverability"
IMAGE_FORENSICS = "image_forensics"
IMAGE_RECOVERABILITY = "image_recoverability"
IMAGE_MANIPULATION = "image_manipulation"
DOCUMENT_HISTORY = "document_history"
UNIFIED_WORKSPACE = "unified_workspace"
EXPLAINABLE_FORENSICS = "explainable_forensics"
FORENSIC_CORRELATION = "forensic_correlation"
FORENSIC_CONFIDENCE = "forensic_confidence"
INVESTIGATION_ENGINE = "investigation_engine"

EVIDENCE_AREAS = (
    PDF_RECOVERABILITY,
    IMAGE_FORENSICS,
    IMAGE_RECOVERABILITY,
    IMAGE_MANIPULATION,
    DOCUMENT_HISTORY,
    UNIFIED_WORKSPACE,
    EXPLAINABLE_FORENSICS,
    FORENSIC_CORRELATION,
    FORENSIC_CONFIDENCE,
    INVESTIGATION_ENGINE,
)

EXTENSION_POINTS = {
    PDF_RECOVERABILITY: (
        "clipping_paths",
        "soft_masks",
        "image_masks",
        "nested_form_xobjects",
        "optional_content_groups",
        "incremental_updates",
        "object_streams",
        "xref_anomalies",
    ),
    IMAGE_FORENSICS: (
        "ela",
        "noise_analysis",
        "clone_detection",
        "histogram_channel_analysis",
        "resampling_indicators",
    ),
    IMAGE_RECOVERABILITY: (
        "deterministic_enhancement_pipelines",
        "objective_ocr_comparison",
        "pipeline_competition",
        "candidate_ranking",
        "explicit_export",
    ),
    IMAGE_MANIPULATION: (
        "error_level_analysis",
        "jpeg_grid_indicators",
        "noise_inconsistency",
        "sharpness_inconsistency",
        "alpha_inconsistency",
        "resampling_indicators",
        "copy_move_candidates",
    ),
    DOCUMENT_HISTORY: (
        "embedded_files",
        "metadata_revisions",
        "incremental_pdf_revisions",
        "deleted_unused_objects",
        "javascript_actions",
        "attachment_inventory",
    ),
    UNIFIED_WORKSPACE: (
        "unified_finding_timeline",
        "evidence_categories",
        "page_object_references",
        "confidence_reason_model",
        "presentation_policy",
    ),
    EXPLAINABLE_FORENSICS: (
        "deterministic_explanations",
        "evidence_support_edges",
        "ranked_review_actions",
        "safe_standard_and_forensic_views",
    ),
    FORENSIC_CORRELATION: (
        "independent_signal_taxonomy",
        "bounded_correlation_groups",
        "shared_region_review_priority",
        "correlation_graph_edges",
    ),
    FORENSIC_CONFIDENCE: (
        "multidimensional_confidence",
        "domain_separation",
        "coverage_and_uncertainty",
        "factor_breakdown",
    ),
    INVESTIGATION_ENGINE: (
        "prioritized_review_plan",
        "deduplicated_review_targets",
        "completion_criteria",
        "bounded_review_workload",
    ),
}


def _safe_pages(values: Sequence[Any] | None) -> list[int]:
    pages = set()

    for value in values or ():
        try:
            page = int(value)
        except (TypeError, ValueError, OverflowError):
            continue

        if page >= 1:
            pages.add(page)

    return sorted(pages)


def workspace_extension_inventory() -> list[dict[str, Any]]:
    return [
        {
            "area": area,
            "status": "foundation",
            "extension_points": [
                {
                    "id": extension,
                    "status": "planned",
                }
                for extension in EXTENSION_POINTS[area]
            ],
        }
        for area in EVIDENCE_AREAS
    ]


def build_forensic_workspace_metadata(
    *,
    source_kind: str,
    selected_pages: Sequence[Any] = (),
    mode_policy: ForensicModePolicy | None = None,
) -> dict[str, Any]:
    policy = mode_policy or forensic_mode_policy()

    return {
        "schema": "forensic_workspace_v1",
        "mode": policy.mode,
        "forensic_mode_enabled": policy.enabled,
        "raw_content_enabled": policy.raw_content_enabled,
        "debug_details_enabled": policy.debug_details_enabled,
        "source_kind": str(source_kind or "unknown"),
        "selected_pages": _safe_pages(selected_pages),
        "evidence_areas": workspace_extension_inventory(),
        "presentation_policy": {
            "standard_output_privacy_safe": True,
            "raw_content_default_visible": False,
            "debug_details_default_visible": False,
            "requires_explicit_export_for_raw_content": True,
        },
        "notice": (
            "Forensic mode permits deeper local expert analysis, "
            "but standard presentation remains privacy-safe and "
            "does not prove that every redaction is reversible."
        ),
    }


def sanitized_forensic_workspace(
    value: Mapping[str, Any] | None,
) -> dict[str, Any] | None:
    if not isinstance(value, Mapping):
        return None

    policy = policy_from_mapping(value)
    areas = value.get("evidence_areas")

    if not isinstance(areas, list):
        areas = workspace_extension_inventory()

    safe_areas = []

    for area in areas:
        if not isinstance(area, Mapping):
            continue

        area_id = str(area.get("area", ""))

        if area_id not in EVIDENCE_AREAS:
            continue

        extensions = area.get("extension_points")

        if not isinstance(extensions, list):
            extensions = []

        safe_areas.append(
            {
                "area": area_id,
                "status": str(
                    area.get("status", "foundation")
                ),
                "extension_points": [
                    {
                        "id": str(
                            extension.get("id", "")
                        ),
                        "status": str(
                            extension.get("status", "planned")
                        ),
                    }
                    for extension in extensions
                    if isinstance(extension, Mapping)
                    and str(extension.get("id", ""))
                    in EXTENSION_POINTS[area_id]
                ],
            }
        )

    by_area = {
        area["area"]: area
        for area in safe_areas
    }
    ordered_areas = [
        by_area.get(area)
        or {
            "area": area,
            "status": "foundation",
            "extension_points": [
                {
                    "id": extension,
                    "status": "planned",
                }
                for extension in EXTENSION_POINTS[area]
            ],
        }
        for area in EVIDENCE_AREAS
    ]

    return {
        "schema": "forensic_workspace_v1",
        "mode": policy.mode,
        "forensic_mode_enabled": policy.enabled,
        "raw_content_enabled": policy.raw_content_enabled,
        "debug_details_enabled": policy.debug_details_enabled,
        "source_kind": str(value.get("source_kind", "unknown")),
        "selected_pages": _safe_pages(
            value.get("selected_pages", [])
        ),
        "evidence_areas": ordered_areas,
        "presentation_policy": {
            "standard_output_privacy_safe": True,
            "raw_content_default_visible": False,
            "debug_details_default_visible": False,
            "requires_explicit_export_for_raw_content": True,
        },
        "notice": (
            "Forensic mode permits deeper local expert analysis, "
            "but standard presentation remains privacy-safe and "
            "does not prove that every redaction is reversible."
        ),
    }
