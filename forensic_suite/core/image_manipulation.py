from __future__ import annotations

from typing import Any, Mapping


IMAGE_MANIPULATION_SCHEMA = "image_manipulation_page_v1"
IMAGE_MANIPULATION_DOCUMENT_SCHEMA = (
    "image_manipulation_document_summary_v1"
)

STATUS_NO_SIGNIFICANT_SIGNAL = "no_significant_signal"
STATUS_WEAK_REVIEW_SIGNAL = "weak_review_signal"
STATUS_REVIEW_REQUIRED = "review_required"
STATUS_MULTIPLE_INCONSISTENCY_SIGNALS = (
    "multiple_inconsistency_signals"
)
STATUS_UNSUPPORTED = "unsupported"

IMAGE_MANIPULATION_STATUSES = {
    STATUS_NO_SIGNIFICANT_SIGNAL,
    STATUS_WEAK_REVIEW_SIGNAL,
    STATUS_REVIEW_REQUIRED,
    STATUS_MULTIPLE_INCONSISTENCY_SIGNALS,
    STATUS_UNSUPPORTED,
}

IMAGE_MANIPULATION_REVIEW_STATUSES = {
    STATUS_WEAK_REVIEW_SIGNAL,
    STATUS_REVIEW_REQUIRED,
    STATUS_MULTIPLE_INCONSISTENCY_SIGNALS,
}

IMAGE_MANIPULATION_NOTICE = (
    "Independent image inconsistencies were detected and require "
    "contextual forensic review. This is not proof of manipulation."
)

MAX_IMAGE_MANIPULATION_REGIONS = 12
MAX_COPY_MOVE_CANDIDATES = 8
MAX_IMAGE_MANIPULATION_REASON_CODES = 12
MAX_REGION_GEOMETRY_VALUE = 1_000_000_000


def _non_negative_int(value: Any) -> int:
    try:
        number = int(value)
    except (TypeError, ValueError, OverflowError):
        return 0

    return max(0, min(number, MAX_REGION_GEOMETRY_VALUE))


def _safe_float(
    value: Any,
    *,
    minimum: float | None = None,
    maximum: float | None = None,
) -> float:
    try:
        number = float(value)
    except (TypeError, ValueError, OverflowError):
        return 0.0

    if not (number == number) or number in {
        float("inf"),
        float("-inf"),
    }:
        return 0.0

    if minimum is not None:
        number = max(minimum, number)

    if maximum is not None:
        number = min(maximum, number)

    return round(number, 6)


def _safe_region(region: Mapping[str, Any]) -> dict[str, Any]:
    bbox = region.get("bbox")

    if not isinstance(bbox, (list, tuple)) or len(bbox) != 4:
        bbox = [0, 0, 0, 0]

    return {
        "region_id": str(region.get("region_id", ""))[:80],
        "bbox": [
            _non_negative_int(value)
            for value in bbox[:4]
        ],
        "signal_type": str(region.get("signal_type", ""))[:64],
        "score": _safe_float(region.get("score"), minimum=0.0),
        "confidence": str(region.get("confidence", "low"))[:32],
        "reason_code": str(region.get("reason_code", ""))[:80],
    }


def _safe_ela(value: Any) -> dict[str, Any]:
    data = value if isinstance(value, Mapping) else {}
    return {
        "state": str(data.get("state", STATUS_UNSUPPORTED)),
        "supported": bool(data.get("supported")),
        "mean_difference": _safe_float(
            data.get("mean_difference"),
            minimum=0.0,
        ),
        "p95_difference": _safe_float(
            data.get("p95_difference"),
            minimum=0.0,
        ),
        "max_difference": _safe_float(
            data.get("max_difference"),
            minimum=0.0,
            maximum=255.0,
        ),
        "regional_inconsistency_count": _non_negative_int(
            data.get("regional_inconsistency_count")
        ),
        "reason_code": str(data.get("reason_code", ""))[:80],
    }


def _safe_jpeg(value: Any) -> dict[str, Any]:
    data = value if isinstance(value, Mapping) else {}
    return {
        "state": str(data.get("state", STATUS_UNSUPPORTED)),
        "source_format": str(data.get("source_format", "unknown"))[:32],
        "jpeg_detected": bool(data.get("jpeg_detected")),
        "supported": bool(data.get("supported")),
        "quantization_table_count": _non_negative_int(
            data.get("quantization_table_count")
        ),
        "quantization_fingerprint_hash": str(
            data.get("quantization_fingerprint_hash", "")
        )[:64],
        "block_grid_score": _safe_float(
            data.get("block_grid_score"),
            minimum=0.0,
        ),
        "recompression_score": _safe_float(data.get("recompression_score"), minimum=0.0),
        "recompression_difference_scores": [
            _safe_float(item, minimum=0.0)
            for item in data.get("recompression_difference_scores", [])[:3]
        ],
        "possible_double_compression_signal": bool(
            data.get("possible_double_compression_signal")
        ),
        "reason_code": str(data.get("reason_code", ""))[:80],
    }


def _safe_numeric_signal(value: Any) -> dict[str, Any]:
    data = value if isinstance(value, Mapping) else {}
    return {
        "state": str(data.get("state", STATUS_NO_SIGNIFICANT_SIGNAL)),
        "global_estimate": _safe_float(
            data.get("global_estimate"),
            minimum=0.0,
        ),
        "regional_mean": _safe_float(
            data.get("regional_mean"),
            minimum=0.0,
        ),
        "regional_std": _safe_float(
            data.get("regional_std"),
            minimum=0.0,
        ),
        "inconsistency_score": _safe_float(
            data.get("inconsistency_score"),
            minimum=0.0,
        ),
        "regional_inconsistency_count": _non_negative_int(
            data.get("regional_inconsistency_count")
        ),
        "reason_code": str(data.get("reason_code", ""))[:80],
    }


def _safe_alpha(value: Any) -> dict[str, Any]:
    data = value if isinstance(value, Mapping) else {}
    return {
        "state": str(data.get("state", STATUS_NO_SIGNIFICANT_SIGNAL)),
        "alpha_channel_present": bool(
            data.get("alpha_channel_present")
        ),
        "non_opaque_pixel_count": _non_negative_int(
            data.get("non_opaque_pixel_count")
        ),
        "non_opaque_pixel_ratio": _safe_float(
            data.get("non_opaque_pixel_ratio"),
            minimum=0.0,
            maximum=1.0,
        ),
        "abrupt_boundary_score": _safe_float(
            data.get("abrupt_boundary_score"),
            minimum=0.0,
            maximum=1.0,
        ),
        "boundary_region_count": _non_negative_int(
            data.get("boundary_region_count")
        ),
        "reason_code": str(data.get("reason_code", ""))[:80],
    }


def _safe_extension(value: Any, *, default_reason: str) -> dict[str, Any]:
    data = value if isinstance(value, Mapping) else {}
    result = {
        "state": str(data.get("state", STATUS_UNSUPPORTED)),
        "supported": bool(data.get("supported")),
        "score": _safe_float(data.get("score"), minimum=0.0),
        "candidate_count": _non_negative_int(
            data.get("candidate_count")
        ),
        "reason_code": str(
            data.get("reason_code", default_reason)
        )[:80],
    }
    result["horizontal_score"] = _safe_float(
        data.get("horizontal_score"), minimum=0.0, maximum=1.0
    )
    result["vertical_score"] = _safe_float(
        data.get("vertical_score"), minimum=0.0, maximum=1.0
    )
    result["localized_inconsistency_score"] = _safe_float(
        data.get("localized_inconsistency_score"), minimum=0.0, maximum=1.0
    )
    result["localized_candidate_count"] = _non_negative_int(
        data.get("localized_candidate_count")
    )
    result["global_periodicity_informational"] = bool(
        data.get("global_periodicity_informational")
    )
    result["raw_match_count"] = min(
        _non_negative_int(data.get("raw_match_count")),
        MAX_REGION_GEOMETRY_VALUE,
    )
    result["unique_neighborhood_support"] = min(
        _non_negative_int(data.get("unique_neighborhood_support")),
        MAX_REGION_GEOMETRY_VALUE,
    )
    result["displacement_diversity"] = min(
        _non_negative_int(data.get("displacement_diversity")),
        MAX_REGION_GEOMETRY_VALUE,
    )
    result["dominant_displacement_support"] = min(
        _non_negative_int(data.get("dominant_displacement_support")),
        MAX_REGION_GEOMETRY_VALUE,
    )
    result["dominant_cluster_density"] = _safe_float(
        data.get("dominant_cluster_density"), minimum=0.0, maximum=1.0
    )
    result["distinctive_neighborhood_support"] = min(
        _non_negative_int(data.get("distinctive_neighborhood_support")),
        MAX_REGION_GEOMETRY_VALUE,
    )
    result["coherent_displacement_count"] = min(
        _non_negative_int(data.get("coherent_displacement_count")),
        MAX_REGION_GEOMETRY_VALUE,
    )
    result["broad_bucket_count"] = min(
        _non_negative_int(data.get("broad_bucket_count")),
        MAX_REGION_GEOMETRY_VALUE,
    )
    result["scaled_cluster_support"] = min(
        _non_negative_int(data.get("scaled_cluster_support")),
        MAX_REGION_GEOMETRY_VALUE,
    )
    result["scale_ratio"] = _safe_float(
        data.get("scale_ratio"), minimum=0.0, maximum=4.0
    )
    result["repeated_pattern_context"] = bool(
        data.get("repeated_pattern_context")
    )
    candidates = []
    for item in data.get("candidates", [])[:MAX_COPY_MOVE_CANDIDATES]:
        if not isinstance(item, Mapping):
            continue
        source = item.get("source_bbox")
        target = item.get("target_bbox")
        displacement = item.get("displacement")
        if not (isinstance(source, (list, tuple)) and len(source) == 4
                and isinstance(target, (list, tuple)) and len(target) == 4
                and isinstance(displacement, (list, tuple))
                and len(displacement) == 2):
            continue
        candidates.append({
            "candidate_id": str(item.get("candidate_id", ""))[:80],
            "source_bbox": [_non_negative_int(v) for v in source],
            "target_bbox": [_non_negative_int(v) for v in target],
            "similarity_score": _safe_float(
                item.get("similarity_score"), minimum=0.0, maximum=1.0
            ),
            "neighborhood_entropy": _safe_float(
                item.get("neighborhood_entropy"), minimum=0.0
            ),
            "displacement": [int(max(-MAX_REGION_GEOMETRY_VALUE,
                min(MAX_REGION_GEOMETRY_VALUE, int(v)))) for v in displacement],
            "support_count": _non_negative_int(item.get("support_count")),
            "reason_code": str(item.get("reason_code", ""))[:80],
        })
    candidates.sort(key=lambda item: item["candidate_id"])
    result["candidates"] = candidates
    result["candidate_count"] = len(candidates)
    return result


def image_manipulation_payload(
    *,
    status: str,
    width: int,
    height: int,
    ela: Mapping[str, Any] | None = None,
    jpeg: Mapping[str, Any] | None = None,
    noise: Mapping[str, Any] | None = None,
    sharpness: Mapping[str, Any] | None = None,
    alpha: Mapping[str, Any] | None = None,
    resampling: Mapping[str, Any] | None = None,
    copy_move: Mapping[str, Any] | None = None,
    regions: list[Mapping[str, Any]] | None = None,
    signal_count: int = 0,
    review_signal_count: int = 0,
    reason_codes: list[str] | None = None,
) -> dict[str, Any]:
    if status not in IMAGE_MANIPULATION_STATUSES:
        status = STATUS_UNSUPPORTED

    safe_regions = [
        region
        for region in (
            _safe_region(region)
            for region in (regions or [])[:MAX_IMAGE_MANIPULATION_REGIONS]
            if isinstance(region, Mapping)
        )
        if region["region_id"] and region["bbox"][2] and region["bbox"][3]
    ]
    safe_regions.sort(
        key=lambda region: (
            region["signal_type"],
            region["bbox"],
            region["region_id"],
        )
    )

    return {
        "schema": IMAGE_MANIPULATION_SCHEMA,
        "status": status,
        "width": _non_negative_int(width),
        "height": _non_negative_int(height),
        "pixel_count": _non_negative_int(width) * _non_negative_int(height),
        "signal_count": _non_negative_int(signal_count),
        "review_signal_count": _non_negative_int(review_signal_count),
        "region_count": len(safe_regions),
        "reason_codes": [
            str(reason)[:80]
            for reason in (reason_codes or [])[
                :MAX_IMAGE_MANIPULATION_REASON_CODES
            ]
            if str(reason)
        ],
        "ela": _safe_ela(ela),
        "jpeg": _safe_jpeg(jpeg),
        "noise": _safe_numeric_signal(noise),
        "sharpness": _safe_numeric_signal(sharpness),
        "alpha": _safe_alpha(alpha),
        "resampling": _safe_extension(
            resampling,
            default_reason="resampling_indicator_not_robust_phase1",
        ),
        "copy_move": _safe_extension(
            copy_move,
            default_reason="copy_move_detection_not_robust_phase1",
        ),
        "regions": safe_regions,
        "notice": IMAGE_MANIPULATION_NOTICE,
    }


def sanitized_image_manipulation(
    value: Mapping[str, Any] | None,
) -> dict[str, Any] | None:
    if not isinstance(value, Mapping):
        return None

    return image_manipulation_payload(
        status=str(value.get("status", STATUS_UNSUPPORTED)),
        width=_non_negative_int(value.get("width")),
        height=_non_negative_int(value.get("height")),
        ela=value.get("ela") if isinstance(value.get("ela"), Mapping) else {},
        jpeg=(
            value.get("jpeg")
            if isinstance(value.get("jpeg"), Mapping)
            else {}
        ),
        noise=(
            value.get("noise")
            if isinstance(value.get("noise"), Mapping)
            else {}
        ),
        sharpness=(
            value.get("sharpness")
            if isinstance(value.get("sharpness"), Mapping)
            else {}
        ),
        alpha=(
            value.get("alpha")
            if isinstance(value.get("alpha"), Mapping)
            else {}
        ),
        resampling=(
            value.get("resampling")
            if isinstance(value.get("resampling"), Mapping)
            else {}
        ),
        copy_move=(
            value.get("copy_move")
            if isinstance(value.get("copy_move"), Mapping)
            else {}
        ),
        regions=(
            value.get("regions")
            if isinstance(value.get("regions"), list)
            else []
        ),
        signal_count=_non_negative_int(value.get("signal_count")),
        review_signal_count=_non_negative_int(
            value.get("review_signal_count")
        ),
        reason_codes=(
            value.get("reason_codes")
            if isinstance(value.get("reason_codes"), list)
            else []
        ),
    )
