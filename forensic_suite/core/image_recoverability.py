from __future__ import annotations

import hashlib
import re
from typing import Any, Mapping

from forensic_suite.core.pipeline_competition import (
    sanitized_pipeline_competition,
)


IMAGE_RECOVERABILITY_SCHEMA = "image_recoverability_page_v1"
IMAGE_RECOVERABILITY_NOTICE = (
    "Image recoverability uses deterministic classical image "
    "enhancements and objective OCR comparison. OCR candidates require "
    "human validation and are not confirmed recovery."
)

STATUS_NO_IMPROVEMENT = "no_improvement"
STATUS_WEAK_CANDIDATE = "weak_candidate"
STATUS_POSSIBLE_RECOVERY = "possible_recovery"
STATUS_MULTI_PIPELINE_SUPPORT = "multi_pipeline_support"
STATUS_REVIEW_REQUIRED = "review_required"
STATUS_UNSUPPORTED = "unsupported"

IMAGE_RECOVERABILITY_STATUSES = {
    STATUS_NO_IMPROVEMENT,
    STATUS_WEAK_CANDIDATE,
    STATUS_POSSIBLE_RECOVERY,
    STATUS_MULTI_PIPELINE_SUPPORT,
    STATUS_REVIEW_REQUIRED,
    STATUS_UNSUPPORTED,
}

MAX_IMAGE_RECOVERABILITY_PIPELINES = 30
MAX_IMAGE_RECOVERABILITY_CANDIDATES = 10
MAX_MASKED_PREVIEW = 80
MAX_REGIONAL_CANDIDATES = 8

TOKEN_RE = re.compile(r"[^\W_][\w.-]*", re.UNICODE)


def _non_negative_int(value: Any) -> int:
    try:
        number = int(value)
    except (TypeError, ValueError, OverflowError):
        return 0

    return max(0, number)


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


def normalize_ocr_text(text: str) -> str:
    tokens = TOKEN_RE.findall(str(text or "").casefold())
    return " ".join(tokens)


def ocr_tokens(text: str) -> list[str]:
    return TOKEN_RE.findall(str(text or ""))


def text_sha256(text: str) -> str:
    normalized = normalize_ocr_text(text)

    if not normalized:
        return ""

    return hashlib.sha256(
        normalized.encode("utf-8")
    ).hexdigest()


def masked_preview(text: str, *, limit: int = MAX_MASKED_PREVIEW) -> str:
    clean = " ".join(str(text or "").split())

    if not clean:
        return ""

    clean = clean[:limit]

    visible = [
        index
        for index, character in enumerate(clean)
        if character.isalnum()
    ][:2]

    output = []

    for index, character in enumerate(clean):
        if character.isspace():
            output.append(" ")
        elif index in visible:
            output.append(character)
        elif character.isalnum():
            output.append("*")
        else:
            output.append(character)

    return "".join(output)


def image_recoverability_payload(
    *,
    status: str,
    width: int,
    height: int,
    pipeline_count: int,
    baseline_pipeline_ids: list[str],
    best_pipeline_id: str = "",
    best_score: float = 0.0,
    candidates: list[Mapping[str, Any]] | None = None,
    candidate_groups: Mapping[str, Any] | None = None,
    pipelines: list[Mapping[str, Any]] | None = None,
    adaptive_selection: Mapping[str, Any] | None = None,
    regional_candidates: list[Mapping[str, Any]] | None = None,
    reason: str = "",
) -> dict[str, Any]:
    if status not in IMAGE_RECOVERABILITY_STATUSES:
        status = STATUS_UNSUPPORTED

    safe_candidates = [
        _safe_candidate(candidate)
        for candidate in (candidates or [])[:MAX_IMAGE_RECOVERABILITY_CANDIDATES]
        if isinstance(candidate, Mapping)
    ]
    safe_pipelines = [
        _safe_pipeline(pipeline)
        for pipeline in (pipelines or [])[:MAX_IMAGE_RECOVERABILITY_PIPELINES]
        if isinstance(pipeline, Mapping)
    ]
    safe_competition = sanitized_pipeline_competition(
        candidate_groups
        if isinstance(candidate_groups, Mapping)
        else None
    )

    return {
        "schema": IMAGE_RECOVERABILITY_SCHEMA,
        "status": status,
        "width": _non_negative_int(width),
        "height": _non_negative_int(height),
        "pixel_count": _non_negative_int(width) * _non_negative_int(height),
        "pipeline_count": min(
            _non_negative_int(pipeline_count),
            MAX_IMAGE_RECOVERABILITY_PIPELINES,
        ),
        "baseline_pipeline_ids": [
            str(pipeline_id)
            for pipeline_id in baseline_pipeline_ids[:4]
        ],
        "best_pipeline_id": str(best_pipeline_id),
        "best_score": _safe_float(best_score, minimum=0.0),
        "candidate_count": len(safe_candidates),
        "candidates": sorted(
            safe_candidates,
            key=lambda item: (
                -item["score"],
                item["pipeline_id"],
            ),
        ),
        "candidate_groups": safe_competition,
        "pipelines": sorted(
            safe_pipelines,
            key=lambda item: item["pipeline_id"],
        ),
        "adaptive_selection": _safe_selection(adaptive_selection),
        "regional_candidates": [
            _safe_regional_candidate(item)
            for item in (regional_candidates or [])[:MAX_REGIONAL_CANDIDATES]
            if isinstance(item, Mapping)
        ],
        "reason": str(reason),
        "notice": IMAGE_RECOVERABILITY_NOTICE,
    }


def _safe_selection(value: Any) -> dict[str, Any]:
    data = value if isinstance(value, Mapping) else {}
    return {
        "preset": str(data.get("preset", "expert"))[:16],
        "selected_pipeline_ids": [str(item)[:80] for item in data.get("selected_pipeline_ids", [])[:MAX_IMAGE_RECOVERABILITY_PIPELINES]],
        "pipeline_reasons": {
            str(key)[:80]: [str(reason)[:80] for reason in reasons[:8]]
            for key, reasons in list(data.get("pipeline_reasons", {}).items())[:MAX_IMAGE_RECOVERABILITY_PIPELINES]
            if isinstance(reasons, list)
        },
        "selected_count": min(_non_negative_int(data.get("selected_count")), MAX_IMAGE_RECOVERABILITY_PIPELINES),
        "limit": min(_non_negative_int(data.get("limit")), MAX_IMAGE_RECOVERABILITY_PIPELINES),
        "reason_codes": [str(item)[:80] for item in data.get("reason_codes", [])[:12]],
    }


def _safe_regional_candidate(value: Mapping[str, Any]) -> dict[str, Any]:
    bbox = value.get("bbox", [])
    return {
        "region_id": str(value.get("region_id", ""))[:80],
        "bbox": [_non_negative_int(item) for item in bbox[:4]] if isinstance(bbox, (list, tuple)) else [],
        "state": str(value.get("state", "no_candidate"))[:48],
        "supporting_pipeline_ids": [str(item)[:80] for item in value.get("supporting_pipeline_ids", [])[:12]],
        "transformation_families": [str(item)[:48] for item in value.get("transformation_families", [])[:8]],
        "masked_preview": str(value.get("masked_preview", ""))[:MAX_MASKED_PREVIEW],
        "candidate_hash": str(value.get("candidate_hash", ""))[:64],
        "token_count": _non_negative_int(value.get("token_count")),
        "character_count": _non_negative_int(value.get("character_count")),
        "mean_confidence": _safe_float(value.get("mean_confidence"), minimum=0.0, maximum=100.0),
        "max_confidence": _safe_float(value.get("max_confidence"), minimum=0.0, maximum=100.0),
        "consistency_score": _safe_float(value.get("consistency_score"), minimum=0.0, maximum=100.0),
        "stability_score": _safe_float(value.get("stability_score"), minimum=0.0, maximum=100.0),
        "baseline_comparison": _safe_float(value.get("baseline_comparison")),
        "selection_reasons": [str(item)[:80] for item in value.get("selection_reasons", [])[:8]],
    }


def _safe_candidate(candidate: Mapping[str, Any]) -> dict[str, Any]:
    status = str(candidate.get("status", STATUS_REVIEW_REQUIRED))

    if status not in IMAGE_RECOVERABILITY_STATUSES:
        status = STATUS_REVIEW_REQUIRED

    return {
        "pipeline_id": str(candidate.get("pipeline_id", "")),
        "group_id": str(candidate.get("group_id", "")),
        "status": status,
        "score": _safe_float(candidate.get("score"), minimum=0.0),
        "text_sha256": str(candidate.get("text_sha256", ""))[:64],
        "masked_preview": str(candidate.get("masked_preview", ""))[
            :MAX_MASKED_PREVIEW
        ],
        "text_length": _non_negative_int(candidate.get("text_length")),
        "word_count": _non_negative_int(candidate.get("word_count")),
        "mean_confidence": _safe_float(
            candidate.get("mean_confidence"),
            minimum=0.0,
            maximum=100.0,
        ),
        "high_confidence_token_count": _non_negative_int(
            candidate.get("high_confidence_token_count")
        ),
        "confidence_improvement": _safe_float(
            candidate.get("confidence_improvement")
        ),
        "high_confidence_token_improvement": _non_negative_int(
            candidate.get("high_confidence_token_improvement")
        ),
        "consistent_pipeline_count": _non_negative_int(
            candidate.get("consistent_pipeline_count")
        ),
        "alphanumeric_ratio": _safe_float(
            candidate.get("alphanumeric_ratio"), minimum=0.0, maximum=1.0
        ),
        "symbol_ratio": _safe_float(
            candidate.get("symbol_ratio"), minimum=0.0, maximum=1.0
        ),
        "token_diversity": _safe_float(
            candidate.get("token_diversity"), minimum=0.0, maximum=1.0
        ),
        "single_character_token_ratio": _safe_float(
            candidate.get("single_character_token_ratio"),
            minimum=0.0,
            maximum=1.0,
        ),
        "meaningful_token_count": _non_negative_int(
            candidate.get("meaningful_token_count")
        ),
        "character_transition_entropy": _safe_float(
            candidate.get("character_transition_entropy"), minimum=0.0
        ),
        "punctuation_ratio": _safe_float(
            candidate.get("punctuation_ratio"), minimum=0.0, maximum=1.0
        ),
        "unique_character_ratio": _safe_float(
            candidate.get("unique_character_ratio"), minimum=0.0, maximum=1.0
        ),
        "character_transition_diversity": _safe_float(
            candidate.get("character_transition_diversity"),
            minimum=0.0,
            maximum=1.0,
        ),
        "repeated_token_ratio": _safe_float(
            candidate.get("repeated_token_ratio"), minimum=0.0, maximum=1.0
        ),
        "longest_repeated_character_run": _non_negative_int(
            candidate.get("longest_repeated_character_run")
        ),
        "periodic_character_score": _safe_float(
            candidate.get("periodic_character_score"),
            minimum=0.0,
            maximum=1.0,
        ),
        "repetition_penalty": _safe_float(
            candidate.get("repetition_penalty"), minimum=0.0
        ),
        "reason_codes": [
            str(reason)
            for reason in candidate.get("reason_codes", [])[:8]
            if str(reason)
        ],
    }


def _safe_pipeline(pipeline: Mapping[str, Any]) -> dict[str, Any]:
    status = str(pipeline.get("status", "error"))

    if status not in {"success", "error"}:
        status = "error"

    return {
        "pipeline_id": str(pipeline.get("pipeline_id", "")),
        "transformation_family": str(
            pipeline.get("transformation_family", "")
        ),
        "steps": [
            str(step)
            for step in pipeline.get("steps", [])[:8]
        ],
        "status": status,
        "runtime_ms": _safe_float(
            pipeline.get("runtime_ms"),
            minimum=0.0,
        ),
        "width": _non_negative_int(pipeline.get("width")),
        "height": _non_negative_int(pipeline.get("height")),
        "text_length": _non_negative_int(pipeline.get("text_length")),
        "word_count": _non_negative_int(pipeline.get("word_count")),
        "mean_confidence": _safe_float(
            pipeline.get("mean_confidence"),
            minimum=0.0,
            maximum=100.0,
        ),
        "high_confidence_token_count": _non_negative_int(
            pipeline.get("high_confidence_token_count")
        ),
        "text_sha256": str(pipeline.get("text_sha256", ""))[:64],
        "masked_preview": str(pipeline.get("masked_preview", ""))[
            :MAX_MASKED_PREVIEW
        ],
        "score": _safe_float(pipeline.get("score"), minimum=0.0),
        "image_summary": _safe_image_summary(
            pipeline.get("image_summary")
        ),
        "error_type": str(pipeline.get("error_type", "")),
        "error_reason": str(pipeline.get("error_reason", ""))[:40],
    }


def _safe_image_summary(value: Any) -> dict[str, float]:
    if not isinstance(value, Mapping):
        return {}

    return {
        key: _safe_float(value.get(key), minimum=0.0)
        for key in (
            "entropy",
            "contrast_std",
            "contrast_range",
            "edge_density",
            "sharpness",
        )
        if key in value
    }


def sanitized_image_recoverability(
    value: Mapping[str, Any] | None,
) -> dict[str, Any] | None:
    if not isinstance(value, Mapping):
        return None

    return image_recoverability_payload(
        status=str(value.get("status", STATUS_UNSUPPORTED)),
        width=_non_negative_int(value.get("width")),
        height=_non_negative_int(value.get("height")),
        pipeline_count=_non_negative_int(value.get("pipeline_count")),
        baseline_pipeline_ids=(
            value.get("baseline_pipeline_ids")
            if isinstance(value.get("baseline_pipeline_ids"), list)
            else []
        ),
        best_pipeline_id=str(value.get("best_pipeline_id", "")),
        best_score=_safe_float(value.get("best_score")),
        candidates=(
            value.get("candidates")
            if isinstance(value.get("candidates"), list)
            else []
        ),
        candidate_groups=(
            value.get("candidate_groups")
            if isinstance(value.get("candidate_groups"), Mapping)
            else None
        ),
        pipelines=(
            value.get("pipelines")
            if isinstance(value.get("pipelines"), list)
            else []
        ),
        adaptive_selection=value.get("adaptive_selection") if isinstance(value.get("adaptive_selection"), Mapping) else {},
        regional_candidates=value.get("regional_candidates") if isinstance(value.get("regional_candidates"), list) else [],
        reason=str(value.get("reason", "")),
    )
