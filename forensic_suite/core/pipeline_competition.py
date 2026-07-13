from __future__ import annotations

import difflib
import hashlib
import re
from typing import Any, Mapping


PIPELINE_COMPETITION_SCHEMA = "pipeline_competition_v1"

STATE_ISOLATED = "isolated_candidate"
STATE_WEAK_MULTI = "weak_multi_pipeline_support"
STATE_MULTI = "multi_pipeline_support"
STATE_CROSS_FAMILY = "cross_family_support"
STATE_STRONG_REVIEW = "strong_review_candidate"

PIPELINE_COMPETITION_STATES = {
    STATE_ISOLATED,
    STATE_WEAK_MULTI,
    STATE_MULTI,
    STATE_CROSS_FAMILY,
    STATE_STRONG_REVIEW,
}

TRANSFORMATION_FAMILIES = {
    "baseline",
    "contrast",
    "gamma",
    "color_channel",
    "morphology",
    "threshold",
    "sharpening_frequency",
}

MAX_COMPETITION_GROUPS = 10
MAX_GROUP_PIPELINES = 12
TOKEN_RE = re.compile(r"[^\W_]+(?:[._-][^\W_]+)*", re.UNICODE)


def _text_sha256(text: str) -> str:
    normalized = normalize_candidate_text(text)

    if not normalized:
        return ""

    return hashlib.sha256(
        normalized.encode("utf-8")
    ).hexdigest()


def _masked_preview(text: str, *, limit: int = 80) -> str:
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


def _safe_float(value: Any) -> float:
    try:
        number = float(value)
    except (TypeError, ValueError, OverflowError):
        return 0.0

    if not (number == number) or number in {
        float("inf"),
        float("-inf"),
    }:
        return 0.0

    return round(number, 6)


def _non_negative_int(value: Any) -> int:
    try:
        number = int(value)
    except (TypeError, ValueError, OverflowError):
        return 0

    return max(0, number)


def normalized_tokens(text: str) -> list[str]:
    return [
        token.casefold()
        for token in TOKEN_RE.findall(
            " ".join(str(text or "").split())
        )
    ]


def normalize_candidate_text(text: str) -> str:
    return " ".join(normalized_tokens(text))


def token_similarity(
    first_tokens: list[str],
    second_tokens: list[str],
) -> float:
    if not first_tokens or not second_tokens:
        return 0.0

    if first_tokens == second_tokens:
        return 1.0

    if min(len(first_tokens), len(second_tokens)) <= 2:
        return 0.0

    first = " ".join(first_tokens)
    second = " ".join(second_tokens)
    sequence_similarity = difflib.SequenceMatcher(
        None,
        first,
        second,
        autojunk=False,
    ).ratio()
    overlap = len(set(first_tokens) & set(second_tokens)) / max(
        1,
        len(set(first_tokens) | set(second_tokens)),
    )

    if (
        first_tokens[0] != second_tokens[0]
        and first_tokens[-1] != second_tokens[-1]
    ):
        return min(sequence_similarity, overlap)

    return min(sequence_similarity, (sequence_similarity + overlap) / 2)


def should_group(first_text: str, second_text: str) -> bool:
    first_tokens = normalized_tokens(first_text)
    second_tokens = normalized_tokens(second_text)

    if not first_tokens or not second_tokens:
        return False

    if first_tokens == second_tokens:
        return True

    if min(len(first_tokens), len(second_tokens)) <= 2:
        return False

    return token_similarity(first_tokens, second_tokens) >= 0.88


def _plausibility_penalty(text: str, token_count: int) -> tuple[float, list[str]]:
    if not text:
        return 4.0, ["empty_text"]

    reasons = []
    penalty = 0.0
    alnum_count = sum(character.isalnum() for character in text)
    alnum_ratio = alnum_count / max(1, len(text))

    if alnum_ratio < 0.45:
        penalty += 3.0
        reasons.append("low_alphanumeric_ratio")

    if token_count <= 1 and len(text) <= 4:
        penalty += 9.0
        reasons.append("very_short_isolated_text")

    if token_count == 1 and len(text) > 30:
        penalty += 2.0
        reasons.append("single_long_token")

    if len(set(text.casefold())) <= 3 and len(text) >= 8:
        penalty += 3.0
        reasons.append("low_character_variety")

    tokens = normalized_tokens(text)
    frequencies = {
        token: tokens.count(token)
        for token in set(tokens)
    }
    repeated_token_ratio = (
        max(frequencies.values()) / len(tokens)
        if tokens and max(frequencies.values()) >= 2
        else 0.0
    )
    if repeated_token_ratio:
        penalty += 25.0 * repeated_token_ratio
        reasons.append("repeated_token_dominance")

    compact = "".join(character.casefold() for character in text if character.isalnum())
    longest_run = 0
    current_run = 0
    prior = None
    for character in compact:
        if character == prior:
            current_run += 1
        else:
            current_run = 1
            prior = character
        longest_run = max(longest_run, current_run)
    if longest_run >= 3:
        penalty += 12.0 * longest_run / max(1, len(compact))
        reasons.append("long_repeated_character_run")

    return penalty, reasons


def _group_id(normalized_text: str) -> str:
    return (
        "pcg_"
        + hashlib.sha256(
            normalized_text.encode("utf-8")
        ).hexdigest()[:16]
    )


def _representative(items: list[Mapping[str, Any]]) -> Mapping[str, Any]:
    return sorted(
        items,
        key=lambda item: (
            -_safe_float(item.get("mean_confidence")),
            -_non_negative_int(item.get("word_count")),
            str(item.get("pipeline_id", "")),
        ),
    )[0]


def _state(
    *,
    pipeline_count: int,
    family_count: int,
    ranking_score: float,
    mean_confidence: float,
    consistency_score: float,
) -> str:
    if (
        pipeline_count >= 3
        and family_count >= 2
        and mean_confidence >= 70.0
        and consistency_score >= 85.0
        and ranking_score >= 12.0
    ):
        return STATE_STRONG_REVIEW

    if pipeline_count >= 2 and family_count >= 2 and ranking_score >= 8.0:
        return STATE_CROSS_FAMILY

    if pipeline_count >= 2 and ranking_score >= 5.0:
        return STATE_MULTI

    if pipeline_count >= 2:
        return STATE_WEAK_MULTI

    return STATE_ISOLATED


def group_pipeline_candidates(
    pipelines: list[Mapping[str, Any]],
    *,
    baseline_pipeline_ids: list[str],
) -> dict[str, Any]:
    baseline_ids = {
        str(pipeline_id)
        for pipeline_id in baseline_pipeline_ids
    }
    source_items = []

    for pipeline in pipelines:
        if not isinstance(pipeline, Mapping):
            continue

        if pipeline.get("status") != "success":
            continue

        text = str(pipeline.get("text", "")).strip()
        normalized = normalize_candidate_text(text)

        if not normalized:
            continue

        source_items.append(
            {
                "pipeline_id": str(pipeline.get("pipeline_id", "")),
                "transformation_family": str(
                    pipeline.get("transformation_family", "baseline")
                ),
                "text": text,
                "normalized_text": normalized,
                "tokens": normalized.split(),
                "text_length": len(text),
                "word_count": len(normalized.split()),
                "mean_confidence": _safe_float(
                    pipeline.get("mean_confidence")
                ),
                "high_confidence_token_count": _non_negative_int(
                    pipeline.get("high_confidence_token_count")
                ),
            }
        )

    groups: list[list[Mapping[str, Any]]] = []

    for item in sorted(
        source_items,
        key=lambda value: (
            value["normalized_text"],
            value["pipeline_id"],
        ),
    ):
        matched_index = None
        best_similarity = 0.0

        for index, group in enumerate(groups):
            representative = _representative(group)
            similarity = token_similarity(
                item["tokens"],
                list(representative["tokens"]),
            )

            if similarity > best_similarity and should_group(
                str(item["text"]),
                str(representative["text"]),
            ):
                matched_index = index
                best_similarity = similarity

        if matched_index is None:
            groups.append([item])
        else:
            groups[matched_index].append(item)

    safe_groups = []

    for group in groups:
        representative = _representative(group)
        normalized = str(representative["normalized_text"])
        similarities = [
            token_similarity(
                list(item["tokens"]),
                list(representative["tokens"]),
            )
            for item in group
        ]
        confidences = [
            _safe_float(item.get("mean_confidence"))
            for item in group
        ]
        pipeline_ids = sorted(
            {
                str(item.get("pipeline_id", ""))
                for item in group
                if str(item.get("pipeline_id", ""))
            }
        )
        families = sorted(
            {
                family
                for family in (
                    str(item.get("transformation_family", "baseline"))
                    for item in group
                )
                if family in TRANSFORMATION_FAMILIES
            }
        )
        baseline_support = sum(
            1
            for pipeline_id in pipeline_ids
            if pipeline_id in baseline_ids
        )
        pipeline_count = len(pipeline_ids)
        family_count = len(families)
        mean_confidence = (
            sum(confidences) / len(confidences)
            if confidences
            else 0.0
        )
        max_confidence = max(confidences or [0.0])
        confidence_spread = (
            max(confidences) - min(confidences)
            if len(confidences) >= 2
            else 0.0
        )
        consistency_score = (
            sum(similarities) / len(similarities) * 100.0
            if similarities
            else 0.0
        )
        character_agreement = (
            sum(difflib.SequenceMatcher(None, normalized, str(item["normalized_text"]), autojunk=False).ratio() for item in group)
            / len(group) * 100.0 if group else 0.0
        )
        penalty, penalty_reasons = _plausibility_penalty(
            str(representative["text"]),
            _non_negative_int(representative.get("word_count")),
        )

        if pipeline_count == 1:
            penalty += 2.0
            penalty_reasons.append("single_pipeline_support")

        if pipeline_count >= 2 and family_count <= 1:
            penalty += 1.5
            penalty_reasons.append("near_identical_family_support")

        if confidence_spread >= 35.0:
            penalty += 2.0
            penalty_reasons.append("high_confidence_spread")

        improvement_bonus = (
            0.0
            if baseline_support
            else min(max_confidence / 20.0, 5.0)
        )
        ranking_score = (
            pipeline_count * 2.0
            + max(0, family_count - 1) * 3.0
            + mean_confidence / 12.0
            + consistency_score / 20.0
            + improvement_bonus
            - penalty
        )
        ranking_score = round(max(0.0, ranking_score), 6)
        diversity_score = min(100.0, (family_count / max(1, pipeline_count)) * 100.0)
        stability_score = max(0.0, min(100.0, (consistency_score + character_agreement) / 2.0 - confidence_spread / 2.0))
        state = _state(
            pipeline_count=pipeline_count,
            family_count=family_count,
            ranking_score=ranking_score,
            mean_confidence=mean_confidence,
            consistency_score=consistency_score,
        )

        safe_groups.append(
            {
                "group_id": _group_id(normalized),
                "state": state,
                "supporting_pipeline_ids": pipeline_ids[:MAX_GROUP_PIPELINES],
                "pipeline_count": pipeline_count,
                "transformation_families": families,
                "transformation_family_count": family_count,
                "representative_masked_preview": _masked_preview(
                    str(representative["text"])
                ),
                "candidate_hash": _text_sha256(
                    str(representative["text"])
                ),
                "token_count": _non_negative_int(
                    representative.get("word_count")
                ),
                "character_count": _non_negative_int(
                    representative.get("text_length")
                ),
                "mean_confidence": round(mean_confidence, 6),
                "max_confidence": round(max_confidence, 6),
                "confidence_spread": round(confidence_spread, 6),
                "consistency_score": round(consistency_score, 6),
                "normalized_token_agreement": round(consistency_score, 6),
                "character_agreement": round(character_agreement, 6),
                "spatial_overlap_agreement": 100.0,
                "independent_family_count": family_count,
                "pipeline_diversity_score": round(diversity_score, 6),
                "candidate_stability_score": round(stability_score, 6),
                "false_positive_penalty": round(penalty, 6),
                "final_review_score": ranking_score,
                "baseline_support": baseline_support,
                "ranking_score": ranking_score,
                "penalty_reasons": penalty_reasons[:8],
            }
        )

    safe_groups.sort(
        key=lambda group: (
            -group["ranking_score"],
            group["group_id"],
        )
    )
    safe_groups = safe_groups[:MAX_COMPETITION_GROUPS]
    best_state = safe_groups[0]["state"] if safe_groups else ""

    return {
        "schema": PIPELINE_COMPETITION_SCHEMA,
        "group_count": len(safe_groups),
        "best_group_id": (
            safe_groups[0]["group_id"]
            if safe_groups
            else ""
        ),
        "best_state": best_state,
        "groups": safe_groups,
        "limits": {
            "max_groups": MAX_COMPETITION_GROUPS,
            "max_group_pipelines": MAX_GROUP_PIPELINES,
        },
        "notice": (
            "Pipeline competition ranks repeated OCR candidates for "
            "review. OCR consensus is not confirmed recovery."
        ),
    }


def sanitized_pipeline_competition(
    value: Mapping[str, Any] | None,
) -> dict[str, Any] | None:
    if not isinstance(value, Mapping):
        return None

    groups = []
    raw_groups = value.get("groups")

    if isinstance(raw_groups, list):
        for group in raw_groups[:MAX_COMPETITION_GROUPS]:
            if not isinstance(group, Mapping):
                continue

            state = str(group.get("state", STATE_ISOLATED))

            if state not in PIPELINE_COMPETITION_STATES:
                state = STATE_ISOLATED

            families = [
                str(family)
                for family in group.get("transformation_families", [])
                if str(family) in TRANSFORMATION_FAMILIES
            ][: len(TRANSFORMATION_FAMILIES)]
            pipelines = [
                str(pipeline_id)
                for pipeline_id in group.get("supporting_pipeline_ids", [])
                if str(pipeline_id)
            ][:MAX_GROUP_PIPELINES]

            groups.append(
                {
                    "group_id": str(group.get("group_id", "")),
                    "state": state,
                    "supporting_pipeline_ids": pipelines,
                    "pipeline_count": _non_negative_int(
                        group.get("pipeline_count")
                    ),
                    "transformation_families": families,
                    "transformation_family_count": _non_negative_int(
                        group.get("transformation_family_count")
                    ),
                    "representative_masked_preview": str(
                        group.get("representative_masked_preview", "")
                    )[:80],
                    "candidate_hash": str(
                        group.get("candidate_hash", "")
                    )[:64],
                    "token_count": _non_negative_int(
                        group.get("token_count")
                    ),
                    "character_count": _non_negative_int(
                        group.get("character_count")
                    ),
                    "mean_confidence": _safe_float(
                        group.get("mean_confidence")
                    ),
                    "max_confidence": _safe_float(
                        group.get("max_confidence")
                    ),
                    "confidence_spread": _safe_float(
                        group.get("confidence_spread")
                    ),
                    "consistency_score": _safe_float(
                        group.get("consistency_score")
                    ),
                    "normalized_token_agreement": _safe_float(group.get("normalized_token_agreement")),
                    "character_agreement": _safe_float(group.get("character_agreement")),
                    "spatial_overlap_agreement": _safe_float(group.get("spatial_overlap_agreement")),
                    "independent_family_count": _non_negative_int(group.get("independent_family_count")),
                    "pipeline_diversity_score": _safe_float(group.get("pipeline_diversity_score")),
                    "candidate_stability_score": _safe_float(group.get("candidate_stability_score")),
                    "false_positive_penalty": _safe_float(group.get("false_positive_penalty")),
                    "final_review_score": _safe_float(group.get("final_review_score")),
                    "baseline_support": _non_negative_int(
                        group.get("baseline_support")
                    ),
                    "ranking_score": _safe_float(
                        group.get("ranking_score")
                    ),
                    "penalty_reasons": [
                        str(reason)
                        for reason in group.get("penalty_reasons", [])[:8]
                        if str(reason)
                    ],
                }
            )

    groups = [
        group
        for group in groups
        if group["group_id"]
    ]
    groups.sort(
        key=lambda group: (
            -group["ranking_score"],
            group["group_id"],
        )
    )

    return {
        "schema": PIPELINE_COMPETITION_SCHEMA,
        "group_count": len(groups),
        "best_group_id": str(value.get("best_group_id", "")),
        "best_state": str(value.get("best_state", "")),
        "groups": groups,
        "limits": {
            "max_groups": MAX_COMPETITION_GROUPS,
            "max_group_pipelines": MAX_GROUP_PIPELINES,
        },
        "notice": str(
            value.get(
                "notice",
                "Pipeline competition ranks repeated OCR candidates "
                "for review. OCR consensus is not confirmed recovery.",
            )
        ),
    }
