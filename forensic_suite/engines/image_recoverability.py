from __future__ import annotations

import time
import hashlib
import math
import unicodedata
from collections import Counter
from dataclasses import dataclass
from typing import Any, Callable

import cv2
import numpy as np
import pytesseract

from forensic_suite.core.image_recoverability import (
    STATUS_MULTI_PIPELINE_SUPPORT,
    STATUS_NO_IMPROVEMENT,
    STATUS_POSSIBLE_RECOVERY,
    STATUS_REVIEW_REQUIRED,
    STATUS_UNSUPPORTED,
    STATUS_WEAK_CANDIDATE,
    image_recoverability_payload,
    masked_preview,
    normalize_ocr_text,
    ocr_tokens,
    text_sha256,
)
from forensic_suite.core.pipeline_competition import (
    STATE_CROSS_FAMILY,
    STATE_MULTI,
    STATE_STRONG_REVIEW,
    STATE_WEAK_MULTI,
    group_pipeline_candidates,
)
from forensic_suite.core.runtime_tuning import (
    configure_opencv as _configure_opencv,
)
from forensic_suite.engines.filter_registry import (
    adaptive_threshold,
    adaptive_threshold_inv,
    background_normalized,
    blackhat,
    clahe,
    color_space_channel,
    contrast_stretch,
    equalize,
    gamma_correct,
    gray,
    highpass,
    morphology,
    otsu,
    tophat,
    unsharp,
)
from forensic_suite.engines.image_forensics import (
    analyze_image_forensics,
)
from forensic_suite.engines.ocr import (
    resize_for_ocr,
)


_configure_opencv(cv2)
del _configure_opencv

MAX_RECOVERABILITY_DIMENSION = 1400
MAX_RECOVERABILITY_OCR_WIDTH = 1000
DEFAULT_OCR_TIMEOUT_SECONDS = 2
HIGH_CONFIDENCE_THRESHOLD = 70.0


@dataclass(frozen=True)
class RecoverabilityPipeline:
    pipeline_id: str
    transformation_family: str
    steps: tuple[str, ...]
    function: Callable[[np.ndarray], np.ndarray]


def _original_luminance(image: np.ndarray) -> np.ndarray:
    return gray(image)


def _original_color_luminance(image: np.ndarray) -> np.ndarray:
    return gray(image)


def _channel(image: np.ndarray, index: int) -> np.ndarray:
    if image.ndim == 2:
        return image.copy()

    return cv2.split(image[:, :, :3])[index]


def _otsu_inv(image: np.ndarray) -> np.ndarray:
    return cv2.bitwise_not(otsu(image))


def _opening(image: np.ndarray) -> np.ndarray:
    return morphology(image, cv2.MORPH_OPEN, 3)


def _closing(image: np.ndarray) -> np.ndarray:
    return morphology(image, cv2.MORPH_CLOSE, 3)


PIPELINES: tuple[RecoverabilityPipeline, ...] = (
    RecoverabilityPipeline(
        "ir_00_original_gray",
        "baseline",
        ("grayscale",),
        _original_luminance,
    ),
    RecoverabilityPipeline(
        "ir_01_original_luminance",
        "baseline",
        ("color_to_luminance",),
        _original_color_luminance,
    ),
    RecoverabilityPipeline(
        "ir_02_contrast_stretch",
        "contrast",
        ("grayscale", "contrast_stretch_p01_p99"),
        contrast_stretch,
    ),
    RecoverabilityPipeline(
        "ir_03_hist_equalization",
        "contrast",
        ("grayscale", "histogram_equalization"),
        equalize,
    ),
    RecoverabilityPipeline(
        "ir_04_clahe",
        "contrast",
        ("grayscale", "clahe_clip_2_5_grid_8"),
        lambda image: clahe(image, 2.5, 8),
    ),
    RecoverabilityPipeline(
        "ir_05_local_contrast",
        "contrast",
        ("grayscale", "background_normalized"),
        background_normalized,
    ),
    RecoverabilityPipeline(
        "ir_06_gamma_050",
        "gamma",
        ("grayscale", "gamma_0_50"),
        lambda image: gamma_correct(image, 0.5),
    ),
    RecoverabilityPipeline(
        "ir_07_gamma_075",
        "gamma",
        ("grayscale", "gamma_0_75"),
        lambda image: gamma_correct(image, 0.75),
    ),
    RecoverabilityPipeline(
        "ir_08_gamma_150",
        "gamma",
        ("grayscale", "gamma_1_50"),
        lambda image: gamma_correct(image, 1.5),
    ),
    RecoverabilityPipeline(
        "ir_09_gamma_200",
        "gamma",
        ("grayscale", "gamma_2_00"),
        lambda image: gamma_correct(image, 2.0),
    ),
    RecoverabilityPipeline(
        "ir_10_red_channel",
        "color_channel",
        ("red_channel",),
        lambda image: _channel(image, 2),
    ),
    RecoverabilityPipeline(
        "ir_11_green_channel",
        "color_channel",
        ("green_channel",),
        lambda image: _channel(image, 1),
    ),
    RecoverabilityPipeline(
        "ir_12_blue_channel",
        "color_channel",
        ("blue_channel",),
        lambda image: _channel(image, 0),
    ),
    RecoverabilityPipeline(
        "ir_13_hsv_value",
        "color_channel",
        ("hsv_value_channel",),
        lambda image: color_space_channel(
            image,
            cv2.COLOR_BGR2HSV,
            2,
        ),
    ),
    RecoverabilityPipeline(
        "ir_14_lab_luminance",
        "color_channel",
        ("lab_luminance_channel",),
        lambda image: color_space_channel(
            image,
            cv2.COLOR_BGR2LAB,
            0,
        ),
    ),
    RecoverabilityPipeline(
        "ir_15_ycrcb_luma",
        "color_channel",
        ("ycrcb_luma_channel",),
        lambda image: color_space_channel(
            image,
            cv2.COLOR_BGR2YCrCb,
            0,
        ),
    ),
    RecoverabilityPipeline(
        "ir_16_ycrcb_cr",
        "color_channel",
        ("ycrcb_cr_channel",),
        lambda image: color_space_channel(
            image,
            cv2.COLOR_BGR2YCrCb,
            1,
        ),
    ),
    RecoverabilityPipeline(
        "ir_17_ycrcb_cb",
        "color_channel",
        ("ycrcb_cb_channel",),
        lambda image: color_space_channel(
            image,
            cv2.COLOR_BGR2YCrCb,
            2,
        ),
    ),
    RecoverabilityPipeline(
        "ir_18_tophat",
        "morphology",
        ("grayscale", "morphological_tophat_25x25"),
        tophat,
    ),
    RecoverabilityPipeline(
        "ir_19_bottomhat",
        "morphology",
        ("grayscale", "morphological_bottomhat_25x25"),
        blackhat,
    ),
    RecoverabilityPipeline(
        "ir_20_opening",
        "morphology",
        ("grayscale", "morphological_opening_3x3"),
        _opening,
    ),
    RecoverabilityPipeline(
        "ir_21_closing",
        "morphology",
        ("grayscale", "morphological_closing_3x3"),
        _closing,
    ),
    RecoverabilityPipeline(
        "ir_22_otsu",
        "threshold",
        ("grayscale", "otsu_threshold"),
        otsu,
    ),
    RecoverabilityPipeline(
        "ir_23_otsu_inverted",
        "threshold",
        ("grayscale", "otsu_threshold", "invert"),
        _otsu_inv,
    ),
    RecoverabilityPipeline(
        "ir_24_adaptive_threshold",
        "threshold",
        ("grayscale", "adaptive_threshold_gaussian"),
        adaptive_threshold,
    ),
    RecoverabilityPipeline(
        "ir_25_adaptive_threshold_inverted",
        "threshold",
        ("grayscale", "adaptive_threshold_mean_inverted"),
        adaptive_threshold_inv,
    ),
    RecoverabilityPipeline(
        "ir_26_highpass",
        "sharpening_frequency",
        ("grayscale", "mild_highpass"),
        highpass,
    ),
    RecoverabilityPipeline(
        "ir_27_unsharp",
        "sharpening_frequency",
        ("grayscale", "unsharp_mask"),
        unsharp,
    ),
)

BASELINE_PIPELINE_IDS = [
    "ir_00_original_gray",
    "ir_01_original_luminance",
]
PRESET_PIPELINE_LIMITS = {"quick": 2, "standard": 8, "deep": 16, "expert": 28}
MAX_RECOVERABILITY_REGIONS = 4
MAX_REGION_PIPELINES = 3


def select_adaptive_pipelines(image: np.ndarray, *, preset: str = "standard") -> tuple[list[RecoverabilityPipeline], dict[str, Any]]:
    preset = preset if preset in PRESET_PIPELINE_LIMITS else "standard"
    summary = analyze_image_forensics(image)
    signal_ids = {str(item.get("id", "")) for item in summary.get("signals", [])}
    luminance = summary.get("luminance", {})
    contrast = summary.get("contrast", {})
    sharpness = float(summary.get("sharpness", 0.0))
    mean = float(luminance.get("mean", 128.0))
    reasons: dict[str, list[str]] = {pipeline_id: ["baseline_comparison"] for pipeline_id in BASELINE_PIPELINE_IDS}
    wanted = list(BASELINE_PIPELINE_IDS)
    def add(ids: tuple[str, ...], reason: str) -> None:
        for pipeline_id in ids:
            if pipeline_id not in wanted:
                wanted.append(pipeline_id)
            reasons.setdefault(pipeline_id, []).append(reason)
    if "low_contrast" in signal_ids or float(contrast.get("std", 0.0)) < 18.0:
        add(("ir_02_contrast_stretch", "ir_04_clahe", "ir_05_local_contrast", "ir_07_gamma_075"), "low_contrast")
    if "channel_imbalance" in signal_ids:
        add(("ir_10_red_channel", "ir_11_green_channel", "ir_12_blue_channel"), "channel_imbalance")
    if mean < 80.0:
        add(("ir_23_otsu_inverted", "ir_19_bottomhat"), "dark_background_light_text")
    if float(contrast.get("range", 0.0)) > 60.0:
        add(("ir_24_adaptive_threshold", "ir_05_local_contrast"), "uneven_background")
    if sharpness < 30.0 and "high_edge_density" not in signal_ids:
        add(("ir_27_unsharp",), "low_sharpness")
    add(("ir_22_otsu", "ir_24_adaptive_threshold", "ir_04_clahe"), "general_bounded_fallback")
    by_id = {pipeline.pipeline_id: pipeline for pipeline in PIPELINES}
    if preset == "expert":
        wanted = pipeline_ids()
        for pipeline_id in wanted:
            reasons.setdefault(pipeline_id, []).append("expert_full_bounded_set")
    selected = [by_id[item] for item in wanted if item in by_id][:PRESET_PIPELINE_LIMITS[preset]]
    return selected, {"preset": preset, "selected_pipeline_ids": [item.pipeline_id for item in selected],
        "pipeline_reasons": {item.pipeline_id: sorted(set(reasons.get(item.pipeline_id, ["preset_fill"]))) for item in selected},
        "selected_count": len(selected), "limit": PRESET_PIPELINE_LIMITS[preset],
        "reason_codes": sorted(signal_ids)}


def _regional_boxes(image: np.ndarray) -> list[tuple[str, tuple[int, int, int, int], list[str]]]:
    gray_image = gray(image)
    height, width = gray_image.shape
    boxes = []
    for row in range(2):
        for column in range(2):
            x, y = column * width // 2, row * height // 2
            x1, y1 = (column + 1) * width // 2, (row + 1) * height // 2
            tile = gray_image[y:y1, x:x1]
            if min(tile.shape) < 48 or float(np.std(tile)) < 1.0:
                continue
            reasons = []
            if float(np.std(tile)) < 20.0: reasons.append("regional_low_contrast")
            if float(np.var(cv2.Laplacian(tile, cv2.CV_64F))) < 30.0: reasons.append("regional_low_sharpness")
            if not reasons: continue
            bbox = (x, y, x1-x, y1-y)
            digest = hashlib.sha256(f"{bbox}|{'|'.join(reasons)}".encode()).hexdigest()[:12]
            boxes.append((f"irr_{digest}", bbox, reasons))
    return boxes[:MAX_RECOVERABILITY_REGIONS]


def pipeline_ids() -> list[str]:
    return [
        pipeline.pipeline_id
        for pipeline in PIPELINES
    ]


def _resize_for_recoverability(image: np.ndarray) -> np.ndarray:
    height, width = image.shape[:2]
    largest = max(height, width)

    if largest <= MAX_RECOVERABILITY_DIMENSION:
        return image

    scale = MAX_RECOVERABILITY_DIMENSION / largest
    return cv2.resize(
        image,
        (
            max(1, round(width * scale)),
            max(1, round(height * scale)),
        ),
        interpolation=cv2.INTER_AREA,
    )


def _ocr_metrics(
    image: np.ndarray,
    *,
    max_width: int,
    timeout: int,
) -> dict[str, Any]:
    prepared = resize_for_ocr(
        image,
        max_width=max_width,
    )

    if prepared.ndim == 3:
        prepared = cv2.cvtColor(
            prepared,
            cv2.COLOR_BGR2RGB,
        )

    data = pytesseract.image_to_data(
        prepared,
        lang="eng",
        config="--psm 6",
        output_type=pytesseract.Output.DICT,
        timeout=timeout,
    )

    words = []
    confidences = []

    for text, confidence in zip(
        data.get("text", []),
        data.get("conf", []),
    ):
        text = str(text or "").strip()

        if not text:
            continue

        try:
            numeric_confidence = float(confidence)
        except (TypeError, ValueError, OverflowError):
            numeric_confidence = -1.0

        words.append(text)

        if numeric_confidence >= 0:
            confidences.append(numeric_confidence)

    text = " ".join(words).strip()
    tokens = ocr_tokens(text)
    mean_confidence = (
        round(float(np.mean(confidences)), 6)
        if confidences
        else 0.0
    )
    high_confidence_token_count = sum(
        1
        for confidence in confidences
        if confidence >= HIGH_CONFIDENCE_THRESHOLD
    )

    return {
        "text": text,
        "text_length": len(text),
        "word_count": len(tokens),
        "mean_confidence": mean_confidence,
        "high_confidence_token_count": high_confidence_token_count,
        "text_sha256": text_sha256(text),
        "masked_preview": masked_preview(text),
        "normalized_text": normalize_ocr_text(text),
        "tokens": tokens,
    }


def _image_summary(image: np.ndarray) -> dict[str, float]:
    summary = analyze_image_forensics(image)
    contrast = summary.get("contrast", {})
    return {
        "entropy": float(summary.get("entropy", 0.0)),
        "contrast_std": float(contrast.get("std", 0.0)),
        "contrast_range": float(contrast.get("range", 0.0)),
        "edge_density": float(summary.get("edge_density", 0.0)),
        "sharpness": float(summary.get("sharpness", 0.0)),
    }


def _plausibility_metrics(text: str, tokens: list[str]) -> dict[str, Any]:
    characters = [character for character in text if not character.isspace()]
    folded_characters = [character.casefold() for character in characters]
    alnum_count = sum(character.isalnum() for character in characters)
    symbol_count = sum(not character.isalnum() for character in characters)
    punctuation_count = sum(
        unicodedata.category(character).startswith("P")
        for character in characters
    )
    normalized_tokens = [token.casefold() for token in tokens if token]
    single_character_count = sum(len(token) == 1 for token in normalized_tokens)
    transitions = Counter(zip(characters, characters[1:]))
    transition_total = sum(transitions.values())
    transition_entropy = 0.0
    if transition_total:
        transition_entropy = -sum(
            (count / transition_total) * math.log2(count / transition_total)
            for count in transitions.values()
        )

    token_count = len(normalized_tokens)
    token_diversity = len(set(normalized_tokens)) / max(1, token_count)
    single_character_ratio = single_character_count / max(1, token_count)
    meaningful_token_count = sum(
        any(character.isalnum() for character in token)
        and (
            len(token) >= 2
            or any(ord(character) > 127 for character in token)
        )
        for token in normalized_tokens
    )
    token_frequencies = Counter(normalized_tokens)
    repeated_token_ratio = (
        max(token_frequencies.values()) / token_count
        if token_count and max(token_frequencies.values()) >= 2
        else 0.0
    )
    longest_run = 0
    current_run = 0
    prior = None
    for character in folded_characters:
        if character == prior:
            current_run += 1
        else:
            current_run = 1
            prior = character
        longest_run = max(longest_run, current_run)
    transition_diversity = len(transitions) / max(1, transition_total)
    periodic_score = 0.0
    for period in (1, 2, 3):
        if len(folded_characters) < period * 3:
            continue
        matches = sum(
            folded_characters[index] == folded_characters[index - period]
            for index in range(period, len(folded_characters))
        )
        periodic_score = max(
            periodic_score,
            matches / max(1, len(folded_characters) - period),
        )
    repeated_single_character_pattern = (
        token_count >= 4
        and single_character_ratio == 1.0
        and token_diversity <= 0.5
    )

    return {
        "alphanumeric_ratio": alnum_count / max(1, len(characters)),
        "symbol_ratio": symbol_count / max(1, len(characters)),
        "punctuation_ratio": punctuation_count / max(1, len(characters)),
        "unique_character_ratio": len(set(folded_characters)) / max(1, len(characters)),
        "token_diversity": token_diversity,
        "single_character_token_ratio": single_character_ratio,
        "meaningful_token_count": meaningful_token_count,
        "character_transition_entropy": transition_entropy,
        "character_transition_diversity": transition_diversity,
        "repeated_token_ratio": repeated_token_ratio,
        "longest_repeated_character_run": longest_run,
        "periodic_character_score": periodic_score,
        "repeated_single_character_pattern": repeated_single_character_pattern,
    }


def _plausibility_penalty(
    text: str,
    tokens: list[str],
) -> tuple[float, list[str], dict[str, Any]]:
    if not text:
        return 0.0, [], _plausibility_metrics(text, tokens)

    reasons = []
    penalty = 0.0
    metrics = _plausibility_metrics(text, tokens)

    non_alphanumeric_penalty = 18.0 * (
        1.0 - metrics["alphanumeric_ratio"]
    )
    if non_alphanumeric_penalty:
        penalty += non_alphanumeric_penalty
        reasons.append("low_alphanumeric_ratio")

    if len(tokens) == 1 and len(text) > 30:
        penalty += 1.0
        reasons.append("single_long_token")

    if len(set(text.casefold())) <= 3 and len(text) >= 12:
        penalty += 2.0
        reasons.append("low_character_variety")

    repetition_penalty = 25.0 * metrics["repeated_token_ratio"]
    if metrics["longest_repeated_character_run"] >= 3:
        run_ratio = metrics["longest_repeated_character_run"] / max(
            1,
            len([character for character in text if not character.isspace()]),
        )
        repetition_penalty += 12.0 * run_ratio
        reasons.append("long_repeated_character_run")
    if metrics["periodic_character_score"] >= 0.8:
        repetition_penalty += 8.0 * metrics["periodic_character_score"]
        reasons.append("highly_periodic_character_pattern")
    if repetition_penalty:
        penalty += repetition_penalty
        reasons.append("repeated_character_or_token_pattern")

    metrics["repetition_penalty"] = repetition_penalty

    return penalty, reasons, metrics


def _rank_results(
    results: list[dict[str, Any]],
) -> tuple[
    str,
    list[dict[str, Any]],
    dict[str, Any],
    list[dict[str, Any]],
    float,
]:
    successful = [
        result
        for result in results
        if result.get("status") == "success"
    ]

    if not successful:
        return STATUS_UNSUPPORTED, [], {}, results, 0.0

    competition = group_pipeline_candidates(
        successful,
        baseline_pipeline_ids=BASELINE_PIPELINE_IDS,
    )
    groups = competition.get("groups")

    if not isinstance(groups, list):
        groups = []
    group_by_hash = {
        str(group.get("candidate_hash", "")): group
        for group in groups
        if isinstance(group, dict)
    }

    baseline = [
        result
        for result in successful
        if result["pipeline_id"] in BASELINE_PIPELINE_IDS
    ]
    baseline_mean_confidence = max(
        [result["mean_confidence"] for result in baseline] or [0.0]
    )
    baseline_high_confidence = max(
        [result["high_confidence_token_count"] for result in baseline] or [0]
    )
    baseline_word_count = max(
        [result["word_count"] for result in baseline] or [0]
    )

    text_counts = Counter(
        result["normalized_text"]
        for result in successful
        if result.get("normalized_text")
    )

    candidates = []

    for result in successful:
        confidence_improvement = (
            result["mean_confidence"] - baseline_mean_confidence
        )
        high_improvement = max(
            0,
            result["high_confidence_token_count"]
            - baseline_high_confidence,
        )
        word_improvement = max(
            0,
            result["word_count"] - baseline_word_count,
        )
        consistent_count = text_counts.get(
            result.get("normalized_text", ""),
            0,
        )
        penalty, penalty_reasons, plausibility = _plausibility_penalty(
            result.get("text", ""),
            ocr_tokens(str(result.get("text", ""))),
        )

        score = (
            word_improvement * 1.2
            + high_improvement * 1.5
            + max(0.0, confidence_improvement) / 10.0
            + max(0, consistent_count - 1) * 2.0
            + min(result["text_length"], 200) / 200.0
            - penalty
        )
        score = round(max(0.0, score), 6)
        reason_codes = []

        if word_improvement > 0:
            reason_codes.append("word_count_improved")
        if high_improvement > 0:
            reason_codes.append("high_confidence_tokens_improved")
        if confidence_improvement > 0:
            reason_codes.append("mean_confidence_improved")
        if consistent_count >= 2:
            reason_codes.append("multi_pipeline_text_consistency")
        reason_codes.extend(penalty_reasons)

        has_meaningful_shape = bool(
            plausibility["alphanumeric_ratio"] > 0.0
            and (
                plausibility["meaningful_token_count"] > 0
                or plausibility["character_transition_diversity"] > 0.0
            )
        )

        if (
            result["pipeline_id"] not in BASELINE_PIPELINE_IDS
            and score > 0
            and has_meaningful_shape
        ):
            group = group_by_hash.get(result.get("text_sha256", ""))
            group_id = str(group.get("group_id", "")) if group else ""
            group_pipeline_count = (
                int(group.get("pipeline_count", consistent_count))
                if group
                else consistent_count
            )
            if consistent_count >= 2 and score >= 6.0:
                status = STATUS_MULTI_PIPELINE_SUPPORT
            elif score >= 4.0 and (
                high_improvement > 0 or confidence_improvement >= 8.0
            ):
                status = STATUS_POSSIBLE_RECOVERY
            elif score >= 2.0:
                status = STATUS_WEAK_CANDIDATE
            else:
                status = STATUS_REVIEW_REQUIRED

            candidates.append(
                {
                    "pipeline_id": result["pipeline_id"],
                    "group_id": group_id,
                    "status": status,
                    "score": score,
                    "text_sha256": result["text_sha256"],
                    "masked_preview": result["masked_preview"],
                    "text_length": result["text_length"],
                    "word_count": result["word_count"],
                    "mean_confidence": result["mean_confidence"],
                    "high_confidence_token_count": (
                        result["high_confidence_token_count"]
                    ),
                    "confidence_improvement": confidence_improvement,
                    "high_confidence_token_improvement": high_improvement,
                    "consistent_pipeline_count": group_pipeline_count,
                    "alphanumeric_ratio": plausibility["alphanumeric_ratio"],
                    "symbol_ratio": plausibility["symbol_ratio"],
                    "token_diversity": plausibility["token_diversity"],
                    "single_character_token_ratio": plausibility[
                        "single_character_token_ratio"
                    ],
                    "meaningful_token_count": plausibility[
                        "meaningful_token_count"
                    ],
                    "character_transition_entropy": plausibility[
                        "character_transition_entropy"
                    ],
                    "punctuation_ratio": plausibility["punctuation_ratio"],
                    "unique_character_ratio": plausibility[
                        "unique_character_ratio"
                    ],
                    "character_transition_diversity": plausibility[
                        "character_transition_diversity"
                    ],
                    "repeated_token_ratio": plausibility[
                        "repeated_token_ratio"
                    ],
                    "longest_repeated_character_run": plausibility[
                        "longest_repeated_character_run"
                    ],
                    "periodic_character_score": plausibility[
                        "periodic_character_score"
                    ],
                    "repetition_penalty": plausibility[
                        "repetition_penalty"
                    ],
                    "reason_codes": reason_codes,
                }
            )

        result["score"] = score
        result["confidence_improvement"] = confidence_improvement
        result["high_confidence_token_improvement"] = high_improvement
        result["consistent_pipeline_count"] = consistent_count
        result["plausibility"] = plausibility

    candidates.sort(
        key=lambda candidate: (
            -candidate["score"],
            candidate["pipeline_id"],
        )
    )

    best_score = candidates[0]["score"] if candidates else 0.0
    best_group_state = str(competition.get("best_state", ""))

    if not candidates:
        status = STATUS_NO_IMPROVEMENT
    elif best_group_state == STATE_STRONG_REVIEW:
        status = STATUS_MULTI_PIPELINE_SUPPORT
    elif best_group_state in {STATE_CROSS_FAMILY, STATE_MULTI}:
        status = STATUS_MULTI_PIPELINE_SUPPORT
    elif best_group_state == STATE_WEAK_MULTI:
        status = STATUS_WEAK_CANDIDATE
    elif any(
        candidate["status"] == STATUS_MULTI_PIPELINE_SUPPORT
        for candidate in candidates
    ):
        status = STATUS_MULTI_PIPELINE_SUPPORT
    elif any(
        candidate["status"] == STATUS_POSSIBLE_RECOVERY
        for candidate in candidates
    ):
        status = STATUS_POSSIBLE_RECOVERY
    elif any(
        candidate["status"] == STATUS_WEAK_CANDIDATE
        for candidate in candidates
    ):
        status = STATUS_WEAK_CANDIDATE
    else:
        status = STATUS_REVIEW_REQUIRED

    if groups:
        best_score = max(
            best_score,
            float(groups[0].get("ranking_score", 0.0)),
        )

    return status, candidates, competition, results, best_score


def analyze_image_recoverability(
    image: np.ndarray,
    *,
    governor: Any | None = None,
    progress: Callable[[str], None] | None = None,
    ocr_runner: Callable[..., dict[str, Any]] | None = None,
    preset: str | None = None,
) -> dict[str, Any]:
    if not isinstance(image, np.ndarray) or image.size == 0:
        raise ValueError("image must be a non-empty numpy array")

    source = _resize_for_recoverability(image)
    height, width = source.shape[:2]
    runner = ocr_runner or _ocr_metrics
    selected_pipelines, adaptive_selection = select_adaptive_pipelines(
        source, preset=preset or "expert"
    )
    max_width = (
        min(
            governor.settings.ocr_max_width,
            MAX_RECOVERABILITY_OCR_WIDTH,
        )
        if governor is not None
        else MAX_RECOVERABILITY_OCR_WIDTH
    )
    timeout = (
        min(
            governor.settings.ocr_timeout_seconds,
            DEFAULT_OCR_TIMEOUT_SECONDS,
        )
        if governor is not None
        else DEFAULT_OCR_TIMEOUT_SECONDS
    )

    results: list[dict[str, Any]] = []

    for pipeline in selected_pipelines:
        if governor is not None:
            governor.wait_until_safe(progress=progress)

        started = time.perf_counter()

        try:
            enhanced = pipeline.function(source)
            enhanced = np.ascontiguousarray(enhanced)
            metrics = runner(
                enhanced,
                max_width=max_width,
                timeout=timeout,
            )
            image_summary = _image_summary(enhanced)
            runtime_ms = round(
                (time.perf_counter() - started) * 1000.0,
                6,
            )
            output_height, output_width = enhanced.shape[:2]
            results.append(
                {
                    "pipeline_id": pipeline.pipeline_id,
                    "transformation_family": (
                        pipeline.transformation_family
                    ),
                    "steps": list(pipeline.steps),
                    "status": "success",
                    "runtime_ms": runtime_ms,
                    "width": int(output_width),
                    "height": int(output_height),
                    "text_length": int(metrics.get("text_length", 0)),
                    "word_count": int(metrics.get("word_count", 0)),
                    "mean_confidence": float(
                        metrics.get("mean_confidence", 0.0)
                    ),
                    "high_confidence_token_count": int(
                        metrics.get("high_confidence_token_count", 0)
                    ),
                    "text_sha256": str(metrics.get("text_sha256", "")),
                    "masked_preview": str(
                        metrics.get("masked_preview", "")
                    ),
                    "normalized_text": str(
                        metrics.get("normalized_text", "")
                    ),
                    "text": str(metrics.get("text", "")),
                    "image_summary": image_summary,
                    "error_type": "",
                    "error_reason": "",
                    "score": 0.0,
                }
            )
        except Exception as exc:
            runtime_ms = round(
                (time.perf_counter() - started) * 1000.0,
                6,
            )
            results.append(
                {
                    "pipeline_id": pipeline.pipeline_id,
                    "transformation_family": (
                        pipeline.transformation_family
                    ),
                    "steps": list(pipeline.steps),
                    "status": "error",
                    "runtime_ms": runtime_ms,
                    "width": 0,
                    "height": 0,
                    "text_length": 0,
                    "word_count": 0,
                    "mean_confidence": 0.0,
                    "high_confidence_token_count": 0,
                    "text_sha256": "",
                    "masked_preview": "",
                    "normalized_text": "",
                    "text": "",
                    "image_summary": {},
                    "error_type": type(exc).__name__,
                    "error_reason": (
                        "ocr_timeout"
                        if "timeout" in str(exc).casefold()
                        else "pipeline_error"
                    ),
                    "score": 0.0,
                }
            )

    (
        status,
        candidates,
        competition,
        ranked_results,
        best_score,
    ) = _rank_results(results)
    best_pipeline_id = candidates[0]["pipeline_id"] if candidates else ""

    if status == STATUS_NO_IMPROVEMENT:
        reason = "No enhancement pipeline improved objective OCR metrics."
    elif status == STATUS_UNSUPPORTED:
        reason = "Image recoverability OCR comparison was not available."
    else:
        reason = (
            "One or more enhancement pipelines produced OCR candidates "
            "requiring review; this is not confirmed recovery."
        )

    public_results = []

    for result in ranked_results:
        safe_result = {
            key: value
            for key, value in result.items()
            if key not in {"text", "normalized_text"}
        }
        public_results.append(safe_result)

    regional_candidates = []
    if preset is not None and preset != "quick":
        for region_id, bbox, selection_reasons in _regional_boxes(source):
            x, y, region_width, region_height = bbox
            crop = source[y:y + region_height, x:x + region_width]
            region_results = []
            for pipeline in selected_pipelines[:MAX_REGION_PIPELINES]:
                try:
                    metrics = runner(pipeline.function(crop), max_width=max_width, timeout=timeout)
                    region_results.append({"pipeline_id": pipeline.pipeline_id,
                        "transformation_family": pipeline.transformation_family,
                        "status": "success", **metrics})
                except Exception:
                    continue
            competition_region = group_pipeline_candidates(region_results, baseline_pipeline_ids=BASELINE_PIPELINE_IDS)
            groups = competition_region.get("groups", [])
            best = groups[0] if groups else {}
            regional_candidates.append({"region_id": region_id, "bbox": list(bbox),
                "state": str(best.get("state", "no_candidate")),
                "supporting_pipeline_ids": best.get("supporting_pipeline_ids", []),
                "transformation_families": best.get("transformation_families", []),
                "masked_preview": best.get("representative_masked_preview", ""),
                "candidate_hash": best.get("candidate_hash", ""),
                "token_count": best.get("token_count", 0), "character_count": best.get("character_count", 0),
                "mean_confidence": best.get("mean_confidence", 0), "max_confidence": best.get("max_confidence", 0),
                "consistency_score": best.get("consistency_score", 0),
                "stability_score": max(0.0, 100.0-float(best.get("confidence_spread", 100.0))) if best else 0.0,
                "baseline_comparison": float(best.get("ranking_score", 0.0)),
                "selection_reasons": selection_reasons})

    return image_recoverability_payload(
        status=status,
        width=int(width),
        height=int(height),
        pipeline_count=len(selected_pipelines),
        baseline_pipeline_ids=BASELINE_PIPELINE_IDS,
        best_pipeline_id=best_pipeline_id,
        best_score=best_score,
        candidates=candidates,
        candidate_groups=competition,
        pipelines=public_results,
        adaptive_selection=adaptive_selection,
        regional_candidates=regional_candidates,
        reason=reason,
    )


def image_recoverability_not_attempted(
    image: np.ndarray,
    *,
    reason: str,
) -> dict[str, Any]:
    if not isinstance(image, np.ndarray) or image.size == 0:
        width = 0
        height = 0
    else:
        height, width = image.shape[:2]

    return image_recoverability_payload(
        status=STATUS_UNSUPPORTED,
        width=int(width),
        height=int(height),
        pipeline_count=len(PIPELINES),
        baseline_pipeline_ids=BASELINE_PIPELINE_IDS,
        best_pipeline_id="",
        best_score=0.0,
        candidates=[],
        candidate_groups=None,
        pipelines=[],
        adaptive_selection={"preset": "not_attempted", "selected_count": 0, "limit": 0},
        regional_candidates=[],
        reason=reason,
    )
