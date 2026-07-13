from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Any

import cv2
import numpy as np
from PIL import Image

from forensic_suite.core.image_manipulation import (
    STATUS_MULTIPLE_INCONSISTENCY_SIGNALS,
    STATUS_NO_SIGNIFICANT_SIGNAL,
    STATUS_REVIEW_REQUIRED,
    STATUS_UNSUPPORTED,
    STATUS_WEAK_REVIEW_SIGNAL,
    image_manipulation_payload,
)
from forensic_suite.core.runtime_tuning import (
    configure_opencv as _configure_opencv,
)


_configure_opencv(cv2)
del _configure_opencv

MAX_MANIPULATION_DIMENSION = 1200
REGION_GRID = 6
MAX_SIGNAL_REGIONS = 4
ELA_JPEG_QUALITY = 90
MAX_COPY_MOVE_BLOCKS = 1024
MAX_COPY_MOVE_PAIRS = 8
COPY_MOVE_BLOCK_SIZE = 16


def _round(value: Any, digits: int = 6) -> float:
    try:
        number = float(value)
    except (TypeError, ValueError, OverflowError):
        return 0.0

    if not np.isfinite(number):
        return 0.0

    return round(number, digits)


def _bounded_image(image: np.ndarray) -> np.ndarray:
    height, width = image.shape[:2]
    largest = max(height, width)

    if largest <= MAX_MANIPULATION_DIMENSION:
        return image

    scale = MAX_MANIPULATION_DIMENSION / largest
    return cv2.resize(
        image,
        (
            max(1, round(width * scale)),
            max(1, round(height * scale)),
        ),
        interpolation=cv2.INTER_AREA,
    )


def _gray(image: np.ndarray) -> np.ndarray:
    if image.ndim == 2:
        return image

    if image.shape[2] == 4:
        return cv2.cvtColor(image, cv2.COLOR_BGRA2GRAY)

    return cv2.cvtColor(image[:, :, :3], cv2.COLOR_BGR2GRAY)


def _bgr(image: np.ndarray) -> np.ndarray:
    if image.ndim == 2:
        return cv2.cvtColor(image, cv2.COLOR_GRAY2BGR)

    if image.shape[2] == 4:
        return cv2.cvtColor(image, cv2.COLOR_BGRA2BGR)

    return image[:, :, :3]


def _source_metadata(source_path: Path | None) -> dict[str, Any]:
    if source_path is None:
        return {
            "source_format": "unknown",
            "jpeg_detected": False,
            "quantization_table_count": 0,
            "quantization_fingerprint_hash": "",
        }

    try:
        with Image.open(source_path) as image:
            source_format = str(image.format or "unknown").lower()
            quantization = getattr(image, "quantization", None)
            table_count = (
                len(quantization)
                if isinstance(quantization, dict)
                else 0
            )
            fingerprint = ""

            if isinstance(quantization, dict) and quantization:
                parts = []

                for key in sorted(quantization):
                    values = quantization.get(key) or []
                    parts.append(
                        f"{key}:"
                        + ",".join(str(int(item)) for item in values)
                    )

                fingerprint = hashlib.sha256(
                    "|".join(parts).encode("utf-8")
                ).hexdigest()

            return {
                "source_format": source_format,
                "jpeg_detected": source_format in {"jpeg", "jpg"},
                "quantization_table_count": table_count,
                "quantization_fingerprint_hash": fingerprint,
            }
    except Exception:
        return {
            "source_format": "unknown",
            "jpeg_detected": False,
            "quantization_table_count": 0,
            "quantization_fingerprint_hash": "",
        }


def _tile_slices(
    width: int,
    height: int,
    *,
    grid: int = REGION_GRID,
) -> list[tuple[int, int, int, int]]:
    slices = []
    tile_width = max(1, width // grid)
    tile_height = max(1, height // grid)

    for row in range(grid):
        y0 = row * tile_height
        y1 = height if row == grid - 1 else min(height, y0 + tile_height)

        for column in range(grid):
            x0 = column * tile_width
            x1 = width if column == grid - 1 else min(width, x0 + tile_width)

            if x1 > x0 and y1 > y0:
                slices.append((x0, y0, x1 - x0, y1 - y0))

    return slices


def _region_id(
    signal_type: str,
    bbox: tuple[int, int, int, int],
    reason_code: str,
) -> str:
    digest = hashlib.sha256(
        f"{signal_type}|{bbox}|{reason_code}".encode("utf-8")
    ).hexdigest()[:10]
    return f"imr_{signal_type}_{digest}"


def _regions_from_scores(
    scores: list[tuple[float, tuple[int, int, int, int]]],
    *,
    signal_type: str,
    reason_code: str,
    threshold: float,
) -> list[dict[str, Any]]:
    regions = []

    for score, bbox in sorted(
        scores,
        key=lambda item: (-item[0], item[1]),
    ):
        if score < threshold or len(regions) >= MAX_SIGNAL_REGIONS:
            continue

        confidence = "medium" if score >= threshold * 1.5 else "low"
        regions.append(
            {
                "region_id": _region_id(signal_type, bbox, reason_code),
                "bbox": list(bbox),
                "signal_type": signal_type,
                "score": _round(score),
                "confidence": confidence,
                "reason_code": reason_code,
            }
        )

    return regions


def _tile_statistics(
    matrix: np.ndarray,
    *,
    statistic: str,
) -> list[tuple[float, tuple[int, int, int, int]]]:
    height, width = matrix.shape[:2]
    values = []

    for x, y, w, h in _tile_slices(width, height):
        tile = matrix[y : y + h, x : x + w]

        if tile.size == 0:
            continue

        if statistic == "std":
            value = float(np.std(tile))
        elif statistic == "laplacian_var":
            value = float(np.var(cv2.Laplacian(tile, cv2.CV_64F)))
        else:
            value = float(np.mean(tile))

        values.append((value, (x, y, w, h)))

    return values


def _ela_signal(
    image: np.ndarray,
    metadata: dict[str, Any],
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    if not metadata.get("jpeg_detected"):
        return (
            {
                "state": STATUS_UNSUPPORTED,
                "supported": False,
                "reason_code": "non_jpeg_source",
            },
            [],
        )

    source = _bgr(image)
    success, encoded = cv2.imencode(
        ".jpg",
        source,
        [int(cv2.IMWRITE_JPEG_QUALITY), ELA_JPEG_QUALITY],
    )

    if not success:
        return (
            {
                "state": STATUS_UNSUPPORTED,
                "supported": False,
                "reason_code": "jpeg_recompression_failed",
            },
            [],
        )

    decoded = cv2.imdecode(encoded, cv2.IMREAD_COLOR)

    if decoded is None or decoded.shape[:2] != source.shape[:2]:
        return (
            {
                "state": STATUS_UNSUPPORTED,
                "supported": False,
                "reason_code": "jpeg_recompression_failed",
            },
            [],
        )

    difference = cv2.absdiff(source, decoded)
    diff_gray = cv2.cvtColor(difference, cv2.COLOR_BGR2GRAY)
    tile_scores = _tile_statistics(diff_gray, statistic="mean")
    values = [score for score, _bbox in tile_scores]
    mean = float(np.mean(diff_gray))
    p95 = float(np.percentile(diff_gray, 95))
    maximum = float(np.max(diff_gray))
    regional_mean = float(np.mean(values)) if values else 0.0
    regional_std = float(np.std(values)) if values else 0.0
    threshold = regional_mean + max(4.0, regional_std * 2.5)
    regions = _regions_from_scores(
        tile_scores,
        signal_type="ela",
        reason_code="ela_regional_difference",
        threshold=threshold,
    )
    state = (
        STATUS_REVIEW_REQUIRED
        if len(regions) >= 2 or p95 >= 18.0
        else STATUS_WEAK_REVIEW_SIGNAL
        if regions or p95 >= 12.0
        else STATUS_NO_SIGNIFICANT_SIGNAL
    )

    return (
        {
            "state": state,
            "supported": True,
            "mean_difference": _round(mean),
            "p95_difference": _round(p95),
            "max_difference": _round(maximum),
            "regional_inconsistency_count": len(regions),
            "reason_code": (
                "ela_regional_difference"
                if regions
                else "ela_no_significant_regional_difference"
            ),
        },
        regions,
    )


def _jpeg_signal(
    gray: np.ndarray,
    metadata: dict[str, Any],
    ela: dict[str, Any],
) -> dict[str, Any]:
    supported = bool(metadata.get("jpeg_detected"))

    if not supported:
        return {
            **metadata,
            "state": STATUS_UNSUPPORTED,
            "supported": False,
            "block_grid_score": 0.0,
            "possible_double_compression_signal": False,
            "reason_code": "non_jpeg_source",
        }

    horizontal = np.abs(np.diff(gray.astype(np.float32), axis=1))
    vertical = np.abs(np.diff(gray.astype(np.float32), axis=0))
    grid_columns = horizontal[:, 7::8]
    grid_rows = vertical[7::8, :]
    non_grid_columns = horizontal[:, 3::8]
    non_grid_rows = vertical[3::8, :]
    grid_mean = float(
        np.mean(
            [
                np.mean(grid_columns) if grid_columns.size else 0.0,
                np.mean(grid_rows) if grid_rows.size else 0.0,
            ]
        )
    )
    non_grid_mean = float(
        np.mean(
            [
                np.mean(non_grid_columns)
                if non_grid_columns.size
                else 0.0,
                np.mean(non_grid_rows) if non_grid_rows.size else 0.0,
            ]
        )
    )
    block_grid_score = grid_mean / max(1.0, non_grid_mean)
    recompression_scores = []
    source = gray
    for quality in (70, 85, 95):
        ok, encoded = cv2.imencode(
            ".jpg", source, [int(cv2.IMWRITE_JPEG_QUALITY), quality]
        )
        decoded = cv2.imdecode(encoded, cv2.IMREAD_GRAYSCALE) if ok else None
        recompression_scores.append(
            float(np.mean(cv2.absdiff(source, decoded)))
            if decoded is not None and decoded.shape == source.shape else 0.0
        )
    spread = float(np.std(recompression_scores))
    possible_double = block_grid_score >= 1.14 and spread >= 0.8 and float(
        ela.get("p95_difference", 0.0)
    ) >= 8.0

    state = (
        STATUS_REVIEW_REQUIRED if possible_double and block_grid_score >= 1.3
        else STATUS_WEAK_REVIEW_SIGNAL if possible_double
        else STATUS_NO_SIGNIFICANT_SIGNAL
    )

    return {
        **metadata,
        "state": state,
        "supported": True,
        "block_grid_score": _round(block_grid_score),
        "possible_double_compression_signal": bool(possible_double),
        "recompression_difference_scores": [_round(v) for v in recompression_scores],
        "recompression_score": _round(spread),
        "reason_code": (
            "jpeg_grid_ela_inconsistency"
            if possible_double
            else "jpeg_metadata_present"
        ),
    }


def _resampling_signal(gray: np.ndarray) -> dict[str, Any]:
    height, width = gray.shape
    if min(height, width) < 96 or float(np.std(gray)) < 4.0:
        return {"state": STATUS_UNSUPPORTED, "supported": False, "score": 0.0,
                "candidate_count": 0, "reason_code": "resampling_source_unsuitable"}
    lap = np.abs(cv2.Laplacian(gray, cv2.CV_32F))
    def periodic(axis: int) -> float:
        profile = np.mean(lap, axis=axis).astype(np.float64)
        profile -= np.mean(profile)
        power = np.abs(np.fft.rfft(profile)) ** 2
        if power.size < 8 or float(np.sum(power[1:])) <= 0.0:
            return 0.0
        lo, hi = 2, min(power.size, max(8, len(profile) // 3))
        return min(1.0, float(np.max(power[lo:hi]) / np.sum(power[1:])))
    horizontal = periodic(0)
    vertical = periodic(1)
    score = max(horizontal, vertical)
    state = (STATUS_REVIEW_REQUIRED if score >= 0.10 else
             STATUS_WEAK_REVIEW_SIGNAL if score >= 0.025 else
             STATUS_NO_SIGNIFICANT_SIGNAL)
    return {"state": state, "supported": True, "score": _round(score),
            "horizontal_score": _round(horizontal), "vertical_score": _round(vertical),
            "candidate_count": 0, "reason_code": ("periodic_interpolation_indicator"
            if state != STATUS_NO_SIGNIFICANT_SIGNAL else "no_robust_periodic_indicator")}


def _copy_move_signal(gray: np.ndarray) -> dict[str, Any]:
    height, width = gray.shape
    block = COPY_MOVE_BLOCK_SIZE
    if min(height, width) < block * 4 or float(np.std(gray)) < 4.0:
        return {"state": STATUS_UNSUPPORTED, "supported": False, "score": 0.0,
                "candidate_count": 0, "candidates": [],
                "reason_code": "copy_move_source_unsuitable"}
    step = max(8, int(np.ceil(np.sqrt(((width // 8) * (height // 8)) /
                                     MAX_COPY_MOVE_BLOCKS))) * 8)
    buckets: dict[bytes, list[tuple[int, int]]] = {}
    for y in range(0, height - block + 1, step):
        for x in range(0, width - block + 1, step):
            tile = gray[y:y + block, x:x + block]
            if float(np.std(tile)) < 8.0:
                continue
            small = cv2.resize(tile, (4, 4), interpolation=cv2.INTER_AREA)
            key = np.round(small.astype(np.float32) / 8.0).astype(np.uint8).tobytes()
            buckets.setdefault(key, []).append((x, y))
    pairs = []
    for positions in buckets.values():
        for index, source in enumerate(positions):
            for target in positions[index + 1:]:
                dx, dy = target[0] - source[0], target[1] - source[1]
                if dx * dx + dy * dy < (block * 2) ** 2:
                    continue
                a = gray[source[1]:source[1]+block, source[0]:source[0]+block].astype(np.float32)
                b = gray[target[1]:target[1]+block, target[0]:target[0]+block].astype(np.float32)
                similarity = max(0.0, 1.0 - float(np.mean(np.abs(a-b))) / 255.0)
                if similarity < 0.97:
                    continue
                digest = hashlib.sha256(f"{source}|{target}|{block}".encode()).hexdigest()[:12]
                pairs.append({"candidate_id": f"cmc_{digest}",
                    "source_bbox": [source[0], source[1], block, block],
                    "target_bbox": [target[0], target[1], block, block],
                    "similarity_score": _round(similarity), "displacement": [dx, dy],
                    "support_count": 1, "reason_code": "separated_similar_blocks"})
    raw_pair_count = len(pairs)
    unique_neighborhoods = {
        tuple(candidate["source_bbox"][:2])
        for candidate in pairs
    } | {
        tuple(candidate["target_bbox"][:2])
        for candidate in pairs
    }
    displacement_diversity = len(
        {tuple(candidate["displacement"]) for candidate in pairs}
    )
    repeated_pattern_context = (
        raw_pair_count >= MAX_COPY_MOVE_PAIRS + 4
        and len(unique_neighborhoods) >= 8
        and displacement_diversity >= 4
    )
    pairs = sorted(
        pairs,
        key=lambda p: (-p["similarity_score"], p["candidate_id"]),
    )[:MAX_COPY_MOVE_PAIRS]
    if repeated_pattern_context:
        pairs = []
    state = STATUS_WEAK_REVIEW_SIGNAL if pairs else STATUS_NO_SIGNIFICANT_SIGNAL
    return {"state": state, "supported": True,
            "score": pairs[0]["similarity_score"] if pairs else 0.0,
            "candidate_count": len(pairs), "candidates": pairs,
            "raw_match_count": min(raw_pair_count, MAX_COPY_MOVE_BLOCKS),
            "unique_neighborhood_support": min(
                len(unique_neighborhoods), MAX_COPY_MOVE_BLOCKS
            ),
            "displacement_diversity": min(
                displacement_diversity, MAX_COPY_MOVE_BLOCKS
            ),
            "repeated_pattern_context": repeated_pattern_context,
            "reason_code": (
                "repeated_pattern_copy_move_suppressed"
                if repeated_pattern_context
                else "copy_move_candidates_present"
                if pairs
                else "no_copy_move_candidate"
            )}


def _noise_signal(
    gray: np.ndarray,
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    blurred = cv2.GaussianBlur(gray, (3, 3), 0)
    residual = cv2.absdiff(gray, blurred)
    tile_scores = _tile_statistics(residual, statistic="std")
    values = [score for score, _bbox in tile_scores]
    global_estimate = float(np.std(residual))
    regional_mean = float(np.mean(values)) if values else 0.0
    regional_std = float(np.std(values)) if values else 0.0
    inconsistency = regional_std / max(1.0, regional_mean)
    threshold = regional_mean + max(5.0, regional_std * 2.75)
    regions = _regions_from_scores(
        tile_scores,
        signal_type="noise",
        reason_code="regional_noise_inconsistency",
        threshold=threshold,
    )
    state = (
        STATUS_REVIEW_REQUIRED
        if len(regions) >= 2 or inconsistency >= 0.95
        else STATUS_WEAK_REVIEW_SIGNAL
        if regions or inconsistency >= 0.65
        else STATUS_NO_SIGNIFICANT_SIGNAL
    )

    return (
        {
            "state": state,
            "global_estimate": _round(global_estimate),
            "regional_mean": _round(regional_mean),
            "regional_std": _round(regional_std),
            "inconsistency_score": _round(inconsistency),
            "regional_inconsistency_count": len(regions),
            "reason_code": (
                "regional_noise_inconsistency"
                if state != STATUS_NO_SIGNIFICANT_SIGNAL
                else "noise_consistent"
            ),
        },
        regions,
    )


def _sharpness_signal(
    gray: np.ndarray,
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    tile_scores = _tile_statistics(gray, statistic="laplacian_var")
    values = [score for score, _bbox in tile_scores]
    global_estimate = float(np.var(cv2.Laplacian(gray, cv2.CV_64F)))
    regional_mean = float(np.mean(values)) if values else 0.0
    regional_std = float(np.std(values)) if values else 0.0
    inconsistency = regional_std / max(1.0, regional_mean)
    threshold = regional_mean + max(30.0, regional_std * 2.5)
    regions = _regions_from_scores(
        tile_scores,
        signal_type="sharpness",
        reason_code="regional_sharpness_inconsistency",
        threshold=threshold,
    )
    state = (
        STATUS_REVIEW_REQUIRED
        if len(regions) >= 2 or inconsistency >= 1.25
        else STATUS_WEAK_REVIEW_SIGNAL
        if regions or inconsistency >= 0.85
        else STATUS_NO_SIGNIFICANT_SIGNAL
    )

    return (
        {
            "state": state,
            "global_estimate": _round(global_estimate),
            "regional_mean": _round(regional_mean),
            "regional_std": _round(regional_std),
            "inconsistency_score": _round(inconsistency),
            "regional_inconsistency_count": len(regions),
            "reason_code": (
                "regional_sharpness_inconsistency"
                if state != STATUS_NO_SIGNIFICANT_SIGNAL
                else "sharpness_consistent"
            ),
        },
        regions,
    )


def _alpha_from_source(source_path: Path | None) -> np.ndarray | None:
    if source_path is None:
        return None

    try:
        with Image.open(source_path) as image:
            if image.mode not in {"RGBA", "LA"} and "transparency" not in image.info:
                return None

            alpha = image.convert("RGBA").getchannel("A")
            return np.array(alpha)
    except Exception:
        return None


def _alpha_signal(
    image: np.ndarray,
    *,
    source_path: Path | None,
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    alpha = None

    if image.ndim == 3 and image.shape[2] == 4:
        alpha = image[:, :, 3]
    else:
        alpha = _alpha_from_source(source_path)

    if alpha is None:
        return (
            {
                "state": STATUS_NO_SIGNIFICANT_SIGNAL,
                "alpha_channel_present": False,
                "non_opaque_pixel_count": 0,
                "non_opaque_pixel_ratio": 0.0,
                "abrupt_boundary_score": 0.0,
                "boundary_region_count": 0,
                "reason_code": "no_alpha_channel",
            },
            [],
        )

    if alpha.shape[:2] != image.shape[:2]:
        alpha = cv2.resize(
            alpha,
            (image.shape[1], image.shape[0]),
            interpolation=cv2.INTER_NEAREST,
        )

    non_opaque = alpha < 255
    non_opaque_count = int(np.count_nonzero(non_opaque))
    ratio = non_opaque_count / max(1, alpha.size)
    gradient_x = cv2.Sobel(alpha, cv2.CV_32F, 1, 0, ksize=3)
    gradient_y = cv2.Sobel(alpha, cv2.CV_32F, 0, 1, ksize=3)
    gradient = cv2.magnitude(gradient_x, gradient_y)
    boundary_score = float(
        np.count_nonzero(gradient >= 64.0) / max(1, alpha.size)
    )
    tile_scores = _tile_statistics(gradient, statistic="mean")
    threshold = max(8.0, float(np.mean(gradient)) + float(np.std(gradient)) * 2.0)
    regions = _regions_from_scores(
        tile_scores,
        signal_type="alpha",
        reason_code="abrupt_alpha_boundary",
        threshold=threshold,
    )
    state = (
        STATUS_REVIEW_REQUIRED
        if boundary_score >= 0.03 and regions
        else STATUS_WEAK_REVIEW_SIGNAL
        if non_opaque_count > 0
        else STATUS_NO_SIGNIFICANT_SIGNAL
    )

    return (
        {
            "state": state,
            "alpha_channel_present": True,
            "non_opaque_pixel_count": non_opaque_count,
            "non_opaque_pixel_ratio": _round(ratio),
            "abrupt_boundary_score": _round(boundary_score),
            "boundary_region_count": len(regions),
            "reason_code": (
                "abrupt_alpha_boundary"
                if regions
                else "alpha_channel_present"
            ),
        },
        regions,
    )


def analyze_image_manipulation(
    image: np.ndarray,
    *,
    source_path: Path | None = None,
) -> dict[str, Any]:
    if not isinstance(image, np.ndarray) or image.size == 0:
        raise ValueError("image must be a non-empty numpy array")

    image = _bounded_image(image)
    height, width = image.shape[:2]
    gray = _gray(image)
    metadata = _source_metadata(source_path)
    ela, ela_regions = _ela_signal(image, metadata)
    jpeg = _jpeg_signal(gray, metadata, ela)
    noise, noise_regions = _noise_signal(gray)
    sharpness, sharpness_regions = _sharpness_signal(gray)
    alpha, alpha_regions = _alpha_signal(image, source_path=source_path)
    resampling = _resampling_signal(gray)
    copy_move = _copy_move_signal(gray)
    repeated_pattern_dependency = bool(
        copy_move.get("repeated_pattern_context")
        and resampling.get("state") == STATUS_REVIEW_REQUIRED
    )
    if (
        not repeated_pattern_dependency
        and resampling.get("state") == STATUS_WEAK_REVIEW_SIGNAL
        and float(sharpness.get("global_estimate", 0.0)) < 10.0
        and noise.get("state") == STATUS_NO_SIGNIFICANT_SIGNAL
        and copy_move.get("state") == STATUS_NO_SIGNIFICANT_SIGNAL
    ):
        resampling = {
            **resampling,
            "state": STATUS_NO_SIGNIFICANT_SIGNAL,
            "reason_code": "weak_periodicity_in_low_detail_texture",
        }
    regions = (
        ela_regions
        + noise_regions
        + sharpness_regions
        + alpha_regions
    )
    signal_items = [
        ela,
        jpeg,
        noise,
        sharpness,
        alpha,
        resampling,
        copy_move,
    ]
    effective_signal_items = [
        item
        for item in signal_items
        if not (
            repeated_pattern_dependency
            and item is resampling
        )
    ]
    reason_codes = sorted(
        {
            str(item.get("reason_code", ""))
            for item in signal_items
            if str(item.get("reason_code", ""))
        }
    )
    if repeated_pattern_dependency:
        reason_codes.append("repeated_pattern_dependent_signals")
        reason_codes.sort()
    review_signal_count = sum(
        1
        for item in effective_signal_items
        if item.get("state")
        in {
            STATUS_WEAK_REVIEW_SIGNAL,
            STATUS_REVIEW_REQUIRED,
        }
    )
    signal_count = sum(
        1
        for item in effective_signal_items
        if item.get("state") != STATUS_NO_SIGNIFICANT_SIGNAL
        and item.get("state") != STATUS_UNSUPPORTED
    )

    if review_signal_count >= 2:
        status = STATUS_MULTIPLE_INCONSISTENCY_SIGNALS
    elif any(
        item.get("state") == STATUS_REVIEW_REQUIRED
        for item in effective_signal_items
    ):
        status = STATUS_REVIEW_REQUIRED
    elif review_signal_count == 1:
        status = STATUS_WEAK_REVIEW_SIGNAL
    else:
        status = STATUS_NO_SIGNIFICANT_SIGNAL

    return image_manipulation_payload(
        status=status,
        width=int(width),
        height=int(height),
        ela=ela,
        jpeg=jpeg,
        noise=noise,
        sharpness=sharpness,
        alpha=alpha,
        resampling=resampling,
        copy_move=copy_move,
        regions=regions,
        signal_count=signal_count,
        review_signal_count=review_signal_count,
        reason_codes=reason_codes,
    )


def image_manipulation_not_attempted(
    image: np.ndarray,
    *,
    reason: str = "image_manipulation_not_attempted",
) -> dict[str, Any]:
    height, width = image.shape[:2] if isinstance(image, np.ndarray) else (0, 0)
    return image_manipulation_payload(
        status=STATUS_UNSUPPORTED,
        width=int(width),
        height=int(height),
        ela={
            "state": STATUS_UNSUPPORTED,
            "supported": False,
            "reason_code": reason,
        },
        jpeg={
            "state": STATUS_UNSUPPORTED,
            "supported": False,
            "reason_code": reason,
        },
        noise={
            "state": STATUS_UNSUPPORTED,
            "reason_code": reason,
        },
        sharpness={
            "state": STATUS_UNSUPPORTED,
            "reason_code": reason,
        },
        alpha={
            "state": STATUS_UNSUPPORTED,
            "reason_code": reason,
        },
        resampling={
            "state": STATUS_UNSUPPORTED,
            "supported": False,
            "reason_code": reason,
        },
        copy_move={
            "state": STATUS_UNSUPPORTED,
            "supported": False,
            "reason_code": reason,
        },
        reason_codes=[reason],
    )
