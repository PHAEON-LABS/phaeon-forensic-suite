from __future__ import annotations

from pathlib import Path
from typing import Any

import cv2
import numpy as np
from PIL import Image

from forensic_suite.core.image_forensics import (
    image_forensics_payload,
)
from forensic_suite.core.runtime_tuning import (
    configure_opencv as _configure_opencv,
)


_configure_opencv(cv2)
del _configure_opencv

HISTOGRAM_BIN_COUNT = 16


def _round(value: Any, digits: int = 6) -> float:
    try:
        number = float(value)
    except (TypeError, ValueError, OverflowError):
        return 0.0

    if not np.isfinite(number):
        return 0.0

    return round(number, digits)


def _color_mode(image: np.ndarray) -> str:
    if image.ndim == 2:
        return "grayscale"

    channels = int(image.shape[2]) if image.ndim == 3 else 0

    return {
        1: "grayscale",
        3: "bgr",
        4: "bgra",
    }.get(channels, "unknown")


def _channel_count(image: np.ndarray) -> int:
    if image.ndim == 2:
        return 1

    if image.ndim == 3:
        return int(image.shape[2])

    return 0


def _bit_depth(image: np.ndarray) -> int:
    if image.dtype == np.uint8:
        return 8

    if image.dtype == np.uint16:
        return 16

    return int(image.dtype.itemsize * 8)


def _luminance(image: np.ndarray) -> np.ndarray:
    if image.ndim == 2:
        return image

    if image.shape[2] == 4:
        return cv2.cvtColor(image, cv2.COLOR_BGRA2GRAY)

    if image.shape[2] >= 3:
        return cv2.cvtColor(image[:, :, :3], cv2.COLOR_BGR2GRAY)

    return image[:, :, 0]


def _histogram_summary(luminance: np.ndarray) -> list[float]:
    hist, _bins = np.histogram(
        luminance,
        bins=HISTOGRAM_BIN_COUNT,
        range=(0, 256),
    )
    total = max(1, int(luminance.size))
    return [
        _round(value / total)
        for value in hist.tolist()
    ]


def _entropy(luminance: np.ndarray) -> float:
    hist, _bins = np.histogram(
        luminance,
        bins=256,
        range=(0, 256),
    )
    total = max(1, int(hist.sum()))
    probabilities = hist.astype(np.float64) / total
    probabilities = probabilities[probabilities > 0]

    return _round(
        -np.sum(probabilities * np.log2(probabilities))
    )


def _channel_statistics(image: np.ndarray) -> dict[str, dict[str, float]]:
    if image.ndim == 2:
        channels = {
            "gray": image,
        }
    else:
        labels = ["blue", "green", "red", "alpha"]
        channels = {
            labels[index]: image[:, :, index]
            for index in range(min(image.shape[2], len(labels)))
        }

    return {
        name: {
            "mean": _round(np.mean(channel)),
            "std": _round(np.std(channel)),
        }
        for name, channel in channels.items()
    }


def _channel_imbalance(
    channel_statistics: dict[str, dict[str, float]],
) -> dict[str, float]:
    color_means = [
        stats["mean"]
        for name, stats in channel_statistics.items()
        if name in {"blue", "green", "red"}
    ]

    if len(color_means) < 3:
        return {
            "mean_delta": 0.0,
            "mean_delta_ratio": 0.0,
        }

    mean_delta = max(color_means) - min(color_means)
    return {
        "mean_delta": _round(mean_delta),
        "mean_delta_ratio": _round(mean_delta / 255.0),
    }


def _saturation(image: np.ndarray) -> dict[str, float]:
    if image.ndim != 3 or image.shape[2] < 3:
        return {
            "mean": 0.0,
            "std": 0.0,
        }

    hsv = cv2.cvtColor(image[:, :, :3], cv2.COLOR_BGR2HSV)
    saturation = hsv[:, :, 1]
    return {
        "mean": _round(np.mean(saturation)),
        "std": _round(np.std(saturation)),
    }


def _compression_metadata(source_path: Path | None) -> dict[str, Any]:
    if source_path is None:
        return {
            "format": "unknown",
            "jpeg_detected": False,
            "metadata_key_count": 0,
        }

    try:
        with Image.open(source_path) as image:
            image_format = str(image.format or "unknown").lower()
            metadata_key_count = len(image.info)
            return {
                "format": image_format,
                "jpeg_detected": image_format in {"jpeg", "jpg"},
                "metadata_key_count": metadata_key_count,
            }
    except Exception:
        return {
            "format": "unknown",
            "jpeg_detected": False,
            "metadata_key_count": 0,
        }


def _source_alpha_present(source_path: Path | None) -> bool:
    if source_path is None:
        return False

    try:
        with Image.open(source_path) as image:
            return image.mode in {"RGBA", "LA"} or (
                "transparency" in image.info
            )
    except Exception:
        return False


def _signals(
    *,
    entropy: float,
    contrast_std: float,
    contrast_range: float,
    edge_density: float,
    channel_imbalance: dict[str, float],
    alpha_channel_present: bool,
    compression: dict[str, Any],
) -> list[dict[str, str]]:
    signals = []

    def add(signal_id: str, confidence: str = "low") -> None:
        signals.append(
            {
                "id": signal_id,
                "status": "review",
                "reason_code": signal_id,
                "confidence": confidence,
                "severity": "review",
            }
        )

    if alpha_channel_present:
        add("alpha_channel_present", "medium")

    if entropy <= 0.25:
        add("very_low_entropy", "medium")

    if contrast_range >= 250 and contrast_std >= 100:
        add("extreme_contrast", "medium")
    elif contrast_std <= 2.0:
        add("low_contrast", "low")

    if edge_density >= 0.35:
        add("high_edge_density", "low")

    if channel_imbalance.get("mean_delta", 0.0) >= 80.0:
        add("channel_imbalance", "low")

    if compression.get("jpeg_detected"):
        add("jpeg_compression_metadata", "low")

    return signals


def analyze_image_forensics(
    image: np.ndarray,
    *,
    source_path: Path | None = None,
) -> dict[str, Any]:
    if not isinstance(image, np.ndarray) or image.size == 0:
        raise ValueError("image must be a non-empty numpy array")

    height, width = image.shape[:2]
    luminance = _luminance(image)
    luminance_float = luminance.astype(np.float64)
    contrast_range = float(np.max(luminance) - np.min(luminance))
    contrast_std = float(np.std(luminance_float))
    laplacian = cv2.Laplacian(luminance, cv2.CV_64F)
    edges = cv2.Canny(luminance, 100, 200)
    edge_density = float(np.count_nonzero(edges) / max(1, edges.size))
    channel_statistics = _channel_statistics(image)
    channel_imbalance = _channel_imbalance(channel_statistics)
    compression = _compression_metadata(source_path)
    alpha_channel_present = (
        (image.ndim == 3 and image.shape[2] == 4)
        or _source_alpha_present(source_path)
    )
    entropy = _entropy(luminance)
    contrast = {
        "std": _round(contrast_std),
        "range": _round(contrast_range),
    }

    return image_forensics_payload(
        width=int(width),
        height=int(height),
        channel_count=_channel_count(image),
        color_mode=_color_mode(image),
        bit_depth=_bit_depth(image),
        histogram_bins=_histogram_summary(luminance),
        luminance={
            "mean": _round(np.mean(luminance_float)),
            "std": _round(np.std(luminance_float)),
            "min": _round(np.min(luminance)),
            "max": _round(np.max(luminance)),
        },
        contrast=contrast,
        entropy=entropy,
        sharpness=_round(np.var(laplacian)),
        edge_density=_round(edge_density),
        channel_statistics=channel_statistics,
        channel_imbalance=channel_imbalance,
        saturation=_saturation(image),
        alpha_channel_present=alpha_channel_present,
        compression=compression,
        signals=_signals(
            entropy=entropy,
            contrast_std=contrast_std,
            contrast_range=contrast_range,
            edge_density=edge_density,
            channel_imbalance=channel_imbalance,
            alpha_channel_present=alpha_channel_present,
            compression=compression,
        ),
    )
