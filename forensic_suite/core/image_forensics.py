from __future__ import annotations

from typing import Any, Mapping


IMAGE_FORENSICS_SCHEMA = "image_forensics_v1"
IMAGE_FORENSICS_PAGE_SCHEMA = "image_forensics_page_v1"
IMAGE_FORENSICS_NO_SIGNALS = "no_image_forensics_signals_detected"
IMAGE_FORENSICS_REVIEW = "image_forensics_review_signal"
IMAGE_FORENSICS_NOT_ATTEMPTED = "image_forensics_analysis_not_attempted"
MAX_HISTOGRAM_BINS = 32
MAX_IMAGE_FORENSICS_SIGNALS = 16

IMAGE_FORENSICS_NOTICE = (
    "Image forensic signals are deterministic statistics for review. "
    "They are not proof of manipulation and do not recover hidden "
    "content."
)

SIGNAL_REASON_CODES = {
    "alpha_channel_present": "alpha_channel_present",
    "very_low_entropy": "very_low_entropy",
    "extreme_contrast": "extreme_contrast",
    "low_contrast": "low_contrast",
    "channel_imbalance": "channel_imbalance",
    "high_edge_density": "high_edge_density",
    "jpeg_compression_metadata": "jpeg_compression_metadata",
}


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


def _safe_histogram(value: Any) -> list[float]:
    if not isinstance(value, list):
        return []

    return [
        _safe_float(item, minimum=0.0, maximum=1.0)
        for item in value[:MAX_HISTOGRAM_BINS]
    ]


def _safe_mapping_numbers(value: Any) -> dict[str, float]:
    if not isinstance(value, Mapping):
        return {}

    return {
        str(key): _safe_float(item)
        for key, item in sorted(value.items())
    }


def image_forensics_payload(
    *,
    width: int,
    height: int,
    channel_count: int,
    color_mode: str,
    bit_depth: int,
    histogram_bins: list[float],
    luminance: Mapping[str, Any],
    contrast: Mapping[str, Any],
    entropy: float,
    sharpness: float,
    edge_density: float,
    channel_statistics: Mapping[str, Any],
    channel_imbalance: Mapping[str, Any],
    saturation: Mapping[str, Any] | None = None,
    alpha_channel_present: bool = False,
    compression: Mapping[str, Any] | None = None,
    signals: list[Mapping[str, Any]] | None = None,
) -> dict[str, Any]:
    safe_signals = []

    for item in (signals or [])[:MAX_IMAGE_FORENSICS_SIGNALS]:
        if not isinstance(item, Mapping):
            continue

        signal_id = str(item.get("id", "")).strip()

        if not signal_id:
            continue

        safe_signals.append(
            {
                "id": signal_id,
                "status": str(item.get("status", "review")),
                "reason_code": str(
                    item.get(
                        "reason_code",
                        SIGNAL_REASON_CODES.get(signal_id, signal_id),
                    )
                ),
                "confidence": str(item.get("confidence", "low")),
                "severity": str(item.get("severity", "review")),
            }
        )

    status = (
        IMAGE_FORENSICS_REVIEW
        if safe_signals
        else IMAGE_FORENSICS_NO_SIGNALS
    )
    compression = compression if isinstance(compression, Mapping) else {}

    return {
        "schema": IMAGE_FORENSICS_PAGE_SCHEMA,
        "status": status,
        "width": _non_negative_int(width),
        "height": _non_negative_int(height),
        "pixel_count": _non_negative_int(width)
        * _non_negative_int(height),
        "color_mode": str(color_mode or "unknown"),
        "channel_count": _non_negative_int(channel_count),
        "bit_depth": _non_negative_int(bit_depth),
        "alpha_channel_present": bool(alpha_channel_present),
        "histogram_bins": _safe_histogram(histogram_bins),
        "luminance": _safe_mapping_numbers(luminance),
        "contrast": _safe_mapping_numbers(contrast),
        "entropy": _safe_float(entropy, minimum=0.0, maximum=16.0),
        "sharpness": _safe_float(sharpness, minimum=0.0),
        "edge_density": _safe_float(
            edge_density,
            minimum=0.0,
            maximum=1.0,
        ),
        "channel_statistics": {
            str(channel): _safe_mapping_numbers(stats)
            for channel, stats in sorted(
                channel_statistics.items()
                if isinstance(channel_statistics, Mapping)
                else []
            )
            if isinstance(stats, Mapping)
        },
        "channel_imbalance": _safe_mapping_numbers(
            channel_imbalance
        ),
        "saturation": _safe_mapping_numbers(saturation),
        "compression": {
            "format": str(compression.get("format", "unknown")),
            "jpeg_detected": bool(compression.get("jpeg_detected")),
            "metadata_key_count": _non_negative_int(
                compression.get("metadata_key_count")
            ),
        },
        "signal_count": len(safe_signals),
        "signals": sorted(
            safe_signals,
            key=lambda signal: signal["id"],
        ),
        "notice": IMAGE_FORENSICS_NOTICE,
    }


def sanitized_image_forensics(
    value: Mapping[str, Any] | None,
) -> dict[str, Any] | None:
    if not isinstance(value, Mapping):
        return None

    payload = image_forensics_payload(
        width=_non_negative_int(value.get("width")),
        height=_non_negative_int(value.get("height")),
        channel_count=_non_negative_int(value.get("channel_count")),
        color_mode=str(value.get("color_mode", "unknown")),
        bit_depth=_non_negative_int(value.get("bit_depth")),
        histogram_bins=(
            value.get("histogram_bins")
            if isinstance(value.get("histogram_bins"), list)
            else []
        ),
        luminance=(
            value.get("luminance")
            if isinstance(value.get("luminance"), Mapping)
            else {}
        ),
        contrast=(
            value.get("contrast")
            if isinstance(value.get("contrast"), Mapping)
            else {}
        ),
        entropy=_safe_float(value.get("entropy")),
        sharpness=_safe_float(value.get("sharpness")),
        edge_density=_safe_float(value.get("edge_density")),
        channel_statistics=(
            value.get("channel_statistics")
            if isinstance(value.get("channel_statistics"), Mapping)
            else {}
        ),
        channel_imbalance=(
            value.get("channel_imbalance")
            if isinstance(value.get("channel_imbalance"), Mapping)
            else {}
        ),
        saturation=(
            value.get("saturation")
            if isinstance(value.get("saturation"), Mapping)
            else {}
        ),
        alpha_channel_present=bool(
            value.get("alpha_channel_present")
        ),
        compression=(
            value.get("compression")
            if isinstance(value.get("compression"), Mapping)
            else {}
        ),
        signals=(
            value.get("signals")
            if isinstance(value.get("signals"), list)
            else []
        ),
    )
    status = str(value.get("status", payload["status"]))

    if status not in {
        IMAGE_FORENSICS_NO_SIGNALS,
        IMAGE_FORENSICS_REVIEW,
        IMAGE_FORENSICS_NOT_ATTEMPTED,
    }:
        status = payload["status"]

    payload["status"] = status
    payload["notice"] = IMAGE_FORENSICS_NOTICE
    return payload
