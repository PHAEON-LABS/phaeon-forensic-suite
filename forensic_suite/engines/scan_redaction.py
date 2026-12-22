"""Analysis of dark redaction boxes in scanned or photographed pages.

A felt-tip or marker box over printed text is often not uniformly opaque in
every colour channel: dye-based inks transmit part of the red or blue light,
while carbon toner stays dark. Inside every detected box, each colour
channel is denoised, the slowly varying background is removed and the
remaining dark structure is tested for text-like, horizontally aligned
components. Results are measurements only (counts, ratios, channel names);
pixel data is written solely by the explicit export.
"""

from __future__ import annotations

from typing import Any

import cv2
import numpy as np

from forensic_suite.core.runtime_tuning import configure_opencv as _configure_opencv
from forensic_suite.core.scan_redaction import (
    BOX_STRUCTURE,
    BOX_TOO_SMALL,
    BOX_UNIFORM,
    BOX_WEAK,
    MAX_SCAN_REDACTION_BOXES,
    scan_redaction_payload,
)

_configure_opencv(cv2)
del _configure_opencv

DARK_THRESHOLD = 100
MAX_BOX_MEAN = 110
MIN_BOX_WIDTH = 20
MIN_BOX_HEIGHT = 10
MIN_BOX_AREA = 400
MIN_FILL_RATIO = 0.75
MAX_PAGE_FRACTION = 0.6
NOISE_FACTOR = 3.0
MIN_NOISE_LEVEL = 1.0
MIN_STRUCTURE_DEPTH = 4.0
MIN_TEXT_COMPONENTS = 4
MAX_ROW_HEIGHT_VARIATION = 0.45
MAX_BASELINE_SPREAD = 0.2
MIN_ROW_COVERAGE = 0.6
MIN_STRUCTURE_CONTRAST = 2.0
WEAK_CONTRAST = 3.0
WEAK_MIN_SPREAD = 10.0
MAX_ANALYSIS_DIMENSION = 6000
BRIGHT_LEVEL = 150
MAX_BRIGHT_FRACTION = 0.02
MIN_ROTATION_DEGREES = 1.0
MAX_ROTATION_DEGREES = 30.0

CHANNEL_NAMES = (
    "blue",
    "green",
    "red",
    "gray",
    "lab_l",
    "lab_a",
    "lab_b",
    "hsv_v",
)


def _bgr(image: np.ndarray) -> np.ndarray:
    if image.ndim == 2:
        return cv2.cvtColor(image, cv2.COLOR_GRAY2BGR)

    if image.shape[2] == 4:
        return cv2.cvtColor(image, cv2.COLOR_BGRA2BGR)

    return image


def channel_planes(crop: np.ndarray) -> dict[str, np.ndarray]:
    lab = cv2.cvtColor(crop, cv2.COLOR_BGR2LAB)
    hsv = cv2.cvtColor(crop, cv2.COLOR_BGR2HSV)
    return {
        "blue": crop[:, :, 0],
        "green": crop[:, :, 1],
        "red": crop[:, :, 2],
        "gray": cv2.cvtColor(crop, cv2.COLOR_BGR2GRAY),
        "lab_l": lab[:, :, 0],
        "lab_a": lab[:, :, 1],
        "lab_b": lab[:, :, 2],
        "hsv_v": hsv[:, :, 2],
    }


def detect_redaction_boxes(image: np.ndarray) -> list[dict[str, Any]]:
    """Dark, mostly filled rectangles that are thicker than text strokes."""

    image = _bgr(image)
    gray = cv2.cvtColor(image, cv2.COLOR_BGR2GRAY)
    height, width = gray.shape
    mask = (gray < DARK_THRESHOLD).astype(np.uint8) * 255
    stroke = max(5, int(round(min(height, width) / 300)) | 1)
    mask = cv2.morphologyEx(
        mask,
        cv2.MORPH_OPEN,
        cv2.getStructuringElement(cv2.MORPH_RECT, (stroke, stroke)),
    )
    mask = cv2.morphologyEx(
        mask,
        cv2.MORPH_CLOSE,
        cv2.getStructuringElement(cv2.MORPH_RECT, (5, 5)),
    )
    contours, _ = cv2.findContours(mask, cv2.RETR_EXTERNAL, cv2.CHAIN_APPROX_SIMPLE)
    boxes = []

    for contour in contours:
        x, y, box_width, box_height = cv2.boundingRect(contour)
        area = box_width * box_height

        if area > MAX_PAGE_FRACTION * height * width:
            continue

        (centre_x, centre_y), (long_side, short_side), angle = _normalized_rect(
            cv2.minAreaRect(contour)
        )
        rotated = MIN_ROTATION_DEGREES <= abs(angle) <= MAX_ROTATION_DEGREES
        region_mask = np.zeros((box_height, box_width), dtype=np.uint8)

        if rotated:
            polygon = cv2.boxPoints(((centre_x, centre_y), (long_side, short_side), angle))
            polygon = np.round(polygon - np.array([x, y])).astype(np.int32)
            cv2.fillPoly(region_mask, [polygon], 255)
            measured_width, measured_height = long_side, short_side
        else:
            region_mask[:] = 255
            measured_width, measured_height = box_width, box_height

        if (
            measured_width < MIN_BOX_WIDTH
            or measured_height < MIN_BOX_HEIGHT
            or measured_width * measured_height < MIN_BOX_AREA
        ):
            continue

        inside = region_mask > 0
        region = mask[y:y + box_height, x:x + box_width]
        fill_ratio = float(np.count_nonzero(region[inside])) / float(max(1, np.count_nonzero(inside)))

        if fill_ratio < MIN_FILL_RATIO:
            continue

        mean_luma = float(gray[y:y + box_height, x:x + box_width][inside].mean())

        if mean_luma > MAX_BOX_MEAN:
            continue

        box = {
            "bbox": (int(x), int(y), int(box_width), int(box_height)),
            "fill_ratio": fill_ratio,
            "mean_luma": mean_luma,
            "angle": round(float(angle), 1) if rotated else 0.0,
        }

        if rotated:
            box["rotated_rect"] = (
                int(round(centre_x)),
                int(round(centre_y)),
                int(round(long_side)),
                int(round(short_side)),
            )

        boxes.append(box)

    boxes.sort(key=lambda item: (item["bbox"][1], item["bbox"][0]))
    return boxes


def _normalized_rect(rect: Any) -> tuple[tuple[float, float], tuple[float, float], float]:
    """minAreaRect with the long side first and its angle in (-90, 90]."""

    (centre_x, centre_y), (first, second), angle = rect

    if first < second:
        first, second = second, first
        angle += 90.0

    while angle > 90.0:
        angle -= 180.0

    while angle <= -90.0:
        angle += 180.0

    return (float(centre_x), float(centre_y)), (float(first), float(second)), float(angle)


def box_region(image: np.ndarray, box: Any) -> tuple[np.ndarray, tuple[int, int, int, int]]:
    """Image and box coordinates for analysis; tilted boxes are straightened."""

    bbox = tuple(int(value) for value in box["bbox"])
    angle = float(box.get("angle") or 0.0)
    rotated_rect = box.get("rotated_rect")

    if abs(angle) < MIN_ROTATION_DEGREES or not rotated_rect:
        return image, bbox

    centre_x, centre_y, long_side, short_side = (int(value) for value in rotated_rect)
    pad = max(4, short_side // 4)
    out_width, out_height = long_side + 2 * pad, short_side + 2 * pad
    matrix = cv2.getRotationMatrix2D((float(centre_x), float(centre_y)), angle, 1.0)
    matrix[0, 2] += out_width / 2.0 - centre_x
    matrix[1, 2] += out_height / 2.0 - centre_y
    upright = cv2.warpAffine(
        image,
        matrix,
        (out_width, out_height),
        flags=cv2.INTER_LINEAR,
        borderMode=cv2.BORDER_REPLICATE,
    )
    return upright, (pad, pad, long_side, short_side)


def interior(bbox: tuple[int, int, int, int]) -> tuple[int, int, int, int]:
    x, y, width, height = bbox
    margin_x = max(2, int(round(width * 0.06)))
    margin_y = max(2, int(round(height * 0.12)))
    return (
        x + margin_x,
        y + margin_y,
        max(0, width - 2 * margin_x),
        max(0, height - 2 * margin_y),
    )


def _detail(plane: np.ndarray) -> tuple[np.ndarray, float]:
    plane = plane.astype(np.float32)
    smooth = cv2.medianBlur(plane.astype(np.uint8), 3).astype(np.float32)
    sigma = max(2.0, min(plane.shape) / 3.0)
    background = cv2.GaussianBlur(smooth, (0, 0), sigma)
    residual = plane - smooth
    noise = 1.4826 * float(np.median(np.abs(residual - np.median(residual))))
    return smooth - background, max(noise, MIN_NOISE_LEVEL)


def _text_like_components(binary: np.ndarray) -> tuple[int, int, float]:
    """Largest row of components that looks like a line of glyphs.

    A row counts only when its components have similar heights and share a
    baseline. Text puts nearly all components into such rows; blotchy
    texture forms rows only by chance, so its row coverage stays low.
    """

    count, _, stats, centroids = cv2.connectedComponentsWithStats(binary, connectivity=8)
    height = binary.shape[0]
    candidates = []

    for index in range(1, count):
        _, top, width, component_height, area = stats[index]
        fill = area / float(max(1, width * component_height))

        if (
            component_height < 5
            or component_height > 0.98 * height
            or width < 2
            or width > 3 * component_height
            or area < 12
            or fill < 0.12
            or fill > 0.85
        ):
            continue

        candidates.append(
            (float(centroids[index][1]), float(component_height), float(top + component_height))
        )

    if not candidates:
        return 0, 0, 0.0

    median_height = float(np.median([item[1] for item in candidates]))
    rows = sorted(
        (
            [item for item in candidates if abs(item[0] - centre) <= 0.5 * median_height]
            for centre, _, _ in candidates
        ),
        key=len,
        reverse=True,
    )
    chosen: list[tuple[float, int]] = []

    for row in rows:
        if len(row) < MIN_TEXT_COMPONENTS:
            break

        heights = np.array([item[1] for item in row])
        bottoms = np.array([item[2] for item in row])
        row_height = float(np.median(heights))
        height_variation = float(heights.std() / max(heights.mean(), 1.0))
        baseline_spread = float(np.median(np.abs(bottoms - np.median(bottoms)))) / max(row_height, 1.0)

        if height_variation > MAX_ROW_HEIGHT_VARIATION or baseline_spread > MAX_BASELINE_SPREAD:
            continue

        centre = float(np.median([item[0] for item in row]))

        if any(abs(centre - other) < 1.2 * median_height for other, _ in chosen):
            continue

        chosen.append((centre, len(row)))

    if not chosen:
        return 0, len(candidates), 0.0

    coverage = sum(size for _, size in chosen) / float(len(candidates))
    return max(size for _, size in chosen), len(candidates), coverage


def analyze_channel(plane: np.ndarray) -> dict[str, Any]:
    detail, noise = _detail(plane)
    spread = float(np.percentile(detail, 98) - np.percentile(detail, 2))
    contrast_ratio = spread / noise
    threshold = max(NOISE_FACTOR * noise, MIN_STRUCTURE_DEPTH)
    binary = (detail < -threshold).astype(np.uint8) * 255
    binary = cv2.morphologyEx(
        binary,
        cv2.MORPH_OPEN,
        cv2.getStructuringElement(cv2.MORPH_RECT, (2, 2)),
    )
    aligned, components, coverage = _text_like_components(binary)
    return {
        "contrast_ratio": contrast_ratio,
        "spread": spread,
        "aligned_component_count": aligned,
        "component_count": components,
        "row_coverage": coverage,
        "noise_level": noise,
    }


def analyze_box(image: np.ndarray, bbox: tuple[int, int, int, int]) -> dict[str, Any]:
    x, y, width, height = interior(bbox)

    if width < 16 or height < 8:
        return {"status": BOX_TOO_SMALL, "best_channel": None, "bright_content": False, "channels": {}}

    crop = image[y:y + height, x:x + width]
    # Light content inside a dark box (inverted heading text, paper showing
    # through gaps) is visible anyway; its letter counters would otherwise
    # look like hidden glyphs, so such boxes are capped at weak structure.
    gray = cv2.cvtColor(crop, cv2.COLOR_BGR2GRAY)
    bright_content = float(np.mean(gray > BRIGHT_LEVEL)) >= MAX_BRIGHT_FRACTION
    channels = {
        name: analyze_channel(plane)
        for name, plane in channel_planes(crop).items()
    }

    def rank(item: tuple[str, dict[str, Any]]) -> tuple[bool, float, float]:
        values = item[1]
        return (
            values["row_coverage"] >= MIN_ROW_COVERAGE,
            values["aligned_component_count"],
            values["contrast_ratio"],
        )

    best_channel, best = max(channels.items(), key=rank)
    structured = [
        name
        for name, values in channels.items()
        if values["aligned_component_count"] >= MIN_TEXT_COMPONENTS
        and values["row_coverage"] >= MIN_ROW_COVERAGE
        and values["contrast_ratio"] >= MIN_STRUCTURE_CONTRAST
    ]

    if structured and not bright_content:
        status = BOX_STRUCTURE
    elif structured:
        status = BOX_WEAK
    elif best["aligned_component_count"] >= 2 or any(
        values["contrast_ratio"] >= WEAK_CONTRAST
        and values["spread"] >= WEAK_MIN_SPREAD
        for values in channels.values()
    ):
        status = BOX_WEAK
    else:
        status = BOX_UNIFORM

    return {
        "status": status,
        "best_channel": best_channel,
        "structured_channels": structured,
        "bright_content": bright_content,
        "channels": channels,
    }


def _bounded(image: np.ndarray) -> tuple[np.ndarray, float]:
    height, width = image.shape[:2]
    largest = max(height, width)

    if largest <= MAX_ANALYSIS_DIMENSION:
        return image, 1.0

    scale = MAX_ANALYSIS_DIMENSION / largest
    resized = cv2.resize(
        image,
        (max(1, round(width * scale)), max(1, round(height * scale))),
        interpolation=cv2.INTER_AREA,
    )
    return resized, scale


def analyze_scan_redactions(image: np.ndarray) -> dict[str, Any]:
    """Privacy-safe page payload for dark redaction boxes in a raster image."""

    if not isinstance(image, np.ndarray) or image.ndim not in (2, 3) or image.size == 0:
        return scan_redaction_payload([], page_size=(0, 0), supported=False)

    image, _ = _bounded(_bgr(image))
    height, width = image.shape[:2]
    detected = detect_redaction_boxes(image)
    entries = []

    for index, box in enumerate(detected[:MAX_SCAN_REDACTION_BOXES], start=1):
        region, region_bbox = box_region(image, box)
        result = analyze_box(region, region_bbox)
        best = result["channels"].get(result["best_channel"], {}) if result["best_channel"] else {}
        entries.append(
            {
                "box_id": f"box_{index:02d}",
                "bbox": box["bbox"],
                "fill_ratio": box["fill_ratio"],
                "mean_luma": box["mean_luma"],
                "status": result["status"],
                "best_channel": result["best_channel"],
                "structured_channel_count": len(result.get("structured_channels", [])),
                "bright_content": bool(result.get("bright_content")),
                "aligned_component_count": int(best.get("aligned_component_count", 0)),
                "contrast_ratio": float(best.get("contrast_ratio", 0.0)),
                "angle": float(box.get("angle", 0.0)),
                "rotated_rect": box.get("rotated_rect"),
            }
        )

    return scan_redaction_payload(
        entries,
        page_size=(width, height),
        detected_count=len(detected),
    )


def enhanced_box_views(image: np.ndarray, box: Any) -> dict[str, np.ndarray]:
    """Contrast-stretched views of one box per channel (export only).

    ``box`` is a payload box (straightened when tilted) or a plain bbox.
    """

    image = _bgr(image)

    if isinstance(box, dict):
        image, bbox = box_region(image, box)
    else:
        bbox = tuple(int(value) for value in box)

    x, y, width, height = bbox
    pad = max(4, height // 4)
    x0, y0 = max(0, x - pad), max(0, y - pad)
    x1 = min(image.shape[1], x + width + pad)
    y1 = min(image.shape[0], y + height + pad)
    crop = image[y0:y1, x0:x1]
    inner = image[interior(bbox)[1]:interior(bbox)[1] + interior(bbox)[3], interior(bbox)[0]:interior(bbox)[0] + interior(bbox)[2]]
    inner_planes = channel_planes(inner) if inner.size else {}
    views = {"original": crop.copy()}

    for name, plane in channel_planes(crop).items():
        reference = inner_planes.get(name, plane)
        low, high = np.percentile(reference, (1, 99)) if reference.size else (0, 255)
        high = max(float(high), float(low) + 1.0)
        stretched = np.clip((plane.astype(np.float32) - low) * (255.0 / (high - low)), 0, 255).astype(np.uint8)
        views[name] = stretched
        views[name + "_clahe"] = cv2.createCLAHE(clipLimit=3.0, tileGridSize=(4, 4)).apply(stretched)

    return views
