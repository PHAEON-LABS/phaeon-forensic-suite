"""Combine two captures of the same paper page (scan plus backlit photo).

1. Registration: ORB features with a ratio test and a RANSAC homography map
   the second capture onto the first (also tried mirrored, for photos taken
   through the back of the page).
2. Boxes: every dark redaction box found in the reference capture is
   analysed again in the registered pixels of the other capture.
3. Hidden text under light covers: text-like dark structure that the
   backlit capture shows where the reference capture has no ink at all
   (correction tape, correction fluid, paper strips). Each candidate is
   read normally and mirrored; text that reads better mirrored is print on
   the back side and is only counted.

Readable text is returned only with ``keep_text``; payload builders must
drop it.
"""

from __future__ import annotations

from typing import Any

import cv2
import re

import numpy as np

# FORENSIC OPENCV THREAD LIMIT
from forensic_suite.core.runtime_tuning import configure_opencv as _configure_opencv

_configure_opencv(cv2)
del _configure_opencv

from forensic_suite.engines.scan_redaction import analyze_box, box_region, detect_redaction_boxes  # noqa: E402

REGISTRATION_DIMENSION = 1600
ORB_FEATURES = 6000
RATIO_TEST = 0.75
RANSAC_THRESHOLD = 4.0
MIN_INLIERS = 40
MIN_INLIER_RATIO = 0.2
MAX_CANDIDATES = 24
REFERENCE_INK_RATIO = 0.75
PHOTO_DARK_RATIO = 0.82
MAX_REFERENCE_INK_FRACTION = 0.02
MIRROR_MARGIN = 5.0
HIDDEN_MIN_CONFIDENCE = 50.0
MIN_INK_AGREEMENT = 0.8
COVER_CONTRAST = 3.0
CLEAR_READING = 80.0


def _gray(image: np.ndarray) -> np.ndarray:
    return cv2.cvtColor(image, cv2.COLOR_BGR2GRAY) if image.ndim == 3 else image


def _features(image: np.ndarray) -> tuple[Any, Any, float]:
    gray = _gray(image)
    scale = min(1.0, REGISTRATION_DIMENSION / max(gray.shape[:2]))
    small = cv2.resize(gray, None, fx=scale, fy=scale, interpolation=cv2.INTER_AREA) if scale < 1.0 else gray
    small = cv2.createCLAHE(clipLimit=2.0, tileGridSize=(8, 8)).apply(small)
    keypoints, descriptors = cv2.ORB_create(nfeatures=ORB_FEATURES).detectAndCompute(small, None)
    return keypoints, descriptors, scale


def _homography(reference: tuple[Any, Any, float], moving: tuple[Any, Any, float]) -> tuple[np.ndarray | None, int, float]:
    ref_points, ref_desc, ref_scale = reference
    mov_points, mov_desc, mov_scale = moving

    if ref_desc is None or mov_desc is None or len(ref_points) < 8 or len(mov_points) < 8:
        return None, 0, 0.0

    pairs = cv2.BFMatcher(cv2.NORM_HAMMING).knnMatch(mov_desc, ref_desc, k=2)
    good = [first for first, *rest in pairs if rest and first.distance < RATIO_TEST * rest[0].distance]

    if len(good) < MIN_INLIERS:
        return None, 0, 0.0

    source = np.float32([mov_points[match.queryIdx].pt for match in good]) / mov_scale
    target = np.float32([ref_points[match.trainIdx].pt for match in good]) / ref_scale
    matrix, mask = cv2.findHomography(source, target, cv2.RANSAC, RANSAC_THRESHOLD / ref_scale)

    if matrix is None or mask is None:
        return None, 0, 0.0

    inliers = int(mask.sum())
    return matrix, inliers, inliers / max(1, len(good))


def prepare_features(image: np.ndarray) -> dict[str, Any]:
    """ORB features of a capture and of its mirror image, computed once."""

    return {
        "normal": _features(image),
        "mirrored": _features(cv2.flip(image, 1)),
        "shape": tuple(image.shape[:2]),
        "median_luma": float(np.median(_gray(image))),
    }


def register(reference: np.ndarray, moving: np.ndarray) -> dict[str, Any]:
    """Homography from ``moving`` onto ``reference``; tries the mirror too."""

    return match_features(prepare_features(reference), prepare_features(moving))


def match_features(reference: dict[str, Any], moving: dict[str, Any]) -> dict[str, Any]:
    best: dict[str, Any] = {"registered": False, "inliers": 0, "inlier_ratio": 0.0, "mirrored": False, "matrix": None}
    reference_shape = reference["shape"]

    for mirrored in (False, True):
        matrix, inliers, ratio = _homography(reference["normal"], moving["mirrored" if mirrored else "normal"])

        if matrix is None or inliers <= best["inliers"]:
            continue

        if mirrored:
            flip = np.array([[-1.0, 0.0, moving["shape"][1] - 1.0], [0.0, 1.0, 0.0], [0.0, 0.0, 1.0]])
            matrix = matrix @ flip

        best = {
            "registered": inliers >= MIN_INLIERS and ratio >= MIN_INLIER_RATIO and _plausible(matrix, reference_shape, moving["shape"]),
            "inliers": inliers,
            "inlier_ratio": round(ratio, 3),
            "mirrored": mirrored,
            "matrix": matrix,
        }

        if best["registered"] and not mirrored:
            break

    return best


def _plausible(matrix: np.ndarray, reference_shape: tuple[int, ...], moving_shape: tuple[int, ...]) -> bool:
    """The mapped photo must cover a sensible part of the reference."""

    height, width = moving_shape[:2]
    corners = cv2.perspectiveTransform(
        np.float32([[[0, 0]], [[width, 0]], [[width, height]], [[0, height]]]), matrix
    ).reshape(-1, 2)
    area = abs(float(cv2.contourArea(corners)))
    reference_area = float(reference_shape[0] * reference_shape[1])
    return 0.2 * reference_area <= area <= 25.0 * reference_area and cv2.isContourConvex(corners.astype(np.float32))


def warp_onto(reference: np.ndarray, moving: np.ndarray, matrix: np.ndarray) -> tuple[np.ndarray, np.ndarray]:
    height, width = reference.shape[:2]
    warped = cv2.warpPerspective(moving, matrix, (width, height), flags=cv2.INTER_LINEAR, borderMode=cv2.BORDER_REPLICATE)
    valid = cv2.warpPerspective(np.full(moving.shape[:2], 255, np.uint8), matrix, (width, height), flags=cv2.INTER_NEAREST)
    return warped, cv2.erode(valid, np.ones((9, 9), np.uint8)) > 0


def _text_height(ink: np.ndarray) -> int:
    count, _, stats, _ = cv2.connectedComponentsWithStats(ink.astype(np.uint8), connectivity=8)
    heights = [int(stats[index, cv2.CC_STAT_HEIGHT]) for index in range(1, count) if 6 <= stats[index, cv2.CC_STAT_HEIGHT] <= 400 and stats[index, cv2.CC_STAT_AREA] >= 12]
    return int(np.median(heights)) if heights else 24


def _normalized(gray: np.ndarray, kernel: int) -> np.ndarray:
    background = cv2.morphologyEx(gray, cv2.MORPH_CLOSE, cv2.getStructuringElement(cv2.MORPH_RECT, (kernel, kernel)))
    background = cv2.GaussianBlur(background, (0, 0), kernel / 4.0)
    return gray.astype(np.float32) / np.maximum(background.astype(np.float32), 1.0)


def _read(crop: np.ndarray) -> tuple[str, float, float]:
    """Normal and mirrored reading of a candidate: (text, conf, mirrored conf).

    The plain crop is read both ways first; the extra variants (median,
    CLAHE) are only tried while neither reading is clear.
    """

    from forensic_suite.engines.scan_redaction_ocr import _recognise, prepare_for_ocr

    def usable(reading: tuple[str, float]) -> tuple[str, float]:
        text, confidence = reading
        return (text, confidence) if sum(c.isalnum() for c in text) >= 3 else (text, 0.0)

    normal = usable(_recognise(prepare_for_ocr(crop), 8))
    mirrored = usable(_recognise(prepare_for_ocr(crop, mirrored=True), 8))

    if max(normal[1], mirrored[1]) >= CLEAR_READING and abs(normal[1] - mirrored[1]) > MIRROR_MARGIN:
        return normal[0], normal[1], mirrored[1]

    for view in (cv2.medianBlur(crop, 3), cv2.createCLAHE(clipLimit=2.0, tileGridSize=(2, 8)).apply(crop)):
        normal = max(normal, usable(_recognise(prepare_for_ocr(view), 8)), key=lambda item: item[1])

    mirrored = max(mirrored, usable(_recognise(prepare_for_ocr(cv2.medianBlur(crop, 3), mirrored=True), 8)), key=lambda item: item[1])
    return normal[0], normal[1], mirrored[1]


_WORD = re.compile(r"[^\W_]+", re.UNICODE)


def plausible_text(text: str) -> bool:
    """Reject OCR noise: needs a word of four or more letters or digits,
    mostly alphanumeric content and no upper case letter after lower case
    letters inside a word (typical for mirrored text read the wrong way)."""

    words = _WORD.findall(text)
    visible = [character for character in text if not character.isspace()]

    if not any(len(word) >= 4 for word in words) or not visible:
        return False

    if sum(character.isalnum() for character in visible) / len(visible) < 0.8:
        return False

    return not any(re.search(r"[a-zäöüß][A-ZÄÖÜ]", word) for word in words)


def _cover_visible(gray: np.ndarray, box: tuple[int, int, int, int]) -> bool:
    """A light cover differs from the surrounding paper in the reference:
    brighter, darker or with a visible border."""

    x0, y0, x1, y1 = box
    margin = max(8, (y1 - y0) // 2)
    outer = gray[max(0, y0 - margin):y1 + margin, max(0, x0 - margin):x1 + margin].astype(np.float32)
    inner = gray[y0:y1, x0:x1].astype(np.float32)

    if not inner.size or not outer.size:
        return False

    ring = np.ones(outer.shape, bool)
    top, left = y0 - max(0, y0 - margin), x0 - max(0, x0 - margin)
    ring[top:top + inner.shape[0], left:left + inner.shape[1]] = False

    if not ring.any():
        return False

    paper = float(np.median(outer[ring]))
    core = inner[inner.shape[0] // 4: -max(1, inner.shape[0] // 4), inner.shape[1] // 8: -max(1, inner.shape[1] // 8)]

    if core.size and abs(float(np.median(core)) - paper) > COVER_CONTRAST:
        return True

    edges = cv2.Canny(gray[max(0, y0 - margin):y1 + margin, max(0, x0 - margin):x1 + margin], 10, 30)
    return float(edges[ring].mean()) / 255.0 > 0.02


def _overlap(inner: tuple[int, int, int, int], outer: tuple[int, int, int, int]) -> float:
    """Share of ``inner`` covered by ``outer`` (x, y, width, height)."""

    left, top = max(inner[0], outer[0]), max(inner[1], outer[1])
    right = min(inner[0] + inner[2], outer[0] + outer[2])
    bottom = min(inner[1] + inner[3], outer[1] + outer[3])

    if right <= left or bottom <= top:
        return 0.0

    return (right - left) * (bottom - top) / float(max(1, inner[2] * inner[3]))


def find_hidden_text(reference: np.ndarray, warped: np.ndarray, valid: np.ndarray, *, keep_text: bool = False) -> list[dict[str, Any]]:
    """Text visible in the backlit capture where the reference shows no ink."""

    reference_gray = _gray(reference)
    warped_gray = _gray(warped)
    dark_reference = reference_gray < 100
    rough_ink = (_normalized(reference_gray, 41) < REFERENCE_INK_RATIO) | dark_reference
    text_height = _text_height(rough_ink & ~dark_reference)
    kernel = max(15, int(1.6 * text_height)) | 1
    reference_ink = (_normalized(reference_gray, kernel) < REFERENCE_INK_RATIO) | dark_reference
    blocked = cv2.dilate(reference_ink.astype(np.uint8), np.ones((max(3, text_height // 4),) * 2, np.uint8)) > 0
    photo_dark = (_normalized(warped_gray, kernel) < PHOTO_DARK_RATIO) & valid
    candidate = (photo_dark & ~blocked).astype(np.uint8)
    candidate = cv2.morphologyEx(candidate, cv2.MORPH_OPEN, np.ones((2, 2), np.uint8))
    lines = cv2.morphologyEx(candidate, cv2.MORPH_CLOSE, cv2.getStructuringElement(cv2.MORPH_RECT, (max(3, int(2.5 * text_height)), max(3, text_height // 3))))
    count, _, stats, _ = cv2.connectedComponentsWithStats(lines, connectivity=8)
    regions = []

    for index in sorted(range(1, count), key=lambda item: -stats[item, cv2.CC_STAT_AREA]):
        x, y, width, height = (int(stats[index, key]) for key in (cv2.CC_STAT_LEFT, cv2.CC_STAT_TOP, cv2.CC_STAT_WIDTH, cv2.CC_STAT_HEIGHT))

        if not (0.5 * text_height <= height <= 5.0 * text_height and width >= 2 * text_height):
            continue

        if float(candidate[y:y + height, x:x + width].mean()) < 0.04:
            continue

        pad = max(4, text_height // 2)
        x0, y0 = max(0, x - pad), max(0, y - pad)
        x1, y1 = min(reference.shape[1], x + width + pad), min(reference.shape[0], y + height + pad)

        if float(reference_ink[y0:y1, x0:x1].mean()) > MAX_REFERENCE_INK_FRACTION:
            continue

        # Candidates come largest first; a fragment of a region already
        # taken (part of the same line under the same cover) is skipped.
        if any(_overlap((x0, y0, x1 - x0, y1 - y0), region["bbox"]) >= 0.5 for region in regions):
            continue

        if len(regions) >= MAX_CANDIDATES:
            break

        crop = (np.clip(_normalized(warped_gray, kernel)[y0:y1, x0:x1], 0.0, 1.2) / 1.2 * 255.0).astype(np.uint8)

        try:
            text, confidence, mirrored_confidence = _read(crop)
        except Exception:
            text, confidence, mirrored_confidence = "", 0.0, 0.0

        covered = _cover_visible(reference_gray, (x0, y0, x1, y1))

        if mirrored_confidence >= 50.0 and mirrored_confidence > confidence + MIRROR_MARGIN:
            status = "back_side"
        elif confidence >= HIDDEN_MIN_CONFIDENCE and plausible_text(text):
            status = "hidden_text" if covered else "photo_only_text"
        else:
            status = "unreadable"

        region = {
            "bbox": (x0, y0, x1 - x0, y1 - y0),
            "status": status,
            "confidence": round(confidence, 1),
            "cover_visible": covered,
        }

        if keep_text:
            region["text"] = text if status in ("hidden_text", "photo_only_text") else ""
            region["crop"] = crop

        regions.append(region)

    return regions


def ink_agreement(reference: np.ndarray, warped: np.ndarray, valid: np.ndarray) -> float:
    """Share of the reference's printed text that the warped capture repeats."""

    reference_gray = _gray(reference)
    rough = _normalized(reference_gray, 41) < REFERENCE_INK_RATIO
    text_height = _text_height(rough & (reference_gray >= 100))
    kernel = max(15, int(1.6 * text_height)) | 1
    ink = (_normalized(reference_gray, kernel) < REFERENCE_INK_RATIO) & (reference_gray >= 100) & valid
    dark = cv2.dilate(((_normalized(_gray(warped), kernel) < PHOTO_DARK_RATIO) & valid).astype(np.uint8), np.ones((5, 5), np.uint8)) > 0

    if int(ink.sum()) < 200:
        return 0.0

    return float((ink & dark).sum()) / float(ink.sum())


def fuse_pair(reference: np.ndarray, moving: np.ndarray, *, keep_text: bool = False) -> dict[str, Any]:
    """Full analysis of one capture pair; ``reference`` defines coordinates."""

    return fuse_registered(reference, moving, register(reference, moving), keep_text=keep_text)


def fuse_registered(
    reference: np.ndarray,
    moving: np.ndarray,
    registration: dict[str, Any],
    *,
    keep_text: bool = False,
) -> dict[str, Any]:
    result: dict[str, Any] = {
        "registered": bool(registration["registered"]),
        "inliers": int(registration["inliers"]),
        "inlier_ratio": float(registration["inlier_ratio"]),
        "mirrored": bool(registration["mirrored"]),
        "boxes": [],
        "hidden_regions": [],
    }

    if not registration["registered"]:
        return result

    warped, valid = warp_onto(reference, moving, registration["matrix"])
    agreement = ink_agreement(reference, warped, valid)
    result["ink_agreement"] = round(agreement, 3)

    if agreement < MIN_INK_AGREEMENT:
        result["registered"] = False
        return result

    for index, box in enumerate(detect_redaction_boxes(reference)[:32], start=1):
        x, y, width, height = box["bbox"]

        if not valid[y:y + height, x:x + width].all():
            continue

        scan_region, scan_bbox = box_region(reference, box)
        photo_region, photo_bbox = box_region(warped, box)
        scan = analyze_box(scan_region, scan_bbox)
        photo = analyze_box(photo_region, photo_bbox)
        entry = {
            "box_id": f"box_{index:02d}",
            "bbox": tuple(int(value) for value in box["bbox"]),
            "scan_status": scan["status"],
            "photo_status": photo["status"],
            "photo_best_channel": photo.get("best_channel") or "",
        }

        if keep_text:
            entry["_box"] = {**box, "best_channel": photo.get("best_channel") or ""}

        result["boxes"].append(entry)

    result["hidden_regions"] = find_hidden_text(reference, warped, valid, keep_text=keep_text)

    if keep_text:
        result["_warped"] = warped

    return result
