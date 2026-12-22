"""Text recognition inside scan redaction boxes (Klartext and export only).

The enhanced channel views of a box are binarised, scaled to a height that
Tesseract reads well and recognised as a text block. The candidate with the
highest mean word confidence wins; mirrored views are only tried when the
normal reading stays uncertain (photos taken through the back of a page).

The result is readable text. It must never be written to a payload, report
or log; it is meant for the Klartext store and the explicit export only.
"""

from __future__ import annotations

from typing import Any

import cv2
import numpy as np

# FORENSIC OPENCV THREAD LIMIT
from forensic_suite.core.runtime_tuning import configure_opencv as _configure_opencv

_configure_opencv(cv2)
del _configure_opencv

from forensic_suite.engines.scan_redaction import enhanced_box_views  # noqa: E402

OCR_LANGUAGES = "deu+eng"
OCR_TIMEOUT_SECONDS = 8
TARGET_LINE_HEIGHT = 90
MAX_SCALE = 6.0
MAX_OCR_WIDTH = 4000
BORDER = 20
MIN_REPORTED_CONFIDENCE = 50.0
CERTAIN_CONFIDENCE = 70.0
MAX_OCR_CHARACTERS = 2_000
MIN_CHARACTERS = 3


def _clear_edge_specks(binary: np.ndarray) -> np.ndarray:
    """Remove small dark blobs at the crop edge (box or cover borders)."""

    height, width = binary.shape[:2]
    margin = max(3, height // 12)
    count, labels, stats, _ = cv2.connectedComponentsWithStats((binary == 0).astype(np.uint8), connectivity=8)
    limit = 0.15 * height * height

    for index in range(1, count):
        x, y, w, h, area = (int(value) for value in stats[index])
        touches = x <= margin or y <= margin or x + w >= width - margin or y + h >= height - margin

        if touches and (area <= limit and (h <= height // 3 or w >= 0.9 * width or h >= 0.9 * height)):
            binary[labels == index] = 255

    return binary


def prepare_for_ocr(view: np.ndarray, *, mirrored: bool = False) -> np.ndarray:
    """Dark text on white, scaled, binarised and padded."""

    gray = cv2.cvtColor(view, cv2.COLOR_BGR2GRAY) if view.ndim == 3 else view
    scale = min(MAX_SCALE, max(1.0, TARGET_LINE_HEIGHT / max(1, gray.shape[0])))

    if gray.shape[1] * scale > MAX_OCR_WIDTH:
        scale = max(0.25, MAX_OCR_WIDTH / gray.shape[1])

    gray = cv2.resize(gray, None, fx=scale, fy=scale, interpolation=cv2.INTER_CUBIC)
    gray = cv2.GaussianBlur(gray, (3, 3), 0)
    _, binary = cv2.threshold(gray, 0, 255, cv2.THRESH_BINARY + cv2.THRESH_OTSU)

    if float((binary == 0).mean()) > 0.5:
        binary = 255 - binary

    binary = _clear_edge_specks(binary)

    if mirrored:
        binary = cv2.flip(binary, 1)

    return cv2.copyMakeBorder(binary, BORDER, BORDER, BORDER, BORDER, cv2.BORDER_CONSTANT, value=255)


def _recognise(image: np.ndarray, timeout: float) -> tuple[str, float]:
    import pytesseract

    data = pytesseract.image_to_data(
        image,
        lang=OCR_LANGUAGES,
        config="--psm 6",
        timeout=timeout,
        output_type=pytesseract.Output.DICT,
    )
    lines: dict[tuple[int, int, int], list[str]] = {}
    confidences = []

    for index, word in enumerate(data.get("text", [])):
        word = str(word).strip()

        if not word or not any(character.isalnum() for character in word):
            continue

        try:
            confidence = float(data["conf"][index])
        except (KeyError, TypeError, ValueError):
            continue

        if confidence < 0:
            continue

        key = (int(data["block_num"][index]), int(data["par_num"][index]), int(data["line_num"][index]))
        lines.setdefault(key, []).append(word)
        confidences.append(confidence)

    text = "\n".join(" ".join(words) for _, words in sorted(lines.items()))
    return text[:MAX_OCR_CHARACTERS], (sum(confidences) / len(confidences) if confidences else 0.0)


def ocr_available() -> bool:
    try:
        import pytesseract

        pytesseract.get_tesseract_version()
    except Exception:
        return False

    return True


def read_box_text(
    image: np.ndarray,
    box: dict[str, Any],
    *,
    timeout: float = OCR_TIMEOUT_SECONDS,
) -> dict[str, Any] | None:
    """Best text reading of one box, or None when nothing readable was found.

    Returns ``text``, ``confidence`` (0-100), ``certain``, ``view`` and
    ``mirrored``.
    """

    views = enhanced_box_views(image, box)
    best_channel = str(box.get("best_channel") or "")
    names = []

    if best_channel and best_channel in views:
        names += [best_channel, best_channel + "_clahe"]

    names += [name for name in ("gray_clahe", "original") if name in views and name not in names]
    best: dict[str, Any] | None = None

    def consider(name: str, mirrored: bool) -> None:
        nonlocal best

        try:
            text, confidence = _recognise(prepare_for_ocr(views[name], mirrored=mirrored), timeout)
        except Exception:
            return

        characters = sum(character.isalnum() for character in text)

        if characters < MIN_CHARACTERS:
            return

        candidate = {
            "text": text,
            "confidence": round(confidence, 1),
            "view": name,
            "mirrored": mirrored,
        }

        if best is None or (confidence, characters) > (best["confidence"], sum(c.isalnum() for c in best["text"])):
            best = candidate

    for name in names:
        consider(name, False)

    if best is None or best["confidence"] < CERTAIN_CONFIDENCE:
        for name in names[:2]:
            consider(name, True)

    if best is None or best["confidence"] < MIN_REPORTED_CONFIDENCE:
        return None

    best["certain"] = best["confidence"] >= CERTAIN_CONFIDENCE
    return best
