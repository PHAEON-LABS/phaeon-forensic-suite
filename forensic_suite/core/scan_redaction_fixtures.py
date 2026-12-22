"""Synthetic page images for scanned-redaction tests and benchmarks."""

from __future__ import annotations

import cv2
import numpy as np

SCAN_FIXTURE_LINES = (
    "Vereinbarung vom 12. Maerz",
    "Ansprechpartner Erika Beispiel",
    "Durchwahl 0301 555 0199",
    "Verguetung nach Anlage",
)
SCAN_FIXTURE_KINDS = (
    "dye_marker_over_toner",
    "dye_marker_backlit",
    "dye_marker_multiline",
    "opaque_marker",
    "opaque_uneven_light",
    "opaque_heavy_jpeg",
    "text_without_boxes",
    "dark_photo_texture",
    "inverted_heading_bar",
    "dye_marker_tilted",
    "opaque_tilted",
)
TILT_DEGREES = 7.0


def _jpeg(image: np.ndarray, quality: int) -> np.ndarray:
    success, encoded = cv2.imencode(".jpg", image, [cv2.IMWRITE_JPEG_QUALITY, quality])
    return cv2.imdecode(encoded, cv2.IMREAD_COLOR) if success else image


def build_scan_page(kind: str, *, seed: int = 7, scale: float = 1.0, tilt: float | None = None) -> np.ndarray:
    if kind not in SCAN_FIXTURE_KINDS:
        raise KeyError(kind)

    if kind.endswith("_tilted"):
        base = "dye_marker_over_toner" if kind.startswith("dye") else "opaque_marker"
        page = build_scan_page(base, seed=seed, scale=scale)
        angle = TILT_DEGREES if tilt is None else tilt
        height, width = page.shape[:2]
        matrix = cv2.getRotationMatrix2D((width / 2.0, height / 2.0), angle, 1.0)
        return _jpeg(
            cv2.warpAffine(page, matrix, (width, height), flags=cv2.INTER_LINEAR, borderValue=(236, 236, 236)),
            88,
        )

    random = np.random.default_rng(seed)
    height, width = int(900 * scale), int(1200 * scale)
    paper, ink = (150.0, 45.0) if kind == "dye_marker_backlit" else (236.0, 22.0)
    page = np.full((height, width), paper, dtype=np.float32)
    text = np.zeros((height, width), dtype=np.uint8)
    boxes = []

    for index, line in enumerate(SCAN_FIXTURE_LINES):
        baseline = int((180 + 110 * index) * scale)
        cv2.putText(text, line, (int(120 * scale), baseline), cv2.FONT_HERSHEY_SIMPLEX, 1.4 * scale, 255, max(2, int(3 * scale)), cv2.LINE_AA)
        (line_width, line_height), _ = cv2.getTextSize(line, cv2.FONT_HERSHEY_SIMPLEX, 1.4 * scale, max(2, int(3 * scale)))
        boxes.append((int(105 * scale), baseline - line_height - int(14 * scale), line_width + int(30 * scale), line_height + int(30 * scale)))

    coverage = text.astype(np.float32) / 255.0
    page = page * (1.0 - coverage) + ink * coverage
    color = np.dstack([page, page, page])

    if kind in ("text_without_boxes", "dark_photo_texture", "inverted_heading_bar"):
        covered = []
    elif kind == "dye_marker_multiline":
        x, y, w, _ = boxes[1]
        bottom = boxes[2][1] + boxes[2][3]
        covered = [(x, y, max(w, boxes[2][2]), bottom - y)]
    else:
        covered = [boxes[1], boxes[2]]

    for x, y, w, h in covered:
        region = color[y:y + h, x:x + w]

        if kind.startswith("dye_marker"):
            transmission = np.array([0.10, 0.09, 0.22], dtype=np.float32)
            region[:] = region * transmission + 6.0
        else:
            region[:] = np.array([27.0, 25.0, 30.0], dtype=np.float32)

            if kind == "opaque_uneven_light":
                gradient = np.linspace(0.0, 45.0, w, dtype=np.float32)[None, :, None]
                region[:] = region + gradient

    if kind == "dark_photo_texture":
        texture = cv2.GaussianBlur(
            random.normal(0.0, 1.0, (int(180 * scale), int(560 * scale))).astype(np.float32),
            (0, 0),
            3.0 * scale,
        )
        texture = texture / max(float(texture.std()), 1e-6) * 12.0 + 38.0
        top, left = int(640 * scale), int(300 * scale)
        color[top:top + texture.shape[0], left:left + texture.shape[1]] = np.dstack(
            [texture, texture * 0.9, texture * 1.1]
        )

    if kind == "inverted_heading_bar":
        top, left = int(40 * scale), int(80 * scale)
        bar_height, bar_width = int(80 * scale), int(1040 * scale)
        color[top:top + bar_height, left:left + bar_width] = 26.0
        label = np.zeros((bar_height, bar_width), dtype=np.uint8)
        cv2.putText(label, "RECHNUNG 2024-0815 KUNDE 99812", (int(30 * scale), int(58 * scale)), cv2.FONT_HERSHEY_SIMPLEX, 1.5 * scale, 255, max(2, int(4 * scale)), cv2.LINE_AA)
        alpha = (label.astype(np.float32) / 255.0)[:, :, None]
        region = color[top:top + bar_height, left:left + bar_width]
        region[:] = region * (1.0 - alpha) + 240.0 * alpha

    if kind == "opaque_uneven_light":
        illumination = np.linspace(-18.0, 12.0, height, dtype=np.float32)[:, None, None]
        color = color + illumination

    color = color + random.normal(0.0, 2.5, color.shape).astype(np.float32)
    image = np.clip(color, 0, 255).astype(np.uint8)

    if kind == "dye_marker_backlit":
        image = cv2.GaussianBlur(image, (3, 3), 0)

    return _jpeg(image, 20 if kind == "opaque_heavy_jpeg" else 88)
