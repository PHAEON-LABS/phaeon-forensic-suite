"""Synthetic page pairs (front scan plus backlit photo) for fusion tests."""

from __future__ import annotations

import cv2
import numpy as np

FUSION_LINES = (
    "Vereinbarung vom 12. Maerz",
    "Ansprechpartner Erika Beispiel",
    "Durchwahl 0301 555 0199",
    "Verguetung nach Anlage",
    "Treffpunkt Lindenstrasse 14",
    "Aktenzeichen 7 O 3318",
)
BACK_SIDE_LINE = "Rueckseite Seite zwei Anhang"
FUSION_PAIR_KINDS = (
    "light_cover_pair",
    "light_cover_back_side_only",
    "opaque_box_backlit_pair",
    "unrelated_pages",
)


def _jpeg(image: np.ndarray, quality: int) -> np.ndarray:
    ok, encoded = cv2.imencode(".jpg", image, [cv2.IMWRITE_JPEG_QUALITY, quality])
    return cv2.imdecode(encoded, cv2.IMREAD_COLOR) if ok else image


def _text_mask(shape: tuple[int, int], lines: dict[int, str], *, mirrored: bool = False) -> tuple[np.ndarray, dict[int, tuple[int, int, int, int]]]:
    mask = np.zeros(shape, dtype=np.uint8)
    boxes = {}

    for index, line in lines.items():
        baseline = 160 + 95 * index
        cv2.putText(mask, line, (110, baseline), cv2.FONT_HERSHEY_SIMPLEX, 1.25, 255, 3, cv2.LINE_AA)
        (width, height), _ = cv2.getTextSize(line, cv2.FONT_HERSHEY_SIMPLEX, 1.25, 3)
        boxes[index] = (98, baseline - height - 14, width + 26, height + 28)

    if mirrored:
        mask = cv2.flip(mask, 1)

    return mask.astype(np.float32) / 255.0, boxes


def build_fusion_pair(kind: str, *, seed: int = 5, angle: float = 3.0) -> tuple[np.ndarray, np.ndarray]:
    """Return (front scan, backlit photo) of the same synthetic page.

    * light_cover_pair: lines 2 and 4 hidden under white correction tape;
      the backlit photo shows them faintly. The back side carries text too.
    * light_cover_back_side_only: no cover, only back-side text shows
      through in the photo (must not be reported as hidden text).
    * opaque_box_backlit_pair: line 1 under an opaque marker that only the
      backlit photo sees through.
    * unrelated_pages: the photo shows a different page.
    """

    if kind not in FUSION_PAIR_KINDS:
        raise KeyError(kind)

    random = np.random.default_rng(seed)
    shape = (1000, 1300)
    lines = dict(enumerate(FUSION_LINES))

    if kind == "unrelated_pages":
        lines_photo = {index: line[::-1].upper() for index, line in lines.items()}
    else:
        lines_photo = lines

    front_text, boxes = _text_mask(shape, lines)
    photo_text, _ = _text_mask(shape, lines_photo)
    back_text, _ = _text_mask(shape, {7: BACK_SIDE_LINE, 8: BACK_SIDE_LINE.upper()}, mirrored=True)

    # Front scan in reflected light: paper 238, toner 25.
    front = 238.0 - 213.0 * front_text
    photo_paper = np.full(shape, 205.0, dtype=np.float32)
    # Backlit: front toner blocks light strongly, back-side toner weakly.
    photo = photo_paper * (1.0 - 0.82 * photo_text) * (1.0 - 0.18 * back_text)

    covered = ()

    if kind == "light_cover_pair":
        covered = (2, 4)
        for index in covered:
            x, y, w, h = boxes[index]
            front[y:y + h, x:x + w] = 247.0
            # Correction tape is a diffuse layer: less light, softer text.
            region = photo[y:y + h, x:x + w]
            text = cv2.GaussianBlur(photo_text[y:y + h, x:x + w], (0, 0), 1.2)
            region[:] = 205.0 * 0.62 * (1.0 - 0.55 * text)

    if kind == "opaque_box_backlit_pair":
        x, y, w, h = boxes[1]
        front[y:y + h, x:x + w] = 24.0
        region = photo[y:y + h, x:x + w]
        region[:] = 205.0 * 0.32 * (1.0 - 0.7 * photo_text[y:y + h, x:x + w])

    front_color = np.dstack([front, front, front]) + random.normal(0, 2.0, (*shape, 3))
    photo_color = np.dstack([photo * 0.92, photo * 0.97, photo]) + random.normal(0, 3.0, (*shape, 3))
    front_image = _jpeg(np.clip(front_color, 0, 255).astype(np.uint8), 90)

    # Hand-held photo: perspective, rotation and a different scale.
    height, width = shape
    source = np.float32([[0, 0], [width, 0], [width, height], [0, height]])
    jitter = random.uniform(-25, 25, (4, 2)).astype(np.float32)
    target = source * 0.85 + np.float32([80, 60]) + jitter
    matrix = cv2.getPerspectiveTransform(source, target)
    rotation = np.vstack([cv2.getRotationMatrix2D((width / 2, height / 2), angle, 1.0), [0, 0, 1]])
    warped = cv2.warpPerspective(
        np.clip(photo_color, 0, 255).astype(np.uint8),
        (rotation @ matrix).astype(np.float64),
        (width, height),
        borderValue=(30, 30, 30),
    )
    photo_image = _jpeg(cv2.GaussianBlur(warped, (3, 3), 0), 85)
    return front_image, photo_image
