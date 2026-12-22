"""Synthetic page images with pixelated or blurred text for tests and suites."""

from __future__ import annotations

import cv2
import numpy as np

OBSCURED_LINES = (
    "Vertrag zwischen Alpha und Beta",
    "Kontonummer 4471 9902 3385",
    "Ansprechpartner Erika Beispiel",
    "Gerichtsstand Neustadt",
    "Unterschrift beider Parteien",
)
OBSCURED_FIXTURE_KINDS = (
    "pixelated_number_line",
    "pixelated_name_line",
    "blurred_name_line",
    "plain_text_page",
    "two_level_block_pattern",
    "smooth_noise_texture",
    "uniformly_soft_page",
)


def fixture_font() -> str | None:
    from forensic_suite.engines.pixelation import available_fonts

    fonts = available_fonts()
    preferred = [font for font in fonts if "LiberationSans-Regular" in font or "DejaVuSans.ttf" in font]
    return (preferred or list(fonts) or [None])[0]


def _page(lines, *, seed: int, size: int = 28, top: int = 60) -> tuple[np.ndarray, list[tuple[int, int, int, int]]]:
    from PIL import Image, ImageDraw, ImageFont

    font_path = fixture_font()
    image = Image.new("L", (1100, 420), 245)
    draw = ImageDraw.Draw(image)
    font = ImageFont.truetype(font_path, size) if font_path else ImageFont.load_default()
    boxes = []
    left = 60 + (seed % 7)

    for index, line in enumerate(lines):
        y = top + index * 60 + (seed % 3)
        draw.text((left, y), line, font=font, fill=25)
        boxes.append(draw.textbbox((left, y), line, font=font))

    return np.asarray(image, dtype=np.float32).copy(), boxes


def _pixelate(page: np.ndarray, box: tuple[int, int, int, int], block: int) -> None:
    x0, y0, x1, y1 = box[0] - 3, box[1] - 5, box[2] + 7, box[3] + 6
    region = page[y0:y1, x0:x1]

    for by in range(0, region.shape[0], block):
        for bx in range(0, region.shape[1], block):
            region[by:by + block, bx:bx + block] = region[by:by + block, bx:bx + block].mean()


def build_obscured_page(kind: str, *, seed: int = 3, block: int = 10, sigma: float = 3.5) -> np.ndarray:
    if kind not in OBSCURED_FIXTURE_KINDS:
        raise KeyError(kind)

    random = np.random.default_rng(seed)
    page, boxes = _page(OBSCURED_LINES, seed=seed)

    if kind == "pixelated_number_line":
        _pixelate(page, boxes[1], block)
    elif kind == "pixelated_name_line":
        _pixelate(page, boxes[2], block)
    elif kind == "blurred_name_line":
        x0, y0, x1, y1 = boxes[2]
        x0, y0, x1, y1 = x0 - 12, y0 - 12, x1 + 12, y1 + 12
        page[y0:y1, x0:x1] = cv2.GaussianBlur(page[y0:y1, x0:x1], (0, 0), sigma)
    elif kind == "two_level_block_pattern":
        # A QR-like code next to the text: blocks, but only two grey levels.
        cells = random.integers(0, 2, (max(2, 80 // block), 30))
        pattern = np.kron(cells, np.ones((block, block))) * 220.0 + 25.0
        page[330:330 + pattern.shape[0], 600:600 + pattern.shape[1]] = pattern
    elif kind == "smooth_noise_texture":
        noise = cv2.GaussianBlur(random.normal(0, 1, (60, 400)).astype(np.float32), (0, 0), 6)
        noise = (noise - noise.min()) / max(1e-6, float(noise.max() - noise.min()))
        page[340:400, 600:1000] = 120 + 100 * noise
    elif kind == "uniformly_soft_page":
        page = cv2.GaussianBlur(page, (0, 0), 1.2)

    page = page + random.normal(0, 1.0, page.shape)
    gray = np.clip(page, 0, 255).astype(np.uint8)
    return cv2.cvtColor(gray, cv2.COLOR_GRAY2BGR)
