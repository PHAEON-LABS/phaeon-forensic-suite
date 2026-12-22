"""Pixelated and blurred text: detection and model-based recovery.

Detection (cheap, every page):

* pixelated: a text-sized region whose horizontal and vertical intensity
  steps fall almost only on one regular grid (block size 4-40 px) and whose
  blocks take several grey levels (a QR code or a checkerboard has two);
* blurred: a text-sized region that is much softer than the sharp text on
  the same page (needs at least three sharp text regions as reference).

Recovery (Klartext mode only): text is rendered with the fonts installed on
the machine, degraded the same way (block averages on the detected grid, or
a Gaussian blur) and compared with the region. Brightness and contrast are
fitted per comparison, so text colour and paper colour do not matter.

* candidate ranking: every given candidate is tried with every font, the
  size implied by the region width and every sub-block offset;
* character search (pixelated only): a beam search adds one character at a
  time and scores only the blocks the prefix fully explains.

Results are only as good as the font match: text rendered by another engine
(other hinting or sub-pixel rendering) gives higher residuals. Scores are
relative residuals; low means the degraded rendering explains the region.
"""

from __future__ import annotations

import functools
import os
from pathlib import Path
from typing import Any, Iterable, Sequence

import cv2
import numpy as np

# FORENSIC OPENCV THREAD LIMIT
from forensic_suite.core.runtime_tuning import configure_opencv as _configure_opencv

_configure_opencv(cv2)
del _configure_opencv

MIN_BLOCK = 4
MAX_BLOCK = 40
GRID_SCORE = 0.85
STEP_NOISE = 4
BLUR_HEIGHT_RANGE = (0.6, 1.8)
MIN_GREY_LEVELS = 4
MIN_REGION_HEIGHT = 8
MAX_REGION_HEIGHT = 240
MIN_ASPECT = 1.5
PAPER_DIFFERENCE = 12
CELL_DIFFERENCE = 6
BLUR_RATIO = 0.5
MIN_SHARP_REFERENCES = 3
MAX_REGIONS = 16
MAX_FONTS = 12
MAX_CANDIDATES = 200
BEAM_WIDTH = 40
MAX_SEARCH_LENGTH = 32
DIGIT_CHARSET = "0123456789 -/."
FONT_NAMES = (
    "DejaVuSans.ttf",
    "DejaVuSans-Bold.ttf",
    "DejaVuSerif.ttf",
    "LiberationSans-Regular.ttf",
    "LiberationSans-Bold.ttf",
    "LiberationSerif-Regular.ttf",
    "LiberationMono-Regular.ttf",
    "FreeSans.ttf",
    "FreeSerif.ttf",
    "NotoSans-Regular.ttf",
    "Arial.ttf",
    "arial.ttf",
    "Verdana.ttf",
    "calibri.ttf",
    "times.ttf",
)
FONT_DIRECTORIES = (
    "/usr/share/fonts",
    "/usr/local/share/fonts",
    "~/.local/share/fonts",
    "~/.fonts",
)


# --------------------------------------------------------------------------
# Detection


def _gray(image: np.ndarray) -> np.ndarray:
    return cv2.cvtColor(image, cv2.COLOR_BGR2GRAY) if image.ndim == 3 else image


def _grid(region: np.ndarray) -> tuple[float, int, int, int]:
    """(score, block size, x offset, y offset) of the strongest step grid."""

    values = region.astype(np.int32)
    # Steps below the noise floor (sensor noise, JPEG ringing) say nothing
    # about the grid.
    steps_x = np.maximum(np.abs(np.diff(values, axis=1)) - STEP_NOISE, 0).sum(axis=0).astype(np.float64)
    steps_y = np.maximum(np.abs(np.diff(values, axis=0)) - STEP_NOISE, 0).sum(axis=1).astype(np.float64)
    total_x, total_y = steps_x.sum(), steps_y.sum()

    if total_x <= 0 or total_y <= 0:
        return 0.0, 0, 0, 0

    scores = []
    limit = min(MAX_BLOCK, region.shape[0] - 1, region.shape[1] - 1)

    for block in range(MIN_BLOCK, limit + 1):
        x_score, x_offset = max((steps_x[offset::block].sum() / total_x, offset) for offset in range(block))
        y_score, y_offset = max((steps_y[offset::block].sum() / total_y, offset) for offset in range(block))
        scores.append((min(x_score, y_score), block, x_offset, y_offset))

    if not scores:
        return 0.0, 0, 0, 0

    best = max(score for score, *_ in scores)
    # Multiples of the true block size score alike; take the largest block
    # that is still (almost) as regular as the best one.
    score, block, x_offset, y_offset = max(
        (item for item in scores if item[0] >= best - 0.03),
        key=lambda item: item[1],
    )
    return float(score), int(block), int(x_offset), int(y_offset)


def _sharpness(region: np.ndarray) -> float:
    values = region.astype(np.float32)
    contrast = float(np.percentile(values, 98) - np.percentile(values, 2))

    if contrast < 20:
        return 0.0

    gradient = np.abs(cv2.Sobel(values, cv2.CV_32F, 1, 0, ksize=3)) + np.abs(cv2.Sobel(values, cv2.CV_32F, 0, 1, ksize=3))
    return float(np.percentile(gradient, 99)) / contrast


def _paper_level(gray: np.ndarray) -> float:
    return float(np.median(gray))


def detect_obscured_regions(image: np.ndarray) -> list[dict[str, Any]]:
    """Pixelated and blurred text-sized regions of one page image."""

    gray = _gray(image)
    paper = _paper_level(gray)
    foreground = (np.abs(gray.astype(np.int16) - paper) > PAPER_DIFFERENCE).astype(np.uint8)
    lines = cv2.morphologyEx(foreground, cv2.MORPH_CLOSE, np.ones((9, 21), np.uint8))
    count, _, stats, _ = cv2.connectedComponentsWithStats(lines, connectivity=8)
    candidates = []

    for index in range(1, count):
        x, y, width, height, _ = (int(value) for value in stats[index])

        if not (MIN_REGION_HEIGHT <= height <= MAX_REGION_HEIGHT) or width < MIN_ASPECT * height or width < 16:
            continue

        if width * height > 0.5 * gray.size:
            continue

        candidates.append((x, y, width, height))

    regions: list[dict[str, Any]] = []
    measured: list[tuple[tuple[int, int, int, int], float]] = []
    heights: list[int] = []

    for x, y, width, height in candidates:
        crop = gray[y:y + height, x:x + width]
        score, block, x_offset, y_offset = _grid(crop)

        if score >= GRID_SCORE and block >= MIN_BLOCK:
            cells = _cell_values(crop, block, x_offset, y_offset)
            levels = len(np.unique(np.round(cells / 8.0))) if cells.size else 0

            if cells.shape[0] >= 1 and cells.shape[1] >= 2 and levels >= MIN_GREY_LEVELS:
                regions.append(
                    {
                        "kind": "pixelated",
                        "bbox": (x, y, width, height),
                        "block_size": block,
                        "grid_offset": ((x_offset + 1) % block, (y_offset + 1) % block),
                        "grid_score": round(score, 3),
                        "grid_shape": tuple(int(value) for value in cells.shape),
                        "grey_levels": int(levels),
                    }
                )
                continue

        value = _sharpness(crop)

        if value > 0:
            measured.append(((x, y, width, height), value))
            heights.append(height)

    if len(measured) >= MIN_SHARP_REFERENCES:
        # Most text on a page is sharp; its median is the reference.
        reference = float(np.median([value for _, value in measured]))
        line_height = float(np.median(heights))
        low, high = BLUR_HEIGHT_RANGE

        for bbox, value in measured:
            # A blurred line keeps roughly the height of the other lines
            # (plus its blur skirts); textures and photos do not.
            if value < BLUR_RATIO * reference and low * line_height <= bbox[3] <= high * line_height:
                regions.append(
                    {
                        "kind": "blurred",
                        "bbox": bbox,
                        "sharpness_ratio": round(value / reference, 3),
                    }
                )

    regions.sort(key=lambda item: (item["bbox"][1], item["bbox"][0]))
    return regions[:MAX_REGIONS]


def _cell_values(crop: np.ndarray, block: int, x_offset: int, y_offset: int) -> np.ndarray:
    """Median of every complete grid cell; edges at offset + k * block."""

    start_x = (x_offset + 1) % block
    start_y = (y_offset + 1) % block
    columns = (crop.shape[1] - start_x) // block
    rows = (crop.shape[0] - start_y) // block

    if columns <= 0 or rows <= 0:
        return np.zeros((0, 0), np.float32)

    cells = crop[start_y:start_y + rows * block, start_x:start_x + columns * block].astype(np.float32)
    cells = cells.reshape(rows, block, columns, block).transpose(0, 2, 1, 3).reshape(rows, columns, -1)
    return np.median(cells, axis=2)


def _frame_level(gray: np.ndarray, bbox: tuple[int, int, int, int], width_px: int) -> float:
    """Median brightness of a frame just outside a region (the paper)."""

    x, y, width, height = bbox
    frame = width_px
    outer = gray[max(0, y - frame):y + height + frame, max(0, x - frame):x + width + frame]
    mask = np.ones(outer.shape, bool)
    top, left = y - max(0, y - frame), x - max(0, x - frame)
    mask[top:top + height, left:left + width] = False
    return float(np.median(outer[mask])) if mask.any() else float(np.median(outer))


def _pixel_target(image: np.ndarray, region: dict[str, Any]) -> dict[str, Any] | None:
    """Observed grid cells of a pixelated region plus its ink extent."""

    gray = _gray(image)
    x, y, width, height = region["bbox"]
    block = int(region["block_size"])
    start_x, start_y = region["grid_offset"]
    crop = gray[y:y + height, x:x + width]
    cells = _cell_values(crop, block, (start_x - 1) % block, (start_y - 1) % block)

    if cells.size == 0:
        return None

    paper = _frame_level(gray, (x, y, width, height), block)
    ink = np.abs(cells - paper) > CELL_DIFFERENCE

    if not ink.any():
        return None

    rows = np.flatnonzero(ink.any(axis=1))
    columns = np.flatnonzero(ink.any(axis=0))
    darker = float(cells[ink].mean()) < paper
    return {
        "cells": cells.astype(np.float64),
        "paper": paper,
        "darker": darker,
        # Ink is at least as far from paper as the most extreme cell.
        "contrast": max(float(paper - cells.min()) if darker else float(cells.max() - paper), 1.0),
        "block": block,
        "first_row": int(rows[0]),
        "last_row": int(rows[-1]),
        "first_column": int(columns[0]),
        "last_column": int(columns[-1]),
        "rows": int(cells.shape[0]),
        "columns": int(cells.shape[1]),
    }


# --------------------------------------------------------------------------
# Fonts and rendering


@functools.lru_cache(maxsize=1)
def available_fonts() -> tuple[str, ...]:
    """Font files found on this machine (by well-known file name)."""

    wanted = {name.lower(): name for name in FONT_NAMES}
    found: dict[str, str] = {}

    for directory in FONT_DIRECTORIES:
        root = Path(os.path.expanduser(directory))

        if not root.is_dir():
            continue

        for path in sorted(root.rglob("*")):
            key = path.name.lower()

            if key in wanted and key not in found:
                found[key] = str(path)

    ordered = [found[name.lower()] for name in FONT_NAMES if name.lower() in found]
    return tuple(dict.fromkeys(ordered))[:MAX_FONTS]


@functools.lru_cache(maxsize=4096)
def _font(path: str, size: int) -> Any:
    from PIL import ImageFont

    return ImageFont.truetype(path, size)


def render(text: str, font_path: str, size: int) -> tuple[np.ndarray, int, int, float]:
    """Ink coverage (0..1) of ``text``, its ink left/top and pen advance.

    The text is drawn with its baseline at a fixed position, so prefixes of
    a string line up with the full string.
    """

    from PIL import Image, ImageDraw

    font = _font(font_path, size)
    ascent, descent = font.getmetrics()
    pad = max(4, size // 2)
    width = int(font.getlength(text)) + 2 * pad + size
    height = ascent + descent + 2 * pad
    canvas = Image.new("L", (max(1, width), max(1, height)), 0)
    ImageDraw.Draw(canvas).text((pad, pad + ascent), text, font=font, fill=255, anchor="ls")
    coverage = np.asarray(canvas, dtype=np.float32) / 255.0
    columns = np.flatnonzero(coverage.max(axis=0) > 0.05)
    rows = np.flatnonzero(coverage.max(axis=1) > 0.05)
    left = int(columns[0]) if columns.size else pad
    top = int(rows[0]) if rows.size else pad
    return coverage, left, top, pad + float(font.getlength(text))


def _integral(coverage: np.ndarray, margin: int) -> np.ndarray:
    padded = np.pad(coverage, margin)
    return cv2.integral(padded.astype(np.float64))


def _fit(model: np.ndarray, observed: np.ndarray, darker: bool) -> tuple[float, float]:
    """Least squares observed = offset + gain * model; (residual, gain)."""

    if model.size < 2:
        return float("inf"), 0.0

    design = np.stack([np.ones_like(model), model], axis=1)
    solution, *_ = np.linalg.lstsq(design, observed, rcond=None)
    gain = float(solution[1])

    if (darker and gain >= -1.0) or (not darker and gain <= 1.0):
        return float("inf"), gain

    residual = float(np.sqrt(np.mean((design @ solution - observed) ** 2)))
    return residual, gain


def _placement_scores(
    target: dict[str, Any],
    coverage: np.ndarray,
    anchor_left: int,
    anchor_top: int,
    dxs: np.ndarray,
    dys: np.ndarray,
    columns: int,
) -> np.ndarray:
    """Relative residual for every (dy, dx) placement, shape (len(dys), len(dxs)).

    Grid cell (r, c) covers rendering pixels starting at
    anchor_left - first_column * block - dx + c * block (and likewise rows).
    """

    block = target["block"]
    rows = target["rows"]
    margin = 3 * block + int(max(np.abs(dxs).max(initial=0), np.abs(dys).max(initial=0)))
    integral = _integral(coverage, margin)
    x0 = anchor_left - target["first_column"] * block - dxs + margin
    y0 = anchor_top - target["first_row"] * block - dys + margin
    xs = np.clip(x0[:, None] + np.arange(columns + 1)[None, :] * block, 0, integral.shape[1] - 1)
    ys = np.clip(y0[:, None] + np.arange(rows + 1)[None, :] * block, 0, integral.shape[0] - 1)
    # corners[dy, dx, r, c]
    corners = integral[ys[:, None, :, None], xs[None, :, None, :]]
    sums = corners[:, :, 1:, 1:] - corners[:, :, :-1, 1:] - corners[:, :, 1:, :-1] + corners[:, :, :-1, :-1]
    model = (sums / float(block * block)).reshape(len(dys), len(dxs), -1)
    observed = target["cells"][:, :columns].ravel() - target["paper"]

    if observed.size < 2:
        return np.full((len(dys), len(dxs)), np.inf)

    # observed - paper = gain * coverage, with the gain (ink minus paper)
    # bounded by the most extreme cell and by black/white.
    energy = (model ** 2).sum(axis=2)
    gain = (model * observed).sum(axis=2) / np.maximum(energy, 1e-9)

    if target["darker"]:
        gain = np.clip(gain, -target["paper"], -target["contrast"])
    else:
        gain = np.clip(gain, target["contrast"], 255.0 - target["paper"])

    residual = np.sqrt(((observed - gain[..., None] * model) ** 2).mean(axis=2))
    return residual / target["contrast"]


def _size_range(target: dict[str, Any], ink_width_per_point: float | None) -> range:
    block = target["block"]
    ink_rows = target["last_row"] - target["first_row"] + 1
    low_height = max(1, (ink_rows - 2) * block + 1)
    high_height = ink_rows * block

    if ink_width_per_point:
        ink_columns = target["last_column"] - target["first_column"] + 1
        low = int(max(1, (ink_columns - 2) * block + 1) / ink_width_per_point)
        high = int(ink_columns * block / ink_width_per_point) + 1
        return range(max(6, low), max(7, min(high, int(high_height / 0.45)) + 1))

    # Unknown text: the ink height lies between digit/cap height (about
    # 0.7 em) and ascender-to-descender height (about 1.2 em).
    return range(max(6, int(low_height / 1.25)), max(7, int(high_height / 0.6)) + 1)


@functools.lru_cache(maxsize=4096)
def _ink_width_per_point(text: str, font_path: str) -> float:
    coverage, left, _, _ = render(text, font_path, 100)
    columns = np.flatnonzero(coverage.max(axis=0) > 0.05)
    return (int(columns[-1]) - left + 1) / 100.0 if columns.size else 0.0


def rank_candidates(
    image: np.ndarray,
    region: dict[str, Any],
    candidates: Sequence[str],
    *,
    fonts: Sequence[str] | None = None,
) -> list[dict[str, Any]]:
    """Candidates ordered by how well they explain the region (best first)."""

    fonts = tuple(fonts or available_fonts())
    unique = [text for text in dict.fromkeys(str(item).strip() for item in candidates) if text][:MAX_CANDIDATES]

    if not fonts or not unique:
        return []

    if region["kind"] == "blurred":
        return _rank_blurred(image, region, unique, fonts)

    target = _pixel_target(image, region)

    if target is None:
        return []

    offsets = np.arange(target["block"])
    results = []

    for text in unique:
        best: dict[str, Any] | None = None

        for font_path in fonts:
            per_point = _ink_width_per_point(text, font_path)

            if per_point <= 0:
                continue

            for size in _size_range(target, per_point):
                coverage, left, top, _ = render(text, font_path, size)
                score = float(_placement_scores(target, coverage, left, top, offsets, offsets, target["columns"]).min())

                if best is None or score < best["score"]:
                    best = {"text": text, "score": score, "font": Path(font_path).name, "size": size}

        if best is not None:
            results.append(best)

    results.sort(key=lambda item: item["score"])
    return [{**item, "score": round(float(item["score"]), 4)} for item in results]


def _explained_columns(target: dict[str, Any], pen: float, anchor_left: int, dx: int) -> int:
    """Grid columns entirely left of the pen position after a prefix."""

    return target["first_column"] + int((pen - anchor_left + dx) // target["block"])


def _diverse(states: list[tuple], beam_width: int) -> list[tuple]:
    """Best states, at most a few per geometry (font, size, placement), so
    that an early wrong geometry cannot crowd out the right one."""

    per_geometry = max(2, beam_width // 10)
    kept: list[tuple] = []
    counts: dict[tuple, int] = {}

    for state in sorted(states, key=lambda item: item[0]):
        geometry = state[2:]

        if counts.get(geometry, 0) >= per_geometry:
            continue

        counts[geometry] = counts.get(geometry, 0) + 1
        kept.append(state)

        if len(kept) >= beam_width:
            break

    return kept


def search_text(
    image: np.ndarray,
    region: dict[str, Any],
    *,
    charset: str = DIGIT_CHARSET,
    fonts: Sequence[str] | None = None,
    beam_width: int = BEAM_WIDTH,
    max_length: int = MAX_SEARCH_LENGTH,
) -> list[dict[str, Any]]:
    """Character-by-character search for a pixelated region (best first).

    Each beam state fixes font, size and placement after the first
    character; later characters only extend the text. A prefix is scored on
    the grid columns it fully explains, a finished text on all columns.
    """

    if region["kind"] != "pixelated":
        return []

    fonts = tuple(fonts or available_fonts())
    target = _pixel_target(image, region)

    if target is None or not fonts or not charset.strip():
        return []

    block = target["block"]
    offsets = np.arange(block)
    rows_extended = np.arange(-block // 2, block + block // 2)
    ink_end = (target["last_column"] - target["first_column"] + 1) * block
    states = []

    for font_path in fonts:
        for size in _size_range(target, None):
            for character in charset.strip():
                coverage, left, top, pen = render(character, font_path, size)

                for dx in offsets:
                    columns = _explained_columns(target, pen, left, int(dx))

                    if columns < target["first_column"] + 1:
                        continue

                    scores = _placement_scores(target, coverage, left, top, np.array([dx]), rows_extended, min(columns, target["columns"]))[:, 0]
                    index = int(np.argmin(scores))
                    states.append((float(scores[index]), character, font_path, size, left, top, int(dx), int(rows_extended[index])))

    states = _diverse(states, beam_width)
    finished: dict[str, tuple[float, str, int]] = {}

    for _ in range(max_length):
        expanded = []

        for _, text, font_path, size, left, top, dx, dy in states:
            pen = render(text, font_path, size)[3]

            if pen - left + dx >= ink_end:
                coverage = render(text, font_path, size)[0]
                full = float(_placement_scores(target, coverage, left, top, np.array([dx]), np.array([dy]), target["columns"])[0, 0])
                key = text.strip()

                if key and (key not in finished or full < finished[key][0]):
                    finished[key] = (full, Path(font_path).name, size)

                continue

            for character in charset:
                if character == " " and text.endswith(" "):
                    continue

                extended = text + character
                coverage, _, _, pen = render(extended, font_path, size)
                columns = min(_explained_columns(target, pen, left, dx), target["columns"])
                score = float(_placement_scores(target, coverage, left, top, np.array([dx]), np.array([dy]), columns)[0, 0])
                expanded.append((score, extended, font_path, size, left, top, dx, dy))

        if not expanded:
            break

        states = sorted(expanded, key=lambda item: item[0])[:beam_width]

    ranked = sorted(finished.items(), key=lambda item: item[1][0])[:10]
    return [{"text": text, "score": round(score, 4), "font": font, "size": size} for text, (score, font, size) in ranked]


# --------------------------------------------------------------------------
# Blurred regions


def _rank_blurred(image: np.ndarray, region: dict[str, Any], candidates: Sequence[str], fonts: Sequence[str]) -> list[dict[str, Any]]:
    gray = _gray(image).astype(np.float64)
    x, y, width, height = region["bbox"]
    pad = max(6, height // 2)
    x0, y0 = max(0, x - pad), max(0, y - pad)
    crop = gray[y0:y + height + pad, x0:x + width + pad]
    paper = float(np.median(crop))
    darker = float(crop.mean()) < paper
    scale = min(1.0, 32.0 / max(1, height))
    small = cv2.resize(crop, None, fx=scale, fy=scale, interpolation=cv2.INTER_AREA) if scale < 1.0 else crop
    results = []

    for text in candidates:
        best: dict[str, Any] | None = None

        for font_path in fonts:
            per_point = _ink_width_per_point(text, font_path)

            if per_point <= 0:
                continue

            # The blurred extent is the ink width plus the blur skirts.
            for size in range(max(6, int(0.7 * width / per_point)), int(width / per_point) + 2):
                coverage, left, top, _ = render(text, font_path, size)
                columns = np.flatnonzero(coverage.max(axis=0) > 0.05)
                ink_width = int(columns[-1]) - left + 1 if columns.size else 0
                skirt = max(0.0, (width - ink_width) / 2.0)

                for sigma in sorted({max(0.8, skirt / 2.5), max(0.8, skirt / 2.0), max(0.8, skirt / 1.5)}):
                    blurred = cv2.GaussianBlur(coverage, (0, 0), sigma)
                    for shift_x in (-2, 0, 2):
                        for shift_y in (-2, 0, 2):
                            canvas = np.zeros(crop.shape, np.float32)
                            ox = (x - x0) + int(round(skirt)) - left + shift_x
                            oy = (y - y0) + int(round((height - (coverage.max(axis=1) > 0.05).sum()) / 2.0)) - top + shift_y
                            _paste(canvas, blurred, ox, oy)
                            model = cv2.resize(canvas, (small.shape[1], small.shape[0]), interpolation=cv2.INTER_AREA) if scale < 1.0 else canvas
                            residual, gain = _fit(model.ravel().astype(np.float64), small.ravel(), darker)
                            score = residual / max(abs(gain), 1.0)

                            if best is None or score < best["score"]:
                                best = {"text": text, "score": score, "font": Path(font_path).name, "size": size, "sigma": round(float(sigma), 2)}

        if best is not None:
            results.append(best)

    results.sort(key=lambda item: item["score"])
    return [{**item, "score": round(float(item["score"]), 4)} for item in results]


def _paste(canvas: np.ndarray, patch: np.ndarray, ox: int, oy: int) -> None:
    height, width = canvas.shape
    y0, x0 = max(0, oy), max(0, ox)
    y1, x1 = min(height, oy + patch.shape[0]), min(width, ox + patch.shape[1])

    if y1 > y0 and x1 > x0:
        canvas[y0:y1, x0:x1] = patch[y0 - oy:y1 - oy, x0 - ox:x1 - ox]


def deblur_views(image: np.ndarray, region: dict[str, Any]) -> dict[str, np.ndarray]:
    """Sharpened views of a blurred region (Wiener deconvolution and unsharp
    masking at a few strengths) for visual review and OCR."""

    gray = _gray(image).astype(np.float32)
    x, y, width, height = region["bbox"]
    pad = max(6, height // 2)
    crop = gray[max(0, y - pad):y + height + pad, max(0, x - pad):x + width + pad]
    views = {"original": crop.astype(np.uint8)}

    for sigma in (1.5, 3.0, 5.0):
        views[f"wiener_{sigma:g}"] = _wiener(crop, sigma)

    soft = cv2.GaussianBlur(crop, (0, 0), 3.0)
    views["unsharp"] = np.clip(crop + 2.0 * (crop - soft), 0, 255).astype(np.uint8)
    return views


def _wiener(crop: np.ndarray, sigma: float, noise: float = 0.01) -> np.ndarray:
    height, width = crop.shape
    size = int(6 * sigma) | 1
    kernel = cv2.getGaussianKernel(size, sigma)
    psf = np.zeros((height, width), np.float32)
    psf[:size, :size] = (kernel @ kernel.T)[: min(size, height), : min(size, width)] if size <= min(height, width) else 0

    if not psf.any():
        return crop.astype(np.uint8)

    psf = np.roll(psf, (-(size // 2), -(size // 2)), axis=(0, 1))
    transfer = np.fft.fft2(psf)
    restored = np.real(np.fft.ifft2(np.fft.fft2(crop) * np.conj(transfer) / (np.abs(transfer) ** 2 + noise)))
    low, high = np.percentile(restored, (1, 99))
    return np.clip((restored - low) * 255.0 / max(1.0, high - low), 0, 255).astype(np.uint8)
