"""Payloads, sanitizing and export for scanned-redaction analysis.

The page payload ``scan_redaction_analysis_v1`` describes dark boxes found
in a raster page and whether text-like structure is measurable inside them
in any colour channel. It holds box geometry, counts, ratios and channel
names only. Enhanced crops are written by ``export_scan_redactions`` after
an explicit request.
"""

from __future__ import annotations

import json
import os
import re
import tempfile
from collections.abc import Iterable, Mapping, Sequence
from pathlib import Path
from typing import Any

SCAN_REDACTION_SCHEMA = "scan_redaction_analysis_v1"
SCAN_REDACTION_DOCUMENT_SCHEMA = "scan_redaction_document_summary_v1"
MAX_SCAN_REDACTION_BOXES = 32
MAX_EXPORT_PAGES = 16
MAX_EXPORT_FILES = 400

BOX_STRUCTURE = "structure_detected"
BOX_WEAK = "weak_structure"
BOX_UNIFORM = "uniform"
BOX_TOO_SMALL = "too_small"
BOX_STATUSES = (BOX_STRUCTURE, BOX_WEAK, BOX_UNIFORM, BOX_TOO_SMALL)

STATUS_NONE = "no_redaction_boxes"
STATUS_UNIFORM = "boxes_uniform"
STATUS_WEAK = "weak_structure"
STATUS_STRUCTURE = "structure_detected"
STATUS_UNSUPPORTED = "unsupported"
PAGE_STATUSES = (STATUS_NONE, STATUS_UNIFORM, STATUS_WEAK, STATUS_STRUCTURE, STATUS_UNSUPPORTED)
STATUS_RANK = {
    STATUS_UNSUPPORTED: 0,
    STATUS_NONE: 1,
    STATUS_UNIFORM: 2,
    STATUS_WEAK: 3,
    STATUS_STRUCTURE: 4,
}

CHANNELS = (
    "blue",
    "green",
    "red",
    "gray",
    "lab_l",
    "lab_a",
    "lab_b",
    "hsv_v",
)

NOTICE = (
    "Dark boxes in the page image were measured per colour channel. "
    "'structure_detected' means aligned, text-like dark structure is "
    "measurable inside a box in at least one channel; it is a review "
    "signal, not recovered text. Uniform boxes reveal nothing in visible "
    "light; infrared imaging may still differ."
)
EXPORT_NOTICE = (
    "CAUTION: enhanced crops can make covered content readable. They are "
    "review aids and must be handled as sensitive material."
)


def _bounded_int(value: Any, limit: int = 1_000_000) -> int:
    try:
        number = int(value)
    except (TypeError, ValueError):
        return 0

    return min(max(number, 0), limit)


def _bounded_float(value: Any, limit: float = 1_000.0, digits: int = 3) -> float:
    try:
        number = float(value)
    except (TypeError, ValueError):
        return 0.0

    if number != number:
        return 0.0

    return round(min(max(number, 0.0), limit), digits)


def _box_entry(value: Mapping[str, Any]) -> dict[str, Any] | None:
    bbox = value.get("bbox")

    if not isinstance(bbox, (list, tuple)) or len(bbox) != 4:
        return None

    status = value.get("status")
    channel = value.get("best_channel")
    box_id = str(value.get("box_id", ""))

    if not (box_id.startswith("box_") and box_id[4:].isdigit() and len(box_id) <= 8):
        return None

    return {
        "box_id": box_id,
        "bbox": [_bounded_int(item, 100_000) for item in bbox],
        "fill_ratio": _bounded_float(value.get("fill_ratio"), 1.0),
        "mean_luma": _bounded_float(value.get("mean_luma"), 255.0, 1),
        "status": status if status in BOX_STATUSES else BOX_UNIFORM,
        "best_channel": channel if channel in CHANNELS else None,
        "structured_channel_count": _bounded_int(value.get("structured_channel_count"), len(CHANNELS)),
        "bright_content": bool(value.get("bright_content")),
        "aligned_component_count": _bounded_int(value.get("aligned_component_count"), 10_000),
        "contrast_ratio": _bounded_float(value.get("contrast_ratio"), 1_000.0, 2),
        **_rotation(value),
    }


def _rotation(value: Mapping[str, Any]) -> dict[str, Any]:
    try:
        angle = float(value.get("angle") or 0.0)
    except (TypeError, ValueError):
        angle = 0.0

    rect = value.get("rotated_rect")

    if angle != angle or not (-90.0 < angle <= 90.0) or abs(angle) < 1.0:
        return {"angle": 0.0, "rotated_rect": None}

    if not isinstance(rect, (list, tuple)) or len(rect) != 4:
        return {"angle": 0.0, "rotated_rect": None}

    return {
        "angle": round(angle, 1),
        "rotated_rect": [_bounded_int(item, 100_000) for item in rect],
    }


def _page_status(boxes: Sequence[Mapping[str, Any]], supported: bool) -> str:
    if not supported:
        return STATUS_UNSUPPORTED

    if not boxes:
        return STATUS_NONE

    statuses = {box["status"] for box in boxes}

    if BOX_STRUCTURE in statuses:
        return STATUS_STRUCTURE

    if BOX_WEAK in statuses:
        return STATUS_WEAK

    return STATUS_UNIFORM


def scan_redaction_payload(
    boxes: Iterable[Mapping[str, Any]],
    *,
    page_size: Sequence[int],
    detected_count: int | None = None,
    supported: bool = True,
) -> dict[str, Any]:
    entries = [
        entry
        for entry in (
            _box_entry(box)
            for box in list(boxes)[:MAX_SCAN_REDACTION_BOXES]
            if isinstance(box, Mapping)
        )
        if entry is not None
    ]
    detected = len(entries) if detected_count is None else _bounded_int(detected_count)

    return {
        "schema": SCAN_REDACTION_SCHEMA,
        "status": _page_status(entries, supported),
        "page_size": [_bounded_int(item, 100_000) for item in list(page_size)[:2]] + [0] * (2 - len(list(page_size)[:2])),
        "box_count": len(entries),
        "detected_box_count": max(detected, len(entries)),
        "boxes_truncated": detected > len(entries),
        "structure_box_count": sum(entry["status"] == BOX_STRUCTURE for entry in entries),
        "weak_box_count": sum(entry["status"] == BOX_WEAK for entry in entries),
        "uniform_box_count": sum(entry["status"] == BOX_UNIFORM for entry in entries),
        "boxes": entries,
        "notice": NOTICE,
    }


def sanitized_scan_redaction(value: Any) -> dict[str, Any] | None:
    if not isinstance(value, Mapping) or value.get("schema") != SCAN_REDACTION_SCHEMA:
        return None

    boxes = value.get("boxes")
    page_size = value.get("page_size")

    return scan_redaction_payload(
        boxes if isinstance(boxes, list) else [],
        page_size=page_size if isinstance(page_size, (list, tuple)) else (0, 0),
        detected_count=_bounded_int(value.get("detected_box_count")),
        supported=value.get("status") != STATUS_UNSUPPORTED,
    )


def scan_redaction_document_summary(
    pages: Iterable[tuple[int, Mapping[str, Any] | None]],
) -> dict[str, Any] | None:
    summaries = []

    for page_number, value in pages:
        payload = sanitized_scan_redaction(value)

        if payload is None:
            continue

        summaries.append(
            {
                "page_number": _bounded_int(page_number, 100_000),
                "status": payload["status"],
                "box_count": payload["box_count"],
                "structure_box_count": payload["structure_box_count"],
                "weak_box_count": payload["weak_box_count"],
            }
        )

    if not summaries:
        return None

    status = max((page["status"] for page in summaries), key=lambda item: STATUS_RANK.get(item, 0))

    return {
        "schema": SCAN_REDACTION_DOCUMENT_SCHEMA,
        "status": status,
        "page_count": len(summaries),
        "box_count": sum(page["box_count"] for page in summaries),
        "structure_box_count": sum(page["structure_box_count"] for page in summaries),
        "weak_box_count": sum(page["weak_box_count"] for page in summaries),
        "structure_pages": [
            page["page_number"] for page in summaries if page["status"] == STATUS_STRUCTURE
        ],
        "pages": sorted(summaries, key=lambda item: item["page_number"]),
        "notice": NOTICE,
    }


def sanitized_scan_redaction_document(value: Any) -> dict[str, Any] | None:
    if not isinstance(value, Mapping) or value.get("schema") != SCAN_REDACTION_DOCUMENT_SCHEMA:
        return None

    pages = []

    for page in list(value.get("pages") or [])[:10_000]:
        if not isinstance(page, Mapping):
            continue

        status = page.get("status")
        pages.append(
            {
                "page_number": _bounded_int(page.get("page_number"), 100_000),
                "status": status if status in PAGE_STATUSES else STATUS_UNSUPPORTED,
                "box_count": _bounded_int(page.get("box_count"), MAX_SCAN_REDACTION_BOXES),
                "structure_box_count": _bounded_int(page.get("structure_box_count"), MAX_SCAN_REDACTION_BOXES),
                "weak_box_count": _bounded_int(page.get("weak_box_count"), MAX_SCAN_REDACTION_BOXES),
            }
        )

    if not pages:
        return None

    status = max((page["status"] for page in pages), key=lambda item: STATUS_RANK.get(item, 0))

    return {
        "schema": SCAN_REDACTION_DOCUMENT_SCHEMA,
        "status": status,
        "page_count": len(pages),
        "box_count": sum(page["box_count"] for page in pages),
        "structure_box_count": sum(page["structure_box_count"] for page in pages),
        "weak_box_count": sum(page["weak_box_count"] for page in pages),
        "structure_pages": [page["page_number"] for page in pages if page["status"] == STATUS_STRUCTURE],
        "pages": sorted(pages, key=lambda item: item["page_number"]),
        "notice": NOTICE,
    }


STATUS_LABELS_DE = {
    STATUS_NONE: "keine Schwärzungsbalken im Bild",
    STATUS_UNIFORM: "Balken gleichmäßig, keine Struktur",
    STATUS_WEAK: "schwache Struktur in Balken",
    STATUS_STRUCTURE: "textartige Struktur in Balken",
    STATUS_UNSUPPORTED: "nicht auswertbar",
}


def format_scan_redaction_line(summary: Mapping[str, Any] | None) -> str:
    if not isinstance(summary, Mapping):
        return ""

    pages = ", ".join(str(page) for page in summary.get("structure_pages", [])) or "-"
    return (
        "Scan-Schwärzungen: "
        f"{STATUS_LABELS_DE.get(str(summary.get('status')), summary.get('status'))}"
        f" | Balken {summary.get('box_count', 0)}"
        f" | mit Struktur {summary.get('structure_box_count', 0)}"
        f" | schwach {summary.get('weak_box_count', 0)}"
        f" | Seiten mit Struktur {pages}"
    )


def _write_png(path: Path, image: Any) -> None:
    import cv2

    success, encoded = cv2.imencode(".png", image)

    if not success:
        raise RuntimeError("PNG encoding failed")

    temporary = path.with_name(f".{path.name}.tmp")

    try:
        temporary.write_bytes(encoded.tobytes())
        os.replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)


def _source_image(result: Mapping[str, Any]) -> Any:
    import cv2

    paths = result.get("paths")

    if not isinstance(paths, Mapping) or "00_original" not in paths:
        return None

    image = cv2.imread(str(paths["00_original"]), cv2.IMREAD_COLOR)
    return image if image is not None and image.size else None


def _read_box(image: Any, box: Mapping[str, Any]) -> dict[str, Any] | None:
    try:
        from forensic_suite.engines.scan_redaction_ocr import read_box_text

        return read_box_text(image, dict(box))
    except Exception:
        return None


def export_scan_redactions(
    results: Iterable[Mapping[str, Any]],
    destination: str | Path,
    *,
    include_uniform: bool = False,
    read_text: bool = True,
) -> Path:
    """Explicit opt-in export of enhanced box crops for review.

    With ``read_text`` the boxes with structure are also run through text
    recognition; suggestions are written to ``texterkennung.txt``.
    """

    import cv2

    from forensic_suite.engines.scan_redaction import enhanced_box_views

    target = Path(destination).expanduser().resolve()

    if target.exists():
        raise FileExistsError(f"export destination already exists: {target.name}")

    target.parent.mkdir(parents=True, exist_ok=True)
    temporary = Path(tempfile.mkdtemp(prefix=f".{target.name}.tmp-", dir=target.parent))
    manifest: dict[str, Any] = {
        "schema": "scan_redaction_export_v1",
        "notice": EXPORT_NOTICE,
        "pages": [],
        "artifact_count": 0,
        "truncated": False,
    }
    files = 0
    readings: list[str] = []

    try:
        for page_index, result in enumerate(results, start=1):
            if not isinstance(result, Mapping):
                continue

            payload = sanitized_scan_redaction(result.get("scan_redaction"))

            if payload is None or not payload["boxes"]:
                continue

            boxes = [
                box for box in payload["boxes"]
                if include_uniform or box["status"] in (BOX_STRUCTURE, BOX_WEAK)
            ]

            if not boxes:
                continue

            if len(manifest["pages"]) >= MAX_EXPORT_PAGES:
                manifest["truncated"] = True
                break

            image = _source_image(result)

            if image is None:
                continue

            name = re.sub(r"[^a-zA-Z0-9_-]+", "_", str(result.get("name", ""))).strip("_")[:60]
            page_id = f"page_{page_index:04d}" + (f"_{name}" if name else "")
            page_entry = {"page_id": page_id, "boxes": []}

            for box in boxes:
                views = enhanced_box_views(image, box)
                order = ["original"]

                if box["best_channel"]:
                    order += [box["best_channel"], box["best_channel"] + "_clahe"]

                order += [name for name in views if name not in order]
                artifacts = []

                for name in order:
                    if files >= MAX_EXPORT_FILES:
                        manifest["truncated"] = True
                        break

                    artifact = f"{page_id}_{box['box_id']}_{name}.png"
                    _write_png(temporary / artifact, views[name])
                    artifacts.append(artifact)
                    files += 1

                if box["best_channel"] and files < MAX_EXPORT_FILES:
                    mirrored = f"{page_id}_{box['box_id']}_{box['best_channel']}_mirrored.png"
                    _write_png(temporary / mirrored, cv2.flip(views[box["best_channel"]], 1))
                    artifacts.append(mirrored)
                    files += 1

                if read_text and box["status"] in (BOX_STRUCTURE, BOX_WEAK):
                    reading = _read_box(image, box)

                    if reading is not None:
                        readings.extend(
                            [
                                f"{page_id} {box['box_id']}: confidence {reading['confidence']:.0f} %, "
                                f"view {reading['view']}{', mirrored' if reading['mirrored'] else ''}"
                                f"{'' if reading['certain'] else ', UNCERTAIN'}",
                                *(f"  {line}" for line in str(reading["text"]).splitlines() if line.strip()),
                                "",
                            ]
                        )

                page_entry["boxes"].append({**box, "artifacts": artifacts})

            manifest["pages"].append(page_entry)

        manifest["artifact_count"] = files
        manifest["text_suggestion_count"] = sum(1 for line in readings if line and not line.startswith(" "))

        if readings:
            (temporary / "texterkennung.txt").write_text(
                "\n".join([EXPORT_NOTICE, "Text recognition suggestions, not verified readings.", "", *readings]),
                encoding="utf-8",
            )

        (temporary / "manifest.json").write_text(
            json.dumps(manifest, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
        os.replace(temporary, target)
    except Exception:
        import shutil

        shutil.rmtree(temporary, ignore_errors=True)
        raise

    return target
