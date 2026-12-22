"""Pixelated and blurred text on page images: payloads and Klartext recovery.

The page payload (``obscured_text_analysis_v1``) holds region geometry,
block size and counts only. Recovery (candidate ranking, character search
for pixelated numbers, sharpened views of blurred regions) runs only for
the Klartext store, because it produces readable text.

Candidates come from ``kandidaten.txt`` in the input folder (one candidate
per line, ``#`` starts a comment) or from ``--kandidaten DATEI``.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Iterable, Mapping, Sequence

OBSCURED_SCHEMA = "obscured_text_analysis_v1"
OBSCURED_DOCUMENT_SCHEMA = "obscured_text_document_summary_v1"
CANDIDATE_FILE_NAME = "kandidaten.txt"
MAX_CANDIDATE_LINES = 200
MAX_CANDIDATE_LENGTH = 120
MAX_REGIONS = 16
MAX_RECOVERED_REGIONS = 6
MAX_REPORTED_MATCHES = 5
GOOD_MATCH = 0.02
GOOD_BLURRED_MATCH = 0.03
MAX_SEARCH_BLOCK_RATIO = 0.55

KIND_PIXELATED = "pixelated"
KIND_BLURRED = "blurred"
KINDS = (KIND_PIXELATED, KIND_BLURRED)
STATUS_NONE = "no_obscured_text"
STATUS_PIXELATED = "pixelated_text"
STATUS_BLURRED = "blurred_text"
STATUS_BOTH = "pixelated_and_blurred_text"
STATUS_UNSUPPORTED = "unsupported"
STATUSES = (STATUS_NONE, STATUS_PIXELATED, STATUS_BLURRED, STATUS_BOTH, STATUS_UNSUPPORTED)
STATUS_LABELS_DE = {
    STATUS_NONE: "keine verpixelten oder unscharfen Textstellen",
    STATUS_PIXELATED: "verpixelte Textstellen",
    STATUS_BLURRED: "unscharf gemachte Textstellen",
    STATUS_BOTH: "verpixelte und unscharf gemachte Textstellen",
    STATUS_UNSUPPORTED: "nicht auswertbar",
}
KIND_LABELS_DE = {KIND_PIXELATED: "verpixelt", KIND_BLURRED: "unscharf"}
NOTICE = (
    "Pixelated or blurred text-sized regions. Recovery compares renderings "
    "of candidate text in installed fonts; a match is a hypothesis, not "
    "proof. Readable results appear only in Klartext mode."
)


def _bounded_int(value: Any, limit: int = 1_000_000) -> int:
    try:
        number = int(value)
    except (TypeError, ValueError):
        return 0

    return min(max(number, 0), limit)


def _bounded_float(value: Any, limit: float = 1.0) -> float:
    try:
        number = float(value)
    except (TypeError, ValueError):
        return 0.0

    return round(min(max(number, 0.0), limit), 3) if number == number else 0.0


def _status(kinds: Iterable[str]) -> str:
    kinds = set(kinds)

    if not kinds:
        return STATUS_NONE

    if kinds == {KIND_PIXELATED}:
        return STATUS_PIXELATED

    if kinds == {KIND_BLURRED}:
        return STATUS_BLURRED

    return STATUS_BOTH


def analyze_obscured_text(image: Any) -> dict[str, Any]:
    """Detection only; never raises."""

    try:
        from forensic_suite.engines.pixelation import detect_obscured_regions

        regions = detect_obscured_regions(image)
    except Exception:
        return {"schema": OBSCURED_SCHEMA, "status": STATUS_UNSUPPORTED, "region_count": 0, "pixelated_count": 0, "blurred_count": 0, "regions": []}

    return obscured_payload(regions)


def obscured_payload(regions: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    entries = []

    for index, region in enumerate(list(regions)[:MAX_REGIONS], start=1):
        entry = {
            "region_id": f"region_{index:02d}",
            "kind": region.get("kind"),
            "bbox": [int(value) for value in region.get("bbox", (0, 0, 0, 0))],
            "block_size": int(region.get("block_size", 0) or 0),
            "grid_offset": [int(value) for value in region.get("grid_offset", (0, 0))],
            "grid_score": float(region.get("grid_score", 0.0) or 0.0),
            "sharpness_ratio": float(region.get("sharpness_ratio", 0.0) or 0.0),
        }
        entries.append(entry)

    return sanitized_obscured_text(
        {
            "schema": OBSCURED_SCHEMA,
            "status": _status(entry["kind"] for entry in entries),
            "regions": entries,
        }
    ) or {}


def sanitized_obscured_text(value: Any) -> dict[str, Any] | None:
    if not isinstance(value, Mapping) or value.get("schema") != OBSCURED_SCHEMA:
        return None

    regions = []

    for item in list(value.get("regions") or [])[:MAX_REGIONS]:
        if not isinstance(item, Mapping) or item.get("kind") not in KINDS:
            continue

        bbox = list(item.get("bbox") or [])[:4]
        offset = list(item.get("grid_offset") or [0, 0])[:2]
        region_id = str(item.get("region_id", ""))
        regions.append(
            {
                "region_id": region_id if region_id.startswith("region_") and len(region_id) <= 12 else f"region_{len(regions) + 1:02d}",
                "kind": item["kind"],
                "bbox": [_bounded_int(number, 100_000) for number in bbox + [0] * (4 - len(bbox))],
                "block_size": _bounded_int(item.get("block_size"), 1_000),
                "grid_offset": [_bounded_int(number, 1_000) for number in offset + [0] * (2 - len(offset))],
                "grid_score": _bounded_float(item.get("grid_score")),
                "sharpness_ratio": _bounded_float(item.get("sharpness_ratio")),
            }
        )

    status = value.get("status")
    pixelated = sum(item["kind"] == KIND_PIXELATED for item in regions)
    blurred = sum(item["kind"] == KIND_BLURRED for item in regions)
    return {
        "schema": OBSCURED_SCHEMA,
        "status": status if status in STATUSES else STATUS_UNSUPPORTED,
        "region_count": len(regions),
        "pixelated_count": pixelated,
        "blurred_count": blurred,
        "regions": regions,
    }


def obscured_document_summary(pages: Iterable[tuple[int, Any]]) -> dict[str, Any] | None:
    summary = {
        "schema": OBSCURED_DOCUMENT_SCHEMA,
        "page_count": 0,
        "pages_with_obscured_text": [],
        "pixelated_count": 0,
        "blurred_count": 0,
        "notice": NOTICE,
    }
    seen = False

    for page_number, value in pages:
        payload = sanitized_obscured_text(value)

        if payload is None:
            continue

        seen = True
        summary["page_count"] += 1
        summary["pixelated_count"] += payload["pixelated_count"]
        summary["blurred_count"] += payload["blurred_count"]

        if payload["region_count"]:
            summary["pages_with_obscured_text"].append(int(page_number))

    if not seen:
        return None

    summary["status"] = _status(
        ([KIND_PIXELATED] if summary["pixelated_count"] else []) + ([KIND_BLURRED] if summary["blurred_count"] else [])
    )
    return summary


def sanitized_obscured_document(value: Any) -> dict[str, Any] | None:
    if not isinstance(value, Mapping) or value.get("schema") != OBSCURED_DOCUMENT_SCHEMA:
        return None

    status = value.get("status")
    return {
        "schema": OBSCURED_DOCUMENT_SCHEMA,
        "status": status if status in STATUSES else STATUS_UNSUPPORTED,
        "page_count": _bounded_int(value.get("page_count"), 100_000),
        "pages_with_obscured_text": [
            _bounded_int(page, 100_000) for page in list(value.get("pages_with_obscured_text") or [])[:64]
        ],
        "pixelated_count": _bounded_int(value.get("pixelated_count")),
        "blurred_count": _bounded_int(value.get("blurred_count")),
        "notice": NOTICE,
    }


def format_obscured_line(summary: Mapping[str, Any]) -> str:
    pages = ", ".join(str(page) for page in summary.get("pages_with_obscured_text", []))
    return (
        "Verpixelt/unscharf: "
        + STATUS_LABELS_DE.get(str(summary.get("status")), str(summary.get("status")))
        + f" (verpixelt {summary.get('pixelated_count', 0)}, unscharf {summary.get('blurred_count', 0)}"
        + (f", Seiten {pages}" if pages else "")
        + ")"
    )


# --------------------------------------------------------------------------
# Candidates and recovery (Klartext only)


def load_candidates(path: Path | None = None) -> list[str]:
    """Candidate lines from ``path`` or ``INPUT_DIR/kandidaten.txt``."""

    if path is None:
        from forensic_suite.config import INPUT_DIR

        path = INPUT_DIR / CANDIDATE_FILE_NAME

    try:
        text = Path(path).expanduser().read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []

    lines = []

    for line in text.splitlines():
        line = line.strip()

        if line and not line.startswith("#"):
            lines.append(line[:MAX_CANDIDATE_LENGTH])

        if len(lines) >= MAX_CANDIDATE_LINES:
            break

    return list(dict.fromkeys(lines))


def recover_obscured_text(
    image: Any,
    payload: Mapping[str, Any] | None,
    candidates: Sequence[str] = (),
) -> list[dict[str, Any]]:
    """Readable recovery per region: ranked candidates, number search for
    pixelated regions and review views. Returns entries with ``images``
    (label to array) for the Klartext store."""

    from forensic_suite.engines.pixelation import (
        deblur_views,
        rank_candidates,
        search_text,
    )

    safe = sanitized_obscured_text(payload)

    if not safe:
        return []

    entries = []

    for region in safe["regions"][:MAX_RECOVERED_REGIONS]:
        engine_region = {
            "kind": region["kind"],
            "bbox": tuple(region["bbox"]),
            "block_size": region["block_size"],
            "grid_offset": tuple(region["grid_offset"]),
        }
        x, y, width, height = region["bbox"]
        pad = max(4, height // 3)
        crop = image[max(0, y - pad):y + height + pad, max(0, x - pad):x + width + pad]
        entry: dict[str, Any] = {
            "region_id": region["region_id"],
            "kind": region["kind"],
            "block_size": region["block_size"],
            "candidates": [],
            "search": [],
            "images": {"original": crop},
        }

        try:
            if candidates:
                entry["candidates"] = rank_candidates(image, engine_region, candidates)[:MAX_REPORTED_MATCHES]

            if region["kind"] == KIND_PIXELATED and region["block_size"] <= MAX_SEARCH_BLOCK_RATIO * max(8, height):
                entry["search"] = search_text(image, engine_region)[:3]

            if region["kind"] == KIND_BLURRED:
                for label, view in deblur_views(image, engine_region).items():
                    if label != "original":
                        entry["images"][label] = view
        except Exception:
            pass

        entries.append(entry)

    return entries


def good_match(match: Mapping[str, Any]) -> bool:
    """Residual low enough that the rendering explains the region; blurred
    regions fit less tightly because the blur radius is only estimated."""

    limit = GOOD_BLURRED_MATCH if match.get("sigma") else GOOD_MATCH
    return float(match.get("score", 1.0)) <= limit


def match_label(match: Mapping[str, Any]) -> str:
    score = float(match.get("score", 1.0))
    quality = "gut" if good_match(match) else "schwach"
    extra = f", Unschärfe {match['sigma']}" if match.get("sigma") else ""
    return f"Abweichung {score:.4f} ({quality}), Schrift {match.get('font', '')} {match.get('size', '')} px{extra}"
