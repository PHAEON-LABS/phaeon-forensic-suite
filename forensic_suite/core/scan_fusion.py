"""Run-level combination of several captures of the same paper page.

Pages that are images (scans, photos) or PDFs without a text layer are
compared pairwise. Captures of the same page are registered onto the
brighter one (reflected light), boxes are analysed again in the other
capture and text that shows through light covers is searched.

The payload (``scan_fusion_v1``) holds document names, page numbers,
counts and registration quality only. Readable text and crops are passed
to the Klartext store when the mode is enabled.
"""

from __future__ import annotations

import json
from itertools import combinations
from pathlib import Path
from typing import Any, Iterable, Mapping, Sequence

from forensic_suite.utils.files import ensure_dir, safe_name

SCAN_FUSION_SCHEMA = "scan_fusion_v1"
SCAN_FUSION_RESULT_NAME = "scan_fusion.json"
MAX_FUSION_PAGES = 24
MAX_FUSION_PAIRS = 16
MAX_REPORTED_PAIRS = 32

STATUS_TOO_FEW = "too_few_captures"
STATUS_NO_PAIRS = "no_matching_captures"
STATUS_PAIRS = "pairs_without_findings"
STATUS_FINDINGS = "findings"
STATUS_FAILED = "analysis_failed"
FUSION_STATUSES = (STATUS_TOO_FEW, STATUS_NO_PAIRS, STATUS_PAIRS, STATUS_FINDINGS, STATUS_FAILED)
STATUS_LABELS_DE = {
    STATUS_TOO_FEW: "weniger als zwei Aufnahmen",
    STATUS_NO_PAIRS: "keine Aufnahmen derselben Seite",
    STATUS_PAIRS: "Aufnahmen derselben Seite ohne zusätzlichen Befund",
    STATUS_FINDINGS: "zusätzliche Befunde aus der zweiten Aufnahme",
    STATUS_FAILED: "Analyse fehlgeschlagen",
}
NOTICE = (
    "Captures of the same page (for example a scan and a photo against the "
    "light) are registered onto each other. Counts only; recognised text is "
    "available in Klartext mode."
)


def _image_pages(documents: Iterable[Any]) -> list[dict[str, Any]]:
    pages = []

    for document in documents:
        name = safe_name(str(getattr(document, "source_name", "")))[:160]

        for page in getattr(document, "pages", ()):
            metadata = getattr(page, "metadata", {}) or {}
            raw = metadata.get("raw_result") if isinstance(metadata.get("raw_result"), Mapping) else {}
            paths = raw.get("paths") if isinstance(raw.get("paths"), Mapping) else {}
            path = paths.get("00_original")

            if not path:
                continue

            if getattr(page, "source_kind", "") == "pdf":
                structure = metadata.get("pdf_structure")

                if not isinstance(structure, Mapping) or int(structure.get("text_fragment_count", 0) or 0) > 0:
                    continue

            pages.append(
                {
                    "document": document,
                    "document_name": name,
                    "page_number": int(page.page_number),
                    "path": str(path),
                }
            )

    return pages[:MAX_FUSION_PAGES]


def _empty(status: str, page_count: int) -> dict[str, Any]:
    return {
        "schema": SCAN_FUSION_SCHEMA,
        "status": status,
        "capture_count": page_count,
        "pair_count": 0,
        "revealed_box_count": 0,
        "hidden_text_count": 0,
        "photo_only_text_count": 0,
        "back_side_count": 0,
        "pairs": [],
        "notice": NOTICE,
    }


def analyze_scan_fusion(documents: Iterable[Any], *, keep_text: bool = False) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Payload plus raw findings (text and crops only with ``keep_text``)."""

    import cv2

    from forensic_suite.engines.scan_fusion import fuse_registered, match_features, prepare_features
    from forensic_suite.engines.scan_redaction import enhanced_box_views

    pages = _image_pages(documents)

    if len(pages) < 2:
        return _empty(STATUS_TOO_FEW, len(pages)), []

    images = {}
    features = {}

    for index, page in enumerate(pages):
        image = cv2.imread(page["path"], cv2.IMREAD_COLOR)

        if image is None or not image.size:
            continue

        images[index] = image
        features[index] = prepare_features(image)

    payload = _empty(STATUS_NO_PAIRS, len(images))
    raw_findings: list[dict[str, Any]] = []
    candidates = []

    for first, second in combinations(sorted(images), 2):
        # The brighter capture (reflected light) is the reference.
        if features[second]["median_luma"] > features[first]["median_luma"]:
            first, second = second, first

        registration = match_features(features[first], features[second])

        if registration["registered"]:
            candidates.append((registration["inliers"], first, second, registration))

    for _, reference_index, other_index, registration in sorted(candidates, key=lambda item: -item[0])[:MAX_FUSION_PAIRS]:
        reference_page, other_page = pages[reference_index], pages[other_index]
        result = fuse_registered(images[reference_index], images[other_index], registration, keep_text=keep_text)

        if not result["registered"]:
            continue

        revealed = [
            box for box in result["boxes"]
            if box["photo_status"] == "structure_detected" and box["scan_status"] != "structure_detected"
        ]
        counts = {
            status: sum(region["status"] == status for region in result["hidden_regions"])
            for status in ("hidden_text", "photo_only_text", "back_side")
        }
        payload["pairs"].append(
            {
                "reference": {"document_name": reference_page["document_name"], "page_number": reference_page["page_number"]},
                "other": {"document_name": other_page["document_name"], "page_number": other_page["page_number"]},
                "inliers": int(result["inliers"]),
                "ink_agreement": float(result.get("ink_agreement", 0.0)),
                "mirrored": bool(result["mirrored"]),
                "box_count": len(result["boxes"]),
                "revealed_box_count": len(revealed),
                "hidden_text_count": counts["hidden_text"],
                "photo_only_text_count": counts["photo_only_text"],
                "back_side_count": counts["back_side"],
            }
        )
        payload["revealed_box_count"] += len(revealed)
        payload["hidden_text_count"] += counts["hidden_text"]
        payload["photo_only_text_count"] += counts["photo_only_text"]
        payload["back_side_count"] += counts["back_side"]

        if not keep_text:
            continue

        warped = result["_warped"]
        reference_image = images[reference_index]

        for box in revealed:
            views = enhanced_box_views(warped, box["_box"])
            channel = box["photo_best_channel"]
            raw_findings.append(
                {
                    "reference_page": reference_page,
                    "other_page": other_page,
                    "kind": "box",
                    "label": box["box_id"],
                    "reading": _read_box(warped, box["_box"]),
                    "images": {
                        "scan": enhanced_box_views(reference_image, box["_box"])["original"],
                        "photo": views["original"],
                        **({channel + "_clahe": views[channel + "_clahe"]} if channel and channel + "_clahe" in views else {}),
                    },
                }
            )

        for number, region in enumerate(result["hidden_regions"], start=1):
            if region["status"] not in ("hidden_text", "photo_only_text"):
                continue

            x, y, width, height = region["bbox"]
            raw_findings.append(
                {
                    "reference_page": reference_page,
                    "other_page": other_page,
                    "kind": region["status"],
                    "label": f"region_{number:02d}",
                    "reading": {
                        "text": region.get("text", ""),
                        "confidence": region["confidence"],
                        "certain": region["confidence"] >= 70.0,
                        "view": "backlit_normalized",
                        "mirrored": False,
                    },
                    "images": {
                        "scan": reference_image[y:y + height, x:x + width],
                        "photo": warped[y:y + height, x:x + width],
                        "photo_normalized": region["crop"],
                    },
                }
            )

    if payload["pairs"]:
        found = payload["revealed_box_count"] + payload["hidden_text_count"] + payload["photo_only_text_count"]
        payload["status"] = STATUS_FINDINGS if found else STATUS_PAIRS

    payload["pair_count"] = len(payload["pairs"])
    payload["pairs"] = payload["pairs"][:MAX_REPORTED_PAIRS]
    return payload, raw_findings


def _read_box(image: Any, box: Mapping[str, Any]) -> dict[str, Any] | None:
    try:
        from forensic_suite.engines.scan_redaction_ocr import read_box_text

        return read_box_text(image, dict(box))
    except Exception:
        return None


def run_scan_fusion(documents: Iterable[Any], *, keep_text: bool = False) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Like ``analyze_scan_fusion`` but never raises."""

    documents = tuple(documents)

    try:
        return analyze_scan_fusion(documents, keep_text=keep_text)
    except Exception:
        return _empty(STATUS_FAILED, 0), []


def _bounded_int(value: Any, limit: int = 1_000_000) -> int:
    try:
        number = int(value)
    except (TypeError, ValueError):
        return 0

    return min(max(number, 0), limit)


def _bounded_float(value: Any) -> float:
    try:
        number = float(value)
    except (TypeError, ValueError):
        return 0.0

    return round(min(max(number, 0.0), 1.0), 3) if number == number else 0.0


def _page_ref(value: Any) -> dict[str, Any]:
    value = value if isinstance(value, Mapping) else {}
    return {
        "document_name": safe_name(str(value.get("document_name", "")))[:160],
        "page_number": _bounded_int(value.get("page_number"), 100_000),
    }


COUNT_KEYS = ("revealed_box_count", "hidden_text_count", "photo_only_text_count", "back_side_count")


def sanitized_scan_fusion(value: Any) -> dict[str, Any] | None:
    if not isinstance(value, Mapping) or value.get("schema") != SCAN_FUSION_SCHEMA:
        return None

    pairs = []

    for item in list(value.get("pairs") or [])[:MAX_REPORTED_PAIRS]:
        if not isinstance(item, Mapping):
            continue

        pairs.append(
            {
                "reference": _page_ref(item.get("reference")),
                "other": _page_ref(item.get("other")),
                "inliers": _bounded_int(item.get("inliers")),
                "ink_agreement": _bounded_float(item.get("ink_agreement")),
                "mirrored": bool(item.get("mirrored")),
                "box_count": _bounded_int(item.get("box_count"), 1_000),
                **{key: _bounded_int(item.get(key), 1_000) for key in COUNT_KEYS},
            }
        )

    status = value.get("status")
    return {
        "schema": SCAN_FUSION_SCHEMA,
        "status": status if status in FUSION_STATUSES else STATUS_FAILED,
        "capture_count": _bounded_int(value.get("capture_count"), 10_000),
        "pair_count": _bounded_int(value.get("pair_count"), 10_000),
        **{key: _bounded_int(value.get(key)) for key in COUNT_KEYS},
        "pairs": pairs,
        "notice": NOTICE,
    }


def format_scan_fusion_summary(value: Any) -> str:
    payload = sanitized_scan_fusion(value)

    if not payload or payload["status"] == STATUS_TOO_FEW:
        return ""

    lines = [
        "Aufnahmen kombinieren: " + STATUS_LABELS_DE[payload["status"]],
        (
            f"Aufnahmen {payload['capture_count']} | Paare {payload['pair_count']}"
            f" | Balken nur im Gegenlicht lesbar {payload['revealed_box_count']}"
            f" | Text unter heller Abdeckung {payload['hidden_text_count']}"
            f" | nur im Foto {payload['photo_only_text_count']}"
            f" | Rückseite {payload['back_side_count']}"
        ),
    ]

    for pair in payload["pairs"]:
        found = [f"{pair[key]} {label}" for key, label in (
            ("revealed_box_count", "Balken"),
            ("hidden_text_count", "unter Abdeckung"),
            ("photo_only_text_count", "nur im Foto"),
        ) if pair[key]]
        lines.append(
            f"- {pair['reference']['document_name']} S. {pair['reference']['page_number']} + "
            f"{pair['other']['document_name']} S. {pair['other']['page_number']}"
            f"{' (gespiegelt)' if pair['mirrored'] else ''}: "
            + (", ".join(found) if found else "kein zusätzlicher Befund")
        )

    return "\n".join(lines)


def write_scan_fusion_result(payload: Mapping[str, Any], target: Path) -> Path:
    safe = sanitized_scan_fusion(payload) or _empty(STATUS_FAILED, 0)
    ensure_dir(target.parent)
    temporary = target.with_suffix(target.suffix + ".tmp")
    temporary.write_text(json.dumps(safe, ensure_ascii=False, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    temporary.replace(target)
    return target


def load_scan_fusion_result(path: Path) -> dict[str, Any] | None:
    try:
        return sanitized_scan_fusion(json.loads(Path(path).read_text(encoding="utf-8")))
    except (OSError, json.JSONDecodeError):
        return None


def fusion_findings_by_document(findings: Sequence[Mapping[str, Any]]) -> dict[int, list[Mapping[str, Any]]]:
    grouped: dict[int, list[Mapping[str, Any]]] = {}

    for finding in findings:
        grouped.setdefault(id(finding["reference_page"]["document"]), []).append(finding)

    return grouped
