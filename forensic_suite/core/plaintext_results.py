"""Klartext-Modus: readable findings for display in the applications.

When the mode is enabled, every analysis run writes the content that the
privacy-safe payloads only count: text still present under PDF overlays,
text that a related version discloses, and enhanced crops of scanned
redaction boxes. The store lives in ``reports/klartext`` and is rebuilt on
every run; with the mode disabled it is removed. Reports, JSON results and
logs stay privacy-safe either way.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import tempfile
from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import Any, Sequence

from forensic_suite.core.analysis_settings import read_raw_settings, write_raw_settings

PLAINTEXT_SCHEMA = "plaintext_results_v1"
PLAINTEXT_DIR_NAME = "klartext"
PLAINTEXT_SETTING = "plaintext_mode"
INDEX_NAME = "index.json"
MAX_TEXT_SAMPLES_PER_PAGE = 200
MAX_TEXT_CHARACTERS = 20_000
MAX_SCAN_BOXES_PER_DOCUMENT = 64
_KEY = re.compile(r"[0-9a-f]{16}")
_IMAGE = re.compile(r"[A-Za-z0-9_-]{1,120}\.png")



OVERLAY_KIND_LABELS_DE = {
    "black": "schwarzer Balken",
    "white": "weißer Balken",
    "image": "Bild-Schwärzung",
}


def overlay_kind_label(kind: Any) -> str:
    return OVERLAY_KIND_LABELS_DE.get(str(kind), OVERLAY_KIND_LABELS_DE["black"])

def plaintext_mode_enabled(override: bool | None = None) -> bool:
    if override is not None:
        return bool(override)

    return bool(read_raw_settings().get(PLAINTEXT_SETTING, False))


def set_plaintext_mode(enabled: bool) -> None:
    raw = read_raw_settings()
    raw[PLAINTEXT_SETTING] = bool(enabled)
    write_raw_settings(raw)


def document_key(document_name: str) -> str:
    return hashlib.sha256(str(document_name).encode("utf-8")).hexdigest()[:16]


def _document_name(source_name: str) -> str:
    return Path(str(source_name or "")).name.strip() or "unbekanntes-dokument"


def _bounded_text(value: Any) -> str:
    return str(value or "")[:MAX_TEXT_CHARACTERS]


def clear_plaintext_results(base_dir: Path) -> None:
    shutil.rmtree(base_dir, ignore_errors=True)


def _recovered_pdf_text(source_path: Path) -> list[dict[str, Any]]:
    from forensic_suite.engines.pdf_structure import analyze_pdf_structure

    try:
        result = analyze_pdf_structure(source_path, include_recovered_text=True)
    except Exception:
        return []

    pages = []

    for page in result.get("pages", []):
        if not isinstance(page, Mapping):
            continue

        recoverability = page.get("pdf_recoverability")
        samples = recoverability.get("samples") if isinstance(recoverability, Mapping) else None

        if not isinstance(samples, list):
            continue

        lines = [
            _bounded_text(sample.get("raw_text"))
            for sample in samples[:MAX_TEXT_SAMPLES_PER_PAGE]
            if isinstance(sample, Mapping) and str(sample.get("raw_text") or "").strip()
        ]

        if lines:
            pages.append(
                {
                    "page_number": int(page.get("page_number") or 0),
                    "status": str(recoverability.get("status", "")),
                    "lines": lines,
                }
            )

    return pages


def _cross_document_disclosures(source_paths: tuple[Path, ...]) -> dict[str, list[dict[str, Any]]]:
    from forensic_suite.core.cross_document import cross_document_disclosure_texts

    grouped: dict[str, list[dict[str, Any]]] = {}

    if len(source_paths) < 2:
        return grouped

    try:
        disclosures = cross_document_disclosure_texts(source_paths)
    except Exception:
        return grouped

    for item in disclosures:
        grouped.setdefault(item["source_path"], []).append(
            {
                "page_number": item["page_number"],
                "other_document_name": item["other_document_name"],
                "other_page_number": item["other_page_number"],
                "also_recoverable_in_source": item["also_recoverable_in_source"],
                "overlay_kind": item.get("overlay_kind", "black"),
                "lines": [_bounded_text(line) for line in item["lines"]],
            }
        )

    return grouped


def _box_reading(image: Any, box: Mapping[str, Any]) -> dict[str, Any] | None:
    """Text recognition for one box; None when unavailable or unreadable."""

    try:
        from forensic_suite.engines.scan_redaction_ocr import read_box_text

        reading = read_box_text(image, dict(box))
    except Exception:
        return None

    if not reading:
        return None

    return {
        "lines": [_bounded_text(line) for line in str(reading["text"]).splitlines() if line.strip()][:20],
        "confidence": float(reading["confidence"]),
        "certain": bool(reading["certain"]),
        "view": str(reading["view"]),
        "mirrored": bool(reading["mirrored"]),
    }


def ocr_label(reading: Mapping[str, Any]) -> str:
    certainty = "sicher" if reading.get("certain") else "unsicher"
    mirrored = ", gespiegelt" if reading.get("mirrored") else ""
    return (
        f"Texterkennung (Vorschlag, {certainty}, {float(reading.get('confidence', 0)):.0f} %, "
        f"Ansicht {reading.get('view', '')}{mirrored})"
    )


def _obscured_entries(document: Any, target: Path, key: str, candidates: Sequence[str]) -> list[dict[str, Any]]:
    """Recovery of pixelated and blurred regions for the Klartext store."""

    import cv2

    from forensic_suite.core.obscured_text import recover_obscured_text, sanitized_obscured_text

    entries: list[dict[str, Any]] = []

    for page in getattr(document, "pages", ()):
        metadata = getattr(page, "metadata", {}) or {}
        payload = sanitized_obscured_text(metadata.get("obscured_text"))
        raw = metadata.get("raw_result") if isinstance(metadata.get("raw_result"), Mapping) else {}
        paths = raw.get("paths") if isinstance(raw.get("paths"), Mapping) else {}

        if not payload or not payload["region_count"] or "00_original" not in paths:
            continue

        image = cv2.imread(str(paths["00_original"]), cv2.IMREAD_COLOR)

        if image is None or not image.size:
            continue

        try:
            recovered = recover_obscured_text(image, payload, candidates)
        except Exception:
            continue

        for item in recovered:
            if len(entries) >= MAX_SCAN_BOXES_PER_DOCUMENT:
                return entries

            images = []

            for label, view in item["images"].items():
                if view is None or not getattr(view, "size", 0):
                    continue

                file_name = f"{key}_p{int(page.page_number):04d}_{item['region_id']}_{re.sub(r'[^A-Za-z0-9_-]+', '_', label)}.png"
                cv2.imwrite(str(target / file_name), view)
                images.append({"label": label, "file": file_name})

            entries.append(
                {
                    "page_number": int(page.page_number),
                    "region_id": item["region_id"],
                    "kind": item["kind"],
                    "block_size": int(item["block_size"]),
                    "candidates": [_match_entry(match) for match in item["candidates"]],
                    "search": [_match_entry(match) for match in item["search"]],
                    "images": images,
                }
            )

    return entries


def _match_entry(match: Mapping[str, Any]) -> dict[str, Any]:
    entry = {
        "text": _bounded_text(str(match.get("text", ""))),
        "score": float(match.get("score", 1.0)),
        "font": str(match.get("font", ""))[:80],
        "size": int(match.get("size", 0) or 0),
    }

    if match.get("sigma"):
        entry["sigma"] = float(match["sigma"])

    return entry


def match_label(match: Mapping[str, Any]) -> str:
    from forensic_suite.core.obscured_text import match_label as _label

    return _label(match)


def obscured_label(item: Mapping[str, Any]) -> str:
    from forensic_suite.core.obscured_text import KIND_LABELS_DE

    block = f", Blockgröße {item.get('block_size')} px" if item.get("kind") == "pixelated" else ""
    return f"Seite {item.get('page_number')}, {item.get('region_id')}: {KIND_LABELS_DE.get(str(item.get('kind')), '')}{block}"


def _scan_boxes(document: Any, target: Path, key: str) -> list[dict[str, Any]]:
    import cv2

    from forensic_suite.core.scan_redaction import BOX_STRUCTURE, BOX_WEAK, sanitized_scan_redaction
    from forensic_suite.engines.scan_redaction import enhanced_box_views

    entries: list[dict[str, Any]] = []

    for page in getattr(document, "pages", ()):
        metadata = getattr(page, "metadata", {}) or {}
        payload = sanitized_scan_redaction(metadata.get("scan_redaction"))
        raw = metadata.get("raw_result") if isinstance(metadata.get("raw_result"), Mapping) else {}
        paths = raw.get("paths") if isinstance(raw.get("paths"), Mapping) else {}

        if not payload or "00_original" not in paths:
            continue

        boxes = [box for box in payload["boxes"] if box["status"] in (BOX_STRUCTURE, BOX_WEAK)]

        if not boxes:
            continue

        image = cv2.imread(str(paths["00_original"]), cv2.IMREAD_COLOR)

        if image is None or not image.size:
            continue

        for box in boxes:
            if len(entries) >= MAX_SCAN_BOXES_PER_DOCUMENT:
                return entries

            views = enhanced_box_views(image, box)
            names = ["original"]

            if box["best_channel"]:
                names += [box["best_channel"] + "_clahe", box["best_channel"]]

            images = []
            prefix = f"{key}_p{page.page_number:04d}_{box['box_id']}"

            for name in names:
                file_name = f"{prefix}_{name}.png"
                cv2.imwrite(str(target / file_name), views[name])
                images.append({"label": name, "file": file_name})

            if box["best_channel"]:
                file_name = f"{prefix}_{box['best_channel']}_mirrored.png"
                cv2.imwrite(str(target / file_name), cv2.flip(views[box["best_channel"] + "_clahe"], 1))
                images.append({"label": box["best_channel"] + "_mirrored", "file": file_name})

            entry = {
                "page_number": int(page.page_number),
                "box_id": box["box_id"],
                "status": box["status"],
                "best_channel": box["best_channel"],
                "images": images,
            }
            reading = _box_reading(image, box)

            if reading is not None:
                entry["ocr"] = reading

            entries.append(entry)

    return entries


FUSION_KIND_LABELS_DE = {
    "box": "Balken im Gegenlicht lesbar",
    "hidden_text": "Text unter heller Abdeckung",
    "photo_only_text": "Text nur in der zweiten Aufnahme (unbestätigt)",
}


def fusion_label(item: Mapping[str, Any]) -> str:
    return (
        f"Seite {item.get('page_number')}: {FUSION_KIND_LABELS_DE.get(str(item.get('kind')), '')} "
        f"(zweite Aufnahme {item.get('other_document_name')}, Seite {item.get('other_page_number')})"
    )


def _fusion_entries(findings: Iterable[Mapping[str, Any]], target: Path, key: str) -> list[dict[str, Any]]:
    import cv2

    entries = []

    for number, finding in enumerate(findings, start=1):
        if len(entries) >= MAX_SCAN_BOXES_PER_DOCUMENT:
            break

        images = []

        for label, image in finding.get("images", {}).items():
            if image is None or not getattr(image, "size", 0):
                continue

            file_name = f"{key}_f{number:02d}_{re.sub(r'[^A-Za-z0-9_-]+', '_', str(label))}.png"
            cv2.imwrite(str(target / file_name), image)
            images.append({"label": str(label), "file": file_name})

        reading = finding.get("reading")
        entry = {
            "page_number": int(finding["reference_page"]["page_number"]),
            "other_document_name": _document_name(finding["other_page"]["document_name"]),
            "other_page_number": int(finding["other_page"]["page_number"]),
            "kind": str(finding["kind"]),
            "label": str(finding["label"]),
            "images": images,
        }

        if isinstance(reading, Mapping) and str(reading.get("text", "")).strip():
            entry["ocr"] = {
                "lines": [_bounded_text(line) for line in str(reading["text"]).splitlines() if line.strip()][:20],
                "confidence": float(reading.get("confidence", 0.0)),
                "certain": bool(reading.get("certain")),
                "view": str(reading.get("view", "")),
                "mirrored": bool(reading.get("mirrored")),
            }

        entries.append(entry)

    return entries


def write_plaintext_results(
    documents: Iterable[Any],
    base_dir: Path,
    *,
    fusion_findings: Iterable[Mapping[str, Any]] = (),
    candidates: Sequence[str] = (),
) -> dict[str, Any]:
    """Rebuild the Klartext store for one run and return its index."""

    from forensic_suite.core.cross_document import pdf_source_paths

    documents = tuple(documents)
    base_dir = Path(base_dir)
    base_dir.parent.mkdir(parents=True, exist_ok=True)
    temporary = Path(tempfile.mkdtemp(prefix=f".{base_dir.name}.tmp-", dir=base_dir.parent))
    disclosures = _cross_document_disclosures(pdf_source_paths(documents))
    fusion_by_document: dict[int, list[Mapping[str, Any]]] = {}

    for finding in fusion_findings:
        fusion_by_document.setdefault(id(finding["reference_page"]["document"]), []).append(finding)

    index: dict[str, Any] = {"schema": PLAINTEXT_SCHEMA, "documents": []}

    try:
        for document in documents:
            name = _document_name(getattr(document, "source_name", ""))
            key = document_key(name)
            metadata = getattr(document, "metadata", {}) or {}
            source_path = str(metadata.get("source_path") or "")
            entry = {
                "schema": PLAINTEXT_SCHEMA,
                "document_name": name,
                "key": key,
                "recovered_text": (
                    _recovered_pdf_text(Path(source_path))
                    if metadata.get("source_kind") == "pdf" and source_path
                    else []
                ),
                "cross_document": disclosures.get(str(Path(source_path).expanduser().resolve()), []) if source_path else [],
                "scan_boxes": _scan_boxes(document, temporary, key),
                "scan_fusion": _fusion_entries(fusion_by_document.get(id(document), ()), temporary, key),
                "obscured_text": _obscured_entries(document, temporary, key, candidates),
            }
            entry["has_content"] = bool(
                entry["recovered_text"] or entry["cross_document"] or entry["scan_boxes"] or entry["scan_fusion"] or entry["obscured_text"]
            )
            (temporary / f"{key}.json").write_text(
                json.dumps(entry, ensure_ascii=False, indent=2) + "\n",
                encoding="utf-8",
            )
            index["documents"].append(
                {"document_name": name, "key": key, "has_content": entry["has_content"]}
            )

        (temporary / INDEX_NAME).write_text(
            json.dumps(index, ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
        )
        clear_plaintext_results(base_dir)
        os.replace(temporary, base_dir)
    except Exception:
        shutil.rmtree(temporary, ignore_errors=True)
        raise

    return index


def load_plaintext_index(base_dir: Path) -> dict[str, Any] | None:
    try:
        data = json.loads((Path(base_dir) / INDEX_NAME).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None

    return data if isinstance(data, dict) and data.get("schema") == PLAINTEXT_SCHEMA else None


def load_plaintext_document(base_dir: Path, key: str) -> dict[str, Any] | None:
    if not _KEY.fullmatch(str(key)):
        return None

    try:
        data = json.loads((Path(base_dir) / f"{key}.json").read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None

    return data if isinstance(data, dict) and data.get("schema") == PLAINTEXT_SCHEMA else None


def load_all_plaintext(base_dir: Path) -> list[dict[str, Any]]:
    index = load_plaintext_index(base_dir)

    if not index:
        return []

    documents = []

    for item in index.get("documents", []):
        if isinstance(item, Mapping):
            document = load_plaintext_document(base_dir, str(item.get("key", "")))

            if document is not None:
                documents.append(document)

    return documents


def plaintext_image_path(base_dir: Path, file_name: str) -> Path | None:
    """Resolve an image of the store, refusing anything outside it."""

    if not _IMAGE.fullmatch(str(file_name)) or not _KEY.fullmatch(str(file_name)[:16]):
        return None

    base = Path(base_dir).resolve()
    candidate = (base / file_name).resolve()

    if candidate.parent != base or not candidate.is_file():
        return None

    return candidate


def format_plaintext_document(document: Mapping[str, Any]) -> str:
    """Plain text rendering for terminals and the desktop application."""

    lines = [f"Dokument: {document.get('document_name', '')}"]

    for page in document.get("recovered_text", []):
        lines.append(f"  Seite {page.get('page_number')}: Text unter Abdeckung")
        lines.extend(f"    {line}" for line in page.get("lines", []))

    for item in document.get("cross_document", []):
        lines.append(
            f"  Seite {item.get('page_number')} ({overlay_kind_label(item.get('overlay_kind'))}): lesbar in "
            f"{item.get('other_document_name')} (Seite {item.get('other_page_number')})"
        )
        lines.extend(f"    {line}" for line in item.get("lines", []))

    boxes = document.get("scan_boxes", [])

    for box in boxes:
        reading = box.get("ocr") if isinstance(box, Mapping) else None

        if isinstance(reading, Mapping) and reading.get("lines"):
            lines.append(f"  Seite {box.get('page_number')}, {box.get('box_id')}: {ocr_label(reading)}")
            lines.extend(f"    {line}" for line in reading.get("lines", []))

    if boxes:
        lines.append(f"  Scan-Balken mit Ausschnitten: {len(boxes)}")

    for item in document.get("scan_fusion", []) or []:
        if not isinstance(item, Mapping):
            continue

        lines.append(f"  {fusion_label(item)}")
        reading = item.get("ocr")

        if isinstance(reading, Mapping) and reading.get("lines"):
            lines.append(f"    {ocr_label(reading)}")
            lines.extend(f"    {line}" for line in reading.get("lines", []))

    for item in document.get("obscured_text", []) or []:
        if not isinstance(item, Mapping):
            continue

        lines.append(f"  {obscured_label(item)}")

        for title, matches in (("Kandidaten", item.get("candidates")), ("Zeichensuche", item.get("search"))):
            for rank, match in enumerate(matches or [], start=1):
                if isinstance(match, Mapping):
                    lines.append(f"    {title} {rank}: {match.get('text', '')}  [{match_label(match)}]")

    if len(lines) == 1:
        lines.append("  Kein freigelegter Inhalt.")

    return "\n".join(lines)
