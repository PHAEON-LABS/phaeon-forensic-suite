from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any, Mapping, Sequence

from forensic_suite.config import REPORT_DIR
from forensic_suite.core.document_results import (
    PageAnalysisResult,
)
from forensic_suite.utils.files import ensure_dir, safe_name


RECOVERY_NO_CONTENT = "no_recoverable_content_detected"
RECOVERY_POSSIBLE = "possible_recoverable_text"
RECOVERY_CONFIRMED = "recoverable_text_confirmed"
RECOVERY_NOT_ATTEMPTED = "recovery_not_attempted"
RECOVERY_UNSUPPORTED = "recovery_unsupported"

RECOVERABILITY_STATUSES = {
    RECOVERY_NO_CONTENT,
    RECOVERY_POSSIBLE,
    RECOVERY_CONFIRMED,
    RECOVERY_NOT_ATTEMPTED,
    RECOVERY_UNSUPPORTED,
}

RECOVERABILITY_NOTICE = (
    "PDF-Recoverability bewertet nur technisch vorhandene "
    "PDF-Textobjekte hinter späteren visuellen Overlays. "
    "Dies ist kein Nachweis für alle Redaktionsarten."
)

MAX_SAFE_SAMPLES = 5


def _non_negative_int(value: Any) -> int:
    try:
        number = int(value)
    except (TypeError, ValueError, OverflowError):
        return 0

    return max(0, number)


def _safe_text_hash(text: str) -> str:
    return hashlib.sha256(
        text.encode("utf-8")
    ).hexdigest()


def _masked_preview(text: str) -> str:
    normalized = " ".join(str(text).split())

    if not normalized:
        return ""

    visible = min(2, len(normalized))
    return normalized[:visible] + ("*" * (len(normalized) - visible))


def _safe_sample(
    item: Mapping[str, Any],
    *,
    include_raw_text: bool,
) -> dict[str, Any]:
    text = str(item.get("text", ""))
    character_count = _non_negative_int(
        item.get("character_count", len(text))
    )
    reason = str(
        item.get(
            "reason",
            "Textfragment überschneidet späteres Overlay.",
        )
    )
    confidence = str(item.get("confidence", "medium"))

    sample: dict[str, Any] = {
        "text_sha256": _safe_text_hash(text),
        "masked_preview": _masked_preview(text),
        "character_count": character_count,
        "confidence": confidence,
        "reason": reason,
    }

    if include_raw_text:
        sample["raw_text"] = text

    return sample


def page_recoverability_payload(
    *,
    page_number: int,
    analysis_skipped: bool,
    text_fragment_count: int,
    confirmed_fragments: Sequence[Mapping[str, Any]] = (),
    possible_fragments: Sequence[Mapping[str, Any]] = (),
    include_raw_text: bool = False,
) -> dict[str, Any]:
    if analysis_skipped:
        status = RECOVERY_NOT_ATTEMPTED
        reason = "PDF-Strukturinventur wurde nicht abgeschlossen."
    elif not text_fragment_count:
        status = RECOVERY_UNSUPPORTED
        reason = "Keine auswertbaren PDF-Textoperatoren vorhanden."
    elif confirmed_fragments:
        status = RECOVERY_CONFIRMED
        reason = (
            "Textoperatoren bleiben vorhanden und werden von "
            "späteren deckenden Rechteck-Overlays überlappt."
        )
    elif possible_fragments:
        status = RECOVERY_POSSIBLE
        reason = (
            "Textoperatoren überschneiden spätere visuelle "
            "Elemente, aber Phase 1 kann die Deckung nicht "
            "abschließend bestätigen."
        )
    else:
        status = RECOVERY_NO_CONTENT
        reason = (
            "Keine späteren Overlay-Überdeckungen von "
            "PDF-Textfragmenten erkannt."
        )

    fragments = (
        list(confirmed_fragments)
        if confirmed_fragments
        else list(possible_fragments)
    )
    safe_samples = [
        _safe_sample(
            item,
            include_raw_text=include_raw_text,
        )
        for item in fragments[:MAX_SAFE_SAMPLES]
    ]

    return {
        "schema": "pdf_recoverability_page_v1",
        "page_number": max(0, int(page_number)),
        "status": status,
        "fragment_count": len(fragments),
        "character_count": sum(
            _non_negative_int(
                item.get(
                    "character_count",
                    len(str(item.get("text", ""))),
                )
            )
            for item in fragments
        ),
        "sample_count": len(safe_samples),
        "samples": safe_samples,
        "reason": reason,
        "notice": RECOVERABILITY_NOTICE,
    }


def sanitized_page_recoverability(
    payload: Mapping[str, Any] | None,
) -> dict[str, Any] | None:
    if not isinstance(payload, Mapping):
        return None

    status = str(payload.get("status", RECOVERY_UNSUPPORTED))

    if status not in RECOVERABILITY_STATUSES:
        status = RECOVERY_UNSUPPORTED

    samples = payload.get("samples")

    if not isinstance(samples, list):
        samples = []

    safe_samples: list[dict[str, Any]] = []

    for item in samples[:MAX_SAFE_SAMPLES]:
        if not isinstance(item, Mapping):
            continue

        safe_samples.append(
            {
                "text_sha256": str(item.get("text_sha256", "")),
                "masked_preview": str(
                    item.get("masked_preview", "")
                ),
                "character_count": _non_negative_int(
                    item.get("character_count")
                ),
                "confidence": str(
                    item.get("confidence", "medium")
                ),
                "reason": str(item.get("reason", "")),
            }
        )

    return {
        "schema": "pdf_recoverability_page_v1",
        "page_number": _non_negative_int(
            payload.get("page_number")
        ),
        "status": status,
        "fragment_count": _non_negative_int(
            payload.get("fragment_count")
        ),
        "character_count": _non_negative_int(
            payload.get("character_count")
        ),
        "sample_count": len(safe_samples),
        "samples": safe_samples,
        "reason": str(payload.get("reason", "")),
        "notice": RECOVERABILITY_NOTICE,
    }


def document_recoverability_summary(
    pages: Sequence[PageAnalysisResult],
) -> dict[str, Any] | None:
    page_items: list[dict[str, Any]] = []

    for page in pages:
        recoverability = sanitized_page_recoverability(
            page.metadata.get("pdf_recoverability")
        )

        if recoverability is None:
            continue

        page_items.append(
            {
                "page_number": page.page_number,
                "status": recoverability["status"],
                "fragment_count": recoverability["fragment_count"],
                "character_count": recoverability["character_count"],
            }
        )

    if not page_items:
        return None

    confirmed_pages = [
        item["page_number"]
        for item in page_items
        if item["status"] == RECOVERY_CONFIRMED
    ]
    possible_pages = [
        item["page_number"]
        for item in page_items
        if item["status"] == RECOVERY_POSSIBLE
    ]

    if confirmed_pages:
        status = RECOVERY_CONFIRMED
    elif possible_pages:
        status = RECOVERY_POSSIBLE
    elif any(
        item["status"] == RECOVERY_NOT_ATTEMPTED
        for item in page_items
    ):
        status = RECOVERY_NOT_ATTEMPTED
    elif any(
        item["status"] == RECOVERY_UNSUPPORTED
        for item in page_items
    ):
        status = RECOVERY_UNSUPPORTED
    else:
        status = RECOVERY_NO_CONTENT

    return {
        "schema": "pdf_recoverability_document_v1",
        "status": status,
        "page_count": len(page_items),
        "recoverable_page_count": len(confirmed_pages),
        "possible_page_count": len(possible_pages),
        "recoverable_pages": confirmed_pages,
        "possible_pages": possible_pages,
        "fragment_count": sum(
            item["fragment_count"]
            for item in page_items
            if item["status"]
            in {RECOVERY_CONFIRMED, RECOVERY_POSSIBLE}
        ),
        "character_count": sum(
            item["character_count"]
            for item in page_items
            if item["status"]
            in {RECOVERY_CONFIRMED, RECOVERY_POSSIBLE}
        ),
        "pages": sorted(
            page_items,
            key=lambda item: item["page_number"],
        ),
        "notice": RECOVERABILITY_NOTICE,
    }


def write_recovered_pdf_text(
    source_path: Path,
    target_path: Path | None = None,
) -> Path:
    from forensic_suite.engines.pdf_structure import (
        analyze_pdf_structure,
    )

    source = source_path.expanduser().resolve()

    if target_path is None:
        suffix = hashlib.sha256(
            str(source).encode("utf-8")
        ).hexdigest()[:12]
        target = (
            REPORT_DIR
            / "recovered_text"
            / f"{safe_name(source.stem)}-{suffix}.txt"
        )
    else:
        target = target_path.expanduser().resolve()

    result = analyze_pdf_structure(
        source,
        include_recovered_text=True,
    )
    lines = [
        "Forensic Suite PDF recoverability export",
        RECOVERABILITY_NOTICE,
        (
            "This file is produced only by explicit opt-in "
            "export and may contain recovered PDF text."
        ),
        "",
    ]

    for page in result.get("pages", []):
        if not isinstance(page, Mapping):
            continue

        recoverability = page.get("pdf_recoverability")

        if not isinstance(recoverability, Mapping):
            continue

        samples = recoverability.get("samples")

        if not isinstance(samples, list):
            continue

        page_lines = []

        for sample in samples:
            if not isinstance(sample, Mapping):
                continue

            raw_text = sample.get("raw_text")

            if raw_text:
                page_lines.append(str(raw_text))

        if page_lines:
            lines.append(
                f"Page {page.get('page_number')}:"
            )
            lines.extend(page_lines)
            lines.append("")

    ensure_dir(target.parent)
    temporary = target.with_suffix(target.suffix + ".tmp")

    try:
        temporary.write_text(
            "\n".join(lines).rstrip() + "\n",
            encoding="utf-8",
        )
        temporary.replace(target)
    finally:
        temporary.unlink(missing_ok=True)

    return target


def recoverability_json_is_privacy_safe(payload: Mapping[str, Any]) -> bool:
    serialized = json.dumps(
        payload,
        ensure_ascii=False,
        sort_keys=True,
    )
    return "raw_text" not in serialized
