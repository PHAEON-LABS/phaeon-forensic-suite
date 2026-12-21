from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any, Mapping, Sequence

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
RECOVERABILITY_EXPORT_CAUTION = (
    "Recovered text is only shown where text data is still technically "
    "present in the source PDF. This is not proof that every redaction "
    "is reversible."
)

MAX_SAFE_SAMPLES = 5
MAX_SAFE_TRACES = 10
MAX_SAFE_STRUCTURE_SIGNALS = 16
MAX_ABSOLUTE_TRACE_VALUE = 1_000_000_000.0
MAX_TRACE_FORM_DEPTH = 64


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


def _finite_trace_number(value: Any) -> float | None:
    try:
        number = float(value)
    except (TypeError, ValueError, OverflowError):
        return None

    if (
        not (number == number)
        or number in {float("inf"), float("-inf")}
        or abs(number) > MAX_ABSOLUTE_TRACE_VALUE
    ):
        return None

    return round(number, 3)


def _safe_bbox(value: Any) -> list[float] | None:
    if not isinstance(value, list) or len(value) != 4:
        return None

    box = [
        _finite_trace_number(item)
        for item in value
    ]

    if any(item is None for item in box):
        return None

    return [
        float(item)
        for item in box
    ]


def _safe_trace(
    item: Mapping[str, Any],
    *,
    fallback_page_number: int,
) -> dict[str, Any] | None:
    page_number = _non_negative_int(
        item.get("page_number", fallback_page_number)
    )

    if page_number < 1:
        return None

    trace: dict[str, Any] = {
        "page_number": page_number,
        "fragment_id": _non_negative_int(
            item.get("fragment_id")
        ),
        "overlay_id": _non_negative_int(
            item.get("overlay_id")
        ),
        "reason_code": str(
            item.get(
                "reason_code",
                "text_operator_under_later_overlay",
            )
        ),
        "confidence": str(item.get("confidence", "medium")),
    }

    text_bbox = _safe_bbox(item.get("text_bbox"))
    overlay_bbox = _safe_bbox(item.get("overlay_bbox"))
    page_width = _finite_trace_number(
        item.get("page_width")
    )
    page_height = _finite_trace_number(
        item.get("page_height")
    )
    overlap_ratio = _finite_trace_number(
        item.get("overlap_ratio")
    )
    overlap_area = _finite_trace_number(
        item.get("overlap_area")
    )
    evidence_numbers = {
        key: _finite_trace_number(item.get(key))
        for key in (
            "text_coverage_ratio",
            "overlay_coverage_ratio",
            "estimated_covered_character_count",
            "geometry_tolerance_used",
        )
    }

    if text_bbox is not None:
        trace["text_bbox"] = text_bbox

    if overlay_bbox is not None:
        trace["overlay_bbox"] = overlay_bbox

    if page_width is not None and page_width > 0:
        trace["page_width"] = page_width

    if page_height is not None and page_height > 0:
        trace["page_height"] = page_height

    if overlap_ratio is not None:
        trace["overlap_ratio"] = overlap_ratio

    if overlap_area is not None:
        trace["overlap_area"] = overlap_area

    for key, number in evidence_numbers.items():
        if number is not None:
            trace[key] = number

    for key in ("text_form_depth", "overlay_form_depth"):
        depth = _non_negative_int(item.get(key))

        if depth:
            trace[key] = min(depth, MAX_TRACE_FORM_DEPTH)

    partial_reason = str(
        item.get("partial_overlap_reason_code", "")
    )[:80]
    if partial_reason:
        trace["partial_overlap_reason_code"] = partial_reason

    return trace


def _safe_structure_context(
    value: Mapping[str, Any] | None,
) -> dict[str, Any]:
    if not isinstance(value, Mapping):
        return {
            "signals": [],
            "signal_count": 0,
        }

    raw_signals = value.get("signals")

    if not isinstance(raw_signals, list):
        raw_signals = []

    signals = []

    for item in raw_signals[:MAX_SAFE_STRUCTURE_SIGNALS]:
        if not isinstance(item, Mapping):
            continue

        signal_id = str(item.get("id", "")).strip()

        if not signal_id:
            continue

        signals.append(
            {
                "id": signal_id,
                "count": _non_negative_int(
                    item.get("count")
                ),
                "status": str(
                    item.get("status", "review")
                ),
                "reason_code": str(
                    item.get("reason_code", signal_id)
                ),
            }
        )

    signals.sort(
        key=lambda item: item["id"]
    )

    return {
        "signals": signals,
        "signal_count": len(signals),
    }


def page_recoverability_payload(
    *,
    page_number: int,
    analysis_skipped: bool,
    text_fragment_count: int,
    confirmed_fragments: Sequence[Mapping[str, Any]] = (),
    possible_fragments: Sequence[Mapping[str, Any]] = (),
    traces: Sequence[Mapping[str, Any]] = (),
    structure_context: Mapping[str, Any] | None = None,
    include_raw_text: bool = False,
    traversal_incomplete_reasons: Sequence[str] = (),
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
    elif traversal_incomplete_reasons:
        # A partial traversal must not be presented as a negative result.
        status = RECOVERY_UNSUPPORTED
        reason = (
            "Form-XObject-Traversierung wurde begrenzt oder "
            "abgebrochen; ohne Befund kann keine Aussage "
            "getroffen werden."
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
    safe_traces = []

    for item in traces[:MAX_SAFE_TRACES]:
        trace = _safe_trace(
            item,
            fallback_page_number=max(0, int(page_number)),
        )

        if trace is not None:
            safe_traces.append(trace)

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
        "trace_count": len(safe_traces),
        "traces": safe_traces,
        "structure_context": _safe_structure_context(
            structure_context
        ),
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

    raw_traces = payload.get("traces")

    if not isinstance(raw_traces, list):
        raw_traces = []

    safe_traces: list[dict[str, Any]] = []

    for item in raw_traces[:MAX_SAFE_TRACES]:
        if not isinstance(item, Mapping):
            continue

        trace = _safe_trace(
            item,
            fallback_page_number=_non_negative_int(
                payload.get("page_number")
            ),
        )

        if trace is not None:
            safe_traces.append(trace)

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
        "trace_count": len(safe_traces),
        "traces": safe_traces,
        "structure_context": _safe_structure_context(
            (
                payload.get("structure_context")
                if isinstance(
                    payload.get("structure_context"),
                    Mapping,
                )
                else None
            )
        ),
        "reason": str(payload.get("reason", "")),
        "notice": RECOVERABILITY_NOTICE,
    }


def document_recoverability_summary(
    pages: Sequence[PageAnalysisResult],
) -> dict[str, Any] | None:
    page_items: list[dict[str, Any]] = []
    document_traces: list[dict[str, Any]] = []
    signal_counts: dict[str, int] = {}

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
                "trace_count": recoverability["trace_count"],
            }
        )

        document_traces.extend(recoverability["traces"])
        context = recoverability.get("structure_context")

        if isinstance(context, Mapping):
            signals = context.get("signals")

            if isinstance(signals, list):
                for signal in signals:
                    if not isinstance(signal, Mapping):
                        continue

                    signal_id = str(signal.get("id", ""))

                    if not signal_id:
                        continue

                    signal_counts[signal_id] = (
                        signal_counts.get(signal_id, 0)
                        + _non_negative_int(signal.get("count"))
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
        "trace_count": sum(
            item["trace_count"]
            for item in page_items
            if item["status"]
            in {RECOVERY_CONFIRMED, RECOVERY_POSSIBLE}
        ),
        "pages": sorted(
            page_items,
            key=lambda item: item["page_number"],
        ),
        "traces": [
            trace
            for trace in sorted(
                document_traces,
                key=lambda item: (
                    item.get("page_number", 0),
                    item.get("fragment_id", 0),
                    item.get("overlay_id", 0),
                ),
            )[:MAX_SAFE_TRACES]
        ],
        "structure_context": {
            "signal_count": len(
                [
                    value
                    for value in signal_counts.values()
                    if value > 0
                ]
            ),
            "signals": [
                {
                    "id": key,
                    "count": value,
                    "status": "review",
                    "reason_code": key,
                }
                for key, value in sorted(
                    signal_counts.items()
                )
                if value > 0
            ][:MAX_SAFE_STRUCTURE_SIGNALS],
        },
        "notice": RECOVERABILITY_NOTICE,
    }


def _raw_recovered_lines_for_source(source_path: Path) -> list[str]:
    from forensic_suite.engines.pdf_structure import (
        analyze_pdf_structure,
    )

    source = source_path.expanduser().resolve()
    result = analyze_pdf_structure(
        source,
        include_recovered_text=True,
    )
    summary = result.get("summary")

    if not isinstance(summary, Mapping):
        summary = {}

    lines = [
        f"Document: {safe_name(source.name)}",
        f"Document SHA-256: {result.get('source_sha256', '')}",
        f"Pages: {_non_negative_int(result.get('page_count'))}",
        "",
        (
            "Summary: "
            f"recoverable_text_fragments="
            f"{_non_negative_int(summary.get('recoverable_text_fragments'))}, "
            f"possible_recoverable_text_fragments="
            f"{_non_negative_int(summary.get('possible_recoverable_text_fragments'))}"
        ),
        "",
    ]

    for page in result.get("pages", []):
        if not isinstance(page, Mapping):
            continue

        recoverability = page.get("pdf_recoverability")

        if not isinstance(recoverability, Mapping):
            continue

        page_number = _non_negative_int(
            page.get("page_number")
        )
        lines.extend(
            [
                f"Page {page_number}:",
                (
                    "  status: "
                    f"{recoverability.get('status', RECOVERY_UNSUPPORTED)}"
                ),
                (
                    "  fragments: "
                    f"{_non_negative_int(recoverability.get('fragment_count'))}"
                ),
                (
                    "  characters: "
                    f"{_non_negative_int(recoverability.get('character_count'))}"
                ),
                f"  reason: {recoverability.get('reason', '')}",
                f"  trace_count: {_non_negative_int(recoverability.get('trace_count'))}",
            ]
        )

        traces = recoverability.get("traces")

        if isinstance(traces, list):
            for index, trace in enumerate(
                traces[:MAX_SAFE_TRACES],
                start=1,
            ):
                if not isinstance(trace, Mapping):
                    continue

                lines.extend(
                    [
                        f"  trace_{index}_fragment_id: {trace.get('fragment_id', 0)}",
                        f"  trace_{index}_overlay_id: {trace.get('overlay_id', 0)}",
                        f"  trace_{index}_reason_code: {trace.get('reason_code', '')}",
                        f"  trace_{index}_confidence: {trace.get('confidence', '')}",
                        f"  trace_{index}_text_bbox: {trace.get('text_bbox', [])}",
                        f"  trace_{index}_overlay_bbox: {trace.get('overlay_bbox', [])}",
                        f"  trace_{index}_overlap_ratio: {trace.get('overlap_ratio', '')}",
                    ]
                )

        samples = recoverability.get("samples")

        if not isinstance(samples, list):
            lines.append("")
            continue

        raw_lines = []

        for index, sample in enumerate(samples, start=1):
            if not isinstance(sample, Mapping):
                continue

            raw_text = sample.get("raw_text")

            if raw_text:
                raw_lines.append(
                    f"  recovered_text_{index}: {str(raw_text)}"
                )

        if raw_lines:
            lines.extend(raw_lines)
        else:
            lines.append("  recovered_text: none")

        lines.append("")

    return lines


def write_recovered_pdf_texts(
    source_paths: Sequence[Path],
    target_path: Path,
) -> Path:
    target = target_path.expanduser().resolve()
    sources = sorted(
        {
            path.expanduser().resolve()
            for path in source_paths
        },
        key=lambda item: str(item),
    )
    lines = [
        "Forensic Suite PDF recoverability export",
        RECOVERABILITY_EXPORT_CAUTION,
        RECOVERABILITY_NOTICE,
        (
            "This file is produced only by explicit opt-in "
            "export and may contain recovered PDF text."
        ),
        "",
        f"Document count: {len(sources)}",
        "",
    ]

    for index, source in enumerate(sources, start=1):
        if index > 1:
            lines.append("")

        lines.extend(
            _raw_recovered_lines_for_source(source)
        )

    if not sources:
        lines.append("No PDF documents were available for export.")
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


def write_recovered_pdf_text(
    source_path: Path,
    target_path: Path,
) -> Path:
    return write_recovered_pdf_texts(
        [source_path],
        target_path,
    )


def recoverability_json_is_privacy_safe(payload: Mapping[str, Any]) -> bool:
    serialized = json.dumps(
        payload,
        ensure_ascii=False,
        sort_keys=True,
    )
    return all(
        marker not in serialized
        for marker in (
            "raw_text",
            "raw_pixels",
            "ela_image",
            "enhanced_image",
        )
    )
