from __future__ import annotations

from typing import Any, Mapping


DOCUMENT_HISTORY_SCHEMA = "pdf_document_history_v1"
HISTORY_SIGNALS_DETECTED = "document_history_signals_detected"
NO_HISTORY_SIGNALS_DETECTED = "no_document_history_signals_detected"
HISTORY_ANALYSIS_NOT_ATTEMPTED = "document_history_analysis_not_attempted"
MAX_HISTORY_SIGNALS = 32

DOCUMENT_HISTORY_SIGNAL_KEYS = (
    "incremental_revision_count",
    "multiple_eof_marker_count",
    "previous_xref_pointer_count",
    "object_stream_count",
    "unused_object_count",
    "embedded_file_count",
    "file_attachment_count",
    "embedded_document_attachment_count",
    "external_file_reference_count",
    "document_action_count",
    "document_javascript_action_count",
    "page_action_count",
    "page_javascript_action_count",
    "metadata_revision_marker_count",
    "timestamp_inconsistency_count",
)

DOCUMENT_HISTORY_REASON_CODES = {
    "incremental_revision_count": "incremental_pdf_revision",
    "multiple_eof_marker_count": "multiple_eof_markers",
    "previous_xref_pointer_count": "previous_xref_pointer",
    "object_stream_count": "object_stream_present",
    "unused_object_count": "unused_object_inventory_unsupported",
    "embedded_file_count": "embedded_file_reference",
    "file_attachment_count": "file_attachment_annotation",
    "embedded_document_attachment_count": "embedded_document_attachment",
    "external_file_reference_count": "external_file_reference",
    "document_action_count": "document_level_action",
    "document_javascript_action_count": "document_level_javascript_action",
    "page_action_count": "page_level_action",
    "page_javascript_action_count": "page_level_javascript_action",
    "metadata_revision_marker_count": "metadata_revision_marker",
    "timestamp_inconsistency_count": "metadata_timestamp_inconsistency",
}

DOCUMENT_HISTORY_NOTICE = (
    "Document history signals are safe counts for forensic review. "
    "Embedded files, JavaScript bodies, metadata values, and raw PDF "
    "streams are not exposed by default."
)


def _non_negative_int(value: Any) -> int:
    try:
        number = int(value)
    except (TypeError, ValueError, OverflowError):
        return 0

    return max(0, number)


def _signal_status(key: str, count: int) -> str:
    if count > 0:
        return "review"

    if key == "unused_object_count":
        return "unsupported"

    return "not_detected"


def document_history_payload(
    counts: Mapping[str, Any] | None,
    *,
    analysis_attempted: bool = True,
) -> dict[str, Any]:
    sanitized_counts = {
        key: _non_negative_int(
            (counts or {}).get(key)
            if isinstance(counts, Mapping)
            else 0
        )
        for key in DOCUMENT_HISTORY_SIGNAL_KEYS
    }
    signals = []

    for key in DOCUMENT_HISTORY_SIGNAL_KEYS:
        count = sanitized_counts[key]

        if count <= 0 and key != "unused_object_count":
            continue

        signals.append(
            {
                "id": key.removesuffix("_count"),
                "count": count,
                "status": _signal_status(key, count),
                "reason_code": DOCUMENT_HISTORY_REASON_CODES[key],
            }
        )

    detected_count = sum(
        signal["count"]
        for signal in signals
        if signal["status"] == "review"
    )

    if not analysis_attempted:
        status = HISTORY_ANALYSIS_NOT_ATTEMPTED
    elif detected_count:
        status = HISTORY_SIGNALS_DETECTED
    else:
        status = NO_HISTORY_SIGNALS_DETECTED

    return {
        "schema": DOCUMENT_HISTORY_SCHEMA,
        "status": status,
        "signal_count": len(
            [
                signal
                for signal in signals
                if signal["status"] == "review"
            ]
        ),
        "signals": sorted(
            signals[:MAX_HISTORY_SIGNALS],
            key=lambda signal: signal["id"],
        ),
        **sanitized_counts,
        "notice": DOCUMENT_HISTORY_NOTICE,
    }


def sanitized_document_history(
    history: Mapping[str, Any] | None,
) -> dict[str, Any] | None:
    if not isinstance(history, Mapping):
        return None

    payload = document_history_payload(
        {
            key: history.get(key)
            for key in DOCUMENT_HISTORY_SIGNAL_KEYS
        },
        analysis_attempted=(
            str(history.get("status", ""))
            != HISTORY_ANALYSIS_NOT_ATTEMPTED
        ),
    )

    status = str(history.get("status", payload["status"]))

    if status not in {
        HISTORY_SIGNALS_DETECTED,
        NO_HISTORY_SIGNALS_DETECTED,
        HISTORY_ANALYSIS_NOT_ATTEMPTED,
    }:
        status = payload["status"]

    payload["status"] = status
    payload["notice"] = DOCUMENT_HISTORY_NOTICE
    return payload
