from __future__ import annotations

import math
from pathlib import Path
from typing import Any, Iterable, Mapping, Sequence

from forensic_suite.core.document_results import (
    CrossPageFinding,
    DocumentAnalysisResult,
    PageAnalysisResult,
)


MAX_PRESENTATION_PAGE_REFERENCES = 200
MAX_PRESENTATION_GEOMETRY_VALUE = 1_000_000_000.0

PDF_SUMMARY_PAGE_LIST_FIELDS = (
    "selected_pages",
    "pages_with_inventory",
    "missing_inventory_pages",
    "overlay_candidate_pages",
    "text_overlay_candidate_pages",
    "annotation_pages",
    "transparency_state_pages",
    "form_xobject_pages",
    "skipped_or_unavailable_pages",
    "coverage_incomplete_pages",
)

PDF_SUMMARY_COUNT_FIELDS = (
    "expected_page_count",
    "selected_page_count",
    "pages_with_inventory_count",
    "missing_inventory_page_count",
    "overlay_candidate_page_count",
    "text_overlay_candidate_page_count",
    "annotation_page_count",
    "transparency_state_page_count",
    "form_xobject_page_count",
    "skipped_or_unavailable_page_count",
    "coverage_incomplete_page_count",
    "page_reference_limit",
)

PDF_PAGE_COUNT_FIELDS = (
    "decoded_content_bytes",
    "text_fragment_count",
    "text_character_count",
    "filled_rectangle_count",
    "overlay_candidate_count",
    "text_overlay_overlap_count",
    "annotation_count",
    "image_xobject_count",
    "form_xobject_count",
    "transparency_state_count",
    "warning_count",
)

PDF_CANDIDATE_NOTICE = (
    "PDF-Strukturkandidaten sind technische Hinweise; "
    "sie bestaetigen keine Wiederherstellung und keinen "
    "Datenabfluss."
)

PDF_RISK_FIELDS = (
    "page_count",
    "page_review_count",
    "page_suspicious_count",
    "page_unsafe_count",
    "text_overlay_pages",
    "overlay_candidate_pages",
    "transparency_pages",
    "annotation_pages",
    "form_xobject_pages",
    "coverage_incomplete_pages",
    "text_overlay_overlaps",
    "overlay_candidates",
    "transparency_states",
    "annotations",
    "form_xobjects",
    "warning_count",
    "analysis_skipped",
    "recoverable_text_fragments",
    "recoverable_text_pages",
    "possible_recoverable_text_pages",
)

PDF_RECOVERABILITY_STATUSES = {
    "no_recoverable_content_detected",
    "possible_recoverable_text",
    "recoverable_text_confirmed",
    "recovery_not_attempted",
    "recovery_unsupported",
}

MAX_RECOVERABILITY_TRACES = 10


def _safe_document_name(value: str) -> str:
    name = Path(str(value or "")).name.strip()
    return name or "unbekanntes-dokument"


def _positive_pages(
    values: Iterable[Any],
    *,
    limit: int = MAX_PRESENTATION_PAGE_REFERENCES,
) -> tuple[list[int], int, bool]:
    pages = set()

    for value in values:
        try:
            page_number = int(value)
        except (TypeError, ValueError, OverflowError):
            continue

        if page_number >= 1:
            pages.add(page_number)

    ordered = sorted(pages)
    return ordered[:limit], len(ordered), len(ordered) > limit


def _summary_pages(
    summary: Mapping[str, Any],
    key: str,
) -> list[int]:
    values = summary.get(key)

    if not isinstance(values, list):
        return []

    pages, _count, _truncated = _positive_pages(values)
    return pages


def _non_negative_int(value: Any) -> int:
    try:
        number = int(value)
    except (TypeError, ValueError, OverflowError):
        return 0

    return max(0, number)


def _finding_presentation(
    finding: CrossPageFinding,
) -> dict[str, Any]:
    pages, page_count, pages_truncated = _positive_pages(
        finding.pages
    )
    metadata = finding.metadata

    if isinstance(metadata, Mapping):
        page_count = _non_negative_int(
            metadata.get(
                "affected_page_count",
                metadata.get(
                    "page_count",
                    metadata.get(
                        "missing_or_unavailable_page_count",
                        page_count,
                    ),
                ),
            )
        )
        pages_truncated = bool(
            metadata.get(
                "page_references_truncated",
                pages_truncated,
            )
        )

    return {
        "code": str(finding.code),
        "title": str(finding.title),
        "description": str(finding.message),
        "pages": pages,
        "page_count": page_count,
        "pages_truncated": pages_truncated,
        "severity": finding.severity.value,
        "evidence": finding.evidence.value,
    }


def _pdf_structure_summary(
    document: DocumentAnalysisResult,
) -> dict[str, Any] | None:
    metadata = document.metadata
    source_kind = str(metadata.get("source_kind", ""))

    if source_kind != "pdf":
        return None

    raw_summary = metadata.get(
        "pdf_structure_document_summary"
    )

    if not isinstance(raw_summary, Mapping):
        return None

    summary: dict[str, Any] = {
        "schema": "pdf_structure_document_summary_v1",
        "coverage_complete": bool(
            raw_summary.get("coverage_complete")
        ),
        "page_references_truncated": bool(
            raw_summary.get("page_references_truncated")
        ),
    }

    for key in PDF_SUMMARY_COUNT_FIELDS:
        summary[key] = _non_negative_int(
            raw_summary.get(key)
        )

    for key in PDF_SUMMARY_PAGE_LIST_FIELDS:
        summary[key] = _summary_pages(
            raw_summary,
            key,
        )

    return summary


def _page_pdf_structure(
    page: PageAnalysisResult,
) -> dict[str, Any] | None:
    raw_structure = page.metadata.get("pdf_structure")

    if not isinstance(raw_structure, Mapping):
        return None

    page_number = _non_negative_int(
        raw_structure.get("page_number")
    )

    if page_number != page.page_number:
        return None

    structure: dict[str, Any] = {
        "schema": "pdf_structure_page_v1",
        "page_number": page_number,
        "analysis_skipped": bool(
            raw_structure.get("analysis_skipped")
        ),
    }

    for key in PDF_PAGE_COUNT_FIELDS:
        structure[key] = _non_negative_int(
            raw_structure.get(key)
        )

    return structure


def _pdf_recoverability_presentation(
    recoverability: Any,
) -> dict[str, Any] | None:
    if not isinstance(recoverability, Mapping):
        return None

    status = str(
        recoverability.get(
            "status",
            "recovery_unsupported",
        )
    )

    if status not in PDF_RECOVERABILITY_STATUSES:
        status = "recovery_unsupported"

    samples = recoverability.get("samples")

    if not isinstance(samples, list):
        samples = []

    safe_samples = []

    for sample in samples[:5]:
        if not isinstance(sample, Mapping):
            continue

        safe_samples.append(
            {
                "text_sha256": str(
                    sample.get("text_sha256", "")
                ),
                "masked_preview": str(
                    sample.get("masked_preview", "")
                ),
                "character_count": _non_negative_int(
                    sample.get("character_count")
                ),
                "confidence": str(
                    sample.get("confidence", "medium")
                ),
                "reason": str(sample.get("reason", "")),
            }
        )

    pages = recoverability.get("pages")
    presented_pages = []

    if isinstance(pages, list):
        for page in pages:
            if not isinstance(page, Mapping):
                continue

            page_status = str(page.get("status", ""))

            if page_status not in PDF_RECOVERABILITY_STATUSES:
                page_status = "recovery_unsupported"

            presented_pages.append(
                {
                    "page_number": _non_negative_int(
                        page.get("page_number")
                    ),
                    "status": page_status,
                    "fragment_count": _non_negative_int(
                        page.get("fragment_count")
                    ),
                    "character_count": _non_negative_int(
                        page.get("character_count")
                    ),
                    "trace_count": _non_negative_int(
                        page.get("trace_count")
                    ),
                }
            )

    traces = recoverability.get("traces")
    presented_traces = []

    if isinstance(traces, list):
        for trace in traces[:MAX_RECOVERABILITY_TRACES]:
            if not isinstance(trace, Mapping):
                continue

            presented: dict[str, Any] = {
                "page_number": _non_negative_int(
                    trace.get("page_number")
                ),
                "fragment_id": _non_negative_int(
                    trace.get("fragment_id")
                ),
                "overlay_id": _non_negative_int(
                    trace.get("overlay_id")
                ),
                "reason_code": str(
                    trace.get("reason_code", "")
                ),
                "confidence": str(
                    trace.get("confidence", "medium")
                ),
            }

            for key in (
                "overlap_ratio",
                "overlap_area",
            ):
                try:
                    number = float(trace.get(key, 0.0))
                except (TypeError, ValueError, OverflowError):
                    presented[key] = 0.0
                    continue

                if (
                    not math.isfinite(number)
                    or abs(number) > MAX_PRESENTATION_GEOMETRY_VALUE
                ):
                    presented[key] = 0.0
                    continue

                presented[key] = round(number, 3)

            for key in ("text_bbox", "overlay_bbox"):
                box = trace.get(key)

                if not isinstance(box, list) or len(box) != 4:
                    continue

                sanitized_box = []

                for value in box:
                    try:
                        number = float(value)
                    except (
                        TypeError,
                        ValueError,
                        OverflowError,
                    ):
                        sanitized_box = []
                        break

                    if (
                        not math.isfinite(number)
                        or abs(number)
                        > MAX_PRESENTATION_GEOMETRY_VALUE
                    ):
                        sanitized_box = []
                        break

                    sanitized_box.append(round(number, 3))

                if len(sanitized_box) == 4:
                    presented[key] = sanitized_box

            if presented["page_number"] >= 1:
                presented_traces.append(presented)

    return {
        "schema": str(
            recoverability.get(
                "schema",
                "pdf_recoverability_page_v1",
            )
        ),
        "status": status,
        "page_number": _non_negative_int(
            recoverability.get("page_number")
        ),
        "page_count": _non_negative_int(
            recoverability.get("page_count")
        ),
        "recoverable_page_count": _non_negative_int(
            recoverability.get("recoverable_page_count")
        ),
        "possible_page_count": _non_negative_int(
            recoverability.get("possible_page_count")
        ),
        "recoverable_pages": _summary_pages(
            recoverability,
            "recoverable_pages",
        ),
        "possible_pages": _summary_pages(
            recoverability,
            "possible_pages",
        ),
        "fragment_count": _non_negative_int(
            recoverability.get("fragment_count")
        ),
        "character_count": _non_negative_int(
            recoverability.get("character_count")
        ),
        "sample_count": len(safe_samples),
        "samples": safe_samples,
        "trace_count": _non_negative_int(
            recoverability.get("trace_count")
        ),
        "traces": sorted(
            presented_traces,
            key=lambda trace: (
                trace["page_number"],
                trace["fragment_id"],
                trace["overlay_id"],
            ),
        ),
        "reason": str(recoverability.get("reason", "")),
        "notice": str(recoverability.get("notice", "")),
        "pages": sorted(
            [
                page
                for page in presented_pages
                if page["page_number"] >= 1
            ],
            key=lambda page: page["page_number"],
        ),
    }


def _pdf_risk_presentation(
    risk: Any,
) -> dict[str, Any] | None:
    if not isinstance(risk, Mapping):
        return None

    signals = risk.get("signals")

    if not isinstance(signals, Mapping):
        signals = {}

    reasons = risk.get("reasons")

    if not isinstance(reasons, list):
        reasons = []

    pages = risk.get("pages")
    presented_pages = []

    if isinstance(pages, list):
        for page in pages:
            if not isinstance(page, Mapping):
                continue

            presented_pages.append(
                {
                    "page_number": _non_negative_int(
                        page.get("page_number")
                    ),
                    "score": _non_negative_int(
                        page.get("score")
                    ),
                    "level": str(
                        page.get("level", "safe")
                    ),
                }
            )

    return {
        "schema": "pdf_structure_risk_v1",
        "score": _non_negative_int(
            risk.get("score")
        ),
        "level": str(
            risk.get("level", "safe")
        ),
        "level_label_de": str(
            risk.get("level_label_de", "")
        ),
        "reasons": [
            str(reason)
            for reason in reasons[:10]
        ],
        "signals": {
            key: _non_negative_int(signals.get(key))
            for key in PDF_RISK_FIELDS
            if key in signals
        },
        "certainty_notice": str(
            risk.get("certainty_notice", "")
        ),
        "pages": sorted(
            [
                page
                for page in presented_pages
                if page["page_number"] >= 1
            ],
            key=lambda page: page["page_number"],
        ),
    }


def _page_presentation(
    page: PageAnalysisResult,
) -> dict[str, Any]:
    return {
        "page_number": page.page_number,
        "verdict": page.verdict.value,
        "verdict_label_de": page.verdict.label_de,
        "status": str(
            page.metadata.get("status", "unknown")
        ),
        "source_kind": page.source_kind,
        "finding_codes": sorted(
            {
                str(finding.code)
                for finding in page.findings
            }
        ),
        "warning_count": len(page.warnings),
        "error_count": len(page.errors),
        "pdf_structure": _page_pdf_structure(page),
        "pdf_recoverability": _pdf_recoverability_presentation(
            page.metadata.get("pdf_recoverability")
        ),
        "pdf_structure_risk": _pdf_risk_presentation(
            page.metadata.get("pdf_structure_risk")
        ),
    }


def document_presentation(
    document: DocumentAnalysisResult,
) -> dict[str, Any]:
    pdf_summary = _pdf_structure_summary(document)
    pages = sorted(
        document.pages,
        key=lambda page: page.page_number,
    )
    error_pages = [
        page.page_number
        for page in pages
        if page.errors
    ]

    return {
        "document_name": _safe_document_name(
            document.source_name
        ),
        "verdict": document.verdict.value,
        "verdict_label_de": document.verdict.label_de,
        "expected_page_count": document.total_pages,
        "selected_page_count": document.analyzed_pages,
        "present_pages": [
            page.page_number
            for page in pages
        ],
        "missing_pages": list(document.missing_pages),
        "error_pages": error_pages,
        "pdf_structure": pdf_summary,
        "pdf_recoverability": _pdf_recoverability_presentation(
            document.metadata.get("pdf_recoverability")
        ),
        "pdf_structure_risk": _pdf_risk_presentation(
            document.metadata.get("pdf_structure_risk")
        ),
        "pdf_candidate_notice": (
            PDF_CANDIDATE_NOTICE
            if pdf_summary is not None
            else None
        ),
        "cross_page_findings": [
            _finding_presentation(finding)
            for finding in document.cross_page_findings
        ],
        "pages": [
            _page_presentation(page)
            for page in pages
        ],
    }


def documents_presentation(
    documents: Sequence[DocumentAnalysisResult],
) -> list[dict[str, Any]]:
    return [
        document_presentation(document)
        for document in sorted(
            documents,
            key=lambda item: item.source_name,
        )
    ]


def format_document_presentation(
    presentation: Mapping[str, Any],
) -> str:
    lines = [
        (
            f"Dokument: {presentation['document_name']} "
            f"({presentation['verdict_label_de']})"
        ),
        (
            "Seiten: "
            f"{presentation['selected_page_count']} ausgewaehlt, "
            f"{presentation['expected_page_count']} erwartet"
        ),
    ]

    missing_pages = presentation.get("missing_pages") or []
    error_pages = presentation.get("error_pages") or []

    if missing_pages:
        lines.append(
            "Fehlende Seiten: "
            + ", ".join(str(value) for value in missing_pages)
        )

    if error_pages:
        lines.append(
            "Seiten mit Fehlerstatus: "
            + ", ".join(str(value) for value in error_pages)
        )

    pdf_summary = presentation.get("pdf_structure")

    if isinstance(pdf_summary, Mapping):
        coverage = (
            "vollstaendig"
            if pdf_summary.get("coverage_complete")
            else "unvollstaendig"
        )
        lines.append(
            f"PDF-Strukturabdeckung: {coverage}"
        )
        lines.append(
            "PDF-Seiten mit Kandidaten: "
            f"Overlay {pdf_summary.get('overlay_candidate_pages', [])}, "
            "Text/Overlay "
            f"{pdf_summary.get('text_overlay_candidate_pages', [])}, "
            f"Annotationen {pdf_summary.get('annotation_pages', [])}, "
            "Transparenz "
            f"{pdf_summary.get('transparency_state_pages', [])}, "
            f"Form-XObjects {pdf_summary.get('form_xobject_pages', [])}"
        )

        if pdf_summary.get("page_references_truncated"):
            lines.append(
                "Seitenreferenzen wurden fuer die Anzeige gekuerzt."
            )

        notice = presentation.get("pdf_candidate_notice")

        if notice:
            lines.append(str(notice))

    pdf_risk = presentation.get("pdf_structure_risk")

    if isinstance(pdf_risk, Mapping):
        lines.append(
            "PDF-Strukturrisiko: "
            f"{pdf_risk.get('level_label_de')} "
            f"(Score {pdf_risk.get('score')})"
        )

        for reason in pdf_risk.get("reasons", [])[:5]:
            lines.append(
                f"- Risiko-Hinweis: {reason}"
            )

        certainty_notice = pdf_risk.get("certainty_notice")

        if certainty_notice:
            lines.append(str(certainty_notice))

    pdf_recoverability = presentation.get("pdf_recoverability")

    if isinstance(pdf_recoverability, Mapping):
        lines.append(
            "PDF-Recoverability: "
            f"{pdf_recoverability.get('status')} "
            f"auf Seiten "
            f"{pdf_recoverability.get('recoverable_pages', [])}, "
            f"Traces {pdf_recoverability.get('trace_count', 0)}"
        )
        notice = pdf_recoverability.get("notice")

        if notice:
            lines.append(str(notice))

    findings = presentation.get("cross_page_findings") or []

    if findings:
        lines.append("Dokumentweite Befunde:")

        for finding in findings:
            pages = finding.get("pages", [])
            suffix = (
                " (gekuerzt)"
                if finding.get("pages_truncated")
                else ""
            )
            lines.append(
                "- "
                f"{finding.get('code')}: "
                f"{finding.get('title')} "
                f"[Seiten: {pages}{suffix}; "
                f"{finding.get('severity')}/"
                f"{finding.get('evidence')}]"
            )

    lines.append("Seitenuebersicht:")

    for page in presentation.get("pages", []):
        risk = page.get("pdf_structure_risk")
        risk_text = ""

        if isinstance(risk, Mapping):
            risk_text = (
                f", PDF-Risiko {risk.get('level')} "
                f"{risk.get('score')}"
            )

        recoverability = page.get("pdf_recoverability")
        recoverability_text = ""

        if isinstance(recoverability, Mapping):
            recoverability_text = (
                ", PDF-Recoverability "
                f"{recoverability.get('status')} "
                f"{recoverability.get('fragment_count')}, "
                f"Traces {recoverability.get('trace_count', 0)}"
            )

        lines.append(
            "- Seite "
            f"{page.get('page_number')}: "
            f"{page.get('verdict_label_de')} "
            f"(Status {page.get('status')}, "
            f"Befunde {page.get('finding_codes')}, "
            f"Warnungen {page.get('warning_count')}, "
            f"Fehler {page.get('error_count')}"
            f"{risk_text}"
            f"{recoverability_text})"
        )

    return "\n".join(lines)


def format_documents_presentation(
    documents: Sequence[DocumentAnalysisResult],
) -> str:
    presentations = documents_presentation(documents)

    if not presentations:
        return "Keine Dokumentergebnisse vorhanden."

    return "\n\n".join(
        format_document_presentation(presentation)
        for presentation in presentations
    )
