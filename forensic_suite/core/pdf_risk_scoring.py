from __future__ import annotations

from typing import Any, Mapping, Sequence

from forensic_suite.core.document_results import (
    PageAnalysisResult,
)


RISK_LEVELS = (
    "safe",
    "review",
    "suspicious",
    "unsafe",
)

RISK_LABELS_DE = {
    "safe": "Keine PDF-Strukturrisiken",
    "review": "Prüfung erforderlich",
    "suspicious": "Auffällige PDF-Struktursignale",
    "unsafe": "Hohes PDF-Strukturrisiko",
}

CERTAINTY_NOTICE = (
    "PDF-Strukturrisiken sind technische Hinweise, "
    "kein Nachweis einer Manipulation und keine "
    "bestaetigte Wiederherstellung; not proof of manipulation."
)


def _non_negative_int(value: Any) -> int:
    try:
        number = int(value)
    except (TypeError, ValueError, OverflowError):
        return 0

    return max(0, number)


def _risk_level(score: int) -> str:
    if score >= 85:
        return "unsafe"

    if score >= 45:
        return "suspicious"

    if score > 0:
        return "review"

    return "safe"


def _risk_payload(
    *,
    score: int,
    reasons: Sequence[str],
    signals: Mapping[str, int],
) -> dict[str, Any]:
    level = _risk_level(score)

    return {
        "schema": "pdf_structure_risk_v1",
        "score": max(0, int(score)),
        "level": level,
        "level_label_de": RISK_LABELS_DE[level],
        "reasons": list(reasons),
        "signals": dict(sorted(signals.items())),
        "certainty_notice": CERTAINTY_NOTICE,
    }


def score_pdf_page_structure(
    structure: Mapping[str, Any] | None,
) -> dict[str, Any] | None:
    if not isinstance(structure, Mapping):
        return None

    if structure.get("analysis_skipped"):
        return _risk_payload(
            score=10,
            reasons=[
                (
                    "PDF-Strukturinventur dieser Seite ist "
                    "unvollständig und erfordert Prüfung."
                )
            ],
            signals={
                "analysis_skipped": 1,
            },
        )

    overlap_count = _non_negative_int(
        structure.get("text_overlay_overlap_count")
    )
    overlay_count = _non_negative_int(
        structure.get("overlay_candidate_count")
    )
    transparency_count = _non_negative_int(
        structure.get("transparency_state_count")
    )
    annotation_count = _non_negative_int(
        structure.get("annotation_count")
    )
    form_count = _non_negative_int(
        structure.get("form_xobject_count")
    )
    clipping_count = _non_negative_int(
        structure.get("clipping_path_count")
    )
    soft_mask_count = _non_negative_int(
        structure.get("soft_mask_count")
    )
    image_mask_count = _non_negative_int(
        structure.get("image_mask_count")
    )
    nested_form_count = _non_negative_int(
        structure.get("nested_form_xobject_count")
    )
    optional_content_count = (
        _non_negative_int(
            structure.get("optional_content_group_count")
        )
        + _non_negative_int(
            structure.get(
                "optional_content_marked_content_count"
            )
        )
    )
    incremental_update_count = _non_negative_int(
        structure.get("incremental_update_count")
    )
    object_stream_count = _non_negative_int(
        structure.get("object_stream_count")
    )
    xref_anomaly_count = _non_negative_int(
        structure.get("xref_anomaly_count")
    )
    warning_count = _non_negative_int(
        structure.get("warning_count")
    )
    recoverability_status = str(
        structure.get("recoverability_status", "")
    )
    score = 0
    reasons: list[str] = []

    if overlap_count:
        score += min(70, 55 + (overlap_count - 1) * 10)
        reasons.append(
            "Text-/Overlay-Überschneidungen sind ein starkes "
            "strukturelles Signal für eine mögliche visuelle "
            "Schwärzung."
        )

    if overlay_count:
        score += min(25, 15 + (overlay_count - 1) * 5)
        reasons.append(
            "Gefüllte Overlay-Kandidaten wurden gezählt; "
            "dies erfordert Prüfung im Dokumentkontext."
        )

    if transparency_count:
        score += min(30, 25 + (transparency_count - 1) * 5)
        reasons.append(
            "Transparenzzustände sind ein strukturelles Signal "
            "und sollten geprüft werden."
        )

    if annotation_count:
        score += min(30, 25 + (annotation_count - 1) * 5)
        reasons.append(
            "PDF-Annotationen können sichtbare Inhalte "
            "überlagern und erfordern Prüfung."
        )

    if form_count:
        score += min(20, 15 + (form_count - 1) * 5)
        reasons.append(
            "Form-XObjects wurden gezählt; sie sind ein "
            "Prüfsignal für ausgelagerte PDF-Zeicheninhalte."
        )

    if clipping_count:
        score += min(20, 10 + (clipping_count - 1) * 5)
        reasons.append(
            "Clipping-Pfade wurden gezählt; sie sind ein "
            "Prüfsignal für verdeckte oder begrenzte PDF-Inhalte."
        )

    if soft_mask_count:
        score += min(25, 15 + (soft_mask_count - 1) * 5)
        reasons.append(
            "Soft-Masken wurden gezählt; sie sind ein "
            "Prüfsignal für visuelle Maskierung."
        )

    if image_mask_count:
        score += min(20, 10 + (image_mask_count - 1) * 5)
        reasons.append(
            "Image-Masken wurden gezählt; sie sind ein "
            "Prüfsignal für maskierte Bild-/PDF-Inhalte."
        )

    if nested_form_count:
        score += min(20, 10 + (nested_form_count - 1) * 5)
        reasons.append(
            "Verschachtelte Form-XObjects wurden gezählt; "
            "dies erfordert Strukturprüfung."
        )

    if optional_content_count:
        score += min(25, 15 + (optional_content_count - 1) * 5)
        reasons.append(
            "Optionale PDF-Inhaltsgruppen oder Layer wurden "
            "gezählt; dies ist ein Prüfsignal."
        )

    if incremental_update_count:
        score += min(20, 10 + (incremental_update_count - 1) * 5)
        reasons.append(
            "Inkrementelle PDF-Updates wurden erkannt; "
            "Dokumenthistorie sollte geprüft werden."
        )

    if object_stream_count:
        score += min(15, 5 + object_stream_count * 5)
        reasons.append(
            "Objekt-Streams wurden gezählt; dies ist ein "
            "Strukturprüfsignal."
        )

    if xref_anomaly_count:
        score += min(25, 15 + (xref_anomaly_count - 1) * 5)
        reasons.append(
            "Xref- oder Parser-Anomalien wurden gezählt; "
            "die PDF-Struktur erfordert Prüfung."
        )

    if warning_count:
        score += min(10, warning_count * 2)
        reasons.append(
            "Warnungen der Strukturinventur begrenzen die "
            "Aussagekraft."
        )

    recoverable_text_fragments = 0

    if recoverability_status == "recoverable_text_confirmed":
        recoverable_text_fragments = 1
        score += 10
        reasons.append(
            "Recoverable text was detected because text data "
            "remains present behind a later visual overlay."
        )
    elif recoverability_status == "possible_recoverable_text":
        recoverable_text_fragments = 1
        score += 5
        reasons.append(
            "Recoverability-Signal: mögliche Textüberdeckung "
            "erfordert Prüfung."
        )

    signals = {
        "text_overlay_overlaps": overlap_count,
        "overlay_candidates": overlay_count,
        "transparency_states": transparency_count,
        "annotations": annotation_count,
        "form_xobjects": form_count,
        "clipping_paths": clipping_count,
        "soft_masks": soft_mask_count,
        "image_masks": image_mask_count,
        "nested_form_xobjects": nested_form_count,
        "optional_content_groups": optional_content_count,
        "incremental_updates": incremental_update_count,
        "object_streams": object_stream_count,
        "xref_anomalies": xref_anomaly_count,
        "warning_count": warning_count,
        "recoverable_text_fragments": recoverable_text_fragments,
    }

    return _risk_payload(
        score=score,
        reasons=reasons,
        signals=signals,
    )


def score_pdf_document_structure(
    *,
    summary: Mapping[str, Any] | None,
    pages: Sequence[PageAnalysisResult] = (),
    document_history: Mapping[str, Any] | None = None,
) -> dict[str, Any] | None:
    page_scores = []
    page_levels: dict[str, int] = {
        level: 0 for level in RISK_LEVELS
    }

    for page in pages:
        risk = page.metadata.get("pdf_structure_risk")

        if not isinstance(risk, Mapping):
            risk = score_pdf_page_structure(
                page.metadata.get("pdf_structure")
            )

        if not isinstance(risk, Mapping):
            continue

        score = _non_negative_int(risk.get("score"))
        page_scores.append(
            {
                "page_number": page.page_number,
                "score": score,
                "level": str(risk.get("level", "safe")),
            }
        )
        level = str(risk.get("level", "safe"))

        if level in page_levels:
            page_levels[level] += 1

    recoverable_pages = []
    possible_recoverable_pages = []

    for page in pages:
        recoverability = page.metadata.get("pdf_recoverability")
        status = ""

        if isinstance(recoverability, Mapping):
            status = str(recoverability.get("status", ""))
        else:
            structure = page.metadata.get("pdf_structure")

            if isinstance(structure, Mapping):
                status = str(
                    structure.get("recoverability_status", "")
                )

        if status == "recoverable_text_confirmed":
            recoverable_pages.append(page.page_number)
        elif status == "possible_recoverable_text":
            possible_recoverable_pages.append(page.page_number)

    if not isinstance(summary, Mapping) and not page_scores:
        return None

    max_page_score = max(
        (item["score"] for item in page_scores),
        default=0,
    )
    score = max_page_score
    reasons: list[str] = []

    if max_page_score:
        reasons.append(
            "Mindestens eine Seite enthält PDF-Struktursignale, "
            "die eine Prüfung erfordern."
        )

    signals = {
        "page_count": len(page_scores),
        "page_review_count": page_levels["review"],
        "page_suspicious_count": page_levels["suspicious"],
        "page_unsafe_count": page_levels["unsafe"],
        "recoverable_text_pages": len(recoverable_pages),
        "possible_recoverable_text_pages": len(
            possible_recoverable_pages
        ),
    }

    if recoverable_pages:
        score += min(20, len(recoverable_pages) * 10)
        reasons.append(
            "Recoverable text was detected because text data "
            "remains present behind a later visual overlay."
        )

    if possible_recoverable_pages and not recoverable_pages:
        score += 5
        reasons.append(
            "Mögliche PDF-Recoverability-Signale erfordern "
            "Prüfung."
        )

    if isinstance(summary, Mapping):
        text_overlay_pages = _non_negative_int(
            summary.get("text_overlay_candidate_page_count")
        )
        overlay_pages = _non_negative_int(
            summary.get("overlay_candidate_page_count")
        )
        transparency_pages = _non_negative_int(
            summary.get("transparency_state_page_count")
        )
        annotation_pages = _non_negative_int(
            summary.get("annotation_page_count")
        )
        form_pages = _non_negative_int(
            summary.get("form_xobject_page_count")
        )
        clipping_pages = _non_negative_int(
            summary.get("clipping_path_page_count")
        )
        soft_mask_pages = _non_negative_int(
            summary.get("soft_mask_page_count")
        )
        image_mask_pages = _non_negative_int(
            summary.get("image_mask_page_count")
        )
        nested_form_pages = _non_negative_int(
            summary.get("nested_form_xobject_page_count")
        )
        optional_content_pages = _non_negative_int(
            summary.get("optional_content_page_count")
        )
        incremental_update_pages = _non_negative_int(
            summary.get("incremental_update_page_count")
        )
        object_stream_pages = _non_negative_int(
            summary.get("object_stream_page_count")
        )
        xref_anomaly_pages = _non_negative_int(
            summary.get("xref_anomaly_page_count")
        )
        incomplete_pages = _non_negative_int(
            summary.get("coverage_incomplete_page_count")
        )
        signals.update(
            {
                "text_overlay_pages": text_overlay_pages,
                "overlay_candidate_pages": overlay_pages,
                "transparency_pages": transparency_pages,
                "annotation_pages": annotation_pages,
                "form_xobject_pages": form_pages,
                "clipping_path_pages": clipping_pages,
                "soft_mask_pages": soft_mask_pages,
                "image_mask_pages": image_mask_pages,
                "nested_form_xobject_pages": nested_form_pages,
                "optional_content_pages": optional_content_pages,
                "incremental_update_pages": incremental_update_pages,
                "object_stream_pages": object_stream_pages,
                "xref_anomaly_pages": xref_anomaly_pages,
                "coverage_incomplete_pages": incomplete_pages,
            }
        )

        if text_overlay_pages >= 2:
            score += 30
            reasons.append(
                "Wiederkehrende Text-/Overlay-Signale auf "
                "mehreren Seiten erhöhen das Dokumentrisiko."
            )

        if overlay_pages >= 2 and text_overlay_pages == 0:
            score += 15
            reasons.append(
                "Wiederkehrende Overlay-Kandidaten ohne "
                "Textüberschneidung bleiben ein Prüfsignal."
            )

        if transparency_pages:
            score += min(20, transparency_pages * 10)
            reasons.append(
                "Transparenzsignale im Dokument erfordern "
                "Prüfung."
            )

        if annotation_pages:
            score += min(20, annotation_pages * 10)
            reasons.append(
                "Annotationen im Dokument sind ein "
                "strukturelles Prüfsignal."
            )

        if form_pages:
            score += min(15, form_pages * 5)
            reasons.append(
                "Form-XObjects im Dokument sind ein "
                "Review-Signal."
            )

        if clipping_pages:
            score += min(15, clipping_pages * 5)
            reasons.append(
                "Clipping-Pfade im Dokument sind ein "
                "Review-Signal."
            )

        if soft_mask_pages or image_mask_pages:
            score += min(
                20,
                (soft_mask_pages + image_mask_pages) * 10,
            )
            reasons.append(
                "Maskierungsstrukturen im Dokument erfordern "
                "Prüfung."
            )

        if nested_form_pages:
            score += min(15, nested_form_pages * 5)
            reasons.append(
                "Verschachtelte Form-XObjects im Dokument "
                "erfordern Prüfung."
            )

        if optional_content_pages:
            score += min(20, optional_content_pages * 10)
            reasons.append(
                "Optionale Inhaltsgruppen oder Layer im "
                "Dokument erfordern Prüfung."
            )

        if incremental_update_pages:
            score += 10
            reasons.append(
                "Inkrementelle PDF-Updates sind ein "
                "Dokumenthistorie-Prüfsignal."
            )

        if object_stream_pages:
            score += min(10, object_stream_pages * 5)
            reasons.append(
                "Objekt-Streams im Dokument sind ein "
                "Strukturprüfsignal."
            )

        if xref_anomaly_pages:
            score += min(20, xref_anomaly_pages * 10)
            reasons.append(
                "Xref-Anomalien im Dokument erfordern Prüfung."
            )

        if incomplete_pages:
            score += 15
            reasons.append(
                "Unvollständige PDF-Strukturabdeckung begrenzt "
                "die Aussagekraft und erfordert Review."
            )

    if isinstance(document_history, Mapping):
        history_signal_count = _non_negative_int(
            document_history.get("signal_count")
        )
        embedded_file_count = _non_negative_int(
            document_history.get("embedded_file_count")
        )
        action_count = (
            _non_negative_int(
                document_history.get("document_action_count")
            )
            + _non_negative_int(
                document_history.get("page_action_count")
            )
        )
        javascript_action_count = (
            _non_negative_int(
                document_history.get(
                    "document_javascript_action_count"
                )
            )
            + _non_negative_int(
                document_history.get(
                    "page_javascript_action_count"
                )
            )
        )
        timestamp_inconsistency_count = _non_negative_int(
            document_history.get("timestamp_inconsistency_count")
        )
        previous_xref_pointer_count = _non_negative_int(
            document_history.get("previous_xref_pointer_count")
        )

        signals.update(
            {
                "document_history_signals": history_signal_count,
                "embedded_files": embedded_file_count,
                "document_actions": action_count,
                "javascript_actions": javascript_action_count,
                "timestamp_inconsistencies": (
                    timestamp_inconsistency_count
                ),
                "previous_xref_pointers": (
                    previous_xref_pointer_count
                ),
            }
        )

        if history_signal_count:
            score += min(20, 5 + history_signal_count * 3)
            reasons.append(
                "PDF-Dokumenthistorie-Signale wurden gezählt; "
                "sie sind ein Review-Hinweis, kein Nachweis "
                "einer Manipulation."
            )

        if embedded_file_count:
            score += min(15, embedded_file_count * 5)
            reasons.append(
                "Eingebettete Dateien oder Datei-Anhänge wurden "
                "gezählt und erfordern forensische Prüfung."
            )

        if action_count or javascript_action_count:
            score += min(20, 10 + javascript_action_count * 5)
            reasons.append(
                "Dokument- oder Seitenaktionen wurden gezählt; "
                "JavaScript-Inhalte werden dabei nicht offengelegt."
            )

        if timestamp_inconsistency_count:
            score += 10
            reasons.append(
                "Metadaten-Zeitstempel wirken inkonsistent; "
                "Rohwerte werden standardmäßig nicht angezeigt."
            )

    payload = _risk_payload(
        score=min(100, score),
        reasons=reasons,
        signals=signals,
    )
    payload["pages"] = sorted(
        page_scores,
        key=lambda item: item["page_number"],
    )
    return payload
