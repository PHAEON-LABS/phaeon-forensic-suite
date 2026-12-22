import os
from html import escape

from forensic_suite.config import REPORT_DIR
from forensic_suite.core.result_presentation import (
    documents_presentation,
)
from forensic_suite.core.cross_document import (
    ORIGIN_LABELS_DE,
    STATUS_LABELS_DE,
    sanitized_cross_document_payload,
)
from forensic_suite.core.scan_redaction import (
    STATUS_LABELS_DE as SCAN_STATUS_LABELS_DE,
    sanitized_scan_redaction,
    sanitized_scan_redaction_document,
)
from forensic_suite.utils.files import ensure_dir, safe_name


def scan_redaction_section(document) -> str:
    summary = sanitized_scan_redaction_document(
        document.get("scan_redaction") if isinstance(document, dict) else None
    )

    if not summary or not summary["box_count"]:
        return ""

    parts = [
        "<h4>Scan-Schwärzungen</h4><p>"
        f"<span class='badge'>Status: {escape(SCAN_STATUS_LABELS_DE.get(summary['status'], summary['status']))}</span>"
        f"<span class='badge'>Balken: {summary['box_count']}</span>"
        f"<span class='badge'>Mit Struktur: {summary['structure_box_count']}</span>"
        f"<span class='badge'>Schwach: {summary['weak_box_count']}</span>"
        "</p>"
        "<table><tr><th>Seite</th><th>Balken</th><th>Status</th>"
        "<th>Bester Kanal</th><th>Textartige Elemente</th>"
        "<th>Kontrastverhältnis</th><th>Heller Inhalt</th></tr>"
    ]

    for page in document.get("pages", []) or []:
        payload = sanitized_scan_redaction(
            page.get("scan_redaction") if isinstance(page, dict) else None
        )

        if not payload:
            continue

        for box in payload["boxes"]:
            parts.append(
                "<tr>"
                f"<td>{escape(str(page.get('page_number')))}</td>"
                f"<td>{escape(box['box_id'])}</td>"
                f"<td>{escape(box['status'])}</td>"
                f"<td>{escape(str(box['best_channel'] or '-'))}</td>"
                f"<td>{box['aligned_component_count']}</td>"
                f"<td>{box['contrast_ratio']:.2f}</td>"
                f"<td>{'ja' if box['bright_content'] else 'nein'}</td>"
                "</tr>"
            )

    parts.append(f"</table><p>{escape(summary['notice'])}</p>")
    return "".join(parts)


def obscured_text_section(document) -> str:
    from forensic_suite.core.obscured_text import (
        KIND_LABELS_DE,
        STATUS_LABELS_DE as OBSCURED_LABELS,
        sanitized_obscured_document,
        sanitized_obscured_text,
    )

    summary = sanitized_obscured_document(
        document.get("obscured_text") if isinstance(document, dict) else None
    )

    if not summary or not (summary["pixelated_count"] or summary["blurred_count"]):
        return ""

    parts = [
        "<h4>Verpixelte und unscharfe Textstellen</h4><p>"
        f"<span class='badge'>Status: {escape(OBSCURED_LABELS.get(summary['status'], summary['status']))}</span>"
        f"<span class='badge'>Verpixelt: {summary['pixelated_count']}</span>"
        f"<span class='badge'>Unscharf: {summary['blurred_count']}</span></p>"
        "<table><tr><th>Seite</th><th>Bereich</th><th>Art</th><th>Blockgröße</th><th>Raster</th><th>Schärfe relativ</th></tr>"
    ]

    for page in document.get("pages", []) or []:
        payload = sanitized_obscured_text(page.get("obscured_text") if isinstance(page, dict) else None)

        if not payload:
            continue

        for region in payload["regions"]:
            parts.append(
                "<tr>"
                f"<td>{escape(str(page.get('page_number')))}</td>"
                f"<td>{escape(region['region_id'])}</td>"
                f"<td>{escape(KIND_LABELS_DE.get(region['kind'], region['kind']))}</td>"
                f"<td>{region['block_size'] or '-'}</td>"
                f"<td>{region['grid_score']:.2f}</td>"
                f"<td>{region['sharpness_ratio']:.2f}</td>"
                "</tr>"
            )

    parts.append(f"</table><p>{escape(summary['notice'])}</p>")
    return "".join(parts)


def scan_fusion_section(value) -> str:
    from forensic_suite.core.scan_fusion import (
        STATUS_LABELS_DE as FUSION_LABELS,
        STATUS_TOO_FEW,
        sanitized_scan_fusion,
    )

    payload = sanitized_scan_fusion(value)

    if not payload or payload["status"] == STATUS_TOO_FEW:
        return ""

    parts = [
        "<section class='card'><h2>Aufnahmen kombinieren</h2><p>"
        f"<span class='badge'>Status: {escape(FUSION_LABELS[payload['status']])}</span> "
        f"Aufnahmen {payload['capture_count']}, Paare {payload['pair_count']}</p>"
        "<table><tr><th>Referenz</th><th>Zweite Aufnahme</th><th>Passpunkte</th>"
        "<th>Balken im Gegenlicht</th><th>Unter heller Abdeckung</th><th>Nur im Foto</th><th>Rückseite</th></tr>"
    ]

    for pair in payload["pairs"]:
        parts.append(
            "<tr>"
            f"<td>{escape(pair['reference']['document_name'])} S. {pair['reference']['page_number']}</td>"
            f"<td>{escape(pair['other']['document_name'])} S. {pair['other']['page_number']}"
            f"{' (gespiegelt)' if pair['mirrored'] else ''}</td>"
            f"<td>{pair['inliers']}</td><td>{pair['revealed_box_count']}</td>"
            f"<td>{pair['hidden_text_count']}</td><td>{pair['photo_only_text_count']}</td>"
            f"<td>{pair['back_side_count']}</td></tr>"
        )

    parts.append(f"</table><p>{escape(payload['notice'])}</p></section>")
    return "".join(parts)


def cross_document_section(value) -> str:
    payload = sanitized_cross_document_payload(value)

    if not payload or payload["analyzed_document_count"] < 2:
        return ""

    names = {
        item["id"]: item["document_name"]
        for item in payload["documents"]
    }
    parts = [
        "<section class='card'>"
        "<h2>Dokumentübergreifender Abgleich</h2>"
        "<p>"
        f"<span class='badge'>Status: {escape(STATUS_LABELS_DE.get(payload['status'], payload['status']))}</span>"
        f"<span class='badge'>PDFs: {payload['analyzed_document_count']}/{payload['document_count']}</span>"
        f"<span class='badge'>Verwandte Paare: {payload['related_pair_count']}</span>"
        f"<span class='badge'>Offengelegte Bereiche: {payload['disclosed_region_count']}</span>"
        "</p>"
    ]

    if payload["pairs"]:
        parts.append(
            "<table><tr><th>Geschwärzt in</th><th>Verglichen mit</th>"
            "<th>Herkunft</th><th>Belege</th><th>Textüberdeckung</th>"
            "<th>Offengelegte Bereiche</th><th>Seiten</th></tr>"
        )

        for pair in payload["pairs"]:
            parts.append(
                "<tr>"
                f"<td>{escape(names.get(pair['source_id'], pair['source_id']))}</td>"
                f"<td>{escape(names.get(pair['other_id'], pair['other_id']))}</td>"
                f"<td>{escape(ORIGIN_LABELS_DE.get(pair['origin_state'], pair['origin_state']))}</td>"
                f"<td>{escape(', '.join(pair['origin_evidence']))}</td>"
                f"<td>{pair['text_overlap']:.2f}</td>"
                f"<td>{pair['disclosed_region_count']}</td>"
                f"<td>{escape(', '.join(str(page) for page in pair['disclosed_pages']) or '-')}</td>"
                "</tr>"
            )

        parts.append("</table>")

    parts.append(f"<p>{escape(payload['notice'])}</p></section>")
    return "".join(parts)


def make_report(results):
    ensure_dir(REPORT_DIR)

    output = REPORT_DIR / "report.html"
    temporary = REPORT_DIR / ".report.html.tmp"

    html = [
        """<!doctype html>
<html lang="de">
<head>
<meta charset="utf-8">
<title>Forensic Suite Report</title>
<style>
body {
    font-family: Arial, sans-serif;
    background: #111;
    color: #eee;
    margin: 24px;
}
h1, h2, h3 {
    color: #fff;
}
.card {
    background: #1b1b1b;
    border: 1px solid #444;
    border-radius: 8px;
    padding: 12px;
    margin: 18px 0;
}
.grid {
    display: grid;
    grid-template-columns:
        repeat(auto-fill, minmax(220px, 1fr));
    gap: 12px;
}
img {
    max-width: 100%;
    border: 1px solid #333;
    background: #000;
}
pre {
    background: #000;
    color: #0f0;
    padding: 12px;
    white-space: pre-wrap;
    max-height: 360px;
    overflow: auto;
    border-radius: 8px;
}
.badge {
    display: inline-block;
    background: #333;
    padding: 4px 8px;
    border-radius: 6px;
    margin-right: 6px;
}
.notice {
    background: #2b2100;
    border: 1px solid #9b7b00;
    padding: 12px;
    border-radius: 8px;
}
.trace-grid {
    display: grid;
    grid-template-columns:
        repeat(auto-fit, minmax(260px, 1fr));
    gap: 12px;
}
.trace-panel {
    background: #101010;
    border: 1px solid #444;
    padding: 10px;
}
.trace-svg {
    width: 100%;
    max-height: 360px;
    background: #050505;
}
.trace-page {
    fill: #151515;
    stroke: #888;
    stroke-width: 2;
}
.trace-text {
    fill: rgba(76, 175, 255, 0.20);
    stroke: #4cafef;
    stroke-width: 3;
}
.trace-overlay {
    fill: rgba(255, 193, 7, 0.20);
    stroke: #ffc107;
    stroke-width: 3;
}
</style>
</head>
<body>
<h1>Forensic Suite Report</h1>
<div class="notice">
<b>Hinweis:</b> Dieses Werkzeug analysiert vorhandene
Bildinformationen. Es kann keine vollständig entfernten
oder korrekt geschwärzten Inhalte rekonstruieren.
</div>
"""
    ]

    documents = tuple(
        getattr(results, "documents", ())
    )
    html.append(
        cross_document_section(
            getattr(results, "cross_document", None)
        )
    )
    html.append(
        scan_fusion_section(
            getattr(results, "scan_fusion", None)
        )
    )

    if documents:
        html.append(
            "<section class='card'>"
            "<h2>Dokumentauswertung</h2>"
            "<p>Dokumentweite Befunde verweisen auf "
            "betroffene Seiten. PDF-Strukturkandidaten sind "
            "technische Hinweise und keine bestaetigte "
            "Wiederherstellung oder bestaetigter Datenabfluss."
            "</p>"
        )

        for document in documents_presentation(documents):
            html.append(
                "<div class='card'>"
                f"<h3>{escape(document['document_name'])}</h3>"
                "<p>"
                f"<span class='badge'>Urteil: "
                f"{escape(document['verdict_label_de'])}</span>"
                f"<span class='badge'>Seiten: "
                f"{document['selected_page_count']} / "
                f"{document['expected_page_count']}</span>"
                "</p>"
            )

            explanations = document.get("forensic_explanations")
            explanation_items = (
                explanations.get("explanations", [])
                if isinstance(explanations, dict)
                else []
            )
            if explanation_items:
                html.append("<h4>Technical explanations</h4><div class='grid'>")
                for explanation in explanation_items:
                    if not isinstance(explanation, dict):
                        continue
                    def safe_list(key):
                        values = explanation.get(key, [])
                        if not isinstance(values, list):
                            return ""
                        return ", ".join(escape(str(value)) for value in values)
                    html.append(
                        "<article class='card'>"
                        f"<h4>{escape(str(explanation.get('title', '')))}</h4>"
                        f"<p><span class='badge'>{escape(str(explanation.get('category', '')))}</span>"
                        f"<span class='badge'>confidence: {escape(str(explanation.get('confidence', '')))}</span></p>"
                        f"<p>{escape(str(explanation.get('summary', '')))}</p>"
                        f"<p><b>Observed evidence:</b> {safe_list('observed_facts')}</p>"
                        f"<p><b>Interpretation:</b> {escape(str(explanation.get('inferred_interpretation', '')))}</p>"
                        f"<p><b>Alternatives:</b> {safe_list('alternative_explanations')}</p>"
                        f"<p><b>Limitations:</b> {safe_list('limitations')}</p>"
                        f"<p><b>Recommended action:</b> {escape(str(explanation.get('recommended_review_action', '')))}</p>"
                        f"<p><b>Pages:</b> {safe_list('related_pages')} "
                        f"<b>Evidence:</b> {safe_list('supporting_evidence_node_ids')}</p>"
                        "</article>"
                    )
                html.append("</div>")

            correlations = document.get("forensic_correlations")
            correlation_items = (
                correlations.get("correlations", [])
                if isinstance(correlations, dict)
                else []
            )
            if correlation_items:
                html.append("<h4>Correlations</h4><div class='grid'>")
                for correlation in correlation_items:
                    if not isinstance(correlation, dict):
                        continue
                    def correlation_list(key):
                        values = correlation.get(key, [])
                        if not isinstance(values, list):
                            return ""
                        return ", ".join(escape(str(value)) for value in values)
                    html.append(
                        "<article class='card'>"
                        f"<h4>{escape(str(correlation.get('category', '')))}</h4>"
                        f"<p><span class='badge'>{escape(str(correlation.get('state', '')))}</span>"
                        f"<span class='badge'>score: {escape(str(correlation.get('score', '')))}</span>"
                        f"<span class='badge'>confidence: {escape(str(correlation.get('confidence', '')))}</span></p>"
                        f"<p><b>Independent families/modules:</b> {escape(str(correlation.get('independent_family_count', 0)))} / {escape(str(correlation.get('independent_module_count', 0)))}</p>"
                        f"<p><b>Pages:</b> {correlation_list('related_pages')}</p>"
                        f"<p><b>Observed facts:</b> {correlation_list('observed_facts')}</p>"
                        f"<p><b>Interpretation:</b> {escape(str(correlation.get('interpretation', '')))}</p>"
                        f"<p><b>Alternatives:</b> {correlation_list('alternative_explanations')}</p>"
                        f"<p><b>Limitations:</b> {correlation_list('limitations')}</p>"
                        f"<p><b>Recommended action:</b> {escape(str(correlation.get('recommended_review_action', '')))}</p>"
                        "</article>"
                    )
                html.append("</div>")

            confidence = document.get("forensic_confidence")
            confidence_sections = (
                confidence.get("sections", [])
                if isinstance(confidence, dict)
                else []
            )
            if confidence_sections:
                html.append("<h4>Confidence</h4><div class='grid'>")
                for section in confidence_sections:
                    if not isinstance(section, dict):
                        continue
                    def confidence_list(key):
                        values = section.get(key, [])
                        if not isinstance(values, list):
                            return ""
                        return ", ".join(escape(str(value)) for value in values)
                    coverage = section.get("coverage_summary", {})
                    html.append(
                        "<article class='card'>"
                        f"<h4>{escape(str(section.get('domain', '')))}</h4>"
                        f"<p><span class='badge'>score: {escape(str(section.get('score', 0)))}</span>"
                        f"<span class='badge'>level: {escape(str(section.get('level', '')))}</span></p>"
                        f"<p><b>Dimensions:</b> strength {escape(str(section.get('evidence_strength', 0)))}, "
                        f"independence {escape(str(section.get('evidence_independence', 0)))}, "
                        f"traceability {escape(str(section.get('traceability', 0)))}, "
                        f"reproducibility {escape(str(section.get('reproducibility', 0)))}, "
                        f"coverage {escape(str(section.get('analysis_coverage', 0)))}, "
                        f"quality {escape(str(section.get('data_quality', 0)))}, "
                        f"uncertainty {escape(str(section.get('uncertainty', 0)))}</p>"
                        f"<p><b>Positive factors:</b> {confidence_list('positive_factors')}</p>"
                        f"<p><b>Negative factors:</b> {confidence_list('negative_factors')}</p>"
                        f"<p><b>Limitations:</b> {confidence_list('limitations')}</p>"
                        f"<p><b>Coverage:</b> {escape(str(coverage))}</p>"
                        f"<p><b>Correlations:</b> {confidence_list('supporting_correlation_ids')} "
                        f"<b>Explanations:</b> {confidence_list('supporting_explanation_ids')}</p>"
                        "</article>"
                    )
                html.append("</div>")

            investigation = document.get("investigation_plan")
            investigation_items = (
                investigation.get("items", [])
                if isinstance(investigation, dict)
                else []
            )
            if investigation_items:
                summary = investigation.get("summary", {})
                html.append(
                    "<h4>Investigation Plan</h4>"
                    f"<p>Items: {escape(str(summary.get('total_items', 0)))} | "
                    f"Priorities: {escape(str(summary.get('counts_by_priority', {})))} | "
                    f"Top pages: {escape(str(summary.get('top_pages', [])))} | "
                    f"Workload: {escape(str(summary.get('estimated_review_workload_minutes', 0)))} minutes</p>"
                    "<div class='grid'>"
                )
                for item in investigation_items:
                    if not isinstance(item, dict):
                        continue
                    def investigation_list(key):
                        values = item.get(key, [])
                        if not isinstance(values, list):
                            return ""
                        return ", ".join(escape(str(value)) for value in values)
                    html.append(
                        "<article class='card'>"
                        f"<h4>#{escape(str(item.get('rank', '')))} {escape(str(item.get('title', '')))}</h4>"
                        f"<p><span class='badge'>{escape(str(item.get('priority_level', '')))}</span>"
                        f"<span class='badge'>score: {escape(str(item.get('priority_score', 0)))}</span>"
                        f"<span class='badge'>{escape(str(item.get('category', '')))}</span></p>"
                        f"<p><b>Target:</b> {escape(str(item.get('review_target_type', '')))} pages {investigation_list('related_pages')}</p>"
                        f"<p><b>Reason:</b> {escape(str(item.get('reason_for_priority', '')))}</p>"
                        f"<p><b>Confidence/correlations:</b> {investigation_list('supporting_confidence_ids')} / {investigation_list('supporting_correlation_ids')}</p>"
                        f"<p><b>Action:</b> {escape(str(item.get('recommended_review_action', '')))}</p>"
                        f"<p><b>Limitations:</b> {investigation_list('limitations')}</p>"
                        f"<p><b>Completion:</b> {investigation_list('completion_criteria')}</p>"
                        "</article>"
                    )
                html.append("</div>")

            pdf_summary = document.get("pdf_structure")

            if pdf_summary:
                coverage = (
                    "vollstaendig"
                    if pdf_summary.get("coverage_complete")
                    else "unvollstaendig"
                )
                html.append(
                    "<p>"
                    "PDF-Strukturabdeckung: "
                    f"<b>{coverage}</b>"
                    "</p>"
                    "<ul>"
                    "<li>Overlay-Kandidaten: "
                    + escape(
                        str(
                            pdf_summary.get(
                                "overlay_candidate_pages",
                                [],
                            )
                        )
                    )
                    + "</li>"
                    "<li>Text-/Overlay-Kandidaten: "
                    + escape(
                        str(
                            pdf_summary.get(
                                "text_overlay_candidate_pages",
                                [],
                            )
                        )
                    )
                    + "</li>"
                    "<li>Annotationen: "
                    + escape(
                        str(
                            pdf_summary.get(
                                "annotation_pages",
                                [],
                            )
                        )
                    )
                    + "</li>"
                    "<li>Transparenzzustaende: "
                    + escape(
                        str(
                            pdf_summary.get(
                                "transparency_state_pages",
                                [],
                            )
                        )
                    )
                    + "</li>"
                    "<li>Form-XObjects: "
                    + escape(
                        str(
                            pdf_summary.get(
                                "form_xobject_pages",
                                [],
                            )
                        )
                    )
                    + "</li>"
                    "<li>Clipping-Pfade: "
                    + escape(
                        str(
                            pdf_summary.get(
                                "clipping_path_pages",
                                [],
                            )
                        )
                    )
                    + "</li>"
                    "<li>Masken: "
                    + escape(
                        str(
                            {
                                "soft": pdf_summary.get(
                                    "soft_mask_pages",
                                    [],
                                ),
                                "image": pdf_summary.get(
                                    "image_mask_pages",
                                    [],
                                ),
                            }
                        )
                    )
                    + "</li>"
                    "<li>Layer/OCG: "
                    + escape(
                        str(
                            pdf_summary.get(
                                "optional_content_pages",
                                [],
                            )
                        )
                    )
                    + "</li>"
                    "<li>Historie/Objektstruktur: "
                    + escape(
                        str(
                            {
                                "incremental": pdf_summary.get(
                                    "incremental_update_pages",
                                    [],
                                ),
                                "object_stream": pdf_summary.get(
                                    "object_stream_pages",
                                    [],
                                ),
                                "xref": pdf_summary.get(
                                    "xref_anomaly_pages",
                                    [],
                                ),
                            }
                        )
                    )
                    + "</li>"
                    "</ul>"
                )

                if pdf_summary.get("page_references_truncated"):
                    html.append(
                        "<p>Seitenreferenzen wurden fuer die "
                        "Anzeige gekuerzt.</p>"
                    )

            pdf_risk = document.get("pdf_structure_risk")

            if pdf_risk:
                html.append(
                    "<h4>PDF-Strukturrisiko</h4>"
                    "<p>"
                    f"<span class='badge'>"
                    f"{escape(pdf_risk['level_label_de'])}"
                    f"</span>"
                    f"<span class='badge'>Score: "
                    f"{pdf_risk['score']}</span>"
                    "</p>"
                )

                reasons = pdf_risk.get("reasons", [])

                if reasons:
                    html.append("<ul>")

                    for reason in reasons:
                        html.append(
                            f"<li>{escape(str(reason))}</li>"
                        )

                    html.append("</ul>")

                notice = pdf_risk.get("certainty_notice")

                if notice:
                    html.append(
                        f"<p>{escape(str(notice))}</p>"
                    )

            document_history = document.get("document_history")

            if document_history:
                html.append(
                    "<h4>PDF-Dokumenthistorie</h4>"
                    "<p>"
                    f"<span class='badge'>"
                    f"{escape(str(document_history.get('status')))}"
                    "</span>"
                    f"<span class='badge'>Signale: "
                    f"{escape(str(document_history.get('signal_count', 0)))}"
                    "</span>"
                    f"<span class='badge'>Embedded files: "
                    f"{escape(str(document_history.get('embedded_file_count', 0)))}"
                    "</span>"
                    f"<span class='badge'>Actions: "
                    f"{escape(str(document_history.get('document_action_count', 0)))}"
                    "/"
                    f"{escape(str(document_history.get('page_action_count', 0)))}"
                    "</span>"
                    "</p>"
                )
                signals = document_history.get("signals", [])

                if signals:
                    html.append(
                        "<table><tr><th>Signal</th>"
                        "<th>Anzahl</th><th>Status</th>"
                        "<th>Reason-Code</th></tr>"
                    )

                    for signal in signals:
                        html.append(
                            "<tr>"
                            f"<td>{escape(str(signal.get('id')))}</td>"
                            f"<td>{escape(str(signal.get('count')))}</td>"
                            f"<td>{escape(str(signal.get('status')))}</td>"
                            f"<td>{escape(str(signal.get('reason_code')))}</td>"
                            "</tr>"
                        )

                    html.append("</table>")

                notice = document_history.get("notice")

                if notice:
                    html.append(
                        f"<p>{escape(str(notice))}</p>"
                    )

            attachment_inventory = document.get("attachment_inventory")

            if (
                isinstance(attachment_inventory, dict)
                and attachment_inventory.get("attachment_count")
            ):
                html.append(
                    "<h4>PDF-Anhänge</h4>"
                    "<p>"
                    f"<span class='badge'>Anhänge: "
                    f"{escape(str(attachment_inventory.get('attachment_count')))}"
                    "</span>"
                    f"<span class='badge'>Eingebettet: "
                    f"{escape(str(attachment_inventory.get('embedded_count', 0)))}"
                    "</span>"
                    f"<span class='badge'>Eingebettete Dokumente: "
                    f"{escape(str(attachment_inventory.get('embedded_document_count', 0)))}"
                    "</span>"
                    "</p>"
                    "<table><tr><th>Quelle</th><th>Seite</th>"
                    "<th>Eingebettet</th><th>Art</th>"
                    "<th>Größe (Bytes)</th></tr>"
                )

                for item in attachment_inventory.get("items", []):
                    html.append(
                        "<tr>"
                        f"<td>{escape(str(item.get('source')))}</td>"
                        f"<td>{escape(str(item.get('page_number') or '-'))}</td>"
                        f"<td>{'ja' if item.get('embedded') else 'nein'}</td>"
                        f"<td>{escape(str(item.get('kind')))}</td>"
                        f"<td>{escape(str(item.get('size_bytes') if item.get('size_bytes') is not None else '-'))}</td>"
                        "</tr>"
                    )

                html.append("</table>")
                html.append(
                    f"<p>{escape(str(attachment_inventory.get('notice', '')))}</p>"
                )

            html.append(scan_redaction_section(document))
            html.append(obscured_text_section(document))

            evidence_graph = document.get("evidence_graph")

            if evidence_graph:
                html.append(
                    "<h4>Evidence Graph</h4>"
                    "<p>"
                    f"<span class='badge'>Nodes: "
                    f"{escape(str(evidence_graph.get('node_count', 0)))}"
                    "</span>"
                    f"<span class='badge'>Edges: "
                    f"{escape(str(evidence_graph.get('edge_count', 0)))}"
                    "</span>"
                    f"<span class='badge'>Modus: "
                    f"{escape(str(evidence_graph.get('mode', 'standard')))}"
                    "</span>"
                    "</p>"
                )
                category_counts = evidence_graph.get(
                    "category_counts",
                    {},
                )

                if isinstance(category_counts, dict):
                    html.append("<ul>")

                    for key in sorted(category_counts):
                        html.append(
                            "<li>"
                            f"{escape(str(key))}: "
                            f"{escape(str(category_counts.get(key)))}"
                            "</li>"
                        )

                    html.append("</ul>")

                page_groups = evidence_graph.get(
                    "page_groups",
                    [],
                )

                if page_groups:
                    html.append(
                        "<table><tr><th>Seite</th>"
                        "<th>Signale</th><th>Recoverability</th>"
                        "<th>Historie</th><th>Risiko</th>"
                        "<th>Dokumentweit</th></tr>"
                    )

                    for group in page_groups:
                        html.append(
                            "<tr>"
                            f"<td>{escape(str(group.get('page_number')))}</td>"
                            f"<td>{escape(str(group.get('signal_ids', [])))}</td>"
                            f"<td>{escape(str(group.get('recoverability_ids', [])))}</td>"
                            f"<td>{escape(str(group.get('history_ids', [])))}</td>"
                            f"<td>{escape(str(group.get('risk_ids', [])))}</td>"
                            f"<td>{escape(str(group.get('cross_page_ids', [])))}</td>"
                            "</tr>"
                        )

                    html.append("</table>")

                notice = evidence_graph.get("notice")

                if notice:
                    html.append(
                        f"<p>{escape(str(notice))}</p>"
                    )

            workspace = document.get("forensic_workspace")

            if workspace:
                areas = workspace.get("evidence_areas", [])
                html.append(
                    "<h4>Forensic Workspace</h4>"
                    "<p>"
                    f"<span class='badge'>Modus: "
                    f"{escape(str(workspace.get('mode', 'standard')))}"
                    "</span>"
                    f"<span class='badge'>Bereiche: "
                    f"{escape(str(len(areas)))}"
                    "</span>"
                    "</p>"
                    "<p>"
                    + escape(
                        str(
                            workspace.get(
                                "notice",
                                "",
                            )
                        )
                    )
                    + "</p>"
                )

                if areas:
                    html.append(
                        "<table><tr><th>Bereich</th>"
                        "<th>Status</th><th>Erweiterungen</th></tr>"
                    )

                    for area in areas:
                        extensions = area.get(
                            "extension_points",
                            [],
                        )
                        html.append(
                            "<tr>"
                            f"<td>{escape(str(area.get('area')))}</td>"
                            f"<td>{escape(str(area.get('status')))}</td>"
                            f"<td>{escape(str(len(extensions)))}</td>"
                            "</tr>"
                        )

                    html.append("</table>")

            pdf_recoverability = document.get(
                "pdf_recoverability"
            )

            if pdf_recoverability:
                html.append(
                    "<h4>PDF-Recoverability</h4>"
                    "<p>"
                    f"<span class='badge'>"
                    f"{escape(pdf_recoverability['status'])}"
                    f"</span>"
                    f"<span class='badge'>Fragmente: "
                    f"{pdf_recoverability['fragment_count']}"
                    f"</span>"
                    f"<span class='badge'>Zeichen: "
                    f"{pdf_recoverability['character_count']}"
                    f"</span>"
                    "</p>"
                    "<ul>"
                    "<li>Bestaetigte Seiten: "
                    + escape(
                        str(
                            pdf_recoverability.get(
                                "recoverable_pages",
                                [],
                            )
                        )
                    )
                    + "</li>"
                    "<li>Moegliche Seiten: "
                    + escape(
                        str(
                            pdf_recoverability.get(
                                "possible_pages",
                                [],
                            )
                        )
                    )
                    + "</li>"
                    "</ul>"
                )

                samples = pdf_recoverability.get("samples", [])

                if samples:
                    html.append("<ul>")

                    for sample in samples:
                        html.append(
                            "<li>"
                            f"{escape(str(sample['masked_preview']))} "
                            f"({sample['character_count']} Zeichen, "
                            f"{escape(str(sample['confidence']))}, "
                            f"Hash {escape(str(sample['text_sha256']))})"
                            "</li>"
                        )

                    html.append("</ul>")

                context = pdf_recoverability.get(
                    "structure_context",
                    {},
                )
                signals = (
                    context.get("signals", [])
                    if isinstance(context, dict)
                    else []
                )

                if signals:
                    html.append(
                        "<table>"
                        "<tr><th>Struktursignal</th>"
                        "<th>Anzahl</th><th>Status</th>"
                        "<th>Reason-Code</th></tr>"
                    )

                    for signal in signals:
                        html.append(
                            "<tr>"
                            f"<td>{escape(str(signal.get('id')))}</td>"
                            f"<td>{escape(str(signal.get('count')))}</td>"
                            f"<td>{escape(str(signal.get('status')))}</td>"
                            f"<td>{escape(str(signal.get('reason_code')))}</td>"
                            "</tr>"
                        )

                    html.append("</table>")

                pages = pdf_recoverability.get("pages", [])

                if pages:
                    traces = pdf_recoverability.get("traces", [])
                    traces_by_page = {}

                    for trace in traces:
                        traces_by_page.setdefault(
                            trace.get("page_number"),
                            trace,
                        )

                    html.append(
                        "<table>"
                        "<tr><th>Seite</th><th>Status</th>"
                        "<th>Fragmente</th><th>Zeichen</th>"
                        "<th>Traces</th><th>Grund</th>"
                        "<th>Konfidenz</th></tr>"
                    )

                    for page in pages:
                        trace = traces_by_page.get(
                            page.get("page_number"),
                            {},
                        )
                        html.append(
                            "<tr>"
                            f"<td>{escape(str(page.get('page_number')))}</td>"
                            f"<td>{escape(str(page.get('status')))}</td>"
                            f"<td>{escape(str(page.get('fragment_count')))}</td>"
                            f"<td>{escape(str(page.get('character_count')))}</td>"
                            f"<td>{escape(str(page.get('trace_count', 0)))}</td>"
                            f"<td>{escape(str(trace.get('reason_code', '')))}</td>"
                            f"<td>{escape(str(trace.get('confidence', '')))}</td>"
                            "</tr>"
                        )

                    html.append("</table>")

                traces = pdf_recoverability.get("traces", [])

                if traces:
                    html.append(
                        "<table>"
                        "<tr><th>Seite</th><th>Fragment</th>"
                        "<th>Overlay</th><th>Text-BBox</th>"
                        "<th>Overlay-BBox</th><th>Overlap</th></tr>"
                    )

                    for trace in traces:
                        html.append(
                            "<tr>"
                            f"<td>{escape(str(trace.get('page_number')))}</td>"
                            f"<td>{escape(str(trace.get('fragment_id')))}</td>"
                            f"<td>{escape(str(trace.get('overlay_id')))}</td>"
                            f"<td>{escape(str(trace.get('text_bbox', '')))}</td>"
                            f"<td>{escape(str(trace.get('overlay_bbox', '')))}</td>"
                            f"<td>{escape(str(trace.get('overlap_ratio', '')))}</td>"
                            "</tr>"
                        )

                    html.append("</table>")

                visual_traces = pdf_recoverability.get(
                    "visual_traces",
                    [],
                )

                if visual_traces:
                    html.append(
                        "<div class='trace-grid'>"
                    )

                    for trace in visual_traces:
                        page_box = trace.get("page_box", {})
                        text_rect = trace.get("text_rect", {})
                        overlay_rect = trace.get("overlay_rect", {})
                        width = escape(
                            str(page_box.get("width", 1000))
                        )
                        height = escape(
                            str(page_box.get("height", 1000))
                        )
                        html.append(
                            "<div class='trace-panel'>"
                            "<p>"
                            f"Trace {escape(str(trace.get('trace_number')))} "
                            f"Seite {escape(str(trace.get('page_number')))} | "
                            f"{escape(str(trace.get('reason_code')))} | "
                            f"{escape(str(trace.get('confidence')))}"
                            "</p>"
                            f"<svg class='trace-svg' viewBox='0 0 {width} {height}' "
                            "role='img' aria-label='Recoverability trace schematic'>"
                            f"<rect class='trace-page' x='0' y='0' width='{width}' height='{height}' />"
                            f"<rect class='trace-text' x='{escape(str(text_rect.get('x', 0)))}' "
                            f"y='{escape(str(text_rect.get('y', 0)))}' "
                            f"width='{escape(str(text_rect.get('width', 0)))}' "
                            f"height='{escape(str(text_rect.get('height', 0)))}' />"
                            f"<rect class='trace-overlay' x='{escape(str(overlay_rect.get('x', 0)))}' "
                            f"y='{escape(str(overlay_rect.get('y', 0)))}' "
                            f"width='{escape(str(overlay_rect.get('width', 0)))}' "
                            f"height='{escape(str(overlay_rect.get('height', 0)))}' />"
                            "</svg>"
                            "</div>"
                        )

                    html.append("</div>")

                notice = pdf_recoverability.get("notice")

                if notice:
                    html.append(
                        f"<p>{escape(str(notice))}</p>"
                    )

            image_recoverability = document.get(
                "image_recoverability"
            )

            if image_recoverability:
                html.append(
                    "<h4>Image-Recoverability</h4>"
                    "<p>"
                    f"<span class='badge'>"
                    f"{escape(str(image_recoverability.get('status')))}"
                    "</span>"
                    f"<span class='badge'>Kandidatenseiten: "
                    f"{escape(str(image_recoverability.get('candidate_page_count', 0)))}"
                    "</span>"
                    f"<span class='badge'>Max-Score: "
                    f"{escape(str(image_recoverability.get('max_score', 0)))}"
                    "</span>"
                    "</p>"
                    "<p>OCR-Kandidaten aus Bildverbesserungen sind "
                    "Review-Hinweise und keine bestaetigte "
                    "Wiederherstellung.</p>"
                )

                pages = image_recoverability.get("pages", [])

                if pages:
                    html.append(
                        "<table>"
                        "<tr><th>Seite</th><th>Status</th>"
                        "<th>Kandidaten</th><th>Gruppen</th>"
                        "<th>Score</th><th>Beste Pipeline</th>"
                        "<th>Beste Gruppe</th></tr>"
                    )

                    for page in pages:
                        html.append(
                            "<tr>"
                            f"<td>{escape(str(page.get('page_number')))}</td>"
                            f"<td>{escape(str(page.get('status')))}</td>"
                            f"<td>{escape(str(page.get('candidate_count')))}</td>"
                            f"<td>{escape(str(page.get('candidate_group_count', 0)))}</td>"
                            f"<td>{escape(str(page.get('best_score')))}</td>"
                            f"<td>{escape(str(page.get('best_pipeline_id')))}</td>"
                            f"<td>{escape(str(page.get('best_group_state', '')))}</td>"
                            "</tr>"
                        )

                    html.append("</table>")

                notice = image_recoverability.get("notice")

                if notice:
                    html.append(
                        f"<p>{escape(str(notice))}</p>"
                    )

            image_manipulation = document.get(
                "image_manipulation"
            )

            if image_manipulation:
                html.append(
                    "<h4>Image-Manipulation</h4>"
                    "<p>"
                    f"<span class='badge'>"
                    f"{escape(str(image_manipulation.get('status')))}"
                    "</span>"
                    f"<span class='badge'>Review-Seiten: "
                    f"{escape(str(image_manipulation.get('review_page_count', 0)))}"
                    "</span>"
                    f"<span class='badge'>Max-Signale: "
                    f"{escape(str(image_manipulation.get('max_review_signal_count', 0)))}"
                    "</span>"
                    f"<span class='badge'>Max-Regionen: "
                    f"{escape(str(image_manipulation.get('max_region_count', 0)))}"
                    "</span>"
                    "</p>"
                    "<p>Image inconsistencies were detected and "
                    "require contextual review. This is not proof "
                    "of manipulation.</p>"
                )

                pages = image_manipulation.get("pages", [])

                if pages:
                    html.append(
                        "<table>"
                        "<tr><th>Seite</th><th>Status</th>"
                        "<th>Signale</th><th>Regionen</th>"
                        "<th>ELA Mean</th><th>Noise</th>"
                        "<th>Sharpness</th></tr>"
                    )

                    for page in pages:
                        html.append(
                            "<tr>"
                            f"<td>{escape(str(page.get('page_number')))}</td>"
                            f"<td>{escape(str(page.get('status')))}</td>"
                            f"<td>{escape(str(page.get('review_signal_count')))}</td>"
                            f"<td>{escape(str(page.get('region_count')))}</td>"
                            f"<td>{escape(str(page.get('ela_mean_difference')))}</td>"
                            f"<td>{escape(str(page.get('noise_inconsistency_score')))}</td>"
                            f"<td>{escape(str(page.get('sharpness_inconsistency_score')))}</td>"
                            "</tr>"
                        )

                    html.append("</table>")

                notice = image_manipulation.get("notice")

                if notice:
                    html.append(
                        f"<p>{escape(str(notice))}</p>"
                    )

            findings = document.get(
                "cross_page_findings",
                [],
            )

            if findings:
                html.append(
                    "<h4>Dokumentweite Befunde</h4><ul>"
                )

                for finding in findings:
                    suffix = (
                        " (gekuerzt)"
                        if finding.get("pages_truncated")
                        else ""
                    )
                    html.append(
                        "<li>"
                        f"{escape(finding['code'])}: "
                        f"{escape(finding['title'])} "
                        "auf Seiten "
                        f"{escape(str(finding['pages']))}"
                        f"{suffix}"
                        "</li>"
                    )

                html.append("</ul>")

            html.append("<h4>Seiten</h4><ul>")

            for page in document.get("pages", []):
                recoverability = page.get(
                    "pdf_recoverability"
                )
                recoverability_text = ""

                if recoverability:
                    recoverability_text = (
                        ", Recoverability "
                        f"{escape(str(recoverability['status']))} "
                        f"{recoverability['fragment_count']} "
                        "Traces "
                        f"{escape(str(recoverability.get('trace_count', 0)))}"
                    )

                image_forensics = page.get("image_forensics")
                image_forensics_text = ""

                if image_forensics:
                    image_forensics_text = (
                        ", Image-Forensics "
                        f"{escape(str(image_forensics.get('status')))} "
                        "Signale "
                        f"{escape(str(image_forensics.get('signal_count', 0)))} "
                        "Entropy "
                        f"{escape(str(image_forensics.get('entropy', 0)))}"
                    )

                image_recoverability = page.get(
                    "image_recoverability"
                )
                image_recoverability_text = ""

                if image_recoverability:
                    image_recoverability_text = (
                        ", Image-Recoverability "
                        f"{escape(str(image_recoverability.get('status')))} "
                        "Kandidaten "
                        f"{escape(str(image_recoverability.get('candidate_count', 0)))} "
                        "Score "
                        f"{escape(str(image_recoverability.get('best_score', 0)))}"
                    )

                image_manipulation = page.get(
                    "image_manipulation"
                )
                image_manipulation_text = ""

                if image_manipulation:
                    image_manipulation_text = (
                        ", Image-Manipulation "
                        f"{escape(str(image_manipulation.get('status')))} "
                        "Signale "
                        f"{escape(str(image_manipulation.get('review_signal_count', 0)))} "
                        "Regionen "
                        f"{escape(str(image_manipulation.get('region_count', 0)))}"
                    )

                html.append(
                    "<li>"
                    f"Seite {page['page_number']}: "
                    f"{escape(page['verdict_label_de'])}, "
                    f"Status {escape(page['status'])}, "
                    "Befunde "
                    f"{escape(str(page['finding_codes']))}, "
                    f"Warnungen {page['warning_count']}, "
                    f"Fehler {page['error_count']}"
                    f"{recoverability_text}"
                    f"{image_forensics_text}"
                    f"{image_recoverability_text}"
                    f"{image_manipulation_text}"
                    "</li>"
                )

                if image_forensics and image_forensics.get("signals"):
                    html.append("<ul>")

                    for signal in image_forensics.get("signals", []):
                        html.append(
                            "<li>"
                            "Image-forensisches Signal: "
                            f"{escape(str(signal.get('id')))}; "
                            "Reason "
                            f"{escape(str(signal.get('reason_code')))}; "
                            "Konfidenz "
                            f"{escape(str(signal.get('confidence')))}"
                            "</li>"
                        )

                    html.append("</ul>")

                if recoverability and recoverability.get("samples"):
                    html.append("<ul>")

                    for sample in recoverability.get("samples", []):
                        html.append(
                            "<li>"
                            "Recoverability-Probe: "
                            f"{escape(str(sample.get('masked_preview')))}; "
                            "Hash "
                            f"{escape(str(sample.get('text_sha256')))}; "
                            "Grund "
                            f"{escape(str(sample.get('reason')))}"
                            "</li>"
                        )

                    html.append("</ul>")

                if (
                    image_recoverability
                    and image_recoverability.get("candidate_groups")
                ):
                    groups = image_recoverability.get(
                        "candidate_groups",
                        {},
                    ).get("groups", [])

                    if groups:
                        html.append(
                            "<table>"
                            "<tr><th>Rang</th><th>Status</th>"
                            "<th>Pipelines</th><th>Familien</th>"
                            "<th>Konfidenz</th><th>Konsistenz</th>"
                            "<th>Preview/Hash</th></tr>"
                        )

                        for rank, group in enumerate(groups, start=1):
                            html.append(
                                "<tr>"
                                f"<td>{rank}</td>"
                                f"<td>{escape(str(group.get('state')))}</td>"
                                f"<td>{escape(str(group.get('pipeline_count')))}</td>"
                                f"<td>{escape(str(group.get('transformation_family_count')))}</td>"
                                f"<td>{escape(str(group.get('mean_confidence')))}</td>"
                                f"<td>{escape(str(group.get('consistency_score')))}</td>"
                                "<td>"
                                f"{escape(str(group.get('representative_masked_preview')))} "
                                f"{escape(str(group.get('candidate_hash')))}"
                                "</td>"
                                "</tr>"
                            )

                        html.append("</table>")

                    selection = image_recoverability.get("adaptive_selection", {})
                    html.append("<p>Adaptive Auswahl: " f"{escape(str(selection.get('preset', '')))}; " f"{escape(str(selection.get('selected_count', 0)))}/" f"{escape(str(selection.get('limit', 0)))} Pipelines; " f"{escape(str(selection.get('reason_codes', [])))}</p>")
                    regional = image_recoverability.get("regional_candidates", [])
                    if regional:
                        html.append("<table><tr><th>Region</th><th>BBox</th><th>Status</th><th>Pipelines/Familien</th><th>Konfidenz</th><th>Stabilität</th><th>Preview/Hash</th><th>Gründe</th></tr>")
                        for item in regional:
                            html.append("<tr>" f"<td>{escape(str(item.get('region_id')))}</td>" f"<td>{escape(str(item.get('bbox')))}</td>" f"<td>{escape(str(item.get('state')))}</td>" f"<td>{escape(str(item.get('supporting_pipeline_ids')))} / {escape(str(item.get('transformation_families')))}</td>" f"<td>{escape(str(item.get('mean_confidence')))}</td>" f"<td>{escape(str(item.get('stability_score')))}</td>" f"<td>{escape(str(item.get('masked_preview')))} {escape(str(item.get('candidate_hash')))}</td>" f"<td>{escape(str(item.get('selection_reasons')))}</td></tr>")
                        html.append("</table>")

                if image_manipulation:
                    ela = image_manipulation.get("ela", {})
                    jpeg = image_manipulation.get("jpeg", {})
                    noise = image_manipulation.get("noise", {})
                    sharpness = image_manipulation.get("sharpness", {})
                    alpha = image_manipulation.get("alpha", {})
                    resampling = image_manipulation.get(
                        "resampling",
                        {},
                    )
                    copy_move = image_manipulation.get(
                        "copy_move",
                        {},
                    )
                    html.append(
                        "<table>"
                        "<tr><th>Signal</th><th>Status</th>"
                        "<th>Wert</th><th>Grund</th></tr>"
                        "<tr><td>ELA</td>"
                        f"<td>{escape(str(ela.get('state')))}</td>"
                        f"<td>mean {escape(str(ela.get('mean_difference', 0)))}; "
                        f"p95 {escape(str(ela.get('p95_difference', 0)))}; "
                        f"max {escape(str(ela.get('max_difference', 0)))}</td>"
                        f"<td>{escape(str(ela.get('reason_code', '')))}</td></tr>"
                        "<tr><td>JPEG</td>"
                        f"<td>{escape(str(jpeg.get('state')))}</td>"
                        f"<td>grid {escape(str(jpeg.get('block_grid_score', 0)))}; "
                        f"recompression {escape(str(jpeg.get('recompression_score', 0)))}; "
                        f"double {escape(str(jpeg.get('possible_double_compression_signal', False)))}</td>"
                        f"<td>{escape(str(jpeg.get('reason_code', '')))}</td></tr>"
                        "<tr><td>Noise</td>"
                        f"<td>{escape(str(noise.get('state')))}</td>"
                        f"<td>{escape(str(noise.get('inconsistency_score', 0)))}</td>"
                        f"<td>{escape(str(noise.get('reason_code', '')))}</td></tr>"
                        "<tr><td>Sharpness</td>"
                        f"<td>{escape(str(sharpness.get('state')))}</td>"
                        f"<td>{escape(str(sharpness.get('inconsistency_score', 0)))}</td>"
                        f"<td>{escape(str(sharpness.get('reason_code', '')))}</td></tr>"
                        "<tr><td>Alpha</td>"
                        f"<td>{escape(str(alpha.get('state')))}</td>"
                        f"<td>ratio {escape(str(alpha.get('non_opaque_pixel_ratio', 0)))}; "
                        f"boundary {escape(str(alpha.get('abrupt_boundary_score', 0)))}</td>"
                        f"<td>{escape(str(alpha.get('reason_code', '')))}</td></tr>"
                        "<tr><td>Resampling</td>"
                        f"<td>{escape(str(resampling.get('state')))}</td>"
                        f"<td>{escape(str(resampling.get('score', 0)))}</td>"
                        f"<td>{escape(str(resampling.get('reason_code', '')))}</td></tr>"
                        "<tr><td>Copy-Move</td>"
                        f"<td>{escape(str(copy_move.get('state')))}</td>"
                        f"<td>{escape(str(copy_move.get('candidate_count', 0)))}</td>"
                        f"<td>{escape(str(copy_move.get('reason_code', '')))}</td></tr>"
                        "</table>"
                    )
                    regions = image_manipulation.get("regions", [])

                    candidates = copy_move.get("candidates", [])
                    if candidates:
                        html.append("<table><tr><th>Candidate</th><th>Source bbox</th><th>Target bbox</th><th>Similarity</th><th>Displacement</th></tr>")
                        for candidate in candidates:
                            html.append("<tr>" f"<td>{escape(str(candidate.get('candidate_id')))}</td>" f"<td>{escape(str(candidate.get('source_bbox')))}</td>" f"<td>{escape(str(candidate.get('target_bbox')))}</td>" f"<td>{escape(str(candidate.get('similarity_score')))}</td>" f"<td>{escape(str(candidate.get('displacement')))}</td></tr>")
                        html.append("</table>")

                    if regions:
                        html.append(
                            "<table>"
                            "<tr><th>Region</th><th>BBox</th>"
                            "<th>Signal</th><th>Score</th>"
                            "<th>Reason</th></tr>"
                        )

                        for region in regions:
                            html.append(
                                "<tr>"
                                f"<td>{escape(str(region.get('region_id')))}</td>"
                                f"<td>{escape(str(region.get('bbox')))}</td>"
                                f"<td>{escape(str(region.get('signal_type')))}</td>"
                                f"<td>{escape(str(region.get('score')))}</td>"
                                f"<td>{escape(str(region.get('reason_code')))}</td>"
                                "</tr>"
                            )

                        html.append("</table>")

            html.append("</ul></div>")

        html.append("</section>")

    for result in results:
        name = escape(result["name"])

        html.append(
            f"<div class='card'><h2>{name}</h2>"
        )

        html.append(
            "<p>"
            f"<span class='badge'>"
            f"Filter: {len(result['filters'])}"
            "</span>"
            f"<span class='badge'>"
            f"OCR: {len(result['ocr'])}"
            "</span>"
            f"<span class='badge'>"
            f"Regionen: {len(result['regions'])}"
            "</span>"
            "</p>"
        )

        if result.get("best"):
            best = result["best"]

            html.append(
                "<h3>Bestes OCR-Ergebnis</h3>"
            )

            html.append(
                "<p>"
                f"Filter: <b>"
                f"{escape(str(best['filter']))}"
                "</b> | "
                f"PSM: <b>{best['psm']}</b> | "
                f"Score: <b>{best['score']}</b>"
                "</p>"
            )

            html.append(
                "<p>OCR-Textinhalte werden aus "
                "Datenschutzgruenden nicht im Report angezeigt.</p>"
            )

        html.append(
            "<h3>Filterbilder</h3>"
            "<div class='grid'>"
        )

        for filter_name in result["filters"]:
            relative = (
                "../output/work/"
                f"{safe_name(result['name'])}/"
                f"{filter_name}.png"
            )

            html.append(
                "<div>"
                f"<p>{escape(filter_name)}</p>"
                f"<a href='{relative}'>"
                f"<img src='{relative}'>"
                "</a>"
                "</div>"
            )

        html.append("</div></div>")

    html.append("</body></html>")

    temporary.write_text(
        "\n".join(html),
        encoding="utf-8",
    )

    os.replace(temporary, output)

    return output
