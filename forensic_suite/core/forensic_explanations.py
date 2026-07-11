from __future__ import annotations

import hashlib
from collections import Counter
from typing import Any, Mapping, Sequence

from forensic_suite.core.document_results import DocumentAnalysisResult
from forensic_suite.core.forensic_mode import ForensicModePolicy, forensic_mode_policy


EXPLANATION_SCHEMA = "forensic_explanations_v1"
MAX_EXPLANATIONS_PER_DOCUMENT = 20
MAX_EXPLANATIONS_PER_PAGE = 4
MAX_EVIDENCE_REFERENCES = 12

EXPLANATION_CATEGORIES = {
    "recoverable_pdf_text",
    "possible_visual_redaction",
    "document_history_revision",
    "embedded_or_active_content",
    "image_recoverability_candidate",
    "image_manipulation_review",
    "cross_page_pattern",
    "incomplete_analysis_scope",
}

CERTAINTY_NOTICE = (
    "This deterministic technical explanation is not a legal conclusion, "
    "does not attribute intent, and should be reviewed in context."
)


def _integer(value: Any) -> int:
    try:
        return max(0, int(value))
    except (TypeError, ValueError, OverflowError):
        return 0


def _pages(values: Sequence[Any] | None) -> list[int]:
    result = set()
    for value in values or ():
        page = _integer(value)
        if page >= 1:
            result.add(page)
    return sorted(result)[:MAX_EVIDENCE_REFERENCES]


def _stable_id(category: str, pages: Sequence[int], reason_codes: Sequence[str]) -> str:
    identity = "|".join((category, ",".join(map(str, pages)), *sorted(set(reason_codes))))
    return "explanation:" + hashlib.sha256(identity.encode("utf-8")).hexdigest()[:20]


def _item(
    *, category: str, title: str, severity: str, confidence: str,
    summary: str, observed_facts: Sequence[str], interpretation: str,
    evidence_ids: Sequence[str], pages: Sequence[int], alternatives: Sequence[str],
    limitations: Sequence[str], action: str, reason_codes: Sequence[str],
    family_count: int, trace_count: int, penalty: int = 0,
) -> dict[str, Any]:
    safe_pages = _pages(pages)
    safe_ids = sorted({str(value)[:160] for value in evidence_ids if value})[:MAX_EVIDENCE_REFERENCES]
    safe_reasons = sorted({str(value)[:100] for value in reason_codes if value})[:MAX_EVIDENCE_REFERENCES]
    score = min(100, max(0, 20 + min(family_count, 5) * 12 + min(trace_count, 8) * 4 - penalty))
    return {
        "id": _stable_id(category, safe_pages, safe_reasons),
        "title": title,
        "category": category,
        "severity": severity,
        "confidence": confidence,
        "summary": summary,
        "observed_facts": [str(value)[:500] for value in observed_facts] or ["No independently reviewable fact was recorded."],
        "technical_basis": [str(value)[:500] for value in observed_facts] or ["No independently reviewable fact was recorded."],
        "inferred_interpretation": interpretation,
        "supporting_evidence_node_ids": safe_ids,
        "related_pages": safe_pages,
        "alternative_explanations": [str(value)[:500] for value in alternatives] or ["The signal may result from an ordinary document-production workflow."],
        "limitations": [str(value)[:500] for value in limitations] or ["The available technical signals do not establish cause or intent."],
        "recommended_review_action": action,
        "certainty_notice": CERTAINTY_NOTICE,
        "reason_codes": safe_reasons,
        "independent_evidence_category_count": max(0, family_count),
        "traceability_count": max(0, trace_count),
        "rank_score": score,
    }


def _pdf_explanations(document: DocumentAnalysisResult) -> list[dict[str, Any]]:
    output = []
    summary = document.metadata.get("pdf_recoverability")
    if not isinstance(summary, Mapping) or summary.get("status") != "recoverable_text_confirmed":
        return output
    pages = _pages(summary.get("recoverable_pages"))
    page_ids = [f"page:{page}:recoverability:recoverable_text_confirmed" for page in pages]
    trace_count = _integer(summary.get("trace_count")) or _integer(summary.get("fragment_count"))
    facts = [
        "The source PDF still contains text data behind a later visual overlay.",
        f"Confirmed ordering and overlap traces were recorded on {len(pages)} page(s).",
    ]
    common = dict(
        severity="review", confidence="high", observed_facts=facts,
        evidence_ids=page_ids + ["document:recoverability:recoverable_text_confirmed"],
        pages=pages, reason_codes=["recoverable_text_confirmed", "later_overlay_over_text"],
        family_count=2, trace_count=trace_count,
        alternatives=["The overlay may be a layout or annotation element unrelated to redaction."],
        limitations=["This finding applies only to traced PDF text objects and does not mean that all redactions are reversible."],
        action="Inspect the referenced page, text object, overlay object, and operation order in a controlled forensic viewer.",
    )
    output.append(_item(category="recoverable_pdf_text", title="Text data remains behind a later overlay",
        summary="The source PDF still contains text data behind a later visual overlay.",
        interpretation="The retained text object is technically recoverable from the PDF object model within the traced region.", **common))
    output.append(_item(category="possible_visual_redaction", title="Possible visual redaction pattern",
        summary="This supports possible visual redaction.",
        interpretation="The later opaque overlay may visually conceal earlier text while leaving the underlying text data present.", **common))
    if len(pages) >= 2:
        output.append(_item(category="cross_page_pattern", title="Repeated overlay and retained-text pattern",
            severity="review", confidence="medium",
            summary="A comparable later-overlay and retained-text pattern occurs on several pages.",
            observed_facts=[f"Confirmed recoverability traces occur on pages {pages}."],
            interpretation="The repetition supports a document-wide review pattern, but does not establish a common cause or intent.",
            evidence_ids=page_ids + ["cross_page:pdf_multi_page_recoverable_text"], pages=pages,
            alternatives=["A repeated template or automated layout process can create similar overlays across pages."],
            limitations=["Cross-page similarity does not prove that every overlay has the same function or that every covered item is recoverable."],
            action="Compare the referenced overlay geometry and operation ordering across pages.",
            reason_codes=["multi_page_later_overlay_pattern"], family_count=3, trace_count=trace_count))
    return output


def _history_explanations(document: DocumentAnalysisResult) -> list[dict[str, Any]]:
    history = document.metadata.get("document_history")
    if not isinstance(history, Mapping):
        return []
    output = []
    revisions = sum(_integer(history.get(key)) for key in ("incremental_revision_count", "previous_xref_pointer_count", "multiple_eof_marker_count"))
    metadata = sum(_integer(history.get(key)) for key in ("metadata_revision_marker_count", "timestamp_inconsistency_count"))
    if revisions or metadata:
        reasons = [key.removesuffix("_count") for key in ("incremental_revision_count", "previous_xref_pointer_count", "multiple_eof_marker_count", "metadata_revision_marker_count", "timestamp_inconsistency_count") if _integer(history.get(key))]
        ids = [f"document:history:{reason}" for reason in reasons]
        output.append(_item(category="document_history_revision", title="Document revision history signals",
            severity="review", confidence="medium", summary="PDF revision or metadata consistency signals warrant technical history review.",
            observed_facts=[f"Revision-structure signal count: {revisions}.", f"Metadata revision or timestamp inconsistency count: {metadata}."],
            interpretation="The PDF may have passed through incremental saves or metadata-changing workflows.", evidence_ids=ids, pages=[],
            alternatives=["Normal editing, signing, optimization, or conversion software can create incremental revisions and metadata differences."],
            limitations=["Revision structures and metadata inconsistencies do not identify who made a change or why."],
            action="Review revision boundaries, xref chains, and sanitized metadata timing relationships.", reason_codes=reasons,
            family_count=(1 if revisions else 0) + (1 if metadata else 0), trace_count=len(ids)))
    active_fields = ("embedded_file_count", "file_attachment_count", "document_action_count", "document_javascript_action_count", "page_action_count", "page_javascript_action_count")
    reasons = [key.removesuffix("_count") for key in active_fields if _integer(history.get(key))]
    if reasons:
        output.append(_item(category="embedded_or_active_content", title="Embedded or active PDF content markers",
            severity="review", confidence="medium", summary="The PDF contains references to embedded files, actions, or JavaScript markers.",
            observed_facts=[f"Detected marker families: {len(reasons)}; content bodies are not exposed."],
            interpretation="These structures expand the review scope and should be inspected in a controlled environment.",
            evidence_ids=[f"document:history:{reason}" for reason in reasons], pages=[],
            alternatives=["Attachments and actions can be legitimate features of forms, portfolios, or business workflows."],
            limitations=["Markers alone do not show that active content executed or that embedded content is harmful."],
            action="Inventory referenced objects safely without executing actions or opening embedded content.", reason_codes=reasons,
            family_count=len(reasons), trace_count=len(reasons)))
    return output


def _image_explanations(document: DocumentAnalysisResult) -> list[dict[str, Any]]:
    output = []
    for page in sorted(document.pages, key=lambda value: value.page_number):
        recovery = page.metadata.get("image_recoverability")
        if isinstance(recovery, Mapping):
            groups = recovery.get("candidate_groups")
            raw_groups = groups.get("groups", []) if isinstance(groups, Mapping) else []
            cross_family = [group for group in raw_groups if isinstance(group, Mapping) and (_integer(group.get("family_count")) >= 2 or str(group.get("state")) in {"cross_family_support", "strong_review_candidate"})]
            if cross_family or recovery.get("status") == "multi_pipeline_support":
                family_count = max([_integer(group.get("family_count")) for group in cross_family] or [2])
                group_ids = [str(group.get("group_id", "")) for group in cross_family]
                output.append(_item(category="image_recoverability_candidate", title="Cross-family OCR review candidate",
                    severity="review", confidence="medium", summary="OCR consensus is a review candidate, not confirmed recovery.",
                    observed_facts=[f"OCR support was recorded across {family_count} independent transformation families."],
                    interpretation="Independent deterministic enhancement families produced a consistent OCR candidate suitable for human review.",
                    evidence_ids=[f"page:{page.page_number}:pipeline_competition:{group_id}" for group_id in group_ids] + [f"page:{page.page_number}:image_recoverability:{recovery.get('status')}"],
                    pages=[page.page_number], alternatives=["Enhancement pipelines can amplify the same compression artifact or OCR bias."],
                    limitations=["OCR output is not confirmed recovery and the explanation exposes neither OCR text nor pixels."],
                    action="Compare the candidate with the source image and independent acquisition context; validate without relying on OCR alone.",
                    reason_codes=["cross_family_ocr_support"], family_count=family_count, trace_count=len(group_ids) + 1))
        manipulation = page.metadata.get("image_manipulation")
        if isinstance(manipulation, Mapping) and str(manipulation.get("status")) in {"weak_review_signal", "review_required", "multiple_inconsistency_signals"}:
            fields = ("ela", "jpeg", "noise", "sharpness", "alpha", "resampling", "copy_move")
            families = []
            for field in fields:
                signal = manipulation.get(field)
                if not isinstance(signal, Mapping):
                    continue
                state = str(signal.get("state", ""))
                if state not in {"", "unsupported", "no_significant_signal", "not_detected"} and (state != "supported" or _integer(signal.get("candidate_count"))):
                    families.append(field)
            family_count = max(len(families), _integer(manipulation.get("review_signal_count")))
            output.append(_item(category="image_manipulation_review", title="Image inconsistency review signals",
                severity="review", confidence="medium" if family_count >= 2 else "low",
                summary="Image inconsistencies require contextual forensic review.",
                observed_facts=[f"Review signals were recorded across {family_count} independent image-analysis families."],
                interpretation="Several statistical or structural inconsistencies may identify regions for closer review. This is not proof of manipulation.",
                evidence_ids=[f"page:{page.page_number}:image_manipulation:{manipulation.get('status')}"], pages=[page.page_number],
                alternatives=["Compression, resizing, scanning, denoising, compositing, or camera processing can produce similar inconsistencies."],
                limitations=["Statistical image signals cannot by themselves establish manipulation, authorship, cause, or intent."],
                action="Review the referenced regions against acquisition history and known processing steps.",
                reason_codes=[f"{family}_inconsistency" for family in families] or ["weak_image_inconsistency"],
                family_count=family_count, trace_count=_integer(manipulation.get("region_count")), penalty=10 if family_count < 2 else 0))
    return output


def _scope_explanation(document: DocumentAnalysisResult) -> list[dict[str, Any]]:
    summary = document.metadata.get("pdf_structure_document_summary")
    unsupported = []
    for page in document.pages:
        for key in ("image_recoverability", "image_manipulation"):
            value = page.metadata.get(key)
            if isinstance(value, Mapping) and str(value.get("status")) == "unsupported":
                unsupported.append(f"page_{page.page_number}_{key}_unsupported")
    incomplete = bool(document.missing_pages) or any(page.errors for page in document.pages) or (isinstance(summary, Mapping) and not bool(summary.get("coverage_complete", True))) or bool(unsupported)
    if not incomplete:
        return []
    pages = list(document.missing_pages) + [page.page_number for page in document.pages if page.errors]
    return [_item(category="incomplete_analysis_scope", title="Analysis scope is incomplete", severity="info", confidence="high",
        summary="One or more document areas were not fully analyzed or supported.",
        observed_facts=[f"Missing or error pages: {_pages(pages)}.", f"Unsupported analysis areas: {len(unsupported)}."],
        interpretation="Absence of a finding in uncovered areas must not be interpreted as evidence that no issue exists.", evidence_ids=[], pages=pages,
        alternatives=["The limitation may result from format support, resource limits, page selection, or a recoverable processing error."],
        limitations=["Conclusions are limited to successfully analyzed pages and supported analysis families."],
        action="Resolve processing errors or analyze the unsupported areas with an appropriate controlled tool.",
        reason_codes=["incomplete_coverage", *unsupported], family_count=0, trace_count=len(pages), penalty=20)]


def generate_forensic_explanations(document: DocumentAnalysisResult, *, mode_policy: ForensicModePolicy | None = None) -> dict[str, Any]:
    policy = mode_policy or forensic_mode_policy()
    candidates = _pdf_explanations(document) + _history_explanations(document) + _image_explanations(document) + _scope_explanation(document)
    candidates.sort(key=lambda item: (-item["rank_score"], item["category"], item["id"]))
    page_counts: Counter[int] = Counter()
    selected = []
    for item in candidates:
        if len(selected) >= MAX_EXPLANATIONS_PER_DOCUMENT:
            break
        if any(page_counts[page] >= MAX_EXPLANATIONS_PER_PAGE for page in item["related_pages"]):
            continue
        selected.append(item)
        page_counts.update(item["related_pages"])
    return {"schema": EXPLANATION_SCHEMA, "mode": policy.mode, "count": len(selected), "explanations": selected,
        "limits": {"max_per_document": MAX_EXPLANATIONS_PER_DOCUMENT, "max_per_page": MAX_EXPLANATIONS_PER_PAGE},
        "notice": CERTAINTY_NOTICE}


def sanitized_forensic_explanations(value: Mapping[str, Any] | None) -> dict[str, Any] | None:
    if not isinstance(value, Mapping) or not isinstance(value.get("explanations"), list):
        return None
    policy = forensic_mode_policy(forensic_mode=str(value.get("mode")) == "forensic")
    safe = []
    for raw in value["explanations"][:MAX_EXPLANATIONS_PER_DOCUMENT]:
        if not isinstance(raw, Mapping) or str(raw.get("category")) not in EXPLANATION_CATEGORIES:
            continue
        item = {key: raw.get(key) for key in ("id", "title", "category", "severity", "confidence", "summary", "observed_facts", "technical_basis", "inferred_interpretation", "supporting_evidence_node_ids", "related_pages", "alternative_explanations", "limitations", "recommended_review_action", "certainty_notice")}
        item["related_pages"] = _pages(item["related_pages"] if isinstance(item["related_pages"], list) else [])
        for key in ("observed_facts", "technical_basis", "alternative_explanations", "limitations"):
            values = item.get(key)
            item[key] = [str(v)[:500] for v in values[:MAX_EVIDENCE_REFERENCES]] if isinstance(values, list) else []
        ids = item.get("supporting_evidence_node_ids")
        item["supporting_evidence_node_ids"] = [str(v)[:160] for v in ids[:MAX_EVIDENCE_REFERENCES]] if policy.enabled and isinstance(ids, list) else []
        if policy.enabled:
            for key in ("reason_codes", "rank_score", "independent_evidence_category_count", "traceability_count"):
                if key in raw:
                    item[key] = raw[key]
        safe.append(item)
    return {"schema": EXPLANATION_SCHEMA, "mode": policy.mode, "count": len(safe), "explanations": safe,
        "limits": {"max_per_document": MAX_EXPLANATIONS_PER_DOCUMENT, "max_per_page": MAX_EXPLANATIONS_PER_PAGE}, "notice": CERTAINTY_NOTICE}
