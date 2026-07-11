from __future__ import annotations

import hashlib
from collections import Counter
from typing import Any, Mapping, Sequence

from forensic_suite.core.document_results import DocumentAnalysisResult
from forensic_suite.core.forensic_mode import ForensicModePolicy, forensic_mode_policy


INVESTIGATION_SCHEMA = "forensic_investigation_plan_v1"
MAX_INVESTIGATION_ITEMS = 24
MAX_ITEMS_PER_PAGE_CATEGORY = 2
MAX_INVESTIGATION_REFERENCES = 12
MAX_TOP_SUMMARY_REFERENCES = 10

TARGET_TYPES = {
    "document", "page", "image_region", "pdf_object_or_trace",
    "pipeline_candidate_group", "document_history_signal",
    "active_content_signal", "incomplete_analysis_scope",
}

INVESTIGATION_CATEGORIES = {
    "inspect_recoverable_pdf_text", "review_possible_visual_redaction",
    "inspect_cross_page_pattern", "review_document_revision_history",
    "inspect_embedded_or_active_content", "review_image_recoverability_candidate",
    "review_image_manipulation_region", "validate_conflicting_evidence",
    "complete_missing_analysis", "validate_export_or_integrity",
}

PRIORITY_LEVELS = {"informational", "low", "medium", "high", "urgent_review"}

CERTAINTY_NOTICE = (
    "This investigation plan prioritizes what to inspect first. It is not "
    "proof, a legal conclusion, an attribution of intent, or a substitute "
    "for human review. Urgent review means inspect first, not most likely true."
)


def _integer(value: Any) -> int:
    try:
        return max(0, min(100, int(value)))
    except (TypeError, ValueError, OverflowError):
        return 0


def _page_integer(value: Any) -> int:
    try:
        return max(0, int(value))
    except (TypeError, ValueError, OverflowError):
        return 0


def _pages(values: Sequence[Any] | None) -> list[int]:
    return sorted({page for page in (_page_integer(value) for value in values or ()) if page >= 1})[:MAX_INVESTIGATION_REFERENCES]


def _level(score: int) -> str:
    if score < 20:
        return "informational"
    if score < 40:
        return "low"
    if score < 60:
        return "medium"
    if score < 80:
        return "high"
    return "urgent_review"


def _stable_id(category: str, target_type: str, pages: Sequence[int], references: Sequence[str]) -> str:
    identity = "|".join((category, target_type, ",".join(map(str, pages)), ",".join(sorted(set(references)))))
    return "investigation:" + hashlib.sha256(identity.encode("utf-8")).hexdigest()[:20]


def _items(document: DocumentAnalysisResult, metadata_key: str, list_key: str) -> list[Mapping[str, Any]]:
    payload = document.metadata.get(metadata_key)
    values = payload.get(list_key, []) if isinstance(payload, Mapping) else []
    return [value for value in values if isinstance(value, Mapping)]


def _confidence_by_domain(document: DocumentAnalysisResult) -> dict[str, Mapping[str, Any]]:
    return {str(item.get("domain", "")): item for item in _items(document, "forensic_confidence", "sections")}


def _correlations_by_category(document: DocumentAnalysisResult) -> dict[str, list[Mapping[str, Any]]]:
    result: dict[str, list[Mapping[str, Any]]] = {}
    for item in _items(document, "forensic_correlations", "correlations"):
        result.setdefault(str(item.get("category", "")), []).append(item)
    return result


def _explanations_by_category(document: DocumentAnalysisResult) -> dict[str, list[Mapping[str, Any]]]:
    result: dict[str, list[Mapping[str, Any]]] = {}
    for item in _items(document, "forensic_explanations", "explanations"):
        result.setdefault(str(item.get("category", "")), []).append(item)
    return result


def _references(correlations: Sequence[Mapping[str, Any]], key: str) -> list[str]:
    return sorted({str(value) for item in correlations for value in (item.get(key, []) if isinstance(item.get(key), list) else []) if value})[:MAX_INVESTIGATION_REFERENCES]


def _priority(
    *, base_value: int, confidence: Mapping[str, Any] | None,
    correlations: Sequence[Mapping[str, Any]], trace_count: int = 0,
    repeated_pages: int = 0, incomplete_value: int = 0,
) -> tuple[int, dict[str, int]]:
    confidence_score = _integer(confidence.get("score")) if isinstance(confidence, Mapping) else 0
    correlation_score = max((_integer(item.get("score")) for item in correlations), default=0)
    independence = max((_integer(item.get("independence_score")) for item in correlations), default=0)
    data_quality = _integer(confidence.get("data_quality")) if isinstance(confidence, Mapping) else 0
    contradiction = _integer(confidence.get("contradiction_alternative_penalty")) if isinstance(confidence, Mapping) else 0
    unsupported = _integer(confidence.get("unsupported_scope_penalty")) if isinstance(confidence, Mapping) else 0
    uncertainty = _integer(confidence.get("uncertainty")) if isinstance(confidence, Mapping) else 100
    trace_bonus = min(12, max(0, trace_count) * 3)
    repeat_bonus = min(10, max(0, repeated_pages - 1) * 4)
    # Review value is separate from certainty. Incomplete analysis can receive
    # a high base value even when evidence strength is low. Duplicate nodes do
    # not add: confidence, correlation and independence enter by bounded max.
    raw = (
        base_value * 0.35 + confidence_score * 0.25
        + correlation_score * 0.15 + independence * 0.10
        + data_quality * 0.05 + trace_bonus + repeat_bonus
        + incomplete_value * 0.35
        - contradiction * 0.12 - unsupported * 0.10
        - max(0, uncertainty - 60) * 0.05
    )
    score = max(0, min(100, round(raw)))
    return score, {
        "base_review_value": base_value,
        "confidence_contribution": confidence_score,
        "correlation_contribution": correlation_score,
        "independence_contribution": independence,
        "traceability_bonus": trace_bonus,
        "repeated_page_bonus": repeat_bonus,
        "contradiction_penalty": contradiction,
        "unsupported_scope_penalty": unsupported,
        "uncertainty": uncertainty,
    }


def _make(
    *, category: str, title: str, target_type: str, pages: Sequence[int],
    regions_or_objects: Sequence[str], confidence: Mapping[str, Any] | None,
    correlations: Sequence[Mapping[str, Any]], explanations: Sequence[Mapping[str, Any]],
    observed: Sequence[str], reason: str, action: str, expected_value: str,
    limitations: Sequence[str], completion: Sequence[str], base_value: int,
    trace_count: int = 0, repeated_pages: int = 0, incomplete_value: int = 0,
) -> dict[str, Any]:
    safe_pages = _pages(pages)
    safe_refs = sorted({str(value)[:160] for value in regions_or_objects if value})[:MAX_INVESTIGATION_REFERENCES]
    score, metrics = _priority(
        base_value=base_value, confidence=confidence, correlations=correlations,
        trace_count=trace_count, repeated_pages=repeated_pages,
        incomplete_value=incomplete_value,
    )
    confidence_ids = [str(confidence.get("id", ""))] if isinstance(confidence, Mapping) and confidence.get("id") else []
    correlation_ids = sorted({str(item.get("id", "")) for item in correlations if item.get("id")})[:MAX_INVESTIGATION_REFERENCES]
    explanation_ids = sorted({str(item.get("id", "")) for item in explanations if item.get("id")})[:MAX_INVESTIGATION_REFERENCES]
    evidence_ids = sorted(set(
        _references(correlations, "supporting_evidence_node_ids")
        + [str(value) for item in explanations for value in (item.get("supporting_evidence_node_ids", []) if isinstance(item.get("supporting_evidence_node_ids"), list) else [])]
    ))[:MAX_INVESTIGATION_REFERENCES]
    return {
        "id": _stable_id(category, target_type, safe_pages, safe_refs),
        "rank": 0, "priority_score": score, "priority_level": _level(score),
        "category": category, "title": title, "review_target_type": target_type,
        "document_reference": "document", "related_pages": safe_pages,
        "related_regions_or_objects": safe_refs,
        "supporting_confidence_ids": confidence_ids,
        "supporting_correlation_ids": correlation_ids,
        "supporting_explanation_ids": explanation_ids,
        "supporting_evidence_node_ids": evidence_ids,
        "observed_facts": [str(value)[:500] for value in observed],
        "reason_for_priority": reason,
        "recommended_review_action": action,
        "expected_review_value": expected_value,
        "limitations": [str(value)[:500] for value in limitations] or ["The item requires contextual human review."],
        "completion_criteria": [str(value)[:300] for value in completion] or ["Human review recorded without a legal or intent conclusion."],
        "priority_metrics": metrics,
        "certainty_notice": CERTAINTY_NOTICE,
    }


def _pdf_candidates(document: DocumentAnalysisResult, confidence: Mapping[str, Mapping[str, Any]], correlations: Mapping[str, list[Mapping[str, Any]]], explanations: Mapping[str, list[Mapping[str, Any]]]) -> list[dict[str, Any]]:
    output = []
    recovery = document.metadata.get("pdf_recoverability")
    status = str(recovery.get("status", "")) if isinstance(recovery, Mapping) else ""
    pages = _pages(recovery.get("recoverable_pages")) if isinstance(recovery, Mapping) else []
    traces = _integer(recovery.get("trace_count")) if isinstance(recovery, Mapping) else 0
    visual_correlations = correlations.get("visual_redaction_correlation", [])
    domain = confidence.get("pdf_recoverability_confidence")
    if status == "recoverable_text_confirmed" and pages:
        output.append(_make(
            category="inspect_recoverable_pdf_text", title="Inspect surviving PDF text and later-overlay trace",
            target_type="pdf_object_or_trace", pages=pages,
            regions_or_objects=_references(visual_correlations, "supporting_evidence_node_ids"),
            confidence=domain, correlations=visual_correlations,
            explanations=explanations.get("recoverable_pdf_text", []),
            observed=["The source PDF contains surviving text data behind a later visual overlay.", f"Bounded recoverability traces: {traces}."],
            reason="Precise operation ordering and object/page traceability give this review step high technical value.",
            action="Inspect the recoverability trace on each specified page and compare the later overlay order with the surviving text object. Use the existing explicit export flow only in a controlled review location if content inspection is authorized.",
            expected_value="Determine whether the traced PDF objects and overlay ordering match the reported technical recoverability condition.",
            limitations=["This applies only to traced PDF objects and does not mean every redaction is reversible."],
            completion=["Trace manually reviewed.", "Any explicit export reviewed under controlled handling.", "Finding recorded without a legal or intent conclusion."],
            base_value=95, trace_count=traces, repeated_pages=len(pages),
        ))
        output.append(_make(
            category="review_possible_visual_redaction", title="Review possible visual redaction pattern",
            target_type="page", pages=pages, regions_or_objects=[],
            confidence=domain, correlations=visual_correlations,
            explanations=explanations.get("possible_visual_redaction", []),
            observed=["A later visual overlay and surviving PDF text coincide on the referenced page(s)."],
            reason="The combined structure and recoverability signals support prioritized visual-context review.",
            action="Compare page appearance, overlay geometry, and object order in a controlled forensic viewer.",
            expected_value="Classify the overlay as a review-relevant concealment pattern, ordinary layout element, or uncertain.",
            limitations=["The pattern does not establish purpose, actor, or intent."],
            completion=["Overlay context marked reviewed/uncertain.", "No legal or intent conclusion recorded."],
            base_value=78, trace_count=traces, repeated_pages=len(pages),
        ))
    return output


def _correlation_candidates(document: DocumentAnalysisResult, confidence: Mapping[str, Mapping[str, Any]], correlations: Mapping[str, list[Mapping[str, Any]]], explanations: Mapping[str, list[Mapping[str, Any]]]) -> list[dict[str, Any]]:
    output = []
    cross = correlations.get("cross_page_overlay_pattern", [])
    if cross:
        pages = _pages([page for item in cross for page in item.get("related_pages", [])])
        output.append(_make(
            category="inspect_cross_page_pattern", title="Compare repeated overlay pattern across pages",
            target_type="page", pages=pages, regions_or_objects=[],
            confidence=confidence.get("cross_page_pattern_confidence"), correlations=cross,
            explanations=explanations.get("cross_page_pattern", []),
            observed=[f"A comparable overlay/recoverability pattern occurs across pages {pages}."],
            reason="Repeated deterministic support across pages can reveal a document-wide pattern worth reviewing together.",
            action="Compare overlay geometry, object order, and recoverability traces across the grouped pages.",
            expected_value="Determine whether the repeated observations share a technical pattern or arise from a normal template workflow.",
            limitations=["Repetition does not establish a shared purpose or cause."],
            completion=["Grouped pages compared.", "Pattern accepted/rejected/uncertain.", "No legal or intent conclusion."],
            base_value=80, trace_count=len(pages), repeated_pages=len(pages),
        ))
    history = correlations.get("recoverability_history_correlation", [])
    active = correlations.get("active_content_history_correlation", [])
    if history:
        pages = _pages([page for item in history for page in item.get("related_pages", [])])
        output.append(_make(
            category="review_document_revision_history", title="Compare recoverability and document revision history",
            target_type="document_history_signal", pages=pages, regions_or_objects=[],
            confidence=confidence.get("document_history_confidence"), correlations=history,
            explanations=explanations.get("document_history_revision", []),
            observed=["Recoverability and revision or metadata-history signals occur in the same document."],
            reason="Revision context may help determine whether signals belong to the same or different document revisions.",
            action="Compare revision boundaries, xref history, and sanitized metadata timing with the referenced recoverability pages.",
            expected_value="Clarify the temporal relationship between document-history and overlay/recoverability signals.",
            limitations=["The signals may relate to different revisions and do not identify an actor or intent."],
            completion=["Revision/history signals compared.", "Relationship recorded as related/unrelated/uncertain.", "No legal or intent conclusion."],
            base_value=78, trace_count=len(history), repeated_pages=len(pages),
        ))
    if active:
        output.append(_make(
            category="inspect_embedded_or_active_content", title="Inspect active-content and attachment inventory",
            target_type="active_content_signal", pages=[], regions_or_objects=[],
            confidence=confidence.get("document_history_confidence"), correlations=active,
            explanations=explanations.get("embedded_or_active_content", []),
            observed=["Active-content or embedded-file markers occur with document-history signals."],
            reason="The combination expands controlled review scope even though the structures may be legitimate and unrelated.",
            action="Inspect the attachment/action inventory without executing actions or opening embedded content, then compare revision boundaries.",
            expected_value="Confirm the bounded inventory and determine which references require separate controlled handling.",
            limitations=["Markers do not show execution, harm, cause, actor, or intent."],
            completion=["Active content inventory reviewed.", "Referenced items classified for follow-up without execution.", "No legal or intent conclusion."],
            base_value=72, trace_count=len(active),
        ))
    return output


def _image_candidates(document: DocumentAnalysisResult, confidence: Mapping[str, Mapping[str, Any]], correlations: Mapping[str, list[Mapping[str, Any]]], explanations: Mapping[str, list[Mapping[str, Any]]]) -> list[dict[str, Any]]:
    output = []
    recovery = correlations.get("image_recoverability_consensus", [])
    if recovery:
        for item in recovery:
            pages = _pages(item.get("related_pages"))
            output.append(_make(
                category="review_image_recoverability_candidate", title="Review deterministic OCR candidate consensus",
                target_type="pipeline_candidate_group", pages=pages,
                regions_or_objects=item.get("related_regions_or_objects", []) if isinstance(item.get("related_regions_or_objects"), list) else [],
                confidence=confidence.get("image_recoverability_confidence"), correlations=[item],
                explanations=[value for value in explanations.get("image_recoverability_candidate", []) if not pages or any(page in _pages(value.get("related_pages")) for page in pages)],
                observed=["One or more deterministic image-enhancement pipelines produced an OCR review candidate."],
                reason="Cross-family consistency can provide high review value, while isolated candidates remain lower priority.",
                action="Inspect the regional image recoverability comparison and review cross-family OCR consistency. OCR is not confirmed recovery.",
                expected_value="Mark the candidate region accepted, rejected, or uncertain after source-image comparison.",
                limitations=["OCR agreement can reproduce shared artifacts or bias and is not confirmed recovery."],
                completion=["Candidate region marked accepted/rejected/uncertain.", "Cross-family consistency reviewed.", "No recovery guarantee recorded."],
                base_value=74, trace_count=len(item.get("related_regions_or_objects", [])),
            ))
    manipulation = correlations.get("image_manipulation_multi_signal", [])
    for item in manipulation:
        pages = _pages(item.get("related_pages"))
        regions = item.get("related_regions_or_objects", []) if isinstance(item.get("related_regions_or_objects"), list) else []
        output.append(_make(
            category="review_image_manipulation_region", title="Review independent image inconsistency signals",
            target_type="image_region" if regions else "page", pages=pages,
            regions_or_objects=regions,
            confidence=confidence.get("image_manipulation_review_confidence"), correlations=[item],
            explanations=[value for value in explanations.get("image_manipulation_review", []) if not pages or any(page in _pages(value.get("related_pages")) for page in pages)],
            observed=[f"Multiple image-analysis families support review on page(s) {pages}."],
            reason="Independent inconsistency families and traceable regions increase review value without proving manipulation.",
            action="Compare the referenced regions with acquisition history, known processing, and the controlled image export when explicitly created.",
            expected_value="Classify each region as explained by normal processing, review-relevant, or uncertain.",
            limitations=["Statistical image signals do not establish manipulation, authorship, cause, or intent."],
            completion=["Candidate region marked accepted/rejected/uncertain.", "Controlled export integrity hashes checked if used.", "No manipulation conclusion recorded from statistics alone."],
            base_value=76, trace_count=len(regions),
        ))
    return output


def _completion_candidates(document: DocumentAnalysisResult, confidence: Mapping[str, Mapping[str, Any]], correlations: Mapping[str, list[Mapping[str, Any]]], explanations: Mapping[str, list[Mapping[str, Any]]]) -> list[dict[str, Any]]:
    output = []
    incomplete = correlations.get("incomplete_scope_correlation", [])
    overall = confidence.get("overall_document_review_confidence")
    if incomplete or (isinstance(overall, Mapping) and _integer(overall.get("analysis_coverage")) < 100):
        pages = sorted(set(document.missing_pages) | {page.page_number for page in document.pages if page.errors})
        output.append(_make(
            category="complete_missing_analysis", title="Complete missing or unsupported analysis",
            target_type="incomplete_analysis_scope", pages=pages, regions_or_objects=[],
            confidence=overall, correlations=incomplete,
            explanations=explanations.get("incomplete_analysis_scope", []),
            observed=[f"Missing or error pages: {pages}.", "One or more module/page combinations may be unsupported or incomplete."],
            reason="Completing coverage can have high review value even when current evidence strength is low.",
            action="Analyze missing pages and rerun unsupported modules with an appropriate deeper preset or controlled specialist tool.",
            expected_value="Reduce uncertainty and prevent uncovered areas from being interpreted as evidence of absence.",
            limitations=["Completion priority reflects missing information, not suspicion or likelihood."],
            completion=["Missing page analyzed.", "Unsupported module rerun or limitation documented.", "Coverage status updated."],
            base_value=75, incomplete_value=100, trace_count=len(pages),
        ))
    confidence_sections = list(confidence.values())
    contradictory = [item for item in confidence_sections if _integer(item.get("contradiction_alternative_penalty")) >= 10]
    if contradictory:
        output.append(_make(
            category="validate_conflicting_evidence", title="Validate contradictory or alternative evidence",
            target_type="document", pages=[], regions_or_objects=[],
            confidence=overall, correlations=[], explanations=[],
            observed=[f"Confidence sections with material contradiction/alternative penalties: {len(contradictory)}."],
            reason="Resolving conflicts can materially change review priority and prevents over-reliance on one signal.",
            action="Validate contradictory signals manually against source context and record which hypothesis remains supported, rejected, or uncertain.",
            expected_value="Resolve or explicitly preserve uncertainty around competing technical interpretations.",
            limitations=["A contradiction may reflect normal processing rather than a forensic issue."],
            completion=["Contradiction resolved or documented as unresolved.", "Alternative hypothesis reviewed.", "No legal or intent conclusion."],
            base_value=70, trace_count=len(contradictory),
        ))
    if any(item["category"] in {"inspect_recoverable_pdf_text", "review_image_recoverability_candidate", "review_image_manipulation_region"} for item in output):
        pass
    return output


def _integrity_candidate(candidates: Sequence[Mapping[str, Any]], confidence: Mapping[str, Mapping[str, Any]]) -> list[dict[str, Any]]:
    export_related = [item for item in candidates if item.get("category") in {"inspect_recoverable_pdf_text", "review_image_recoverability_candidate", "review_image_manipulation_region"}]
    if not export_related:
        return []
    return [_make(
        category="validate_export_or_integrity", title="Validate controlled review artifact integrity",
        target_type="document", pages=sorted({page for item in export_related for page in item.get("related_pages", [])}),
        regions_or_objects=[], confidence=confidence.get("overall_document_review_confidence"),
        correlations=[], explanations=[],
        observed=["One or more recommended review steps may use an existing explicit export flow."],
        reason="Integrity validation preserves traceability when a controlled export is explicitly created.",
        action="Confirm artifact integrity hashes and review the controlled export location before and after inspection.",
        expected_value="Establish that the reviewed artifact matches the explicitly exported analysis output.",
        limitations=["No export is created automatically by the investigation plan."],
        completion=["Export reviewed if explicitly created.", "Artifact integrity hashes confirmed.", "Handling location documented."],
        base_value=42,
    )]


def _merge(candidates: Sequence[Mapping[str, Any]]) -> list[dict[str, Any]]:
    merged: dict[tuple[str, str, tuple[int, ...], tuple[str, ...]], dict[str, Any]] = {}
    for raw in candidates:
        item = dict(raw)
        key = (
            str(item.get("category")), str(item.get("review_target_type")),
            tuple(_pages(item.get("related_pages"))),
            tuple(sorted(str(value) for value in item.get("related_regions_or_objects", []))),
        )
        existing = merged.get(key)
        if existing is None:
            merged[key] = item
            continue
        existing["priority_score"] = max(_integer(existing.get("priority_score")), _integer(item.get("priority_score")))
        existing["priority_level"] = _level(existing["priority_score"])
        for field in ("supporting_confidence_ids", "supporting_correlation_ids", "supporting_explanation_ids", "supporting_evidence_node_ids", "observed_facts", "limitations", "completion_criteria"):
            existing[field] = sorted(set(existing.get(field, [])) | set(item.get(field, [])))[:MAX_INVESTIGATION_REFERENCES]
    return list(merged.values())


def generate_investigation_plan(document: DocumentAnalysisResult, *, mode_policy: ForensicModePolicy | None = None) -> dict[str, Any]:
    policy = mode_policy or forensic_mode_policy()
    confidence = _confidence_by_domain(document)
    correlations = _correlations_by_category(document)
    explanations = _explanations_by_category(document)
    candidates = (
        _pdf_candidates(document, confidence, correlations, explanations)
        + _correlation_candidates(document, confidence, correlations, explanations)
        + _image_candidates(document, confidence, correlations, explanations)
        + _completion_candidates(document, confidence, correlations, explanations)
    )
    candidates += _integrity_candidate(candidates, confidence)
    ordered = sorted(_merge(candidates), key=lambda item: (-_integer(item.get("priority_score")), str(item.get("category")), str(item.get("id"))))
    page_category_counts: Counter[tuple[int, str]] = Counter()
    selected = []
    for item in ordered:
        if len(selected) >= MAX_INVESTIGATION_ITEMS:
            break
        keys = [(page, str(item["category"])) for page in item.get("related_pages", [])]
        if any(page_category_counts[key] >= MAX_ITEMS_PER_PAGE_CATEGORY for key in keys):
            continue
        selected.append(item)
        page_category_counts.update(keys)
    for rank, item in enumerate(selected, 1):
        item["rank"] = rank
    priority_counts = Counter(str(item["priority_level"]) for item in selected)
    category_counts = Counter(str(item["category"]) for item in selected)
    target_counts = Counter(str(item["review_target_type"]) for item in selected)
    page_scores: Counter[int] = Counter()
    region_scores: Counter[str] = Counter()
    for item in selected:
        for page in item.get("related_pages", []):
            page_scores[int(page)] += _integer(item.get("priority_score"))
        for region in item.get("related_regions_or_objects", []):
            region_scores[str(region)] += _integer(item.get("priority_score"))
    summary = {
        "total_items": len(selected),
        "counts_by_priority": dict(sorted(priority_counts.items())),
        "counts_by_category": dict(sorted(category_counts.items())),
        "counts_by_target_type": dict(sorted(target_counts.items())),
        "top_pages": [page for page, _ in sorted(page_scores.items(), key=lambda pair: (-pair[1], pair[0]))[:MAX_TOP_SUMMARY_REFERENCES]],
        "top_regions": [region for region, _ in sorted(region_scores.items(), key=lambda pair: (-pair[1], pair[0]))[:MAX_TOP_SUMMARY_REFERENCES]],
        "incomplete_analysis_count": category_counts.get("complete_missing_analysis", 0),
        "contradiction_review_count": category_counts.get("validate_conflicting_evidence", 0),
        "estimated_review_workload_minutes": min(240, sum(12 if item["priority_level"] in {"high", "urgent_review"} else 7 for item in selected)),
        "certainty_notice": CERTAINTY_NOTICE,
    }
    return {"schema": INVESTIGATION_SCHEMA, "mode": policy.mode, "item_count": len(selected), "items": selected, "summary": summary,
        "limits": {"max_items": MAX_INVESTIGATION_ITEMS, "max_per_page_category": MAX_ITEMS_PER_PAGE_CATEGORY}, "certainty_notice": CERTAINTY_NOTICE}


def sanitized_investigation_plan(value: Mapping[str, Any] | None) -> dict[str, Any] | None:
    if not isinstance(value, Mapping) or not isinstance(value.get("items"), list):
        return None
    policy = forensic_mode_policy(forensic_mode=str(value.get("mode")) == "forensic")
    safe = []
    for raw in value["items"][:MAX_INVESTIGATION_ITEMS]:
        if not isinstance(raw, Mapping) or str(raw.get("category")) not in INVESTIGATION_CATEGORIES or str(raw.get("review_target_type")) not in TARGET_TYPES or str(raw.get("priority_level")) not in PRIORITY_LEVELS:
            continue
        item = {key: raw.get(key) for key in ("id", "rank", "priority_score", "priority_level", "category", "title", "review_target_type", "document_reference", "related_pages", "observed_facts", "reason_for_priority", "recommended_review_action", "expected_review_value", "limitations", "completion_criteria", "certainty_notice")}
        item["related_pages"] = _pages(item.get("related_pages") if isinstance(item.get("related_pages"), list) else [])
        for key in ("observed_facts", "limitations", "completion_criteria"):
            values = item.get(key)
            item[key] = [str(entry)[:500] for entry in values[:MAX_INVESTIGATION_REFERENCES]] if isinstance(values, list) else []
        for key in ("supporting_confidence_ids", "supporting_correlation_ids", "supporting_explanation_ids", "supporting_evidence_node_ids", "related_regions_or_objects"):
            values = raw.get(key)
            item[key] = [str(entry)[:160] for entry in values[:MAX_INVESTIGATION_REFERENCES]] if policy.enabled and isinstance(values, list) else []
        if policy.enabled and isinstance(raw.get("priority_metrics"), Mapping):
            item["priority_metrics"] = {str(key)[:80]: _integer(metric) for key, metric in list(raw["priority_metrics"].items())[:12]}
        safe.append(item)
    raw_summary = value.get("summary") if isinstance(value.get("summary"), Mapping) else {}
    summary = {
        "total_items": len(safe),
        "counts_by_priority": dict(raw_summary.get("counts_by_priority", {})) if isinstance(raw_summary.get("counts_by_priority"), Mapping) else {},
        "counts_by_category": dict(raw_summary.get("counts_by_category", {})) if isinstance(raw_summary.get("counts_by_category"), Mapping) else {},
        "counts_by_target_type": dict(raw_summary.get("counts_by_target_type", {})) if isinstance(raw_summary.get("counts_by_target_type"), Mapping) else {},
        "top_pages": _pages(raw_summary.get("top_pages") if isinstance(raw_summary.get("top_pages"), list) else []),
        "top_regions": [str(value)[:160] for value in raw_summary.get("top_regions", [])[:MAX_TOP_SUMMARY_REFERENCES]] if policy.enabled and isinstance(raw_summary.get("top_regions"), list) else [],
        "incomplete_analysis_count": _integer(raw_summary.get("incomplete_analysis_count")),
        "contradiction_review_count": _integer(raw_summary.get("contradiction_review_count")),
        "estimated_review_workload_minutes": min(240, max(0, int(raw_summary.get("estimated_review_workload_minutes", 0)))),
        "certainty_notice": CERTAINTY_NOTICE,
    }
    return {"schema": INVESTIGATION_SCHEMA, "mode": policy.mode, "item_count": len(safe), "items": safe, "summary": summary,
        "limits": {"max_items": MAX_INVESTIGATION_ITEMS, "max_per_page_category": MAX_ITEMS_PER_PAGE_CATEGORY}, "certainty_notice": CERTAINTY_NOTICE}
