from __future__ import annotations

import hashlib
from collections import Counter
from typing import Any, Mapping, Sequence

from forensic_suite.core.document_results import DocumentAnalysisResult
from forensic_suite.core.forensic_mode import ForensicModePolicy, forensic_mode_policy


CORRELATION_SCHEMA = "forensic_correlations_v1"
MAX_CORRELATIONS_PER_DOCUMENT = 16
MAX_CORRELATIONS_PER_PAGE = 4
MAX_CORRELATION_REFERENCES = 12
MAX_FAMILY_CONTRIBUTION = 1

CORRELATION_CATEGORIES = {
    "visual_redaction_correlation",
    "recoverability_history_correlation",
    "cross_page_overlay_pattern",
    "image_recoverability_consensus",
    "image_manipulation_multi_signal",
    "recoverability_manipulation_overlap",
    "incomplete_scope_correlation",
    "active_content_history_correlation",
}

CORRELATION_STATES = {
    "isolated_signal",
    "weak_correlation",
    "multi_signal_review",
    "independent_support",
    "strong_review_priority",
}

FAMILY_MODULE = {
    "pdf_structure": "pdf_structure",
    "pdf_recoverability": "pdf_recoverability",
    "pdf_risk": "pdf_risk_scoring",
    "document_revision": "document_history",
    "metadata_history": "document_history",
    "active_content": "document_history",
    "ocr_pipeline": "image_recoverability",
    "ocr_cross_family": "pipeline_competition",
    "image_ela": "image_manipulation",
    "image_jpeg": "image_manipulation",
    "image_noise": "image_manipulation",
    "image_sharpness": "image_manipulation",
    "image_resampling": "image_manipulation",
    "image_alpha": "image_manipulation",
    "image_copy_move": "image_manipulation",
    "cross_page": "document_aggregation",
    "analysis_scope": "document_aggregation",
    "explanation": "forensic_explanations",
}

CERTAINTY_NOTICE = (
    "A correlation is a deterministic review-priority aid, not proof, "
    "not a legal conclusion, and not an attribution of intent."
)


def _integer(value: Any) -> int:
    try:
        return max(0, int(value))
    except (TypeError, ValueError, OverflowError):
        return 0


def _pages(values: Sequence[Any] | None) -> list[int]:
    return sorted({page for page in (_integer(value) for value in values or ()) if page >= 1})[:MAX_CORRELATION_REFERENCES]


def _explanations(document: DocumentAnalysisResult) -> dict[str, list[str]]:
    payload = document.metadata.get("forensic_explanations")
    items = payload.get("explanations", []) if isinstance(payload, Mapping) else []
    result: dict[str, list[str]] = {}
    for item in items:
        if not isinstance(item, Mapping):
            continue
        result.setdefault(str(item.get("category", "")), []).append(str(item.get("id", "")))
    return result


def _explanation_ids_for_page(
    document: DocumentAnalysisResult,
    category: str,
    page_number: int,
) -> list[str]:
    payload = document.metadata.get("forensic_explanations")
    items = payload.get("explanations", []) if isinstance(payload, Mapping) else []
    return [
        str(item.get("id", ""))
        for item in items
        if isinstance(item, Mapping)
        and str(item.get("category", "")) == category
        and page_number in _pages(
            item.get("related_pages")
            if isinstance(item.get("related_pages"), list)
            else []
        )
    ]


def _stable_id(category: str, pages: Sequence[int], families: Sequence[str], regions: Sequence[str]) -> str:
    identity = "|".join((category, ",".join(map(str, pages)), ",".join(sorted(set(families))), ",".join(sorted(set(regions)))))
    return "correlation:" + hashlib.sha256(identity.encode("utf-8")).hexdigest()[:20]


def _state(score: int, independence: int) -> str:
    if independence <= 1:
        return "isolated_signal"
    if score < 40:
        return "weak_correlation"
    if score < 60:
        return "multi_signal_review"
    if score < 80:
        return "independent_support"
    return "strong_review_priority"


def _confidence(state: str) -> str:
    return {
        "isolated_signal": "low",
        "weak_correlation": "low",
        "multi_signal_review": "medium",
        "independent_support": "medium",
        "strong_review_priority": "high",
    }[state]


def _group(
    *, category: str, families: Sequence[str], evidence_ids: Sequence[str],
    explanation_ids: Sequence[str], pages: Sequence[int], regions: Sequence[str],
    observed: Sequence[str], interpretation: str, alternatives: Sequence[str],
    limitations: Sequence[str], action: str, traceability: int = 0,
    repeated_support: int = 0, incomplete_penalty: int = 0,
    unsupported_penalty: int = 0, spatial_penalty: int = 0,
) -> dict[str, Any]:
    safe_families = sorted({family for family in families if family in FAMILY_MODULE})
    modules = sorted({FAMILY_MODULE[family] for family in safe_families})
    safe_pages = _pages(pages)
    safe_regions = sorted({str(value)[:120] for value in regions if value})[:MAX_CORRELATION_REFERENCES]
    # Each family and module contributes at most once. Repeated nodes add only
    # a small bounded traceability bonus and cannot inflate independence.
    independence = min(100, len(safe_families) * 12 + len(modules) * 8)
    score = 12 + len(safe_families) * 10 + len(modules) * 7
    score += min(12, max(0, traceability) * 2)
    score += min(8, max(0, repeated_support) * 2)
    score -= min(30, max(0, incomplete_penalty))
    score -= min(20, max(0, unsupported_penalty))
    score -= min(20, max(0, spatial_penalty))
    score = min(100, max(0, score))
    state = _state(score, len(safe_families))
    return {
        "id": _stable_id(category, safe_pages, safe_families, safe_regions),
        "category": category,
        "state": state,
        "score": score,
        "confidence": _confidence(state),
        "independence_score": independence,
        "independent_family_count": len(safe_families),
        "independent_module_count": len(modules),
        "supporting_evidence_node_ids": sorted({str(value)[:160] for value in evidence_ids if value})[:MAX_CORRELATION_REFERENCES],
        "supporting_explanation_ids": sorted({str(value)[:160] for value in explanation_ids if value})[:MAX_CORRELATION_REFERENCES],
        "source_modules": modules,
        "signal_families": safe_families,
        "related_pages": safe_pages,
        "related_regions_or_objects": safe_regions,
        "observed_facts": [str(value)[:500] for value in observed] or ["A bounded technical signal was recorded."],
        "interpretation": interpretation,
        "alternative_explanations": [str(value)[:500] for value in alternatives] or ["An ordinary processing workflow may produce similar signals."],
        "limitations": [str(value)[:500] for value in limitations] or ["Correlation does not establish cause or intent."],
        "recommended_review_action": action,
        "certainty_notice": CERTAINTY_NOTICE,
    }


def _pdf_groups(document: DocumentAnalysisResult, explanation_ids: Mapping[str, list[str]]) -> list[dict[str, Any]]:
    recovery = document.metadata.get("pdf_recoverability")
    if not isinstance(recovery, Mapping) or recovery.get("status") != "recoverable_text_confirmed":
        return []
    pages = _pages(recovery.get("recoverable_pages"))
    trace_count = _integer(recovery.get("trace_count")) or _integer(recovery.get("fragment_count"))
    page_nodes = [f"page:{page}:recoverability:recoverable_text_confirmed" for page in pages]
    structure_nodes = [f"page:{page}:pdf_structure:text_overlay" for page in pages]
    risk_nodes = [f"page:{page}:risk:pdf_structure" for page in pages]
    output = [_group(
        category="visual_redaction_correlation",
        families=["pdf_structure", "pdf_recoverability", "pdf_risk", "explanation"],
        evidence_ids=structure_nodes + page_nodes + risk_nodes + ["document:recoverability:recoverable_text_confirmed", "document:risk:pdf_structure"],
        explanation_ids=explanation_ids.get("recoverable_pdf_text", []) + explanation_ids.get("possible_visual_redaction", []),
        pages=pages, regions=[], traceability=trace_count, repeated_support=len(pages),
        observed=["A later visual overlay overlaps surviving PDF text data within a traced page region.", f"Ordering/overlap traces were recorded on {len(pages)} page(s)."],
        interpretation="The linked structure and recoverability signals support prioritized review for possible visual redaction.",
        alternatives=["The overlay may be an ordinary layout, annotation, or template element."],
        limitations=["This correlation applies only to traced objects and does not mean that all redactions are reversible."],
        action="Review the linked page, object ordering, overlay geometry, recoverability trace, and risk reasons together.",
    )]
    history = document.metadata.get("document_history")
    if isinstance(history, Mapping):
        revision_fields = ("incremental_revision_count", "previous_xref_pointer_count", "multiple_eof_marker_count")
        metadata_fields = ("metadata_revision_marker_count", "timestamp_inconsistency_count")
        revision_reasons = [field.removesuffix("_count") for field in revision_fields if _integer(history.get(field))]
        metadata_reasons = [field.removesuffix("_count") for field in metadata_fields if _integer(history.get(field))]
        if revision_reasons or metadata_reasons:
            families = ["pdf_recoverability", "pdf_structure", "explanation"]
            if revision_reasons:
                families.append("document_revision")
            if metadata_reasons:
                families.append("metadata_history")
            output.append(_group(
                category="recoverability_history_correlation", families=families,
                evidence_ids=page_nodes + [f"document:history:{reason}" for reason in revision_reasons + metadata_reasons],
                explanation_ids=explanation_ids.get("recoverable_pdf_text", []) + explanation_ids.get("document_history_revision", []),
                pages=pages, regions=[], traceability=trace_count + len(revision_reasons) + len(metadata_reasons),
                observed=["Surviving text and a later overlay were traced.", "Revision or metadata-history signals were also recorded in the document."],
                interpretation="The overlay and document-history signals may relate to different document revisions.",
                alternatives=["Incremental saves, signing, optimization, or conversion can create history signals unrelated to the overlay."],
                limitations=["The correlation does not establish when, why, or by whom either signal was created."],
                action="Compare the recoverability trace with revision boundaries and sanitized metadata timing relationships.",
            ))
    if len(pages) >= 2:
        output.append(_group(
            category="cross_page_overlay_pattern",
            families=["pdf_structure", "pdf_recoverability", "cross_page", "explanation"],
            evidence_ids=structure_nodes + page_nodes + ["cross_page:pdf_multi_page_recoverable_text"],
            explanation_ids=explanation_ids.get("cross_page_pattern", []), pages=pages, regions=[],
            traceability=trace_count, repeated_support=len(pages),
            observed=[f"Comparable later-overlay and retained-text signals occur on pages {pages}."],
            interpretation="The repeated pattern raises document-wide review priority but does not establish a common cause or intent.",
            alternatives=["A shared page template or automated layout workflow can repeat the same structure."],
            limitations=["Repeated geometry does not prove that every overlay has the same purpose."],
            action="Compare overlay geometry, object order, and recoverability traces across the referenced pages.",
        ))
    return output


def _signal_families(manipulation: Mapping[str, Any]) -> list[str]:
    output = []
    for field in ("ela", "jpeg", "noise", "sharpness", "resampling", "alpha", "copy_move"):
        value = manipulation.get(field)
        if not isinstance(value, Mapping):
            continue
        state = str(value.get("state", ""))
        if state in {"", "unsupported", "no_significant_signal", "not_detected"}:
            continue
        if state == "supported" and not _integer(value.get("candidate_count")):
            continue
        output.append(f"image_{field}")
    return output


def _bbox(value: Any) -> tuple[float, float, float, float] | None:
    if not isinstance(value, (list, tuple)) or len(value) != 4:
        return None
    try:
        x, y, width, height = (float(item) for item in value)
    except (TypeError, ValueError, OverflowError):
        return None
    if width <= 0 or height <= 0:
        return None
    return x, y, x + width, y + height


def _overlap(first: Any, second: Any) -> float:
    a = _bbox(first)
    b = _bbox(second)
    if a is None or b is None:
        return 0.0
    area = max(0.0, min(a[2], b[2]) - max(a[0], b[0])) * max(0.0, min(a[3], b[3]) - max(a[1], b[1]))
    minimum = min((a[2] - a[0]) * (a[3] - a[1]), (b[2] - b[0]) * (b[3] - b[1]))
    return area / minimum if minimum > 0 else 0.0


def _image_groups(document: DocumentAnalysisResult, explanation_ids: Mapping[str, list[str]]) -> list[dict[str, Any]]:
    output = []
    for page in sorted(document.pages, key=lambda item: item.page_number):
        recovery = page.metadata.get("image_recoverability")
        if isinstance(recovery, Mapping) and str(recovery.get("status")) in {"weak_candidate", "possible_recovery", "multi_pipeline_support", "review_required"}:
            groups = recovery.get("candidate_groups")
            raw_groups = groups.get("groups", []) if isinstance(groups, Mapping) else []
            family_count = max([_integer(item.get("family_count")) for item in raw_groups if isinstance(item, Mapping)] or [1])
            cross_family = family_count >= 2 or any(isinstance(item, Mapping) and str(item.get("state")) in {"cross_family_support", "strong_review_candidate"} for item in raw_groups)
            supporting_explanations = _explanation_ids_for_page(
                document, "image_recoverability_candidate", page.page_number
            )
            families = ["ocr_pipeline"] + (["ocr_cross_family"] if cross_family else [])
            if supporting_explanations:
                families.append("explanation")
            group_ids = [str(item.get("group_id", "")) for item in raw_groups if isinstance(item, Mapping) and item.get("group_id")]
            output.append(_group(
                category="image_recoverability_consensus", families=families,
                evidence_ids=[f"page:{page.page_number}:image_recoverability:{recovery.get('status')}"] + [f"page:{page.page_number}:pipeline_competition:{group_id}" for group_id in group_ids],
                explanation_ids=supporting_explanations,
                pages=[page.page_number], regions=[], traceability=len(group_ids), repeated_support=family_count,
                observed=[f"OCR candidate support spans {family_count} deterministic transformation family/families."],
                interpretation="The OCR consensus is a review candidate, not confirmed recovery.",
                alternatives=["Several enhancement pipelines can amplify the same compression artifact or OCR bias."],
                limitations=["No raw OCR text or pixels are included, and OCR agreement does not confirm recovery."],
                action="Validate the candidate against the source image and independent acquisition context.",
            ))
        manipulation = page.metadata.get("image_manipulation")
        manipulation_families = _signal_families(manipulation) if isinstance(manipulation, Mapping) else []
        if isinstance(manipulation, Mapping) and str(manipulation.get("status")) in {"weak_review_signal", "review_required", "multiple_inconsistency_signals"}:
            supporting_explanations = _explanation_ids_for_page(
                document, "image_manipulation_review", page.page_number
            )
            correlation_families = list(manipulation_families)
            if supporting_explanations:
                correlation_families.append("explanation")
            output.append(_group(
                category="image_manipulation_multi_signal", families=correlation_families,
                evidence_ids=[f"page:{page.page_number}:image_manipulation:{manipulation.get('status')}"],
                explanation_ids=supporting_explanations, pages=[page.page_number],
                regions=[str(region.get("region_id", "")) for region in manipulation.get("regions", []) if isinstance(region, Mapping)],
                traceability=_integer(manipulation.get("region_count")), repeated_support=len(manipulation_families),
                observed=[f"Image inconsistencies were recorded across {len(manipulation_families)} distinct analysis family/families."],
                interpretation="Multiple image inconsistency families raise review priority. This is not proof of manipulation.",
                alternatives=["Compression, scanning, resizing, denoising, camera processing, or compositing can create similar signals."],
                limitations=["Statistical signals do not establish manipulation, authorship, cause, or intent."],
                action="Review the referenced regions against acquisition history and known processing steps.",
            ))
        if isinstance(recovery, Mapping) and isinstance(manipulation, Mapping):
            recovery_regions = [item for item in recovery.get("regional_candidates", []) if isinstance(item, Mapping)]
            manipulation_regions = [item for item in manipulation.get("regions", []) if isinstance(item, Mapping)]
            overlaps = []
            for candidate in recovery_regions:
                for region in manipulation_regions:
                    ratio = _overlap(candidate.get("bbox"), region.get("bbox"))
                    if ratio >= 0.10:
                        overlaps.append((candidate, region, ratio))
            if overlaps:
                mean_overlap = sum(item[2] for item in overlaps) / len(overlaps)
                spatial_penalty = 15 if mean_overlap < 0.25 else (8 if mean_overlap < 0.50 else 0)
                region_refs = [f"recoverability:{candidate.get('region_id')}|manipulation:{region.get('region_id')}|overlap:{ratio:.3f}" for candidate, region, ratio in overlaps]
                evidence = []
                for candidate, region, _ in overlaps:
                    evidence.extend([f"page:{page.page_number}:regional_recoverability:{candidate.get('region_id')}", f"page:{page.page_number}:image_manipulation_region:{region.get('region_id')}"])
                output.append(_group(
                    category="recoverability_manipulation_overlap",
                    families=["ocr_pipeline", *manipulation_families, "explanation"], evidence_ids=evidence,
                    explanation_ids=explanation_ids.get("image_recoverability_candidate", []) + explanation_ids.get("image_manipulation_review", []),
                    pages=[page.page_number], regions=region_refs, traceability=len(overlaps), repeated_support=1,
                    observed=[f"A recoverability candidate and an image inconsistency region overlap in {len(overlaps)} bounded region pair(s)."],
                    interpretation="The shared region is a review-priority correlation only; it is neither confirmed recovery nor proof of manipulation.",
                    alternatives=["A common high-contrast edge, compression block, or preprocessing artifact can trigger both analyses."],
                    limitations=["Spatial association is approximate and does not establish a causal relationship between signals."],
                    action="Inspect the shared region using the source image, acquisition history, and independent review methods.",
                    spatial_penalty=spatial_penalty,
                ))
    return output


def _history_and_scope_groups(document: DocumentAnalysisResult, explanation_ids: Mapping[str, list[str]]) -> list[dict[str, Any]]:
    output = []
    history = document.metadata.get("document_history")
    if isinstance(history, Mapping):
        revision = [field.removesuffix("_count") for field in ("incremental_revision_count", "previous_xref_pointer_count", "multiple_eof_marker_count", "metadata_revision_marker_count", "timestamp_inconsistency_count") if _integer(history.get(field))]
        active = [field.removesuffix("_count") for field in ("embedded_file_count", "file_attachment_count", "document_action_count", "document_javascript_action_count", "page_action_count", "page_javascript_action_count") if _integer(history.get(field))]
        if revision and active:
            output.append(_group(
                category="active_content_history_correlation", families=["active_content", "document_revision", "explanation"],
                evidence_ids=[f"document:history:{value}" for value in revision + active],
                explanation_ids=explanation_ids.get("embedded_or_active_content", []) + explanation_ids.get("document_history_revision", []),
                pages=[], regions=[], traceability=len(revision) + len(active),
                observed=["Active or embedded-content markers and document-history signals occur in the same PDF."],
                interpretation="These structures may be unrelated but together expand the controlled review scope.",
                alternatives=["Forms, portfolios, signing, and ordinary enterprise workflows can legitimately combine these structures."],
                limitations=["Markers do not show that content executed, was harmful, or was added during a particular revision."],
                action="Inventory referenced objects without executing actions or opening embedded content, then compare revision boundaries.",
            ))
    summary = document.metadata.get("pdf_structure_document_summary")
    unsupported = []
    for page in document.pages:
        for module in ("image_recoverability", "image_manipulation"):
            value = page.metadata.get(module)
            if isinstance(value, Mapping) and str(value.get("status")) == "unsupported":
                unsupported.append(f"page:{page.page_number}:{module}:unsupported")
    incomplete = bool(document.missing_pages) or any(page.errors for page in document.pages) or (isinstance(summary, Mapping) and not bool(summary.get("coverage_complete", True))) or bool(unsupported)
    if incomplete:
        pages = list(document.missing_pages) + [page.page_number for page in document.pages if page.errors]
        output.append(_group(
            category="incomplete_scope_correlation", families=["analysis_scope", "explanation"], evidence_ids=[],
            explanation_ids=explanation_ids.get("incomplete_analysis_scope", []), pages=pages, regions=[],
            observed=[f"Missing or error pages: {_pages(pages)}.", f"Unsupported module/page combinations: {len(unsupported)}."],
            interpretation="Uncovered areas reduce confidence; absence of a finding there must not be treated as evidence of absence.",
            alternatives=["The limitation may result from selection, format support, resource bounds, or a recoverable processing error."],
            limitations=["Correlation conclusions apply only to successfully analyzed pages and supported modules."],
            action="Resolve processing errors or examine unsupported areas with an appropriate controlled tool.",
            incomplete_penalty=15, unsupported_penalty=min(20, len(unsupported) * 5),
        ))
    return output


def generate_forensic_correlations(document: DocumentAnalysisResult, *, mode_policy: ForensicModePolicy | None = None) -> dict[str, Any]:
    policy = mode_policy or forensic_mode_policy()
    explanations = _explanations(document)
    candidates = _pdf_groups(document, explanations) + _image_groups(document, explanations) + _history_and_scope_groups(document, explanations)
    candidates.sort(key=lambda item: (-item["score"], -item["independence_score"], item["category"], item["id"]))
    selected = []
    page_counts: Counter[int] = Counter()
    for item in candidates:
        if len(selected) >= MAX_CORRELATIONS_PER_DOCUMENT:
            break
        if any(page_counts[page] >= MAX_CORRELATIONS_PER_PAGE for page in item["related_pages"]):
            continue
        selected.append(item)
        page_counts.update(item["related_pages"])
    return {"schema": CORRELATION_SCHEMA, "mode": policy.mode, "count": len(selected), "correlations": selected,
        "limits": {"max_per_document": MAX_CORRELATIONS_PER_DOCUMENT, "max_per_page": MAX_CORRELATIONS_PER_PAGE, "max_family_contribution": MAX_FAMILY_CONTRIBUTION},
        "notice": CERTAINTY_NOTICE}


def sanitized_forensic_correlations(value: Mapping[str, Any] | None) -> dict[str, Any] | None:
    if not isinstance(value, Mapping) or not isinstance(value.get("correlations"), list):
        return None
    policy = forensic_mode_policy(forensic_mode=str(value.get("mode")) == "forensic")
    safe = []
    for raw in value["correlations"][:MAX_CORRELATIONS_PER_DOCUMENT]:
        if not isinstance(raw, Mapping) or str(raw.get("category")) not in CORRELATION_CATEGORIES or str(raw.get("state")) not in CORRELATION_STATES:
            continue
        item = {key: raw.get(key) for key in ("id", "category", "state", "score", "confidence", "independence_score", "independent_family_count", "independent_module_count", "source_modules", "signal_families", "related_pages", "observed_facts", "interpretation", "alternative_explanations", "limitations", "recommended_review_action", "certainty_notice")}
        item["related_pages"] = _pages(item.get("related_pages") if isinstance(item.get("related_pages"), list) else [])
        for key in ("source_modules", "signal_families", "observed_facts", "alternative_explanations", "limitations"):
            values = item.get(key)
            item[key] = [str(entry)[:500] for entry in values[:MAX_CORRELATION_REFERENCES]] if isinstance(values, list) else []
        if policy.enabled:
            for key in ("supporting_evidence_node_ids", "supporting_explanation_ids", "related_regions_or_objects"):
                values = raw.get(key)
                item[key] = [str(entry)[:160] for entry in values[:MAX_CORRELATION_REFERENCES]] if isinstance(values, list) else []
        else:
            item["supporting_evidence_node_ids"] = []
            item["supporting_explanation_ids"] = []
            item["related_regions_or_objects"] = []
        safe.append(item)
    return {"schema": CORRELATION_SCHEMA, "mode": policy.mode, "count": len(safe), "correlations": safe,
        "limits": {"max_per_document": MAX_CORRELATIONS_PER_DOCUMENT, "max_per_page": MAX_CORRELATIONS_PER_PAGE, "max_family_contribution": MAX_FAMILY_CONTRIBUTION}, "notice": CERTAINTY_NOTICE}
