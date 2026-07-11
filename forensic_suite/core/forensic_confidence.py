from __future__ import annotations

import hashlib
from typing import Any, Mapping, Sequence

from forensic_suite.core.document_results import DocumentAnalysisResult
from forensic_suite.core.forensic_mode import ForensicModePolicy, forensic_mode_policy


CONFIDENCE_SCHEMA = "forensic_confidence_v1"
MAX_CONFIDENCE_SECTIONS = 6
MAX_CONFIDENCE_REFERENCES = 12
MAX_FACTORS = 10

CONFIDENCE_DOMAINS = (
    "pdf_recoverability_confidence",
    "image_recoverability_confidence",
    "image_manipulation_review_confidence",
    "document_history_confidence",
    "cross_page_pattern_confidence",
    "overall_document_review_confidence",
)

CONFIDENCE_LEVELS = {
    "insufficient_evidence",
    "low",
    "moderate",
    "substantial",
    "high_review_priority",
}

DOMAIN_CORRELATIONS = {
    "pdf_recoverability_confidence": {
        "visual_redaction_correlation",
        "recoverability_history_correlation",
    },
    "image_recoverability_confidence": {
        "image_recoverability_consensus",
        "recoverability_manipulation_overlap",
    },
    "image_manipulation_review_confidence": {
        "image_manipulation_multi_signal",
        "recoverability_manipulation_overlap",
    },
    "document_history_confidence": {
        "recoverability_history_correlation",
        "active_content_history_correlation",
    },
    "cross_page_pattern_confidence": {
        "cross_page_overlay_pattern",
    },
}

DOMAIN_EXPLANATIONS = {
    "pdf_recoverability_confidence": {
        "recoverable_pdf_text",
        "possible_visual_redaction",
    },
    "image_recoverability_confidence": {
        "image_recoverability_candidate",
    },
    "image_manipulation_review_confidence": {
        "image_manipulation_review",
    },
    "document_history_confidence": {
        "document_history_revision",
        "embedded_or_active_content",
    },
    "cross_page_pattern_confidence": {
        "cross_page_pattern",
    },
}

CERTAINTY_NOTICE = (
    "Confidence summarizes deterministic review support and uncertainty. "
    "It is not truth, proof, intent attribution, or legal certainty, and "
    "does not replace the underlying evidence."
)


def _integer(value: Any) -> int:
    try:
        return max(0, min(100, int(value)))
    except (TypeError, ValueError, OverflowError):
        return 0


def _number(value: Any) -> float:
    try:
        number = float(value)
    except (TypeError, ValueError, OverflowError):
        return 0.0
    if not (number == number) or number in {float("inf"), float("-inf")}:
        return 0.0
    return number


def _level(score: int, has_support: bool) -> str:
    if not has_support or score < 20:
        return "insufficient_evidence"
    if score < 40:
        return "low"
    if score < 60:
        return "moderate"
    if score < 80:
        return "substantial"
    return "high_review_priority"


def _stable_id(domain: str) -> str:
    digest = hashlib.sha256(
        f"{CONFIDENCE_SCHEMA}|{domain}".encode("utf-8")
    ).hexdigest()[:20]
    return f"confidence:{digest}"


def _payload_items(document: DocumentAnalysisResult, key: str, list_key: str) -> list[Mapping[str, Any]]:
    payload = document.metadata.get(key)
    values = payload.get(list_key, []) if isinstance(payload, Mapping) else []
    return [value for value in values if isinstance(value, Mapping)]


def _coverage(document: DocumentAnalysisResult) -> tuple[int, int, list[str], dict[str, Any]]:
    expected = max(1, int(document.total_pages))
    missing = len(document.missing_pages)
    errors = sum(1 for page in document.pages if page.errors)
    summary = document.metadata.get("pdf_structure_document_summary")
    incomplete_pdf = (
        isinstance(summary, Mapping)
        and not bool(summary.get("coverage_complete", True))
    )
    unsupported = []
    for page in document.pages:
        for module in ("image_recoverability", "image_manipulation"):
            value = page.metadata.get(module)
            if isinstance(value, Mapping) and str(value.get("status")) == "unsupported":
                unsupported.append(f"page:{page.page_number}:{module}")
    page_penalty = min(60, round((missing + errors) / expected * 60))
    unsupported_penalty = min(30, len(unsupported) * 6)
    incomplete_penalty = 15 if incomplete_pdf else 0
    score = max(0, 100 - page_penalty - unsupported_penalty - incomplete_penalty)
    negatives = []
    if missing:
        negatives.append(f"missing_pages:{missing}")
    if errors:
        negatives.append(f"error_pages:{errors}")
    if incomplete_pdf:
        negatives.append("incomplete_pdf_structure_coverage")
    if unsupported:
        negatives.append(f"unsupported_module_page_count:{len(unsupported)}")
    return score, unsupported_penalty, negatives, {
        "expected_pages": expected,
        "analyzed_pages": document.analyzed_pages,
        "missing_page_count": missing,
        "error_page_count": errors,
        "unsupported_module_page_count": len(unsupported),
        "pdf_structure_coverage_complete": not incomplete_pdf,
    }


def _domain_support(document: DocumentAnalysisResult, domain: str) -> tuple[list[Mapping[str, Any]], list[Mapping[str, Any]]]:
    correlations = [
        item for item in _payload_items(document, "forensic_correlations", "correlations")
        if str(item.get("category")) in DOMAIN_CORRELATIONS[domain]
    ]
    explanations = [
        item for item in _payload_items(document, "forensic_explanations", "explanations")
        if str(item.get("category")) in DOMAIN_EXPLANATIONS[domain]
    ]
    return correlations, explanations


def _domain_quality(document: DocumentAnalysisResult, domain: str) -> tuple[int, int, list[str], list[str], dict[str, Any]]:
    positive: list[str] = []
    negative: list[str] = []
    contradiction = 0
    metrics: dict[str, Any] = {}
    if domain == "pdf_recoverability_confidence":
        recovery = document.metadata.get("pdf_recoverability")
        status = str(recovery.get("status", "")) if isinstance(recovery, Mapping) else ""
        trace_count = _integer(recovery.get("trace_count")) if isinstance(recovery, Mapping) else 0
        metrics.update({"status": status, "trace_count": trace_count})
        if status == "recoverable_text_confirmed" and trace_count:
            positive.extend(["later_overlay_order_confirmed", "page_object_trace_available"])
            return 92, contradiction, positive, negative, metrics
        if status == "possible_recoverable_text":
            negative.append("recoverability_candidate_without_confirmed_ordering_trace")
            contradiction += 18
            return 45, contradiction, positive, negative, metrics
        overlay_count = sum(
            _integer((page.metadata.get("pdf_structure") or {}).get("overlay_candidate_count"))
            for page in document.pages
            if isinstance(page.metadata.get("pdf_structure"), Mapping)
        )
        if overlay_count:
            negative.append("overlay_signal_without_later_overlay_recoverability_trace")
            contradiction += 25
        return 15 if overlay_count else 0, contradiction, positive, negative, metrics

    if domain == "image_recoverability_confidence":
        qualities = []
        cross_family = 0
        isolated = 0
        no_spatial_trace = 0
        for page in document.pages:
            recovery = page.metadata.get("image_recoverability")
            if not isinstance(recovery, Mapping):
                continue
            groups = recovery.get("candidate_groups")
            raw_groups = groups.get("groups", []) if isinstance(groups, Mapping) else []
            for group in raw_groups:
                if not isinstance(group, Mapping):
                    continue
                families = _integer(group.get("family_count"))
                if families >= 2:
                    cross_family += 1
                else:
                    isolated += 1
            candidates = recovery.get("candidates", [])
            for candidate in candidates if isinstance(candidates, list) else []:
                if isinstance(candidate, Mapping):
                    mean = _number(candidate.get("mean_confidence"))
                    improvement = _number(candidate.get("confidence_improvement"))
                    qualities.append(max(0.0, min(100.0, mean + max(-20.0, min(20.0, improvement)))))
                    if improvement <= 0:
                        contradiction += 10
                        negative.append("enhanced_ocr_does_not_improve_baseline_confidence")
            if str(recovery.get("status")) in {"weak_candidate", "possible_recovery", "multi_pipeline_support"} and not recovery.get("regional_candidates"):
                no_spatial_trace += 1
        if cross_family:
            positive.append(f"cross_family_ocr_group_count:{cross_family}")
        if isolated:
            negative.append(f"isolated_ocr_group_count:{isolated}")
        if no_spatial_trace:
            negative.append(f"candidate_pages_without_spatial_trace:{no_spatial_trace}")
            contradiction += min(15, no_spatial_trace * 5)
        quality = round(sum(qualities) / len(qualities)) if qualities else (70 if cross_family else 25 if isolated else 0)
        metrics.update({"cross_family_group_count": cross_family, "isolated_group_count": isolated, "quality_sample_count": len(qualities)})
        return _integer(quality), min(35, contradiction), positive, negative, metrics

    if domain == "image_manipulation_review_confidence":
        family_counts = []
        regions = 0
        ela_without_context = 0
        weak_copy_move = 0
        for page in document.pages:
            value = page.metadata.get("image_manipulation")
            if not isinstance(value, Mapping):
                continue
            active = []
            for family in ("ela", "jpeg", "noise", "sharpness", "resampling", "alpha", "copy_move"):
                signal = value.get(family)
                if not isinstance(signal, Mapping):
                    continue
                state = str(signal.get("state", ""))
                if state not in {"", "unsupported", "no_significant_signal", "not_detected"} and (state != "supported" or _integer(signal.get("candidate_count"))):
                    active.append(family)
            family_counts.append(len(set(active)))
            regions += _integer(value.get("region_count"))
            if "ela" in active and "noise" not in active and "sharpness" not in active:
                ela_without_context += 1
            copy_move = value.get("copy_move")
            if isinstance(copy_move, Mapping) and _integer(copy_move.get("candidate_count")) and len(active) <= 1:
                weak_copy_move += 1
        maximum = max(family_counts or [0])
        if maximum >= 2:
            positive.append(f"independent_image_family_count:{maximum}")
        if regions:
            positive.append(f"traceable_image_region_count:{regions}")
        if ela_without_context:
            negative.append("ela_signal_without_noise_or_sharpness_support")
            contradiction += min(20, ela_without_context * 10)
        if weak_copy_move:
            negative.append("weak_copy_move_candidate_may_reflect_repeated_texture")
            contradiction += min(20, weak_copy_move * 10)
        quality = min(95, 20 + maximum * 18 + min(20, regions * 4)) if maximum else 0
        metrics.update({"maximum_independent_family_count": maximum, "region_count": regions})
        return quality, contradiction, positive, negative, metrics

    if domain == "document_history_confidence":
        history = document.metadata.get("document_history")
        if not isinstance(history, Mapping):
            return 0, 0, positive, negative, metrics
        revisions = sum(_integer(history.get(key)) for key in ("incremental_revision_count", "previous_xref_pointer_count", "multiple_eof_marker_count"))
        metadata = sum(_integer(history.get(key)) for key in ("metadata_revision_marker_count", "timestamp_inconsistency_count"))
        active = sum(_integer(history.get(key)) for key in ("embedded_file_count", "file_attachment_count", "document_action_count", "document_javascript_action_count", "page_action_count", "page_javascript_action_count"))
        if revisions:
            positive.append(f"revision_structure_signal_count:{revisions}")
        if active:
            positive.append(f"active_or_embedded_marker_count:{active}")
        if metadata and not revisions:
            negative.append("metadata_inconsistency_without_revision_structure_support")
            contradiction += 20
        quality = min(90, revisions * 15 + metadata * 8 + active * 8)
        metrics.update({"revision_signal_count": revisions, "metadata_signal_count": metadata, "active_content_marker_count": active})
        return quality, contradiction, positive, negative, metrics

    # Cross-page quality rewards repeated traced pages, not duplicate nodes.
    pages = set()
    for finding in document.cross_page_findings:
        pages.update(int(page) for page in finding.pages if int(page) >= 1)
    if len(pages) >= 2:
        positive.append(f"repeated_cross_page_support:{len(pages)}")
    metrics["cross_page_count"] = len(pages)
    return min(90, len(pages) * 20) if len(pages) >= 2 else 0, 0, positive, negative, metrics


def _section(document: DocumentAnalysisResult, domain: str, coverage: int, unsupported_penalty: int, coverage_negatives: Sequence[str], coverage_summary: Mapping[str, Any]) -> dict[str, Any]:
    correlations, explanations = _domain_support(document, domain)
    quality, contradiction, quality_positive, quality_negative, diagnostics = _domain_quality(document, domain)
    correlation_scores = [_integer(item.get("score")) for item in correlations]
    evidence_strength = max(correlation_scores or [0])
    independence = max((_integer(item.get("independence_score")) for item in correlations), default=0)
    evidence_ids = sorted({str(reference) for item in correlations for reference in item.get("supporting_evidence_node_ids", []) if isinstance(item.get("supporting_evidence_node_ids"), list)})[:MAX_CONFIDENCE_REFERENCES]
    correlation_ids = sorted({str(item.get("id", "")) for item in correlations if item.get("id")})[:MAX_CONFIDENCE_REFERENCES]
    explanation_ids = sorted({str(item.get("id", "")) for item in explanations if item.get("id")})[:MAX_CONFIDENCE_REFERENCES]
    related_pages = {int(page) for item in correlations for page in item.get("related_pages", []) if isinstance(item.get("related_pages"), list) and int(page) >= 1}
    region_count = len({str(region) for item in correlations for region in item.get("related_regions_or_objects", []) if isinstance(item.get("related_regions_or_objects"), list)})
    traceability = min(100, len(related_pages) * 15 + region_count * 12 + min(40, len(evidence_ids) * 5))
    reproducibility = 75 if correlations else (55 if explanations else 0)
    if domain == "cross_page_pattern_confidence" and len(related_pages) >= 2:
        reproducibility = min(100, reproducibility + 15)
    positive = list(quality_positive)
    if correlations:
        positive.append(f"supporting_correlation_count:{len(correlation_ids)}")
    if explanation_ids:
        positive.append(f"supporting_explanation_count:{len(explanation_ids)}")
    if independence:
        positive.append(f"independence_score:{independence}")
    negative = list(quality_negative) + list(coverage_negatives)
    alternative_penalty = min(20, len({str(value) for item in correlations for value in item.get("alternative_explanations", []) if isinstance(item.get("alternative_explanations"), list)}) * 3)
    uncertainty = min(100, max(0, 100 - round((evidence_strength + independence + traceability + quality) / 4) + contradiction // 2 + unsupported_penalty // 2))
    raw_score = round(
        evidence_strength * 0.30
        + independence * 0.20
        + traceability * 0.15
        + reproducibility * 0.10
        + coverage * 0.15
        + quality * 0.10
        - contradiction
        - alternative_penalty
        - unsupported_penalty
    )
    has_support = bool(correlations or explanations or quality)
    score = max(0, min(100, raw_score if has_support else 0))
    limitations = [
        "This domain score summarizes review support and does not establish truth, cause, actor, or intent.",
        "The underlying evidence, explanations, and correlations remain controlling review material.",
    ]
    if coverage < 100:
        limitations.append("Analysis coverage is incomplete or includes unsupported module/page combinations.")
    return {
        "id": _stable_id(domain), "domain": domain, "score": score,
        "level": _level(score, has_support),
        "overall_review_confidence": score,
        "evidence_strength": evidence_strength,
        "evidence_independence": independence,
        "traceability": traceability,
        "reproducibility": reproducibility,
        "analysis_coverage": coverage,
        "data_quality": quality,
        "uncertainty": uncertainty,
        "contradiction_alternative_penalty": min(100, contradiction + alternative_penalty),
        "unsupported_scope_penalty": unsupported_penalty,
        "supporting_correlation_ids": correlation_ids,
        "supporting_explanation_ids": explanation_ids,
        "supporting_evidence_node_ids": evidence_ids,
        "positive_factors": sorted(set(positive))[:MAX_FACTORS],
        "negative_factors": sorted(set(negative))[:MAX_FACTORS],
        "limitations": limitations,
        "coverage_summary": dict(coverage_summary),
        "diagnostic_metrics": diagnostics,
        "certainty_notice": CERTAINTY_NOTICE,
    }


def _overall(sections: Sequence[Mapping[str, Any]], coverage: int, unsupported_penalty: int, coverage_negatives: Sequence[str], coverage_summary: Mapping[str, Any]) -> dict[str, Any]:
    ranked = sorted(sections, key=lambda item: (-_integer(item.get("score")), str(item.get("domain"))))
    strongest = _integer(ranked[0].get("score")) if ranked else 0
    # Composition is deliberately not an average: 75% of the strongest
    # domain, at most 15 points from other independently supported domains,
    # and 10% coverage. A domain contributes support only when it has its own
    # correlation and at least moderate independence.
    independent_others = [item for item in ranked[1:] if _integer(item.get("score")) >= 40 and _integer(item.get("evidence_independence")) >= 40]
    support_bonus = min(15, sum(_integer(item.get("score")) for item in independent_others) * 0.08)
    score = max(0, min(100, round(strongest * 0.75 + support_bonus + coverage * 0.10 - unsupported_penalty * 0.25)))
    correlation_ids = sorted({str(value) for item in sections for value in item.get("supporting_correlation_ids", [])})[:MAX_CONFIDENCE_REFERENCES]
    explanation_ids = sorted({str(value) for item in sections for value in item.get("supporting_explanation_ids", [])})[:MAX_CONFIDENCE_REFERENCES]
    evidence_ids = sorted({str(value) for item in sections for value in item.get("supporting_evidence_node_ids", [])})[:MAX_CONFIDENCE_REFERENCES]
    evidence_strength = strongest
    independence = max((_integer(item.get("evidence_independence")) for item in sections), default=0)
    traceability = max((_integer(item.get("traceability")) for item in sections), default=0)
    reproducibility = max((_integer(item.get("reproducibility")) for item in sections), default=0)
    quality = max((_integer(item.get("data_quality")) for item in sections), default=0)
    contradiction = max((_integer(item.get("contradiction_alternative_penalty")) for item in sections), default=0)
    uncertainty = min(100, max(0, round(sum(_integer(item.get("uncertainty")) for item in sections) / max(1, len(sections)))))
    positive = ([f"strongest_domain:{ranked[0].get('domain')}:{strongest}"] if strongest else [])
    if independent_others:
        positive.append(f"independent_supporting_domain_count:{len(independent_others)}")
    return {
        "id": _stable_id("overall_document_review_confidence"),
        "domain": "overall_document_review_confidence", "score": score,
        "level": _level(score, bool(strongest)), "overall_review_confidence": score,
        "evidence_strength": evidence_strength, "evidence_independence": independence,
        "traceability": traceability, "reproducibility": reproducibility,
        "analysis_coverage": coverage, "data_quality": quality,
        "uncertainty": uncertainty,
        "contradiction_alternative_penalty": contradiction,
        "unsupported_scope_penalty": unsupported_penalty,
        "supporting_correlation_ids": correlation_ids,
        "supporting_explanation_ids": explanation_ids,
        "supporting_evidence_node_ids": evidence_ids,
        "positive_factors": positive,
        "negative_factors": list(coverage_negatives)[:MAX_FACTORS],
        "limitations": [
            "Overall confidence summarizes review priority, not factual guilt, truth, manipulation, recoverability, intent, or legal certainty.",
            "High confidence in one domain does not transfer to a different domain.",
        ],
        "coverage_summary": dict(coverage_summary),
        "diagnostic_metrics": {"strongest_domain_score": strongest, "bounded_independent_domain_bonus": round(support_bonus, 3)},
        "certainty_notice": CERTAINTY_NOTICE,
    }


def generate_forensic_confidence(document: DocumentAnalysisResult, *, mode_policy: ForensicModePolicy | None = None) -> dict[str, Any]:
    policy = mode_policy or forensic_mode_policy()
    coverage, unsupported, coverage_negatives, coverage_summary = _coverage(document)
    domains = [
        _section(document, domain, coverage, unsupported, coverage_negatives, coverage_summary)
        for domain in CONFIDENCE_DOMAINS[:-1]
    ]
    overall = _overall(domains, coverage, unsupported, coverage_negatives, coverage_summary)
    sections = domains + [overall]
    return {
        "schema": CONFIDENCE_SCHEMA, "mode": policy.mode,
        "section_count": len(sections), "sections": sections,
        "overall": overall,
        "limits": {"max_sections": MAX_CONFIDENCE_SECTIONS, "max_references": MAX_CONFIDENCE_REFERENCES},
        "certainty_notice": CERTAINTY_NOTICE,
    }


def sanitized_forensic_confidence(value: Mapping[str, Any] | None) -> dict[str, Any] | None:
    if not isinstance(value, Mapping) or not isinstance(value.get("sections"), list):
        return None
    policy = forensic_mode_policy(forensic_mode=str(value.get("mode")) == "forensic")
    safe = []
    for raw in value["sections"][:MAX_CONFIDENCE_SECTIONS]:
        if not isinstance(raw, Mapping) or str(raw.get("domain")) not in CONFIDENCE_DOMAINS or str(raw.get("level")) not in CONFIDENCE_LEVELS:
            continue
        item = {key: raw.get(key) for key in (
            "id", "domain", "score", "level", "overall_review_confidence",
            "evidence_strength", "evidence_independence", "traceability",
            "reproducibility", "analysis_coverage", "data_quality", "uncertainty",
            "contradiction_alternative_penalty", "unsupported_scope_penalty",
            "positive_factors", "negative_factors", "limitations",
            "coverage_summary", "certainty_notice",
        )}
        for key in ("positive_factors", "negative_factors", "limitations"):
            values = item.get(key)
            item[key] = [str(entry)[:500] for entry in values[:MAX_FACTORS]] if isinstance(values, list) else []
        for key in ("supporting_correlation_ids", "supporting_explanation_ids", "supporting_evidence_node_ids"):
            values = raw.get(key)
            item[key] = [str(entry)[:160] for entry in values[:MAX_CONFIDENCE_REFERENCES]] if policy.enabled and isinstance(values, list) else []
        if policy.enabled and isinstance(raw.get("diagnostic_metrics"), Mapping):
            item["diagnostic_metrics"] = {
                str(key)[:80]: value
                for key, value in list(raw["diagnostic_metrics"].items())[:MAX_FACTORS]
                if isinstance(value, (int, float, bool, str))
            }
        safe.append(item)
    overall = next((item for item in safe if item["domain"] == "overall_document_review_confidence"), None)
    return {
        "schema": CONFIDENCE_SCHEMA, "mode": policy.mode,
        "section_count": len(safe), "sections": safe, "overall": overall,
        "limits": {"max_sections": MAX_CONFIDENCE_SECTIONS, "max_references": MAX_CONFIDENCE_REFERENCES},
        "certainty_notice": CERTAINTY_NOTICE,
    }
