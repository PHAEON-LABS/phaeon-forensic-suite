from __future__ import annotations

from collections import Counter, defaultdict
from typing import Any, Mapping, Sequence

from forensic_suite.core.document_results import (
    DocumentAnalysisResult,
    PageAnalysisResult,
)
from forensic_suite.core.forensic_mode import (
    ForensicModePolicy,
    forensic_mode_policy,
    policy_from_mapping,
)


EVIDENCE_GRAPH_SCHEMA = "unified_evidence_graph_v1"
MAX_GRAPH_NODES = 200
MAX_GRAPH_EDGES = 400
MAX_GRAPH_GROUPS = 80
MAX_GRAPH_PAGE_GROUPS = 120
MAX_SAFE_NODE_REFERENCES = 8

NODE_CATEGORIES = {
    "document",
    "page",
    "pdf_structure_signal",
    "recoverability_signal",
    "document_history_signal",
    "image_forensics_signal",
    "image_manipulation_signal",
    "pipeline_competition_group",
    "risk_signal",
    "cross_page_signal",
    "ocr_signal",
    "page_finding",
    "explanation",
    "correlation",
    "confidence",
    "investigation_item",
}

EDGE_RELATIONS = {
    "contains",
    "has_signal",
    "supports",
    "correlates_with",
    "affects_page",
}

STRUCTURE_SIGNAL_FIELDS = (
    ("overlay_candidate_count", "overlay_candidate"),
    ("text_overlay_overlap_count", "text_overlay"),
    ("annotation_count", "annotation"),
    ("transparency_state_count", "transparency_state"),
    ("form_xobject_count", "form_xobject"),
    ("clipping_path_count", "clipping_path"),
    ("soft_mask_count", "soft_mask"),
    ("image_mask_count", "image_mask"),
    ("nested_form_xobject_count", "nested_form_xobject"),
    ("optional_content_group_count", "optional_content_group"),
    ("optional_content_marked_content_count", "optional_content_mark"),
    ("incremental_update_count", "incremental_update"),
    ("object_stream_count", "object_stream"),
    ("xref_anomaly_count", "xref_anomaly"),
)

PAGE_HISTORY_FIELDS = (
    ("file_attachment_annotation_count", "file_attachment"),
    ("page_action_count", "page_action"),
    ("page_javascript_action_count", "page_javascript_action"),
)

IMAGE_FORENSICS_SIGNAL_FIELDS = (
    "alpha_channel_present",
    "very_low_entropy",
    "extreme_contrast",
    "low_contrast",
    "channel_imbalance",
    "high_edge_density",
    "jpeg_compression_metadata",
)

IMAGE_RECOVERABILITY_STATUSES = {
    "weak_candidate",
    "possible_recovery",
    "multi_pipeline_support",
    "review_required",
}

IMAGE_MANIPULATION_REVIEW_STATUSES = {
    "weak_review_signal",
    "review_required",
    "multiple_inconsistency_signals",
}

DOCUMENT_HISTORY_FIELDS = (
    "incremental_revision_count",
    "multiple_eof_marker_count",
    "previous_xref_pointer_count",
    "object_stream_count",
    "embedded_file_count",
    "file_attachment_count",
    "document_action_count",
    "document_javascript_action_count",
    "metadata_revision_marker_count",
    "timestamp_inconsistency_count",
)


def _non_negative_int(value: Any) -> int:
    try:
        number = int(value)
    except (TypeError, ValueError, OverflowError):
        return 0

    return max(0, number)


def _safe_page(value: Any) -> int:
    page = _non_negative_int(value)
    return page if page >= 1 else 0


def _confidence_from_risk(level: str) -> str:
    return {
        "unsafe": "high",
        "suspicious": "medium",
        "review": "low",
        "safe": "low",
    }.get(level, "low")


class _GraphBuilder:
    def __init__(self, *, mode_policy: ForensicModePolicy) -> None:
        self.policy = mode_policy
        self.nodes: dict[str, dict[str, Any]] = {}
        self.edges: dict[tuple[str, str, str], dict[str, Any]] = {}
        self.groups_by_page: dict[int, dict[str, Any]] = defaultdict(
            lambda: {
                "page_number": 0,
                "signal_ids": set(),
                "recoverability_ids": set(),
                "history_ids": set(),
                "risk_ids": set(),
                "cross_page_ids": set(),
            }
        )

    def add_node(
        self,
        node_id: str,
        *,
        category: str,
        source: str,
        reason_code: str = "",
        confidence: str = "low",
        severity: str = "info",
        pages: Sequence[Any] = (),
        count: int = 0,
        references: Sequence[str] = (),
    ) -> str:
        if category not in NODE_CATEGORIES or not node_id:
            return ""

        if node_id in self.nodes:
            return node_id

        if len(self.nodes) >= MAX_GRAPH_NODES:
            return ""

        safe_pages = sorted(
            {
                _safe_page(page)
                for page in pages
                if _safe_page(page) >= 1
            }
        )[:MAX_SAFE_NODE_REFERENCES]
        node: dict[str, Any] = {
            "id": node_id,
            "category": category,
            "source": str(source),
            "reason_code": str(reason_code or category),
            "confidence": str(confidence or "low"),
            "severity": str(severity or "info"),
            "pages": safe_pages,
            "count": _non_negative_int(count),
        }

        if self.policy.enabled and references:
            node["safe_references"] = [
                str(reference)
                for reference in references[:MAX_SAFE_NODE_REFERENCES]
            ]

        self.nodes[node_id] = node
        return node_id

    def add_edge(
        self,
        source_id: str,
        target_id: str,
        *,
        relation: str,
        reason_code: str,
        confidence: str = "low",
    ) -> None:
        if (
            not source_id
            or not target_id
            or source_id not in self.nodes
            or target_id not in self.nodes
        ):
            return

        if relation not in EDGE_RELATIONS:
            relation = "correlates_with"

        key = (source_id, target_id, relation)

        if key in self.edges or len(self.edges) >= MAX_GRAPH_EDGES:
            return

        self.edges[key] = {
            "id": f"edge:{source_id}->{target_id}:{relation}",
            "source": source_id,
            "target": target_id,
            "relation": relation,
            "reason_code": str(reason_code or relation),
            "confidence": str(confidence or "low"),
        }

    def add_page_group(
        self,
        page_number: int,
        *,
        signal_id: str = "",
        recoverability_id: str = "",
        history_id: str = "",
        risk_id: str = "",
        cross_page_id: str = "",
    ) -> None:
        if page_number < 1 or len(self.groups_by_page) >= MAX_GRAPH_PAGE_GROUPS:
            return

        group = self.groups_by_page[page_number]
        group["page_number"] = page_number

        for key, value in (
            ("signal_ids", signal_id),
            ("recoverability_ids", recoverability_id),
            ("history_ids", history_id),
            ("risk_ids", risk_id),
            ("cross_page_ids", cross_page_id),
        ):
            if value:
                group[key].add(value)

    def payload(self) -> dict[str, Any]:
        category_counts = Counter(
            node["category"]
            for node in self.nodes.values()
        )
        groups = []

        for page_number, group in sorted(self.groups_by_page.items()):
            groups.append(
                {
                    "page_number": page_number,
                    "signal_ids": sorted(group["signal_ids"])[
                        :MAX_SAFE_NODE_REFERENCES
                    ],
                    "recoverability_ids": sorted(
                        group["recoverability_ids"]
                    )[:MAX_SAFE_NODE_REFERENCES],
                    "history_ids": sorted(group["history_ids"])[
                        :MAX_SAFE_NODE_REFERENCES
                    ],
                    "risk_ids": sorted(group["risk_ids"])[
                        :MAX_SAFE_NODE_REFERENCES
                    ],
                    "cross_page_ids": sorted(
                        group["cross_page_ids"]
                    )[:MAX_SAFE_NODE_REFERENCES],
                }
            )

        return {
            "schema": EVIDENCE_GRAPH_SCHEMA,
            "mode": self.policy.mode,
            "forensic_mode_enabled": self.policy.enabled,
            "node_count": len(self.nodes),
            "edge_count": len(self.edges),
            "category_counts": dict(sorted(category_counts.items())),
            "nodes": sorted(
                self.nodes.values(),
                key=lambda node: node["id"],
            ),
            "edges": sorted(
                self.edges.values(),
                key=lambda edge: edge["id"],
            ),
            "page_groups": groups[:MAX_GRAPH_GROUPS],
            "limits": {
                "max_nodes": MAX_GRAPH_NODES,
                "max_edges": MAX_GRAPH_EDGES,
                "max_page_groups": MAX_GRAPH_PAGE_GROUPS,
            },
            "presentation_policy": {
                "standard_output_privacy_safe": True,
                "raw_content_default_visible": False,
                "safe_references_forensic_only": True,
            },
            "notice": (
                "Evidence graph nodes and edges are correlation aids. "
                "They use safe counts, IDs, hashes, reason codes, and "
                "page numbers; they do not expose raw recovered text, "
                "OCR text, PDF streams, embedded file content, or "
                "JavaScript bodies."
            ),
        }


def build_evidence_graph(
    document: DocumentAnalysisResult,
    *,
    mode_policy: ForensicModePolicy | None = None,
) -> dict[str, Any]:
    policy = mode_policy or forensic_mode_policy()
    builder = _GraphBuilder(mode_policy=policy)
    document_node = builder.add_node(
        "document",
        category="document",
        source="document_aggregation",
        reason_code="document_root",
        confidence="high",
        severity=document.verdict.value,
        count=document.analyzed_pages,
    )

    page_nodes = {}

    for page in sorted(document.pages, key=lambda item: item.page_number):
        page_node = builder.add_node(
            f"page:{page.page_number}",
            category="page",
            source="document_aggregation",
            reason_code="selected_page",
            confidence="high",
            severity=page.verdict.value,
            pages=[page.page_number],
            count=1,
        )
        page_nodes[page.page_number] = page_node
        builder.add_edge(
            document_node,
            page_node,
            relation="contains",
            reason_code="document_contains_page",
            confidence="high",
        )
        _add_page_nodes(builder, page, page_node)

    _add_document_recoverability_nodes(builder, document)
    _add_document_image_recoverability_nodes(builder, document)
    _add_document_image_manipulation_nodes(builder, document)
    _add_document_history_nodes(builder, document, page_nodes)
    _add_risk_nodes(builder, document, page_nodes)
    _add_cross_page_nodes(builder, document, page_nodes)
    _add_explanation_nodes(builder, document)
    _add_correlation_nodes(builder, document)
    _add_confidence_nodes(builder, document)
    _add_investigation_nodes(builder, document)
    return builder.payload()


def _add_explanation_nodes(
    builder: _GraphBuilder,
    document: DocumentAnalysisResult,
) -> None:
    payload = document.metadata.get("forensic_explanations")
    explanations = (
        payload.get("explanations", [])
        if isinstance(payload, Mapping)
        else []
    )
    for explanation in explanations[:MAX_SAFE_NODE_REFERENCES * 3]:
        if not isinstance(explanation, Mapping):
            continue
        explanation_id = str(explanation.get("id", ""))
        node = builder.add_node(
            explanation_id,
            category="explanation",
            source="forensic_explanations",
            reason_code=str(explanation.get("category", "explanation")),
            confidence=str(explanation.get("confidence", "low")),
            severity=str(explanation.get("severity", "info")),
            pages=(explanation.get("related_pages", [])
                   if isinstance(explanation.get("related_pages"), list)
                   else []),
            count=len(explanation.get("observed_facts", []))
            if isinstance(explanation.get("observed_facts"), list) else 0,
        )
        builder.add_edge(
            "document", node, relation="contains",
            reason_code="document_contains_explanation", confidence="high",
        )
        evidence_ids = explanation.get("supporting_evidence_node_ids", [])
        if isinstance(evidence_ids, list):
            for evidence_id in evidence_ids[:MAX_SAFE_NODE_REFERENCES]:
                builder.add_edge(
                    str(evidence_id), node, relation="supports",
                    reason_code="evidence_supports_explanation",
                    confidence=str(explanation.get("confidence", "low")),
                )


def _add_correlation_nodes(
    builder: _GraphBuilder,
    document: DocumentAnalysisResult,
) -> None:
    payload = document.metadata.get("forensic_correlations")
    correlations = (
        payload.get("correlations", [])
        if isinstance(payload, Mapping)
        else []
    )
    for correlation in correlations[:MAX_SAFE_NODE_REFERENCES * 2]:
        if not isinstance(correlation, Mapping):
            continue
        correlation_id = str(correlation.get("id", ""))
        node = builder.add_node(
            correlation_id,
            category="correlation",
            source="forensic_correlation",
            reason_code=str(correlation.get("category", "correlation")),
            confidence=str(correlation.get("confidence", "low")),
            severity=str(correlation.get("state", "isolated_signal")),
            pages=(correlation.get("related_pages", [])
                   if isinstance(correlation.get("related_pages"), list)
                   else []),
            count=_non_negative_int(correlation.get("score")),
        )
        builder.add_edge(
            "document", node, relation="contains",
            reason_code="document_contains_correlation", confidence="high",
        )
        evidence_ids = correlation.get("supporting_evidence_node_ids", [])
        if isinstance(evidence_ids, list):
            for evidence_id in evidence_ids[:MAX_SAFE_NODE_REFERENCES]:
                builder.add_edge(
                    node, str(evidence_id), relation="supports",
                    reason_code="correlation_links_supporting_evidence",
                    confidence=str(correlation.get("confidence", "low")),
                )
        explanation_ids = correlation.get("supporting_explanation_ids", [])
        if isinstance(explanation_ids, list):
            for explanation_id in explanation_ids[:MAX_SAFE_NODE_REFERENCES]:
                builder.add_edge(
                    node, str(explanation_id), relation="correlates_with",
                    reason_code="correlation_links_supporting_explanation",
                    confidence=str(correlation.get("confidence", "low")),
                )
        for risk_id in ("document:risk:pdf_structure", *[
            f"page:{page}:risk:pdf_structure"
            for page in correlation.get("related_pages", [])
            if _safe_page(page) >= 1
        ]):
            builder.add_edge(
                risk_id, node, relation="supports",
                reason_code="risk_supports_correlation_review_priority",
                confidence="medium",
            )


def _add_confidence_nodes(
    builder: _GraphBuilder,
    document: DocumentAnalysisResult,
) -> None:
    payload = document.metadata.get("forensic_confidence")
    sections = (
        payload.get("sections", [])
        if isinstance(payload, Mapping)
        else []
    )
    for section in sections[:8]:
        if not isinstance(section, Mapping):
            continue
        confidence_id = str(section.get("id", ""))
        node = builder.add_node(
            confidence_id,
            category="confidence",
            source="forensic_confidence",
            reason_code=str(section.get("domain", "confidence")),
            confidence=str(section.get("level", "insufficient_evidence")),
            severity="review_priority",
            count=_non_negative_int(section.get("score")),
        )
        builder.add_edge(
            "document", node, relation="contains",
            reason_code="document_contains_confidence_section",
            confidence="high",
        )
        for key, relation, reason in (
            ("supporting_correlation_ids", "supports", "confidence_links_supporting_correlation"),
            ("supporting_explanation_ids", "correlates_with", "confidence_links_supporting_explanation"),
            ("supporting_evidence_node_ids", "supports", "confidence_links_supporting_evidence"),
        ):
            references = section.get(key, [])
            if not isinstance(references, list):
                continue
            for reference in references[:MAX_SAFE_NODE_REFERENCES]:
                builder.add_edge(
                    node, str(reference), relation=relation,
                    reason_code=reason,
                    confidence=str(section.get("level", "low")),
                )
        builder.add_edge(
            "document:risk:pdf_structure", node,
            relation="correlates_with",
            reason_code="document_review_priority_links_confidence",
            confidence="medium",
        )
        correlation_ids = set(
            str(value)
            for value in section.get("supporting_correlation_ids", [])
            if isinstance(section.get("supporting_correlation_ids"), list)
        )
        correlation_payload = document.metadata.get("forensic_correlations")
        correlations = (
            correlation_payload.get("correlations", [])
            if isinstance(correlation_payload, Mapping)
            else []
        )
        related_pages = {
            _safe_page(page)
            for correlation in correlations
            if isinstance(correlation, Mapping)
            and str(correlation.get("id", "")) in correlation_ids
            for page in (
                correlation.get("related_pages", [])
                if isinstance(correlation.get("related_pages"), list)
                else []
            )
            if _safe_page(page) >= 1
        }
        for page_number in sorted(related_pages)[:MAX_SAFE_NODE_REFERENCES]:
            builder.add_edge(
                f"page:{page_number}:risk:pdf_structure", node,
                relation="correlates_with",
                reason_code="page_review_priority_links_confidence",
                confidence="medium",
            )


def _add_investigation_nodes(
    builder: _GraphBuilder,
    document: DocumentAnalysisResult,
) -> None:
    payload = document.metadata.get("investigation_plan")
    items = payload.get("items", []) if isinstance(payload, Mapping) else []
    for item in items[:24]:
        if not isinstance(item, Mapping):
            continue
        item_id = str(item.get("id", ""))
        node = builder.add_node(
            item_id, category="investigation_item",
            source="investigation_engine",
            reason_code=str(item.get("category", "investigation_item")),
            confidence=str(item.get("priority_level", "informational")),
            severity=str(item.get("priority_level", "informational")),
            pages=(item.get("related_pages", []) if isinstance(item.get("related_pages"), list) else []),
            count=_non_negative_int(item.get("priority_score")),
        )
        builder.add_edge(
            "document", node, relation="contains",
            reason_code="document_contains_investigation_item", confidence="high",
        )
        for key, relation, reason in (
            ("supporting_confidence_ids", "supports", "investigation_links_confidence"),
            ("supporting_correlation_ids", "supports", "investigation_links_correlation"),
            ("supporting_explanation_ids", "correlates_with", "investigation_links_explanation"),
            ("supporting_evidence_node_ids", "supports", "investigation_links_evidence"),
        ):
            references = item.get(key, [])
            if isinstance(references, list):
                for reference in references[:MAX_SAFE_NODE_REFERENCES]:
                    builder.add_edge(
                        node, str(reference), relation=relation,
                        reason_code=reason,
                        confidence=str(item.get("priority_level", "low")),
                    )
        for page in item.get("related_pages", []) if isinstance(item.get("related_pages"), list) else []:
            builder.add_edge(
                node, f"page:{_safe_page(page)}", relation="affects_page",
                reason_code="investigation_targets_page", confidence="high",
            )
        references = item.get("related_regions_or_objects", [])
        if isinstance(references, list):
            for reference in references[:MAX_SAFE_NODE_REFERENCES]:
                if str(reference) in builder.nodes:
                    builder.add_edge(
                        node, str(reference), relation="correlates_with",
                        reason_code="investigation_targets_region_or_object",
                        confidence="medium",
                    )


def _add_page_nodes(
    builder: _GraphBuilder,
    page: PageAnalysisResult,
    page_node: str,
) -> None:
    structure = page.metadata.get("pdf_structure")
    structure_nodes = []

    if isinstance(structure, Mapping):
        for field, signal_id in STRUCTURE_SIGNAL_FIELDS:
            count = _non_negative_int(structure.get(field))

            if count <= 0:
                continue

            node = builder.add_node(
                f"page:{page.page_number}:pdf_structure:{signal_id}",
                category="pdf_structure_signal",
                source="pdf_structure",
                reason_code=signal_id,
                confidence="medium",
                severity="review",
                pages=[page.page_number],
                count=count,
            )
            structure_nodes.append(node)
            builder.add_edge(
                page_node,
                node,
                relation="has_signal",
                reason_code="page_has_pdf_structure_signal",
                confidence="medium",
            )
            builder.add_page_group(
                page.page_number,
                signal_id=node,
            )

        for field, signal_id in PAGE_HISTORY_FIELDS:
            count = _non_negative_int(structure.get(field))

            if count <= 0:
                continue

            node = builder.add_node(
                f"page:{page.page_number}:history:{signal_id}",
                category="document_history_signal",
                source="document_history",
                reason_code=signal_id,
                confidence="medium",
                severity="review",
                pages=[page.page_number],
                count=count,
            )
            builder.add_edge(
                page_node,
                node,
                relation="has_signal",
                reason_code="page_has_document_history_signal",
                confidence="medium",
            )
            builder.add_page_group(
                page.page_number,
                history_id=node,
            )

    recoverability = page.metadata.get("pdf_recoverability")

    if isinstance(recoverability, Mapping):
        status = str(recoverability.get("status", ""))

        if status in {
            "recoverable_text_confirmed",
            "possible_recoverable_text",
        }:
            references = []
            traces = recoverability.get("traces")

            if isinstance(traces, list):
                for trace in traces[:MAX_SAFE_NODE_REFERENCES]:
                    if not isinstance(trace, Mapping):
                        continue

                    references.append(
                        "fragment:"
                        f"{_non_negative_int(trace.get('fragment_id'))}"
                        ":overlay:"
                        f"{_non_negative_int(trace.get('overlay_id'))}"
                    )

            node = builder.add_node(
                f"page:{page.page_number}:recoverability:{status}",
                category="recoverability_signal",
                source="pdf_recoverability",
                reason_code=status,
                confidence=(
                    "high"
                    if status == "recoverable_text_confirmed"
                    else "medium"
                ),
                severity="review",
                pages=[page.page_number],
                count=_non_negative_int(
                    recoverability.get("fragment_count")
                ),
                references=references,
            )
            builder.add_edge(
                page_node,
                node,
                relation="has_signal",
                reason_code="page_has_recoverability_signal",
                confidence="medium",
            )

            for structure_node in structure_nodes:
                if ":text_overlay" in structure_node or ":overlay_candidate" in structure_node:
                    builder.add_edge(
                        structure_node,
                        node,
                        relation="supports",
                        reason_code=(
                            "structure_signal_supports_recoverability"
                        ),
                        confidence="medium",
                    )

            builder.add_page_group(
                page.page_number,
                recoverability_id=node,
            )

    image_forensics = page.metadata.get("image_forensics")

    if isinstance(image_forensics, Mapping):
        raw_signals = image_forensics.get("signals")
        signals = raw_signals if isinstance(raw_signals, list) else []

        for signal in signals[:MAX_SAFE_NODE_REFERENCES]:
            if not isinstance(signal, Mapping):
                continue

            signal_id = str(signal.get("id", "")).strip()

            if signal_id not in IMAGE_FORENSICS_SIGNAL_FIELDS:
                continue

            node = builder.add_node(
                f"page:{page.page_number}:image_forensics:{signal_id}",
                category="image_forensics_signal",
                source="image_forensics",
                reason_code=str(
                    signal.get("reason_code", signal_id)
                ),
                confidence=str(signal.get("confidence", "low")),
                severity=str(signal.get("severity", "review")),
                pages=[page.page_number],
                count=1,
                references=(
                    [
                        f"entropy:{image_forensics.get('entropy', 0)}",
                        (
                            "edge_density:"
                            f"{image_forensics.get('edge_density', 0)}"
                        ),
                    ]
                    if builder.policy.enabled
                    else []
                ),
            )
            builder.add_edge(
                page_node,
                node,
                relation="has_signal",
                reason_code="page_has_image_forensics_signal",
                confidence="medium",
            )
            builder.add_page_group(
                page.page_number,
                signal_id=node,
            )

    image_recoverability = page.metadata.get("image_recoverability")

    if isinstance(image_recoverability, Mapping):
        status = str(image_recoverability.get("status", ""))

        if status in IMAGE_RECOVERABILITY_STATUSES:
            references = []
            candidates = image_recoverability.get("candidates")

            if isinstance(candidates, list):
                for candidate in candidates[:MAX_SAFE_NODE_REFERENCES]:
                    if not isinstance(candidate, Mapping):
                        continue

                    references.append(
                        "pipeline:"
                        f"{candidate.get('pipeline_id', '')}"
                        ":hash:"
                        f"{candidate.get('text_sha256', '')}"
                    )

            confidence = (
                "medium"
                if status
                in {"possible_recovery", "multi_pipeline_support"}
                else "low"
            )
            node = builder.add_node(
                f"page:{page.page_number}:image_recoverability:{status}",
                category="recoverability_signal",
                source="image_recoverability",
                reason_code=status,
                confidence=confidence,
                severity="review",
                pages=[page.page_number],
                count=_non_negative_int(
                    image_recoverability.get("candidate_count")
                ),
                references=references,
            )
            builder.add_edge(
                page_node,
                node,
                relation="has_signal",
                reason_code="page_has_image_recoverability_signal",
                confidence=confidence,
            )

            for signal_node in sorted(builder.nodes):
                if signal_node.startswith(
                    f"page:{page.page_number}:image_forensics:"
                ):
                    builder.add_edge(
                        signal_node,
                        node,
                        relation="correlates_with",
                        reason_code=(
                            "image_forensics_context_for_recoverability"
                        ),
                        confidence="low",
                    )

            builder.add_page_group(
                page.page_number,
                recoverability_id=node,
            )

            competition = image_recoverability.get(
                "candidate_groups"
            )
            groups = (
                competition.get("groups")
                if isinstance(competition, Mapping)
                else []
            )

            if isinstance(groups, list):
                for group in groups[:MAX_SAFE_NODE_REFERENCES]:
                    if not isinstance(group, Mapping):
                        continue

                    group_id = str(group.get("group_id", ""))

                    if not group_id:
                        continue

                    group_node = builder.add_node(
                        (
                            f"page:{page.page_number}:"
                            f"pipeline_competition:{group_id}"
                        ),
                        category="pipeline_competition_group",
                        source="pipeline_competition",
                        reason_code=str(
                            group.get(
                                "state",
                                "isolated_candidate",
                            )
                        ),
                        confidence=(
                            "medium"
                            if _non_negative_int(
                                group.get("pipeline_count")
                            )
                            >= 2
                            else "low"
                        ),
                        severity="review",
                        pages=[page.page_number],
                        count=_non_negative_int(
                            group.get("pipeline_count")
                        ),
                        references=(
                            [
                                "group:"
                                f"{group_id}:hash:"
                                f"{group.get('candidate_hash', '')}"
                            ]
                            if builder.policy.enabled
                            else []
                        ),
                    )
                    builder.add_edge(
                        group_node,
                        node,
                        relation="supports",
                        reason_code=(
                            "candidate_group_supports_image_recoverability"
                        ),
                        confidence="medium",
                    )
                    builder.add_page_group(
                        page.page_number,
                        recoverability_id=group_node,
                    )

            regional = image_recoverability.get("regional_candidates")
            if isinstance(regional, list):
                for item in regional[:MAX_SAFE_NODE_REFERENCES]:
                    if not isinstance(item, Mapping) or not item.get("region_id"):
                        continue
                    region_node = builder.add_node(
                        f"page:{page.page_number}:regional_recoverability:{item['region_id']}",
                        category="recoverability_signal", source="image_recoverability",
                        reason_code=str(item.get("state", "no_candidate")), confidence="low",
                        severity="review", pages=[page.page_number],
                        count=_non_negative_int(len(item.get("supporting_pipeline_ids", []))),
                        references=([f"bbox:{item.get('bbox')}", f"hash:{item.get('candidate_hash', '')}"] if builder.policy.enabled else []),
                    )
                    builder.add_edge(region_node, node, relation="supports",
                        reason_code="regional_candidate_supports_image_recoverability", confidence="low")
                    for pipeline_id in item.get("supporting_pipeline_ids", [])[:4]:
                        pipeline_node = builder.add_node(
                            f"page:{page.page_number}:recoverability_pipeline:{pipeline_id}",
                            category="recoverability_signal", source="image_recoverability",
                            reason_code="adaptively_selected_pipeline", confidence="low",
                            severity="review", pages=[page.page_number], count=1)
                        builder.add_edge(pipeline_node, region_node, relation="supports",
                            reason_code="region_evaluated_by_selected_pipeline", confidence="low")
                    builder.add_page_group(page.page_number, recoverability_id=region_node)

    image_manipulation = page.metadata.get("image_manipulation")

    if isinstance(image_manipulation, Mapping):
        status = str(image_manipulation.get("status", ""))

        if status in IMAGE_MANIPULATION_REVIEW_STATUSES:
            references = []

            if builder.policy.enabled:
                ela = (
                    image_manipulation.get("ela")
                    if isinstance(image_manipulation.get("ela"), Mapping)
                    else {}
                )
                noise = (
                    image_manipulation.get("noise")
                    if isinstance(image_manipulation.get("noise"), Mapping)
                    else {}
                )
                sharpness = (
                    image_manipulation.get("sharpness")
                    if isinstance(
                        image_manipulation.get("sharpness"),
                        Mapping,
                    )
                    else {}
                )
                references = [
                    f"ela_mean:{ela.get('mean_difference', 0)}",
                    (
                        "noise_inconsistency:"
                        f"{noise.get('inconsistency_score', 0)}"
                    ),
                    (
                        "sharpness_inconsistency:"
                        f"{sharpness.get('inconsistency_score', 0)}"
                    ),
                ]

            node = builder.add_node(
                f"page:{page.page_number}:image_manipulation:{status}",
                category="image_manipulation_signal",
                source="image_manipulation",
                reason_code=status,
                confidence=(
                    "medium"
                    if status
                    in {
                        "review_required",
                        "multiple_inconsistency_signals",
                    }
                    else "low"
                ),
                severity="review",
                pages=[page.page_number],
                count=_non_negative_int(
                    image_manipulation.get("review_signal_count")
                ),
                references=references,
            )
            builder.add_edge(
                page_node,
                node,
                relation="has_signal",
                reason_code="page_has_image_manipulation_signal",
                confidence="medium",
            )
            builder.add_page_group(
                page.page_number,
                signal_id=node,
            )

            regions = image_manipulation.get("regions")

            if isinstance(regions, list):
                for region in regions[:MAX_SAFE_NODE_REFERENCES]:
                    if not isinstance(region, Mapping):
                        continue

                    region_id = str(region.get("region_id", ""))

                    if not region_id:
                        continue

                    bbox = region.get("bbox")

                    if not isinstance(bbox, list):
                        bbox = []

                    region_node = builder.add_node(
                        (
                            f"page:{page.page_number}:"
                            f"image_manipulation_region:{region_id}"
                        ),
                        category="image_manipulation_signal",
                        source="image_manipulation",
                        reason_code=str(
                            region.get("reason_code", "")
                        ),
                        confidence=str(
                            region.get("confidence", "low")
                        ),
                        severity="review",
                        pages=[page.page_number],
                        count=1,
                        references=(
                            [
                                "bbox:"
                                + ",".join(
                                    str(value)
                                    for value in bbox[:4]
                                ),
                                f"score:{region.get('score', 0)}",
                            ]
                            if builder.policy.enabled
                            else []
                        ),
                    )
                    builder.add_edge(
                        region_node,
                        node,
                        relation="supports",
                        reason_code=(
                            "region_supports_image_manipulation_signal"
                        ),
                        confidence="medium",
                    )
                    builder.add_page_group(
                        page.page_number,
                        signal_id=region_node,
                    )

            copy_move = image_manipulation.get("copy_move")
            candidates = copy_move.get("candidates") if isinstance(copy_move, Mapping) else []
            if isinstance(candidates, list):
                for candidate in candidates[:MAX_SAFE_NODE_REFERENCES]:
                    if not isinstance(candidate, Mapping) or not candidate.get("candidate_id"):
                        continue
                    candidate_node = builder.add_node(
                        f"page:{page.page_number}:image_manipulation_candidate:{candidate['candidate_id']}",
                        category="image_manipulation_signal", source="image_manipulation",
                        reason_code=str(candidate.get("reason_code", "")), confidence="low",
                        severity="review", pages=[page.page_number],
                        count=_non_negative_int(candidate.get("support_count")),
                        references=([f"source_bbox:{candidate.get('source_bbox')}",
                                     f"target_bbox:{candidate.get('target_bbox')}",
                                     f"similarity:{candidate.get('similarity_score', 0)}"]
                                    if builder.policy.enabled else []),
                    )
                    builder.add_edge(candidate_node, node, relation="supports",
                        reason_code="copy_move_candidate_supports_image_inconsistency",
                        confidence="low")
                    builder.add_page_group(page.page_number, signal_id=candidate_node)

    for finding in page.findings:
        category = (
            "ocr_signal"
            if finding.source == "ocr"
            else "page_finding"
        )
        node = builder.add_node(
            f"page:{page.page_number}:finding:{finding.code}",
            category=category,
            source=finding.source,
            reason_code=finding.code,
            confidence=str(finding.evidence.value),
            severity=finding.severity.value,
            pages=[page.page_number],
            count=1,
        )
        builder.add_edge(
            page_node,
            node,
            relation="has_signal",
            reason_code="page_has_finding",
            confidence="medium",
        )
        builder.add_page_group(
            page.page_number,
            signal_id=node,
        )


def _add_document_recoverability_nodes(
    builder: _GraphBuilder,
    document: DocumentAnalysisResult,
) -> None:
    recoverability = document.metadata.get("pdf_recoverability")

    if not isinstance(recoverability, Mapping):
        return

    status = str(recoverability.get("status", ""))

    if status not in {
        "recoverable_text_confirmed",
        "possible_recoverable_text",
    }:
        return

    pages = recoverability.get("recoverable_pages") or recoverability.get(
        "possible_pages"
    )
    node = builder.add_node(
        f"document:recoverability:{status}",
        category="recoverability_signal",
        source="pdf_recoverability",
        reason_code=status,
        confidence=(
            "high"
            if status == "recoverable_text_confirmed"
            else "medium"
        ),
        severity="review",
        pages=pages if isinstance(pages, list) else [],
        count=_non_negative_int(recoverability.get("fragment_count")),
    )
    builder.add_edge(
        "document",
        node,
        relation="has_signal",
        reason_code="document_has_recoverability_signal",
        confidence="medium",
    )


def _add_document_image_recoverability_nodes(
    builder: _GraphBuilder,
    document: DocumentAnalysisResult,
) -> None:
    recoverability = document.metadata.get("image_recoverability")

    if not isinstance(recoverability, Mapping):
        return

    status = str(recoverability.get("status", ""))

    if status not in IMAGE_RECOVERABILITY_STATUSES:
        return

    pages = recoverability.get("candidate_pages")
    confidence = (
        "medium"
        if status in {"possible_recovery", "multi_pipeline_support"}
        else "low"
    )
    node = builder.add_node(
        f"document:image_recoverability:{status}",
        category="recoverability_signal",
        source="image_recoverability",
        reason_code=status,
        confidence=confidence,
        severity="review",
        pages=pages if isinstance(pages, list) else [],
        count=_non_negative_int(
            recoverability.get("candidate_page_count")
        ),
    )
    builder.add_edge(
        "document",
        node,
        relation="has_signal",
        reason_code="document_has_image_recoverability_signal",
        confidence=confidence,
    )


def _add_document_image_manipulation_nodes(
    builder: _GraphBuilder,
    document: DocumentAnalysisResult,
) -> None:
    manipulation = document.metadata.get("image_manipulation")

    if not isinstance(manipulation, Mapping):
        return

    status = str(manipulation.get("status", ""))

    if status not in IMAGE_MANIPULATION_REVIEW_STATUSES:
        return

    pages = manipulation.get("review_pages")
    confidence = (
        "medium"
        if status
        in {
            "review_required",
            "multiple_inconsistency_signals",
        }
        else "low"
    )
    node = builder.add_node(
        f"document:image_manipulation:{status}",
        category="image_manipulation_signal",
        source="image_manipulation",
        reason_code=status,
        confidence=confidence,
        severity="review",
        pages=pages if isinstance(pages, list) else [],
        count=_non_negative_int(
            manipulation.get("review_page_count")
        ),
    )
    builder.add_edge(
        "document",
        node,
        relation="has_signal",
        reason_code="document_has_image_manipulation_signal",
        confidence=confidence,
    )


def _add_document_history_nodes(
    builder: _GraphBuilder,
    document: DocumentAnalysisResult,
    page_nodes: Mapping[int, str],
) -> None:
    history = document.metadata.get("document_history")

    if not isinstance(history, Mapping):
        return

    for field in DOCUMENT_HISTORY_FIELDS:
        count = _non_negative_int(history.get(field))

        if count <= 0:
            continue

        signal_id = field.removesuffix("_count")
        node = builder.add_node(
            f"document:history:{signal_id}",
            category="document_history_signal",
            source="document_history",
            reason_code=signal_id,
            confidence="medium",
            severity="review",
            count=count,
        )
        builder.add_edge(
            "document",
            node,
            relation="has_signal",
            reason_code="document_has_history_signal",
            confidence="medium",
        )

    for page_number, page_node in page_nodes.items():
        try:
            page = document.page(page_number)
        except KeyError:
            continue

        structure = page.metadata.get("pdf_structure")

        if not isinstance(structure, Mapping):
            continue

        for field, signal_id in PAGE_HISTORY_FIELDS:
            if _non_negative_int(structure.get(field)) <= 0:
                continue

            document_node = f"document:history:{signal_id}"
            page_history_node = f"page:{page_number}:history:{signal_id}"

            if document_node in builder.nodes:
                builder.add_edge(
                    page_history_node,
                    document_node,
                    relation="supports",
                    reason_code="page_history_supports_document_history",
                    confidence="medium",
                )


def _add_risk_nodes(
    builder: _GraphBuilder,
    document: DocumentAnalysisResult,
    page_nodes: Mapping[int, str],
) -> None:
    risk = document.metadata.get("pdf_structure_risk")

    if isinstance(risk, Mapping):
        level = str(risk.get("level", "safe"))
        node = builder.add_node(
            "document:risk:pdf_structure",
            category="risk_signal",
            source="pdf_risk_scoring",
            reason_code=f"pdf_structure_risk_{level}",
            confidence=_confidence_from_risk(level),
            severity=level,
            count=_non_negative_int(risk.get("score")),
        )
        builder.add_edge(
            "document",
            node,
            relation="has_signal",
            reason_code="document_has_risk_signal",
            confidence=_confidence_from_risk(level),
        )

        for evidence_id in sorted(builder.nodes):
            if evidence_id == node or evidence_id.startswith("document:risk"):
                continue

            if (
                ":recoverability:" in evidence_id
                or ":history:" in evidence_id
                or ":pdf_structure:" in evidence_id
                or ":image_forensics:" in evidence_id
                or ":image_recoverability:" in evidence_id
                or ":image_manipulation:" in evidence_id
                or ":image_manipulation_region:" in evidence_id
                or ":pipeline_competition:" in evidence_id
            ):
                builder.add_edge(
                    evidence_id,
                    node,
                    relation="supports",
                    reason_code="evidence_supports_document_risk",
                    confidence="medium",
                )

    for page_number, page_node in page_nodes.items():
        try:
            page = document.page(page_number)
        except KeyError:
            continue

        page_risk = page.metadata.get("pdf_structure_risk")

        if not isinstance(page_risk, Mapping):
            continue

        level = str(page_risk.get("level", "safe"))
        node = builder.add_node(
            f"page:{page_number}:risk:pdf_structure",
            category="risk_signal",
            source="pdf_risk_scoring",
            reason_code=f"page_pdf_structure_risk_{level}",
            confidence=_confidence_from_risk(level),
            severity=level,
            pages=[page_number],
            count=_non_negative_int(page_risk.get("score")),
        )
        builder.add_edge(
            page_node,
            node,
            relation="has_signal",
            reason_code="page_has_risk_signal",
            confidence=_confidence_from_risk(level),
        )
        builder.add_page_group(page_number, risk_id=node)

        for evidence_id in sorted(builder.nodes):
            if not evidence_id.startswith(f"page:{page_number}:"):
                continue

            if evidence_id == node or ":risk:" in evidence_id:
                continue

            builder.add_edge(
                evidence_id,
                node,
                relation="supports",
                reason_code="page_evidence_supports_page_risk",
                confidence="medium",
            )


def _add_cross_page_nodes(
    builder: _GraphBuilder,
    document: DocumentAnalysisResult,
    page_nodes: Mapping[int, str],
) -> None:
    for finding in document.cross_page_findings:
        pages = [
            page
            for page in finding.pages
            if _safe_page(page) in page_nodes
        ]
        node = builder.add_node(
            f"cross_page:{finding.code}",
            category="cross_page_signal",
            source=finding.source,
            reason_code=finding.code,
            confidence=finding.evidence.value,
            severity=finding.severity.value,
            pages=pages,
            count=len(pages),
        )
        builder.add_edge(
            "document",
            node,
            relation="has_signal",
            reason_code="document_has_cross_page_signal",
            confidence="medium",
        )

        for page in pages:
            builder.add_edge(
                node,
                page_nodes[int(page)],
                relation="affects_page",
                reason_code="cross_page_signal_affects_page",
                confidence="medium",
            )
            builder.add_page_group(
                int(page),
                cross_page_id=node,
            )


def sanitized_evidence_graph(
    value: Mapping[str, Any] | None,
) -> dict[str, Any] | None:
    if not isinstance(value, Mapping):
        return None

    policy = policy_from_mapping(value)
    nodes = []

    raw_nodes = value.get("nodes")

    if isinstance(raw_nodes, list):
        for item in raw_nodes[:MAX_GRAPH_NODES]:
            if not isinstance(item, Mapping):
                continue

            category = str(item.get("category", ""))

            if category not in NODE_CATEGORIES:
                continue

            node = {
                "id": str(item.get("id", "")),
                "category": category,
                "source": str(item.get("source", "")),
                "reason_code": str(item.get("reason_code", "")),
                "confidence": str(item.get("confidence", "low")),
                "severity": str(item.get("severity", "info")),
                "pages": [
                    _safe_page(page)
                    for page in item.get("pages", [])
                    if _safe_page(page) >= 1
                ][:MAX_SAFE_NODE_REFERENCES],
                "count": _non_negative_int(item.get("count")),
            }

            if policy.enabled and isinstance(
                item.get("safe_references"),
                list,
            ):
                node["safe_references"] = [
                    str(reference)
                    for reference in item["safe_references"][
                        :MAX_SAFE_NODE_REFERENCES
                    ]
                ]

            if node["id"]:
                nodes.append(node)

    node_ids = {
        node["id"]
        for node in nodes
    }
    edges = []
    raw_edges = value.get("edges")

    if isinstance(raw_edges, list):
        for item in raw_edges[:MAX_GRAPH_EDGES]:
            if not isinstance(item, Mapping):
                continue

            source = str(item.get("source", ""))
            target = str(item.get("target", ""))
            relation = str(item.get("relation", ""))

            if (
                source not in node_ids
                or target not in node_ids
                or relation not in EDGE_RELATIONS
            ):
                continue

            edges.append(
                {
                    "id": str(item.get("id", "")),
                    "source": source,
                    "target": target,
                    "relation": relation,
                    "reason_code": str(item.get("reason_code", "")),
                    "confidence": str(item.get("confidence", "low")),
                }
            )

    category_counts = Counter(
        node["category"]
        for node in nodes
    )
    page_groups = []
    raw_groups = value.get("page_groups")

    if isinstance(raw_groups, list):
        for item in raw_groups[:MAX_GRAPH_GROUPS]:
            if not isinstance(item, Mapping):
                continue

            page_number = _safe_page(item.get("page_number"))

            if page_number < 1:
                continue

            page_groups.append(
                {
                    "page_number": page_number,
                    "signal_ids": _safe_node_ids(
                        item.get("signal_ids"),
                        node_ids,
                    ),
                    "recoverability_ids": _safe_node_ids(
                        item.get("recoverability_ids"),
                        node_ids,
                    ),
                    "history_ids": _safe_node_ids(
                        item.get("history_ids"),
                        node_ids,
                    ),
                    "risk_ids": _safe_node_ids(
                        item.get("risk_ids"),
                        node_ids,
                    ),
                    "cross_page_ids": _safe_node_ids(
                        item.get("cross_page_ids"),
                        node_ids,
                    ),
                }
            )

    return {
        "schema": EVIDENCE_GRAPH_SCHEMA,
        "mode": policy.mode,
        "forensic_mode_enabled": policy.enabled,
        "node_count": len(nodes),
        "edge_count": len(edges),
        "category_counts": dict(sorted(category_counts.items())),
        "nodes": sorted(nodes, key=lambda node: node["id"]),
        "edges": sorted(edges, key=lambda edge: edge["id"]),
        "page_groups": sorted(
            page_groups,
            key=lambda group: group["page_number"],
        ),
        "limits": {
            "max_nodes": MAX_GRAPH_NODES,
            "max_edges": MAX_GRAPH_EDGES,
            "max_page_groups": MAX_GRAPH_PAGE_GROUPS,
        },
        "presentation_policy": {
            "standard_output_privacy_safe": True,
            "raw_content_default_visible": False,
            "safe_references_forensic_only": True,
        },
        "notice": str(value.get("notice", "")),
    }


def _safe_node_ids(
    values: Any,
    node_ids: set[str],
) -> list[str]:
    if not isinstance(values, list):
        return []

    return sorted(
        {
            str(value)
            for value in values
            if str(value) in node_ids
        }
    )[:MAX_SAFE_NODE_REFERENCES]
