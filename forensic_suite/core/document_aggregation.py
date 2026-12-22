from __future__ import annotations

import hashlib
from collections import defaultdict
from pathlib import Path
from typing import Any, Iterable, Mapping, Sequence

from forensic_suite.config import REPORT_DIR
from forensic_suite.core.document_results import (
    CrossPageFinding,
    DocumentAnalysisResult,
    EvidenceLevel,
    Finding,
    FindingSeverity,
    PageAnalysisResult,
)
from forensic_suite.core.attachment_inventory import (
    sanitized_attachment_inventory,
)
from forensic_suite.core.document_history import (
    sanitized_document_history,
)
from forensic_suite.core.evidence_graph import (
    build_evidence_graph,
)
from forensic_suite.core.forensic_mode import (
    ForensicModePolicy,
    forensic_mode_policy,
)
from forensic_suite.core.forensic_explanations import (
    generate_forensic_explanations,
)
from forensic_suite.core.forensic_correlation import (
    generate_forensic_correlations,
)
from forensic_suite.core.forensic_confidence import (
    generate_forensic_confidence,
)
from forensic_suite.core.investigation_engine import (
    generate_investigation_plan,
)
from forensic_suite.core.forensic_workspace import (
    build_forensic_workspace_metadata,
)
from forensic_suite.core.image_forensics import (
    IMAGE_FORENSICS_REVIEW,
    sanitized_image_forensics,
)
from forensic_suite.core.image_recoverability import (
    STATUS_MULTI_PIPELINE_SUPPORT,
    STATUS_NO_IMPROVEMENT,
    STATUS_POSSIBLE_RECOVERY,
    STATUS_REVIEW_REQUIRED,
    STATUS_WEAK_CANDIDATE,
    sanitized_image_recoverability,
)
from forensic_suite.core.obscured_text import (
    obscured_document_summary,
    sanitized_obscured_text,
)
from forensic_suite.core.scan_redaction import (
    STATUS_STRUCTURE as SCAN_REDACTION_STRUCTURE,
    sanitized_scan_redaction,
    scan_redaction_document_summary,
)
from forensic_suite.core.image_manipulation import (
    IMAGE_MANIPULATION_REVIEW_STATUSES,
    STATUS_MULTIPLE_INCONSISTENCY_SIGNALS,
    STATUS_NO_SIGNIFICANT_SIGNAL,
    STATUS_REVIEW_REQUIRED as IMAGE_MANIPULATION_REVIEW_REQUIRED,
    STATUS_WEAK_REVIEW_SIGNAL,
    sanitized_image_manipulation,
)
from forensic_suite.core.pdf_recoverability import (
    RECOVERY_CONFIRMED,
    document_recoverability_summary,
    sanitized_page_recoverability,
)
from forensic_suite.core.pdf_structure_integration import (
    PDF_STRUCTURE_REPEATED_FINDING_EXCLUSIONS,
    pdf_structure_cross_page_findings_for_pages,
    pdf_structure_document_summary,
    pdf_structure_findings,
    pdf_structure_pages_by_number,
    sanitized_pdf_document_inventory,
    sanitized_pdf_page_structure,
)
from forensic_suite.core.pdf_risk_scoring import (
    score_pdf_document_structure,
    score_pdf_page_structure,
)
from forensic_suite.utils.files import ensure_dir, safe_name


class AnalysisRunResults(list):
    """
    Rückwärtskompatible Ergebnisliste mit zusätzlichen Dokumentresultaten.
    """

    def __init__(
        self,
        page_results: Iterable[Mapping[str, Any]] = (),
        *,
        documents: Sequence[DocumentAnalysisResult] = (),
        document_paths: Sequence[Path] = (),
        cross_document: Mapping[str, Any] | None = None,
        scan_fusion: Mapping[str, Any] | None = None,
    ) -> None:
        super().__init__(page_results)
        self.documents = tuple(documents)
        self.document_paths = tuple(document_paths)
        self.cross_document = cross_document
        self.scan_fusion = scan_fusion


def source_kind_from_path(source_path: str) -> str:
    extension = Path(source_path).suffix.lower()

    if extension == ".pdf":
        return "pdf"

    if extension in {".tif", ".tiff"}:
        return "tiff"

    return "image"


def _page_number(record: Mapping[str, Any]) -> int:
    value = record.get("page_number")

    if value is None:
        return 1

    return int(value)


def _image_size(
    result: Mapping[str, Any] | None,
) -> tuple[int, int] | None:
    if not result:
        return None

    shape = result.get("shape")

    if not isinstance(shape, (list, tuple)) or len(shape) < 2:
        return None

    height = int(shape[0])
    width = int(shape[1])

    if width <= 0 or height <= 0:
        return None

    return width, height


def _findings_from_result(
    result: Mapping[str, Any] | None,
) -> tuple[Finding, ...]:
    if not result:
        return ()

    findings: list[Finding] = [
        Finding(
            code="assessment_scope_incomplete",
            title="Prüfumfang nicht vollständig",
            message=(
                "Die aktuelle Auswertung umfasst Rasterfilter, OCR "
                "und die Erkennung dunkler Bereiche. Sie weist nicht "
                "nach, dass eine Schwärzung sicher entfernt wurde."
            ),
            severity=FindingSeverity.INFO,
            evidence=EvidenceLevel.INCONCLUSIVE,
            source="analysis_scope",
            metadata={
                "completed_checks": [
                    "raster_filters",
                    "ocr_variants",
                    "dark_region_detection",
                ],
                "missing_checks": [
                    "pdf_text_object_analysis",
                    "pdf_overlay_geometry",
                    "pdf_annotations",
                    "pdf_transparency",
                    "embedded_object_analysis",
                ],
            },
        )
    ]

    regions = result.get("regions")

    if isinstance(regions, list) and regions:
        findings.append(
            Finding(
                code="dark_regions_detected",
                title="Dunkle Bereiche erkannt",
                message=(
                    f"{len(regions)} dunkle Bereiche wurden "
                    "als technische Kandidaten erkannt."
                ),
                severity=FindingSeverity.LOW,
                evidence=EvidenceLevel.POSSIBLE,
                source="dark_region_detector",
                metadata={
                    "region_count": len(regions),
                },
            )
        )

    ocr = result.get("ocr")

    if isinstance(ocr, list) and ocr:
        findings.append(
            Finding(
                code="ocr_results_available",
                title="OCR-Ergebnisse vorhanden",
                message=(
                    f"{len(ocr)} OCR-Varianten wurden "
                    "für diese Seite erzeugt."
                ),
                severity=FindingSeverity.INFO,
                evidence=EvidenceLevel.CONFIRMED,
                source="ocr",
                metadata={
                    "ocr_variant_count": len(ocr),
                },
            )
        )

    image_forensics = sanitized_image_forensics(
        (
            result.get("image_forensics")
            if isinstance(result, Mapping)
            else None
        )
    )

    if (
        isinstance(image_forensics, Mapping)
        and image_forensics.get("status") == IMAGE_FORENSICS_REVIEW
    ):
        findings.append(
            Finding(
                code="image_forensics_review_signal",
                title="Image-forensische Review-Signale",
                message=(
                    "Klassische Bildstatistiken enthalten "
                    "Review-Signale. Dies ist kein Nachweis "
                    "einer Manipulation."
                ),
                severity=FindingSeverity.INFO,
                evidence=EvidenceLevel.POSSIBLE,
                source="image_forensics",
                metadata={
                    "signal_count": int(
                        image_forensics.get("signal_count", 0)
                    ),
                },
            )
        )

    image_recoverability = sanitized_image_recoverability(
        (
            result.get("image_recoverability")
            if isinstance(result, Mapping)
            else None
        )
    )

    if isinstance(image_recoverability, Mapping):
        status = str(image_recoverability.get("status", ""))

        if status in {
            STATUS_WEAK_CANDIDATE,
            STATUS_POSSIBLE_RECOVERY,
            STATUS_MULTI_PIPELINE_SUPPORT,
            STATUS_REVIEW_REQUIRED,
        }:
            findings.append(
                Finding(
                    code="image_recoverability_candidate",
                    title="Image-Recoverability-Kandidat",
                    message=(
                        "Deterministische Bildverbesserungen haben "
                        "OCR-Kandidaten erzeugt. Dies ist keine "
                        "bestaetigte Wiederherstellung und erfordert "
                        "Review."
                    ),
                    severity=FindingSeverity.INFO,
                    evidence=EvidenceLevel.POSSIBLE,
                    source="image_recoverability",
                    metadata={
                        "status": status,
                        "candidate_count": int(
                            image_recoverability.get(
                                "candidate_count",
                                0,
                            )
                        ),
                        "best_score": float(
                            image_recoverability.get(
                                "best_score",
                                0.0,
                            )
                        ),
                    },
                )
            )

    image_manipulation = sanitized_image_manipulation(
        (
            result.get("image_manipulation")
            if isinstance(result, Mapping)
            else None
        )
    )

    if isinstance(image_manipulation, Mapping):
        status = str(image_manipulation.get("status", ""))

        if status in IMAGE_MANIPULATION_REVIEW_STATUSES:
            findings.append(
                Finding(
                    code="image_manipulation_review_signal",
                    title="Image-Manipulation-Review-Signale",
                    message=(
                        "Image inconsistencies were detected and "
                        "require contextual review. This is not "
                        "proof of manipulation."
                    ),
                    severity=FindingSeverity.INFO,
                    evidence=EvidenceLevel.POSSIBLE,
                    source="image_manipulation",
                    metadata={
                        "status": status,
                        "review_signal_count": int(
                            image_manipulation.get(
                                "review_signal_count",
                                0,
                            )
                        ),
                        "region_count": int(
                            image_manipulation.get("region_count", 0)
                        ),
                    },
                )
            )

    scan_redaction = sanitized_scan_redaction(
        result.get("scan_redaction") if isinstance(result, Mapping) else None
    )

    if (
        isinstance(scan_redaction, Mapping)
        and scan_redaction.get("status") == SCAN_REDACTION_STRUCTURE
    ):
        findings.append(
            Finding(
                code="scan_redaction_structure",
                title="Struktur in Scan-Schwärzungsbalken",
                message=(
                    "Text-like structure is measurable inside dark "
                    "redaction boxes in at least one colour channel. "
                    "Review the enhanced crops; this is not recovered text."
                ),
                severity=FindingSeverity.INFO,
                evidence=EvidenceLevel.POSSIBLE,
                source="scan_redaction",
                metadata={
                    "status": str(scan_redaction["status"]),
                    "box_count": int(scan_redaction["box_count"]),
                    "structure_box_count": int(scan_redaction["structure_box_count"]),
                },
            )
        )

    obscured = sanitized_obscured_text(
        result.get("obscured_text") if isinstance(result, Mapping) else None
    )

    if isinstance(obscured, Mapping) and obscured.get("region_count"):
        findings.append(
            Finding(
                code="obscured_text_detected",
                title="Verpixelte oder unscharf gemachte Textstelle",
                message=(
                    "A text-sized region is pixelated or blurred. Candidate "
                    "text can be compared with it in Klartext mode; a match "
                    "is a hypothesis, not recovered text."
                ),
                severity=FindingSeverity.INFO,
                evidence=EvidenceLevel.POSSIBLE,
                source="obscured_text",
                metadata={
                    "status": str(obscured["status"]),
                    "pixelated_count": int(obscured["pixelated_count"]),
                    "blurred_count": int(obscured["blurred_count"]),
                },
            )
        )

    return tuple(findings)


def page_result_from_job_record(
    record: Mapping[str, Any],
    *,
    pdf_structure_page: Mapping[str, Any] | None = None,
    pdf_structure_error: str | None = None,
) -> PageAnalysisResult:
    raw_result = record.get("result")

    if raw_result is not None and not isinstance(raw_result, Mapping):
        raw_result = None

    errors: list[str] = []
    warnings: list[str] = []

    status = str(record.get("status") or "unknown")
    error_text = record.get("error_text")
    decode_error = record.get("result_decode_error")

    if status == "failed":
        errors.append(
            str(error_text or "Seitenanalyse fehlgeschlagen.")
        )
    elif status not in {"done", "failed"}:
        warnings.append(
            f"Unvollständiger Seitenstatus: {status}"
        )

    if decode_error:
        errors.append(
            f"Gespeichertes Seitenergebnis ist ungültig: "
            f"{decode_error}"
        )

    if status == "done" and raw_result is None:
        errors.append(
            "Abgeschlossene Seite enthält kein lesbares Ergebnis."
        )

    source_path = str(record.get("source_path") or "")
    metadata: dict[str, Any] = {
        "item_key": record.get("item_key"),
        "item_name": record.get("item_name"),
        "source_path": source_path,
        "status": status,
        "attempts": int(record.get("attempts") or 0),
        "ordinal": int(record.get("ordinal") or 0),
    }

    if raw_result is not None:
        metadata["raw_result"] = dict(raw_result)

        image_forensics = sanitized_image_forensics(
            raw_result.get("image_forensics")
        )

        if image_forensics is not None:
            metadata["image_forensics"] = image_forensics

        image_recoverability = sanitized_image_recoverability(
            raw_result.get("image_recoverability")
        )

        if image_recoverability is not None:
            metadata["image_recoverability"] = (
                image_recoverability
            )

        image_manipulation = sanitized_image_manipulation(
            raw_result.get("image_manipulation")
        )

        if image_manipulation is not None:
            metadata["image_manipulation"] = image_manipulation

        scan_redaction = sanitized_scan_redaction(
            raw_result.get("scan_redaction")
        )

        if scan_redaction is not None:
            metadata["scan_redaction"] = scan_redaction

        obscured = sanitized_obscured_text(raw_result.get("obscured_text"))

        if obscured is not None:
            metadata["obscured_text"] = obscured

    pdf_structure_summary = sanitized_pdf_page_structure(
        pdf_structure_page
    )
    pdf_recoverability_summary = None

    if pdf_structure_summary is not None:
        metadata["pdf_structure"] = pdf_structure_summary
        pdf_recoverability_summary = sanitized_page_recoverability(
            (
                pdf_structure_page.get("pdf_recoverability")
                if isinstance(pdf_structure_page, Mapping)
                else None
            )
        )

        if pdf_recoverability_summary is not None:
            metadata["pdf_recoverability"] = (
                pdf_recoverability_summary
            )

        pdf_risk = score_pdf_page_structure(
            pdf_structure_summary
        )

        if pdf_risk is not None:
            metadata["pdf_structure_risk"] = pdf_risk

    if pdf_structure_error is not None:
        warnings.append(
            "PDF-Strukturinventur nicht abgeschlossen: "
            f"{pdf_structure_error}."
        )
        metadata["pdf_structure"] = {
            "schema": "pdf_structure_page_v1",
            "analysis_skipped": True,
            "error_type": pdf_structure_error,
        }
        metadata["pdf_structure_risk"] = (
            score_pdf_page_structure(
                metadata["pdf_structure"]
            )
        )

    return PageAnalysisResult(
        page_number=_page_number(record),
        findings=(
            _findings_from_result(raw_result)
            + pdf_structure_findings(
                pdf_structure_summary,
                error_type=pdf_structure_error,
                recoverability=pdf_recoverability_summary,
            )
        ),
        errors=tuple(errors),
        warnings=tuple(warnings),
        source_kind=source_kind_from_path(source_path),
        image_size=_image_size(raw_result),
        metadata=metadata,
    )


def _group_by_source(
    records: Iterable[Mapping[str, Any]],
) -> dict[str, list[Mapping[str, Any]]]:
    grouped: dict[str, list[Mapping[str, Any]]] = defaultdict(list)

    for record in records:
        source_path = str(record.get("source_path") or "")
        grouped[source_path].append(record)

    for values in grouped.values():
        values.sort(
            key=lambda item: (
                _page_number(item),
                int(item.get("ordinal") or 0),
            )
        )

    return dict(grouped)


def _image_recoverability_document_summary(
    pages: Sequence[PageAnalysisResult],
) -> dict[str, Any] | None:
    page_summaries = []

    for page in pages:
        recoverability = page.metadata.get("image_recoverability")

        if not isinstance(recoverability, Mapping):
            continue

        page_summaries.append(
            {
                "page_number": page.page_number,
                "status": str(recoverability.get("status", "")),
                "candidate_count": int(
                    recoverability.get("candidate_count", 0)
                ),
                "candidate_group_count": int(
                    (
                        recoverability.get("candidate_groups", {})
                        if isinstance(
                            recoverability.get("candidate_groups"),
                            Mapping,
                        )
                        else {}
                    ).get("group_count", 0)
                ),
                "best_group_id": str(
                    (
                        recoverability.get("candidate_groups", {})
                        if isinstance(
                            recoverability.get("candidate_groups"),
                            Mapping,
                        )
                        else {}
                    ).get("best_group_id", "")
                ),
                "best_group_state": str(
                    (
                        recoverability.get("candidate_groups", {})
                        if isinstance(
                            recoverability.get("candidate_groups"),
                            Mapping,
                        )
                        else {}
                    ).get("best_state", "")
                ),
                "best_score": float(
                    recoverability.get("best_score", 0.0)
                ),
                "best_pipeline_id": str(
                    recoverability.get("best_pipeline_id", "")
                ),
            }
        )

    if not page_summaries:
        return None

    candidate_pages = [
        page["page_number"]
        for page in page_summaries
        if page["status"]
        in {
            STATUS_WEAK_CANDIDATE,
            STATUS_POSSIBLE_RECOVERY,
            STATUS_MULTI_PIPELINE_SUPPORT,
            STATUS_REVIEW_REQUIRED,
        }
    ]
    status_rank = {
        STATUS_MULTI_PIPELINE_SUPPORT: 4,
        STATUS_POSSIBLE_RECOVERY: 3,
        STATUS_WEAK_CANDIDATE: 2,
        STATUS_REVIEW_REQUIRED: 1,
    }
    best_status = STATUS_NO_IMPROVEMENT

    for page in page_summaries:
        if status_rank.get(page["status"], 0) > status_rank.get(
            best_status,
            0,
        ):
            best_status = page["status"]

    return {
        "schema": "image_recoverability_document_summary_v1",
        "status": best_status,
        "page_count": len(page_summaries),
        "candidate_page_count": len(candidate_pages),
        "candidate_pages": candidate_pages,
        "max_score": round(
            max(
                [page["best_score"] for page in page_summaries]
                or [0.0]
            ),
            6,
        ),
        "pages": sorted(
            page_summaries,
            key=lambda page: page["page_number"],
        ),
        "notice": (
            "Image recoverability candidates are OCR comparison "
            "results for review, not confirmed recovery."
        ),
    }


def _image_manipulation_document_summary(
    pages: Sequence[PageAnalysisResult],
) -> dict[str, Any] | None:
    page_summaries = []

    for page in pages:
        manipulation = page.metadata.get("image_manipulation")

        if not isinstance(manipulation, Mapping):
            continue

        page_summaries.append(
            {
                "page_number": page.page_number,
                "status": str(manipulation.get("status", "")),
                "review_signal_count": int(
                    manipulation.get("review_signal_count", 0)
                ),
                "region_count": int(
                    manipulation.get("region_count", 0)
                ),
                "ela_mean_difference": float(
                    (
                        manipulation.get("ela", {})
                        if isinstance(manipulation.get("ela"), Mapping)
                        else {}
                    ).get("mean_difference", 0.0)
                ),
                "noise_inconsistency_score": float(
                    (
                        manipulation.get("noise", {})
                        if isinstance(manipulation.get("noise"), Mapping)
                        else {}
                    ).get("inconsistency_score", 0.0)
                ),
                "sharpness_inconsistency_score": float(
                    (
                        manipulation.get("sharpness", {})
                        if isinstance(
                            manipulation.get("sharpness"),
                            Mapping,
                        )
                        else {}
                    ).get("inconsistency_score", 0.0)
                ),
                "resampling_score": float((manipulation.get("resampling", {}) if isinstance(manipulation.get("resampling"), Mapping) else {}).get("score", 0.0)),
                "jpeg_recompression_score": float((manipulation.get("jpeg", {}) if isinstance(manipulation.get("jpeg"), Mapping) else {}).get("recompression_score", 0.0)),
                "copy_move_candidate_count": int((manipulation.get("copy_move", {}) if isinstance(manipulation.get("copy_move"), Mapping) else {}).get("candidate_count", 0)),
            }
        )

    if not page_summaries:
        return None

    review_pages = [
        page["page_number"]
        for page in page_summaries
        if page["status"] in IMAGE_MANIPULATION_REVIEW_STATUSES
    ]
    status_rank = {
        STATUS_MULTIPLE_INCONSISTENCY_SIGNALS: 4,
        IMAGE_MANIPULATION_REVIEW_REQUIRED: 3,
        STATUS_WEAK_REVIEW_SIGNAL: 2,
        STATUS_NO_SIGNIFICANT_SIGNAL: 1,
    }
    best_status = STATUS_NO_SIGNIFICANT_SIGNAL

    for page in page_summaries:
        if status_rank.get(page["status"], 0) > status_rank.get(
            best_status,
            0,
        ):
            best_status = page["status"]

    return {
        "schema": "image_manipulation_document_summary_v1",
        "status": best_status,
        "page_count": len(page_summaries),
        "review_page_count": len(review_pages),
        "review_pages": review_pages,
        "max_review_signal_count": max(
            [
                page["review_signal_count"]
                for page in page_summaries
            ]
            or [0]
        ),
        "max_region_count": max(
            [page["region_count"] for page in page_summaries]
            or [0]
        ),
        "pages": sorted(
            page_summaries,
            key=lambda page: page["page_number"],
        ),
        "notice": (
            "Image manipulation signals are deterministic "
            "inconsistency indicators for review. They are not "
            "proof of manipulation."
        ),
    }


def _expected_pages(
    source_path: str,
    manifest_records: Sequence[Mapping[str, Any]],
) -> int:
    pages = [
        int(record["page_number"])
        for record in manifest_records
        if (
            str(record.get("source_path") or "") == source_path
            and record.get("page_number") is not None
        )
    ]

    if pages:
        return max(pages)

    return 1


def build_document_results(
    *,
    job_records: Sequence[Mapping[str, Any]],
    manifest_records: Sequence[Mapping[str, Any]],
    pdf_structure_results: Mapping[str, Mapping[str, Any]] | None = None,
    pdf_structure_errors: Mapping[str, str] | None = None,
    mode_policy: ForensicModePolicy | None = None,
) -> tuple[DocumentAnalysisResult, ...]:
    grouped = _group_by_source(job_records)
    documents: list[DocumentAnalysisResult] = []
    pdf_results = dict(pdf_structure_results or {})
    pdf_errors = dict(pdf_structure_errors or {})
    policy = mode_policy or forensic_mode_policy()

    for source_path, records in sorted(grouped.items()):
        source = Path(source_path)
        structure_result = pdf_results.get(source_path)
        structure_pages = {}

        structure_pages = pdf_structure_pages_by_number(
            structure_result
        )

        structure_error = pdf_errors.get(source_path)
        pages = tuple(
            page_result_from_job_record(
                record,
                pdf_structure_page=structure_pages.get(
                    _page_number(record)
                ),
                pdf_structure_error=structure_error,
            )
            for record in records
        )

        document_metadata = {
            "source_path": source_path,
            "source_kind": source_kind_from_path(
                source_path
            ),
            "selected_pages": [
                page.page_number
                for page in pages
            ],
        }
        document_metadata["forensic_workspace"] = (
            build_forensic_workspace_metadata(
                source_kind=document_metadata["source_kind"],
                selected_pages=document_metadata[
                    "selected_pages"
                ],
                mode_policy=policy,
            )
        )

        structure_inventory = sanitized_pdf_document_inventory(
            structure_result
        )
        document_history = sanitized_document_history(
            (
                structure_result.get("document_history")
                if isinstance(structure_result, Mapping)
                else None
            )
        )

        if structure_inventory is not None:
            document_metadata["pdf_structure_inventory"] = (
                structure_inventory
            )

        if document_history is not None:
            document_metadata["document_history"] = document_history

        attachment_inventory = sanitized_attachment_inventory(
            structure_result.get("attachment_inventory")
            if isinstance(structure_result, Mapping)
            else None
        )

        if attachment_inventory is not None:
            document_metadata["attachment_inventory"] = (
                attachment_inventory
            )

        if structure_error:
            document_metadata["pdf_structure_error"] = (
                structure_error
            )

        image_recoverability_summary = (
            _image_recoverability_document_summary(pages)
        )

        if image_recoverability_summary is not None:
            document_metadata["image_recoverability"] = (
                image_recoverability_summary
            )

        image_manipulation_summary = (
            _image_manipulation_document_summary(pages)
        )

        if image_manipulation_summary is not None:
            document_metadata["image_manipulation"] = (
                image_manipulation_summary
            )

        scan_redaction_summary = scan_redaction_document_summary(
            (page.page_number, page.metadata.get("scan_redaction"))
            for page in pages
        )

        if scan_redaction_summary is not None:
            document_metadata["scan_redaction"] = scan_redaction_summary

        obscured_summary = obscured_document_summary(
            (page.page_number, page.metadata.get("obscured_text"))
            for page in pages
        )

        if obscured_summary is not None:
            document_metadata["obscured_text"] = obscured_summary

        structure_summary = None
        if (
            source_kind_from_path(source_path) == "pdf"
            and (
                structure_inventory is not None
                or structure_error is not None
                or any(
                    "pdf_structure" in page.metadata
                    for page in pages
                )
            )
        ):
            structure_summary = pdf_structure_document_summary(
                pages=pages,
                expected_pages=_expected_pages(
                    source_path,
                    manifest_records,
                ),
            )

        if structure_summary is not None:
            recoverability_summary = (
                document_recoverability_summary(pages)
            )

            if recoverability_summary is not None:
                document_metadata["pdf_recoverability"] = (
                    recoverability_summary
                )

            document_metadata[
                "pdf_structure_document_summary"
            ] = structure_summary
            document_metadata["pdf_structure_risk"] = (
                score_pdf_document_structure(
                    summary=structure_summary,
                    pages=pages,
                    document_history=document_history,
                )
            )

        recoverability_findings: tuple[CrossPageFinding, ...] = ()
        recoverability_summary = document_metadata.get(
            "pdf_recoverability"
        )

        if (
            isinstance(recoverability_summary, Mapping)
            and recoverability_summary.get("status")
            == RECOVERY_CONFIRMED
            and int(
                recoverability_summary.get(
                    "recoverable_page_count",
                    0,
                )
            )
            >= 2
        ):
            recoverability_findings = (
                CrossPageFinding(
                    code=(
                        "pdf_multi_page_recoverable_text"
                    ),
                    title=(
                        "Recoverbarer PDF-Text auf mehreren Seiten"
                    ),
                    message=(
                        "Auf mehreren PDF-Seiten bleiben "
                        "Textoperatoren hinter späteren "
                        "deckenden Overlays technisch vorhanden. "
                        "Dies beschreibt Recoverability im "
                        "PDF-Objektmodell, nicht jede "
                        "Redaktionsart."
                    ),
                    pages=tuple(
                        recoverability_summary.get(
                            "recoverable_pages",
                            [],
                        )
                    ),
                    severity=FindingSeverity.INFO,
                    evidence=EvidenceLevel.CONFIRMED,
                    source="pdf_recoverability",
                    metadata={
                        "page_count": int(
                            recoverability_summary.get(
                                "recoverable_page_count",
                                0,
                            )
                        ),
                    },
                ),
            )

        document = DocumentAnalysisResult.build(
            source_name=source.name or "unbekannte-quelle",
            pages=pages,
            expected_pages=_expected_pages(
                source_path,
                manifest_records,
            ),
            metadata=document_metadata,
            additional_cross_page_findings=(
                pdf_structure_cross_page_findings_for_pages(
                    pages
                )
                + recoverability_findings
                if structure_summary is not None
                else ()
            ),
            repeated_finding_exclusions=(
                PDF_STRUCTURE_REPEATED_FINDING_EXCLUSIONS
                if structure_summary is not None
                else ()
            ),
        )
        document.metadata["forensic_explanations"] = (
            generate_forensic_explanations(
                document,
                mode_policy=policy,
            )
        )
        document.metadata["forensic_correlations"] = (
            generate_forensic_correlations(
                document,
                mode_policy=policy,
            )
        )
        document.metadata["forensic_confidence"] = (
            generate_forensic_confidence(
                document,
                mode_policy=policy,
            )
        )
        document.metadata["investigation_plan"] = (
            generate_investigation_plan(
                document,
                mode_policy=policy,
            )
        )
        document.metadata["evidence_graph"] = build_evidence_graph(
            document,
            mode_policy=policy,
        )
        documents.append(document)

    return tuple(documents)


def _document_filename(
    document: DocumentAnalysisResult,
) -> str:
    source_path = str(
        document.metadata.get(
            "source_path",
            document.source_name,
        )
    )
    suffix = hashlib.sha256(
        source_path.encode("utf-8")
    ).hexdigest()[:12]

    return (
        f"{safe_name(Path(document.source_name).stem)}"
        f"-{suffix}.json"
    )


def write_document_results(
    documents: Sequence[DocumentAnalysisResult],
    *,
    output_dir: Path | None = None,
) -> tuple[Path, ...]:
    target_dir = (
        output_dir
        if output_dir is not None
        else REPORT_DIR / "document_results"
    )
    ensure_dir(target_dir)

    paths: list[Path] = []

    for document in documents:
        target = target_dir / _document_filename(document)
        document.write_json(target)
        paths.append(target)

    return tuple(paths)


def aggregate_job_results(
    *,
    job_records: Sequence[Mapping[str, Any]],
    manifest_records: Sequence[Mapping[str, Any]],
    pdf_structure_results: Mapping[str, Mapping[str, Any]] | None = None,
    pdf_structure_errors: Mapping[str, str] | None = None,
    output_dir: Path | None = None,
    mode_policy: ForensicModePolicy | None = None,
) -> tuple[
    tuple[DocumentAnalysisResult, ...],
    tuple[Path, ...],
]:
    documents = build_document_results(
        job_records=job_records,
        manifest_records=manifest_records,
        pdf_structure_results=pdf_structure_results,
        pdf_structure_errors=pdf_structure_errors,
        mode_policy=mode_policy,
    )
    paths = write_document_results(
        documents,
        output_dir=output_dir,
    )
    return documents, paths
