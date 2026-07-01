from __future__ import annotations

import hashlib
from collections import defaultdict
from pathlib import Path
from typing import Any, Iterable, Mapping, Sequence

from forensic_suite.config import REPORT_DIR
from forensic_suite.core.document_results import (
    DocumentAnalysisResult,
    EvidenceLevel,
    Finding,
    FindingSeverity,
    PageAnalysisResult,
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
    ) -> None:
        super().__init__(page_results)
        self.documents = tuple(documents)
        self.document_paths = tuple(document_paths)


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

    return tuple(findings)


def page_result_from_job_record(
    record: Mapping[str, Any],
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

    return PageAnalysisResult(
        page_number=_page_number(record),
        findings=_findings_from_result(raw_result),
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
) -> tuple[DocumentAnalysisResult, ...]:
    grouped = _group_by_source(job_records)
    documents: list[DocumentAnalysisResult] = []

    for source_path, records in sorted(grouped.items()):
        source = Path(source_path)
        pages = tuple(
            page_result_from_job_record(record)
            for record in records
        )

        documents.append(
            DocumentAnalysisResult.build(
                source_name=source.name or "unbekannte-quelle",
                pages=pages,
                expected_pages=_expected_pages(
                    source_path,
                    manifest_records,
                ),
                metadata={
                    "source_path": source_path,
                    "source_kind": source_kind_from_path(
                        source_path
                    ),
                    "selected_pages": [
                        page.page_number
                        for page in pages
                    ],
                },
            )
        )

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
    output_dir: Path | None = None,
) -> tuple[
    tuple[DocumentAnalysisResult, ...],
    tuple[Path, ...],
]:
    documents = build_document_results(
        job_records=job_records,
        manifest_records=manifest_records,
    )
    paths = write_document_results(
        documents,
        output_dir=output_dir,
    )
    return documents, paths
