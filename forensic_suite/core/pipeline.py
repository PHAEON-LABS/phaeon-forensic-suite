from __future__ import annotations

import hashlib
import json
from concurrent.futures import (
    FIRST_COMPLETED,
    ThreadPoolExecutor,
    wait,
)
from dataclasses import asdict
from pathlib import Path

import cv2
# FORENSIC OPENCV THREAD LIMIT
from forensic_suite.core.runtime_tuning import (
    configure_opencv as _configure_opencv,
    configure_opencv_for_workers,
)
_configure_opencv(cv2)
del _configure_opencv

from forensic_suite.config import REPORT_DIR, VERSION, WORK_DIR
from forensic_suite.core.analyzer import analyze_document
from forensic_suite.core.job_store import JobStore
from forensic_suite.core.resources import HardwareGovernor
from forensic_suite.core.run_lock import analysis_lock
from forensic_suite.core.plaintext_results import (
    PLAINTEXT_DIR_NAME,
    clear_plaintext_results,
    plaintext_mode_enabled,
    write_plaintext_results,
)
from forensic_suite.core.cross_document import (
    CROSS_DOCUMENT_RESULT_NAME,
    analyze_cross_document_set,
    pdf_source_paths,
    write_cross_document_result,
)
from forensic_suite.core.scan_fusion import (
    SCAN_FUSION_RESULT_NAME,
    run_scan_fusion,
    write_scan_fusion_result,
)
from forensic_suite.core.analysis_settings import load_analysis_settings
from forensic_suite.core.document_aggregation import (
    AnalysisRunResults,
    aggregate_job_results,
)
from forensic_suite.core.forensic_mode import (
    forensic_mode_policy,
)
from forensic_suite.core.streaming import process_item_streaming
from forensic_suite.engines.exporter import export_filters
from forensic_suite.engines.image_forensics import (
    analyze_image_forensics,
)
from forensic_suite.engines.image_recoverability import (
    analyze_image_recoverability,
    image_recoverability_not_attempted,
)
from forensic_suite.core.obscured_text import analyze_obscured_text
from forensic_suite.engines.scan_redaction import (
    analyze_scan_redactions,
)
from forensic_suite.engines.image_manipulation import (
    analyze_image_manipulation,
)
from forensic_suite.engines.loader import load_item, scan_inputs
from forensic_suite.engines.pdf_structure import analyze_pdf_structure
from forensic_suite.utils.files import ensure_dir, reset_dir


class AnalysisCancelled(Exception):
    pass


def sha256_file(path):
    digest = hashlib.sha256()

    with path.open("rb") as handle:
        while True:
            block = handle.read(1024 * 1024)

            if not block:
                break

            digest.update(block)

    return digest.hexdigest()


def build_records(items):
    file_hashes = {}
    records = []

    for ordinal, item in enumerate(items, start=1):
        path_key = str(item.path.resolve())

        if path_key not in file_hashes:
            file_hashes[path_key] = sha256_file(item.path)

        source_hash = file_hashes[path_key]

        identity = (
            f"{source_hash}|{item.page}|{item.name}|"
            f"{item.kind}"
        )

        item_key = hashlib.sha256(
            identity.encode("utf-8")
        ).hexdigest()

        records.append(
            {
                "ordinal": ordinal,
                "item_key": item_key,
                "item_name": item.name,
                "source_path": str(item.path),
                "page_number": item.page,
                "item": item,
            }
        )

    manifest_source = "|".join(
        record["item_key"] for record in records
    )

    manifest_hash = hashlib.sha256(
        manifest_source.encode("utf-8")
    ).hexdigest()

    return records, manifest_hash


def resize_for_analysis(image, maximum_dimension):
    height, width = image.shape[:2]
    largest = max(height, width)

    if largest <= maximum_dimension:
        return image

    scale = maximum_dimension / largest

    return cv2.resize(
        image,
        (
            max(1, round(width * scale)),
            max(1, round(height * scale)),
        ),
        interpolation=cv2.INTER_AREA,
    )


def make_serializable(analysis, paths):
    result = {
        "name": analysis["name"],
        "shape": analysis["shape"],
        "filters": list(analysis["filters"].keys()),
        "paths": {
            name: str(path)
            for name, path in paths.items()
        },
        "ocr": analysis["ocr"],
        "best": analysis["best"],
        "regions": analysis["regions"],
        "analysis_preset": analysis.get(
            "analysis_preset"
        ),
    }

    if "image_forensics" in analysis:
        result["image_forensics"] = analysis["image_forensics"]

    if "image_recoverability" in analysis:
        result["image_recoverability"] = analysis[
            "image_recoverability"
        ]

    if "image_manipulation" in analysis:
        result["image_manipulation"] = analysis[
            "image_manipulation"
        ]

    if "scan_redaction" in analysis:
        result["scan_redaction"] = analysis["scan_redaction"]

    if "obscured_text" in analysis:
        result["obscured_text"] = analysis["obscured_text"]

    return result


def process_item(
    record,
    governor,
    progress=None,
    settings=None,
):
    governor.wait_until_safe(progress=progress)

    item = record["item"]

    image = load_item(
        item,
        dpi=governor.settings.pdf_dpi,
    )

    image = resize_for_analysis(
        image,
        governor.settings.analysis_max_dimension,
    )

    analysis = analyze_document(
        item.name,
        image,
        governor=governor,
        progress=progress,
        settings=settings,
    )
    analysis["image_forensics"] = analyze_image_forensics(
        image,
        source_path=item.path if item.kind == "image" else None,
    )
    analysis["image_manipulation"] = analyze_image_manipulation(
        image,
        source_path=item.path if item.kind == "image" else None,
    )
    analysis["scan_redaction"] = analyze_scan_redactions(image)
    analysis["obscured_text"] = analyze_obscured_text(image)
    if settings.preset == "quick":
        analysis["image_recoverability"] = image_recoverability_not_attempted(
            image, reason="Quick preset skips recoverability competition to keep runtime bounded."
        )
    else:
        analysis["image_recoverability"] = analyze_image_recoverability(
            image, governor=governor, progress=progress, preset=settings.preset,
        )

    paths = export_filters(
        item.name,
        analysis["filters"],
    )

    result = make_serializable(
        analysis,
        paths,
    )

    del analysis
    del image

    return result


# BEGIN CLI RECORD SELECTION
def _record_matches_selector(record, selector):
    if selector is None:
        return True

    needle = str(selector).strip().casefold()

    if not needle:
        return True

    candidates = (
        record.get("source_path"),
        record.get("item_name"),
        record.get("item_key"),
        record.get("page_number"),
    )

    return any(
        needle in str(value).casefold()
        for value in candidates
        if value is not None
    )


def select_records(
    records,
    input_selector=None,
    item_limit=None,
):
    selected = [
        record
        for record in records
        if _record_matches_selector(
            record,
            input_selector,
        )
    ]

    if item_limit is not None:
        limit = int(item_limit)

        if limit < 1:
            raise ValueError(
                "item_limit muss mindestens 1 sein."
            )

        selected = selected[:limit]

    return selected


def selected_manifest_hash(records):
    payload = [
        {
            "item_key": record.get("item_key"),
            "source_path": record.get("source_path"),
            "page_number": record.get("page_number"),
        }
        for record in records
    ]

    return hashlib.sha256(
        json.dumps(
            payload,
            sort_keys=True,
            ensure_ascii=False,
        ).encode("utf-8")
    ).hexdigest()


def plan_analysis(
    input_selector=None,
    item_limit=None,
):
    items = scan_inputs()

    if not items:
        return []

    records, _ = build_records(items)

    return select_records(
        records,
        input_selector=input_selector,
        item_limit=item_limit,
    )
# END CLI RECORD SELECTION


def collect_pdf_structure_results(
    records,
    *,
    progress=None,
):
    results = {}
    errors = {}

    pdf_sources = {}

    for record in records:
        source_path = str(record.get("source_path") or "")
        path = Path(source_path)

        if path.suffix.lower() != ".pdf":
            continue

        canonical_path = str(
            path.expanduser().resolve()
        )
        pdf_sources.setdefault(
            canonical_path,
            [],
        ).append(source_path)

    for canonical_path, source_paths in sorted(
        pdf_sources.items()
    ):
        try:
            result = analyze_pdf_structure(
                Path(canonical_path)
            )
        except Exception as exc:
            error_type = type(exc).__name__

            for source_path in source_paths:
                errors[source_path] = error_type

            if progress:
                progress(
                    "PDF-Strukturinventur konnte nicht "
                    f"abgeschlossen werden: {error_type}."
                )
        else:
            for source_path in source_paths:
                results[source_path] = result

    return results, errors


def _analyze_all_unlocked(
    progress=None,
    should_cancel=None,
    profile=None,
    preset=None,
    input_selector=None,
    item_limit=None,
    forensic_mode=False,
    plaintext=None,
    candidate_file=None,
):
    governor = HardwareGovernor(
        requested_profile=profile
    )

    opencv_status = configure_opencv_for_workers(
        governor.settings.workers,
        logical_cpus=governor.logical_cpus,
        cv2_module=cv2,
    )

    analysis_settings = load_analysis_settings(
        preset_override=preset
    )
    mode_policy = forensic_mode_policy(
        forensic_mode=forensic_mode
    )

    if progress:
        progress(
            "Hardwaresteuerung: "
            + governor.describe()
        )
        progress(
            "OpenCV: "
            f"{opencv_status.get('opencv_threads', '?')} Thread(s) "
            f"bei {governor.settings.workers} Pipeline-Worker(n)."
        )

    items = scan_inputs()

    if not items:
        if progress:
            progress("Keine Eingabedateien gefunden.")

        return []

    all_records, _full_manifest_hash = build_records(items)

    records = select_records(
        all_records,
        input_selector=input_selector,
        item_limit=item_limit,
    )

    if not records:
        if progress:
            progress(
                "Keine Seiten entsprechen der Auswahl."
            )

        return []

    manifest_hash = selected_manifest_hash(records)

    config_source = json.dumps(
        {
            "version": VERSION,
            "resources": asdict(governor.settings),
            "analysis": analysis_settings.to_dict(),
            "forensic_mode": mode_policy.to_dict(),
            "selection": {
                "input_selector": input_selector,
                "item_limit": item_limit,
            },
        },
        sort_keys=True,
    )

    config_hash = hashlib.sha256(
        config_source.encode("utf-8")
    ).hexdigest()

    store = JobStore()

    job_id, resumed = store.start_or_resume(
        manifest_hash=manifest_hash,
        config_hash=config_hash,
        profile=governor.settings.profile,
    )

    store.sync_items(job_id, records)

    if resumed:
        ensure_dir(WORK_DIR)

        if progress:
            progress(
                f"Job #{job_id} wird fortgesetzt."
            )
    else:
        reset_dir(WORK_DIR)

        if progress:
            progress(
                f"Neuer Job #{job_id} wurde angelegt."
            )

    statuses = store.statuses(job_id)

    completed_at_start = sum(
        1
        for status in statuses.values()
        if status == "done"
    )

    pending = [
        record
        for record in records
        if statuses.get(record["item_key"]) != "done"
    ]

    total = len(records)
    finished = completed_at_start

    if progress and completed_at_start:
        progress(
            f"{completed_at_start}/{total} Seiten "
            "waren bereits abgeschlossen."
        )

    executor = ThreadPoolExecutor(
        max_workers=governor.settings.workers,
        thread_name_prefix="forensic-worker",
    )

    future_map = {}
    pending_iterator = iter(pending)

    def submit_until_full():
        while (
            len(future_map)
            < governor.settings.workers
        ):
            try:
                record = next(pending_iterator)
            except StopIteration:
                break

            store.mark_running(
                job_id,
                record["item_key"],
            )

            future = executor.submit(
                process_item_streaming,
                record,
                governor,
                progress,
                analysis_settings,
            )

            future_map[future] = record

    try:
        submit_until_full()

        while future_map:
            if should_cancel and should_cancel():
                for future in future_map:
                    future.cancel()

                store.set_job_status(
                    job_id,
                    "paused",
                )

                raise AnalysisCancelled(
                    "Analyse wurde abgebrochen."
                )

            completed, _ = wait(
                future_map,
                timeout=0.5,
                return_when=FIRST_COMPLETED,
            )

            if not completed:
                continue

            for future in completed:
                record = future_map.pop(future)

                try:
                    result = future.result()

                except Exception as exc:
                    store.mark_failed(
                        job_id,
                        record["item_key"],
                        exc,
                    )

                    if progress:
                        progress(
                            "Fehler bei "
                            f"{record['item_name']}: {exc}"
                        )

                else:
                    store.mark_done(
                        job_id,
                        record["item_key"],
                        result,
                    )

                finished += 1

                if progress:
                    progress(
                        f"[{finished}/{total}] "
                        f"Abgeschlossen: "
                        f"{record['item_name']}"
                    )

            submit_until_full()

    except AnalysisCancelled:
        executor.shutdown(
            wait=True,
            cancel_futures=True,
        )
        raise

    except Exception:
        store.set_job_status(job_id, "failed")

        executor.shutdown(
            wait=True,
            cancel_futures=True,
        )

        raise

    else:
        executor.shutdown(wait=True)

    failed = store.failed_count(job_id)

    store.set_job_status(
        job_id,
        "completed_with_errors"
        if failed
        else "completed",
    )

    results = store.completed_results(job_id)

    job_records = store.analysis_records(job_id)
    selected_source_paths = {
        record["source_path"]
        for record in records
    }
    manifest_records = [
        record
        for record in all_records
        if record["source_path"] in selected_source_paths
    ]

    pdf_structure_results, pdf_structure_errors = (
        collect_pdf_structure_results(
            records,
            progress=progress,
        )
    )

    document_results, document_paths = aggregate_job_results(
        job_records=job_records,
        manifest_records=manifest_records,
        pdf_structure_results=pdf_structure_results,
        pdf_structure_errors=pdf_structure_errors,
        mode_policy=mode_policy,
    )

    cross_document = analyze_cross_document_set(
        pdf_source_paths(document_results)
    )
    write_cross_document_result(
        cross_document,
        REPORT_DIR / CROSS_DOCUMENT_RESULT_NAME,
    )

    plaintext_dir = REPORT_DIR / PLAINTEXT_DIR_NAME
    plaintext_on = plaintext_mode_enabled(plaintext)

    if progress:
        progress("Aufnahmen derselben Seite werden kombiniert …")

    scan_fusion, fusion_findings = run_scan_fusion(document_results, keep_text=plaintext_on)
    write_scan_fusion_result(scan_fusion, REPORT_DIR / SCAN_FUSION_RESULT_NAME)

    if plaintext_on:
        try:
            from forensic_suite.core.obscured_text import load_candidates

            write_plaintext_results(
                document_results,
                plaintext_dir,
                fusion_findings=fusion_findings,
                candidates=load_candidates(Path(candidate_file) if candidate_file else None),
            )
        except Exception as exc:
            clear_plaintext_results(plaintext_dir)

            if progress:
                progress(f"Klartext konnte nicht geschrieben werden: {type(exc).__name__}")
    else:
        clear_plaintext_results(plaintext_dir)

    results = AnalysisRunResults(
        results,
        documents=document_results,
        document_paths=document_paths,
        cross_document=cross_document,
        scan_fusion=scan_fusion,
    )

    if progress:
        if failed:
            progress(
                f"Job #{job_id}: {failed} Seiten "
                "mit Fehlern; erfolgreiche Ergebnisse "
                "wurden gespeichert."
            )
        else:
            progress(
                f"Job #{job_id} vollständig abgeschlossen."
            )

    return results


def analyze_all(
    progress=None,
    should_cancel=None,
    profile=None,
    preset=None,
    input_selector=None,
    item_limit=None,
    forensic_mode=False,
    plaintext=None,
    candidate_file=None,
):
    """
    Öffentliche Pipeline mit prozessübergreifender Sperre.

    Dadurch können Desktop-GUI, CLI und Server nicht
    gleichzeitig dieselben Projekt- und Ausgabedaten ändern.
    """
    with analysis_lock():
        return _analyze_all_unlocked(
            progress=progress,
            should_cancel=should_cancel,
            profile=profile,
            preset=preset,
            input_selector=input_selector,
            item_limit=item_limit,
            forensic_mode=forensic_mode,
            plaintext=plaintext,
            candidate_file=candidate_file,
        )
