from __future__ import annotations

import html
import json
import os
import re
import shutil
import tempfile
from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import Any

import cv2
import numpy as np

from forensic_suite.engines.image_recoverability import (
    MAX_RECOVERABILITY_DIMENSION,
    MAX_RECOVERABILITY_REGIONS,
    MAX_REGION_PIPELINES,
    PIPELINES,
)


MAX_EXPORT_TOP_PIPELINES = 8
DEFAULT_EXPORT_TOP_PIPELINES = 3
MAX_EXPORT_FILES = 64
MAX_EXPORT_PAGES = 16
EXPORT_NOTICE = (
    "Enhanced images and OCR metrics are review aids. They do not establish "
    "recovery and require forensic validation."
)


class ImageRecoverabilityExportError(RuntimeError):
    pass


def _artifact_component(value: Any) -> str:
    safe = re.sub(r"[^a-zA-Z0-9_-]+", "_", str(value)).strip("_")
    return safe[:80] or "artifact"


def _atomic_write_bytes(path: Path, data: bytes) -> None:
    temporary = path.with_name(f".{path.name}.tmp")
    try:
        temporary.write_bytes(data)
        os.replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)


def _atomic_write_text(path: Path, text: str) -> None:
    _atomic_write_bytes(path, text.encode("utf-8"))


def _bounded_image(image: np.ndarray) -> np.ndarray:
    height, width = image.shape[:2]
    largest = max(height, width)
    if largest <= MAX_RECOVERABILITY_DIMENSION:
        return image
    scale = MAX_RECOVERABILITY_DIMENSION / largest
    return cv2.resize(
        image,
        (max(1, round(width * scale)), max(1, round(height * scale))),
        interpolation=cv2.INTER_AREA,
    )


def _write_png(path: Path, image: np.ndarray) -> None:
    bounded = _bounded_image(np.ascontiguousarray(image))
    success, encoded = cv2.imencode(".png", bounded)
    if not success:
        raise ImageRecoverabilityExportError("PNG encoding failed")
    _atomic_write_bytes(path, encoded.tobytes())


def _source_image(result: Mapping[str, Any]) -> np.ndarray:
    paths = result.get("paths")
    if not isinstance(paths, Mapping):
        raise ImageRecoverabilityExportError("analysis image is unavailable")
    candidates = [
        str(value)
        for key, value in sorted(paths.items())
        if str(key) == "00_original"
    ]
    if not candidates:
        raise ImageRecoverabilityExportError("analysis image is unavailable")
    image = cv2.imread(candidates[0], cv2.IMREAD_UNCHANGED)
    if image is None or image.size == 0:
        raise ImageRecoverabilityExportError("analysis image is unavailable")
    return _bounded_image(image)


def _ranked_pipeline_ids(recoverability: Mapping[str, Any], top_n: int) -> list[str]:
    candidates = recoverability.get("candidates")
    candidates = candidates if isinstance(candidates, list) else []
    ranked = sorted(
        (item for item in candidates if isinstance(item, Mapping)),
        key=lambda item: (
            -float(item.get("score", 0.0)),
            str(item.get("pipeline_id", "")),
        ),
    )
    allowed = {pipeline.pipeline_id for pipeline in PIPELINES}
    selected = []
    for item in ranked:
        pipeline_id = str(item.get("pipeline_id", ""))
        if pipeline_id in allowed and pipeline_id not in selected:
            selected.append(pipeline_id)
        if len(selected) >= top_n:
            break
    return selected


def _pipeline_manifest(
    pipeline_id: str,
    recoverability: Mapping[str, Any],
    artifact_id: str,
) -> dict[str, Any]:
    definitions = {item.pipeline_id: item for item in PIPELINES}
    pipeline = definitions[pipeline_id]
    pipeline_results = recoverability.get("pipelines")
    pipeline_results = pipeline_results if isinstance(pipeline_results, list) else []
    metrics = next(
        (
            item
            for item in pipeline_results
            if isinstance(item, Mapping)
            and item.get("pipeline_id") == pipeline_id
        ),
        {},
    )
    candidates = recoverability.get("candidates")
    candidates = candidates if isinstance(candidates, list) else []
    candidate = next(
        (
            item
            for item in candidates
            if isinstance(item, Mapping)
            and item.get("pipeline_id") == pipeline_id
        ),
        {},
    )
    return {
        "artifact_id": artifact_id,
        "pipeline_id": pipeline_id,
        "transformation_family": pipeline.transformation_family,
        "steps": list(pipeline.steps),
        "state": str(candidate.get("status", "review_required")),
        "ranking_score": float(candidate.get("score", 0.0)),
        "ocr_metrics": {
            "text_length": int(metrics.get("text_length", 0)),
            "word_count": int(metrics.get("word_count", 0)),
            "mean_confidence": float(metrics.get("mean_confidence", 0.0)),
            "high_confidence_token_count": int(
                metrics.get("high_confidence_token_count", 0)
            ),
        },
        "candidate_hash": str(candidate.get("text_sha256", ""))[:64],
        "masked_preview": str(candidate.get("masked_preview", ""))[:160],
    }


def _comparison_html(manifest: Mapping[str, Any]) -> str:
    cards = []
    for page in manifest.get("pages", []):
        if not isinstance(page, Mapping):
            continue
        page_id = html.escape(str(page.get("page_id", "")))
        original = html.escape(str(page.get("original_artifact_id", "")))
        page_cards = [f"<h2>{page_id}</h2>"]
        if original:
            page_cards.append(
                f'<figure><img src="{original}" alt="Original thumbnail">'
                "<figcaption>Bounded analysis image</figcaption></figure>"
            )
        for item in page.get("pipelines", []):
            if not isinstance(item, Mapping):
                continue
            artifact = html.escape(str(item.get("artifact_id", "")), quote=True)
            pipeline_id = html.escape(str(item.get("pipeline_id", "")))
            steps = html.escape(" → ".join(str(value) for value in item.get("steps", [])))
            state = html.escape(str(item.get("state", "")))
            score = html.escape(str(item.get("ranking_score", 0.0)))
            confidence = html.escape(
                str(item.get("ocr_metrics", {}).get("mean_confidence", 0.0))
            )
            page_cards.append(
                f'<figure><img src="{artifact}" alt="{pipeline_id}">'
                f"<figcaption><strong>{pipeline_id}</strong><br>{steps}<br>"
                f"state={state}; score={score}; confidence={confidence}</figcaption>"
                "</figure>"
            )
        overlay = html.escape(str(page.get("region_overlay_artifact_id", "")), quote=True)
        if overlay:
            page_cards.append(
                f'<figure><img src="{overlay}" alt="Region overlay">'
                "<figcaption>Bounded regional review overlay</figcaption></figure>"
            )
        cards.append("<section>" + "".join(page_cards) + "</section>")
    notice = html.escape(str(manifest.get("notice", EXPORT_NOTICE)))
    return (
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">"
        "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">"
        "<title>Image Recoverability Comparison</title><style>"
        "body{font-family:sans-serif;margin:2rem;color:#222}"
        "section{display:flex;flex-wrap:wrap;gap:1rem;border-top:1px solid #bbb}"
        "h2{width:100%}figure{margin:0;max-width:320px}"
        "img{max-width:100%;height:auto;border:1px solid #888}"
        "figcaption{overflow-wrap:anywhere;font-size:.9rem}</style></head><body>"
        "<h1>Image Recoverability Comparison</h1>"
        f"<p>{notice}</p>{''.join(cards)}</body></html>\n"
    )


def export_image_recoverability(
    results: Iterable[Mapping[str, Any]],
    destination: str | Path,
    *,
    top_n: int = DEFAULT_EXPORT_TOP_PIPELINES,
    include_regions: bool = False,
) -> Path:
    target = Path(destination).expanduser().resolve()
    if target.exists():
        raise FileExistsError(f"export destination already exists: {target.name}")
    top_n = max(1, min(int(top_n), MAX_EXPORT_TOP_PIPELINES))
    target.parent.mkdir(parents=True, exist_ok=True)
    temporary = Path(
        tempfile.mkdtemp(prefix=f".{target.name}.tmp-", dir=target.parent)
    )
    manifest: dict[str, Any] = {
        "schema": "image_recoverability_export_v1",
        "notice": EXPORT_NOTICE,
        "limits": {
            "top_pipelines_per_page": top_n,
            "regions_per_page": MAX_RECOVERABILITY_REGIONS if include_regions else 0,
            "pipelines_per_region": MAX_REGION_PIPELINES if include_regions else 0,
            "maximum_files": MAX_EXPORT_FILES,
            "maximum_pages": MAX_EXPORT_PAGES,
            "maximum_image_dimension": MAX_RECOVERABILITY_DIMENSION,
        },
        "pages": [],
        "artifact_count": 0,
        "truncated": False,
    }
    definitions = {item.pipeline_id: item for item in PIPELINES}
    file_count = 0
    try:
        for page_number, result in enumerate(results, start=1):
            if page_number > MAX_EXPORT_PAGES:
                manifest["truncated"] = True
                break
            if not isinstance(result, Mapping):
                continue
            recoverability = result.get("image_recoverability")
            if not isinstance(recoverability, Mapping):
                continue
            pipeline_ids = _ranked_pipeline_ids(recoverability, top_n)
            regions = recoverability.get("regional_candidates")
            regions = regions if isinstance(regions, list) else []
            if not pipeline_ids and not (include_regions and regions):
                manifest["pages"].append(
                    {"page_id": f"page_{page_number:04d}", "pipelines": [], "regions": []}
                )
                continue
            source = _source_image(result)
            page_id = f"page_{page_number:04d}"
            page_manifest: dict[str, Any] = {
                "page_id": page_id,
                "pipelines": [],
                "regions": [],
                "evidence_references": [],
            }
            original_id = f"{page_id}_original.png"
            if file_count >= MAX_EXPORT_FILES - 3:
                manifest["truncated"] = True
                break
            _write_png(temporary / original_id, source)
            file_count += 1
            page_manifest["original_artifact_id"] = original_id
            for rank, pipeline_id in enumerate(pipeline_ids, start=1):
                if file_count >= MAX_EXPORT_FILES - 3:
                    manifest["truncated"] = True
                    break
                artifact_id = f"{page_id}_rank_{rank:02d}_{pipeline_id}.png"
                _write_png(temporary / artifact_id, definitions[pipeline_id].function(source))
                file_count += 1
                page_manifest["pipelines"].append(
                    _pipeline_manifest(pipeline_id, recoverability, artifact_id)
                )
                page_manifest["evidence_references"].append(
                    {
                        "artifact_id": artifact_id,
                        "pipeline_id": pipeline_id,
                    }
                )
            if include_regions and regions and file_count < MAX_EXPORT_FILES - 3:
                overlay = source.copy()
                for region in regions[:MAX_RECOVERABILITY_REGIONS]:
                    if not isinstance(region, Mapping):
                        continue
                    bbox = region.get("bbox")
                    if not isinstance(bbox, list) or len(bbox) != 4:
                        continue
                    x, y, width, height = (max(0, int(value)) for value in bbox)
                    x2, y2 = min(source.shape[1], x + width), min(source.shape[0], y + height)
                    if x2 <= x or y2 <= y:
                        continue
                    region_id = _artifact_component(region.get("region_id", ""))
                    cv2.rectangle(overlay, (x, y), (x2 - 1, y2 - 1), (0, 0, 255), 2)
                    region_manifest = {
                        "region_id": region_id,
                        "bbox": [x, y, x2 - x, y2 - y],
                        "state": str(region.get("state", ""))[:80],
                        "candidate_hash": str(region.get("candidate_hash", ""))[:64],
                        "masked_preview": str(region.get("masked_preview", ""))[:160],
                        "mean_confidence": float(region.get("mean_confidence", 0.0)),
                        "max_confidence": float(region.get("max_confidence", 0.0)),
                        "stability_score": float(region.get("stability_score", 0.0)),
                        "ranking_score": float(region.get("baseline_comparison", 0.0)),
                        "artifacts": [],
                    }
                    supporting = [
                        str(value)
                        for value in region.get("supporting_pipeline_ids", [])
                        if str(value) in definitions
                    ][:MAX_REGION_PIPELINES]
                    crop = source[y:y2, x:x2]
                    for pipeline_id in supporting:
                        if file_count >= MAX_EXPORT_FILES - 3:
                            manifest["truncated"] = True
                            break
                        artifact_id = (
                            f"{page_id}_{region_id}_{pipeline_id}.png"
                        )
                        _write_png(temporary / artifact_id, definitions[pipeline_id].function(crop))
                        file_count += 1
                        region_manifest["artifacts"].append(
                            {
                                "artifact_id": artifact_id,
                                "pipeline_id": pipeline_id,
                                "steps": list(definitions[pipeline_id].steps),
                            }
                        )
                        page_manifest["evidence_references"].append(
                            {
                                "artifact_id": artifact_id,
                                "pipeline_id": pipeline_id,
                                "region_id": region_id,
                            }
                        )
                    page_manifest["regions"].append(region_manifest)
                if file_count < MAX_EXPORT_FILES - 3:
                    overlay_id = f"{page_id}_regions.png"
                    _write_png(temporary / overlay_id, overlay)
                    file_count += 1
                    page_manifest["region_overlay_artifact_id"] = overlay_id
            manifest["pages"].append(page_manifest)
        manifest["artifact_count"] = file_count + 3
        manifest_json = json.dumps(manifest, indent=2, ensure_ascii=False, sort_keys=True) + "\n"
        manifest_text = (
            "Forensic Suite image recoverability export\n"
            f"{EXPORT_NOTICE}\n"
            f"pages: {len(manifest['pages'])}\n"
            f"image_artifacts: {file_count}\n"
            f"truncated: {str(manifest['truncated']).lower()}\n"
        )
        _atomic_write_text(temporary / "manifest.json", manifest_json)
        _atomic_write_text(temporary / "manifest.txt", manifest_text)
        _atomic_write_text(temporary / "index.html", _comparison_html(manifest))
        os.replace(temporary, target)
    except Exception:
        shutil.rmtree(temporary, ignore_errors=True)
        raise
    return target
