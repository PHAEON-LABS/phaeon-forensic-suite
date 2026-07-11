from __future__ import annotations

from collections.abc import Mapping


def report_recoverability_runtime(
    *,
    test_name: str,
    preset: str,
    recoverability: Mapping | None,
) -> None:
    payload = recoverability if isinstance(recoverability, Mapping) else {}
    adaptive = payload.get("adaptive_selection")
    adaptive = adaptive if isinstance(adaptive, Mapping) else {}
    pipelines = adaptive.get("selected_count", 0)
    regions = payload.get("regional_candidates")
    region_count = len(regions) if isinstance(regions, list) else 0
    errors = payload.get("pipelines")
    errors = errors if isinstance(errors, list) else []
    timeout_count = sum(
        1
        for item in errors
        if isinstance(item, Mapping)
        and item.get("error_reason") == "ocr_timeout"
    )
    print(
        "RECOVERABILITY_RUNTIME "
        f"test={test_name} preset={preset} "
        f"selected_pipelines={int(pipelines)} "
        f"selected_regions={region_count} "
        f"ocr_timeouts={timeout_count}",
        flush=True,
    )
