from __future__ import annotations

import os
import threading
from pathlib import Path
from typing import Any

_ENV_LOCK = threading.Lock()
_ENV_CONFIGURED = False
_HOUSEKEEPING_DONE = False


def _positive_int(
    name: str,
    default: int,
    minimum: int = 1,
    maximum: int = 64,
) -> int:
    raw = os.environ.get(name, str(default)).strip()

    try:
        value = int(raw)
    except ValueError:
        value = default

    return max(minimum, min(maximum, value))


def _explicit_opencv_threads() -> int | None:
    raw = os.environ.get("FORENSIC_OPENCV_THREADS")

    if raw is None or not raw.strip():
        return None

    try:
        value = int(raw)
    except ValueError:
        return 1

    return max(1, min(64, value))


def configure_environment() -> dict[str, Any]:
    global _ENV_CONFIGURED

    with _ENV_LOCK:
        threads = _explicit_opencv_threads() or 1

        for variable in (
            "OMP_NUM_THREADS",
            "OPENBLAS_NUM_THREADS",
            "MKL_NUM_THREADS",
            "NUMEXPR_NUM_THREADS",
            "VECLIB_MAXIMUM_THREADS",
            "BLIS_NUM_THREADS",
        ):
            os.environ.setdefault(variable, str(threads))

        os.environ.setdefault(
            "OPENCV_FOR_THREADS_NUM",
            str(threads),
        )
        _ENV_CONFIGURED = True

    return {
        "environment_configured": _ENV_CONFIGURED,
        "requested_threads": threads,
    }


def recommend_opencv_threads(
    workers: int,
    logical_cpus: int | None = None,
) -> int:
    explicit = _explicit_opencv_threads()

    if explicit is not None:
        return explicit

    cpu_count = max(
        1,
        int(logical_cpus or os.cpu_count() or 1),
    )
    worker_count = max(1, int(workers))

    return max(
        1,
        min(4, cpu_count // worker_count),
    )


def configure_opencv(
    cv2_module: Any | None = None,
    *,
    threads: int | None = None,
) -> dict[str, Any]:
    status = configure_environment()

    requested_threads = (
        max(1, min(64, int(threads)))
        if threads is not None
        else int(status["requested_threads"])
    )

    try:
        if cv2_module is None:
            import cv2 as cv2_module

        cv2_module.setNumThreads(requested_threads)
        cv2_module.setUseOptimized(True)

        try:
            cv2_module.ocl.setUseOpenCL(False)
        except Exception:
            pass

        status.update(
            {
                "opencv_configured": True,
                "requested_threads": requested_threads,
                "opencv_threads": int(
                    cv2_module.getNumThreads()
                ),
                "opencv_version": str(
                    cv2_module.__version__
                ),
            }
        )
    except Exception as exc:
        status.update(
            {
                "opencv_configured": False,
                "opencv_error": (
                    f"{type(exc).__name__}: {exc}"
                ),
            }
        )

    return status


def configure_opencv_for_workers(
    workers: int,
    *,
    logical_cpus: int | None = None,
    cv2_module: Any | None = None,
) -> dict[str, Any]:
    threads = recommend_opencv_threads(
        workers,
        logical_cpus=logical_cpus,
    )

    status = configure_opencv(
        cv2_module,
        threads=threads,
    )
    status["pipeline_workers"] = max(
        1,
        int(workers),
    )
    status["logical_cpus"] = max(
        1,
        int(logical_cpus or os.cpu_count() or 1),
    )
    return status


def _base_dir() -> Path:
    return Path(
        os.environ.get(
            "FORENSIC_BASE_DIR",
            str(
                Path.home()
                / "forensik-redaction-v2"
            ),
        )
    ).expanduser().resolve()


def run_startup_housekeeping() -> dict[str, Any]:
    global _HOUSEKEEPING_DONE

    if _HOUSEKEEPING_DONE:
        return {"already_done": True}

    enabled = os.environ.get(
        "FORENSIC_STARTUP_HOUSEKEEPING",
        "1",
    ).strip().lower() not in {
        "0",
        "false",
        "no",
        "off",
    }

    if not enabled:
        _HOUSEKEEPING_DONE = True
        return {"enabled": False}

    from forensic_suite.core.housekeeping import (
        quarantine_stale_temporary_files,
    )

    result = quarantine_stale_temporary_files(
        _base_dir()
    )
    _HOUSEKEEPING_DONE = True
    return result


def initialize_runtime() -> dict[str, Any]:
    status = configure_environment()

    try:
        status["housekeeping"] = (
            run_startup_housekeeping()
        )
    except Exception as exc:
        status["housekeeping"] = {
            "error": (
                f"{type(exc).__name__}: {exc}"
            )
        }

    return status
