from __future__ import annotations

import json
import os
import shutil
import time
from datetime import datetime
from pathlib import Path
from typing import Any

_TEMP_SUFFIXES = {
    ".tmp",
    ".part",
    ".partial",
    ".incomplete",
    ".processing",
}

_SAFE_RELATIVE_ROOTS = (
    Path("output") / "work",
    Path("reports"),
    Path("logs"),
)


def _max_age_seconds() -> float:
    raw = os.environ.get(
        "FORENSIC_TEMP_MAX_AGE_HOURS",
        "72",
    ).strip()

    try:
        hours = float(raw)
    except ValueError:
        hours = 72.0

    return max(24.0, hours) * 3600.0


def _is_temporary(path: Path) -> bool:
    lower_name = path.name.lower()

    return (
        path.suffix.lower() in _TEMP_SUFFIXES
        or lower_name.endswith(".tmp")
        or ".tmp-" in lower_name
        or lower_name.startswith(".tmp")
    )


def quarantine_stale_temporary_files(
    base_dir: Path,
) -> dict[str, Any]:
    base_dir = base_dir.expanduser().resolve()
    now = time.time()
    max_age = _max_age_seconds()
    timestamp = datetime.now().strftime("%Y%m%d-%H%M%S")

    quarantine_root = (
        base_dir
        / "projects"
        / "quarantine"
        / f"startup-{timestamp}"
    )

    result: dict[str, Any] = {
        "base_dir": str(base_dir),
        "max_age_hours": round(max_age / 3600.0, 2),
        "scanned": 0,
        "quarantined": [],
        "recent": [],
        "locks_detected": [],
        "errors": [],
    }

    for relative_root in _SAFE_RELATIVE_ROOTS:
        root = (base_dir / relative_root).resolve()

        try:
            root.relative_to(base_dir)
        except ValueError:
            result["errors"].append(
                f"Unsicherer Suchpfad übersprungen: {root}"
            )
            continue

        if not root.exists():
            continue

        for path in root.rglob("*"):
            try:
                if not path.is_file() or path.is_symlink():
                    continue

                result["scanned"] += 1

                if path.suffix.lower() == ".lock":
                    result["locks_detected"].append(str(path))
                    continue

                if not _is_temporary(path):
                    continue

                age = now - path.stat().st_mtime

                if age < max_age:
                    result["recent"].append(str(path))
                    continue

                relative = path.resolve().relative_to(base_dir)
                destination = quarantine_root / relative
                destination.parent.mkdir(
                    parents=True,
                    exist_ok=True,
                )

                counter = 1
                original_destination = destination

                while destination.exists():
                    destination = original_destination.with_name(
                        f"{original_destination.name}.{counter}"
                    )
                    counter += 1

                shutil.move(str(path), str(destination))

                result["quarantined"].append(
                    {
                        "source": str(path),
                        "destination": str(destination),
                        "age_hours": round(age / 3600.0, 2),
                    }
                )
            except Exception as exc:
                result["errors"].append(
                    f"{path}: {type(exc).__name__}: {exc}"
                )

    if not result["quarantined"]:
        try:
            quarantine_root.rmdir()
        except OSError:
            pass

    log_dir = base_dir / "logs"
    log_dir.mkdir(parents=True, exist_ok=True)
    log_file = log_dir / "housekeeping.jsonl"

    log_entry = {
        "timestamp": datetime.now().isoformat(
            timespec="seconds"
        ),
        **result,
    }

    with log_file.open("a", encoding="utf-8") as handle:
        handle.write(
            json.dumps(
                log_entry,
                ensure_ascii=False,
            )
            + "\n"
        )

    result["log_file"] = str(log_file)
    return result
