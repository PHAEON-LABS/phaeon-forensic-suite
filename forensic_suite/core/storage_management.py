from __future__ import annotations

import shutil
import time
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class StorageEntry:
    name: str
    path: Path
    bytes: int
    files: int
    directories: int


def _tree_stats(path: Path) -> tuple[int, int, int]:
    if not path.exists():
        return 0, 0, 0

    if path.is_file():
        try:
            return path.stat().st_size, 1, 0
        except OSError:
            return 0, 1, 0

    total_bytes = 0
    files = 0
    directories = 0

    for candidate in path.rglob("*"):
        try:
            if candidate.is_symlink():
                continue

            if candidate.is_file():
                total_bytes += candidate.stat().st_size
                files += 1
            elif candidate.is_dir():
                directories += 1
        except OSError:
            continue

    return total_bytes, files, directories


def storage_summary(base_dir: Path) -> list[StorageEntry]:
    base = Path(base_dir).expanduser().resolve()

    names = (
        "input",
        "output",
        "reports",
        "projects",
        "benchmarks",
        "backups",
        "logs",
    )

    entries = []

    for name in names:
        path = base / name
        size, files, directories = _tree_stats(path)

        entries.append(
            StorageEntry(
                name=name,
                path=path,
                bytes=size,
                files=files,
                directories=directories,
            )
        )

    return entries


def benchmark_runs(base_dir: Path) -> list[Path]:
    base = Path(base_dir).expanduser().resolve()
    root = (base / "benchmarks").resolve()

    if not root.exists():
        return []

    runs = []

    for candidate in root.iterdir():
        try:
            if candidate.is_symlink():
                continue

            resolved = candidate.resolve()

            if (
                resolved.parent == root
                and resolved.is_dir()
            ):
                runs.append(resolved)
        except OSError:
            continue

    runs.sort(
        key=lambda path: path.stat().st_mtime,
        reverse=True,
    )
    return runs


def cleanup_benchmarks(
    base_dir: Path,
    *,
    keep_latest: int = 2,
    older_than_days: float | None = None,
    apply: bool = False,
) -> dict:
    keep = max(0, int(keep_latest))
    runs = benchmark_runs(base_dir)
    protected = set(runs[:keep])
    cutoff = None

    if older_than_days is not None:
        days = max(0.0, float(older_than_days))
        cutoff = time.time() - days * 86400

    candidates = []

    for path in runs[keep:]:
        try:
            if path in protected:
                continue

            if (
                cutoff is not None
                and path.stat().st_mtime >= cutoff
            ):
                continue

            size, files, directories = _tree_stats(path)

            candidates.append(
                {
                    "path": str(path),
                    "bytes": size,
                    "files": files,
                    "directories": directories,
                }
            )
        except OSError:
            continue

    deleted = []
    errors = []

    if apply:
        root = (
            Path(base_dir)
            .expanduser()
            .resolve()
            / "benchmarks"
        ).resolve()

        for entry in candidates:
            path = Path(entry["path"]).resolve()

            try:
                if (
                    path.parent != root
                    or path.is_symlink()
                    or not path.is_dir()
                ):
                    raise RuntimeError(
                        "Unsicherer Benchmark-Pfad"
                    )

                shutil.rmtree(path)
                deleted.append(entry)
            except Exception as exc:
                errors.append(
                    {
                        "path": str(path),
                        "error": (
                            f"{type(exc).__name__}: {exc}"
                        ),
                    }
                )

    return {
        "apply": bool(apply),
        "keep_latest": keep,
        "older_than_days": older_than_days,
        "total_runs": len(runs),
        "protected": [
            str(path)
            for path in runs[:keep]
        ],
        "candidates": candidates,
        "deleted": deleted,
        "errors": errors,
    }
