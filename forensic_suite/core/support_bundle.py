from __future__ import annotations

import hashlib
import importlib.metadata
import json
import os
import platform
import subprocess
import sys
import zipfile
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from forensic_suite.core.doctor import (
    collect_doctor_report,
    report_to_text,
)


MANAGED_DIRECTORIES = (
    "input",
    "output",
    "reports",
    "projects",
    "logs",
    "benchmarks",
    "backups",
)

PACKAGE_NAMES = (
    "numpy",
    "opencv-python",
    "opencv-python-headless",
    "Pillow",
    "PySide6",
    "fastapi",
    "uvicorn",
    "psutil",
    "pytesseract",
    "pillow-heif",
)

ALLOWED_MEMBERS = frozenset(
    {
        "README.txt",
        "doctor.json",
        "doctor.txt",
        "git.json",
        "logs.json",
        "manifest.json",
        "packages.json",
        "storage.json",
        "system.json",
    }
)


@dataclass(frozen=True)
class SupportBundleResult:
    archive: Path
    checksum: Path
    member_count: int
    bytes_written: int

    def to_dict(self) -> dict[str, object]:
        return {
            "archive": str(self.archive),
            "checksum": str(self.checksum),
            "member_count": self.member_count,
            "bytes_written": self.bytes_written,
        }


def _json_bytes(payload: object) -> bytes:
    return (
        json.dumps(
            payload,
            ensure_ascii=False,
            indent=2,
            sort_keys=True,
        )
        + "\n"
    ).encode("utf-8")


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()

    with path.open("rb") as handle:
        for block in iter(
            lambda: handle.read(1024 * 1024),
            b"",
        ):
            digest.update(block)

    return digest.hexdigest()


def _run_git(
    project_root: Path,
    *arguments: str,
) -> str:
    try:
        result = subprocess.run(
            ["git", *arguments],
            cwd=project_root,
            text=True,
            capture_output=True,
            timeout=5,
            check=False,
        )
    except OSError:
        return ""

    if result.returncode != 0:
        return ""

    return result.stdout.strip()


def _git_summary(project_root: Path) -> dict[str, object]:
    if not (project_root / ".git").is_dir():
        return {
            "repository": False,
        }

    branch = _run_git(
        project_root,
        "branch",
        "--show-current",
    )
    head = _run_git(
        project_root,
        "rev-parse",
        "--short=12",
        "HEAD",
    )
    status = _run_git(
        project_root,
        "status",
        "--porcelain",
    )
    exact_tag = _run_git(
        project_root,
        "describe",
        "--tags",
        "--exact-match",
        "HEAD",
    )
    remotes = _run_git(
        project_root,
        "remote",
    )

    remote_count = len(
        [
            line
            for line in remotes.splitlines()
            if line.strip()
        ]
    )

    return {
        "repository": True,
        "branch": branch or "detached",
        "head": head or "unknown",
        "dirty": bool(status),
        "exact_tag": exact_tag or None,
        "remote_count": remote_count,
    }


def _package_versions() -> dict[str, str | None]:
    versions: dict[str, str | None] = {}

    for package in PACKAGE_NAMES:
        try:
            versions[package] = importlib.metadata.version(
                package
            )
        except importlib.metadata.PackageNotFoundError:
            versions[package] = None

    return versions


def _inventory_directory(path: Path) -> dict[str, object]:
    if not path.exists():
        return {
            "exists": False,
            "files": 0,
            "directories": 0,
            "bytes": 0,
        }

    if not path.is_dir():
        return {
            "exists": True,
            "is_directory": False,
            "files": 0,
            "directories": 0,
            "bytes": path.stat().st_size,
        }

    files = 0
    directories = 0
    total_bytes = 0

    for root, dirnames, filenames in os.walk(
        path,
        followlinks=False,
    ):
        directories += len(dirnames)

        for filename in filenames:
            candidate = Path(root) / filename

            try:
                if candidate.is_symlink():
                    continue
                total_bytes += candidate.stat().st_size
                files += 1
            except OSError:
                continue

    return {
        "exists": True,
        "is_directory": True,
        "files": files,
        "directories": directories,
        "bytes": total_bytes,
    }


def _storage_inventory(
    base_dir: Path,
) -> dict[str, object]:
    return {
        name: _inventory_directory(base_dir / name)
        for name in MANAGED_DIRECTORIES
    }


def _log_inventory(base_dir: Path) -> list[dict[str, object]]:
    logs_dir = base_dir / "logs"

    if not logs_dir.is_dir():
        return []

    entries: list[dict[str, object]] = []

    for path in sorted(logs_dir.rglob("*")):
        if not path.is_file() or path.is_symlink():
            continue

        try:
            stat = path.stat()
        except OSError:
            continue

        entries.append(
            {
                "name": path.relative_to(
                    logs_dir
                ).as_posix(),
                "bytes": stat.st_size,
                "modified_utc": datetime.fromtimestamp(
                    stat.st_mtime,
                    tz=timezone.utc,
                ).isoformat(timespec="seconds"),
            }
        )

        if len(entries) >= 200:
            break

    return entries


def _sanitize_doctor_payload(
    payload: dict[str, object],
) -> dict[str, object]:
    sanitized = dict(payload)
    sanitized["base_dir"] = "<project>"
    return sanitized


def _safe_member_name(name: str) -> bool:
    path = Path(name)

    if path.is_absolute():
        return False

    if ".." in path.parts:
        return False

    return name in ALLOWED_MEMBERS


def _build_members(
    *,
    base_dir: Path,
    project_root: Path,
    version: str,
) -> dict[str, bytes]:
    report = collect_doctor_report(
        version=version,
        base_dir=base_dir,
    )

    doctor_payload = _sanitize_doctor_payload(
        report.to_dict()
    )
    doctor_text = report_to_text(report).replace(
        str(base_dir.resolve()),
        "<project>",
    )

    system_payload = {
        "version": version,
        "python": {
            "implementation": platform.python_implementation(),
            "version": platform.python_version(),
        },
        "platform": {
            "system": platform.system(),
            "release": platform.release(),
            "machine": platform.machine(),
        },
        "cpu_count": os.cpu_count(),
    }

    readme = (
        "Forensic Suite – datensparsames Support-Bundle\n"
        "\n"
        "Enthalten sind ausschließlich technische Diagnosedaten.\n"
        "Nicht enthalten sind Dokumente, Bilder, OCR-Texte, Rohprotokolle,\n"
        "Datenbankinhalte, Einstellungen, Umgebungsvariablen oder Schlüssel.\n"
        "\n"
        "Die Datei logs.json enthält nur Dateinamen, Größen und Zeitstempel,\n"
        "aber keine Log-Inhalte.\n"
    ).encode("utf-8")

    members: dict[str, bytes] = {
        "README.txt": readme,
        "doctor.json": _json_bytes(doctor_payload),
        "doctor.txt": (
            doctor_text + "\n"
        ).encode("utf-8"),
        "git.json": _json_bytes(
            _git_summary(project_root)
        ),
        "logs.json": _json_bytes(
            _log_inventory(base_dir)
        ),
        "packages.json": _json_bytes(
            _package_versions()
        ),
        "storage.json": _json_bytes(
            _storage_inventory(base_dir)
        ),
        "system.json": _json_bytes(system_payload),
    }

    manifest_payload = {
        "format": 1,
        "created_utc": datetime.now(
            timezone.utc
        ).isoformat(timespec="seconds"),
        "version": version,
        "privacy": {
            "documents_included": False,
            "database_contents_included": False,
            "raw_logs_included": False,
            "environment_values_included": False,
            "settings_included": False,
        },
        "files": {
            name: {
                "bytes": len(data),
                "sha256": _sha256_bytes(data),
            }
            for name, data in sorted(members.items())
        },
    }

    members["manifest.json"] = _json_bytes(
        manifest_payload
    )

    if set(members) != set(ALLOWED_MEMBERS):
        raise ValueError(
            "Interne Support-Bundle-Dateiliste stimmt nicht."
        )

    return members


def create_support_bundle(
    *,
    base_dir: Path,
    project_root: Path,
    version: str,
    output_dir: Path,
) -> SupportBundleResult:
    resolved_base = base_dir.expanduser().resolve()
    resolved_project = project_root.expanduser().resolve()
    resolved_output = output_dir.expanduser().resolve()

    resolved_output.mkdir(
        parents=True,
        exist_ok=True,
    )

    stamp = datetime.now(timezone.utc).strftime(
        "%Y%m%dT%H%M%SZ"
    )
    archive = (
        resolved_output
        / f"forensic-support-{version}-{stamp}.zip"
    )

    members = _build_members(
        base_dir=resolved_base,
        project_root=resolved_project,
        version=version,
    )

    temporary = archive.with_suffix(
        archive.suffix + ".tmp"
    )

    try:
        with zipfile.ZipFile(
            temporary,
            "w",
            compression=zipfile.ZIP_DEFLATED,
            compresslevel=6,
        ) as handle:
            for name, data in sorted(members.items()):
                if not _safe_member_name(name):
                    raise ValueError(
                        f"Unsicherer Bundle-Dateiname: {name}"
                    )

                info = zipfile.ZipInfo(
                    filename=name,
                    date_time=(1980, 1, 1, 0, 0, 0),
                )
                info.compress_type = zipfile.ZIP_DEFLATED
                info.external_attr = 0o600 << 16
                handle.writestr(info, data)

        os.replace(temporary, archive)
    finally:
        temporary.unlink(missing_ok=True)

    checksum = Path(str(archive) + ".sha256")
    checksum.write_text(
        f"{_sha256_file(archive)}  {archive.name}\n",
        encoding="utf-8",
    )

    verify_support_bundle(archive)

    return SupportBundleResult(
        archive=archive,
        checksum=checksum,
        member_count=len(members),
        bytes_written=archive.stat().st_size,
    )


def verify_support_bundle(
    archive: Path,
) -> dict[str, object]:
    resolved = archive.expanduser().resolve()

    if not resolved.is_file():
        raise FileNotFoundError(resolved)

    with zipfile.ZipFile(resolved, "r") as handle:
        names = handle.namelist()

        if len(names) != len(set(names)):
            raise ValueError(
                "Doppelte Dateien im Support-Bundle."
            )

        for name in names:
            if not _safe_member_name(name):
                raise ValueError(
                    f"Nicht erlaubte Datei im Bundle: {name}"
                )

        if set(names) != set(ALLOWED_MEMBERS):
            raise ValueError(
                "Unerwartete oder fehlende Bundle-Dateien."
            )

        manifest = json.loads(
            handle.read("manifest.json").decode("utf-8")
        )

        expected = manifest.get("files", {})

        for name, metadata in expected.items():
            data = handle.read(name)
            actual = _sha256_bytes(data)

            if actual != metadata.get("sha256"):
                raise ValueError(
                    f"Prüfsummenfehler im Bundle: {name}"
                )

            if len(data) != metadata.get("bytes"):
                raise ValueError(
                    f"Größenfehler im Bundle: {name}"
                )

    return {
        "archive": str(resolved),
        "members": len(names),
        "status": "ok",
    }
