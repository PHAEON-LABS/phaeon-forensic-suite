from __future__ import annotations

import importlib.util
import json
import os
import shutil
import sqlite3
import subprocess
import sys
from contextlib import closing
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Iterable


VALID_STATUSES = {"ok", "warning", "error"}


@dataclass(frozen=True)
class DoctorCheck:
    name: str
    status: str
    message: str
    details: dict[str, object] | None = None

    def __post_init__(self) -> None:
        if self.status not in VALID_STATUSES:
            raise ValueError(
                f"Ungültiger Status: {self.status}"
            )

    def to_dict(self) -> dict[str, object]:
        payload = asdict(self)

        if payload["details"] is None:
            payload.pop("details")

        return payload


@dataclass(frozen=True)
class DoctorReport:
    version: str
    base_dir: str
    checks: tuple[DoctorCheck, ...]

    @property
    def errors(self) -> int:
        return sum(
            check.status == "error"
            for check in self.checks
        )

    @property
    def warnings(self) -> int:
        return sum(
            check.status == "warning"
            for check in self.checks
        )

    @property
    def ok(self) -> int:
        return sum(
            check.status == "ok"
            for check in self.checks
        )

    @property
    def overall_status(self) -> str:
        if self.errors:
            return "error"
        if self.warnings:
            return "warning"
        return "ok"

    def to_dict(self) -> dict[str, object]:
        return {
            "version": self.version,
            "base_dir": self.base_dir,
            "overall_status": self.overall_status,
            "summary": {
                "ok": self.ok,
                "warnings": self.warnings,
                "errors": self.errors,
            },
            "checks": [
                check.to_dict()
                for check in self.checks
            ],
        }


def _module_check(
    module_name: str,
    label: str,
    *,
    required: bool,
) -> DoctorCheck:
    available = importlib.util.find_spec(module_name) is not None

    if available:
        return DoctorCheck(
            name=f"python:{module_name}",
            status="ok",
            message=f"{label} ist verfügbar.",
        )

    return DoctorCheck(
        name=f"python:{module_name}",
        status="error" if required else "warning",
        message=(
            f"{label} fehlt."
            if required
            else f"{label} ist nicht installiert; "
            "die zugehörige Funktion ist eingeschränkt."
        ),
    )


def check_python() -> DoctorCheck:
    current = sys.version_info[:3]
    supported = current >= (3, 11)

    return DoctorCheck(
        name="python:version",
        status="ok" if supported else "error",
        message=(
            f"Python {current[0]}.{current[1]}.{current[2]}"
            + (
                " wird unterstützt."
                if supported
                else " ist zu alt; mindestens 3.11 erforderlich."
            )
        ),
        details={
            "major": current[0],
            "minor": current[1],
            "micro": current[2],
        },
    )


def check_python_modules() -> list[DoctorCheck]:
    modules = (
        ("numpy", "NumPy", True),
        ("cv2", "OpenCV", True),
        ("PIL", "Pillow", True),
        ("PySide6", "PySide6 für die GUI", False),
        ("fastapi", "FastAPI für den lokalen Server", False),
        ("uvicorn", "Uvicorn für den lokalen Server", False),
        ("psutil", "psutil für Ressourcenmessung", False),
        ("pytesseract", "pytesseract für OCR", False),
        ("pillow_heif", "pillow-heif für HEIC", False),
    )

    return [
        _module_check(
            module_name,
            label,
            required=required,
        )
        for module_name, label, required in modules
    ]


def _tool_version(executable: str) -> str | None:
    path = shutil.which(executable)

    if path is None:
        return None

    commands = (
        [path, "--version"],
        [path, "-version"],
        [path, "-v"],
    )

    for command in commands:
        try:
            result = subprocess.run(
                command,
                text=True,
                capture_output=True,
                timeout=5,
                check=False,
            )
        except OSError:
            continue

        output = (
            result.stdout.strip()
            or result.stderr.strip()
        )

        if result.returncode == 0 and output:
            return output.splitlines()[0][:200]

    return "gefunden"


def check_external_tools() -> list[DoctorCheck]:
    tools = (
        ("tesseract", "Tesseract OCR"),
        ("pdftoppm", "Poppler pdftoppm"),
        ("pdftotext", "Poppler pdftotext"),
    )

    checks: list[DoctorCheck] = []

    for executable, label in tools:
        version = _tool_version(executable)

        if version is None:
            checks.append(
                DoctorCheck(
                    name=f"tool:{executable}",
                    status="warning",
                    message=(
                        f"{label} fehlt; OCR- oder PDF-Funktionen "
                        "können eingeschränkt sein."
                    ),
                )
            )
        else:
            checks.append(
                DoctorCheck(
                    name=f"tool:{executable}",
                    status="ok",
                    message=f"{label} ist verfügbar.",
                    details={"version": version},
                )
            )

    return checks


def check_directories(
    base_dir: Path,
) -> list[DoctorCheck]:
    managed = (
        "input",
        "output",
        "reports",
        "projects",
        "logs",
        "benchmarks",
        "backups",
    )

    checks: list[DoctorCheck] = []

    for relative in managed:
        path = base_dir / relative

        if not path.exists():
            checks.append(
                DoctorCheck(
                    name=f"directory:{relative}",
                    status="warning",
                    message=f"{relative}/ fehlt.",
                )
            )
            continue

        if not path.is_dir():
            checks.append(
                DoctorCheck(
                    name=f"directory:{relative}",
                    status="error",
                    message=(
                        f"{relative} existiert, ist aber kein Verzeichnis."
                    ),
                )
            )
            continue

        writable = os.access(path, os.W_OK)

        checks.append(
            DoctorCheck(
                name=f"directory:{relative}",
                status="ok" if writable else "error",
                message=(
                    f"{relative}/ ist vorhanden und beschreibbar."
                    if writable
                    else f"{relative}/ ist nicht beschreibbar."
                ),
            )
        )

    return checks


def check_sqlite(base_dir: Path) -> DoctorCheck:
    database = base_dir / "projects" / "jobs.sqlite3"

    if not database.exists():
        return DoctorCheck(
            name="sqlite:jobs",
            status="warning",
            message=(
                "Noch keine Jobdatenbank vorhanden; "
                "sie wird beim ersten Lauf erzeugt."
            ),
        )

    if not database.is_file():
        return DoctorCheck(
            name="sqlite:jobs",
            status="error",
            message="projects/jobs.sqlite3 ist keine Datei.",
        )

    try:
        with closing(
            sqlite3.connect(
                f"file:{database}?mode=ro",
                uri=True,
                timeout=5,
            )
        ) as connection:
            result = connection.execute(
                "PRAGMA integrity_check"
            ).fetchone()
            journal = connection.execute(
                "PRAGMA journal_mode"
            ).fetchone()
    except sqlite3.DatabaseError as error:
        return DoctorCheck(
            name="sqlite:jobs",
            status="error",
            message="SQLite-Integritätsprüfung fehlgeschlagen.",
            details={"error": str(error)[:200]},
        )

    integrity = result[0] if result else "unknown"
    journal_mode = journal[0] if journal else "unknown"

    if integrity != "ok":
        return DoctorCheck(
            name="sqlite:jobs",
            status="error",
            message=(
                "SQLite meldet eine beschädigte oder "
                "inkonsistente Jobdatenbank."
            ),
            details={
                "integrity": integrity,
                "journal_mode": journal_mode,
            },
        )

    return DoctorCheck(
        name="sqlite:jobs",
        status="ok",
        message="SQLite-Jobdatenbank ist konsistent.",
        details={
            "integrity": integrity,
            "journal_mode": journal_mode,
        },
    )


def check_storage(base_dir: Path) -> DoctorCheck:
    existing = base_dir

    while not existing.exists() and existing != existing.parent:
        existing = existing.parent

    try:
        usage = shutil.disk_usage(existing)
    except OSError as error:
        return DoctorCheck(
            name="storage:free",
            status="error",
            message="Freier Speicher konnte nicht ermittelt werden.",
            details={"error": str(error)[:200]},
        )

    free_gib = usage.free / (1024 ** 3)
    total_gib = usage.total / (1024 ** 3)

    if free_gib < 1:
        status = "error"
        message = "Weniger als 1 GiB freier Speicher verfügbar."
    elif free_gib < 5:
        status = "warning"
        message = "Weniger als 5 GiB freier Speicher verfügbar."
    else:
        status = "ok"
        message = "Ausreichend freier Speicher verfügbar."

    return DoctorCheck(
        name="storage:free",
        status=status,
        message=message,
        details={
            "free_gib": round(free_gib, 2),
            "total_gib": round(total_gib, 2),
        },
    )


def check_git(base_dir: Path) -> list[DoctorCheck]:
    git_dir = base_dir / ".git"

    if not git_dir.is_dir():
        return [
            DoctorCheck(
                name="git:repository",
                status="warning",
                message="Kein lokales Git-Repository gefunden.",
            )
        ]

    checks = [
        DoctorCheck(
            name="git:repository",
            status="ok",
            message="Lokales Git-Repository ist vorhanden.",
        )
    ]

    try:
        hooks_path = subprocess.run(
            ["git", "config", "--local", "--get", "core.hooksPath"],
            cwd=base_dir,
            text=True,
            capture_output=True,
            timeout=5,
            check=False,
        ).stdout.strip()
    except OSError as error:
        checks.append(
            DoctorCheck(
                name="git:hooks",
                status="warning",
                message="Git-Hook-Pfad konnte nicht geprüft werden.",
                details={"error": str(error)[:200]},
            )
        )
        return checks

    if hooks_path == ".githooks":
        checks.append(
            DoctorCheck(
                name="git:hooks",
                status="ok",
                message="Lokaler Quality-Gate-Hook ist aktiv.",
            )
        )
    else:
        checks.append(
            DoctorCheck(
                name="git:hooks",
                status="warning",
                message=(
                    "Der lokale Quality-Gate-Hook ist nicht aktiviert."
                ),
                details={
                    "hooks_path": hooks_path or "nicht gesetzt",
                },
            )
        )

    return checks


def collect_doctor_report(
    *,
    version: str,
    base_dir: Path,
) -> DoctorReport:
    resolved_base = base_dir.expanduser().resolve()

    checks: list[DoctorCheck] = [check_python()]
    checks.extend(check_python_modules())
    checks.extend(check_external_tools())
    checks.extend(check_directories(resolved_base))
    checks.append(check_sqlite(resolved_base))
    checks.append(check_storage(resolved_base))
    checks.extend(check_git(resolved_base))

    return DoctorReport(
        version=version,
        base_dir=str(resolved_base),
        checks=tuple(checks),
    )


def report_to_json(
    report: DoctorReport,
    *,
    indent: int | None = 2,
) -> str:
    return json.dumps(
        report.to_dict(),
        ensure_ascii=False,
        indent=indent,
        sort_keys=True,
    )


def report_to_text(report: DoctorReport) -> str:
    symbols = {
        "ok": "OK",
        "warning": "WARNUNG",
        "error": "FEHLER",
    }

    lines = [
        f"Forensic Suite System-Doktor – {report.version}",
        f"Basisverzeichnis: {report.base_dir}",
        "",
    ]

    for check in report.checks:
        lines.append(
            f"[{symbols[check.status]}] "
            f"{check.name}: {check.message}"
        )

        if check.details:
            detail_text = ", ".join(
                f"{key}={value}"
                for key, value in check.details.items()
            )
            lines.append(f"    {detail_text}")

    lines.extend(
        [
            "",
            (
                "Zusammenfassung: "
                f"{report.ok} OK, "
                f"{report.warnings} Warnungen, "
                f"{report.errors} Fehler"
            ),
            f"Gesamtstatus: {report.overall_status}",
        ]
    )

    return "\n".join(lines)


def exit_code_for_report(
    report: DoctorReport,
    *,
    strict: bool,
) -> int:
    if report.errors:
        return 1

    if strict and report.warnings:
        return 2

    return 0
