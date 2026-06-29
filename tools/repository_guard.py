#!/usr/bin/env python3
from __future__ import annotations

import argparse
import re
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parents[1]

FORBIDDEN_PATTERNS = (
    re.compile(
        r"^(input|output|reports|projects|logs|benchmarks|"
        r"backups|releases|dist|build|\.venv)/"
    ),
    re.compile(r"(^|/)settings\.json$"),
    re.compile(r"\.sqlite3($|-)"),
    re.compile(r"\.db($|-)"),
    re.compile(r"(^|/)\.env($|\.)"),
    re.compile(r"(^|/)id_rsa($|\.)"),
    re.compile(r"(^|/)id_ed25519($|\.)"),
)

SECRET_CONTENT_PATTERNS = (
    re.compile(
        r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"
    ),
    re.compile(
        r"(?im)^\s*"
        r"(?:password|passwd|api[_-]?key|client[_-]?secret|"
        r"access[_-]?token|auth[_-]?token|secret)"
        r"\s*[:=]\s*"
        r"[\x22\x27][A-Za-z0-9_./+=:@-]{12,}[\x22\x27]"
        r"\s*(?:#.*)?$"
    ),
)


@dataclass(frozen=True)
class GuardResult:
    errors: tuple[str, ...]
    warnings: tuple[str, ...]

    @property
    def ok(self) -> bool:
        return not self.errors


def git_lines(*arguments: str) -> list[str]:
    result = subprocess.run(
        ["git", *arguments],
        cwd=PROJECT_ROOT,
        text=True,
        capture_output=True,
        check=True,
    )
    return [
        line.strip()
        for line in result.stdout.splitlines()
        if line.strip()
    ]


def is_forbidden_path(path: str) -> bool:
    normalized = path.replace("\\", "/")
    return any(
        pattern.search(normalized)
        for pattern in FORBIDDEN_PATTERNS
    )


def extract_versions() -> dict[str, str]:
    version_file = (
        PROJECT_ROOT / "VERSION"
    ).read_text(encoding="utf-8").strip()

    config_text = (
        PROJECT_ROOT / "forensic_suite" / "config.py"
    ).read_text(encoding="utf-8")

    cli_text = (
        PROJECT_ROOT / "forensic_suite_cli.py"
    ).read_text(encoding="utf-8")

    config_match = re.search(
        r'^VERSION\s*=\s*"([^"]+)"',
        config_text,
        flags=re.MULTILINE,
    )
    cli_match = re.search(
        r'version="Forensic Suite ([^"]+)"',
        cli_text,
    )

    if not config_match:
        raise ValueError("VERSION in config.py nicht gefunden.")
    if not cli_match:
        raise ValueError("CLI-Version nicht gefunden.")

    return {
        "VERSION": version_file,
        "config.py": config_match.group(1),
        "forensic_suite_cli.py": cli_match.group(1),
    }


def scan_paths(paths: list[str]) -> GuardResult:
    errors: list[str] = []
    warnings: list[str] = []

    for relative in sorted(set(paths)):
        if is_forbidden_path(relative):
            errors.append(
                f"Verbotener oder sensibler Pfad in Git: {relative}"
            )
            continue

        path = PROJECT_ROOT / relative

        if not path.exists() or not path.is_file():
            continue

        size = path.stat().st_size

        if size > 5 * 1024 * 1024:
            warnings.append(
                f"Große Git-Datei über 5 MiB: {relative}"
            )

        if size > 1024 * 1024:
            continue

        try:
            text = path.read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError):
            continue

        for pattern in SECRET_CONTENT_PATTERNS:
            if pattern.search(text):
                errors.append(
                    f"Möglicher geheimer Literalwert in: {relative}"
                )
                break

    return GuardResult(
        errors=tuple(errors),
        warnings=tuple(warnings),
    )


def validate_versions() -> GuardResult:
    try:
        versions = extract_versions()
    except (OSError, ValueError) as error:
        return GuardResult(
            errors=(str(error),),
            warnings=(),
        )

    unique = set(versions.values())

    if len(unique) != 1:
        details = ", ".join(
            f"{name}={value}"
            for name, value in versions.items()
        )
        return GuardResult(
            errors=(
                f"Versionsangaben stimmen nicht überein: {details}",
            ),
            warnings=(),
        )

    return GuardResult(errors=(), warnings=())


def combine(*results: GuardResult) -> GuardResult:
    errors: list[str] = []
    warnings: list[str] = []

    for result in results:
        errors.extend(result.errors)
        warnings.extend(result.warnings)

    return GuardResult(
        errors=tuple(errors),
        warnings=tuple(warnings),
    )


def main() -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Prüft Git-Dateien, Datenschutzmuster "
            "und Versionskonsistenz."
        )
    )
    parser.add_argument(
        "--staged",
        action="store_true",
        help="Vorgemerkte Dateien zusätzlich prüfen.",
    )
    parser.add_argument(
        "--tracked",
        action="store_true",
        help="Alle bereits verfolgten Dateien prüfen.",
    )
    arguments = parser.parse_args()

    results = [validate_versions()]

    if arguments.tracked or not arguments.staged:
        results.append(
            scan_paths(git_lines("ls-files"))
        )

    if arguments.staged:
        results.append(
            scan_paths(
                git_lines(
                    "diff",
                    "--cached",
                    "--name-only",
                    "--diff-filter=ACMR",
                )
            )
        )

    result = combine(*results)

    for warning in result.warnings:
        print(f"WARNUNG: {warning}")

    for error in result.errors:
        print(f"FEHLER: {error}", file=sys.stderr)

    if not result.ok:
        return 1

    versions = extract_versions()
    current_version = versions["VERSION"]

    print(
        "Repository-Prüfung erfolgreich. "
        f"Version: {current_version}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
