#!/usr/bin/env python3
from __future__ import annotations

import argparse
from pathlib import Path

from forensic_suite.config import BASE_DIR, VERSION
from forensic_suite.core.doctor import (
    collect_doctor_report,
    exit_code_for_report,
    report_to_json,
    report_to_text,
)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Prüft die lokale Forensic-Suite-Installation, "
            "ohne Dokumentinhalte oder Geheimnisse auszugeben."
        )
    )
    parser.add_argument(
        "--base-dir",
        type=Path,
        default=BASE_DIR,
        help="Zu prüfendes Basisverzeichnis.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Maschinenlesbare JSON-Ausgabe.",
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        help="Warnungen führen ebenfalls zu einem Fehlercode.",
    )
    parser.add_argument(
        "--quiet",
        action="store_true",
        help="Nur die abschließende Zusammenfassung ausgeben.",
    )
    return parser


def main() -> int:
    arguments = build_parser().parse_args()

    report = collect_doctor_report(
        version=VERSION,
        base_dir=arguments.base_dir,
    )

    if arguments.json:
        print(report_to_json(report))
    elif arguments.quiet:
        print(
            f"System-Doktor: {report.overall_status}; "
            f"{report.ok} OK, "
            f"{report.warnings} Warnungen, "
            f"{report.errors} Fehler"
        )
    else:
        print(report_to_text(report))

    return exit_code_for_report(
        report,
        strict=arguments.strict,
    )


if __name__ == "__main__":
    raise SystemExit(main())
