#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
from pathlib import Path

from forensic_suite.config import (
    BASE_DIR,
    REPORT_DIR,
    VERSION,
)
from forensic_suite.core.support_bundle import (
    create_support_bundle,
    verify_support_bundle,
)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Erstellt oder prüft ein datensparsames "
            "technisches Support-Bundle."
        )
    )
    parser.add_argument(
        "--base-dir",
        type=Path,
        default=BASE_DIR,
        help="Zu analysierendes Basisverzeichnis.",
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=REPORT_DIR / "support",
        help="Zielverzeichnis für neue Bundles.",
    )
    parser.add_argument(
        "--verify",
        type=Path,
        help="Vorhandenes Support-Bundle prüfen.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Maschinenlesbare Ausgabe.",
    )
    parser.add_argument(
        "--quiet",
        action="store_true",
        help="Nur den Ergebnisstatus ausgeben.",
    )
    return parser


def main() -> int:
    arguments = build_parser().parse_args()

    if arguments.verify:
        result = verify_support_bundle(
            arguments.verify
        )
    else:
        bundle = create_support_bundle(
            base_dir=arguments.base_dir,
            project_root=BASE_DIR,
            version=VERSION,
            output_dir=arguments.output_dir,
        )
        result = bundle.to_dict()

    if arguments.json:
        print(
            json.dumps(
                result,
                ensure_ascii=False,
                indent=2,
                sort_keys=True,
            )
        )
    elif arguments.quiet:
        print("Support-Bundle: OK")
    else:
        if arguments.verify:
            print(
                "Support-Bundle erfolgreich geprüft:"
            )
            print(f"  {result['archive']}")
            print(f"  Dateien: {result['members']}")
        else:
            print(
                "Datensparsames Support-Bundle erstellt:"
            )
            print(f"  {result['archive']}")
            print(f"  {result['checksum']}")
            print(
                f"  Dateien: {result['member_count']}"
            )
            print(
                f"  Größe: {result['bytes_written']} Bytes"
            )

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
