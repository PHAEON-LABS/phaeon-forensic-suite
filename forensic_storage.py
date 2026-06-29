from __future__ import annotations

import argparse
import os
from pathlib import Path

from forensic_suite.core.storage_management import (
    cleanup_benchmarks,
    storage_summary,
)


def human_bytes(value):
    size = float(value)

    for unit in (
        "B",
        "KiB",
        "MiB",
        "GiB",
        "TiB",
    ):
        if size < 1024 or unit == "TiB":
            return f"{size:.2f} {unit}"

        size /= 1024

    return f"{size:.2f} TiB"


def default_base_dir():
    return Path(
        os.environ.get(
            "FORENSIC_BASE_DIR",
            str(
                Path.home()
                / "forensik-redaction-v2"
            ),
        )
    ).expanduser().resolve()


def build_parser():
    parser = argparse.ArgumentParser(
        prog="forensic-storage",
        description=(
            "Sichere Speicherübersicht und manuelle "
            "Bereinigung isolierter Benchmark-Läufe."
        ),
    )

    parser.add_argument(
        "--base-dir",
        type=Path,
        default=default_base_dir(),
        help="Projektbasisverzeichnis.",
    )

    subparsers = parser.add_subparsers(
        dest="command",
        required=True,
    )

    subparsers.add_parser(
        "status",
        help="Zeigt die Speichernutzung des Projekts.",
    )

    cleanup = subparsers.add_parser(
        "cleanup-benchmarks",
        help=(
            "Plant oder löscht alte isolierte "
            "Benchmark-Verzeichnisse."
        ),
    )

    cleanup.add_argument(
        "--keep",
        type=int,
        default=2,
        help="So viele neueste Benchmark-Läufe behalten.",
    )

    cleanup.add_argument(
        "--older-than-days",
        type=float,
        default=None,
        help=(
            "Nur Läufe löschen, die zusätzlich älter "
            "als diese Anzahl Tage sind."
        ),
    )

    cleanup.add_argument(
        "--apply",
        action="store_true",
        help=(
            "Löschung wirklich durchführen. "
            "Ohne diese Option erfolgt nur eine Vorschau."
        ),
    )

    return parser


def print_status(base_dir):
    print(f"Projekt: {base_dir}")
    print()

    total = 0

    for entry in storage_summary(base_dir):
        total += entry.bytes
        print(
            f"{entry.name:12} "
            f"{human_bytes(entry.bytes):>12}  "
            f"{entry.files:6} Dateien  "
            f"{entry.directories:5} Ordner"
        )

    print()
    print(
        f"Gesamt:      {human_bytes(total)}"
    )


def print_cleanup(result):
    mode = (
        "LÖSCHEN"
        if result["apply"]
        else "VORSCHAU"
    )

    print(f"Modus: {mode}")
    print(
        "Benchmark-Läufe insgesamt:",
        result["total_runs"],
    )
    print(
        "Neueste geschützte Läufe:",
        len(result["protected"]),
    )
    print()

    entries = (
        result["deleted"]
        if result["apply"]
        else result["candidates"]
    )

    if not entries:
        print(
            "Keine Benchmark-Verzeichnisse "
            "entsprechen den Kriterien."
        )
    else:
        for entry in entries:
            print(
                f"{human_bytes(entry['bytes']):>12}  "
                f"{entry['path']}"
            )

    reclaimed = sum(
        entry["bytes"]
        for entry in entries
    )

    print()
    print(
        "Freigegebener Speicher:"
        if result["apply"]
        else "Mögliche Freigabe:",
        human_bytes(reclaimed),
    )

    if not result["apply"] and result["candidates"]:
        print()
        print(
            "Es wurde nichts gelöscht. "
            "Zum Anwenden denselben Befehl "
            "mit --apply ausführen."
        )

    if result["errors"]:
        print()
        print("Fehler:")

        for error in result["errors"]:
            print(
                f"- {error['path']}: "
                f"{error['error']}"
            )

        return 1

    return 0


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    base_dir = args.base_dir.expanduser().resolve()

    if args.command == "status":
        print_status(base_dir)
        return 0

    result = cleanup_benchmarks(
        base_dir,
        keep_latest=args.keep,
        older_than_days=args.older_than_days,
        apply=args.apply,
    )

    return print_cleanup(result)


if __name__ == "__main__":
    raise SystemExit(main())
