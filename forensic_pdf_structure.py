#!/usr/bin/env python3
from __future__ import annotations

import argparse
from pathlib import Path

from forensic_suite.engines.pdf_structure import (
    analyze_pdf_structure,
    write_pdf_structure_json,
)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Datensparsame Inventur von PDF-Text-, "
            "Zeichen- und Objektstrukturen."
        )
    )
    parser.add_argument(
        "pdf",
        type=Path,
        help="Zu untersuchende PDF-Datei.",
    )
    parser.add_argument(
        "--output",
        type=Path,
        help="Optionale JSON-Ausgabedatei.",
    )
    return parser


def main() -> int:
    args = build_parser().parse_args()
    result = analyze_pdf_structure(args.pdf)
    summary = result["summary"]

    print("PDF-Strukturinventur")
    print("Datei:", result["source_name"])
    print("Seiten:", result["page_count"])
    print(
        "Textfragmente:",
        summary["text_fragments"],
    )
    print(
        "Überlagerungskandidaten:",
        summary["overlay_candidates"],
    )
    print(
        "Text-/Überlagerungsüberschneidungen:",
        summary["text_overlay_overlaps"],
    )
    print(
        "Annotationen:",
        summary["annotations"],
    )
    print(
        "Bilder:",
        summary["images"],
    )
    print(
        "Form-XObjects:",
        summary["form_xobjects"],
    )
    print(
        "Transparenzzustände:",
        summary["transparency_states"],
    )
    print()
    print(
        "Hinweis: Überschneidungen sind technische "
        "Kandidaten mit geschätzter Textgeometrie, "
        "noch kein endgültiger Unsicherheitsnachweis."
    )

    if args.output is not None:
        output = write_pdf_structure_json(
            result,
            args.output,
        )
        print("JSON:", output)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
