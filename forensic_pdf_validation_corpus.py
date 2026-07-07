#!/usr/bin/env python3
from __future__ import annotations

import argparse
from pathlib import Path

from forensic_suite.core.pdf_validation_corpus import (
    DEFAULT_CORPUS_DIR,
    DEFAULT_JSON_REPORT,
    DEFAULT_TEXT_REPORT,
    run_validation_corpus,
)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Erzeugt und prüft den synthetischen "
            "PDF-Validierungskorpus für Forensic Suite 2.9."
        )
    )
    parser.add_argument(
        "--corpus-dir",
        type=Path,
        default=DEFAULT_CORPUS_DIR,
        help="Zielverzeichnis für generierte PDF-Fixtures.",
    )
    parser.add_argument(
        "--text-report",
        type=Path,
        default=DEFAULT_TEXT_REPORT,
        help="Textbericht.",
    )
    parser.add_argument(
        "--json-report",
        type=Path,
        default=DEFAULT_JSON_REPORT,
        help="JSON-Bericht.",
    )
    return parser


def main() -> int:
    args = build_parser().parse_args()
    payload = run_validation_corpus(
        corpus_dir=args.corpus_dir,
        text_report=args.text_report,
        json_report=args.json_report,
    )

    print("PDF-Validierungskorpus")
    print("Fälle:", payload["case_count"])
    print("Status:", "ok" if payload["ok"] else "fail")
    print("Textbericht:", args.text_report)
    print("JSON-Bericht:", args.json_report)

    return 0 if payload["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
