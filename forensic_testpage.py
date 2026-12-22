#!/usr/bin/env python3
"""Testseite erzeugen und nach einer Analyse auswerten."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from forensic_suite.config import REPORT_DIR  # noqa: E402
from forensic_suite.core.plaintext_results import PLAINTEXT_DIR_NAME, load_all_plaintext  # noqa: E402
from forensic_suite.core.test_page import evaluate, format_evaluation, load_answers, write_test_kit  # noqa: E402


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="forensic_testpage.py",
        description="Druckbare Testseite mit bekanntem Text erzeugen und das Ergebnis messen.",
    )
    parser.add_argument("--erzeugen", metavar="VERZEICHNIS", help="Testseite und Lösung in ein neues Verzeichnis schreiben.")
    parser.add_argument("--auswerten", action="store_true", help="Klartext-Ergebnis des letzten Laufs mit der Lösung vergleichen.")
    parser.add_argument("--loesung", metavar="DATEI", help="Lösungsdatei (Standard: eingebaute Testseite).")
    parser.add_argument("--klartext-ordner", metavar="VERZEICHNIS", help=f"Klartext-Speicher (Standard: {REPORT_DIR / PLAINTEXT_DIR_NAME}).")
    parser.add_argument("--zeigen", action="store_true", help="Gelesenen Text mit ausgeben (nicht in Chats oder Tickets kopieren).")
    args = parser.parse_args(argv)

    if not args.erzeugen and not args.auswerten:
        parser.print_help()
        return 1

    if args.erzeugen:
        paths = write_test_kit(Path(args.erzeugen))
        print("Testseite:", paths["page"])
        print("Lösung:   ", paths["answers"])

    if args.auswerten:
        store = Path(args.klartext_ordner) if args.klartext_ordner else REPORT_DIR / PLAINTEXT_DIR_NAME
        documents = load_all_plaintext(store)

        if not documents:
            print(f"Kein Klartext-Ergebnis in {store}. Analyse mit --klartext ausführen.")
            return 2

        rows = evaluate(documents, load_answers(Path(args.loesung)) if args.loesung else None)
        print(format_evaluation(rows, show_text=args.zeigen))

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
