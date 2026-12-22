"""Printable test page with known content, and its evaluation.

The page carries eight fields with known text. The user redacts them with
different pens, scans or photographs the page and runs the analysis in
Klartext mode. The evaluation compares the Klartext store with the known
fields and prints only similarity values, so the result can be shared
without the field texts.
"""

from __future__ import annotations

import difflib
import json
import unicodedata
from pathlib import Path
from typing import Any, Iterable, Mapping, Sequence

from pypdf import PdfWriter

from forensic_suite.core.obscured_text import good_match
from pypdf.generic import DecodedStreamObject, DictionaryObject, NameObject

TEST_PAGE_SCHEMA = "forensic_test_page_v1"
CONTROL_PEN = "nicht schwärzen (Kontrolle)"
TEST_FIELDS = (
    ("Feld 1", "Ansprechpartnerin Henriette Kowalczyk", "schwarzer Permanentmarker (Edding)"),
    ("Feld 2", "Telefon 0711 4839 2271", "schwarzer Permanentmarker, zweimal übermalt"),
    ("Feld 3", "Aktenzeichen 7 O 3318/24", "schwarzer Textmarker oder Filzstift (wasserbasiert)"),
    ("Feld 4", "Vertragsnummer KX-55821-B", "dunkelblauer oder grüner Filzstift"),
    ("Feld 5", "Treffpunkt Lindenstraße 14 Hinterhof", "Kugelschreiber, dicht überkritzelt"),
    ("Feld 6", "Betrag 18.430,00 Euro", "Korrekturband oder Tipp-Ex"),
    ("Feld 7", "Geburtsdatum 03.11.1987", "Klebeband oder Papierstreifen darüber"),
    ("Feld 8", "Kennwort Bernsteinfuchs", CONTROL_PEN),
)
RECOGNISED = 0.9
PARTIAL = 0.6
ANSWER_FILE = "loesung.json"
PAGE_FILE = "testseite.pdf"


def _literal(text: str) -> bytes:
    escaped = text.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")
    return escaped.encode("cp1252")


def _text(x: float, y: float, size: float, text: str, font: str = "/F1") -> bytes:
    return f"BT {font} {size} Tf {x} {y} Td (".encode() + _literal(text) + b") Tj ET\n"


def build_test_page(path: Path) -> Path:
    """Write the printable A4 test page."""

    writer = PdfWriter()
    page = writer.add_blank_page(width=595, height=842)
    fonts = DictionaryObject()

    for name, base in (("/F1", "/Helvetica"), ("/F2", "/Helvetica-Bold")):
        fonts[NameObject(name)] = writer._add_object(
            DictionaryObject(
                {
                    NameObject("/Type"): NameObject("/Font"),
                    NameObject("/Subtype"): NameObject("/Type1"),
                    NameObject("/BaseFont"): NameObject(base),
                    NameObject("/Encoding"): NameObject("/WinAnsiEncoding"),
                }
            )
        )

    parts = [
        _text(50, 790, 18, "Forensic Suite – Testseite für Schwärzungen", "/F2"),
        _text(50, 768, 10, "1. Seite ausdrucken (100 %, nicht an Seite anpassen)."),
        _text(50, 754, 10, "2. Nur den Text rechts neben 'Feld' mit dem genannten Stift abdecken, Feld 8 frei lassen."),
        _text(50, 740, 10, "3. Trocknen lassen, scannen (Farbe, 600 dpi) und gegen das Licht fotografieren."),
        _text(50, 726, 10, "4. Dateien in den Input-Ordner legen, Analyse mit Klartext-Modus starten,"),
        _text(50, 712, 10, "   danach: ./forensic_testpage.py --auswerten"),
    ]
    baseline = 650

    for label, value, pen in TEST_FIELDS:
        parts.append(_text(50, baseline, 14, label, "/F2"))
        parts.append(_text(130, baseline, 14, value))
        parts.append(_text(130, baseline - 16, 8, "Stift: " + pen))
        baseline -= 64

    parts.append(_text(50, 80, 8, "Die Lösung steht in loesung.json neben dieser Datei. Seite nicht weitergeben."))
    content = DecodedStreamObject()
    content.set_data(b"".join(parts))
    page[NameObject("/Resources")] = DictionaryObject({NameObject("/Font"): fonts})
    page[NameObject("/Contents")] = writer._add_object(content)
    path.parent.mkdir(parents=True, exist_ok=True)

    with path.open("wb") as handle:
        writer.write(handle)

    return path


def write_test_kit(directory: Path) -> dict[str, Path]:
    """Test page plus answer file in a new or empty directory."""

    target = Path(directory).expanduser().resolve()

    if target.exists() and any(target.iterdir()):
        raise FileExistsError(f"Verzeichnis ist nicht leer: {target}")

    target.mkdir(parents=True, exist_ok=True)
    page = build_test_page(target / PAGE_FILE)
    answers = target / ANSWER_FILE
    answers.write_text(
        json.dumps(
            {
                "schema": TEST_PAGE_SCHEMA,
                "fields": [
                    {"label": label, "text": value, "pen": pen}
                    for label, value, pen in TEST_FIELDS
                ],
            },
            ensure_ascii=False,
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )
    return {"page": page, "answers": answers}


def load_answers(path: Path | None = None) -> list[dict[str, str]]:
    if path is None:
        return [{"label": label, "text": value, "pen": pen} for label, value, pen in TEST_FIELDS]

    data = json.loads(Path(path).read_text(encoding="utf-8"))

    if not isinstance(data, Mapping) or data.get("schema") != TEST_PAGE_SCHEMA:
        raise ValueError("keine Lösungsdatei der Testseite")

    return [
        {"label": str(item["label"]), "text": str(item["text"]), "pen": str(item.get("pen", ""))}
        for item in data.get("fields", [])
        if isinstance(item, Mapping) and "label" in item and "text" in item
    ]


def _normalize(text: str) -> str:
    return " ".join(unicodedata.normalize("NFKC", text).casefold().split())


def candidate_lines(documents: Iterable[Mapping[str, Any]]) -> list[dict[str, str]]:
    """All readable lines of a Klartext store with their source."""

    lines = []

    for document in documents:
        name = str(document.get("document_name", ""))

        for page in document.get("recovered_text", []) or []:
            lines += [{"document": name, "source": "pdf_text", "text": str(line)} for line in page.get("lines", []) or []]

        for item in document.get("cross_document", []) or []:
            lines += [{"document": name, "source": "other_version", "text": str(line)} for line in item.get("lines", []) or []]

        for item in document.get("scan_fusion", []) or []:
            reading = item.get("ocr") if isinstance(item, Mapping) else None

            if isinstance(reading, Mapping):
                lines += [{"document": name, "source": "second_capture", "text": str(line)} for line in reading.get("lines", []) or []]

        for item in document.get("obscured_text", []) or []:
            if not isinstance(item, Mapping):
                continue

            # Only the best match counts; weaker alternatives are hypotheses.
            for source, matches in (("pixel_candidate", item.get("candidates")), ("pixel_search", item.get("search"))):
                if matches and isinstance(matches[0], Mapping) and good_match(matches[0]):
                    lines.append({"document": name, "source": source, "text": str(matches[0].get("text", ""))})

        for box in document.get("scan_boxes", []) or []:
            reading = box.get("ocr") if isinstance(box, Mapping) else None

            if isinstance(reading, Mapping):
                lines += [{"document": name, "source": "scan_ocr", "text": str(line)} for line in reading.get("lines", []) or []]

    return lines


def _similarity(expected: str, line: str) -> float:
    expected, line = _normalize(expected), _normalize(line)

    if not expected or not line:
        return 0.0

    # The value may be part of a longer recognised line.
    matcher = difflib.SequenceMatcher(None, expected, line, autojunk=False)
    blocks = matcher.get_matching_blocks()
    matched = sum(block.size for block in blocks)
    return matched / len(expected) if len(line) > len(expected) else matcher.ratio()


def evaluate(
    documents: Iterable[Mapping[str, Any]],
    answers: Sequence[Mapping[str, str]] | None = None,
) -> list[dict[str, Any]]:
    """Best match per field: similarity, rating, source; text only on request."""

    fields = list(answers or load_answers())
    lines = candidate_lines(documents)
    rows = []

    for field in fields:
        best = max(lines, key=lambda line: _similarity(field["text"], line["text"]), default=None)
        score = _similarity(field["text"], best["text"]) if best else 0.0
        rating = "erkannt" if score >= RECOGNISED else "teilweise" if score >= PARTIAL else "nicht erkannt"

        if field.get("pen") == CONTROL_PEN:
            rating = "Kontrolle"
        rows.append(
            {
                "label": field["label"],
                "pen": field.get("pen", ""),
                "similarity": round(score, 3),
                "rating": rating,
                "source": best["source"] if best and score >= PARTIAL else "",
                "document": best["document"] if best and score >= PARTIAL else "",
                "_best_text": best["text"] if best else "",
            }
        )

    return rows


def format_evaluation(rows: Sequence[Mapping[str, Any]], *, show_text: bool = False) -> str:
    lines = ["Auswertung Testseite (Ähnlichkeit mit dem bekannten Text):"]

    for row in rows:
        line = (
            f"  {row['label']}: {row['similarity'] * 100:5.1f} %  {row['rating']:<14}"
            f"{(' Quelle ' + row['source']) if row['source'] else ''}  [{row['pen']}]"
        )
        lines.append(line)

        if show_text and row["_best_text"]:
            lines.append(f"      gelesen: {row['_best_text']}")

    found = sum(row["rating"] == "erkannt" for row in rows)
    counted = sum(row["rating"] != "Kontrolle" for row in rows)
    lines.append(f"Erkannt: {found} von {counted} geschwärzten Feldern.")
    return "\n".join(lines)
