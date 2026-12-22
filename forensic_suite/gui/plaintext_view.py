"""Klartext panel of the desktop application.

Shows, per document, the text that is still present under PDF overlays,
text that a related version discloses and the enhanced crops of scanned
redaction boxes. All text is set as plain text, never as rich text.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Mapping, Sequence

from PySide6.QtCore import Qt
from PySide6.QtGui import QPixmap
from PySide6.QtWidgets import (
    QGridLayout,
    QLabel,
    QPlainTextEdit,
    QVBoxLayout,
    QWidget,
)

from forensic_suite.core.plaintext_results import fusion_label, match_label, obscured_label, ocr_label, overlay_kind_label, plaintext_image_path

MAX_IMAGE_WIDTH = 520


def _label(text: str, *, bold: bool = False) -> QLabel:
    label = QLabel()
    label.setTextFormat(Qt.PlainText)
    label.setText(text)
    label.setWordWrap(True)
    label.setTextInteractionFlags(Qt.TextSelectableByMouse)

    if bold:
        font = label.font()
        font.setBold(True)
        label.setFont(font)

    return label


def _text_block(lines: Sequence[Any]) -> QPlainTextEdit:
    block = QPlainTextEdit()
    block.setReadOnly(True)
    block.setPlainText("\n".join(str(line) for line in lines))
    block.setMaximumHeight(min(60 + 20 * len(lines), 320))
    block.setStyleSheet("background-color: #2a2410; color: #f3e7c4; border-left: 3px solid #c90;")
    return block


def _image(base_dir: Path, file_name: str) -> QLabel | None:
    path = plaintext_image_path(base_dir, file_name)

    if path is None:
        return None

    pixmap = QPixmap(str(path))

    if pixmap.isNull():
        return None

    if pixmap.width() > MAX_IMAGE_WIDTH:
        pixmap = pixmap.scaledToWidth(MAX_IMAGE_WIDTH, Qt.SmoothTransformation)

    label = QLabel()
    label.setPixmap(pixmap)
    return label


def build_plaintext_widget(
    documents: Sequence[Mapping[str, Any]],
    base_dir: Path,
    *,
    enabled: bool = True,
) -> QWidget:
    widget = QWidget()
    layout = QVBoxLayout(widget)
    layout.setAlignment(Qt.AlignTop)

    if not enabled:
        layout.addWidget(
            _label(
                "Klartext-Modus ist aus. Einschalten und die Analyse "
                "erneut starten, um freigelegten Inhalt hier zu sehen."
            )
        )
        return widget

    if not documents:
        layout.addWidget(
            _label("Noch kein Klartext vorhanden. Er entsteht bei der nächsten Analyse.")
        )
        return widget

    for document in documents:
        layout.addWidget(_label(str(document.get("document_name", "")), bold=True))
        shown = False

        for page in document.get("recovered_text", []) or []:
            layout.addWidget(_label(f"Seite {page.get('page_number')}: Text unter Abdeckung"))
            layout.addWidget(_text_block(page.get("lines", []) or []))
            shown = True

        for item in document.get("cross_document", []) or []:
            layout.addWidget(
                _label(
                    f"Seite {item.get('page_number')} ({overlay_kind_label(item.get('overlay_kind'))}): lesbar in "
                    f"{item.get('other_document_name')} (Seite {item.get('other_page_number')})"
                )
            )
            layout.addWidget(_text_block(item.get("lines", []) or []))
            shown = True

        for box in document.get("scan_boxes", []) or []:
            layout.addWidget(
                _label(
                    f"Seite {box.get('page_number')}, {box.get('box_id')}: "
                    f"{box.get('status')} (Kanal {box.get('best_channel') or '-'})"
                )
            )
            reading = box.get("ocr")

            if isinstance(reading, Mapping) and reading.get("lines"):
                layout.addWidget(_label(ocr_label(reading)))
                layout.addWidget(_text_block(reading.get("lines", []) or []))

            grid = QGridLayout()

            for column, image in enumerate(box.get("images", []) or []):
                picture = _image(base_dir, str(image.get("file", "")))

                if picture is None:
                    continue

                grid.addWidget(picture, 0, column)
                grid.addWidget(_label(str(image.get("label", ""))), 1, column)

            holder = QWidget()
            holder.setLayout(grid)
            layout.addWidget(holder)
            shown = True

        for item in document.get("scan_fusion", []) or []:
            if not isinstance(item, Mapping):
                continue

            layout.addWidget(_label(fusion_label(item)))
            reading = item.get("ocr")

            if isinstance(reading, Mapping) and reading.get("lines"):
                layout.addWidget(_label(ocr_label(reading)))
                layout.addWidget(_text_block(reading.get("lines", []) or []))

            grid = QGridLayout()

            for column, image in enumerate(item.get("images", []) or []):
                picture = _image(base_dir, str(image.get("file", "")))

                if picture is None:
                    continue

                grid.addWidget(picture, 0, column)
                grid.addWidget(_label(str(image.get("label", ""))), 1, column)

            holder = QWidget()
            holder.setLayout(grid)
            layout.addWidget(holder)
            shown = True

        for item in document.get("obscured_text", []) or []:
            if not isinstance(item, Mapping):
                continue

            layout.addWidget(_label(obscured_label(item)))

            for title, matches in (("Kandidaten", item.get("candidates")), ("Zeichensuche", item.get("search"))):
                rows = [
                    f"{rank}. {match.get('text', '')}  [{match_label(match)}]"
                    for rank, match in enumerate(matches or [], start=1)
                    if isinstance(match, Mapping)
                ]

                if rows:
                    layout.addWidget(_label(title))
                    layout.addWidget(_text_block(rows))

            grid = QGridLayout()

            for column, image in enumerate(item.get("images", []) or []):
                picture = _image(base_dir, str(image.get("file", "")))

                if picture is None:
                    continue

                grid.addWidget(picture, 0, column)
                grid.addWidget(_label(str(image.get("label", ""))), 1, column)

            holder = QWidget()
            holder.setLayout(grid)
            layout.addWidget(holder)
            shown = True

        if not shown:
            layout.addWidget(_label("Kein freigelegter Inhalt."))

    return widget
