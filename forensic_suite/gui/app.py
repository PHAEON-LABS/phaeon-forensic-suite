import subprocess
import sys

import cv2
# FORENSIC OPENCV THREAD LIMIT
from forensic_suite.core.runtime_tuning import configure_opencv as _configure_opencv
_configure_opencv(cv2)
del _configure_opencv
import numpy as np
from PySide6.QtCore import Qt, QThread, Signal
from PySide6.QtGui import QImage, QPixmap
from PySide6.QtWidgets import (
    QApplication,
    QCheckBox,
    QComboBox,
    QHBoxLayout,
    QLabel,
    QListWidget,
    QMainWindow,
    QMessageBox,
    QProgressBar,
    QPushButton,
    QScrollArea,
    QSplitter,
    QTabWidget,
    QTextEdit,
    QVBoxLayout,
    QWidget,
)

from forensic_suite.core.analysis_settings import (
    PRESET_LABELS,
    load_analysis_settings,
    set_analysis_preset,
)
from forensic_suite.engines.filter_registry import get_filter_labels
from forensic_suite.config import (
    APP_NAME,
    INPUT_DIR,
    REPORT_DIR,
    VERSION,
)
from forensic_suite.core.pipeline import (
    AnalysisCancelled,
    analyze_all,
)
from forensic_suite.core.preview_cache import ByteLimitedLRU
from forensic_suite.core.plaintext_results import (
    PLAINTEXT_DIR_NAME,
    load_all_plaintext,
    plaintext_mode_enabled,
    set_plaintext_mode,
)
from forensic_suite.gui.plaintext_view import build_plaintext_widget
from forensic_suite.core.result_presentation import (
    format_documents_presentation,
)
from forensic_suite.engines.loader import (
    load_item,
    scan_inputs,
)
from forensic_suite.engines.preview import apply_preview_filter
from forensic_suite.reports.html_report import make_report
from forensic_suite.utils.files import ensure_dir


FILTER_LABELS = get_filter_labels(grouped=True)


class PreviewWorker(QThread):
    ready = Signal(int, str, object)
    failed = Signal(int, str, str)

    def __init__(self, row, item, filter_name):
        super().__init__()
        self.row = row
        self.item = item
        self.filter_name = filter_name

    def run(self):
        try:
            image = load_item(self.item, dpi=220)

            preview = apply_preview_filter(
                image,
                self.filter_name,
                max_dimension=1800,
            )

            self.ready.emit(
                self.row,
                self.filter_name,
                preview,
            )

        except Exception as exc:
            self.failed.emit(
                self.row,
                self.filter_name,
                str(exc),
            )


class AnalysisWorker(QThread):
    log = Signal(str)
    progress = Signal(int)
    done = Signal(str)
    failed = Signal(str)
    cancelled = Signal()

    def run(self):
        try:
            def callback(text):
                self.log.emit(text)

                if text.startswith("[") and "/" in text:
                    try:
                        current = int(
                            text.split("[", 1)[1].split("/", 1)[0]
                        )
                        total = int(
                            text.split("/", 1)[1].split("]", 1)[0]
                        )

                        if total:
                            self.progress.emit(
                                round(current / total * 100)
                            )

                    except (ValueError, IndexError):
                        pass

            results = analyze_all(
                progress=callback,
                should_cancel=self.isInterruptionRequested,
            )

            documents = tuple(
                getattr(results, "documents", ())
            )

            if documents:
                self.log.emit("")
                self.log.emit("Dokumentauswertung")
                self.log.emit(
                    format_documents_presentation(
                        documents
                    )
                )

            report = make_report(results)
            self.progress.emit(100)
            self.done.emit(str(report))

        except AnalysisCancelled:
            self.cancelled.emit()

        except Exception as exc:
            self.failed.emit(str(exc))


class MainWindow(QMainWindow):
    CACHE_LIMIT = 8
    CACHE_MAX_BYTES = 64 * 1024 * 1024

    def __init__(self):
        super().__init__()

        self.items = []
        self.preview_cache = ByteLimitedLRU(
            max_items=self.CACHE_LIMIT,
            max_bytes=self.CACHE_MAX_BYTES,
        )
        self.current_array = None
        self.zoom_percent = 75

        self.preview_worker = None
        self.pending_preview = None
        self.analysis_worker = None

        self.setWindowTitle(f"{APP_NAME} {VERSION}")
        self.resize(1450, 850)

        ensure_dir(INPUT_DIR)
        ensure_dir(REPORT_DIR)

        root = QWidget()
        root_layout = QVBoxLayout(root)

        title = QLabel(
            f"<h1>{APP_NAME}</h1>"
            "<p>RAM-optimierte Dokumentenanalyse mit "
            "bedarfsgeladenen Seiten und Filtern.</p>"
        )
        title.setAlignment(Qt.AlignCenter)

        button_row = QHBoxLayout()

        self.btn_input = QPushButton("Input-Ordner öffnen")
        self.btn_refresh = QPushButton("Dateien neu laden")
        self.btn_analysis = QPushButton("Komplettanalyse starten")
        self.btn_cancel = QPushButton("Analyse abbrechen")
        self.btn_report = QPushButton("Report öffnen")

        self.preset_combo = QComboBox()

        for preset_key, preset_label in PRESET_LABELS.items():
            self.preset_combo.addItem(
                preset_label,
                preset_key,
            )

        current_preset = (
            load_analysis_settings().preset
        )

        current_index = self.preset_combo.findData(
            current_preset
        )

        if current_index >= 0:
            self.preset_combo.setCurrentIndex(
                current_index
            )

        self.btn_cancel.setEnabled(False)

        self.plaintext_checkbox = QCheckBox("Klartext-Modus")
        self.plaintext_checkbox.setToolTip(
            "Zeigt freigelegten Text und verstärkte Scan-Ausschnitte "
            "nach der Analyse im Reiter Klartext."
        )
        self.plaintext_checkbox.setChecked(plaintext_mode_enabled())

        button_row.addWidget(self.btn_input)
        button_row.addWidget(self.btn_refresh)
        button_row.addWidget(
            QLabel("Analysemodus:")
        )
        button_row.addWidget(self.preset_combo)
        button_row.addWidget(self.plaintext_checkbox)
        button_row.addWidget(self.btn_analysis)
        button_row.addWidget(self.btn_cancel)
        button_row.addWidget(self.btn_report)

        main_splitter = QSplitter(Qt.Horizontal)

        left_panel = QWidget()
        left_layout = QVBoxLayout(left_panel)

        left_layout.addWidget(QLabel("<b>Dokumente und Seiten</b>"))

        self.file_list = QListWidget()
        left_layout.addWidget(self.file_list)

        self.file_info = QLabel("Keine Datei ausgewählt")
        self.file_info.setWordWrap(True)
        left_layout.addWidget(self.file_info)

        center_panel = QWidget()
        center_layout = QVBoxLayout(center_panel)

        preview_controls = QHBoxLayout()

        self.filter_combo = QComboBox()

        for filter_name, display_name in FILTER_LABELS.items():
            self.filter_combo.addItem(display_name, filter_name)

        self.btn_zoom_out = QPushButton("−")
        self.btn_zoom_reset = QPushButton("100 %")
        self.btn_zoom_in = QPushButton("+")
        self.zoom_label = QLabel(f"{self.zoom_percent} %")

        preview_controls.addWidget(QLabel("<b>Ansicht:</b>"))
        preview_controls.addWidget(self.filter_combo, 1)
        preview_controls.addWidget(self.btn_zoom_out)
        preview_controls.addWidget(self.btn_zoom_reset)
        preview_controls.addWidget(self.btn_zoom_in)
        preview_controls.addWidget(self.zoom_label)

        center_layout.addLayout(preview_controls)

        self.preview_status = QLabel("Bereit")
        self.preview_status.setAlignment(Qt.AlignCenter)
        center_layout.addWidget(self.preview_status)

        self.preview_label = QLabel(
            "Bitte links ein Dokument auswählen."
        )
        self.preview_label.setAlignment(Qt.AlignCenter)
        self.preview_label.setMinimumSize(400, 400)

        self.preview_scroll = QScrollArea()
        self.preview_scroll.setWidgetResizable(False)
        self.preview_scroll.setAlignment(Qt.AlignCenter)
        self.preview_scroll.setWidget(self.preview_label)

        center_layout.addWidget(self.preview_scroll)

        right_panel = QWidget()
        right_layout = QVBoxLayout(right_panel)

        self.right_tabs = QTabWidget()

        self.log = QTextEdit()
        self.log.setReadOnly(True)
        self.right_tabs.addTab(self.log, "Analyseprotokoll")

        self.plaintext_scroll = QScrollArea()
        self.plaintext_scroll.setWidgetResizable(True)
        self.right_tabs.addTab(self.plaintext_scroll, "Klartext")

        right_layout.addWidget(self.right_tabs)

        main_splitter.addWidget(left_panel)
        main_splitter.addWidget(center_panel)
        main_splitter.addWidget(right_panel)
        main_splitter.setSizes([280, 850, 320])

        self.progress = QProgressBar()
        self.progress.setRange(0, 100)
        self.progress.setValue(0)

        root_layout.addWidget(title)
        root_layout.addLayout(button_row)
        root_layout.addWidget(main_splitter, 1)
        root_layout.addWidget(self.progress)

        self.setCentralWidget(root)

        self.btn_input.clicked.connect(self.open_input)
        self.btn_refresh.clicked.connect(self.refresh_files)
        self.btn_analysis.clicked.connect(self.run_analysis)
        self.btn_cancel.clicked.connect(self.cancel_analysis)
        self.btn_report.clicked.connect(self.open_report)
        self.preset_combo.currentIndexChanged.connect(
            self.analysis_preset_changed
        )
        self.plaintext_checkbox.toggled.connect(
            self.plaintext_mode_changed
        )

        self.file_list.currentRowChanged.connect(
            self.document_changed
        )
        self.filter_combo.currentIndexChanged.connect(
            self.request_preview
        )

        self.btn_zoom_out.clicked.connect(self.zoom_out)
        self.btn_zoom_reset.clicked.connect(self.zoom_reset)
        self.btn_zoom_in.clicked.connect(self.zoom_in)

        self.refresh_files()
        self.show_plaintext()

    def show_plaintext(self, *, focus=False):
        enabled = plaintext_mode_enabled()
        documents = (
            load_all_plaintext(REPORT_DIR / PLAINTEXT_DIR_NAME)
            if enabled
            else []
        )
        self.plaintext_scroll.setWidget(
            build_plaintext_widget(
                documents,
                REPORT_DIR / PLAINTEXT_DIR_NAME,
                enabled=enabled,
            )
        )

        if focus and any(document.get("has_content") for document in documents):
            self.right_tabs.setCurrentWidget(self.plaintext_scroll)

    def plaintext_mode_changed(self, checked):
        set_plaintext_mode(bool(checked))
        self.write(
            "Klartext-Modus: "
            + ("an – wirkt ab der nächsten Analyse." if checked else "aus.")
        )
        self.show_plaintext()

    def write(self, text):
        self.log.append(text)

    def refresh_files(self):
        self.file_list.clear()
        self.preview_cache.clear()
        self.items = scan_inputs()
        self.current_array = None
        self.preview_label.clear()

        for index, item in enumerate(self.items, start=1):
            self.file_list.addItem(
                f"{index:02d}. {item.name} — {item.description}"
            )

        self.write(
            f"Schnellindex erstellt: {len(self.items)} "
            "Dateien beziehungsweise Seiten."
        )

        if self.items:
            self.file_list.setCurrentRow(0)
        else:
            self.preview_label.clear()
            self.preview_label.setText(
                "Keine unterstützten Dateien im Input-Ordner."
            )

    def document_changed(self, row):
        if row < 0 or row >= len(self.items):
            return

        item = self.items[row]

        page_text = (
            f"<br>PDF-Seite: {item.page}"
            if item.page is not None
            else ""
        )

        self.file_info.setText(
            f"<b>{item.name}</b><br>"
            f"Typ: {item.description}<br>"
            f"Quelle: {item.path.name}"
            f"{page_text}"
        )

        self.request_preview()

    def request_preview(self):
        row = self.file_list.currentRow()

        if row < 0 or row >= len(self.items):
            return

        filter_name = self.filter_combo.currentData()
        key = (row, filter_name)

        if key in self.preview_cache:
            image = self.preview_cache.get(key)
            self.current_array = image
            self.preview_status.setText(
                "Vorschau aus Cache – "
                f"{self.preview_cache.total_mib:.1f} MiB"
            )
            self.render_current_image()
            return

        if (
            self.preview_worker is not None
            and self.preview_worker.isRunning()
        ):
            self.pending_preview = (row, filter_name)
            self.preview_status.setText(
                "Vorschau wartet auf laufenden Ladevorgang …"
            )
            return

        self.start_preview(row, filter_name)

    def start_preview(self, row, filter_name):
        self.pending_preview = None
        self.preview_status.setText(
            "Seite und Filter werden geladen …"
        )

        self.preview_worker = PreviewWorker(
            row,
            self.items[row],
            filter_name,
        )

        self.preview_worker.ready.connect(
            self.preview_ready
        )
        self.preview_worker.failed.connect(
            self.preview_failed
        )
        self.preview_worker.finished.connect(
            self.preview_finished
        )

        self.preview_worker.start()

    def preview_ready(self, row, filter_name, image):
        key = (row, filter_name)

        self.preview_cache.put(
            key,
            image,
        )

        if (
            row == self.file_list.currentRow()
            and filter_name == self.filter_combo.currentData()
        ):
            self.current_array = image
            self.preview_status.setText(
                f"Vorschau bereit – Cache "
                f"{len(self.preview_cache)}/{self.CACHE_LIMIT}, "
                f"{self.preview_cache.total_mib:.1f}/"
                f"{self.CACHE_MAX_BYTES / (1024 * 1024):.0f} MiB"
            )
            self.render_current_image()

    def preview_failed(self, row, filter_name, error):
        self.write(
            f"Vorschaufehler bei {filter_name}: {error}"
        )

        if row == self.file_list.currentRow():
            self.preview_status.setText(
                "Vorschau konnte nicht geladen werden."
            )

    def preview_finished(self):
        if self.preview_worker is not None:
            self.preview_worker.deleteLater()
            self.preview_worker = None

        if self.pending_preview is not None:
            row, filter_name = self.pending_preview
            self.start_preview(row, filter_name)

    def numpy_to_pixmap(self, image):
        if image is None:
            return QPixmap()

        array = np.ascontiguousarray(image)

        if array.ndim == 2:
            height, width = array.shape

            qimage = QImage(
                array.data,
                width,
                height,
                width,
                QImage.Format_Grayscale8,
            ).copy()

        else:
            rgb = cv2.cvtColor(array, cv2.COLOR_BGR2RGB)
            rgb = np.ascontiguousarray(rgb)

            height, width, channels = rgb.shape

            qimage = QImage(
                rgb.data,
                width,
                height,
                channels * width,
                QImage.Format_RGB888,
            ).copy()

        return QPixmap.fromImage(qimage)

    def render_current_image(self):
        pixmap = self.numpy_to_pixmap(self.current_array)

        if pixmap.isNull():
            return

        scale = self.zoom_percent / 100

        scaled = pixmap.scaled(
            max(1, round(pixmap.width() * scale)),
            max(1, round(pixmap.height() * scale)),
            Qt.KeepAspectRatio,
            Qt.SmoothTransformation,
        )

        self.preview_label.clear()
        self.preview_label.setPixmap(scaled)
        self.preview_label.resize(scaled.size())
        self.zoom_label.setText(f"{self.zoom_percent} %")

    def zoom_out(self):
        self.zoom_percent = max(10, self.zoom_percent - 10)
        self.render_current_image()

    def zoom_reset(self):
        self.zoom_percent = 100
        self.render_current_image()

    def zoom_in(self):
        self.zoom_percent = min(400, self.zoom_percent + 10)
        self.render_current_image()

    def open_input(self):
        subprocess.Popen(["xdg-open", str(INPUT_DIR)])

    def open_report(self):
        report = REPORT_DIR / "report.html"

        if report.exists():
            subprocess.Popen(["xdg-open", str(report)])
        else:
            QMessageBox.warning(
                self,
                "Kein Report",
                "Es wurde noch kein Report erstellt.",
            )

    def analysis_preset_changed(self, index):
        preset = self.preset_combo.itemData(index)

        if not preset:
            return

        set_analysis_preset(preset)

        settings = load_analysis_settings()

        self.write(
            "Analysemodus: "
            f"{PRESET_LABELS[preset]} – "
            f"{len(settings.enabled_filters)} Filter, "
            f"{len(settings.ocr_filters)} OCR-Varianten."
        )

    def run_analysis(self):
        self.btn_analysis.setEnabled(False)
        self.btn_cancel.setEnabled(True)
        self.progress.setValue(0)
        self.log.clear()
        self.write("Komplettanalyse gestartet …")

        self.analysis_worker = AnalysisWorker()
        self.analysis_worker.log.connect(self.write)
        self.analysis_worker.progress.connect(
            self.progress.setValue
        )
        self.analysis_worker.done.connect(
            self.analysis_finished
        )
        self.analysis_worker.failed.connect(
            self.analysis_failed
        )
        self.analysis_worker.cancelled.connect(
            self.analysis_cancelled
        )
        self.analysis_worker.start()

    def cancel_analysis(self):
        if (
            self.analysis_worker is not None
            and self.analysis_worker.isRunning()
        ):
            self.write(
                "Abbruch angefordert. Der aktuelle OCR-Schritt "
                "wird noch beendet …"
            )
            self.analysis_worker.requestInterruption()
            self.btn_cancel.setEnabled(False)

    def reset_analysis_buttons(self):
        self.btn_analysis.setEnabled(True)
        self.btn_cancel.setEnabled(False)

    def analysis_finished(self, report):
        self.write("")
        self.write(f"FERTIG: {report}")
        self.reset_analysis_buttons()
        self.show_plaintext(focus=True)
        subprocess.Popen(["xdg-open", report])

    def analysis_cancelled(self):
        self.write("")
        self.write("Analyse wurde kontrolliert abgebrochen.")
        self.reset_analysis_buttons()

    def analysis_failed(self, error):
        self.write("")
        self.write(f"FEHLER: {error}")
        self.reset_analysis_buttons()

        QMessageBox.critical(
            self,
            "Analysefehler",
            error,
        )


def main():
    app = QApplication(sys.argv)

    app.setStyleSheet("""
        QWidget {
            background-color: #121212;
            color: #e8e8e8;
            font-size: 13px;
        }

        QPushButton, QComboBox {
            background-color: #2b2b2b;
            border: 1px solid #555;
            padding: 8px;
            border-radius: 6px;
        }

        QPushButton:hover, QComboBox:hover {
            background-color: #3a3a3a;
        }

        QPushButton:disabled {
            background-color: #1b1b1b;
            color: #777;
        }

        QTextEdit, QListWidget, QScrollArea {
            background-color: #050505;
            border: 1px solid #444;
            border-radius: 6px;
        }

        QListWidget::item:selected {
            background-color: #006b3c;
        }

        QTextEdit {
            color: #00ff66;
        }

        QProgressBar {
            border: 1px solid #555;
            border-radius: 6px;
            text-align: center;
            height: 24px;
        }

        QProgressBar::chunk {
            background-color: #00aa55;
            border-radius: 6px;
        }
    """)

    window = MainWindow()
    window.show()
    sys.exit(app.exec())
