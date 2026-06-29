#!/usr/bin/env bash
set -e

cd "$(dirname "$0")"
source .venv/bin/activate

exec python3 -c '
import sys
from PySide6.QtWidgets import QApplication
from forensic_suite.gui.app import MainWindow

app = QApplication(sys.argv)
window = MainWindow()
window.show()

raise SystemExit(app.exec())
' "$@"
