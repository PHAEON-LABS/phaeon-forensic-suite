#!/usr/bin/env bash
set -Eeuo pipefail

cd "$(dirname "$0")"
source .venv/bin/activate

export FORENSIC_STARTUP_HOUSEKEEPING=0
export PYTHONPATH="$PWD"

echo "===== Repository und Datenschutz ====="
python3 tools/repository_guard.py --tracked

echo
echo "===== Python-Syntax ====="
python3 -m compileall \
  -q \
  -f \
  forensic_suite \
  tools \
  tests \
  forensic_suite_cli.py \
  forensic_storage.py

echo
echo "===== Regressionstests ====="
./run_tests.sh

echo
echo "===== Git-Status ====="
git status --short --branch

echo
echo "Projektprüfung erfolgreich."
