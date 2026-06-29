#!/usr/bin/env bash
set -Eeuo pipefail

cd "$(dirname "$0")"

echo "===== Schnelle Projektprüfung ====="
./check_project.sh

echo
echo "===== System-Doktor ====="
./run_doctor.sh --quiet

echo "===== End-to-End-Integrationstest ====="
./run_integration_tests.sh

echo
echo "Release-Prüfung erfolgreich."
