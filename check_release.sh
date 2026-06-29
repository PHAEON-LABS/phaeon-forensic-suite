#!/usr/bin/env bash
set -Eeuo pipefail

cd "$(dirname "$0")"

echo "===== Schnelle Projektprüfung ====="
./check_project.sh

echo
echo "===== System-Doktor ====="
./run_doctor.sh --quiet

echo "===== Sicheres Support-Bundle ====="
SUPPORT_TMP="$(mktemp -d /tmp/forensic-support-check-XXXXXX)"
trap 'rm -rf "$SUPPORT_TMP"' EXIT

./run_support_bundle.sh   --output-dir "$SUPPORT_TMP"   --quiet

SUPPORT_BUNDLE="$(find "$SUPPORT_TMP" -maxdepth 1 -type f -name '*.zip' -print -quit)"

[ -n "$SUPPORT_BUNDLE" ] || {
  echo "FEHLER: Kein Support-Bundle erzeugt."
  exit 1
}

./run_support_bundle.sh   --verify "$SUPPORT_BUNDLE"   --quiet

rm -rf "$SUPPORT_TMP"
trap - EXIT

echo
echo "===== End-to-End-Integrationstest ====="
./run_integration_tests.sh

echo
echo "Release-Prüfung erfolgreich."
