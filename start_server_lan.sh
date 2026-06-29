#!/usr/bin/env bash
set -e

cd "$(dirname "$0")"

if [ "${#FORENSIC_API_TOKEN}" -lt 24 ]; then
    echo "FEHLER:"
    echo "Für den LAN-/NAS-Modus muss ein API-Token"
    echo "mit mindestens 24 Zeichen gesetzt sein."
    echo
    echo "Beispiel:"
    echo 'export FORENSIC_API_TOKEN="$(openssl rand -hex 32)"'
    echo "./start_server_lan.sh"
    exit 1
fi

export FORENSIC_HOST="0.0.0.0"
export FORENSIC_PORT="${FORENSIC_PORT:-8765}"

exec ./start_server.sh
