#!/usr/bin/env bash
set -e

cd "$(dirname "$0")"
source .venv/bin/activate

HOST="${FORENSIC_HOST:-127.0.0.1}"
PORT="${FORENSIC_PORT:-8765}"

echo "Forensic Suite Server"
echo "Host: $HOST"
echo "Port: $PORT"
echo
echo "Lokales Dashboard:"
echo "http://127.0.0.1:$PORT"
echo
echo "Beenden mit Strg+C."
echo

exec python3 -m uvicorn \
  forensic_suite.server.api:app \
  --host "$HOST" \
  --port "$PORT" \
  --workers 1 \
  --log-level info
