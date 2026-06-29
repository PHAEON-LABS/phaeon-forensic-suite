#!/usr/bin/env sh
set -eu

umask 027

TOKEN="${FORENSIC_API_TOKEN:-}"

if [ "${#TOKEN}" -lt 24 ]; then
    echo "FEHLER: FORENSIC_API_TOKEN muss mindestens 24 Zeichen haben."
    exit 1
fi

mkdir -p \
    /data/input \
    /data/output/work \
    /data/reports \
    /data/logs \
    /data/projects

if [ ! -w /data ]; then
    echo "FEHLER: /data ist nicht beschreibbar."
    echo "Benutzer: $(id -u):$(id -g)"
    exit 1
fi

if [ ! -f /data/settings.json ]; then
    cat > /data/settings.json <<'JSON'
{
  "profile": "auto",
  "analysis_preset": "standard",
  "max_temperature_c": null,
  "minimum_free_ram_mb": null,
  "workers": null,
  "pdf_dpi": null,
  "analysis_max_dimension": null,
  "ocr_max_width": null,
  "ocr_timeout_seconds": null
}
JSON
fi

exec python -m uvicorn \
    forensic_suite.server.api:app \
    --host 0.0.0.0 \
    --port 8765 \
    --workers 1 \
    --log-level info \
    --timeout-graceful-shutdown 120
