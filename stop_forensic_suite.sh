#!/usr/bin/env bash

pkill -f forensic_suite_gui.py 2>/dev/null || true
pkill -f "uvicorn forensic_suite.server.api:app" 2>/dev/null || true

echo "Forensic Suite GUI und Server wurden beendet."
