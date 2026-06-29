#!/usr/bin/env bash
set -e

PORT="${FORENSIC_PORT:-8765}"

xdg-open "http://127.0.0.1:$PORT"
