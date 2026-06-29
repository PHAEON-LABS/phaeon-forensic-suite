#!/usr/bin/env bash
set -e

cd "$(dirname "$0")"
source .venv/bin/activate

exec python3 forensic_suite_cli.py "$@"
