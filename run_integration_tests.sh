#!/usr/bin/env bash
set -Eeuo pipefail

cd "$(dirname "$0")"
source .venv/bin/activate

export FORENSIC_STARTUP_HOUSEKEEPING=0
export PYTHONPATH="$PWD"

exec python3 -m unittest discover \
  --start-directory integration_tests \
  --pattern 'test_*.py' \
  --verbose
