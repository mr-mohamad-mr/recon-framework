#!/usr/bin/env bash
# core.sh - backwards-compatible entry point. Runs the Python CLI from a checkout.
#   ./core.sh example.com                 # passive profile
#   ./core.sh example.com --profile active --authorized
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

if [[ $# -lt 1 ]]; then
    echo "Usage: ./core.sh <target> [recon options]   (see: ./core.sh --help)" >&2
    exit 2
fi

if command -v recon >/dev/null 2>&1; then
    exec recon "$@"
fi
PYTHONPATH="${HERE}/src${PYTHONPATH:+:${PYTHONPATH}}" exec python3 -m recon_framework "$@"
