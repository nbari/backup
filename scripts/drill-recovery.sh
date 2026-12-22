#!/usr/bin/env bash
set -euo pipefail
exec python3 -EsB "$(dirname -- "$0")/drill_disk.py" "$@"
