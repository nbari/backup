#!/usr/bin/env bash
set -euo pipefail
umask 077
[[ $# == 4 && $1 == --integration ]] || {
    echo "usage: bash scripts/test-drill-s3.sh --integration ARCHIVE SHA256SUMS TRUSTED_DIGEST" >&2
    exit 2
}
[[ $(uname -s) == Linux ]] || { echo "S3 integration requires Linux" >&2; exit 1; }
exec python3 -EsB "$(dirname "$0")/test-drill-disk-integration.py" \
    --s3 "$(realpath -- "$2")" "$(realpath -- "$3")" "$4"
