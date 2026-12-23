#!/usr/bin/env bash
set -euo pipefail
umask 077
[[ $# == 4 && ( $1 == --integration || $1 == --versioned-integration ) ]] || {
    echo "usage: bash scripts/test-drill-s3.sh {--integration|--versioned-integration} ARCHIVE SHA256SUMS TRUSTED_DIGEST" >&2
    exit 2
}
[[ $(uname -s) == Linux ]] || { echo "S3 integration requires Linux" >&2; exit 1; }
if [[ $1 == --versioned-integration ]]; then
    exec python3 -EsB "$(dirname "$0")/test-drill-s3-versioned.py" \
        "$(realpath -- "$2")" "$(realpath -- "$3")" "$4"
fi
exec python3 -EsB "$(dirname "$0")/test-drill-disk-integration.py" \
    --s3 "$(realpath -- "$2")" "$(realpath -- "$3")" "$4"
