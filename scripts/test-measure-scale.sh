#!/usr/bin/env bash
# Offline regression checks by default; the release smoke is opt-in.
set -euo pipefail

scripts="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
if (( $# == 0 )); then
  if [[ $(uname -s) != Linux ]]; then
    echo "test-measure-scale: offline sampler tests require Linux, skipped"
    exit 0
  fi
  python3 -B "$scripts/measure_tests.py" -v
  exit
fi
if [[ $# != 2 || $1 != --integration ]]; then
  echo "usage: $0 [--integration BINARY]" >&2
  exit 2
fi

umask 077
scratch="$(mktemp -d "${BACKUP_SCALE_TEST_TMPDIR:-/tmp}/backup-scale-test.XXXXXXXX")"
trap 'rm -f -- "$scratch/results.jsonl"; rmdir -- "$scratch"' EXIT
if python3 "$scripts/measure-scale.py" run --binary "$2" --work "$scratch/work" \
    --results "$scratch/results.jsonl" --smoke --destinations disk,s3; then
  status=0
else
  status=$?
fi
if [[ -f $scratch/results.jsonl ]]; then
  python3 "$scripts/measure-scale.py" table "$scratch/results.jsonl"
fi
(( status == 0 )) || exit "$status"
[[ ! -e $scratch/work ]]
python3 - "$scratch/results.jsonl" <<'PY'
import json
import sys
from collections import Counter

with open(sys.argv[1], encoding="utf-8") as file:
    header, *rows = map(json.loads, file)
assert header["settings"]["smoke"] is True
operations = ("first", "unchanged", "changed", "verify", "verify_deep",
              "restore_full", "restore_one", "recover", "prune")
for destination in ("disk", "s3"):
    for kind, checkpoints in header["settings"]["sets"].items():
        group = [row for row in rows if (row["set"], row["destination"]) == (kind, destination)]
        counts = Counter(row["operation"] for row in group if row["operation"] != "fill")
        assert counts == {"first": 1} | {op: len(checkpoints) for op in operations[1:]}, group
        for row in group:
            assert row["status"] == "ok", row
            assert row["wall_seconds"] > 0 and row["catalog_bytes"] > 0, row
            assert row["destination_objects"] > 0 and row["destination_bytes"] > 0, row
        if kind == "history":
            for size in checkpoints:
                recorded = {row["operation"]: row["versions_before"] for row in group if row["size"] == size}
                assert recorded["unchanged"] == size - 2 and recorded["changed"] == size - 1
                assert all(recorded[op] == size for op in operations[3:]), recorded
print("test-measure-scale: release smoke passed on disk and S3")
PY
