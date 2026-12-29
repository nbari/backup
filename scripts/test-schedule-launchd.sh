#!/usr/bin/env bash
# Load the LaunchAgent of docs/schedules.md on this Mac, with a stand-in for
# `backup`: launchd starts it at its time, and its log files and exit statuses
# are the documented ones. Takes about two minutes.
set -euo pipefail

repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
work="$(mktemp -d "${TMPDIR:-/tmp}/schedule-test.XXXXXX")"
label="local.backup.test.$$"
job="gui/$(id -u)/$label"
trap 'rm -rf -- "$work"' EXIT

fail() {
  echo "test-schedule-launchd: $*" >&2
  if [[ "$(uname -s)" == Darwin ]]; then launchctl print "$job" >&2 || true; fi
  tail -n 20 "$state"/*.log "$work/calls" >&2 || true
  exit 1
}

# The first code block of a kind in the document.
block() {
  awk -v kind="$1" '$0 == "```" kind && !seen { on = seen = 1; next } on && $0 == "```" { exit } on' \
    "$repo/docs/schedules.md"
}

state="$work/.local/state/backup"
mkdir -p "$work/.local/bin" "$state/tmp" "$work/.backup"
block sh > "$work/.local/bin/backup-scheduled"
cat > "$work/.local/bin/backup" <<SH
#!/bin/sh
echo "\$*" >> "$work/calls"
echo "\$3 output"
exit "\$(cat "$work/\$3.exit")"
SH
chmod 700 "$work/.local/bin/backup"
answers() { echo "$1" > "$work/run.exit"; echo "$2" > "$work/status.exit"; }

# Exercise exit 3 using the actual documented script on every platform.
expected="$(printf '%s\n' \
  "-c $work/.backup run mybackup --temp-dir $state/tmp" \
  "-c $work/.backup status mybackup --max-age 36h")"
for check in 0 1 75; do
  answers 3 "$check"
  : > "$work/calls"
  result=0
  /bin/sh "$work/.local/bin/backup-scheduled" "$work/.local/bin/backup" \
    "$work/.backup" "$state/tmp" mybackup > "$work/out" 2> "$work/err" || result=$?
  [[ "$result" == 3 ]] || fail "strict run followed by status $check exited $result"
  [[ "$(cat "$work/calls")" == "$expected" ]] || fail "strict run did not check status"
  grep -q 'paths were missing or unreadable' "$work/err" || fail "strict run did not explain exit 3"
  if [[ "$check" != 0 ]]; then
    grep -q "backup status mybackup failed (exit $check)" "$work/err" || fail "status failure missing"
  fi
done
: > "$work/calls"

[[ "$(uname -s)" == Darwin ]] || { echo "test-schedule-launchd: script ok (LaunchAgent requires macOS)"; exit 0; }
trap 'launchctl bootout "$job" 2>/dev/null || true; rm -rf -- "$work"' EXIT

# The agent as documented, but for its home, its name and its time of day.
plist="$work/agent.plist"
block xml | sed "s|/Users/alice|$work|g" > "$plist"
plutil -lint "$plist" > /dev/null
plutil -replace Label -string "$label" "$plist"
at=$(($(date +%s) + 75))
plutil -replace StartCalendarInterval.Hour -integer "$((10#$(date -r "$at" +%H)))" "$plist"
plutil -replace StartCalendarInterval.Minute -integer "$((10#$(date -r "$at" +%M)))" "$plist"

runs() { launchctl print "$job" | awk '$1 == "runs" && !seen++ { print $3 }'; }
# Wait until the job has run $1 times and ended, then compare its status.
ended() {
  local tries shown
  for ((tries = 0; tries < $3; tries++)); do
    shown="$(launchctl print "$job")"
    if grep -Eq "^[[:space:]]*runs = $1\$" <<< "$shown" && ! grep -q '^[[:space:]]*pid = ' <<< "$shown"; then
      grep -Eq "last exit code = $2(:|\$)" <<< "$shown" || fail "run $1: not exit status $2"
      return
    fi
    sleep 1
  done
  fail "run $1 did not end"
}

answers 0 0
launchctl bootstrap "gui/$(id -u)" "$plist"
[[ "$(runs)" == 0 ]] || fail "it ran when it was loaded"
ended 1 0 150
[[ "$(cat "$work/calls")" == "$expected" ]] || fail "other commands than documented"
[[ "$(cat "$state/run.log")" == $'run output\nstatus output' ]] || fail "run.log"
[[ ! -s "$state/error.log" ]] || fail "error.log is not empty after a good run"

again() {
  answers "$1" "$2"
  launchctl kickstart "$job"
  ended "$3" "$4" 30
  grep -q "$5" "$state/error.log" || fail "error.log does not tell: $5"
}
again 1 0 2 1 'backup run mybackup failed (exit 1)'
again 75 0 3 0 'mybackup is busy, no new backup this time'
again 75 75 4 75 'backup status mybackup failed (exit 75)'
: > "$work/calls"
again 3 1 5 3 'paths were missing or unreadable'
[[ "$(cat "$work/calls")" == "$expected" ]] || fail "strict LaunchAgent run did not check status"
echo "test-schedule-launchd: ok"
