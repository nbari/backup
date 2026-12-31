#!/usr/bin/env bash
set -euo pipefail

repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
source "$repo/scripts/s3-versioned-prune.bash"

work="$(mktemp -d)"
trap 'rm -rf -- "$work"' EXIT
prefix=p
endpoint=http://unused
bucket=fixture

fail() { echo "$*" >&2; exit 1; }
(
  BACKUP_TEST_S3_ENDPOINT=http://127.0.0.1
  source "$repo/scripts/s3-checks.bash"
  root=p/case/0123456789abcdef0123456789abcdef
  directory="$root/heads/0000000001-ba9876543210fedc"
  key="$directory/00000000000000000001"
  [[ "$(first_head_directory <<<"$key id")" == "$directory" ]] || fail "first term not identified"
  if printf '%s id\n' "$key" "${key/ba987654/aa987654}" | first_head_directory; then
    fail "accepted two first heads"
  fi
  if first_head_directory <<<"$key marker"; then fail "accepted a deleted first head"; fi
)
date() {
  if [[ "$*" == +%s ]]; then echo "$clock"; return; fi
  if command date "$@" 2>/dev/null; then return; fi
  # Keep this offline check runnable with BSD date.
  [[ "$1" == -d && "$3" == +%s ]] || return 1
  if [[ "$2" == @* ]]; then
    printf '%s\n' "${2#@}"
  else
    command date -ju -f '%Y-%m-%dT%H:%M:%SZ' "$2" +%s
  fi
}
start="$(date -d '2030-01-01T00:00:00Z' +%s)"
sleep() {
  slept+="${slept:+ }$1"
  clock=$((clock + $1))
  SECONDS=$((SECONDS + $1))
  listed+="$landed"
  landed=
}

landed=
versions() { printf '%s' "$listed"; }
must() {
  local until
  case "$4" in
    *versionId=late) until="$late" ;;
    *versionId=early) until="$early" ;;
    *) fail "unexpected request: $*" ;;
  esac
  printf 'X-Amz-Object-Lock-Retain-Until-Date: %s\r\n' "$until" >"$3"
}

expect_wait() {
  local slept= clock=$start
  wait_for_fixture_locks
  [[ "$slept" == "$1" ]] || fail "expected sleep ${1:-none}, got ${slept:-none}"
}

printf '%s\n' '2030-01-01T00:00:30Z' >"$work/expiry"
listed=
expect_wait 31

# No prune log or case inventory exists for the last canary.
listed=$'p/last/packs/aa/a.canary late\np/first/packs/bb/b.canary early\n'
late=2030-01-01T00:01:10Z
early=2030-01-01T00:00:40Z
expect_wait 71

late=2030-01-01T00:00:20Z
early=2030-01-01T00:00:10Z
expect_wait 31

printf '%s\n' '2029-12-31T23:59:00Z' >"$work/expiry"
late=2029-12-31T23:59:30Z
early=2029-12-31T23:59:20Z
expect_wait ''

# A later canary listed after an earlier one, and one that lands during the wait.
listed=$'p/first/packs/bb/b.canary early\np/last/packs/aa/a.canary late\n'
late=2030-01-01T00:01:10Z
early=2030-01-01T00:00:40Z
expect_wait 71
listed=$'p/first/packs/bb/b.canary early\n'
landed=$'p/last/packs/aa/a.canary late\n'
expect_wait '41 30'

refused() {
  local clock=$start slept=
  if (wait_for_fixture_locks; echo done >"$work/finished") 2>"$work/error" >/dev/null; then
    fail "accepted: $1"
  fi
  [[ ! -e "$work/finished" ]] || fail "went on after: $1"
  grep -qF "$1" "$work/error" || fail "expected '$1', got '$(<"$work/error")'"
}
late=2030-01-01T00:04:00Z
refused 'retry beyond deadline'
# Two waits, each within the bound, but not together.
early=2030-01-01T00:02:00Z
listed=$'p/first/packs/bb/b.canary early\n'
landed=$'p/last/packs/aa/a.canary late\n'
refused 'retry beyond deadline'
landed=
for listed in $'other/a id\n' $'p/../other/a id\n' $'p/./a id\n' $'p//a id\n' \
  $'p/a?x id\n' $'p/%2e%2e/a id\n' $'p/a id&x\n'; do
  refused 'refusing cleanup'
done

# A probe is one only under the root of a case that has no inventory yet.
mkdir "$work/case" "$work/old"
echo p/case/ns >"$work/case/root"
echo p/old/ns >"$work/old/root"
touch "$work/old/added"
hex=0123456789abcdef0123456789abcdef
fixture_probe "p/case/ns/.tmp/probe-$hex" || fail "probe refused"
for key in "p/case/ns/.tmp/probe-${hex}0" p/case/ns/.tmp/probe-x \
  "p/case/ns/packs/probe-$hex" "p/other/ns/.tmp/probe-$hex" "p/old/ns/.tmp/probe-$hex"; do
  if fixture_probe "$key"; then fail "not a probe: $key"; fi
done

# The cleanup deletes only after the wait.
cleanup_order() (
  with_md5() { :; }
  no_uploads() { :; }
  must() { :; }
  wait_for_fixture_locks() { echo waited >>"$work/order"; }
  versions() { grep -qs DELETE "$work/order" || printf 'p/a id time true\n'; }
  admin() { echo "$2 $3" >>"$work/order"; printf 204; }
  empty_bucket
)
cleanup_order
printf '%s\n' waited 'DELETE http://unused/fixture/p/a?versionId=id' | diff - "$work/order"

# The exit status of the first failure stays.
status_of() (
  empty_bucket() { exit "$empty_status"; }
  cleanup() { exit "$clean_status"; }
  empty_status="$2" clean_status="$3"
  (trap finish_fixture EXIT; exit "$1")
)
for case in '0 0 0 0' '42 9 7 42' '0 9 7 9' '0 0 7 7'; do
  read -r run emptied cleaned want <<<"$case"
  got=0
  status_of "$run" "$emptied" "$cleaned" || got=$?
  [[ "$got" == "$want" ]] || fail "exit $got for $case"
done

listed=$'p/last/packs/aa/a.canary late\n'
late=
clock=$start
if (wait_for_fixture_locks) 2>"$work/error"; then
  fail "missing canary date accepted"
fi
grep -qF 'no retain-until date for p/last/packs/aa/a.canary' "$work/error"
echo "Prune fixture cleanup waits passed"
