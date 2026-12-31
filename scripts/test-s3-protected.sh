#!/usr/bin/env bash
# First qualify versioned prune in a separate bucket (s3-versioned-prune.bash).
# Then a backup in a protected bucket, end to end through the binary, with a key
# that may not delete. With an administrator's key (used by this script
# alone, never given to the tool) it makes a bucket with Object Lock and a
# default COMPLIANCE retention of one day, the lifecycle rules of docs/protected-bucket.md,
# a routine key whose policy is that page's routine policy (no delete), and
# a key for prune with permission to inspect head history. With the routine key it
# runs `new`, `run`, a second `run`, `verify`, `verify --deep`, `verify
# --repair`, a `run` stopped while a pack is on its way and run again, and
# `verify --protection`. With the administrator's key it shows that every
# object outside `.tmp/` has exactly one version and no delete marker
# (nothing was written over or hidden), that the marker, each archival
# family and `.tmp/` probes inherit a COMPLIANCE retain-until date, and
# that the routine key is refused what it must not do.
#
# Then an attack and part of the page's way back ("After an attack"),
# with the backup host's own catalog: the administrator's key, standing in
# for a key that may write over, replaces a real pack and the newest head
# with other bytes of the same length; `verify --deep` fails and names both;
# the script finds the newest version of each written before the attack in
# the version listing and reinstates it with plain S3 requests (checking
# the pack's BLAKE3 against its name where `b3sum` is installed);
# `verify --deep` passes; the newest generation is recovered with the
# routine key (which can read) into an empty configuration directory, and a
# restore from it matches the source. It does not revoke a key, replace or
# reinstate the marker, or recover an older generation. Then a real repair write with the routine
# key: the administrator damages another pack, and `verify --repair --deep`
# stores what it held under new names. Last, `prune` refuses the reinstated
# head's ambiguous history before the canary, leaving all versions, delete
# markers, unfinished uploads and the catalog unchanged, with no canary
# object or upload.
#
# What this script cannot show, and the AWS S3 checklist of docs/development.md lists:
# - AWS S3 refuses an upload into a bucket with a default retention unless
#   it carries a checksum header. The tool reads the bucket's Object Lock
#   configuration when it adds the destination and when a command admits
#   it, and then sends the signed SHA-256 checksum with every create. RustFS
#   does not demand one and takes an upload without it, so the runs here
#   pass whether or not it was sent: they are no evidence that it was, or
#   that AWS accepts the request (the loopback tests, whose bucket refuses a
#   missing or wrong checksum, and the AWS qualification show that).
# - Create-only writes enforced by policy (`s3:if-none-match`): RustFS
#   rejects that condition key, so `verify --protection` sees overwrites
#   accepted here.
# - That the lifecycle rules expire what they should (granularity: days).
# - That COMPLIANCE is irreversible at a real provider, and that a provider
#   keeps its locks against its own administrators.
# - A stopped multipart upload of a pack: packs (32 MiB) are sent as a
#   single-part PUT at the default part threshold, so the stopped run here
#   stops single-part uploads.
#
# It is for disposable services only. It needs a service that has the RustFS
# admin API and an administrator's key there (RustFS in development). It
# makes two buckets under `$BACKUP_TEST_S3_PROTECTED_BUCKET`: `-pr-<hex>`
# keeps barrier publications under one-day GOVERNANCE, and `-<time>-<n>`
# keeps the incident versions under one-day COMPLIANCE. Both buckets stay.
# Failure to remove users or policies fails the test. Non-loopback services
# require BACKUP_TEST_S3_DISPOSABLE=1.
#
#   BACKUP_TEST_S3_ENDPOINT=http://127.0.0.1:19000 BACKUP_TEST_S3_ADMIN_KEY=… \
#   BACKUP_TEST_S3_ADMIN_SECRET=… BACKUP_TEST_S3_PROTECTED_BUCKET=backup-protected \
#   bash scripts/test-s3-protected.sh
#
# Without those variables it says so and succeeds. The mnemonic is typed into
# `recover` and `restore` through a terminal that `script` (util-linux 2.35
# or later) makes. Requests of the administrator go through `curl
# --aws-sigv4`; the version listings are read with python3. Secrets go to
# curl in private files, never on a command line, and no failure prints one.
set -euo pipefail

# The tool takes its keys from s3m's config.yml alone here.
unset AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY AWS_SESSION_TOKEN

for name in ENDPOINT ADMIN_KEY ADMIN_SECRET PROTECTED_BUCKET; do
  var="BACKUP_TEST_S3_$name"
  if [[ -z "${!var:-}" ]]; then
    echo "test-s3-protected: $var is not set, skipped"
    exit 0
  fi
done

repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
source "$repo/scripts/s3-checks.bash"
cargo build --locked -q --manifest-path "$repo/Cargo.toml"
target_dir="$(cargo metadata --locked --no-deps --format-version 1 \
  --manifest-path "$repo/Cargo.toml" |
  sed -n 's/.*"target_directory":"\([^"]*\)".*/\1/p')"
bin="$target_dir/debug/backup"
[[ -x "$bin" ]] || { echo "test-s3-protected: no binary at $bin" >&2; exit 1; }

umask 077
work="$(mktemp -d)"
endpoint="$BACKUP_TEST_S3_ENDPOINT"
bucket="$BACKUP_TEST_S3_PROTECTED_BUCKET-$(date +%s)-$RANDOM"
prefix="p$RANDOM"
routine_secret=""
prune_secret=""
made=()

# `$1` with every secret of this script taken out.
redact() {
  local text="$1" secret
  for secret in "$BACKUP_TEST_S3_ADMIN_SECRET" "$routine_secret" "$prune_secret"; do
    [[ -n "$secret" ]] && text="${text//"$secret"/[secret]}"
  done
  printf '%s' "$text"
}

fail() {
  echo "test-s3-protected: $(redact "$*")" >&2
  exit 1
}

# The administrator's keys, in a private file curl reads them from.
printf 'user = "%s:%s"\n' "$BACKUP_TEST_S3_ADMIN_KEY" "$BACKUP_TEST_S3_ADMIN_SECRET" \
  >"$work/admin.curl"

# A signed request with the keys in the curl config `$1`; the status is
# printed, the body is in "$work/body".
signed() {
  local keys="$1"
  shift
  curl -sS --connect-timeout 10 --max-time 60 -K "$keys" -o "$work/body" -w '%{http_code}' --aws-sigv4 "aws:amz:us-east-1:s3" \
    -H "x-amz-content-sha256: UNSIGNED-PAYLOAD" "$@"
}
admin() { signed "$work/admin.curl" "$@"; }
routine() { signed "$work/routine.curl" "$@"; }

# The administrator's request `$@`, which has to succeed.
must() {
  local status
  status="$(admin "$@")"
  [[ "$status" == 2* ]] || fail "the administrator's $* answered ${status}: $(cat "$work/body")"
}

# Try every removal even on failure.
cleanup() {
  local key status failed=0
  for key in ${made[@]+"${made[@]}"}; do
    status="$(admin -X DELETE "$endpoint/rustfs/admin/v3/remove-user?accessKey=$key")" || failed=1
    [[ "$status" == 2* ]] || failed=1
    status="$(admin -X DELETE "$endpoint/rustfs/admin/v3/remove-canned-policy?name=$key")" || failed=1
    [[ "$status" == 2* ]] || failed=1
  done
  rm -rf "$work"
  ((failed == 0)) || fail "could not remove all fixture users and policies"
}
trap cleanup EXIT

# A request with the body in the file `$1`, which AWS wants with its MD5.
with_md5() {
  local file="$1"
  shift
  "$@" -H "Content-MD5: $(openssl md5 -binary "$file" | base64)" --data-binary "@$file"
}

secret() { head -c 18 /dev/urandom | od -An -tx1 | tr -d ' \n'; }

# The bucket, with Object Lock and a default retention.
for _ in $(seq 60); do
  code="$(curl -s -o /dev/null -w '%{http_code}' "$endpoint/" || true)"
  [[ "$code" != 000 ]] && break
  sleep 1
done

# Only the versioned prune fixture needs version deletes and the short
# canary exception. The incident drill stops at the history check.
policy() {
  local bucket_extra="$1" objects="" canary=""
  if [[ "$bucket_extra" == versioned ]]; then
    bucket_extra=', "s3:GetBucketVersioning", "s3:ListBucketVersions"'
    objects=', "s3:GetObjectVersion", "s3:DeleteObjectVersion", "s3:GetObjectRetention", "s3:GetObjectLegalHold"'
    canary="{ \"Effect\": \"Allow\", \"Action\": [\"s3:PutObjectRetention\"],
      \"Resource\": \"arn:aws:s3:::${bucket}/$prefix/*/packs/*/*.canary\" },"
  fi
  cat <<EOF
{
  "Version": "2012-10-17",
  "Statement": [
    { "Sid": "Objects", "Effect": "Allow",
      "Action": ["s3:GetObject", "s3:PutObject", "s3:AbortMultipartUpload"$objects],
      "Resource": "arn:aws:s3:::${bucket}/$prefix/*" },
    $canary
    { "Sid": "Listing", "Effect": "Allow",
      "Action": ["s3:ListBucket", "s3:ListBucketMultipartUploads",
                 "s3:GetBucketObjectLockConfiguration"$bucket_extra],
      "Resource": "arn:aws:s3:::${bucket}" }
  ]
}
EOF
}
user() {
  local key="$1" secret="$2" extra="$3"
  made+=("$key")
  policy "$extra" >"$work/policy-$key.json"
  must -X PUT --data-binary "@$work/policy-$key.json" \
    "$endpoint/rustfs/admin/v3/add-canned-policy?name=$key"
  printf '{"secretKey":"%s","status":"enabled"}' "$secret" >"$work/user-$key.json"
  must -X PUT -H "Content-Type: application/json" --data-binary "@$work/user-$key.json" \
    "$endpoint/rustfs/admin/v3/add-user?accessKey=$key"
  rm -f "$work/user-$key.json"
  must -X PUT \
    "$endpoint/rustfs/admin/v3/set-user-or-group-policy?policyName=$key&userOrGroup=$key&isGroup=false"
}
routine_key="routine$RANDOM$RANDOM"
routine_secret="$(secret)"
prune_key="prune$RANDOM$RANDOM"
prune_secret="$(secret)"

export S3M_HOME="$work/s3m"
mkdir -p "$S3M_HOME"
config() {
  cat <<EOF
hosts:
  protected:
    endpoint: $endpoint
    region: us-east-1
    access_key: $1
    secret_key: $2
EOF
}
config "$routine_key" "$routine_secret" >"$S3M_HOME/config.yml"
config "$prune_key" "$prune_secret" >"$work/prune-config.yml"

target="s3://protected/$bucket/$prefix"
src="$work/src"
cfg="$work/cfg"
mkdir -p "$src/dir" "$cfg"
printf 'the first file\n' >"$src/a.txt"
head -c $((3 * 1024 * 1024)) /dev/urandom >"$src/dir/random.bin"

typed() {
  local line
  printf -v line '%q ' "$@"
  printf '%s\n' "$phrase" | script -q -E never -ec "$line" /dev/null
}
generation_of() {
  sed -n "s|^  ${target}: .*catalog generation \([0-9][0-9]*\)$|\1|p" "$1"
}

# One `key version modified latest` a line (delete markers as `key marker
# id modified latest`). Default to the backup prefix; pass "" for the whole
# bucket. Fail on a listing cut short.
versions() {
  must "$endpoint/$bucket?versions&prefix=${1-$prefix/}&max-keys=1000"
  python3 -I - "$work/body" <<'PY'
import sys
import xml.etree.ElementTree as ET

root = ET.parse(sys.argv[1]).getroot()
ns = root.tag[: root.tag.index("}") + 1] if root.tag.startswith("{") else ""
if root.findtext(ns + "IsTruncated") != "false":
    sys.exit("the version listing is cut short")
for version in root.findall(ns + "Version"):
    print(
        version.findtext(ns + "Key"),
        version.findtext(ns + "VersionId"),
        version.findtext(ns + "LastModified"),
        version.findtext(ns + "IsLatest"),
    )
for marker in root.findall(ns + "DeleteMarker"):
    print(
        marker.findtext(ns + "Key"), "marker", marker.findtext(ns + "VersionId"),
        marker.findtext(ns + "LastModified"), marker.findtext(ns + "IsLatest"),
    )
PY
}

# The objects written over on purpose below, one `key versions` a line.
: >"$work/rewritten"

# Every object outside `.tmp/` has one version (those written over on
# purpose: as many as "$work/rewritten" says) and no delete marker.
one_version_each() {
  local listed="$work/versions-${1// /-}" key count expected
  versions | grep -v '/\.tmp/' | sort >"$listed"
  [[ -s "$listed" ]] || fail "${1}: no object of the backup is in the bucket"
  if grep -q ' marker ' "$listed"; then
    fail "${1}: a delete marker outside .tmp/: $(grep ' marker ' "$listed")"
  fi
  while read -r count key; do
    expected="$(awk -v key="$key" '$1 == key { print $2 }' "$work/rewritten")"
    [[ "$count" == "${expected:-1}" ]] ||
      fail "${1}: $key has $count version(s), not ${expected:-1}"
  done < <(cut -d' ' -f1 "$listed" | uniq -c)
}

# The object `$1` carries a COMPLIANCE lock with a retain-until date to come,
# as the administrator reads it.
retained() {
  local key="$1" status until
  status="$(admin -I -D "$work/headers" "$endpoint/$bucket/$key")"
  [[ "$status" == 200 ]] || fail "HEAD of $key answered $status"
  grep -qi '^x-amz-object-lock-mode: *COMPLIANCE' "$work/headers" ||
    fail "$key carries no COMPLIANCE lock: $(cat "$work/headers")"
  until="$(tr -d '\r' <"$work/headers" | sed -n 's/^x-amz-object-lock-retain-until-date: *//Ip')"
  [[ -n "$until" ]] || fail "$key carries no retain-until date: $(cat "$work/headers")"
  (($(date -d "$until" +%s) > $(date +%s))) || fail "$key is retained until $until, gone by"
}

# Keep the entire bucket listing, including upload IDs for repeated keys.
uploads() {
  must "$endpoint/$bucket?uploads"
  python3 -I - "$work/body" <<'PY'
import sys
import xml.etree.ElementTree as ET

root = ET.parse(sys.argv[1]).getroot()
ns = root.tag[: root.tag.index("}") + 1] if root.tag.startswith("{") else ""
if root.findtext(ns + "IsTruncated") != "false":
    sys.exit("incomplete upload listing")
for upload in root.findall(ns + "Upload"):
    if upload.findtext(ns + "Key").endswith(".canary"):
        sys.exit("unexpected canary upload")
PY
  cp "$work/body" "$1"
}

catalog_digest() {
  sha256sum "$cfg/prot.db"
  if [[ -s "$cfg/prot.db-wal" ]]; then
    sha256sum "$cfg/prot.db-wal"
  fi
}

unchanged_on_refusal() {
  local status=0 catalog_before
  versions "" | sort >"$work/before-prune"
  uploads "$work/uploads-before"
  catalog_before="$(catalog_digest)"
  timeout 60 "$bin" -c "$cfg" prune prot --yes --keep-last 1 --deep "$@" >"$work/prune.log" 2>&1 || status=$?
  check_prune prot "$work/prune.log"
  [[ "$status" == 1 ]] || fail "prune exited ${status}: $(cat "$work/prune.log")"
  versions "" | sort >"$work/after-prune"
  if grep -qF '.canary ' "$work/after-prune"; then
    fail "prune left a canary in the bucket"
  fi
  uploads "$work/uploads-after"
  cmp "$work/uploads-before" "$work/uploads-after" || fail "prune changed unfinished uploads"
  diff "$work/before-prune" "$work/after-prune" || fail "prune changed the bucket"
  [[ "$(catalog_digest)" == "$catalog_before" ]] || fail "prune changed the catalog"
}

default_lock() {
  cat >"$work/lock.xml" <<EOF
<ObjectLockConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><ObjectLockEnabled>Enabled</ObjectLockEnabled><Rule><DefaultRetention><Mode>$1</Mode><Days>1</Days></DefaultRetention></Rule></ObjectLockConfiguration>
EOF
  with_md5 "$work/lock.xml" must -X PUT "$endpoint/$bucket?object-lock"
}

source "$repo/scripts/s3-versioned-prune.bash"
qualify_prune

must -X PUT -H "x-amz-bucket-object-lock-enabled: true" "$endpoint/$bucket"
default_lock COMPLIANCE
user "$routine_key" "$routine_secret" ""
user "$prune_key" "$prune_secret" ', "s3:GetBucketVersioning", "s3:ListBucketVersions"'
printf 'user = "%s:%s"\n' "$routine_key" "$routine_secret" >"$work/routine.curl"

phrase="$("$bin" -c "$cfg" new prot -d "$src" -t "$target" |
  sed -n 's/^\[ \(.*\) \]$/\1/p')"
[[ "$phrase" =~ ^[a-z]+(\ [a-z]+){23}$ ]] || fail "new did not print one 24-word phrase"
namespace="$(versions | sed -n "s|^$prefix/\([^/]*\)/destination .*|\1|p" | head -n 1)"
[[ -n "$namespace" ]] || fail "new left no destination marker in the bucket"
root="$prefix/$namespace"

# The lifecycle rules of docs/protected-bucket.md, on this backup's namespace.
cat >"$work/lifecycle.xml" <<EOF
<LifecycleConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
  <Rule>
    <ID>backup-probes</ID>
    <Filter><Prefix>$root/.tmp/</Prefix></Filter>
    <Status>Enabled</Status>
    <Expiration><Days>1</Days></Expiration>
    <NoncurrentVersionExpiration><NoncurrentDays>1</NoncurrentDays></NoncurrentVersionExpiration>
    <AbortIncompleteMultipartUpload><DaysAfterInitiation>1</DaysAfterInitiation></AbortIncompleteMultipartUpload>
  </Rule>
  <Rule>
    <ID>backup-old-versions</ID>
    <Filter><Prefix>$prefix/</Prefix></Filter>
    <Status>Enabled</Status>
    <Expiration><ExpiredObjectDeleteMarker>true</ExpiredObjectDeleteMarker></Expiration>
    <NoncurrentVersionExpiration><NoncurrentDays>2</NoncurrentDays></NoncurrentVersionExpiration>
    <AbortIncompleteMultipartUpload><DaysAfterInitiation>7</DaysAfterInitiation></AbortIncompleteMultipartUpload>
  </Rule>
</LifecycleConfiguration>
EOF
with_md5 "$work/lifecycle.xml" must -X PUT "$endpoint/$bucket?lifecycle"

"$bin" -c "$cfg" run prot >"$work/run-1.log"
grep -Eq "^Stored [1-9][0-9]* pack\(s\)\." "$work/run-1.log" ||
  fail "the first run said: $(shown "$work/run-1.log")"
# The first content of a.txt stays in the source under another name, so
# that every chunk on record can be sealed again from the source: the repair
# below damages whichever pack comes first by name, and that can be the
# pack of the first run.
cp "$src/a.txt" "$src/first.txt"
printf 'changed\n' >"$src/a.txt"
"$bin" -c "$cfg" run prot >"$work/run-2.log"
[[ "$(generation_of "$work/run-2.log")" == 2 ]] ||
  fail "the second run said: $(shown "$work/run-2.log")"
"$bin" -c "$cfg" verify prot >"$work/verify.log" ||
  fail "verify said: $(cat "$work/verify.log")"
"$bin" -c "$cfg" verify prot --deep >"$work/verify-deep.log" ||
  fail "verify --deep said: $(cat "$work/verify-deep.log")"
"$bin" -c "$cfg" verify prot --repair >"$work/repair.log" 2>&1 ||
  fail "verify --repair said: $(cat "$work/repair.log")"
one_version_each "after two runs and a repair"

# The default applies to every archival family and to a completed probe,
# even though the routine key cannot request explicit retention.
for family in destination packs/ heads/ catalog-manifests/ catalog-pieces/ .tmp/; do
  key="$(versions "$root/$family" | awk '$2 != "marker" && !found++ { print $1 }')"
  [[ -n "$key" ]] || fail "no object under $root/$family"
  retained "$key"
done

# A run stopped while a new pack is on its way, then run again: what the
# stopped one sent is taken as it is, nothing is sent over it. A run that
# ends by itself before it can be stopped stopped nothing: it is tried again
# with more data, three times at most.
packs() { versions "$root/packs/" | wc -l; }
stopped=""
for attempt in 1 2 3; do
  before="$(packs)"
  head -c $((attempt * 80 * 1024 * 1024)) /dev/urandom >"$src/dir/large-$attempt.bin"
  "$bin" -c "$cfg" -q run prot >/dev/null 2>&1 &
  run_pid=$!
  tries=0
  while kill -0 "$run_pid" 2>/dev/null && (("$(packs)" <= before)); do
    tries=$((tries + 1))
    ((tries <= 1200)) || { kill -KILL "$run_pid"; fail "no pack reached the bucket"; }
    sleep 0.1
  done
  kill -KILL "$run_pid" 2>/dev/null || true
  status=0
  wait "$run_pid" 2>/dev/null || status=$?
  if ((status == 137)); then
    stopped="$attempt"
    break
  fi
  echo "test-s3-protected: run $attempt ended by itself (status $status) before it was stopped" >&2
done
[[ -n "$stopped" ]] || fail "three runs ended by themselves before they could be stopped"
"$bin" -c "$cfg" run prot >"$work/run-3.log" ||
  fail "the run after the stopped one said: $(shown "$work/run-3.log")"
"$bin" -c "$cfg" verify prot --deep >"$work/verify-3.log" ||
  fail "verify --deep after the stopped run said: $(cat "$work/verify-3.log")"
one_version_each "after a stopped run and the next"

# What the routine key was allowed to do, as the tool reports it. RustFS
# cannot refuse an unconditional PUT by policy, so the overwrite probe is
# accepted here.
"$bin" -c "$cfg" verify prot --protection >"$work/protection.log" ||
  fail "verify --protection said: $(cat "$work/protection.log")"
for expected in \
  "    marker: read whole, of this backup and the destination on record" \
  "    Object Lock: on, default retention COMPLIANCE, 1 day; the retention of each version is not read by this command" \
  "    versioning: on (Object Lock needs it)" \
  "      a delete at one new name under packs/ was refused" \
  "      a delete at one new name under catalog-pieces/ was refused" \
  "      a delete at one new name under catalog-manifests/ was refused" \
  "      a delete at one new name under heads/ was refused" \
  "    overwrite: a PUT without the create-only condition at one new name under .tmp/ was ACCEPTED" \
  "    summary: the four deletes at new names were refused. The objects that are there, and the marker, were not tried. A PUT without the create-only condition at a new name under .tmp/ was accepted. Whether this key can write over an object that is there was not tried." \
  "These checks show what this key was allowed to do just now, at the names it was tried at. They cannot show who else can change the bucket's settings, or that the provider keeps its promises. A policy that names objects one by one, or another prefix, can answer these samples differently from the real objects."; do
  grep -qFx "$expected" "$work/protection.log" ||
    fail "verify --protection did not say '$expected': $(cat "$work/protection.log")"
done
if grep -qiE 'append-only|not protected|replace current objects|is not locked|kept as locked|earlier version' "$work/protection.log"; then
  fail "verify --protection claimed more than it saw: $(cat "$work/protection.log")"
fi
one_version_each "after verify --protection"

# What the routine key is refused: deleting an object or a version, and
# changing the retention, the lifecycle or the versioning; listing versions
# is not granted either.
term_directory="$(versions "$root/heads/" | first_head_directory)" || fail "missing or ambiguous first head"
head_key="$term_directory/00000000000000000001"
head_version="$(versions "$head_key" | awk -v key="$head_key" '$1 == key { print $2 }')"
[[ -n "$head_version" ]] || fail "no version of $head_key"
cat >"$work/retention.xml" <<EOF
<Retention xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Mode>GOVERNANCE</Mode><RetainUntilDate>$(date -u -d '+1 minute' +%Y-%m-%dT%H:%M:%SZ)</RetainUntilDate></Retention>
EOF
cat >"$work/suspend.xml" <<EOF
<VersioningConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Status>Suspended</Status></VersioningConfiguration>
EOF
refused() {
  local status
  status="$(routine "$@")"
  [[ "$status" == 403 ]] || fail "the routine key was not refused $* ($status): $(cat "$work/body")"
}
refused -X DELETE "$endpoint/$bucket/$head_key"
refused -X DELETE "$endpoint/$bucket/$head_key?versionId=$head_version"
with_md5 "$work/retention.xml" refused -X PUT "$endpoint/$bucket/$head_key?retention"
with_md5 "$work/lifecycle.xml" refused -X PUT "$endpoint/$bucket?lifecycle"
with_md5 "$work/suspend.xml" refused -X PUT "$endpoint/$bucket?versioning"
refused "$endpoint/$bucket?versions&prefix=$prefix/"
one_version_each "after the refusals"

# An attack: a key that may write over (the administrator's here) replaces
# a real pack and the newest head with other bytes of the same length.
attacked_pack="$(versions "$root/packs/" | cut -d' ' -f1 | sort | tail -n 1)"
newest_head="$(versions "$root/heads/" | cut -d' ' -f1 | awk -F/ '{ print $NF, $0 }' |
  sort -n | tail -n 1 | cut -d' ' -f2)"
[[ -n "$attacked_pack" && -n "$newest_head" ]] || fail "no pack or head to replace"
sleep 1
attacked_at="$(date -u +%s)"
sleep 1
replace() {
  local key="$1" len
  must "$endpoint/$bucket/$key"
  len="$(wc -c <"$work/body")"
  head -c "$len" /dev/urandom >"$work/other"
  with_md5 "$work/other" must -X PUT "$endpoint/$bucket/$key"
}
replace "$attacked_pack"
replace "$newest_head"
if "$bin" -c "$cfg" verify prot --deep >"$work/attacked.log" 2>&1; then
  fail "verify --deep passed after the attack: $(cat "$work/attacked.log")"
fi
grep -qF "  ${target}: $attacked_pack (damaged)" "$work/attacked.log" ||
  fail "verify --deep did not name the replaced pack: $(cat "$work/attacked.log")"
grep -qF "REPLACED: head $((10#${newest_head##*/})) there is not the one on record" "$work/attacked.log" ||
  fail "verify --deep did not name the replaced head: $(cat "$work/attacked.log")"

# The way back, as the page says: each replaced object is reinstated from
# the newest version written before the attack. A pack is named by the
# BLAKE3 of its bytes, so that version is checked against its name where
# b3sum is installed; a head is not, and this one is the newest, which
# `verify` compares.
reinstate() {
  local key="$1" version
  version="$(versions "$key" | python3 -I -c '
import sys
from datetime import datetime
key, attacked = sys.argv[1], int(sys.argv[2])
best = None
for line in sys.stdin:
    fields = line.split()
    if len(fields) != 4 or fields[0] != key:
        continue
    when = datetime.fromisoformat(fields[2].replace("Z", "+00:00")).timestamp()
    if when < attacked and (best is None or when > best[0]):
        best = (when, fields[1])
print(best[1] if best else "")
' "$key" "$attacked_at")"
  [[ -n "$version" ]] || fail "no version of $key written before the attack"
  must "$endpoint/$bucket/$key?versionId=$version"
  cp "$work/body" "$work/reinstated"
  if [[ "$key" == */packs/* ]] && command -v b3sum >/dev/null; then
    [[ "$(b3sum --no-names "$work/reinstated")" == "${key##*/}" ]] ||
      fail "the version of $key before the attack is not the bytes its name is the BLAKE3 of"
  fi
  with_md5 "$work/reinstated" must -X PUT "$endpoint/$bucket/$key"
  printf '%s 3\n' "$key" >>"$work/rewritten"
}
reinstate "$attacked_pack"
reinstate "$newest_head"
"$bin" -c "$cfg" verify prot --deep >"$work/reinstated.log" 2>&1 ||
  fail "verify --deep after the reinstatement said: $(cat "$work/reinstated.log")"
one_version_each "after the reinstatement"

# Before runs resume: another host recovers from the bucket with the
# routine key and the generation the last run printed, into an empty
# configuration directory, and restores.
reached="$(generation_of "$work/run-3.log")"
[[ -n "$reached" ]] || fail "the last run printed no catalog generation: $(shown "$work/run-3.log")"
recovered="$work/recovered"
mkdir -p "$recovered"
typed "$bin" -c "$recovered" recover prot --from "$target" --at-least "$reached" \
  >"$work/recover.log" ||
  fail "recover said: $(shown "$work/recover.log")"
grep -q "Recovered \"prot\" from ${target}:" "$work/recover.log" ||
  fail "recover said: $(shown "$work/recover.log")"
typed "$bin" -c "$recovered" -q restore prot --into "$work/out" >/dev/null
diff -r "$src" "$work/out$src" || fail "the restored files differ"

# A repair that writes, with the routine key: another pack is damaged, and
# `verify --repair --deep` stores what it held under new names, leaving the
# damaged object where it is.
damaged_pack="$(versions "$root/packs/" | cut -d' ' -f1 | sort | head -n 1)"
[[ "$damaged_pack" != "$attacked_pack" ]] || fail "only one pack in the bucket"
replace "$damaged_pack"
printf '%s 2\n' "$damaged_pack" >>"$work/rewritten"
packs_before="$(packs)"
"$bin" -c "$cfg" verify prot --repair --deep >"$work/repair-write.log" 2>&1 ||
  fail "verify --repair --deep said: $(cat "$work/repair-write.log")"
grep -qF "  ${target}: $damaged_pack (damaged)" "$work/repair-write.log" ||
  fail "the repair did not name the damaged pack: $(cat "$work/repair-write.log")"
(($(packs) > packs_before)) ||
  fail "the repair stored no new pack: $(cat "$work/repair-write.log")"
"$bin" -c "$cfg" verify prot --deep >"$work/repaired.log" 2>&1 ||
  fail "verify --deep after the repair said: $(cat "$work/repaired.log")"
one_version_each "after a repair that wrote"

# The reinstated head has extra versions. Refuse that history before
# proving deletion, even though the bucket's versioning mode is supported.
unchanged_on_refusal --s3-admin-config "$work/prune-config.yml"
if ! grep -qF "Cannot confirm head history at $target" "$work/prune.log" ||
  ! grep -qF "delete marker or extra version at $newest_head" "$work/prune.log"; then
  fail "prune said: $(cat "$work/prune.log")"
fi
echo "test-s3-protected: ok ($target)"
