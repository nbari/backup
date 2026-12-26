# Sourced by test-s3-protected.sh. The bucket, users and files here belong
# only to this subshell. Never use the incident bucket for cleanup.
qualify_prune() {
  local bucket target
  bucket="$BACKUP_TEST_S3_PROTECTED_BUCKET-pr-$(head -c 8 /dev/urandom | od -An -tx1 | tr -d ' \n')"
  target="s3://protected/$bucket/$prefix"
  mkdir "$work/prune"
  cp "$work/admin.curl" "$work/prune/"
  local work="$work/prune"
  run_fixture
}

run_fixture() (
  export S3M_HOME="$work/s3m"
  mkdir "$S3M_HOME"
  trap cleanup EXIT
  must -X PUT -H "x-amz-bucket-object-lock-enabled: true" "$endpoint/$bucket"
  trap finish_fixture EXIT
  # Only this throwaway bucket: make even current barrier publications
  # eligible for collection after their inherited lock expires.
  cat >"$work/expire.xml" <<EOF
<LifecycleConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
  <Rule><ID>disposable</ID><Filter><Prefix>$prefix/</Prefix></Filter><Status>Enabled</Status>
    <Expiration><Days>2</Days></Expiration>
    <NoncurrentVersionExpiration><NoncurrentDays>1</NoncurrentDays></NoncurrentVersionExpiration>
    <AbortIncompleteMultipartUpload><DaysAfterInitiation>1</DaysAfterInitiation></AbortIncompleteMultipartUpload>
  </Rule>
</LifecycleConfiguration>
EOF
  with_md5 "$work/expire.xml" must -X PUT "$endpoint/$bucket?lifecycle"
  user "$routine_key" "$routine_secret" ""
  user "$prune_key" "$prune_secret" versioned
  config "$prune_key" "$prune_secret" >"$work/prune-config.yml"
  exercise_prune
)

finish_fixture() {
  local rc=$? result
  set +e
  (set -e; empty_bucket)
  result=$?
  set -e
  cleanup
  exit $((rc || result))
}

# Release any hold we set, even if an assertion failed. Remove the fixture
# default before cleanup: RustFS can apply it at DELETE to older objects
# with no explicit date. Never bypass an individual version's retention.
empty_bucket() {
  local key id modified latest status until fixture
  for fixture in "$work"/*/hold; do
    [[ -f "$fixture" ]] || continue
    legal_hold OFF
  done
  if [[ -f "$work/expiry" ]]; then
    # Even a failure just after setting the 210-second dates must allow expiry.
    local deadline=$((SECONDS + 225))
    wait_until "$(<"$work/expiry")"
  fi
  printf '<ObjectLockConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><ObjectLockEnabled>Enabled</ObjectLockEnabled></ObjectLockConfiguration>' >"$work/clear.xml"
  with_md5 "$work/clear.xml" must -X PUT "$endpoint/$bucket?object-lock"
  versions "" >"$work/remaining"
  : >"$work/locked"
  while read -r key id modified latest; do
    [[ "$key" == "$prefix/"* ]] || fail "refusing cleanup outside the fixture prefix"
    [[ "$id" != marker ]] || id="$modified"
    status="$(admin -X DELETE "$endpoint/$bucket/$key?versionId=$id")"
    if [[ "$status" == 403 ]]; then
      # Fresh barrier publications and temporary probes inherit the one-day default.
      grep -qFx "$key $id $modified $latest" "$work"/*/added ||
        fail "unexpected locked version: $key"
      must -I -D "$work/headers" "$endpoint/$bucket/$key?versionId=$id"
      grep -qi '^x-amz-object-lock-mode: *GOVERNANCE' "$work/headers" ||
        fail "cannot account for $key"
      until="$(tr -d '\r' <"$work/headers" | sed -n 's/^x-amz-object-lock-retain-until-date: *//Ip')"
      if [[ -z "$until" ]] || (($(date -d "$until" +%s) <= $(date +%s))); then
        fail "$key has no future lock date"
      fi
      printf '%s %s %s %s\n' "$key" "$id" "$modified" "$latest" >>"$work/locked"
    elif [[ "$status" != 204 ]]; then
      fail "cleanup of $key returned $status"
    fi
  done <"$work/remaining"
  versions "" | sort >"$work/left"
  sort "$work/locked" | diff - "$work/left" || fail "unexpected versions left in $bucket"
  no_uploads
  if [[ ! -s "$work/left" ]]; then
    must -X DELETE "$endpoint/$bucket"
  else
    echo "test-s3-protected: $bucket: $(wc -l <"$work/left") locked barrier objects or probes left to expire"
  fi
}

no_uploads() {
  uploads "$work/uploads"
  python3 -I - "$work/uploads" <<'PY'
import sys
import xml.etree.ElementTree as ET
if ET.parse(sys.argv[1]).findall("{*}Upload"):
    sys.exit("unfinished multipart upload")
PY
}

legal_hold() {
  local held_url
  held_url="$(<"$fixture")"
  printf '<LegalHold xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Status>%s</Status></LegalHold>' "$1" >"$work/hold.xml"
  with_md5 "$work/hold.xml" must -X PUT "$held_url"
  if [[ "$1" == OFF ]]; then rm "$fixture"; fi
}
