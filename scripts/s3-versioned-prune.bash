# Independent backups in the disposable Object Lock bucket.
source "$repo/scripts/s3-prune-fixture.bash"

select_case() {
  dir="$work/$1"
  cfg="$dir/cfg"
  src="$dir/src"
  prune=("$bin" -c "$cfg" prune prot --yes --keep-last 1 --deep)
  # Keep all three versions while head 1 is held, but not after its date.
  if [[ "$1" == late ]]; then prune+=(--keep-within 3m); fi
  if [[ "$1" == single ]]; then
    cp "$work/prune-config.yml" "$S3M_HOME/config.yml"
  else
    config "$routine_key" "$routine_secret" >"$S3M_HOME/config.yml"
    prune+=(--s3-admin-config "$work/prune-config.yml")
  fi
  if [[ -f "$dir/root" ]]; then root="$(<"$dir/root")"; fi
  if [[ -f "$dir/term" ]]; then term_directory="$(<"$dir/term")"; fi
}

prepare_case() {
  local -a disk=()
  local n
  select_case "$1"
  mkdir -p "$src" "$cfg"
  if [[ "$1" == head ]]; then
    mkdir "$dir/disk"
    disk=(-t "$dir/disk")
  fi
  "$bin" -c "$cfg" new prot -d "$src" "${disk[@]}" -t "$target/$1" |
    sed -n 's/^\[ \(.*\) \]$/\1/p' >"$dir/phrase"
  [[ "$(<"$dir/phrase")" =~ ^[a-z]+(\ [a-z]+){23}$ ]] || fail "no 24-word phrase for $1"
  root="$(versions "$prefix/$1/" | awk '$1 ~ /\/destination$/ {sub("/destination$", "", $1); print $1}')"
  [[ "$root" == "$prefix/$1/"* ]] || fail "no marker for $1"
  echo "$root" >"$dir/root"

  # One file, wholly different each time. Identify each new pack by
  # inventory difference before applying any policy.
  : >"$dir/packs-0"
  for n in 1 2 3; do
    printf 'version %s\n' "$n" >"$src/file"
    "$bin" -c "$cfg" -q run prot --rehash
    versions "$root/packs/" | sort >"$dir/packs-$n"
    comm -13 "$dir/packs-$((n-1))" "$dir/packs-$n" >"$dir/new-$n"
    [[ "$(wc -l <"$dir/new-$n")" == 1 ]] || fail "$1 run ${n}: expected one new pack"
  done
  versions "$root/" | sort >"$dir/before"
  term_directory="$(first_head_directory <"$dir/before")" || fail "$1: missing or ambiguous first head"
  printf '%s\n' "$term_directory" >"$dir/term"
  printf '%s/%020d\n' "$term_directory" 1 "$term_directory" 2 "$term_directory" 3 >"$dir/heads"
  awk '/\/heads\// {print $1}' "$dir/before" | diff "$dir/heads" - ||
    fail "${1}: missing run heads"
  if [[ "$1" == head ]]; then
    # This routine key can run but cannot even read bucket versioning.
    unchanged_on_refusal
    grep -qF 'cannot confirm bucket versioning' "$work/prune.log" ||
      fail "unexpected refusal: $(cat "$work/prune.log")"
  fi
}

# Three single-pack runs need no repack baseline. Only the mark that
# expires versions adds a barrier, heads 4 and 5.
# Young catalog objects, the destination marker, probes and the third
# pack must keep their original IDs. Nothing may add a delete marker.
# A first head that stays keeps the one pack it names, here and on the
# disk. The second pack goes with the heads that named it.
inventory() {
  local state="$1" probes="$2" expected="$dir/expected"
  versions "$root/" | sort >"$dir/after"
  if grep -Eq ' marker |\.canary | null | false$' "$dir/after"; then
    fail "${dir}: marker, canary or unexpected version history"
  fi
  comm -13 "$dir/before" "$dir/after" >"$dir/added"
  awk -v prefix="$root/.tmp/probe-" -v want="$probes" '
    index($1, prefix) == 1 {
      suffix = substr($1, length(prefix) + 1)
      if (length(suffix) == 32 && suffix ~ /^[0-9a-f]+$/) { seen++; next }
    }
    { print }
    END { if (seen + 0 != want) exit 1 }
  ' "$dir/added" >"$dir/added-archival" || fail "$dir ($state): wrong number of temporary probes"
  if [[ "$state" == late ]]; then
    # No mark has expired a version yet and the head is held: all stays.
    comm -12 "$dir/before" "$dir/after" | diff "$dir/before" - ||
      fail "$dir ($state): unexpected head cleanup"
    [[ ! -s "$dir/added-archival" ]] || fail "$dir ($state): unexpected new objects"
    no_uploads
    return
  fi
  grep -vE '/(heads|packs)/' "$dir/before" >"$expected"
  case "$state" in
    head)
      grep -F "$term_directory/00000000000000000001 " "$dir/before" >>"$expected"
      cat "$dir/new-1" "$dir/new-3" >>"$expected" ;;
    hold|timed) cat "$dir/new-1" "$dir/new-3" >>"$expected" ;;
    settled) cat "$dir/new-3" >>"$expected" ;;
  esac
  sort -o "$expected" "$expected"
  comm -23 "$dir/before" "$expected" >"$dir/selected"
  comm -23 "$dir/before" "$dir/after" >"$dir/removed"
  diff "$dir/selected" "$dir/removed" || fail "${dir}: wrong versions removed"
  awk -v root="$root/" 'substr($1, length(root) + 1) !~ /^catalog-(pieces|manifests)\// {print $1}' \
    "$dir/added-archival" >"$dir/new-heads"
  printf '%s/%020d\n' "$term_directory" 4 "$term_directory" 5 | diff - "$dir/new-heads" ||
    fail "${dir}: unexpected new objects"
  no_uploads
}

check_restore() {
  inventory settled 1
  "$bin" -c "$cfg" -q verify prot --deep
  if [[ -d "$dir/disk" ]]; then mv "$dir/disk" "$dir/offline"; fi
  phrase="$(<"$dir/phrase")"
  mkdir "$dir/recovered"
  typed "$bin" -c "$dir/recovered" recover prot --from "$target/${dir##*/}" --at-least 5 \
    >"$dir/recovered.log" || fail "recover: $(shown "$dir/recovered.log")"
  typed "$bin" -c "$dir/recovered" -q restore prot --into "$dir/out" >/dev/null
  diff -r "$src" "$dir/out$src" || fail "${dir}: restored content differs"
  typed "$bin" -c "$cfg" restore prot --into "$dir/original" >"$dir/restore.log" 2>&1 ||
    fail "restore: $(shown "$dir/restore.log")"
  if grep -qE 'temporary director|existing scratch' "$dir/restore.log"; then
    fail "restore warned about scratch: $(shown "$dir/restore.log")"
  fi
  diff -r "$src" "$dir/original$src" || fail "${dir}: original catalog restore differs"
}

disk_packs() {
  find "$dir/disk" -type f -path '*/packs/*' -printf '%f\n' | sort >"$dir/on-disk"
  (cd "$dir" && cat "$@") | cut -d' ' -f1 | awk -F/ '{print $NF}' | sort | diff - "$dir/on-disk" ||
    fail "disk does not hold the expected packs"
}

# RustFS returns 200 <Retention/> rather than the accepted AWS unset
# answer. Hold takes precedence over a date. Release before the date in
# head and hold, after the same date in late.
date_candidates() {
  local key id rest until fixture_name
  for fixture_name in "${cases[@]}"; do
    select_case "$fixture_name"
    grep '/heads/' "$dir/before" >"$dir/candidates"
    cat "$dir/new-1" "$dir/new-2" >>"$dir/candidates"
    while read -r key id rest; do
      until="$short"
      if [[ "$fixture_name" =~ ^(head|late)$ && "$key" == "$term_directory/00000000000000000001" ]] ||
        [[ "$fixture_name" =~ ^(timed|hold)$ && "$key" == "$(cut -d' ' -f1 "$dir/new-1")" ]]; then
        until="$retry"
      fi
      printf '<Retention xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Mode>GOVERNANCE</Mode><RetainUntilDate>%s</RetainUntilDate></Retention>' \
        "$until" >"$work/date.xml"
      with_md5 "$work/date.xml" must -X PUT "$endpoint/$bucket/$key?retention&versionId=$id"
    done <"$dir/candidates"
  done
}

wait_until() {
  local expiry now seconds
  expiry="$(date -d "$1" +%s)" || fail "invalid retry date: $1"
  now="$(date +%s)"
  seconds=$((expiry + 1 - now))
  ((SECONDS < deadline && SECONDS + seconds < deadline)) || fail "retry beyond deadline: $(date -u -d "$1" +%FT%TZ)"
  if ((seconds > 0)); then sleep "$seconds"; fi
}

before_expiry() {
  local margin
  margin=$(($(date -d "$retry" +%s) - $(date +%s)))
  ((margin > prune_timeout)) ||
    fail "$dir ($1): runner too slow for the dated window (${margin}s left before $retry)"
  if ((margin < min_margin)); then min_margin=$margin; fi
  prune_case "$1"
}

prune_case() {
  local phase="$1" status=0 want=0 reason=""
  case "$phase" in
    held|recent) reason="  Pending (legal hold prevents deletion of $key)" ;;
    pending) reason="Retention pending (apply the policy in a later invocation after earlier work settles)" ;;
  esac
  if [[ -n "$reason" ]]; then want=1; fi
  timeout "$prune_timeout" "${prune[@]}" >"$dir/log" 2>&1 || status=$?
  check_prune prot "$dir/log"
  [[ "$status" == "$want" ]] || fail "$dir ($phase): prune exited ${status}: $(cat "$dir/log")"
  local errors='^Error:|^  Pending \(|Retention pending'
  if [[ -n "$reason" ]]; then
    grep -E "$errors" "$dir/log" >"$dir/errors" || fail "$dir ($phase): missing error: $(cat "$dir/log")"
    printf '%s\nError: Prune has work pending.\n' "$reason" |
      diff - "$dir/errors" || fail "$dir ($phase): unexpected failure: $(cat "$dir/log")"
  elif grep -Eq "$errors" "$dir/log"; then
    fail "$dir ($phase): unexpected prune error: $(cat "$dir/log")"
  fi
  case "$phase" in
    canary) grep -qF 'waiting for canary' "$dir/log" ;;
    recent) grep -qFx 'Removed 0 version(s).' "$dir/log" ;;
    mark|held) grep -qFx 'Removed 2 version(s).' "$dir/log" ;;
    pending)
      grep -qFx 'Removed 0 version(s).' "$dir/log" &&
        ! grep -qFx 'Checking and applying the retention policy' "$dir/log" ;;
    clean)
      grep -qF 'Nothing to reclaim' "$dir/log" &&
        grep -qFx 'Removed 0 version(s).' "$dir/log" &&
        ! grep -qF 'Retention policy not applied.' "$dir/log" ;;
    # A head that only waits for its date does not hold back the next rule.
    # After the release of a pack the date is read first: repeat for the rule.
    released) grep -qF 'Retention policy not applied.' "$dir/log" ;;
    apply|settle|dated)
      local removed=0
      if [[ "$phase" == apply ]]; then removed=2; fi
      grep -qFx 'Checking and applying the retention policy' "$dir/log" &&
        grep -qFx "Removed $removed version(s)." "$dir/log" &&
        ! grep -qF 'Retention policy not applied.' "$dir/log" ;;
  esac || fail "$dir ($phase): unexpected policy result: $(cat "$dir/log")"
}

exercise_prune() {
  local cases=(single head hold timed) name key id rest fixture latest="" until
  for name in "${cases[@]}"; do prepare_case "$name"; done
  # Start the clock before the late runs. These numbers move together:
  # every pass before the date starts more than prune_timeout (60 s) before
  # retry (210 s), so the held pass runs while the late versions are younger
  # than --keep-within (3m, 180 s > 210 - 60), and the repeat after the date
  # finds two of them older. The deadline of these passes is retry + 45 s.
  # Cleanup (wait_for_fixture_locks) waits until the later of retry and the
  # latest canary date, plus 1 s, for at most 225 s from its own start: retry
  # + 15 s when it starts at once, and a canary date is 60 s after its pass.
  local deadline=$((SECONDS + 255)) prune_timeout=60 short retry min_margin=999999
  retry="$(date -u -d '+210 seconds' +%FT%TZ)"
  echo "test-s3-protected: retry at $retry, passes end by $(date -u -d "$retry + 45 seconds" +%FT%TZ)"
  cases+=(late)
  prepare_case late
  short="$(date -u -d '+30 seconds' +%FT%TZ)"
  echo "$retry" >"$work/expiry"
  date_candidates
  # The default lets prune run its own short canary, rather than an
  # undated one with RustFS's unreadable unset response. It is stable
  # throughout prune. Start all waits before waiting for the latest.
  # Each case sends one new challenge here; all later passes reuse it.
  default_lock GOVERNANCE
  for name in "${cases[@]}"; do
    select_case "$name"
    before_expiry canary
    until="$(awk '/Earliest recheck at/ {print $NF}' "$dir/log")"
    [[ -n "$until" ]] || fail "no canary date"
    if [[ "$until" > "$latest" ]]; then latest="$until"; fi
  done
  wait_until "$latest"
  for name in timed head hold late; do
    select_case "$name"
    case "$name" in
      head|hold|late)
        if [[ "$name" != hold ]]; then
          read -r key id rest < <(grep -F "$term_directory/00000000000000000001 " "$dir/before")
        else
          read -r key id rest <"$dir/new-1"
        fi
        fixture="$dir/hold"
        echo "$endpoint/$bucket/$key?legal-hold&versionId=$id" >"$fixture"
        legal_hold ON
        if [[ "$name" == late ]]; then
          before_expiry recent
          inventory late 1
          continue
        fi
        before_expiry held
        inventory "$name" 1
        if [[ "$name" == head ]]; then
          grep -qF 'Pending heads at' "$dir/log" || fail "$(cat "$dir/log")"
          disk_packs new-1 new-3
        fi
        legal_hold OFF
        if [[ "$name" == head ]]; then before_expiry dated; else before_expiry released; fi ;;
      timed) before_expiry mark ;;
    esac
    grep -qFx "  Earliest recheck at $target/${name}: $retry" "$dir/log" || fail "$(cat "$dir/log")"
    inventory "$name" 1
    if [[ "$name" == head ]]; then disk_packs new-1 new-3; fi
  done
  echo "test-s3-protected: dated window: smallest margin ${min_margin}s before the date (needs more than ${prune_timeout}s)"
  wait_until "$retry"
  for name in "${cases[@]}"; do
    select_case "$name"
    case "$name" in
      single) prune_case mark ;;
      late)
        fixture="$dir/hold"
        legal_hold OFF
        prune_case apply ;;
      head)
        # The disk pack had no date of its own: first finish that cleanup.
        prune_case pending
        inventory settled 1
        disk_packs new-3
        prune_case clean ;;
      *) prune_case settle ;;
    esac
    if [[ "$name" == head ]]; then disk_packs new-3; fi
    check_restore
    echo "test-s3-protected: versioned prune ($name) ok"
  done
  versions "" | sort >"$work/all"
  sort "$work"/*/after | diff - "$work/all" || fail "unexpected history outside the case inventories"
}
