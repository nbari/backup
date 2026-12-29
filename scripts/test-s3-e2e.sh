#!/usr/bin/env bash
# A backup at an S3-compatible service, end to end through the binary: `new`
# with a disk and a bucket, `run`, `verify --deep`, `restore`, then, with the
# configuration directory gone, `recover` from the bucket alone (confirmed
# with `yes`), `restore` again, a `run` that publishes there again, and a
# `recover` with `--at-least` the generation that run printed and with
# `--exactly` the catalog code both run and verify printed. Neither asks
# for confirmation. Then a second backup, kept on a disk alone for two runs, is given
# a destination in the bucket under a prefix of its own: the next run fills
# it from the disk, `verify --deep` finds it whole, and `prune` keeps only
# the latest version. With the disk and the configuration gone it is
# recovered from the bucket alone and restored.
#
# It needs a service and a bucket of its own (RustFS in development, never a
# bucket that holds anything else), never versioned, without Object Lock,
# and a key with prune access:
#
#   BACKUP_TEST_S3_ENDPOINT=http://127.0.0.1:19000 BACKUP_TEST_S3_KEY=… \
#   BACKUP_TEST_S3_SECRET=… BACKUP_TEST_S3_BUCKET=backup-test \
#   bash scripts/test-s3-e2e.sh
#
# Without those variables it says so and succeeds. The mnemonic is typed into
# `restore` and `recover` through a terminal that `script` (util-linux 2.35 or
# later) makes, without echo, and so is the `yes` that confirms a recovery,
# once the question is on that terminal (what is typed before it is let go).
# What it stores stays in the bucket, under a prefix of its own.
set -euo pipefail

for name in ENDPOINT KEY SECRET BUCKET; do
  var="BACKUP_TEST_S3_$name"
  if [[ -z "${!var:-}" ]]; then
    echo "test-s3-e2e: $var is not set, skipped"
    exit 0
  fi
done

repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
source "$repo/scripts/s3-checks.bash"
cargo build --locked -q --manifest-path "$repo/Cargo.toml"
# Where cargo puts what it builds (`CARGO_TARGET_DIR`, a configuration), never
# a binary another build left in the repository.
target_dir="$(cargo metadata --locked --no-deps --format-version 1 \
  --manifest-path "$repo/Cargo.toml" |
  sed -n 's/.*"target_directory":"\([^"]*\)".*/\1/p')"
bin="$target_dir/debug/backup"
[[ -x "$bin" ]] || { echo "test-s3-e2e: no binary at $bin" >&2; exit 1; }

# The configuration directories made below must be the user's alone: a
# writing command refuses one that group or other users can write.
umask 077
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

export S3M_HOME="$work/s3m"
mkdir -p "$S3M_HOME"
cat >"$S3M_HOME/config.yml" <<EOF
hosts:
  e2e:
    endpoint: $BACKUP_TEST_S3_ENDPOINT
    region: us-east-1
    access_key: $BACKUP_TEST_S3_KEY
    secret_key: $BACKUP_TEST_S3_SECRET
EOF
chmod 600 "$S3M_HOME/config.yml"

prefix="e2e-$(date +%s)-$RANDOM"
target="s3://e2e/$BACKUP_TEST_S3_BUCKET/$prefix"
src="$work/src"
mkdir -p "$src/dir" "$work/disk"
printf 'the first file\n' >"$src/a.txt"
printf 'a name with a space\n' >"$src/dir/b c.txt"
# Incompressible chunks: several of them in one pack, which is still sent in
# one PUT (an upload part is 128 MiB).
head -c $((20 * 1024 * 1024)) /dev/urandom >"$src/dir/large.bin"

fail() {
  echo "test-s3-e2e: $*" >&2
  exit 1
}

# The command line `$@`, with the mnemonic typed on its terminal, which does
# not echo it.
typed() {
  local line
  printf -v line '%q ' "$@"
  printf '%s\n' "$phrase" | script -q -E never -ec "$line" /dev/null
}

# The same, with `yes` typed once the question is on the terminal (a recovery
# lets go of what was typed before it), waited for at most a minute: the
# answer that confirms a recovery. What the terminal showed is printed.
confirmed() {
  local line answer="$work/answer" screen="$work/typescript" pid status=0 tries=0
  printf -v line '%q ' "$@"
  rm -f "$answer" "$screen"
  mkfifo "$answer"
  script -q -f -E never -ec "$line" "$screen" <"$answer" >/dev/null &
  pid=$!
  exec 3>"$answer"
  printf '%s\n' "$phrase" >&3
  until grep -q "Type yes to continue" "$screen" 2>/dev/null; do
    tries=$((tries + 1))
    if ((tries > 600)) || ! kill -0 "$pid" 2>/dev/null; then
      exec 3>&-
      kill "$pid" 2>/dev/null || true
      wait "$pid" || true
      fail "recover did not ask: $(shown "$screen")"
    fi
    sleep 0.1
  done
  printf 'yes\n' >&3
  exec 3>&-
  wait "$pid" || status=$?
  cat "$screen"
  return "$status"
}

# The catalog generation a run or a check printed for the bucket.
generation_of() {
  sed -n "s|^  ${target}: .*catalog generation \([0-9][0-9]*\)$|\1|p" "$1"
}

# What a command printed, never with the mnemonic in it.
shown() {
  sed "s/$phrase/[the mnemonic]/g" "$1"
}

cfg="$work/cfg"
mkdir -p "$cfg"
phrase="$("$bin" -c "$cfg" new e2e -d "$src" -t "$work/disk" -t "$target" |
  sed -n 's/^\[ \(.*\) \]$/\1/p')"
[[ "$(wc -w <<<"$phrase")" -eq 12 ]] || fail "new printed no recovery phrase"

"$bin" -c "$cfg" run e2e >"$work/first-run.log"
grep -Eq "^Stored [1-9][0-9]* pack\(s\)\." "$work/first-run.log" ||
  fail "the first run said: $(shown "$work/first-run.log")"
[[ -n "$(find "$work/disk" -path '*/packs/*' -type f -print -quit)" ]] ||
  fail "the local destination has no packs"
[[ "$(generation_of "$work/first-run.log")" == 1 ]] ||
  fail "the first run printed no catalog generation: $(shown "$work/first-run.log")"
"$bin" -c "$cfg" verify e2e --deep >"$work/first-verify.log"
grep -Eq "^Checked [1-9][0-9]* recorded pack copy" "$work/first-verify.log" ||
  fail "the first verify said: $(shown "$work/first-verify.log")"
grep -q "^  ${target}: generation 1 (version 1), as on record$" "$work/first-verify.log" ||
  fail "the first verify told no catalog head: $(shown "$work/first-verify.log")"

typed "$bin" -c "$cfg" -q restore e2e --into "$work/out" >/dev/null
diff -r "$src" "$work/out$src" || fail "the restored files differ"

# The host is lost: the bucket and the phrase are all there is.
rm -rf "$cfg" "$work/disk"
cfg="$work/recovered"
mkdir -p "$cfg"
confirmed "$bin" -c "$cfg" recover e2e --from "$target/" >"$work/recover.log"
grep -q "Recovered \"e2e\" from ${target}:" "$work/recover.log" ||
  fail "recover said: $(shown "$work/recover.log")"
grep -q "^  catalog generation 1, latest version 1, completed .* UTC" "$work/recover.log" ||
  fail "recover did not tell what it trusts: $(shown "$work/recover.log")"
grep -q "Type yes to continue" "$work/recover.log" ||
  fail "recover did not ask: $(shown "$work/recover.log")"

typed "$bin" -c "$cfg" -q restore e2e --into "$work/again" >/dev/null
diff -r "$src" "$work/again$src" || fail "the files restored after recover differ"

# The disk is gone: the run fails there, and publishes at the bucket again,
# which holds the new version alone; `verify --deep` finds nothing wrong there.
if "$bin" -c "$cfg" run e2e >"$work/run.log" 2>&1; then
  fail "a run with a destination gone succeeded"
fi
grep -q "^  ${target}: .*version 2 can be recovered from here alone" "$work/run.log" ||
  fail "the run said: $(cat "$work/run.log")"
reached="$(generation_of "$work/run.log")"
[[ "$reached" == 2 ]] || fail "the run printed no catalog generation: $(cat "$work/run.log")"
code_line="$(grep '^Catalog code ' "$work/run.log" | grep -F " ($target)" || true)"
if [[ ! "$code_line" =~ ^Catalog\ code\ (backup-catalog-${reached}-[0-9a-f]{40})\  ]]; then
  fail "the run printed no catalog code for generation $reached: $(shown "$work/run.log")"
fi
code="${BASH_REMATCH[1]}"
[[ "$code_line" == "Catalog code $code ($target)" ]] ||
  fail "the run printed an unexpected catalog code line: $(shown "$work/run.log")"
"$bin" -c "$cfg" verify e2e --deep >"$work/verify.log" 2>&1 || true
# The bucket is named only by its catalog head and the same code as in the run.
head_line="  ${target}: generation 2 (version 2), as on record"
grep -qFx "$head_line" "$work/verify.log" ||
  fail "verify told no catalog head of the bucket: $(cat "$work/verify.log")"
[[ "$(grep -Fxc "$code_line" "$work/verify.log")" == 1 ]] ||
  fail "verify did not print the run's catalog code once: $(shown "$work/verify.log")"
if grep -F "$target" "$work/verify.log" |
  grep -vFx -e "$head_line" -e "$code_line" >/dev/null ||
  grep -Eq '^(Gone or damaged pack copies|Missing chunk copies)' "$work/verify.log"; then
  fail "verify said: $(cat "$work/verify.log")"
fi
grep -q "across 2 destination(s)" "$work/verify.log" ||
  fail "verify said: $(cat "$work/verify.log")"

# Another host recovers with the generation the run printed: it is reached,
# so nothing is asked, and only the mnemonic is typed.
cfg="$work/at-least"
mkdir -p "$cfg"
typed "$bin" -c "$cfg" recover e2e --from "$target" --at-least "$reached" >"$work/at-least.log"
grep -q "Recovered \"e2e\" from ${target}: version 2 is its latest" "$work/at-least.log" ||
  fail "recover --at-least said: $(shown "$work/at-least.log")"
if grep -q "Type yes" "$work/at-least.log"; then
  fail "recover --at-least asked: $(shown "$work/at-least.log")"
fi

# The same bucket can be recovered by the code both commands agreed on.
cfg="$work/exactly"
mkdir -p "$cfg"
typed "$bin" -c "$cfg" recover e2e --from "$target" --exactly "$code" >"$work/exactly.log"
grep -q "Recovered \"e2e\" from ${target}: version 2 is its latest" "$work/exactly.log" ||
  fail "recover --exactly said: $(shown "$work/exactly.log")"
if grep -q "Type yes" "$work/exactly.log"; then
  fail "recover --exactly asked: $(shown "$work/exactly.log")"
fi

# A backup on a disk alone, for two runs; its third adds the bucket.
second="$work/second"
src="$second/src"
cfg="$second/cfg"
mkdir -p "$src/dir" "$cfg" "$second/disk"
printf 'the same in every run\n' >"$src/kept.txt"
printf 'in the first run only\n' >"$src/gone.txt"
printf 'first\n' >"$src/dir/changed.txt"
head -c $((3 * 1024 * 1024)) /dev/urandom >"$src/dir/random.bin"
phrase="$("$bin" -c "$cfg" new added -d "$src" -t "$second/disk" |
  sed -n 's/^\[ \(.*\) \]$/\1/p')"
[[ "$(wc -w <<<"$phrase")" -eq 12 ]] || fail "new printed no recovery phrase"
"$bin" -c "$cfg" -q run added
rm "$src/gone.txt"
printf 'second\n' >"$src/dir/changed.txt"
"$bin" -c "$cfg" -q run added

added="s3://e2e/$BACKUP_TEST_S3_BUCKET/e2e-added-$(date +%s)-$RANDOM"
"$bin" -c "$cfg" -q edit added -t "$added"
"$bin" -c "$cfg" run added >"$second/run.log"
grep -Eq "^  ${added}: [1-9][0-9]* pack\(s\) stored, version 3 can be recovered from here alone" \
  "$second/run.log" || fail "the run that adds the bucket said: $(shown "$second/run.log")"
"$bin" -c "$cfg" verify added --deep >"$second/verify.log"
grep -Eq "^Checked [1-9][0-9]* recorded pack copy" "$second/verify.log" ||
  fail "verify said: $(shown "$second/verify.log")"
grep -q "across 2 destination(s)" "$second/verify.log" ||
  fail "verify said: $(shown "$second/verify.log")"

status=0
timeout 60 "$bin" -c "$cfg" prune added --keep-last 1 >"$second/prune.log" 2>&1 || status=$?
check_prune added "$second/prune.log"
[[ "$status" == 0 ]] || fail "prune exited ${status}: $(shown "$second/prune.log")"
if ! grep -qFx "${added}: S3: versioning never set; MFA Delete absent; Object Lock off." "$second/prune.log" ||
  ! grep -qFx "Removed 2 version(s)." "$second/prune.log"; then
  fail "prune said: $(shown "$second/prune.log")"
fi

rm -rf "$cfg" "$second/disk"
cfg="$second/recovered"
mkdir -p "$cfg"
confirmed "$bin" -c "$cfg" recover added --from "$added" >"$second/recover.log"
grep -q "Recovered \"added\" from ${added}:" "$second/recover.log" ||
  fail "recover said: $(shown "$second/recover.log")"
typed "$bin" -c "$cfg" -q restore added --into "$second/out" >/dev/null
diff -r "$src" "$second/out$src" ||
  fail "the files of the backup that was given the bucket differ"

echo "test-s3-e2e: ok ($target)"
