if [[ "${BACKUP_TEST_S3_DISPOSABLE:-}" != 1 &&
      ! "$BACKUP_TEST_S3_ENDPOINT" =~ ^https?://(127\.0\.0\.1|localhost|\[::1\])(:[0-9]+)?/?$ ]]; then
  echo "Refusing non-loopback S3 endpoint. Set BACKUP_TEST_S3_DISPOSABLE=1 only for a disposable service." >&2
  exit 1
fi

# Do not put the recovery words in an external formatter's argv.
shown() {
  local text
  text="$(<"$1")"
  printf '%s\n' "${text//"$phrase"/[the mnemonic]}"
}

# These fixtures use one uninterrupted writer in its first term. Derive
# the directory from the observed first head, never just pick a listing row.
first_head_directory() {
  local key id rest directory=""
  while read -r key id rest; do
    [[ "$key" == "$root/heads/"* ]] || continue
    if [[ "${key#"$root/heads/"}" =~ ^0000000001-[0-9a-f]{16}/00000000000000000001$ ]]; then
      [[ -z "$directory" && "$id" != marker ]] || return 1
      directory="${key%/*}"
    fi
  done
  [[ -n "$directory" ]] && printf '%s\n' "$directory"
}

check_prune() {
  local name="$1" log="$2" entry
  for entry in "$cfg"/.backup-scratch-*; do
    [[ -e "$entry" || -L "$entry" ]] || continue
    [[ "$entry" == "$cfg/.backup-scratch-prune-$name" && -d "$entry" && ! -L "$entry" ]] ||
      fail "unexpected scratch after prune: $entry"
  done
  # A dated retry is expected; a nonzero count of uncertain deletes is not.
  if grep -Eiq 'uncertain|unconfirmed version delete|will be rechecked|[1-9][0-9]* to recheck' "$log"; then
    fail "uncertain delete during prune of ${name}: $(cat "$log")"
  fi
}
