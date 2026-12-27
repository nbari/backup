if [[ "${BACKUP_TEST_S3_DISPOSABLE:-}" != 1 &&
      ! "$BACKUP_TEST_S3_ENDPOINT" =~ ^https?://(127\.0\.0\.1|localhost|\[::1\])(:[0-9]+)?/?$ ]]; then
  echo "Refusing non-loopback S3 endpoint. Set BACKUP_TEST_S3_DISPOSABLE=1 only for a disposable service." >&2
  exit 1
fi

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
