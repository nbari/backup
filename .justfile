# Check formatting, lint and test, then list the recipes
default: test
  @just --list

import '.justfiles/release.just'

# A version bump dates CHANGELOG.md when the project keeps one (the file is in
# the commit being bumped); without it the bump changes the manifest and the
# lockfile alone.
export RELEASE_BUMP_FILES := `git ls-tree --name-only HEAD -- CHANGELOG.md 2>/dev/null || true`

_release-bump-metadata version:
    @bash .github/scripts/changelog.sh release {{quote(version)}}

# `--locked` keeps the suite check-only: a lockfile that is out of date fails, it
# is not rewritten. `just bump` runs it too.
#
# Check-only local suite: formatting, clippy, the tests, release and drill scripts and
# the S3 end-to-end tests (each skipped unless its BACKUP_TEST_S3_* variables are
# set: a bucket for the first, an administrator's key for the protected bucket)
test: fmt clippy
  bash scripts/check-file-size.sh
  cargo test --locked -- --nocapture
  bash scripts/test-release-bump.sh
  bash scripts/test-release-develop.sh
  bash scripts/test-drill-manifest.sh
  bash scripts/test-drill-disk.sh
  bash scripts/test-drill-runtime-offline.sh
  bash scripts/test-measure-scale.sh
  bash scripts/test-s3-prune-fixture.sh
  bash scripts/test-s3-e2e.sh
  bash scripts/test-s3-protected.sh

# Lint with the project's strict clippy settings
clippy:
  cargo clippy --locked --all-targets --all-features

# Verify formatting without modifying source files
fmt:
  cargo fmt --all -- --check

# Run the tests with coverage
coverage:
  CARGO_INCREMENTAL=0 CARGO_PROFILE_TEST_DEBUG=line-tables-only CARGO_PROFILE_TEST_OVERFLOW_CHECKS=false \
    cargo llvm-cov --locked --all-features --workspace

# Print the current version
version:
  @cargo metadata --no-deps --format-version 1 | jq -r '.packages[0].version'

# Release the tested develop commit and fast-forward main
release:
  @bash .github/scripts/release-develop.sh
