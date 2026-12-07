# Check formatting, lint and test, then list the recipes
default: test
  @just --list

import '.justfiles/release.just'

# The files a version bump changes besides the manifest and the lockfile
export RELEASE_BUMP_FILES := "CHANGELOG.md"

_release-bump-metadata version:
    @bash .github/scripts/changelog.sh release {{quote(version)}}

# Check-only local suite: formatting, clippy, the tests and the release scripts (also run by
# `just bump`). `--locked` keeps it check-only: a lockfile that is out of date fails, it is not
# rewritten.
test: fmt clippy
  cargo test --locked -- --nocapture
  bash scripts/test-release-bump.sh

# Lint with the project's strict clippy settings
clippy:
  cargo clippy --locked --all-targets --all-features

# Verify formatting without modifying source files
fmt:
  cargo fmt --all -- --check

# Run the tests with coverage
coverage:
  cargo llvm-cov --all-features --workspace

# Print the current version
version:
  @cargo metadata --no-deps --format-version 1 | jq -r '.packages[0].version'

# Release the tested develop commit and fast-forward main
release:
  @bash .github/scripts/release-develop.sh
