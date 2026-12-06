# Check formatting, lint and test, then list the recipes
default: test
  @just --list

import '.justfiles/release.just'

# Check-only local suite: formatting, clippy and the tests (also run by `just bump`)
test: fmt clippy
  cargo test -- --nocapture

# Lint with the project's strict clippy settings
clippy:
  cargo clippy --all-targets --all-features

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
