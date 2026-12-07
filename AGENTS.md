# Repository Guidelines

## Project Structure & Module Organization

This is a Rust 2024 CLI project. The binary entry point is `src/bin/backup.rs`,
with shared modules exported from `src/lib.rs`.

- `src/cli/commands`: clap command definitions.
- `src/cli/dispatch`: command-to-action mapping.
- `src/cli/actions`: thin CLI adapters and terminal output.
- `src/engine`: backup workflows such as create, run, and show.
- `src/db`: SQLite metadata catalog and schema logic.
- `src/storage`: future local and S3-compatible storage abstractions.
- `src/utils`: crypto, hashing, formatting, and small helpers.

Tests are colocated with the modules they exercise using `#[cfg(test)]`.

## Build, Test, and Development Commands

- `cargo build`: compile in debug mode.
- `cargo run -- new mybackup -d /path/to/source`: create a backup definition.
- `cargo run -- run mybackup`: scan and update SQLite metadata.
- `cargo test`: run unit and doc tests.
- `cargo clippy --all-targets --all-features`: run required lint checks.
- `cargo fmt --all -- --check`: verify formatting.
- `just test`: check formatting, run clippy, then tests with `--nocapture`.
- `just bump` / `just release`: prepare and publish a release (see `RELEASING.md`).
- `just coverage`: generate HTML coverage under `target/coverage/html`.

Tracing is off by default. Use `RUST_LOG=backup=debug cargo run -- run
mybackup` for internal diagnostics.

## Coding Style & Naming Conventions

Use standard `rustfmt` formatting. Follow Rust naming conventions:
`snake_case` for modules/functions, `PascalCase` for types, and
`SCREAMING_SNAKE_CASE` for constants.

Strict lints are configured in `Cargo.toml`, including `clippy::pedantic`,
`unwrap_used`, `expect_used`, `panic`, `indexing_slicing`, and
`large_stack_arrays`. Prefer explicit error propagation with `anyhow::Result`
and `?`.

Source paths and the names found under them are bytes, not text. Keep them as
`Path`/`PathBuf` end to end; the catalog stores them as BLOBs (`path_bytes` in
`src/db/sqlite.rs`). Never convert one with `to_string_lossy()` or `display()`,
neither on its way to the catalog or a lookup nor to print it: every message,
listing and log line uses `utils::format::escaped_path`. Destinations are text
(a local path or an S3 target).

A catalog format change bumps `CATALOG_FORMAT` in `src/db/sqlite.rs`. There are
no migrations yet; add them there once real backups have to be kept.

## Testing Guidelines

Add focused tests near changed code. Database tests should assert version and
restore semantics explicitly: unchanged files, modified files, deletions,
reverted content, deduplication, and ignore-rule behavior.

## Architecture Notes

SQLite metadata correctness is the priority. The project currently scans files,
hashes content, tracks versions, and records restore metadata. Blob storage,
encrypted content persistence, upload queues, and restore commands are not
complete yet.

What a destination holds is what the catalog records (`BlobCopies` in
`src/db/sqlite.rs`), never what happens to be found there: a blob without a
record may be sealed under a key the catalog never got. `run` stores at each
destination the blobs of the current snapshot that have no recorded copy there
(sealed from source, or copied byte for byte from a destination that holds
them), and a destination that fails does not stop the others. A version is
restorable from a destination once it is sealed there (`VersionSeals`): every
blob of the version has a recorded copy. Only `verify --repair` reconciles the
records with the destinations. A copy is recorded only once its blob is
in place, and a content key is replaced only when no copy is on record under it,
in the transaction that records a copy made under the new one
(`replace_content_key`, or `record_scan` for the content a run sealed again).
Catalog commits are synced to disk (`synchronous = FULL`, `fullfsync`): a repair
overwrites a blob only after the loss of its copy is committed.

A command that writes to a catalog or to a destination works under the backup's
lock (`CatalogLock` in `src/engine/lock.rs`): `run` and `verify --repair` are
given it by the caller, which takes it before anything else; `edit` and `new`
take it themselves. Commands that only read take no lock. Work that can go on
without its caller (a spawned task, a `spawn_blocking` closure) owns a share of
the lock for as long as it writes, and a run that fails waits for its tasks
(`settle` in `src/engine/run.rs`). "Already running" is the typed error
`CatalogBusy`, which exits with status 75 (`src/cli/exit.rs`).

Default scan ignores come from `.backupignore`. `.gitignore` is only used with
`--gitignore`; `--no-ignore` disables ignore files. Progress is shown by
default, while `-q` suppresses user-facing output.

## Commit & Pull Request Guidelines

Use short, imperative commit subjects. PRs should describe behavior changes,
mention schema or migration impact, and list verification commands such as
`cargo test`, `cargo clippy --all-targets --all-features`, and
`cargo fmt --all -- --check`.
