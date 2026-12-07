# Repository Guidelines

## Project Structure & Module Organization

This is a Rust 2024 CLI project. The binary entry point is `src/bin/backup.rs`,
with shared modules exported from `src/lib.rs`.

- `src/cli/commands`: clap command definitions.
- `src/cli/dispatch`: command-to-action mapping.
- `src/cli/actions`: thin CLI adapters and terminal output.
- `src/engine`: backup workflows such as create, run, verify, restore, and show.
- `src/db`: SQLite metadata catalog and schema logic.
- `src/storage`: the storage backend trait, typed object keys, and the
  filesystem backend (S3 is not wired yet).
- `src/utils`: crypto, hashing, formatting, and small helpers.

Tests are colocated with the modules they exercise using `#[cfg(test)]`.

## Build, Test, and Development Commands

- `cargo build`: compile in debug mode.
- `cargo run -- new mybackup -d /path/to/source`: create a backup definition.
- `cargo run -- run mybackup`: scan and update SQLite metadata.
- `cargo test`: run unit and doc tests.
- `cargo clippy --all-targets --all-features`: run required lint checks.
- `cargo fmt --all -- --check`: verify formatting.
- `just test`: check formatting, run clippy, the tests with `--nocapture`, then
  the release script tests (`scripts/test-release-*.sh`).
- `just bump` / `just release`: prepare and publish a release (see `RELEASING.md`).
  The release notes are the commit subjects since the previous version, so a
  subject has to say what changed for someone who uses the tool. There is no
  `CHANGELOG.md` yet; the bump and the release use one when it exists.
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

SQLite metadata correctness is the priority. The project scans files, hashes
content, tracks versions, stores each content as an encrypted blob at the
filesystem destinations, verifies and repairs those copies, and restores the
files of a version. File attributes, chunking, S3 and pruning are not there yet.

What a destination holds is what the catalog records (`BlobCopies` in
`src/db/sqlite.rs`), never what happens to be found there: a blob without a
record may be sealed under a key the catalog never got. `run` stores at each
destination the blobs of the current snapshot that have no recorded copy there
(sealed from source, or copied byte for byte from a destination that holds
them), and a destination that fails does not stop the others. A version is
restorable from a destination once it is sealed there (`VersionSeals`): every
blob of the version has a recorded copy. Only `verify --repair` reconciles the
records with the destinations. The catalog records, with the key of a blob, the
digest of the sealed blob (`BlobDigest`: length and plain BLAKE3, `blob_len` and
`blob_hash` in `Files`). A copy is passed on (`run` backfill, repair) only after
its bytes are compared with that digest; `verify` compares the size, `verify
--deep` the bytes; a repair without a recorded copy to work from works from an
unrecorded one that matches, and writes it again where it is before it counts. A copy is recorded as soon as its blob is in
place and before the next copy of that blob is written, together with the key
of a blob that was sealed now (`record_sealed_copy`), so a run that is stopped
keeps what it stored; the version's file set is recorded at the end
(`record_scan`), which also seals every version a destination holds in full by
then. A content key is replaced only when no copy is on record under it, in the
transaction that records the first copy made under the new one. Content can be
on record without a version that has it (a stopped run): `run` uses such
copies; `verify` owes that content to no destination, but checks the copies on
record, because the next run goes by them.
The engine reaches a destination only through the `BlobStore` trait and typed
`ObjectKey`s (`src/storage/mod.rs`); it never builds a path or an object name,
and a destination string is classified in one place
(`DestinationKind::of_target`). A blob is written only through `store_blob`,
and a copy is read to be passed on or counted as the blob only through
`read_blob`, which gives it when the whole object has the digest on record
(`BlobStore::get_whole` refuses an object of another length with `OtherLength`,
which is damage, not a read error). A `put` returns when the
object is on disk with its name (the filesystem backend syncs the file, its
directory and the directories that lead to it). A
backend passes the contract tests in `src/storage/contract.rs`; `head` and
`list_blobs` fail when they cannot tell, they never answer "absent" or give a
part.

`restore` (`src/engine/restore`) reads: it takes no lock and records nothing. It
resolves the version and the files before the mnemonic is asked for, and checks
the mnemonic against the catalog's public key before it fetches a blob or
creates anything in the output. Content is written only when the blob opens
under the key on record and its keyed digest is the content id; recorded copies
are tried first, then any destination, without touching the records. Files are
written only through `restore::output`, which works relative to the opened
`--into` directory, never follows a link below it, never writes into a
directory of the backup or replaces a link that leads to one (known by device
and file number), and never replaces what exists unless `--overwrite` is given
(then a file or a link, nothing else).

Catalog commits are synced to disk (`synchronous = FULL`, `fullfsync`): a repair
overwrites a blob only after the loss of its copy is committed.

A command that writes to a catalog or to a destination works under the backup's
lock (`CatalogLock` in `src/engine/lock.rs`): `run` and `verify --repair` are
given it by the caller, which takes it before anything else; `edit` and `new`
take it themselves. Commands that only read take no lock and open the catalog with
`SqliteCatalog::open_to_read` (read-only, no change of journal mode); a `verify`
that finds a copy missing fails, like a repair that cannot recover a content. Work that can go on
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
