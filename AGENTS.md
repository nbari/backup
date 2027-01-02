# Repository Guidelines

## Project Structure & Module Organization

This is a Rust 2024 CLI project. The binary entry point is `src/bin/backup.rs`,
with shared modules exported from `src/lib.rs`.

- `src/cli/commands`: clap command definitions.
- `src/cli/dispatch`: command-to-action mapping.
- `src/cli/actions`: thin CLI adapters and terminal output.
- `src/engine`: backup workflows such as create, run, verify, restore, and show.
- `src/format1`: format 1 credentials, object codecs, publication framing and archived image checks.
- `tests/fixtures/format1`: frozen format 1 vectors included in the published crate.
- `fuzz`: standalone format 1 parser targets and seeds, outside the normal build and crate archive.
- `src/db`: SQLite metadata catalog and schema logic.
- `src/storage`: the storage backend trait, typed object keys, the namespace
  of a backup at a destination, the spool that keeps a sealed pack while it is
  on its way, the filesystem backend, and the S3 backend (`storage::s3`, on
  s3m-core).
- `src/utils`: hashing, path and terminal formatting, and common utilities.

Tests are colocated with the modules they exercise using `#[cfg(test)]`.

## Module Structure and Size

These rules are mandatory for everyone who changes this repository, for new
code and for every file a change touches. Code that works and breaks them is
not finished.

**One file, one responsibility.** You can say in one sentence what a file is
for, without "and". Its `//!` text is that sentence, and then the rule it
protects or the reason it exists. Model: a directory for each subject with
small files in it, as `src/db/sqlite/prune/` has.

| What | Limit |
|---|---|
| Production code in a file | 500 lines |
| A file of tests | 800 lines |
| Tests at the end of a production file | 200 lines, then `#[cfg(test)] mod tests;` in a file of their own |
| A function | 100 lines (clippy) |

`scripts/check-file-size.sh` checks the files in `just test` and in CI. Older
files above a limit are in `scripts/file-size-baseline.txt`: they may shrink
and never grow. Nothing is added to that list, and no limit is raised. To add
code to such a file, first move a part of it out.

**How to split**

1. Split where the responsibility changes, not in the middle of a length.
   Types with their `impl`, one workflow, one table of the catalog: each is a
   part. A wrapper or a file of a few lines that only passes calls on is not.
2. `foo.rs` and the directory `foo/` belong together. `foo.rs` names the parts
   (`mod part;`) and holds the entry points and the types they share; each part
   is in `foo/part.rs`, its tests in `foo/part/tests.rs`. No new `mod.rs`; the
   old ones go with the split of their directory, and then clippy's
   `mod_module_files` refuses them (`tests/common/mod.rs` is the exception
   Cargo needs).
3. Visibility stays as narrow as it was: private first, then `pub(super)`,
   then `pub(crate)`. A split is no reason to make something `pub`, and
   `pub use` is not a way to keep an old path.
4. A commit that moves code only moves it: paths, `use`, `mod` and visibility
   may differ, nothing else. The same tests run before and after, by name and
   number. What should change in behaviour goes into a commit of its own.
5. Schema text, published bytes, key derivation labels and messages are never
   retyped in a move.

**Writing code**

- A type says what a `bool` or a bare number would hide: an enum for a mode, a
  newtype for an id or a generation.
- More than seven arguments is a struct that is missing.
- No new `#[allow(...)]` for length, complexity or number of arguments. Any
  other one has a `reason`.
- Every `unsafe` block has a `// SAFETY:` comment that says why it holds.
- A comment says why, not what.
- No dead code, no code for later, no second way to do what exists: search
  first.

**Tests**

- A test sits beside the module it tests and is named after the behaviour it
  proves.
- A bug fix comes with a test that was seen to fail without it.
- A test that demands something be absent, or that is changed to fit new code,
  needs its reason in the commit message: what a person could do before must
  not get lost silently.
- A failed assertion never prints a phrase, a key or a credential.

**Before a change is finished**

- Read the whole diff once as its reviewer.
- Say in the commit what a person can no longer do or see, if anything.

## Build, Test, and Development Commands

- `cargo build`: compile in debug mode.
- `cargo run -- new mybackup -d /path/to/source -t /path/to/destination`: create a backup definition.
- `cargo run -- run mybackup`: scan, record a version and store it at the destination.
- `cargo test`: run unit and doc tests.
- `cargo clippy --all-targets --all-features`: run required lint checks.
- `cargo fmt --all -- --check`: verify formatting.
- `just test`: check formatting, run clippy and the file size check
  (`scripts/check-file-size.sh`), the tests with `--nocapture`,
  then the release script tests (`scripts/test-release-*.sh`), the
  generator, manifest, recovery procedure parser and disk proof tests
  (`scripts/test-drill-manifest.sh` and `scripts/test-drill-disk.sh` without
  `--integration`, Python 3.9 or newer), and the portable offline terminal,
  events and workspace tests (`scripts/test-drill-runtime-offline.sh`,
  Python 3.11 or newer, no Podman). Off Linux the offline runtime test runs
  these portable cases and reports the Linux namespace, mapped removal and
  container cases as skipped; those cases run in the separate runtime suite.
  Run the drill tests unprivileged for mode-000 read denials, or
  as root in isolation to test real owners (requires mapped IDs 1001 and
  1002). The tests report volumes that refuse non-UTF-8 names and check the
  rest of the tree there.
  It also runs the offline scale checks (`scripts/test-measure-scale.sh`) and
  the offline checks of the S3 prune test's cleanup
  (`scripts/test-s3-prune-fixture.sh`).
  Only the subsequent S3 scripts (`scripts/test-s3-e2e.sh`,
  `scripts/test-s3-protected.sh`) are skipped unless their corresponding
  `BACKUP_TEST_S3_*` variables are set.
- `bash scripts/test-measure-scale.sh`: quick offline scale-measurement tests
  in `just test` (Linux, Python 3.11+, no container). The separate
  `bash scripts/test-measure-scale.sh --integration BINARY` runs the tiny disk
  and S3 suite with a release binary, the pinned local RustFS image and
  rootless Podman. It pulls nothing and keeps the default 60 GiB reserve.
  Offline checks prefer the repository's `target` filesystem and skip if no
  supported disk is found. `BACKUP_SCALE_TEST_TMPDIR` supplies a trusted
  fallback for offline checks and sets the parent for the integration run.
- `just bump` / `just release`: prepare and publish a release (see `RELEASING.md`).
  The release notes are the commit subjects since the previous version, so a
  subject has to say what changed for someone who uses the tool. There is no
  `CHANGELOG.md` yet; the bump and the release use one when it exists.
- `just coverage`: generate HTML coverage under `target/coverage/html`.

`docs/commands.md` is the command reference. When an option is added, removed
or changed, update its table there; a test in `src/cli/commands/mod.rs`
compares the option names. Keep `README.md` short; it links to the guides on
backup.sh. `llms.txt` indexes the local guides. The destination refusal links
to [After suspected deletion or replacement](https://backup.sh/docs/guides/protect-a-bucket/#after-suspected-deletion-or-replacement);
the prune refusal links to [Keep the prune journal](https://backup.sh/docs/guides/keep-versions/#keep-the-prune-journal).
Keep those links in step with the site. The recovery scripts compile the marked
blocks of `docs/recovery.md`. For the README diagrams, edit the D2 source in
`.github/diagrams/overview` and render its SVG as described in `RELEASING.md`.

Tracing is off by default. Use `RUST_LOG=backup=debug cargo run -- run
mybackup` for internal diagnostics.

Read [Recovery drills](docs/agents/recovery-drills.md) for drill commands, prerequisites, rehearsal, resume, and teardown.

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

A content id is a `utils::hash::ContentId` (32 bytes) end to end, and the
catalog stores its bytes in `Contents.hash` through `ToSql` and `FromSql` in
`src/db/sqlite.rs`. Use lowercase hex (`to_hex`) for textual output.

## Catalog and Published Formats

Only catalog format 60 opens. Refuse an unsupported format in one plain
sentence before changing the catalog or its sidecars. Keep the catalog
mark, `Config(name, value)` and the base64 encoding of the 32-byte
backup ID in `public_key` fixed. Recovery checks identity only in current-format
catalogs. An occupied name stays occupied.
Until 0.6.0 is released, a step that changes the schema renews
`tests/fixtures/catalog/schema-60.sql` in the same commit. After release,
a schema change needs a new catalog format number.

Archive format 1 has a format-2 marker, format-4 signed head, format-3
manifest and pieces, and format-4 chunk encodings. Publish checked names and
content images; never serialize the working database as an archive.
Refuse an unsupported marker without changing its namespace. The name rule of an
encoding never changes. Classify new tables and columns in
`engine::export::inventory`. An export format change bumps `EXPORT_FORMAT`
and adds the corresponding schema fixture under `tests/fixtures/export`.

## Testing Guidelines

Add focused tests near changed code. Database tests should assert version and
restore semantics explicitly: unchanged files, modified files, deletions,
reverted content, deduplication, and ignore-rule behavior.

## Architecture Notes

SQLite metadata correctness is the priority. Never break these rules, whatever
you change; the documents below have the details:

- A copy counts only after the intent, the create or confirmation at the
  destination, and the catalog commit. An uncertain read or answer proves
  nothing, least of all absence: it takes no copy, credit or intent off record.
- A destination is trusted only after its marker is the one on record and its
  newest head is not behind the floor. Floors and head evidence never go down.
- Prune deletes a pack, head or catalog object only after it has proved the
  retained catalogs and the surviving copies of every kept version, with a
  synced delete intent. An intent of a stopped prune needs that proof again.
  Only confirmed absence settles a delete. Run and repair send no archival
  deletes.
- Archival objects are created, never replaced. An object that conflicts stays
  where it is.
- Keep a catalog, its `-journal`, `-wal` and `-shm` files and any saved copy
  together. Only the named writer rolls a journal back, under both locks. Never
  reinstall a copy over a catalog.
- A command that writes to a catalog, or archival objects to a destination,
  holds the backup's lock, and so does every task of it that can go on without
  its caller. The lock files stay in place.
- A restore never follows a link below `--into`, replaces nothing without
  `--overwrite`, and never writes into a directory of the backup itself.
- Leave ambiguous drill state, containers and directories in place.

- Read [Source scanning](docs/agents/scanning.md) for walk, cache, mount, ignore, and hard-link behavior.
- Read [Packs and copies](docs/agents/packs.md) for chunk manifests, holdings, seals, pack writes, backfill, and repair.
- Read [Destinations](docs/agents/destinations.md) for storage contracts, admission, destination edits, S3, R2, and Object Lock.
- Read [Catalog publication, recovery, and recipients](docs/agents/publication-and-recovery.md) for image pairs, head credit, recovery, and recipient changes.
- Read [Restore and export](docs/agents/restore-and-export.md) for restore planning, output, and browse-only export.
- Read [Prune](docs/agents/prune.md) for retention, deletion journals, versioned cleanup, and survivor proofs.
- Read [Verification and status](docs/agents/verification-and-status.md) for pack and head checks, publication credit, and status reporting.
- Read [Catalog access and scratch space](docs/agents/catalog-access.md) for locking, admission, installation, rollback, scratch, and spooling.

## Commit & Pull Request Guidelines

Use short, imperative commit subjects. PRs should describe behavior changes,
mention catalog or published format changes, and list verification commands such as
`cargo test`, `cargo clippy --all-targets --all-features`, and
`cargo fmt --all -- --check`.
