# Repository Guidelines

## Project Structure & Module Organization

This is a Rust 2024 CLI project. The binary entry point is `src/bin/backup.rs`,
with shared modules exported from `src/lib.rs`.

- `src/cli/commands`: clap command definitions.
- `src/cli/dispatch`: command-to-action mapping.
- `src/cli/actions`: thin CLI adapters and terminal output.
- `src/engine`: backup workflows such as create, run, verify, restore, and show.
- `src/format1`: format 1 keys and credentials, tested through the backup library.
- `tests/fixtures/format1`: frozen format 1 vectors included in the published crate.
- `fuzz`: standalone format 1 parser targets and seeds, outside the normal build and crate archive.
- `src/db`: SQLite metadata catalog and schema logic.
- `src/storage`: the storage backend trait, typed object keys, the namespace
  of a backup at a destination, the spool that keeps a sealed pack while it is
  on its way, the filesystem backend, and the S3 backend (`storage::s3`, on
  s3m-core).
- `src/utils`: crypto, chunk encodings, catalog framing and tags, hashing,
  recipient strings and backup references, formatting, and small helpers.

Tests are colocated with the modules they exercise using `#[cfg(test)]`.

## Build, Test, and Development Commands

- `cargo build`: compile in debug mode.
- `cargo run -- new mybackup -d /path/to/source -t /path/to/destination`: create a backup definition.
- `cargo run -- run mybackup`: scan, record a version and store it at the destination.
- `cargo test`: run unit and doc tests.
- `cargo clippy --all-targets --all-features`: run required lint checks.
- `cargo fmt --all -- --check`: verify formatting.
- `just test`: check formatting, run clippy, the tests with `--nocapture`,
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
compares the option names. Keep `README.md` short: the details live in one page
per topic under `docs/`, which the README and `llms.txt` list. Messages of the
program name "After an attack" and "Prune canary journal" in the README, so
it keeps links by those names. The recovery scripts compile the marked blocks
of `docs/recovery.md`. The README's own diagrams are in
`.github/diagrams/overview`: edit the D2 source and the Mermaid version
together, and render the SVG with the command in `RELEASING.md`.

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

## Format Compatibility and Changes

The name rule of an encoding never changes.

From 0.5.1 on, carry catalog format 48 and every later format forward by
migration. Keep heads of format 3, catalog manifests and pieces of framing 2
and the destination marker of 0.5.1 readable. Formats before 0.5.1 keep
their refusals: read that history with the earlier release and start a new
backup with `backup new`. A newer format needs a newer release, never a
new backup.

An unsupported envelope is refused by its format byte. A head is refused
by its length first:
admission, verify and prune read only the lengths of a head of format 3
(`HEAD_LENGTHS`) and refuse any other as a head they cannot read, without
naming a format. The authenticated recovery reader also reads the 145
bytes of a head of format 2 (`EARLIER_FORMAT_LEN`, 0.5.0) to refuse it by
that format, and refuses a 113-byte whole-file head as "recovery needs
a paged publication". Recovery with an added recipient's phrase reads
slots first and accepts only `HEAD_LENGTHS` in that read, so it refuses
both older heads by length. A head of a length of format 3 with another
format byte is refused by that byte. Keep the catalog mark, `Config(name, value)`
and the base64 encoding of its 32-byte `public_key` fixed so recovery can
identify other backups across releases: `recovery_public_key` reads them
from every marked catalog of format `IDENTITY_FORMAT` (45, the first with
them) or later, a format this release does not open included, so an
unrelated catalog of an earlier release does not stop a recovery and one
of the same backup does.

Starting with the first release that reads `minimum_release:N`, a marked
catalog newer than the reader can name the release it needs in the refusal.
0.5.1 itself gives only the generic advice to use a newer release. Read only
the key for that exact format from the frozen `main.Config`, in the same
transaction as the mark and format. Accept only TEXT of at most 32 bytes,
three canonical unsigned decimal `u64` components separated by dots. A
missing, invalid or unreadable hint leaves the refusal unchanged. Never use
it for admission or export it.

The [0.5.1 bundle](tests/fixtures/compat/0.5.1/README.md) is a second
format-48 fixture, captured once at the tag by the test driver in the
recipe. Never regenerate it in ordinary tests. `migrate::fixture::upgrade`
checks the saved copy and the full listing through synthetic formats 49
and 50 before relocating only the targets on another copy. Set the private
catalog copy to 0600 even for a read-only checkout. It restores
each retained version from each destination alone with both phrases.
Compare recorded owners even when a non-root restore keeps its own UID
and can give only a group it belongs to. Probe each restore directory once.
Where byte names work (normally Linux and FreeBSD), require the entire
tree. Only `EILSEQ` on creation (as on macOS APFS) calls for a single
reported failure, `sub/name-` followed by byte `ff`, and the exact rest
of the tree. Never trim the selection or the catalog comparison, or skip
either recovery. Recovery migrates the frozen publication in staging;
adoption clears publication credit and pending prune work, so never use
the adopted catalog for the listing or pending-work comparison.

`upgrade::working` compares a separate copy before relocation. At 48 a
test predecessor and a step recording the retained IDs exercise the
locked writer. From the first bump, migrate the untouched 48 through
the production chain instead. No format override reaches the workers.
Replace only the configured source with a private new directory for
the run; never scan or rewrite the historical paths. Check plain and
deep verify, the original pack receipts and barrier, and both sites'
seals. Restore 2, 3, 4 and 6 before keeping the last two, then 6 and 7
with the new source gone.

Serialize recovery at the recorded loopback prefix. Verify the sibling
above its floor without a known digest, with and without a matching
recovered image commitment. Admission authenticates the frozen tips;
only cleanup replays add generation 1 below witnesses 8 and 9. Share
`prune::r2_testing::BUCKET` for R2: a current lock refusal, not just a
pending intent, must pin the older closure without local state. Keep
the barrier while a retiring pack is still locked. Never edit the
saved objects. Set object ages explicitly. Read the bundle only
at run time from `CARGO_MANIFEST_DIR`. Missing files fail the checkout
tests; build the crate archive without running these tests, since it
excludes the bundle.

Next format change:

- Raise `CATALOG_FORMAT` alone in `src/db/sqlite.rs`. Never raise
  `OLDEST_FORMAT` (48), change `OLDEST_RELEASE` (0.5.1), or remove or
  replace a fixture.
- Append one step per format to `MIGRATIONS` in `src/db/sqlite/migrate.rs`,
  with its first release. Append its schema to `SCHEMAS` with `include_str!`.
  The runner writes `minimum_release:N` with that step's release (`X.Y.Z`)
  in the transaction that sets format N, including intermediate steps.
  Creation writes only the current format's row. Neither writes a hint at
  48, and a hint there is ignored. Include each stamp in the expected listing.
  The ignored `migration_write_schema_fixture` writes `schema-N.sql` and
  refuses a changed schema at an existing number.
- Declare each step's expected change to the release listing in `CHANGES`
  (`src/db/sqlite/migrate/fixture.rs`), including an explicit identity
  transformation if nothing changes. Test each
  transition and the full chain from the 0.5.1 fixtures. Compare every
  row, then exercise run, verify, prune and restore on an upgraded backup.
  To capture a new number only, set `BACKUP_CATALOG_FIXTURE_DIR` to an
  empty directory and run the ignored `migration_write_catalog_fixture`.
- Classify new tables and columns in `engine::export::inventory` in the
  same commit (exported or left out, and why). Its test fails otherwise.
- At a wire format change keep the old readers, including their length
  checks, and add frozen bytes for the new format.

An export format change bumps `EXPORT_FORMAT` in
`src/engine/export/build.rs` and adds its schema fixture
(`tests/fixtures/export/schema-<N>.sql`, written by the ignored
`export_write_schema_fixture` test, which refuses a changed schema at an
existing number).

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
- Read [Catalog publication, recovery, and recipients](docs/agents/publication-and-recovery.md) for framing, snapshots, head credit, recovery, and recipient changes.
- Read [Restore and export](docs/agents/restore-and-export.md) for restore planning, output, and browse-only export.
- Read [Prune](docs/agents/prune.md) for retention, deletion journals, versioned cleanup, and survivor proofs.
- Read [Verification and status](docs/agents/verification-and-status.md) for pack and head checks, publication credit, and status reporting.
- Read [Catalog access and scratch space](docs/agents/catalog-access.md) for locking, migration, installation, rollback, scratch, and spooling.

## Commit & Pull Request Guidelines

Use short, imperative commit subjects. PRs should describe behavior changes,
mention schema or migration impact, and list verification commands such as
`cargo test`, `cargo clippy --all-targets --all-features`, and
`cargo fmt --all -- --check`.
