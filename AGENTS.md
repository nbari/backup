# Repository Guidelines

## Project Structure & Module Organization

This is a Rust 2024 CLI project. The binary entry point is `src/bin/backup.rs`,
with shared modules exported from `src/lib.rs`.

- `src/cli/commands`: clap command definitions.
- `src/cli/dispatch`: command-to-action mapping.
- `src/cli/actions`: thin CLI adapters and terminal output.
- `src/engine`: backup workflows such as create, run, verify, restore, and show.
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
- `cargo run -- new mybackup -d /path/to/source`: create a backup definition.
- `cargo run -- run mybackup`: scan and update SQLite metadata.
- `cargo test`: run unit and doc tests.
- `cargo clippy --all-targets --all-features`: run required lint checks.
- `cargo fmt --all -- --check`: verify formatting.
- `just test`: check formatting, run clippy, the tests with `--nocapture`,
  then the release script tests (`scripts/test-release-*.sh`), the
  generator, manifest, README parser and disk proof tests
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
  It also runs the offline scale checks (`scripts/test-measure-scale.sh`).
  Only the subsequent S3 scripts (`scripts/test-s3-e2e.sh`,
  `scripts/test-s3-protected.sh`) are skipped unless their corresponding
  `BACKUP_TEST_S3_*` variables are set.
- `bash scripts/test-drill-runtime.sh`: Linux only (macOS and FreeBSD fail,
  not skip), with local rootless Podman, cgroup v2 delegation of `cpu`,
  `memory` and `pids`, at least 1,002 subordinate UIDs and GIDs, and Python
  3.11 or newer. Unset `DOCKER_HOST`, `CONTAINER_*`, `PODMAN_*`, `AWS_*`,
  `BACKUP_TEST_S3_*`, `PROXY` and `*_PROXY` (case-insensitive, even when
  empty). Provision the pinned Rocky Linux 9 image in the local rootless
  store beforehand, for example on a networked host with
  `podman pull docker.io/library/rockylinux@sha256:03303863808e9cd79f0c58c833db3e5f9cde9f2abe16804a267b05dc54af86e4`.
  The test never pulls or builds an image or runs `backup`. The container
  integration tests stay outside `just test` and CI.
- `bash scripts/test-measure-scale.sh`: quick offline scale-measurement tests
  in `just test` (Linux, Python 3.11+, no container). The separate
  `bash scripts/test-measure-scale.sh --integration BINARY` runs the tiny disk
  and S3 suite with a release binary, the pinned local RustFS image and
  rootless Podman. It pulls nothing and keeps the default 60 GiB reserve.
  Offline checks prefer the repository's `target` filesystem and skip if no
  supported disk is found. `BACKUP_SCALE_TEST_TMPDIR` supplies a trusted
  fallback for offline checks and sets the parent for the integration run.
- `bash scripts/test-drill-disk.sh`: portable offline disk procedure and
  proof tests. For an opt-in minimum-data rehearsal on Linux, build the archive with
  `bash scripts/build-drill-archive.sh /new/private/output`, then pass
  `--integration ARCHIVE SHA256SUMS TRUSTED_DIGEST` to the test. Use the
  runtime prerequisites above and a private state directory whose ancestors
  are not group- or world-writable. The test reaches the age pause, checks
  that an early resume refuses, then uses simulated ages only on its own
  disposable store to exercise the sweep, C, D and cleanup. This does not
  qualify the natural 24-hour wait. To keep a standalone
  run for the natural-age pass, start `scripts/drill-recovery.sh` with
  `--archive`, `--checksums`, `--trusted-digest`, and an output pipe supplied
  as `--credentials-out-fd FD` to retain the two generated phrases,
  reference and recipient string separately. `--payload-mib` sets the
  random payload (1 MiB by default, at most 2,048 MiB); the size sets
  guest limits and requires 512 MiB plus 18 times the payload in free space
  at start, or plus eight times at resume. Resume with `--resume RUN_ID
  --report /private/new-report.json` after the recorded witnesses are
  older than 24 hours, using the same state base, unchanged drill scripts
  and README, and the phrases and reference from the private channel.
  An explicitly repeated payload must match. The report is synced before
  teardown and must be outside the drill state. `--teardown RUN_ID` disposes
  of the run without resuming.
- `bash scripts/test-drill-s3.sh --integration ARCHIVE SHA256SUMS TRUSTED_DIGEST`:
  the same rehearsal at an isolated service, with the same runtime requirements
  and the RustFS image
  `ghcr.io/rustfs/rustfs:1.0.0@sha256:8cc9801755448b71a786705ce76692c77e14936cccd87cf2fc31842e58f4d1ff`
  already in the local rootless image store. It never pulls an image or uses
  the gate service. Start a standalone pause with `--destination s3` and the
  same archive and private credential pipe options as on disk. The S3
  access and secret keys follow the other four lines on that pipe; retain
  them privately. Logging out of the last session can stop rootless
  containers when lingering is disabled, and reboot or memory pressure
  can also stop the service. The drill does not change lingering. If the
  service is proved stopped or gone, resume asks for those keys without
  echo, recreates the same pinned service over the same recorded data
  directory, and rechecks profile and inventory before continuing.
  Teardown stops writers first. With a live service it deletes only the
  owned prefix and bucket and independently proves absence. Without the
  service it needs no keys: it proves no labelled service or client is
  live and proves removal of the identity-checked local data directory.
  A failed proof leaves pending cleanup. On either destination, a proven
  sweep or completed C publication is a restart point. After a kill or
  shutdown, a clear write fence and a durable pause record allow resume:
  the launcher must take the exclusive kernel lock and prove the recorded
  guests stopped or gone before opening another one. Retry after an
  inconclusive runtime answer; the pause and unconfirmed guest names are
  kept. A still-running launcher or its local create, remove, or mapped
  cleanup can keep the lock busy. No recorded pause, or a kill from the
  synced write fence before the sweep or C's `run` until that fence is
  durably cleared, requires explicit teardown. Do not infer success from
  an apparently unchanged inventory or an evidence file beside a set
  fence. A zero sweep with unchanged inventory can still re-pause.
  `--report` must name a new file in an existing writable directory
  outside the state; choose another name if a previous attempt created
  one. The report records the 24-hour age limit, wall-clock wait since
  pause and youngest witness age at the sweep. The disk test explicitly
  records simulated ages; the S3 integration checks C/D from the real
  retained tip separately, not an aged S3 sweep.
  A device number can change across reboot. Do not edit the recorded
  device or inode to force reuse. A changed run directory reports
  `local ownership or absence not verified`; a changed S3 data directory
  can report `S3 data binding changed` on resume or `store absence not
  verified` on teardown. Keep the record. On the original mount, retry
  teardown if the device and inode once again match. Otherwise verify the
  correct filesystem and the identity and ownership of the run and data
  directories independently. With no launcher active, inspect rootless
  containers by the exact `io.backup.drill.run=RUN_ID` label and recorded
  names and service ID. Stop and remove only those verified clients and
  that service, then remove only the independently verified private run
  tree (using the same rootless user mapping for subordinate-owned files).
  If anything is ambiguous, leave it in place; do not follow a substituted
  link or remove a different directory, container, or volume.
- `bash scripts/test-drill-s3.sh --versioned-integration ARCHIVE SHA256SUMS TRUSTED_DIGEST`:
  the opt-in AWS-shaped handoffs, early-resume refusal and version-qualified
  cleanup at the drill's private pinned RustFS. It enables bucket versioning
  with Object Lock off. This exception is test-only; the AWS approval still
  requires Object Lock enabled with no default. The offline runtime suite
  exercises both remote profiles with a fake wire and no containers,
  including resume retry, interrupted deletion, independent absence proof,
  metering, closed output and TLS settings. Remote profiles state the
  minimum current-object lifecycle expiry and separate the enforced own
  request, guest-and-own connection and byte ceilings from unenforced
  guest HTTP request estimates. The Linux runtime suite also exercises
  the private relay over a local listener from a `--network=none` guest.
  None contacts a remote provider.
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

A content id is a `utils::hash::ContentId` (32 bytes) end to end, and the
catalog stores its bytes in `Contents.hash` through `ToSql` and `FromSql` in
`src/db/sqlite.rs`. Use lowercase hex (`to_hex`) for textual output.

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

SQLite metadata correctness is the priority. The project scans files, hashes
content, tracks versions, stores deduplicated chunks in encrypted packs at
local and S3 destinations, verifies and repairs those copies, and restores the
files of a version. A version's `Entries` record each file's content with its
mode, owner and mtime; `StatCache` keeps the latest observation of each, and
a file whose signature (`utils::stat::Signature`: size, mtime, ctime, inode,
device) matches one that was not racy and not torn is not read during the
scan. Backfill or repair may reopen it. The scan reads the cache a directory
at a time (`SqliteCatalog::cached_directory`). The observation is the
`fstat` of the open descriptor from before the read, and a
file whose path names another file by the end of the read is torn, and it is written in the transaction
that records the version (`record_scan`), as is `read_again`, which makes the
next run read a file the run left out. `run --ignore-inode` and
`--ignore-ctime` leave that field out of the comparison
(`Signature::matches_but`), as a FAT or exFAT volume does the change time
(`walk::Volume`, told once per mount point, never per file); a row found so,
with the field moved, is weak in it (`StatCache.weak`, `utils::stat::Unchecked`),
and a run that compares the field reads the file. Every run records the
identity of each volume with its mount point as it tells it, never carried
(`MountPoints.volume_id`, `walk::Volume::id`): on Linux the `f_fsid` where it
is the filesystem's own (not zero, not the device number, as FAT, exFAT and
XFS give), else the link in `/dev/disk/by-uuid` to its block device
(`walk::DiskUuids`, read once per run when a volume needs it); none on macOS
and FreeBSD. Another one than on record there has its files read, and so has
one without an identity to compare (now or on record) where the change time
is left out (`Volumes` in `src/engine/run.rs`). What a scan could not read (a file, or
a directory it could not list, with what is below it) is an unread root of
the version (`UnreadRoots`): the entries it covers are carried as they were,
and an entry ends only when it was confirmed absent (`Recording::end`: not seen,
and no unread root covers it). The walk (`engine::walk`) opens each directory from the one
it is in, never through a link, checks it is the directory its listing named
(device and file number), reads its files of rules once and matches what is
below it against what it read; whatever it cannot tell is a
`Walked::Unread`. A directory is told only once it is opened and checked,
with the attributes of what was opened; a file or another entry is told with
the descriptor of the directory it was listed in (`walk::Listed`), and the
scan looks at it, opens it and checks it from there (`source::SourceScan`,
`observe_other_at`), never through its path again; a configured file is
read from its directory opened one name at a time without a link
(`walk::open_plainly`). The scan cuts, hashes and seals the bytes from one read
and records their manifest, including for a torn file. Manifests commit
during the scan, before the version. A manifest can be on record without
any version that references it, and the next read of that content finds it
`AlreadyOnRecord`. Backfill may reopen a file the scan did not read, without
following links, and checks the resulting whole-content id against the scan.
A file takes a worker's place before its task is spawned, so what waits to be
scanned, and the directories it holds open, stay as few as the workers. Each
version records its mount points (`MountPoints`: the
root of a mount where the system tells, a directory on another device than
its parent where it does not, with the device and file number of the root;
and the mount point each source and configured file is on, `volume_of`).
One of the version before that nothing is mounted on now (`unmounted_above`;
not the directory that was mounted on itself) is not gone into, nor is the
way to it trusted when it is missing or no directory: an unread root (and
still a mount point) until `run --accept-unmounted` lets go what is at or
below the path. Live and dry runs warn once per missing mount unless `-q`.
Until a version newer than the latest recovered publication's `latest_version`
is completed, run refuses a source with missing recorded mounts at or above it
(for a configured file, at or above its directory: `gone_above`) before
admission and again after scanning, unless `--carry-unmounted`. After
scanning it also refuses a source directory with a missing mount below it if
its walk queued no file. Neither refusal records a version; dry run warns
instead. Repair, prune and destination edits do not end the check.
`show NAME` checks all recorded mounts at or above each source (for a
configured file, its directory), nearest first, and below each source
directory, by `volume_gone`, which follows a link on the way as the walk does
not. Unnamed `show` checks none. Directories, symlinks (the bytes they
hold, never followed), pipes, sockets and devices are entries of their own
kind (`Entries.kind`, `utils::stat::Special`), with no content (a source
root's own entry is keyed by its own path and the empty name, `entry_key`
in `src/db/sqlite.rs`, so `/` can be a source); a query that
goes by content (holding, verify, restore of files) takes `kind = 'file'`
entries only, by their `content_id`. A restore makes directories, links and
pipes, and gives every entry its mode and mtime (its owner when root
restores), a directory after what is in it; sockets and devices are left
out. The names of one file (hard links: one device and file number, more
than one link, the same content and attributes, not torn) are a set of the
version (`Entries.link_group`, numbered in `LinkGroups` and never numbered
again, kept from the version before while the set is as it was;
`link_groups` in `src/db/sqlite.rs`); a carried name of a set is a name of
the file its cache row last saw, so it keeps a set of one name read, and
keeps another file from taking the set's number. Within a run, a name of
a file of more than one name is given the content of another name without
a read (`LinkedReads` in `src/engine/run.rs`, not with `--rehash`) only
when both looks were not racy, the read was not torn, and the two agree
(signature and attributes). Concurrent cache misses for names of the same
file wait for the first reader. A file is kept from its first read until all
its names were seen (read or given it), at most 65,536 at once. A restore goes through
the names of a content one set at a time, and gives a name the file of the
first name of its set it put in place on that volume (`Output::link`: the
file held open, linked in the staging, checked to be that file, put in
place like a file), and writes it apart where it cannot.

Each regular file names a row in `Contents`. Its ordered `ContentChunks`
manifest covers its size with dense sequence numbers and contiguous offsets.
`Chunks` deduplicates by keyed hash. A chunk can have several `Encodings`,
each with its own encoding digest, pack key and sequence number. `PackEntries`
maps each encoding to its byte range in every pack that contains it. Reclaiming
a pack preserves the encodings and wraps that another pack still uses. The
catalog checks manifests, pack extents and key wraps before verification or
publication.

A destination holds only what the catalog records. A chunk is held when at
least one pack containing an encoding has a counted `PackCopies` row there.
A version is held in `HeldVersions` once
every distinct chunk of its file contents is covered. A run checks new
entries against the preceding version's holding when it can and checks full
coverage when it cannot. A new copy or a skipped destination marks holdings
for a history check when that destination is next admitted. Repair also
checks earlier versions.
`VersionSeals` requires `acked_gen >= seal_gen`. The threshold covers the
version's `needs_gen` and, for each chunk, the earliest generation that records
a usable copy there. An incremental calculation can conservatively raise
that threshold. A confirmed loss removes holding for versions it uncovers and
raises the threshold for surviving copies when needed, in the loss transaction.
A run that finds a pack gone or damaged while copying it says so, holds
nothing new there in that run, still publishes there, and leaves the record
to `verify --repair`. Until then the next run and the seals of earlier
versions still go by the record.

Run and repair count copies only after an intent, a create or confirmation,
and a catalog commit. `propose_pack` records the pack map, encodings, keys,
wraps and initial `WriteIntents` together. `engine::write::write_pack` creates
or confirms the pack and records its copy against the attempt number. Before
further writes, reconciliation counts a matching pack after confirmation,
discards an absent attempt, and records a foreign object as a conflict. An
uncertain read preserves the intent and its keys. The confirmation of a pack
that reads back whole and equal is a create again on a disk, which syncs it,
and that read itself at S3, where a complete read confirms a durable object
(`BlobStore::complete_read_confirms_durable`): the pack is not sent again. Run admits destinations,
reconciles writes and resumes publications before scanning. Its pack writer
drains during the scan, and an interrupted scan leaves no version. A pack with no remaining
copy or intent is removed with its unused encodings and wraps when eligible
for reclamation.

Archival deletion has its own `DeleteIntents` journal. A bounded batch of
typed pack, head, manifest or piece keys is committed with its destination
marker, attempt and barrier before the store is touched. Pending rows survive
denial and uncertain proof; only confirmed absence settles a row. A settled
pack copy is `deleted` until its map is removed. A removed destination's
intents become inactive, and recovery drops them in pages with the retiring
rows. Run and repair do not dispatch archival deletes.
A complete, well-formed provider listing that falsely reports absence cannot
be detected by the deletion check. A writer that can rename within a disk
destination can replace an object between inspection and unlink; deletion
never follows a link or removes a directory.
Disk deletion records the reason for each unconfirmed object on its journal
row. A missing object parent confirms absence only after its nearest existing
ancestor is synced and the path is checked again from the pinned namespace.
An edit preserves another marker's pending pack deletion when the removed
destination holds a counted copy of that pack. Pending head or catalog object
deletes do not fence an unrelated destination edit.
The archival journal allocates cleanup attempts from a persistent counter.
Recording a new attempt deactivates an older pending intent for the same
marker and object name in that transaction. Head cleanup runs under the lock
after publication settlement. It checks both retained heads and the distinct
manifest and piece objects of their local closures at the destination before
resuming or recording a head delete. A confirmed remote loss distrusts both
closures and requires a fresh publication; an uncertain read leaves older
heads in place. Only authenticated heads below the older witness are deleted.
An authenticated head between the witnesses raises the publication barrier
and gets another acknowledgment before deletion. Invalid heads stay in place.

Before sealing a missing chunk from source, run looks for a counted copy in
the catalog. Backfill tries counted locations in destination order, then
pack order within each destination, and plans each pack once per reader
and target. Repair pages counted packs by their first admitted holder in
destination order, then by pack ID. Both take a pack whole when the target
needs more than half its bytes. For a whole selection, both try counted
holders in destination order until a whole read succeeds, then read ranges
for the chunks still owed. Backfill starts with the holder that selected
the pack. It gives a verified whole pack a fresh salt. Repair gives every
counted whole transfer a fresh salt. Only exact write-intent reconciliation
may confirm a pack at its old name.
For partial selections, both read the needed encodings in merged ranges,
check each encoding digest, and batch verified encodings under a fresh salt.
Repair records late losses in scratch and revisits packs that could cover
the affected destination. An uncertain read excludes that holder from
new holdings for the repair. A planned write can confirm identical bytes
already at its intended name.
After counted reads and late-loss revisits, repair visits each retiring pack
once for live chunks an active destination still lacks and has not already
batched. It tries retiring holders in destination order until a whole pack
verifies, then batches only the needed chunks under fresh salts. A failed
retiring read changes no copy record, and a holder with an uncertain read (of
its marker or of any object) is no reader for the rest of that repair, in this
pass as in the others. A counted whole transfer batches needed
live chunks under fresh salts at a destination with a retiring row for that
pack. An intact orphan with no such debt is left off record; repair uses only
an existence check for that decision.
A found pack without a counted copy at its destination, including an orphaned
map pinned by an intent or conflict, supplies only live missing chunks in
fresh-salted packs. Repair leaves its old object and map as fallback and
finishes checked replacements before probing another object. Only exact
write-intent reconciliation counts a found pack by its old name.
A conflicting object stays in place and on record, and the same
encodings are proposed again under a fresh pack name. `verify --repair` searches for pack objects with neither a counted copy nor
a write intent, such as packs left on a destination that was removed and
added again. Prune inventories objects for known orphan maps when it applies
a retention rule.
Verification pages through pack copies and owed chunks. The size check reads
a mismatched object before treating the length as damage.
`--deep` hashes the whole pack. A sink error or an uncertain read preserves
the record. A failed range needs confirmation from a whole-object check
before repair can record damage. At a writable destination, repair salvages
intact encodings still needed there. After confirmed damage it takes the
copy off record even if it could not salvage it, then continues with the
remaining copies and debt. Verification also checks counted copies that no
version uses.

The engine reaches a destination only through `BlobStore` and typed
`ObjectKey`s. The backend builds the path or object name from the key.
`ObjectKey::Pack` carries the pack's BLAKE3 digest and length. Both backends
name packs under `packs/<shard>/<hash>`. `create_spooled` checks the bytes
against the key before writing and creates or confirms the object.
`read_pack` and `check_pack` compare the whole object before it can be passed
on or counted. `get_whole_into` gives `OtherLength` when the length shows
damage and `SinkFailed` when writing to the sink fails, which says nothing
about the copy. The filesystem backend syncs the object and the directories
that give it its name. Backends pass the contract tests in
`src/storage/contract.rs`. `head`, `highest` and `list_packs` fail when they
cannot give a complete answer.
A destination string is classified by `DestinationKind::of_target`.
A store is opened under the backup's `Namespace`
(derived from its public key); the filesystem backend never makes the
destination's own directory or the namespace in it (`new` and `edit` do), and
a missing one is a disk that is not mounted: an error for a look as for a
write, never "absent". A local destination is enrolled when it is added
(`engine::destination::enroll`: its marker names a random identity, which
the catalog records) and admitted before a run or a repair trusts its records
or writes there (`admit`: the namespace held open for the command, the marker
the one on record, the highest head fenced against the floor and raising
it, and the temporary files that stopped writes left in its `.tmp` swept,
`sweep_exclusive`); one that is refused is a failed destination, never "absent", and gains
no holding. The one exception is `run --allow-absent` (rotated disks): a disk refused
only for the typed `storage::NotMounted` (nothing at its path, or its directory with
nothing mounted on it and no entry of the namespace; never a file, a link or a
mounted volume without the namespace) is reported as `DestinationOutcome::Absent`
with its newest sealed version (`SqliteCatalog::latest_sealed`), still left out and
marked `pack_hold_dirty`; with the flag the command line fails a run when no
destination seals its version (none configured or all detached too) and, as
without it, when another destination failed. `status --allow-behind` waives one
reason only, that a destination (enrolled, not detached) does not seal the latest
version, while the newest version it seals is recent enough and not dated more than
`CLOCK_TOLERANCE` ahead of the clock and another one seals the latest; every other
reason stands. Whether something is mounted is `utils::stat::mounted_on`: the mount
root flag on Linux (no flag is an error, never "nothing mounted"), the mount's name
and then the device against the directory above on macOS and FreeBSD. The fence is one rule, `destination::judge`, from the head's
digest, the floor and `head_evidence` alone (an image commitment once the
head is authenticated): no head or one below the floor is rolled back,
another at the floor replaced, above it only a head this catalog made or of
the catalog it was recovered from. A head above the floor that this catalog
did not publish (`destination::newer_head`: another catalog, or whoever
holds the backup's keys, published there) refuses that destination like any
other refusal, and the run goes on with the others; only when no destination
is admitted and one at least was refused for such a head does `run` stop
before its scan (`ready_targets`, before the skipped-files log is reset and
the scan scratch made), record no version, publish no pack or catalog
anywhere and say why; its setup (lock, key cache) and an attempt to admit
each destination (as far as it got: marker and head read, the S3
create-only probe) ran before. An
admitted destination's reconciliation and resumed publication can complete
before a local setup error stops the run (idempotent work the next run would
do). An object in the place of a head that is not one is refused by
admission with the error of the read or the tag; plain `verify` shows it as
`NOT A HEAD` with advice. `--dry-run` reads no destination. `run`
reports the generation on record at each destination it supplied. Below a destination's own directory nothing is opened through a
link: a link there is not an object. Heads, catalog manifests, catalog pieces and
the destination marker are written only with `create_spooled`, which never
replaces an object (`AlreadyThere`). The marker (`engine::published`) and
head (`catalog_pages::head`) are tagged with the catalog key. A head is
named by generation. A manifest or piece is named by the BLAKE3 of its
sealed bytes. Its typed key carries the hash and length
(`ObjectKey::CatalogManifest`, `ObjectKey::CatalogPiece`).

An S3 destination (`storage::s3`, on s3m-core) is a target
`s3://host/bucket/prefix`, kept in its canonical spelling, whose host is
looked up in s3m's `config.yml` (`open::config_file`; in tests the loopback
bucket `mock::shared`). It is enrolled like a disk, after
`prove_create_only` (the provider must refuse a second conditional PUT;
a completion is refused, conclusively ignored, or unknown. A proved refusal
permits archival multipart uploads only on this store and its clones this
command, for digest-named blobs longer than `PART`. An acknowledged overwrite
takes that permission away for the rest of the command, also for an upload on
its way (checked before each completion); unknown fails the proof.
Without permission, use one conditional PUT, at most `MAX_PART`.
The probe is `<root>.tmp/probe-<hex>` except at R2 below, swept at admission with
the uploads of stopped writes; the routine keys need no delete: an abort
or probe delete refused by an access denial of the keys (403 `AccessDenied`,
`error::Kind::of_denial`) ends that part of the sweep without an error, with
a debug line, while keys that are not taken, an expired token, a clock too
far off or a missing bucket stay the sweep's error, and a probe delete
answered 404 is done only when the bucket is there), proved so again when `run` or `verify
--repair` admits it, before anything is written there, and checked against the destinations on
record by its `Place` (the origin and the whole path its client sends to).
After admission in `run` or `verify --repair`, S3 requests share one
three-minute connection-outage clock per store and its clones. Ordinary server
answers clear the clock (a request-timeout answer and the diagnostic HEAD
do not). The deadline bounds starting extra attempts, not finishing them:
the last attempt can run past it. After expiry, a request already past its
ordinary tries stops retrying on a continued loss; new requests still get their
ordinary tries. A pack goes to its destinations in batches of up to four
at the same time, each drained before the next batch starts. The next
pack waits until all destinations for this one have stored it or failed,
so a retry still slows the run. The run records the version after the pack
writes. The command warns once per outage unless
`-q`, when it grants the first retry beyond the ordinary tries. Admission,
other commands and other failures keep their ordinary retry rules.
A HEAD 403 with a readable server date more than 15 minutes from the
request clock, or a `RequestTimeTooSkewed` refusal, gives clock advice
without changing the refusal's classification.
A stored target is never printed: messages name a destination by
`storage::label` (an S3 target by its canonical spelling, anything that may
name S3 by its number), and `start` refuses a value that may name S3 where
a path is taken. A destination on record that may name S3 and is not
enrolled holds no records (`holds_records`). `recover` binds to an S3
destination by its canonical target (`Binding::Remote`), probes the other S3
rows by their markers, and detaches a row as `detached-s3:<id>`; a detached
row is taken back only at a place of the kind it was.

Each worker handles one chunk at a time and at most one pack under
construction. Pack and manifest spools keep memory bounded as file sizes
grow. Ordinary spools, including pack copies and fetched ranges, spill above
4 MiB by default. The scan fetches ranges before it claims a chunk.
The best-effort merge places whole partial packs in first-fit decreasing size order and never splits them.
New packs target 32 MiB. A builder reserves space from the process-wide
256 MiB budget for pack bodies, including those ready to send, or starts
on disk. Scratch also holds unencrypted chunk hashes and lengths for
manifests. Spools on disk use unnamed files under `--temp-dir` (the
configuration directory by default; system temp for readers who do not
own both the directory and the catalog).
`Scratch::ready` checks the directory before work starts. The spool computes
the stored-byte digest as it writes. Pack copies stream through the spool.
Restore prefetches one merged range or a pack that shares no still-needed
chunks with the pack it is decoding. Each spool spills above 4 MiB.
Run, repair and restore make a private
`.backup-scratch-*` directory in `--temp-dir` or the default base (see ownership below)
when they first need a plan. They remove it when done. Restore removes it
before settling directory attributes. A killed command can leave its
directory behind. The next restore, run or repair reports existing entries
with a nonempty suffix in its temporary base and leaves them in place.
In the configuration directory only, silently skip
`.backup-scratch-prune-<valid backup name>` (the canary journal). Elsewhere
the same name is ordinary scratch. Live text prune without `-q` reports
canary waits with their retry times. Point to manual cleanup for unreadable
entries or unfinished attempts other than the waits reported at those
markers this pass. Successful receipts stay silently for reuse. A run
skips those entries directly inside the configuration directory or its
selected temporary base. A run records its scan through one connection to a
private scan database in scratch. It unlinks the database once opened and
tries to remove the directory before walking the sources. If the filesystem
keeps a name until SQLite closes, the walk silently skips the live directory
by device and file number, and cleanup removes it once it is empty.
Scratch cleanup checks the files through the held
directory descriptor and removes only the database it created, but SQLite
opens the plan by path, as the catalog and the key cache are opened by path
in the configuration directory: the temporary base, the configuration directory
and the directories above them must be writable only by the user (a sticky
`/tmp` is fine), or whoever can rename them can redirect what is opened.
An out-of-space catalog or scratch database error names the configuration
or temporary directory on this machine, not a destination. `SQLITE_FULL`
while planning a publication may instead be from SQLite's own temporary
directory. A run says no new version was
recorded only when it has not completed the version transaction.

`engine::catalog_pages` seals pieces and manifests with version-2 framing
from `utils::sealing`: a zstd stream in authenticated 64 KiB frames under a
fresh wrapped key. The wrap and frame context bind the object kind and
namespace, with the piece identity or the manifest's marker and generation.
The frame nonce has an 11-byte big-endian counter starting at zero and a
final byte that is 1 for the last frame and 0 otherwise. The opener checks
the zstd header and keeps its output apart until `finish` succeeds. A framing
change requires a new framing version. The known-answer fixtures keep their
original framing and key wrap context.

`recover` (`engine::recover`) reads the marker, selected head, manifest
and pieces from the selected destination. For S3 it also probes the other
S3 destinations' markers to check bindings. `catalog_pages::recovery::assemble`
checks the manifest and both fetch bounds, groups its runs by piece on disk,
reads each mapped piece once, and writes its slots into the image in
`new`'s staging. It checks image length, hash and head commitment before
SQLite opens it. `adopt_recovered` rebinds the source by its marker, records
its head and image commitment, preserves floors and clears credit and pending
attempts. A sibling of the recovered generation can be admitted by that image
commitment. `Found::reopen`, once staged and again after the answer, opens
the source afresh from where the catalog records it (path or S3 target),
never through the store held so far: a disk's namespace must be the
directory held when it was read (device and file number, its parent too),
and its marker, read whole with one GET (no HEAD), the one staged, by the
shared pure rule `destination::judge_marker` (`marked_as_on_record`, for
admission and verify, keeps its own reads and words); what follows, the
selected head last, goes through that opening. A failure is `Unconfirmed`
(could not be read, or is not the one read; no `edit` advice). It also
rechecks the other bindings (disk aliases, S3 probes).
Recovery writes nothing at the destination. A head below `--at-least` is
refused before staging. Once staged, `Found::witnesses` reads the newest
head of every witness: each other destination on record in the recovered
catalog, enrolled and attached, at its recorded place (`marked`: an S3 one
by its target, a disk only where its path holds the namespace), with the
marker on record and an authenticated newest object, each under
`WITNESS_WAIT` (30 seconds: the wait for a witness, not the process; a read
stuck on a hung mount keeps its blocking thread and the runtime waits for it
at exit, after the result is printed); a newer one, or another catalog at
the same generation (`Witnessed::Other`), refuses a recovery without
`--generation`, with or without `--at-least` (`uncontradicted`, the typed
`Contradicted`, which carries the rolled-back and replaced witnesses so the
command line tells them before the refusal); one that cannot be reached,
answers too late, holds another destination's marker or does not
authenticate is not checked, never fatal. What is about to be trusted
(`Trusted`) goes to the `confirm` closure; once it confirms,
`Found::still_as_staged` looks again, in order: `reopen` (the source afresh
and the bindings), the witnesses without `--generation` (nothing asked
again), then `final_check` last, with nothing that waits on a destination
before `put_in_place`. These are observations at different times, not one
view of the stores and the install. It refuses exactly when the source
cannot be opened afresh or read, or is another namespace or marker; a
binding changed; without `--generation`, a witness holds a newer catalog or
another one at the same generation; or the selected head is gone or another
(or, without `--generation`, a newer one is there). A failure installs
nothing and carries the context `AfterAnswer` ("Nothing was installed ...
Run the recovery again") over its reason, but for `Unconfirmed`, which says
that itself. A witness found rolled back or replaced only in that look, not
as told before the answer, does not refuse and is told on stderr (also with
`-q`) whether it installs (`Recovered::damaged`), refuses
(`AfterAnswer::damaged`) or the installation then fails (`InstallFailed`,
which shows the installation's error and causes as they are). The command line
decides in `confirm_on` (output and terminal injected): a rolled-back or
replaced witness is told on stderr always; when asking, the report goes to
the `/dev/tty` handle the question is written to (a failed write is no
confirmation) and to stdout unless that is a terminal (not repeated there,
whichever terminal it is), typed-ahead input is
flushed (`tcflush`) right before the question, and only `yes` installs;
once `--at-least` is reached nothing is asked and the report goes to stdout
unless `-q`. Tests confirm through `recover::CONFIRMED`, beside the phrase
closure.
Recovery checks that the selected authenticated head still exists before
installing the image. A default recovery follows higher authenticated heads
and refuses an absent or lower final listing; an explicit generation is refused
if its head is gone. A read error is reported as an unconfirmed head. It allows
at most three advances. A staging guard removes the catalog when recovery is
cancelled; ordinary failed attempts report removal errors.
A detached destination is taken back, with
its records, by `edit --to` of the disk with its marker
(`SqliteCatalog::set_destinations`). A disk on record at a path that may name
S3 (an earlier release took it) with records of any kind is not given up in an
edit that adds a destination unless the path added has its marker
(`unmoved_disk`), and an edit that gives one up never adds a destination on
record (`no_move_onto_a_destination`).

`restore` (`src/engine/restore`) opens the catalog read-only and shares its
reader lock. It
resolves the version and the files before the mnemonic is asked for, and checks
the mnemonic against the catalog's public key before fetching a pack range
or creating output. The indexed plan groups chunks by pack in the scratch database and avoids SQLite temporary b-trees.
Restore streams a whole pack when it needs more than half, or merges nearby
ranges otherwise. An incomplete read is retried by encoding on the same
source. The restore queue ranks counted locations by destination before pack
priority, moving failed connections behind reachable destinations. Off-record
reads follow the counted locations. Restore checks each encoding digest and
chunk id, sets the staged file to its full length and skips writes for zero
chunks. It keeps up to 16 staged files open and reopens them by their recorded
identities. There can be one parked staged file per distinct content still in
progress, up to the number of distinct contents selected. An interrupted
restore can leave these private staging directories behind.
When an unfinished restore sees a newer catalog, it keeps its open sources by
marker identity and kind, and tries only newly recorded copy rows. It trusts
the marker identities in the catalog it opens without reading markers again.
A destination renamed or replaced during a restore can make a file
fail authentication, but cannot yield wrong content. Local and authenticated
replans share a limit of three. It considers open sources' newest heads first
and keeps trying an image that adds no work within that limit. A lost staged
seed deliberately replays its counted and retiring readers. Holder attempts,
off-record attempts and their copy fingerprints live in scratch; the catalog
snapshot is released before destination reads. A replan keeps locations for
completed chunks of unfinished files so a lost seed can replay them. Rebasing
clears the numeric pack key cache before keys from the new image are used.
The staged file is published after a sequential read matches its keyed hash
to the content id. Other files of that content are copied from it and checked
again. Entries are written only through `restore::output` (`Output::stage`, `Staged::publish`,
`make_directory`, `make_special`, `settle_directory`; a file is made,
filled and given its attributes in a private directory of the restore in its
own directory (`Output::staging_in`, removed before directories are settled),
and a temporary file that is not published is removed), which works relative to the opened
`--into` directory, never follows a link below it, never writes into a
directory of the backup or replaces a link that leads to one (known by device
and file number), and never replaces what exists unless `--overwrite` is given
(then a file, a link, or a pipe where a pipe is recorded, by a rename).
Without it, a file, a link or a pipe is put in place by a rename that does
not replace (`renameat_with` and `NOREPLACE` on Linux and macOS), or by a
hard link and the removal of the temporary name where the system (FreeBSD)
or the filesystem has no such rename (`Output::put_in_place`); that
fallback, and on every system the link in the staging that gives a file
another name of its set (`Output::link`), can leave a second name of a file
when a restore is killed.
Without it, nothing that exists is changed (its content, mode, owner,
modification time and names), but a selected directory of the restorer's
own (root: the recorded owner's or root's), which is settled like one the
restore made; an existing `--into` that stands for the source `/` is used
as it is and never settled. Reading a file to compare it can move its
access time, linking a missing name of a set to the file there moves that
file's link count and change time, and making or removing entries moves a
directory's times. A file, a link or a pipe that exists is in place only
when it already is what the restore would have made there
(`restore::existing`, `as_restored`, the time to the nanosecond): its
attributes as a restore gives them and, for a file, its number of names
those of its set among the selected names that lead to it, then its
content read once from a descriptor opened (by name, without following a
link, with `O_NONBLOCK`, without taking a terminal) and checked to be the
regular file looked at, and compared by the keyed digest
(`Output::examine`, `Output::keep`); it is used for the other names of its
content, so nothing is fetched for it. Anything else, a file the restorer
may not read included, is left alone and reported. The tree below
`--into` has to stay as it is while a restore runs: the restore holds
descriptors, not the way to them, so a directory another user moves
elsewhere takes what is restored into it along, and a restore into a
directory others can write is not protected against them.

`export` (`src/engine/export`) writes a browse-only copy of a backup's history:
a new SQLite file with a schema and a format number of its own (`build`),
made from one snapshot of the catalog. It opens the catalog with
`open_to_read` (the shared reader lock, no writer lock: an ordinary run goes
on; 1 with rollback advice when its first read still finds a hot journal,
75 when it reaches the reader lock while a migrating or recovering writer
holds it exclusively; neither creates the export) and builds the export in a
private scratch directory through `open_work`, in one transaction, reading
the entries through `idx_entries_path_history` a row at a time with no
temporary b-tree (its plan test). Only columns `inventory` marks exported go
in: no key, wrap, content or chunk id, pack name, marker identity,
namespace, owner, inode or device number, and nothing of what the catalog
records of a destination's address (a destination is its number and kind,
with its pack totals in a full export and 0 in a one-version one). The
names, paths and link targets of the user's files are exported as they are
(whatever they spell, a destination's path included), as bytes with
`escaped_path`'s spelling beside those that differ; the warning and the
README say so, and what sizes and times tell. The inventory test reads
`pragma_table_xinfo`, generated columns included. The output (and a key
file the export makes) is `export::made::Made`: made through a descriptor
of its directory, new, given mode 0600 whatever the umask, never replacing what exists, synced with
that directory, and on a failure removed only through it after the name's
device and file number match the file still held open (a name that leads
elsewhere is left and reported; the window between that check and the
unlink is documented there). A key made for the export is given through the
caller's `give_key`, inside the engine, so a key that cannot be given
removes the export by the same rule. By default it is sealed (`seal`) to a view key: 32 random bytes
unrelated to the mnemonic (`key`), made per export and printed once, or kept
in an owner-only key file. The envelope is `backupV\0 ‖ 1 ‖ salt`, then the
frames of `utils::sealing` (`compressed_frames`, shared with blobs, whose
bytes it leaves as they were) under HKDF-SHA256 of the view key and salt, the
header as associated data; `tests/fixtures/export/sealed-1.kat` pins it.
`unseal` (`export::unseal`) streams a sealed export through
`seal::open_into` (the shared `Unframer`) into a `Made` file, checks its
SQLite header for the export's `application_id` and format (the marks alone:
a view key seals as well as it opens), and removes it on any failure it
returns from (a killed `export` or `unseal` leaves what it wrote); it needs no configuration directory (`start` does not make
one for it), backup or lock. No command reads an export as a catalog.

The backup's X25519 keypair, naming key and catalog key are derived from its
mnemonic with HKDF-SHA256 over the BIP-39 seed. The labels stay fixed. Random
pack keys are wrapped to every recipient being added or active and stored as
wraps in the catalog.
The catalog holds each recipient's public key. `{name}.wkey` (`src/engine/wkey.rs`) caches
the naming key and the catalog key, bound to the founding public key, written to a new
file and renamed under the lock; only a missing cache is a miss, and a run never
scans a `.wkey` of the configuration directory. Catalog tags (`utils::tag`) are
keyed BLAKE3 over length-prefixed fields and are compared only through their
own `verify`.

A backup has at most 16 recipients (`MAX_RECIPIENTS`), each with a phrase of
its own; every recipient is a co-owner, never a reader. The strings are in
`utils::recipient` (the recipient string `backup-recipient-`, a public key and
a 4-byte check; the backup reference `backup-ref-`, the founding public key, a
16-byte commitment to the naming and catalog keys, and a check; neither is
secret, neither is taken for the other, and a refusal never quotes what was
given), the slot in `catalog_pages::slot` (186 bytes: the naming key and the
catalog key wrapped to the recipient, bound to the namespace; it names no
recipient), the rows in `db::sqlite::recipients` (`Recipients.state` and
`slot`, catalog format 46) and the commands in `engine::recipients` (`add`,
`remove`, `unlock`, `listing`, `reference`) and `backup recipient`
(`src/cli/actions/recipient.rs`). The founding recipient is the row without a
slot: it is `Config.public_key`, always `active`, and cannot be removed.
Another row is `adding` (its slot made, its wraps being written; new pack keys
are wrapped to it, heads carry no slot for it), `active` (owed a wrap of every
live key, `check` refuses a catalog where one lacks it; every publication is
sealed to it and carries its slot), or `removing` (given nothing new, its
wraps being deleted). A new pack key is wrapped to every `adding` or `active`
recipient (`WRAP_RECIPIENTS`); a publication is sealed to the `active` ones,
the founding one first, with the slots of the others in `recipient_id` order
(`publication_recipients`, read once when the attempt is made). An add asks
for the phrase of an active recipient (never the new one's), makes the row,
rewraps a `PAGE` (1,024) of live keys per transaction, and activates once no
live key lacks a wrap (`FIRST_UNWRAPPED`); activation owes every enrolled,
attached destination a fresh publication and cancels every pending attempt.
A removal asks for no phrase, sets `removing` (cancelling pending attempts
when the row was active), deletes the wraps a page of keys at a time, then the
row. Each step is one transaction; the same command resumes a stopped one, and
a removal of an `adding` row abandons the add. Removing is not revocation
(`NOT_REVOCATION`): never word it as more. A publication's head is made once
with the slots of its attempt and kept as made; resume sends the kept bytes
only (a head made again from the catalog could carry other slots), so a change
of recipients gives up pending attempts rather than resending them. The phrases
accepted: `recipients::unlock` (key cache, `run`, `verify --repair`, `prune`,
`edit`, `restore`) takes the founding phrase (its public key compared byte for
byte with `Config.public_key`) or the phrase of an `active` recipient, whose
slot gives the keys; `adding` and `removing` are refused by name. `edit
--add-recipient` takes an active recipient's phrase and checks it against the
key cache when there is one. `recover` takes the founding phrase without
`--reference`; with it, the founding phrase (checked against the reference)
or a recipient's, whose slot in the head (`unauthenticated_slots`, before the
tag) must open and give the keys the reference commits to, and whose row in
the recovered catalog must be active with a slot that gives the same keys.

Catalog commits are synced to disk (`synchronous = FULL`, `fullfsync`): the
pack write is on record before the object is put, and a copy counts only by
the commit that records it.

The catalog is published (`engine::publish`) at the end of a run or repair
when an admitted destination owes one (`owed_publication`: credit below a
change of copies or a completed version, or a fresh publication required).
`reserve_paged_generation` burns a generation above the counter and the
admitted heads without making debt. `paged_snapshot_into` makes one checked
SQLite image with 4 KiB pages and no auto-vacuum. `Frozen::hash` hashes the
image and every physical page, including freelist pages. `Plans::build`
compares slots against each distinct credited map and batches selected
pages in ascending order into pieces up to 4 MiB. Every page sealed is
checked against the first pass. Plans and page hashes are kept on disk.
The manifest maps the entire image, with at most twice its length in piece
plaintext and twice the fresh piece count. `selection::compact` repacks
live pages from inherited pieces to meet those bounds.

`record_paged_publication` records each manifest, state digest, head and
reuse baseline, and the generation's shared image commitment. The private
`.{name}.publish` directory keeps the synced pending heads, manifests and
pieces and the state files of pending and credited generations. A pending
head is kept as it was made (`{generation}.{dest}.head`): resume sends
those bytes once their BLAKE3 matches the digest the attempt recorded,
never a head made again from the catalog, whose recipients can change in
the meantime. `send_piece`
reads and hashes shared kept ciphertext once and sends it with up to four
creates in flight. After the pieces, up to four destinations at a time
confirm their manifest, prove inherited pieces when required, and confirm
their head before `acknowledge` raises the floor and gives credit with the
state digest. A conflicting object stays where it is and a later
publication takes a new generation. `resume` follows pack reconciliation,
checking the kept bytes and any exact credited baseline before retrying.
Missing, invalid or linked kept bytes abandon the attempt. An unreadable
file holds back its destination. Missing or invalid credited evidence
requires a fresh publication. `state::sweep` removes obsolete local files
after a resume, publication or destination edit. The cleanup runs under the
lock through `Recorder::call` for resume and publication, and inline through
`Recorder::call_inline` for edit. A run skips that directory,
and `new` refuses a name that has one. Prune can reclaim old published
objects after it proves the retained closures.

`prune` takes the writer lock before opening the catalog. It pins every
configured destination, authenticates its marker and fences its tip. It uses
the catalog key from the cache or derives it in memory. S3 uses each
destination's ordinary s3m config unless given a private `--s3-admin-config`
with a different access key ID at the same place for every S3 host; a bad
override never falls back. The pruning host needs the usable routine config
too, for comparison. Both AWS credential override variables must be
unset, even if their value would be empty. A separate key adds protection
only where grants can leave archival delete out of the routine key
(AWS IAM, for example) and the delete-capable key stays off the backup
host. Routine writes still require get and list. A separate key adds nothing
where all writers can delete. A stolen S3 key cannot decrypt backup contents;
metadata such as counts and sizes remains visible. Bucket Object Lock protects
retained versions from deletion. One key suffices; the separate key is optional.
Prune examines at most 64 candidate heads at or above the recorded floor
and requires manual removal if all 64 are conclusively invalid and more
candidates remain.
Before `already_clean`, a canary at any destination or a writable open,
`Admitted::check_buckets` checks all S3 buckets. Outside R2 only versioning
never set, MFA Delete absent and Object Lock off allow key-only deletion.
`storage::s3::versioning` reads `GetBucketVersioning` with strict status;
Enabled with MFA Delete absent or disabled uses version-qualified deletes;
Suspended, MFA Delete enabled and contradictory answers refuse preflight.
Prune rechecks the recorded retention
and bucket settings before each bucket's canary and again after the marker
and tip fence, before opening the catalog to write.
Before committing new retention, prune proves deletion with a journaled canary at
every destination, including the S3 Object Lock and version checks, and
rechecks the markers and tips. A read-only check can finish a prune that has
no committed work, retention changes, or aged unpinned catalog objects
without sending a create or delete.
Key-only prune accepts a conclusively ignored completion at its canary,
with the same journaled bytes and unchanged delete proof. A new versioned
canary challenge first requires a refused completion at a temporary name;
leave that probe to the lifecycle rule rather than send a key-only delete.
Resuming a bound canary or reusing a receipt does not grant permission for
multipart uploads. The object, upload and version listing readers allow only
the exact `ServerSideEncryptionEnabled` field as an inert text extension,
once at the top of a page, without attributes or children.

For enabled buckets inspect the complete head history even before that
return. `preflight::qualified::prove` supplies the gate to both cleanup
passes. Require the routine grants and `s3:GetBucketVersioning`,
`s3:GetBucketObjectLockConfiguration`, `s3:ListBucketVersions`,
`s3:GetObjectVersion`, `s3:DeleteObjectVersion` and, when locked,
`s3:GetObjectRetention` and `s3:GetObjectLegalHold`. With a bucket default
allow short `s3:PutObjectRetention` only at `packs/*/*.canary` under the
namespace: 60 seconds COMPLIANCE, synchronized clock, never bypass. Keep
the synced journal; success receipts last 48 hours under identical bindings.
Recheck settings and marker, ID, digest and locks before dispatch; no
key-only fallback. Ambiguous history (markers, extra versions, null IDs)
needs manual review and is never cleared. `prune --abandon-delete DESTINATION
ATTEMPT` cancels parked receipts under lock without any delete, never a
retiring copy. Ordinary prune alone settles an absent pack after complete
empty history, ordinary listing and HEAD 404, survivor proof and fence;
`PackRetirements::settle_absent` checks the exact retirement generation and
barrier in the same pass, with no outstanding write. Count it separately
from removed bytes. Count a dispatched versioned delete as removed when
confirmed, even on resume. Retiring work can block new retention. Repair is unchanged.

`S3Store::new` tells a direct Cloudflare R2
account endpoint once, from the URL s3m sends to, never the host alias
(`storage::s3::r2::Mode`: https, standard port, the 32 hex digits of the
account followed by `.r2.cloudflarestorage.com`, only the bucket in the
path). At R2 alone, probes and the canary go under `<prefix>.tmp/<namespace>/`
(`<namespace>.tmp/` without a prefix), outside a rule on `<prefix>/`.
The `Place` checks in `new` and `edit` reserve the temporary prefix too.
`prove_create_only` accepts 409 `ObjectLockedByBucketPolicy` on the
second PUT and completion, never the first probe create. The lock refusal
does not prove the completion condition; an accepted challenge still fails.
On an archival
PUT or completion, compare the object on that refusal as on a 412: a
lost answer can leave the right bytes under a lock. Enrollment and write
admission report a locked probe as a warning unless `-q` is set.
The sweep lists uploads in both places and leaves a locked
upload or probe with a debug line, without failing or counting it.
Before a clean return as before a canary, `check_prune_bucket`
requires 403 `AccessDenied` in checked XML to both the Object Lock and
versioning reads there, never `Lock::Off`. No recorded retention passes.
At R2 `x-amz-version-id` identifies an upload on a PUT, completion or
read, including XML reads. A delete marker or a version signal on a
delete is still refused. On never-versioned stores the canary PUT refuses a version
ID. R2 deletes are final by contract: only there is the canary history
listing omitted, never the checked listing for current absence. A clean return says
deletion was not tested. R2 bucket rules are not read. A locked canary
keeps its journal (tags 11–13 instead of 8–10 for the old packs location;
refuse a mismatch, no migration), blocks a new policy and dependent pack
work, but allows independent cleanup elsewhere. A single-key lock refusal
or that code per key in a 200 delete result leaves that archival intent
pending, never confirmed. Continue dispatch and confirm only acknowledged,
absent siblings after the fence. A locked older head pins its whole catalog
closure, not packs. Pins share locked keys for
one invocation: do not resend them on another barrier pass. Report the
destination, a name and the count; the next prune proves and retries them.

Prune reconciles pack writes and resumes pending publications, then settles
earlier retirements and delete intents. With a positive rule it marks the
union of kept versions using one time, always keeps the latest completed
ID, checks counted coverage, repacks selected mixed copies and confirms their
baseline before committing retention. The expired IDs remain as pruned rows
to preserve interval endpoints. With a rule, prune also retires known orphan
objects listed at their recorded length, excluding packs pinned by a write
or active delete intent or by a live chunk without counted coverage.
The same transaction clears the orphan flag for those retirements. Repair
handles orphan maps whose objects were absent or could not be identified.
Each destination keeps enough counted data to restore the kept versions.
Prune publishes retirement barriers, removes
older heads, sweeps unreachable catalog objects, and proves retiring packs
can go. Each pass uses the same marker-pinned stores. If the survivor proof
requires newer retained catalogs, prune can repeat those stages within two
barrier publications per mark. Classify before settlement. Apart from R2,
require unsent, unconfirmed timed versioned attempts with pack intents
matching **all** retiring copies by hash and length (`only_dated_waits`).
The exception is pack cleanup actually withheld everywhere for a dated
head: `Config.prune_dated_head_wait` is a one-use digest of the marker
set, barriers, retiring packs and generations at all sites, and unsent
timed non-pack receipts including a head outside R2. The pinned R2 outlets
qualify by kind; their intents neither supply nor veto a dated wait.
A missing intent alone never qualifies. Consume
before settlement; a stop before the skip has no such record. Require
successful settlement, no remaining non-R2 work and each marker's pending
keys exactly its R2 lock refusals this invocation (both sets may be empty).
A remaining date defers selection; a confirmation alone is no known wait.
Recheck S3 fences and settings, enabled history and bound 48-hour receipts
immediately before the selection on both the first and settling paths.
Give the new mark its own publication budget and repeat
the closure and survivor proofs. A stopped pass resumes with fresh proof
even without a policy. A failure at one destination does not stop
another destination from cleaning up its catalog. A failed proof of credit
or surviving data keeps the pack deletes that depend on it pending.

`status` (`engine::status`, `SqliteCatalog::status`) reads the catalog alone
in one read transaction under the readers' lock: no destination, mnemonic
or scratch, and the catalog and the key cache are left unchanged (a first
reader can create the empty `{name}.read` and SQLite's side files). Per
destination it reports holding and the seal by the
`VersionSeals` rule, unconfirmed writes, conflicts, publication credit and
pending prune deletes. It counts owed chunks only at an enrolled destination
that is not detached and does not hold the latest version, in one indexed
aggregate over `Chunks`; at a destination that is detached or was never
enrolled all four coverage numbers are null in JSON, also where it holds the
version on record (`DestinationStatus::can_hold_records`). Ok means at least
one destination is configured, the latest completed version is sealed at
every destination, none is refused by its record alone
(`storage::refused_by_record`, the rule `Store::open` applies), none has a
credit without matching evidence (`SqliteCatalog::credited_in`, as `verify`
asks it), no destination has `publication_fresh` (stricter than `view`:
credit stays on a distrusted catalog until `verify --repair`, and every call
says so until a fresh publication is acknowledged), the version is not dated
more than `CLOCK_TOLERANCE` ahead of the clock, and it is not older than
`--max-age`, and no missing-mount unread roots are recorded for it (bounded
sample and count; not waived by `--allow-behind`): exit 0, else 1 after the reasons. A floor
with no credit and no retained head, in a catalog with a recovered
publication, is told as not published since the recovery, not as a
withdrawn credit. Text output escapes control characters
(`utils::format::escaped_text`). `--json` is a versioned interface
(`JSON_SCHEMA` 3) compared whole in a test. Count timed, overdue, held and
other pending deletes locally; canary waits appear only in prune.

`prune --dry-run` uses one read-only catalog snapshot and private scratch
(a `.backup-scratch-*` directory in the configuration directory; system temp
for root, foreign readers or an unwritable configuration; the mark of a
preview is a file there, as is the one a live prune makes before it decides
that nothing is to do).
It streams expired versions, pack candidates and repack input costs, recorded
work, the number of known orphan packs to look for, and the pins in available
local closure evidence. It opens no destination
and takes no writer lock. Live prune reports expired versions, deleted packs
and bytes, heads removed, catalog objects swept, and why work remains. Age
and R2 locks on archival deletes, dated version retention and expected
canary waits are successful deferrals. A legal hold takes precedence over
a date on the same object and fails prune (exit 1). Name the held object
and report independent dated waits too. Uncertain deletes also exit 1;
report them separately as due for recheck. Live `--json` reports the
summary even with `-q`. Without `-q`,
report the locked count and an example even on success. A locked canary,
a denied delete or a failed proof still fails. Unsettled work that needs
attention returns status 1, and a busy lock returns 75.

Each marker retains the local checked state of its two latest acknowledged
heads. `PublicationHeads.retained` selects them, and `closure_valid` is cleared
when credit or its local evidence is lost. A pending retention barrier makes
`owed_publication` select the marker until the older valid retained head covers
both `prune_barrier_gen` and its highest kept `seal_gen`. Such an attempt records
`prune_proof`; before its head is sent, the publisher reads and hashes every
piece inherited from its credited baseline. Resume uses the recorded flag.
The sweep keeps both retained state files and pending state, manifest and
piece files. A piece found missing or damaged there (`check_object`) gives that attempt
up, leaves no closure retained at the marker valid, and makes the next
publication a fresh one that inherits nothing; credit stays until
`verify --repair` withdraws it. An uncertain read leaves the attempt pending. Floors and exact head evidence remain on record.

The catalog sweep follows older-head dispatch. It checks
that every head left at a marker belongs to a retained, pending or pinned
locked closure, including names that typed inventory cannot classify.
It pins manifests and
pieces from the checked local state of both retained heads, pending attempts
and their exact reuse bases in indexed scratch. At R2, `sweep::locked`
pages pending head intents, checks the current lock refusals and authenticates
each head again before pinning its manifest and pieces. Publication cleanup
keeps older R2 states until the sweep accounts for every head. Without checked
state for the exact manifest, open it with a recipient's phrase, not the key
cache. An unresolved closure withholds the sweep and fails prune. A lock alone
does neither. Pins use family and hash,
regardless of a listing's length. A timestamped S3 inventory or no-follow
disk inventory supplies age; objects younger than `STAGING_IDLE` remain for
retry. An old object outside every pin gets a synced delete intent before
its family is dispatched. A stopped intent is checked against the current
pins and age again before dispatch.

Pack cleanup follows barrier publication, head cleanup and the catalog sweep
under the same lock. It takes the head report for the retained pair and fences
the marker and tip. A retiring copy can go only when the kept versions remain
held and sealed there, both retained heads there cover the retirement, and
every other configured marker has valid credit at least that old. Cleanup
uses the head cleanup proof for that exact pair, checks that the objects
are still present, and proves the closures again on a later invocation. It
selects one encoding from a counted copy recorded by the older head for each
live chunk in the retiring packs. The
selection is indexed in scratch and grouped by survivor pack. It checks
digests in merged ranges or in the whole pack when most of it is needed.
A later survivor raises the publication barrier for a later pass. A failed
range needs a whole-object check before cleanup can record a loss. A
confirmed loss leaves the retiring bytes and map for repair, which refills
holdings when it restores coverage. Uncertain reads leave the evidence and
bytes in place. A stopped pack intent needs the same proof again, and one
that fails the gate is given up with its reason. Pack dispatch sends the
proved intents by name. A settled copy is deleted on record and pins
nothing: once no other copy and no write of the pack is left, its map goes in
that transaction with the encodings and wraps nothing else uses. The barrier clears after the last retiring copy and pending
pack intent are settled. Run and repair do not send archival deletes.

Before an S3 destination is probed at enrollment, and on each write
admission after the marker and head fence, `storage::s3::lock` reads the
bucket's Object Lock configuration into that command's store. With Object
Lock on, PUT and each part carry signed SHA-256; initiation names the
algorithm and completion names each part's checksum. With no retention
on record, `403 AccessDenied` or `501 NotImplemented` allow ordinary
writes, not a conclusion that the lock is off. Other unreadable settings
refuse writes. Plain verify, recover and restore neither ask for the
bucket lock configuration nor write to a destination.

`new` and `edit --s3-retention TARGET MODE DAYS` set an S3 destination's
COMPLIANCE or GOVERNANCE retention (1–365 whole days);
`edit --clear-s3-retention TARGET` returns it to the bucket default, if any.
Format 47 records the pair in `Destinations`; the export leaves it out.
The setting follows its authenticated marker on a move, detachment or
reattachment unless the edit overrides it. Before probes or marker writes,
an edit fences a policy change (including a clear) against the row's floor
at the prospective location. An explicit setting needs Object Lock on and
a default in days must be of the same mode and no longer. A default in
years is used alone. An unconfirmed setting refuses writes, even probes;
prune uses the checked setting for repacks and publications.
A failed `new` names any S3 marker it left or may have left by its object
key and never sends a DELETE for it.
The mode and a date computed once per PUT or fresh multipart initiation
go on archival creates, not staging or probes. Retries preserve the date;
parts and completion do not extend it. Matching writes never change an
existing object's retention. Changing the setting owes a new publication
without replacing pending attempts or kept bytes. Resumed creates use the
currently admitted policy. `show` and `status` tell the setting on record.

`verify --protection` (`engine::verify::protection`,
`storage::s3::protection`) reads the destinations and the key cache (the
catalog's reader lock for a moment, no writer lock, no mnemonic), lets the
catalog go, and asks each enrolled S3 destination what its keys were
allowed to do just now at a few names. First the marker is read whole and
judged with `destination::judge_marker` when the key cache is there (of a
marker's length when it is not); when that read fails for any reason no
probe is sent and the destination could not be checked. Then the bucket's
default retention (`delete::object_lock`, sharing the parser with
`delete::prune_lock`; never the lock of an object), a delete at
four distinct new names, one in each archival family (`Root::delete_probe`:
fresh, outside every grammar; never the marker), and a PUT without
`If-None-Match` at one new probe under `.tmp/`. A probe is refused only by
403 `AccessDenied` (`Kind::of_denial`), accepted only by a 2xx answer, and
anything else is a probe that could not be made. The summary
(`Protection::summary`) says what was sent and how it was answered and
draws no conclusion about the objects that are there (they were not
tried); the configured retention is told apart from the bucket default.
The PUT carries a checksum if Object Lock is on and is not tried after a
failed or denied lock read. The lock line (`lock_words`) always says that
the retention of each version is not read. Versioning is told only as
Object Lock implies it; the check sends no `GetBucketVersioning`.
Disks are not checked. A missing backup is exit 1
before any probe; otherwise it exits 1 only when a destination could not
be checked. It writes, so it is opt-in and not to be scheduled: an
accepted delete may leave a delete marker at its name on a versioned
bucket, an accepted PUT leaves a 5-byte object under `.tmp/` (locked only
where the bucket has a default retention); a request sent again after a
lost answer can leave more than one at the same name, and a request whose
answer was lost may have taken effect though it is reported as not probed
(`Protection::left_behind` says so, and that the lifecycle rules make
these eligible for removal rather than removing them).

A check names each pack copy it finds gone or damaged
(`VerifyReport::lost_copies`, a `Sample`) by its object as the store names
it (`Store::object_name`: the escaped path on a disk, the name in the bucket
at S3, the destination by its label), and the command line shows the first
20 and how many more.

`verify` checks the credited head by digest always, and the manifest and
mapped pieces (`check_credited`) by size with a read to confirm a mismatch,
or by digest with `--deep`. A check also judges the newest head at each
destination with an identity (`verify::heads`): read-only, no writer lock,
no mnemonic. It judges the marker first by admission's rule
(`destination::marked_as_on_record`, with the key cache; `NotOnRecord` for a
marker missing, of another length, not this backup's or another
destination's: `HeadState::NotThisDestination`, its newest head not
compared; the credited-head check is made as anywhere, and the summary tells
to settle the marker before a repair), then the newest head, the key cache
authenticating a newer one (without a usable key cache the destination is
`HeadState::NoKeyCache`, told once in the summary, no trouble per
destination), the floor reread around the look up
to `PUBLISHED_TRIES` times. Not this destination, rolled back, replaced,
newer, not a head or not checked fails the check; `verify` right after a
recovery shows the source `as on record` (its head digest is the adopted
floor) when it still shows the recovered head and its marker and head can
be read, and still fails for want of credit until a run or repair admitted
and published to every destination that owes it (after a recovery of an
older `--generation`, the newer head still there is refused);
a repair reports
the generation on record at each destination it admitted. A check rereads the credit and pending evidence across a
concurrent publication (`published_last`). Missing local state makes the
check inconclusive and repair requests a fresh publication. An uncertain
remote read preserves credit. On confirmed loss, `withdraw_credit` keeps
the floor, withdraws credit and cancels pending attempts whose checked
state cannot prove independence. Only acknowledgment of a fresh publication
clears the fresh requirement. Repair checks marker-identified destinations
it refused through `identified_store`, and defers writes there until
admission. `without_latest_catalog` checks the latest version by the seal rule.

A command that writes to a catalog or to a destination works under the backup's
lock (`CatalogLock` in `src/engine/lock.rs`): `prune`, `run` and `verify --repair` are
given it by the caller, which takes it before anything else; `edit` and `new`
take it themselves. The first writing command brings a supported older
catalog forward under that lock before opening it (`MIGRATIONS` is empty
at format 48). The migration takes the exclusive `{name}.read` lock (a
reader holding it makes the command exit with 75, or wait with `--wait`)
and keeps a pre-migration SQLite copy as
`{name}.db.format-{N}`. Publish without replacement. Reuse only a
regular file opened without following links, distinct from the live
device/inode pair, same owner, standalone DELETE without sidecars, with
the mark, exact N and matching founding key. Sync its directory before
step one on reuse too. A conflict beside a readable catalog calls for
checking its origin and preserving it separately. Each step commits
`user_version` with its changes. After a WAL interruption the next
writer resumes from the committed format, never from the copy.

`new` and `recover` drop their staging pools and call `finish_install`:
fold to drain connections, switch to WAL in staging, check a full
checkpoint, close, require no sidecar entry and sync the file before
rename and directory sync. Every writable catalog pool connection opens
without CREATE and requires `journal_mode=WAL` to return `wal`. Published
snapshots, pre-migration copies and the image entering private migration
in recovery remain DELETE.

Read-only commands never migrate; they name `backup run NAME` when they
find a supported older format. Before even the mark can be read, typed
`SQLITE_READONLY_ROLLBACK` (776) on a direct probe gives the owner
rollback advice, not immutable fallback or a format diagnosis. Keep the
catalog, sidecars and any copy together. At named writer admission only
(`migrate::bring_forward`), check the writer token, pin the configuration
directory through `ownership::writer`, and on exact 776 drop the failed
probe, take the exclusive reader gate and repeat the plain read-only
probe. Before a writable open of either lock, compare its no-follow device
and inode against the catalog and rollback journal relative to the pinned
directory. Keep the later descriptor and link checks. Before each plain
read-only probe (readers and writers), `sqlite::probe` refuses any
nonregular journal by no-follow lookup. For an overlong name, accept
absence only if the directory component limit proves the journal name
cannot exist there; the immutable fallback uses the same proof for `-journal`
only. For effective UID 0, require matching
main/journal UID and GID and no set-ID bits on the journal: the bundled
Unix VFS can chown even a read-only journal and thereby clear those bits.
The pre-open checks and the opens are not atomic: the trusted directory
and its ancestors must not be changed between them.
Only a second 776 triggers pair inspection. Relative to the held
directory require two distinct regular files of the caller, opened
nonblocking without following links, and unchanged name bindings. Require
a nonempty, singly linked main, no entry at `-wal` or `-shm` (only ENOENT
means absent), a recognizable first rollback header and plausible original
size. Reject a possible super-journal trailer without following it.
Under both locks, `rollback::Inputs` streams the held files at their exact
lengths, including a partial final sector, into new mode-0600 files in a
fresh mode-0700 `.backup-scratch-rollback-*` directory on the configuration
filesystem; neither an input nor the trial may be on another filesystem.
Check EOF, output lengths, sync and close, then recheck both descriptors and
names. Resolve the trusted configuration directory, match its device and inode to
the pinned directory, and append the private names without resolving them. All
private pager opens use that spelling with NOFOLLOW and without CREATE. Report
failed pager operations by phase and extended code, without the raw pathname.
Keep the space estimate through both inspected input closes. Once the directory
identity is established, try each owned entry independently and report removal
errors and identifiable remnants. Use neither a `--temp-dir` substitute nor a previous trial. Report
leftovers without reusing them. Only exact 776 on a plain private read
permits a writable open of the copy (no CREATE, no change of journal mode).
Fetch `PRAGMA main.application_id`, close and classify on a fresh plain
read-only handle. Only Current or Supported gives a supported format. The
format is reported only if the whole trial succeeds, including cleanup and
both inspected input closes. After scratch cleanup, revalidate both supplied
and resolved parent spellings against the pinned directory. Compare each
no-follow name to its still-open descriptor and the descriptor to its pre-copy
identity, owner, group, mode/type, link count, exact length and nanosecond
mtime and ctime. Require no `-wal` or `-shm` again. Only then close the inputs
and use the checked resolved parent plus the original basename for a single
writable live open with the private pager’s flags. Fetch page one, close with
error propagation, and freshly classify read-only. Require exactly the trial’s
Current or Supported format. Failure from the live open through agreement is
a post-write failure: the catalog may have been rolled back. Leave it and its
sidecars together; never retry or reinstall a copy. On agreement, the named
writer retains both locks for ordinary migration, pool and command work;
its own readers share the retained gate. Enrollment and effective retention
changes open their key reader through the matching writer lock even on a clean
catalog, taking the ordinary shared gate unless that writer retained it.
Other readers blocked by the exclusive gate during migration or rollback must
wait or retry (75); `show` lists the busy catalog instead. A still-hot first
probe refuses with rollback advice (1), before gate contention. Readers never play back.
The result is the pager’s recovered state of an undisturbed, correctly paired
marked supported catalog, not proof of this backup. A saved migration copy never authorizes rollback.
Scans skip the lock and the copy. A migration stopped inside the copy can
leave `NAME.db.format-N-tmp-*` (and its own `-journal`): not the live
rollback journal; a partial file, or a second hard link to the published
copy where publication fell back to link and unlink. Restart ignores and
leaves the name; scans skip it (`reserved_work_name`), it takes space, and
`ensure_names_free` refuses `new` and `recover` for that name until it is
removed.
Only the owner writes (`ownership::writer`).
Scratch defaults to the configuration directory unless it or the catalog is foreign:
then use system temp and keep scratch, export and key outside by directory identity.
Stage `NAME.read` with catalog ownership and mode before no-replace publication;
ignore interrupted `.backup-reader-*`. SQLite handles sidecars. A restore does not
write over the reader lock. Connections from
`SqliteCatalog::open_to_read` share `{name}.read` with each other for their full
lifetime, including pooled connections and scratch attachments. They leave
the catalog's journal mode as it is. A reader that uses the immutable mode
in an unwritable directory can continue when the lock file cannot be
opened. Leave the reader and writer lock files in place. Private images use
no reader lock. Recovery migrates a supported older image in staging,
checks it before installation and records the commitment it fetched.
It installs nothing for an unsupported format. Restore
uses replan images in its starting format.
A `verify` that finds a copy missing fails, like a repair that cannot supply
an owed chunk. Work that can go on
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
