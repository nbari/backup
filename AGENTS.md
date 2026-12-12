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
- `src/utils`: crypto, the blob format (`sealing`), catalog tags (`tag`),
  hashing, formatting, and small helpers.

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

A content id is a `utils::hash::ContentId` (32 bytes) end to end, and the
catalog keeps its bytes (`Files.hash`, bound and read by its `ToSql`/`FromSql`
in `src/db/sqlite.rs`). Its lowercase hex (`to_hex`) is used only where text is
needed: a blob's name (`BlobId::of`), the associated data of a content key and
of a blob's frames, and output.

A catalog format change bumps `CATALOG_FORMAT` in `src/db/sqlite.rs`. There are
no migrations yet; add them there once real backups have to be kept. A catalog
in any other format is refused, and left as it was.

## Testing Guidelines

Add focused tests near changed code. Database tests should assert version and
restore semantics explicitly: unchanged files, modified files, deletions,
reverted content, deduplication, and ignore-rule behavior.

## Architecture Notes

SQLite metadata correctness is the priority. The project scans files, hashes
content, tracks versions, stores deduplicated chunks in encrypted packs at
local and S3 destinations, verifies and repairs those copies, and restores the
files of a version. New catalogs use the pack layout. The whole-file blob
invariants below apply to the legacy code still exercised by its unit tests. A version's `Entries` record each file's content with its
mode, owner and mtime; `StatCache` keeps the latest observation of each, and
a file whose signature (`utils::stat::Signature`: size, mtime, ctime, inode,
device) matches one that was not racy and not torn is not read (the cache is
read a directory at a time, `SqliteCatalog::cached_directory`); the
observation is the `fstat` of the open descriptor from before the read, and a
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
and an entry ends only when it was confirmed absent (`close_absent`: not seen,
and no unread root covers it). The walk (`engine::walk`) opens each directory from the one
it is in, never through a link, checks it is the directory its listing named
(device and file number), reads its files of rules once and matches what is
below it against what it read; whatever it cannot tell is a
`Walked::Unread`. A directory is told only once it is opened and checked,
with the attributes of what was opened; a file or another entry is told with
the descriptor of the directory it was listed in (`walk::Listed`), and the
scan looks at it, opens it and checks it from there (`hash_observed_at`,
`observe_other_at`), never through its path again; a configured file is
read from its directory opened one name at a time without a link
(`walk::open_plainly`). The seal opens a source file by its path again,
and drops what is not the content scanned. A file takes a worker's
place before its task is spawned, so what waits to be scanned, and the
directories it holds open, stay as few as the workers. Each version records its mount points (`MountPoints`: the
root of a mount where the system tells, a directory on another device than
its parent where it does not, with the device and file number of the root;
and the mount point each source and configured file is on, `volume_of`).
One of the version before that nothing is mounted on now (`unmounted_above`;
not the directory that was mounted on itself) is not gone into, nor is the
way to it trusted when it is missing or no directory: an unread root (and
still a mount point) until `run --accept-unmounted` lets go what is at or
below the path. Directories, symlinks (the bytes they
hold, never followed), pipes, sockets and devices are entries of their own
kind (`Entries.kind`, `utils::stat::Special`), with no content (a source
root's own entry is keyed by its own path and the empty name, `entry_key`
in `src/db/sqlite.rs`, so `/` can be a source); a query that
goes by content (holding, verify, restore of files) takes `kind = 'file'`
entries only, by their `file_id`. A restore makes directories, links and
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
(signature and attributes); a file is kept from its first read until all
its names were seen (read or given it), at most 65,536 at once. A restore goes through
the names of a content one set at a time, and gives a name the file of the
first name of its set it put in place on that volume (`Output::link`: the
file held open, linked in the staging, checked to be that file, put in
place like a file), and writes it apart where it cannot. Pruning is not there yet.

What a destination holds is what the catalog records (`BlobCopies` in
`src/db/sqlite.rs`), never what happens to be found there: a blob without a
record may be sealed under a key the catalog never got. `run` stores at each
destination the blobs of the current snapshot that have no recorded copy there
(sealed from source, or copied byte for byte from a destination that holds
them), and a destination that fails does not stop the others. A version is
held at a destination (`HeldVersions`) once every blob of the version has a
recorded copy there: this catalog restores it from there. It is sealed there
(`VersionSeals`, a view, the one seal rule) once, besides, the destination has
the credit of a catalog that has the version and the keys as they are now
(`acked_gen >= max(needs_gen, rekey_gen)`): it can be recovered from there
alone. A lost copy takes the versions that need it off what the destination
holds, and a replaced key (`rekey_gen`) every seal, in the transaction that
records it. Only `verify --repair` reconciles the records of counted copies with
the destinations (it records a copy that is gone or damaged as lost; a
run that finds a pack gone or damaged while it copies it says so, does
not hold the version there in that run, still publishes there, and
leaves the record to the repair, so until then the next run and the
seals of earlier versions still go by it); `run` and
a repair both reconcile the writes on record (`WriteIntents`) before they write,
and `run` takes the blob on record where it finds it in place before it seals a
content again. The catalog records, with the key of a blob, the
digest of the sealed blob (`BlobDigest`: length and plain BLAKE3, `blob_len` and
`blob_hash` in `Files`). A copy is passed on (`run` backfill, repair) only after
its bytes are compared with that digest; `verify` compares the size, `verify
--deep` the bytes, and a copy whose size differs is read before it counts as
damaged (a look is the store's word, a read of another length is evidence);
a repair without a recorded copy to work from works from an
unrecorded one that matches, and puts it on disk again where it is before it
counts. Both writers write a blob only through `engine::write::write_blob`: a
blob sealed now is proposed first (`propose`, `Proposals`), the write is on
record before it begins (`intend_write`, `WriteIntents`, with an attempt number
that whatever is found of it is checked against), the blob is created where
nothing is at its name or taken where exactly its bytes are (`store_blob`), and
the copy counts by `record_written_copy`, which makes a proposed encoding the
content's with its first copy (and raises `rekey_gen` when a catalog published
before may hold another key, or none, for it). An object at a blob's name that
is not the blob on record is never written over, by a run or a repair: it is a
conflict on record, and the destination lacks the blob until it is moved away.
A write intended and not recorded (a stopped command, a store that failed) is
reconciled before anything else is written at its destination
(`write::reconcile`): its blob there whole counts, nothing there gives it up,
another object is a conflict, and one that cannot be told stays on record and
keeps its key. So a run that is stopped keeps what it stored; the version's
file set is recorded at the end (`record_scan`), which also records every
version a destination holds in full by then. A content key is replaced only
when no copy is on record under it (at any destination, one that cannot be
reached included) and no write of its blob is intended, in the transaction
that records the first copy made under the new one; a proposal that no write
intends any more does nothing, and gives way to the next one or to a write of
the blob on record. Content can be
on record without a version that has it (a stopped run): `run` uses such
copies; `verify` owes that content to no destination, but checks the copies on
record, because the next run goes by them.
The engine reaches a destination only through the `BlobStore` trait and typed
`ObjectKey`s (`src/storage/mod.rs`); it never builds a path or an object name,
and a destination string is classified in one place
(`DestinationKind::of_target`). A blob's key names its encoding
(`ObjectKey::Blob(id, digest)`, the digest on record or the spool's; a disk
names the blob by its id alone), and `create_spooled` refuses bytes that are
not that encoding before it writes (`NotItsEncoding`). A blob is written only through `store_blob`
(create or confirm, never replace; called from `engine::write`),
and a copy is read to be passed on or counted as the blob only through
`read_blob` (the blob, spooled) and `check_blob` (the answer alone), which
count it when the whole object has the digest on record
(`BlobStore::get_whole_into` refuses an object of another length with
`OtherLength`, which is damage, not a read error; a sink that does not take
what is read is `SinkFailed`, which says nothing about the copy). A `put` returns when the
object is on disk with its name (the filesystem backend syncs the file, its
directory and the directories that lead to it). A
backend passes the contract tests in `src/storage/contract.rs`; `head`,
`highest` and `list_blobs` fail when they cannot tell, they never answer
"absent" or give a part. A store is opened under the backup's `Namespace`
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
no holding. Below a destination's own directory nothing is opened through a
link: a link there is not an object. Heads, sealed catalogs and
the destination marker are written only with `create_spooled`, which never
replaces an object (`AlreadyThere`), and their bytes are made and checked only
in `engine::published` (each tagged with the catalog key, the tag checked
first).

An S3 destination (`storage::s3`, on s3m-core) is a target
`s3://host/bucket/prefix`, kept in its canonical spelling, whose host is
looked up in s3m's `config.yml` (`open::config_file`; in tests the loopback
bucket `mock::shared`). It is enrolled like a disk, after
`prove_create_only` (the provider refuses a second create, by PUT and by
completion; the probe is `<root>.tmp/probe-<hex>`, swept at admission with
the uploads of stopped writes), proved so again when `run` or `verify
--repair` admits it, before anything is written there, and checked against the destinations on
record by its `Place` (the origin and the whole path its client sends to).
A stored target is never printed: messages name a destination by
`storage::label` (an S3 target by its canonical spelling, anything that may
name S3 by its number), and `start` refuses a value that may name S3 where
a path is taken. A destination on record that may name S3 and is not
enrolled holds no records (`holds_records`). `recover` binds to an S3
destination by its canonical target (`Binding::Remote`), probes the other S3
rows by their markers, and detaches a row as `detached-s3:<id>`; a detached
row is taken back only at a place of the kind it was.

No workflow holds a file or a blob whole: memory does not grow with the size
of a file, and `verify` goes through the catalog a page at a time
(`contents_page`). A blob is sealed and opened as a stream (`utils::sealing`: blob
version 2 is one zstd frame cut into 64 KiB frames, each sealed with
ChaCha20-Poly1305 under the single-use content key, its number and whether it
is the last one in the nonce; the header of the zstd frame is checked before
the decoder sees it; version 1, which can only be opened whole, is refused,
like the catalogs that could record it).
A change of that layout is a new blob version, and the known blobs in the
tests of `sealing` keep opening. A source file is sealed as it is read
(`engine::seal`, which `run` and a repair share) and is dropped at its end if
it is not the content that was scanned. A sealed blob on its way is in a
spool (`storage::spool`): in memory up to 4 MiB, then in a file without a name
in the temporary directory (`--temp-dir` of `run` and `verify --repair`, the
configuration directory by default; `Scratch::ready` tries it before any
work), with its digest taken as it is written. What
an `Opener` has written is the content only once `finish` has returned:
whoever opens a blob keeps the output apart until then.

`recover` (`src/engine/recover.rs`) puts a catalog published at a destination
in place as the catalog of a backup whose catalog was lost: the marker, the
head and the sealed catalog are checked with the catalog key before anything is
opened as a database, the catalog is adopted (`adopt_recovered`: the source
rebound by identity, its head its floor, no credit; another destination at its
directory is detached) in `new`'s staging, and installed as `new` installs one.
It writes nothing at the destination. A detached destination is taken back, with
its records, by `edit --to` of the disk with its marker
(`SqliteCatalog::set_destinations`). A disk on record at a path that may name
S3 (an earlier release took it) with records of any kind is not given up in an
edit that adds a destination unless the path added has its marker
(`unmoved_disk`), and an edit that gives one up never adds a destination on
record (`no_move_onto_a_destination`).

`restore` (`src/engine/restore`) reads: it takes no lock and records nothing. It
resolves the version and the files before the mnemonic is asked for, and checks
the mnemonic against the catalog's public key before it fetches a blob or
creates anything in the output. A blob is opened as it is read (as long as it
is on record) into the temporary file of the first file that has its content,
and that file is put in place only when the blob ended as it was sealed and
the keyed digest of what came out is the content id; the other files with the
content are copies of it, compared with the id again. Recorded copies are
tried first, then any destination, without touching the records. Entries are
written only through `restore::output` (`Output::stage`, `Staged::publish`,
`make_directory`, `make_special`, `settle_directory`; a file is made,
filled and given its attributes in a private directory of the restore in its
own directory (`Output::staging_in`, removed before directories are settled),
and a temporary file that is not published is removed), which works relative to the opened
`--into` directory, never follows a link below it, never writes into a
directory of the backup or replaces a link that leads to one (known by device
and file number), and never replaces what exists unless `--overwrite` is given
(then a file or a link, nothing else).

The three keys of a backup (content keypair, naming key, catalog key) are
derived from its mnemonic (`utils::crypto::backup_keys`: HKDF-SHA256 over the
BIP-39 seed, one label per key; a label never changes); content keys are random
and wrapped to the public key. The
catalog holds only the public key. `{name}.wkey` (`src/engine/wkey.rs`) caches
the naming key and the catalog key, bound to the public key, written to a new
file and renamed under the lock; only a missing cache is a miss, and a run never
scans a `.wkey` of the configuration directory. Catalog tags (`utils::tag`) are
keyed BLAKE3 over length-prefixed fields and are compared only through their
own `verify`.

Catalog commits are synced to disk (`synchronous = FULL`, `fullfsync`): the
write of a blob is on record before the blob is put, and a copy counts only by
the commit that records it.

The catalog is published (`engine::publish`) at the end of a run, and of a
repair, when an admitted destination is owed one (`owed_publication`: its
credit is below the generation of a replaced key, of a change of copies, or
of a completed version). A publication takes a generation above the
catalog's and above the head taken at each destination it goes to
(`Admitted::seen`; the name of a catalog there is no evidence, and an object
at it is a conflict at that destination alone), and is on record (`record_publication`: the sealed catalog's digest and each
head's) before the sealed catalog is kept in `.{name}.publish/{g}.catalog` of
the configuration directory, then created at each destination, catalog
first, then the head, and acknowledged (`acknowledge`: the floor raised, the
credit given). What is pending is taken up from the kept catalog (`resume`)
after the reconcile and before anything else is written; a kept catalog
that is gone, a link, or not the one on record, gives its publication up,
and its generation is never used again; one that cannot be read holds back
only its destinations. A kept catalog that nothing waits for is let go by the
next command that opens the directory. What cannot be done locally (the
directory, the seal) is a failure of the destinations, not of the command.
`verify` looks at the catalog and the head each destination has the credit
of (`credited_publications`), by size or, with `--deep`, by bytes, also at a
destination a repair refused for what it holds (its marker is its own; it is
looked at through the store held to that namespace,
`destination::identified_store`): one that is gone or damaged, or a destination
without a catalog that seals the latest version (`without_latest_catalog`,
the seal rule), fails a check, and a repair takes the credit
off (`withdraw_credit`, the floor stays) and publishes again. Every change of
the publication directory is made through `Recorder::call`, under a share of
the lock. A run never scans
that directory, and `new` refuses a name that has one.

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
