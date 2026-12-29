# Catalog Access and Scratch Space

## Spools and Scratch Space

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

The publication readers (`view --from` and `restore --from`) default to
system temp and keep the reconstructed catalog in mode-0700 scratch outside
the configuration directory and the chosen disk destination. The mode-0600
catalog uses DELETE journaling for private migration and adoption. It holds
wrapped keys. The recovery phrase and unwrapped
keys stay in memory. The finished image is read with no reader lock or key
cache. A restore keeps its pack plan and spools under this scratch directory.

## Writer Lock and Migration

A command that writes to a catalog or to a destination works under the backup's
lock (`CatalogLock` in `src/engine/lock.rs`): `prune`, `run` and `verify --repair` are
given it by the caller, which takes it before anything else; `edit` and `new`
take it themselves. The first writing command brings a supported older
catalog forward under that lock before opening it (`MIGRATIONS` has
one step for each format after 48). The migration takes the exclusive `{name}.read` lock (a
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

## Catalog Installation

`new` and `recover` drop their staging pools and call `finish_install`:
fold to drain connections, switch to WAL in staging, check a full
checkpoint, close, require no sidecar entry and sync the file before
rename and directory sync. Every writable catalog pool connection opens
without CREATE and requires `journal_mode=WAL` to return `wal`. Published
snapshots, pre-migration copies and the image entering private migration
in recovery remain DELETE.

## Reader Locks, Rollback, and Ownership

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
