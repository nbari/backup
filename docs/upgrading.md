# Catalog format and upgrades

## Starting a new backup with 0.6.0

Keep 0.5.x and the directory containing its catalog and sidecars until
you have restored files successfully from a new backup. Keep its recovery
phrase and destinations for as long as you need its history. Start the
new backup with `backup new`, then run it and test a restore.

0.6.0 opens catalog format 60. If a destination holds a backup made with
0.5.x, recover or restore it with 0.5.x. The 0.6.0 commands `recover`,
`restore --from`, `view --from`, `new -t` and `edit -t` refuse its marker
and leave the destination as it is. Use another prefix or directory for
a new backup.
`show` lists an unsupported catalog with its refusal beside the other
backups. A newer catalog format needs a newer release.

An existing `NAME.db.format-*` copy in the configuration directory still
blocks `new` and `recover` for `NAME`. Choose another name or use a separate
configuration directory.

When `recover` checks neighboring catalogs for the same backup, it can read
the identity of a 0.5.x WAL catalog directly if its WAL is absent or an empty
regular file. With a pending WAL, SQLite may create or update shared memory
while reading the committed state.

## Interrupted catalog writes

**If SQLite says the catalog needs rollback processing**, leave the
catalog and its sidecars (including `NAME.db-journal`) together. The owner
can try `backup run NAME` in a writable configuration. An interrupted
transaction in DELETE mode can leave a hot rollback journal. A writer
retries the read-only probe while
holding both backup locks. Before opening either lock file for writing,
it refuses a lock that names the catalog or its rollback journal. Readers
and writers check the journal name without following links before probing:
if present it must be a regular file. A reader can still open a catalog
whose journal name is too long to exist in its directory. Other lookup
errors are not treated as absence. When run as root they also require
the journal to match the catalog's owner and group, with neither set-user-ID
nor set-group-ID set. This keeps a read-only probe from changing the journal's
ownership or permissions. The check and the open are separate: the
configuration directory and its ancestors must be trusted not to replace
the checked names in between.
Writers refuse a recognizable 0.5.x WAL header or a safely readable 0.5.x
catalog before opening either lock file for writing. A hot DELETE journal
can hide the committed format. If the read-only probe requires rollback,
the writer takes both locks and tries a private copy to determine the format.
An unsupported format found in that trial leaves the live catalog and its
journal intact.
If SQLite still asks for rollback, the writer
looks for an isolated pair: a nonempty catalog with no other hard link
and a distinct rollback journal, both regular files owned by the caller.
There must be no `-wal` or `-shm` entry, even an empty file or dangling
link. The journal must have a recognizable first header, supported page
and sector sizes, a plausible original size, and no trailer that could
name a super-journal.

For a pair on the configuration filesystem that passes these checks, the
writer first tries rollback on a private copy under both locks. It
needs space in the configuration directory for both files, possible growth
of the recovered catalog and filesystem overhead. It reports the input
size and available space when known, even if closing an input fails; this is
not a reservation. Only a complete, successful trial yields a format eligible
for live recovery: the copy must reproduce the same read-only rollback error,
roll back on a writable page-one read, close, and classify as a marked
catalog of the current format on a fresh read-only connection. A trusted
link above the configuration directory is allowed. Cleanup tries each
owned file independently and reports any remaining entries it can identify. A failed trial is not reused.
If the process is killed, its private `.backup-scratch-rollback-*`
directory may remain; a later trial reports it and starts afresh.

Before writing, the owner’s command checks that both spellings of the
configuration directory still name the directory it holds. It checks the catalog
and journal names without following links against the open files and their
original identities, ownership, modes, link counts, lengths and nanosecond
modification and change times. It again requires both `-wal` and `-shm` to be
absent. A failed check or input close stops before a writable live open.

The writer then opens the original catalog name once for rollback, without
creating it, following a link or switching modes. It reads page one, closes,
and classifies the live catalog afresh, read-only. Only exact agreement with
the trial permits the command’s ordinary work while both locks stay held. If this live attempt fails, **the catalog may already
have been rolled back**. Keep it and its sidecars together. The command does not
retry playback or reinstall a copy. Readers only give advice; they never try
rollback, including `run --dry-run` and an `edit` that changes nothing.

This identifies the pager’s recovered state of an undisturbed, correctly paired
marked current catalog. Keep the files together for offline recovery if
their origin is uncertain.
