# Catalog format and upgrades

What happens to a backup when you install a newer release.
See the [overview](../README.md) and the [command reference](commands.md).

**From 0.5.1 on, you keep your backup and its history when you upgrade.**
Catalog format 48 (0.5.1) and later formats are carried forward by migration
steps. Published heads of format 3, catalog pieces and manifests with
envelope framing 2, and the destination marker of 0.5.1 stay readable.

## From 0.5.5 to 0.5.6

The catalog format stays at 49.

- Live `prune` asks for a typed `yes` when there is work to do. Scripts
  pass `--yes`.
- Prune reads every pack needed for the kept versions in full unless you
  pass `--sizes-only`. At S3 each full read downloads the pack again.
- A run without any attached destination requires `--metadata-only`.
- Once a source lies inside another source named in the same backup,
  use 0.5.6 or later to run it. In 0.5.5 the run stops with
  `UNIQUE constraint failed`. It loses no data.

## From 0.5.1–0.5.4 to 0.5.5

Release 0.5.5 writes format 49, which records extended attributes and access
control lists. If you use a release from 0.5.1 up to 0.5.4:

- Install 0.5.5 and run `backup run NAME` once. That run brings the catalog
  forward and keeps the old one beside it as `NAME.db.format-48`, which takes as
  much space again. Until then commands that only read, such as `status`,
  `restore`, `verify` and `export`, are refused with a message.
- To restore before anything else, run `backup verify NAME --repair` instead. It
  brings the catalog forward and adds no version. It may then ask for the
  recovery phrase, or end with an error if a destination is away or something
  cannot be repaired: once it has said that it brought the catalog forward, you
  can restore. A `run` would record the source as it is now, with what it has
  lost.
- Releases before 0.5.5 cannot open the catalog afterwards, nor recover from
  what 0.5.5 has published. Upgrade each machine you may recover on as well.
- The first run opens every file once to look at its attributes. It does not
  read unchanged content again.
- Versions made before the upgrade have no attributes or access control lists
  on record and restore as they did.

The [0.5.1 capture recipe](../tests/fixtures/compat/0.5.1/README.md) describes
the backup made with that release for upgrade testing. Checkout tests
migrate a copy through two test formats, compare the full history and
restore every retained version from disk and S3 separately with each
recipient's phrase. They also recover the original publication with each
phrase and check that a failed catalog check leaves nothing installed.

On a separate copy, a test migration ends at the real current format.
The tests run a backup of a new source, remove that source, verify by
size and by digest, and resume the interrupted prune. They restore all
four old versions before applying a new retention rule, then restore
the surviving old version and the new one. Other replays check admission
of the original heads, verification of a second destination after
recovery, and cleanup below the two retained heads. The S3 and R2
replays use loopback buckets, not a provider.

Each restore probes its output directory. On filesystems that accept
arbitrary filename bytes (typically on Linux and FreeBSD), the entire
tree must match. Where the probe reports an illegal byte sequence
(`EILSEQ`, as on macOS APFS), restoring a captured version must report just one failed
file, `sub/name-` followed by byte `ff`. Everything else must still
match exactly. Both recovery routes and the full catalog comparison run
in either case.

Checkout tests fail if the bundle is missing and never regenerate it.
The crate archive omits it:
build the archive, but run these tests from a source checkout.

`new` and `recover` install one closed catalog file already in write-ahead
log (WAL) mode. The first writer need not change modes. Published snapshots
and pre-migration copies remain standalone files in DELETE mode.

When an upgrade needs a migration, the first command that writes the
catalog, such as `backup run NAME`, takes the writer lock and exclusive
use of the reader lock. It keeps a standalone copy of the starting catalog
beside it as `NAME.db.format-N`, where N is the starting format. It never
replaces an existing copy. Before reusing an existing copy, it checks that
the copy is a separate regular file with the same owner, catalog mark,
starting format and backup key, in DELETE mode without sidecars. If the
catalog is readable but the copy conflicts, check where the conflicting
files came from and preserve them separately before retrying.

A migration stopped while it makes the copy can leave
`NAME.db.format-N-tmp-*`, and possibly its own `-journal`, beside the
catalog. It is not the catalog's rollback journal. It may be a partial
file, or, where the copy was put in place by a hard link (FreeBSD, and some
filesystems elsewhere), a second name of the finished copy. The next
writing command ignores it and leaves it in place. Scans skip it, but it
takes space, and `backup new` and `backup recover` refuse that name until it
is removed.

Each step commits its changes and format number together. After an
interruption in WAL mode, run the writing command again. It resumes from
the last committed format, not from the copy. Read-only commands never
migrate. When they find a supported older format, they tell you to run
`backup verify NAME --repair` or `backup run NAME`. Recovery brings a supported older catalog forward in
staging before installing it.

**If SQLite says the catalog needs rollback processing**, leave the
catalog, its sidecars (including `NAME.db-journal`) and any migration copy
together. The owner can try `backup run NAME` in a writable configuration.
Catalogs installed by 0.5.1 can still be in DELETE mode before their first
writer. An interrupted switch to WAL or a migration in DELETE mode can
leave a hot rollback journal. A writer retries the read-only probe while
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
not a reservation. Only a complete, successful trial yields a supported format
for live recovery: the copy must reproduce the same read-only rollback error,
roll back on a writable page-one read, close, and classify as marked and
supported on a fresh read-only connection. A trusted link above the
configuration directory is allowed. Cleanup tries each owned file independently and reports
any remaining entries it can identify. A failed trial is not reused.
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
the trial permits migration (if needed) and the command’s ordinary work, with
both locks still held. If this live attempt fails, **the catalog may already
have been rolled back**. Keep it and its sidecars together. The command does not
retry playback or reinstall a copy. Readers only give advice; they never try
rollback, including `run --dry-run` and an `edit` that changes nothing.

This identifies the pager’s recovered state of an undisturbed, correctly paired
marked supported catalog, not a particular backup. Keep
the files together for offline recovery if their origin is uncertain;
do not remove the journal or replace the catalog with the migration copy.

**A newer format needs a newer release.**

If a newer catalog records the first release that can read or migrate its
format, `backup` names that release when it refuses the catalog. This starts
with the first release that reads the hint. Version 0.5.1 itself only says
to use a newer release, as does a reader that finds no usable hint for that
format. You do not need to start a new backup.

Formats before 0.5.1 (including catalog format 45 of 0.5.0) are not carried
forward. Keep the earlier release to read that history. To start a new
history, use `backup new` and `backup run`. `show` lists an unsupported
catalog with its refusal beside the other backups.
`backup recover` refuses unsupported formats and installs nothing. It names
the unsupported format of a catalog piece or manifest. The authenticated
head reader (used first with the founding phrase) also reads a 145-byte
head and names format 2 (the head of 0.5.0) when refusing it. It refuses a
113-byte whole-catalog head with "recovery needs a paged publication".
Recovery with an added recipient's phrase reads slots first and accepts
only current head lengths in that read, so both older heads instead give
a length error. `run`, `verify` and `prune` also refuse those heads by
length without naming their format.

Recovery can still read the **identity alone** from a marked catalog of
format 45 or later, even one this release cannot open. If such a catalog
in the configuration directory belongs to another backup, it does not block
recovery. If it belongs to the same backup, recovery refuses to install a
second copy.
