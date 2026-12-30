# Backing up

How to create and change a backup, what a run does, and which files it takes.
See the [overview](../README.md) and the [command reference](commands.md).

## Usage

Create a backup definition:

```bash
backup new mybackup -d /home/user1 -d /home/user2 --to /mnt/backup/mybackup
```

Creating a backup prints a **12-word recovery mnemonic once**. Write it down and
store it offline: it is the only secret that can recover the backup, and it is
never written to disk: the keys of the backup are derived from it. Creation
also writes a `<name>.wkey` cache of the two keys that routine runs need (see
[Security model](security.md)). The backup counts only once the mnemonic is
printed and `new` has finished: if `new` stops before that (or cannot print it),
no command uses the backup, and running `backup new` with the same name again
makes it anew. Only the mnemonic that the `new` which finished printed applies.

Change what a backup covers later with `edit` — add or remove directories and
files without recreating it:

```bash
backup edit mybackup -d /home/user3            # add a directory
backup edit mybackup -f /etc/hosts             # add a file
backup edit mybackup --rm-dir /home/user2      # remove a directory
backup edit mybackup --rm-file /etc/hosts      # remove a file
```

Added paths must exist (same checks as `new`) and are stored as canonical
absolute paths, with symlinks, `.` and `..` resolved, so a backup scans the same
files wherever `run` is started from. A source given through a symlink is
therefore stored as what the link pointed to at that moment; if the link is later
pointed somewhere else, add the new target with `edit`.

Removed paths are matched against the stored form that `show` prints, so you can
drop entries that no longer exist on disk. A path that still exists also matches
through its canonical form (`--rm-dir ./src`, or the symlink you added). A
removal that matches nothing is reported and changes nothing. Each named file
and directory is kept as a separate source, including those inside another
source. Removing a parent directory leaves any separately named sources in
place. `show` lists all of them. Running `edit mybackup`
with no flags prints the current configuration, with the recipients and the
backup reference (see [Recipients](recipients.md)).

Run a backup:

```bash
backup run mybackup
```

`run` scans the configured paths and records each new file content as an
ordered list of chunks. It deduplicates chunks across files and versions and
compresses and encrypts new chunks into packs. A pack can hold chunks from
several files. If no destination is configured or every destination is detached,
`run` exits with status 1 before recording a version. Add a destination with
`backup edit mybackup --to /path/to/destination`. To record a version in the
local catalog without storing file contents, use `backup run mybackup --metadata-only`.
The option requires a backup with no attached destination. If a destination
is attached, run without `--metadata-only`.

If a local destination is inside a source directory, `new` and `edit` warn
about it. A copy on the same disk cannot survive the loss of that disk.
`run` excludes this backup's own namespace at each attached disk destination,
including when a mount exposes that directory under another path. Other
files at the destination, including other backups' namespaces, follow the
normal scan rules. The scan summary reports the number of destination
directories excluded. Entries from those directories end in the new version
as they would with an ignore rule, and remain available in earlier versions.
If you detach a destination or rename its directory so the configured path
no longer reaches it, its namespace follows the normal scan rules until you
attach the destination at that location again.

The scan reads a file when it may have changed. The catalog keeps, for each file
of the latest version, its size, modification and change times, inode and
device as the last run saw them; a file that has them all as they were is taken
with the content on record, and is not read. A file seen less than three
seconds after it last changed (or dated later than the clock), or that changed
while it was read, is read again by the next run, since another change in the
same tick of its filesystem's clock may not show. The change time moves with
any write, also one that puts the modification time back, so a file has to be
read when either time moved. The device tells another volume mounted at the
same place (a clone of a disk, a snapshot) from the one that was read; a
volume that is mounted again under another device number is read in full,
once. Where those times cannot be trusted, read every file: on a filesystem
without a change time of its own (FAT, exFAT), where putting the modification
time back puts both back; on a network filesystem whose server has a clock of
its own; for a file changed through a mapping that does not move its times;
and after the clock was set back:

```bash
backup run mybackup --rehash
```

The other way round, a run can compare less. `--ignore-inode` leaves the inode
out, for a filesystem that makes inode numbers up (some network and FUSE
filesystems give a file another one on each mount, and every file would be
read). `--ignore-ctime` leaves the change time out, for a run after a
`chown -R` or a `chmod -R`, which moves the change time of every file without
touching what is in it:

```bash
backup run mybackup --ignore-ctime
```

The guarantee is weaker: a file replaced by another of the same size and
modification time (with `--ignore-inode`), or rewritten with its modification
time put back (with `--ignore-ctime`), is taken with the content on record, and
the version has the old content. The mode, owner and times of a file are
recorded as they are now either way. A file taken as unchanged without a field
is marked so in the catalog, and the next run that compares that field reads
it, so a run without the option does not take it as checked. A volume of FAT
or exFAT, which keep no change time, is always compared without one.

Each run records the identity of each volume with its mount point, and a
volume found there with another identity than the one on record has all its
files read. On Linux the identity is the filesystem's own `f_fsid` where it
has one (ext4, btrfs and most others), and otherwise the UUID or serial that
udev reads from the filesystem, in `/dev/disk/by-uuid`: FAT, exFAT and XFS
give the device number as their `f_fsid`, and another stick in the same port
has the same one. That directory is read once per run, and only when a volume
needs it. On macOS and FreeBSD no identity is told, nor on Linux for a
filesystem without a block device (NFS, FUSE) or a system without udev.
Where a volume is compared without a change time (FAT, exFAT, or
`--ignore-ctime`) and it has no identity to compare, now or on record, all
its files are read, every run: a volume swapped in under the same device
number would otherwise be taken for it. So on macOS and FreeBSD every run
reads all the files of a FAT or exFAT volume, and `--ignore-ctime` reads every
file. On FreeBSD an exFAT volume mounted through `fusefs` is not told as
exFAT, and the change time it shows is taken for one; back it up with
`--ignore-ctime` (which, with no identity there, reads its files).

Files are chunked as they are read, so the memory a run takes does not grow
with the size of the files. Ordinary spools, including packs copied between
destinations, spill to disk above 4 MiB by default. New packs target 32 MiB.
Their builders reserve space from a shared 256 MiB budget for pack bodies or
start on disk. Spools on disk use unnamed files in the temporary directory,
so nothing is left of them when a run ends or is killed. (Where a filesystem
cannot make a file without a name, the name is removed before the first write:
a process killed in that instant leaves an empty `.backup-spool.*` file. Some
NFS clients keep an open file that was removed under a `.nfs*` name until it
is closed.) The temporary directory holds sealed pack data and unencrypted
chunk hashes and lengths for manifests. It defaults to the configuration
directory (`~/.backup`, or where `--config` says). If either that directory
or the catalog belongs to someone else, readers use private scratch in
the system's temporary directory by default. `prune --dry-run` also uses
system temp for root and when the configuration directory isn't writable.
A killed reader can leave private scratch in the chosen base. If either
owner differs from the reader, the base (including an explicit `--temp-dir`
for restore or export) must be outside the configuration directory.
`backup` compares the base and its ancestors with the configuration directory
by device and file number. It refuses that directory even through a second
mount of it, but cannot recognize a separately mounted subdirectory of it
(for example, an administrator's bind mount). Trust the base and its
ancestors and keep them stable (a sticky `/tmp` is fine): scratch is created
through the checked directory, but SQLite opens by path.
Use `--temp-dir` to set
another directory for `run` or
`verify --repair`:

```bash
backup run mybackup --temp-dir /mnt/nfs/backup-tmp
```

Its filesystem needs room for pack and manifest spools. A run or a repair
that cannot make a file there fails before it records or stores anything.
Running out of space later is handled like any other write error.

A run, a repair (`verify --repair`), a restore and a prune also make a
private scratch directory there, `.backup-scratch-*` (yours alone), for the
plans they work from, and remove it when they end. A command that is killed
(or whose machine stops) leaves its directory behind. The next run, repair
or restore says so once, naming each directory it found there whose name
starts with `.backup-scratch-`: temporary directories that look like those
of a backup command (a file or a link of such a name is not counted). The
command goes on without them. Only the name tells them, and one of them
may be the scratch of a backup command that is still at work: remove one
(`rm -r` the directory named) once you know it is a backup command's scratch
and no `backup` command is running; no command removes them itself. A run does not back them up when they are in the configuration
directory or in its `--temp-dir`.

In the configuration directory only, `.backup-scratch-prune-<name>` is
the [prune canary journal](pruning.md#prune-canary-journal). Prune keeps it on purpose: it records
unfinished deletion tests and reuses successful receipts for up to 48
hours. Run, repair and restore skip it silently.

**Each destination is kept up to date on its own.** The catalog records which
destination holds each pack, and every run supplies the chunks of the current
version to each destination that lacks them:

- A destination added with `backup edit mybackup -t <path>` is filled by the next
  run with everything that is backed up now, copied from a destination that
  already holds it. A whole-pack transfer gets a fresh name and keeps the
  encodings and their keys.
- Content recorded with `--metadata-only` is stored once the backup has a
  destination. Backfill can read an unchanged file when existing packs
  cannot supply its chunks.
- A destination that cannot be written to (a disk that is full, a mount that is
  gone) does not stop the run. The other destinations are supplied, the version
  is recorded, and the run then **exits with status 1** and names the destination
  that failed. Once it can be used again, the next run stores there what is
  missing. A destination can also be incomplete when a pack it needs could
  not be read and the missing chunks could not be obtained from the source.
- A file that could not be read stays in the version as it was backed up last,
  and so does a directory that could not be listed, or whose ignore rules could
  not be read, with everything below it. New files there are missing from the
  version. The run warns on stderr, including with `-q` and `--json`, and gives
  a count, a few examples and the path to the full skipped-files log.
  `status` reports the latest version as not ok while it records unreadable
  paths. The warning alone leaves the run's exit status unchanged.
  Fix the permissions or add an exclusion pattern to `.backupignore` in a
  readable parent directory. To exclude a separately configured file added
  with `-f`, use `backup edit NAME --rm-file PATH`. When you exclude a path,
  its previously saved files are recorded as deleted in the next version.
  Older versions still include them.
  An entry that vanishes between listing and lookup is carried and logged
  as skipped. Such entries do not count as unreadable.
  An entry is recorded as deleted only when the listing of its directory ran to
  its end without it, whatever else could not be read in that run. The chunks
  of a carried file can reach a new destination in packs copied from another
  one. If neither a destination nor a readable source can supply those chunks,
  the run reports the destination as incomplete and exits with status 1.
- If a configured source directory is missing or is no longer a directory,
  the run stops without recording a version. This also applies to a source
  named inside another source. The recorded-mount rules below still apply.
- A directory that a volume is mounted on is remembered as a mount point, and
  so is the mount point of the volume each source and each configured file is
  on. When the volume is not mounted in a later run, what was on it stays in the
  version. The run's warning includes guidance for each missing mount point
  unless `-q` is used. The skipped-files log says what was left unread.
  `status` reports it from the latest version, even if it is sealed. That
  holds if the mount point or a directory on the way to it is missing or
  replaced, or if the mount point is left as an empty directory.
  Once the volume is gone for good,
  `backup run <name> --accept-unmounted <path>` lets go every mount point at or
  below the path, and what was on them ends. A path with no mount point at or
  below it is reported, and the run goes on.
- Until a run records a version after recovery, it refuses a source with a
  missing recorded mount at or above it (for a configured file, at or above
  the directory it is in). It also refuses a source directory
  with a missing mount below it if its walk and the walks of its nested
  sources find no file to scan. If one of those walks finds a file, the run
  only warns. A dry run warns of the same refusals.
  Use `backup show NAME` to check the recorded mount points. Mount the
  volume, let go of a mount that is gone for good, or use `--carry-unmounted`
  to keep the old content on purpose.
- Another volume mounted where one was is not told apart from it: the next run
  backs up what is on the new one, and what was only on the old one ends.
- A volume mounted on a single file (a bind mount of a file) is not remembered:
  once it is unmounted, the file under it is backed up in its place.

A version can be restored from a destination once that destination holds all
its chunks. It can be recovered from that destination alone, without this
host's catalog, once the destination has credit for a published catalog with the version and
the pack maps and keys needed to restore it. The version is then sealed there. `run` prints this for each destination, and
`view` and `restore` show it for the version they are asked about:

```text
Stored 1 pack(s).
  /mnt/disk-a: 1 pack(s) stored, version 1 can be recovered from here alone, catalog generation 1
  /mnt/disk-b: 1 pack(s) stored, version 1 can be recovered from here alone, catalog generation 1
Catalog code backup-catalog-1-ed6ec6e49afdde5a7dc031b8201a114abf8fdf3b (/mnt/disk-a, /mnt/disk-b)
```

Note the code from a healthy run for [exact recovery](recovery.md).
Destinations with the same confirmed catalog share one line. If they
hold different confirmed catalogs, each line names the destinations it covers.

Every run publishes the catalog at each destination it could use, once the
version is recorded. It uploads the SQLite pages that changed since that
destination's last confirmed publication, sometimes repacking unchanged pages
to keep recovery bounded. A first publication sends every page.
`verify --repair` publishes when needed too.

The pages are batched into pieces under `catalog-pieces/<shard>/<hash>`. A
manifest under `catalog-manifests/<shard>/<hash>` maps the whole catalog to
its pieces. Both are sealed to the backup's public key. A tagged head at
`heads/<n>` names the manifest, and `<n>` grows with each publication. The
head is written last and every object keeps its original bytes. Publication
credit relies on the prior confirmation of inherited pieces.

In the configuration directory, `.<name>.publish/` keeps the page maps used
to decide what each destination needs, and the sealed pieces and manifests
of unfinished publications. Leave it alone. The next `run`, `verify --repair`
or `prune` takes up an unfinished publication before writing anything new
there. Missing kept bytes mean a new publication, and a missing
confirmed map means sending every page again. A run skips this directory
when backing up a source.

`backup verify` checks the credited head by its bytes (every head has the
same length), and the manifest and pieces by size, or reads and checks their
bytes with `--deep`. This includes inherited pieces
lost or damaged since their confirmation. The check also fails when the
latest version lacks publication credit.
`verify --repair` publishes again where it can.

A run fills a destination with what is backed up *now*. A copied pack can
also supply chunks needed by older versions. Use `verify --repair` to supply
what earlier versions still need.

Removing a destination (`backup edit mybackup --rm-to <path>`) forgets what it
holds. If you add it again, `verify --repair` can use checked, unrecorded
packs to supply missing chunks in packs with fresh names. A stopped write
with an intent on record can count the pack at its original name after
confirming its bytes.

A destination path is stored as an absolute path (`-t store` means `store` below
the directory you are in when you add it), so it is the same place wherever
`run` is started from. `new` and `edit` make the directory when the destination
is added, with the backup's own directory in it (see below); a run never does.
They also write a small marker there that names the destination, tagged with a
key of the backup: `edit` takes it from the key cache, or asks for the recovery
phrase when the cache is not there (and fails where it cannot ask). A disk that
holds the marker of a destination of the backup (a copy of one) is not added as
another destination; a disk that was a destination before and is added again
keeps its marker.

A run, and `verify --repair`, checks each destination before it uses it: its
directory and the backup's directory in it are there, and the marker is the
one on record. A run that finds either directory missing takes it for a disk
that is not mounted (an unmounted disk leaves its empty mount point); one that
finds no marker, or another one, takes it for another disk (or two disks
swapped). Either way it writes nothing there, reports the destination as
failed and exits with status 1, and `verify` leaves what it holds on record.
With `run --allow-absent`, a disk is reported as absent instead when nothing
is at its path, or when its directory is an empty mount point (nothing
mounted on it, no directory of the backup in it), and is no failure while
another destination seals the version (see [Rotating disks](rotating-disks.md)). For a new disk in its place, remove the destination and add it again (`backup
edit mybackup --rm-to <path>`, then `-t <path>`): the record of what the old
disk held is forgotten, and the next run fills the new one.

### The heads a run checks

The heads at a destination are checked too, against the newest one this catalog took or
published there. No head, or an older one, means the destination was rolled
back or an older copy of it was put in its place; another head at that
generation means it was replaced. Find out why before anything else (run
`backup verify`, look at the other destinations and, where the provider keeps
versions of objects, at their history there); only for a disk known to be
lost or replaced, remove the destination and add it again, which takes it as
it is. A head newer than this catalog knows of is authentic for this backup,
and this catalog did not publish it. Either **this catalog is stale** (another
host, or this one before it was recovered from an older publication,
published there), or someone who holds the backup's keys wrote it. The
destination is refused like any other and the run goes on with the others; a
run that can write at **no** destination, one at least for such a head, stops
before its scan and says why (status 1): nothing is scanned, no version is
recorded, and no pack or catalog is published at any destination. What ran
before the stop still ran: the command's setup (its lock, the key cache) and
an attempt to admit each destination, which, as far as it got there (a disk
that is not mounted has nothing read, and a refused head ends it before the
probe), read its marker and newest head and, at S3, made the create-only
probe.
Most likely another host writes this backup now. Never run two hosts on one
backup: they stop each other, and each one's versions are lost to the other.
If you know which host published it and that host is yours and sound, then
to go on from this host, recover the newer catalog (`backup recover NAME
--from DEST`, in an empty configuration directory: it shows the generation,
latest version and time before it installs anything) and stop the runs of
the other host for good; to go on from the other host, stop the runs of this
one. If you do not know, do not recover it: code on a compromised host has
the backup's keys and publishes heads that authenticate too; see "After an
attack" under [A protected S3 bucket](protected-bucket.md). After a
deliberate recovery of an older generation (`recover --generation`), each
destination that holds a newer head stays refused until those heads (the
objects `heads/<generation>` above the recovered one, in the backup's
directory there) are gone: removed by hand on a disk, or hidden by an
administrator at S3 (a delete without a version ID, which on a versioned
bucket writes a delete marker and keeps the version; "After an attack", step
9). A backup whose every destination holds one stops its runs. Removing the
destination and adding it again does not help: the head stays unknown to this
catalog. Something in the place of a head that is not one (of another
length, or a tag that does not authenticate) makes `run` and `verify
--repair` refuse the destination too, with the error of the read or of the
tag, until that object is removed or the right head is back in its place:
first find out what put it there, from the provider's history where it keeps
one (`backup verify` shows it as `NOT A HEAD`). A
destination that is the directory of another one (a link to it), lies inside it
or holds it is refused, like one whose path goes through a link to what is not
there or goes up (`..`) below what is not there. The names of the directories
made for a destination are put on disk; nothing is made in a directory that can
be written to and not read (mode `0300`).
Run `backup verify` after a destination was away.

Each backup keeps its objects in a directory of its own at a destination, named
after its public key (`b` and 32 hex digits), so several backups can share one
destination, and a machine that has only the recovery phrase finds its backup
there.

## Runs, interruption and locking

A version is marked **complete** only when its metadata is committed (after the
run has stored what it could), so an **interrupted run is safe**: it leaves an
unfinished version that `view` ignores (showing the last completed snapshot; it
cannot be asked for by number either).

An interrupted run also **keeps what it stored**. Each pack write is recorded
before it starts, and its copy counts as soon as the write is confirmed. The
next run checks unfinished writes before storing anything else and can take up
a complete pack that a stopped run left in place. Content stored for a file
that is gone by the next run can remain unused until `prune` applies a
retention rule.

Routine runs read the local `<name>.wkey` cache and need no secret, so they work
unattended (for example from `cron`). If that cache file is missing, `run` (and
`verify --repair`) asks for the recovery mnemonic, takes it only if it is the
phrase of a recipient of the backup (the founding one, or one that is active;
see [Recipients](recipients.md)), and writes the cache again. If the catalog's owner can read their
cache but it is damaged, belongs to another backup, or has any group or
other permission bit set, it is refused with a message that says to remove
it (the phrase gives it again); one the owner cannot read is refused with
its path; a cache of another user beside the catalog is
refused with whose it is and the path to give back, before its mode or
content is looked at. A run
never stores a `.wkey` file of the configuration directory, even when that
directory is below a source: the skipped-files log says "Key cache left out".

**One command at a time.** Every command that changes a backup (`run`,
`verify --repair`, live `prune`, an `edit` that adds or removes something,
`new`, `recover`) locks it
while it works (an advisory lock on `~/.backup/<name>.lock`), so two of them can
never write to the same catalog or mix their work. If you start one while another
is still at work on the same backup, it changes nothing, asks for nothing, and
exits at once with status **75**. `run`, `verify --repair` and `prune` can wait
for the other command with `--wait`:

```bash
backup run mybackup --wait
```

| Exit status | Meaning |
|---|---|
| `0` | The command succeeded. |
| `1` | The command failed. |
| `2` | The command line was not understood. |
| `3` | An otherwise successful `run --strict` found unreadable paths or files still torn after retries. |
| `75` | Another command is at work on this backup; nothing was changed. |

75 is `EX_TEMPFAIL` ("try again later"), so a `cron` job can tell a run that
overlapped the previous one from a run that failed. The lock is released when
the process that holds it exits, however it ends, so a crashed or killed run
never leaves a backup locked and there is nothing to clean up: leave the
`.lock` file where it is. Different backups do not block each other, and
read-only commands such as `show`, `status`, `view`, `restore`, `verify`
without `--repair`, `prune --dry-run` and `edit` without changes share a separate
`.read` lock. They can run while another command backs up or checks the same
catalog. A writer needs exclusive use of the reader lock to
[roll back a catalog journal](upgrading.md#interrupted-catalog-writes).
After rollback the writer keeps that lock until its command ends. Readers blocked by the lock must wait
or try again (exit 75); `show` instead lists that catalog as busy. A reader
whose first probe still finds a hot journal exits 1 with rollback advice.
If a reader holds the lock, the writer needing exclusive use exits
with status 75, or waits with `--wait` on `run`, `verify --repair` or
`prune`. Overlapping readers can prolong the wait. Leave both lock files in
place.

`run`, `verify --deep`, `restore`, and `recover` show a progress line on
foreground terminal stderr. The estimate is for the current phase. A first
run shows what it has read and the rate; it learns the file total only near
the end of the walk, so time left appears late. The byte count follows
the first read as it happens and uses the selected reading's size when a
file finishes. The scan shows a slow file's path and takes open files
into account in its estimate.

Deep verify shows copies and their expected bytes **checked**, including
checks that end with a damaged, missing, or unreadable copy. Restore
shows files and logical bytes **done**. Retries can count staged bytes
again; if the byte total is reached with files left, only file progress
continues. Recovery
shows catalog bytes **staged**, not installed. The line switches to an
untimed phase for work such as repair or publication.

Redirected stderr, JSON output, `TERM=dumb`, and background jobs never
draw progress. Use `-q` or `--quiet` to suppress progress and summaries.
Ctrl-C behaves as usual; the last progress line may remain on screen.

Preview a run without updating metadata:

```bash
backup run mybackup --dry-run
```

The preview works without a destination and leaves the last run's
skipped-files log in place. Its unreadable-path warning lists up to 100
paths and counts any others.

## Consistency — what to back up

A version records files as they were read during the scan. Backup streams
each file, checking its size and timestamps and that its name still points
to the same file. Writes in one filesystem clock tick or through a shared
mapping can escape these checks.

At the end of a live scan, Backup can reread changed or recent files up to
32 MiB. Each of at most two batches waits up to 3 seconds for the newest
change time (ctime) to age. The rereads and prefix checks share a budget of
1 GiB or a quarter of the first-pass bytes, whichever is greater. Changed
files get priority, smallest first. A dry run estimates the first pass.

A growing log can keep the bytes first read when they match a fresh reading
of the same inode's prefix. The check adds no wait and can stream files
over 32 MiB. A file saved by rename can supply a stable reread. If the
rereads stay busy, Backup keeps the first whole reading when the name now
points elsewhere or is gone. These fallbacks are read again next run.
An unresolved change or a changed cache exclusion tag is marked torn.
A log that is continually written and exceeds the retry budget (1 GiB on
small sources) stays marked torn. Rotate the log and exclude the active file.
Hard-link names can share a stable reading when a fresh look agrees on
device, inode and ctime. Backup warns if their readings still differ.

`run` warns about torn files even with `-q` and lists them in the
skipped-files log. `view` and `restore` warn about torn files in the
selection. `status` stays unhealthy while the latest version includes a torn
file.

For programs that write through memory maps, including databases, back up a
dump or stop the program first. For a live database, use its backup command,
such as `pg_dump` or `mariadb-backup`. For a virtual machine image,
shut down the VM or use a filesystem snapshot taken with the guest quiesced,
then back up the image from there. A filesystem snapshot is also an option
for databases when prepared according to the database's recovery instructions.

## Files and names

Files added with `-f/--file` are scanned together with the directories. If one
no longer exists, the run still completes and lists it in the skipped log:

- `Missing configured file`: the file is gone and its directory is still there.
  It is recorded as deleted in the new version.
- `Configured file not reachable`: its directory is gone too (for example a
  volume that is not mounted). The file may still exist, so, as with any entry
  that could not be read, it stays in the version as it was.
- `Configured file is reached through a symlink`: a directory on the way to the
  file has been replaced by a symlink, so what is there now is not the file that
  was added. It is not read and stays in the version as it was; add the file
  again with `edit -f` and remove the old entry.
- `Relative configured file skipped`: a relative path stored by an earlier
  version, which would name a different file in every working directory. It is
  not scanned; add the file again with `edit -f` and remove the relative entry
  with `edit --rm-file`.

Remove the file from the backup with `edit --rm-file` to stop the report.

**Symlinks are not followed.** A symlink found during the scan, whether it points
to a file or a directory, inside or outside the backed-up tree, is recorded as a
link, with the bytes it holds; its target is not read or descended into. A path
that an earlier version recorded as a file and that is a symlink now ends the
file there and starts the link. Directories (empty ones too), pipes, sockets and
devices are recorded the same way, with their mode, owner and modification time.
A restore makes them again, with their attributes (see [Restoring](restoring.md#restoring)).

The directories and files you add with `-d` and `-f` are resolved once, when they
are added (see `edit` above), and `run` checks that they still are what was
added. If a source directory has since become a symlink, or leads through one,
`run` stops and tells you which path to add instead, as it does for a source
directory that no longer exists.

Each file is checked again just before it is read, so a path that turns into a
symlink while the backup runs is skipped (`Changed during backup`). `backup` does
not take a snapshot of the tree: on files that are being replaced during a run
this check narrows the window, it does not close it.

**File names are kept exactly as they are on disk.** The catalog records the
path of every source and of every file found under it as raw bytes. A name that
is not valid UTF-8 (one left in a legacy encoding such as Latin-1, Shift-JIS or
GBK) is backed up under exactly those bytes, so a restore can recreate it, and
two names that differ only in such bytes stay two files. Where a name is printed
(`view`, `show`, `edit`, the skipped log, error messages), each byte that is not
valid UTF-8 and each control character, such as a line break, is written as
`\xNN`, and a literal backslash as `\\`: every name takes one line and no two
names look the same.

`view` and `restore` take a path of the backup back as it was printed: a path
that a message or the `Path:` line of `view` showed, or one put together from
the names `view` lists, can be given as it is.

```bash
backup view mybackup                                   # lists /data/caf\xE9.txt
backup restore mybackup '/data/caf\xE9.txt' --into /tmp/restored
backup restore mybackup '/data/a\\b' --into /tmp/restored    # a name with a backslash
```

A path is looked up as it is typed first, so one typed with a single backslash
of a name (`/data/a\b`) still finds it. When nothing is there as typed, it is
read as a listing spells it (`\xNN` a byte, `\\` a backslash), and a malformed
escape there (`\x4`, a backslash at the end, `\x2F`, which is never a name's)
is an error that says what is wrong. When both readings find something (a name
with the characters `\xE9` in it, and one with that byte), nothing is chosen:
both are shown, as a listing spells them. Give the one meant with `--literal`
and its raw bytes, or, for a file, by its id: `--literal` takes the path as its
bytes alone, never as a listing spells one, and always reaches the entry those
bytes name:

```bash
backup restore mybackup --literal $'/data/caf\xe9.txt' --into /tmp/restored
```

Raw bytes, as `$'…'` in bash or zsh, are also the way to give such a path to
`-d`, `-f`, `--rm-dir` or `--rm-file`.
Destinations (`-t`) are text: the path of a local destination has to be valid
UTF-8.

## Where the catalog is

Metadata is stored in SQLite under `~/.backup/<name>.db`, with the key
cache alongside it as `~/.backup/<name>.wkey`. Scan errors and skipped entries
are written to `~/.backup/<name>-skipped_files.log` when needed.
`~/.backup/<name>.lock` is the file that commands lock while they change the
backup.

## Ignore rules

By default, `backup run` reads `.backupignore` files using **gitignore-style
patterns** to exclude paths from the scan. Put a `.backupignore` in a backed-up
directory; like `.gitignore`, it applies to that directory and everything below
it (nested `.backupignore` files in subdirectories also apply). An outermost
source directory also inherits rules from directories above it. A source
named with `-d/--dir` inside another source starts with the rules in its own
directory. If you remove the covering source with `edit --rm-dir` and the
nested source becomes outermost, it inherits the rules above it on the next
run, including any rules in the directory you removed from the source list.
A file named with `-f/--file` is included regardless of ignore rules. These
rules also apply to `.gitignore` when `--gitignore` is enabled. An ignore file
that is itself a symlink is still read as an ignore file. The scan uses only
`.backupignore` and, when enabled, `.gitignore` as files of rules.

Syntax (same as `.gitignore`):

- `name/` — a **trailing slash** matches directories only.
- `target/` — **no leading slash** matches anywhere in the tree (every `target/`
  at any depth).
- `/target/` — a **leading slash anchors** to the directory containing the
  `.backupignore` (only the top-level `target/`).
- `*.log`, `**/cache/` — glob (`*`) and recursive (`**`) wildcards.
- `# ...` — comment; blank lines are ignored.
- `!keep.log` — `!` **negates** a previous pattern (re-include).

### Example: Rust + Terraform

A `.backupignore` that skips Rust build output and Terraform's local state and
plugin cache:

```gitignore
# Rust build artifacts (any crate, any depth)
target/

# Terraform's regenerable plugin/module cache (re-created by `terraform init`)
.terraform/

# common regenerable noise
node_modules/
*.tmp
*.log
```

Use `target/` (no leading slash) so it matches every crate's build dir in a
workspace; use `/target/` if you only want to skip the one at the root. For a
single project rooted at the repo, both behave the same.

Only ignore things you can **regenerate**. For example, don't blanket-ignore
Terraform `*.tfstate` (it can be the source of truth for a local backend) or
`.terraform.lock.hcl` (pins provider versions) — those are usually worth backing
up.

The `.backupignore` file itself is included in the scan unless a pattern
explicitly ignores it.

Also apply `.gitignore` rules on top of `.backupignore`:

```bash
backup run mybackup --gitignore
```

Disable all ignore files:

```bash
backup run mybackup --no-ignore
```

### Cache directories

`backup run mybackup --exclude-caches` keeps a tagged directory and its
`CACHEDIR.TAG`, and leaves out other contents unless selected separately.
The tag must be a regular file starting with the exact 43 bytes
`Signature: 8a477f597d28d172789f06886806bc55`. More bytes may follow.
Symlinks and other special entries do not count as tags. If the tag cannot
be checked, the run warns and scans the directory as usual. Checking a tag
can update its access time, like other file reads.

Cache exclusion works with either `--no-ignore` or `--gitignore`. A valid tag
is kept even if an ignore pattern matches its filename, provided the walk
reaches its directory. Tags on mounted volumes count. **Check each source
root before enabling the option. A tag there excludes the tree below it
except for the tag and separately named sources, and the run warns on
stderr.** A file named with `-f/--file` is still scanned. A tag in a
directory above a directory named with `-d/--dir` does not affect that source.

Use this option on every run of a backup or leave it off every time. It applies
only to the current run. Files it leaves out appear removed in the new version
and can reappear on a run without the option. Earlier versions still include
them, and a run deletes nothing from storage. The scan summary counts the
tagged directories whose contents were excluded. A dry run also lists up to
100 of their paths, in path order. Tags inside an already excluded directory
are outside that count unless a separately named source reaches them.

## Make unreadable paths fail a run

Use `backup run NAME --strict` when a scheduler needs to distinguish an
incomplete scan from a successful one. The run records the version and
finishes storing it as usual. If a file or directory could not be read or a
file remained torn after retries, an otherwise successful run exits 3.
The JSON report gives `ok: false`, `finished: true` and the scan reasons.
A destination failure still gives exit 1 and the JSON lists the strict
scan reasons alongside the destination failure. Entries that vanish during
a directory walk, always-skipped special files, and disks away with
`--allow-absent` do not trigger strict mode. When a file configured with
`-f` is confirmed gone, the run counts it as deleted. With an otherwise
successful run, `--strict` exits 0.

Capacity warnings also go to stderr after a live run, including with `-q`.
See [Destination capacity](monitoring.md#destination-capacity) for thresholds and
S3 limits.

## Run JSON report

`backup run NAME --json` writes one object to stdout, including with `-q`.
Progress, warnings, prompts and errors go to stderr. A refusal because no
destination is attached or because `--metadata-only` was used with an attached
destination produces a report with `ok: false` and the reason. In either case
the `destinations` array is empty because the run stopped before destination
admission. Other errors before work begins leave stdout empty, such as a
locked catalog or a wrong recovery phrase. Once destination admission starts,
a failure produces a report with the results available at that point.
`--json` conflicts with `--dry-run`.

Within one schema number, fields are only added.

| Field | Type | Meaning |
|---|---|---|
| `schema` | integer | Report schema, currently 1. |
| `name` | string | Backup name. |
| `ok` | boolean | True on exit 0, as in text mode. With `--strict`, unreadable paths and files still torn after retries make it false. Disks absent with `--allow-absent` also leave it true when at least one destination seals the version and the run otherwise succeeds. For these conditions, monitor `files.unreadable`, `files.skipped` and `destinations[].state` equal to `absent`. |
| `reasons` | array of strings | Short explanations when `ok` is false. Empty on success. |
| `warnings` | array of strings | Inapplicable `--s3-limit` destination numbers, when given. |
| `finished` | boolean | Whether the workflow finished reporting its results. It can be true with `ok: false` when a destination failed. |
| `version` | integer or null | Version whose file set was committed. Null if none was committed. |
| `changed` | boolean or null | Whether the committed file set or its recorded metadata changed. Null if no version was committed. |
| `started_at`, `finished_at` | string | Command start and finish, in UTC as in `status --json`, for example `2026-12-29T12:34:56Z`. |
| `completed_at` | string or null | UTC time the file set was committed. Null if no version was committed. |
| `files` | object or null | Scan and recording counters, described below. Null if the scan did not finish. |
| `bytes` | object or null | Integer `seen` and `read`, using the selected reading's size for files read and the observed size for other regular files. Each path counts once. Null if the scan did not finish. |
| `unreadable_paths` | object or null | Path sample described below. Null if the scan did not finish. |
| `torn_paths` | object or null | Sample of paths still marked torn after this scan, in the same format as `unreadable_paths`. Null if the scan did not finish. |
| `excluded_cache_paths` | object or null | Path sample of the tagged directories whose contents were excluded, in the same format as `unreadable_paths`. Null if the scan did not finish. |
| `packs_stored` | integer or null | Distinct packs stored at one or more destinations in the run. Null if pack supply did not finish. |
| `destinations` | array of objects | Destinations in configuration order. |

In `files`, the integers `seen` and `read` count the regular files successfully
scanned and those read for content, respectively. Integer `torn` counts files
whose saved reading showed a change after retries. The integers `new`, `changed` and `deleted`
count regular files added, revised (contents or metadata), or confirmed absent
or replaced by another entry type in the committed version. Exclusions such as
ignore rules, cache tags and destination namespaces count as deletions for
previously recorded files.
Integer `carried`
counts regular files kept from the preceding version under an unreadable
path. These four committed counts are null if no version was committed.
Integer `skipped` counts entries reported as skipped, and integer
`unreadable` counts the paths whose state could not be established, including
paths left out when supplying packs. Listed entries that vanish before lookup
count as skipped only. An unreadable directory counts as one path even if it
covers many carried files. Integer
`excluded_caches` counts tagged directories whose contents were excluded and
is zero when `--exclude-caches` is off. Integer `excluded_destination_dirs`
counts the directories excluded because they are this backup's namespace
at an attached disk destination.

| Destination field | Type | Meaning |
|---|---|---|
| `id` | integer | Destination ID, as in `status --json`. |
| `label` | string | Destination label, as in `status --json`. |
| `kind` | string | `filesystem`, `s3` or `detached`, as in `status --json`. |
| `state` | string or null | `stored` when supplied and sealed, `behind` when unsealed without a destination error, `absent` for a disk away with `--allow-absent`, `detached` for a destination with no path, or `failed` when there was a destination error. Null for an admitted destination when holding and sealing could not be assessed and there was no destination failure. |
| `packs_stored` | integer or null | Pack copies stored and counted there in this run. Null where admission or pack supply did not finish. |
| `holds_latest` | boolean or null | The run's committed version is recorded as held in full there. Null when holding and sealing could not be assessed. |
| `sealed_latest` | boolean or null | The run's committed version is recorded as recoverable from that destination alone, as in `status --json`. Null when holding and sealing could not be assessed. |
| `floor_generation` | integer or null | Newest head generation on record there, as in `status --json`. Null when there is no floor. This local record can still be reported for an absent disk. |
| `catalog_code` | string or null | Code for `recover --exactly`. Null when no current head there was authenticated and confirmed by the catalog. |
| `latest_sealed_version` | integer or null | Newest version recorded as sealed there, as in `status --json`. Null when there is no known seal. |
| `capacity` | object or null | [Capacity fields](monitoring.md#destination-capacity), with this run's acknowledged growth if admitted. Null at a detached destination. |
| `reason` | string or null | Brief explanation for `failed`, `absent`, `behind` or `detached`. Null otherwise. Detailed errors appear on stderr. |

A path sample contains an integer `count`, an array `paths` with up to
100 examples ordered by path, and a boolean `truncated` which is true when
there are more paths than examples. An example has a string `path` with the
same escaping as text output, and a string `bytes` with the original bytes
in lowercase hexadecimal when the path is invalid UTF-8 or escaping changed
its spelling. Otherwise `bytes` is omitted.

Given a saved report, this stricter check succeeds only when the run passed
and it recorded no unreadable paths, skipped entries or absent disks.

```sh
jq -e '.ok and (.files.unreadable == 0) and (.files.skipped == 0)
  and all(.destinations[]; .state != "absent")' run.json
```
